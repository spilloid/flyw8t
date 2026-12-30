//! Runs inside one authorized participant. Never switches desktops.
use crate::desktop_policy::ordinary_desktop;
use anyhow::{ensure, Result};
use flyw8t_protocol::desktop::{Capability, DesktopInput, PhysicalDesktop};
use std::{
    collections::BTreeSet,
    mem::size_of,
    ptr::null_mut,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::sync::mpsc as async_queue;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::UI::{HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*};

// Absorb short input bursts while the worker is encoding a frame.
pub(crate) const INPUT_BUFFER: usize = 128;
pub(crate) const MAX_GRANT_LIFETIME: Duration = Duration::from_secs(305);

/// Shared by the notice, participant and media worker. Neither Stop nor a
/// lost desktop can be undone for this participant.
#[derive(Clone)]
pub(crate) struct DesktopPermit {
    session: u32,
    surface: PhysicalDesktop,
    state: Arc<DesktopState>,
}

#[derive(Default)]
struct DesktopState {
    stopped: AtomicBool,
    changed: AtomicBool,
    local_stop: AtomicBool,
}

impl DesktopPermit {
    pub(crate) fn new(session: u32) -> Self {
        Self {
            session,
            surface: PhysicalDesktop::SignedIn,
            state: Arc::new(DesktopState::default()),
        }
    }

    pub(crate) fn sign_in(session: u32) -> Self {
        Self {
            surface: PhysicalDesktop::SignIn,
            ..Self::new(session)
        }
    }

    pub(crate) fn stop(&self) {
        self.state.stopped.store(true, Ordering::Release);
    }

    pub(crate) fn stop_locally(&self) {
        self.state.local_stop.store(true, Ordering::Release);
        self.stop();
    }

    pub(crate) fn stopped_locally(&self) -> bool {
        self.state.local_stop.load(Ordering::Acquire)
    }

    pub(crate) fn mark_changed(&self) {
        self.state.changed.store(true, Ordering::Release);
        self.stop();
    }

    pub(crate) fn changed(&self) -> bool {
        self.state.changed.load(Ordering::Acquire)
    }

    pub(crate) fn check(&self) -> Result<()> {
        let stopped = || self.state.stopped.load(Ordering::Acquire) || self.stopped_locally();
        ensure!(
            !stopped() && self.current() && !stopped(),
            "desktop unavailable"
        );
        Ok(())
    }

    fn current(&self) -> bool {
        self.verify_desktop(|| {
            if self.surface == PhysicalDesktop::SignIn {
                crate::desktop_policy::sign_in_desktop(self.session)
            } else {
                ordinary_desktop(self.session)
            }
        })
    }

    fn verify_desktop(&self, observed: impl FnOnce() -> bool) -> bool {
        if self.changed() {
            return false;
        }
        if !observed() {
            self.mark_changed();
        }
        !self.changed()
    }
}

/// Stop at the signed UTC deadline or the original elapsed-time limit,
/// whichever comes first. A wall-clock adjustment cannot extend the limit.
#[derive(Clone, Copy)]
pub(crate) struct GrantDeadline {
    active_until: OffsetDateTime,
    monotonic: Instant,
}

impl GrantDeadline {
    pub(crate) fn new(active_until: OffsetDateTime) -> Result<Self> {
        let now = Instant::now();
        let remaining: Duration = (active_until - OffsetDateTime::now_utc()).try_into()?;
        ensure!(
            !remaining.is_zero() && remaining <= MAX_GRANT_LIFETIME,
            "invalid desktop authorization lifetime"
        );
        let monotonic = now
            .checked_add(remaining)
            .ok_or_else(|| anyhow::anyhow!("invalid desktop authorization deadline"))?;
        Ok(Self {
            active_until,
            monotonic,
        })
    }

    pub(crate) fn monotonic(self) -> Instant {
        self.monotonic
    }

    fn remaining(self) -> Duration {
        let wall: Duration = (self.active_until - OffsetDateTime::now_utc())
            .try_into()
            .unwrap_or_default();
        wall.min(self.monotonic.saturating_duration_since(Instant::now()))
    }

    pub(crate) fn check(self) -> Result<()> {
        ensure!(!self.remaining().is_zero(), "desktop authorization expired");
        Ok(())
    }

    fn while_active(self, apply: impl FnOnce() -> Result<()>) -> Result<()> {
        self.check()?;
        apply()
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) enum MediaFailure {
    Display,
    Encoder(Option<i32>),
    Capture,
    Encode(Option<i32>),
    Transport,
}

pub(crate) struct Media {
    failure: Arc<std::sync::OnceLock<MediaFailure>>,
    commands: mpsc::SyncSender<DesktopInput>,
    pictures: async_queue::Receiver<Vec<u8>>,
    worker: Option<std::thread::JoinHandle<bool>>,
    desktop: DesktopPermit,
}

impl Media {
    pub fn start(
        capability: Capability,
        desktop: DesktopPermit,
        deadline: GrantDeadline,
    ) -> Result<Self> {
        let (commands, rx) = mpsc::sync_channel(INPUT_BUFFER);
        let (tx, pictures) = async_queue::channel(2);
        let failure = Arc::new(std::sync::OnceLock::new());
        let report = failure.clone();
        let worker_desktop = desktop.clone();
        let worker = std::thread::Builder::new()
            .name("flyw8t-user-display".into())
            .spawn(move || {
                let mut held = Held::default();
                let _ = run(
                    &worker_desktop,
                    capability,
                    rx,
                    tx,
                    &mut held,
                    deadline,
                    &report,
                );
                held.release(&worker_desktop)
            })?;
        Ok(Self {
            failure,
            commands,
            pictures,
            worker: Some(worker),
            desktop,
        })
    }
    pub fn failure(&self) -> Option<MediaFailure> {
        self.failure.get().copied()
    }
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        self.pictures.recv().await
    }
    pub fn input(&self, input: DesktopInput) -> Result<()> {
        self.commands
            .try_send(input)
            .map_err(|_| anyhow::anyhow!("desktop input queue unavailable"))
    }
    pub fn stop(mut self) -> bool {
        self.finish()
    }
    fn finish(&mut self) -> bool {
        self.desktop.stop();
        self.pictures.close();
        let _ = self.commands.try_send(DesktopInput::Stop);
        self.worker
            .take()
            .is_some_and(|w| w.join().unwrap_or(false))
    }
}
impl Drop for Media {
    fn drop(&mut self) {
        self.finish();
    }
}

fn run(
    desktop: &DesktopPermit,
    capability: Capability,
    commands: mpsc::Receiver<DesktopInput>,
    pictures: async_queue::Sender<Vec<u8>>,
    held: &mut Held,
    deadline: GrantDeadline,
    failure: &std::sync::OnceLock<MediaFailure>,
) -> Result<()> {
    let failed = |stage| {
        let _ = failure.set(stage);
    };
    desktop.check()?;
    deadline.check()?;
    // SAFETY: only changes DPI awareness of this short-lived worker thread.
    unsafe {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
    let mut screen = Display::new().inspect_err(|_| failed(MediaFailure::Display))?;
    // Keep the privileged sign-in participant on the fixed system encoder.
    let encoder = if desktop.surface == PhysicalDesktop::SignIn {
        flyw8t_helper::H264::new
    } else {
        flyw8t_helper::H264::interactive
    };
    let mut encoder = encoder(screen.width as u32, screen.height as u32).inspect_err(|error| {
        failed(MediaFailure::Encoder(flyw8t_helper::H264::error_code(
            error,
        )))
    })?;
    let mut first = true;
    let epoch = Instant::now();
    let mut pace = crate::desktop_pacing::Pacer::default();
    while !pictures.is_closed() {
        deadline.check()?;
        let start = epoch.elapsed();
        if pace.wait(start).is_zero() && pictures.capacity() == 0 {
            pace.congested(start);
        } else if pace.wait(start).is_zero() {
            desktop.check()?;
            deadline.check()?;
            let pixels = screen
                .read()
                .inspect_err(|_| failed(MediaFailure::Capture))?;
            desktop.check()?;
            for (keyframe, unit) in encoder.encode(pixels).inspect_err(|error| {
                failed(MediaFailure::Encode(flyw8t_helper::H264::error_code(error)))
            })? {
                ensure!(
                    !first || keyframe,
                    "first frame not independently decodable"
                );
                first = false;
                desktop.check()?;
                deadline.check()?;
                pictures
                    .try_send(unit)
                    .inspect_err(|_| failed(MediaFailure::Transport))
                    .map_err(|_| anyhow::anyhow!("desktop receiver is too slow"))?;
            }
            pace.captured(start, epoch.elapsed());
        }
        let wait = pace.wait(epoch.elapsed()).min(deadline.remaining());
        match commands.recv_timeout(wait) {
            Ok(DesktopInput::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(input) => {
                if pictures.is_closed() {
                    break;
                }
                ensure!(
                    capability == Capability::ControlInput && screen.same_size(),
                    "input unavailable"
                );
                desktop.check()?;
                deadline.while_active(|| held.apply(input, &screen, desktop))?;
                pace.input(epoch.elapsed());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    Ok(())
}

// Only the primary monitor. Preserve aspect ratio and transmit even dimensions
// within the existing browser encoder's baseline level 3.1 bounds.
struct Display {
    source: HDC,
    memory: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u8,
    width: i32,
    height: i32,
    original: (i32, i32),
}
fn dimensions() -> (i32, i32) {
    // SAFETY: these metrics require no pointer arguments.
    unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
}
impl Display {
    fn new() -> Result<Self> {
        let original = dimensions();
        let (w, h) = original;
        ensure!(
            (2..=32768).contains(&w) && (2..=32768).contains(&h),
            "invalid display size"
        );
        let scale = 1.0_f64.min(1280.0 / w as f64).min(720.0 / h as f64);
        let width = (scale * w as f64) as i32 & !1;
        let height = (scale * h as f64) as i32 & !1;
        ensure!(width > 0 && height > 0, "unsupported aspect ratio");
        // SAFETY: screen and memory handles are owned on this thread. The
        // top-down 32-bit DIB has exactly width * height * 4 contiguous bytes.
        unsafe {
            let mut display = Self {
                source: GetDC(null_mut()),
                memory: null_mut(),
                bitmap: null_mut(),
                previous: null_mut(),
                bits: null_mut(),
                width,
                height,
                original,
            };
            ensure!(!display.source.is_null(), "screen unavailable");
            display.memory = CreateCompatibleDC(display.source);
            ensure!(!display.memory.is_null(), "display buffer unavailable");
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits = null_mut();
            display.bitmap = CreateDIBSection(
                display.source,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                null_mut(),
                0,
            );
            ensure!(
                !bits.is_null() && !display.bitmap.is_null(),
                "invalid display bitmap"
            );
            display.bits = bits.cast();
            display.previous = SelectObject(display.memory, display.bitmap);
            ensure!(
                !display.previous.is_null(),
                "could not select display bitmap"
            );
            Ok(display)
        }
    }
    fn same_size(&self) -> bool {
        self.original == dimensions()
    }
    fn read(&mut self) -> Result<&[u8]> {
        ensure!(self.same_size(), "display changed");
        // SAFETY: both DCs and the selected DIB are live until Drop. GdiFlush
        // synchronizes drawing before the encoder borrows the pixel slice.
        unsafe {
            ensure!(
                StretchBlt(
                    self.memory,
                    0,
                    0,
                    self.width,
                    self.height,
                    self.source,
                    0,
                    0,
                    self.original.0,
                    self.original.1,
                    SRCCOPY
                ) != 0
                    && GdiFlush() != 0,
                "display read failed"
            );
            Ok(std::slice::from_raw_parts(
                self.bits,
                (self.width * self.height * 4) as usize,
            ))
        }
    }
}
impl Drop for Display {
    fn drop(&mut self) {
        // SAFETY: return the original selected object before deleting our resources.
        unsafe {
            if !self.previous.is_null() {
                SelectObject(self.memory, self.previous);
            }
            if !self.bitmap.is_null() {
                DeleteObject(self.bitmap);
            }
            if !self.memory.is_null() {
                DeleteDC(self.memory);
            }
            if !self.source.is_null() {
                ReleaseDC(null_mut(), self.source);
            }
        }
    }
}

#[derive(Default)]
struct Held {
    keys: BTreeSet<(u16, bool)>,
    buttons: u8,
}

const BUTTONS: [(u8, u32, u32); 3] = [
    (1, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    (2, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    (4, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
];

impl Held {
    fn apply(
        &mut self,
        input: DesktopInput,
        screen: &Display,
        desktop: &DesktopPermit,
    ) -> Result<()> {
        match input {
            DesktopInput::Key { code, down } => {
                let Some(key) = virtual_key(&code) else {
                    return Ok(());
                };
                if down || self.keys.contains(&key) {
                    ensure!(keyboard(key, down), "ordinary input unavailable");
                    if down {
                        self.keys.insert(key);
                    } else {
                        self.keys.remove(&key);
                    }
                }
            }
            DesktopInput::Pointer { x, y, buttons } => {
                ensure!(
                    buttons <= 7 && i32::from(x) < screen.width && i32::from(y) < screen.height,
                    "invalid pointer coordinates"
                );
                let flags = BUTTONS.iter().fold(
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    |f, (bit, down, up)| {
                        if (self.buttons ^ buttons) & bit == 0 {
                            f
                        } else if buttons & bit != 0 {
                            f | down
                        } else {
                            f | up
                        }
                    },
                );
                ensure!(
                    mouse(
                        flags,
                        i32::from(x) * 65535 / (screen.width - 1),
                        i32::from(y) * 65535 / (screen.height - 1),
                        0
                    ),
                    "ordinary pointer unavailable"
                );
                self.buttons = buttons;
            }
            DesktopInput::Wheel { delta } => ensure!(
                delta.unsigned_abs() <= 8
                    && mouse(MOUSEEVENTF_WHEEL, 0, 0, (i32::from(delta) * 120) as u32),
                "invalid scroll"
            ),
            DesktopInput::Release => ensure!(self.release(desktop), "input release failed"),
            DesktopInput::Stop => {}
        }
        Ok(())
    }
    fn release(&mut self, desktop: &DesktopPermit) -> bool {
        if !self.keys.is_empty() || self.buttons != 0 {
            // Never replay a release into a replacement or secure desktop.
            if !desktop.current() {
                return false;
            }
            self.keys
                .retain(|key| desktop.changed() || !keyboard(*key, false));
            for (bit, _, up) in BUTTONS {
                if !desktop.changed() && self.buttons & bit != 0 && mouse(up, 0, 0, 0) {
                    self.buttons &= !bit
                }
            }
        }
        self.keys.is_empty() && self.buttons == 0
    }
}
fn submit(input: INPUT) -> bool {
    // SAFETY: the initialized INPUT lives through SendInput. Windows enforces
    // the interactive participant's ordinary integrity boundary.
    unsafe { SendInput(1, &input, size_of::<INPUT>() as i32) == 1 }
}
fn keyboard((vk, extended): (u16, bool), down: bool) -> bool {
    let flags =
        if down { 0 } else { KEYEVENTF_KEYUP } | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 };
    submit(INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                dwFlags: flags,
                ..Default::default()
            },
        },
    })
}
fn mouse(flags: u32, x: i32, y: i32, data: u32) -> bool {
    submit(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: x,
                dy: y,
                mouseData: data,
                dwFlags: flags,
                ..Default::default()
            },
        },
    })
}
fn virtual_key(code: &str) -> Option<(u16, bool)> {
    let key = match code {
        "Enter" | "NumpadEnter" => VK_RETURN,
        "Tab" => VK_TAB,
        "Space" => VK_SPACE,
        "Backspace" => VK_BACK,
        "Escape" => VK_ESCAPE,
        "ShiftLeft" => VK_LSHIFT,
        "ShiftRight" => VK_RSHIFT,
        "ControlLeft" => VK_LCONTROL,
        "ControlRight" => VK_RCONTROL,
        "AltLeft" => VK_LMENU,
        "AltRight" => VK_RMENU,
        "MetaLeft" => VK_LWIN,
        "MetaRight" => VK_RWIN,
        "CapsLock" => VK_CAPITAL,
        "Delete" => VK_DELETE,
        "Insert" => VK_INSERT,
        "Home" => VK_HOME,
        "End" => VK_END,
        "PageUp" => VK_PRIOR,
        "PageDown" => VK_NEXT,
        "ArrowUp" => VK_UP,
        "ArrowLeft" => VK_LEFT,
        "ArrowRight" => VK_RIGHT,
        "ArrowDown" => VK_DOWN,
        "Period" => VK_OEM_PERIOD,
        "Comma" => VK_OEM_COMMA,
        "Minus" => VK_OEM_MINUS,
        "Equal" => VK_OEM_PLUS,
        "Backquote" => VK_OEM_3,
        "Quote" => VK_OEM_7,
        "Semicolon" => VK_OEM_1,
        "Slash" => VK_OEM_2,
        "Backslash" => VK_OEM_5,
        "BracketLeft" => VK_OEM_4,
        "BracketRight" => VK_OEM_6,
        "ContextMenu" => VK_APPS,
        "NumLock" => VK_NUMLOCK,
        "NumpadAdd" => VK_ADD,
        "NumpadSubtract" => VK_SUBTRACT,
        "NumpadMultiply" => VK_MULTIPLY,
        "NumpadDivide" => VK_DIVIDE,
        "NumpadDecimal" => VK_DECIMAL,
        "ScrollLock" => VK_SCROLL,
        "Pause" => VK_PAUSE,
        "PrintScreen" => VK_SNAPSHOT,
        _ => match code.as_bytes() {
            [b'K', b'e', b'y', v] if v.is_ascii_uppercase() => u16::from(*v),
            [b'D', b'i', b'g', b'i', b't', v] if v.is_ascii_digit() => u16::from(*v),
            [b'N', b'u', b'm', b'p', b'a', b'd', v] if v.is_ascii_digit() => {
                VK_NUMPAD0 + u16::from(*v - b'0')
            }
            _ => {
                VK_F1
                    + code
                        .strip_prefix('F')?
                        .parse::<u16>()
                        .ok()
                        .filter(|n| (1..=12).contains(n))?
                    - 1
            }
        },
    };
    Some((
        key,
        matches!(
            code,
            "ControlRight"
                | "AltRight"
                | "NumpadEnter"
                | "NumpadDivide"
                | "MetaLeft"
                | "MetaRight"
                | "NumLock"
                | "Insert"
                | "Delete"
                | "PageUp"
                | "PageDown"
                | "Home"
                | "End"
                | "ContextMenu"
                | "PrintScreen"
        ) || code.starts_with("Arrow"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_stop_revokes_the_media_workers_copy_of_the_permit() {
        let notice = DesktopPermit::new(7);
        let worker = notice.clone();
        assert!(worker.verify_desktop(|| true));
        notice.stop_locally();
        assert!(worker.stopped_locally());
        assert!(worker.check().is_err());
        assert!(!worker.changed());
    }

    #[test]
    fn desktop_loss_blocks_recovery_and_release_into_a_replacement() {
        let notice = DesktopPermit::new(7);
        let worker = notice.clone();
        assert!(worker.verify_desktop(|| true));
        assert!(!notice.verify_desktop(|| false));
        assert!(!worker.verify_desktop(|| true));

        let mut held = Held::default();
        held.keys.insert((VK_W, false));
        assert!(!held.release(&worker));
        assert!(held.keys.contains(&(VK_W, false)));
    }

    #[test]
    fn queued_input_cannot_apply_after_the_monotonic_deadline() {
        let mut deadline = GrantDeadline::new(OffsetDateTime::now_utc() + Duration::from_secs(60))
            .expect("grant is active");
        let (commands, pending) = mpsc::sync_channel(1);
        deadline.check().unwrap();
        commands.try_send(DesktopInput::Wheel { delta: 1 }).unwrap();

        // Even when the wall clock still sees time left, the queue cannot
        // extend the original elapsed-time limit.
        deadline.monotonic = Instant::now();
        let input = pending.try_recv().unwrap();
        let mut applied = None;
        assert!(deadline
            .while_active(|| {
                applied = Some(input);
                Ok(())
            })
            .is_err());
        assert!(applied.is_none());
    }

    #[test]
    fn physical_key_codes_are_bounded() {
        assert_eq!(virtual_key("KeyW"), Some((VK_W, false)));
        assert_eq!(virtual_key("Digit0"), Some((VK_0, false)));
        assert_eq!(virtual_key("ArrowUp"), Some((VK_UP, true)));
        assert_eq!(virtual_key("NumpadEnter"), Some((VK_RETURN, true)));
        assert_eq!(virtual_key("ShiftLeft"), Some((VK_LSHIFT, false)));
        for code in [
            "", "Key", "Keyw", "Fn", "F0", "F13", "123", "NumpadX", "KeyTab", "U+0000",
        ] {
            assert!(virtual_key(code).is_none());
        }
    }
    #[test]
    #[ignore = "requires a signed-out physical Windows console on the lab VM"]
    fn signed_out_cannot_offer_the_interactive_participant() {
        assert!(crate::desktop_policy::ConsoleTarget::observe(false).is_err());
        assert!(!ordinary_desktop(0));
        assert!(!ordinary_desktop(u32::MAX));
    }
}
