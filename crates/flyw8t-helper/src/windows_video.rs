//! Produces bounded H.264 frames from the one window named in the native prompt.

use super::{
    windows_capture::{CaptureConsent, WindowFrames},
    windows_encoder::Encoder,
    Dialog,
};
use anyhow::{ensure, Context, Result};
use flyw8t_helper::WindowVideo;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, error::TrySendError};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_S,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{PeekMessageW, MSG, PM_REMOVE, WM_HOTKEY};

const STOP_HOTKEY: i32 = 1;
const POLL_INTERVAL: Duration = Duration::from_millis(16);
const FRAME_INTERVAL: Duration = Duration::from_millis(125);

impl WindowVideo for Dialog {
    fn confirm_code(&self, code: &str) -> bool {
        let Some(surface) = self
            .surface
            .lock()
            .ok()
            .and_then(|selection| selection.clone())
        else {
            return false;
        };
        if !surface.current() {
            return false;
        }
        let text = format!(
            "Compare this code with the technician's browser.\n\n{code}\n\n\
             If the codes match, select Yes and return to the window you approved. Ctrl+Alt+Shift+S stops sharing."
        );
        self.open
            .ask_yes_no("flyw8t: confirm the security code", &text)
            && surface.wait_for_focus()
            && !self.open.cancelled()
    }

    fn start(&self, stopped: Arc<AtomicBool>) -> Result<mpsc::Receiver<Result<Vec<u8>>>> {
        let surface = self
            .surface
            .lock()
            .ok()
            .and_then(|selection| selection.clone())
            .context("no locally approved window")?;
        let (sender, receiver) = mpsc::channel(1);
        std::thread::Builder::new()
            .name("flyw8t-window-capture".into())
            .spawn(move || {
                let grant = CaptureConsent::new(surface);
                if let Err(error) = capture(&grant, &sender, &stopped) {
                    let _ = sender.blocking_send(Err(error));
                }
            })?;
        Ok(receiver)
    }
}

fn capture(
    grant: &CaptureConsent,
    sender: &mpsc::Sender<Result<Vec<u8>>>,
    stopped: &AtomicBool,
) -> Result<()> {
    let hotkey = StopHotkey::register()?;
    let mut capture = WindowFrames::start(grant)?;
    let source = capture.layout()?;
    let mut encoder = None;
    let mut pixels = None;
    let mut sent_keyframe = false;
    let mut next_frame = Instant::now();
    while !sender.is_closed() && !hotkey.pressed(stopped) {
        grant.current_window()?;
        if Instant::now() < next_frame {
            std::thread::sleep(POLL_INTERVAL);
            continue;
        }
        if let Some(frame) = capture.next()? {
            let (layout, cropped) = source.crop_for_encoder(frame)?;
            if encoder.is_none() {
                encoder = Some(Encoder::new(layout)?);
            }
            pixels = Some(cropped);
        }
        let (Some(encoder), Some(pixels)) = (&mut encoder, &pixels) else {
            std::thread::sleep(POLL_INTERVAL);
            continue;
        };
        grant.current_window()?;
        let encoded = encoder.encode_bgra(pixels)?;
        next_frame = Instant::now() + FRAME_INTERVAL;
        for frame in encoded {
            ensure!(
                sent_keyframe || frame.keyframe,
                "the first H.264 frame must be a keyframe"
            );
            sent_keyframe = true;
            let mut payload = Ok(frame.bytes);
            loop {
                if hotkey.pressed(stopped) {
                    return Ok(());
                }
                grant.current_window()?;
                match sender.try_send(payload) {
                    Ok(()) => break,
                    Err(TrySendError::Closed(_)) => return Ok(()),
                    Err(TrySendError::Full(pending)) => {
                        payload = pending;
                        std::thread::sleep(POLL_INTERVAL);
                    }
                }
            }
        }
    }
    Ok(())
}

struct StopHotkey;

impl StopHotkey {
    fn register() -> Result<Self> {
        // A thread-local hotkey takes no focus from the approved foreground window. If
        // already in use, never start a capture that cannot offer this Stop control.
        let registered = unsafe {
            RegisterHotKey(
                null_mut(),
                STOP_HOTKEY,
                MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT,
                VK_S.into(),
            )
        };
        ensure!(
            registered != 0,
            "Ctrl+Alt+Shift+S is already in use or unavailable"
        );
        Ok(Self)
    }

    fn pressed(&self, stopped: &AtomicBool) -> bool {
        let mut message = MSG::default();
        let received =
            unsafe { PeekMessageW(&mut message, null_mut(), WM_HOTKEY, WM_HOTKEY, PM_REMOVE) };
        if received != 0 && message.wParam == STOP_HOTKEY as usize {
            stopped.store(true, Ordering::Release);
        }
        stopped.load(Ordering::Acquire)
    }
}

impl Drop for StopHotkey {
    fn drop(&mut self) {
        // Only the capture thread registers, polls and drops the hotkey.
        unsafe { UnregisterHotKey(null_mut(), STOP_HOTKEY) };
    }
}
