//! The Windows participant decides on this desktop and can end the session there.

use anyhow::{ensure, Result};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::COLOR_WINDOW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const END_BUTTON: usize = 100;

pub(super) struct ParticipantWindow {
    pub decision: oneshot::Receiver<bool>,
    pub ended: CancellationToken,
    session_changed: Arc<AtomicBool>,
}

impl ParticipantWindow {
    pub fn begin(requested_by: &str) -> Result<Self> {
        let requested_by = clean_label(requested_by);
        ensure!(!requested_by.is_empty(), "no technician was identified");
        let (send, decision) = oneshot::channel();
        let ended = CancellationToken::new();
        let on_end = ended.clone();
        let session_changed = Arc::new(AtomicBool::new(false));
        let on_session_change = session_changed.clone();
        std::thread::Builder::new()
            .name("flyw8t-terminal-consent".into())
            .spawn(move || {
                if !ask(&requested_by) {
                    let _ = send.send(false);
                    return;
                }
                let _ = show_end_window(&requested_by, on_end.clone(), on_session_change, send);
                on_end.cancel();
            })?;
        Ok(Self {
            decision,
            ended,
            session_changed,
        })
    }

    pub fn session_changed(&self) -> bool {
        self.session_changed.load(Ordering::Acquire)
    }
}

pub(crate) fn clean_label(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}')
        })
        .take(100)
        .collect::<String>()
        .trim()
        .to_string()
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn ask(requested_by: &str) -> bool {
    let title = wide("Flyw8t PowerShell request");
    let text = wide(&format!(
        "{} is asking to run PowerShell commands as your signed-in Windows account.\n\n{}\n\n{}",
        requested_by,
        "Allow only if you are expecting this help. The technician can read and change files your account can access. You can end access from the Flyw8t window.",
        "Allow this session?"
    ));
    // SAFETY: title and text are valid NUL-terminated UTF-16 through the call.
    unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND,
        ) == IDYES
    }
}

struct WindowState {
    ended: CancellationToken,
    session_changed: Arc<AtomicBool>,
}

fn show_end_window(
    requested_by: &str,
    ended: CancellationToken,
    session_changed: Arc<AtomicBool>,
    approved: oneshot::Sender<bool>,
) -> Result<()> {
    let class = wide("Flyw8tTerminalParticipant");
    let title = wide("Flyw8t PowerShell session");
    let message = wide(&format!(
        "PowerShell allowed for {}",
        requested_by.replace('&', "&&")
    ));
    let static_class = wide("STATIC");
    let button_class = wide("BUTTON");
    let end = wide("End session");
    let state = WindowState {
        ended,
        session_changed,
    };
    // SAFETY: this single-threaded window owns pointers only until the window is destroyed.
    unsafe {
        let instance = GetModuleHandleW(null());
        ensure!(!instance.is_null(), "could not find the participant module");
        let registered = RegisterClassW(&WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance,
            hbrBackground: (COLOR_WINDOW + 1) as _,
            lpszClassName: class.as_ptr(),
            ..Default::default()
        });
        ensure!(registered != 0, "could not register the participant window");
        let window = CreateWindowExW(
            WS_EX_TOPMOST,
            class.as_ptr(),
            title.as_ptr(),
            WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            430,
            154,
            null_mut(),
            null_mut(),
            instance,
            (&state as *const WindowState).cast(),
        );
        ensure!(!window.is_null(), "could not create the participant window");
        let message = CreateWindowExW(
            0,
            static_class.as_ptr(),
            message.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            16,
            12,
            390,
            46,
            window,
            null_mut(),
            instance,
            null(),
        );
        let button = CreateWindowExW(
            0,
            button_class.as_ptr(),
            end.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            16,
            62,
            122,
            30,
            window,
            END_BUTTON as _,
            instance,
            null(),
        );
        if message.is_null()
            || button.is_null()
            || WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) == 0
        {
            DestroyWindow(window);
            anyhow::bail!("could not create the participant End control");
        }
        ShowWindow(window, SW_SHOWNOACTIVATE);
        if approved.send(true).is_ok() {
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        // The window is still owned by this thread, unless the participant closed it.
        if IsWindow(window) != 0 {
            WTSUnRegisterSessionNotification(window);
            DestroyWindow(window);
        }
    }
    Ok(())
}

unsafe extern "system" fn wndproc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: WM_NCCREATE provides CREATESTRUCTW and the long-lived stack state of this UI thread.
    unsafe {
        if message == WM_NCCREATE {
            let create = &*(lparam as *const CREATESTRUCTW);
            SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
        }
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *const WindowState;
        let desktop_ended = message == WM_WTSSESSION_CHANGE
            && matches!(
                wparam as u32,
                WTS_CONSOLE_DISCONNECT
                    | WTS_REMOTE_DISCONNECT
                    | WTS_SESSION_LOGOFF
                    | WTS_SESSION_LOCK
                    | WTS_SESSION_TERMINATE
            );
        if message == WM_CLOSE
            || (message == WM_COMMAND && wparam & 0xffff == END_BUTTON)
            || desktop_ended
        {
            if let Some(state) = state.as_ref() {
                state
                    .session_changed
                    .store(desktop_ended, Ordering::Release);
                state.ended.cancel();
            }
            WTSUnRegisterSessionNotification(window);
            DestroyWindow(window);
            return 0;
        }
        if message == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        DefWindowProcW(window, message, wparam, lparam)
    }
}

#[test]
fn technician_label_cannot_add_prompts_or_invisible_text() {
    assert_eq!(clean_label("A\u{202e}da\n\t Example"), "Ada Example");
    assert_eq!(clean_label(&"a".repeat(120)).chars().count(), 100);
}
