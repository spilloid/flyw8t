use super::{Observation, Offer};
use crate::terminal::windows_identity::{require_unlocked_console, Identity};
use anyhow::{ensure, Result};
use flyw8t_protocol::desktop::{Capability, ConsentMode};
use std::cell::Cell;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::COLOR_WINDOW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetProcessWindowStation, GetUserObjectInformationW, OpenInputDesktop,
    DESKTOP_READOBJECTS, UOI_NAME,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const ALLOW: usize = 100;
const DENY: usize = 101;
const STOP: usize = 102;
const DESKTOP_CHECK: usize = 1;
// Leave time to deliver the prompt's own result before the 60-second grant expires.
// A delayed launch can still expire without any confirmed consent outcome.
const PROMPT_LIFETIME: Duration = Duration::from_secs(55);

struct Window {
    session: u32,
    events: mpsc::Sender<Observation>,
    connected: Cell<bool>,
    prompted: Cell<Option<Instant>>,
    connected_text: Vec<u16>,
    message: Cell<HWND>,
    allow: Cell<HWND>,
    deny: Cell<HWND>,
    stop: Cell<HWND>,
}

pub(super) fn show(
    offer: Offer,
    identity: Identity,
    events: mpsc::Sender<Observation>,
) -> Result<()> {
    ensure!(
        ordinary_desktop(identity.session),
        "the Windows desktop is unavailable"
    );
    let requested_by = offer.technician.replace('&', "&&");
    let capability = match offer.capability {
        Capability::ViewScreen => "view your screen",
        Capability::ControlInput => "view your screen and use your keyboard and mouse",
    };
    let connected_text = wide(&format!(
        "{requested_by} is connected and can {capability}. Choose Stop to end access."
    ));
    let ask = offer.mode == ConsentMode::AskFirst;
    let message = if ask {
        wide(&format!(
            "{requested_by} is asking to {capability}. Allow only if you expect this request."
        ))
    } else {
        connected_text.clone()
    };
    let state = Window {
        session: identity.session,
        events,
        connected: Cell::new(false),
        prompted: Cell::new(None),
        connected_text,
        message: Cell::new(null_mut()),
        allow: Cell::new(null_mut()),
        deny: Cell::new(null_mut()),
        stop: Cell::new(null_mut()),
    };
    let class = wide("Flyw8tDesktopParticipant");
    let title = wide("Flyw8t Remote Desktop");
    // SAFETY: the stack-owned state outlives every window message on this thread.
    unsafe {
        let instance = GetModuleHandleW(null());
        ensure!(!instance.is_null(), "could not find the participant module");
        ensure!(
            RegisterClassW(&WNDCLASSW {
                lpfnWndProc: Some(window_proc),
                hInstance: instance,
                hbrBackground: (COLOR_WINDOW + 1) as _,
                lpszClassName: class.as_ptr(),
                ..Default::default()
            }) != 0,
            "could not register the desktop consent window"
        );
        let window = CreateWindowExW(
            WS_EX_TOPMOST,
            class.as_ptr(),
            title.as_ptr(),
            WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            510,
            180,
            null_mut(),
            null_mut(),
            instance,
            (&state as *const Window).cast(),
        );
        ensure!(
            !window.is_null(),
            "could not create the desktop consent window"
        );
        let label = wide("STATIC");
        state.message.set(CreateWindowExW(
            0,
            label.as_ptr(),
            message.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            16,
            12,
            462,
            64,
            window,
            null_mut(),
            instance,
            null(),
        ));
        state
            .deny
            .set(button(window, instance, "Deny", DENY, 16, ask));
        state
            .allow
            .set(button(window, instance, "Allow", ALLOW, 128, ask));
        state
            .stop
            .set(button(window, instance, "Stop", STOP, 16, !ask));
        if [
            state.message.get(),
            state.allow.get(),
            state.deny.get(),
            state.stop.get(),
        ]
        .iter()
        .any(|handle| handle.is_null())
            || WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) == 0
            || SetTimer(window, DESKTOP_CHECK, 100, None) == 0
        {
            DestroyWindow(window);
            anyhow::bail!("could not create and monitor the desktop consent controls");
        }
        ShowWindow(window, if ask { SW_SHOW } else { SW_SHOWNOACTIVATE });
        let shown = if ask {
            if IsWindowVisible(state.allow.get()) == 0 || IsWindowVisible(state.deny.get()) == 0 {
                DestroyWindow(window);
                anyhow::bail!("the desktop consent controls are unavailable");
            }
            state.prompted.set(Some(Instant::now()));
            Ok(())
        } else {
            show_stop(window, &state)
        };
        if let Err(error) = shown {
            DestroyWindow(window);
            return Err(error);
        }
        let mut message = MSG::default();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &message) == 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        if IsWindow(window) != 0 {
            DestroyWindow(window);
        }
    }
    Ok(())
}

unsafe fn button(
    window: HWND,
    instance: HINSTANCE,
    label: &str,
    id: usize,
    x: i32,
    shown: bool,
) -> HWND {
    let class = wide("BUTTON");
    let label = wide(label);
    let style = WS_CHILD | WS_TABSTOP | if shown { WS_VISIBLE } else { 0 };
    // SAFETY: the strings and parent window remain valid through CreateWindowExW.
    unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            label.as_ptr(),
            style,
            x,
            90,
            100,
            32,
            window,
            id as _,
            instance,
            null(),
        )
    }
}

unsafe fn show_stop(window: HWND, state: &Window) -> Result<()> {
    ensure!(
        ordinary_desktop(state.session),
        "the Windows desktop changed"
    );
    // SAFETY: the controls belong to the specified window, and text is NUL-terminated.
    unsafe {
        ensure!(
            SetWindowTextW(state.message.get(), state.connected_text.as_ptr()) != 0,
            "could not update the desktop connect notice"
        );
        ShowWindow(state.allow.get(), SW_HIDE);
        ShowWindow(state.deny.get(), SW_HIDE);
        ShowWindow(state.stop.get(), SW_SHOWNOACTIVATE);
        ensure!(
            IsWindowVisible(window) != 0 && IsWindowVisible(state.stop.get()) != 0,
            "the desktop Stop control is unavailable"
        );
    }
    state.prompted.set(None);
    state.connected.set(true);
    state.events.try_send(Observation::Ready)?;
    Ok(())
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: WM_NCCREATE supplies the aligned CREATESTRUCTW. The UI thread retains
    // its state until it destroys the window and stops dispatching messages.
    unsafe {
        if message == WM_NCCREATE {
            let create = &*(lparam as *const CREATESTRUCTW);
            SetWindowLongPtrW(window, GWLP_USERDATA, create.lpCreateParams as isize);
        }
        if message == WM_DESTROY {
            KillTimer(window, DESKTOP_CHECK);
            WTSUnRegisterSessionNotification(window);
            PostQuitMessage(0);
            return 0;
        }
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *const Window;
        if let Some(state) = state.as_ref() {
            if message == WM_TIMER
                && wparam == DESKTOP_CHECK
                && state.connected.get()
                && (IsWindowVisible(state.stop.get()) == 0 || IsIconic(window) != 0)
            {
                DestroyWindow(window);
                return 0;
            }
            let desktop_changed = (message == WM_WTSSESSION_CHANGE
                && matches!(
                    wparam as u32,
                    WTS_CONSOLE_DISCONNECT
                        | WTS_REMOTE_DISCONNECT
                        | WTS_SESSION_LOGOFF
                        | WTS_SESSION_LOCK
                        | WTS_SESSION_TERMINATE
                ))
                || (message == WM_TIMER
                    && wparam == DESKTOP_CHECK
                    && !ordinary_desktop(state.session));
            let command = if message == WM_COMMAND && (wparam >> 16) == BN_CLICKED as usize {
                wparam & 0xffff
            } else {
                0
            };
            let prompt = state.prompted.get();
            // Closing a pending window can mean shutdown or dismissal. It is
            // not a Deny click. Closing the participant pipe fails closed.
            if message == WM_CLOSE && !state.connected.get() {
                DestroyWindow(window);
                return 0;
            }
            if prompt.is_some()
                && (message == WM_TIMER || command == DENY || command == ALLOW)
                && (IsWindowVisible(window) == 0
                    || IsWindowVisible(state.allow.get()) == 0
                    || IsWindowVisible(state.deny.get()) == 0
                    || IsIconic(window) != 0)
            {
                DestroyWindow(window);
                return 0;
            }
            let close = if desktop_changed {
                Some(Observation::DesktopChanged)
            } else if message == WM_TIMER
                && wparam == DESKTOP_CHECK
                && prompt.is_some_and(|shown| shown.elapsed() >= PROMPT_LIFETIME)
            {
                Some(Observation::TimedOut)
            } else if state.connected.get()
                && (message == WM_CLOSE || (command == STOP && lparam as HWND == state.stop.get()))
            {
                Some(Observation::Stopped)
            } else if command == DENY && prompt.is_some() && lparam as HWND == state.deny.get() {
                // Recheck the active input desktop at the click, including
                // a UAC switch between timer ticks.
                if ordinary_desktop(state.session) {
                    Some(Observation::Declined)
                } else {
                    Some(Observation::DesktopChanged)
                }
            } else {
                None
            };
            if let Some(reason) = close {
                let _ = state.events.try_send(reason);
                DestroyWindow(window);
                return 0;
            }
            if command == ALLOW && prompt.is_some() && lparam as HWND == state.allow.get() {
                if !ordinary_desktop(state.session) || show_stop(window, state).is_err() {
                    DestroyWindow(window);
                }
                return 0;
            }
        }
        DefWindowProcW(window, message, wparam, lparam)
    }
}

pub(crate) fn ordinary_desktop(session: u32) -> bool {
    if require_unlocked_console(session).is_err() {
        return false;
    }
    // SAFETY: the process window station handle is borrowed.
    if !object_named(unsafe { GetProcessWindowStation() }, "WinSta0") {
        return false;
    }
    // SAFETY: request read-only access. Inaccessible or non-Default desktops fail closed.
    let input = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if input.is_null() {
        return false;
    }
    let default = object_named(input, "Default");
    // SAFETY: OpenInputDesktop transferred one desktop handle.
    unsafe { CloseDesktop(input) };
    default && require_unlocked_console(session).is_ok()
}

fn object_named(handle: HANDLE, expected: &str) -> bool {
    let mut name = [0u16; 32];
    let mut length = 0;
    // SAFETY: handle belongs to a window station or desktop. The buffer is writable.
    if handle.is_null()
        || unsafe {
            GetUserObjectInformationW(
                handle,
                UOI_NAME,
                name.as_mut_ptr().cast(),
                size_of_val(&name) as u32,
                &mut length,
            )
        } == 0
    {
        return false;
    }
    name.split(|&unit| unit == 0)
        .next()
        .is_some_and(|actual| actual.iter().copied().eq(expected.encode_utf16()))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}
