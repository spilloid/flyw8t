use super::{Observation, Offer};
use crate::desktop_media::DesktopPermit;
use crate::terminal::windows_identity::require_unlocked_console;
use anyhow::{ensure, Result};
use flyw8t_protocol::desktop::{Capability, ConsentMode};
use std::cell::Cell;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    DrawTextW, GetDC, GetMonitorInfoW, GetStockObject, MonitorFromWindow, ReleaseDC, SelectObject,
    UpdateWindow, COLOR_WINDOW, DT_CALCRECT, DT_EXPANDTABS, DT_WORDBREAK, HGDIOBJ, MONITORINFO,
    MONITOR_DEFAULTTONEAREST, SYSTEM_FONT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetProcessWindowStation, GetUserObjectInformationW, OpenInputDesktop,
    DESKTOP_READOBJECTS, UOI_NAME,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_F11,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const ALLOW: usize = 100;
const DENY: usize = 101;
const STOP: usize = 102;
const STOP_HOTKEY: i32 = 103;
const DESKTOP_CHECK: usize = 1;
const PADDING: i32 = 16;
const BUTTON_WIDTH: i32 = 100;
const BUTTON_HEIGHT: i32 = 32;
const WINDOW_STYLE: u32 = WS_CAPTION | WS_SYSMENU;
const WINDOW_EX_STYLE: u32 = WS_EX_TOPMOST;
// Leave time to deliver the prompt's own result before the 60-second grant expires.
// A delayed launch can still expire without any confirmed consent outcome.
const PROMPT_LIFETIME: Duration = Duration::from_secs(55);

struct Window {
    desktop: DesktopPermit,
    events: mpsc::Sender<Observation>,
    connected: Cell<bool>,
    shortcut: Cell<bool>,
    prompted: Cell<Option<Instant>>,
    connected_text: Vec<u16>,
    message: Cell<HWND>,
    allow: Cell<HWND>,
    deny: Cell<HWND>,
    stop: Cell<HWND>,
}

pub(super) fn show(
    offer: Offer,
    desktop: DesktopPermit,
    events: mpsc::Sender<Observation>,
) -> Result<()> {
    desktop.check()?;
    let requested_by = offer.technician.replace('&', "&&");
    let capability = match offer.capability {
        Capability::ViewScreen => "view your screen",
        Capability::ControlInput => "view your screen and use your keyboard and mouse",
    };
    let connected_text = wide(&format!(
        "Technician: {requested_by}\r\n\r\nAccess is active. The technician can {capability}.\r\nChoose Stop to end access."
    ));
    let ask = offer.mode == ConsentMode::AskFirst;
    let message = if ask {
        wide(&format!(
            "Technician: {requested_by}\r\n\r\nIf you allow access, the technician can {capability}.\r\nAllow only if you expect this request."
        ))
    } else {
        connected_text.clone()
    };
    let state = Window {
        desktop,
        events,
        connected: Cell::new(false),
        shortcut: Cell::new(false),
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
            WINDOW_EX_STYLE,
            class.as_ptr(),
            title.as_ptr(),
            WINDOW_STYLE,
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
        // This window deliberately does not take focus from Windows sign-in.
        // Offer a keyboard Stop even if the sign-in UI owns keyboard focus.
        if offer.surface == flyw8t_protocol::desktop::PhysicalDesktop::SignIn
            && RegisterHotKey(
                window,
                STOP_HOTKEY,
                MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
                u32::from(VK_F11),
            ) != 0
        {
            state.shortcut.set(true);
            let title = wide("Flyw8t Remote Desktop   ·   Stop: Ctrl + Shift + F11");
            SetWindowTextW(window, title.as_ptr());
        }
        let font = GetStockObject(SYSTEM_FONT);
        let layout = notice_layout(window, font, &message, &state.connected_text, ask);
        let (notice_width, notice_height) = match layout {
            Ok(size) => size,
            Err(error) => {
                DestroyWindow(window);
                return Err(error);
            }
        };
        let label = wide("STATIC");
        state.message.set(CreateWindowExW(
            0,
            label.as_ptr(),
            message.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            PADDING,
            PADDING,
            notice_width,
            notice_height,
            window,
            null_mut(),
            instance,
            null(),
        ));
        let buttons_y = 2 * PADDING + notice_height;
        state.deny.set(button(
            window,
            instance,
            "Deny",
            DENY,
            (PADDING, buttons_y),
            ask,
        ));
        state.allow.set(button(
            window,
            instance,
            "Allow",
            ALLOW,
            (2 * PADDING + BUTTON_WIDTH, buttons_y),
            ask,
        ));
        state.stop.set(button(
            window,
            instance,
            "Stop",
            STOP,
            (PADDING, buttons_y),
            !ask,
        ));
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
        SendMessageW(state.message.get(), WM_SETFONT, font as WPARAM, 0);
        ShowWindow(window, if ask { SW_SHOW } else { SW_SHOWNOACTIVATE });
        let shown = if ask {
            if !notice_visible(window, &state)
                || IsWindowVisible(state.allow.get()) == 0
                || IsWindowVisible(state.deny.get()) == 0
                || UpdateWindow(state.message.get()) == 0
            {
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

fn monitor_work_area(window: HWND) -> Option<RECT> {
    let mut monitor_info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: the top-level window is live and monitor_info is writable.
    unsafe {
        let monitor = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
        (!monitor.is_null() && GetMonitorInfoW(monitor, &mut monitor_info) != 0)
            .then_some(monitor_info.rcWork)
    }
}

fn notice_visible(window: HWND, state: &Window) -> bool {
    let mut bounds = RECT::default();
    // SAFETY: the window and its child are owned by the current thread.
    unsafe {
        IsWindowVisible(state.message.get()) != 0
            && IsIconic(window) == 0
            && GetWindowRect(window, &mut bounds) != 0
            && monitor_work_area(window).is_some_and(|work| {
                bounds.left >= work.left
                    && bounds.top >= work.top
                    && bounds.right <= work.right
                    && bounds.bottom <= work.bottom
            })
    }
}

fn notice_height(window: HWND, font: HGDIOBJ, text: &[u16], width: i32) -> Option<i32> {
    let text_length = i32::try_from(text.len().checked_sub(1)?).ok()?;
    let mut bounds = RECT {
        right: width,
        ..Default::default()
    };
    // SAFETY: the stock font is borrowed, text_length excludes the terminator, and
    // the DC is released here.
    unsafe {
        let dc = GetDC(window);
        if dc.is_null() {
            return None;
        }
        let previous_font = SelectObject(dc, font);
        let height = (!previous_font.is_null()).then(|| {
            let height = DrawTextW(
                dc,
                text.as_ptr(),
                text_length,
                &mut bounds,
                DT_CALCRECT | DT_WORDBREAK | DT_EXPANDTABS,
            );
            SelectObject(dc, previous_font);
            height
        });
        ReleaseDC(window, dc);
        // DrawText widens the rectangle if a single word cannot wrap.
        height.filter(|&height| height > 0 && bounds.right <= width)
    }
}

fn notice_layout(
    window: HWND,
    font: HGDIOBJ,
    prompt: &[u16],
    connected: &[u16],
    prompt_for_approval: bool,
) -> Result<(i32, i32)> {
    let work = monitor_work_area(window)
        .ok_or_else(|| anyhow::anyhow!("could not locate the desktop consent monitor"))?;
    let mut frame = RECT::default();
    // SAFETY: frame is writable and uses the same styles as the top-level window.
    unsafe {
        ensure!(
            AdjustWindowRectEx(&mut frame, WINDOW_STYLE, 0, WINDOW_EX_STYLE) != 0,
            "could not measure the desktop consent window"
        );
    }
    let frame_width = frame.right - frame.left;
    let frame_height = frame.bottom - frame.top;
    let max_width = work.right - work.left - frame_width - 2 * PADDING;
    ensure!(
        !font.is_null() && max_width >= 2 * BUTTON_WIDTH + PADDING,
        "the desktop has too little space for the consent notice"
    );
    let (notice_width, notice_height) = [462.min(max_width), max_width]
        .into_iter()
        .find_map(|width| {
            let height = notice_height(window, font, prompt, width)?
                .max(notice_height(window, font, connected, width)?);
            let outer_height = frame_height + 3 * PADDING + height + BUTTON_HEIGHT;
            (outer_height <= work.bottom - work.top).then_some((width, height))
        })
        .ok_or_else(|| anyhow::anyhow!("the full desktop consent notice does not fit"))?;

    let width = frame_width + 2 * PADDING + notice_width;
    let height = frame_height + 3 * PADDING + notice_height + BUTTON_HEIGHT;
    // Keep an unattended notice away from Windows' centered sign-in controls.
    let (x, y) = if prompt_for_approval {
        (
            work.left + (work.right - work.left - width) / 2,
            work.top + (work.bottom - work.top - height) / 2,
        )
    } else {
        (work.right - width, work.top)
    };
    let mut client = RECT::default();
    // SAFETY: the top-level window is live and client is writable.
    unsafe {
        ensure!(
            SetWindowPos(
                window,
                null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            ) != 0
                && GetClientRect(window, &mut client) != 0
                && client.right >= notice_width + 2 * PADDING
                && client.bottom >= notice_height + 3 * PADDING + BUTTON_HEIGHT,
            "could not lay out the desktop consent notice"
        );
    }
    Ok((notice_width, notice_height))
}

unsafe fn button(
    window: HWND,
    instance: HINSTANCE,
    label: &str,
    id: usize,
    position: (i32, i32),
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
            position.0,
            position.1,
            BUTTON_WIDTH,
            BUTTON_HEIGHT,
            window,
            id as _,
            instance,
            null(),
        )
    }
}

unsafe fn show_stop(window: HWND, state: &Window) -> Result<()> {
    state.desktop.check()?;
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
            notice_visible(window, state)
                && IsWindowVisible(state.stop.get()) != 0
                && UpdateWindow(state.message.get()) != 0
                && UpdateWindow(state.stop.get()) != 0,
            "the desktop connect notice or Stop control is unavailable"
        );
    }
    state.prompted.set(None);
    state.connected.set(true);
    state.events.try_send(Observation::Ready)?;
    Ok(())
}

// DestroyWindow dispatches nested teardown messages synchronously. A latched
// transition must not turn those messages into a second destroy request.
fn transition_check(message: u32, wparam: WPARAM) -> bool {
    message == WM_WTSSESSION_CHANGE || (message == WM_TIMER && wparam == DESKTOP_CHECK)
}

#[test]
fn a_latched_transition_cannot_reenter_window_destruction() {
    assert!(transition_check(WM_WTSSESSION_CHANGE, 0));
    assert!(transition_check(WM_TIMER, DESKTOP_CHECK));
    for message in [
        WM_WINDOWPOSCHANGING,
        WM_SHOWWINDOW,
        WM_DESTROY,
        WM_NCDESTROY,
    ] {
        assert!(!transition_check(message, DESKTOP_CHECK));
    }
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
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *const Window;
        if message == WM_DESTROY {
            if let Some(state) = state.as_ref() {
                if state.shortcut.replace(false) {
                    UnregisterHotKey(window, STOP_HOTKEY);
                }
                state.desktop.stop();
            }
            KillTimer(window, DESKTOP_CHECK);
            WTSUnRegisterSessionNotification(window);
            PostQuitMessage(0);
            return 0;
        }
        if let Some(state) = state.as_ref() {
            if message == WM_WTSSESSION_CHANGE {
                state.desktop.mark_changed();
            }
            if message == WM_TIMER && wparam == DESKTOP_CHECK {
                let _ = state.desktop.check();
                if state.connected.get()
                    && (!notice_visible(window, state) || IsWindowVisible(state.stop.get()) == 0)
                {
                    DestroyWindow(window);
                    return 0;
                }
            }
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
                && (!notice_visible(window, state)
                    || IsWindowVisible(state.allow.get()) == 0
                    || IsWindowVisible(state.deny.get()) == 0)
            {
                DestroyWindow(window);
                return 0;
            }
            let close = if transition_check(message, wparam) && state.desktop.changed() {
                Some(Observation::DesktopChanged)
            } else if message == WM_TIMER
                && wparam == DESKTOP_CHECK
                && prompt.is_some_and(|shown| shown.elapsed() >= PROMPT_LIFETIME)
            {
                Some(Observation::TimedOut)
            } else if state.connected.get()
                && (message == WM_CLOSE
                    || (state.shortcut.get()
                        && message == WM_HOTKEY
                        && wparam == STOP_HOTKEY as usize)
                    || (command == STOP && lparam as HWND == state.stop.get()))
            {
                Some(Observation::Stopped)
            } else if command == DENY && prompt.is_some() && lparam as HWND == state.deny.get() {
                // Recheck the active input desktop at the click, including
                // a UAC switch between timer ticks.
                if state.desktop.check().is_ok() {
                    Some(Observation::Declined)
                } else {
                    Some(Observation::DesktopChanged)
                }
            } else {
                None
            };
            if let Some(reason) = close {
                if reason == Observation::Stopped {
                    state.desktop.stop_locally();
                }
                let _ = state.events.try_send(reason);
                DestroyWindow(window);
                return 0;
            }
            if command == ALLOW && prompt.is_some() && lparam as HWND == state.allow.get() {
                if show_stop(window, state).is_err() {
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
    active_desktop("Default") && require_unlocked_console(session).is_ok()
}

pub(crate) fn sign_in_desktop(session: u32) -> bool {
    use crate::terminal::windows_identity::signed_out_session;
    signed_out_session() == Some(session)
        && active_desktop("Winlogon")
        && signed_out_session() == Some(session)
}

fn active_desktop(expected: &str) -> bool {
    use windows_sys::Win32::System::{
        StationsAndDesktops::GetThreadDesktop, Threading::GetCurrentThreadId,
    };
    // SAFETY: both handles are borrowed from the calling thread.
    if !object_named(unsafe { GetThreadDesktop(GetCurrentThreadId()) }, expected) {
        return false;
    }
    // SAFETY: the process window station handle is borrowed.
    if !object_named(unsafe { GetProcessWindowStation() }, "WinSta0") {
        return false;
    }
    // SAFETY: request read-only access. Inaccessible or unexpected desktops fail closed.
    let input = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if input.is_null() {
        return false;
    }
    let matches = object_named(input, expected);
    // SAFETY: OpenInputDesktop transferred one desktop handle.
    unsafe { CloseDesktop(input) };
    matches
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

#[test]
fn notice_measurement_rejects_a_clipped_technician() {
    let text = wide(&format!(
        "Technician: {}\r\nAccess is active. The technician can view your screen.",
        "W".repeat(100)
    ));
    // SAFETY: the system stock font is borrowed and the screen DC is released by notice_height.
    let font = unsafe { GetStockObject(SYSTEM_FONT) };
    assert!(notice_height(null_mut(), font, &text, 462).is_none());
    assert!(notice_height(null_mut(), font, &text, 4096).is_some());
}
