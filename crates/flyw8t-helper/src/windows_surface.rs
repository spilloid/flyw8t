//! Observe the ordinary Windows window a participant explicitly approved.

use std::mem::{size_of, MaybeUninit};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{HANDLE, HWND, WAIT_TIMEOUT};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevation,
    TokenIntegrityLevel, TokenSessionId, TokenStatistics, TokenUIAccess, TOKEN_ELEVATION,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSIONSTATE_UNLOCK,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetProcessWindowStation, GetUserObjectInformationW, OpenInputDesktop,
    DESKTOP_READOBJECTS, UOI_NAME,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId, IsIconic,
    IsWindowVisible, GA_ROOT,
};

/// The native prompt identifies the selected window before using this context.
/// No process, window title, or desktop information is sent to the server.
pub(super) struct Surface {
    hwnd: usize,
    pid: u32,
    tid: u32,
    session: u32,
    process: OwnedHandle,
    title: String,
    executable: String,
}

impl Surface {
    pub(super) fn foreground() -> Option<Self> {
        let session = interactive_console()?;
        // SAFETY: these queries accept values, take no ownership, and expose
        // only the current nonsecure window and its owner.
        let hwnd = unsafe { GetForegroundWindow() };
        let (pid, tid) = window_owner(hwnd)?;
        if pid == unsafe { GetCurrentProcessId() } {
            return None;
        }
        let title = window_title(hwnd)?;
        // SAFETY: the PID is from the selected UI. Keep a limited handle so
        // an exited process cannot be mistaken for a recycled PID.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return None;
        }
        // SAFETY: OpenProcess returned a new owned process handle.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        let peer = process_logon(raw, session)?;
        // SAFETY: the own-process pseudo-handle remains valid for the call.
        let own = process_logon(unsafe { GetCurrentProcess() }, session)?;
        if peer != own {
            return None;
        }
        let executable = image_name(raw)?;
        if !ordinary_application(&executable) {
            return None;
        }

        let surface = Self {
            hwnd: hwnd as usize,
            pid,
            tid,
            session,
            process,
            title,
            executable,
        };
        surface.current().then_some(surface)
    }

    pub(super) fn label(&self) -> (&str, &str) {
        (&self.title, &self.executable)
    }

    #[cfg(any(
        feature = "native-window-media",
        all(test, feature = "native-capture-test")
    ))]
    pub(super) fn capture_handle(&self) -> Option<usize> {
        self.current().then_some(self.hwnd)
    }

    pub(super) fn wait_for_focus(&self) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1250);
        while !self.current() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        true
    }

    pub(super) fn current(&self) -> bool {
        if interactive_console() != Some(self.session) {
            return false;
        }
        // SAFETY: this is the retained process handle, opened with SYNCHRONIZE.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return false;
        }
        let hwnd = self.hwnd as HWND;
        // SAFETY: the window is compared to the current foreground window before
        // querying its attributes. A stale HWND or failed query is a refusal.
        if unsafe { GetForegroundWindow() } != hwnd {
            return false;
        }
        window_owner(hwnd) == Some((self.pid, self.tid))
            && window_title(hwnd).as_deref() == Some(self.title.as_str())
            && interactive_console() == Some(self.session)
    }
}

fn ordinary_application(executable: &str) -> bool {
    !matches!(
        executable.to_ascii_lowercase().as_str(),
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "openconsole.exe"
            | "windowsterminal.exe"
            | "explorer.exe"
            | "logonui.exe"
            | "consent.exe"
            | "credentialuibroker.exe"
            | "mstsc.exe"
            | "msrdc.exe"
            | "vmconnect.exe"
    )
}

fn window_owner(hwnd: HWND) -> Option<(u32, u32)> {
    // SAFETY: these APIs accept HWND values including windows that may have
    // disappeared. Failed queries are not positive evidence.
    if hwnd.is_null()
        || unsafe {
            GetAncestor(hwnd, GA_ROOT) != hwnd || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0
        }
    {
        return None;
    }
    let mut pid = 0;
    // SAFETY: the output slot is valid for this query.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    (pid != 0 && tid != 0).then_some((pid, tid))
}

fn window_title(hwnd: HWND) -> Option<String> {
    let mut title = [0u16; 257];
    // SAFETY: valid writable UTF-16 buffer. The owner is a different process;
    // GetWindowText reads its caption and does not send it a window message.
    let size = unsafe { GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32) };
    // Reject a truncated caption rather than showing an ambiguous selection.
    if !(1..256).contains(&size) {
        return None;
    }
    String::from_utf16(&title[..size as usize]).ok()
}

fn image_name(process: HANDLE) -> Option<String> {
    let mut path = [0u16; 1024];
    let mut size = path.len() as u32;
    // SAFETY: process is the retained limited handle and path has size elements.
    if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut size) } == 0 {
        return None;
    }
    let path = String::from_utf16(path.get(..size as usize)?).ok()?;
    let name = path.rsplit('\\').next()?;
    (!name.is_empty()).then(|| name.to_owned())
}

fn interactive_console() -> Option<u32> {
    let mut own = 0;
    // SAFETY: ProcessIdToSessionId writes one u32 to the supplied slot.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut own) } == 0
        || own == 0
        || own == u32::MAX
        || unsafe { WTSGetActiveConsoleSessionId() } != own
        || !console_unlocked(own)
    {
        return None;
    }
    // SAFETY: the process-owned window station handle is borrowed.
    let station = unsafe { GetProcessWindowStation() };
    if !object_named(station, "WinSta0") {
        return None;
    }
    // SAFETY: request only read-object access and always close an owned handle.
    // A locked, disconnected, or secure Windows desktop fails these checks.
    let input = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if input.is_null() {
        return None;
    }
    let ordinary = object_named(input, "Default");
    unsafe { CloseDesktop(input) };
    // SAFETY: this read takes no arguments and detects a concurrent switch.
    (ordinary && unsafe { WTSGetActiveConsoleSessionId() } == own).then_some(own)
}

fn object_named(handle: HANDLE, expected: &str) -> bool {
    let mut name = [0u16; 32];
    let mut written = 0;
    if handle.is_null() {
        return false;
    }
    // SAFETY: each caller passes a window station or desktop handle and the
    // non-null buffer is writable for exactly size_of_val(&name) bytes.
    if unsafe {
        GetUserObjectInformationW(
            handle,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            size_of_val(&name) as u32,
            &mut written,
        )
    } == 0
    {
        return false;
    }
    name.split(|&c| c == 0)
        .next()
        .is_some_and(|actual| actual.iter().copied().eq(expected.encode_utf16()))
}

fn console_unlocked(session: u32) -> bool {
    let mut buffer = null_mut();
    let mut written = 0;
    // SAFETY: the query writes to initialized output slots and allocates any
    // returned session information. No logged-in user's token is requested.
    if unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            WTSSessionInfoEx,
            &mut buffer,
            &mut written,
        )
    } == 0
        || buffer.is_null()
    {
        return false;
    }
    let info = ((written as usize) >= size_of::<WTSINFOEXW>())
        // SAFETY: Windows filled the expected POD structure and size.
        .then(|| unsafe { buffer.cast::<WTSINFOEXW>().read_unaligned() });
    // SAFETY: this allocation came from the successful WTS query.
    unsafe { WTSFreeMemory(buffer.cast()) };
    info.is_some_and(|info| {
        if info.Level != 1 {
            return false;
        }
        // SAFETY: level one is the member Windows reported above.
        let console = unsafe { info.Data.WTSInfoExLevel1 };
        console.SessionId == session
            && console.SessionState == WTSActive
            && console.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
    })
}

fn process_logon(process: HANDLE, session: u32) -> Option<(i32, u32)> {
    let mut raw = null_mut();
    // SAFETY: process is the retained or current pseudo-handle and the
    // token output slot is writable.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return None;
    }
    // SAFETY: OpenProcessToken transferred a new handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    if token_value::<u32>(&token, TokenSessionId)? != session
        || token_value::<TOKEN_ELEVATION>(&token, TokenElevation)?.TokenIsElevated != 0
        || token_value::<u32>(&token, TokenUIAccess)? != 0
        || integrity_level(&token)? > 0x2000
    {
        return None;
    }
    let id = token_value::<TOKEN_STATISTICS>(&token, TokenStatistics)?.AuthenticationId;
    Some((id.HighPart, id.LowPart))
}

fn integrity_level(token: &OwnedHandle) -> Option<u32> {
    let mut bytes = [0usize; 64];
    let mut written = 0;
    // SAFETY: the pointer-aligned output can hold a mandatory label and SID.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            bytes.as_mut_ptr().cast(),
            size_of_val(&bytes) as u32,
            &mut written,
        )
    } == 0
        || (written as usize) < size_of::<TOKEN_MANDATORY_LABEL>()
    {
        return None;
    }
    // SAFETY: a successful TokenIntegrityLevel query wrote this label and its
    // valid SID into the live buffer.
    let label = unsafe { &*bytes.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    if sid.is_null() {
        return None;
    }
    // SAFETY: the validated label's SID is alive through the end of the query.
    let len = unsafe { *GetSidSubAuthorityCount(sid) };
    (len > 0).then(|| unsafe { *GetSidSubAuthority(sid, u32::from(len) - 1) })
}

fn token_value<T>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Option<T> {
    let mut data = MaybeUninit::<T>::uninit();
    let mut written = 0;
    // SAFETY: the listed callers supply the corresponding fixed-size Windows
    // POD type for each token class. We check the output size before reading.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            data.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            &mut written,
        )
    } == 0
        || written as usize != size_of::<T>()
    {
        return None;
    }
    // SAFETY: Windows filled the exact-size requested value.
    Some(unsafe { data.assume_init() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_shells_and_credential_hosts_are_ineligible() {
        for name in [
            "CMD.exe",
            "OpenConsole.exe",
            "WindowsTerminal.exe",
            "consent.exe",
            "LogonUI.exe",
            "CredentialUIBroker.exe",
            "mstsc.exe",
        ] {
            assert!(!ordinary_application(name), "{name}");
        }
        assert!(ordinary_application("Notepad.exe"));
    }
}
