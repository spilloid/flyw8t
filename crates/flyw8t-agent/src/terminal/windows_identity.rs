//! Local identity proofs for the attended Windows terminal. These values stay on the device.

use anyhow::{ensure, Context, Result};
use std::mem::{size_of, MaybeUninit};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null_mut, read_unaligned};
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsWellKnownSid,
    TokenElevation, TokenIntegrityLevel, TokenLogonSid, TokenSessionId, TokenStatistics,
    TokenUIAccess, TokenUser, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid, PSID,
    TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TOKEN_STATISTICS, TOKEN_USER,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive as WTS_ACTIVE, WTSClientProtocolType, WTSFreeMemory,
    WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfoEx,
    WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSIONSTATE_LOCK,
    WTS_SESSIONSTATE_UNLOCK,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    sid: String,
    logon: (i32, u32),
    pub logon_sid: String,
    pub session: u32,
}

pub(super) struct LocalAllocation(pub *mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the caller transferred a LocalAlloc-compatible allocation.
        unsafe { LocalFree(self.0) };
    }
}

pub(crate) fn active_console() -> Result<(OwnedHandle, Identity)> {
    // SAFETY: WTSGetActiveConsoleSessionId takes no arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    require_unlocked_console(session)?;
    let mut token = null_mut();
    // SAFETY: token points to writable storage. On success Windows transfers the new handle.
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("getting the console user's token");
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let identity = describe_token(token.as_raw_handle())?;
    ensure!(identity.session == session, "the console user has changed");
    require_unlocked_console(session)?;
    Ok((token, identity))
}

/// Positive evidence that the original physical-console logon is no longer eligible.
/// A failed query or an in-progress console transition is not enough to attribute an exit.
pub(super) fn console_logon_lost(expected: &Identity) -> bool {
    // SAFETY: this query requires no arguments.
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session != 0 && session != u32::MAX && session != expected.session {
        // SAFETY: check that the new physical console is stable across both observations.
        return unsafe { WTSGetActiveConsoleSessionId() } == session;
    }
    // A matching current token wins over an unavailable or incomplete WTS display snapshot.
    if let Ok((_, active)) = active_console() {
        return active != *expected;
    }
    if let Ok(info) = wts_value::<WTSINFOEXW>(expected.session, WTSSessionInfoEx) {
        if info.Level == 1 {
            // SAFETY: the query reported level one.
            let level = unsafe { info.Data.WTSInfoExLevel1 };
            if level.SessionId == expected.session {
                // A successful query can confirm the old logon has gone even while
                // Windows has no registered physical-console ID during logoff.
                if level.UserName[0] == 0 {
                    return true;
                }
                if session == expected.session && level.SessionFlags == WTS_SESSIONSTATE_LOCK as i32
                {
                    // SAFETY: the locked session must still be the current physical console.
                    return unsafe { WTSGetActiveConsoleSessionId() } == session;
                }
            }
        }
    }
    false
}

/// Bind positive evidence of a signed-out workstation to one stable console.
#[cfg(target_arch = "x86_64")]
pub(crate) fn signed_out_session() -> Option<u32> {
    // SAFETY: the console ID query takes no arguments.
    let attached = || unsafe { WTSGetActiveConsoleSessionId() };
    let id = attached();
    (id != 0
        && id != u32::MAX
        && console_state() == flyw8t_protocol::desktop::ConsoleState::SignedOut
        && attached() == id)
        .then_some(id)
}

/// Read-only service observation when there is no eligible desktop participant.
/// A failed token lookup alone is never proof that Windows is signed out.
#[cfg(target_arch = "x86_64")]
pub(crate) fn console_state() -> flyw8t_protocol::desktop::ConsoleState {
    use flyw8t_protocol::desktop::ConsoleState::*;
    use windows_sys::Win32::System::RemoteDesktop::WTSConnected as WTS_CONNECTED;
    // SAFETY: the console ID query has no arguments.
    let attached = || unsafe { WTSGetActiveConsoleSessionId() };
    let session = attached();
    if session == 0 || session == u32::MAX {
        return Unavailable;
    }
    let read = || {
        if wts_value::<u16>(session, WTSClientProtocolType).ok()? != 0 {
            return None;
        }
        let info = wts_value::<WTSINFOEXW>(session, WTSSessionInfoEx).ok()?;
        if info.Level != 1 {
            return None;
        }
        // SAFETY: WTS reported level one. Only the presence bit leaves this query.
        let level = unsafe { info.Data.WTSInfoExLevel1 };
        if level.SessionId != session {
            return None;
        }
        match (level.SessionState, level.UserName[0], level.SessionFlags) {
            (WTS_ACTIVE | WTS_CONNECTED, 0, _) => Some(SignedOut),
            (WTS_ACTIVE, _, flag) if flag == WTS_SESSIONSTATE_LOCK as i32 => Some(Locked),
            (WTS_ACTIVE, _, flag) if flag == WTS_SESSIONSTATE_UNLOCK as i32 => Some(Unlocked),
            _ => None,
        }
    };
    let Some(first) = read() else {
        return Unavailable;
    };
    if attached() == session && read() == Some(first) && attached() == session {
        first
    } else {
        Unavailable
    }
}

pub(crate) fn require_unlocked_console(session: u32) -> Result<()> {
    ensure!(
        session != 0
            && session != u32::MAX
            // SAFETY: querying the console ID requires no arguments.
            && unsafe { WTSGetActiveConsoleSessionId() } == session,
        "no matching physical console session"
    );
    let protocol: u16 = wts_value(session, WTSClientProtocolType)?;
    ensure!(protocol == 0, "the physical console is unavailable");
    let info: WTSINFOEXW = wts_value(session, WTSSessionInfoEx)?;
    ensure!(info.Level == 1, "unknown Windows session details format");
    // SAFETY: WTS reports information level one above.
    let level = unsafe { info.Data.WTSInfoExLevel1 };
    ensure!(
        level.SessionId == session
            && level.SessionState == WTS_ACTIVE
            && level.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
            // SAFETY: querying the console ID requires no arguments.
            && unsafe { WTSGetActiveConsoleSessionId() } == session,
        "the physical console is locked or has changed"
    );
    Ok(())
}

fn wts_value<T: Copy>(session: u32, class: WTS_INFO_CLASS) -> Result<T> {
    let mut buffer = null_mut();
    let mut size = 0;
    // SAFETY: the output slots are writable. Windows allocates the returned buffer.
    if unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            class,
            &mut buffer,
            &mut size,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("reading the physical console state");
    }
    struct WtsBuffer(*mut u16);
    impl Drop for WtsBuffer {
        fn drop(&mut self) {
            // SAFETY: the successful WTS query supplied this allocation.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
    let buffer = WtsBuffer(buffer);
    ensure!(
        !buffer.0.is_null() && size as usize >= size_of::<T>(),
        "incomplete physical console information"
    );
    // SAFETY: callers request the Windows POD type for the query. Size was checked.
    Ok(unsafe { read_unaligned(buffer.0.cast::<T>()) })
}

pub(crate) fn current_identity() -> Result<Identity> {
    // SAFETY: the current-process pseudo-handle remains valid for the call.
    process_identity(unsafe { GetCurrentProcess() })
}

pub(super) fn process_identity(process: HANDLE) -> Result<Identity> {
    let mut token = null_mut();
    // SAFETY: process is a live handle or the current-process pseudo-handle.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error()).context("reading the process token");
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    describe_token(token.as_raw_handle())
}

pub(crate) fn process_session(pid: u32) -> Result<u32> {
    let mut session = 0;
    // SAFETY: Windows writes to session and takes no ownership.
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 {
        return Err(std::io::Error::last_os_error()).context("reading the process session");
    }
    Ok(session)
}

fn describe_token(token: HANDLE) -> Result<Identity> {
    let session = token_value::<u32>(token, TokenSessionId)?;
    ensure!(session != 0 && session != u32::MAX, "not a desktop token");
    let elevation = token_value::<TOKEN_ELEVATION>(token, TokenElevation)?;
    let ui_access = token_value::<u32>(token, TokenUIAccess)?;
    let integrity = token_data(token, TokenIntegrityLevel)?;
    // SAFETY: the matching token query fills a TOKEN_MANDATORY_LABEL and keeps its SID alive.
    let integrity = unsafe { &*integrity.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = integrity.Label.Sid;
    // SAFETY: Windows provides a valid SID in the token label.
    let rid = unsafe {
        let count = *GetSidSubAuthorityCount(sid);
        ensure!(count != 0, "the Windows token has no integrity level");
        *GetSidSubAuthority(sid, u32::from(count) - 1)
    };
    ensure!(
        elevation.TokenIsElevated == 0 && ui_access == 0 && rid <= 0x2000,
        "the Windows desktop token is elevated"
    );
    let user = token_data(token, TokenUser)?;
    // SAFETY: the matching token query fills a TOKEN_USER and keeps its SID alive.
    let user_token = unsafe { &*user.as_ptr().cast::<TOKEN_USER>() };
    for service in [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid] {
        // SAFETY: user_token points into the live TokenUser output allocation.
        ensure!(
            unsafe { IsWellKnownSid(user_token.User.Sid, service) } == 0,
            "not a desktop user token"
        );
    }
    let sid = sid_string(user_token.User.Sid)?;
    let logon = token_value::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    let groups = token_data(token, TokenLogonSid)?;
    // SAFETY: the matching query gives the logon TOKEN_GROUPS single-entry structure.
    let groups = unsafe { &*groups.as_ptr().cast::<TOKEN_GROUPS>() };
    ensure!(groups.GroupCount == 1, "ambiguous Windows logon SID");
    let logon_sid = sid_string(groups.Groups[0].Sid)?;
    Ok(Identity {
        sid,
        logon: (logon.HighPart, logon.LowPart),
        logon_sid,
        session,
    })
}

fn token_data(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>> {
    let mut size = 0;
    // SAFETY: passing an empty buffer asks Windows for the required output size.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut size) };
    ensure!(
        (size_of::<usize>() as u32..=65_536).contains(&size),
        "invalid token result size"
    );
    let mut output = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the output buffer is pointer-aligned and at least size bytes long.
    if unsafe { GetTokenInformation(token, class, output.as_mut_ptr().cast(), size, &mut size) }
        == 0
    {
        return Err(std::io::Error::last_os_error()).context("describing a Windows token");
    }
    Ok(output)
}

fn token_value<T>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<T> {
    let mut result = MaybeUninit::<T>::uninit();
    let mut size = 0;
    // SAFETY: callers select the fixed-size Windows POD type for the information class.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            result.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            &mut size,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("describing a Windows token");
    }
    ensure!(
        size as usize == size_of::<T>(),
        "incomplete Windows token information"
    );
    Ok(unsafe { result.assume_init() })
}

fn sid_string(sid: PSID) -> Result<String> {
    let mut raw = null_mut();
    // SAFETY: all callers pass the SID supplied inside a live Windows token information result.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        return Err(std::io::Error::last_os_error()).context("converting a Windows SID");
    }
    let allocation = LocalAllocation(raw.cast());
    // SAFETY: the Win32 call returned a NUL-terminated string. Walk within that allocation
    // until the terminator or a length beyond any legal SID.
    let value = (0..192)
        .find(|&index| unsafe { *raw.add(index) } == 0)
        .context("the Windows SID text is too long")?;
    // SAFETY: the string remains valid until allocation is dropped.
    let sid =
        String::from_utf16(unsafe { std::slice::from_raw_parts(allocation.0.cast(), value) })?;
    ensure!(sid.starts_with("S-") && sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    Ok(sid)
}
