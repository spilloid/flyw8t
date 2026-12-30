//! Supervise one fixed Windows console participant. The private launcher and
//! job handle stay here. Only the test build accepts a pinned probe path.
use anyhow::{bail, ensure, Context, Result};
use std::ffi::{c_void, OsStr};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_NO_TOKEN, ERROR_SUCCESS, HANDLE, LUID},
    Security::{
        AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW,
        SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, TokenType,
        LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        LibraryLoader::{GetModuleHandleW, GetProcAddress},
        Threading::{
            CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess,
            GetCurrentThread, InitializeProcThreadAttributeList, OpenProcessToken, OpenThreadToken,
            UpdateProcThreadAttribute, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
            EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTUPINFOEXW, STARTUPINFOW,
        },
    },
};

pub(crate) fn winerror(label: &'static str) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::last_os_error()).context(label)
}

fn require_process_token_is_effective() -> Result<()> {
    let mut thread = null_mut();
    // SAFETY: the pseudo-handle and the output slot belong to the current thread.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut thread) } != 0 {
        // SAFETY: the successful query transferred ownership.
        drop(unsafe { OwnedHandle::from_raw_handle(thread) });
        bail!("the supervisor thread is impersonating another token");
    }
    // SAFETY: check the Win32 error before making any other Windows calls.
    let status = unsafe { GetLastError() };
    if status != ERROR_NO_TOKEN {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("checking the supervisor's effective token");
    }
    Ok(())
}

fn adjust_tcb(
    token: &OwnedHandle,
    desired: &TOKEN_PRIVILEGES,
    previous: Option<&mut TOKEN_PRIVILEGES>,
) -> std::io::Result<()> {
    let mut bytes = 0u32;
    let (length, state, returned) = match previous {
        Some(state) => (
            size_of::<TOKEN_PRIVILEGES>() as u32,
            state as *mut _,
            &mut bytes as *mut _,
        ),
        None => (0, null_mut(), null_mut()),
    };
    // SAFETY: buffers match the declared size and all pointers stay live for the call.
    let adjusted = unsafe {
        AdjustTokenPrivileges(token.as_raw_handle(), 0, desired, length, state, returned)
    };
    // A successful Boolean can still mean Windows refuses an absent privilege.
    let status = unsafe { GetLastError() };
    if adjusted == 0 || status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

fn with_console_tcb<T>(current: &OwnedHandle, action: impl FnOnce() -> Result<T>) -> Result<T> {
    let mut luid = LUID::default();
    let name = wide(OsStr::new("SeTcbPrivilege"));
    // SAFETY: the name is a live NUL-terminated string and Windows writes one LUID.
    if unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) } == 0 {
        return Err(winerror("looking up SeTcbPrivilege"));
    }
    let enabled = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let mut previous = TOKEN_PRIVILEGES::default();
    adjust_tcb(current, &enabled, Some(&mut previous))
        .context("enabling the supervisor's already-held SeTcbPrivilege")?;

    let result = action();
    if previous.PrivilegeCount != 0 {
        adjust_tcb(current, &previous, None)
            .context("restoring the supervisor's SeTcbPrivilege")?;
    }
    result
}

fn token_value(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<u32> {
    let mut value = 0u32;
    let mut bytes = 0;
    // SAFETY: the callers query either a token type or a session ID. Both are one DWORD.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            (&mut value as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut bytes,
        )
    } == 0
    {
        return Err(winerror("querying the private console token"));
    }
    ensure!(
        bytes as usize == size_of::<u32>(),
        "unexpected token value size"
    );
    Ok(value)
}

fn granted_access(token: &OwnedHandle) -> Result<u32> {
    #[repr(C)]
    #[derive(Default)]
    struct ObjectBasicInformation {
        attributes: u32,
        granted_access: u32,
        handle_count: u32,
        pointer_count: u32,
        reserved: [u32; 10],
    }
    type NtQueryObject = unsafe extern "system" fn(HANDLE, i32, *mut c_void, u32, *mut u32) -> i32;
    let ntdll = wide(OsStr::new("ntdll.dll"));
    // SAFETY: look up a system module already mapped into the supervisor process.
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    ensure!(
        !module.is_null(),
        "Windows object diagnostics are unavailable"
    );
    // SAFETY: the symbol name is NUL-terminated. The cast uses the documented NtQueryObject ABI.
    let symbol = unsafe { GetProcAddress(module, c"NtQueryObject".as_ptr().cast()) }
        .context("Windows object diagnostics are unavailable")?;
    let query: NtQueryObject = unsafe { std::mem::transmute(symbol) };
    let mut info = ObjectBasicInformation::default();
    let mut bytes = 0;
    // SAFETY: class zero requests the documented ObjectBasicInformation layout above.
    let status = unsafe {
        query(
            token.as_raw_handle(),
            0,
            (&mut info as *mut ObjectBasicInformation).cast(),
            size_of::<ObjectBasicInformation>() as u32,
            &mut bytes,
        )
    };
    ensure!(
        status == 0 && bytes as usize == size_of::<ObjectBasicInformation>(),
        "querying granted access on the console token returned NTSTATUS {status:#010x} and {bytes} bytes"
    );
    Ok(info.granted_access)
}

fn console_token(session: u32) -> Result<OwnedHandle> {
    // Changes to the service token must never overlap on competing attempts.
    static BINDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = BINDING
        .lock()
        .map_err(|_| anyhow::anyhow!("console supervisor unavailable"))?;
    require_process_token_is_effective()?;
    let mut current = null_mut();
    // SAFETY: the pseudo-handle is valid and Windows initializes only our handle slot.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut current,
        )
    } == 0
    {
        return Err(winerror("opening the supervisor's LocalSystem token"));
    }
    // SAFETY: the successful call transferred ownership.
    let current = unsafe { OwnedHandle::from_raw_handle(current) };
    // Windows checks the supervisor's enabled SeTcbPrivilege when granting the session-adjust right.
    with_console_tcb(&current, || {
        // Setting TokenSessionId checks both the default write access and
        // the session-specific right on this private duplicate. No token
        // owner, group, default ACL or machine policy changes here.
        const REQUIRED: u32 = TOKEN_ASSIGN_PRIMARY
            | TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID;
        let mut child = null_mut();
        // SAFETY: duplicate only our own token using the access required by the supervisor.
        if unsafe {
            DuplicateTokenEx(
                current.as_raw_handle(),
                REQUIRED,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut child,
            )
        } == 0
        {
            return Err(winerror("duplicating the supervisor's LocalSystem token"));
        }
        // SAFETY: the successful call transferred ownership.
        let child = unsafe { OwnedHandle::from_raw_handle(child) };
        let granted = granted_access(&child)?;
        ensure!(
            granted & REQUIRED == REQUIRED,
            "private console token granted {granted:#06x}, needs {REQUIRED:#06x}"
        );
        ensure!(
            token_value(&child, TokenType)? == TokenPrimary as u32,
            "console token is not primary"
        );
        ensure!(
            token_value(&child, TokenSessionId)? == 0,
            "private console token did not start in Session 0"
        );
        // SAFETY: only the private duplicate is changed. The session ID is a live DWORD.
        if unsafe {
            SetTokenInformation(
                child.as_raw_handle(),
                TokenSessionId,
                (&session as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(winerror(
                "binding the private token to the physical console",
            ));
        }
        ensure!(
            token_value(&child, TokenSessionId)? == session,
            "console token did not bind to the selected console"
        );
        Ok(child)
    })
}

fn one_worker_job() -> Result<OwnedHandle> {
    // SAFETY: null arguments create an unnamed, non-inheritable job.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(winerror("creating the Winlogon lab job"));
    }
    // SAFETY: the successful call transferred ownership.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: both the job handle and the information structure are valid for the call.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(winerror("limiting the Winlogon lab job"));
    }
    Ok(job)
}

struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the attribute list is initialized and its backing buffer still lives.
        unsafe { DeleteProcThreadAttributeList(self.0) };
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn spawn_worker(
    image: &Path,
    job: HANDLE,
    token: &OwnedHandle,
    args: &str,
) -> Result<(OwnedHandle, u32)> {
    let mut size = 0;
    // SAFETY: null asks Windows to report the required size.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    ensure!(size != 0, "Windows did not size the job attribute");
    let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
    let list = storage.as_mut_ptr().cast();
    // SAFETY: storage is aligned and covers the reported size.
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        return Err(winerror("initializing the Winlogon worker attributes"));
    }
    let jobs = [job];
    let attrs = Attributes(list);
    // SAFETY: the job list and handle outlive the process creation call.
    if unsafe {
        UpdateProcThreadAttribute(
            attrs.0,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            jobs.as_ptr().cast(),
            size_of_val(&jobs),
            null_mut(),
            null(),
        )
    } == 0
    {
        return Err(winerror(
            "binding the worker to its job at process creation",
        ));
    }

    let mut desktop = wide(OsStr::new(r"WinSta0\Winlogon"));
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            lpDesktop: desktop.as_mut_ptr(),
            ..Default::default()
        },
        lpAttributeList: attrs.0,
    };
    let mut info = PROCESS_INFORMATION::default();
    let app = wide(image.as_os_str());
    let mut command = wide(OsStr::new(&format!("\"{}\" {args}", image.display())));
    let cwd = wide(
        image
            .parent()
            .context("missing participant program folder")?
            .as_os_str(),
    );
    // Media Foundation resolves system components from the Windows
    // environment. No service secrets or user profile are inherited.
    let environment = crate::terminal::attended::ParticipantEnvironment::new(None)?;
    // SAFETY: every pointer stays live through the call; no handles are inherited across sessions.
    if unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            app.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        return Err(winerror("starting the participant on physical Winlogon"));
    }
    // SAFETY: Windows transferred both new handles. The primary thread handle is not needed.
    drop(unsafe { OwnedHandle::from_raw_handle(info.hThread) });
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    Ok((process, info.dwProcessId))
}

#[cfg(all(test, feature = "desktop-pilot"))]
pub(crate) fn probe(
    image: &Path,
    session: u32,
    recipient: Option<(Uuid, &str, u8, bool)>,
) -> Result<(OwnedHandle, OwnedHandle, u32)> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let args = match recipient {
        Some((id, peer, sequence, escape)) => {
            ensure!(
                STANDARD.encode(STANDARD.decode(peer)?) == peer,
                "noncanonical viewer key"
            );
            let flag = if escape { " --escape-once" } else { "" };
            format!("--lab-frame {} {} {sequence}{flag}", id.simple(), peer)
        }
        None => "--report-dimensions".to_owned(),
    };

    let job = one_worker_job()?;
    let token = console_token(session)?;
    let (worker, pid) = spawn_worker(image, job.as_raw_handle(), &token, &args)?;
    Ok((job, worker, pid))
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn start(session: u32, channel: Uuid) -> Result<(OwnedHandle, OwnedHandle, u32)> {
    use crate::terminal::{attended, windows_identity};
    ensure!(
        crate::service::in_dispatcher() && attended::installed_participant_available(),
        "installed service required"
    );
    let image =
        attended::installed_image().inspect_err(|_| tracing::warn!("desktop image unavailable"))?;
    crate::winsec::check_tree(image.parent().context("missing agent directory")?, true)
        .inspect_err(|_| tracing::warn!("desktop image trust check failed"))?;
    let job = one_worker_job()?;
    ensure!(
        windows_identity::signed_out_session() == Some(session),
        "sign-in console changed"
    );
    let token = console_token(session)
        .inspect_err(|_| tracing::warn!("desktop session identity unavailable"))?;
    let args = format!("--desktop-participant {channel} {}", std::process::id());
    ensure!(
        windows_identity::signed_out_session() == Some(session),
        "sign-in console changed"
    );
    let (worker, pid) = spawn_worker(&image, job.as_raw_handle(), &token, &args)?;
    Ok((job, worker, pid))
}
