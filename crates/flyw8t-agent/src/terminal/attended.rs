//! A private, same-image participant for an explicitly approved Windows desktop terminal.

use super::participant_window::ParticipantWindow;
use super::windows_console::{Input, InteractiveConsole, ReplayBuffer};
use super::windows_identity::{
    self, active_console, console_logon_lost, current_identity, process_identity,
    require_unlocked_console, Identity, LocalAllocation,
};
use anyhow::{ensure, Context, Result};
use flyw8t_protocol::terminal::{
    TerminalEndReason as End, TERMINAL_CONSENT_TIMEOUT, TERMINAL_FRAME_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{self, MissedTickBehavior};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
    OPEN_EXISTING, READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};

const FRAME_LIMIT: usize = 32 * 1024;
const QUEUE: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const CONSOLE_CHECK: Duration = Duration::from_millis(250);
// The participant pipe can close several seconds before Windows logs off the
// desktop. Keep the pipe closed while waiting briefly for independent evidence.
const LOGOFF_RECHECK: Duration = Duration::from_secs(10);
const LOGOFF_POLL: Duration = Duration::from_millis(100);

fn windows_logoffs() -> &'static broadcast::Sender<u32> {
    static LOGOFFS: OnceLock<broadcast::Sender<u32>> = OnceLock::new();
    LOGOFFS.get_or_init(|| broadcast::channel(16).0)
}

/// The SCM callback runs outside the agent runtime. Publish without waiting on
/// the terminal; only a current attended subscriber can observe the event.
pub(crate) fn note_windows_logoff(session: u32) {
    if session != 0 && session != u32::MAX {
        let _ = windows_logoffs().send(session);
    }
}

async fn matching_logoff(logoffs: &mut broadcast::Receiver<u32>, session: u32) {
    loop {
        match logoffs.recv().await {
            Ok(ended) if ended == session => {
                tracing::debug!(
                    windows_session = session,
                    "Windows reported the attended terminal logoff"
                );
                return;
            }
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => return std::future::pending().await,
        }
    }
}

#[tokio::test]
async fn logoff_evidence_is_fresh_and_matches_the_attended_session() {
    let (events, _earlier) = broadcast::channel(4);
    assert!(events.send(1).is_ok());
    let mut current = events.subscribe();
    assert!(events.send(2).is_ok());
    assert!(
        time::timeout(Duration::ZERO, matching_logoff(&mut current, 1))
            .await
            .is_err()
    );
    assert!(events.send(1).is_ok());
    matching_logoff(&mut current, 1).await;
}

const PARTICIPANT_FAILURE: u32 = 0x3d00_0000;

#[repr(u8)]
pub(crate) enum ParticipantStage {
    Runtime = 1,
    Desktop,
    OpenPipe,
    ServerPid,
    ServerSession,
    PipeOwner,
    ReceiveOffer,
    LocalWindow,
    WaitForDecision,
    SendDecision,
    WaitForStart,
    LaunchShell,
    SendReady,
    Live,
}

pub(crate) fn participant_stage(exit: u32) -> Option<&'static str> {
    if exit & 0xff00_0000 != PARTICIPANT_FAILURE {
        return None;
    }
    [
        "runtime",
        "desktop_identity",
        "open_pipe",
        "pipe_server_pid",
        "pipe_server_session",
        "pipe_owner",
        "receive_offer",
        "local_window",
        "wait_for_decision",
        "send_decision",
        "wait_for_start",
        "launch_shell",
        "send_ready",
        "live",
    ]
    .get(((exit >> 16) & 0xff).checked_sub(1)? as usize)
    .copied()
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Instruction {
    Offer { requested_by: String },
    Start,
    Writer { attachment: Option<Uuid> },
    Input(Input),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Observation {
    Decision { allowed: bool },
    Started { pid: u32 },
    Output { offset: u64, data: Vec<u8> },
    Written { attachment: Uuid, sequence: u64 },
    Ended { reason: End },
}

enum Notice {
    Approved,
    Ready,
    Written { attachment: Uuid, sequence: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Asking,
    Approved,
    Starting,
    Ready,
}

#[derive(Default)]
struct Writer {
    attachment: Option<Uuid>,
    closing: bool,
}

#[derive(Default)]
struct LocalStream {
    writer: Mutex<Writer>,
    output: Mutex<ReplayBuffer>,
}

impl LocalStream {
    fn fence_closed_link(&self) {
        *self.writer.lock().unwrap() = Writer {
            attachment: None,
            closing: true,
        };
    }
}

pub(super) struct AttendedConsole {
    commands: mpsc::Sender<Instruction>,
    stream: Arc<LocalStream>,
    notices: mpsc::Receiver<Notice>,
    cancel: CancellationToken,
    done: std_mpsc::Receiver<(End, bool)>,
    outcome: Option<(End, bool)>,
    pub phase: Phase,
    written: std::collections::VecDeque<(Uuid, u64)>,
}

impl AttendedConsole {
    pub fn launch(requested_by: String) -> Result<Self> {
        let (commands, receive) = mpsc::channel(QUEUE);
        let (notify, notices) = mpsc::channel(QUEUE);
        let (send_exit, done) = std_mpsc::sync_channel(1);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let stream = Arc::new(LocalStream::default());
        let recipient = stream.clone();
        std::thread::Builder::new()
            .name("flyw8t-terminal-participant-link".into())
            .spawn(move || {
                let mut processes = Processes::default();
                let reason = runtime()
                    .and_then(|runtime| {
                        runtime.block_on(serve_participant(
                            requested_by,
                            receive,
                            &notify,
                            &stop,
                            &recipient,
                            &mut processes,
                        ))
                    })
                    .unwrap_or_else(|error| {
                        let exit = if processes.shell.is_none() {
                            processes.participant.as_ref().and_then(Child::startup_exit)
                        } else {
                            None
                        };
                        tracing::warn!(
                            error = %format_args!("{error:#}"),
                            participant_exit = ?exit,
                            stage = ?exit.and_then(participant_stage),
                            windows_error = ?exit.filter(|exit| participant_stage(*exit).is_some()).map(|exit| exit & 0xffff),
                            "the attended PowerShell participant stopped"
                        );
                        End::Unavailable
                    });
                let _ = send_exit.send((reason, processes.stop()));
            })?;
        Ok(Self {
            commands,
            stream,
            notices,
            cancel,
            done,
            outcome: None,
            phase: Phase::Asking,
            written: Default::default(),
        })
    }

    pub fn poll(&mut self) -> Option<(End, bool)> {
        while let Ok(notice) = self.notices.try_recv() {
            match notice {
                Notice::Approved => self.phase = Phase::Approved,
                Notice::Ready => self.phase = Phase::Ready,
                Notice::Written {
                    attachment,
                    sequence,
                } => {
                    if self.written.len() < QUEUE {
                        self.written.push_back((attachment, sequence));
                    } else {
                        self.cancel();
                    }
                }
            }
        }
        if self.outcome.is_none() {
            self.outcome = match self.done.try_recv() {
                Ok(result) => Some(result),
                Err(std_mpsc::TryRecvError::Disconnected) => Some((End::Unavailable, false)),
                Err(std_mpsc::TryRecvError::Empty) => None,
            };
        }
        self.outcome
    }

    pub fn start(&mut self) -> bool {
        if self.phase != Phase::Approved || self.commands.try_send(Instruction::Start).is_err() {
            return false;
        }
        self.phase = Phase::Starting;
        true
    }

    pub fn set_writer(&self, attachment: Option<Uuid>) -> bool {
        let mut writer = self.stream.writer.lock().unwrap();
        if writer.closing {
            return attachment.is_none();
        }
        writer.attachment = attachment;
        self.commands
            .try_send(Instruction::Writer { attachment })
            .is_ok()
    }

    pub fn is_closing(&self) -> bool {
        self.stream.writer.lock().unwrap().closing
    }

    pub fn with_open_link<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        let writer = self.stream.writer.lock().unwrap();
        (!writer.closing).then(action)
    }

    pub fn write(&self, input: Input) -> bool {
        let writer = self.stream.writer.lock().unwrap();
        !writer.closing && self.commands.try_send(Instruction::Input(input)).is_ok()
    }

    pub fn take_written(&mut self) -> Option<(Uuid, u64)> {
        self.written.pop_front()
    }

    pub fn replay_start(&self, offset: u64) -> Option<u64> {
        self.stream.output.lock().unwrap().replay_start(offset)
    }

    pub fn read_at(&self, offset: u64) -> Option<(u64, Vec<u8>)> {
        self.stream.output.lock().unwrap().read_at(offset)
    }

    pub fn cancel(&self) {
        self.stream.writer.lock().unwrap().attachment = None;
        self.cancel.cancel();
    }

    pub fn shutdown(&mut self) -> bool {
        self.cancel();
        if let Some((_, confirmed)) = self.poll() {
            return confirmed;
        }
        self.done
            .recv_timeout(Duration::from_secs(5))
            .is_ok_and(|(_, confirmed)| confirmed)
    }
}

impl Drop for AttendedConsole {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(crate) struct Child {
    // Closing the supervisor job terminates its one sign-in worker.
    _job: Option<OwnedHandle>,
    handle: OwnedHandle,
    pid: u32,
}

impl Child {
    pub(crate) fn exited(&self) -> bool {
        // SAFETY: this is the live handle to the specific launched participant.
        unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    pub(crate) fn startup_exit(&self) -> Option<u32> {
        let mut exit = 0;
        // SAFETY: wait on the already-owned process handle. The child can close its
        // pipe shortly before exiting, so allow a brief window to see its actual code.
        unsafe {
            (WaitForSingleObject(self.handle.as_raw_handle(), 200) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.handle.as_raw_handle(), &mut exit) != 0)
                .then_some(exit)
        }
    }

    fn stop(&self) -> bool {
        // SAFETY: the owned process handle is valid and this is the helper we launched.
        unsafe {
            if WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_TIMEOUT {
                TerminateProcess(self.handle.as_raw_handle(), 1);
            }
            WaitForSingleObject(self.handle.as_raw_handle(), 2_000) == WAIT_OBJECT_0
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
struct Processes {
    participant: Option<Child>,
    shell: Option<OwnedHandle>,
    asked_to_start: bool,
    child_confirmed_end: bool,
}

impl Processes {
    fn stop(&self) -> bool {
        let participant_stopped = self.participant.as_ref().is_none_or(Child::stop);
        // When the participant closes, the only open kill-on-close job handle closes with it.
        // Also wait for the actual verified PowerShell process before reporting cleanup.
        let shell_stopped = if let Some(shell) = &self.shell {
            // SAFETY: this handle belongs to the PowerShell process verified after creation.
            unsafe { WaitForSingleObject(shell.as_raw_handle(), 2_000) == WAIT_OBJECT_0 }
        } else {
            !self.asked_to_start || self.child_confirmed_end
        };
        participant_stopped && shell_stopped
    }
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

pub(crate) fn signed_in_available() -> bool {
    installed_participant_available() && super::windows_console::supported()
}

pub(crate) fn installed_participant_available() -> bool {
    use flyw8t_protocol::script::WindowsExecutionAccount;

    crate::runner::current_windows_execution_account() == Some(WindowsExecutionAccount::LocalSystem)
        && windows_identity::process_session(std::process::id()).is_ok_and(|session| session == 0)
        && installed_image().is_ok()
}

pub(crate) fn installed_image() -> Result<std::path::PathBuf> {
    let legacy = crate::service_instance::ServiceInstance::legacy();
    let instance = crate::service::dispatcher_instance().unwrap_or(&legacy);
    let path = instance.install_path()?;
    ensure!(
        std::env::current_exe()?.canonicalize()? == path.canonicalize()?,
        "the participant requires the installed agent image"
    );
    Ok(path)
}

type Pipe<T> = Framed<T, LengthDelimitedCodec>;

pub(crate) fn frame<T: AsyncRead + AsyncWrite>(pipe: T) -> Pipe<T> {
    Framed::new(
        pipe,
        LengthDelimitedCodec::builder()
            .max_frame_length(FRAME_LIMIT)
            .new_codec(),
    )
}

pub(crate) async fn send<T: AsyncRead + AsyncWrite + Unpin, V: Serialize>(
    pipe: &mut Pipe<T>,
    message: &V,
) -> Result<()> {
    let data = serde_json::to_vec(message)?;
    ensure!(
        data.len() <= FRAME_LIMIT,
        "participant frame exceeds its limit"
    );
    time::timeout(IO_TIMEOUT, pipe.send(data.as_slice())).await??;
    Ok(())
}

pub(crate) async fn recv<T: AsyncRead + AsyncWrite + Unpin, V: DeserializeOwned>(
    pipe: &mut Pipe<T>,
) -> Result<V> {
    let value = pipe.next().await.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "the participant link closed")
    })??;
    serde_json::from_slice(&value).map_err(|_| anyhow::anyhow!("invalid participant frame"))
}

async fn serve_participant(
    requested_by: String,
    mut commands: mpsc::Receiver<Instruction>,
    notices: &mpsc::Sender<Notice>,
    cancel: &CancellationToken,
    stream: &LocalStream,
    processes: &mut Processes,
) -> Result<End> {
    // Subscribe freshly before selecting and launching the participant, so a
    // sign-out during startup cannot be missed and old session IDs are not replayed.
    let mut logoffs = windows_logoffs().subscribe();
    let (token, identity) =
        active_console().context("checking the physical desktop before consent")?;
    if cancel.is_cancelled() {
        return Ok(End::Closed);
    }
    let channel = Uuid::new_v4();
    let pipe = service_pipe(ParticipantKind::Terminal, channel, &identity)?;
    processes.participant = Some(launch_participant(
        ParticipantKind::Terminal,
        channel,
        &token,
    )?);
    drop(token);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(End::Closed),
        _ = matching_logoff(&mut logoffs, identity.session) => return Ok(End::UserSessionEnded),
        result = time::timeout(Duration::from_secs(5), pipe.connect()) => result??,
    }
    let child = processes.participant.as_ref().unwrap();
    verify_pipe_client(&pipe, child, &identity)?;
    let mut pipe = frame(pipe);
    send(&mut pipe, &Instruction::Offer { requested_by }).await?;
    let mut approved = false;
    let mut window = time::interval(CONSOLE_CHECK);
    window.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(End::Closed),
            _ = matching_logoff(&mut logoffs, identity.session) => return Ok(End::UserSessionEnded),
            _ = window.tick() => {
                if !same_console(&identity) {
                    return Ok(End::UserSessionEnded);
                }
            }
            command = commands.recv() => {
                let Some(command) = command else { return Ok(End::Closed) };
                match command {
                    Instruction::Start if approved && !processes.asked_to_start => {
                        if !same_console(&identity) { return Ok(End::UserSessionEnded) }
                        processes.asked_to_start = true;
                    }
                    Instruction::Writer { attachment } if processes.shell.is_some() => {
                        if stream.writer.lock().unwrap().attachment != attachment { continue }
                    }
                    Instruction::Input(ref input) if processes.shell.is_some() => {
                        // A detached browser may have left commands in the broker queue. The
                        // current attachment is fenced immediately, before its Writer message
                        // can reach the pipe. Bytes already in the pipe remain unacknowledged.
                        if stream.writer.lock().unwrap().attachment != Some(input.attachment) { continue }
                    }
                    _ => return Ok(End::InvalidInput),
                }
                if let Err(error) = send(&mut pipe, &command).await {
                    return after_participant_exit(error, processes, &identity, cancel, stream, &mut logoffs).await;
                }
            }
            message = recv::<_, Observation>(&mut pipe) => {
                let message = match message {
                    Ok(message) => message,
                    Err(error) => return after_participant_exit(error, processes, &identity, cancel, stream, &mut logoffs).await,
                };
                let notice = match message {
                    Observation::Decision { allowed: false } if !approved => return Ok(End::ConsentDeclined),
                    Observation::Decision { allowed: true } if !approved => {
                        if !same_console(&identity) { return Ok(End::UserSessionEnded) }
                        approved = true;
                        Notice::Approved
                    }
                    Observation::Started { pid } if processes.asked_to_start && processes.shell.is_none() => {
                        if !same_console(&identity) { return Ok(End::UserSessionEnded) }
                        processes.shell = Some(match verify_shell(pid, &identity) {
                            Ok(shell) => shell,
                            Err(error) => return after_participant_exit(error, processes, &identity, cancel, stream, &mut logoffs).await,
                        });
                        Notice::Ready
                    }
                    Observation::Output { offset, data } if processes.shell.is_some() => {
                        ensure!(
                            stream.output.lock().unwrap().append_at(offset, &data),
                            "invalid PowerShell frame"
                        );
                        continue;
                    }
                    Observation::Written { attachment, sequence } if processes.shell.is_some() => {
                        Notice::Written { attachment, sequence }
                    }
                    Observation::Ended {
                        reason: reason @ (End::ProcessExited | End::ParticipantEnded
                            | End::UserSessionEnded | End::Unavailable),
                    } => {
                        processes.child_confirmed_end = true;
                        return Ok(reason);
                    }
                    _ => return Ok(End::InvalidInput),
                };
                time::timeout(IO_TIMEOUT, notices.send(notice)).await??;
            }
        }
    }
}

fn participant_pipe_closed(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|error| error.downcast_ref::<io::Error>())
        .any(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
            ) || error.raw_os_error().is_some_and(|code| {
                matches!(
                    code as u32,
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
                )
            })
        })
}

async fn after_participant_exit(
    error: anyhow::Error,
    processes: &Processes,
    identity: &Identity,
    cancel: &CancellationToken,
    stream: &LocalStream,
    logoffs: &mut broadcast::Receiver<u32>,
) -> Result<End> {
    if !processes.asked_to_start
        || (!participant_pipe_closed(&error)
            && !processes.participant.as_ref().is_some_and(Child::exited))
    {
        return Err(error);
    }

    // Windows can tear down the participant before updating its console snapshot.
    // Fence the writer before waiting for Windows so a resume cannot announce Ready.
    stream.fence_closed_link();
    let deadline = time::sleep(LOGOFF_RECHECK);
    tokio::pin!(deadline);
    let mut ticker = time::interval(LOGOFF_POLL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(End::Closed),
            _ = matching_logoff(logoffs, identity.session) => return Ok(End::UserSessionEnded),
            _ = &mut deadline => return Err(error),
            _ = ticker.tick() => {
                if console_logon_lost(identity) {
                    return Ok(End::UserSessionEnded);
                }
            }
        }
    }
}

#[test]
fn only_link_closure_errors_need_a_logoff_recheck() {
    assert!(participant_pipe_closed(
        &io::Error::from_raw_os_error(ERROR_NO_DATA as i32).into()
    ));
    assert!(participant_pipe_closed(
        &io::Error::from(io::ErrorKind::UnexpectedEof).into()
    ));
    assert!(!participant_pipe_closed(&anyhow::anyhow!(
        "invalid participant frame"
    )));
    assert!(!participant_pipe_closed(
        &io::Error::from(io::ErrorKind::PermissionDenied).into()
    ));
}

#[test]
fn a_closed_participant_link_rejects_writers_and_allows_detach() {
    let (commands, mut command_rx) = mpsc::channel(QUEUE);
    let (_notice_tx, notices) = mpsc::channel(QUEUE);
    let (_done_tx, done) = std_mpsc::sync_channel(1);
    let console = AttendedConsole {
        commands,
        stream: Arc::new(LocalStream::default()),
        notices,
        cancel: CancellationToken::new(),
        done,
        outcome: None,
        phase: Phase::Ready,
        written: Default::default(),
    };
    let attachment = Uuid::new_v4();
    assert!(console.set_writer(Some(attachment)));
    assert!(matches!(
        command_rx.try_recv(),
        Ok(Instruction::Writer { attachment: Some(current) }) if current == attachment
    ));

    console.stream.fence_closed_link();
    assert!(console.is_closing());
    assert_eq!(console.with_open_link(|| true), None);
    assert!(!console.set_writer(Some(Uuid::new_v4())));
    assert!(!console.write(Input {
        attachment,
        sequence: 1,
        data: "x".into(),
    }));
    assert!(console.set_writer(None));
    assert!(matches!(
        command_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

fn same_console(identity: &Identity) -> bool {
    active_console().is_ok_and(|(_, active)| active == *identity)
}

#[derive(Clone, Copy)]
pub(crate) enum ParticipantKind {
    Terminal,
    #[cfg(target_arch = "x86_64")]
    Desktop,
}

impl ParticipantKind {
    fn pipe_name(self, channel: Uuid) -> String {
        let purpose = match self {
            Self::Terminal => "terminal",
            #[cfg(target_arch = "x86_64")]
            Self::Desktop => "desktop",
        };
        format!(r"\\.\pipe\flyw8t-{purpose}-{channel}")
    }

    fn flag(self) -> &'static str {
        match self {
            Self::Terminal => "--terminal-participant",
            #[cfg(target_arch = "x86_64")]
            Self::Desktop => "--desktop-participant",
        }
    }
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn descriptor(value: &str) -> Result<LocalAllocation> {
    let value = wide(value);
    let mut output = null_mut();
    // SAFETY: input is NUL-terminated and output is writable. The result uses LocalFree.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            value.as_ptr(),
            SDDL_REVISION_1,
            &mut output,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("creating a participant ACL");
    }
    Ok(LocalAllocation(output))
}

fn attributes(descriptor: &LocalAllocation) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

pub(crate) fn service_pipe(
    kind: ParticipantKind,
    channel: Uuid,
    identity: &Identity,
) -> Result<NamedPipeServer> {
    let access =
        READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA;
    let sd = descriptor(&format!(
        "O:SYD:P(A;;GA;;;SY)(A;;0x{access:08x};;;{})",
        identity.logon_sid
    ))?;
    participant_pipe(kind, channel, sd)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn launch_sign_in(channel: Uuid, session: u32) -> Result<(NamedPipeServer, Child)> {
    ensure!(
        cfg!(feature = "sign-in-console"),
        "sign-in provider unavailable"
    );
    let pipe = participant_pipe(
        ParticipantKind::Desktop,
        channel,
        descriptor("O:SYD:P(A;;GA;;;SY)")?,
    )?;
    let (job, handle, pid) = crate::console_worker::start(session, channel)?;
    Ok((
        pipe,
        Child {
            handle,
            pid,
            _job: Some(job),
        },
    ))
}

fn participant_pipe(
    kind: ParticipantKind,
    channel: Uuid,
    sd: LocalAllocation,
) -> Result<NamedPipeServer> {
    let mut attrs = attributes(&sd);
    // SAFETY: create only reads the security descriptor while attrs and sd remain live.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                kind.pipe_name(channel),
                (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
            )?
    };
    Ok(pipe)
}

/// A fresh Unicode block from Windows, never inherited from the service.
/// Passing no token requests only system variables (including SystemRoot).
pub(crate) struct ParticipantEnvironment(*mut c_void);
impl ParticipantEnvironment {
    pub(crate) fn new(token: Option<&OwnedHandle>) -> Result<Self> {
        let mut environment = null_mut();
        let handle = token.map_or(null_mut(), |t| t.as_raw_handle());
        // SAFETY: the optional token and output pointer are live through the call.
        if unsafe { CreateEnvironmentBlock(&mut environment, handle, 0) } == 0 {
            return Err(std::io::Error::last_os_error())
                .context("creating the participant environment");
        }
        ensure!(!environment.is_null(), "missing participant environment");
        Ok(Self(environment))
    }

    pub(crate) fn as_ptr(&self) -> *const c_void {
        self.0
    }
}
impl Drop for ParticipantEnvironment {
    fn drop(&mut self) {
        // SAFETY: sole owner of the block returned by CreateEnvironmentBlock.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

pub(crate) fn launch_participant(
    kind: ParticipantKind,
    channel: Uuid,
    token: &OwnedHandle,
) -> Result<Child> {
    let installed = installed_image()?;
    let image_folder = installed
        .parent()
        .context("the agent has no installed folder")?;
    crate::winsec::check_tree(image_folder, true)?;
    let application = wide(installed.as_os_str());
    let mut arguments = wide(format!(
        "\"{}\" {} {channel} {}",
        installed.display(),
        kind.flag(),
        std::process::id(),
    ));
    let cwd = wide(image_folder);
    let mut desktop = wide("winsta0\\default");
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        ..Default::default()
    };
    let environment = ParticipantEnvironment::new(Some(token))?;
    // Prevent ordinary user processes from altering the exact participant process object.
    let sd = descriptor("O:SYD:P(A;;GA;;;SY)")?;
    let process_security = attributes(&sd);
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: all UTF-16 strings and structures are live. No service handles are inherited.
    if unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            application.as_ptr(),
            arguments.as_mut_ptr(),
            &process_security,
            null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            environment.as_ptr(),
            cwd.as_ptr(),
            &startup,
            &mut info,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("starting the Windows participant");
    }
    // SAFETY: the successful launch transfers both handles.
    unsafe { drop(OwnedHandle::from_raw_handle(info.hThread)) };
    Ok(Child {
        _job: None,
        handle: unsafe { OwnedHandle::from_raw_handle(info.hProcess) },
        pid: info.dwProcessId,
    })
}

pub(crate) fn verify_pipe_client(
    pipe: &NamedPipeServer,
    child: &Child,
    expected: &Identity,
) -> Result<()> {
    verify_participant_pid(pipe, child, expected.session)?;
    ensure!(
        process_identity(child.handle.as_raw_handle())? == *expected && same_console(expected),
        "the participant's desktop identity has changed"
    );
    Ok(())
}

pub(crate) fn verify_participant_pid(
    pipe: &NamedPipeServer,
    child: &Child,
    session: u32,
) -> Result<()> {
    let mut pid = 0;
    // SAFETY: valid connected pipe and a writable output slot.
    ensure!(
        unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } != 0
            && pid == child.pid,
        "the participant pipe client does not match the launched process"
    );
    // SAFETY: the stored process handle is still owned here.
    ensure!(
        unsafe { WaitForSingleObject(child.handle.as_raw_handle(), 0) } == WAIT_TIMEOUT
            && windows_identity::process_session(pid)? == session,
        "the participant's desktop identity has changed"
    );
    Ok(())
}

fn verify_shell(pid: u32, expected: &Identity) -> Result<OwnedHandle> {
    // SAFETY: the supplied PID is observational, and only query and wait rights are requested.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    ensure!(
        !process.is_null(),
        "could not open the attended PowerShell process"
    );
    // SAFETY: OpenProcess transferred this newly owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    ensure!(
        process_identity(process.as_raw_handle())? == *expected
            && windows_identity::process_session(pid)? == expected.session,
        "PowerShell has a different desktop token"
    );
    Ok(process)
}

pub(crate) fn connect_participant(
    kind: ParticipantKind,
    channel: Uuid,
    service_pid: u32,
    stage: &mut ParticipantStage,
) -> Result<NamedPipeClient> {
    *stage = ParticipantStage::OpenPipe;
    ensure!(
        !channel.is_nil() && service_pid != 0,
        "invalid participant link"
    );
    let name = wide(kind.pipe_name(channel));
    // SAFETY: name is NUL-terminated. Request only data and ownership-query access, with
    // identification-only QoS. The employee's process cannot create pipe instances.
    let pipe = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error()).context("opening the participant link");
    }
    // SAFETY: CreateFileW transferred the pipe to the I/O driver.
    let pipe = unsafe { NamedPipeClient::from_raw_handle(pipe) }?;
    *stage = ParticipantStage::ServerPid;
    let mut pid = 0;
    // SAFETY: valid client handle and writable PID output slot.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(std::io::Error::last_os_error()).context("reading the pipe server PID");
    }
    ensure!(
        pid == service_pid,
        "the participant link is not from the expected service PID"
    );
    *stage = ParticipantStage::ServerSession;
    let mut session = u32::MAX;
    // SAFETY: the same connected pipe is still live and session is writable. Read
    // the kernel's peer metadata instead of opening the service process as the user.
    if unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut session) } == 0 {
        return Err(std::io::Error::last_os_error()).context("reading the pipe server session");
    }
    ensure!(
        session == 0,
        "the participant link is not from Windows Session 0"
    );
    *stage = ParticipantStage::PipeOwner;
    let mut owner = null_mut();
    let mut sd = null_mut();
    // SAFETY: GetSecurityInfo allocates the descriptor containing owner.
    let result = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if result != 0 {
        return Err(std::io::Error::from_raw_os_error(result as i32))
            .context("reading the pipe owner");
    }
    ensure!(
        !sd.is_null(),
        "the participant link has no security descriptor"
    );
    let _descriptor = LocalAllocation(sd);
    // SAFETY: owner is valid while the security descriptor is live.
    ensure!(
        !owner.is_null() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0,
        "the participant link is not owned by LocalSystem"
    );
    Ok(pipe)
}

pub fn run_participant(channel: Uuid, service_pid: u32) -> i32 {
    let mut stage = ParticipantStage::Runtime;
    match runtime()
        .and_then(|runtime| runtime.block_on(participant(channel, service_pid, &mut stage)))
    {
        Ok(()) => 0,
        Err(error) => participant_failure(stage, &error),
    }
}

pub(crate) fn participant_failure(stage: ParticipantStage, error: &anyhow::Error) -> i32 {
    // The process runs without a console. Give the exact service process a
    // stable stage and a numeric OS error, with no actor, path or frame data.
    let windows_error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>()?.raw_os_error())
        .filter(|code| (1..=i32::from(u16::MAX)).contains(code))
        .unwrap_or(0) as u32;
    (PARTICIPANT_FAILURE | ((stage as u32) << 16) | windows_error) as i32
}

async fn participant(channel: Uuid, service_pid: u32, stage: &mut ParticipantStage) -> Result<()> {
    *stage = ParticipantStage::Desktop;
    let expected = current_identity()?;
    require_unlocked_console(expected.session)?;
    let mut pipe = frame(connect_participant(
        ParticipantKind::Terminal,
        channel,
        service_pid,
        stage,
    )?);
    *stage = ParticipantStage::ReceiveOffer;
    let Instruction::Offer { requested_by } = time::timeout(IO_TIMEOUT, recv(&mut pipe)).await??
    else {
        anyhow::bail!("the participant did not receive a PowerShell request")
    };
    ensure!(requested_by.len() <= 512, "invalid technician display name");
    *stage = ParticipantStage::LocalWindow;
    let mut window = ParticipantWindow::begin(&requested_by)?;
    *stage = ParticipantStage::WaitForDecision;
    let allowed = tokio::select! {
        biased;
        result = recv::<_, Instruction>(&mut pipe) => {
            let _ = result;
            return Ok(());
        }
        result = time::timeout(TERMINAL_CONSENT_TIMEOUT, &mut window.decision) => result??,
    };
    *stage = ParticipantStage::SendDecision;
    send(&mut pipe, &Observation::Decision { allowed }).await?;
    if !allowed {
        return Ok(());
    }
    *stage = ParticipantStage::WaitForStart;
    let command: Instruction = tokio::select! {
        biased;
        _ = window.ended.cancelled() => {
            send(&mut pipe, &Observation::Ended { reason: participant_end(&window) }).await?;
            return Ok(());
        }
        result = time::timeout(TERMINAL_CONSENT_TIMEOUT, recv(&mut pipe)) => result??,
    };
    ensure!(
        matches!(command, Instruction::Start),
        "missing authorized PowerShell start"
    );
    if window.ended.is_cancelled() {
        send(
            &mut pipe,
            &Observation::Ended {
                reason: participant_end(&window),
            },
        )
        .await?;
        return Ok(());
    }
    *stage = ParticipantStage::LaunchShell;
    let mut console = InteractiveConsole::start_for_user(&expected)?;
    let reason = if window.ended.is_cancelled() {
        Ok(participant_end(&window))
    } else {
        *stage = ParticipantStage::SendReady;
        send(&mut pipe, &Observation::Started { pid: console.pid() }).await?;
        *stage = ParticipantStage::Live;
        stream_console(&mut pipe, &mut console, &window, &expected).await
    };
    // An End is a process cleanup observation, including when the employee clicked Stop.
    if console.shutdown() {
        send(&mut pipe, &Observation::Ended { reason: reason? }).await?;
    }
    Ok(())
}

fn participant_end(window: &ParticipantWindow) -> End {
    if window.session_changed() {
        End::UserSessionEnded
    } else {
        End::ParticipantEnded
    }
}

async fn stream_console(
    pipe: &mut Pipe<NamedPipeClient>,
    console: &mut InteractiveConsole,
    window: &ParticipantWindow,
    expected: &Identity,
) -> Result<End> {
    let mut ticker = time::interval(Duration::from_millis(25));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut offset = 0;
    loop {
        tokio::select! {
            biased;
            _ = window.ended.cancelled() => return Ok(participant_end(window)),
            command = recv::<_, Instruction>(pipe) => {
                match command? {
                    Instruction::Writer { attachment } => console.set_writer(attachment),
                    Instruction::Input(input) if (1..=TERMINAL_FRAME_BYTES).contains(&input.data.len()) => {
                        if require_unlocked_console(expected.session).is_err() {
                            return Ok(End::UserSessionEnded);
                        }
                        if !console.write(input) { return Ok(End::Unavailable) }
                    }
                    _ => return Ok(End::Unavailable),
                }
            }
            _ = ticker.tick() => {
                if console.exited() { return Ok(End::ProcessExited) }
                while let Ok(written) = console.written.try_recv() {
                    let (attachment, sequence) = written?;
                    send(pipe, &Observation::Written { attachment, sequence }).await?;
                }
                for _ in 0..4 {
                    let Some((from, data)) = console.read_at(offset) else { break };
                    offset = from + data.len() as u64;
                    send(pipe, &Observation::Output { offset: from, data }).await?;
                }
            }
        }
    }
}
