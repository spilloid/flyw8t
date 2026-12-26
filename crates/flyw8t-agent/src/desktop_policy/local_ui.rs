//! A same-image participant for approval and a visible Stop control on the user desktop.

use crate::desktop_media::{GrantDeadline, Media};
use crate::terminal::attended::{
    connect_participant, installed_participant_available, launch_participant, recv, runtime, send,
    service_pipe, verify_pipe_client, ParticipantKind, ParticipantStage,
};
use crate::terminal::participant_window::clean_label;
use crate::terminal::windows_identity::{
    active_console, current_identity, require_unlocked_console, Identity,
};
use anyhow::{ensure, Result};
use flyw8t_domain::desktop::EndReason;
use flyw8t_protocol::desktop::{Capability, ConsentMode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::time::{self as tokio_time, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod consent_window;
pub(crate) use consent_window::ordinary_desktop;
use flyw8t_protocol::desktop::DesktopInput;
use futures_util::SinkExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

fn frame<T: AsyncRead + AsyncWrite>(pipe: T) -> Framed<T, LengthDelimitedCodec> {
    Framed::new(
        pipe,
        LengthDelimitedCodec::builder()
            .max_frame_length(flyw8t_protocol::MAX_MESSAGE_BYTES)
            .new_codec(),
    )
}

#[derive(Serialize, Deserialize)]
enum Instruction {
    Start,
    Input(DesktopInput),
    Stop,
}

struct Link {
    input: mpsc::Receiver<Instruction>,
    lease: Arc<Mutex<Instant>>,
    cleaned: std::sync::mpsc::Sender<()>,
}

const UI_CHECK: Duration = Duration::from_millis(100);
const PIPE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROMPT: Duration = Duration::from_secs(60);

static SESSION_CHANGES: LazyLock<Mutex<HashMap<u32, u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn note_session_change(session: u32) {
    if session != 0 && session != u32::MAX {
        let mut sessions = SESSION_CHANGES.lock().unwrap();
        let version = sessions.entry(session).or_default();
        *version += 1;
    }
}

fn session_version(session: u32) -> u64 {
    SESSION_CHANGES
        .lock()
        .unwrap()
        .get(&session)
        .copied()
        .unwrap_or_default()
}

/// Identifies the current unlocked physical Windows console logon. The Windows
/// identity and session generation stay within the endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedInConsole {
    identity: Identity,
    version: u64,
}

impl SignedInConsole {
    pub fn observe() -> Result<Self> {
        let (_, identity) = active_console()?;
        let console = Self {
            version: session_version(identity.session),
            identity,
        };
        ensure!(console.is_current(), "the Windows console changed");
        Ok(console)
    }

    pub fn session_id(&self) -> u32 {
        self.identity.session
    }

    pub fn is_current(&self) -> bool {
        self.same_generation()
            && active_console().is_ok_and(|(_, identity)| identity == self.identity)
            && self.same_generation()
    }

    fn same_generation(&self) -> bool {
        session_version(self.identity.session) == self.version
    }
}

pub enum LocalUiEvent {
    Frame(String),
    Ready,
    Declined,
    TimedOut,
    Ended(EndReason),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    technician: String,
    capability: Capability,
    mode: ConsentMode,
    #[serde(with = "time::serde::rfc3339")]
    active_until: OffsetDateTime,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Observation {
    Frame(String),
    Released,
    Ready,
    Declined,
    TimedOut,
    Stopped,
    DesktopChanged,
}

pub struct LocalConsentUi {
    console: SignedInConsole,
    events: mpsc::Receiver<LocalUiEvent>,
    open: Arc<AtomicBool>,
    cancel: CancellationToken,
    commands: mpsc::Sender<Instruction>,
    lease: Arc<Mutex<Instant>>,
    released: std::sync::mpsc::Receiver<()>,
    started: bool,
}

// The signed identity must survive the native notice unchanged. Sanitizing
// or truncating here could give two different technicians the same label.
fn valid_technician(label: &str) -> bool {
    !label.is_empty() && label == clean_label(label)
}

#[test]
fn notice_must_preserve_the_exact_technician() {
    assert!(valid_technician("support@example.test"));
    for label in ["", " support", "tech\u{202e}name", &"a".repeat(101)] {
        assert!(!valid_technician(label));
    }
}

impl LocalConsentUi {
    pub fn launch(
        console: &SignedInConsole,
        technician: String,
        capability: Capability,
        mode: ConsentMode,
        timeout: Duration,
        active_until: OffsetDateTime,
    ) -> Result<Self> {
        ensure!(
            installed_participant_available(),
            "the installed Windows participant is unavailable"
        );
        ensure!(console.is_current(), "the Windows console changed");
        ensure!(
            valid_technician(&technician),
            "invalid technician display name"
        );
        ensure!(
            !timeout.is_zero(),
            "the desktop consent request has expired"
        );
        let offer = Offer {
            technician,
            capability,
            mode,
            active_until,
        };
        let deadline = Instant::now() + timeout.min(MAX_PROMPT);
        let (send_events, events) = mpsc::channel(2);
        let open = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let (commands, input) = mpsc::channel(crate::desktop_media::INPUT_BUFFER);
        let (cleaned, released) = std::sync::mpsc::channel();
        let lease = Arc::new(Mutex::new(Instant::now()));
        let link = Link {
            input,
            cleaned,
            lease: lease.clone(),
        };
        let expected = console.clone();
        let worker_open = open.clone();
        let worker_cancel = cancel.clone();
        std::thread::Builder::new()
            .name("flyw8t-desktop-consent".into())
            .spawn(move || {
                let end = runtime().and_then(|runtime| {
                    runtime.block_on(serve(
                        expected,
                        offer,
                        deadline,
                        &send_events,
                        &worker_open,
                        &worker_cancel,
                        link,
                    ))
                });
                worker_open.store(false, Ordering::Release);
                let end = end.unwrap_or(LocalUiEvent::Ended(EndReason::WorkerExited));
                let _ = send_events.try_send(end);
            })?;
        Ok(Self {
            console: console.clone(),
            events,
            open,
            cancel,
            commands,
            lease,
            released,
            started: false,
        })
    }

    pub async fn next(&mut self) -> LocalUiEvent {
        self.events
            .recv()
            .await
            .unwrap_or(LocalUiEvent::Ended(EndReason::WorkerExited))
    }

    /// Ready until the window closes or Windows invalidates its console session.
    pub fn is_open(&self) -> bool {
        !self.cancel.is_cancelled()
            && self.open.load(Ordering::Acquire)
            && self.console.same_generation()
    }

    pub(crate) fn keep_alive(&self) {
        *self.lease.lock().unwrap() = Instant::now()
    }
    pub(crate) fn authorize(&self) -> Result<()> {
        self.commands
            .try_send(Instruction::Start)
            .map_err(|_| anyhow::anyhow!("desktop participant unavailable"))
    }
    pub(crate) fn input(&self, input: DesktopInput) -> Result<()> {
        self.commands
            .try_send(Instruction::Input(input))
            .map_err(|_| anyhow::anyhow!("desktop input queue unavailable"))
    }
    pub(crate) fn mark_started(&mut self) {
        self.started = true
    }
    pub(crate) fn started(&self) -> bool {
        self.started
    }
    pub(crate) fn cleaned(&self) -> bool {
        self.released
            .recv_timeout(Duration::from_millis(900))
            .is_ok()
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl Drop for LocalConsentUi {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn serve(
    console: SignedInConsole,
    offer: Offer,
    deadline: Instant,
    events: &mpsc::Sender<LocalUiEvent>,
    open: &AtomicBool,
    cancel: &CancellationToken,
    mut link: Link,
) -> Result<LocalUiEvent> {
    let grant_deadline = GrantDeadline::new(offer.active_until)?;
    let (token, current) = active_console()?;
    if console.identity != current || !console.same_generation() {
        return Ok(LocalUiEvent::Ended(EndReason::DesktopChanged));
    }
    let channel = Uuid::new_v4();
    let kind = ParticipantKind::Desktop;
    let pipe = service_pipe(kind, channel, &console.identity)?;
    let child = launch_participant(kind, channel, &token)?;
    // Fence the open bit before waiting for child cleanup on every exit path.
    struct Fence<'a>(&'a AtomicBool);
    impl Drop for Fence<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _fence = Fence(open);
    drop(token);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(LocalUiEvent::Ended(EndReason::Revoked)),
        _ = tokio_time::sleep_until(deadline) => return Ok(LocalUiEvent::Ended(EndReason::WorkerExited)),
        result = tokio_time::timeout(PIPE_TIMEOUT, pipe.connect()) => result??,
    }
    verify_pipe_client(&pipe, &child, &console.identity)?;
    let mut pipe = frame(pipe);
    send(&mut pipe, &offer).await?;
    let mut timer = tokio_time::interval(UI_CHECK);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ready = false;
    let mut active = false;
    let outcome = loop {
        tokio::select! {
            biased;
            _=cancel.cancelled()=>break LocalUiEvent::Ended(EndReason::Revoked),
            _=tokio_time::sleep_until(grant_deadline.monotonic().into())=>break LocalUiEvent::Ended(EndReason::Revoked),
            // A service deadline cannot prove that a participant saw a prompt.
            _=tokio_time::sleep_until(deadline),if !ready=>break LocalUiEvent::Ended(EndReason::WorkerExited),
            _=timer.tick()=>{
                if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                if !console.is_current(){break LocalUiEvent::Ended(EndReason::DesktopChanged)}
                if link.lease.lock().unwrap().elapsed()>Duration::from_secs(4){break LocalUiEvent::Ended(EndReason::TransportLost)}
            }
            result=recv::<_,Observation>(&mut pipe)=>match result? {
                Observation::Ready if !ready && console.is_current() && !child.exited() && Instant::now()<deadline=>{
                    if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                    ready=true; open.store(true,Ordering::Release);
                    events.try_send(LocalUiEvent::Ready).map_err(|_|anyhow::anyhow!("desktop receiver unavailable"))?;
                }
                Observation::Frame(bytes) if active && console.is_current()=>{
                    if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                    if events.try_send(LocalUiEvent::Frame(bytes)).is_err(){break LocalUiEvent::Ended(EndReason::TransportLost)}
                }
                Observation::Released if active=>{
                    let _=link.cleaned.send(());
                    let reason=if grant_deadline.check().is_err(){EndReason::Revoked}else{EndReason::WorkerExited};
                    return Ok(LocalUiEvent::Ended(reason));
                }
                Observation::Declined if !ready && offer.mode==ConsentMode::AskFirst && console.is_current()=>break LocalUiEvent::Declined,
                Observation::TimedOut if !ready && offer.mode==ConsentMode::AskFirst && console.is_current()=>break LocalUiEvent::TimedOut,
                Observation::Stopped if ready=>break LocalUiEvent::Ended(EndReason::LocalStop),
                Observation::DesktopChanged=>break LocalUiEvent::Ended(EndReason::DesktopChanged),
                _=>break LocalUiEvent::Ended(EndReason::WorkerExited),
            },
            instruction=link.input.recv(),if ready=>{
                let Some(command)=instruction else{break LocalUiEvent::Ended(EndReason::TransportLost)};
                if !console.is_current(){break LocalUiEvent::Ended(EndReason::DesktopChanged)}
                if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                match command{
                    Instruction::Start if !active && Instant::now()<deadline=>active=true,
                    Instruction::Input(_) if active && offer.capability==Capability::ControlInput=>{},
                    _=>break LocalUiEvent::Ended(EndReason::Revoked),
                }
                send(&mut pipe,&command).await?;
            }
        }
    };
    open.store(false, Ordering::Release);
    if active {
        // Do not attest cleanup from a lost pipe, process exit or timeout.
        let _ = tokio_time::timeout(Duration::from_millis(800), async {
            let _ = send(&mut pipe, &Instruction::Stop).await;
            while let Ok(reply) = recv::<_, Observation>(&mut pipe).await {
                if reply == Observation::Released {
                    let _ = link.cleaned.send(());
                    break;
                }
            }
        })
        .await;
    }
    Ok(outcome)
}

pub fn run_desktop_participant(channel: Uuid, service_pid: u32) -> i32 {
    match runtime().and_then(|runtime| runtime.block_on(participant(channel, service_pid))) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

async fn participant(channel: Uuid, service_pid: u32) -> Result<()> {
    let identity = current_identity()?;
    require_unlocked_console(identity.session)?;
    let pipe = connect_participant(
        ParticipantKind::Desktop,
        channel,
        service_pid,
        &mut ParticipantStage::OpenPipe,
    )?;
    let mut pipe = frame(pipe);
    let offer: Offer = tokio_time::timeout(PIPE_TIMEOUT, recv(&mut pipe)).await??;
    ensure!(
        valid_technician(&offer.technician),
        "invalid technician display name"
    );
    let grant_deadline = GrantDeadline::new(offer.active_until)?;
    let capability = offer.capability;
    let session = identity.session;
    let (post, mut events) = mpsc::channel(2);
    std::thread::Builder::new()
        .name("flyw8t-desktop-window".into())
        .spawn(move || {
            let _ = consent_window::show(offer, identity, post);
        })?;
    let mut media: Option<Media> = None;
    let mut ready = false;
    loop {
        tokio::select! {
            biased;
            _=tokio_time::sleep_until(grant_deadline.monotonic().into())=>break,
            next=events.recv()=>{
                let Some(next)=next else{break};
                if grant_deadline.check().is_err(){break}
                send(&mut pipe,&next).await?;
                if next!=Observation::Ready{break}
                ready=true;
            }
            instruction=recv::<_,Instruction>(&mut pipe)=>{
                if grant_deadline.check().is_err(){break}
                match instruction?{
                    Instruction::Start if ready && media.is_none() && consent_window::ordinary_desktop(session)=>{
                        media=Some(Media::start(capability,session,grant_deadline)?);
                    }
                    Instruction::Input(input) if capability==Capability::ControlInput && consent_window::ordinary_desktop(session)=>{
                        let Some(worker)=media.as_ref() else{break};
                        if worker.input(input).is_err(){break}
                    }
                    _=>break,
                }
            },
            bytes=async{media.as_mut().unwrap().next().await},if media.is_some()=>{
                let Some(bytes)=bytes else{break};
                if !consent_window::ordinary_desktop(session){break}
                use base64::Engine;
                let event=Observation::Frame(base64::engine::general_purpose::STANDARD.encode(bytes));
                let payload=serde_json::to_vec(&event)?;
                if grant_deadline.check().is_err(){break}
                tokio_time::timeout(Duration::from_millis(500),pipe.send(payload.as_slice())).await??;
            }
        }
    }
    if let Some(worker) = media {
        if worker.stop() {
            send(&mut pipe, &Observation::Released).await?
        }
    }
    Ok(())
}
