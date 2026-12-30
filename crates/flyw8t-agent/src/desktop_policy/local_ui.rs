//! A same-image participant for approval and a visible Stop control on the user desktop.

use crate::desktop_media::{DesktopPermit, GrantDeadline, Media};
use crate::terminal::attended::{
    connect_participant, installed_participant_available, launch_participant, recv, runtime, send,
    service_pipe, verify_pipe_client, ParticipantKind, ParticipantStage,
};
use crate::terminal::participant_window::clean_label;
use crate::terminal::windows_identity::{
    active_console, current_identity, require_unlocked_console, Identity,
};
use crate::terminal::{attended, windows_identity};
use anyhow::{ensure, Result};
use flyw8t_domain::desktop::EndReason;
use flyw8t_protocol::desktop::PhysicalDesktop;
use flyw8t_protocol::desktop::{Capability, ConsentMode};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::time::{self as tokio_time, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

mod consent_window;
pub(crate) use consent_window::{ordinary_desktop, sign_in_desktop};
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
    FrameConsumed,
    Input(DesktopInput),
    Stop,
}

// The first picture is permitted by Start. Each later picture requires
// the service to consume its predecessor. A slow relay therefore backs up
// capture, without stalling the control pipe or dropping H.264 references.
#[derive(Default)]
struct FrameFlow {
    pending: bool,
}

impl FrameFlow {
    fn can_send(&self) -> bool {
        !self.pending
    }

    fn submitted(&mut self) -> Result<()> {
        ensure!(self.can_send(), "unexpected desktop picture");
        self.pending = true;
        Ok(())
    }

    fn consumed(&mut self) -> Result<()> {
        ensure!(self.pending, "unexpected desktop picture acknowledgment");
        self.pending = false;
        Ok(())
    }
}

#[test]
fn slow_service_leaves_room_for_stop_without_dropping_a_picture() {
    let (tx, mut rx) = mpsc::channel(2);
    let mut flow = FrameFlow::default();
    assert!(flow.consumed().is_err());
    for _ in 0..100 {
        if flow.can_send() {
            flow.submitted().unwrap();
            assert!(tx.try_send(LocalUiEvent::Frame(String::new())).is_ok());
        }
    }
    assert!(flow.submitted().is_err());
    assert!(tx
        .try_send(LocalUiEvent::Ended(EndReason::LocalStop))
        .is_ok());
    assert!(matches!(rx.try_recv(), Ok(LocalUiEvent::Frame(_))));
    flow.consumed().unwrap();
    assert!(flow.can_send());
    assert!(matches!(
        rx.try_recv(),
        Ok(LocalUiEvent::Ended(EndReason::LocalStop))
    ));
}

/// Only a participant that sends Released can attest cleanup. Its Stop can
/// race the last frame or key-up on the separate service event queue.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum Release {
    #[default]
    Ordinary,
    LocalStop,
    DesktopChanged,
}

impl Release {
    fn observe(&mut self, event: &Observation) -> bool {
        match event {
            Observation::DesktopChanged => *self = Self::DesktopChanged,
            Observation::Stopped if *self == Self::Ordinary => *self = Self::LocalStop,
            Observation::Released => return true,
            _ => {}
        }
        false
    }

    fn reason(self, requested: EndReason) -> EndReason {
        match self {
            Self::Ordinary => requested,
            Self::DesktopChanged => EndReason::DesktopChanged,
            Self::LocalStop => EndReason::LocalStop,
        }
    }
}

#[test]
fn closing_input_cannot_mask_a_confirmed_participant_stop() {
    let mut release = Release::default();
    assert!(!release.observe(&Observation::Stopped));
    assert!(!release.observe(&Observation::Frame(String::new())));
    assert!(release.observe(&Observation::Released));
    assert_eq!(release.reason(EndReason::Revoked), EndReason::LocalStop);
    assert_eq!(
        Release::default().reason(EndReason::Revoked),
        EndReason::Revoked
    );
    assert!(!release.observe(&Observation::DesktopChanged));
    assert_eq!(
        release.reason(EndReason::Revoked),
        EndReason::DesktopChanged
    );
}

struct Link {
    input: mpsc::Receiver<Instruction>,
    lease: Arc<Mutex<Instant>>,
    cleaned: std::sync::mpsc::Sender<Release>,
}

const UI_CHECK: Duration = Duration::from_millis(100);
const PIPE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROMPT: Duration = Duration::from_secs(60);

static SESSION_CHANGES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn note_session_change(_session: u32) {
    // A handoff can be reported for the replacement session while the old
    // console is still returned by WTS. Invalidate on either session's event.
    SESSION_CHANGES.fetch_add(1, Ordering::AcqRel);
}

struct ConsoleFence {
    generation: u64,
    invalidated: AtomicBool,
}

impl ConsoleFence {
    fn new(epoch: &AtomicU64) -> Self {
        Self {
            generation: epoch.load(Ordering::Acquire),
            invalidated: AtomicBool::new(false),
        }
    }

    fn current(&self, epoch: &AtomicU64) -> bool {
        self.generation == epoch.load(Ordering::Acquire)
            && !self.invalidated.load(Ordering::Acquire)
    }

    fn invalidate(&self) {
        self.invalidated.store(true, Ordering::Release);
    }

    fn verify<T>(&self, epoch: &AtomicU64, observe: impl FnOnce() -> Option<T>) -> Option<T> {
        let observed = self.current(epoch).then(observe).flatten();
        if observed.is_none() || !self.current(epoch) {
            self.invalidate();
            return None;
        }
        observed
    }
}

#[cfg(test)]
mod console_fence_tests {
    use super::*;

    #[test]
    fn failed_observation_retires_the_target_even_if_the_same_logon_returns() {
        let epoch = AtomicU64::new(0);
        let advertised = Arc::new(ConsoleFence::new(&epoch));
        let participant = Arc::clone(&advertised);
        assert_eq!(advertised.verify(&epoch, || Some(7)), Some(7));
        assert_eq!(participant.verify::<u32>(&epoch, || None), None);
        assert_eq!(advertised.verify(&epoch, || Some(7)), None);
        assert_eq!(
            ConsoleFence::new(&epoch).verify(&epoch, || Some(7)),
            Some(7)
        );
    }

    #[test]
    fn a_session_notification_during_a_console_query_invalidates_its_result() {
        let epoch = AtomicU64::new(0);
        let fence = ConsoleFence::new(&epoch);
        let observed = fence.verify(&epoch, || {
            epoch.fetch_add(1, Ordering::AcqRel);
            Some(7)
        });
        assert_eq!(observed, None);
        assert_eq!(fence.verify(&epoch, || Some(7)), None);
    }
}

/// The two surfaces have different principals and cannot share a fence.
#[derive(Clone)]
enum Principal {
    User(Identity),
    SignIn(u32),
}

#[derive(Clone)]
pub struct ConsoleTarget {
    principal: Principal,
    fence: Arc<ConsoleFence>,
}

impl ConsoleTarget {
    pub fn observe(sign_in: bool) -> Result<Self> {
        let fence = Arc::new(ConsoleFence::new(&SESSION_CHANGES));
        let principal = match active_console() {
            Ok((_, identity)) => Principal::User(identity),
            Err(_) if sign_in && cfg!(feature = "sign-in-console") => Principal::SignIn(
                windows_identity::signed_out_session()
                    .ok_or_else(|| anyhow::anyhow!("sign-in console unavailable"))?,
            ),
            Err(error) => return Err(error),
        };
        let console = Self { principal, fence };
        ensure!(console.is_current(), "the Windows console changed");
        Ok(console)
    }

    pub fn surface(&self) -> PhysicalDesktop {
        match self.principal {
            Principal::User(_) => PhysicalDesktop::SignedIn,
            Principal::SignIn(_) => PhysicalDesktop::SignIn,
        }
    }

    pub fn is_current(&self) -> bool {
        self.fence
            .verify(&SESSION_CHANGES, || match &self.principal {
                Principal::SignIn(id) => {
                    (windows_identity::signed_out_session() == Some(*id)).then_some(())
                }
                Principal::User(expected) => (active_console().ok()?.1 == *expected).then_some(()),
            })
            .is_some()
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
    surface: PhysicalDesktop,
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
    MediaFailed(crate::desktop_media::MediaFailure),
    Released,
    Ready,
    Declined,
    TimedOut,
    Stopped,
    DesktopChanged,
}

pub struct LocalConsentUi {
    console: ConsoleTarget,
    events: mpsc::Receiver<LocalUiEvent>,
    open: Arc<AtomicBool>,
    cancel: CancellationToken,
    commands: mpsc::Sender<Instruction>,
    lease: Arc<Mutex<Instant>>,
    released: std::sync::mpsc::Receiver<Release>,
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
        console: &ConsoleTarget,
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
        ensure!(
            console.surface() == PhysicalDesktop::SignedIn || mode == ConsentMode::NotifyWithStop,
            "sign-in requires a local notice"
        );
        let offer = Offer {
            surface: console.surface(),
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
                let end = end.unwrap_or_else(|error| {
                    let os = error
                        .chain()
                        .find_map(|cause| cause.downcast_ref::<std::io::Error>()?.raw_os_error());
                    tracing::warn!(?os, "desktop participant unavailable");
                    LocalUiEvent::Ended(EndReason::WorkerExited)
                });
                // The terminal event must survive a full picture queue. The
                // receiver is dropped when the service cancels the attempt.
                if let LocalUiEvent::Ended(reason) = &end {
                    tracing::info!(?reason, "desktop participant finished");
                }
                let _ = send_events.blocking_send(end);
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
            && self.console.fence.current(&SESSION_CHANGES)
    }

    pub(crate) fn keep_alive(&self) {
        *self.lease.lock().unwrap() = Instant::now()
    }
    pub(crate) fn authorize(&self) -> Result<()> {
        self.commands
            .try_send(Instruction::Start)
            .map_err(|_| anyhow::anyhow!("desktop participant unavailable"))
    }
    pub(crate) fn frame_consumed(&self) -> Result<()> {
        self.commands
            .try_send(Instruction::FrameConsumed)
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
    pub(crate) fn confirmed_end(&self, reason: EndReason) -> Option<EndReason> {
        self.released
            .recv_timeout(Duration::from_millis(900))
            .ok()
            .map(|release| release.reason(reason))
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
    console: ConsoleTarget,
    offer: Offer,
    deadline: Instant,
    events: &mpsc::Sender<LocalUiEvent>,
    open: &AtomicBool,
    cancel: &CancellationToken,
    mut link: Link,
) -> Result<LocalUiEvent> {
    let grant_deadline = GrantDeadline::new(offer.active_until)?;
    let channel = Uuid::new_v4();
    let (pipe, child) = match &console.principal {
        Principal::User(expected) => {
            let (token, identity) = active_console()?;
            ensure!(
                identity == *expected && console.is_current(),
                "Windows user changed"
            );
            let kind = ParticipantKind::Desktop;
            let pipe = service_pipe(kind, channel, expected)?;
            let child = launch_participant(kind, channel, &token)?;
            (pipe, child)
        }
        Principal::SignIn(id) => {
            ensure!(
                console.is_current() && offer.mode == ConsentMode::NotifyWithStop,
                "sign-in changed"
            );
            attended::launch_sign_in(channel, *id)
                .inspect_err(|_| tracing::warn!("desktop sign-in participant launch failed"))?
        }
    };
    // Fence the open bit before waiting for child cleanup on every exit path.
    struct Fence<'a>(&'a AtomicBool);
    impl Drop for Fence<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _fence = Fence(open);
    let report_exit = || {
        let exit = child.startup_exit();
        tracing::warn!(?exit, stage=?exit.and_then(attended::participant_stage), "desktop participant link lost");
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(LocalUiEvent::Ended(EndReason::Revoked)),
        _ = tokio_time::sleep_until(deadline) => return Ok(LocalUiEvent::Ended(EndReason::WorkerExited)),
        result = tokio_time::timeout(PIPE_TIMEOUT, pipe.connect()) => result.inspect_err(|_| report_exit())?.inspect_err(|_| report_exit())?,
    }
    match &console.principal {
        Principal::User(identity) => verify_pipe_client(&pipe, &child, identity)?,
        Principal::SignIn(id) => attended::verify_participant_pid(&pipe, &child, *id)?,
    }
    if !console.is_current() {
        return Ok(LocalUiEvent::Ended(EndReason::DesktopChanged));
    }
    let mut pipe = frame(pipe);
    send(&mut pipe, &offer).await?;
    let mut timer = tokio_time::interval(UI_CHECK);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ready = false;
    let mut active = false;
    let mut flow = FrameFlow::default();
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
            result=recv::<_,Observation>(&mut pipe)=>match result.inspect_err(|_|report_exit())? {
                Observation::Ready if !ready && console.is_current() && !child.exited() && Instant::now()<deadline=>{
                    if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                    ready=true; open.store(true,Ordering::Release);
                    events.try_send(LocalUiEvent::Ready).map_err(|_|anyhow::anyhow!("desktop receiver unavailable"))?;
                }
                Observation::Frame(bytes) if active=>{
                    if !console.is_current(){break LocalUiEvent::Ended(EndReason::DesktopChanged)}
                    if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                    flow.submitted()?;
                    if events.try_send(LocalUiEvent::Frame(bytes)).is_err(){break LocalUiEvent::Ended(EndReason::TransportLost)}
                }
                Observation::MediaFailed(stage) if active=>{
                    tracing::warn!(?stage, "desktop media unavailable");
                    break LocalUiEvent::Ended(EndReason::WorkerExited)
                }
                Observation::Released if active=>{
                    let _=link.cleaned.send(Release::Ordinary);
                    let reason=if grant_deadline.check().is_err(){EndReason::Revoked}else{EndReason::WorkerExited};
                    return Ok(LocalUiEvent::Ended(reason));
                }
                Observation::Declined if !ready && offer.mode==ConsentMode::AskFirst && console.is_current()=>break LocalUiEvent::Declined,
                Observation::TimedOut if !ready && offer.mode==ConsentMode::AskFirst && console.is_current()=>break LocalUiEvent::TimedOut,
                Observation::Stopped if ready=>break LocalUiEvent::Ended(EndReason::LocalStop),
                Observation::DesktopChanged=>{
                    console.fence.invalidate();
                    break LocalUiEvent::Ended(EndReason::DesktopChanged)
                }
                _=>break LocalUiEvent::Ended(EndReason::WorkerExited),
            },
            instruction=link.input.recv(),if ready=>{
                let Some(command)=instruction else{break LocalUiEvent::Ended(EndReason::TransportLost)};
                if !console.is_current(){break LocalUiEvent::Ended(EndReason::DesktopChanged)}
                if grant_deadline.check().is_err(){break LocalUiEvent::Ended(EndReason::Revoked)}
                match command{
                    Instruction::Start if !active && Instant::now()<deadline=>active=true,
                    Instruction::FrameConsumed if active=>flow.consumed()?,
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
            let mut release = match &outcome {
                LocalUiEvent::Ended(EndReason::LocalStop) => Release::LocalStop,
                LocalUiEvent::Ended(EndReason::DesktopChanged) => Release::DesktopChanged,
                _ => Release::Ordinary,
            };
            let _ = send(&mut pipe, &Instruction::Stop).await;
            while let Ok(reply) = recv::<_, Observation>(&mut pipe).await {
                if reply == Observation::DesktopChanged {
                    console.fence.invalidate();
                }
                if release.observe(&reply) {
                    let _ = link.cleaned.send(release);
                    break;
                }
            }
        })
        .await;
    }
    Ok(outcome)
}

pub fn run_desktop_participant(channel: Uuid, service_pid: u32) -> i32 {
    let mut stage = ParticipantStage::Runtime;
    match runtime()
        .and_then(|runtime| runtime.block_on(participant(channel, service_pid, &mut stage)))
    {
        Ok(()) => 0,
        Err(error) => attended::participant_failure(stage, &error),
    }
}

async fn participant(channel: Uuid, service_pid: u32, stage: &mut ParticipantStage) -> Result<()> {
    *stage = ParticipantStage::Desktop;
    let system = crate::runner::current_windows_execution_account()
        == Some(flyw8t_protocol::script::WindowsExecutionAccount::LocalSystem);
    let session = if system {
        let id = windows_identity::process_session(std::process::id())?;
        ensure!(
            cfg!(feature = "sign-in-console") && consent_window::sign_in_desktop(id),
            "wrong sign-in desktop"
        );
        id
    } else {
        let identity = current_identity()?;
        require_unlocked_console(identity.session)?;
        identity.session
    };
    let pipe = connect_participant(ParticipantKind::Desktop, channel, service_pid, stage)?;
    *stage = ParticipantStage::ReceiveOffer;
    let mut pipe = frame(pipe);
    let offer: Offer = tokio_time::timeout(PIPE_TIMEOUT, recv(&mut pipe)).await??;
    ensure!(
        valid_technician(&offer.technician),
        "invalid technician display name"
    );
    let grant_deadline = GrantDeadline::new(offer.active_until)?;
    let capability = offer.capability;
    let desktop = match (system, offer.surface, offer.mode) {
        (false, PhysicalDesktop::SignedIn, _) => DesktopPermit::new(session),
        (true, PhysicalDesktop::SignIn, ConsentMode::NotifyWithStop) => {
            DesktopPermit::sign_in(session)
        }
        _ => anyhow::bail!("participant does not match the authorized surface"),
    };
    *stage = ParticipantStage::LocalWindow;
    let window_desktop = desktop.clone();
    let (post, mut events) = mpsc::channel(2);
    std::thread::Builder::new()
        .name("flyw8t-desktop-window".into())
        .spawn(move || {
            let _ = consent_window::show(offer, window_desktop, post);
        })?;
    let mut media: Option<Media> = None;
    let mut flow = FrameFlow::default();
    let mut ready = false;
    loop {
        tokio::select! {
            biased;
            _=tokio_time::sleep_until(grant_deadline.monotonic().into())=>break,
            next=events.recv()=>{
                let Some(next)=next else{
                    ensure!(ready || desktop.changed() || desktop.stopped_locally(), "desktop notice unavailable");
                    break
                };
                if grant_deadline.check().is_err(){break}
                // The window latches both conditions before notifying this loop.
                if matches!(next, Observation::Stopped | Observation::DesktopChanged){break}
                send(&mut pipe,&next).await?;
                if next!=Observation::Ready{break}
                ready=true;
            }
            instruction=recv::<_,Instruction>(&mut pipe)=>{
                if grant_deadline.check().is_err(){break}
                match instruction?{
                    Instruction::Start if ready && media.is_none() && desktop.check().is_ok()=>{
                        *stage = ParticipantStage::Live;
                        media=Some(Media::start(capability,desktop.clone(),grant_deadline)?);
                    }
                    Instruction::FrameConsumed if media.is_some()=>flow.consumed()?,
                    Instruction::Input(input) if capability==Capability::ControlInput && desktop.check().is_ok()=>{
                        let Some(worker)=media.as_ref() else{break};
                        if worker.input(input).is_err(){break}
                    }
                    _=>break,
                }
            },
            bytes=async{media.as_mut().unwrap().next().await},if media.is_some() && flow.can_send()=>{
                let Some(bytes)=bytes else{
                    if let Some(stage) = media.as_ref().and_then(Media::failure) {
                        send(&mut pipe, &Observation::MediaFailed(stage)).await?;
                    }
                    break
                };
                use base64::Engine;
                let event=Observation::Frame(base64::engine::general_purpose::STANDARD.encode(bytes));
                let payload=serde_json::to_vec(&event)?;
                if grant_deadline.check().is_err() || desktop.check().is_err(){break}
                flow.submitted()?;
                tokio_time::timeout(Duration::from_millis(500),pipe.send(payload.as_slice())).await??;
            }
        }
    }
    desktop.stop();
    // Check the shared state even when the media receiver closed before the
    // window's event arrived. Stop and desktop loss must reach the service.
    if desktop.changed() {
        send(&mut pipe, &Observation::DesktopChanged).await?;
    } else if desktop.stopped_locally() {
        send(&mut pipe, &Observation::Stopped).await?;
    }
    if let Some(worker) = media {
        if worker.stop() {
            send(&mut pipe, &Observation::Released).await?
        }
    }
    Ok(())
}
