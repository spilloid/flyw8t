//! Enrollment and the long-lived agent connection.
//!
//! Jobs outlive connections. A job task reports through a channel that whichever session is
//! live drains; when no session is live, its reports are dropped and the journal (which holds
//! the latest state of every unacknowledged job) re-sends them on the next connection.

use crate::config::AgentConfig;
use crate::desktop_receipts::{self, Reporter};
use crate::identity::DeviceKey;
use crate::journal::{Accept, Journal, ScriptRef};
use crate::script::Policy;
use crate::spent::Spent;
use crate::trust::{Pin, Pinned, Trust};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use flyw8t_protocol::agent_update::{
    Release, SignedRelease, MAX_MANIFEST_BYTES, UPDATE_CHUNK_BYTES,
};
use flyw8t_protocol::messages::{
    AgentMsg, DeviceFacts, ExecOutcome, Finished, JobPhase, JobReport, NotAccepted, RefusalCode,
    ServerMsg,
};
use flyw8t_protocol::messages::{
    AgentUpdatePolicy, BackgroundTerminalPolicy, EnrollmentScope, ScriptOffer,
};
use flyw8t_protocol::trust::{key_id, Hash, KeyKind};
use flyw8t_protocol::{auth, Action, PhysicalConsoleState, MAX_MESSAGE_BYTES, PROTOCOL_VERSION};
use futures_util::{stream::FuturesUnordered, FutureExt, SinkExt, StreamExt};
use ring::rand::SecureRandom;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Jobs that may execute at once. Further offers are declined as `Busy`, not buffered.
const MAX_CONCURRENT_JOBS: usize = 2;
/// Reports buffered for the live session. Overflow is dropped; the journal re-sends.
const EVENT_BUFFER: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const INVENTORY_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Conditions under which the agent must stop trying rather than reconnect.
#[derive(Debug, thiserror::Error)]
pub enum Fatal {
    #[error("the server revoked this device's credential: {0}")]
    Revoked(String),
}

enum SessionError {
    Fatal(Fatal),
    Retry(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for SessionError {
    fn from(e: E) -> Self {
        SessionError::Retry(e.into())
    }
}

struct JobPermit {
    _slot: OwnedSemaphorePermit,
    #[cfg(windows)]
    _work: crate::service_work::WorkPermit,
}

pub struct Agent {
    cfg: AgentConfig,
    device_id: Uuid,
    key: DeviceKey,
    tls: Arc<ClientConfig>,
    journal: Journal,
    trust: Trust,
    spent: Spent,
    policy: Policy,
    device_key_id: Hash,
    slots: Arc<Semaphore>,
    running: Mutex<HashMap<Uuid, CancellationToken>>,
    events_tx: mpsc::Sender<AgentMsg>,
    events_rx: tokio::sync::Mutex<mpsc::Receiver<AgentMsg>>,
    #[cfg(windows)]
    terminal: crate::terminal::Runtime,
    #[cfg(windows)]
    work_gate: Option<crate::service_work::WorkGate>,
    started: Instant,
    /// Held for the agent's lifetime: one process per state directory (see `lock_state_dir`).
    _lock: std::fs::File,
}

impl Agent {
    pub fn new(cfg: AgentConfig) -> Result<Arc<Self>> {
        let device_id = cfg.device_id.context("agent is not enrolled")?;
        // Before the journal is read: two processes sharing one journal could each believe a
        // job is new and both run it (adversarial review finding 2).
        let lock = lock_state_dir(&cfg.state_dir)?;
        let key = DeviceKey::load(&cfg.key_path())?;
        let tls = crate::tls::client_config(cfg.ca_cert_pem.as_deref())?;
        let journal = Journal::open(&cfg.journal_dir())?;
        let trust = Trust::load(&cfg.state_dir)?;
        let spent = Spent::open(&cfg.state_dir)?;
        let policy = crate::script::load_policy(&cfg.state_dir)?;
        let device_key_id = key_id(KeyKind::Device, key.public_key());
        let (events_tx, events_rx) = mpsc::channel(EVENT_BUFFER);
        #[cfg(all(windows, target_arch = "x86_64"))]
        let work_gate = crate::service::in_dispatcher()
            .then(|| crate::service_work::WorkGate::initialize(&cfg.state_dir))
            .transpose()?;
        #[cfg(all(windows, not(target_arch = "x86_64")))]
        let work_gate = None;
        #[cfg(windows)]
        let terminal =
            crate::terminal::Runtime::new(cfg.state_dir.clone(), device_id, work_gate.clone())?;
        Ok(Arc::new(Self {
            cfg,
            device_id,
            key,
            tls,
            journal,
            trust,
            spent,
            policy,
            device_key_id,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
            running: Mutex::new(HashMap::new()),
            events_tx,
            events_rx: tokio::sync::Mutex::new(events_rx),
            #[cfg(windows)]
            terminal,
            #[cfg(windows)]
            work_gate,
            started: Instant::now(),
            _lock: lock,
        }))
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    fn recover_enrollment_scope(&self, scope: EnrollmentScope) -> Result<()> {
        if self.cfg.enrollment_scope.is_some() {
            return Ok(());
        }
        anyhow::ensure!(
            self.trust
                .lock()
                .as_ref()
                .is_none_or(|pinned| pinned.organization_id == scope.organization_id),
            "the original enrollment scope conflicts with the locally pinned organization"
        );
        // The agent holds the state directory lock. Read back the file so reconnects leave a
        // scope already recovered by this process untouched.
        let mut cfg = AgentConfig::load(&self.cfg.state_dir)?;
        anyhow::ensure!(
            cfg.device_id == Some(self.device_id) && cfg.server_url == self.cfg.server_url,
            "agent configuration changed since the service started"
        );
        if cfg.enrollment_scope.is_none() {
            cfg.enrollment_scope = Some(scope);
            cfg.save()?;
        }
        Ok(())
    }

    /// Stay connected until `shutdown`, reconnecting with capped, jittered backoff.
    pub async fn run(self: &Arc<Self>, shutdown: CancellationToken) -> Result<(), Fatal> {
        let mut backoff = Duration::from_secs(1);
        loop {
            let began = Instant::now();
            match self.session(&shutdown, None).await {
                Ok(()) => tracing::info!("session ended"),
                Err(SessionError::Fatal(f)) => {
                    #[cfg(windows)]
                    self.terminal.stop(true);
                    return Err(f);
                }
                Err(SessionError::Retry(e)) => {
                    tracing::warn!(error = %format!("{e:#}"), "session failed")
                }
            }
            if shutdown.is_cancelled() {
                #[cfg(windows)]
                self.terminal.stop(false);
                return Ok(());
            }
            if began.elapsed() > MAX_BACKOFF {
                backoff = Duration::from_secs(1);
            }
            let delay = backoff + jitter(backoff / 2);
            tracing::info!(delay_ms = delay.as_millis() as u64, "reconnecting");
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = shutdown.cancelled() => {
                    #[cfg(windows)]
                    self.terminal.stop(false);
                    return Ok(());
                }
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// One connection, from handshake until `stop`, a server close, or an error. Public so
    /// tests can drive disconnect/reconnect deterministically.
    pub async fn run_session(self: &Arc<Self>, stop: &CancellationToken) -> Result<()> {
        self.run_session_with_receipts(stop, None).await
    }

    /// A local desktop provider can request an evidence channel for this
    /// socket. Ordinary service sessions advertise no desktop capability.
    pub async fn run_session_with_receipts(
        self: &Arc<Self>,
        stop: &CancellationToken,
        provider: Option<oneshot::Sender<Reporter>>,
    ) -> Result<()> {
        match self.session(stop, provider).await {
            Ok(()) => Ok(()),
            Err(SessionError::Fatal(f)) => {
                #[cfg(windows)]
                self.terminal.stop(true);
                Err(f.into())
            }
            Err(SessionError::Retry(e)) => Err(e),
        }
    }

    async fn session(
        self: &Arc<Self>,
        stop: &CancellationToken,
        provider: Option<oneshot::Sender<Reporter>>,
    ) -> Result<(), SessionError> {
        let url = self.cfg.ws_url()?;
        let mut ws = connect(&url, self.tls.clone()).await?;

        let nonce = expect_challenge(&mut ws).await?;
        let mut capabilities: Vec<_> = crate::CAPABILITIES.iter().map(|c| c.to_string()).collect();
        #[cfg(all(windows, target_arch = "x86_64"))]
        let native = crate::desktop_live::available(&self.cfg);
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let native = false;
        #[cfg(all(windows, target_arch = "x86_64"))]
        let authority = self
            .cfg
            .enrollment_scope
            .as_ref()
            .filter(|_| native)
            .map(|scope| {
                crate::desktop_policy::desktop_authority(
                    &self.cfg.state_dir,
                    scope.organization_id,
                    self.device_id,
                )
            })
            .unwrap_or(crate::desktop_policy::DesktopAuthority::Unavailable);
        if native {
            #[cfg(all(windows, target_arch = "x86_64"))]
            {
                authority.advertise(&mut capabilities);
                if cfg!(feature = "sign-in-console")
                    && matches!(
                        authority,
                        crate::desktop_policy::DesktopAuthority::Pinned(_)
                    )
                {
                    capabilities.push(flyw8t_protocol::desktop::CAP_SIGN_IN.to_string());
                }
            }
            capabilities.push(flyw8t_protocol::desktop::CAP_DESKTOP_LIVE.to_string());
            capabilities.push(flyw8t_protocol::desktop::CAP_CONSOLE_STATE.to_string());
            capabilities.push(flyw8t_protocol::desktop::CAP_DESKTOP_PROMPT_OUTCOME.to_string());
        }
        if native || provider.is_some() {
            capabilities.push(flyw8t_protocol::desktop::CAP_DESKTOP_RECEIPTS.to_string());
        }
        #[cfg(windows)]
        if crate::terminal::signed_in_available() {
            capabilities.push(flyw8t_protocol::terminal::CAP_SIGNED_IN_TERMINAL.to_string());
        }
        send(
            &mut ws,
            &AgentMsg::Authenticate {
                protocol_version: PROTOCOL_VERSION,
                device_id: self.device_id,
                signature: self
                    .key
                    .sign_b64(&auth::auth_message(&nonce, self.device_id)),
                agent_version: crate::AGENT_VERSION.to_string(),
                physical_console_check: cfg!(windows),
                capabilities,
            },
        )
        .await?;
        let (heartbeat_secs, organization_id, enrollment_scope) =
            match recv(&mut ws, HANDSHAKE_TIMEOUT).await? {
                ServerMsg::Welcome {
                    device_id,
                    heartbeat_secs,
                    organization_id,
                    enrollment_scope,
                } if device_id == self.device_id => (
                    heartbeat_secs.clamp(5, 300),
                    organization_id,
                    enrollment_scope,
                ),
                ServerMsg::Refused { code, message } => return Err(refusal(code, message)),
                other => {
                    return Err(anyhow::anyhow!("unexpected handshake reply: {other:?}").into())
                }
            };
        tracing::info!(device_id = %self.device_id, "connected");
        #[cfg(all(windows, target_arch = "x86_64"))]
        if crate::service::in_dispatcher() {
            if let Err(error) = crate::update_install::record_reconnect(self.device_id) {
                tracing::warn!(%error, "could not record updater reconnect evidence");
            }
        }

        // Exclusive use of the event stream for this session. Anything buffered while
        // disconnected is stale; the journal snapshot below supersedes it.
        let mut events = self.events_rx.lock().await;
        if let Some(scope) = enrollment_scope {
            if Some(scope.organization_id) != organization_id {
                tracing::warn!("the server returned inconsistent enrollment organization IDs");
            } else if let Err(error) = self.recover_enrollment_scope(scope) {
                tracing::warn!(%error, "could not record the original enrollment scope");
            }
        }
        while events.try_recv().is_ok() {}

        // A pinned agent asks for any trust-list versions after the one it holds.
        if let Some(p) = self.trust.get() {
            send(
                &mut ws,
                &AgentMsg::TrustRequest {
                    after: Some(p.head.list.version),
                },
            )
            .await?;
        }
        let inventory = tokio::task::spawn_blocking(crate::collect::inventory).await?;
        send(&mut ws, &AgentMsg::Inventory(Box::new(inventory))).await?;
        for report in self.journal.unreported() {
            send(&mut ws, &AgentMsg::Job(report)).await?;
        }

        let (reporter, mut desktop_rx) = desktop_receipts::channel();
        if let Some(provider) = provider {
            let _ = provider.send(reporter);
        } else {
            drop(reporter);
        }
        let heartbeat = Duration::from_secs(heartbeat_secs.into());
        let mut heartbeat_tick = tokio::time::interval(heartbeat);
        let mut inventory_tick = tokio::time::interval(INVENTORY_INTERVAL);
        inventory_tick.tick().await;
        #[cfg(all(windows, test, feature = "desktop-pilot"))]
        let mut preview: Option<crate::winlogon_probe::Preview> = None;
        #[cfg(all(windows, target_arch = "x86_64"))]
        let mut desktop = crate::desktop_live::Desktop::new(
            &self.cfg,
            self.device_id,
            organization_id,
            native,
            authority,
        );
        let mut last_heard = Instant::now();
        // Observations belong only to this socket. A stalled check must not hold
        // up heartbeats or build a queue, including across a reconnect.
        let mut checks = FuturesUnordered::new();
        // Terminal output cannot displace durable job reports. This reply channel
        // belongs to only this authenticated socket, so dropping its receiver also
        // disarms the writer without destroying the Windows process.
        let (terminal_tx, mut terminal_rx) = mpsc::channel::<AgentMsg>(32);
        #[cfg(not(windows))]
        drop(terminal_tx);

        loop {
            tokio::select! {
                _ = stop.cancelled() => {
                    let _ = ws.close(None).await;
                    return Ok(());
                }
                incoming = ws.next() => {
                    let Some(frame) = incoming else { return Err(anyhow::anyhow!("server closed the connection").into()) };
                    let frame = frame?;
                    last_heard = Instant::now();
                    let text = match frame {
                        Message::Text(t) => t,
                        Message::Close(_) => return Err(anyhow::anyhow!("server closed the connection").into()),
                        _ => continue,
                    };
                    let msg: ServerMsg = serde_json::from_str(text.as_str()).context("malformed server message")?;
                    match msg {
                        #[cfg(all(windows,test,feature="desktop-pilot"))]
                        ServerMsg::DesktopPilot { grant, signature } => {
                            use flyw8t_protocol::desktop::EndpointReport;
                            let binding = grant.binding;
                            let mut session = crate::winlogon_probe::Preview::begin(
                                self.device_id, *grant, &signature,
                            )?;
                            let frame = session.capture(binding, 0, false).await?;
                            send(&mut ws, &AgentMsg::DesktopPilotFrame {
                                binding, escaped: false, sequence: 0, frame: Box::new(frame),
                            }).await?;
                            send(&mut ws, &AgentMsg::DesktopReceipt {
                                binding, report: EndpointReport::FirstFrameSent,
                            }).await?;
                            preview = Some(session);
                        }
                        #[cfg(all(windows, test, feature = "desktop-pilot"))]
                        ServerMsg::DesktopPilotNext { binding, sequence, escape } => {
                            use flyw8t_protocol::desktop::{EndReason, EndpointReport};
                            let session = preview.as_mut().context("no authorized preview")?;
                            let frame = session.capture(binding, sequence, escape).await?;
                            send(&mut ws, &AgentMsg::DesktopPilotFrame {
                                binding, escaped: escape, sequence, frame: Box::new(frame),
                            }).await?;
                            if sequence == 7 {
                                drop(preview.take());
                                send(&mut ws, &AgentMsg::DesktopReceipt {
                                    binding, report: EndpointReport::Ended(EndReason::WorkerExited),
                                }).await?;
                                // Give the lab observer time to commit and recheck the same socket.
                                tokio::time::sleep(Duration::from_secs(3)).await;
                                let _ = ws.close(None).await;
                                return Ok(());
                            }
                        }
                        #[cfg(all(windows, test, feature = "desktop-pilot"))]
                        ServerMsg::DesktopPilotStop { binding } => {
                            use flyw8t_protocol::desktop::{EndReason, EndpointReport};
                            // Workers finish before we read another pull. The binding check
                            // prevents a late cancellation from closing another attempt.
                            if preview.as_ref().is_some_and(|session| session.matches(binding)) {
                                drop(preview.take());
                                send(&mut ws, &AgentMsg::DesktopReceipt {
                                    binding, report: EndpointReport::Ended(EndReason::Revoked),
                                }).await?;
                                let _ = ws.close(None).await;
                                return Ok(());
                            }
                        }
                        #[cfg(all(windows,target_arch="x86_64"))]
                        command @ (ServerMsg::DesktopPolicy{..} | ServerMsg::DesktopOpen{..} | ServerMsg::DesktopInput{..} | ServerMsg::DesktopKeepAlive{..})=>{
                            if let Some(reply)=desktop.command(command) {send(&mut ws,&reply).await?;}
                        }
                        ServerMsg::CheckPhysicalConsole { request_id } => {
                            if checks.is_empty() {
                                checks.push(async move {
                                    let state = crate::physical_console::check().await;
                                    AgentMsg::PhysicalConsoleStatus { request_id, state }
                                }.boxed());
                            } else {
                                let reply = AgentMsg::PhysicalConsoleStatus {
                                    request_id,
                                    state: PhysicalConsoleState::Unavailable,
                                };
                                send(&mut ws, &reply).await?;
                            }
                        }
                        ServerMsg::CheckBackgroundTerminalPolicy { request_id } => {
                            if checks.is_empty() {
                                #[cfg(windows)]
                                let (state_dir, device) = (self.cfg.state_dir.clone(), self.device_id);
                                checks.push(async move {
                                    #[cfg(windows)]
                                    let (policy, agent_account) = tokio::task::spawn_blocking(move || {
                                        (
                                            crate::terminal::read_background_policy(&state_dir, device),
                                            crate::runner::current_windows_execution_account(),
                                        )
                                    }).await.unwrap_or((BackgroundTerminalPolicy::Unavailable, None));
                                    #[cfg(not(windows))]
                                    let (policy, agent_account) = (
                                        BackgroundTerminalPolicy::Unavailable,
                                        crate::runner::current_windows_execution_account(),
                                    );
                                    AgentMsg::BackgroundTerminalPolicyStatus { request_id, policy, agent_account }
                                }.boxed());
                            } else {
                                let reply = AgentMsg::BackgroundTerminalPolicyStatus {
                                    request_id,
                                    policy: BackgroundTerminalPolicy::Unavailable,
                                    agent_account: None,
                                };
                                send(&mut ws, &reply).await?;
                            }
                        }
                        #[cfg(windows)]
                        ServerMsg::BackgroundTerminal { session_id, command } => {
                            if !self.terminal.submit(session_id, command, terminal_tx.clone()) {
                                return Err(anyhow::anyhow!("background terminal command queue unavailable").into());
                            }
                        }
                        other => {
                            for reply in self.handle(other)? {
                                send(&mut ws, &reply).await?;
                            }
                        }
                    }
                }
                replies=async {
                    #[cfg(all(windows,target_arch="x86_64"))]
                    { desktop.next().await }
                    #[cfg(not(all(windows,target_arch="x86_64")))]
                    { std::future::pending::<Vec<AgentMsg>>().await }
                } => {
                    for reply in replies {send(&mut ws,&reply).await?;}
                }
                Some(reply) = checks.next(), if !checks.is_empty() => {
                    send(&mut ws, &reply).await?;
                }
                Some(event) = events.recv() => send(&mut ws, &event).await?,
                Some(event) = terminal_rx.recv() => send(&mut ws, &event).await?,
                Some((binding, report)) = desktop_rx.recv() => {
                    send(&mut ws, &AgentMsg::DesktopReceipt { binding, report }).await?;
                }
                _ = heartbeat_tick.tick() => {
                    if last_heard.elapsed() > heartbeat * 3 {
                        return Err(anyhow::anyhow!("server silent for {:?}", last_heard.elapsed()).into());
                    }
                    let running_jobs = self.running.lock().unwrap().len() as u32;
                    send(&mut ws, &AgentMsg::Heartbeat {
                        agent_version: crate::AGENT_VERSION.to_string(),
                        uptime_secs: self.started.elapsed().as_secs(),
                        running_jobs,
                    }).await?;
                    ws.send(Message::Ping(Vec::new().into())).await?;
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    if let Some(gate) = self.work_gate.as_ref().filter(|_| !stop.is_cancelled()) {
                        crate::update_install::consider_update(&self.cfg, self.device_id, gate.clone(), stop.clone());
                    }
                    if let Err(e) = self.journal.prune() {
                        tracing::warn!(error = %format!("{e:#}"), "journal prune failed");
                    }
                    // A final report can be dropped on a live session (bounded event buffer).
                    // Re-send every unacknowledged one; the server stores each idempotently.
                    for report in self.journal.unreported() {
                        if matches!(report.phase, JobPhase::Finished(_)) {
                            send(&mut ws, &AgentMsg::Job(report)).await?;
                        }
                    }
                }
                _ = inventory_tick.tick() => {
                    let inventory = tokio::task::spawn_blocking(crate::collect::inventory).await?;
                    send(&mut ws, &AgentMsg::Inventory(Box::new(inventory))).await?;
                }
            }
        }
    }

    /// React to one server message; returns immediate replies.
    fn handle(self: &Arc<Self>, msg: ServerMsg) -> Result<Vec<AgentMsg>, SessionError> {
        Ok(match msg {
            ServerMsg::JobOffer {
                job_id,
                action,
                timeout_secs,
            } => vec![AgentMsg::Job(self.on_offer(job_id, action, timeout_secs))],
            ServerMsg::ScriptOffer(offer) => vec![AgentMsg::Job(self.on_script_offer(*offer))],
            ServerMsg::JobCancel { job_id } => self
                .on_cancel(job_id)?
                .into_iter()
                .map(AgentMsg::Job)
                .collect(),
            ServerMsg::ReportAck { job_id } => {
                self.journal.mark_acked(job_id)?;
                vec![]
            }
            ServerMsg::TrustUpdate { versions } => {
                match self.trust.update(&versions) {
                    Ok(Some(v)) => tracing::info!(version = v, "trust list held"),
                    Ok(None) => {
                        tracing::warn!("trust versions offered to an agent that is not pinned")
                    }
                    // Refused and kept as it was: the server cannot extend or wind back what this agent trusts.
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "refused trust-list update")
                    }
                }
                vec![]
            }
            ServerMsg::Refused { code, message } => return Err(refusal(code, message)),
            other => {
                tracing::warn!(?other, "ignoring unexpected server message");
                vec![]
            }
        })
    }

    fn admit_job(&self) -> Result<JobPermit, NotAccepted> {
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| NotAccepted::Busy)?;
        #[cfg(windows)]
        let work = crate::service_work::WorkGate::admit(self.work_gate.as_ref())
            .map_err(|error| {
                tracing::error!(%error, "could not reserve Windows service work");
                NotAccepted::StorageError
            })?
            .ok_or(NotAccepted::Busy)?;
        Ok(JobPermit {
            _slot: slot,
            #[cfg(windows)]
            _work: work,
        })
    }

    fn on_offer(self: &Arc<Self>, job_id: Uuid, action: Action, timeout_secs: u32) -> JobReport {
        let not_accepted = |reason| JobReport {
            job_id,
            phase: JobPhase::NotAccepted { reason },
        };
        // Duplicate delivery: report what we already know, never run again.
        if let Some(entry) = self.journal.get(job_id) {
            tracing::info!(%job_id, "duplicate offer; re-sending known state");
            return entry.report();
        }
        if action.validate().is_err() {
            return not_accepted(NotAccepted::InvalidParams);
        }
        let permit = match self.admit_job() {
            Ok(permit) => permit,
            Err(reason) => return not_accepted(reason),
        };
        let timeout =
            Duration::from_secs(timeout_secs.clamp(1, action.info().max_timeout_secs).into());
        match self.journal.accept(job_id, &action, timeout_secs) {
            Ok(Accept::New) => {}
            Ok(Accept::Known(entry)) => return entry.report(),
            Err(e) => {
                tracing::error!(%job_id, error = %format!("{e:#}"), "could not journal job; declining it");
                return not_accepted(NotAccepted::StorageError);
            }
        }
        let token = CancellationToken::new();
        self.running.lock().unwrap().insert(job_id, token.clone());
        let agent = Arc::clone(self);
        tokio::spawn(async move {
            agent.run_job(job_id, action, timeout, token).await;
            drop(permit);
        });
        JobReport {
            job_id,
            phase: JobPhase::Accepted,
        }
    }

    fn on_script_offer(self: &Arc<Self>, offer: ScriptOffer) -> JobReport {
        let job_id = offer.job_id;
        if let Some(entry) = self.journal.get(job_id) {
            tracing::info!(%job_id, "duplicate script offer; re-sending known state");
            return entry.report();
        }
        let script = ScriptRef {
            script_id: offer.revision.script_id,
            revision: offer.revision.revision,
            content_hash: offer.revision.content_hash(),
        };
        // Checked when it arrives, so a bad job is refused at once; checked again just before it starts.
        let first = {
            let g = self.trust.lock();
            crate::script::check(
                g.as_ref(),
                &self.device_key_id,
                &self.policy,
                &offer,
                unix_now(),
                &self.spent,
            )
        };
        let refuse = |why: String| {
            tracing::warn!(%job_id, reason = %why, "script refused");
            let refusal = not_run(ExecOutcome::Failed {
                error: format!("refused, nothing ran: {why}"),
            });
            match self
                .journal
                .refuse_script(job_id, script.clone(), offer.timeout_secs, refusal)
            {
                Ok(report) => report,
                Err(_) => JobReport {
                    job_id,
                    phase: JobPhase::NotAccepted {
                        reason: NotAccepted::StorageError,
                    },
                },
            }
        };
        if let Err(why) = first {
            return refuse(why);
        }
        let permit = match self.admit_job() {
            Ok(permit) => permit,
            Err(reason) => {
                return JobReport {
                    job_id,
                    phase: JobPhase::NotAccepted { reason },
                }
            }
        };
        match self
            .journal
            .accept_script(job_id, script, offer.timeout_secs)
        {
            Ok(Accept::New) => {}
            Ok(Accept::Known(entry)) => return entry.report(),
            Err(e) => {
                tracing::error!(%job_id, error = %format!("{e:#}"), "could not journal script job; declining it");
                return JobReport {
                    job_id,
                    phase: JobPhase::NotAccepted {
                        reason: NotAccepted::StorageError,
                    },
                };
            }
        }
        let token = CancellationToken::new();
        self.running.lock().unwrap().insert(job_id, token.clone());
        let agent = Arc::clone(self);
        tokio::spawn(async move {
            agent.run_script(offer, token).await;
            drop(permit);
        });
        JobReport {
            job_id,
            phase: JobPhase::Accepted,
        }
    }

    /// Admission in the ADR's order, under the trust lock: check again, spend the authorization, advance the clock
    /// mark, record `Started`; then release the lock and start the interpreter.
    async fn run_script(self: &Arc<Self>, offer: ScriptOffer, token: CancellationToken) {
        let job_id = offer.job_id;
        let at = OffsetDateTime::now_utc();
        let admitted = {
            let g = self.trust.lock();
            let now = unix_now();
            match crate::script::check(
                g.as_ref(),
                &self.device_key_id,
                &self.policy,
                &offer,
                now,
                &self.spent,
            ) {
                Err(why) => Err(format!("refused, nothing ran: {why}")),
                Ok(a) => {
                    let spent = if a.class.needs_run_signature() {
                        self.spent
                            .spend(offer.deployment_id, job_id)
                            .map_err(|e| format!("refused, nothing ran: {e:#}"))
                    } else {
                        Ok(())
                    };
                    spent
                        .and_then(|_| {
                            self.spent
                                .advance(now)
                                .map_err(|e| format!("refused, nothing ran: {e:#}"))
                        })
                        .and_then(|_| {
                            if token.is_cancelled() {
                                return Err("cancelled before it started".into());
                            }
                            self.journal
                                .mark_started(job_id, at)
                                .map_err(|e| format!("could not record start: {e:#}"))
                        })
                        .map(|_| a)
                }
            }
        };
        let report = match admitted {
            Err(why) => not_run(if why.starts_with("cancelled") {
                ExecOutcome::Cancelled { started: false }
            } else if why.starts_with("could not record start") {
                ExecOutcome::NotStarted { reason: why }
            } else {
                ExecOutcome::Failed { error: why }
            }),
            Ok(a) => {
                self.emit(JobReport {
                    job_id,
                    phase: JobPhase::Started { at },
                });
                tracing::info!(%job_id, script = %offer.revision.script_id, revision = offer.revision.revision, "running script");
                let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let flag = cancel.clone();
                let watch = token.clone();
                let watcher = tokio::spawn(async move {
                    watch.cancelled().await;
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                });
                let state_dir = self.cfg.state_dir.clone();
                let source = offer.revision.source.clone();
                let report = tokio::task::spawn_blocking(move || {
                    crate::runner::run(
                        crate::runner::Run {
                            state_dir: &state_dir,
                            job_id,
                            source: &source,
                            values: a.values,
                            secrets: a.secrets,
                            timeout: Duration::from_secs(a.timeout_secs),
                            cancel,
                        },
                        at,
                    )
                })
                .await
                .unwrap_or_else(|e| {
                    not_run(ExecOutcome::Interrupted {
                        reason: format!("the runner failed: {e}"),
                    })
                });
                watcher.abort();
                report
            }
        };
        self.journal.finish_when_writable(job_id, &report).await;
        self.running.lock().unwrap().remove(&job_id);
        self.emit(JobReport {
            job_id,
            phase: JobPhase::Finished(Box::new(report)),
        });
    }

    async fn run_job(
        &self,
        job_id: Uuid,
        action: Action,
        timeout: Duration,
        token: CancellationToken,
    ) {
        let at = OffsetDateTime::now_utc();
        let report = if token.is_cancelled() {
            not_run(ExecOutcome::Cancelled { started: false })
        } else if let Err(e) = self.journal.mark_started(job_id, at) {
            // Without a durable start record a crash could hide that this ran, so it must not run.
            not_run(ExecOutcome::NotStarted {
                reason: format!("could not record start: {e:#}"),
            })
        } else {
            self.emit(JobReport {
                job_id,
                phase: JobPhase::Started { at },
            });
            tracing::info!(%job_id, action = action.name(), "running");
            crate::executor::execute(&action, timeout, token, at).await
        };
        self.journal.finish_when_writable(job_id, &report).await;
        self.running.lock().unwrap().remove(&job_id);
        self.emit(JobReport {
            job_id,
            phase: JobPhase::Finished(Box::new(report)),
        });
    }

    fn on_cancel(&self, job_id: Uuid) -> Result<Option<JobReport>> {
        if let Some(token) = self.running.lock().unwrap().get(&job_id) {
            token.cancel();
            return Ok(None); // the job task reports its own end
        }
        let entry = match self.journal.get(job_id) {
            Some(e) => e,
            None => self.journal.cancel_unknown(job_id)?,
        };
        Ok(Some(entry.report()))
    }

    fn emit(&self, report: JobReport) {
        // Dropped when no session is draining; the journal re-sends on reconnect.
        let _ = self.events_tx.try_send(AgentMsg::Job(report));
    }
}

fn unix_now() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

fn not_run(outcome: ExecOutcome) -> Finished {
    Finished {
        outcome,
        started_at: None,
        finished_at: OffsetDateTime::now_utc(),
        stdout: None,
        stderr: None,
        structured: None,
    }
}

fn refusal(code: RefusalCode, message: String) -> SessionError {
    match code {
        RefusalCode::Revoked => SessionError::Fatal(Fatal::Revoked(message)),
        other => SessionError::Retry(anyhow::anyhow!(
            "server refused connection ({other:?}): {message}"
        )),
    }
}

/// Ask for the whole trust chain before authenticating, and verify it against `pin`.
async fn fetch_chain(ws: &mut Ws, pin: &Pin) -> Result<Pinned> {
    send(ws, &AgentMsg::TrustRequest { after: None }).await?;
    match recv(ws, HANDSHAKE_TIMEOUT).await.map_err(session_err)? {
        ServerMsg::TrustUpdate { versions } => pin.verify(&versions),
        ServerMsg::Refused { message, .. } => bail!("the server refused: {message}"),
        other => bail!("expected the trust chain, got {other:?}"),
    }
}

/// Enroll this device with a one-time token. Generates the device key, proves possession of
/// it, and persists identity only once the server confirms. With `pin`, the server's trust chain must verify
/// against the fingerprint before the device key is sent, and the organization the server enrolls it into must
/// be the one given (ADR-0015 section 3); otherwise nothing is stored.
pub async fn enroll(
    mut cfg: AgentConfig,
    token: &str,
    pin: Option<Pin>,
) -> Result<(Uuid, String, Option<Pinned>)> {
    if cfg.device_id.is_some() || cfg.key_path().exists() {
        bail!(
            "{} already holds an enrolled identity; preserve its identity and job history and follow docs/deployment.md#existing-test-enrollment when moving it to another server",
            cfg.state_dir.display()
        );
    }
    let key = DeviceKey::generate()?;
    let tls = crate::tls::client_config(cfg.ca_cert_pem.as_deref())?;
    let mut ws = connect(&cfg.ws_url()?, tls).await?;
    let nonce = expect_challenge(&mut ws).await.map_err(session_err)?;
    let pinned = match &pin {
        Some(p) => Some(fetch_chain(&mut ws, p).await?),
        None => None,
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, token.trim().as_bytes());
    send(
        &mut ws,
        &AgentMsg::Enroll {
            protocol_version: PROTOCOL_VERSION,
            token: token.trim().to_string(),
            public_key: key.public_key_b64(),
            signature: key.sign_b64(&auth::enroll_message(
                &nonce,
                key.public_key(),
                digest.as_ref(),
            )),
            facts: DeviceFacts {
                hostname: sysinfo::System::host_name().unwrap_or_default(),
                os_family: std::env::consts::OS.to_string(),
                agent_version: crate::AGENT_VERSION.to_string(),
            },
        },
    )
    .await?;
    match recv(&mut ws, HANDSHAKE_TIMEOUT)
        .await
        .map_err(session_err)?
    {
        ServerMsg::Enrolled {
            device_id,
            organization,
            organization_id,
            enrollment_scope,
        } => {
            anyhow::ensure!(
                enrollment_scope.is_none_or(|scope| Some(scope.organization_id) == organization_id),
                "the server returned inconsistent enrollment organization IDs"
            );
            if let Some(p) = &pinned {
                if organization_id != Some(p.organization_id) {
                    bail!(
                        "the server enrolled this device into organization {organization:?} ({}), not {} as given: nothing was saved. Retire device {device_id} in the console.",
                        organization_id.map_or("no id".into(), |o| o.to_string()),
                        p.organization_id
                    );
                }
            }
            std::fs::create_dir_all(&cfg.state_dir)?;
            key.save(&cfg.key_path())?;
            if let Some(p) = &pinned {
                crate::trust::store(&cfg.state_dir, p)?;
            }
            cfg.device_id = Some(device_id);
            cfg.enrollment_scope = enrollment_scope;
            cfg.save()?;
            let _ = ws.close(None).await;
            Ok((device_id, organization, pinned))
        }
        ServerMsg::Refused { message, .. } => bail!("enrollment refused: {message}"),
        other => bail!("unexpected enrollment reply: {other:?}"),
    }
}

/// Pin an agent enrolled before ADR-0015 (`flyw8t-agent trust pin`): verify the server's chain against the
/// fingerprint, authenticate, and check the organization the server has this device in against the one given.
/// Holds the state-folder lock, so the service must be stopped.
pub async fn trust_pin(cfg: AgentConfig, pin: Pin) -> Result<Pinned> {
    let device_id = cfg.device_id.context("agent is not enrolled")?;
    let _lock = lock_state_dir(&cfg.state_dir)
        .context("stop the flyw8t-agent service first: it holds the state folder")?;
    let key = DeviceKey::load(&cfg.key_path())?;
    let tls = crate::tls::client_config(cfg.ca_cert_pem.as_deref())?;
    let mut ws = connect(&cfg.ws_url()?, tls).await?;
    let nonce = expect_challenge(&mut ws).await.map_err(session_err)?;
    let pinned = fetch_chain(&mut ws, &pin).await?;
    send(
        &mut ws,
        &AgentMsg::Authenticate {
            protocol_version: PROTOCOL_VERSION,
            device_id,
            signature: key.sign_b64(&auth::auth_message(&nonce, device_id)),
            agent_version: crate::AGENT_VERSION.to_string(),
            physical_console_check: false,
            capabilities: vec![],
        },
    )
    .await?;
    match recv(&mut ws, HANDSHAKE_TIMEOUT)
        .await
        .map_err(session_err)?
    {
        ServerMsg::Welcome {
            organization_id, ..
        } => {
            let _ = ws.close(None).await;
            if organization_id != Some(pin.organization_id) {
                bail!(
                    "the server has this device in organization {}, not {} as given: nothing was pinned",
                    organization_id.map_or("(not said)".into(), |o| o.to_string()),
                    pin.organization_id
                );
            }
            crate::trust::store(&cfg.state_dir, &pinned)?;
            Ok(pinned)
        }
        ServerMsg::Refused { message, .. } => bail!("the server refused: {message}"),
        other => bail!("unexpected reply: {other:?}"),
    }
}

fn session_err(e: SessionError) -> anyhow::Error {
    match e {
        SessionError::Fatal(f) => f.into(),
        SessionError::Retry(e) => e,
    }
}

/// Update bytes authenticated with an independently provisioned release key. Windows
/// staging still applies native Authenticode, fallback, and service policy checks.
pub struct DownloadedUpdate {
    pub manifest: SignedRelease,
    pub artifact: Vec<u8>,
}

/// Fetch the one approved Windows release from the existing authenticated enrollment origin.
pub async fn fetch_approved_windows_update(
    cfg: &AgentConfig,
    installed_version: &str,
    trusted_key: &[u8; 32],
) -> Result<Option<DownloadedUpdate>> {
    fetch_approved_windows_update_when(cfg, installed_version, trusted_key, |_| Ok(true)).await
}

pub(crate) async fn fetch_approved_windows_update_when(
    cfg: &AgentConfig,
    installed_version: &str,
    trusted_key: &[u8; 32],
    accept: impl FnOnce(&Release) -> Result<bool>,
) -> Result<Option<DownloadedUpdate>> {
    let device_id = cfg.device_id.context("agent is not enrolled")?;
    let key = DeviceKey::load(&cfg.key_path())?;
    let tls = crate::tls::client_config(cfg.ca_cert_pem.as_deref())?;
    let mut ws = connect(&cfg.ws_url()?, tls).await?;
    let nonce = expect_challenge(&mut ws).await.map_err(session_err)?;
    let message = auth::agent_update_bundle_message(&nonce, device_id, installed_version);
    send(
        &mut ws,
        &AgentMsg::AgentUpdateBundleRequest {
            protocol_version: PROTOCOL_VERSION,
            device_id,
            installed_version: installed_version.into(),
            signature: key.sign_b64(&message),
        },
    )
    .await?;
    let manifest = match recv(&mut ws, HANDSHAKE_TIMEOUT)
        .await
        .map_err(session_err)?
    {
        ServerMsg::AgentUpdateBundle {
            manifest: Some(manifest),
        } => manifest,
        ServerMsg::AgentUpdateBundle { manifest: None } => return Ok(None),
        ServerMsg::Refused { code, message } => return Err(session_err(refusal(code, message))),
        _ => bail!("the enrolled server did not return an approved agent release"),
    };
    ensure!(
        serde_json::to_vec(&manifest)?.len() <= MAX_MANIFEST_BYTES,
        "update manifest exceeds the size limit"
    );
    manifest.verify_newer_metadata(trusted_key, installed_version)?;
    if !accept(&manifest.release)? {
        return Ok(None);
    }
    send(
        &mut ws,
        &AgentMsg::AgentUpdateBundleAccept {
            candidate: manifest.release.clone(),
        },
    )
    .await?;
    let Some(artifact) = read_update_bytes(&mut ws, manifest.release.size_bytes as usize).await?
    else {
        return Ok(None);
    };
    manifest.verify(trusted_key, installed_version, &artifact)?;
    Ok(Some(DownloadedUpdate { manifest, artifact }))
}

async fn read_update_bytes(ws: &mut Ws, size: usize) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(size);
    tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(frame) = ws.next().await {
            match frame? {
                Message::Binary(chunk) => {
                    ensure!(
                        !chunk.is_empty()
                            && chunk.len() <= UPDATE_CHUNK_BYTES
                            && chunk.len() <= size - bytes.len(),
                        "unexpected update artifact chunk size"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                Message::Text(text) => match serde_json::from_str::<ServerMsg>(text.as_str())? {
                    ServerMsg::AgentUpdateBundleComplete => {
                        ensure!(bytes.len() == size, "update ended before the signed size");
                        return Ok(Some(bytes));
                    }
                    ServerMsg::AgentUpdateBundle { manifest: None } if bytes.is_empty() => {
                        return Ok(None)
                    }
                    ServerMsg::Refused { code, message } => {
                        return Err(session_err(refusal(code, message)))
                    }
                    _ => bail!("unexpected response while downloading the approved update"),
                },
                Message::Ping(_) | Message::Pong(_) => {}
                _ => bail!("unexpected frame while downloading the approved update"),
            }
        }
        bail!("update ended before the completion message")
    })
    .await
    .context("approved agent release transfer timed out")?
}

/// Read effective fleet policy for a locally verified candidate over a one-shot connection.
pub async fn observe_update_policy(
    cfg: &AgentConfig,
    candidate: Release,
) -> Result<AgentUpdatePolicy> {
    let device_id = cfg.device_id.context("agent is not enrolled")?;
    let key = DeviceKey::load(&cfg.key_path())?;
    let tls = crate::tls::client_config(cfg.ca_cert_pem.as_deref())?;
    let mut ws = connect(&cfg.ws_url()?, tls).await?;
    let nonce = expect_challenge(&mut ws).await.map_err(session_err)?;
    let message = auth::agent_update_policy_message(&nonce, device_id, &candidate);
    send(
        &mut ws,
        &AgentMsg::AgentUpdatePolicyRequest {
            protocol_version: PROTOCOL_VERSION,
            device_id,
            signature: key.sign_b64(&message),
            candidate,
        },
    )
    .await?;
    match recv(&mut ws, HANDSHAKE_TIMEOUT)
        .await
        .map_err(session_err)?
    {
        ServerMsg::AgentUpdatePolicyResult { policy } => Ok(policy),
        ServerMsg::Refused { code, message } => Err(session_err(refusal(code, message))),
        _ => bail!("the enrolled server did not return an agent update policy"),
    }
}

async fn connect(url: &str, tls: Arc<ClientConfig>) -> Result<Ws> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_MESSAGE_BYTES));
    let (ws, _) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async_tls_with_config(
            url,
            Some(config),
            false,
            Some(tokio_tungstenite::Connector::Rustls(tls)),
        ),
    )
    .await
    .context("connect timed out")?
    .with_context(|| format!("connecting to {url}"))?;
    Ok(ws)
}

async fn expect_challenge(ws: &mut Ws) -> Result<Vec<u8>, SessionError> {
    match recv(ws, HANDSHAKE_TIMEOUT).await? {
        ServerMsg::Challenge {
            protocol_version,
            nonce,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(anyhow::anyhow!(
                    "server speaks protocol {protocol_version}, this agent speaks {PROTOCOL_VERSION}"
                )
                .into());
            }
            let nonce = base64::engine::general_purpose::STANDARD.decode(nonce)?;
            if nonce.len() != auth::NONCE_LEN {
                return Err(anyhow::anyhow!("bad challenge nonce length").into());
            }
            Ok(nonce)
        }
        ServerMsg::Refused { code, message } => Err(refusal(code, message)),
        other => Err(anyhow::anyhow!("expected a challenge, got {other:?}").into()),
    }
}

async fn recv(ws: &mut Ws, timeout: Duration) -> Result<ServerMsg, SessionError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .context("timed out waiting for the server")?
            .context("server closed the connection")??;
        match frame {
            Message::Text(t) => {
                return Ok(serde_json::from_str(t.as_str()).context("malformed server message")?)
            }
            Message::Close(_) => return Err(anyhow::anyhow!("server closed the connection").into()),
            _ => continue,
        }
    }
}

async fn send(ws: &mut Ws, msg: &AgentMsg) -> Result<()> {
    ws.send(Message::text(serde_json::to_string(msg)?)).await?;
    Ok(())
}

fn jitter(max: Duration) -> Duration {
    let mut b = [0u8; 2];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    max.mul_f64(f64::from(u16::from_le_bytes(b)) / f64::from(u16::MAX))
}

/// How long a starting agent waits for a previous process on the same state directory to
/// exit (a service restart can overlap the old process's shutdown).
const LOCK_WAIT: Duration = Duration::from_secs(15);

pub fn lock_state_dir(state_dir: &std::path::Path) -> Result<std::fs::File> {
    lock_state_dir_within(state_dir, LOCK_WAIT)
}

/// Take an exclusive OS lock on `<state_dir>/agent.lock`. The lock is released when the
/// process exits, however it exits, so a crash never leaves a stale lock behind.
fn lock_state_dir_within(state_dir: &std::path::Path, wait: Duration) -> Result<std::fs::File> {
    std::fs::create_dir_all(state_dir)?;
    let path = state_dir.join("agent.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::WouldBlock) => bail!(
                "another flyw8t agent is already running with state directory {}",
                state_dir.display()
            ),
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(e).context("locking the state directory")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_process_per_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let first = lock_state_dir_within(dir.path(), Duration::ZERO).unwrap();
        let second = lock_state_dir_within(dir.path(), Duration::from_millis(300));
        assert!(second.unwrap_err().to_string().contains("already running"));
        drop(first);
        // Allow a moment: on Linux, a child that another test is spawning holds a copy of the
        // lock file's descriptor between fork and exec, so the lock outlives `drop` briefly.
        assert!(
            lock_state_dir_within(dir.path(), Duration::from_secs(5)).is_ok(),
            "released on drop"
        );
    }
}
