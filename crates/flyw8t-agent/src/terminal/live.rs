//! One background terminal per running Windows agent. The worker owns the process across sockets.

use super::attended::{AttendedConsole, Phase};
use super::windows_console::{Input, InteractiveConsole, INPUT_WINDOW};
use crate::service_work::{WorkGate, WorkPermit};
use flyw8t_protocol::messages::BackgroundTerminalPolicy;
use flyw8t_protocol::terminal::{
    TerminalAccount, TerminalCommand, TerminalEndReason as End, TerminalEvent,
    TERMINAL_CONSENT_TIMEOUT, TERMINAL_FRAME_BYTES, TERMINAL_GRACE, TERMINAL_LEASE,
};
use flyw8t_protocol::AgentMsg;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

const COMMANDS: usize = 32;
const FINISHED_SESSIONS: usize = 64;
const TICK: Duration = Duration::from_millis(50);
const POLICY_TICK: Duration = Duration::from_millis(500);
// Leave headroom for job reports and heartbeats in the gateway's 100 frames/sec budget.
const STREAM_FRAMES_PER_TICK: usize = 2;
const READY_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Runtime {
    sender: Option<SyncSender<Request>>,
    stop: Arc<AtomicU8>,
    worker: Option<JoinHandle<()>>,
}

impl Runtime {
    pub fn new(
        state_dir: PathBuf,
        device: Uuid,
        work_gate: Option<WorkGate>,
    ) -> std::io::Result<Self> {
        let (sender, commands) = sync_channel(COMMANDS);
        let stop = Arc::new(AtomicU8::new(0));
        let stop_requested = stop.clone();
        let worker = thread::Builder::new()
            .name("flyw8t-terminal".into())
            .spawn(move || {
                Worker {
                    state_dir,
                    device,
                    live: None,
                    waiting: None,
                    finished: VecDeque::new(),
                    work_gate,
                    unconfirmed_cleanup: None,
                }
                .run(commands, &stop_requested);
            })?;
        Ok(Self {
            sender: Some(sender),
            stop,
            worker: Some(worker),
        })
    }

    pub fn submit(
        &self,
        id: Uuid,
        command: TerminalCommand,
        replies: mpsc::Sender<AgentMsg>,
    ) -> bool {
        self.sender.as_ref().is_some_and(|sender| {
            sender
                .try_send(Request {
                    id,
                    command,
                    replies,
                })
                .is_ok()
        })
    }

    pub fn stop(&self, revoked: bool) {
        self.stop
            .store(if revoked { 2 } else { 1 }, Ordering::Release);
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        drop(self.sender.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Request {
    id: Uuid,
    command: TerminalCommand,
    replies: mpsc::Sender<AgentMsg>,
}

struct Endpoint {
    id: Uuid,
    replies: mpsc::Sender<AgentMsg>,
}

impl Endpoint {
    fn matches(&self, other: &Self) -> bool {
        self.id == other.id && self.replies.same_channel(&other.replies)
    }

    fn send(&self, id: Uuid, event: TerminalEvent) -> bool {
        self.replies
            .try_send(AgentMsg::BackgroundTerminal {
                session_id: id,
                event,
            })
            .is_ok()
    }

    fn reject(&self, id: Uuid, reason: End) {
        self.send(
            id,
            TerminalEvent::Rejected {
                attachment: self.id,
                reason,
            },
        );
    }

    fn end(&self, id: Uuid, reason: End) -> bool {
        self.send(
            id,
            TerminalEvent::Ended {
                attachment: self.id,
                reason,
            },
        )
    }
}

struct Attachment {
    endpoint: Endpoint,
    lease: Instant,
    offset: u64,
    enqueued: u64,
    sent_ack: u64,
    written: VecDeque<u64>,
    next_flush: Instant,
}

enum View {
    Attached(Attachment),
    Detached { previous: Uuid, until: Instant },
}

struct Live {
    id: Uuid,
    console: Console,
    view: View,
    policy_checked: Instant,
    work: WorkPermit,
}

impl Live {
    fn detach(&mut self, now: Instant) -> Result<(), End> {
        if let View::Attached(attached) = &self.view {
            if !self.console.set_writer(None) {
                return Err(End::Unavailable);
            }
            self.view = View::Detached {
                previous: attached.endpoint.id,
                until: now + TERMINAL_GRACE,
            };
        }
        Ok(())
    }

    fn attached_to(&mut self, endpoint: &Endpoint) -> Option<&mut Attachment> {
        match &mut self.view {
            View::Attached(attached) if attached.endpoint.matches(endpoint) => Some(attached),
            _ => None,
        }
    }

    fn attach(&mut self, endpoint: Endpoint, offset: u64, now: Instant) -> bool {
        let Some(offset) = self.console.replay_start(offset) else {
            endpoint.reject(self.id, End::InvalidInput);
            return false;
        };
        let ready = TerminalEvent::Ready {
            attachment: endpoint.id,
            account: self.console.account(),
            offset,
        };
        let writable = self.console.set_writer(Some(endpoint.id));
        let announced = self.console.with_open_link(|| {
            if writable {
                endpoint.send(self.id, ready)
            } else {
                endpoint.reject(self.id, End::Unavailable);
                false
            }
        });
        if announced == Some(false) {
            self.console.set_writer(None);
            return false;
        }
        // A closing link keeps the endpoint only to deliver the final outcome.
        // It receives no Ready, input acknowledgement, output, or renewal.
        self.view = View::Attached(Attachment {
            endpoint,
            lease: now + TERMINAL_LEASE,
            offset,
            enqueued: 0,
            sent_ack: 0,
            written: VecDeque::new(),
            next_flush: now,
        });
        true
    }

    fn flush(&mut self) -> Result<(), End> {
        // Retain only acknowledgements for the current attachment. Input is never replayed.
        while let Some(written) = self.console.take_written() {
            let (id, sequence) = written?;
            if let View::Attached(attached) = &mut self.view {
                if attached.endpoint.id == id {
                    attached.written.push_back(sequence);
                }
            }
        }
        let View::Attached(attached) = &mut self.view else {
            return Ok(());
        };
        let now = Instant::now();
        if attached.next_flush > now {
            return Ok(());
        }
        attached.next_flush = now + TICK;
        let id = attached.endpoint.id;
        for _ in 0..STREAM_FRAMES_PER_TICK {
            if let Some(&sequence) = attached.written.front() {
                if !attached.endpoint.send(
                    self.id,
                    TerminalEvent::Ack {
                        attachment: id,
                        sequence,
                    },
                ) {
                    break;
                }
                attached.sent_ack = sequence;
                attached.written.pop_front();
                continue;
            }
            let Some((offset, data)) = self.console.read_at(attached.offset) else {
                break;
            };
            let end = offset + data.len() as u64;
            if !attached.endpoint.send(
                self.id,
                TerminalEvent::Output {
                    attachment: id,
                    offset,
                    data,
                },
            ) {
                break;
            }
            attached.offset = end;
        }
        Ok(())
    }
}

enum Console {
    LocalSystem(InteractiveConsole),
    SignedInUser(AttendedConsole),
}

impl Console {
    fn is_closing(&self) -> bool {
        matches!(self, Self::SignedInUser(console) if console.is_closing())
    }

    fn with_open_link<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        match self {
            Self::LocalSystem(_) => Some(action()),
            Self::SignedInUser(console) => console.with_open_link(action),
        }
    }

    fn account(&self) -> TerminalAccount {
        match self {
            Self::LocalSystem(_) => TerminalAccount::LocalSystem,
            Self::SignedInUser(_) => TerminalAccount::SignedInUser,
        }
    }

    fn set_writer(&self, attachment: Option<Uuid>) -> bool {
        match self {
            Self::LocalSystem(console) => {
                console.set_writer(attachment);
                true
            }
            Self::SignedInUser(console) => console.set_writer(attachment),
        }
    }

    fn write(&self, input: Input) -> bool {
        match self {
            Self::LocalSystem(console) => console.write(input),
            Self::SignedInUser(console) => console.write(input),
        }
    }

    fn replay_start(&self, offset: u64) -> Option<u64> {
        match self {
            Self::LocalSystem(console) => console.replay_start(offset),
            Self::SignedInUser(console) => console.replay_start(offset),
        }
    }

    fn read_at(&self, offset: u64) -> Option<(u64, Vec<u8>)> {
        match self {
            Self::LocalSystem(console) => console.read_at(offset),
            Self::SignedInUser(console) => console.read_at(offset),
        }
    }

    fn take_written(&mut self) -> Option<Result<(Uuid, u64), End>> {
        match self {
            Self::LocalSystem(console) => console
                .written
                .try_recv()
                .ok()
                .map(|written| written.map_err(|_| End::Unavailable)),
            Self::SignedInUser(console) => console.take_written().map(Ok),
        }
    }

    fn poll(&mut self) -> Option<End> {
        match self {
            Self::LocalSystem(console) => console.exited().then_some(End::ProcessExited),
            Self::SignedInUser(console) => console.poll().map(|(reason, _)| reason),
        }
    }

    fn shutdown(&mut self) -> bool {
        match self {
            Self::LocalSystem(console) => console.shutdown(),
            Self::SignedInUser(console) => console.shutdown(),
        }
    }
}

struct Waiting {
    id: Uuid,
    endpoint: Endpoint,
    console: AttendedConsole,
    deadline: Instant,
    challenge: Option<Uuid>,
    closure: Option<End>,
    work: WorkPermit,
}

impl Waiting {
    fn close(&mut self, reason: End) {
        if self.closure.is_none() {
            self.closure = Some(reason);
            self.console.cancel();
        }
    }
}

struct Finished {
    id: Uuid,
    reason: End,
    pending: Option<Endpoint>,
}

struct Worker {
    state_dir: PathBuf,
    device: Uuid,
    live: Option<Live>,
    waiting: Option<Waiting>,
    finished: VecDeque<Finished>,
    work_gate: Option<WorkGate>,
    unconfirmed_cleanup: Option<WorkPermit>,
}

impl Worker {
    fn run(mut self, requests: Receiver<Request>, stopped: &AtomicU8) {
        loop {
            let stop = stopped.load(Ordering::Acquire);
            if stop > 0 {
                let reason = if stop == 2 {
                    End::AccessRevoked
                } else {
                    End::AgentStopped
                };
                self.finish_waiting_on_exit(reason);
                self.finish(reason, None);
                return;
            }
            let now = Instant::now();
            self.poll_waiting(now);
            if let Some(reason) = self.poll(now) {
                self.finish(reason, None);
            }
            let delay = if self.live.is_some()
                || self.waiting.is_some()
                || self.finished.iter().any(|end| end.pending.is_some())
            {
                TICK
            } else {
                Duration::from_secs(1)
            };
            match requests.recv_timeout(delay) {
                Ok(request) => {
                    if stopped.load(Ordering::Acquire) == 0 {
                        self.handle(request);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.finish_waiting_on_exit(End::AgentStopped);
                    self.finish(End::AgentStopped, None);
                    return;
                }
            }
        }
    }

    fn poll(&mut self, now: Instant) -> Option<End> {
        for end in &mut self.finished {
            if end.pending.as_ref().is_some_and(|pending| {
                pending.replies.is_closed() || pending.end(end.id, end.reason)
            }) {
                end.pending = None;
            }
        }
        let live = self.live.as_mut()?;
        if let Some(reason) = live.console.poll() {
            return Some(reason);
        }
        if now.duration_since(live.policy_checked) >= POLICY_TICK {
            live.policy_checked = now;
            if !Self::enabled(&self.state_dir, self.device) {
                return Some(End::PolicyDisabled);
            }
        }
        match &live.view {
            View::Attached(attached) if attached.endpoint.replies.is_closed() => {
                if let Err(reason) = live.detach(now) {
                    return Some(reason);
                }
            }
            View::Attached(attached) if attached.lease <= now => {
                // Timer delays must not extend the grace window for a lost lease.
                if let Err(reason) = live.detach(attached.lease) {
                    return Some(reason);
                }
            }
            View::Detached { until, .. } if *until <= now => return Some(End::Expired),
            _ => {}
        }
        if live.console.is_closing() {
            return None;
        }
        live.flush().err()
    }

    fn poll_waiting(&mut self, now: Instant) {
        let Some(waiting) = self.waiting.as_mut() else {
            return;
        };
        if let Some((reason, confirmed)) = waiting.console.poll() {
            let waiting = self.waiting.take().unwrap();
            if confirmed {
                self.remember(
                    waiting.id,
                    waiting.closure.unwrap_or(reason),
                    Some(waiting.endpoint),
                );
            } else {
                self.hold_unconfirmed_cleanup(waiting.id, waiting.work);
            }
            return;
        }
        if waiting.closure.is_some() {
            return;
        }
        if waiting.endpoint.replies.is_closed() {
            waiting.close(End::Closed);
        } else if now >= waiting.deadline {
            waiting.close(End::ConsentTimedOut);
        } else if !Self::enabled(&self.state_dir, self.device) {
            waiting.close(End::PolicyDisabled);
        } else if waiting.console.phase == Phase::Ready {
            let waiting = self.waiting.take().unwrap();
            self.attach_new(
                waiting.id,
                waiting.endpoint,
                Console::SignedInUser(waiting.console),
                waiting.work,
                now,
            );
        } else if waiting.console.phase == Phase::Approved && waiting.challenge.is_none() {
            let challenge = Uuid::new_v4();
            if waiting.endpoint.send(
                waiting.id,
                TerminalEvent::ConsentGranted {
                    attachment: waiting.endpoint.id,
                    challenge,
                },
            ) {
                waiting.challenge = Some(challenge);
            }
        }
    }

    fn enabled(state_dir: &std::path::Path, device: Uuid) -> bool {
        super::read_background_policy(state_dir, device) == BackgroundTerminalPolicy::Enabled
    }

    fn handle(&mut self, request: Request) {
        let now = Instant::now();
        self.poll_waiting(now);
        if let Some(reason) = self.poll(now) {
            self.finish(reason, None);
        }
        let Request {
            id,
            command,
            replies,
        } = request;
        if replies.is_closed() {
            return;
        }
        let attachment = match &command {
            TerminalCommand::Open { attachment, .. }
            | TerminalCommand::Resume { attachment, .. }
            | TerminalCommand::ConfirmConsent { attachment, .. }
            | TerminalCommand::Input { attachment, .. }
            | TerminalCommand::Renew { attachment, .. }
            | TerminalCommand::Detach { attachment }
            | TerminalCommand::Close { attachment, .. } => *attachment,
        };
        let endpoint = Endpoint {
            id: attachment,
            replies,
        };
        if id.is_nil() || attachment.is_nil() {
            endpoint.reject(id, End::InvalidInput);
            return;
        }
        if let Some(finished) = self.finished.iter().find(|end| end.id == id) {
            if matches!(
                command,
                TerminalCommand::Open { .. }
                    | TerminalCommand::Resume { .. }
                    | TerminalCommand::Close { .. }
            ) {
                endpoint.end(id, finished.reason);
            }
            return;
        }
        if let TerminalCommand::Open {
            account,
            requested_by,
            ..
        } = command
        {
            self.open(id, endpoint, account, requested_by, now);
            return;
        }
        if let Some(waiting) = self.waiting.as_mut().filter(|waiting| waiting.id == id) {
            if !waiting.endpoint.matches(&endpoint) || waiting.closure.is_some() {
                return;
            }
            match command {
                TerminalCommand::ConfirmConsent { challenge, .. }
                    if waiting
                        .challenge
                        .is_some_and(|expected| expected == challenge)
                        && waiting.console.phase == Phase::Approved
                        && now < waiting.deadline =>
                {
                    waiting.challenge = None;
                    if !Self::enabled(&self.state_dir, self.device) {
                        waiting.close(End::PolicyDisabled);
                    } else if waiting.console.start() {
                        waiting.deadline = now + READY_TIMEOUT;
                    } else {
                        waiting.close(End::Unavailable);
                    }
                }
                TerminalCommand::Detach { .. } => waiting.close(End::Closed),
                TerminalCommand::Close {
                    reason:
                        reason @ (End::Closed
                        | End::AccessRevoked
                        | End::Expired
                        | End::ConsentTimedOut
                        | End::Unavailable
                        | End::InvalidInput),
                    ..
                } => {
                    waiting.close(reason);
                }
                _ => {}
            }
            return;
        }
        let Some(live) = self.live.as_mut().filter(|live| live.id == id) else {
            if matches!(
                command,
                TerminalCommand::Resume { .. } | TerminalCommand::Close { .. }
            ) {
                endpoint.reject(id, End::Unavailable);
            }
            return;
        };
        match command {
            TerminalCommand::Resume {
                account, offset, ..
            } => {
                if account != live.console.account() {
                    endpoint.reject(id, End::Unavailable);
                    return;
                }
                if !matches!(live.view, View::Detached { .. }) {
                    endpoint.reject(id, End::Busy);
                    return;
                }
                if matches!(live.view, View::Detached { previous, .. } if previous == attachment) {
                    endpoint.reject(id, End::InvalidInput);
                    return;
                }
                if !Self::enabled(&self.state_dir, self.device) {
                    self.finish(End::PolicyDisabled, Some(endpoint));
                    return;
                }
                live.attach(endpoint, offset, now);
            }
            TerminalCommand::Input { sequence, data, .. } => {
                if live.console.is_closing() || live.attached_to(&endpoint).is_none() {
                    return;
                }
                if !Self::enabled(&self.state_dir, self.device) {
                    self.finish(End::PolicyDisabled, None);
                    return;
                }
                let attached = live.attached_to(&endpoint).unwrap();
                if data.is_empty()
                    || data.len() > TERMINAL_FRAME_BYTES
                    || attached.enqueued.checked_add(1) != Some(sequence)
                {
                    self.finish(End::InvalidInput, None);
                    return;
                }
                if sequence - attached.sent_ack > INPUT_WINDOW as u64
                    || !live.console.write(Input {
                        attachment,
                        sequence,
                        data,
                    })
                {
                    if !live.console.is_closing() {
                        self.finish(End::Busy, None);
                    }
                    return;
                }
                live.attached_to(&endpoint).unwrap().enqueued = sequence;
            }
            TerminalCommand::Renew { check, .. } => {
                if let View::Attached(attached) = &mut live.view {
                    if attached.endpoint.matches(&endpoint) && !check.is_nil() {
                        let _ = live.console.with_open_link(|| {
                            attached.lease = now + TERMINAL_LEASE;
                            attached
                                .endpoint
                                .send(id, TerminalEvent::LeaseRenewed { attachment, check });
                        });
                    }
                }
            }
            TerminalCommand::Detach { .. } => {
                if live.attached_to(&endpoint).is_some() {
                    if let Err(reason) = live.detach(now) {
                        self.finish(reason, None);
                    }
                }
            }
            TerminalCommand::Close {
                reason:
                    reason @ (End::Closed
                    | End::AccessRevoked
                    | End::Expired
                    | End::InvalidInput
                    | End::Unavailable),
                ..
            } => {
                // While detached, the current authenticated socket may deliver a close
                // queued for the former attachment before the network interruption.
                if live.attached_to(&endpoint).is_some()
                    || matches!(live.view, View::Detached { previous, .. } if previous == attachment)
                {
                    self.finish(reason, Some(endpoint));
                }
            }
            _ => {}
        }
    }

    fn open(
        &mut self,
        id: Uuid,
        endpoint: Endpoint,
        account: TerminalAccount,
        requested_by: Option<String>,
        now: Instant,
    ) {
        if self.live.is_some() || self.waiting.is_some() {
            endpoint.reject(id, End::Busy);
            return;
        }
        if !Self::enabled(&self.state_dir, self.device) {
            endpoint.reject(id, End::PolicyDisabled);
            return;
        }
        let work = match WorkGate::admit(self.work_gate.as_ref()) {
            Ok(Some(work)) => work,
            Ok(None) => {
                endpoint.reject(id, End::Busy);
                return;
            }
            Err(error) => {
                tracing::error!(%error, "could not reserve Windows service work for the terminal");
                endpoint.reject(id, End::Unavailable);
                return;
            }
        };
        if account == TerminalAccount::SignedInUser {
            let Some(requested_by) =
                requested_by.filter(|name| !name.trim().is_empty() && name.len() <= 512)
            else {
                endpoint.reject(id, End::InvalidInput);
                return;
            };
            match AttendedConsole::launch(requested_by) {
                Ok(console) => {
                    self.waiting = Some(Waiting {
                        id,
                        endpoint,
                        console,
                        deadline: now + TERMINAL_CONSENT_TIMEOUT,
                        challenge: None,
                        closure: None,
                        work,
                    })
                }
                Err(error) => {
                    tracing::warn!(%error, "could not start the attended PowerShell request");
                    endpoint.reject(id, End::Unavailable);
                }
            }
            return;
        }
        let console = match InteractiveConsole::start() {
            Ok(console) => console,
            Err(error) => {
                tracing::warn!(%error, "could not start background PowerShell");
                endpoint.reject(id, End::Unavailable);
                return;
            }
        };
        self.attach_new(id, endpoint, Console::LocalSystem(console), work, now);
    }

    fn attach_new(
        &mut self,
        id: Uuid,
        endpoint: Endpoint,
        console: Console,
        work: WorkPermit,
        now: Instant,
    ) {
        let mut live = Live {
            id,
            console,
            view: View::Detached {
                previous: endpoint.id,
                until: now,
            },
            policy_checked: now,
            work,
        };
        // The shell started without a command. Recheck the endpoint policy before
        // announcing that the attachment can now write to it.
        if !Self::enabled(&self.state_dir, self.device) {
            endpoint.reject(id, End::PolicyDisabled);
        } else if live.attach(endpoint, 0, Instant::now()) {
            self.live = Some(live);
            return;
        }
        if !live.console.shutdown() {
            self.hold_unconfirmed_cleanup(id, live.work);
        }
    }

    fn finish(&mut self, reason: End, override_endpoint: Option<Endpoint>) {
        let Some(mut live) = self.live.take() else {
            return;
        };
        let result = live.console.shutdown();
        if reason == End::ProcessExited {
            // The normal exit may have printed output since the last poll. Do not
            // send buffered bytes after a policy or access revocation.
            let _ = live.flush();
        }
        let endpoint = override_endpoint.or(match live.view {
            View::Attached(attached) => Some(attached.endpoint),
            View::Detached { .. } => None,
        });
        if !result {
            self.hold_unconfirmed_cleanup(live.id, live.work);
            return;
        }
        self.remember(live.id, reason, endpoint);
    }

    fn finish_waiting_on_exit(&mut self, reason: End) {
        let Some(mut waiting) = self.waiting.take() else {
            return;
        };
        // The prompt is normally canceled asynchronously so commands remain responsive.
        // On shutdown, wait for a bounded endpoint result before the worker exits.
        if waiting.console.shutdown() {
            waiting
                .endpoint
                .end(waiting.id, waiting.closure.unwrap_or(reason));
        } else {
            self.hold_unconfirmed_cleanup(waiting.id, waiting.work);
        }
    }

    fn hold_unconfirmed_cleanup(&mut self, id: Uuid, work: WorkPermit) {
        tracing::warn!(terminal_id = %id, "terminal cleanup unconfirmed; holding the service work permit");
        self.unconfirmed_cleanup.get_or_insert(work);
    }

    fn remember(&mut self, id: Uuid, reason: End, endpoint: Option<Endpoint>) {
        let pending =
            endpoint.filter(|endpoint| !endpoint.replies.is_closed() && !endpoint.end(id, reason));
        self.finished.push_back(Finished {
            id,
            reason,
            pending,
        });
        if self.finished.len() > FINISHED_SESSIONS {
            self.finished.pop_front();
        }
    }
}
