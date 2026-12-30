//! One connection, one active physical-console attempt. The service does no
//! capture or input itself. Its session participant owns all desktop resources.
use crate::config::AgentConfig;
use crate::desktop_policy::{
    desktop_authority, read_local_opt_in, ConsentAttempt, ConsentTracker, ConsoleTarget, Current,
    DesktopAuthority, LocalConsentUi, LocalDecision, LocalDesktop, LocalOptIn, LocalUiEvent, State,
};
use flyw8t_protocol::desktop::{
    AppliedPolicy, Binding, Capability, ConsentGrant, ConsentMode, ConsoleState, DesktopEvent,
    DesktopInput, DesktopStatus, EndReason, EndpointReport, PhysicalDesktop,
};
use flyw8t_protocol::{AgentMsg, ServerMsg};
use std::path::PathBuf;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use uuid::Uuid;

pub(crate) fn available(cfg: &AgentConfig) -> bool {
    crate::service::in_dispatcher()
        && crate::terminal::attended::installed_participant_available()
        && cfg.enrollment_scope.is_some()
}
struct Live {
    grant: ConsentGrant,
    attempt: ConsentAttempt,
    ui: LocalConsentUi,
    last: Instant,
}

pub(crate) struct Desktop {
    device: Uuid,
    org: Option<Uuid>,
    dir: PathBuf,
    policy: Option<AppliedPolicy>,
    console: Option<(ConsoleTarget, Uuid)>,
    report_console: bool,
    last_opt_in: Option<LocalOptIn>,
    authority: DesktopAuthority,
    tracker: ConsentTracker,
    session: Option<Live>,
    tick: Interval,
    status: Option<DesktopStatus>,
}

impl Desktop {
    pub(crate) fn new(
        cfg: &AgentConfig,
        device: Uuid,
        organization: Option<Uuid>,
        enabled: bool,
        authority: DesktopAuthority,
    ) -> Self {
        let org = organization.filter(|o| {
            enabled
                && cfg
                    .enrollment_scope
                    .as_ref()
                    .is_some_and(|s| s.organization_id == *o)
        });
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            device,
            org,
            dir: cfg.state_dir.clone(),
            policy: None,
            console: None,
            report_console: false,
            last_opt_in: None,
            authority,
            tracker: ConsentTracker::default(),
            session: None,
            tick,
            status: None,
        }
    }

    fn current(&self) -> Option<Current> {
        let organization_id = self.org?;
        let policy = self.policy?;
        let desktop =
            self.console
                .as_ref()
                .filter(|(c, _)| c.is_current())
                .map(|(console, incarnation)| LocalDesktop {
                    desktop: console.surface(),
                    incarnation: *incarnation,
                });
        Some(Current {
            organization_id,
            device_id: self.device,
            policy,
            desktop,
            local_opt_in: read_local_opt_in(&self.dir, organization_id, self.device),
            now: OffsetDateTime::now_utc(),
        })
    }
    fn refresh(&mut self) -> Option<AgentMsg> {
        let policy = self.policy?;
        // A change requires a new connection and capability negotiation.
        if !self.authority_current() {
            self.authority = DesktopAuthority::Unavailable;
        }
        let opt_in = read_local_opt_in(&self.dir, self.org?, self.device);
        // A new opt-in generation invalidates tickets even after a fast off/on cycle.
        let opt_in_changed = self.last_opt_in.replace(opt_in) != Some(opt_in);
        let sign_in = self.report_console
            && opt_in.is_enabled()
            && policy.mode == ConsentMode::NotifyWithStop
            && matches!(self.authority, DesktopAuthority::Pinned(_));
        if self.authority == DesktopAuthority::Unavailable {
            self.console = None;
        } else if opt_in_changed
            || self.console.as_ref().is_none_or(|(c, _)| {
                !c.is_current() || (c.surface() == PhysicalDesktop::SignIn && !sign_in)
            })
        {
            // A failed observation permanently invalidates the previous target,
            // even when Windows reports the same identity again immediately.
            self.console = ConsoleTarget::observe(sign_in)
                .ok()
                .map(|console| (console, Uuid::new_v4()));
        }
        let status = DesktopStatus {
            policy,
            opted_in: opt_in.is_enabled(),
            console: self.report_console.then(|| {
                if let Some((target, _)) = &self.console {
                    match target.surface() {
                        PhysicalDesktop::SignedIn => ConsoleState::Unlocked,
                        PhysicalDesktop::SignIn => ConsoleState::SignedOut,
                    }
                } else {
                    match crate::terminal::windows_identity::console_state() {
                        // A lock flag alone cannot identify an eligible logon.
                        ConsoleState::Unlocked => ConsoleState::Unavailable,
                        observed => observed,
                    }
                }
            }),
            targets: self.console.iter().map(|(_, id)| *id).collect(),
        };
        if self.status.as_ref() == Some(&status) {
            return None;
        }
        self.status = Some(status.clone());
        Some(AgentMsg::DesktopStatus { status })
    }
    fn authority_current(&self) -> bool {
        self.authority != DesktopAuthority::Unavailable
            && self
                .org
                .is_some_and(|org| desktop_authority(&self.dir, org, self.device) == self.authority)
    }

    fn open(
        &mut self,
        grant: ConsentGrant,
        technician: String,
        signature: Option<&str>,
    ) -> Option<Live> {
        let current = self.current()?;
        if self.session.is_some()
            || !self.authority_current()
            || self.last_opt_in != Some(current.local_opt_in)
            || grant.binding.desktop != current.desktop?.desktop
            || (grant.binding.desktop == PhysicalDesktop::SignIn
                && (!self.report_console
                    || !matches!(self.authority, DesktopAuthority::Pinned(_))
                    || grant.policy.mode != ConsentMode::NotifyWithStop))
            || grant.binding.attempt_id.is_nil()
            || grant.start_before > grant.active_until
            || grant.active_until > current.now + crate::desktop_media::MAX_GRANT_LIFETIME
            || grant.binding.technician.user_id.is_nil()
            || grant.binding.technician.browser_session_id.is_nil()
            || grant.binding.peer_sha256 == [0; 32]
        {
            tracing::warn!(surface=?grant.binding.desktop, "desktop open rejected by binding, lease or authority check");
            return None;
        }
        let attempt = self
            .tracker
            .admit(self.authority, grant, &technician, signature, current)
            .inspect_err(|reason| tracing::warn!(?reason, "desktop grant rejected"))
            .ok()?;
        let ui = LocalConsentUi::launch(
            &self.console.as_ref()?.0,
            technician,
            grant.binding.capability,
            grant.policy.mode,
            (grant.start_before - current.now).try_into().ok()?,
            grant.active_until,
        )
        .inspect_err(|_| tracing::warn!("desktop notice preconditions failed"))
        .ok()?;
        Some(Live {
            grant,
            attempt,
            ui,
            last: Instant::now(),
        })
    }

    pub(crate) fn command(&mut self, msg: ServerMsg) -> Option<AgentMsg> {
        match msg {
            ServerMsg::DesktopPolicy {
                organization_id,
                device_id,
                policy,
                report_console,
            } if self.org == Some(organization_id)
                && device_id == self.device
                && policy.revision >= 0 =>
            {
                if self
                    .policy
                    .is_some_and(|old| policy != old && policy.revision <= old.revision)
                {
                    return self.stop(EndReason::Revoked);
                }
                self.report_console = report_console;
                self.policy = Some(policy);
                if let Some(reply) = self.check() {
                    return Some(reply);
                }
                self.refresh()
            }
            ServerMsg::DesktopOpen {
                grant,
                technician,
                signature,
            } => {
                let binding = grant.binding;
                if let Some(session) = self.open(*grant, technician, signature.as_deref()) {
                    self.session = Some(session);
                    None
                } else {
                    Some(event(binding, DesktopEvent::Unavailable))
                }
            }
            ServerMsg::DesktopKeepAlive { binding } => {
                self.session
                    .as_ref()
                    .filter(|s| s.grant.binding == binding)?;
                if let Some(reply) = self.check() {
                    return Some(reply);
                }
                let session = self.session.as_mut()?;
                session.last = Instant::now();
                session.ui.keep_alive();
                None
            }
            ServerMsg::DesktopInput { binding, input } => {
                let current = self.current()?;
                let session = self
                    .session
                    .as_mut()
                    .filter(|s| s.grant.binding == binding)?;
                if matches!(input, DesktopInput::Stop)
                    || !session.ui.is_open()
                    || session.last.elapsed() > Duration::from_secs(4)
                    || !session.attempt.permits(current, Capability::ControlInput)
                    || session.ui.input(input).is_err()
                {
                    return self.stop(EndReason::Revoked);
                }
                None
            }
            _ => None,
        }
    }
    fn check(&mut self) -> Option<AgentMsg> {
        self.session.as_ref()?;
        if !self.authority_current() {
            tracing::warn!("desktop authority no longer matches enrollment");
            return self.stop(EndReason::Revoked);
        }
        let current = self.current()?;
        let s = self.session.as_mut()?;
        if s.last.elapsed() > Duration::from_secs(4) {
            return self.stop(EndReason::TransportLost);
        }
        if let Err(reason) = s.attempt.check(current) {
            tracing::warn!(?reason, "desktop live authorization ended");
            return self.stop(reason.end_reason());
        }
        None
    }
    fn stop(&mut self, reason: EndReason) -> Option<AgentMsg> {
        let mut s = self.session.take()?;
        let started = s.attempt.state() == State::Active || s.ui.started();
        if !started {
            tracing::warn!(?reason, state=?s.attempt.state(), "desktop closed before first picture");
        } else {
            tracing::info!(?reason, state=?s.attempt.state(), notice_open=s.ui.is_open(),
                keepalive_age_ms=s.last.elapsed().as_millis() as u64, "desktop closing");
        }
        s.attempt.stop(reason);
        s.ui.cancel();
        // The participant confirms release before its endpoint can attest cleanup.
        if let Some(reason) = started.then(|| s.ui.confirmed_end(reason)).flatten() {
            Some(AgentMsg::DesktopReceipt {
                binding: s.grant.binding,
                report: EndpointReport::Ended(reason),
            })
        } else {
            Some(event(s.grant.binding, DesktopEvent::Unavailable))
        }
    }

    pub(crate) async fn next(&mut self) -> Vec<AgentMsg> {
        if self.policy.is_none() {
            return std::future::pending().await;
        }
        let event_ui = tokio::select! {
            _=self.tick.tick()=>{return self.check().into_iter().chain(self.refresh()).collect()}
            e=async{self.session.as_mut().unwrap().ui.next().await},if self.session.is_some()=>e,
        };
        let Some(current) = self.current() else {
            return vec![];
        };
        let s = self.session.as_mut().unwrap();
        let binding = s.grant.binding;
        match event_ui {
            LocalUiEvent::Ready => {
                let allowed = match s.grant.policy.mode {
                    ConsentMode::AskFirst => {
                        s.attempt.decide(binding, current, LocalDecision::Allow)
                    }
                    ConsentMode::NotifyWithStop => s.attempt.notify_shown(binding, current),
                };
                if allowed.is_ok() && s.ui.is_open() && s.ui.authorize().is_ok() {
                    return vec![];
                }
            }
            LocalUiEvent::Frame(annex_b) => {
                let first = s.attempt.state() == State::Authorized;
                if s.ui.is_open()
                    && s.last.elapsed() <= Duration::from_secs(4)
                    && (!first || s.attempt.start(current).is_ok())
                    && s.attempt.permits(current, Capability::ViewScreen)
                {
                    if s.ui.frame_consumed().is_err() {
                        return self.stop(EndReason::TransportLost).into_iter().collect();
                    }
                    let mut replies = vec![event(binding, DesktopEvent::Frame { annex_b })];
                    if first {
                        s.ui.mark_started();
                        replies.push(AgentMsg::DesktopReceipt {
                            binding,
                            report: EndpointReport::FirstFrameSent,
                        });
                    }
                    return replies;
                }
                tracing::warn!(state=?s.attempt.state(), notice_open=s.ui.is_open(),
                    keepalive_age_ms=s.last.elapsed().as_millis() as u64, "desktop frame no longer authorized");
            }
            LocalUiEvent::Declined | LocalUiEvent::TimedOut => {
                if s.attempt.state() != State::WaitingForApproval
                    || s.last.elapsed() > Duration::from_secs(4)
                    || s.attempt.check(current).is_err()
                {
                    return self.stop(EndReason::Revoked).into_iter().collect();
                }
                let response = if matches!(event_ui, LocalUiEvent::Declined) {
                    DesktopEvent::Declined
                } else {
                    DesktopEvent::Timeout
                };
                self.session = None;
                return vec![event(binding, response)];
            }
            LocalUiEvent::Ended(reason) => return self.stop(reason).into_iter().collect(),
        }
        self.stop(EndReason::Revoked).into_iter().collect()
    }
}

fn event(binding: Binding, event: DesktopEvent) -> AgentMsg {
    AgentMsg::DesktopEvent { binding, event }
}
