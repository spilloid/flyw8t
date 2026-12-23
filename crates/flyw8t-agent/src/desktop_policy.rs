//! Independent endpoint admission for an enrolled desktop request.
//!
//! Keep each tracker on its authenticated enrollment connection. Populate `Current`
//! from live endpoint observations and the applied connection policy. Consent and
//! notice events must come from the native UI on the bound desktop.

use flyw8t_domain::desktop::{Binding, EndReason, PhysicalDesktop};
use flyw8t_protocol::desktop::{AppliedPolicy, Capability, ConsentGrant, ConsentMode};
use std::{collections::HashMap, path::Path};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[cfg(all(windows, target_arch = "x86_64"))]
mod local_ui;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use local_ui::{note_session_change, ordinary_desktop};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use local_ui::{run_desktop_participant, LocalConsentUi, LocalUiEvent, SignedInConsole};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use windows::{configure_local_opt_in, local_opt_in_status};

const PROMPT_TIMEOUT: Duration = Duration::seconds(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalOptIn {
    Disabled,
    Enabled(Uuid),
    Unavailable,
}

impl LocalOptIn {
    pub fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled(_))
    }
}

/// Re-read the protected opt-in for the currently authenticated enrollment.
pub fn read_local_opt_in(state_dir: &Path, organization_id: Uuid, device_id: Uuid) -> LocalOptIn {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        windows::read(state_dir, organization_id, device_id).unwrap_or(LocalOptIn::Unavailable)
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (state_dir, organization_id, device_id);
        LocalOptIn::Unavailable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDesktop {
    pub desktop: PhysicalDesktop,
    /// Change on lock, sign-out, user switch, or desktop replacement.
    pub incarnation: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Current {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    /// A verified local desktop. Set to `None` when the observation is unavailable.
    pub desktop: Option<LocalDesktop>,
    pub policy: AppliedPolicy,
    pub local_opt_in: LocalOptIn,
    pub now: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    WaitingForApproval,
    WaitingForNotice,
    Authorized,
    Active,
    Ended(Blocked),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDecision {
    Allow,
    Deny,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Blocked {
    #[error("the grant belongs to another enrollment")]
    WrongEnrollment,
    #[error("this desktop attempt was already admitted")]
    Replay,
    #[error("the local event belongs to another desktop attempt")]
    WrongBinding,
    #[error("desktop policy changed or has not been applied")]
    PolicyChanged,
    #[error("local unattended access is disabled, changed, or unavailable")]
    LocalOptInRequired,
    #[error("the authorized Windows desktop is unavailable or changed")]
    DesktopChanged,
    #[error("the recipient declined the desktop request")]
    Declined,
    #[error("local approval or the connect notice is unavailable")]
    LocalUiUnavailable,
    #[error("the deadline for local approval or notice elapsed")]
    StartExpired,
    #[error("desktop authorization expired")]
    AuthorizationExpired,
    #[error("this desktop attempt is not waiting for that local event")]
    UnexpectedLocalEvent,
    #[error("the desktop attempt stopped ({0:?})")]
    Stopped(EndReason),
}

impl Blocked {
    pub fn end_reason(self) -> EndReason {
        match self {
            Self::DesktopChanged => EndReason::DesktopChanged,
            Self::LocalUiUnavailable => EndReason::WorkerExited,
            Self::Stopped(reason) => reason,
            _ => EndReason::Revoked,
        }
    }
}

/// Single-use attempt IDs for one authenticated enrollment connection.
#[derive(Default)]
pub struct ConsentTracker {
    admitted: HashMap<Uuid, OffsetDateTime>,
}

impl ConsentTracker {
    pub fn begin(
        &mut self,
        grant: ConsentGrant,
        current: Current,
    ) -> Result<ConsentAttempt, Blocked> {
        self.admitted.retain(|_, until| *until > current.now);
        if self.admitted.len() >= 1024 || self.admitted.contains_key(&grant.binding.attempt_id) {
            return Err(Blocked::Replay);
        }
        let attempt = ConsentAttempt::begin(grant, current)?;
        self.admitted
            .insert(grant.binding.attempt_id, grant.active_until);
        Ok(attempt)
    }
}

/// Owned by one attempt. The worker must stop before the provider releases its handles.
#[derive(Debug)]
pub struct ConsentAttempt {
    grant: ConsentGrant,
    local_opt_in: LocalOptIn,
    local_deadline: OffsetDateTime,
    state: State,
}

impl ConsentAttempt {
    fn begin(grant: ConsentGrant, current: Current) -> Result<Self, Blocked> {
        let state = match grant.policy.mode {
            ConsentMode::AskFirst => State::WaitingForApproval,
            ConsentMode::NotifyWithStop => State::WaitingForNotice,
        };
        let mut attempt = Self {
            grant,
            local_opt_in: current.local_opt_in,
            local_deadline: grant
                .start_before
                .min(current.now.saturating_add(PROMPT_TIMEOUT)),
            state,
        };
        attempt.check(current)?;
        Ok(attempt)
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn decide(
        &mut self,
        binding: Binding,
        current: Current,
        decision: LocalDecision,
    ) -> Result<(), Blocked> {
        self.check_local_event(binding, current, State::WaitingForApproval)?;
        match decision {
            LocalDecision::Allow => self.state = State::Authorized,
            LocalDecision::Deny => return self.end(Blocked::Declined),
            LocalDecision::Unavailable => return self.end(Blocked::LocalUiUnavailable),
        }
        Ok(())
    }

    /// Accept confirmation that a native notice identifying the technician is visible
    /// and its local Stop control is active for this exact binding.
    pub fn notify_shown(&mut self, binding: Binding, current: Current) -> Result<(), Blocked> {
        self.check_local_event(binding, current, State::WaitingForNotice)?;
        self.state = State::Authorized;
        Ok(())
    }

    /// Admit media immediately before the first write on the authorized transport.
    pub fn start(&mut self, current: Current) -> Result<(), Blocked> {
        self.check(current)?;
        if self.state != State::Authorized {
            return Err(Blocked::UnexpectedLocalEvent);
        }
        self.state = State::Active;
        Ok(())
    }

    fn check_local_event(
        &mut self,
        binding: Binding,
        current: Current,
        waiting: State,
    ) -> Result<(), Blocked> {
        self.check(current)?;
        if binding != self.grant.binding {
            return Err(Blocked::WrongBinding);
        }
        if self.state != waiting {
            return Err(Blocked::UnexpectedLocalEvent);
        }
        Ok(())
    }

    /// A failed live check is permanent. A later policy update or another desktop
    /// observation cannot reactivate this attempt.
    pub fn check(&mut self, current: Current) -> Result<(), Blocked> {
        if let State::Ended(reason) = self.state {
            return Err(reason);
        }
        if let Err(reason) = self.validate(current) {
            return self.end(reason);
        }
        Ok(())
    }

    fn validate(&self, current: Current) -> Result<(), Blocked> {
        if (current.organization_id, current.device_id)
            != (self.grant.organization_id, self.grant.device_id)
        {
            return Err(Blocked::WrongEnrollment);
        }
        if current.now >= self.grant.active_until {
            return Err(Blocked::AuthorizationExpired);
        }
        if (self.state != State::Active && current.now >= self.grant.start_before)
            || (matches!(
                self.state,
                State::WaitingForApproval | State::WaitingForNotice
            ) && current.now >= self.local_deadline)
        {
            return Err(Blocked::StartExpired);
        }
        if current.policy.revision < 0
            || current.policy.revision != self.grant.policy.revision
            || (self.grant.policy.mode == ConsentMode::NotifyWithStop
                && current.policy.mode != ConsentMode::NotifyWithStop)
        {
            return Err(Blocked::PolicyChanged);
        }
        let local = LocalDesktop {
            desktop: self.grant.binding.desktop,
            incarnation: self.grant.binding.desktop_incarnation,
        };
        if current.desktop != Some(local) {
            return Err(Blocked::DesktopChanged);
        }
        match self.grant.policy.mode {
            ConsentMode::AskFirst if local.desktop != PhysicalDesktop::SignedIn => {
                Err(Blocked::LocalUiUnavailable)
            }
            ConsentMode::NotifyWithStop
                if !current.local_opt_in.is_enabled()
                    || current.local_opt_in != self.local_opt_in =>
            {
                Err(Blocked::LocalOptInRequired)
            }
            _ => Ok(()),
        }
    }

    pub fn stop(&mut self, reason: EndReason) {
        if !matches!(self.state, State::Ended(_)) {
            self.state = State::Ended(Blocked::Stopped(reason));
        }
    }

    fn end(&mut self, reason: Blocked) -> Result<(), Blocked> {
        self.state = State::Ended(reason);
        Err(reason)
    }

    /// Check current authorization before sending media or accepting input. A view
    /// grant cannot gain input permission through local approval.
    pub fn permits(&mut self, current: Current, capability: Capability) -> bool {
        self.check(current).is_ok()
            && self.state == State::Active
            && (capability == Capability::ViewScreen || self.grant.binding.capability == capability)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flyw8t_domain::desktop::Technician;

    fn id(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    fn scenario(mode: ConsentMode) -> (ConsentGrant, Current) {
        let now = OffsetDateTime::UNIX_EPOCH;
        let grant = ConsentGrant {
            organization_id: id(1),
            device_id: id(2),
            binding: Binding {
                attempt_id: id(3),
                technician: Technician {
                    user_id: id(4),
                    browser_session_id: id(5),
                },
                desktop: PhysicalDesktop::SignedIn,
                desktop_incarnation: id(6),
                capability: Capability::ViewScreen,
                peer_sha256: [7; 32],
            },
            policy: AppliedPolicy { revision: 1, mode },
            start_before: now + Duration::seconds(90),
            active_until: now + Duration::seconds(120),
        };
        let current = Current {
            organization_id: grant.organization_id,
            device_id: grant.device_id,
            desktop: Some(LocalDesktop {
                desktop: grant.binding.desktop,
                incarnation: grant.binding.desktop_incarnation,
            }),
            policy: grant.policy,
            local_opt_in: LocalOptIn::Enabled(id(8)),
            now,
        };
        (grant, current)
    }

    #[test]
    fn ask_first_binds_approval_and_preserves_view_only() {
        let (grant, mut current) = scenario(ConsentMode::AskFirst);
        current.local_opt_in = LocalOptIn::Disabled;
        let mut attempt = ConsentTracker::default().begin(grant, current).unwrap();
        assert_eq!(attempt.state(), State::WaitingForApproval);
        assert!(!attempt.permits(current, Capability::ViewScreen));
        assert_eq!(attempt.start(current), Err(Blocked::UnexpectedLocalEvent));
        assert_eq!(
            attempt.notify_shown(grant.binding, current),
            Err(Blocked::UnexpectedLocalEvent)
        );
        for other in [
            Binding {
                attempt_id: id(10),
                ..grant.binding
            },
            Binding {
                desktop_incarnation: id(10),
                ..grant.binding
            },
            Binding {
                capability: Capability::ControlInput,
                ..grant.binding
            },
            Binding {
                peer_sha256: [10; 32],
                ..grant.binding
            },
            Binding {
                technician: Technician {
                    browser_session_id: id(10),
                    ..grant.binding.technician
                },
                ..grant.binding
            },
        ] {
            assert_eq!(
                attempt.decide(other, current, LocalDecision::Allow),
                Err(Blocked::WrongBinding)
            );
            assert!(!attempt.permits(current, Capability::ViewScreen));
        }
        attempt
            .decide(grant.binding, current, LocalDecision::Allow)
            .unwrap();
        assert!(!attempt.permits(current, Capability::ViewScreen));
        attempt.start(current).unwrap();
        assert!(attempt.permits(current, Capability::ViewScreen));
        assert!(!attempt.permits(current, Capability::ControlInput));
    }

    #[test]
    fn admission_requires_current_enrollment_policy_and_desktop() {
        let (mut grant, current) = scenario(ConsentMode::AskFirst);
        for (wrong, reason) in [
            (
                Current {
                    organization_id: id(9),
                    ..current
                },
                Blocked::WrongEnrollment,
            ),
            (
                Current {
                    device_id: id(9),
                    ..current
                },
                Blocked::WrongEnrollment,
            ),
            (
                Current {
                    desktop: None,
                    ..current
                },
                Blocked::DesktopChanged,
            ),
            (
                Current {
                    policy: AppliedPolicy {
                        revision: 2,
                        ..current.policy
                    },
                    ..current
                },
                Blocked::PolicyChanged,
            ),
        ] {
            assert_eq!(
                ConsentTracker::default().begin(grant, wrong).unwrap_err(),
                reason
            );
        }
        grant.binding.desktop = PhysicalDesktop::SignIn;
        let signed_out = Current {
            desktop: Some(LocalDesktop {
                desktop: PhysicalDesktop::SignIn,
                incarnation: grant.binding.desktop_incarnation,
            }),
            ..current
        };
        assert_eq!(
            ConsentTracker::default()
                .begin(grant, signed_out)
                .unwrap_err(),
            Blocked::LocalUiUnavailable
        );
    }

    #[test]
    fn denial_timeout_unavailable_and_replay_fail_closed() {
        let (grant, current) = scenario(ConsentMode::AskFirst);
        for (decision, reason) in [
            (LocalDecision::Deny, Blocked::Declined),
            (LocalDecision::Unavailable, Blocked::LocalUiUnavailable),
        ] {
            let mut tracker = ConsentTracker::default();
            let mut attempt = tracker.begin(grant, current).unwrap();
            assert_eq!(
                attempt.decide(grant.binding, current, decision),
                Err(reason)
            );
            assert_eq!(
                attempt.decide(grant.binding, current, LocalDecision::Allow),
                Err(reason)
            );
            assert_eq!(tracker.begin(grant, current).unwrap_err(), Blocked::Replay);
        }
        let mut attempt = ConsentTracker::default().begin(grant, current).unwrap();
        let later = Current {
            now: current.now + PROMPT_TIMEOUT,
            ..current
        };
        assert_eq!(
            attempt.decide(grant.binding, later, LocalDecision::Allow),
            Err(Blocked::StartExpired)
        );
    }

    #[test]
    fn scoped_grant_can_require_more_consent_than_current_policy() {
        let (mut grant, current) = scenario(ConsentMode::NotifyWithStop);
        let mut attended = grant;
        attended.policy.mode = ConsentMode::AskFirst;
        let mut tracker = ConsentTracker::default();
        let mut attempt = tracker.begin(attended, current).unwrap();
        assert_eq!(attempt.state(), State::WaitingForApproval);
        assert_eq!(
            attempt.notify_shown(attended.binding, current),
            Err(Blocked::UnexpectedLocalEvent)
        );
        attempt
            .decide(attended.binding, current, LocalDecision::Allow)
            .unwrap();
        attempt.start(current).unwrap();
        assert!(attempt.permits(current, Capability::ViewScreen));

        grant.binding.attempt_id = id(10);
        let required = Current {
            policy: attended.policy,
            ..current
        };
        assert_eq!(
            tracker.begin(grant, required).unwrap_err(),
            Blocked::PolicyChanged
        );
    }

    #[test]
    fn media_start_deadline_and_active_expiration_are_independent() {
        let (grant, current) = scenario(ConsentMode::AskFirst);
        let authorized = || {
            let mut attempt = ConsentTracker::default().begin(grant, current).unwrap();
            attempt
                .decide(grant.binding, current, LocalDecision::Allow)
                .unwrap();
            attempt
        };
        let late = Current {
            now: grant.start_before,
            ..current
        };
        assert_eq!(authorized().start(late), Err(Blocked::StartExpired));
        let mut active = authorized();
        active.start(current).unwrap();
        assert!(active.permits(late, Capability::ViewScreen));
        let expired = Current {
            now: grant.active_until,
            ..current
        };
        assert!(!active.permits(expired, Capability::ViewScreen));
        assert_eq!(active.state(), State::Ended(Blocked::AuthorizationExpired));
        assert!(!active.permits(current, Capability::ViewScreen));
    }

    #[test]
    fn notice_requires_local_opt_in_and_stops_on_changes() {
        let (mut grant, current) = scenario(ConsentMode::NotifyWithStop);
        grant.binding.capability = Capability::ControlInput;
        for local_opt_in in [LocalOptIn::Disabled, LocalOptIn::Unavailable] {
            let without_opt_in = Current {
                local_opt_in,
                ..current
            };
            assert_eq!(
                ConsentTracker::default()
                    .begin(grant, without_opt_in)
                    .unwrap_err(),
                Blocked::LocalOptInRequired
            );
        }
        let active = || {
            let mut attempt = ConsentTracker::default().begin(grant, current).unwrap();
            assert_eq!(attempt.state(), State::WaitingForNotice);
            assert!(!attempt.permits(current, Capability::ViewScreen));
            assert_eq!(
                attempt.decide(grant.binding, current, LocalDecision::Allow),
                Err(Blocked::UnexpectedLocalEvent)
            );
            attempt.notify_shown(grant.binding, current).unwrap();
            attempt.start(current).unwrap();
            assert!(attempt.permits(current, Capability::ViewScreen));
            assert!(attempt.permits(current, Capability::ControlInput));
            attempt
        };
        for (changed, reason) in [
            (
                Current {
                    local_opt_in: LocalOptIn::Enabled(id(20)),
                    ..current
                },
                Blocked::LocalOptInRequired,
            ),
            (
                Current {
                    policy: AppliedPolicy {
                        revision: 2,
                        mode: ConsentMode::AskFirst,
                    },
                    ..current
                },
                Blocked::PolicyChanged,
            ),
            (
                Current {
                    desktop: None,
                    ..current
                },
                Blocked::DesktopChanged,
            ),
            (
                Current {
                    desktop: current.desktop.map(|desktop| LocalDesktop {
                        incarnation: id(20),
                        ..desktop
                    }),
                    ..current
                },
                Blocked::DesktopChanged,
            ),
        ] {
            let mut attempt = active();
            assert_eq!(attempt.check(changed), Err(reason));
            assert!(!attempt.permits(current, Capability::ControlInput));
        }
        for reason in [
            EndReason::LocalStop,
            EndReason::Revoked,
            EndReason::TransportLost,
        ] {
            let mut attempt = active();
            attempt.stop(reason);
            assert!(!attempt.permits(current, Capability::ViewScreen));
            assert_eq!(attempt.state(), State::Ended(Blocked::Stopped(reason)));
        }
    }
}
