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
pub(crate) use local_ui::{note_session_change, ordinary_desktop, sign_in_desktop};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use local_ui::{run_desktop_participant, ConsoleTarget, LocalConsentUi, LocalUiEvent};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use windows::desktop_authority;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use windows::{configure_local_opt_in, desktop_signing_status, local_opt_in_status};

/// Only the existing signed-in provider has a legacy mode. A proof is
/// meaningful exclusively under an independently provisioned local key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DesktopAuthority {
    LegacySignedIn,
    Pinned([u8; 32]),
    Unavailable,
}

impl DesktopAuthority {
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    fn from_record(bytes: &[u8], org: Uuid, device: Uuid) -> anyhow::Result<Self> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pin {
            organization_id: Uuid,
            device_id: Uuid,
            public_key: String,
        }
        anyhow::ensure!(bytes.len() <= 1024, "oversize desktop key");
        let pin: Pin = serde_json::from_slice(bytes)?;
        anyhow::ensure!(
            pin.organization_id == org && pin.device_id == device,
            "wrong enrollment"
        );
        let key: [u8; 32] = STANDARD
            .decode(pin.public_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid desktop key"))?;
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key)?;
        anyhow::ensure!(!verifying.is_weak(), "invalid desktop key");
        Ok(Self::Pinned(key))
    }

    pub fn advertise(self, capabilities: &mut Vec<String>) {
        use flyw8t_protocol::desktop::{signer_capability, CAP_SIGNED_DESKTOP};
        if self != Self::LegacySignedIn {
            capabilities.push(CAP_SIGNED_DESKTOP.to_owned());
        }
        if let Self::Pinned(key) = self {
            capabilities.push(signer_capability(&key));
        }
    }

    pub fn verifies(self, grant: &ConsentGrant, technician: &str, signature: Option<&str>) -> bool {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signature, VerifyingKey};
        let Self::Pinned(pin) = self else {
            return self == Self::LegacySignedIn
                && grant.binding.desktop == PhysicalDesktop::SignedIn
                && signature.is_none();
        };
        let Some(signature) = signature.filter(|s| s.len() == 88) else {
            return false;
        };
        let Ok(bytes) = STANDARD.decode(signature) else {
            return false;
        };
        let (Ok(key), Ok(sig), Ok(message)) = (
            VerifyingKey::from_bytes(&pin),
            Signature::from_slice(&bytes),
            flyw8t_protocol::desktop::grant_message(grant, technician),
        ) else {
            return false;
        };
        key.verify_strict(&message, &sig).is_ok()
    }
}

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
    #[error("desktop authorization could not be verified")]
    UntrustedGrant,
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
    #[error("desktop authorization clock moved backwards")]
    ClockRollback,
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
    last_observed: Option<OffsetDateTime>,
}

impl ConsentTracker {
    /// Only entry from the live relay. Never consume a valid attempt ID for
    /// a forged message. The local decision and notice gates still apply.
    pub fn admit(
        &mut self,
        authority: DesktopAuthority,
        grant: ConsentGrant,
        technician: &str,
        signature: Option<&str>,
        current: Current,
    ) -> Result<ConsentAttempt, Blocked> {
        if !authority.verifies(&grant, technician, signature) {
            return Err(Blocked::UntrustedGrant);
        }
        self.begin(grant, current)
    }

    fn begin(&mut self, grant: ConsentGrant, current: Current) -> Result<ConsentAttempt, Blocked> {
        // Even a rejected open can prune old IDs. Never let a wall-clock
        // correction make one of those grants valid on this connection again.
        if self.last_observed.is_some_and(|last| current.now < last) {
            return Err(Blocked::ClockRollback);
        }
        self.last_observed = Some(current.now);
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
    last_observed: OffsetDateTime,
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
            last_observed: current.now,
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
        if current.now < self.last_observed {
            return self.end(Blocked::ClockRollback);
        }
        self.last_observed = current.now;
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
    fn local_desktop_pin_belongs_to_exactly_one_enrollment() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pair = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
        let key = pair.public_key().as_ref();
        let record = |key: &[u8]| {
            serde_json::to_vec(&serde_json::json!({
                "organization_id":id(1), "device_id":id(2), "public_key":STANDARD.encode(key)
            }))
            .unwrap()
        };
        let pin = record(key);
        let scoped = DesktopAuthority::from_record(&pin, id(1), id(2)).unwrap();
        assert!(scoped == DesktopAuthority::Pinned(key.try_into().unwrap()));
        assert!(DesktopAuthority::from_record(&pin, id(3), id(2)).is_err());
        assert!(DesktopAuthority::from_record(&pin, id(1), id(3)).is_err());
        for invalid in [
            record(&[0; 32]),
            record(&[0; 31]),
            vec![],
            [pin, vec![b' '; 1024]].concat(),
        ] {
            assert!(DesktopAuthority::from_record(&invalid, id(1), id(2)).is_err());
        }
    }

    #[test]
    fn signed_desktop_grant_binds_notice_scope_target_and_deadlines() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use flyw8t_protocol::desktop::grant_message;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[13; 32]).unwrap();
        let pinned = DesktopAuthority::Pinned(key.public_key().as_ref().try_into().unwrap());
        let (grant, current) = scenario(ConsentMode::NotifyWithStop);
        let label = "support@example.test";
        let signed = STANDARD.encode(key.sign(&grant_message(&grant, label).unwrap()).as_ref());
        let valid = |g: &ConsentGrant| pinned.verifies(g, label, Some(&signed));
        assert!(valid(&grant));
        assert!(!pinned.verifies(&grant, label, None));
        assert!(!pinned.verifies(&grant, label, Some("bad")));
        assert!(!pinned.verifies(&grant, "other", Some(&signed)));
        for other in [
            DesktopAuthority::Unavailable,
            DesktopAuthority::LegacySignedIn,
            DesktopAuthority::Pinned([2; 32]),
        ] {
            assert!(!other.verifies(&grant, label, Some(&signed)));
        }
        let changes: &[fn(&mut ConsentGrant)] = &[
            |g| g.organization_id = id(10),
            |g| g.device_id = id(11),
            |g| g.binding.attempt_id = id(12),
            |g| g.binding.technician.user_id = id(13),
            |g| g.binding.technician.browser_session_id = id(14),
            |g| g.binding.desktop_incarnation = id(15),
            |g| g.binding.desktop = PhysicalDesktop::SignIn,
            |g| g.binding.capability = Capability::ControlInput,
            |g| g.binding.peer_sha256[0] ^= 1,
            |g| g.policy.mode = ConsentMode::AskFirst,
            |g| g.policy.revision += 1,
            |g| g.start_before += Duration::seconds(1),
            |g| g.active_until += Duration::seconds(1),
        ];
        for change in changes {
            let mut changed = grant;
            change(&mut changed);
            assert!(!valid(&changed));
        }
        let mut sign_in = grant;
        sign_in.binding.desktop = PhysicalDesktop::SignIn;
        assert!(!DesktopAuthority::LegacySignedIn.verifies(&sign_in, label, None));

        let mut tracker = ConsentTracker::default();
        let mut attempt = tracker.begin(grant, current).unwrap();
        assert!(!attempt.permits(current, Capability::ViewScreen));
        attempt.notify_shown(grant.binding, current).unwrap();
        attempt.start(current).unwrap();
        assert!(!attempt.permits(current, Capability::ControlInput));
        let mut replacement = current;
        replacement.desktop.as_mut().unwrap().incarnation = id(16);
        assert!(!attempt.permits(replacement, Capability::ViewScreen));
        assert!(!attempt.permits(current, Capability::ViewScreen));
        assert_eq!(tracker.begin(grant, current).unwrap_err(), Blocked::Replay);
        assert_eq!(
            ConsentTracker::default()
                .begin(grant, replacement)
                .unwrap_err(),
            Blocked::DesktopChanged
        );
    }

    #[test]
    fn signed_sign_in_authority_ends_at_the_desktop_boundary() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use flyw8t_protocol::desktop::grant_message;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[14; 32]).unwrap();
        let authority = DesktopAuthority::Pinned(key.public_key().as_ref().try_into().unwrap());
        let name = "technician@example.test";
        let sign = |g| STANDARD.encode(key.sign(&grant_message(g, name).unwrap()).as_ref());
        let (mut grant, mut console) = scenario(ConsentMode::NotifyWithStop);
        grant.binding.desktop = PhysicalDesktop::SignIn;
        grant.binding.capability = Capability::ControlInput;
        console.desktop.as_mut().unwrap().desktop = PhysicalDesktop::SignIn;
        let mut tracker = ConsentTracker::default();
        for trust in [
            DesktopAuthority::LegacySignedIn,
            authority,
            DesktopAuthority::Unavailable,
        ] {
            assert_eq!(
                tracker
                    .admit(trust, grant, name, None, console)
                    .unwrap_err(),
                Blocked::UntrustedGrant
            );
        }
        let mut ask = grant;
        ask.policy.mode = ConsentMode::AskFirst;
        assert_eq!(
            tracker
                .admit(authority, ask, name, Some(&sign(&ask)), console)
                .unwrap_err(),
            Blocked::LocalUiUnavailable
        );
        let signed = sign(&grant);
        let mut disabled = console;
        disabled.local_opt_in = LocalOptIn::Disabled;
        assert_eq!(
            tracker
                .admit(authority, grant, name, Some(&signed), disabled)
                .unwrap_err(),
            Blocked::LocalOptInRequired
        );
        let mut attempt = tracker
            .admit(authority, grant, name, Some(&signed), console)
            .unwrap();
        assert_eq!(attempt.state(), State::WaitingForNotice);
        assert!(!attempt.permits(console, Capability::ControlInput));
        attempt.notify_shown(grant.binding, console).unwrap();
        attempt.start(console).unwrap();
        assert!(attempt.permits(console, Capability::ControlInput));

        // Model only. Windows authentication is external to this state machine.
        let mut signed_in = console;
        signed_in.desktop = Some(LocalDesktop {
            desktop: PhysicalDesktop::SignedIn,
            incarnation: id(41),
        });
        assert!(!attempt.permits(signed_in, Capability::ControlInput));
        assert!(!attempt.permits(console, Capability::ViewScreen));
        assert_eq!(attempt.state(), State::Ended(Blocked::DesktopChanged));
        let mut next = grant;
        next.binding.desktop = PhysicalDesktop::SignedIn;
        next.binding.desktop_incarnation = id(41);
        next.binding.attempt_id = id(42);
        assert_eq!(
            tracker
                .admit(authority, next, name, Some(&signed), signed_in)
                .unwrap_err(),
            Blocked::UntrustedGrant
        );
        let mut fresh = tracker
            .admit(authority, next, name, Some(&sign(&next)), signed_in)
            .unwrap();
        assert_eq!(fresh.state(), State::WaitingForNotice);
        assert!(!fresh.permits(signed_in, Capability::ControlInput));
    }

    #[test]
    fn clock_rollback_cannot_reopen_a_pruned_attempt() {
        let (grant, current) = scenario(ConsentMode::AskFirst);
        let mut tracker = ConsentTracker::default();
        tracker.begin(grant, current).unwrap();
        let mut expired = current;
        expired.now = grant.active_until;
        assert!(tracker.begin(grant, expired).is_err());
        assert_eq!(
            tracker.begin(grant, current).unwrap_err(),
            Blocked::ClockRollback
        );
        let mut next = grant;
        next.binding.attempt_id = id(33);
        next.start_before += Duration::minutes(3);
        next.active_until += Duration::minutes(3);
        tracker.begin(next, expired).unwrap();
    }

    #[test]
    fn clock_rollback_ends_live_authority_permanently() {
        let (grant, current) = scenario(ConsentMode::NotifyWithStop);
        let mut attempt = ConsentTracker::default().begin(grant, current).unwrap();
        attempt.notify_shown(grant.binding, current).unwrap();
        attempt.start(current).unwrap();
        let mut later = current;
        later.now += Duration::seconds(45);
        assert!(attempt.permits(later, Capability::ViewScreen));
        assert!(!attempt.permits(current, Capability::ViewScreen));
        assert!(!attempt.permits(later, Capability::ViewScreen));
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
