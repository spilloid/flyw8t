//! Audit decisions for an authorized native desktop attempt.
//!
//! The service must obtain authority from the authenticated gateway and browser,
//! recheck current authorization before accepting a start, and commit each
//! returned state and audit event in the same locked transaction.

pub use flyw8t_protocol::desktop::{
    Binding, EndReason, EndpointReport, PhysicalDesktop, Technician,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Supplied by the server from the live enrolled connection, never from a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    pub connection_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub endpoint: Endpoint,
    pub binding: Binding,
    /// A grant admits a start before this deadline. An already observed
    /// session may subsequently end after the deadline.
    pub start_before: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    EndpointReport {
        from: Endpoint,
        binding: Binding,
        report: EndpointReport,
    },
    /// Authenticated endpoint observation before a first frame. Only an attended
    /// grant can produce this event. A relay deadline is observation loss.
    ConsentFailed {
        from: Endpoint,
        binding: Binding,
        reason: ConsentFailure,
    },
    /// An authorized browser request or a server policy decision to stop.
    StopRequested,
    /// The server lost its proof of ongoing endpoint state on this connection.
    ObservationLost(Endpoint),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentFailure {
    Declined,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    AwaitingEndpoint,
    Started,
    Stopping,
    ConsentFailed(ConsentFailure),
    Ended(EndReason),
    OutcomeUnknown,
}

/// Stored evidence for the initiating operator. This projection deliberately
/// carries no workstation, viewer or connection credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptStatus {
    pub device_id: Uuid,
    pub attempt_id: Uuid,
    pub state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    Started,
    ConsentFailed(ConsentFailure),
    Ended(EndReason),
    OutcomeUnknown { start_observed: bool },
}

/// Audit identity comes from the stored attempt. Keep credentials and peer
/// fingerprints out of audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEvent {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    pub technician_id: Uuid,
    pub attempt_id: Uuid,
    pub desktop: PhysicalDesktop,
    pub kind: AuditKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub to: State,
    pub audit: Option<AuditEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    WrongEndpoint,
    WrongBinding,
    StartExpired,
    EndBeforeStart,
    ConflictingEnd,
    ObservationClosed,
}

/// A duplicate or an already-applied request returns no transition. A rejected
/// event never changes the record. The receipt time is the server's clock.
pub fn decide(
    attempt: &Attempt,
    current: State,
    event: Event,
    received_at: OffsetDateTime,
) -> Result<Option<Transition>, Rejected> {
    let change = |to, kind: Option<AuditKind>| {
        Ok(Some(Transition {
            to,
            audit: kind.map(|kind| AuditEvent {
                organization_id: attempt.endpoint.organization_id,
                device_id: attempt.endpoint.device_id,
                technician_id: attempt.binding.technician.user_id,
                attempt_id: attempt.binding.attempt_id,
                desktop: attempt.binding.desktop,
                kind,
            }),
        }))
    };

    match event {
        Event::EndpointReport {
            from,
            binding,
            report,
        } => {
            if from != attempt.endpoint {
                return Err(Rejected::WrongEndpoint);
            }
            if binding != attempt.binding {
                return Err(Rejected::WrongBinding);
            }
            match (current, report) {
                (State::AwaitingEndpoint, EndpointReport::FirstFrameSent) => {
                    if received_at >= attempt.start_before {
                        return Err(Rejected::StartExpired);
                    }
                    change(State::Started, Some(AuditKind::Started))
                }
                (State::AwaitingEndpoint, EndpointReport::Ended(_)) => {
                    Err(Rejected::EndBeforeStart)
                }
                (State::Started | State::Stopping, EndpointReport::Ended(reason)) => {
                    change(State::Ended(reason), Some(AuditKind::Ended(reason)))
                }
                (State::Ended(previous), EndpointReport::Ended(reason)) if previous != reason => {
                    Err(Rejected::ConflictingEnd)
                }
                (State::ConsentFailed(_) | State::OutcomeUnknown, _) => {
                    Err(Rejected::ObservationClosed)
                }
                _ => Ok(None),
            }
        }
        Event::ConsentFailed {
            from,
            binding,
            reason,
        } => {
            if from != attempt.endpoint {
                return Err(Rejected::WrongEndpoint);
            }
            if binding != attempt.binding || binding.desktop != PhysicalDesktop::SignedIn {
                return Err(Rejected::WrongBinding);
            }
            match current {
                State::AwaitingEndpoint if received_at >= attempt.start_before => {
                    Err(Rejected::StartExpired)
                }
                State::AwaitingEndpoint => change(
                    State::ConsentFailed(reason),
                    Some(AuditKind::ConsentFailed(reason)),
                ),
                State::ConsentFailed(previous) if reason == previous => Ok(None),
                _ => Err(Rejected::ObservationClosed),
            }
        }
        Event::StopRequested => match current {
            State::AwaitingEndpoint => change(
                State::OutcomeUnknown,
                Some(AuditKind::OutcomeUnknown {
                    start_observed: false,
                }),
            ),
            State::Started => change(State::Stopping, None),
            State::Stopping | State::ConsentFailed(_) | State::Ended(_) | State::OutcomeUnknown => {
                Ok(None)
            }
        },
        Event::ObservationLost(from) => {
            if from != attempt.endpoint {
                return Err(Rejected::WrongEndpoint);
            }
            match current {
                State::AwaitingEndpoint | State::Started | State::Stopping => change(
                    State::OutcomeUnknown,
                    Some(AuditKind::OutcomeUnknown {
                        start_observed: current != State::AwaitingEndpoint,
                    }),
                ),
                State::ConsentFailed(_) | State::Ended(_) | State::OutcomeUnknown => Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::Capability;
    use time::Duration;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn attempt() -> Attempt {
        Attempt {
            endpoint: Endpoint {
                organization_id: id(1),
                device_id: id(2),
                connection_id: id(3),
            },
            binding: Binding {
                attempt_id: id(4),
                technician: Technician {
                    user_id: id(5),
                    browser_session_id: id(6),
                },
                desktop: PhysicalDesktop::SignIn,
                desktop_incarnation: id(7),
                capability: Capability::ViewScreen,
                peer_sha256: [42; 32],
            },
            start_before: OffsetDateTime::UNIX_EPOCH + Duration::seconds(30),
        }
    }

    fn report(attempt: &Attempt, report: EndpointReport) -> Event {
        Event::EndpointReport {
            from: attempt.endpoint,
            binding: attempt.binding,
            report,
        }
    }

    fn before_expiry(attempt: &Attempt) -> OffsetDateTime {
        attempt.start_before - Duration::seconds(1)
    }

    #[test]
    fn consent_failure_closes_only_the_matching_pending_attempt() {
        let mut a = attempt();
        a.binding.desktop = PhysicalDesktop::SignedIn;
        let when = before_expiry(&a);
        let fail = |from, binding, reason| Event::ConsentFailed {
            from,
            binding,
            reason,
        };
        let pending = State::AwaitingEndpoint;
        let declined = fail(a.endpoint, a.binding, ConsentFailure::Declined);
        let timeout = fail(a.endpoint, a.binding, ConsentFailure::TimedOut);
        let mut other = a.endpoint;
        other.connection_id = id(8);
        let mut wrong = a.binding;
        wrong.peer_sha256 = [1; 32];
        let stale = fail(other, a.binding, ConsentFailure::Declined);
        let forged = fail(a.endpoint, wrong, ConsentFailure::TimedOut);
        assert_eq!(
            decide(&a, pending, stale, when),
            Err(Rejected::WrongEndpoint)
        );
        assert_eq!(
            decide(&a, pending, forged, when),
            Err(Rejected::WrongBinding)
        );
        assert_eq!(
            decide(&a, pending, timeout, a.start_before),
            Err(Rejected::StartExpired)
        );
        for (event, reason) in [
            (declined, ConsentFailure::Declined),
            (timeout, ConsentFailure::TimedOut),
        ] {
            let transition = decide(&a, pending, event, when).unwrap().unwrap();
            let closed = State::ConsentFailed(reason);
            assert_eq!(transition.to, closed);
            assert_eq!(
                transition.audit.unwrap().kind,
                AuditKind::ConsentFailed(reason)
            );
            assert_eq!(decide(&a, closed, event, when), Ok(None));
            let lost = Event::ObservationLost(a.endpoint);
            assert_eq!(decide(&a, closed, lost, when), Ok(None));
            assert_eq!(decide(&a, closed, Event::StopRequested, when), Ok(None));
            let start = report(&a, EndpointReport::FirstFrameSent);
            assert_eq!(
                decide(&a, closed, start, when),
                Err(Rejected::ObservationClosed)
            );
            for state in [
                State::Started,
                State::Stopping,
                State::Ended(EndReason::LocalStop),
                State::OutcomeUnknown,
            ] {
                assert_eq!(
                    decide(&a, state, event, when),
                    Err(Rejected::ObservationClosed)
                );
            }
        }
        let denied = State::ConsentFailed(ConsentFailure::Declined);
        assert_eq!(
            decide(&a, denied, timeout, when),
            Err(Rejected::ObservationClosed)
        );
    }

    #[test]
    fn only_endpoint_observations_record_start_and_end() {
        let a = attempt();
        let when = before_expiry(&a);
        let start = report(&a, EndpointReport::FirstFrameSent);
        let end = report(&a, EndpointReport::Ended(EndReason::LocalStop));

        assert_eq!(
            decide(&a, State::AwaitingEndpoint, end, when),
            Err(Rejected::EndBeforeStart)
        );
        let started = decide(&a, State::AwaitingEndpoint, start, when)
            .unwrap()
            .unwrap();
        assert_eq!(
            started,
            Transition {
                to: State::Started,
                audit: Some(AuditEvent {
                    organization_id: id(1),
                    device_id: id(2),
                    technician_id: id(5),
                    attempt_id: id(4),
                    desktop: PhysicalDesktop::SignIn,
                    kind: AuditKind::Started,
                }),
            }
        );

        let stopping = decide(&a, started.to, Event::StopRequested, when)
            .unwrap()
            .unwrap();
        assert_eq!(
            stopping,
            Transition {
                to: State::Stopping,
                audit: None,
            }
        );
        assert_eq!(decide(&a, stopping.to, start, when), Ok(None));

        let ended = decide(&a, stopping.to, end, a.start_before)
            .unwrap()
            .unwrap();
        assert_eq!(ended.to, State::Ended(EndReason::LocalStop));
        assert_eq!(
            ended.audit,
            Some(AuditEvent {
                kind: AuditKind::Ended(EndReason::LocalStop),
                ..started.audit.unwrap()
            })
        );
        assert_eq!(decide(&a, ended.to, end, when), Ok(None));
        assert_eq!(decide(&a, ended.to, start, when), Ok(None));
        assert_eq!(
            decide(
                &a,
                ended.to,
                report(&a, EndpointReport::Ended(EndReason::DesktopChanged)),
                when,
            ),
            Err(Rejected::ConflictingEnd)
        );
    }

    #[test]
    fn matches_all_authoritative_and_grant_fields() {
        let a = attempt();
        let when = before_expiry(&a);
        for from in [
            Endpoint {
                organization_id: id(11),
                ..a.endpoint
            },
            Endpoint {
                device_id: id(12),
                ..a.endpoint
            },
            Endpoint {
                connection_id: id(13),
                ..a.endpoint
            },
        ] {
            assert_eq!(
                decide(
                    &a,
                    State::AwaitingEndpoint,
                    Event::EndpointReport {
                        from,
                        binding: a.binding,
                        report: EndpointReport::FirstFrameSent,
                    },
                    when,
                ),
                Err(Rejected::WrongEndpoint)
            );
            assert_eq!(
                decide(&a, State::Started, Event::ObservationLost(from), when),
                Err(Rejected::WrongEndpoint)
            );
        }
        for binding in [
            Binding {
                attempt_id: id(14),
                ..a.binding
            },
            Binding {
                technician: Technician {
                    user_id: id(15),
                    ..a.binding.technician
                },
                ..a.binding
            },
            Binding {
                technician: Technician {
                    browser_session_id: id(16),
                    ..a.binding.technician
                },
                ..a.binding
            },
            Binding {
                desktop_incarnation: id(17),
                ..a.binding
            },
            Binding {
                desktop: PhysicalDesktop::SignedIn,
                ..a.binding
            },
            Binding {
                capability: Capability::ControlInput,
                ..a.binding
            },
            Binding {
                peer_sha256: [65; 32],
                ..a.binding
            },
        ] {
            for (state, observed) in [
                (State::AwaitingEndpoint, EndpointReport::FirstFrameSent),
                (State::Started, EndpointReport::Ended(EndReason::LocalStop)),
            ] {
                assert_eq!(
                    decide(
                        &a,
                        state,
                        Event::EndpointReport {
                            from: a.endpoint,
                            binding,
                            report: observed,
                        },
                        when,
                    ),
                    Err(Rejected::WrongBinding)
                );
            }
        }
    }

    #[test]
    fn deadline_applies_to_first_start_only() {
        let a = attempt();
        let start = report(&a, EndpointReport::FirstFrameSent);
        assert_eq!(
            decide(&a, State::AwaitingEndpoint, start, a.start_before),
            Err(Rejected::StartExpired)
        );
        assert_eq!(decide(&a, State::Started, start, a.start_before), Ok(None));
        let end = report(&a, EndpointReport::Ended(EndReason::WorkerExited));
        assert_eq!(
            decide(&a, State::Started, end, a.start_before)
                .unwrap()
                .unwrap()
                .to,
            State::Ended(EndReason::WorkerExited)
        );
    }

    #[test]
    fn losing_observation_or_stopping_early_cannot_fabricate_an_end() {
        let a = attempt();
        let when = before_expiry(&a);
        let lost = Event::ObservationLost(a.endpoint);
        for (prior, event, start_observed) in [
            (State::AwaitingEndpoint, Event::StopRequested, false),
            (State::AwaitingEndpoint, lost, false),
            (State::Started, lost, true),
            (State::Stopping, lost, true),
        ] {
            let unknown = decide(&a, prior, event, when).unwrap().unwrap();
            assert_eq!(unknown.to, State::OutcomeUnknown);
            assert_eq!(
                unknown.audit.unwrap().kind,
                AuditKind::OutcomeUnknown { start_observed }
            );
            assert_eq!(decide(&a, unknown.to, event, when), Ok(None));

            for observed in [
                EndpointReport::FirstFrameSent,
                EndpointReport::Ended(EndReason::TransportLost),
            ] {
                assert_eq!(
                    decide(&a, unknown.to, report(&a, observed), when),
                    Err(Rejected::ObservationClosed)
                );
            }
        }
    }
}
