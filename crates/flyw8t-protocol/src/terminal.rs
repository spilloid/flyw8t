//! Frames for a human technician's live PowerShell session on an opted-in agent.

use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

pub const CAP_BACKGROUND_TERMINAL: &str = "background_terminal.v1";
pub const CAP_SIGNED_IN_TERMINAL: &str = "signed_in_terminal.v1";
pub const TERMINAL_FRAME_BYTES: usize = 4096;
pub const TERMINAL_REPLAY_BYTES: usize = 256 * 1024;
pub const TERMINAL_LEASE: Duration = Duration::from_secs(15);
pub const TERMINAL_RENEWAL: Duration = Duration::from_secs(5);
pub const TERMINAL_GRACE: Duration = Duration::from_secs(5 * 60);
pub const TERMINAL_CONSENT_TIMEOUT: Duration = Duration::from_secs(45);

/// The endpoint must verify the requested mode before reporting Ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalAccount {
    LocalSystem,
    SignedInUser,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalCommand {
    Open {
        attachment: Uuid,
        account: TerminalAccount,
        /// Display text for the local attended prompt, never an authorization input.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_by: Option<String>,
    },
    Resume {
        attachment: Uuid,
        account: TerminalAccount,
        offset: u64,
    },
    /// Confirm the still-authorized browser attachment after local consent.
    ConfirmConsent {
        attachment: Uuid,
        challenge: Uuid,
    },
    Input {
        attachment: Uuid,
        sequence: u64,
        data: String,
    },
    Renew {
        attachment: Uuid,
        check: Uuid,
    },
    Detach {
        attachment: Uuid,
    },
    Close {
        attachment: Uuid,
        reason: TerminalEndReason,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalEvent {
    /// The local participant has approved. No shell is available until the
    /// current server connection confirms this attachment and the agent sends Ready.
    ConsentGranted {
        attachment: Uuid,
        challenge: Uuid,
    },
    Ready {
        attachment: Uuid,
        account: TerminalAccount,
        /// First available byte at or after the requested replay offset.
        offset: u64,
    },
    Output {
        attachment: Uuid,
        offset: u64,
        data: Vec<u8>,
    },
    Ack {
        attachment: Uuid,
        sequence: u64,
    },
    LeaseRenewed {
        attachment: Uuid,
        check: Uuid,
    },
    Ended {
        attachment: Uuid,
        reason: TerminalEndReason,
    },
    Rejected {
        attachment: Uuid,
        reason: TerminalEndReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalEndReason {
    Closed,
    ProcessExited,
    PolicyDisabled,
    AccessRevoked,
    Expired,
    AgentStopped,
    Unavailable,
    Busy,
    InvalidInput,
    ConsentDeclined,
    ConsentTimedOut,
    ParticipantEnded,
    UserSessionEnded,
}

impl std::fmt::Debug for TerminalCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TerminalCommand")
    }
}

impl std::fmt::Debug for TerminalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TerminalEvent")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentMsg, ServerMsg};

    #[test]
    fn local_system_open_is_compatible_with_agents_that_deny_unknown_fields() {
        let attachment = Uuid::nil();
        let open = TerminalCommand::Open {
            attachment,
            account: TerminalAccount::LocalSystem,
            requested_by: None,
        };
        let legacy = serde_json::json!({
            "type": "open",
            "attachment": attachment,
            "account": "local_system"
        });
        assert_eq!(serde_json::to_value(&open).unwrap(), legacy);
        assert_eq!(
            serde_json::from_value::<TerminalCommand>(legacy).unwrap(),
            open
        );
    }

    #[test]
    fn attended_open_has_its_own_mode_and_prompt_label() {
        let open = TerminalCommand::Open {
            attachment: Uuid::nil(),
            account: TerminalAccount::SignedInUser,
            requested_by: Some("Technician".into()),
        };
        let wire = serde_json::to_value(&open).unwrap();
        assert_eq!(wire["account"], "signed_in_user");
        assert_eq!(wire["requested_by"], "Technician");
        assert_eq!(
            serde_json::from_value::<TerminalCommand>(wire).unwrap(),
            open
        );
    }

    #[test]
    fn attended_consent_is_distinct_from_shell_readiness() {
        let attachment = Uuid::from_u128(2);
        let challenge = Uuid::from_u128(3);
        let grant = TerminalEvent::ConsentGranted {
            attachment,
            challenge,
        };
        let wire = serde_json::to_value(&grant).unwrap();
        assert_eq!(wire["type"], "consent_granted");
        assert_eq!(wire["challenge"], challenge.to_string());
        assert_eq!(
            serde_json::from_value::<TerminalEvent>(wire).unwrap(),
            grant
        );

        let confirm = TerminalCommand::ConfirmConsent {
            attachment,
            challenge,
        };
        let wire = serde_json::to_value(&confirm).unwrap();
        assert_eq!(wire["type"], "confirm_consent");
        assert_eq!(
            serde_json::from_value::<TerminalCommand>(wire).unwrap(),
            confirm
        );
    }

    #[test]
    fn terminal_frames_round_trip_without_debugging_contents() {
        let attachment = Uuid::nil();
        let command = ServerMsg::BackgroundTerminal {
            session_id: Uuid::nil(),
            command: TerminalCommand::Input {
                attachment,
                sequence: 1,
                data: "technician input\u{3}".into(),
            },
        };
        let event = AgentMsg::BackgroundTerminal {
            session_id: Uuid::nil(),
            event: TerminalEvent::Output {
                attachment,
                offset: 7,
                data: b"process output".to_vec(),
            },
        };
        assert!(!format!("{command:?}").contains("technician input"));
        assert!(!format!("{event:?}").contains("112, 114, 111"));
        let wire = serde_json::to_string(&command).unwrap();
        assert_eq!(serde_json::from_str::<ServerMsg>(&wire).unwrap(), command);
        let wire = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<AgentMsg>(&wire).unwrap(), event);
    }
}
