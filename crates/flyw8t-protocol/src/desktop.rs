//! Wire identity and lifecycle evidence for an already approved desktop session.
//! No receipt grants access or identifies the sending endpoint.
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

pub const CAP_DESKTOP_RECEIPTS: &str = "desktop.receipts.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Technician {
    pub user_id: Uuid,
    pub browser_session_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalDesktop {
    SignIn,
    SignedIn,
}

/// Capability values fit the gateway's 64-character limit. Only a public
/// fingerprint travels here. The verification key always comes from local state.
pub const CAP_SIGNED_DESKTOP: &str = "desktop.grant.v1";

pub fn signer_capability(public: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let hash = ring::digest::digest(&ring::digest::SHA256, public);
    format!(
        "{CAP_SIGNED_DESKTOP}.{}",
        URL_SAFE_NO_PAD.encode(hash.as_ref())
    )
}

/// Sign the exact typed authorization and the identity shown on the local
/// notice. A fresh endpoint target is scoped to one enrollment connection.
pub fn grant_message(grant: &ConsentGrant, technician: &str) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&("flyw8t/desktop/open/v1", grant, technician))
}

/// The binding from the original grant. The desktop incarnation is opaque
/// outside the endpoint. The peer fingerprint identifies the authorized viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Binding {
    pub attempt_id: Uuid,
    pub technician: Technician,
    pub desktop: PhysicalDesktop,
    pub desktop_incarnation: Uuid,
    pub capability: Capability,
    pub peer_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentMode {
    AskFirst,
    NotifyWithStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedPolicy {
    pub revision: i64,
    pub mode: ConsentMode,
}

/// Issued for one attempt on its authenticated enrollment connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentGrant {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    pub binding: Binding,
    pub policy: AppliedPolicy,
    /// Deadline for admitting the attempt and establishing local permission.
    #[serde(with = "time::serde::rfc3339")]
    pub start_before: OffsetDateTime,
    /// Deadline for ongoing media and input, including an already admitted attempt.
    #[serde(with = "time::serde::rfc3339")]
    pub active_until: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    LocalStop,
    Revoked,
    DesktopChanged,
    TransportLost,
    WorkerExited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointReport {
    /// The endpoint started sending frames on the grant's verified peer.
    /// Capture alone and browser signaling do not produce this report.
    FirstFrameSent,
    /// The endpoint observed the session stop and its input and media cleanup.
    Ended(EndReason),
}

/// What a session may do. A browser can share pixels and nothing more (`ViewScreen`); input
/// needs the native helper and its own consent (`ControlInput`, ADR-0012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ViewScreen,
    /// Keyboard and mouse, through the native helper (ADR-0012). Always includes viewing.
    ControlInput,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::ViewScreen => "view_screen",
            Capability::ControlInput => "control_input",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "view_screen" => Some(Capability::ViewScreen),
            "control_input" => Some(Capability::ControlInput),
            _ => None,
        }
    }

    /// Exactly what the person being helped is told they are allowing.
    pub fn consent_text(self) -> &'static str {
        match self {
            Capability::ViewScreen => {
                "See what you choose to share: one browser tab, one window, or your screen. They cannot click, type, or control anything unless control is also listed here."
            }
            Capability::ControlInput => {
                "Use your mouse and keyboard, after you start the flyw8t helper and allow it there too. You see who is in control the whole time and can stop it at once. It cannot reach administrator (UAC) prompts and leaves nothing installed."
            }
        }
    }
}

/// One bounded signed-out VM preview, valid only on the locally armed test endpoint.
/// The signature covers this exact struct in serde_json field order.
#[cfg(feature = "desktop-pilot")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotGrant {
    pub device_id: Uuid,
    pub binding: Binding,
    pub peer: String,
    pub expires_at: i64,
}

#[cfg(feature = "desktop-pilot")]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PilotFrame {
    pub sender: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[cfg(feature = "desktop-pilot")]
impl std::fmt::Debug for PilotFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PilotFrame([redacted])")
    }
}

/// Negotiated on the authenticated device socket. Older agents receive no new commands.
pub const CAP_DESKTOP_LIVE: &str = "desktop.signed_in.v1";
/// A separate provider for the physical Windows sign-in console. Requires a
/// pinned signing key, confirmed endpoint opt-in and a working local Stop.
pub const CAP_SIGN_IN: &str = "desktop.sign_in.v1";
/// Support for reporting physical console state independently of session targets.
pub const CAP_CONSOLE_STATE: &str = "desktop.console_state.v1";
/// Declined and Timeout come only from the visible Ask first prompt. Older agents
/// could report a dismissal as Declined or a startup deadline as Timeout.
pub const CAP_DESKTOP_PROMPT_OUTCOME: &str = "desktop.prompt_outcome.v1";
pub const MAX_DESKTOP_FRAME: usize = 700 * 1024;

/// A local observation only. No Windows user or session identifiers travel on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleState {
    SignedOut,
    Locked,
    Unlocked,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopStatus {
    pub policy: AppliedPolicy,
    pub opted_in: bool,
    /// Opaque active session incarnations. No user names or Windows identifiers.
    pub targets: Vec<Uuid>,
    /// Absent on legacy connections. Never interpret presence as authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ConsoleState>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopInput {
    Key { code: String, down: bool },
    Pointer { x: u16, y: u16, buttons: u8 },
    Wheel { delta: i16 },
    Release,
    Stop,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopEvent {
    Declined,
    Unavailable,
    Timeout,
    Frame { annex_b: String },
}

// Protocol envelopes implement Debug. Never include keyboard or picture data.
impl std::fmt::Debug for DesktopInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopInput(redacted)")
    }
}
impl std::fmt::Debug for DesktopEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DesktopEvent(redacted)")
    }
}
