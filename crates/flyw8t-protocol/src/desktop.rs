//! Wire identity and lifecycle evidence for an already approved desktop session.
//! No receipt grants access or identifies the sending endpoint.
use serde::{Deserialize, Serialize};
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
