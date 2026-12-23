//! The flyw8t web console, rendered on the server with Leptos.
//!
//! Every page is complete HTML that works with JavaScript disabled: forms post, the server
//! redirects, and in-flight jobs refresh with a meta refresh until they reach a final state.
//! See `docs/decisions/ADR-0003-web-ui-ssr-first.md`.

mod admin;
mod directory;
pub use directory::directory_page;
pub mod fmt;
pub mod model;
mod network;
mod pages;
pub mod schedules;

pub use admin::{audit_page, audit_query, user_page};
pub use network::*;
pub use pages::*;

/// Stylesheet served at `/static/app.css`.
pub const STYLESHEET: &str = include_str!("app.css");

/// Inline script authorized by its CSP hash only on the one-time enrollment confirmation.
pub const ENROLLMENT_COPY_JS: &str = include_str!("enrollment_copy.js");

/// Script for the attended-support pages only (ADR-0010), served at `/static/support.js`.
pub const SUPPORT_JS: &str = concat!(
    "(() => {\n",
    include_str!("support-screenshot.js"),
    "\n",
    include_str!("support.js"),
    "\n})();"
);

/// The live browser terminal and its locally served terminal renderer.
pub const TERMINAL_JS: &str = include_str!("terminal.js");
pub const XTERM_JS: &str = include_str!("vendor/xterm/xterm.js");
pub const XTERM_CSS: &str = include_str!("vendor/xterm/xterm.css");

/// Script for the script editor page only (ADR-0014), served at `/static/editor.js`.
pub const EDITOR_JS: &str = include_str!("editor.js");

/// Script for the passkey pages only (registration and sudo mode; ADR-0014), served at `/static/passkey.js`.
pub const PASSKEY_JS: &str = include_str!("passkey.js");

/// Script for the live lab preview, served at `/static/desktop-pilot.js`.
#[cfg(feature = "desktop-pilot")]
pub const DESKTOP_PILOT_JS: &str = include_str!("desktop-pilot.js");

/// Script for the live desktop lab alpha, served at `/static/desktop-alpha.js`.
#[cfg(feature = "desktop-pilot")]
pub const DESKTOP_ALPHA_JS: &str = include_str!("desktop-alpha.js");

/// Icon served at `/static/icon.svg` and `/favicon.ico`.
pub const ICON_SVG: &str = include_str!("icon.svg");

/// Web app manifest, served at `/manifest.webmanifest`: makes the console installable on a
/// phone's home screen (ADR-0011). It names only static assets; no data is cached.
pub const MANIFEST: &str = include_str!("manifest.webmanifest");

/// Home-screen icons, served at `/static/icons/<name>`.
pub const APP_ICONS: &[(&str, &str, &[u8])] = &[
    (
        "icon-192.png",
        "image/png",
        include_bytes!("icons/icon-192.png"),
    ),
    (
        "icon-512.png",
        "image/png",
        include_bytes!("icons/icon-512.png"),
    ),
    (
        "icon-maskable-512.png",
        "image/png",
        include_bytes!("icons/icon-maskable-512.png"),
    ),
    (
        "apple-touch-icon.png",
        "image/png",
        include_bytes!("icons/apple-touch-icon.png"),
    ),
    (
        "icon-maskable.svg",
        "image/svg+xml",
        include_bytes!("icons/icon-maskable.svg"),
    ),
];
