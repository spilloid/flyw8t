//! flyw8t control plane.
//!
//! One process: the agent gateway (`/api/agent/ws`), the job orchestrator and its deadline
//! sweeper, the server-rendered web console, and the JSON API. PostgreSQL is the record of
//! truth; the only in-memory state is the registry of live connections and rate-limit windows,
//! both of which are safe to lose on restart. See `docs/architecture.md`.

// SQL rows are decoded into tuples next to the query that defines them; naming every
// tuple type would move the column list away from the SELECT it must match.
#![allow(clippy::type_complexity)]

mod agent_update_policy;
pub mod agent_update_release;
pub mod api;
pub mod audit;
pub mod auth;
mod browser_rdp;
pub mod client_ip;
pub mod config;
mod desktop_admission;
#[cfg(feature = "desktop-pilot")]
pub mod desktop_alpha;
pub mod desktop_audit;
mod desktop_live;
#[cfg(feature = "desktop-pilot")]
pub mod desktop_pilot;
pub mod desktop_policy;
pub mod desktop_receipts;
pub mod devices;
pub mod directory;
pub mod error;
pub mod fields;
pub mod gateway;
pub mod hosted;
mod hosted_handoff;
pub mod jobs;
pub mod metrics;
pub mod mfa;
mod migrations;
pub mod network;
pub mod oidc;
pub mod passkeys;
pub mod queries;
pub mod ratelimit;
pub mod registry;
pub mod remote_access;
pub mod schedules;
pub mod scim;
pub mod script_check;
pub mod script_runs;
pub mod scripts;
pub mod sessions;
pub mod support;
mod terminal_admission;
mod terminal_session;
mod terminal_status;
pub mod totp;
pub mod trust;
pub mod users;
pub mod web;
mod windows_installer;

use anyhow::Context;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use config::Config;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

pub struct AppState {
    pub db: PgPool,
    pub config: Config,
    pub registry: registry::Registry,
    #[cfg(feature = "desktop-pilot")]
    pub desktop_pilot: desktop_pilot::Pilot,
    #[cfg(feature = "desktop-pilot")]
    pub desktop_alpha: desktop_alpha::Alpha,
    desktop_requests: desktop_admission::Requests,
    pub limiter: ratelimit::RateLimiter,
    pub remote_access: Box<dyn remote_access::RemoteAccessProvider>,
    pub support: support::SupportHub,
    terminal_admissions: terminal_admission::Admissions,
    terminal_sessions: terminal_session::Hub,
    pub started_unix: u64,
    pub bodies: BodyGate,
    pub oidc_flows: oidc::Flows,
    pub windows_agent_template: tokio::sync::OnceCell<Vec<u8>>,
}

pub type Shared = Arc<AppState>;

/// Connect, migrate, bootstrap the first administrator if configured.
pub async fn init(config: Config) -> anyhow::Result<Shared> {
    let db = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("connecting to PostgreSQL")?;
    migrations::run(&db).await.context("applying migrations")?;
    if let Some((_, rp_id)) = flyw8t_protocol::webauthn::origin_and_rp_id(&config.public_url) {
        if !flyw8t_protocol::webauthn::rp_id_usable(&rp_id) {
            tracing::warn!(
                public_url = %config.public_url,
                "FLYW8T_PUBLIC_URL is an IP address: browsers refuse passkeys for it, so sudo mode (field definitions, \
                 users, API tokens, second-factor resets) is unavailable; use a host name"
            );
        }
    }
    let state = Arc::new(AppState {
        db,
        config,
        registry: Default::default(),
        #[cfg(feature = "desktop-pilot")]
        desktop_pilot: Default::default(),
        #[cfg(feature = "desktop-pilot")]
        desktop_alpha: Default::default(),
        desktop_requests: Default::default(),
        limiter: Default::default(),
        remote_access: Box::new(remote_access::NotConfigured),
        support: Default::default(),
        terminal_admissions: Default::default(),
        terminal_sessions: Default::default(),
        started_unix: time::OffsetDateTime::now_utc().unix_timestamp() as u64,
        bodies: BodyGate::default(),
        oidc_flows: Default::default(),
        windows_agent_template: Default::default(),
    });
    // The frame's product links are the process's configuration, like its version: the first server started in a
    // process sets them.
    let _ = web::FAMILY.set(state.config.family_links.clone());
    bootstrap_admin(&state).await?;
    Ok(state)
}

/// Create the first administrator from configuration, only when no users exist. There is no
/// "first visitor becomes admin" path.
async fn bootstrap_admin(state: &Shared) -> anyhow::Result<()> {
    let Some((email, password)) = state.config.bootstrap_admin.clone() else {
        return Ok(());
    };
    let (none,): (bool,) = sqlx::query_as("SELECT NOT EXISTS (SELECT 1 FROM users)")
        .fetch_one(&state.db)
        .await?;
    if !none {
        return Ok(());
    }
    anyhow::ensure!(
        password.chars().count() >= auth::MIN_PASSWORD_LEN,
        "FLYW8T_BOOTSTRAP_ADMIN_PASSWORD must be at least {} characters",
        auth::MIN_PASSWORD_LEN
    );
    let email = email.trim().to_lowercase();
    let (id,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO users (email, display_name, password_hash, role) VALUES ($1, 'Administrator', $2, 'admin') RETURNING id",
    )
    .bind(&email)
    .bind(auth::hash_password(&password)?)
    .fetch_one(&state.db)
    .await?;
    audit::Audit::system("user.bootstrap_admin")
        .target("user", id)
        .detail(serde_json::json!({ "email": email }))
        .record(&state.db)
        .await?;
    tracing::info!(%email, "created bootstrap administrator");
    Ok(())
}

pub fn router(state: Shared) -> Router {
    let routes = Router::new();
    #[cfg(feature = "desktop-pilot")]
    let routes = routes
        .route(
            "/api/devices/{id}/desktop-pilot",
            post(desktop_pilot::capture).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/devices/{id}/desktop-pilot/escape",
            post(desktop_pilot::escape).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/static/desktop-pilot.js", get(web::desktop_pilot_script));

    let routes = routes
        .route(
            "/organizations/{id}/desktop-policy",
            post(desktop_policy::organization),
        )
        .route("/devices/{id}/desktop-policy", post(desktop_policy::device))
        .route(
            "/api/devices/{id}/desktop/admit",
            post(desktop_admission::admit).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .route("/static/desktop-alpha.js", get(web::desktop_alpha_script))
        .route("/api/devices/{id}/desktop", get(desktop_admission::socket));

    routes
        .merge(scim::routes())
        .merge(hosted::routes())
        .merge(hosted_handoff::routes())
        .route("/login/oidc", get(oidc::start))
        .route("/login/oidc/callback", get(oidc::callback))
        .route("/admin/directory", get(directory::admin_page))
        .route("/admin/directory/mappings", post(directory::map_group))
        .route(
            "/admin/directory/mappings/{id}/remove",
            post(directory::remove_mapping),
        )
        .route(
            "/admin/directory/credentials",
            post(directory::create_credential),
        )
        .route(
            "/admin/directory/credentials/{id}/revoke",
            post(directory::revoke_credential),
        )
        .route("/login", get(web::login_form).post(web::login))
        .route("/logout", post(web::logout))
        .route("/login/mfa", get(mfa::challenge_form).post(mfa::challenge))
        .route(
            "/login/passkey",
            get(passkeys::sign_in_form).post(passkeys::sign_in),
        )
        .route("/account", get(mfa::account))
        .route("/account/password", post(users::change_password))
        .route("/account/mfa", get(mfa::setup_form).post(mfa::setup))
        .route("/account/mfa/recovery-codes", post(mfa::regenerate_codes))
        .route("/account/mfa/disable", post(mfa::disable))
        .route("/account/passkeys/new", get(passkeys::new_form))
        .route("/account/passkeys", post(passkeys::register))
        .route("/account/passkeys/{id}/remove", post(passkeys::remove))
        .route("/account/sessions/{id}/revoke", post(sessions::revoke))
        .route(
            "/account/sessions/revoke-others",
            post(sessions::revoke_others),
        )
        .route("/sudo", get(passkeys::sudo_form).post(passkeys::sudo))
        .route("/", get(web::overview))
        .route("/devices", get(web::devices))
        .route("/console/devices", get(web::palette_devices))
        .route("/workspace-devices", get(web::workspace_devices))
        .route("/network", get(network::workspace))
        .route("/network/assets/{id}", get(network::detail))
        .route("/network/assets/{id}/open", post(network::open_interface))
        .route("/sites/{id}/network-collectors", post(network::register))
        .route("/network/collectors/{id}", get(network::collector_page))
        .route(
            "/network/collectors/{id}/access",
            post(network::configure_access),
        )
        .route("/network/collectors/{id}/revoke", post(network::revoke))
        .route(
            "/probe/devices",
            post(network::ingest).layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)),
        )
        .route("/probe/heartbeat", post(network::heartbeat))
        .route("/devices/{id}", get(web::device))
        .route("/devices/{id}/activity", get(web::device_activity))
        .route("/devices/{id}/join", get(support::join_device))
        .route("/devices/{id}/rdp", post(browser_rdp::open))
        .route(
            "/devices/{id}/rdp/settings",
            get(browser_rdp::settings).post(browser_rdp::save),
        )
        .route(
            "/devices/{id}/physical-console/check",
            post(web::check_physical_console),
        )
        .route(
            "/devices/{id}/background-terminal/check",
            post(terminal_admission::check),
        )
        .route(
            "/devices/{id}/background-terminal/admission",
            post(terminal_admission::confirm),
        )
        .route(
            "/devices/{device}/background-terminal/sessions/{session}",
            get(terminal_session::session_page),
        )
        .route(
            "/devices/{device}/background-terminal/sessions/{session}/ws",
            get(terminal_session::session_ws),
        )
        .route(
            "/devices/{device}/background-terminal/sessions/{session}/end",
            post(terminal_session::request_end),
        )
        .route(
            "/devices/{device}/background-terminal/sessions/{session}/status",
            get(terminal_status::browser_status),
        )
        .route("/devices/{id}/jobs", post(web::run_job))
        .route("/devices/{id}/revoke", post(web::revoke_device))
        .route("/devices/{id}/edit", post(devices::edit))
        .route(
            "/devices/{id}/agent-update-policy",
            post(agent_update_policy::device),
        )
        .route("/devices/{id}/retire", post(devices::retire))
        .route("/devices/bulk", post(devices::bulk))
        .route("/devices/bulk/run", post(devices::bulk_run))
        .route("/devices/bulk/retire", post(devices::bulk_retire))
        .route(
            "/admin/fields",
            get(fields::admin_page).post(fields::define),
        )
        .route("/admin/fields/{id}/archive", post(fields::archive))
        .route("/fields/{id}/value", post(fields::set_value))
        .route("/fields/{id}/history", get(fields::history))
        .route("/scripts", get(scripts::list_page).post(scripts::create))
        .route("/scripts/devices", get(script_runs::choose_device))
        .route("/scripts/{id}", get(scripts::script_page))
        // A script of up to 256 KiB, form-encoded, can be several times that on the wire.
        .route(
            "/scripts/{id}/revisions",
            post(scripts::save).layer(axum::extract::DefaultBodyLimit::max(1536 * 1024)),
        )
        .route(
            "/scripts/{id}/revisions/{number}",
            get(scripts::revision_page),
        )
        .route(
            "/scripts/{id}/revisions/{number}/edit",
            get(scripts::edit_revision),
        )
        .route(
            "/scripts/{id}/revisions/{number}/download",
            get(scripts::download),
        )
        .route(
            "/scripts/{id}/revisions/{number}/approval-request.json",
            get(trust::approval_request),
        )
        .route(
            "/scripts/{id}/revisions/{number}/approvals",
            post(trust::upload_approval),
        )
        .route(
            "/scripts/{id}/revisions/{number}/approvals/passkey",
            post(trust::browser_approval::approve),
        )
        .route(
            "/devices/{id}/scripts",
            get(script_runs::run_page).post(script_runs::start),
        )
        .route("/devices/{id}/schedules", get(schedules::list))
        .route(
            "/devices/{id}/schedules/new/{script}/{revision}",
            get(schedules::new_page).post(schedules::create),
        )
        .route(
            "/devices/{id}/schedules/{schedule}/cancel",
            post(schedules::cancel),
        )
        .route("/jobs/{id}/authorize", get(script_runs::authorize_page))
        .route(
            "/jobs/{id}/run-request.json",
            get(script_runs::run_request_json),
        )
        .route(
            "/jobs/{id}/authorization",
            post(script_runs::upload_authorization),
        )
        .route("/admin/trust", get(trust::trust_page))
        .route("/admin/trust/chain.json", get(trust::chain_json))
        // A signed list version, form-encoded.
        .route(
            "/admin/trust/versions",
            post(trust::upload_version)
                .layer(axum::extract::DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/account/passkeys/{id}/signer.json",
            get(trust::passkey_signer),
        )
        .route("/jobs", get(web::jobs_list))
        .route("/jobs/{id}", get(web::job))
        .route("/jobs/{id}/cancel", post(web::cancel_job))
        .route(
            "/organizations",
            get(web::organizations).post(web::create_org),
        )
        .route("/organizations/{id}", get(web::organization))
        .route(
            "/downloads/Install-Flyw8t.ps1",
            get(web::download_enrollment_setup),
        )
        .route("/organizations/{id}/sites", post(web::add_site))
        .route("/organizations/{id}/rename", post(web::rename_org))
        .route(
            "/organizations/{id}/agent-update-policy",
            post(agent_update_policy::organization),
        )
        .route("/sites/{id}/rename", post(web::rename_site))
        .route("/sites/{id}", get(web::site))
        .route(
            "/organizations/{id}/enrollment-tokens",
            post(web::create_enrollment_token),
        )
        .route(
            "/organizations/{id}/enrollment-tokens/{token}/revoke",
            post(web::revoke_enrollment_token),
        )
        .route("/audit", get(web::audit))
        .route("/audit.csv", get(web::audit_csv))
        .route("/admin", get(web::admin))
        .route("/admin/users", post(web::create_user))
        .route("/admin/users/{id}", get(users::user_page))
        .route("/admin/users/{id}/edit", post(users::edit))
        .route("/admin/users/{id}/disable", post(users::disable))
        .route("/admin/users/{id}/enable", post(users::enable))
        .route(
            "/admin/users/{id}/password",
            post(users::temporary_password),
        )
        .route("/admin/users/{id}/mfa/reset", post(mfa::admin_reset))
        .route("/admin/users/{id}/sign-out", post(sessions::admin_sign_out))
        .route("/admin/tokens", post(web::create_api_token))
        .route("/admin/tokens/{id}/revoke", post(web::revoke_api_token))
        .route(
            "/support",
            get(support::list_page).post(support::create_handler),
        )
        .route("/support/{id}", get(support::session_page))
        .route("/support/{id}/end", post(support::end_handler))
        .route("/api/support/{id}/ws", get(support::technician_ws))
        .route("/api/support/participant/ws", get(support::participant_ws))
        .route("/api/support/helper/ws", get(support::helper_ws))
        .route("/mobile", get(support::mobile::setup))
        .route(
            "/join",
            get(support::mobile::landing).post(support::mobile::browser_join),
        )
        .route(
            "/mobile/join",
            get(support::mobile::landing).post(support::mobile::browser_join),
        )
        .route("/mobile/setup.png", get(support::mobile::qr))
        .route("/mobile/android.apk", get(support::mobile::apk))
        .route(
            "/.well-known/assetlinks.json",
            get(support::mobile::association),
        )
        .route("/api/support/mobile/redeem", post(support::mobile::redeem))
        .route("/api/support/mobile/ws", get(support::mobile::socket))
        .route("/s/helper/{file}", get(support::helper_download))
        .route("/s", get(support::entry_page).post(support::enter_code))
        .route(
            "/s/{invite}",
            get(support::open_invite).post(support::spend_invite),
        )
        .route("/static/support.js", get(support_script))
        .route("/static/terminal.js", get(terminal_script))
        .route("/static/xterm.js", get(xterm_script))
        .route("/static/xterm.css", get(xterm_stylesheet))
        .route("/static/editor.js", get(editor_script))
        .route("/static/passkey.js", get(passkey_script))
        .route("/static/console.js", get(console_script))
        .route("/static/console/{name}", get(console_asset))
        .route("/static/app.css", get(stylesheet))
        .route("/static/icon.svg", get(icon))
        .route("/static/icons/{name}", get(app_icon))
        .route("/manifest.webmanifest", get(manifest))
        .route("/favicon.ico", get(icon))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/readyz/hosted", get(hosted_readyz))
        .route("/metrics", get(metrics_handler))
        .route("/api/agent/ws", get(gateway::agent_ws))
        .route("/api/v1/catalog", get(api::catalog))
        .route(
            "/api/v1/mcp/capabilities",
            get(support::screenshot::capabilities),
        )
        .route(
            "/api/v1/support/{id}/status",
            get(support::screenshot::session_status),
        )
        .route(
            "/api/v1/support/{id}/screenshot",
            post(support::screenshot::request).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/support/{id}/screenshot/{request_id}",
            post(support::screenshot::submit).layer(axum::extract::DefaultBodyLimit::max(
                support::screenshot::BODY_LIMIT,
            )),
        )
        .route("/api/v1/devices", get(api::devices))
        .route("/api/v1/devices/{id}", get(api::device))
        .route(
            "/api/v1/devices/{device}/desktop/attempts/{attempt}/status",
            get(desktop_receipts::api_status),
        )
        .route(
            "/api/v1/devices/{device}/background-terminal/sessions/{session}/status",
            get(terminal_status::api_status),
        )
        .route(
            "/api/v1/devices/{id}/jobs",
            get(api::device_jobs).post(api::create_job),
        )
        .route("/api/v1/jobs/{id}", get(api::job))
        .route("/api/v1/jobs/{id}/cancel", post(api::cancel_job))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            whole_body,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

async fn icon() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "max-age=86400"),
        ],
        flyw8t_web::ICON_SVG,
    )
        .into_response()
}

async fn app_icon(Path(name): Path<String>) -> Response {
    match flyw8t_web::APP_ICONS.iter().find(|(n, _, _)| *n == name) {
        Some((_, ty, bytes)) => (
            [
                (header::CONTENT_TYPE, *ty),
                (header::CACHE_CONTROL, "max-age=86400"),
            ],
            *bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn manifest() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/manifest+json"),
            (header::CACHE_CONTROL, "max-age=3600"),
        ],
        flyw8t_web::MANIFEST,
    )
        .into_response()
}

async fn editor_script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        flyw8t_web::EDITOR_JS,
    )
        .into_response()
}

async fn passkey_script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        flyw8t_web::PASSKEY_JS,
    )
        .into_response()
}

async fn support_script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        flyw8t_web::SUPPORT_JS,
    )
        .into_response()
}

async fn console_asset(Path(name): Path<String>) -> Response {
    match flyw8t_web::CONSOLE_ASSETS
        .iter()
        .find(|(n, _, _)| *n == name)
    {
        Some((_, ty, bytes)) => (
            [
                (header::CONTENT_TYPE, *ty),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            *bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn console_script() -> Response {
    terminal_asset("text/javascript; charset=utf-8", flyw8t_web::CONSOLE_JS)
}

async fn terminal_script() -> Response {
    terminal_asset("text/javascript; charset=utf-8", flyw8t_web::TERMINAL_JS)
}

async fn xterm_script() -> Response {
    terminal_asset("text/javascript; charset=utf-8", flyw8t_web::XTERM_JS)
}

async fn xterm_stylesheet() -> Response {
    terminal_asset("text/css; charset=utf-8", flyw8t_web::XTERM_CSS)
}

fn terminal_asset(content_type: &'static str, contents: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        contents,
    )
        .into_response()
}

async fn stylesheet() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        flyw8t_web::STYLESHEET,
    )
        .into_response()
}

/// Ready means the database answers; liveness (`/healthz`) means only that the process does.
async fn readyz(State(state): State<Shared>) -> Response {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => ready_response(option_env!("FLYWAT_BUILD_ID")),
        Err(e) => {
            tracing::warn!(error = %e, "readiness check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

async fn hosted_readyz(State(state): State<Shared>) -> Response {
    if state.config.hosted_provisioning.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state
        .config
        .oidc
        .as_ref()
        .is_some_and(|oidc| oidc.validate().is_ok())
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    readyz(State(state)).await
}

fn ready_response(build: Option<&str>) -> Response {
    let mut response = "ready".into_response();
    if let Some(id) = build.filter(|id| !id.is_empty()) {
        if let Ok(value) = HeaderValue::from_str(id) {
            response.headers_mut().insert("x-flywat-build", value);
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
    }
    response
}

async fn metrics_handler(State(state): State<Shared>) -> Response {
    match metrics::render(&state).await {
        Ok(body) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response(),
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "metrics unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, "metrics unavailable").into_response()
        }
    }
}

/// How long a client may take to send a request body.
pub const BODY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
/// Bodies being received at once, server-wide and from one address.
pub const BODIES_IN_FLIGHT: usize = 256;
pub const BODIES_PER_ADDRESS: u32 = 16;
/// Ordinary and script-editor body budgets. NetViz batches have a separate 1 MiB route budget.
const BODY_LIMIT: usize = 256 * 1024;
const SCRIPT_BODY_LIMIT: usize = 1536 * 1024;

/// Requests whose bodies are being read: a bound on the memory a client can make the server hold before it has
/// shown who it is.
pub struct BodyGate {
    total: Arc<tokio::sync::Semaphore>,
    per_address: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u32>>,
}

impl Default for BodyGate {
    fn default() -> Self {
        Self {
            total: Arc::new(tokio::sync::Semaphore::new(BODIES_IN_FLIGHT)),
            per_address: std::sync::Mutex::default(),
        }
    }
}

struct AddressSlot<'a>(&'a BodyGate, std::net::IpAddr);

impl Drop for AddressSlot<'_> {
    fn drop(&mut self) {
        let mut m = self.0.per_address.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl BodyGate {
    fn admit(
        &self,
        ip: std::net::IpAddr,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, AddressSlot<'_>)> {
        {
            let mut m = self.per_address.lock().unwrap_or_else(|e| e.into_inner());
            let n = m.entry(ip).or_insert(0);
            if *n >= BODIES_PER_ADDRESS {
                return None;
            }
            *n += 1;
        }
        let slot = AddressSlot(self, ip);
        let permit = self.total.clone().try_acquire_owned().ok()?;
        Some((permit, slot))
    }
}

/// Read the whole request body before any handler runs. Extractors check the session (and its sudo mode) from the
/// headers, and handlers read the body afterwards; without this, a client holding a stolen cookie could send the
/// headers while the session was valid, stall the body, and finish it after the session was signed out or its sudo
/// mode had ended, and the change would still be made. With it, the session is checked only once the client has
/// sent everything, so the client no longer controls that window. Because this runs before anyone is known, it is
/// bounded: each route's own size limit, a deadline, and a cap on bodies in flight in all and from one address.
async fn whole_body(State(state): State<Shared>, req: Request, next: Next) -> Response {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map_or(std::net::IpAddr::from([0, 0, 0, 0]), |c| c.0.ip());
    let ip = client_ip::resolve(
        peer,
        req.headers(),
        &state.config.trusted_proxies,
        &state.config.client_ip_header,
    );
    let Some(_admitted) = state.bodies.admit(ip) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "too many requests in progress",
        )
            .into_response();
    };
    let limit = if req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|path| path.as_str())
        == Some("/support/{id}/screenshot/{request_id}")
    {
        support::screenshot::BODY_LIMIT
    } else if is_script_save(req.uri().path()) {
        SCRIPT_BODY_LIMIT
    } else if req.uri().path() == "/probe/devices" {
        1024 * 1024
    } else {
        BODY_LIMIT
    };
    let (parts, body) = req.into_parts();
    let bytes = match tokio::time::timeout(BODY_DEADLINE, axum::body::to_bytes(body, limit)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return (StatusCode::PAYLOAD_TOO_LARGE, "request too large").into_response(),
        Err(_) => return (StatusCode::REQUEST_TIMEOUT, "request body too slow").into_response(),
    };
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
}

/// `/scripts/{id}/revisions`, the one route with a larger body limit.
fn is_script_save(path: &str) -> bool {
    let mut s = path.trim_end_matches('/').split('/');
    matches!(
        (s.next(), s.next(), s.next(), s.next(), s.next()),
        (Some(""), Some("scripts"), Some(id), Some("revisions"), None) if !id.is_empty()
    )
}

async fn security_headers(State(state): State<Shared>, req: Request, next: Next) -> Response {
    if is_cross_origin_write(&state.config, &req) {
        return (StatusCode::FORBIDDEN, "cross-origin request refused").into_response();
    }
    let oidc_callback = req.uri().path() == "/login/oidc/callback";
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: header::HeaderName, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    // Not `no-referrer`: under it, browsers send `Origin: null` on same-origin form posts,
    // which the cross-origin check above must refuse. `same-origin` keeps referrers inside
    // this site and lets same-origin posts carry their real Origin.
    set(
        h,
        header::REFERRER_POLICY,
        if oidc_callback {
            "no-referrer"
        } else {
            "same-origin"
        },
    );
    if h.get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"text/html"))
    {
        static SHELL_CSP: std::sync::LazyLock<HeaderValue> = std::sync::LazyLock::new(|| {
            format!(
                "{CONSOLE_CSP}; connect-src 'self'; script-src '{}'",
                *flyw8t_web::CONSOLE_INTEGRITY
            )
            .parse()
            .expect("static shell policy")
        });
        h.entry(header::CONTENT_SECURITY_POLICY)
            .or_insert_with(|| SHELL_CSP.clone());
    } else {
        set(h, header::CONTENT_SECURITY_POLICY, CONSOLE_CSP);
    }
    set(h, header::CACHE_CONTROL, "no-store");
    resp
}

const CONSOLE_CSP: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Listens for work announced by any server instance (`jobs::DISPATCH_CHANNEL`) and runs a
/// dispatch pass for each announced device connected here. With one instance this only
/// repeats the local pass harmlessly; with several, it is what lets a job created on one
/// reach a device connected to another without waiting for the sweeper. If the listener
/// drops, it reconnects; anything announced meanwhile is picked up by the sweeper.
pub async fn run_dispatch_listener(state: Shared, shutdown: CancellationToken) {
    loop {
        let listen = async {
            let mut l = sqlx::postgres::PgListener::connect_with(&state.db).await?;
            l.listen(jobs::DISPATCH_CHANNEL).await?;
            loop {
                let n = l.recv().await?;
                let Ok(device) = n.payload().parse::<uuid::Uuid>() else {
                    continue;
                };
                if state.registry.current_conn(device).is_some() {
                    if let Err(e) =
                        jobs::dispatch_pending(&state, device, jobs::Pass::NewWork).await
                    {
                        tracing::warn!(%device, error = %format!("{e:#}"), "announced dispatch failed");
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), sqlx::Error>(())
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            r = listen => {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "dispatch listener lost its connection; reconnecting");
                }
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
        }
    }
}

/// Periodic deadline resolution and retry, until `shutdown`.
pub async fn run_sweeper(state: Shared, shutdown: CancellationToken) {
    let mut tick = tokio::time::interval(state.config.sweep_interval);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tick.tick() => match async {
                jobs::sweep(&state).await?;
                support::sweep(&state).await?;
                schedules::sweep(&state).await
            }.await {
                Ok(()) => metrics::SWEEPS_OK.inc(),
                Err(e) => {
                    metrics::SWEEPS_FAILED.inc();
                    tracing::error!(error = %format!("{e:#}"), "sweep failed");
                }
            },
        }
    }
}

/// Serve until `shutdown`. Returns the bound address through `bound` once listening.
pub async fn serve(
    state: Shared,
    shutdown: CancellationToken,
    bound: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<()> {
    let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(run_sweeper(state.clone(), shutdown.clone()));
    tokio::spawn(run_dispatch_listener(state.clone(), shutdown.clone()));
    let handle = axum_server::Handle::new();
    let h2 = handle.clone();
    let s2 = shutdown.clone();
    tokio::spawn(async move {
        s2.cancelled().await;
        h2.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
    });
    if let Some(tx) = bound {
        let h3 = handle.clone();
        tokio::spawn(async move {
            if let Some(addr) = h3.listening().await {
                let _ = tx.send(addr);
            }
        });
    }
    match &state.config.tls {
        Some((cert, key)) => {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let _ = rustls::crypto::CryptoProvider::install_default((*provider).clone());
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
                .await
                .context("loading TLS certificate and key")?;
            tracing::info!(addr = %state.config.bind, "listening (TLS)");
            axum_server::bind_rustls(state.config.bind, tls)
                .handle(handle)
                .serve(app)
                .await?;
        }
        None => {
            tracing::info!(addr = %state.config.bind, "listening (plaintext; TLS must be terminated in front of this server unless the public URL is loopback)");
            axum_server::bind(state.config.bind)
                .handle(handle)
                .serve(app)
                .await?;
        }
    }
    Ok(())
}

/// A state-changing request whose `Origin` names a different site. Browsers always send
/// `Origin` on cross-site POSTs, so this refuses login CSRF and is defense in depth behind
/// the per-session CSRF token everywhere else. Requests without `Origin` (API clients,
/// agents) are not affected; the JSON API accepts only bearer tokens anyway.
fn is_cross_origin_write(config: &config::Config, req: &Request) -> bool {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    origin_is_self(config, req.headers()) == Some(false)
}

/// Whether the request's `Origin` is this server: the public URL's scheme with the requested
/// host and port. `None` when there is no `Origin` header. Comparing the scheme too means an
/// `http://` page on the same host name is a different origin from an HTTPS deployment.
pub(crate) fn origin_is_self(
    config: &config::Config,
    headers: &axum::http::HeaderMap,
) -> Option<bool> {
    let origin = headers.get(header::ORIGIN)?.to_str().ok();
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let Some(origin) = origin.and_then(canonical_origin) else {
        return Some(false);
    };
    let scheme = config
        .public_url
        .split_once("://")
        .map_or("https", |(s, _)| s);
    // The configured public origin always counts, so a reverse proxy that rewrites `Host`
    // (to 127.0.0.1:8080, say) does not turn every browser request into a cross-origin one.
    let public = canonical_origin(&config.public_url);
    let by_host = host.and_then(|h| canonical_origin(&format!("{scheme}://{h}")));
    Some(public.as_ref() == Some(&origin) || by_host.as_ref() == Some(&origin))
}

/// An origin as browsers serialize it: `scheme://host[:port]`, lowercase, without a path,
/// and without the scheme's default port (443 for https, 80 for http).
fn canonical_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default = match scheme.as_str() {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let authority = authority.strip_suffix(default).unwrap_or(&authority);
    Some(format!("{scheme}://{authority}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn flywat_build_identity_only_on_configured_ready_response() {
        for build in [None, Some(""), Some("invalid\nvalue")] {
            assert!(!ready_response(build)
                .headers()
                .contains_key("x-flywat-build"));
        }
        let response = ready_response(Some("alpha-test-1"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-flywat-build"], "alpha-test-1");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn only_the_script_editor_gets_the_larger_body_limit() {
        assert!(is_script_save("/scripts/0b7e/revisions"));
        assert!(is_script_save("/scripts/0b7e/revisions/"));
        for p in [
            "/scripts",
            "/scripts//revisions",
            "/scripts/0b7e/revisions/3",
            "/admin/scripts/x/revisions",
            "/scripts/x/revisionsx",
        ] {
            assert!(!is_script_save(p), "{p}");
        }
    }

    fn headers(host: &str, origin: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, host.parse().unwrap());
        if let Some(o) = origin {
            h.insert(header::ORIGIN, o.parse().unwrap());
        }
        h
    }

    #[test]
    fn origin_must_match_scheme_host_and_port() {
        let https = config::Config {
            public_url: "https://rmm.example.com".into(),
            ..config::Config::defaults()
        };
        let h = |o| headers("rmm.example.com", Some(o));
        assert_eq!(
            origin_is_self(&https, &h("https://rmm.example.com")),
            Some(true)
        );
        assert_eq!(
            origin_is_self(&https, &h("HTTPS://RMM.example.com")),
            Some(true)
        );
        assert_eq!(
            origin_is_self(&https, &h("http://rmm.example.com")),
            Some(false),
            "scheme differs"
        );
        assert_eq!(
            origin_is_self(&https, &h("https://rmm.example.com:8443")),
            Some(false),
            "port differs"
        );
        assert_eq!(
            origin_is_self(&https, &h("https://evil.example")),
            Some(false)
        );
        assert_eq!(origin_is_self(&https, &h("null")), Some(false));
        assert_eq!(
            origin_is_self(&https, &headers("rmm.example.com", None)),
            None
        );
        // Behind a proxy that rewrites Host, the configured public origin still matches.
        let proxied = |o| headers("127.0.0.1:8080", Some(o));
        assert_eq!(
            origin_is_self(&https, &proxied("https://rmm.example.com")),
            Some(true)
        );
        assert_eq!(
            origin_is_self(&https, &proxied("http://rmm.example.com")),
            Some(false)
        );
        assert_eq!(
            origin_is_self(&https, &proxied("https://evil.example")),
            Some(false)
        );
        // An explicit default port in the configuration matches the browser's serialization.
        let explicit = config::Config {
            public_url: "https://RMM.example.com:443/".into(),
            ..config::Config::defaults()
        };
        assert_eq!(
            origin_is_self(&explicit, &proxied("https://rmm.example.com")),
            Some(true)
        );
        assert_eq!(
            origin_is_self(&explicit, &h("https://rmm.example.com")),
            Some(true)
        );
        assert_eq!(
            origin_is_self(&explicit, &proxied("https://rmm.example.com:8443")),
            Some(false)
        );
        assert_eq!(
            canonical_origin("http://host:80"),
            Some("http://host".into())
        );
        assert_eq!(
            canonical_origin("http://host:8080/x"),
            Some("http://host:8080".into())
        );
        assert_eq!(canonical_origin("null"), None);
    }
}
