//! The agent WebSocket endpoint: challenge, enrollment or authentication, then the live
//! connection that carries offers, cancels, heartbeats, inventory and job reports.

use crate::agent_update_policy::CandidateSource;
use crate::audit::Audit;
use crate::auth::{digest, ENROLL_PREFIX};
use crate::jobs::{self, ReportResult};
use crate::registry::Conn;
use crate::Shared;
use anyhow::Context;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use base64::Engine;
use flyw8t_protocol::agent_update::{release_version, UPDATE_CHUNK_BYTES};
use flyw8t_protocol::messages::{
    AgentMsg, AgentUpdatePolicy, DeviceFacts, EnrollmentScope, RefusalCode,
};
use flyw8t_protocol::{auth, InventoryReport, ServerMsg, MAX_MESSAGE_BYTES, PROTOCOL_VERSION};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use ring::rand::SecureRandom;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::json;
use std::sync::Mutex;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Outbound messages buffered per connection. A full buffer means the device is not keeping
/// up; offers that do not fit are not sent and stay queued.
const OUTBOUND_BUFFER: usize = 64;
/// Inbound messages per second on one authenticated connection before it is closed.
const MAX_MESSAGES_PER_SECOND: u32 = 100;
const UPDATE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UPDATE_TRANSFERS: usize = 4;
static UPDATE_TRANSFERS: Mutex<Vec<Uuid>> = Mutex::new(Vec::new());

struct UpdateTransfer(Uuid);

impl UpdateTransfer {
    fn reserve(device: Uuid) -> Option<Self> {
        let mut active = UPDATE_TRANSFERS.lock().unwrap();
        if active.len() == MAX_UPDATE_TRANSFERS || active.contains(&device) {
            return None;
        }
        active.push(device);
        Some(Self(device))
    }
}

impl Drop for UpdateTransfer {
    fn drop(&mut self) {
        UPDATE_TRANSFERS.lock().unwrap().retain(|id| *id != self.0);
    }
}

pub async fn agent_ws(
    ws: WebSocketUpgrade,
    State(state): State<Shared>,
    crate::client_ip::ClientIp(ip): crate::client_ip::ClientIp,
) -> Response {
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let (mut sink, mut stream) = socket.split();
            if let Err(e) = handle(&state, &mut sink, &mut stream, ip.clone()).await {
                tracing::info!(peer = %ip, error = %format!("{e:#}"), "agent connection ended");
            }
            let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, sink.close()).await;
        })
}

type Sink = SplitSink<WebSocket, Message>;
type Stream = SplitStream<WebSocket>;

async fn send(sink: &mut Sink, msg: &ServerMsg) -> anyhow::Result<()> {
    sink.send(Message::Text(serde_json::to_string(msg)?.into()))
        .await?;
    Ok(())
}

async fn refuse(sink: &mut Sink, code: RefusalCode, message: &str) -> anyhow::Result<()> {
    send(
        sink,
        &ServerMsg::Refused {
            code,
            message: message.into(),
        },
    )
    .await
}

/// Next text frame as an agent message, or an error on close, garbage or timeout. The
/// deadline is absolute: pings or other non-text frames do not extend it.
async fn recv(stream: &mut Stream, timeout: Duration) -> anyhow::Result<AgentMsg> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let frame = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| anyhow::anyhow!("agent silent for {timeout:?}"))?
            .ok_or_else(|| anyhow::anyhow!("agent closed the connection"))??;
        match frame {
            Message::Text(t) => return Ok(serde_json::from_str(t.as_str())?),
            Message::Close(_) => anyhow::bail!("agent closed the connection"),
            _ => continue,
        }
    }
}

async fn handle(
    state: &Shared,
    sink: &mut Sink,
    stream: &mut Stream,
    ip: String,
) -> anyhow::Result<()> {
    if !state.limiter.allow(
        &format!("agent-handshake:{ip}"),
        60,
        Duration::from_secs(60),
    ) {
        refuse(
            sink,
            RefusalCode::RateLimited,
            "too many connection attempts",
        )
        .await?;
        anyhow::bail!("rate limited");
    }
    let mut nonce = [0u8; auth::NONCE_LEN];
    ring::rand::SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("RNG failure"))?;
    send(
        sink,
        &ServerMsg::Challenge {
            protocol_version: PROTOCOL_VERSION,
            nonce: base64::engine::general_purpose::STANDARD.encode(nonce),
        },
    )
    .await?;

    let mut first = match recv(stream, HANDSHAKE_TIMEOUT).await {
        Ok(m) => m,
        Err(e) => {
            let _ = refuse(
                sink,
                RefusalCode::BadMessage,
                "expected enroll or authenticate",
            )
            .await;
            return Err(e);
        }
    };
    // Before enrolling or pinning, an agent may ask once for the whole trust chain (ADR-0015 section 3). It is
    // public: the agent verifies it against the fingerprint it was given, so nothing here needs to be trusted.
    if let AgentMsg::TrustRequest { after: None } = first {
        let versions = crate::trust::chain_after(&state.db, None).await?;
        send(sink, &ServerMsg::TrustUpdate { versions }).await?;
        first = match recv(stream, HANDSHAKE_TIMEOUT).await {
            Ok(m) => m,
            Err(e) => {
                let _ = refuse(
                    sink,
                    RefusalCode::BadMessage,
                    "expected enroll or authenticate",
                )
                .await;
                return Err(e);
            }
        };
    }
    match first {
        AgentMsg::Enroll {
            protocol_version,
            token,
            public_key,
            signature,
            facts,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return refuse(
                    sink,
                    RefusalCode::ProtocolVersion,
                    "unsupported protocol version",
                )
                .await;
            }
            if !state
                .limiter
                .allow(&format!("enroll:{ip}"), 10, Duration::from_secs(60))
            {
                return refuse(
                    sink,
                    RefusalCode::RateLimited,
                    "too many enrollment attempts",
                )
                .await;
            }
            match enroll(state, &nonce, &token, &public_key, &signature, &facts, &ip).await {
                Ok((device_id, organization, scope)) => {
                    send(
                        sink,
                        &ServerMsg::Enrolled {
                            device_id,
                            organization,
                            organization_id: Some(scope.organization_id),
                            enrollment_scope: Some(scope),
                        },
                    )
                    .await
                }
                Err(reason) => {
                    tracing::info!(peer = %ip, %reason, "enrollment refused");
                    Audit::anonymous(
                        "agent",
                        facts.hostname.chars().take(100).collect::<String>(),
                        "device.enroll",
                    )
                    .denied()
                    .ip(ip)
                    .detail(json!({ "reason": reason }))
                    .record(&state.db)
                    .await?;
                    // One message for every failure: no oracle for which tokens exist.
                    refuse(
                        sink,
                        RefusalCode::EnrollmentFailed,
                        "enrollment token is invalid, expired, revoked or used up",
                    )
                    .await
                }
            }
        }
        AgentMsg::Authenticate {
            protocol_version,
            device_id,
            signature,
            agent_version,
            physical_console_check,
            capabilities,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return refuse(
                    sink,
                    RefusalCode::ProtocolVersion,
                    "unsupported protocol version",
                )
                .await;
            }
            let message = auth::auth_message(&nonce, device_id);
            match authenticate(state, device_id, &message, &signature).await? {
                AuthResult::Ok {
                    hostname,
                    key,
                    organization_id,
                    enrollment_scope,
                } => {
                    connected(
                        state,
                        sink,
                        stream,
                        device_id,
                        organization_id,
                        enrollment_scope,
                        hostname,
                        key,
                        agent_version,
                        physical_console_check,
                        capabilities,
                        ip,
                    )
                    .await
                }
                AuthResult::Revoked => {
                    Audit::anonymous("agent", device_id.to_string(), "device.authenticate")
                        .target("device", device_id)
                        .denied()
                        .ip(ip)
                        .detail(json!({ "reason": "credential revoked" }))
                        .record(&state.db)
                        .await?;
                    refuse(
                        sink,
                        RefusalCode::Revoked,
                        "this device's credential has been revoked",
                    )
                    .await
                }
                AuthResult::Failed => {
                    if !state
                        .limiter
                        .allow(&format!("auth-fail:{ip}"), 10, Duration::from_secs(60))
                    {
                        tracing::warn!(peer = %ip, "repeated agent authentication failures");
                    }
                    Audit::anonymous("agent", device_id.to_string(), "device.authenticate")
                        .denied()
                        .ip(ip)
                        .detail(json!({ "reason": "signature did not verify" }))
                        .record(&state.db)
                        .await?;
                    refuse(sink, RefusalCode::AuthFailed, "authentication failed").await
                }
            }
        }
        AgentMsg::AgentUpdatePolicyRequest {
            protocol_version,
            device_id,
            signature,
            candidate,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return refuse(
                    sink,
                    RefusalCode::ProtocolVersion,
                    "unsupported protocol version",
                )
                .await;
            }
            if candidate.validate_metadata().is_err() {
                return refuse(
                    sink,
                    RefusalCode::BadMessage,
                    "invalid update candidate metadata",
                )
                .await;
            }
            let message = auth::agent_update_policy_message(&nonce, device_id, &candidate);
            let Some((key, organization_id)) =
                authenticate_update(state, sink, device_id, &message, &signature).await?
            else {
                return Ok(());
            };
            let policy = crate::agent_update_policy::observe(
                &state.db,
                device_id,
                organization_id,
                &key,
                &candidate,
                &ip,
                CandidateSource::DeviceReported,
            )
            .await?;
            match policy {
                Some(policy) => send(sink, &ServerMsg::AgentUpdatePolicyResult { policy }).await,
                None => {
                    refuse(
                        sink,
                        RefusalCode::Revoked,
                        "device enrollment is no longer active",
                    )
                    .await
                }
            }
        }
        AgentMsg::AgentUpdateBundleRequest {
            protocol_version,
            device_id,
            installed_version,
            signature,
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return refuse(
                    sink,
                    RefusalCode::ProtocolVersion,
                    "unsupported protocol version",
                )
                .await;
            }
            let Ok(installed) = release_version(&installed_version) else {
                return refuse(
                    sink,
                    RefusalCode::BadMessage,
                    "invalid installed release version",
                )
                .await;
            };
            let message = auth::agent_update_bundle_message(&nonce, device_id, &installed_version);
            let Some((key, organization_id)) =
                authenticate_update(state, sink, device_id, &message, &signature).await?
            else {
                return Ok(());
            };
            let Some(bundle) = &state.config.approved_agent_release else {
                return send(sink, &ServerMsg::AgentUpdateBundle { manifest: None }).await;
            };
            let candidate = &bundle.manifest.release;
            if installed >= candidate.validate_metadata()? {
                return send(sink, &ServerMsg::AgentUpdateBundle { manifest: None }).await;
            }
            let Some(_reservation) = UpdateTransfer::reserve(device_id) else {
                return refuse(
                    sink,
                    RefusalCode::RateLimited,
                    "agent update transfer is busy",
                )
                .await;
            };
            let observe = |source| {
                crate::agent_update_policy::observe(
                    &state.db,
                    device_id,
                    organization_id,
                    &key,
                    candidate,
                    &ip,
                    source,
                )
            };
            match observe(CandidateSource::ApprovedReleaseOffer).await? {
                Some(AgentUpdatePolicy::Enabled) => {}
                Some(_) => {
                    return send(sink, &ServerMsg::AgentUpdateBundle { manifest: None }).await
                }
                None => {
                    return refuse(
                        sink,
                        RefusalCode::Revoked,
                        "device enrollment is no longer active",
                    )
                    .await
                }
            }
            if !accept_release_bundle(sink, stream, bundle).await? {
                return Ok(());
            }
            // Waiting for acceptance gives an administrator time to pause updates or revoke the
            // credential. Recheck both after the exact acceptance and before any binary frames.
            match observe(CandidateSource::ApprovedRelease).await? {
                Some(AgentUpdatePolicy::Enabled) => send_release_bundle(sink, bundle).await,
                Some(_) => send(sink, &ServerMsg::AgentUpdateBundle { manifest: None }).await,
                None => {
                    refuse(
                        sink,
                        RefusalCode::Revoked,
                        "device enrollment is no longer active",
                    )
                    .await
                }
            }
        }
        _ => {
            refuse(
                sink,
                RefusalCode::BadMessage,
                "expected a handshake message",
            )
            .await
        }
    }
}

async fn authenticate_update(
    state: &Shared,
    sink: &mut Sink,
    device: Uuid,
    message: &[u8],
    signature: &str,
) -> anyhow::Result<Option<(Vec<u8>, Uuid)>> {
    match authenticate(state, device, message, signature).await? {
        AuthResult::Ok {
            key,
            organization_id,
            ..
        } => Ok(Some((key, organization_id))),
        AuthResult::Revoked => {
            refuse(
                sink,
                RefusalCode::Revoked,
                "this device's credential has been revoked",
            )
            .await?;
            Ok(None)
        }
        AuthResult::Failed => {
            refuse(sink, RefusalCode::AuthFailed, "authentication failed").await?;
            Ok(None)
        }
    }
}

async fn accept_release_bundle(
    sink: &mut Sink,
    stream: &mut Stream,
    bundle: &crate::agent_update_release::ApprovedRelease,
) -> anyhow::Result<bool> {
    send(
        sink,
        &ServerMsg::AgentUpdateBundle {
            manifest: Some(bundle.manifest.clone()),
        },
    )
    .await?;
    if matches!(recv(stream, HANDSHAKE_TIMEOUT).await?,
        AgentMsg::AgentUpdateBundleAccept { candidate } if candidate == bundle.manifest.release)
    {
        return Ok(true);
    }
    refuse(
        sink,
        RefusalCode::BadMessage,
        "expected the offered release identity",
    )
    .await?;
    Ok(false)
}

async fn send_release_bundle(
    sink: &mut Sink,
    bundle: &crate::agent_update_release::ApprovedRelease,
) -> anyhow::Result<()> {
    tokio::time::timeout(UPDATE_TRANSFER_TIMEOUT, async {
        for start in (0..bundle.artifact.len()).step_by(UPDATE_CHUNK_BYTES) {
            let end = (start + UPDATE_CHUNK_BYTES).min(bundle.artifact.len());
            sink.send(Message::Binary(bundle.artifact.slice(start..end)))
                .await?;
        }
        send(sink, &ServerMsg::AgentUpdateBundleComplete).await
    })
    .await
    .context("approved agent release transfer timed out")?
}

/// Validate and consume an enrollment token, register the device and its key.
/// Errors are internal reasons for the audit log, never shown to the caller.
async fn enroll(
    state: &Shared,
    nonce: &[u8],
    token: &str,
    public_key_b64: &str,
    signature_b64: &str,
    facts: &DeviceFacts,
    ip: &str,
) -> Result<(Uuid, String, EnrollmentScope), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let public_key = b64
        .decode(public_key_b64)
        .map_err(|_| "public key is not base64")?;
    if public_key.len() != 32 {
        return Err("public key is not a 32-byte Ed25519 key".into());
    }
    let signature = b64
        .decode(signature_b64)
        .map_err(|_| "signature is not base64")?;
    let token = token.trim();
    if !token.starts_with(ENROLL_PREFIX) || token.len() > 200 {
        return Err("not an enrollment token".into());
    }
    let token_digest = digest(token);
    UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(
            &auth::enroll_message(nonce, &public_key, &token_digest),
            &signature,
        )
        .map_err(|_| "proof of key possession failed")?;
    let hostname: String = facts.hostname.trim().chars().take(255).collect();
    let hostname = if hostname.is_empty() {
        "unnamed-device".to_string()
    } else {
        hostname
    };
    let os_family: String = facts.os_family.chars().take(32).collect();

    let result = async {
        let mut tx = state.db.begin().await?;
        let row: Option<(Uuid, Uuid, Option<Uuid>, String, bool)> = sqlx::query_as(
            "SELECT t.id, t.organization_id, t.site_id, o.name,
                    (t.revoked_at IS NULL AND t.expires_at > now() AND t.uses < t.max_uses)
               FROM enrollment_tokens t JOIN organizations o ON o.id = t.organization_id
              WHERE t.token_hash = $1 FOR UPDATE OF t",
        )
        .bind(&token_digest)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((token_id, org_id, site_id, org_name, usable)) = row else {
            return Ok(Err("unknown token".into()));
        };
        if !usable {
            return Ok(Err("token expired, revoked or used up".into()));
        }
        if !crate::hosted::endpoint_seat_available(&mut tx, org_id).await? {
            return Ok(Err("hosted organization has no endpoint seats available".into()));
        }
        let key_in_use: (bool,) = sqlx::query_as("SELECT EXISTS (SELECT 1 FROM device_credentials WHERE public_key = $1)")
            .bind(&public_key)
            .fetch_one(&mut *tx)
            .await?;
        if key_in_use.0 {
            return Ok(Err("public key already registered".into()));
        }
        sqlx::query("UPDATE enrollment_tokens SET uses = uses + 1 WHERE id = $1")
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        let (device_id,): (Uuid,) = sqlx::query_as(
            "INSERT INTO devices (organization_id, site_id, hostname, os_family, agent_version, enrolled_via)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        )
        .bind(org_id)
        .bind(site_id)
        .bind(&hostname)
        .bind(&os_family)
        .bind(facts.agent_version.chars().take(50).collect::<String>())
        .bind(token_id)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO device_credentials (device_id, algorithm, public_key) VALUES ($1, 'ed25519', $2)")
            .bind(device_id)
            .bind(&public_key)
            .execute(&mut *tx)
            .await?;
        Audit::device(device_id, &hostname, "device.enroll")
            .org(org_id)
            .target("device", device_id)
            .ip(ip)
            .detail(json!({ "enrollment_token": token_id, "key_fingerprint": fingerprint(&public_key) }))
            .record(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok::<_, anyhow::Error>(Ok((device_id, org_name, EnrollmentScope {
            organization_id: org_id,
            site_id,
        })))
    }
    .await;
    result.map_err(|e| format!("internal error: {e:#}"))?
}

pub fn fingerprint(public_key: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, public_key);
    format!("SHA256:{}", &hex::encode(d.as_ref())[..16])
}

enum AuthResult {
    Ok {
        hostname: String,
        key: Vec<u8>,
        organization_id: Uuid,
        enrollment_scope: Option<EnrollmentScope>,
    },
    Revoked,
    Failed,
}

#[derive(sqlx::FromRow)]
struct DeviceCredential {
    public_key: Vec<u8>,
    active: bool,
    hostname: String,
    organization_id: Uuid,
    enrollment_org: Option<Uuid>,
    enrollment_site: Option<Uuid>,
}

async fn authenticate(
    state: &Shared,
    device_id: Uuid,
    message: &[u8],
    signature_b64: &str,
) -> anyhow::Result<AuthResult> {
    let Ok(signature) = base64::engine::general_purpose::STANDARD.decode(signature_b64) else {
        return Ok(AuthResult::Failed);
    };
    // A device can move sites. Only the original enrollment token identifies its enrollment scope.
    let creds = sqlx::query_as::<_, DeviceCredential>(
        "SELECT c.public_key, (c.revoked_at IS NULL AND d.retired_at IS NULL) AS active, d.hostname,
                d.organization_id, t.organization_id AS enrollment_org, t.site_id AS enrollment_site
           FROM device_credentials c JOIN devices d ON d.id = c.device_id
           LEFT JOIN enrollment_tokens t ON t.id = d.enrolled_via AND t.organization_id = d.organization_id
          WHERE c.device_id = $1",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await?;
    // Only a key that actually signed this nonce decides the answer, so "revoked" is never
    // disclosed to someone who cannot prove possession of that key.
    for cred in creds {
        if UnparsedPublicKey::new(&ED25519, &cred.public_key)
            .verify(message, &signature)
            .is_ok()
        {
            return Ok(if cred.active {
                AuthResult::Ok {
                    hostname: cred.hostname,
                    key: cred.public_key,
                    organization_id: cred.organization_id,
                    enrollment_scope: cred.enrollment_org.map(|organization_id| EnrollmentScope {
                        organization_id,
                        site_id: cred.enrollment_site,
                    }),
                }
            } else {
                AuthResult::Revoked
            });
        }
    }
    Ok(AuthResult::Failed)
}

#[allow(clippy::too_many_arguments)]
async fn connected(
    state: &Shared,
    sink: &mut Sink,
    stream: &mut Stream,
    device_id: Uuid,
    organization_id: Uuid,
    enrollment_scope: Option<EnrollmentScope>,
    hostname: String,
    key: Vec<u8>,
    agent_version: String,
    physical_console_check: bool,
    capabilities: Vec<String>,
    ip: String,
) -> anyhow::Result<()> {
    // Ordered before any await: if this device connects again while this connection is
    // still setting up, the newer one must win however the registrations interleave.
    let seq = crate::registry::Registry::next_seq();
    let agent_version: String = agent_version.chars().take(50).collect();
    let (tx, mut rx) = mpsc::channel::<ServerMsg>(OUTBOUND_BUFFER);
    let close = CancellationToken::new();
    let conn_id = Uuid::new_v4();
    let now = OffsetDateTime::now_utc();

    send(
        sink,
        &ServerMsg::Welcome {
            device_id,
            heartbeat_secs: state.config.heartbeat_secs,
            organization_id: Some(organization_id),
            enrollment_scope,
        },
    )
    .await?;
    sqlx::query("UPDATE devices SET last_connected_at = now(), last_seen_at = now(), agent_version = $2 WHERE id = $1")
        .bind(device_id)
        .bind(&agent_version)
        .execute(&state.db)
        .await?;
    Audit::device(device_id, &hostname, "device.connect")
        .target("device", device_id)
        .ip(&ip)
        .detail(json!({ "agent_version": agent_version, "connection": conn_id }))
        .record(&state.db)
        .await?;
    let registered = state.registry.register(
        device_id,
        Conn {
            conn_id,
            seq,
            since: now,
            tx,
            close: close.clone(),
            physical_console_check,
            capabilities: capabilities
                .into_iter()
                .take(32)
                .map(|c| c.chars().take(64).collect())
                .collect(),
        },
    );
    if !registered {
        return refuse(
            sink,
            RefusalCode::Superseded,
            "a newer connection for this device exists",
        )
        .await;
    }
    // A revocation that committed between authentication and registration would otherwise be
    // missed: its kick found nothing registered. Re-check now that the connection is visible
    // to future kicks (adversarial review finding 3).
    let (still_active,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM device_credentials c JOIN devices d ON d.id = c.device_id
                         WHERE c.device_id = $1 AND c.public_key = $2 AND c.revoked_at IS NULL AND d.retired_at IS NULL)",
    )
    .bind(device_id)
    .bind(&key)
    .fetch_one(&state.db)
    .await?;
    if !still_active {
        state.registry.unregister(device_id, conn_id);
        return refuse(
            sink,
            RefusalCode::Revoked,
            "this device's credential has been revoked",
        )
        .await;
    }
    crate::metrics::CONNECTS.inc();
    tracing::info!(%device_id, %hostname, %conn_id, "agent connected");

    let result = connected_loop(
        state, sink, stream, &mut rx, &close, device_id, conn_id, &hostname,
    )
    .await;

    state.registry.unregister(device_id, conn_id);
    let _ = sqlx::query("UPDATE devices SET last_disconnected_at = now() WHERE id = $1")
        .bind(device_id)
        .execute(&state.db)
        .await;
    let reason = match &result {
        Ok(()) => "closed".to_string(),
        Err(e) => format!("{e:#}"),
    };
    let _ = Audit::device(device_id, &hostname, "device.disconnect")
        .target("device", device_id)
        .detail(json!({ "connection": conn_id, "reason": reason }))
        .record(&state.db)
        .await;
    tracing::info!(%device_id, %conn_id, %reason, "agent disconnected");
    result
}

#[allow(clippy::too_many_arguments)]
async fn connected_loop(
    state: &Shared,
    sink: &mut Sink,
    stream: &mut Stream,
    rx: &mut mpsc::Receiver<ServerMsg>,
    close: &CancellationToken,
    device_id: Uuid,
    conn_id: Uuid,
    hostname: &str,
) -> anyhow::Result<()> {
    if let Err(e) = jobs::dispatch_pending(state, device_id, jobs::Pass::NewConnection).await {
        tracing::error!(%device_id, error = %format!("{e:#}"), "initial dispatch failed");
    }
    let idle = Duration::from_secs(u64::from(state.config.heartbeat_secs) * 3);
    // Include desktop frames in the same bounded inbound traffic budget. Only
    // lifecycle receipts write desktop evidence to the database.
    let mut window = (tokio::time::Instant::now(), 0u32);
    loop {
        tokio::select! {
            _ = close.cancelled() => {
                let _ = refuse(sink, RefusalCode::Superseded, "connection closed by server").await;
                return Ok(());
            }
            Some(msg) = rx.recv() => send(sink, &msg).await?,
            frame = tokio::time::timeout(idle, stream.next()) => {
                let frame = frame
                    .map_err(|_| anyhow::anyhow!("no message for {idle:?}"))?
                    .ok_or_else(|| anyhow::anyhow!("agent closed the connection"))??;
                if window.0.elapsed() >= Duration::from_secs(1) {
                    window = (tokio::time::Instant::now(), 0);
                }
                window.1 += 1;
                if window.1 > MAX_MESSAGES_PER_SECOND {
                    let _ = refuse(sink, RefusalCode::RateLimited, "too many messages").await;
                    anyhow::bail!("agent exceeded {MAX_MESSAGES_PER_SECOND} messages per second");
                }
                let text = match frame {
                    Message::Text(t) => t,
                    Message::Close(_) => return Ok(()),
                    _ => continue,
                };
                let msg: AgentMsg = match serde_json::from_str(text.as_str()) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = refuse(sink, RefusalCode::BadMessage, "malformed message").await;
                        // serde error text can contain part of the original frame.
                        // Terminal contents must not enter disconnect audit or logs.
                        anyhow::bail!("malformed agent message at line {}, column {}", e.line(), e.column());
                    }
                };
                on_message(state, sink, device_id, conn_id, hostname, msg).await?;
            }
        }
    }
}

async fn on_message(
    state: &Shared,
    sink: &mut Sink,
    device_id: Uuid,
    conn_id: Uuid,
    hostname: &str,
    msg: AgentMsg,
) -> anyhow::Result<()> {
    match msg {
        AgentMsg::DesktopStatus { status } => {
            let console = status.console;
            let targets = status.targets.len();
            let opted_in = status.opted_in;
            if state
                .registry
                .apply_desktop_status(device_id, conn_id, status)
                && state.config.is_alpha
                && state
                    .config
                    .desktop_signer
                    .as_ref()
                    .is_some_and(|s| s.applies_to(device_id))
            {
                let signer_matches =
                    crate::desktop_admission::check_signer(state, device_id, conn_id).is_ok();
                tracing::info!(%device_id, %conn_id, ?console, targets, opted_in, signer_matches, "desktop status accepted");
            }
        }
        AgentMsg::DesktopEvent { binding, event } => {
            state
                .registry
                .desktop_event(device_id, conn_id, binding, event);
        }
        AgentMsg::Heartbeat { agent_version, .. } => {
            if state.registry.has_capability(
                device_id,
                conn_id,
                flyw8t_protocol::desktop::CAP_DESKTOP_LIVE,
            ) {
                let organization: Uuid =
                    sqlx::query_scalar("SELECT organization_id FROM devices WHERE id=$1")
                        .bind(device_id)
                        .fetch_one(&state.db)
                        .await?;
                if let Some(policy) =
                    crate::desktop_policy::effective(&state.db, organization, device_id).await?
                {
                    state.registry.send_on(
                        device_id,
                        conn_id,
                        ServerMsg::DesktopPolicy {
                            organization_id: organization,
                            device_id,
                            policy: policy.applied(),
                            report_console: state.registry.has_capability(
                                device_id,
                                conn_id,
                                flyw8t_protocol::desktop::CAP_CONSOLE_STATE,
                            ),
                        },
                    );
                }
            }
            sqlx::query(
                "UPDATE devices SET last_seen_at = now(), agent_version = $2 WHERE id = $1",
            )
            .bind(device_id)
            .bind(agent_version.chars().take(50).collect::<String>())
            .execute(&state.db)
            .await?;
        }
        AgentMsg::Inventory(report) => store_inventory(state, device_id, *report).await?,
        AgentMsg::DesktopReceipt { binding, report } => {
            state
                .registry
                .desktop_receipt(device_id, conn_id, binding, report)
                .await;
        }
        #[cfg(feature = "desktop-pilot")]
        AgentMsg::DesktopPilotFrame {
            binding,
            sequence,
            frame,
            escaped,
        } => {
            state.registry.desktop_pilot_frame(
                device_id,
                conn_id,
                binding,
                sequence,
                crate::registry::PilotDelivery { frame, escaped },
            );
        }
        AgentMsg::PhysicalConsoleStatus {
            request_id,
            state: observed,
        } => {
            // Late or unsolicited observations do not affect this connection or any other waiter.
            state
                .registry
                .physical_console_status(device_id, conn_id, request_id, observed);
        }
        AgentMsg::BackgroundTerminalPolicyStatus {
            request_id,
            policy,
            agent_account,
        } => {
            state.registry.background_terminal_policy_status(
                device_id,
                conn_id,
                request_id,
                policy,
                agent_account,
            );
        }
        AgentMsg::BackgroundTerminal { session_id, event } => {
            if state.registry.current_conn(device_id) == Some(conn_id) {
                state
                    .terminal_sessions
                    .agent_event(device_id, conn_id, session_id, event);
            }
        }
        AgentMsg::Job(report) => {
            let job_id = report.job_id;
            // Any storage failure propagates and drops the connection without an ack; the
            // agent keeps the report and re-sends it on reconnect.
            match jobs::apply_report(state, device_id, hostname, report).await? {
                ReportResult::AckFinal => send(sink, &ServerMsg::ReportAck { job_id }).await?,
                ReportResult::Stored | ReportResult::Foreign => {}
            }
            sqlx::query("UPDATE devices SET last_seen_at = now() WHERE id = $1")
                .bind(device_id)
                .execute(&state.db)
                .await?;
        }
        AgentMsg::TrustRequest { after } => {
            let versions = crate::trust::chain_after(&state.db, after).await?;
            if !versions.is_empty() || after.is_none() {
                send(sink, &ServerMsg::TrustUpdate { versions }).await?;
            }
        }
        AgentMsg::Enroll { .. }
        | AgentMsg::Authenticate { .. }
        | AgentMsg::AgentUpdatePolicyRequest { .. }
        | AgentMsg::AgentUpdateBundleRequest { .. }
        | AgentMsg::AgentUpdateBundleAccept { .. } => {
            let _ = refuse(sink, RefusalCode::BadMessage, "already authenticated").await;
            anyhow::bail!("handshake message on an authenticated connection");
        }
        #[cfg(not(feature = "desktop-pilot"))]
        #[allow(unreachable_patterns)]
        _ => {
            let _ = refuse(sink, RefusalCode::BadMessage, "unsupported agent message").await;
            anyhow::bail!("unsupported agent message");
        }
    }
    Ok(())
}

async fn store_inventory(
    state: &Shared,
    device_id: Uuid,
    report: InventoryReport,
) -> anyhow::Result<()> {
    let hostname: String = report.hostname.trim().chars().take(255).collect();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO inventory_snapshots (device_id, collected_at, source, data) VALUES ($1, $2, 'periodic', $3)")
        .bind(device_id)
        .bind(report.collected_at)
        .bind(serde_json::to_value(&report)?)
        .execute(&mut *tx)
        .await?;
    // Display facts only; organization and identity never come from the device.
    sqlx::query("UPDATE devices SET hostname = CASE WHEN $2 = '' THEN hostname ELSE $2 END, os_family = $3, last_seen_at = now() WHERE id = $1")
        .bind(device_id)
        .bind(&hostname)
        .bind(report.os.family.chars().take(32).collect::<String>())
        .execute(&mut *tx)
        .await?;
    // Bounded history: keep the newest 50 snapshots per device.
    sqlx::query(
        "DELETE FROM inventory_snapshots WHERE device_id = $1 AND id NOT IN
           (SELECT id FROM inventory_snapshots WHERE device_id = $1 ORDER BY received_at DESC LIMIT 50)",
    )
    .bind(device_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
