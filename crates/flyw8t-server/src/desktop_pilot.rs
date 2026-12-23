//! A bounded encrypted sign-in desktop view from an explicitly armed lab endpoint.

use crate::auth::{self, Principal};
use crate::error::{AppError, AppResult};
use crate::registry::PilotDelivery;
use crate::{desktop_receipts, web, Shared};
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use flyw8t_domain::desktop::{Attempt, Endpoint, State as ReceiptState};
use flyw8t_domain::Role;
use flyw8t_protocol::desktop::{
    Binding, Capability, EndReason, PhysicalDesktop, PilotFrame, PilotGrant, Technician,
};
use futures_util::stream;
use ring::digest::{digest, SHA256};
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::{timeout_at, Instant};
use uuid::Uuid;

const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(23);
pub(crate) const LAST_SEQUENCE: u8 = 7;
const MAX_CIPHERTEXT: usize = 700_000;

#[derive(Default)]
pub struct Pilot(OnceLock<Armed>);

struct Armed {
    device: Uuid,
    desktop_incarnation: Uuid,
    escape: bool,
    key: Mutex<Option<Ed25519KeyPair>>,
}

impl Pilot {
    /// Arm one attempt from the lab harness. The key is consumed by the first
    /// authorized request; restarting with this feature leaves the pilot inert.
    pub fn arm(&self, device: Uuid, desktop_incarnation: Uuid, key: Ed25519KeyPair) -> bool {
        self.arm_mode(device, desktop_incarnation, key, false)
    }

    /// Arm one preview whose VM operator also approved a single Escape action.
    pub fn arm_escape(&self, device: Uuid, desktop_incarnation: Uuid, key: Ed25519KeyPair) -> bool {
        self.arm_mode(device, desktop_incarnation, key, true)
    }

    fn arm_mode(
        &self,
        device: Uuid,
        desktop_incarnation: Uuid,
        key: Ed25519KeyPair,
        escape: bool,
    ) -> bool {
        self.0
            .set(Armed {
                device,
                desktop_incarnation,
                escape,
                key: Mutex::new(Some(key)),
            })
            .is_ok()
    }

    pub fn is_armed_for(&self, device: Uuid) -> bool {
        self.0
            .get()
            .is_some_and(|armed| armed.device == device && armed.key.lock().unwrap().is_some())
    }

    pub fn allows_escape(&self, device: Uuid) -> bool {
        self.0
            .get()
            .is_some_and(|armed| armed.device == device && armed.escape)
    }

    fn take_key(&self, device: Uuid) -> Option<(Uuid, Ed25519KeyPair)> {
        let armed = self.0.get().filter(|armed| armed.device == device)?;
        Some((armed.desktop_incarnation, armed.key.lock().unwrap().take()?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capture {
    peer: String,
    #[serde(default)]
    escape: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Escape {
    peer: String,
}

pub(crate) async fn escape(
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<Escape>,
) -> AppResult<StatusCode> {
    let (viewer, technician) = browser_viewer(&state, &headers).await?;
    if !state.desktop_pilot.allows_escape(device) {
        return Err(AppError::Forbidden);
    }
    let peer_sha256 = peer_fingerprint(&request.peer)?;
    let (endpoint, binding) = state
        .registry
        .desktop_escape_target(device)
        .ok_or_else(unavailable)?;
    if binding.technician != technician || binding.peer_sha256 != peer_sha256 {
        return Err(AppError::Forbidden);
    }
    let mut tx = state.db.begin().await?;
    recheck_endpoint(&state, &mut tx, &viewer, endpoint).await?;
    if !state.registry.queue_desktop_escape(endpoint, binding) {
        return Err(unavailable());
    }
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

fn sign_once(key: Ed25519KeyPair, grant: &PilotGrant) -> AppResult<String> {
    let payload = serde_json::to_vec(grant).map_err(anyhow::Error::from)?;
    Ok(STANDARD.encode(key.sign(&payload).as_ref()))
}

pub(crate) async fn capture(
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<Capture>,
) -> AppResult<impl IntoResponse> {
    let (viewer, technician) = browser_viewer(&state, &headers).await?;
    if !state.desktop_pilot.is_armed_for(device) {
        return Err(AppError::NotFound);
    }
    if request.escape != state.desktop_pilot.allows_escape(device) {
        return Err(AppError::Forbidden);
    }
    let peer_sha256 = peer_fingerprint(&request.peer)?;
    let mut tx = state.db.begin().await?;
    let organization_id = authorized_target(&mut tx, &viewer, device).await?;
    let connection_id = state
        .registry
        .current_conn(device)
        .ok_or_else(unavailable)?;
    tx.commit().await?;

    let (desktop_incarnation, key) = state
        .desktop_pilot
        .take_key(device)
        .ok_or(AppError::NotFound)?;
    let binding = Binding {
        attempt_id: Uuid::new_v4(),
        technician,
        desktop: PhysicalDesktop::SignIn,
        desktop_incarnation,
        capability: if request.escape {
            Capability::ControlInput
        } else {
            Capability::ViewScreen
        },
        peer_sha256,
    };
    let endpoint = Endpoint {
        organization_id,
        device_id: device,
        connection_id,
    };
    let issued = Instant::now();
    let first_deadline = issued + FIRST_FRAME_TIMEOUT;
    let deadline = issued + CAPTURE_TIMEOUT;
    let start_before = OffsetDateTime::now_utc() + time::Duration::seconds(25);
    let grant = PilotGrant {
        device_id: device,
        binding,
        peer: request.peer,
        expires_at: start_before.unix_timestamp(),
    };
    let signature = sign_once(key, &grant)?;

    let (first, receipts) = timeout_at(first_deadline, async {
        let attempt = Attempt {
            endpoint,
            binding,
            start_before,
        };
        let mut receipts = desktop_receipts::reserve_live(&state, attempt, &viewer).await?;
        let mut tx = state.db.begin().await?;
        recheck_endpoint(&state, &mut tx, &viewer, endpoint).await?;
        if Instant::now() >= first_deadline {
            return Err(unavailable());
        }
        let request = state
            .registry
            .request_desktop_pilot(connection_id, grant, signature)
            .ok_or_else(unavailable)?;
        tx.commit().await?;

        let (frame, ()) = tokio::try_join!(
            async { request.frame().await.ok_or_else(unavailable) },
            started_receipt(&mut receipts),
        )?;
        let first = authorized_frame(&state, &viewer, endpoint, &frame).await?;
        if Instant::now() >= first_deadline || *receipts.borrow() != ReceiptState::Started {
            return Err(unavailable());
        }
        Ok::<_, AppError>((first, receipts))
    })
    .await
    .map_err(|_| unavailable())??;

    // A stalled HTTP transport may stop polling the body while retaining it.
    let observer = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline).await;
        observer.registry.remove_desktop(device, binding.attempt_id);
    });
    let view = View {
        state,
        viewer,
        endpoint,
        binding,
        receipts,
        deadline,
        sequence: 1,
    };
    // Polling the response body is the only driver for further capture requests.
    let lines = stream::try_unfold((view, Some(first)), move |(mut view, first)| async move {
        if let Some(first) = first {
            if Instant::now() >= first_deadline {
                return Err(unavailable());
            }
            if view.binding.capability == Capability::ControlInput
                && !view.state.registry.open_desktop_escape(
                    view.endpoint,
                    view.binding,
                    view.deadline,
                )
            {
                return Err(unavailable());
            }
            return Ok(Some((first, (view, None))));
        }
        if view.sequence > LAST_SEQUENCE {
            return Ok(None);
        }
        let frame = timeout_at(view.deadline, view.next_frame())
            .await
            .map_err(|_| unavailable())??;
        if Instant::now() >= view.deadline {
            return Err(unavailable());
        }
        view.sequence += 1;
        Ok(Some((frame, (view, None))))
    });
    Ok((
        [
            ("content-type", "application/x-ndjson"),
            ("cache-control", "no-store"),
            ("x-accel-buffering", "no"),
        ],
        Body::from_stream(lines),
    ))
}

struct View {
    state: Shared,
    viewer: Principal,
    endpoint: Endpoint,
    binding: Binding,
    receipts: watch::Receiver<ReceiptState>,
    deadline: Instant,
    sequence: u8,
}

impl Drop for View {
    fn drop(&mut self) {
        if self.binding.capability == Capability::ControlInput {
            self.state
                .registry
                .close_desktop_escape(self.endpoint.device_id, self.binding);
        }
        if *self.receipts.borrow() != ReceiptState::Started {
            return;
        }
        // Authority ended or the caller dropped the response. No more pulls.
        // Retain only the receipt observer briefly. If the sender does not
        // confirm cleanup, the normal observation-lost path remains authoritative.
        if self.state.registry.send_on(
            self.endpoint.device_id,
            self.endpoint.connection_id,
            flyw8t_protocol::ServerMsg::DesktopPilotStop {
                binding: self.binding,
            },
        ) {
            let mut observer = self.receipts.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(4),
                    observer.wait_for(|s| *s != ReceiptState::Started),
                )
                .await;
            });
        }
    }
}

impl View {
    async fn next_frame(&mut self) -> AppResult<Bytes> {
        let mut tx = self.state.db.begin().await?;
        recheck_endpoint(&self.state, &mut tx, &self.viewer, self.endpoint).await?;
        if Instant::now() >= self.deadline || *self.receipts.borrow() != ReceiptState::Started {
            return Err(unavailable());
        }
        let request = self
            .state
            .registry
            .request_next_desktop_pilot(
                self.endpoint.device_id,
                self.endpoint.connection_id,
                self.binding,
                self.sequence,
            )
            .ok_or_else(unavailable)?;
        tx.commit().await?;

        let receive = async { request.frame().await.ok_or_else(unavailable) };
        let last = self.sequence == LAST_SEQUENCE;
        let frame = if last {
            let (frame, ()) = tokio::try_join!(receive, ended_receipt(&mut self.receipts))?;
            frame
        } else {
            tokio::select! {
                biased;
                _ = self.receipts.wait_for(|state| *state != ReceiptState::Started) => return Err(unavailable()),
                frame = receive => frame?,
            }
        };
        let line = authorized_frame(&self.state, &self.viewer, self.endpoint, &frame).await?;
        if !last && *self.receipts.borrow() != ReceiptState::Started {
            return Err(unavailable());
        }
        Ok(line)
    }
}

async fn authorized_frame(
    state: &Shared,
    viewer: &Principal,
    endpoint: Endpoint,
    delivery: &PilotDelivery,
) -> AppResult<Bytes> {
    if !valid_frame(&delivery.frame) {
        return Err(unavailable());
    }
    #[derive(Serialize)]
    struct Line<'a> {
        #[serde(flatten)]
        frame: &'a PilotFrame,
        escaped: bool,
    }
    let mut line = serde_json::to_vec(&Line {
        frame: &delivery.frame,
        escaped: delivery.escaped,
    })
    .map_err(anyhow::Error::from)?;
    line.push(b'\n');
    let mut tx = state.db.begin().await?;
    recheck_endpoint(state, &mut tx, viewer, endpoint).await?;
    tx.commit().await?;
    if state.registry.current_conn(endpoint.device_id) != Some(endpoint.connection_id) {
        return Err(unavailable());
    }
    Ok(Bytes::from(line))
}

async fn browser_viewer(state: &Shared, headers: &HeaderMap) -> AppResult<(Principal, Technician)> {
    let viewer = auth::session_principal(state, headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let browser_session_id = viewer.session_id.ok_or(AppError::Unauthorized)?;
    if viewer.role != Role::Admin
        || viewer.csrf.is_empty()
        || !headers
            .get("x-csrf-token")
            .is_some_and(|token| web::constant_time_eq(token.as_bytes(), viewer.csrf.as_bytes()))
    {
        return Err(AppError::Forbidden);
    }
    let technician = Technician {
        user_id: viewer.user_id,
        browser_session_id,
    };
    Ok((viewer, technician))
}

async fn authorized_target(
    tx: &mut PgConnection,
    viewer: &Principal,
    device: Uuid,
) -> AppResult<Uuid> {
    let (organization, _) = web::windows_observation_target(tx, viewer, device).await?;
    // The device, user and exact browser session are already locked by the target check.
    let verified: bool = sqlx::query_scalar(
        "SELECT coalesce(sudo_until > clock_timestamp(), false)
                 OR (auth_method = 'oidc' AND provider_mfa_verified)
         FROM sessions WHERE id = $1",
    )
    .bind(viewer.session_id.ok_or(AppError::Unauthorized)?)
    .fetch_one(tx)
    .await?;
    if !verified {
        return Err(AppError::Forbidden);
    }
    Ok(organization)
}

async fn recheck_endpoint(
    state: &Shared,
    tx: &mut PgConnection,
    viewer: &Principal,
    endpoint: Endpoint,
) -> AppResult<()> {
    if authorized_target(tx, viewer, endpoint.device_id).await? != endpoint.organization_id {
        return Err(AppError::NotFound);
    }
    if state.registry.current_conn(endpoint.device_id) != Some(endpoint.connection_id) {
        return Err(unavailable());
    }
    Ok(())
}

async fn started_receipt(receipts: &mut watch::Receiver<ReceiptState>) -> AppResult<()> {
    let state = *receipts
        .wait_for(|state| *state != ReceiptState::AwaitingEndpoint)
        .await
        .map_err(|_| unavailable())?;
    if state != ReceiptState::Started {
        return Err(unavailable());
    }
    Ok(())
}

async fn ended_receipt(receipts: &mut watch::Receiver<ReceiptState>) -> AppResult<()> {
    let final_state = *receipts
        .wait_for(|state| matches!(state, ReceiptState::Ended(_) | ReceiptState::OutcomeUnknown))
        .await
        .map_err(|_| unavailable())?;
    // The receipt state machine only reaches Ended after recording Started.
    if final_state != ReceiptState::Ended(EndReason::WorkerExited) {
        return Err(unavailable());
    }
    Ok(())
}

fn decode_public_key(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() != 88 {
        return None;
    }
    let key = STANDARD.decode(encoded).ok()?;
    if key.len() != 65 || key[0] != 4 || p256::PublicKey::from_sec1_bytes(&key).is_err() {
        return None;
    }
    Some(key)
}

fn peer_fingerprint(encoded: &str) -> AppResult<[u8; 32]> {
    let peer = decode_public_key(encoded)
        .ok_or_else(|| AppError::BadRequest("Invalid desktop pilot peer key.".into()))?;
    let mut peer_sha256 = [0; 32];
    peer_sha256.copy_from_slice(digest(&SHA256, &peer).as_ref());
    Ok(peer_sha256)
}

fn valid_frame(frame: &PilotFrame) -> bool {
    decode_public_key(&frame.sender).is_some()
        && frame.nonce.len() == 16
        && STANDARD
            .decode(&frame.nonce)
            .is_ok_and(|nonce| nonce.len() == 12)
        && frame.ciphertext.len() <= MAX_CIPHERTEXT.div_ceil(3) * 4
        && STANDARD
            .decode(&frame.ciphertext)
            .is_ok_and(|ciphertext| (17..=MAX_CIPHERTEXT).contains(&ciphertext.len()))
}

fn unavailable() -> AppError {
    AppError::Conflict("Desktop pilot frame unavailable.".into())
}
