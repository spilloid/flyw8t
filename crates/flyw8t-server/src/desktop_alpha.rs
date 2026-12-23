//! An explicitly armed browser lease for the isolated desktop alpha provider.

use crate::audit::Audit;
use crate::auth::{self, Principal};
use crate::error::{AppError, AppResult};
use crate::{web, Shared};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use flyw8t_domain::{Permission, Role};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::{self, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const AUTH_INTERVAL: Duration = Duration::from_secs(1);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_BROWSER_MESSAGE: usize = 1024;
const MAX_FRAME: usize = 4 * 1024 * 1024;

pub trait Provider: Send + Sync {
    /// Start an isolated adapter and return immediately. An error leaves no active provider.
    fn start(&self, control: bool) -> anyhow::Result<Stream>;
}

pub struct Stream {
    pub frames: mpsc::Receiver<Vec<u8>>,
    pub input: mpsc::Sender<Input>,
    pub stop: CancellationToken,
    /// Send only after stopping the provider and releasing its input state.
    pub done: oneshot::Receiver<()>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Input {
    Key { code: String, down: bool },
    Pointer { x: u16, y: u16, buttons: u8 },
    Wheel { delta: i16 },
    Release,
    Stop,
}

impl Input {
    fn valid(&self) -> bool {
        match self {
            Self::Key { code, .. } => {
                code.len() <= 32
                    && code.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
            }
            Self::Pointer { buttons, .. } => *buttons <= 31,
            _ => true,
        }
    }
}

#[derive(Default)]
pub struct Alpha(OnceLock<Armed>);

#[derive(Clone)]
struct Armed {
    device: Uuid,
    connection: Uuid,
    provider: Arc<dyn Provider>,
    allow_control: bool,
    revoked: CancellationToken,
    lease: Arc<Semaphore>,
}

impl Alpha {
    pub fn arm(
        &self,
        device_id: Uuid,
        connection_id: Uuid,
        provider: Arc<dyn Provider>,
        allow_control: bool,
    ) -> bool {
        self.0
            .set(Armed {
                device: device_id,
                connection: connection_id,
                provider,
                allow_control,
                revoked: CancellationToken::new(),
                lease: Arc::new(Semaphore::new(1)),
            })
            .is_ok()
    }

    pub fn disarm(&self) {
        if let Some(armed) = self.0.get() {
            armed.revoked.cancel();
        }
    }

    pub fn is_armed_for(&self, device: Uuid) -> bool {
        self.target(device).is_some()
    }

    pub fn allows_control(&self, device: Uuid) -> bool {
        self.target(device).is_some_and(|armed| armed.allow_control)
    }

    pub fn is_idle_for(&self, device: Uuid) -> bool {
        self.target(device)
            .is_some_and(|armed| armed.lease.available_permits() != 0)
    }

    fn target(&self, device: Uuid) -> Option<&Armed> {
        self.0
            .get()
            .filter(|armed| !armed.revoked.is_cancelled() && armed.device == device)
    }
}

impl Armed {
    fn is_current(&self, state: &Shared) -> bool {
        !self.revoked.is_cancelled()
            && state.registry.current_conn(self.device) == Some(self.connection)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Opening {
    Open { csrf: String, control: bool },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnitInput {
    #[serde(rename = "type")]
    _kind: String,
}

pub(crate) async fn socket(
    ws: WebSocketUpgrade,
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
) -> AppResult<Response> {
    if crate::origin_is_self(&state.config, &headers) != Some(true) {
        return Err(AppError::Forbidden);
    }
    let viewer = auth::session_principal(&state, &headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    let armed = state
        .desktop_alpha
        .target(device)
        .cloned()
        .ok_or(AppError::NotFound)?;
    let (tx, organization) = access(&state, &viewer, &armed, false).await?;
    tx.commit().await?;
    if armed.lease.available_permits() == 0 {
        return Err(AppError::Conflict("Desktop alpha is in use.".into()));
    }
    Ok(ws
        .max_message_size(MAX_BROWSER_MESSAGE)
        .max_frame_size(MAX_BROWSER_MESSAGE)
        .on_upgrade(move |socket| run(socket, state, viewer, armed, organization)))
}

async fn access(
    state: &Shared,
    viewer: &Principal,
    armed: &Armed,
    control: bool,
) -> AppResult<(Transaction<'static, Postgres>, Uuid)> {
    if viewer.role != Role::Admin || (control && !armed.allow_control) {
        return Err(AppError::Forbidden);
    }
    let session = viewer.session_id.ok_or(AppError::Unauthorized)?;
    if viewer.session_token.is_none() {
        return Err(AppError::Unauthorized);
    }
    viewer.require(Permission::ViewDevices)?;
    viewer.require(Permission::RunSupportSessions)?;
    if control {
        viewer.require(Permission::RunControlSessions)?;
    }
    time::timeout(AUTH_TIMEOUT, async {
        let mut tx = state.db.begin().await?;
        let (organization, _) =
            web::windows_observation_target(&mut tx, viewer, armed.device).await?;
        let verified: bool = sqlx::query_scalar(
            "SELECT coalesce(sudo_until > clock_timestamp(), false)
             FROM sessions WHERE id = $1",
        )
        .bind(session)
        .fetch_one(&mut *tx)
        .await?;
        if !verified {
            return Err(AppError::Forbidden);
        }
        if !armed.is_current(state) {
            return Err(AppError::NotFound);
        }
        Ok((tx, organization))
    })
    .await
    .map_err(|_| AppError::Conflict("Desktop alpha authorization timed out.".into()))?
}

struct Session {
    state: Shared,
    viewer: Principal,
    armed: Armed,
    organization: Uuid,
    attempt: Uuid,
    control: bool,
}

struct Active {
    stream: Stream,
    lease: Option<OwnedSemaphorePermit>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.stream.stop.cancel();
        if let Some(lease) = self.lease.take() {
            // Only confirmed cleanup can make this provider available again.
            lease.forget();
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum EndReason {
    BrowserClosed,
    Stopped,
    AccessRevoked,
    TimedOut,
    ProviderFailed,
    InvalidInput,
}

async fn run(
    mut socket: WebSocket,
    state: Shared,
    viewer: Principal,
    armed: Armed,
    organization: Uuid,
) {
    let Ok(Some(Ok(Message::Text(first)))) = time::timeout(OPEN_TIMEOUT, socket.recv()).await
    else {
        return;
    };
    let Ok(Opening::Open { csrf, control }) = serde_json::from_str(first.as_str()) else {
        return;
    };
    if viewer.csrf.is_empty() || !web::constant_time_eq(csrf.as_bytes(), viewer.csrf.as_bytes()) {
        return;
    }
    let Ok((mut tx, current_org)) = access(&state, &viewer, &armed, control).await else {
        return;
    };
    if current_org != organization {
        return;
    }
    let Ok(lease) = armed.lease.clone().try_acquire_owned() else {
        return;
    };
    let Ok(stream) = armed.provider.start(control) else {
        return;
    };
    let mut active = Active {
        stream,
        lease: Some(lease),
    };
    let session = Session {
        state,
        viewer,
        armed,
        organization,
        attempt: Uuid::new_v4(),
        control,
    };
    let started = matches!(
        time::timeout(AUTH_TIMEOUT, async {
            session
                .audit("device.desktop_alpha.started", None)
                .record(&mut *tx)
                .await?;
            tx.commit().await
        })
        .await,
        Ok(Ok(()))
    );
    let (reason, cleanup) = if started {
        session.relay(&mut socket, &mut active.stream).await
    } else {
        (EndReason::ProviderFailed, None)
    };
    active.stream.stop.cancel();
    let _ = time::timeout(IO_TIMEOUT, socket.send(Message::Close(None))).await;
    drop(socket);
    session.finish(active, reason, cleanup, started).await;
}

impl Session {
    fn audit(&self, action: &'static str, reason: Option<EndReason>) -> Audit {
        let mut detail = json!({"attempt_id": self.attempt, "control": self.control});
        if let Some(reason) = reason {
            detail["reason"] = json!(reason);
        }
        Audit::user(&self.viewer, action)
            .org(self.organization)
            .target("device", self.armed.device)
            .detail(detail)
    }

    async fn still_authorized(&self) -> bool {
        let check = async {
            let (tx, organization) =
                access(&self.state, &self.viewer, &self.armed, self.control).await?;
            tx.commit().await?;
            Ok::<_, AppError>(
                organization == self.organization && self.armed.is_current(&self.state),
            )
        };
        matches!(time::timeout(AUTH_TIMEOUT, check).await, Ok(Ok(true)))
    }

    async fn relay(
        &self,
        socket: &mut WebSocket,
        stream: &mut Stream,
    ) -> (EndReason, Option<bool>) {
        let ready = Message::Text(
            json!({"type": "ready", "control": self.control})
                .to_string()
                .into(),
        );
        if !self.armed.is_current(&self.state) {
            return (EndReason::AccessRevoked, None);
        }
        if !matches!(
            time::timeout(IO_TIMEOUT, socket.send(ready)).await,
            Ok(Ok(()))
        ) {
            return (EndReason::BrowserClosed, None);
        }
        let now = Instant::now();
        let deadline = now + SESSION_TIMEOUT;
        let mut authorization = time::interval_at(now + AUTH_INTERVAL, AUTH_INTERVAL);
        authorization.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if !self.armed.is_current(&self.state) {
                return (EndReason::AccessRevoked, None);
            }
            tokio::select! {
                biased;
                _ = self.armed.revoked.cancelled() => return (EndReason::AccessRevoked, None),
                _ = time::sleep_until(deadline) => return (EndReason::TimedOut, None),
                complete = &mut stream.done => return (EndReason::ProviderFailed, Some(complete.is_ok())),
                _ = stream.stop.cancelled() => return (EndReason::ProviderFailed, None),
                _ = authorization.tick() => {
                    if !self.still_authorized().await {
                        return (EndReason::AccessRevoked, None);
                    }
                }
                incoming = socket.recv() => {
                    match incoming {
                        None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return (EndReason::BrowserClosed, None),
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        Some(Ok(Message::Text(text))) => {
                            let Ok(input) = serde_json::from_str::<Input>(text.as_str()) else {
                                return (EndReason::InvalidInput, None);
                            };
                            if !input.valid()
                                || (matches!(input, Input::Release | Input::Stop)
                                    && serde_json::from_str::<UnitInput>(text.as_str()).is_err())
                            {
                                return (EndReason::InvalidInput, None);
                            }
                            if matches!(input, Input::Stop) {
                                return (EndReason::Stopped, None);
                            }
                            if self.control && stream.input.try_send(input).is_err() {
                                return (EndReason::ProviderFailed, None);
                            }
                        }
                        Some(Ok(Message::Binary(_))) => return (EndReason::InvalidInput, None),
                    }
                }
                frame = stream.frames.recv() => {
                    let Some(frame) = frame.filter(|frame| valid_frame(frame)) else {
                        return (EndReason::ProviderFailed, None);
                    };
                    if !matches!(time::timeout(IO_TIMEOUT, socket.send(Message::Binary(frame.into()))).await, Ok(Ok(()))) {
                        return (EndReason::BrowserClosed, None);
                    }
                }
            }
        }
    }

    async fn finish(
        self,
        mut active: Active,
        reason: EndReason,
        cleanup: Option<bool>,
        started: bool,
    ) {
        let cleaned = match cleanup {
            Some(cleaned) => Some(cleaned),
            None => time::timeout(CLEANUP_TIMEOUT, &mut active.stream.done)
                .await
                .ok()
                .map(|done| done.is_ok()),
        };
        if started {
            self.record_end(reason, cleaned == Some(true)).await;
        }
        match cleaned {
            Some(true) => drop(active.lease.take()),
            Some(false) => {}
            None => {
                // Retain the lease in case the provider can confirm cleanup later.
                tokio::spawn(async move {
                    if (&mut active.stream.done).await.is_ok() {
                        if started {
                            self.record_end(reason, true).await;
                        }
                        drop(active.lease.take());
                    }
                });
            }
        }
    }

    async fn record_end(&self, reason: EndReason, cleaned: bool) {
        let audit = if cleaned {
            self.audit("device.desktop_alpha.ended", Some(reason))
        } else {
            self.audit("device.desktop_alpha.outcome_unknown", Some(reason))
                .failed()
        };
        if !matches!(
            time::timeout(AUTH_TIMEOUT, audit.record(&self.state.db)).await,
            Ok(Ok(()))
        ) {
            tracing::error!(attempt_id = %self.attempt, "desktop alpha final audit failed");
        }
    }
}

fn valid_frame(frame: &[u8]) -> bool {
    frame.len() <= MAX_FRAME
        && (frame.starts_with(&[0, 0, 1]) && frame.len() > 3
            || frame.starts_with(&[0, 0, 0, 1]) && frame.len() > 4)
}
