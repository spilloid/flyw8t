//! One browser action, one passkey ceremony if needed, one socket.
//! No capability, device secret or launch action travels in a URL.
use crate::auth::{self, Principal};
use crate::desktop_policy::{self, EffectivePolicy};
use crate::error::{AppError, AppResult};
use crate::{web, Shared};
use axum::extract::ws::Message;
use axum::extract::{Path, State, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use flyw8t_domain::{Permission, Role};
use flyw8t_protocol::desktop::{AppliedPolicy, ConsentMode, DesktopStatus, CAP_DESKTOP_RECEIPTS};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Request {
    pub device: Uuid,
    pub organization: Uuid,
    pub connection: Uuid,
    pub control: bool,
    pub policy: EffectivePolicy,
    pub target: Uuid,
    pub session: Uuid,
    user: Uuid,
    lab: bool,
}

struct Pending {
    request: Request,
    expires: Instant,
    id: Uuid,
    phase: Phase,
}
enum Phase {
    Awaiting,
    Challenge(Vec<u8>),
    Confirmed,
    Ticket,
}

#[derive(Default)]
pub(crate) struct Requests(Mutex<HashMap<Uuid, Pending>>);

fn expired() -> AppError {
    AppError::Conflict("Desktop request expired or changed. Request access again.".into())
}
impl Requests {
    fn issue(&self, request: Request, resume: Option<Uuid>, fresh: bool) -> AppResult<Response> {
        let mut map = self.0.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, p| p.expires > now);
        if let Some(resume) = resume {
            let p = map
                .get(&request.session)
                .filter(|p| p.id == resume)
                .ok_or_else(expired)?;
            let valid = p.request == request && matches!(p.phase, Phase::Confirmed) && fresh;
            map.remove(&request.session);
            if !valid {
                return Err(expired());
            }
        }
        if map.len() >= 1024 && !map.contains_key(&request.session) {
            return Err(AppError::RateLimited);
        }
        let id = Uuid::new_v4();
        let (phase, ttl, response) = if fresh {
            (
                Phase::Ticket,
                20,
                Json(json!({"ticket":id})).into_response(),
            )
        } else {
            let next = format!(
                "/sudo?next=%2Fdevices%2F{}%23desktop-resume",
                request.device
            );
            (
                Phase::Awaiting,
                300,
                (
                    StatusCode::PRECONDITION_REQUIRED,
                    Json(json!({"resume":id,"next":next})),
                )
                    .into_response(),
            )
        };
        map.insert(
            request.session,
            Pending {
                request,
                expires: now + Duration::from_secs(ttl),
                id,
                phase,
            },
        );
        Ok(response)
    }
    fn ceremony(&self, p: &Principal, next: &str, update: impl FnOnce(&mut Phase)) {
        let Some(session) = p.session_id else { return };
        let mut map = self.0.lock().unwrap();
        if let Some(item) = map.get_mut(&session) {
            if p.user_id == item.request.user
                && next == format!("/devices/{}#desktop-resume", item.request.device)
                && item.expires > Instant::now()
            {
                update(&mut item.phase);
            }
        }
    }
    pub(crate) fn challenge(&self, p: &Principal, next: &str, challenge: &[u8]) {
        self.ceremony(p, next, |phase| {
            if matches!(phase, Phase::Awaiting | Phase::Challenge(_)) {
                *phase = Phase::Challenge(challenge.to_owned())
            }
        });
    }
    pub(crate) fn confirm(&self, p: &Principal, next: &str, challenge: &[u8]) {
        self.ceremony(p, next, |phase| {
            if matches!(phase,Phase::Challenge(c) if c.as_slice()==challenge) {
                *phase = Phase::Confirmed
            }
        });
    }
    fn consume(&self, p: &Principal, id: Uuid, device: Uuid, control: bool) -> Option<Request> {
        let session = p.session_id?;
        let mut map = self.0.lock().unwrap();
        if map.get(&session)?.id != id {
            return None;
        }
        let item = map.remove(&session)?;
        let r = item.request;
        (matches!(item.phase, Phase::Ticket)
            && item.expires > Instant::now()
            && r.user == p.user_id
            && r.control == control
            && r.device == device)
            .then_some(r)
    }
}

impl EffectivePolicy {
    pub(crate) fn applied(self) -> AppliedPolicy {
        AppliedPolicy {
            revision: self.revision,
            mode: if self.allows_unattended() {
                ConsentMode::NotifyWithStop
            } else {
                ConsentMode::AskFirst
            },
        }
    }
}

pub(crate) fn unavailable(
    p: &Principal,
    policy: EffectivePolicy,
    status: Option<&DesktopStatus>,
) -> Option<&'static str> {
    let Some(s) = status else {
        return Some("Waiting for a compatible Windows agent to apply the desktop policy.");
    };
    if s.policy != policy.applied() {
        return Some("The Windows agent has not applied this policy yet.");
    }
    if p.role == Role::Admin && policy.allows_unattended() && !s.opted_in {
        return Some("Unattended access needs local opt-in on this workstation.");
    }
    if s.targets.is_empty() {
        return Some("No unlocked Windows console is available for this provider.");
    }
    None
}

async fn principal(state: &Shared, headers: &HeaderMap) -> AppResult<Principal> {
    if crate::origin_is_self(&state.config, headers) != Some(true) {
        return Err(AppError::Forbidden);
    }
    let p = auth::session_principal(state, headers)
        .await?
        .ok_or(AppError::Unauthorized)?;
    p.require(Permission::ViewDevices)?;
    p.require(Permission::RunSupportSessions)?;
    Ok(p)
}

struct Check {
    request: Request,
    fresh: bool,
    choices: Vec<Uuid>,
}
async fn check(
    state: &Shared,
    p: &Principal,
    device: Uuid,
    control: bool,
    target: Option<Uuid>,
) -> AppResult<Check> {
    let session = p.session_id.ok_or(AppError::Unauthorized)?;
    if control {
        p.require(Permission::RunControlSessions)?;
    }
    let mut tx = state.db.begin().await?;
    let (organization, _) = web::windows_observation_target(&mut tx, p, device).await?;
    let policy = desktop_policy::effective(&mut *tx, organization, device)
        .await?
        .ok_or(AppError::NotFound)?;
    let fresh: bool = sqlx::query_scalar(
        "SELECT coalesce(sudo_until>clock_timestamp(),false) FROM sessions WHERE id=$1",
    )
    .bind(session)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let connection = state
        .registry
        .current_conn(device)
        .ok_or_else(|| AppError::Conflict("This device is offline.".into()))?;
    #[cfg(feature = "desktop-pilot")]
    let lab = state.desktop_alpha.is_armed_for(device);
    #[cfg(not(feature = "desktop-pilot"))]
    let lab = false;
    let choices = if lab {
        #[cfg(feature = "desktop-pilot")]
        if p.role != Role::Admin
            || policy.source == flyw8t_web::model::DesktopPolicySource::Company
            || (control && !state.desktop_alpha.allows_control(device))
            || !state.desktop_alpha.current(device, connection)
        {
            return Err(AppError::Forbidden);
        }
        vec![connection]
    } else {
        let status = state.registry.desktop_status(device);
        if let Some(msg) = unavailable(p, policy, status.as_ref()) {
            return Err(AppError::Conflict(msg.into()));
        }
        if !state
            .registry
            .has_capability(device, connection, CAP_DESKTOP_RECEIPTS)
        {
            return Err(AppError::Conflict(
                "Agent session receipts unavailable.".into(),
            ));
        }
        status.ok_or_else(expired)?.targets
    };
    let target = match target {
        Some(id) if choices.contains(&id) => id,
        Some(_) => return Err(expired()),
        None if choices.len() == 1 => choices[0],
        None => Uuid::nil(),
    };
    Ok(Check {
        request: Request {
            device,
            organization,
            connection,
            control,
            policy,
            target,
            session,
            user: p.user_id,
            lab,
        },
        fresh,
        choices,
    })
}

pub(crate) async fn recheck(
    state: &Shared,
    p: &Principal,
    r: Request,
    require_fresh: bool,
) -> Result<(), &'static str> {
    match tokio::time::timeout(
        Duration::from_secs(2),
        check(state, p, r.device, r.control, Some(r.target)),
    )
    .await
    {
        Ok(Ok(c)) if c.request == r => {
            if !require_fresh || c.fresh {
                Ok(())
            } else {
                Err("reauthenticate")
            }
        }
        Err(_) | Ok(Err(AppError::Internal(_) | AppError::RateLimited)) => {
            Err("verification_unavailable")
        }
        _ => Err("access_revoked"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    csrf: String,
    control: bool,
    target: Option<Uuid>,
    resume: Option<Uuid>,
}

pub(crate) async fn admit(
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    Json(start): Json<Start>,
) -> AppResult<Response> {
    let p = principal(&state, &headers).await?;
    if p.csrf.is_empty() || !web::constant_time_eq(start.csrf.as_bytes(), p.csrf.as_bytes()) {
        return Err(AppError::Forbidden);
    }
    let c = check(&state, &p, device, start.control, start.target).await?;
    if c.request.target.is_nil() {
        if start.resume.is_some() {
            return Err(expired());
        }
        let targets: Vec<_> = c
            .choices
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let label = format!("Windows console {} ({})", i + 1, &id.to_string()[..8]);
                json!({"id":id,"label":label})
            })
            .collect();
        return Ok((StatusCode::CONFLICT, Json(json!({"targets":targets}))).into_response());
    }
    let mut response = state
        .desktop_requests
        .issue(c.request, start.resume, c.fresh)?;
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    Ok(response)
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Opening {
    Open {
        csrf: String,
        control: bool,
        ticket: Uuid,
    },
}

pub(crate) async fn socket(
    ws: WebSocketUpgrade,
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let viewer = principal(&state, &headers).await?;
    Ok(ws
        .max_message_size(1024)
        .max_frame_size(1024)
        .on_upgrade(move |mut socket| async move {
            let Ok(Some(Ok(Message::Text(first)))) =
                tokio::time::timeout(Duration::from_secs(5), socket.recv()).await
            else {
                return;
            };
            let Ok(Opening::Open {
                csrf,
                control,
                ticket,
            }) = serde_json::from_str(&first)
            else {
                return;
            };
            if viewer.csrf.is_empty()
                || !web::constant_time_eq(csrf.as_bytes(), viewer.csrf.as_bytes())
            {
                return;
            }
            let Some(request) = state
                .desktop_requests
                .consume(&viewer, ticket, device, control)
            else {
                return;
            };
            if let Err(reason) = recheck(&state, &viewer, request, true).await {
                crate::desktop_live::ended(&mut socket, reason).await;
                return;
            }
            #[cfg(feature = "desktop-pilot")]
            if request.lab {
                crate::desktop_alpha::run(socket, state, viewer, request).await;
                return;
            }
            crate::desktop_live::run(socket, state, viewer, request, ticket).await;
        }))
}
