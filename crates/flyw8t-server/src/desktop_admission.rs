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
use flyw8t_protocol::desktop::{
    AppliedPolicy, ConsentMode, ConsoleState, DesktopStatus, PhysicalDesktop, CAP_DESKTOP_RECEIPTS,
};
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
    pub desktop: PhysicalDesktop,
    pub consent: ConsentMode,
    pub session: Uuid,
    user: Uuid,
    lab: bool,
}

struct Pending {
    request: Request,
    received: Instant,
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
    AppError::Conflict(
        "Desktop request expired or changed. Refresh Windows session, then request access again."
            .into(),
    )
}
impl Requests {
    // A confirmed return is single use even when the fresh observation is no
    // longer eligible. Never invalidate another tab's newer request.
    fn discard_return(&self, p: &Principal, resume: Option<Uuid>) {
        let (Some(session), Some(id)) = (p.session_id, resume) else {
            return;
        };
        let mut map = self.0.lock().unwrap();
        if map
            .get(&session)
            .is_some_and(|item| item.id == id && item.request.user == p.user_id)
        {
            map.remove(&session);
        }
    }
    fn issue(
        &self,
        request: Request,
        resume: Option<Uuid>,
        fresh: bool,
        received: Instant,
    ) -> AppResult<Response> {
        let mut map = self.0.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, p| p.expires > now);
        // HTTP cancellation can arrive after the database work has started.
        // An older completion cannot replace a newer ticket or MFA ceremony.
        if map
            .get(&request.session)
            .is_some_and(|p| p.received > received)
        {
            return Err(expired());
        }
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
                Json(json!({"ticket":id,"target":request.target})).into_response(),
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
                received,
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

/// Resolve once for the page, admission and every live recheck. The consent mode
/// and target are part of Request equality, including across a passkey return.
pub(crate) fn resolve(
    p: &Principal,
    policy: EffectivePolicy,
    s: &DesktopStatus,
) -> Result<(PhysicalDesktop, ConsentMode), &'static str> {
    if s.policy != policy.applied() {
        return Err("The Windows agent has not applied this policy yet.");
    }
    let unattended = p.role == Role::Admin && policy.allows_unattended() && s.opted_in;
    if s.targets.is_empty() {
        return Err(match (s.console, unattended) {
            (Some(ConsoleState::SignedOut), false) => "Nobody is signed in to approve this request. Ask first requires a local user.",
            (Some(ConsoleState::Locked), false) => "Windows is locked. The local user must unlock it to approve this request.",
            (Some(ConsoleState::SignedOut), true) => "Windows is signed out. This agent cannot control the sign-in screen.",
            (Some(ConsoleState::Locked), true) => "Windows is locked. This agent cannot control the lock screen.",
            (Some(ConsoleState::Unlocked), _) => "Windows is unlocked, but the desktop helper is unavailable.",
            (Some(ConsoleState::Unavailable), _) => "The agent could not verify the Windows console. Refresh to check again.",
            (None, _) => "This agent requires an unlocked Windows desktop. Sign in or unlock Windows locally, then refresh.",
        });
    }
    match (s.console, unattended) {
        (Some(ConsoleState::SignedOut), true) => {
            Ok((PhysicalDesktop::SignIn, ConsentMode::NotifyWithStop))
        }
        (Some(ConsoleState::SignedOut), false) => {
            Err("Windows sign-in requires authorized unattended access and endpoint opt-in.")
        }
        (Some(ConsoleState::Locked | ConsoleState::Unavailable), _) => {
            Err("Windows console unavailable.")
        }
        (_, true) => Ok((PhysicalDesktop::SignedIn, ConsentMode::NotifyWithStop)),
        (_, false) => Ok((PhysicalDesktop::SignedIn, ConsentMode::AskFirst)),
    }
}

/// Require agreement in both directions. A server with a key never falls back
/// to unsigned opens. A pinned endpoint must advertise the matching key ID.
pub(crate) fn check_signer(
    state: &Shared,
    device: Uuid,
    connection: Uuid,
) -> Result<(), &'static str> {
    let supports = |cap: &str| state.registry.has_capability(device, connection, cap);
    let pinned = supports(flyw8t_protocol::desktop::CAP_SIGNED_DESKTOP);
    match state.config.desktop_signer.as_ref().filter(|s| s.applies_to(device)) {
        Some(key) if pinned && key.capability().is_some_and(|id| supports(&id)) => Ok(()),
        None if !pinned => Ok(()),
        _ => Err("Desktop authorization is unavailable. Check the server signing key and this enrollment’s desktop key."),
    }
}

pub(crate) const WAITING: &str =
    "Waiting for a compatible Windows agent to apply the desktop policy.";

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
    let (choices, desktop, consent) = if lab {
        #[cfg(feature = "desktop-pilot")]
        if p.role != Role::Admin
            || policy.source == flyw8t_web::model::DesktopPolicySource::Company
            || (control && !state.desktop_alpha.allows_control(device))
            || !state.desktop_alpha.current(device, connection)
        {
            return Err(AppError::Forbidden);
        }
        (
            vec![connection],
            PhysicalDesktop::SignedIn,
            ConsentMode::AskFirst,
        )
    } else {
        let status = state
            .registry
            .desktop_status(device)
            .ok_or_else(|| AppError::Conflict(WAITING.into()))?;
        check_signer(state, device, connection).map_err(|msg| AppError::Conflict(msg.into()))?;
        let (desktop, consent) =
            resolve(p, policy, &status).map_err(|msg| AppError::Conflict(msg.into()))?;
        if !state
            .registry
            .has_capability(device, connection, CAP_DESKTOP_RECEIPTS)
        {
            return Err(AppError::Conflict(
                "Agent session receipts unavailable.".into(),
            ));
        }
        (status.targets, desktop, consent)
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
            desktop,
            consent,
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
    #[serde(default)]
    unattended: bool,
    #[serde(default)]
    sign_in: bool,
}

pub(crate) async fn admit(
    State(state): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    Json(start): Json<Start>,
) -> AppResult<Response> {
    let received = Instant::now();
    let p = principal(&state, &headers).await?;
    if p.csrf.is_empty() || !web::constant_time_eq(start.csrf.as_bytes(), p.csrf.as_bytes()) {
        return Err(AppError::Forbidden);
    }
    let c = check(&state, &p, device, start.control, start.target)
        .await
        .inspect_err(|_| state.desktop_requests.discard_return(&p, start.resume))?;
    // A stale page must never promote a click made under Ask first.
    if start.unattended != (c.request.consent == ConsentMode::NotifyWithStop) {
        state.desktop_requests.discard_return(&p, start.resume);
        return Err(AppError::Conflict(
            "Desktop consent changed. Refresh the device page before connecting.".into(),
        ));
    }
    // A page for an unlocked user must never start a sign-in session or
    // vice versa, even before the first ticket binds the opaque target.
    if start.sign_in != (c.request.desktop == PhysicalDesktop::SignIn) {
        state.desktop_requests.discard_return(&p, start.resume);
        return Err(AppError::Conflict(
            "The Windows session changed. Refresh the device page and choose the current desktop."
                .into(),
        ));
    }
    if c.request.target.is_nil() {
        if start.resume.is_some() {
            state.desktop_requests.discard_return(&p, start.resume);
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
        .issue(c.request, start.resume, c.fresh, received)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_admission_cannot_overwrite_a_later_ticket_or_challenge() {
        let requests = Requests::default();
        let request = Request {
            device: Uuid::new_v4(),
            organization: Uuid::new_v4(),
            connection: Uuid::new_v4(),
            control: false,
            policy: EffectivePolicy {
                revision: 1,
                source: flyw8t_web::model::DesktopPolicySource::Company,
            },
            target: Uuid::new_v4(),
            desktop: PhysicalDesktop::SignedIn,
            consent: ConsentMode::AskFirst,
            session: Uuid::new_v4(),
            user: Uuid::new_v4(),
            lab: false,
        };
        let earlier = Instant::now();
        for fresh in [false, true] {
            let later = earlier + Duration::from_millis(1);
            let _ = requests.issue(request, None, fresh, later).unwrap();
            let id = requests.0.lock().unwrap()[&request.session].id;
            let stale = Request {
                control: true,
                ..request
            };
            assert!(requests.issue(stale, None, true, earlier).is_err());
            let map = requests.0.lock().unwrap();
            assert_eq!(map[&request.session].id, id);
            assert!(!map[&request.session].request.control);
        }
    }
}
