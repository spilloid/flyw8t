//! Route lifecycle evidence for a provider-approved attempt. Neither the
//! device nor this module can initiate capture or grant access.

use crate::auth::Principal;
use crate::desktop_audit::{self, AttemptKey, ResultOfObservation};
use crate::error::{AppError, AppResult};
use crate::Shared;
use flyw8t_domain::desktop::{Attempt, Binding, EndReason, EndpointReport, Event, State};
use flyw8t_protocol::desktop::CAP_DESKTOP_RECEIPTS;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

pub(crate) fn api_permitted(actor: &Principal) -> bool {
    use flyw8t_domain::Permission;
    actor.can(Permission::ViewDevices) && actor.role.allows(Permission::RunSupportSessions)
}

/// Read durable evidence only. Even a global administrator cannot retrieve
/// another operator's attempt by guessing its ID. Recheck token and scope
/// in the statement that observes the receipt.
pub(crate) async fn api_status(
    axum::extract::State(state): axum::extract::State<Shared>,
    crate::auth::ApiUser(actor): crate::auth::ApiUser,
    axum::extract::Path((device_id, attempt_id)): axum::extract::Path<(Uuid, Uuid)>,
) -> AppResult<axum::Json<flyw8t_domain::desktop::AttemptStatus>> {
    if !api_permitted(&actor) {
        return Err(AppError::Forbidden);
    }
    let (token, _) = actor.api_token.as_ref().ok_or(AppError::Forbidden)?;
    let status: sqlx::types::Json<State> = sqlx::query_scalar(
        "SELECT a.state FROM native_desktop_attempts a
         JOIN devices d ON d.id = a.device_id AND d.organization_id = a.organization_id
         JOIN users u ON u.id = $3 AND u.disabled_at IS NULL AND u.role = $4
         JOIN api_tokens t ON t.user_id = u.id AND t.id = $5
          WHERE a.device_id = $1 AND a.attempt_id = $2
            AND a.binding->'technician'->>'user_id' = u.id::text
            AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
            AND 'read' = ANY(t.scopes)
            AND ($6 OR EXISTS (SELECT 1 FROM user_organizations m
                        WHERE m.user_id = u.id AND m.organization_id = a.organization_id))",
    )
    .bind(device_id)
    .bind(attempt_id)
    .bind(actor.user_id)
    .bind(actor.role.as_str())
    .bind(token)
    .bind(actor.sees_all())
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;
    Ok(axum::Json(flyw8t_domain::desktop::AttemptStatus {
        device_id,
        attempt_id,
        state: status.0,
    }))
}

pub(crate) struct Route {
    pub(crate) connection: Uuid,
    pub(crate) binding: Binding,
    reports: mpsc::Sender<Delivery>,
}

struct Delivery {
    report: EndpointReport,
    processed: oneshot::Sender<()>,
}

impl Route {
    pub(crate) fn deliver(
        &self,
        connection: Uuid,
        binding: Binding,
        report: EndpointReport,
    ) -> Option<oneshot::Receiver<()>> {
        if self.connection != connection || self.binding != binding {
            return None;
        }
        let (processed, done) = oneshot::channel();
        self.reports.try_send(Delivery { report, processed }).ok()?;
        Some(done)
    }
}

/// Call only after the provider approves the viewer and before sending its grant.
/// Keep the returned receiver alive until the final receipt. Dropping it abandons
/// observation. Closing a watch is never evidence that the worker stopped.
pub async fn reserve_live(
    state: &Shared,
    attempt: Attempt,
    technician: &Principal,
) -> AppResult<watch::Receiver<State>> {
    let endpoint = attempt.endpoint;
    if !technician.can_see_org(endpoint.organization_id) {
        return Err(AppError::NotFound);
    }
    if !state.registry.has_capability(
        endpoint.device_id,
        endpoint.connection_id,
        CAP_DESKTOP_RECEIPTS,
    ) {
        return Err(AppError::Conflict("Desktop receipts unavailable.".into()));
    }
    let state = state.clone();
    let technician = technician.clone();
    let (ready, registered) = oneshot::channel();
    // A cancelled request must not strand a committed reservation.
    tokio::spawn(async move {
        if let Err(error) = desktop_audit::reserve(&state, &attempt, &technician).await {
            let _ = ready.send(Err(error));
            return;
        }
        let (reports, incoming) = mpsc::channel(1);
        let route = Route {
            connection: endpoint.connection_id,
            binding: attempt.binding,
            reports,
        };
        if !state.registry.register_desktop(endpoint.device_id, route) {
            lost(&state, &attempt).await;
            let _ = ready.send(Err(AppError::Conflict(
                "Desktop receipt channel unavailable.".into(),
            )));
            return;
        }
        let (progress, viewer) = watch::channel(State::AwaitingEndpoint);
        let _ = ready.send(Ok(viewer));
        let outcome = follow(&state, &attempt, technician, incoming, &progress).await;
        // Publish a confirmed endpoint reason before dropping the frame sender.
        // Otherwise the browser can see a closed channel before the reason.
        if let Ok(Some(reason)) = &outcome {
            progress.send_replace(State::Ended(*reason));
        }
        state
            .registry
            .remove_desktop(endpoint.device_id, attempt.binding.attempt_id);
        match outcome {
            Ok(Some(_)) => return,
            Err(error) => error.log(),
            Ok(None) => {}
        }
        if lost(&state, &attempt).await {
            progress.send_replace(State::OutcomeUnknown);
        }
    });
    registered
        .await
        .map_err(|_| AppError::Internal(anyhow::anyhow!("desktop observer stopped")))?
}

async fn lost(state: &Shared, attempt: &Attempt) -> bool {
    match desktop_audit::observe(
        state,
        AttemptKey::from(attempt),
        Event::ObservationLost(attempt.endpoint),
        None,
    )
    .await
    {
        Ok(ResultOfObservation::Applied(State::OutcomeUnknown)) => true,
        Err(error) => {
            error.log();
            false
        }
        _ => false,
    }
}

async fn follow(
    state: &Shared,
    attempt: &Attempt,
    technician: Principal,
    mut incoming: mpsc::Receiver<Delivery>,
    progress: &watch::Sender<State>,
) -> AppResult<Option<EndReason>> {
    let mut viewer = Some(technician);
    let remaining = (attempt.start_before - OffsetDateTime::now_utc())
        .try_into()
        .unwrap_or_default();
    let deadline = tokio::time::sleep(remaining);
    tokio::pin!(deadline);
    loop {
        let delivery = tokio::select! {
            biased;
            _ = progress.closed() => return Ok(None),
            _ = &mut deadline, if viewer.is_some() => return Ok(None),
            received = incoming.recv() => match received {
                Some(report) => report,
                None => return Ok(None),
            }
        };
        // Only two ordered transitions can touch the database per route.
        match (viewer.is_some(), delivery.report) {
            (true, EndpointReport::Ended(_)) | (false, EndpointReport::FirstFrameSent) => continue,
            _ => {}
        }
        let event = Event::EndpointReport {
            from: attempt.endpoint,
            binding: attempt.binding,
            report: delivery.report,
        };
        let observation =
            desktop_audit::observe(state, AttemptKey::from(attempt), event, viewer.as_ref())
                .await?;
        let ResultOfObservation::Applied(next) = observation else {
            return Ok(None);
        };
        if let State::Ended(reason) = next {
            let _ = delivery.processed.send(());
            return Ok(Some(reason));
        }
        progress.send_replace(next);
        // The gateway can deliver a picture immediately after this acknowledgement.
        let _ = delivery.processed.send(());
        // Never retain browser credentials for the duration of the stream.
        viewer = None;
    }
}
