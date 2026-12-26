//! Durable audit evidence for a native desktop provider. The provider supplies approved
//! bindings and authenticated socket identity. The store records receipts in Device
//! Activity and grants no desktop access.

use crate::audit::Audit;
use crate::auth::{self, Principal};
use crate::error::{AppError, AppResult};
use crate::Shared;
use flyw8t_domain::access::Permission;
use flyw8t_domain::desktop::{
    self, Attempt, AuditKind, Binding, ConsentFailure, Endpoint, Event, Rejected, State,
};
use flyw8t_domain::support::Capability;
use serde_json::json;
use sqlx::{types::Json, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy)]
pub struct AttemptKey {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    pub attempt_id: Uuid,
}

impl From<&Attempt> for AttemptKey {
    fn from(attempt: &Attempt) -> Self {
        Self {
            organization_id: attempt.endpoint.organization_id,
            device_id: attempt.endpoint.device_id,
            attempt_id: attempt.binding.attempt_id,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ResultOfObservation {
    Applied(State),
    AlreadyObserved,
    Rejected(Rejected),
}

/// Reserve a provider-approved attempt. The same binding cannot replace its stored state on retry.
pub async fn reserve(state: &Shared, attempt: &Attempt, technician: &Principal) -> AppResult<()> {
    if !technician.can_see_org(attempt.endpoint.organization_id) {
        return Err(AppError::NotFound);
    }
    let mut tx = state.db.begin().await?;
    require_current_device(&mut tx, attempt.endpoint).await?;
    require_current_authority(&mut tx, attempt, technician).await?;
    if state.registry.current_conn(attempt.endpoint.device_id)
        != Some(attempt.endpoint.connection_id)
    {
        return Err(AppError::Conflict(
            "Native desktop connection is no longer current.".into(),
        ));
    }
    let result = sqlx::query(
        "INSERT INTO native_desktop_attempts
            (organization_id, device_id, attempt_id, connection_id, technician_label, binding, start_before)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (attempt_id) DO NOTHING",
    )
    .bind(attempt.endpoint.organization_id)
    .bind(attempt.endpoint.device_id)
    .bind(attempt.binding.attempt_id)
    .bind(attempt.endpoint.connection_id)
    .bind(&technician.email)
    .bind(Json(attempt.binding))
    .bind(attempt.start_before)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::Conflict(
            "Native desktop attempt already exists.".into(),
        ));
    }
    tx.commit().await?;
    Ok(())
}

/// Record a provider event against the stored scope. The provider must supply connection
/// identity from authenticated gateway state, and must submit loss when it can no longer
/// verify that connection. For a new start it also supplies the bound live browser principal.
pub async fn observe(
    state: &Shared,
    key: AttemptKey,
    event: Event,
    technician: Option<&Principal>,
) -> AppResult<ResultOfObservation> {
    let mut tx = state.db.begin().await?;
    let (connection_id, technician_label, Json(binding), start_before, Json(current)): (
        Uuid,
        String,
        Json<Binding>,
        OffsetDateTime,
        Json<State>,
    ) = sqlx::query_as(
        "SELECT connection_id, technician_label, binding, start_before, state FROM native_desktop_attempts
         WHERE organization_id = $1 AND device_id = $2 AND attempt_id = $3
         FOR UPDATE",
    )
    .bind(key.organization_id)
    .bind(key.device_id)
    .bind(key.attempt_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let attempt = Attempt {
        endpoint: Endpoint {
            organization_id: key.organization_id,
            device_id: key.device_id,
            connection_id,
        },
        binding,
        start_before,
    };
    let now = sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    let transition = match desktop::decide(&attempt, current, event, now) {
        Ok(Some(transition)) => transition,
        Ok(None) => return Ok(ResultOfObservation::AlreadyObserved),
        Err(rejected) => return Ok(ResultOfObservation::Rejected(rejected)),
    };
    let from_device = matches!(
        event,
        Event::EndpointReport { .. } | Event::ConsentFailed { .. }
    );
    if from_device {
        require_current_device(&mut tx, attempt.endpoint).await?;
    }
    let before_start = matches!(transition.to, State::Started | State::ConsentFailed(_));
    if before_start {
        // Check the technician session after any wait for the device's locks.
        require_current_authority(&mut tx, &attempt, technician.ok_or(AppError::Unauthorized)?)
            .await?;
    }
    // The attempt row orders the transitions. The database transaction's start time may
    // precede its turn at that row and would show the wrong order in Device Activity.
    let recorded_at = sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    if before_start && recorded_at >= start_before {
        return Ok(ResultOfObservation::Rejected(Rejected::StartExpired));
    }
    if from_device && state.registry.current_conn(key.device_id) != Some(connection_id) {
        return Ok(ResultOfObservation::Rejected(Rejected::WrongEndpoint));
    }
    if let Some(audit) = transition.audit {
        let mut detail = json!({
            "attempt_id": audit.attempt_id,
            "technician_id": audit.technician_id,
            "technician": technician_label,
            "desktop": audit.desktop,
        });
        let entry = match audit.kind {
            AuditKind::Started => {
                Audit::device(audit.device_id, "device", "device.native_desktop.started")
            }
            AuditKind::ConsentFailed(reason) => {
                let action = match reason {
                    ConsentFailure::Declined => "device.native_desktop.consent_declined",
                    ConsentFailure::TimedOut => "device.native_desktop.consent_timed_out",
                };
                Audit::device(audit.device_id, "device", action).denied()
            }
            AuditKind::Ended(reason) => {
                detail["reason"] = json!(reason);
                Audit::device(audit.device_id, "device", "device.native_desktop.ended")
            }
            AuditKind::OutcomeUnknown { start_observed } => {
                detail["start_observed"] = json!(start_observed);
                // The verification failed. The desktop outcome remains unknown.
                Audit::system("device.native_desktop.outcome_unknown").failed()
            }
        };
        entry
            .at(recorded_at)
            .org(audit.organization_id)
            .target("device", audit.device_id)
            .detail(detail)
            .record(&mut *tx)
            .await?;
    }
    sqlx::query(
        "UPDATE native_desktop_attempts SET state = $4
         WHERE organization_id = $1 AND device_id = $2 AND attempt_id = $3",
    )
    .bind(key.organization_id)
    .bind(key.device_id)
    .bind(key.attempt_id)
    .bind(Json(transition.to))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ResultOfObservation::Applied(transition.to))
}

async fn require_current_authority(
    tx: &mut PgConnection,
    attempt: &Attempt,
    technician: &Principal,
) -> AppResult<()> {
    technician.require(Permission::ViewDevices)?;
    technician.require(Permission::RunSupportSessions)?;
    if attempt.binding.capability == Capability::ControlInput {
        technician.require(Permission::RunControlSessions)?;
    }
    let browser = attempt.binding.technician;
    if technician.user_id != browser.user_id
        || technician.session_id != Some(browser.browser_session_id)
    {
        return Err(AppError::Forbidden);
    }
    auth::recheck_actor(
        tx,
        technician,
        Some(attempt.endpoint.organization_id),
        false,
    )
    .await
}

async fn require_current_device(tx: &mut PgConnection, endpoint: Endpoint) -> AppResult<()> {
    let exists = sqlx::query_scalar::<_, Uuid>(
        "SELECT d.id FROM devices d JOIN device_credentials c ON c.device_id = d.id
         WHERE d.organization_id = $1 AND d.id = $2 AND d.retired_at IS NULL
           AND c.revoked_at IS NULL AND lower(d.os_family) = 'windows'
         FOR SHARE OF d, c",
    )
    .bind(endpoint.organization_id)
    .bind(endpoint.device_id)
    .fetch_optional(&mut *tx)
    .await?;
    if exists.is_none() {
        return Err(AppError::NotFound);
    }
    Ok(())
}
