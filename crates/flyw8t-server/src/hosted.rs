//! Private control plane for the hosted workspace registry. Keep this credential separate
//! from personal API tokens and expose these routes only to the provisioning worker.

use crate::audit::Audit;
use crate::error::{AppError, AppResult};
use crate::{auth, directory, Shared};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{header, request::Parts, StatusCode};
use axum::{routing::put, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

pub const ENDPOINT_LIMIT: i64 = 5;

#[derive(Clone)]
pub struct ProvisioningCredential(Vec<u8>);

impl std::fmt::Debug for ProvisioningCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl ProvisioningCredential {
    pub fn parse(token: &str) -> anyhow::Result<Self> {
        use base64::Engine;
        let valid = token
            .strip_prefix("fw8h_")
            .and_then(|value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value)
                    .ok()
            })
            .is_some_and(|decoded| decoded.len() == 32);
        anyhow::ensure!(
            valid,
            "FLYW8T_HOSTED_PROVISIONING_TOKEN must be fw8h_ followed by 32 base64url-encoded random bytes"
        );
        Ok(Self(auth::digest(token)))
    }
}

pub(crate) struct Provisioner;

impl FromRequestParts<Shared> for Provisioner {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> AppResult<Self> {
        let secret = state
            .config
            .hosted_provisioning
            .as_ref()
            .ok_or(AppError::NotFound)?;
        let mut headers = parts.headers.get_all(header::AUTHORIZATION).iter();
        let candidate = headers
            .next()
            .and_then(|header| header.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer fw8h_"))
            .filter(|value| value.len() == 43)
            .ok_or(AppError::Unauthorized)?;
        if headers.next().is_some()
            || !crate::web::constant_time_eq(&secret.0, &auth::digest(&format!("fw8h_{candidate}")))
        {
            return Err(AppError::Unauthorized);
        }
        Ok(Self)
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/hosted/v1/workspaces/{workspace}", put(provision))
        .route(
            "/api/hosted/v1/workspaces/{workspace}/screen-view-grant",
            put(screen_view_grant),
        )
        .route(
            "/api/hosted/v1/workspaces/{workspace}/owner",
            put(bind_owner),
        )
        .layer(axum::extract::DefaultBodyLimit::max(4096))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionRequest {
    name: String,
}

#[derive(Serialize)]
struct Workspace {
    organization_id: Uuid,
    endpoint_limit: i64,
}

async fn provision(
    State(state): State<Shared>,
    _: Provisioner,
    Path(workspace): Path<Uuid>,
    Json(request): Json<ProvisionRequest>,
) -> AppResult<Json<Workspace>> {
    let name = request.name.trim();
    if workspace.is_nil()
        || name.is_empty()
        || name.chars().count() > 150
        || name.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest(
            "A workspace UUID and a name of 1 to 150 characters are required.".into(),
        ));
    }
    // Organization names are globally unique. The registry UUID permits unrelated workspaces
    // to choose the same display name. Retries keep the original organization and its name.
    let mut tx = state.db.begin().await?;
    let id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO organizations (name, hosted_workspace_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(format!("{name} ({workspace})"))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?;
    let organization_id = if let Some(id) = id {
        Audit::system("hosted.workspace.provision")
            .org(id)
            .target("organization", id)
            .detail(json!({ "workspace_id": workspace }))
            .record(&mut *tx)
            .await?;
        id
    } else {
        workspace_organization(&mut tx, workspace)
            .await
            .map_err(|error| match error {
                AppError::NotFound => {
                    AppError::Conflict("The workspace's organization name is already taken.".into())
                }
                other => other,
            })?
    };
    tx.commit().await?;
    Ok(Json(Workspace {
        organization_id,
        endpoint_limit: ENDPOINT_LIMIT,
    }))
}

pub(crate) async fn workspace_organization(
    tx: &mut PgConnection,
    workspace: Uuid,
) -> AppResult<Uuid> {
    sqlx::query_scalar("SELECT id FROM organizations WHERE hosted_workspace_id = $1")
        .bind(workspace)
        .fetch_optional(tx)
        .await?
        .ok_or(AppError::NotFound)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    issuer: String,
    subject: String,
    revision: i64,
}

async fn bind_owner(
    State(state): State<Shared>,
    _: Provisioner,
    Path(workspace): Path<Uuid>,
    Json(owner): Json<Owner>,
) -> AppResult<StatusCode> {
    validate_identity(&state, &owner.issuer, &owner.subject)?;
    if owner.revision != 1 {
        return Err(AppError::Conflict(
            "The founding owner requires revision 1.".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    directory::lock_all(&mut tx).await?;
    let organization = workspace_organization(&mut tx, workspace).await?;
    let created = sqlx::query(
        "INSERT INTO hosted_workspace_owners (workspace_id, issuer, subject) VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .bind(&owner.issuer)
    .bind(&owner.subject)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if created == 0 {
        let existing: (String, String) = sqlx::query_as(
            "SELECT issuer, subject FROM hosted_workspace_owners WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_one(&mut *tx)
        .await?;
        if existing != (owner.issuer, owner.subject) {
            return Err(AppError::Conflict(
                "The founding owner is already bound.".into(),
            ));
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    let user = directory_user(&mut tx, &owner.issuer, &owner.subject).await?;
    let mut revoked = Vec::new();
    if let Some(user) = user {
        if directory::reconcile(&mut tx, user).await? {
            revoked.push(user);
        }
    }
    Audit::system("hosted.workspace.owner_bind")
        .org(organization)
        .target("organization", organization)
        .detail(json!({ "workspace_id": workspace }))
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    directory::finish_revocations(&state, revoked).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn owner_organizations(
    tx: &mut PgConnection,
    user: Uuid,
) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT o.id FROM directory_users d JOIN hosted_workspace_owners h USING (issuer, subject)
         JOIN organizations o ON o.hosted_workspace_id = h.workspace_id WHERE d.user_id = $1",
    )
    .bind(user)
    .fetch_all(tx)
    .await
}

pub(crate) fn validate_identity(state: &Shared, issuer: &str, subject: &str) -> AppResult<()> {
    if directory::issuer(state)? != issuer
        || subject.is_empty()
        || subject.len() > 255
        || subject.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest(
            "The configured OIDC issuer and a valid subject are required.".into(),
        ));
    }
    Ok(())
}

async fn directory_user(
    tx: &mut PgConnection,
    issuer: &str,
    subject: &str,
) -> sqlx::Result<Option<Uuid>> {
    sqlx::query_scalar("SELECT user_id FROM directory_users WHERE issuer = $1 AND subject = $2")
        .bind(issuer)
        .bind(subject)
        .fetch_optional(tx)
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScreenViewGrant {
    issuer: String,
    subject: String,
    enabled: bool,
    revision: i64,
}

async fn screen_view_grant(
    State(state): State<Shared>,
    _: Provisioner,
    Path(workspace): Path<Uuid>,
    Json(grant): Json<ScreenViewGrant>,
) -> AppResult<StatusCode> {
    validate_identity(&state, &grant.issuer, &grant.subject)?;
    if grant.revision < 1 {
        return Err(AppError::BadRequest(
            "A positive grant revision is required.".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    directory::lock_all(&mut tx).await?;
    let organization = workspace_organization(&mut tx, workspace).await?;
    let changed = sqlx::query(
        "INSERT INTO hosted_screen_view_grants (workspace_id, issuer, subject, enabled, revision)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, issuer, subject) DO UPDATE
         SET enabled = excluded.enabled, revision = excluded.revision
         WHERE hosted_screen_view_grants.revision < excluded.revision",
    )
    .bind(workspace)
    .bind(&grant.issuer)
    .bind(&grant.subject)
    .bind(grant.enabled)
    .bind(grant.revision)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        let current: (bool, i64) = sqlx::query_as(
            "SELECT enabled, revision FROM hosted_screen_view_grants
             WHERE workspace_id = $1 AND issuer = $2 AND subject = $3",
        )
        .bind(workspace)
        .bind(&grant.issuer)
        .bind(&grant.subject)
        .fetch_one(&mut *tx)
        .await?;
        if current != (grant.enabled, grant.revision) {
            return Err(AppError::Conflict(
                "The screen-view grant revision has already advanced.".into(),
            ));
        }
    }
    let user = directory_user(&mut tx, &grant.issuer, &grant.subject).await?;
    let mut revoked = Vec::new();
    let mut ended = Vec::new();
    if let Some(user) = user {
        if directory::reconcile(&mut tx, user).await? {
            ended = crate::support::revoke_hosted_views(&state, &mut tx, user).await?;
            revoked.push(user);
        }
    }
    if changed > 0 {
        let mut audit = Audit::system("hosted.screen_view_grant")
            .org(organization)
            .detail(json!({ "workspace_id": workspace, "enabled": grant.enabled, "revision": grant.revision }));
        if let Some(user) = user {
            audit = audit.target("user", user);
        }
        audit.record(&mut *tx).await?;
    }
    tx.commit().await?;
    state.support.publish_hosted_revocations(ended);
    directory::finish_revocations(&state, revoked).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Called in the enrollment transaction after locking the token. Different tokens for the
/// same hosted organization contend on the organization row. Count in a separate statement
/// so a waiter sees a seat committed by the previous holder of the lock.
pub(crate) async fn endpoint_seat_available(
    tx: &mut PgConnection,
    organization: Uuid,
) -> sqlx::Result<bool> {
    let hosted: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM organizations WHERE id = $1 AND hosted_workspace_id IS NOT NULL
         FOR NO KEY UPDATE",
    )
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    if hosted.is_none() {
        return Ok(true);
    }
    let occupied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM devices WHERE organization_id = $1 AND retired_at IS NULL",
    )
    .bind(organization)
    .fetch_one(tx)
    .await?;
    Ok(occupied < ENDPOINT_LIMIT)
}
