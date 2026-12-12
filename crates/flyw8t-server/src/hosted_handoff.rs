//! AnchorDesk ticket handoff. A workspace connector can request a short-lived handoff for a
//! granted identity. Only that identity can start the ordinary consented browser session.

use crate::audit::Audit;
use crate::auth::{self, Principal};
use crate::error::{AppError, AppResult};
use crate::hosted::{self, Provisioner};
use crate::Shared;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{header, request::Parts, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use std::time::Duration;
use uuid::Uuid;

const PREFIX: &str = "fw8ad_";
const HANDOFF_TTL_MINUTES: i32 = 10;

fn valid_token(token: &str) -> bool {
    token
        .strip_prefix(PREFIX)
        .filter(|value| value.len() == 43)
        .and_then(|value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value)
                .ok()
        })
        .is_some_and(|value| value.len() == 32)
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/hosted/v1/workspaces/{workspace}/ticket-handoff-credential",
            put(install_credential),
        )
        .route(
            "/api/hosted/v1/workspaces/{workspace}/ticket-handoffs",
            post(issue),
        )
        .route(
            "/api/hosted/v1/workspaces/{workspace}/ticket-handoffs/{handoff}",
            get(status),
        )
        .route(
            "/support/handoff/{handoff}",
            get(crate::support::handoff_page).post(crate::support::resume_handoff),
        )
        .layer(axum::extract::DefaultBodyLimit::max(4096))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialUpdate {
    token: String,
    revision: i64,
}

async fn install_credential(
    State(state): State<Shared>,
    _: Provisioner,
    Path(workspace): Path<Uuid>,
    Json(credential): Json<CredentialUpdate>,
) -> AppResult<StatusCode> {
    if credential.revision < 1 || !valid_token(&credential.token) {
        return Err(AppError::BadRequest(
            "A positive revision and a valid ticket-handoff credential are required.".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    let organization = hosted::workspace_organization(&mut tx, workspace).await?;
    let hash = auth::digest(&credential.token);
    let updated = sqlx::query(
        "INSERT INTO hosted_ticket_credentials (workspace_id, token_hash, revision) VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id) DO UPDATE SET token_hash = excluded.token_hash, revision = excluded.revision
         WHERE hosted_ticket_credentials.revision < excluded.revision",
    )
    .bind(workspace)
    .bind(&hash)
    .bind(credential.revision)
    .execute(&mut *tx)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            AppError::Conflict("This credential already belongs to a workspace.".into())
        }
        _ => error.into(),
    })?
    .rows_affected();
    if updated == 0 {
        let replay: bool = sqlx::query_scalar(
            "SELECT token_hash = $2 AND revision = $3 FROM hosted_ticket_credentials WHERE workspace_id = $1",
        )
        .bind(workspace)
        .bind(&hash)
        .bind(credential.revision)
        .fetch_one(&mut *tx)
        .await?;
        return if replay {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(AppError::Conflict(
                "The handoff credential revision has already advanced.".into(),
            ))
        };
    }
    Audit::system("hosted.ticket_credential.rotate")
        .org(organization)
        .target("organization", organization)
        .detail(json!({ "workspace_id": workspace, "revision": credential.revision }))
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

struct Connector(Vec<u8>);

impl FromRequestParts<Shared> for Connector {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> AppResult<Self> {
        if state.config.hosted_provisioning.is_none() {
            return Err(AppError::NotFound);
        }
        let mut headers = parts.headers.get_all(header::AUTHORIZATION).iter();
        let token = headers
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|token| valid_token(token))
            .ok_or(AppError::Unauthorized)?;
        if headers.next().is_some() {
            return Err(AppError::Unauthorized);
        }
        Ok(Self(auth::digest(token)))
    }
}

impl Connector {
    async fn authorize(&self, tx: &mut PgConnection, workspace: Uuid) -> AppResult<()> {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT workspace_id FROM hosted_ticket_credentials WHERE workspace_id = $1 AND token_hash = $2 FOR SHARE",
        )
        .bind(workspace)
        .bind(&self.0)
        .fetch_optional(tx)
        .await?
        .map(|_| ())
        .ok_or(AppError::NotFound)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffRequest {
    issuer: String,
    subject: String,
    ticket_ref: String,
}

#[derive(Serialize)]
struct HandoffCreated {
    handoff_id: Uuid,
    resume_url: String,
}

async fn issue(
    State(state): State<Shared>,
    connector: Connector,
    Path(workspace): Path<Uuid>,
    Json(request): Json<HandoffRequest>,
) -> AppResult<impl IntoResponse> {
    let mut tx = state.db.begin().await?;
    connector.authorize(&mut tx, workspace).await?;
    hosted::validate_identity(&state, &request.issuer, &request.subject)?;
    if request.ticket_ref.is_empty()
        || request.ticket_ref.len() > 160
        || !request
            .ticket_ref
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
    {
        return Err(AppError::BadRequest("Invalid ticket reference.".into()));
    }
    if !state.limiter.allow(
        &format!("hosted-ticket-handoff:{workspace}"),
        100,
        Duration::from_secs(3600),
    ) {
        return Err(AppError::RateLimited);
    }
    let (organization, grant_revision): (Uuid, i64) = sqlx::query_as(
        "SELECT o.id, g.revision FROM hosted_screen_view_grants g
         JOIN organizations o ON o.hosted_workspace_id = g.workspace_id
         WHERE g.workspace_id = $1 AND g.issuer = $2 AND g.subject = $3 AND g.enabled FOR SHARE OF g",
    )
    .bind(workspace)
    .bind(&request.issuer)
    .bind(&request.subject)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let handoff_id: Uuid = sqlx::query_scalar(
        "INSERT INTO hosted_ticket_handoffs (workspace_id, issuer, subject, grant_revision, ticket_ref, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $6)) RETURNING id",
    )
    .bind(workspace)
    .bind(&request.issuer)
    .bind(&request.subject)
    .bind(grant_revision)
    .bind(&request.ticket_ref)
    .bind(HANDOFF_TTL_MINUTES)
    .fetch_one(&mut *tx)
    .await?;
    Audit::system("hosted.ticket_handoff.issue")
        .org(organization)
        .target("ticket_handoff", handoff_id)
        .record(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(HandoffCreated {
            handoff_id,
            resume_url: format!("{}/support/handoff/{handoff_id}", state.config.public_url),
        }),
    ))
}

#[derive(Serialize)]
struct HandoffStatus {
    handoff_id: Uuid,
    session_id: Option<Uuid>,
    state: String,
}

async fn status(
    State(state): State<Shared>,
    connector: Connector,
    Path((workspace, handoff_id)): Path<(Uuid, Uuid)>,
) -> AppResult<impl IntoResponse> {
    let mut tx = state.db.begin().await?;
    connector.authorize(&mut tx, workspace).await?;
    let (session_id, state): (Option<Uuid>, String) = sqlx::query_as(
        "SELECT h.session_id, coalesce(s.state, CASE
             WHEN NOT coalesce(g.enabled AND g.revision = h.grant_revision, false) THEN 'revoked'
             WHEN h.expires_at <= clock_timestamp() THEN 'expired'
             ELSE 'pending' END)
         FROM hosted_ticket_handoffs h
         LEFT JOIN hosted_screen_view_grants g USING (workspace_id, issuer, subject)
         LEFT JOIN support_sessions s ON s.id = h.session_id
         WHERE h.workspace_id = $1 AND h.id = $2",
    )
    .bind(workspace)
    .bind(handoff_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(HandoffStatus {
            handoff_id,
            session_id,
            state,
        }),
    ))
}

/// For authenticated browser consumption, bind the handoff to the caller's immutable
/// directory identity and current grant. The session transaction checks again under lock.
pub(crate) async fn pending_organization(
    tx: &mut PgConnection,
    p: &Principal,
    handoff: Uuid,
) -> AppResult<Uuid> {
    sqlx::query_scalar(
        "SELECT o.id FROM hosted_ticket_handoffs h
         JOIN directory_users d USING (issuer, subject)
         JOIN hosted_screen_view_grants g USING (workspace_id, issuer, subject)
         JOIN organizations o ON o.hosted_workspace_id = h.workspace_id
         WHERE h.id = $1 AND d.user_id = $2 AND h.session_id IS NULL
         AND h.expires_at > clock_timestamp() AND g.enabled AND g.revision = h.grant_revision
         FOR UPDATE OF h",
    )
    .bind(handoff)
    .bind(p.user_id)
    .fetch_optional(tx)
    .await?
    .ok_or(AppError::NotFound)
}

pub(crate) async fn attach_session(
    tx: &mut PgConnection,
    handoff: Uuid,
    session: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE hosted_ticket_handoffs SET session_id = $2 WHERE id = $1")
        .bind(handoff)
        .bind(session)
        .execute(tx)
        .await?;
    Ok(())
}
