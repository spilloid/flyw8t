//! Desired desktop policy for enrolled Windows workstations. A policy revision
//! needs an acknowledgement from the current authenticated connection.

use crate::audit::Audit;
use crate::auth::{self, Channel, Principal, WebUser};
use crate::error::{AppError, AppResult};
use crate::web::{check_csrf, page, to, Form};
use crate::Shared;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use flyw8t_domain::{Permission, Role};
use flyw8t_web::model::{DesktopPolicySource, DesktopPolicyView, OrganizationDesktopPolicy};
use serde_json::json;
use sqlx::{PgExecutor, PgPool};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectivePolicy {
    pub revision: i64,
    pub source: DesktopPolicySource,
}

impl EffectivePolicy {
    pub(crate) fn allows_unattended(self) -> bool {
        self.source == DesktopPolicySource::Workstation
    }

    pub(crate) fn observation(
        self,
        status: Option<&flyw8t_protocol::desktop::DesktopStatus>,
        can_edit: bool,
    ) -> DesktopPolicyView {
        let mut view = self.view(
            status
                .filter(|s| s.policy == self.applied())
                .map(|s| s.policy.revision),
            status.is_some_and(|s| s.opted_in),
            can_edit,
        );
        view.sign_in_target = status.is_some_and(|s| {
            s.console == Some(flyw8t_protocol::desktop::ConsoleState::SignedOut)
                && s.targets.len() == 1
        });
        view
    }

    pub(crate) fn view(
        self,
        applied_revision: Option<i64>,
        unattended_opted_in: bool,
        can_edit: bool,
    ) -> DesktopPolicyView {
        DesktopPolicyView {
            source: self.source,
            revision: self.revision,
            applied: applied_revision == Some(self.revision),
            endpoint_opted_in: unattended_opted_in,
            sign_in_target: false,
            can_edit,
        }
    }
}

/// Read policy for an already authorized device and its exact organization.
pub(crate) async fn effective<'e>(
    db: impl PgExecutor<'e>,
    organization: Uuid,
    device: Uuid,
) -> AppResult<Option<EffectivePolicy>> {
    read(db, device, false, &[organization]).await
}

/// Deliver committed policy on the same authenticated connection. A busy
/// queue or a concurrent reconnect is repaired by the next heartbeat. Only
/// the agent's matching status, never delivery, counts as acknowledgement.
pub(crate) async fn sync_agent(state: &Shared, device_id: Uuid, conn_id: Uuid) -> AppResult<()> {
    use flyw8t_protocol::desktop::{CAP_CONSOLE_STATE, CAP_DESKTOP_LIVE};
    if !state
        .registry
        .has_capability(device_id, conn_id, CAP_DESKTOP_LIVE)
    {
        return Ok(());
    }
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT organization_id FROM devices WHERE id=$1")
            .bind(device_id)
            .fetch_one(&state.db)
            .await?;
    if let Some(policy) = effective(&state.db, organization_id, device_id).await? {
        state.registry.send_on(
            device_id,
            conn_id,
            flyw8t_protocol::ServerMsg::DesktopPolicy {
                organization_id,
                device_id,
                policy: policy.applied(),
                report_console: state.registry.has_capability(
                    device_id,
                    conn_id,
                    CAP_CONSOLE_STATE,
                ),
            },
        );
    }
    Ok(())
}

/// Read policy for the workstation page, with the caller's usual device scope.
pub(crate) async fn visible(
    db: &PgPool,
    p: &Principal,
    device: Uuid,
) -> AppResult<Option<EffectivePolicy>> {
    p.require(Permission::ViewDevices)?;
    let (global, orgs) = p.scope();
    read(db, device, global, &orgs).await
}

async fn read<'e>(
    db: impl PgExecutor<'e>,
    device: Uuid,
    global: bool,
    orgs: &[Uuid],
) -> AppResult<Option<EffectivePolicy>> {
    let row: Option<(bool, bool, i64)> = sqlx::query_as(
        "SELECT o.desktop_approval_required, d.desktop_unattended_allowed,
                greatest(o.desktop_policy_revision, d.desktop_policy_revision)
           FROM devices d JOIN organizations o ON o.id = d.organization_id
           JOIN device_credentials c ON c.device_id = d.id
          WHERE d.id = $1 AND ($2 OR d.organization_id = ANY($3))
            AND lower(d.os_family) = 'windows' AND d.retired_at IS NULL AND c.revoked_at IS NULL",
    )
    .bind(device)
    .bind(global)
    .bind(orgs)
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(required, unattended, revision)| EffectivePolicy {
        revision,
        source: match (required, unattended) {
            (true, _) => DesktopPolicySource::Company,
            (false, true) => DesktopPolicySource::Workstation,
            (false, false) => DesktopPolicySource::Default,
        },
    }))
}

pub(crate) async fn organization_view(
    db: &PgPool,
    p: &Principal,
    organization: Uuid,
) -> AppResult<Option<OrganizationDesktopPolicy>> {
    if p.channel != Channel::Web || p.role == Role::HostedViewer {
        return Ok(None);
    }
    let (global, orgs) = p.scope();
    let row: Option<(bool, i64)> = sqlx::query_as(
        "SELECT desktop_approval_required, desktop_policy_revision FROM organizations
          WHERE id = $1 AND ($2 OR id = ANY($3))",
    )
    .bind(organization)
    .bind(global)
    .bind(orgs)
    .fetch_optional(db)
    .await?;
    Ok(
        row.map(|(approval_required, revision)| OrganizationDesktopPolicy {
            approval_required,
            revision,
            can_edit: p.can(Permission::ManageDesktopPolicy),
        }),
    )
}

fn requested(form: &Form) -> AppResult<(bool, i64)> {
    let enabled = match form.all("policy").as_slice() {
        [] => false,
        ["enabled"] => true,
        _ => {
            return Err(AppError::BadRequest(
                "Choose a remote desktop policy.".into(),
            ))
        }
    };
    let revision = match form.all("revision").as_slice() {
        [value] => value.parse::<i64>().ok().filter(|number| *number >= 0),
        _ => None,
    }
    .ok_or_else(|| AppError::BadRequest("Reload the page to edit remote desktop policy.".into()))?;
    Ok((enabled, revision))
}

fn require_revision(expected: i64, current: i64) -> AppResult<()> {
    if expected == current {
        Ok(())
    } else {
        Err(AppError::Conflict(
            "The remote desktop policy changed. Reload the page to edit the current policy.".into(),
        ))
    }
}

pub(crate) async fn organization(
    State(state): State<Shared>,
    WebUser(p): WebUser,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Response {
    page(&p, async {
        let form = Form::parse(&body);
        check_csrf(&p, &form)?;
        p.require(Permission::ManageDesktopPolicy)?;
        let back = format!("/organizations/{id}#desktop-policy");
        p.require_sudo(&back)?;
        let (required, expected) = requested(&form)?;
        let (global, orgs) = p.scope();
        let mut tx = state.db.begin().await?;
        // All desktop policy writes lock the company before any device.
        let (old, revision): (bool, i64) = sqlx::query_as(
            "SELECT desktop_approval_required, desktop_policy_revision FROM organizations
              WHERE id = $1 AND ($2 OR id = ANY($3)) FOR UPDATE",
        )
        .bind(id)
        .bind(global)
        .bind(orgs)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
        require_revision(expected, revision)?;
        let change = if old != required {
            let revision: i64 = sqlx::query_scalar(
                "UPDATE organizations
                    SET desktop_approval_required = $2,
                        desktop_policy_revision = nextval('native_desktop_policy_revision')
                  WHERE id = $1 RETURNING desktop_policy_revision",
            )
            .bind(id)
            .bind(required)
            .fetch_one(&mut *tx)
            .await?;
            let cleared = if required {
                sqlx::query(
                    "UPDATE devices SET desktop_unattended_allowed = false, desktop_policy_revision = $2
                      WHERE organization_id = $1 AND desktop_unattended_allowed",
                )
                .bind(id)
                .bind(revision)
                .execute(&mut *tx)
                .await?
                .rows_affected()
            } else {
                0
            };
            Some((revision, cleared))
        } else {
            None
        };
        // The native admission and receipt paths lock the device before the
        // browser session. Keep that order when clearing any exceptions.
        auth::recheck_actor(&mut tx, &p, Some(id), true).await?;
        if let Some((revision, cleared)) = change {
            Audit::user(&p, "organization.desktop_policy")
                .org(id)
                .target("organization", id)
                .detail(json!({
                    "from_approval_required": old,
                    "to_approval_required": required,
                    "revision": revision,
                    "workstation_exceptions_cleared": cleared,
                }))
                .record(&mut *tx)
                .await?;
        }
        auth::recheck_session(&mut tx, &p, true).await?;
        tx.commit().await?;
        to(format!("/organizations/{id}?m=desktop-policy-saved#desktop-policy"))
    })
    .await
}

pub(crate) async fn device(
    State(state): State<Shared>,
    WebUser(p): WebUser,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Response {
    page(&p, async {
        let form = Form::parse(&body);
        check_csrf(&p, &form)?;
        p.require(Permission::ManageDesktopPolicy)?;
        let back = format!("/devices/{id}#desktop-policy");
        p.require_sudo(&back)?;
        let (unattended, expected) = requested(&form)?;
        let (global, orgs) = p.scope();
        let mut tx = state.db.begin().await?;
        let (org, required, org_revision): (Uuid, bool, i64) = sqlx::query_as(
            "SELECT o.id, o.desktop_approval_required, o.desktop_policy_revision
               FROM devices d JOIN organizations o ON o.id = d.organization_id
              WHERE d.id = $1 AND ($2 OR o.id = ANY($3)) FOR UPDATE OF o",
        )
        .bind(id)
        .bind(global)
        .bind(orgs)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
        let (old, revision): (bool, i64) = sqlx::query_as(
            "SELECT d.desktop_unattended_allowed, d.desktop_policy_revision
               FROM devices d JOIN device_credentials c ON c.device_id = d.id
              WHERE d.id = $1 AND d.organization_id = $2 AND lower(d.os_family) = 'windows'
                AND d.retired_at IS NULL AND c.revoked_at IS NULL FOR UPDATE OF d, c",
        )
        .bind(id)
        .bind(org)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
        auth::recheck_actor(&mut tx, &p, Some(org), true).await?;
        require_revision(expected, org_revision.max(revision))?;
        if required && unattended {
            return Err(AppError::Conflict(
                "The company requires user approval on every workstation.".into(),
            ));
        }
        if old != unattended {
            let revision: i64 = sqlx::query_scalar(
                "UPDATE devices
                    SET desktop_unattended_allowed = $2,
                        desktop_policy_revision = nextval('native_desktop_policy_revision')
                  WHERE id = $1 RETURNING desktop_policy_revision",
            )
            .bind(id)
            .bind(unattended)
            .fetch_one(&mut *tx)
            .await?;
            Audit::user(&p, "device.desktop_policy")
                .org(org)
                .target("device", id)
                .detail(json!({
                    "from_unattended_allowed": old,
                    "to_unattended_allowed": unattended,
                    "revision": revision,
                }))
                .record(&mut *tx)
                .await?;
        }
        auth::recheck_session(&mut tx, &p, true).await?;
        tx.commit().await?;
        if old != unattended {
            if let Some(conn) = state.registry.current_conn(id) {
                if sync_agent(&state, id, conn).await.is_err() {
                    tracing::warn!(device_id=%id, "desktop policy delivery deferred to heartbeat");
                }
            }
        }
        to(format!(
            "/devices/{id}?m=desktop-policy-saved#desktop-policy"
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_revision_is_applied() {
        let policy = EffectivePolicy {
            revision: 3,
            source: DesktopPolicySource::Workstation,
        };
        assert!(policy.allows_unattended());
        for revision in [None, Some(2), Some(4)] {
            assert!(!policy.view(revision, true, true).applied);
        }
        let view = policy.view(Some(3), false, true);
        assert!(view.applied);
        assert!(!view.endpoint_opted_in);
    }
}
