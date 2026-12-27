//! Forward a scoped device action to its administrator-configured browser RDP
//! connection. Guacamole independently authorizes the user and opens RDP.

use crate::audit::Audit;
use crate::auth::WebUser;
use crate::error::{AppError, AppResult};
use crate::web::{check_csrf, ctx, html, page, to, windows_observation_target, Form};
use crate::Shared;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue};
use axum::response::Response;
use flyw8t_domain::Permission;
use reqwest::Url;
use serde_json::json;
use uuid::Uuid;

pub(crate) fn gateway_url(raw: &str) -> anyhow::Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("Invalid FLYW8T_GUACAMOLE_URL"))?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "FLYW8T_GUACAMOLE_URL must be the HTTPS gateway base address"
    );
    Ok(url)
}

fn configured(state: &Shared) -> anyhow::Result<Option<Url>> {
    state
        .config
        .guacamole_url
        .as_deref()
        .map(gateway_url)
        .transpose()
}

pub(crate) fn allow_form_redirect(state: &Shared, response: &mut Response) -> anyhow::Result<()> {
    if let Some(gateway) = configured(state)? {
        // Chromium applies form-action to the destination of a POST redirect.
        // Only the device detail with an RDP action needs this gateway origin.
        let destination = gateway.origin().ascii_serialization();
        let base = match response.headers().get(header::CONTENT_SECURITY_POLICY) {
            Some(policy) => policy.to_str()?.to_owned(),
            None => format!(
                "{}; connect-src 'self'; script-src '{}'",
                crate::CONSOLE_CSP,
                *flyw8t_web::CONSOLE_INTEGRITY
            ),
        };
        let csp = base.replacen(
            "form-action 'self'",
            &format!("form-action 'self' {destination}"),
            1,
        );
        response.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&csp)?,
        );
    }
    Ok(())
}

async fn connection(
    db: &mut sqlx::PgConnection,
    device: Uuid,
    gateway: &Url,
) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT client_id FROM browser_rdp_connections
         WHERE device_id = $1 AND gateway_url = $2 FOR SHARE",
    )
    .bind(device)
    .bind(gateway.as_str())
    .fetch_optional(db)
    .await
}

fn valid_client(id: &str) -> bool {
    // Guacamole encodes its connection identifiers as base64 and escapes
    // reserved characters inside its fragment route. Disallow other routes,
    // fragment parameters and all query/authentication data.
    if id.is_empty() || id.len() > 256 {
        return false;
    }
    let mut remaining = id.as_bytes();
    while let Some((&byte, rest)) = remaining.split_first() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'=' | b'+') {
            remaining = rest;
        } else if rest.get(..2).is_some_and(|escape| {
            byte == b'%'
                && [b"2B", b"2F", b"3D"]
                    .iter()
                    .any(|allowed| escape.eq_ignore_ascii_case(*allowed))
        }) {
            remaining = &rest[2..];
        } else {
            return false;
        }
    }
    true
}

fn client_from_link(gateway: &Url, input: &str) -> AppResult<String> {
    let invalid = || {
        AppError::BadRequest(
            "Paste a connection link from the configured Guacamole gateway.".into(),
        )
    };
    if input.len() > 768 || input.chars().any(char::is_control) {
        return Err(invalid());
    }
    let url = Url::parse(input).map_err(|_| invalid())?;
    let id = url.fragment().and_then(|f| f.strip_prefix("/client/"));
    if url.origin() != gateway.origin()
        || url.path().trim_end_matches('/') != gateway.path().trim_end_matches('/')
        || url.query().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || !id.is_some_and(valid_client)
    {
        return Err(invalid());
    }
    Ok(id.unwrap_or_default().to_owned())
}

fn target_url(mut gateway: Url, id: &str) -> AppResult<String> {
    if !valid_client(id) {
        return Err(AppError::Conflict(
            "The saved browser RDP link needs to be corrected.".into(),
        ));
    }
    gateway.set_fragment(Some(&format!("/client/{id}")));
    Ok(gateway.into())
}

pub async fn open(
    State(state): State<Shared>,
    WebUser(p): WebUser,
    Path(device): Path<Uuid>,
    body: Bytes,
) -> Response {
    page(&p, async {
        check_csrf(&p, &Form::parse(&body))?;
        p.require(Permission::ViewDevices)?;
        p.require(Permission::RunControlSessions)?;
        let mut tx = state.db.begin().await?;
        let (org, name) = windows_observation_target(&mut tx, &p, device).await?;
        let Some(gateway) = configured(&state)? else {
            return html(flyw8t_web::browser_rdp_unavailable(
                &ctx(&p, None),
                device,
                &name,
                false,
            ));
        };
        let Some(id) = connection(&mut tx, device, &gateway).await? else {
            return html(flyw8t_web::browser_rdp_unavailable(
                &ctx(&p, None),
                device,
                &name,
                true,
            ));
        };
        let url = target_url(gateway, &id)?;
        Audit::user(&p, "device.browser_rdp.open_requested")
            .org(org)
            .target("device", device)
            .record(&mut *tx)
            .await?;
        tx.commit().await?;
        to(url)
    })
    .await
}

pub async fn settings(
    State(state): State<Shared>,
    WebUser(p): WebUser,
    Path(device): Path<Uuid>,
) -> Response {
    page(&p, async {
        p.require(Permission::ManageOrganizations)?;
        let mut tx = state.db.begin().await?;
        let (_, name) = windows_observation_target(&mut tx, &p, device).await?;
        let form = if let Some(gateway) = configured(&state)? {
            let existing = connection(&mut tx, device, &gateway)
                .await?
                .map(|id| target_url(gateway.clone(), &id))
                .transpose()?;
            Some((gateway.to_string(), existing))
        } else {
            None
        };
        html(flyw8t_web::browser_rdp_settings(
            &ctx(&p, None),
            device,
            &name,
            form,
        ))
    })
    .await
}

pub async fn save(
    State(state): State<Shared>,
    WebUser(p): WebUser,
    Path(device): Path<Uuid>,
    body: Bytes,
) -> Response {
    page(&p, async {
        let form = Form::parse(&body);
        check_csrf(&p, &form)?;
        p.require(Permission::ManageOrganizations)?;
        let mut tx = state.db.begin().await?;
        let (org, _) = windows_observation_target(&mut tx, &p, device).await?;
        let text = form.get("connection").unwrap_or("").trim();
        if text.is_empty() {
            sqlx::query("DELETE FROM browser_rdp_connections WHERE device_id = $1")
                .bind(device)
                .execute(&mut *tx)
                .await?;
        } else {
            let gateway = configured(&state)?.ok_or_else(|| {
                AppError::Conflict("Configure a browser RDP gateway first.".into())
            })?;
            let id = client_from_link(&gateway, text)?;
            sqlx::query(
                "INSERT INTO browser_rdp_connections (device_id,gateway_url,client_id) VALUES ($1,$2,$3)
                 ON CONFLICT (device_id) DO UPDATE SET gateway_url = EXCLUDED.gateway_url, client_id = EXCLUDED.client_id",
            )
            .bind(device)
            .bind(gateway.as_str())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        Audit::user(&p, "device.browser_rdp.configured")
            .org(org)
            .target("device", device)
            .detail(json!({"mapped": !text.is_empty()}))
            .record(&mut *tx)
            .await?;
        tx.commit().await?;
        to(format!("/devices/{device}#device-connection-options"))
    })
    .await
}
