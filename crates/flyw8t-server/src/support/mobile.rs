//! Phone participants use the existing attended state machine. The immutable
//! invitation event selects the transport even after both invite hashes are gone.
use super::*;
use axum::Json;
use flyw8t_web::model::SupportInvite;

pub(super) const LIMIT: u64 = 2 * 60 * 60;

#[derive(Clone, Copy)]
pub(super) enum Invitation {
    New,
    Replace(Uuid),
}

pub(super) fn ice(state: &Shared) -> String {
    state
        .config
        .mobile_ice_servers
        .clone()
        .filter(|s| serde_json::from_str::<Vec<Value>>(s).is_ok())
        .unwrap_or_else(|| state.config.ice_servers.clone())
}

/// Runs under the same per-technician creation lock and transaction as issuance.
/// A redemption that won the race must never be silently replaced.
pub(super) async fn invalidate(
    tx: &mut PgConnection,
    p: &Principal,
    org: Uuid,
    old: Uuid,
) -> AppResult<Option<Uuid>> {
    let status: String = sqlx::query_scalar(
        "SELECT state FROM support_sessions WHERE id = $1 AND created_by = $2 AND organization_id = $3
         AND EXISTS (SELECT 1 FROM support_events WHERE session_id = $1 AND kind = 'mobile_invited')
         FOR UPDATE")
        .bind(old).bind(p.user_id).bind(org).fetch_optional(&mut *tx).await?
        .ok_or(AppError::NotFound)?;
    match SupportState::parse(&status) {
        Some(st) if st.is_terminal() => return Ok(None),
        Some(SupportState::Waiting) => {}
        _ => {
            return Err(AppError::Conflict(
                "End the current session before inviting someone again.".into(),
            ))
        }
    }
    apply(
        tx,
        old,
        SupportState::Waiting,
        SupportState::Revoked,
        &format!("user:{}", p.email),
        "ended",
        "invitation replaced",
    )
    .await?;
    Audit::user(p, "support.end")
        .org(org)
        .target("support_session", old)
        .detail(json!({"state":"revoked","reason":"invitation replaced"}))
        .record(tx)
        .await?;
    Ok(Some(old))
}

pub(super) async fn issue(state: &Shared, p: &Principal, form: &Form) -> AppResult<Response> {
    if !state.config.mobile_enabled() || form.get("device").is_some() {
        return Err(AppError::NotFound);
    }
    let (org, action) = if let Some(id) = form.get("replace") {
        let id = id.parse().map_err(|_| AppError::NotFound)?;
        let row = visible_session(state, p, id).await?;
        if !row.mobile || row.created_by_id != p.user_id {
            return Err(AppError::NotFound);
        }
        (
            row.organization_id.ok_or(AppError::NotFound)?,
            Invitation::Replace(id),
        )
    } else {
        (
            form.get("organization")
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| AppError::BadRequest("Choose an organization.".into()))?,
            Invitation::New,
        )
    };
    let Created { id, code, invite } =
        create_invitation(state, p, org, false, None, None, Some(action), None).await?;
    let row = visible_session(state, p, id).await?;
    let invitation = SupportInvite {
        session_id: id,
        code: format!("{} {} {}", &code[..3], &code[3..6], &code[6..]),
        link: format!("{}/join#{invite}", state.config.public_url),
        entry_url: format!("{}/join", state.config.public_url),
        minutes: state.config.support_invite_ttl.as_secs() / 60,
    };
    let view = session_view(row, p.user_id, OffsetDateTime::now_utc());
    let ice = turn::viewer(state, &view).await;
    Ok(with_csp(
        Html(flyw8t_web::support_session_page(
            &crate::web::ctx(p, None),
            view,
            &ice,
            Some(invitation),
        ))
        .into_response(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Redemption {
    invite: Option<String>,
    code: Option<String>,
}

pub(crate) async fn redeem(
    State(state): State<Shared>,
    crate::client_ip::ClientIp(ip): crate::client_ip::ClientIp,
    headers: HeaderMap,
    Json(input): Json<Redemption>,
) -> Response {
    if !state.config.mobile_enabled() || headers.contains_key(header::ORIGIN) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (via, value) = match (input.invite, input.code) {
        (Some(s), None)
            if s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
        {
            (Via::Link, s)
        }
        (None, Some(s)) if s.len() == 9 && s.bytes().all(|b| b.is_ascii_digit()) => (Via::Code, s),
        _ => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    };
    spend(&state, via, &value, ip, &headers, Join::Native).await
}

const JOIN_COOKIE: &str = "__Host-flywat_join";

// Any capable browser may explicitly review the same invitation. The fragment stays
// client-side until that click. Native participants never use this form.
pub(crate) async fn browser_join(
    State(state): State<Shared>,
    crate::client_ip::ClientIp(ip): crate::client_ip::ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.mobile_enabled() || !same_origin(&state, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let form = Form::parse(&body);
    let token = form.get("invite").unwrap_or("");
    let code = normalize_code(form.get("code").unwrap_or(""));
    let (via, value) = if token.len() == 43
        && code.is_empty()
        && token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        (Via::Link, token)
    } else if token.is_empty() && code.len() == 9 {
        (Via::Code, code.as_str())
    } else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    spend(&state, via, value, ip, &headers, Join::Browser).await
}

pub(super) async fn credentials(
    state: &Shared,
    id: Uuid,
    token: String,
    browser: bool,
) -> Response {
    let result: Result<(String, String, String), _> = sqlx::query_as(
        "SELECT u.display_name, u.email, o.name FROM support_sessions s
         JOIN users u ON u.id = s.created_by JOIN organizations o ON o.id = s.organization_id
         WHERE s.id = $1 AND s.state = 'authorizing'",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await;
    let Ok((name, email, org)) = result else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if browser {
        let ice = turn::participant(state, id, true).await;
        let html = flyw8t_web::join_review(
            id,
            &ice,
            &format!("{name} ({email})"),
            &org,
            &state.config.public_url,
        );
        let cookie = format!(
            "{JOIN_COOKIE}={token}; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Strict"
        );
        return with_csp(
            (
                [
                    (header::SET_COOKIE, cookie),
                    (header::REFERRER_POLICY, "no-referrer".to_owned()),
                ],
                Html(html),
            )
                .into_response(),
        );
    }
    let ice = turn::native(state, id).await;
    Json(
        json!({"session":id,"token":token,"technician":format!("{name} ({email})"),
        "organization":org,"ice_servers":ice}),
    )
    .into_response()
}

pub(crate) async fn socket(
    ws: WebSocketUpgrade,
    State(state): State<Shared>,
    crate::client_ip::ClientIp(ip): crate::client_ip::ClientIp,
    headers: HeaderMap,
) -> Response {
    if !state.config.mobile_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (mode, token) = if headers.contains_key(header::ORIGIN) {
        if !same_origin(&state, &headers) || headers.contains_key(header::AUTHORIZATION) {
            return StatusCode::FORBIDDEN.into_response();
        }
        (Join::Browser, cookie(&headers, JOIN_COOKIE))
    } else {
        (
            Join::Native,
            headers
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.strip_prefix("Bearer ")),
        )
    };
    let Some(secret) = token.filter(|s| s.len() == 43) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // The credential is consumed by this upgrade. A second socket cannot
    // inherit consent or silently resume capture, even after a restart.
    let id: Result<Option<Uuid>,_> = sqlx::query_scalar(
        "UPDATE support_sessions SET participant_hash = NULL WHERE participant_hash = $1
         AND state = 'authorizing' AND bound_at + interval '5 minutes' > clock_timestamp()
         AND capabilities = ARRAY['view_screen']::text[] AND linked_device_id IS NULL
         AND EXISTS (SELECT 1 FROM support_events WHERE session_id = support_sessions.id AND kind = 'mobile_invited')
         RETURNING id").bind(participant_digest(mode, secret)).fetch_optional(&state.db).await;
    let Ok(Some(id)) = id else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    ws.max_message_size(MAX_SIGNAL_BYTES)
        .on_upgrade(move |socket| {
            run_socket(
                state,
                socket,
                id,
                Side::Participant,
                false,
                true,
                Who::Participant { ip },
            )
        })
}

pub(super) fn valid_signal(side: Side, data: &Value) -> bool {
    if data.as_object().map(|o| o.len()) != Some(1) {
        return false;
    }
    if let Some(commit) = data["commit"].as_str() {
        return side == Side::Technician
            && commit.len() == 64
            && commit.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(candidate) = data["candidate"]["candidate"].as_str() {
        return candidate.starts_with("candidate:") && !candidate.contains(['\r', '\n']);
    }
    let kind = if side == Side::Participant {
        "offer"
    } else {
        "answer"
    };
    let Some(sdp) = data["sdp"]["sdp"].as_str() else {
        return false;
    };
    let mut media = sdp.lines().filter(|l| l.starts_with("m="));
    data["sdp"]["type"] == kind
        && media.next().is_some_and(|m| m.starts_with("m=video "))
        && media.next().is_none()
        && !sdp.contains("a=sctp-port:")
}

pub(super) async fn heartbeat(state: &Shared, id: Uuid, side: Side) -> bool {
    let remaining: Result<Option<Option<i64>>, _> = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM (consented_at - clock_timestamp())) * 1000)::bigint + $2
         FROM support_sessions WHERE id=$1 AND ended_at IS NULL",
    )
    .bind(id)
    .bind((LIMIT * 1000) as i64)
    .fetch_optional(&state.db)
    .await;
    let remaining_ms = match remaining {
        Ok(Some(ms)) => ms,
        Ok(None) => {
            // A concurrent end can commit before it publishes to the sockets.
            if let Some(st) = current(state, id).await.filter(|st| st.is_terminal()) {
                state.support.publish(id, st);
            }
            return false;
        }
        Err(_) => return false,
    };
    if remaining_ms.is_some_and(|t| t <= 0) {
        // The database clock can reach the boundary before the timer task.
        // Seal now and publish the normal terminal notice to both peers.
        expire_share(state, id).await;
        return false;
    }
    state
        .support
        .send(id, side, Out::Heartbeat { remaining_ms })
}

async fn expire_share(state: &Shared, id: Uuid) {
    state.support.seal(id);
    end_or_force(
        state,
        id,
        Side::Participant,
        &Who::System,
        "phone sharing time limit reached",
    )
    .await;
}

pub(super) fn start_deadline(state: &Shared, id: Uuid, approved: Instant) {
    let state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep_until((approved + Duration::from_secs(LIMIT)).into()).await;
        if state.support.present(id, Side::Participant) {
            expire_share(&state, id).await;
        }
    });
}

// A deployment mounts the independently verified release read-only and pins
// its digest and public certificate. Never serve an unpinned or changed file.
struct Release {
    bytes: Bytes,
    signer: String,
}
static APK: tokio::sync::OnceCell<Release> = tokio::sync::OnceCell::const_new();
async fn release() -> Option<&'static Release> {
    APK.get_or_try_init(|| async {
        let signer = std::env::var("FLYW8T_ANDROID_SIGNER").map_err(|_| ())?;
        let pin = std::env::var("FLYW8T_ANDROID_SHA256").map_err(|_| ())?;
        if signer.len() != 95
            || !signer
                .split(':')
                .all(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(());
        }
        let path = "/opt/flywat/mobile/android.apk";
        if tokio::fs::metadata(path).await.map_err(|_| ())?.len() > 96 * 1024 * 1024 {
            return Err(());
        }
        let data = tokio::fs::read(path).await.map_err(|_| ())?;
        if !data.starts_with(b"PK")
            || hex::encode(ring::digest::digest(&ring::digest::SHA256, &data)) != pin
        {
            return Err(());
        }
        Ok(Release {
            bytes: Bytes::from(data),
            signer,
        })
    })
    .await
    .ok()
}

// The package ID follows the deployment channel, never the request Host header.
// The hash and certificate pins are provisioned with its signed release.
fn asset_links(alpha: bool, signer: &str) -> Value {
    let package = if alpha {
        "us.spillerstech.flywat.support"
    } else {
        "us.spillerstech.flyw8t.support"
    };
    json!([{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": package,
            "sha256_cert_fingerprints": [signer]
        },
        "relation_extensions": {
            "delegate_permission/common.handle_all_urls": {
                "dynamic_app_link_components": [{"/": "/mobile/join"}]
            }
        }
    }])
}

pub(crate) async fn apk(State(state): State<Shared>) -> Response {
    if state.config.mobile_enabled() {
        if let Some(r) = release().await {
            return (
                [
                    (
                        header::CONTENT_TYPE,
                        "application/vnd.android.package-archive",
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        if state.config.is_alpha {
                            "attachment; filename=\"Flywat-Support.apk\""
                        } else {
                            "attachment; filename=\"Flyw8t-Support.apk\""
                        },
                    ),
                ],
                r.bytes.clone(),
            )
                .into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

pub(crate) async fn association(State(state): State<Shared>) -> Response {
    if state.config.mobile_enabled() {
        if let Some(r) = release().await {
            return Json(asset_links(state.config.is_alpha, &r.signer)).into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

fn apple_mobile(headers: &HeaderMap) -> bool {
    // Presentation only. Never use a browser hint to authorize or redeem.
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    ["iPhone", "iPad", "iPod"]
        .iter()
        .any(|device| ua.contains(*device))
        || (ua.contains("Macintosh") && ua.contains("Mobile/"))
}

fn is_phone(headers: &HeaderMap) -> bool {
    apple_mobile(headers)
        || headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ua| ua.contains("Android"))
}

// Existing computer-specific links do not consume a code on a phone.
pub(super) fn computer_on_phone(state: &Shared, headers: &HeaderMap) -> Option<Response> {
    (state.config.mobile_enabled() && is_phone(headers)).then(|| {
        (
            [
                (header::REFERRER_POLICY, "no-referrer"),
                (header::VARY, "User-Agent"),
            ],
            Html(flyw8t_web::computer_invite_on_phone(apple_mobile(headers))),
        )
            .into_response()
    })
}

async fn page(state: &Shared, headers: &HeaderMap, join: bool) -> Response {
    if !state.config.mobile_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let apple_mobile = apple_mobile(headers);
    // The device hint only selects fallback instructions. Every browser
    // gets the same opportunity to share, even with the app installed.
    let android = !apple_mobile && is_phone(headers);
    let available = !apple_mobile && (!join || android) && release().await.is_some();
    let html = if join {
        flyw8t_web::join_page(apple_mobile, android, available)
    } else {
        flyw8t_web::mobile_page(available, apple_mobile)
    };
    // Same-origin forms need an Origin header. The fragment is never
    // part of an HTTP Referer, and no external destination receives one.
    let policy = if join { "same-origin" } else { "no-referrer" };
    with_csp(
        (
            [
                (header::REFERRER_POLICY, policy),
                (header::VARY, "User-Agent"),
            ],
            Html(html),
        )
            .into_response(),
    )
}
pub(crate) async fn setup(State(state): State<Shared>, headers: HeaderMap) -> Response {
    page(&state, &headers, false).await
}
pub(crate) async fn landing(State(state): State<Shared>, headers: HeaderMap) -> Response {
    page(&state, &headers, true).await
}

pub(crate) async fn qr(State(state): State<Shared>) -> AppResult<Response> {
    if !state.config.mobile_enabled() {
        return Err(AppError::NotFound);
    }
    let png = setup_png(&format!("{}/mobile", state.config.public_url))?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/png"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"Flywat-setup.png\"",
            ),
        ],
        png,
    )
        .into_response())
}

fn setup_png(url: &str) -> anyhow::Result<Vec<u8>> {
    let code = qrcode::QrCode::with_error_correction_level(url, qrcode::EcLevel::Q)?;
    let scale = 16;
    let width = (code.width() + 8) * scale;
    let mut pixels = vec![255u8; width * width];
    for (y, row) in pixels.chunks_exact_mut(width).enumerate() {
        for (x, p) in row.iter_mut().enumerate() {
            let (i, j) = (x / scale, y / scale);
            if (4..code.width() + 4).contains(&i)
                && (4..code.width() + 4).contains(&j)
                && code[(i - 4, j - 4)] == qrcode::Color::Dark
            {
                *p = 0;
            }
        }
    }
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, width as u32, width as u32);
    enc.set_color(png::ColorType::Grayscale);
    enc.set_depth(png::BitDepth::Eight);
    enc.write_header()?.write_image_data(&pixels)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_links_scope_one_package_and_path_to_each_channel() {
        for (alpha, package) in [
            (true, "us.spillerstech.flywat.support"),
            (false, "us.spillerstech.flyw8t.support"),
        ] {
            let links = asset_links(alpha, "test-fingerprint");
            assert_eq!(links.as_array().unwrap().len(), 1);
            let target = &links[0]["target"];
            assert_eq!(target["package_name"], package);
            assert_eq!(
                target["sha256_cert_fingerprints"],
                json!(["test-fingerprint"])
            );
            let rule =
                &links[0]["relation_extensions"]["delegate_permission/common.handle_all_urls"];
            assert_eq!(
                rule["dynamic_app_link_components"],
                json!([{"/":"/mobile/join"}])
            );
        }
    }

    #[test]
    fn mobile_rejects_extra_transports_and_inverted_roles() {
        let offer = |sdp: &str| json!({"sdp":{"type":"offer","sdp":sdp}});
        let video = offer("m=video 9 UDP/TLS/RTP/SAVPF 96\r\n");
        assert!(valid_signal(Side::Participant, &video));
        assert!(!valid_signal(Side::Technician, &video));
        for extra in ["audio", "application", "video"] {
            assert!(!valid_signal(
                Side::Participant,
                &offer(&format!("m=video 9\r\nm={extra} 9\r\n"))
            ));
        }
        assert!(!valid_signal(
            Side::Participant,
            &json!({"commit":"c".repeat(64)})
        ));
    }
}
