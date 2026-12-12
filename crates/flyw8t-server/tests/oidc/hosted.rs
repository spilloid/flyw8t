use super::*;
use axum::http::Method;
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL"]
async fn hosted_ticket_handoff_is_bound_to_workspace_staff_and_one_session() {
    let fake = Fake::start().await;
    let registry = format!("fw8h_{}", flyw8t_server::auth::random_secret(32));
    let tenant = format!("fw8ad_{}", flyw8t_server::auth::random_secret(32));
    let other_tenant = format!("fw8ad_{}", flyw8t_server::auth::random_secret(32));
    let server = fake.server_with_provisioning(Some(&registry)).await;
    let workspace = Uuid::new_v4();
    let other_workspace = Uuid::new_v4();
    provision(&server, &registry, workspace).await;
    provision(&server, &registry, other_workspace).await;
    for (target, token) in [(workspace, &tenant), (other_workspace, &other_tenant)] {
        let installed = server
            .api(
                Method::PUT,
                &format!("/api/hosted/v1/workspaces/{target}/ticket-handoff-credential"),
                &registry,
                Some(json!({"token": token, "revision": 1})),
                None,
            )
            .await;
        assert_eq!(
            installed.status,
            StatusCode::NO_CONTENT,
            "{}",
            installed.body
        );
    }
    let path = format!("/api/hosted/v1/workspaces/{workspace}/ticket-handoffs");
    let request = json!({"issuer": fake.state.issuer, "subject": "immutable-subject", "ticket_ref": "anchordesk:184"});
    assert_eq!(
        server
            .api(Method::POST, &path, &tenant, Some(request.clone()), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    for subject in ["immutable-subject", "alternate-subject"] {
        assert_eq!(
            grant(
                &server,
                &registry,
                workspace,
                &fake.state.issuer,
                subject,
                true,
                1
            )
            .await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        server
            .api(
                Method::POST,
                &path,
                &other_tenant,
                Some(request.clone()),
                None
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let issued = server
        .api(Method::POST, &path, &tenant, Some(request.clone()), None)
        .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    let issued: Value = serde_json::from_str(&issued.body).unwrap();
    let handoff: Uuid = serde_json::from_value(issued["handoff_id"].clone()).unwrap();
    let resume = format!("/support/handoff/{handoff}");
    assert_eq!(
        issued["resume_url"],
        format!("{}{resume}", server.state.config.public_url)
    );
    let detail = format!("{path}/{handoff}");
    let status = || server.api(Method::GET, &detail, &tenant, None, None);
    let pending: Value = serde_json::from_str(&status().await.body).unwrap();
    assert_eq!(pending["state"], "pending");
    assert!(pending["session_id"].is_null());
    assert_eq!(
        server
            .api(Method::GET, &detail, &other_tenant, None, None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let anonymous = server
        .request(Request::get(&resume).body(Body::empty()).unwrap())
        .await;
    assert_eq!(
        anonymous.location(),
        format!("/login/oidc?handoff={handoff}")
    );
    let (flow_cookie, state) = fake.start_flow(&server, &anonymous.location(), "300").await;
    let signed_in = callback(&server, &flow_cookie, &state, "hosted_mfa").await;
    assert!(signed_in.body.contains(&resume));
    let requester = server
        .browser_at(signed_in.cookie().unwrap(), &resume)
        .await;
    let wrong_staff = fake.finish(&server, "other_staff").await;
    let other = server
        .browser_at(wrong_staff.cookie().unwrap(), "/support")
        .await;
    assert_eq!(
        other.get(&server, &resume).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        other.post(&server, &resume, &[]).await.status,
        StatusCode::NOT_FOUND
    );

    let (first, second) = tokio::join!(
        requester.post(&server, &resume, &[]),
        requester.post(&server, &resume, &[])
    );
    let invite = match (first.status, second.status) {
        (StatusCode::OK, StatusCode::NOT_FOUND) => first,
        (StatusCode::NOT_FOUND, StatusCode::OK) => second,
        _ => panic!(
            "handoff did not yield exactly one invitation: {}, {}",
            first.status, second.status
        ),
    };
    assert!(extract(&invite.body, r"/s/([A-Za-z0-9_-]{43})").is_some());
    let session: Value = serde_json::from_str(&status().await.body).unwrap();
    let linked: Uuid = serde_json::from_value(session["session_id"].clone()).unwrap();
    assert_eq!(session["state"], "waiting");
    assert!(invite.body.contains(&format!("/support/{linked}")));

    let another = server
        .api(Method::POST, &path, &tenant, Some(request), None)
        .await;
    let pending: Value = serde_json::from_str(&another.body).unwrap();
    let pending: Uuid = serde_json::from_value(pending["handoff_id"].clone()).unwrap();
    assert_eq!(
        grant(
            &server,
            &registry,
            workspace,
            &fake.state.issuer,
            "immutable-subject",
            false,
            2
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let closed: Value = serde_json::from_str(&status().await.body).unwrap();
    assert_eq!(closed["state"], "revoked");
    assert_eq!(
        grant(
            &server,
            &registry,
            workspace,
            &fake.state.issuer,
            "immutable-subject",
            true,
            3
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let reopened: Value = serde_json::from_str(
        &server
            .api(
                Method::GET,
                &format!("{path}/{pending}"),
                &tenant,
                None,
                None,
            )
            .await
            .body,
    )
    .unwrap();
    assert_eq!(
        reopened["state"], "revoked",
        "a later grant cannot revive the previous handoff"
    );
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL"]
async fn hosted_owner_enrolls_and_retires_only_owned_devices_without_implicit_support() {
    let fake = Fake::start().await;
    let credential = format!("fw8h_{}", flyw8t_server::auth::random_secret(32));
    let server = fake.server_with_provisioning(Some(&credential)).await;
    let ready = server
        .request(Request::get("/readyz/hosted").body(Body::empty()).unwrap())
        .await;
    assert_eq!(ready.status, StatusCode::OK);
    let workspace = Uuid::new_v4();
    let org = provision(&server, &credential, workspace).await;
    let other_org = provision(&server, &credential, Uuid::new_v4()).await;
    let owner_path = format!("/api/hosted/v1/workspaces/{workspace}/owner");
    let bind = |subject| {
        server.api(
            Method::PUT,
            &owner_path,
            &credential,
            Some(json!({"issuer": fake.state.issuer, "subject": subject, "revision": 1})),
            None,
        )
    };
    assert_eq!(
        bind("immutable-subject").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        bind("immutable-subject").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(bind("different-subject").await.status, StatusCode::CONFLICT);
    assert_eq!(
        fake.finish(&server, "valid").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fake.finish(&server, "totp").await.status,
        StatusCode::UNAUTHORIZED
    );
    let sign_in = fake.finish(&server, "hosted_mfa").await;
    assert_eq!(sign_in.status, StatusCode::OK, "{}", sign_in.body);
    let owner = server
        .browser_at(sign_in.cookie().unwrap(), "/workspace-devices")
        .await;
    assert_eq!(
        owner.get(&server, "/").await.location(),
        "/workspace-devices"
    );
    assert_eq!(
        owner.get(&server, "/support").await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        owner.get(&server, "/devices").await.status,
        StatusCode::FORBIDDEN
    );
    let admin = server.admin().await;
    let other_token = admin.enrollment_token(&server, other_org, "60", "1").await;
    let other_device = TestAgent::enroll(&server.url(), &other_token)
        .await
        .unwrap();
    assert_eq!(
        owner
            .post(
                &server,
                &format!("/organizations/{other_org}/enrollment-tokens"),
                &[]
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        owner
            .post(
                &server,
                &format!("/devices/{}/retire", other_device.device_id),
                &[("confirm", "yes")]
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        owner
            .post(
                &server,
                &format!("/organizations/{org}/enrollment-tokens"),
                &[("max_uses", "2")]
            )
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let token = owner.enrollment_token(&server, org, "60", "1").await;
    let managed = TestAgent::enroll(&server.url(), &token).await.unwrap();
    let dashboard = owner.get(&server, "/workspace-devices").await;
    assert!(dashboard.body.contains("1 of 5 endpoint seats used"));
    assert_eq!(
        owner
            .post(
                &server,
                &format!("/devices/{}/retire", managed.device_id),
                &[("confirm", "yes")]
            )
            .await
            .location(),
        "/workspace-devices?m=device-retired"
    );
    assert!(owner
        .get(&server, "/workspace-devices")
        .await
        .body
        .contains("0 of 5 endpoint seats used"));
    // Simulate an OIDC session issued before the assurance migration. Its valid cookie and
    // workspace ownership are insufficient to issue another enrollment credential.
    sqlx::query("UPDATE sessions SET provider_mfa_verified = false WHERE auth_method = 'oidc'")
        .execute(&server.state.db)
        .await
        .unwrap();
    let stale = owner
        .post(
            &server,
            &format!("/organizations/{org}/enrollment-tokens"),
            &[],
        )
        .await;
    assert_eq!(stale.location(), "/login");
    server.stop().await;
}

async fn provision(server: &TestServer, token: &str, workspace: Uuid) -> Uuid {
    let response = server
        .api(
            Method::PUT,
            &format!("/api/hosted/v1/workspaces/{workspace}"),
            token,
            Some(json!({"name": "Free Trial"})),
            None,
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let body: Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["endpoint_limit"], 5);
    serde_json::from_value(body["organization_id"].clone()).unwrap()
}

async fn grant(
    server: &TestServer,
    token: &str,
    workspace: Uuid,
    issuer: &str,
    subject: &str,
    enabled: bool,
    revision: i64,
) -> StatusCode {
    server
        .api(
            Method::PUT,
            &format!("/api/hosted/v1/workspaces/{workspace}/screen-view-grant"),
            token,
            Some(json!({"issuer": issuer, "subject": subject, "enabled": enabled, "revision": revision})),
            None,
        )
        .await
        .status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL"]
async fn hosted_provisioning_is_idempotent_and_concurrent_enrollments_share_five_seats() {
    let fake = Fake::start().await;
    let token = format!("fw8h_{}", flyw8t_server::auth::random_secret(32));
    let server = fake.server_with_provisioning(Some(&token)).await;
    let workspace = Uuid::new_v4();
    let unrelated_workspace = Uuid::new_v4();
    let path = format!("/api/hosted/v1/workspaces/{workspace}");
    let unauthorized = server
        .api(
            Method::PUT,
            &path,
            "fw8_wrong",
            Some(json!({"name": "Free Trial"})),
            None,
        )
        .await;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        server
            .api(Method::GET, "/api/v1/devices", &token, None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let (org, retry) = tokio::join!(
        provision(&server, &token, workspace),
        provision(&server, &token, workspace),
    );
    assert_eq!(org, retry);
    let distinct_org = provision(&server, &token, unrelated_workspace).await;
    assert_ne!(
        org, distinct_org,
        "the workspace name grants no shared scope"
    );
    let admin = server.admin().await;
    let internal = admin.create_org(&server, "Internal Tools").await;
    assert_eq!(
        grant(
            &server,
            &token,
            internal,
            &fake.state.issuer,
            "unknown",
            true,
            1
        )
        .await,
        StatusCode::NOT_FOUND,
    );

    let url = server.url();
    let first_token = admin.enrollment_token(&server, org, "60", "4").await;
    let original = TestAgent::enroll(&url, &first_token).await.unwrap();
    for _ in 0..3 {
        TestAgent::enroll(&url, &first_token).await.unwrap();
    }
    let left = admin.enrollment_token(&server, org, "60", "1").await;
    let right = admin.enrollment_token(&server, org, "60", "1").await;
    let (left_result, right_result) = tokio::join!(
        TestAgent::enroll(&url, &left),
        TestAgent::enroll(&url, &right),
    );
    let spare = match (left_result.is_ok(), right_result.is_ok()) {
        (true, false) => &right,
        (false, true) => &left,
        _ => panic!(
            "exactly one of the last two claims must succeed: {left_result:?}, {right_result:?}"
        ),
    };
    let retry_at_capacity = TestAgent::enroll(&url, spare).await;
    assert!(retry_at_capacity.is_err());

    // A returning device uses its existing seat. Retiring it disconnects that credential
    // and gives the seat to a different device using the refused, still-valid token.
    let (_stop, task) = original.connect(&url);
    tokio::time::timeout(Duration::from_secs(5), async {
        while server
            .state
            .registry
            .connected_since(original.device_id)
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        admin
            .post(
                &server,
                &format!("/devices/{}/retire", original.device_id),
                &[("confirm", "yes")]
            )
            .await
            .status,
        StatusCode::SEE_OTHER,
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(server
        .state
        .registry
        .connected_since(original.device_id)
        .is_none());
    assert!(TestAgent::enroll(&url, spare).await.is_ok());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM devices WHERE organization_id = $1 AND retired_at IS NULL"
        )
        .bind(org)
        .fetch_one(&server.state.db)
        .await
        .unwrap(),
        5
    );
    let other_token = admin
        .enrollment_token(&server, distinct_org, "60", "1")
        .await;
    assert!(TestAgent::enroll(&url, &other_token).await.is_ok());
    server.stop().await;
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn socket(server: &TestServer, path: &str, cookie: &str) -> Socket {
    let mut req = format!("ws://{}{path}", server.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    req.headers_mut().insert(
        header::ORIGIN,
        server.state.config.public_url.parse().unwrap(),
    );
    tokio_tungstenite::connect_async(req).await.unwrap().0
}

async fn expect_message(ws: &mut Socket, expected: Value) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Text(text) = ws.next().await.expect("socket open").unwrap() {
                let received: Value = serde_json::from_str(text.as_str()).unwrap();
                if expected
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(key, value)| received[key] == *value)
                {
                    break;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing WebSocket message {expected}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs PostgreSQL"]
async fn hosted_oidc_grant_allows_only_consented_screen_view_and_removal_ends_it() {
    let fake = Fake::start().await;
    let token = format!("fw8h_{}", flyw8t_server::auth::random_secret(32));
    let server = fake.server_with_provisioning(Some(&token)).await;
    let workspace = Uuid::new_v4();
    let org = provision(&server, &token, workspace).await.to_string();
    let second_org = provision(&server, &token, Uuid::new_v4()).await.to_string();
    let set = |enabled, revision| {
        grant(
            &server,
            &token,
            workspace,
            &fake.state.issuer,
            "immutable-subject",
            enabled,
            revision,
        )
    };
    assert_eq!(
        fake.finish(&server, "hosted_mfa").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(set(true, 1).await, StatusCode::NO_CONTENT);
    assert_eq!(set(true, 1).await, StatusCode::NO_CONTENT);

    assert_eq!(
        fake.finish(&server, "valid").await.status,
        StatusCode::UNAUTHORIZED
    );
    let sign_in = fake.finish(&server, "hosted_mfa").await;
    assert_eq!(sign_in.status, StatusCode::OK, "{}", sign_in.body);
    let viewer = server
        .browser_at(sign_in.cookie().unwrap(), "/support")
        .await;
    assert_eq!(viewer.get(&server, "/").await.location(), "/support");
    for path in ["/devices", "/jobs", "/organizations", "/scripts", "/admin"] {
        assert_eq!(
            viewer.get(&server, path).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        viewer
            .post(&server, "/support", &[("organization", &second_org)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        viewer
            .post(
                &server,
                "/support",
                &[("organization", &org), ("capability", "control")]
            )
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        viewer
            .post(
                &server,
                "/support",
                &[
                    ("organization", &org),
                    ("device", &Uuid::new_v4().to_string())
                ]
            )
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let invite = viewer
        .post(&server, "/support", &[("organization", &org)])
        .await;
    assert_eq!(invite.status, StatusCode::OK, "{}", invite.body);
    let session = extract(&invite.body, r#"href="/support/([0-9a-f-]{36})""#).unwrap();
    let link = extract(&invite.body, r"/s/([A-Za-z0-9_-]{43})").unwrap();
    let spend = || {
        Request::post(format!("/s/{link}"))
            .body(Body::empty())
            .unwrap()
    };
    let participant = server.request(spend()).await;
    assert_eq!(participant.status, StatusCode::SEE_OTHER);
    assert_eq!(server.request(spend()).await.status, StatusCode::NOT_FOUND);

    let mut tech = socket(
        &server,
        &format!("/api/support/{session}/ws"),
        &viewer.cookie,
    )
    .await;
    let mut guest = socket(
        &server,
        "/api/support/participant/ws",
        &participant.cookie().unwrap(),
    )
    .await;
    tech.send(Message::text(
        json!({"type":"signal", "data":{"candidate":{"candidate":"x"}}}).to_string(),
    ))
    .await
    .unwrap();
    expect_message(
        &mut tech,
        json!({"type":"error","message":"not allowed before consent"}),
    )
    .await;
    guest
        .send(Message::text(json!({"type":"approve"}).to_string()))
        .await
        .unwrap();
    expect_message(&mut tech, json!({"type":"state","state":"connecting"})).await;
    expect_message(&mut guest, json!({"type":"state","state":"connecting"})).await;
    tech.send(Message::text(
        json!({"type":"media","state":"connected"}).to_string(),
    ))
    .await
    .unwrap();
    guest
        .send(Message::text(
            json!({"type":"media","state":"connected"}).to_string(),
        ))
        .await
        .unwrap();
    expect_message(&mut tech, json!({"type":"state","state":"connected"})).await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM devices")
            .fetch_one(&server.state.db)
            .await
            .unwrap(),
        0
    );

    let pending = viewer
        .post(&server, "/support", &[("organization", &org)])
        .await;
    assert_eq!(pending.status, StatusCode::OK);
    let pending_token = extract(&pending.body, r"/s/([A-Za-z0-9_-]{43})").unwrap();
    assert_eq!(set(false, 2).await, StatusCode::NO_CONTENT);
    expect_message(&mut tech, json!({"type":"ended"})).await;
    expect_message(&mut guest, json!({"type":"ended"})).await;
    assert_eq!(viewer.get(&server, "/support").await.location(), "/login");
    assert_eq!(set(true, 1).await, StatusCode::CONFLICT);
    assert_eq!(set(true, 2).await, StatusCode::CONFLICT);
    assert_eq!(
        fake.finish(&server, "hosted_mfa").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(set(false, 2).await, StatusCode::NO_CONTENT);
    let invalidated = server
        .request(
            Request::post(format!("/s/{pending_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(invalidated.status, StatusCode::NOT_FOUND);
    server.stop().await;
}
