mod common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use common::{ceremony_challenge, enrolled, start_fresh, wait_for, Browser, Response, TestServer};
use flyw8t_domain::desktop::{ConsentFailure, State};
use flyw8t_protocol::{
    desktop::{
        AppliedPolicy, Capability, ConsentGrant, ConsentMode, ConsoleState, DesktopEvent,
        DesktopInput, DesktopStatus, EndReason, EndpointReport, CAP_CONSOLE_STATE,
        CAP_DESKTOP_LIVE, CAP_DESKTOP_PROMPT_OUTCOME, CAP_DESKTOP_RECEIPTS,
    },
    ServerMsg,
};
use flyw8t_server::registry::{Conn, Registry};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const TECH_PASSWORD: &str = "long-technician-password";

async fn technician(server: &TestServer, admin: &Browser, org: Uuid, email: &str) -> Browser {
    let created = admin
        .post(
            server,
            "/admin/users",
            &[
                ("email", email),
                ("display_name", "Desktop technician"),
                ("password", TECH_PASSWORD),
                ("role", "technician"),
                ("org", &org.to_string()),
            ],
        )
        .await;
    assert_eq!(
        created.location(),
        "/admin?m=user-created",
        "{}",
        created.body
    );
    server.login(email, TECH_PASSWORD).await
}

async fn expire_sudo(server: &TestServer, browser: &Browser) {
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, browser.cookie.parse().unwrap());
    let principal = flyw8t_server::auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
    sqlx::query(
        "UPDATE sessions SET sudo_until = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(principal.session_id.unwrap())
    .execute(&server.state.db)
    .await
    .unwrap();
}

async fn admit(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    origin: &str,
    control: bool,
    target: Option<Uuid>,
    resume: Option<&str>,
) -> Response {
    post_admission(
        server,
        actor,
        path,
        origin,
        json!({"csrf": actor.csrf, "control": control, "target": target, "resume": resume}),
    )
    .await
}

async fn unattended_control(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    target: Uuid,
) -> Response {
    post_admission(
        server,
        actor,
        path,
        &server.state.config.public_url,
        json!({"csrf": actor.csrf, "control": true, "target": target, "unattended": true}),
    )
    .await
}

async fn post_admission(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    origin: &str,
    body: Value,
) -> Response {
    server
        .request(
            Request::post(format!("{path}/admit"))
                .header(header::COOKIE, &actor.cookie)
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
}

async fn connect(
    server: &TestServer,
    actor: &Browser,
    path: &str,
) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
    let mut request = format!("ws://{}{path}", server.addr)
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, actor.cookie.parse().unwrap());
    request.headers_mut().insert(
        header::ORIGIN,
        server.state.config.public_url.parse().unwrap(),
    );
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(socket, _)| socket)
}

async fn send(socket: &mut Ws, frame: Value) {
    socket
        .send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
}

async fn message(socket: &mut Ws) -> Value {
    match tokio::time::timeout(Duration::from_secs(8), socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).unwrap(),
        other => panic!("expected desktop status, got {other:?}"),
    }
}

async fn expect_closed(socket: &mut Ws) {
    match tokio::time::timeout(Duration::from_secs(8), socket.next()).await {
        Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => {}
        Ok(Some(Ok(Message::Text(text)))) => {
            let status: Value = serde_json::from_str(text.as_str()).unwrap();
            assert_eq!(status["type"], "ended", "{status}");
        }
        other => panic!("expected desktop rejection, got {other:?}"),
    }
}

fn register(server: &TestServer, device: Uuid) -> (Uuid, mpsc::Receiver<ServerMsg>) {
    register_with(
        server,
        device,
        vec![
            CAP_DESKTOP_RECEIPTS.into(),
            CAP_DESKTOP_LIVE.into(),
            CAP_DESKTOP_PROMPT_OUTCOME.into(),
        ],
    )
}

fn register_with(
    server: &TestServer,
    device: Uuid,
    capabilities: Vec<String>,
) -> (Uuid, mpsc::Receiver<ServerMsg>) {
    let (tx, rx) = mpsc::channel(32);
    let connection = Uuid::new_v4();
    assert!(server.state.registry.register(
        device,
        Conn {
            conn_id: connection,
            seq: Registry::next_seq(),
            since: OffsetDateTime::now_utc(),
            tx,
            close: CancellationToken::new(),
            physical_console_check: false,
            capabilities,
        }
    ));
    (connection, rx)
}

async fn grant(agent: &mut mpsc::Receiver<ServerMsg>) -> ConsentGrant {
    tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(message) = agent.recv().await {
            if let ServerMsg::DesktopOpen { grant, .. } = message {
                return *grant;
            }
        }
        panic!("desktop grant channel closed")
    })
    .await
    .expect("agent received desktop open")
}

async fn open(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    target: Uuid,
    control: bool,
    agent: &mut mpsc::Receiver<ServerMsg>,
) -> (Ws, ConsentGrant) {
    let admitted = admit(
        server,
        actor,
        path,
        &server.state.config.public_url,
        control,
        Some(target),
        None,
    )
    .await;
    open_ticket(server, actor, path, control, agent, admitted).await
}

async fn open_ticket(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    control: bool,
    agent: &mut mpsc::Receiver<ServerMsg>,
    admitted: Response,
) -> (Ws, ConsentGrant) {
    assert_eq!(admitted.status, StatusCode::OK, "{}", admitted.body);
    let mut socket = connect(server, actor, path).await.unwrap();
    send(
        &mut socket,
        json!({"type": "open", "csrf": actor.csrf, "control": control, "ticket": admitted.json()["ticket"]}),
    )
    .await;
    let waiting = message(&mut socket).await;
    assert_eq!(waiting["type"], "waiting");
    let grant = grant(agent).await;
    assert_eq!(
        waiting["approval"],
        grant.policy.mode == ConsentMode::AskFirst
    );
    (socket, grant)
}

const FRAME: &[u8] = &[0, 0, 0, 1, 0x65, 0xf1, 0x88];

fn frame() -> DesktopEvent {
    DesktopEvent::Frame {
        annex_b: STANDARD.encode(FRAME),
    }
}

async fn confirmed_frame(
    server: &TestServer,
    socket: &mut Ws,
    grant: ConsentGrant,
    connection: Uuid,
) {
    server
        .state
        .registry
        .desktop_receipt(
            grant.device_id,
            connection,
            grant.binding,
            EndpointReport::FirstFrameSent,
        )
        .await;
    assert!(server.state.registry.desktop_event(
        grant.device_id,
        connection,
        grant.binding,
        frame()
    ));
    let ready = message(socket).await;
    assert_eq!(ready["type"], "ready");
    assert_eq!(
        ready["control"],
        grant.binding.capability == Capability::ControlInput
    );
    match tokio::time::timeout(Duration::from_secs(8), socket.next()).await {
        Ok(Some(Ok(Message::Binary(bytes)))) => assert_eq!(&bytes[..], FRAME),
        other => panic!("expected approved desktop frame, got {other:?}"),
    }
}

async fn wait_state(server: &TestServer, grant: ConsentGrant, expected: State) {
    wait_for(
        "durable desktop outcome",
        Duration::from_secs(8),
        || async {
            sqlx::query_scalar::<_, sqlx::types::Json<State>>(
                "SELECT state FROM native_desktop_attempts WHERE attempt_id = $1",
            )
            .bind(grant.binding.attempt_id)
            .fetch_one(&server.state.db)
            .await
            .unwrap()
            .0 == expected
        },
    )
    .await;
}

async fn receipt_end(
    server: &TestServer,
    grant: ConsentGrant,
    connection: Uuid,
    reason: EndReason,
) {
    server
        .state
        .registry
        .desktop_receipt(
            grant.device_id,
            connection,
            grant.binding,
            EndpointReport::Ended(reason),
        )
        .await;
    wait_state(server, grant, State::Ended(reason)).await;
}

async fn input_command(agent: &mut mpsc::Receiver<ServerMsg>, grant: ConsentGrant) -> DesktopInput {
    tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(message) = agent.recv().await {
            if let ServerMsg::DesktopInput { binding, input } = message {
                if binding == grant.binding {
                    return input;
                }
            }
        }
        panic!("desktop input channel closed")
    })
    .await
    .expect("agent received desktop input command")
}

async fn confirm(server: &TestServer, actor: &Browser, next_url: &str, device: Uuid) {
    let query = next_url.strip_prefix("/sudo?").expect("sudo URL");
    let next = form_urlencoded::parse(query.as_bytes())
        .find_map(|(key, val)| (key == "next").then_some(val))
        .expect("sudo return path");
    assert!(next.starts_with(&format!("/devices/{device}")));
    assert!(!next.contains("/support"));
    let page = actor.get(server, next_url).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let mut key = server.admin_key.lock().unwrap().take().unwrap();
    let (auth, client, sig) = key.assert(&ceremony_challenge(&page.body));
    let b64 = flyw8t_protocol::webauthn::b64url;
    let id = b64(&key.id);
    *server.admin_key.lock().unwrap() = Some(key);
    let response = actor
        .post(
            server,
            "/sudo",
            &[
                ("next", &next),
                ("credential_id", &id),
                ("authenticator_data", &b64(&auth)),
                ("client_data_json", &b64(&client)),
                ("signature", &b64(&sig)),
            ],
        )
        .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    assert_eq!(response.location(), next.as_ref());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn enrolled_desktop_admission_binds_scope_passkey_target_and_one_time_socket() {
    let server = start_fresh().await;
    let (admin, org, endpoint) = enrolled(&server).await;
    let device = endpoint.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let path = format!("/api/devices/{device}/desktop");
    let origin = &server.state.config.public_url;
    let (connection, mut agent) = register(&server, device);
    let target = Uuid::new_v4();
    let second_target = Uuid::new_v4();
    let status = |targets| DesktopStatus {
        policy: AppliedPolicy {
            revision: 0,
            mode: ConsentMode::AskFirst,
        },
        opted_in: false,
        targets,
        console: None,
    };
    assert_eq!(
        admit(
            &server,
            &admin,
            &path,
            "https://other.example.test",
            false,
            None,
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert!(!server.state.registry.apply_desktop_status(
        device,
        Uuid::new_v4(),
        status(vec![target]),
    ));
    assert_eq!(
        admit(&server, &admin, &path, origin, false, None, None)
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert!(server
        .state
        .registry
        .apply_desktop_status(device, connection, status(vec![])));
    assert_eq!(
        admit(&server, &admin, &path, origin, false, None, None)
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert!(server.state.registry.apply_desktop_status(
        device,
        connection,
        status(vec![target, second_target])
    ));
    let ambiguous = admit(&server, &admin, &path, origin, false, None, None).await;
    assert_eq!(ambiguous.status, StatusCode::CONFLICT);
    let choices = ambiguous.json();
    let ids: Vec<_> = choices["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&target.to_string().as_str()));
    assert!(ids.contains(&second_target.to_string().as_str()));

    let foreign_org = admin.create_org(&server, "Unrelated company").await;
    let other = technician(
        &server,
        &admin,
        foreign_org,
        "foreign-desktop-tech@example.test",
    )
    .await;
    let assigned = technician(&server, &admin, org, "assigned-desktop-tech@example.test").await;
    assigned.sudo(&server, TECH_PASSWORD).await;
    assert_eq!(
        admit(&server, &other, &path, origin, false, Some(target), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    let stale = server.admin().await;
    // Losing the target during a passkey ceremony consumes that specific return,
    // even if a legacy endpoint later reports the same target again.
    let interrupted = server.admin().await;
    let step = admit(
        &server,
        &interrupted,
        &path,
        origin,
        false,
        Some(target),
        None,
    )
    .await
    .json();
    confirm(
        &server,
        &interrupted,
        step["next"].as_str().unwrap(),
        device,
    )
    .await;
    for targets in [vec![], vec![target, second_target]] {
        assert!(server
            .state
            .registry
            .apply_desktop_status(device, connection, status(targets)));
        let retry = admit(
            &server,
            &interrupted,
            &path,
            origin,
            false,
            Some(target),
            step["resume"].as_str(),
        )
        .await;
        assert_eq!(retry.status, StatusCode::CONFLICT);
    }
    let pending = admit(&server, &stale, &path, origin, false, Some(target), None).await;
    assert_eq!(
        pending.status,
        StatusCode::PRECONDITION_REQUIRED,
        "{}",
        pending.body
    );
    let pending = pending.json();
    let resume = pending["resume"].as_str().unwrap();
    assert!(pending.get("ticket").is_none());
    let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM native_desktop_attempts")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
    if let Ok(mut socket) = connect(&server, &admin, &path).await {
        send(
            &mut socket,
            json!({"type": "open", "csrf": admin.csrf, "control": true}),
        )
        .await;
        expect_closed(&mut socket).await;
    }

    confirm(&server, &stale, pending["next"].as_str().unwrap(), device).await;
    let admitted = admit(
        &server,
        &stale,
        &path,
        origin,
        false,
        Some(target),
        Some(resume),
    )
    .await;
    assert_eq!(admitted.status, StatusCode::OK, "{}", admitted.body);
    let ticket = admitted.json()["ticket"].as_str().unwrap().to_owned();
    let replay_resume = admit(
        &server,
        &stale,
        &path,
        origin,
        false,
        Some(target),
        Some(resume),
    )
    .await;
    assert!(!replay_resume.status.is_success(), "{}", replay_resume.body);

    let mut socket = connect(&server, &stale, &path).await.unwrap();
    let opening = json!({"type": "open", "csrf": stale.csrf, "control": false, "ticket": ticket});
    send(&mut socket, opening.clone()).await;
    assert_eq!(message(&mut socket).await["type"], "waiting");
    let denied = grant(&mut agent).await;
    assert_eq!(denied.device_id, device);
    assert_eq!(denied.organization_id, org);
    assert_eq!(denied.policy.mode, ConsentMode::AskFirst);
    assert_eq!(denied.binding.capability, Capability::ViewScreen);
    assert_eq!(denied.binding.desktop_incarnation, target);
    let mut forged = denied.binding;
    forged.peer_sha256 = [0; 32];
    for (conn, binding) in [(connection, forged), (Uuid::new_v4(), denied.binding)] {
        assert!(!server
            .state
            .registry
            .desktop_event(device, conn, binding, DesktopEvent::Timeout,));
    }
    assert!(server.state.registry.desktop_event(
        device,
        connection,
        denied.binding,
        DesktopEvent::Declined,
    ));
    let ended = message(&mut socket).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "denied");
    expect_closed(&mut socket).await;
    let declined = State::ConsentFailed(ConsentFailure::Declined);
    wait_state(&server, denied, declined).await;
    if let Ok(mut replay) = connect(&server, &stale, &path).await {
        send(&mut replay, opening).await;
        expect_closed(&mut replay).await;
    }

    let (mut premature, no_consent) = open(&server, &admin, &path, target, false, &mut agent).await;
    assert!(server
        .state
        .registry
        .desktop_event(device, connection, no_consent.binding, frame()));
    let ended = message(&mut premature).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "unavailable");
    wait_state(&server, no_consent, State::OutcomeUnknown).await;

    let (mut view, view_grant) = open(&server, &admin, &path, target, false, &mut agent).await;
    confirmed_frame(&server, &mut view, view_grant, connection).await;
    send(
        &mut view,
        json!({"type": "key", "code": "KeyA", "down": true}),
    )
    .await;
    let ended = message(&mut view).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "access_revoked");
    assert_eq!(
        input_command(&mut agent, view_grant).await,
        DesktopInput::Stop
    );
    receipt_end(&server, view_grant, connection, EndReason::Revoked).await;

    let (mut local, local_grant) = open(&server, &admin, &path, target, true, &mut agent).await;
    confirmed_frame(&server, &mut local, local_grant, connection).await;
    receipt_end(&server, local_grant, connection, EndReason::LocalStop).await;
    let ended = message(&mut local).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "local_stop");

    // A lock removes all targets. An unlock creates a new incarnation even
    // when the same Windows user, device and authenticated socket survive.
    let (mut before_lock, old) = open(&server, &admin, &path, target, true, &mut agent).await;
    confirmed_frame(&server, &mut before_lock, old, connection).await;
    let pending = admit(&server, &admin, &path, origin, true, Some(target), None).await;
    assert_eq!(pending.status, StatusCode::OK);
    receipt_end(&server, old, connection, EndReason::DesktopChanged).await;
    assert_eq!(message(&mut before_lock).await["reason"], "session_changed");
    assert_eq!(input_command(&mut agent, old).await, DesktopInput::Stop);
    assert!(server
        .state
        .registry
        .apply_desktop_status(device, connection, status(vec![])));
    assert_eq!(
        admit(&server, &admin, &path, origin, true, None, None)
            .await
            .status,
        StatusCode::CONFLICT
    );
    let unlocked = Uuid::new_v4();
    assert!(server
        .state
        .registry
        .apply_desktop_status(device, connection, status(vec![unlocked])));
    let mut stale_socket = connect(&server, &admin, &path).await.unwrap();
    send(&mut stale_socket, json!({"type":"open", "csrf":admin.csrf, "control":true, "ticket":pending.json()["ticket"]})).await;
    assert_eq!(message(&mut stale_socket).await["reason"], "access_revoked");
    expect_closed(&mut stale_socket).await;
    let (mut after_unlock, new) = open(&server, &admin, &path, unlocked, true, &mut agent).await;
    assert_eq!(new.binding.desktop_incarnation, unlocked);
    assert_ne!(new.binding.attempt_id, old.binding.attempt_id);
    assert!(!server
        .state
        .registry
        .desktop_event(device, connection, old.binding, frame()));
    confirmed_frame(&server, &mut after_unlock, new, connection).await;
    receipt_end(&server, new, connection, EndReason::LocalStop).await;
    assert_eq!(message(&mut after_unlock).await["reason"], "local_stop");

    let enabled = admin
        .post(
            &server,
            &format!("/devices/{device}/desktop-policy"),
            &[("policy", "enabled"), ("revision", "0")],
        )
        .await;
    assert!(enabled.location().contains("m=desktop-policy-saved"));
    let revision: i64 =
        sqlx::query_scalar("SELECT desktop_policy_revision FROM devices WHERE id = $1")
            .bind(device)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    let mut unattended = DesktopStatus {
        policy: AppliedPolicy {
            revision,
            mode: ConsentMode::NotifyWithStop,
        },
        opted_in: false,
        targets: vec![second_target],
        console: None,
    };
    assert!(server
        .state
        .registry
        .apply_desktop_status(device, connection, unattended.clone(),));
    let without_opt_in = admit(
        &server,
        &admin,
        &path,
        origin,
        true,
        Some(second_target),
        None,
    )
    .await;
    assert_eq!(
        unattended_control(&server, &admin, &path, second_target)
            .await
            .status,
        StatusCode::CONFLICT
    );
    let (mut fallback, fallback_grant) =
        open_ticket(&server, &admin, &path, true, &mut agent, without_opt_in).await;
    assert_eq!(fallback_grant.policy.mode, ConsentMode::AskFirst);
    assert!(server.state.registry.desktop_event(
        device,
        connection,
        fallback_grant.binding,
        DesktopEvent::Declined
    ));
    assert_eq!(message(&mut fallback).await["reason"], "denied");
    wait_state(&server, fallback_grant, declined).await;
    let stale = admit(
        &server,
        &admin,
        &path,
        origin,
        true,
        Some(second_target),
        None,
    )
    .await;
    assert_eq!(stale.status, StatusCode::OK);
    let passkey = server.admin().await;
    let awaiting = admit(
        &server,
        &passkey,
        &path,
        origin,
        true,
        Some(second_target),
        None,
    )
    .await;
    assert_eq!(awaiting.status, StatusCode::PRECONDITION_REQUIRED);
    let awaiting = awaiting.json();
    unattended.opted_in = true;
    assert!(server
        .state
        .registry
        .apply_desktop_status(device, connection, unattended));

    // A freshly rendered return page sees Notify, but the pending request was attended.
    confirm(
        &server,
        &passkey,
        awaiting["next"].as_str().unwrap(),
        device,
    )
    .await;
    let changed = post_admission(
        &server,
        &passkey,
        &path,
        origin,
        json!({
            "csrf":passkey.csrf, "control":true, "target":second_target,
            "resume":awaiting["resume"], "unattended":true
        }),
    )
    .await;
    assert_eq!(changed.status, StatusCode::CONFLICT);

    // Neither a stale page nor an already issued Ask first ticket may skip approval.
    assert_eq!(
        admit(
            &server,
            &admin,
            &path,
            origin,
            true,
            Some(second_target),
            None
        )
        .await
        .status,
        StatusCode::CONFLICT
    );
    let mut stale_socket = connect(&server, &admin, &path).await.unwrap();
    send(
        &mut stale_socket,
        json!({"type":"open", "csrf":admin.csrf, "control":true, "ticket":stale.json()["ticket"]}),
    )
    .await;
    assert_eq!(message(&mut stale_socket).await["reason"], "access_revoked");
    assert_eq!(
        unattended_control(&server, &assigned, &path, second_target)
            .await
            .status,
        StatusCode::CONFLICT
    );

    let (mut attended, attended_grant) =
        open(&server, &assigned, &path, second_target, true, &mut agent).await;
    assert_eq!(attended_grant.policy.mode, ConsentMode::AskFirst);
    assert_eq!(attended_grant.policy.revision, revision);
    assert!(server.state.registry.desktop_event(
        device,
        connection,
        attended_grant.binding,
        DesktopEvent::Timeout,
    ));
    let ended = message(&mut attended).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "timeout");
    wait_state(
        &server,
        attended_grant,
        State::ConsentFailed(ConsentFailure::TimedOut),
    )
    .await;
    let activity = admin
        .get(&server, &format!("/devices/{device}/activity"))
        .await;
    assert_eq!(activity.status, StatusCode::OK);
    assert!(activity
        .body
        .contains("Native desktop request declined at the workstation"));
    assert!(activity
        .body
        .contains("Native desktop approval prompt timed out"));

    // A notice is not a request for consent. Ignore false consent evidence.
    let invalid = unattended_control(&server, &admin, &path, second_target).await;
    let (mut notice, notice_grant) =
        open_ticket(&server, &admin, &path, true, &mut agent, invalid).await;
    assert_eq!(notice_grant.policy.mode, ConsentMode::NotifyWithStop);
    assert!(server.state.registry.desktop_event(
        device,
        connection,
        notice_grant.binding,
        DesktopEvent::Declined,
    ));
    assert_eq!(message(&mut notice).await["reason"], "unavailable");
    wait_state(&server, notice_grant, State::OutcomeUnknown).await;

    let ticket = unattended_control(&server, &admin, &path, second_target).await;
    let (mut control, unattended_grant) =
        open_ticket(&server, &admin, &path, true, &mut agent, ticket).await;
    assert_eq!(unattended_grant.policy.mode, ConsentMode::NotifyWithStop);
    assert_eq!(
        unattended_grant.binding.capability,
        Capability::ControlInput
    );
    assert_eq!(unattended_grant.binding.desktop_incarnation, second_target);
    confirmed_frame(&server, &mut control, unattended_grant, connection).await;
    expire_sudo(&server, &admin).await;
    let fresh = unattended_control(&server, &admin, &path, second_target).await;
    assert_eq!(fresh.status, StatusCode::PRECONDITION_REQUIRED);
    assert!(tokio::time::timeout(Duration::from_secs(1), control.next())
        .await
        .is_err());
    send(
        &mut control,
        json!({"type": "key", "code": "KeyA", "down": true}),
    )
    .await;
    assert_eq!(
        input_command(&mut agent, unattended_grant).await,
        DesktopInput::Key {
            code: "KeyA".into(),
            down: true,
        },
    );
    let policy_admin = server.admin_sudo().await;
    let tighten = policy_admin
        .post(
            &server,
            &format!("/organizations/{org}/desktop-policy"),
            &[("policy", "enabled"), ("revision", "0")],
        )
        .await;
    assert!(tighten.location().contains("m=desktop-policy-saved"));
    let ended = message(&mut control).await;
    assert_eq!(ended["type"], "ended");
    assert_eq!(ended["reason"], "access_revoked");
    assert_eq!(
        input_command(&mut agent, unattended_grant).await,
        DesktopInput::Stop
    );
    receipt_end(&server, unattended_grant, connection, EndReason::Revoked).await;
    assert_eq!(server.state.registry.current_conn(device), Some(connection));
    let invitations: i64 = sqlx::query_scalar("SELECT count(*) FROM support_sessions")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(invitations, 0);

    // The parity job supplies the built executable. A native attempt ID
    // cannot become an attended invitation or reveal a participant decision.
    if let Some(binary) = std::env::var_os("FLYW8T_TEST_MCP_BINARY") {
        let mut mcp = common::mcp::Mcp::start_screenshot(binary, &server).await;
        for attempt in [denied, attended_grant, notice_grant, unattended_grant] {
            let id = attempt.binding.attempt_id;
            for (name, args) in [
                ("support_session_status", json!({"session_id":id})),
                (
                    "support_screenshot",
                    json!({"session_id":id,"request_id":Uuid::new_v4()}),
                ),
            ] {
                let response = mcp
                    .call("tools/call", json!({"name":name,"arguments":args}))
                    .await;
                assert_eq!(response["isError"], true);
                assert!(response["structuredContent"].is_null());
                let blocks = response["content"].as_array().unwrap();
                assert_eq!(blocks.len(), 1);
                assert_eq!(blocks[0]["type"], "text");
                assert_eq!(
                    blocks[0]["text"],
                    "The session or API route is unavailable to this technician."
                );
            }
        }
        mcp.stop().await;
        println!("MCP rejected all native desktop receipt IDs");
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn live_desktop_distinguishes_endpoint_failures_and_verification_timeout() {
    let server = start_fresh().await;
    let (admin, _, endpoint) = enrolled(&server).await;
    let device = endpoint.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let path = format!("/api/devices/{device}/desktop");
    let (connection, mut agent) = register(&server, device);
    let target = Uuid::new_v4();
    assert!(server.state.registry.apply_desktop_status(
        device,
        connection,
        DesktopStatus {
            policy: AppliedPolicy {
                revision: 0,
                mode: ConsentMode::AskFirst,
            },
            opted_in: false,
            targets: vec![target],
            console: None,
        },
    ));

    // The agent can stop producing video while both sockets stay connected.
    // No browser timer or endpoint disconnection should be needed to stop input.
    let (mut stalled, silent) = open(&server, &admin, &path, target, true, &mut agent).await;
    confirmed_frame(&server, &mut stalled, silent, connection).await;
    let end = tokio::time::timeout(Duration::from_secs(15), stalled.next())
        .await
        .expect("relay kept renewing a session with no new frames")
        .unwrap()
        .unwrap();
    let status: Value = serde_json::from_str(end.to_text().unwrap()).unwrap();
    assert_eq!(status, json!({"type":"ended","reason":"media_stalled"}));
    assert_eq!(input_command(&mut agent, silent).await, DesktopInput::Stop);
    assert_eq!(server.state.registry.current_conn(device), Some(connection));
    wait_state(&server, silent, State::Started).await;
    receipt_end(&server, silent, connection, EndReason::Revoked).await;
    expect_closed(&mut stalled).await;

    // A browser cannot manufacture an endpoint timeout.
    let (mut browser, forged) = open(&server, &admin, &path, target, true, &mut agent).await;
    send(&mut browser, json!({"type": "timeout"})).await;
    assert_eq!(message(&mut browser).await["reason"], "closed");
    wait_state(&server, forged, State::OutcomeUnknown).await;

    // A late decision cannot replace an established session's end receipt.
    let (mut active, started) = open(&server, &admin, &path, target, true, &mut agent).await;
    confirmed_frame(&server, &mut active, started, connection).await;
    assert!(server.state.registry.desktop_event(
        device,
        connection,
        started.binding,
        DesktopEvent::Timeout,
    ));
    assert_eq!(message(&mut active).await["reason"], "unavailable");
    receipt_end(&server, started, connection, EndReason::Revoked).await;

    for (reason, browser_reason) in [
        (EndReason::TransportLost, "transport_lost"),
        (EndReason::WorkerExited, "worker_exited"),
    ] {
        let (mut socket, grant) = open(&server, &admin, &path, target, true, &mut agent).await;
        confirmed_frame(&server, &mut socket, grant, connection).await;
        receipt_end(&server, grant, connection, reason).await;
        assert_eq!(
            message(&mut socket).await,
            json!({"type": "ended", "reason": browser_reason})
        );
        assert_eq!(input_command(&mut agent, grant).await, DesktopInput::Stop);
        expect_closed(&mut socket).await;
    }

    let (mut socket, grant) = open(&server, &admin, &path, target, true, &mut agent).await;
    confirmed_frame(&server, &mut socket, grant, connection).await;
    let mut lock = server.state.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM sessions WHERE id = $1 FOR UPDATE")
        .bind(grant.binding.technician.browser_session_id)
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    // Keep the row locked until the relay reports its timeout.
    let ended = message(&mut socket).await;
    lock.rollback().await.unwrap();
    assert_eq!(
        ended,
        json!({"type": "ended", "reason": "verification_unavailable"})
    );
    assert_eq!(input_command(&mut agent, grant).await, DesktopInput::Stop);
    receipt_end(&server, grant, connection, EndReason::Revoked).await;
    expect_closed(&mut socket).await;
    assert_eq!(server.state.registry.current_conn(device), Some(connection));

    // Legacy agents also emitted Declined on close and Timeout before a prompt appeared.
    let (legacy, mut agent) = register_with(
        &server,
        device,
        vec![CAP_DESKTOP_RECEIPTS.into(), CAP_DESKTOP_LIVE.into()],
    );
    assert!(server.state.registry.apply_desktop_status(
        device,
        legacy,
        DesktopStatus {
            policy: AppliedPolicy {
                revision: 0,
                mode: ConsentMode::AskFirst,
            },
            opted_in: false,
            targets: vec![target],
            console: None,
        },
    ));
    for event in [DesktopEvent::Declined, DesktopEvent::Timeout] {
        let (mut socket, grant) = open(&server, &admin, &path, target, true, &mut agent).await;
        assert!(server
            .state
            .registry
            .desktop_event(device, legacy, grant.binding, event,));
        assert_eq!(message(&mut socket).await["reason"], "unavailable");
        wait_state(&server, grant, State::OutcomeUnknown).await;
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn console_observation_does_not_authorize_a_desktop() {
    let server = start_fresh().await;
    let (admin, _, endpoint) = enrolled(&server).await;
    let device = endpoint.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let path = format!("/api/devices/{device}/desktop");
    let origin = &server.state.config.public_url;
    let (connection, mut agent) = register_with(
        &server,
        device,
        vec![
            CAP_DESKTOP_LIVE.into(),
            CAP_DESKTOP_RECEIPTS.into(),
            CAP_CONSOLE_STATE.into(),
        ],
    );
    let apply = |status| {
        server
            .state
            .registry
            .apply_desktop_status(device, connection, status)
    };
    let mut status = DesktopStatus {
        policy: AppliedPolicy {
            revision: 0,
            mode: ConsentMode::AskFirst,
        },
        opted_in: true,
        targets: vec![],
        console: None,
    };
    assert!(!apply(status.clone()));
    for (state, reason) in [
        (ConsoleState::SignedOut, "Nobody is signed in"),
        (ConsoleState::Locked, "Windows is locked"),
        (ConsoleState::Unavailable, "could not verify"),
    ] {
        status.console = Some(state);
        assert!(apply(status.clone()));
        let response = admit(&server, &admin, &path, origin, true, None, None).await;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert!(response.body.contains(reason), "{}", response.body);
        let page = admin.get(&server, &format!("/devices/{device}")).await;
        assert!(page.body.contains(reason));
        assert!(page.body.contains(r#"data-available="false""#));
        let mut inconsistent = status.clone();
        inconsistent.targets.push(Uuid::new_v4());
        assert!(!apply(inconsistent));
    }
    assert!(agent.try_recv().is_err());
    let saved = admin
        .post(
            &server,
            &format!("/devices/{device}/desktop-policy"),
            &[("policy", "enabled"), ("revision", "0")],
        )
        .await;
    assert!(saved.location().contains("m=desktop-policy-saved"));
    status.policy = AppliedPolicy {
        revision: sqlx::query_scalar("SELECT desktop_policy_revision FROM devices WHERE id = $1")
            .bind(device)
            .fetch_one(&server.state.db)
            .await
            .unwrap(),
        mode: ConsentMode::NotifyWithStop,
    };
    assert!(
        matches!(
            agent.try_recv(),
            Ok(ServerMsg::DesktopPolicy { device_id, policy, report_console: true, .. })
                if device_id == device && policy == status.policy
        ),
        "a saved revision must reach the online agent before the next heartbeat"
    );
    status.console = Some(ConsoleState::SignedOut);
    assert!(apply(status.clone()));
    let page = admin.get(&server, &format!("/devices/{device}")).await;
    assert!(page.body.contains("cannot control the sign-in screen"));
    assert!(page.body.contains(r#"data-available="false""#));
    status.console = Some(ConsoleState::Unlocked);
    status.targets.push(Uuid::new_v4());
    assert!(apply(status));
    let page = admin.get(&server, &format!("/devices/{device}")).await;
    assert!(page.body.contains(r#"data-unattended="true""#));
    assert!(page.body.contains(r#"data-available="true""#));

    let (incompatible, _rx) = register_with(&server, device, vec![]);
    let page = admin.get(&server, &format!("/devices/{device}")).await;
    assert!(page.body.contains("Connected · live"));
    assert!(page
        .body
        .contains("does not support enrolled Windows desktop sessions"));
    assert!(!page.body.contains("while this device is offline"));
    assert!(page.body.contains(r#"data-available="false""#));
    server.state.registry.unregister(device, incompatible);
    let page = admin.get(&server, &format!("/devices/{device}")).await;
    assert!(page.body.contains("while this device is offline"));
    assert!(!page.body.contains("Connected · live"));
    assert!(!page
        .body
        .contains("does not support enrolled Windows desktop sessions"));
    assert!(page.body.contains(r#"data-available="false""#));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn desktop_key_mismatch_never_creates_an_unsigned_fallback() {
    use flyw8t_agent::desktop_policy::DesktopAuthority;
    use ring::signature::Ed25519KeyPair;
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let private = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    file.write_all(private.as_ref()).unwrap();
    let signer = flyw8t_server::config::DesktopSigner::load(file.path()).unwrap();
    drop(file);
    for configured in [None, Some(signer)] {
        let mut config = common::test_config(&common::fresh_database().await);
        let signing = configured.is_some();
        config.desktop_signer = configured;
        let server = common::start(config).await;
        let (admin, _, endpoint) = enrolled(&server).await;
        let device = endpoint.device_id;
        sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
            .bind(device)
            .execute(&server.state.db)
            .await
            .unwrap();
        let path = format!("/api/devices/{device}/desktop");
        for authority in [
            DesktopAuthority::Pinned([4; 32]),
            DesktopAuthority::Unavailable,
            DesktopAuthority::LegacySignedIn,
        ] {
            if !signing && authority == DesktopAuthority::LegacySignedIn {
                continue;
            }
            let mut caps = vec![CAP_DESKTOP_LIVE.into(), CAP_DESKTOP_RECEIPTS.into()];
            authority.advertise(&mut caps);
            let (connection, mut agent) = register_with(&server, device, caps);
            let target = Uuid::new_v4();
            assert!(server.state.registry.apply_desktop_status(
                device,
                connection,
                DesktopStatus {
                    policy: AppliedPolicy {
                        revision: 0,
                        mode: ConsentMode::AskFirst
                    },
                    opted_in: true,
                    targets: vec![target],
                    console: None,
                }
            ));
            let page = admin.get(&server, &format!("/devices/{device}")).await;
            assert!(page.body.contains("Connected · live"));
            assert!(page.body.contains("server signing key"));
            assert!(page.body.contains(r#"data-available="false""#));
            for control in [false, true] {
                let response = admit(
                    &server,
                    &admin,
                    &path,
                    &server.state.config.public_url,
                    control,
                    Some(target),
                    None,
                )
                .await;
                assert_eq!(response.status, StatusCode::CONFLICT);
                assert!(response.body.contains("server signing key"));
            }
            assert!(agent.try_recv().is_err());
        }
        let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM native_desktop_attempts")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        assert_eq!(attempts, 0);
        server.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn sign_in_requires_a_negotiated_signed_unattended_target() {
    use flyw8t_agent::desktop_policy::DesktopAuthority;
    use flyw8t_protocol::desktop::PhysicalDesktop;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::Write;
    let private = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap();
    let authority = DesktopAuthority::Pinned(pair.public_key().as_ref().try_into().unwrap());
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(private.as_ref()).unwrap();
    let mut config = common::test_config(&common::fresh_database().await);
    config.desktop_signer = Some(flyw8t_server::config::DesktopSigner::load(file.path()).unwrap());
    drop(file);
    let server = common::start(config).await;
    let (admin, _, endpoint) = enrolled(&server).await;
    let device = endpoint.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let saved = admin
        .post(
            &server,
            &format!("/devices/{device}/desktop-policy"),
            &[("policy", "enabled"), ("revision", "0")],
        )
        .await;
    assert!(saved.location().contains("m=desktop-policy-saved"));
    let revision = sqlx::query_scalar("SELECT desktop_policy_revision FROM devices WHERE id = $1")
        .bind(device)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    let target = Uuid::new_v4();
    let path = format!("/api/devices/{device}/desktop");
    let status = DesktopStatus {
        policy: AppliedPolicy {
            revision,
            mode: ConsentMode::NotifyWithStop,
        },
        opted_in: true,
        targets: vec![target],
        console: Some(ConsoleState::SignedOut),
    };
    let mut caps = vec![
        CAP_DESKTOP_LIVE.into(),
        CAP_DESKTOP_RECEIPTS.into(),
        CAP_CONSOLE_STATE.into(),
        "desktop.sign_in.v1".into(),
    ];
    let registry = &server.state.registry;
    let (unsigned, _) = register_with(&server, device, caps.clone());
    assert!(!registry.apply_desktop_status(device, unsigned, status.clone()));
    authority.advertise(&mut caps);
    let (conn, mut agent) = register_with(&server, device, caps);
    let apply = |s| registry.apply_desktop_status(device, conn, s);
    assert!(!apply(DesktopStatus {
        console: Some(ConsoleState::Locked),
        ..status.clone()
    }));
    assert!(!apply(DesktopStatus {
        targets: vec![target, Uuid::new_v4()],
        ..status.clone()
    }));
    assert!(apply(DesktopStatus {
        opted_in: false,
        ..status.clone()
    }));
    assert_eq!(
        unattended_control(&server, &admin, &path, target)
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert!(
        apply(status.clone()),
        "a signed endpoint can advertise its sign-in participant"
    );
    let page = admin.get(&server, &format!("/devices/{device}")).await;
    assert!(page.body.contains(r#"data-sign-in="true""#));
    assert!(page.body.contains("The relay can read keystrokes"));
    assert!(page.body.contains("Do not enter a Windows password or PIN"));
    assert_eq!(
        unattended_control(&server, &admin, &path, target)
            .await
            .status,
        StatusCode::CONFLICT
    );
    let request_sign_in = || {
        post_admission(
            &server,
            &admin,
            &path,
            &server.state.config.public_url,
            json!({"csrf":admin.csrf,"control":true,"unattended":true,"sign_in":true,"target":target}),
        )
    };
    let ticket = request_sign_in().await;
    assert_eq!(ticket.status, StatusCode::OK, "{}", ticket.body);
    // Reusing a UUID on a different desktop must still invalidate this ticket.
    assert!(apply(DesktopStatus {
        console: Some(ConsoleState::Unlocked),
        ..status.clone()
    }));
    assert_eq!(request_sign_in().await.status, StatusCode::CONFLICT);
    let mut stale = connect(&server, &admin, &path).await.unwrap();
    send(
        &mut stale,
        json!({"type":"open","csrf":admin.csrf,"control":true,"ticket":ticket.json()["ticket"]}),
    )
    .await;
    expect_closed(&mut stale).await;
    assert!(agent.try_recv().is_err());
    assert!(apply(status));
    let admitted = request_sign_in().await;
    let mut ws = connect(&server, &admin, &path).await.unwrap();
    send(
        &mut ws,
        json!({"type":"open","csrf":admin.csrf,"control":true,"ticket":admitted.json()["ticket"]}),
    )
    .await;
    assert_eq!(message(&mut ws).await["approval"], false);
    let Some(ServerMsg::DesktopOpen {
        grant,
        technician,
        signature,
    }) = tokio::time::timeout(Duration::from_secs(5), agent.recv())
        .await
        .unwrap()
    else {
        panic!("missing open")
    };
    assert_eq!(grant.binding.desktop, PhysicalDesktop::SignIn);
    assert_eq!(grant.policy.mode, ConsentMode::NotifyWithStop);
    assert!(authority.verifies(&grant, &technician, signature.as_deref()));
    drop(ws);
    server.stop().await;
}
