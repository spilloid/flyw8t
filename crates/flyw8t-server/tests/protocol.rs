//! Protocol tests with a hand-driven agent: the server's behavior when a device is slow,
//! silent, late, wrong, replaying, or hostile. Real server and PostgreSQL.

mod common;

use base64::Engine;
use common::*;
use flyw8t_agent::identity::DeviceKey;
use flyw8t_protocol::messages::{
    AgentMsg, AgentUpdatePolicy, CapturedStream, ExecOutcome, Finished, JobPhase, JobReport,
    RefusalCode,
};
use flyw8t_protocol::messages::{
    BackgroundTerminalPolicy as TerminalPolicy, CAP_BACKGROUND_TERMINAL_POLICY,
};
use flyw8t_protocol::script::WindowsExecutionAccount;
use flyw8t_protocol::terminal::{
    TerminalAccount, TerminalCommand, TerminalEndReason, TerminalEvent, CAP_BACKGROUND_TERMINAL,
    CAP_SIGNED_IN_TERMINAL,
};
use serde_json::{json, Value};

use flyw8t_protocol::{auth, ServerMsg, PROTOCOL_VERSION};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use time::OffsetDateTime;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct RawAgent {
    ws: Ws,
    nonce: Vec<u8>,
}

impl RawAgent {
    async fn connect(server: &TestServer) -> RawAgent {
        let (mut ws, _) =
            tokio_tungstenite::connect_async(format!("ws://{}/api/agent/ws", server.addr))
                .await
                .unwrap();
        let ServerMsg::Challenge { nonce, .. } = next(&mut ws).await else {
            panic!("expected challenge")
        };
        RawAgent {
            ws,
            nonce: base64::engine::general_purpose::STANDARD
                .decode(nonce)
                .unwrap(),
        }
    }

    async fn send(&mut self, msg: &AgentMsg) {
        self.ws
            .send(Message::text(serde_json::to_string(msg).unwrap()))
            .await
            .unwrap();
    }

    async fn authenticate(server: &TestServer, agent: &TestAgent) -> RawAgent {
        Self::authenticate_with_capabilities(server, agent, false, &[]).await
    }

    async fn authenticate_with_capabilities(
        server: &TestServer,
        agent: &TestAgent,
        physical_console_check: bool,
        capabilities: &[&str],
    ) -> RawAgent {
        Self::authenticate_as(server, agent, "raw", physical_console_check, capabilities).await
    }

    async fn authenticate_as(
        server: &TestServer,
        agent: &TestAgent,
        version: &str,
        physical_console_check: bool,
        capabilities: &[&str],
    ) -> RawAgent {
        let key = DeviceKey::load(&agent.dir.path().join("device.key")).unwrap();
        let mut raw = RawAgent::connect(server).await;
        let sig = key.sign_b64(&auth::auth_message(&raw.nonce, agent.device_id));
        raw.send(&AgentMsg::Authenticate {
            protocol_version: PROTOCOL_VERSION,
            device_id: agent.device_id,
            signature: sig,
            agent_version: version.into(),
            physical_console_check,
            capabilities: capabilities.iter().map(|cap| (*cap).into()).collect(),
        })
        .await;
        assert!(matches!(next(&mut raw.ws).await, ServerMsg::Welcome { .. }));
        raw
    }

    async fn request_update(&mut self, device_id: Uuid, key: &DeviceKey) -> AgentMsg {
        let installed_version = "0.3.0";
        let request = AgentMsg::AgentUpdateBundleRequest {
            protocol_version: PROTOCOL_VERSION,
            device_id,
            installed_version: installed_version.into(),
            signature: key.sign_b64(&auth::agent_update_bundle_message(
                &self.nonce,
                device_id,
                installed_version,
            )),
        };
        self.send(&request).await;
        request
    }

    async fn update_reply_without_bytes(&mut self) -> ServerMsg {
        let frame = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Text(reply) = frame else {
            panic!("received unexpected update bytes");
        };
        serde_json::from_str(reply.as_str()).unwrap()
    }

    /// Next message that is not unrelated noise.
    async fn expect_offer(&mut self) -> Uuid {
        loop {
            if let ServerMsg::JobOffer { job_id, .. } = next(&mut self.ws).await {
                return job_id;
            }
        }
    }

    async fn report(&mut self, job_id: Uuid, phase: JobPhase) {
        self.send(&AgentMsg::Job(JobReport { job_id, phase })).await;
    }
}

async fn next(ws: &mut Ws) -> ServerMsg {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(15), ws.next())
            .await
            .expect("server message")
            .expect("open")
            .unwrap();
        if let Message::Text(t) = frame {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}

async fn report_policy(agent: &mut RawAgent) {
    let ServerMsg::CheckBackgroundTerminalPolicy { request_id } = next(&mut agent.ws).await else {
        panic!("expected a background terminal policy request");
    };
    agent
        .send(&AgentMsg::BackgroundTerminalPolicyStatus {
            request_id,
            policy: TerminalPolicy::Enabled,
            agent_account: Some(WindowsExecutionAccount::LocalSystem),
        })
        .await;
}

async fn send_json(socket: &mut Ws, frame: Value) {
    socket.send(Message::text(frame.to_string())).await.unwrap();
}

async fn receive_json(socket: &mut Ws) -> Value {
    loop {
        let next = tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await
            .expect("browser terminal event deadline")
            .expect("browser terminal socket open")
            .unwrap();
        match next {
            Message::Text(body) => return serde_json::from_str(&body).unwrap(),
            Message::Close(frame) => panic!("terminal socket closed: {frame:?}"),
            _ => {}
        }
    }
}

async fn next_terminal(agent: &mut RawAgent) -> ServerMsg {
    loop {
        let message = next(&mut agent.ws).await;
        match &message {
            ServerMsg::BackgroundTerminal {
                command: TerminalCommand::Renew { .. },
                ..
            } => {}
            ServerMsg::BackgroundTerminal { .. } => return message,
            _ => panic!("expected terminal command, received {message:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn browser_terminal_binds_live_input_and_output_to_the_admitted_sign_in() {
    use axum::http::{header, StatusCode};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut live = RawAgent::authenticate_with_capabilities(
        &server,
        &agent,
        true,
        &[CAP_BACKGROUND_TERMINAL_POLICY, CAP_BACKGROUND_TERMINAL],
    )
    .await;
    wait_connected(&server, device).await;

    let check_path = format!("/devices/{device}/background-terminal/check");
    let (_, check) = tokio::join!(
        report_policy(&mut live),
        admin.post(&server, &check_path, &[])
    );
    assert_eq!(check.status, StatusCode::OK);
    assert!(check.body.contains("LocalSystem"));
    let admission = extract(&check.body, r#"name="admission" value="([^"]+)""#).unwrap();
    let admission_path = format!("/devices/{device}/background-terminal/admission");
    let fields = [("admission", admission.as_str()), ("start_terminal", "1")];
    let (_, admitted) = tokio::join!(
        report_policy(&mut live),
        admin.post(&server, &admission_path, &fields),
    );
    assert_eq!(admitted.status, StatusCode::SEE_OTHER, "{}", admitted.body);
    let page = admin.get(&server, &admitted.location()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    let path = extract(&page.body, r#"data-terminal-ws="([^"]+)""#).unwrap();
    let second_login = server.login(ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let request = |cookie: &str, origin: &str| {
        let mut request = format!("ws://{}{path}", server.addr)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        request
    };
    for rejected in [
        request(&admin.cookie, "https://elsewhere.example.test"),
        request(&second_login.cookie, &server.url()),
    ] {
        assert!(tokio_tungstenite::connect_async(rejected).await.is_err());
    }

    let (mut socket, _) = tokio_tungstenite::connect_async(request(&admin.cookie, &server.url()))
        .await
        .unwrap();
    send_json(
        &mut socket,
        json!({"type":"attach","csrf":admin.csrf,"offset":0}),
    )
    .await;
    let ServerMsg::BackgroundTerminal {
        session_id,
        command:
            TerminalCommand::Open {
                attachment,
                account,
                requested_by: None,
            },
    } = next_terminal(&mut live).await
    else {
        panic!("expected terminal open on the authenticated Windows agent");
    };
    assert_eq!(account, TerminalAccount::LocalSystem);
    live.send(&AgentMsg::BackgroundTerminal {
        session_id,
        event: TerminalEvent::Ready {
            attachment,
            account,
            offset: 0,
        },
    })
    .await;
    assert_eq!(receive_json(&mut socket).await["type"], "ready");
    let session_status = format!("{}/status", admitted.location());
    let status = admin.get(&server, &session_status).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&status.body).unwrap()["state"],
        "attached"
    );
    assert_eq!(
        second_login.get(&server, &session_status).await.status,
        StatusCode::NOT_FOUND
    );

    let input = "Write-Output terminal-test-input\r";
    send_json(
        &mut socket,
        json!({"type":"input","sequence":1,"data": input}),
    )
    .await;
    assert_eq!(
        next_terminal(&mut live).await,
        ServerMsg::BackgroundTerminal {
            session_id,
            command: TerminalCommand::Input {
                attachment,
                sequence: 1,
                data: input.into()
            },
        }
    );
    live.send(&AgentMsg::BackgroundTerminal {
        session_id,
        event: TerminalEvent::Ack {
            attachment,
            sequence: 1,
        },
    })
    .await;
    assert_eq!(receive_json(&mut socket).await["sequence"], 1);

    let output = b"terminal-test-output".to_vec();
    live.send(&AgentMsg::BackgroundTerminal {
        session_id,
        event: TerminalEvent::Output {
            attachment,
            offset: 0,
            data: output.clone(),
        },
    })
    .await;
    assert_eq!(receive_json(&mut socket).await["data"], json!(output));

    let (mut duplicate, _) =
        tokio_tungstenite::connect_async(request(&admin.cookie, &server.url()))
            .await
            .unwrap();
    send_json(
        &mut duplicate,
        json!({"type":"attach","csrf":admin.csrf,"offset":0}),
    )
    .await;
    let refusal = tokio::time::timeout(Duration::from_secs(3), duplicate.next())
        .await
        .expect("second writer refused promptly");
    assert!(matches!(
        refusal,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    socket.close(None).await.unwrap();
    assert_eq!(
        next_terminal(&mut live).await,
        ServerMsg::BackgroundTerminal {
            session_id,
            command: TerminalCommand::Detach { attachment },
        }
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(request(&admin.cookie, &server.url()))
        .await
        .unwrap();
    let offset = output.len() as u64;
    send_json(
        &mut socket,
        json!({"type":"attach","csrf":admin.csrf,"offset":offset}),
    )
    .await;
    let ServerMsg::BackgroundTerminal {
        session_id: resumed,
        command:
            TerminalCommand::Resume {
                attachment: new_attachment,
                account: resumed_account,
                offset: requested,
            },
    } = next_terminal(&mut live).await
    else {
        panic!("expected resume of the existing terminal")
    };
    assert_eq!(resumed, session_id);
    assert_ne!(new_attachment, attachment);
    assert_eq!(resumed_account, account);
    assert_eq!(requested, offset);
    let attachment = new_attachment;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id,
        event: TerminalEvent::Ready {
            attachment,
            account,
            offset,
        },
    })
    .await;
    assert_eq!(receive_json(&mut socket).await["offset"], offset);

    send_json(
        &mut socket,
        json!({"type":"input","sequence":1,"data":"\u{3}"}),
    )
    .await;
    assert_eq!(
        next_terminal(&mut live).await,
        ServerMsg::BackgroundTerminal {
            session_id,
            command: TerminalCommand::Input {
                attachment,
                sequence: 1,
                data: "\u{3}".into()
            },
        }
    );
    send_json(&mut socket, json!({"type":"close"})).await;
    assert_eq!(
        next_terminal(&mut live).await,
        ServerMsg::BackgroundTerminal {
            session_id,
            command: TerminalCommand::Close {
                attachment,
                reason: TerminalEndReason::Closed
            },
        }
    );
    live.send(&AgentMsg::BackgroundTerminal {
        session_id,
        event: TerminalEvent::Ended {
            attachment,
            reason: TerminalEndReason::Closed,
        },
    })
    .await;
    let mut ended = receive_json(&mut socket).await;
    if ended["type"] == "termination_pending" {
        ended = receive_json(&mut socket).await;
    }
    assert_eq!(ended["type"], "ended");

    wait_for(
        "durable terminal end event",
        Duration::from_secs(5),
        || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM audit_events
             WHERE target_id=$1 AND action='device.background_terminal.ended'
                   AND detail->>'session_id'=$2)",
            )
            .bind(device)
            .bind(session_id.to_string())
            .fetch_one(&server.state.db)
            .await
            .unwrap()
        },
    )
    .await;

    let audit: String = sqlx::query_scalar(
        "SELECT coalesce(string_agg(detail::text, ' '), '') FROM audit_events
         WHERE organization_id=$1 AND target_id=$2",
    )
    .bind(org)
    .bind(device)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert!(audit.contains(session_id.to_string().as_str()));
    assert!(!audit.contains("terminal-test-input"));
    assert!(!audit.contains("terminal-test-output"));

    let token = format!("fw8_{}", flyw8t_server::auth::random_secret(32));
    sqlx::query(
        "INSERT INTO api_tokens (user_id, name, prefix, token_hash, scopes)
         SELECT id, 'terminal status fixture', 'fw8_test', $1, ARRAY['read'] FROM users WHERE email=$2",
    )
    .bind(flyw8t_server::auth::digest(&token))
    .bind(ADMIN_EMAIL)
    .execute(&server.state.db)
    .await
    .unwrap();
    let api_status = server
        .request(
            axum::http::Request::get(format!("/api/v1{session_status}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(api_status.status, StatusCode::OK);
    let evidence: Value = serde_json::from_str(&api_status.body).unwrap();
    assert_eq!(evidence["state"], "ended");
    assert_eq!(evidence["reason"], "closed");
    assert_eq!(evidence["session_id"], session_id.to_string());
    assert!(evidence.get("input").is_none() && evidence.get("output").is_none());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn signed_in_terminal_requires_a_fresh_offered_account_and_approved_attachment() {
    use axum::http::{header, StatusCode};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    async fn admission(
        server: &TestServer,
        admin: &Browser,
        live: &mut RawAgent,
        device: Uuid,
    ) -> (String, bool) {
        let check = format!("/devices/{device}/background-terminal/check");
        let (_, response) = tokio::join!(report_policy(live), admin.post(server, &check, &[]));
        assert_eq!(response.status, StatusCode::OK);
        let secret = extract(&response.body, r#"name="admission" value="([^"]+)""#).unwrap();
        (secret, response.body.contains(r#"value="signed_in_user""#))
    }

    fn browser_request(server: &TestServer, admin: &Browser, room: &str) -> impl IntoClientRequest {
        let mut request = format!("ws://{}{room}/ws", server.addr)
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::COOKIE, admin.cookie.parse().unwrap());
        request
            .headers_mut()
            .insert(header::ORIGIN, server.url().parse().unwrap());
        request
    }

    async fn attach(server: &TestServer, admin: &Browser, room: &str) -> Ws {
        let (mut socket, _) =
            tokio_tungstenite::connect_async(browser_request(server, admin, room))
                .await
                .unwrap();
        send_json(
            &mut socket,
            json!({"type":"attach","csrf":admin.csrf,"offset":0}),
        )
        .await;
        socket
    }

    async fn open(
        server: &TestServer,
        admin: &Browser,
        live: &mut RawAgent,
        device: Uuid,
    ) -> (String, Ws, Uuid, Uuid) {
        let (secret, signed_in_offered) = admission(server, admin, live, device).await;
        assert!(signed_in_offered);
        let path = format!("/devices/{device}/background-terminal/admission");
        let invalid = [
            ("admission", secret.as_str()),
            ("start_terminal", "1"),
            ("account", "administrator"),
        ];
        assert_eq!(
            admin.post(server, &path, &invalid).await.status,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let fields = [
            ("admission", secret.as_str()),
            ("start_terminal", "1"),
            ("account", "signed_in_user"),
        ];
        let (_, opened) = tokio::join!(report_policy(live), admin.post(server, &path, &fields));
        assert_eq!(opened.status, StatusCode::SEE_OTHER, "{}", opened.body);
        let room = opened.location();
        let page = admin.get(server, &room).await;
        assert!(page
            .body
            .contains(r#"data-terminal-account="signed_in_user""#));
        let socket = attach(server, admin, &room).await;
        let ServerMsg::BackgroundTerminal {
            session_id,
            command:
                TerminalCommand::Open {
                    attachment,
                    account: TerminalAccount::SignedInUser,
                    requested_by: Some(name),
                },
        } = next_terminal(live).await
        else {
            panic!("expected signed-in-user request with authenticated technician display name");
        };
        assert!(!name.is_empty());
        (room, socket, session_id, attachment)
    }

    async fn assert_idle(live: &mut RawAgent) {
        assert!(
            tokio::time::timeout(Duration::from_millis(150), live.ws.next())
                .await
                .is_err(),
            "agent unexpectedly received a command",
        );
    }

    async fn approved(live: &mut RawAgent, session_id: Uuid, attachment: Uuid) {
        let challenge = Uuid::new_v4();
        live.send(&AgentMsg::BackgroundTerminal {
            session_id,
            event: TerminalEvent::ConsentGranted {
                attachment,
                challenge,
            },
        })
        .await;
        assert_eq!(
            next_terminal(live).await,
            ServerMsg::BackgroundTerminal {
                session_id,
                command: TerminalCommand::ConfirmConsent {
                    attachment,
                    challenge
                },
            }
        );
        live.send(&AgentMsg::BackgroundTerminal {
            session_id,
            event: TerminalEvent::ConsentGranted {
                attachment,
                challenge,
            },
        })
        .await;
        assert_idle(live).await;
    }

    async fn assert_closed(
        live: &mut RawAgent,
        session_id: Uuid,
        attachment: Uuid,
        reason: TerminalEndReason,
    ) {
        assert_eq!(
            next_terminal(live).await,
            ServerMsg::BackgroundTerminal {
                session_id,
                command: TerminalCommand::Close { attachment, reason },
            }
        );
    }

    async fn confirm_closed(
        socket: &mut Ws,
        live: &mut RawAgent,
        session_id: Uuid,
        attachment: Uuid,
        reason: TerminalEndReason,
    ) {
        live.send(&AgentMsg::BackgroundTerminal {
            session_id,
            event: TerminalEvent::Ended { attachment, reason },
        })
        .await;
        let mut response = receive_json(socket).await;
        if response["type"] == "termination_pending" {
            response = receive_json(socket).await;
        }
        assert_eq!(response["type"], "ended");
        let final_frame = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .unwrap();
        assert!(matches!(
            final_frame,
            None | Some(Ok(Message::Close(_))) | Some(Err(_))
        ));
    }

    let server = start_fresh().await;
    let (admin, _, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let base_capabilities = &[CAP_BACKGROUND_TERMINAL_POLICY, CAP_BACKGROUND_TERMINAL];
    let mut old =
        RawAgent::authenticate_with_capabilities(&server, &agent, false, base_capabilities).await;
    wait_connected(&server, device).await;
    let (unoffered, signed_in_offered) = admission(&server, &admin, &mut old, device).await;
    assert!(!signed_in_offered);

    let old_connection = server.state.registry.current_conn(device).unwrap();
    let signed_in_capabilities = &[
        CAP_BACKGROUND_TERMINAL_POLICY,
        CAP_BACKGROUND_TERMINAL,
        CAP_SIGNED_IN_TERMINAL,
    ];
    let mut live =
        RawAgent::authenticate_with_capabilities(&server, &agent, false, signed_in_capabilities)
            .await;
    wait_for("replacement capability", Duration::from_secs(5), || async {
        server
            .state
            .registry
            .current_conn(device)
            .is_some_and(|current| current != old_connection)
    })
    .await;
    let path = format!("/devices/{device}/background-terminal/admission");
    let forged = [
        ("admission", unoffered.as_str()),
        ("start_terminal", "1"),
        ("account", "signed_in_user"),
    ];
    assert_eq!(
        admin.post(&server, &path, &forged).await.status,
        StatusCode::CONFLICT
    );
    assert_idle(&mut live).await;

    // Ready alone cannot replace the attachment-specific consent exchange.
    let (_, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::Ready {
            attachment,
            account: TerminalAccount::SignedInUser,
            offset: 0,
        },
    })
    .await;
    assert_closed(&mut live, id, attachment, TerminalEndReason::Unavailable).await;
    confirm_closed(
        &mut socket,
        &mut live,
        id,
        attachment,
        TerminalEndReason::Unavailable,
    )
    .await;

    // Endpoint approval still does not authorize a different execution account.
    let (_, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    approved(&mut live, id, attachment).await;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::Ready {
            attachment,
            account: TerminalAccount::LocalSystem,
            offset: 0,
        },
    })
    .await;
    assert_closed(&mut live, id, attachment, TerminalEndReason::Unavailable).await;
    confirm_closed(
        &mut socket,
        &mut live,
        id,
        attachment,
        TerminalEndReason::Unavailable,
    )
    .await;

    // A deferred audit constraint rejects COMMIT after the insert succeeded.
    // The device must receive Close without ever receiving ConfirmConsent.
    sqlx::query(
        "CREATE FUNCTION refuse_terminal_consent_commit() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture refused commit'; END $$",
    )
    .execute(&server.state.db)
    .await
    .unwrap();
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER refuse_terminal_consent_commit
         AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED
         FOR EACH ROW WHEN (NEW.action = 'device.background_terminal.consent_granted')
         EXECUTE FUNCTION refuse_terminal_consent_commit()",
    )
    .execute(&server.state.db)
    .await
    .unwrap();
    let (_, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::ConsentGranted {
            attachment,
            challenge: Uuid::new_v4(),
        },
    })
    .await;
    assert_closed(&mut live, id, attachment, TerminalEndReason::Unavailable).await;
    confirm_closed(
        &mut socket,
        &mut live,
        id,
        attachment,
        TerminalEndReason::Unavailable,
    )
    .await;
    sqlx::query("DROP TRIGGER refuse_terminal_consent_commit ON audit_events")
        .execute(&server.state.db)
        .await
        .unwrap();

    let (room, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    let status_path = format!("{room}/status");
    wait_for("pending consent status", Duration::from_secs(3), || async {
        let status = admin.get(&server, &status_path).await;
        serde_json::from_str::<Value>(&status.body).is_ok_and(|status| {
            status["state"] == "starting" && status["account"] == "signed_in_user"
        })
    })
    .await;
    let Some(Ok(Message::Ping(ping))) = tokio::time::timeout(Duration::from_secs(8), socket.next())
        .await
        .expect("pre-approval browser heartbeat")
    else {
        panic!("expected Ping while waiting for local approval");
    };
    let before_ready = Uuid::from_slice(&ping).expect("browser heartbeat nonce");
    assert_ne!(
        before_ready, attachment,
        "Ping exposed Ready's writable attachment"
    );
    socket.send(Message::Pong(ping)).await.unwrap();
    send_json(
        &mut socket,
        json!({"type":"input","sequence":1,"data":"early fixture bytes"}),
    )
    .await;
    send_json(
        &mut socket,
        json!({"type":"input","attachment":before_ready,"sequence":1,"data":"queued with Ping nonce"}),
    )
    .await;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::ConsentGranted {
            attachment: Uuid::new_v4(),
            challenge: Uuid::new_v4(),
        },
    })
    .await;
    assert_idle(&mut live).await;
    approved(&mut live, id, attachment).await;
    let status = admin.get(&server, &status_path).await;
    assert_eq!(
        serde_json::from_str::<Value>(&status.body).unwrap()["state"],
        "starting"
    );
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::Ready {
            attachment,
            account: TerminalAccount::SignedInUser,
            offset: 0,
        },
    })
    .await;
    assert_eq!(receive_json(&mut socket).await["type"], "ready");
    send_json(
        &mut socket,
        json!({"type":"input","attachment":before_ready,"sequence":1,"data":"wrong attachment"}),
    )
    .await;
    assert_idle(&mut live).await;
    send_json(
        &mut socket,
        json!({"type":"input","attachment":attachment,"sequence":1,"data":"fixture"}),
    )
    .await;
    assert_eq!(
        next_terminal(&mut live).await,
        ServerMsg::BackgroundTerminal {
            session_id: id,
            command: TerminalCommand::Input {
                attachment,
                sequence: 1,
                data: "fixture".into()
            },
        }
    );
    send_json(&mut socket, json!({"type":"close"})).await;
    assert_closed(&mut live, id, attachment, TerminalEndReason::Closed).await;
    confirm_closed(
        &mut socket,
        &mut live,
        id,
        attachment,
        TerminalEndReason::Closed,
    )
    .await;

    // Loss before Ready cancels the local approval request. A new browser
    // attachment to the same room cannot cause either Resume or ConfirmConsent.
    let (room, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    socket.close(None).await.unwrap();
    assert_closed(&mut live, id, attachment, TerminalEndReason::Closed).await;
    let mut refused = attach(&server, &admin, &room).await;
    let refused = tokio::time::timeout(Duration::from_secs(3), refused.next())
        .await
        .unwrap();
    assert!(matches!(
        refused,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::ConsentGranted {
            attachment,
            challenge: Uuid::new_v4(),
        },
    })
    .await;
    assert_idle(&mut live).await;
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::Ended {
            attachment,
            reason: TerminalEndReason::Closed,
        },
    })
    .await;
    wait_for("closed room released", Duration::from_secs(3), || async {
        admin.get(&server, &room).await.status == StatusCode::NOT_FOUND
    })
    .await;

    // Supersede the enrolled socket while processing the old Ready waits
    // on the actor's row lock. The new connection can receive cancellation
    // but the stale Ready must never make this browser writable.
    let (_, mut socket, id, attachment) = open(&server, &admin, &mut live, device).await;
    approved(&mut live, id, attachment).await;
    let mut held = server.state.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE email = $1 FOR UPDATE")
        .bind(ADMIN_EMAIL)
        .execute(&mut *held)
        .await
        .unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *held)
        .await
        .unwrap();
    live.send(&AgentMsg::BackgroundTerminal {
        session_id: id,
        event: TerminalEvent::Ready {
            attachment,
            account: TerminalAccount::SignedInUser,
            offset: 0,
        },
    })
    .await;
    wait_for(
        "Ready waits for actor authorization",
        Duration::from_secs(2),
        || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
              WHERE $1 = ANY(pg_blocking_pids(pid)) AND query LIKE 'SELECT u.role FROM users%')",
            )
            .bind(blocker)
            .fetch_one(&server.state.db)
            .await
            .unwrap()
        },
    )
    .await;
    use flyw8t_server::registry::{Conn, Registry};
    let (replacement_tx, mut replacement_rx) = tokio::sync::mpsc::channel(4);
    let conn = Conn {
        conn_id: Uuid::new_v4(),
        seq: Registry::next_seq(),
        since: OffsetDateTime::now_utc(),
        tx: replacement_tx,
        close: tokio_util::sync::CancellationToken::new(),
        physical_console_check: false,
        capabilities: signed_in_capabilities
            .iter()
            .map(|name| (*name).into())
            .collect(),
    };
    assert!(server.state.registry.register(device, conn));
    held.rollback().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), replacement_rx.recv())
            .await
            .unwrap(),
        Some(ServerMsg::BackgroundTerminal {
            session_id: id,
            command: TerminalCommand::Close {
                attachment,
                reason: TerminalEndReason::Closed
            },
        }),
    );
    assert_eq!(
        receive_json(&mut socket).await["type"],
        "termination_pending"
    );
    socket.close(None).await.unwrap();
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn update_preflight_observes_current_fleet_policy_without_replacing_the_live_agent() {
    use flyw8t_agent::{connection::observe_update_policy, AgentConfig};
    use flyw8t_protocol::agent_update::Release;

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let _live = RawAgent::authenticate(&server, &agent).await;
    wait_connected(&server, agent.device_id).await;
    let live_session = server.state.registry.current_conn(agent.device_id).unwrap();
    let cfg = AgentConfig::load(agent.dir.path()).unwrap();
    let candidate = Release::from_artifact("0.3.1".into(), b"synthetic device claim").unwrap();

    assert_eq!(
        observe_update_policy(&cfg, candidate.clone())
            .await
            .unwrap(),
        AgentUpdatePolicy::Enabled,
    );
    let mut opt_out = server.state.db.begin().await.unwrap();
    sqlx::query("UPDATE devices SET agent_updates_opt_out = true WHERE id = $1")
        .bind(agent.device_id)
        .execute(&mut *opt_out)
        .await
        .unwrap();
    let writer: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *opt_out)
        .await
        .unwrap();
    let (observed, ()) = tokio::join!(observe_update_policy(&cfg, candidate.clone()), async {
        wait_for(
            "update preflight waiting for the device opt-out",
            Duration::from_secs(5),
            || async {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                         WHERE datname = current_database()
                           AND $1 = ANY(pg_blocking_pids(pid))
                    )",
                )
                .bind(writer)
                .fetch_one(&server.state.db)
                .await
                .unwrap()
            },
        )
        .await;
        opt_out.commit().await.unwrap();
    });
    assert_eq!(observed.unwrap(), AgentUpdatePolicy::DeviceOptedOut);
    sqlx::query("UPDATE organizations SET automatic_agent_updates = false WHERE id = $1")
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    assert_eq!(
        observe_update_policy(&cfg, candidate.clone())
            .await
            .unwrap(),
        AgentUpdatePolicy::OrganizationPaused,
    );

    let key = DeviceKey::load(&cfg.key_path()).unwrap();
    let mut probe = RawAgent::connect(&server).await;
    let signature = key.sign_b64(&auth::agent_update_policy_message(
        &probe.nonce,
        agent.device_id,
        &candidate,
    ));
    let request = AgentMsg::AgentUpdatePolicyRequest {
        protocol_version: PROTOCOL_VERSION,
        device_id: agent.device_id,
        signature: signature.clone(),
        candidate: candidate.clone(),
    };
    let mut tampered = candidate.clone();
    tampered.version = "0.3.2".into();
    probe
        .send(&AgentMsg::AgentUpdatePolicyRequest {
            protocol_version: PROTOCOL_VERSION,
            device_id: agent.device_id,
            signature,
            candidate: tampered,
        })
        .await;
    assert!(matches!(
        next(&mut probe.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::AuthFailed,
            ..
        }
    ));
    let mut replay = RawAgent::connect(&server).await;
    replay.send(&request).await;
    assert!(matches!(
        next(&mut replay.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::AuthFailed,
            ..
        }
    ));

    assert_eq!(
        server.state.registry.current_conn(agent.device_id),
        Some(live_session)
    );
    sqlx::query("UPDATE device_credentials SET revoked_at = now() WHERE device_id = $1")
        .bind(agent.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let error = observe_update_policy(&cfg, candidate.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref(),
        Some(flyw8t_agent::Fatal::Revoked(_))
    ));

    let evidence: Vec<(String, serde_json::Value, serde_json::Value)> = sqlx::query_as(
        "SELECT outcome, detail->'policy', detail->'device_reported_candidate'
           FROM audit_events
          WHERE action = 'device.agent_update_preflight' AND organization_id = $1
            AND target_type = 'device' AND actor_id = $2 AND target_id = $2
          ORDER BY id",
    )
    .bind(org)
    .bind(agent.device_id)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    let claimed = serde_json::to_value(&candidate).unwrap();
    assert_eq!(
        evidence,
        [
            (
                "success".into(),
                serde_json::json!("enabled"),
                claimed.clone()
            ),
            (
                "denied".into(),
                serde_json::json!("device_opted_out"),
                claimed.clone()
            ),
            (
                "denied".into(),
                serde_json::json!("organization_paused"),
                claimed
            ),
        ]
    );
    let activity = admin
        .get(&server, &format!("/devices/{}/activity", agent.device_id))
        .await;
    assert_eq!(activity.status, axum::http::StatusCode::OK);
    assert!(activity
        .body
        .contains("Fleet policy allowed the update preflight"));
    assert!(activity
        .body
        .contains("Update preflight blocked by device opt-out"));
    assert!(activity
        .body
        .contains("Update preflight blocked by organization policy"));
    assert_eq!(
        activity
            .body
            .matches("Agent reported candidate version 0.3.1")
            .count(),
        3
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn physical_console_check_uses_the_enrolled_connection_and_audits_the_reply() {
    use axum::http::StatusCode;
    use flyw8t_protocol::PhysicalConsoleState;

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    // The test runs on Linux too. Set only the display fact that selects the Windows UI.
    sqlx::query("UPDATE devices SET os_family='windows' WHERE id=$1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let path = format!("/devices/{device}/physical-console/check");
    let other_org = admin.create_org(&server, "Outside the pilot").await;
    let added = admin
        .post(
            &server,
            "/admin/users",
            &[
                ("email", "other@example.test"),
                ("display_name", "Other technician"),
                ("password", "example-password-123"),
                ("role", "technician"),
                ("org", &other_org.to_string()),
            ],
        )
        .await;
    assert_eq!(added.status, StatusCode::SEE_OTHER);
    let outsider = server
        .login("other@example.test", "example-password-123")
        .await;
    assert_eq!(
        outsider.post(&server, &path, &[]).await.status,
        StatusCode::NOT_FOUND
    );
    // A CSRF-less POST must fail even for the administrator.
    let invalid = axum::http::Request::post(&path)
        .header(axum::http::header::COOKIE, &admin.cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(server.request(invalid).await.status, StatusCode::FORBIDDEN);

    let legacy = RawAgent::authenticate(&server, &agent).await;
    wait_connected(&server, device).await;
    let legacy_connection = server.state.registry.current_conn(device).unwrap();
    let response = admin.post(&server, &path, &[]).await;
    assert_eq!(response.status, StatusCode::OK);
    let mut current = RawAgent::authenticate_with_capabilities(&server, &agent, true, &[]).await;
    wait_for(
        "the new console-capable connection",
        Duration::from_secs(10),
        || async {
            server
                .state
                .registry
                .current_conn(device)
                .is_some_and(|id| id != legacy_connection)
        },
    )
    .await;
    drop(legacy);
    current
        .send(&AgentMsg::PhysicalConsoleStatus {
            request_id: Uuid::new_v4(),
            state: PhysicalConsoleState::NoConsole,
        })
        .await;
    let (_, served) = tokio::join!(
        async {
            let ServerMsg::CheckPhysicalConsole { request_id } = next(&mut current.ws).await else {
                panic!("expected a physical console check")
            };
            // A delayed reply from another request must not satisfy this request.
            current
                .send(&AgentMsg::PhysicalConsoleStatus {
                    request_id: Uuid::new_v4(),
                    state: PhysicalConsoleState::NoConsole,
                })
                .await;
            current
                .send(&AgentMsg::PhysicalConsoleStatus {
                    request_id,
                    state: PhysicalConsoleState::ActiveConsole,
                })
                .await;
            current
                .send(&AgentMsg::PhysicalConsoleStatus {
                    request_id,
                    state: PhysicalConsoleState::NoConsole,
                })
                .await;
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(served.status, StatusCode::OK, "{}", served.body);
    assert!(served.body.contains("signed in"));
    let (_, lost) = tokio::join!(
        async {
            assert!(matches!(
                next(&mut current.ws).await,
                ServerMsg::CheckPhysicalConsole { .. }
            ));
            current.ws.close(None).await.unwrap();
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(lost.status, StatusCode::OK, "{}", lost.body);

    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT detail->>'request_id', COALESCE(detail->>'status','requested')
         FROM audit_events WHERE organization_id=$1 AND target_id=$2
           AND action IN ('device.physical_console.requested','device.physical_console.result') ORDER BY id",
    ).bind(org).bind(device).fetch_all(&server.state.db).await.unwrap();
    assert_eq!(audited.len(), 6);
    assert_eq!(audited[0].0, audited[1].0);
    assert_eq!(audited[2].0, audited[3].0);
    assert_eq!(audited[4].0, audited[5].0);
    assert_ne!(audited[0].0, audited[2].0);
    assert_ne!(audited[2].0, audited[4].0);
    assert_eq!(
        audited
            .iter()
            .map(|(_, outcome)| outcome.as_str())
            .collect::<Vec<_>>(),
        [
            "requested",
            "unsupported",
            "requested",
            "active_console",
            "requested",
            "not_connected",
        ]
    );
    let activity = admin
        .get(&server, &format!("/devices/{device}/activity"))
        .await;
    assert_eq!(activity.status, StatusCode::OK);
    assert_eq!(
        activity
            .body
            .matches("Agent reported a signed-in user at the physical console")
            .count(),
        1
    );
    assert!(activity
        .body
        .contains("Physical console status unconfirmed"));
    assert!(!activity.body.contains("Agent reported no physical console"));
    assert!(!activity.body.contains("Linked screen share connected"));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn physical_console_reply_is_unconfirmed_if_agent_disconnects_during_reauthorization() {
    use axum::http::StatusCode;
    use flyw8t_protocol::PhysicalConsoleState;

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut current = RawAgent::authenticate_with_capabilities(&server, &agent, true, &[]).await;
    wait_connected(&server, device).await;
    let path = format!("/devices/{device}/physical-console/check");

    let (request_id, served) = tokio::join!(
        async {
            let ServerMsg::CheckPhysicalConsole { request_id } = next(&mut current.ws).await else {
                panic!("expected a physical console check");
            };
            // The request has already been authorized and sent. Hold the device row only
            // for the second authorization, which runs after the registry accepts the reply.
            let mut blocker = server.state.db.begin().await.unwrap();
            sqlx::query("SELECT id FROM devices WHERE id = $1 FOR UPDATE")
                .bind(device)
                .fetch_one(&mut *blocker)
                .await
                .unwrap();
            let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *blocker)
                .await
                .unwrap();
            current
                .send(&AgentMsg::PhysicalConsoleStatus {
                    request_id,
                    state: PhysicalConsoleState::ActiveConsole,
                })
                .await;
            wait_for(
                "the accepted reply to reach the locked device authorization query",
                Duration::from_secs(10),
                || async {
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (
                             SELECT 1 FROM pg_stat_activity
                              WHERE datname = current_database()
                                AND query LIKE 'SELECT d.organization_id, COALESCE(d.display_name, d.hostname)%'
                                AND $1 = ANY(pg_blocking_pids(pid))
                         )",
                    )
                    .bind(blocker_pid)
                    .fetch_one(&server.state.db)
                    .await
                    .unwrap()
                },
            )
            .await;

            current.ws.close(None).await.unwrap();
            wait_for(
                "the reporting agent to unregister before the authorization query can finish",
                Duration::from_secs(10),
                || async { server.state.registry.current_conn(device).is_none() },
            )
            .await;
            blocker.rollback().await.unwrap();
            request_id
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(served.status, StatusCode::OK, "{}", served.body);
    let audited: Vec<(String, String)> = sqlx::query_as(
        "SELECT detail->>'status', outcome FROM audit_events
          WHERE organization_id = $1 AND target_id = $2
            AND action = 'device.physical_console.result' AND detail->>'request_id' = $3",
    )
    .bind(org)
    .bind(device)
    .bind(request_id.to_string())
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(audited, [("not_connected".into(), "failed".into())]);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn background_terminal_policy_is_scoped_live_and_audited() {
    use axum::http::StatusCode;
    use flyw8t_protocol::messages::{BackgroundTerminalPolicy, CAP_BACKGROUND_TERMINAL_POLICY};
    use flyw8t_protocol::PhysicalConsoleState;

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let path = format!("/devices/{device}/background-terminal/check");
    for (email, role, member_org, expected) in [
        (
            "reader@example.test",
            "readonly",
            org,
            StatusCode::FORBIDDEN,
        ),
        (
            "other@example.test",
            "technician",
            admin.create_org(&server, "Outside the pilot").await,
            StatusCode::NOT_FOUND,
        ),
    ] {
        let added = admin
            .post(
                &server,
                "/admin/users",
                &[
                    ("email", email),
                    ("display_name", "Test user"),
                    ("password", "example-password-123"),
                    ("role", role),
                    ("org", &member_org.to_string()),
                ],
            )
            .await;
        assert_eq!(added.status, StatusCode::SEE_OTHER);
        let user = server.login(email, "example-password-123").await;
        assert_eq!(user.post(&server, &path, &[]).await.status, expected);
    }

    let invalid = axum::http::Request::post(&path)
        .header(axum::http::header::COOKIE, &admin.cookie)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(server.request(invalid).await.status, StatusCode::FORBIDDEN);

    let legacy = RawAgent::authenticate(&server, &agent).await;
    wait_connected(&server, device).await;
    let legacy_connection = server.state.registry.current_conn(device).unwrap();
    let response = admin.post(&server, &path, &[]).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response
        .body
        .contains("does not report local terminal policy"));

    let capabilities = &[CAP_BACKGROUND_TERMINAL_POLICY];
    let mut current =
        RawAgent::authenticate_with_capabilities(&server, &agent, true, capabilities).await;
    wait_for("policy-capable agent", Duration::from_secs(10), || async {
        server
            .state
            .registry
            .current_conn(device)
            .is_some_and(|id| {
                id != legacy_connection
                    && server
                        .state
                        .registry
                        .has_capability(device, id, capabilities[0])
            })
    })
    .await;
    drop(legacy);

    let page = admin.get(&server, &format!("/devices/{device}")).await;
    let section = page.body.find("id=\"device-connection-options\"").unwrap();
    let button = page.body.find("Terminal</button>").unwrap();
    let details = page.body.find("desktop-link-help").unwrap();
    assert!(section < button && button < details);
    assert!(page.body.contains(&format!("action=\"{path}\"")));

    let (request, served) = tokio::join!(
        async {
            let ServerMsg::CheckBackgroundTerminalPolicy { request_id } =
                next(&mut current.ws).await
            else {
                panic!("expected a background terminal policy check");
            };
            current
                .send(&AgentMsg::PhysicalConsoleStatus {
                    request_id,
                    state: PhysicalConsoleState::ActiveConsole,
                })
                .await;
            current
                .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                    request_id: Uuid::new_v4(),
                    policy: BackgroundTerminalPolicy::Disabled,
                    agent_account: Some(WindowsExecutionAccount::NetworkService),
                })
                .await;
            current
                .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                    request_id,
                    policy: BackgroundTerminalPolicy::Enabled,
                    agent_account: Some(WindowsExecutionAccount::LocalSystem),
                })
                .await;
            request_id
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(served.status, StatusCode::OK);
    assert!(served.body.contains("Local policy is enabled"));
    let original = server.state.registry.current_conn(device).unwrap();
    assert!(served.body.contains("Current agent account"));
    assert!(served.body.contains("LocalSystem (NT AUTHORITY\\SYSTEM)"));
    assert!(!served.body.contains("Network Service"));

    let (mut replacement, served) = tokio::join!(
        async {
            assert!(matches!(
                next(&mut current.ws).await,
                ServerMsg::CheckBackgroundTerminalPolicy { .. }
            ));
            RawAgent::authenticate_with_capabilities(&server, &agent, true, capabilities).await
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(served.status, StatusCode::OK);
    assert!(served.body.contains("disconnected or reconnected"));
    assert_ne!(server.state.registry.current_conn(device), Some(original));
    drop(current);

    let (_, served) = tokio::join!(
        async {
            let ServerMsg::CheckBackgroundTerminalPolicy { request_id } =
                next(&mut replacement.ws).await
            else {
                panic!("expected a new policy check after reconnect");
            };
            replacement
                .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                    request_id: request,
                    policy: BackgroundTerminalPolicy::Enabled,
                    agent_account: Some(WindowsExecutionAccount::LocalSystem),
                })
                .await;
            replacement
                .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                    request_id,
                    policy: BackgroundTerminalPolicy::Disabled,
                    agent_account: None,
                })
                .await;
        },
        admin.post(&server, &path, &[])
    );
    assert_eq!(served.status, StatusCode::OK);
    assert!(served.body.contains("Local policy is disabled"));
    assert!(!served.body.contains("Current agent account"));

    let audit: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT detail->>'request_id', COALESCE(detail->>'status', 'requested'), detail->>'connection',
                detail->>'agent_account'
         FROM audit_events
         WHERE organization_id = $1 AND target_id = $2
           AND action IN ('device.background_terminal_policy.requested', 'device.background_terminal_policy.result')
         ORDER BY id",
    )
    .bind(org)
    .bind(device)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        audit
            .iter()
            .map(|(_, status, ..)| status.as_str())
            .collect::<Vec<_>>(),
        [
            "requested",
            "unsupported",
            "requested",
            "enabled",
            "requested",
            "not_connected",
            "requested",
            "disabled"
        ]
    );
    let (pairs, remainder) = audit.as_chunks::<2>();
    assert!(remainder.is_empty());
    for [requested, observed] in pairs {
        assert_eq!(requested.0, observed.0);
    }
    assert_eq!(audit[3].0, request.to_string());
    assert_eq!(audit[3].2, Some(original.to_string()));
    assert_eq!(audit[3].3.as_deref(), Some("local_system"));
    assert!(audit[7].3.is_none());

    let activity = admin
        .get(&server, &format!("/devices/{device}/activity"))
        .await;
    assert_eq!(activity.status, StatusCode::OK);
    assert!(activity
        .body
        .contains("Background terminal policy check requested"));
    drop(replacement);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn background_terminal_policy_audits_access_revoked_during_check() {
    use axum::http::StatusCode;
    use flyw8t_protocol::messages::{BackgroundTerminalPolicy, CAP_BACKGROUND_TERMINAL_POLICY};

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let email = "policy-technician@example.test";
    let added = admin
        .post(
            &server,
            "/admin/users",
            &[
                ("email", email),
                ("display_name", "Policy technician"),
                ("password", "example-password-123"),
                ("role", "technician"),
                ("org", &org.to_string()),
            ],
        )
        .await;
    assert_eq!(added.status, StatusCode::SEE_OTHER);
    let technician = server.login(email, "example-password-123").await;
    let mut current = RawAgent::authenticate_with_capabilities(
        &server,
        &agent,
        true,
        &[CAP_BACKGROUND_TERMINAL_POLICY],
    )
    .await;
    wait_connected(&server, device).await;

    let path = format!("/devices/{device}/background-terminal/check");
    let (request_id, response) = tokio::join!(
        async {
            let ServerMsg::CheckBackgroundTerminalPolicy { request_id } =
                next(&mut current.ws).await
            else {
                panic!("expected a background terminal policy check");
            };
            let removal = sqlx::query(
                "DELETE FROM user_organizations WHERE organization_id = $1
                 AND user_id = (SELECT id FROM users WHERE email = $2)",
            )
            .bind(org)
            .bind(email)
            .execute(&server.state.db)
            .await
            .unwrap();
            assert_eq!(removal.rows_affected(), 1);
            current
                .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                    request_id,
                    policy: BackgroundTerminalPolicy::Enabled,
                    agent_account: Some(WindowsExecutionAccount::LocalSystem),
                })
                .await;
            request_id
        },
        technician.post(&server, &path, &[])
    );
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert!(!response.body.contains("Local policy is enabled"));
    assert!(!response.body.contains("Current agent account"));

    let events: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT action, outcome, detail FROM audit_events
         WHERE organization_id = $1 AND target_id = $2 AND actor_label = $3
           AND action IN ('device.background_terminal_policy.requested', 'device.background_terminal_policy.result')
         ORDER BY id",
    )
    .bind(org)
    .bind(device)
    .bind(email)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            (
                "device.background_terminal_policy.requested".into(),
                "success".into(),
                serde_json::json!({"request_id": request_id})
            ),
            (
                "device.background_terminal_policy.result".into(),
                "denied".into(),
                serde_json::json!({"request_id": request_id, "status": "access_changed"})
            )
        ]
    );
    drop(current);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn terminal_confirmation_is_single_use_and_rechecks_the_same_browser_and_agent() {
    use axum::http::{header, StatusCode};
    use flyw8t_protocol::messages::{
        BackgroundTerminalPolicy as Policy, CAP_BACKGROUND_TERMINAL_POLICY,
    };

    async fn reply(agent: &mut RawAgent, policy: Policy) -> Uuid {
        let ServerMsg::CheckBackgroundTerminalPolicy { request_id } = next(&mut agent.ws).await
        else {
            panic!("expected a background terminal policy request");
        };
        agent
            .send(&AgentMsg::BackgroundTerminalPolicyStatus {
                request_id,
                policy,
                agent_account: None,
            })
            .await;
        request_id
    }

    let server = start_fresh().await;
    let (admin, org, agent) = enrolled(&server).await;
    let device = agent.device_id;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let same_user = server.login(ADMIN_EMAIL, ADMIN_PASSWORD).await;
    let capabilities = &[CAP_BACKGROUND_TERMINAL_POLICY];
    let mut live =
        RawAgent::authenticate_with_capabilities(&server, &agent, true, capabilities).await;
    wait_connected(&server, device).await;
    let previous = server.state.registry.current_conn(device).unwrap();
    let check = format!("/devices/{device}/background-terminal/check");
    let confirm = format!("/devices/{device}/background-terminal/admission");
    let token_from = |html: &str| extract(html, r#"name="admission" value="([^"]+)""#).unwrap();

    let (_, disabled) = tokio::join!(
        reply(&mut live, Policy::Disabled),
        admin.post(&server, &check, &[]),
    );
    assert_eq!(disabled.status, StatusCode::OK);
    assert!(!disabled.body.contains("Verify session access"));
    let (policy_check, initial) = tokio::join!(
        reply(&mut live, Policy::Enabled),
        admin.post(&server, &check, &[]),
    );
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.headers[header::CACHE_CONTROL], "no-store");
    assert!(initial.body.contains("Verify session access"));
    let secret = token_from(&initial.body);
    let fields = [("admission", secret.as_str())];
    let missing_csrf = axum::http::Request::post(&confirm)
        .header(header::COOKIE, &admin.cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(format!("admission={secret}")))
        .unwrap();
    assert_eq!(
        server.request(missing_csrf).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        same_user.post(&server, &confirm, &fields).await.status,
        StatusCode::NOT_FOUND
    );
    let other_device = format!("/devices/{}/background-terminal/admission", Uuid::new_v4());
    assert_eq!(
        admin.post(&server, &other_device, &fields).await.status,
        StatusCode::NOT_FOUND
    );
    let (attempt, confirmed) = tokio::join!(
        reply(&mut live, Policy::Enabled),
        admin.post(&server, &confirm, &fields),
    );
    assert_ne!(attempt, policy_check);
    assert_eq!(confirmed.status, StatusCode::OK);
    assert!(confirmed.body.contains("Technician access verified."));
    assert!(!confirmed.body.contains("Verify session access"));
    assert_eq!(
        admin.post(&server, &confirm, &fields).await.status,
        StatusCode::NOT_FOUND
    );

    let (_, ready) = tokio::join!(
        reply(&mut live, Policy::Enabled),
        admin.post(&server, &check, &[])
    );
    let declined_secret = token_from(&ready.body);
    let fields = [("admission", declined_secret.as_str())];
    let (_, denied) = tokio::join!(
        reply(&mut live, Policy::Disabled),
        admin.post(&server, &confirm, &fields)
    );
    assert!(denied.body.contains("Local policy is disabled."));
    assert!(!denied.body.contains("Technician access verified."));

    let (_, ready) = tokio::join!(
        reply(&mut live, Policy::Enabled),
        admin.post(&server, &check, &[])
    );
    let stale_secret = token_from(&ready.body);
    let mut replacement =
        RawAgent::authenticate_with_capabilities(&server, &agent, true, capabilities).await;
    wait_for("replacement agent", Duration::from_secs(10), || async {
        server
            .state
            .registry
            .current_conn(device)
            .is_some_and(|connection| connection != previous)
    })
    .await;
    let stale = admin
        .post(&server, &confirm, &[("admission", &stale_secret)])
        .await;
    assert!(stale.body.contains("disconnected or reconnected"));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), next(&mut replacement.ws))
            .await
            .is_err()
    );

    let recorded: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT outcome, detail FROM audit_events WHERE organization_id = $1 AND target_id = $2
           AND action = 'device.background_terminal_admission.result' ORDER BY id",
    )
    .bind(org)
    .bind(device)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded[0],
        (
            "success".into(),
            serde_json::json!({
                "request_id": attempt, "policy_check_id": policy_check, "status": "enabled", "connection": previous
            })
        )
    );
    assert_eq!(recorded[1].0, "denied");
    assert_eq!(recorded[1].1["status"], "disabled");
    assert_eq!(recorded[2].0, "failed");
    assert_eq!(recorded[2].1["status"], "not_connected");
    let activity = admin
        .get(&server, &format!("/devices/{device}/activity"))
        .await;
    assert!(activity
        .body
        .contains("Background terminal access confirmation recorded"));
    assert!(activity
        .body
        .contains("Agent reported background terminal policy enabled"));
    assert!(activity
        .body
        .contains("Agent reported background terminal policy disabled"));
    assert!(!activity.body.contains(&secret));
    drop(live);
    drop(replacement);
    server.stop().await;
}

fn finished_exit0(text: &str) -> JobPhase {
    JobPhase::Finished(Box::new(Finished {
        outcome: ExecOutcome::Exited { code: 0 },
        started_at: Some(OffsetDateTime::now_utc()),
        finished_at: OffsetDateTime::now_utc(),
        stdout: Some(CapturedStream {
            data: text.into(),
            total_bytes: text.len() as u64,
            truncated: false,
        }),
        stderr: None,
        structured: None,
    }))
}

/// AT-23: accepted, then silent past timeout + grace -> outcome unknown; a late final report
/// resolves it, and says it was late.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn silent_device_becomes_unknown_then_late_result_resolves() {
    let server = start_fresh().await;
    let (admin, _org, agent) = enrolled(&server).await;
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    let r = admin
        .post(
            &server,
            &format!("/devices/{}/jobs", agent.device_id),
            &[("action", "net.ipconfig")],
        )
        .await;
    let job: Uuid = extract(&r.location(), r"/jobs/([0-9a-f-]{36})")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(raw.expect_offer().await, job);
    raw.report(job, JobPhase::Accepted).await;
    raw.report(
        job,
        JobPhase::Started {
            at: OffsetDateTime::now_utc(),
        },
    )
    .await;
    wait_state(&server, job, "running", Duration::from_secs(5)).await;
    // Shrink the window instead of waiting 30 s: the deadline is acknowledged_at + timeout + grace.
    sqlx::query("UPDATE jobs SET timeout_secs = 1 WHERE id = $1")
        .bind(job)
        .execute(&server.state.db)
        .await
        .unwrap();
    wait_state(&server, job, "outcome_unknown", Duration::from_secs(10)).await;
    assert!(!admin
        .get(&server, &format!("/jobs/{job}"))
        .await
        .body
        .contains(">Succeeded<"));

    raw.report(job, finished_exit0("Windows IP Configuration"))
        .await;
    let reply = next(&mut raw.ws).await;
    assert!(
        matches!(reply, ServerMsg::ReportAck { job_id } if job_id == job),
        "got {reply:?}"
    );
    assert_eq!(
        job_state(&server, job).await,
        ("completed".into(), "verified".into())
    );
    assert!(event_kinds(&server, job)
        .await
        .contains(&"resolved_late".to_string()));
    server.stop().await;
}

/// AT-25: offered but never acknowledged before the delivery deadline -> outcome unknown,
/// not "expired": the device may have received it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn unacknowledged_delivery_is_unknown_not_expired() {
    let mut cfg = test_config(&fresh_database().await);
    cfg.delivery_window = Duration::from_secs(2);
    let server = start(cfg).await;
    let (admin, _org, agent) = enrolled(&server).await;
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    let r = admin
        .post(
            &server,
            &format!("/devices/{}/jobs", agent.device_id),
            &[("action", "net.ipconfig")],
        )
        .await;
    let job: Uuid = extract(&r.location(), r"/jobs/([0-9a-f-]{36})")
        .unwrap()
        .parse()
        .unwrap();
    raw.expect_offer().await; // received, never acknowledged
    wait_state(&server, job, "outcome_unknown", Duration::from_secs(10)).await;
    server.stop().await;
}

/// AT-24: a device cannot report on another device's job.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn device_cannot_report_another_devices_job() {
    let server = start_fresh().await;
    let (admin, org, victim) = enrolled(&server).await;
    let token = admin.enrollment_token(&server, org, "60", "1").await;
    let attacker = TestAgent::enroll(&server.url(), &token).await.unwrap();
    let r = admin
        .post(
            &server,
            &format!("/devices/{}/jobs", victim.device_id),
            &[("action", "net.ipconfig")],
        )
        .await;
    let job: Uuid = extract(&r.location(), r"/jobs/([0-9a-f-]{36})")
        .unwrap()
        .parse()
        .unwrap();

    let mut raw = RawAgent::authenticate(&server, &attacker).await;
    raw.report(job, finished_exit0("forged")).await;
    raw.report(job, JobPhase::Accepted).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        job_state(&server, job).await.0,
        "queued",
        "foreign report must not move the job"
    );
    let (denied,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE action = 'device.job_report' AND outcome = 'denied' AND actor_id = $1")
        .bind(attacker.device_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(denied, 2);
    server.stop().await;
}

/// AT-27: a signature captured from one connection cannot authenticate another.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn replayed_authentication_is_refused() {
    let server = start_fresh().await;
    let (_admin, _org, agent) = enrolled(&server).await;
    let key = DeviceKey::load(&agent.dir.path().join("device.key")).unwrap();
    let first = RawAgent::connect(&server).await;
    let captured = key.sign_b64(&auth::auth_message(&first.nonce, agent.device_id));

    let mut second = RawAgent::connect(&server).await;
    assert_ne!(first.nonce, second.nonce);
    second
        .send(&AgentMsg::Authenticate {
            protocol_version: PROTOCOL_VERSION,
            device_id: agent.device_id,
            signature: captured,
            agent_version: "x".into(),
            physical_console_check: false,
            capabilities: vec![],
        })
        .await;
    assert!(matches!(
        next(&mut second.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::AuthFailed,
            ..
        }
    ));

    // A valid signature by a different (unregistered) key for this device id also fails.
    let stranger = DeviceKey::generate().unwrap();
    let mut third = RawAgent::connect(&server).await;
    let sig = stranger.sign_b64(&auth::auth_message(&third.nonce, agent.device_id));
    third
        .send(&AgentMsg::Authenticate {
            protocol_version: PROTOCOL_VERSION,
            device_id: agent.device_id,
            signature: sig,
            agent_version: "x".into(),
            physical_console_check: false,
            capabilities: vec![],
        })
        .await;
    assert!(matches!(
        next(&mut third.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::AuthFailed,
            ..
        }
    ));
    assert!(server
        .state
        .registry
        .connected_since(agent.device_id)
        .is_none());
    server.stop().await;
}

/// AT-26: malformed, oversized, or out-of-sequence messages end the connection, and the
/// server keeps serving everyone else.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn hostile_frames_close_the_connection() {
    let server = start_fresh().await;
    let (_admin, _org, agent) = enrolled(&server).await;

    // Garbage instead of a handshake.
    let mut raw = RawAgent::connect(&server).await;
    raw.ws
        .send(Message::text("{\"type\":\"exec\",\"cmd\":\"whoami\"}"))
        .await
        .unwrap();
    assert!(matches!(
        next(&mut raw.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::BadMessage,
            ..
        }
    ));

    // Wrong protocol version.
    let mut raw = RawAgent::connect(&server).await;
    raw.send(&AgentMsg::Authenticate {
        protocol_version: 99,
        device_id: agent.device_id,
        signature: String::new(),
        agent_version: "x".into(),
        physical_console_check: false,
        capabilities: vec![],
    })
    .await;
    assert!(matches!(
        next(&mut raw.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::ProtocolVersion,
            ..
        }
    ));

    // Authenticated, then garbage.
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    raw.ws.send(Message::text("not json")).await.unwrap();
    assert!(matches!(
        next(&mut raw.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::BadMessage,
            ..
        }
    ));

    // Oversized frame (> 1 MiB) is rejected by the transport.
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    let _ = raw
        .ws
        .send(Message::text("x".repeat(2 * 1024 * 1024)))
        .await;
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match raw.ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return true,
                _ => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(closed, "oversized message must close the connection");

    // Still healthy for a well-behaved agent.
    let (stop, task) = agent.connect(&server.url());
    wait_connected(&server, agent.device_id).await;
    stop.cancel();
    task.await.unwrap().unwrap();
    server.stop().await;
}

/// A newer connection for the same device supersedes the older one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn newer_connection_supersedes_older() {
    let server = start_fresh().await;
    let (admin, _org, agent) = enrolled(&server).await;
    let mut old = RawAgent::authenticate_as(&server, &agent, "0.3.0", false, &[]).await;
    wait_connected(&server, agent.device_id).await;
    let mut new = RawAgent::authenticate_as(&server, &agent, "0.3.1", false, &[]).await;
    assert!(matches!(
        next(&mut old.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::Superseded,
            ..
        }
    ));
    assert!(server
        .state
        .registry
        .connected_since(agent.device_id)
        .is_some());
    let activity_path = format!("/devices/{}/activity", agent.device_id);
    let activity = admin.get(&server, &activity_path).await;
    let after = activity
        .body
        .find("Agent reported version 0.3.1")
        .expect("current version must be visible on the authenticated reconnect");
    let before = activity
        .body
        .find("Agent reported version 0.3.0")
        .expect("previous version must remain visible");
    assert!(after < before, "latest connection must appear first");

    let _invalid =
        RawAgent::authenticate_as(&server, &agent, "0.3.1\nforged display", false, &[]).await;
    // Welcome precedes the audit insert. Supersession confirms the replacement registered after it.
    assert!(matches!(
        next(&mut new.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::Superseded,
            ..
        }
    ));
    let activity = admin.get(&server, &activity_path).await;
    assert_eq!(activity.body.matches("Agent authenticated").count(), 3);
    assert!(!activity.body.contains("forged display"));
    server.stop().await;
}

/// A device reports progress on a job the server records as `queued` (e.g. the database was
/// restored from a backup taken before the dispatch committed). The server records the
/// implied dispatch and accepts the evidence instead of rejecting it into a resend loop.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn report_for_job_recorded_as_queued_is_accepted_not_looped() {
    let server = start_fresh().await;
    let (admin, _org, agent) = enrolled(&server).await;
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    let r = admin
        .post(
            &server,
            &format!("/devices/{}/jobs", agent.device_id),
            &[("action", "net.ipconfig")],
        )
        .await;
    let job: Uuid = extract(&r.location(), r"/jobs/([0-9a-f-]{36})")
        .unwrap()
        .parse()
        .unwrap();
    raw.expect_offer().await;
    // Keep the row locked from the edit until the server is waiting to apply the report.
    // Otherwise the sweeper (every 200 ms here) or a late dispatch announcement can find the
    // job `queued` first and dispatch it in the ordinary way, and the report implies nothing.
    let mut edit = server.state.db.begin().await.unwrap();
    sqlx::query("UPDATE jobs SET state = 'queued' WHERE id = $1")
        .bind(job)
        .execute(&mut *edit)
        .await
        .unwrap();
    raw.report(job, finished_exit0("Windows IP Configuration"))
        .await;
    let waiting_since = std::time::Instant::now();
    loop {
        let (waiting,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'
                AND query LIKE '%FROM jobs WHERE id = $1 FOR UPDATE'",
        )
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        if waiting > 0 {
            break;
        }
        assert!(
            waiting_since.elapsed() < Duration::from_secs(15),
            "the report never reached the job's row lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    edit.commit().await.unwrap();
    let reply = next(&mut raw.ws).await;
    assert!(
        matches!(reply, ServerMsg::ReportAck { job_id } if job_id == job),
        "got {reply:?}"
    );
    assert_eq!(
        job_state(&server, job).await,
        ("completed".into(), "verified".into())
    );
    assert!(event_kinds(&server, job)
        .await
        .contains(&"implied_dispatch".to_string()));
    assert!(
        server
            .state
            .registry
            .connected_since(agent.device_id)
            .is_some(),
        "connection survives"
    );
    server.stop().await;
}

/// Review finding 5: a device repeating a final report cannot grow job history without
/// bound, and a burst of messages closes the connection.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn repeated_reports_are_counted_not_logged_and_bursts_are_cut_off() {
    let server = start_fresh().await;
    let (admin, _org, agent) = enrolled(&server).await;
    let mut raw = RawAgent::authenticate(&server, &agent).await;
    let r = admin
        .post(
            &server,
            &format!("/devices/{}/jobs", agent.device_id),
            &[("action", "net.ipconfig")],
        )
        .await;
    let job: Uuid = extract(&r.location(), r"/jobs/([0-9a-f-]{36})")
        .unwrap()
        .parse()
        .unwrap();
    raw.expect_offer().await;
    for i in 0..80 {
        raw.report(job, finished_exit0("Windows IP Configuration"))
            .await;
        if i % 40 == 39 {
            tokio::time::sleep(Duration::from_millis(1100)).await; // stay under the rate limit
        }
    }
    let db = server.state.db.clone();
    wait_for("all reports processed", Duration::from_secs(15), || {
        let db = db.clone();
        async move {
            sqlx::query_as::<_, (i32,)>("SELECT unchanged_reports FROM jobs WHERE id = $1")
                .bind(job)
                .fetch_one(&db)
                .await
                .unwrap()
                .0
                == 79
        }
    })
    .await;
    let (events,): (i64,) = sqlx::query_as("SELECT count(*) FROM job_events WHERE job_id = $1")
        .bind(job)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(events <= 50, "{events} events kept for one job");
    assert_eq!(
        job_state(&server, job).await,
        ("completed".into(), "verified".into())
    );

    // A burst far beyond any healthy agent: refused and closed.
    for _ in 0..300 {
        if raw
            .ws
            .send(Message::text(
                serde_json::to_string(&AgentMsg::Heartbeat {
                    agent_version: "x".into(),
                    uptime_secs: 1,
                    running_jobs: 0,
                })
                .unwrap(),
            ))
            .await
            .is_err()
        {
            break;
        }
    }
    let refused = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match raw.ws.next().await {
                Some(Ok(Message::Text(t))) if t.as_str().contains("rate_limited") => return true,
                None | Some(Err(_)) => return false,
                _ => continue,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(refused, "burst must be refused with RateLimited");
    server.stop().await;
}

/// Review finding 9: a cross-site form post (login CSRF) is refused by Origin.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn cross_origin_posts_are_refused() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    let server = start_fresh().await;
    let (cookie, token) = server.login_token().await;
    let body = form(&[
        ("login_csrf", token.as_str()),
        ("email", ADMIN_EMAIL),
        ("password", ADMIN_PASSWORD),
    ]);
    let req = |origin: &str| {
        Request::post("/login")
            .header(header::COOKIE, &cookie)
            .header(header::HOST, "rmm.example.test")
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.clone()))
            .unwrap()
    };
    assert_eq!(
        server.request(req("https://evil.example")).await.status,
        StatusCode::FORBIDDEN
    );
    // The test server's public URL is http://, so an https:// page on the same host is a
    // different origin.
    assert_eq!(
        server.request(req("https://rmm.example.test")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server.request(req("null")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        server.request(req("http://rmm.example.test")).await.status,
        StatusCode::SEE_OTHER
    );
    server.stop().await;
}

#[test]
fn maskable_art_fits_the_install_safe_zone() {
    let (_, _, bytes) = flyw8t_web::APP_ICONS
        .iter()
        .find(|(name, _, _)| *name == "icon-maskable-512.png")
        .unwrap();
    let mut reader = png::Decoder::new(std::io::Cursor::new(*bytes))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let frame = reader.next_frame(&mut pixels).unwrap();
    assert_eq!((frame.width, frame.height), (512, 512));
    assert_eq!(frame.color_type, png::ColorType::Rgba);
    // Installers may crop everything beyond the centered circle of radius 40%.
    let mut artwork = false;
    let (rgba, remainder) = pixels[..frame.buffer_size()].as_chunks::<4>();
    assert!(remainder.is_empty());
    assert_eq!(rgba.len(), 512 * 512);
    for (i, pixel) in rgba.iter().enumerate() {
        assert_eq!(pixel[3], 255, "transparent mask background");
        if pixel[..3] != [0x12, 0x13, 0x19] {
            artwork = true;
            let x = (i % 512) as f64 - 255.5;
            let y = (i / 512) as f64 - 255.5;
            assert!(x.hypot(y) <= 0.4 * 512., "art outside safe zone at {x},{y}");
        }
    }
    assert!(artwork);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL (FLYW8T_TEST_DATABASE_URL)"]
async fn the_console_is_installable_as_a_mobile_app() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    let server = start_fresh().await;
    let get = |p: &str| Request::get(p).body(Body::empty()).unwrap();
    let m = server.request(get("/manifest.webmanifest")).await;
    assert_eq!(m.status, StatusCode::OK);
    assert_eq!(m.headers[header::CONTENT_TYPE], "application/manifest+json");
    assert_eq!(m.headers[header::CACHE_CONTROL], "max-age=3600");
    let manifest = m.json();
    assert_eq!(manifest["id"], "/");
    assert_eq!(manifest["scope"], "/");
    assert_eq!(manifest["display"], "standalone");
    assert_eq!(manifest["theme_color"], "#121319");
    assert_eq!(manifest["start_url"], "/");
    // Every icon the manifest names is served, with its declared type and, for PNGs, its
    // declared size (read from the PNG header, not trusted from the file name).
    let icons = manifest["icons"].as_array().unwrap();
    assert!(icons
        .iter()
        .any(|icon| icon["src"] == "/static/icons/app.svg"
            && icon["sizes"] == "any"
            && icon["purpose"] == "any"));
    assert!(icons.iter().any(|icon| icon["purpose"] == "maskable"));
    for icon in icons {
        let r = server.request(get(icon["src"].as_str().unwrap())).await;
        assert_eq!(r.status, StatusCode::OK, "{icon}");
        assert_eq!(
            r.headers[header::CONTENT_TYPE],
            icon["type"].as_str().unwrap()
        );
        assert_eq!(r.headers[header::CACHE_CONTROL], "max-age=86400");
    }
    for path in ["/favicon.ico", "/static/icon.svg"] {
        let icon = server.request(get(path)).await;
        assert_eq!(icon.status, StatusCode::OK);
        assert_eq!(icon.headers[header::CONTENT_TYPE], "image/svg+xml");
        assert_eq!(icon.headers[header::CACHE_CONTROL], "max-age=86400");
        assert_eq!(icon.body, flyw8t_web::ICON_SVG);
    }
    for name in ["mark.svg", "wordmark.svg", "wordmark-ink.svg"] {
        let asset = server
            .request(get(&format!("/static/console/{name}")))
            .await;
        assert_eq!(asset.status, StatusCode::OK);
        assert_eq!(asset.headers[header::CONTENT_TYPE], "image/svg+xml");
        assert_eq!(asset.headers[header::CACHE_CONTROL], "no-cache");
        assert!(!asset.body.contains("animation"));
    }
    assert_eq!(
        server.request(get("/static/console/nope.svg")).await.status,
        StatusCode::NOT_FOUND
    );
    // Sizes from the PNG headers (the test client returns bodies as text; read raw bytes).
    // The served bodies come back as text here, so check the embedded PNGs directly.
    for (name, _, bytes) in flyw8t_web::APP_ICONS
        .iter()
        .filter(|(_, t, _)| *t == "image/png")
    {
        assert_eq!(&bytes[1..4], b"PNG", "{name}");
        let w = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        let want = name.trim_end_matches(".png").rsplit('-').next().unwrap();
        let want: u32 = if *name == "apple-touch-icon.png" {
            180
        } else {
            want.parse().unwrap()
        };
        assert_eq!((w, h), (want, want), "{name}");
    }
    assert_eq!(
        server.request(get("/static/icons/nope.png")).await.status,
        StatusCode::NOT_FOUND
    );
    // Every page links the manifest, and the policy lets the browser fetch it.
    let login = server.request(get("/login")).await;
    assert!(login.body.contains(r#"rel="manifest""#));
    let csp = login.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("manifest-src 'self'"), "{csp}");
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL (FLYW8T_TEST_DATABASE_URL)"]
async fn the_client_address_comes_through_a_trusted_proxy_only() {
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use flyw8t_server::client_ip::Cidr;
    // A login token is a cookie and form value only, with nothing held by the server, so one
    // minted by any test server is good for another with the same (insecure) cookie name.
    let token = start_fresh().await;
    let (cookie, csrf) = token.login_token().await;
    token.stop().await;
    let login_as = |email: &'static str, via: &'static str| {
        Request::post("/login")
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("cf-connecting-ip", via)
            .body(Body::from(form(&[
                ("login_csrf", csrf.as_str()),
                ("email", email),
                ("password", "wrong"),
            ])))
            .unwrap()
    };
    let failed_login = |via: &'static str| login_as("nobody@example.test", via);
    let last_ip = |server: &TestServer| {
        let db = server.state.db.clone();
        async move {
            sqlx::query_as::<_, (Option<String>,)>(
                "SELECT client_ip FROM audit_events WHERE action = 'user.login' ORDER BY id DESC LIMIT 1",
            )
            .fetch_one(&db)
            .await
            .unwrap()
            .0
        }
    };

    // Default: no proxy is trusted, so a client cannot pick its own address with a header.
    let server = start_fresh().await;
    server.request(failed_login("198.51.100.7")).await;
    assert_eq!(last_ip(&server).await.as_deref(), Some("127.0.0.1"));
    server.stop().await;

    // Behind a trusted proxy (the test client connects from 127.0.0.1), its header is used.
    let mut cfg = test_config(&fresh_database().await);
    cfg.trusted_proxies = vec![Cidr::parse("127.0.0.0/8").unwrap()];
    let server = start(cfg).await;
    server.request(failed_login("198.51.100.7")).await;
    assert_eq!(last_ip(&server).await.as_deref(), Some("198.51.100.7"));
    // And per-address limits count the real client, not the proxy: one address hitting the
    // limit does not lock out another.
    for _ in 0..25 {
        server.request(failed_login("198.51.100.8")).await;
    }
    // (A different email too: logins are also limited per email.)
    let other = server
        .request(login_as("someone-else@example.test", "198.51.100.9"))
        .await;
    assert_ne!(
        other.status,
        StatusCode::TOO_MANY_REQUESTS,
        "another client is not throttled"
    );
    server.stop().await;
}

#[path = "../../flyw8t-protocol/tests/support/agent_update.rs"]
mod update_fixture;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn approved_update_fetch_binds_enrollment_policy_and_immutable_release() {
    use ed25519_dalek::{Signer, SigningKey};
    use flyw8t_agent::{connection::fetch_approved_windows_update, AgentConfig};
    use flyw8t_protocol::agent_update::{
        Release, SignedRelease, MANIFEST_NAME, UPDATE_CHUNK_BYTES,
    };
    use flyw8t_protocol::trust::Bytes;
    use flyw8t_server::agent_update_release::ApprovedRelease;

    let release_dir = tempfile::tempdir().unwrap();
    let mut artifact = update_fixture::versioned_image("0.3.1");
    artifact.resize(UPDATE_CHUNK_BYTES + 1, 0);
    let release = Release::from_artifact("0.3.1".into(), &artifact).unwrap();
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key().to_bytes();
    let manifest = SignedRelease {
        signature: Bytes(signer.sign(&release.signing_bytes()).to_bytes().to_vec()),
        release: release.clone(),
    };
    let image_path = release_dir.path().join(release.artifact_name().unwrap());
    std::fs::write(&image_path, &artifact).unwrap();
    std::fs::write(
        release_dir.path().join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let digest = hex::encode(release.sha256.0);
    let key_hex = hex::encode(key);
    let directory = release_dir.path();
    assert!(ApprovedRelease::load(directory, "0.3.2", &digest, &key_hex).is_err());
    assert!(ApprovedRelease::load(directory, "0.3.1", &"0".repeat(64), &key_hex).is_err());
    assert!(ApprovedRelease::load(directory, "0.3.1", &digest, &"0".repeat(64)).is_err());
    let approved = ApprovedRelease::load(directory, "0.3.1", &digest, &key_hex).unwrap();
    let mut changed = artifact.clone();
    *changed.last_mut().unwrap() = 1;
    std::fs::write(&image_path, &changed).unwrap();
    assert!(ApprovedRelease::load(directory, "0.3.1", &digest, &key_hex).is_err());

    let server = start(flyw8t_server::config::Config {
        approved_agent_release: Some(approved),
        ..test_config(&fresh_database().await)
    })
    .await;
    let (admin, org, agent) = enrolled(&server).await;
    let _live = RawAgent::authenticate(&server, &agent).await;
    wait_connected(&server, agent.device_id).await;
    let connection = server.state.registry.current_conn(agent.device_id).unwrap();
    let cfg = AgentConfig::load(agent.dir.path()).unwrap();

    let mut raw = RawAgent::connect(&server).await;
    let device_key = DeviceKey::load(&cfg.key_path()).unwrap();
    let request = raw.request_update(agent.device_id, &device_key).await;
    let offered = ServerMsg::AgentUpdateBundle {
        manifest: Some(manifest.clone()),
    };
    assert_eq!(raw.update_reply_without_bytes().await, offered);
    let mut mismatched = release.clone();
    mismatched.size_bytes -= 1;
    raw.send(&AgentMsg::AgentUpdateBundleAccept {
        candidate: mismatched,
    })
    .await;
    assert!(matches!(
        raw.update_reply_without_bytes().await,
        ServerMsg::Refused {
            code: RefusalCode::BadMessage,
            ..
        },
    ));
    let mut replay = RawAgent::connect(&server).await;
    replay.send(&request).await;
    assert!(matches!(
        next(&mut replay.ws).await,
        ServerMsg::Refused {
            code: RefusalCode::AuthFailed,
            ..
        },
    ));
    assert!(fetch_approved_windows_update(&cfg, "0.3.0", &[6; 32])
        .await
        .is_err());
    assert!(fetch_approved_windows_update(&cfg, "0.3.1", &key)
        .await
        .unwrap()
        .is_none());
    assert!(fetch_approved_windows_update(&cfg, "0.3.2", &key)
        .await
        .unwrap()
        .is_none());

    let mut held = RawAgent::connect(&server).await;
    held.request_update(agent.device_id, &device_key).await;
    assert_eq!(held.update_reply_without_bytes().await, offered);
    let duplicate = fetch_approved_windows_update(&cfg, "0.3.0", &key).await;
    assert!(
        matches!(duplicate, Err(error)
            if error.downcast_ref::<flyw8t_agent::Fatal>().is_none()
                && error.to_string().contains("RateLimited")),
        "a held offer must reserve the only slot for that device",
    );

    sqlx::query("UPDATE organizations SET automatic_agent_updates = false WHERE id = $1")
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    let accept = AgentMsg::AgentUpdateBundleAccept {
        candidate: release.clone(),
    };
    held.send(&accept).await;
    assert_eq!(
        held.update_reply_without_bytes().await,
        ServerMsg::AgentUpdateBundle { manifest: None },
    );
    sqlx::query("UPDATE organizations SET automatic_agent_updates = true WHERE id = $1")
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();

    let received = fetch_approved_windows_update(&cfg, "0.3.0", &key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.manifest, manifest);
    assert_eq!(received.artifact, artifact);
    sqlx::query("UPDATE devices SET agent_updates_opt_out = true WHERE id = $1")
        .bind(agent.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    assert!(fetch_approved_windows_update(&cfg, "0.3.0", &key)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE organizations SET automatic_agent_updates = false WHERE id = $1")
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    assert!(fetch_approved_windows_update(&cfg, "0.3.0", &key)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        server.state.registry.current_conn(agent.device_id),
        Some(connection)
    );
    sqlx::query("UPDATE organizations SET automatic_agent_updates = true WHERE id = $1")
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE devices SET agent_updates_opt_out = false WHERE id = $1")
        .bind(agent.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut revoked = RawAgent::connect(&server).await;
    revoked.request_update(agent.device_id, &device_key).await;
    assert_eq!(revoked.update_reply_without_bytes().await, offered);
    sqlx::query("UPDATE device_credentials SET revoked_at = now() WHERE device_id = $1")
        .bind(agent.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    revoked.send(&accept).await;
    assert!(matches!(
        revoked.update_reply_without_bytes().await,
        ServerMsg::Refused {
            code: RefusalCode::Revoked,
            ..
        },
    ));
    assert!(matches!(
        fetch_approved_windows_update(&cfg, "0.3.0", &key).await,
        Err(error) if error.downcast_ref::<flyw8t_agent::Fatal>().is_some(),
    ));
    let activity = admin
        .get(&server, &format!("/devices/{}/activity", agent.device_id))
        .await;
    for label in [
        "Fleet policy allowed signed update delivery",
        "Update delivery blocked by device opt-out",
        "Update delivery blocked by organization policy",
    ] {
        assert!(activity.body.contains(label), "missing activity: {label}");
    }
    assert!(activity.body.contains("0.3.1"));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn desktop_receipts_follow_only_the_approved_browser_and_agent_connection() {
    use axum::http::{header, HeaderMap};
    use flyw8t_domain::desktop::{
        Attempt, Binding, EndReason, Endpoint, EndpointReport, PhysicalDesktop, State, Technician,
    };
    use flyw8t_domain::support::Capability;
    use flyw8t_protocol::desktop::CAP_DESKTOP_RECEIPTS;
    use flyw8t_server::desktop_receipts::reserve_live;

    async fn observed(rx: &mut tokio::sync::watch::Receiver<State>, expected: State) {
        tokio::time::timeout(Duration::from_secs(5), rx.changed())
            .await
            .expect("desktop receipt deadline")
            .expect("observer closed");
        assert_eq!(*rx.borrow_and_update(), expected);
    }

    // A trust reply proves all earlier frames on the socket have been handled.
    async fn drain(agent: &mut RawAgent) {
        agent.send(&AgentMsg::TrustRequest { after: None }).await;
        assert!(matches!(
            next(&mut agent.ws).await,
            ServerMsg::TrustUpdate { .. }
        ));
    }

    let server = start_fresh().await;
    let (admin, organization_id, agent) = enrolled(&server).await;
    let device_id = agent.device_id;
    sqlx::query("UPDATE devices SET os_family='windows' WHERE id=$1")
        .bind(device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, admin.cookie.parse().unwrap());
    let principal = flyw8t_server::auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();

    let _legacy = RawAgent::authenticate(&server, &agent).await;
    wait_connected(&server, device_id).await;
    let mut attempt = Attempt {
        endpoint: Endpoint {
            organization_id,
            device_id,
            connection_id: server.state.registry.current_conn(device_id).unwrap(),
        },
        binding: Binding {
            attempt_id: Uuid::new_v4(),
            technician: Technician {
                user_id: principal.user_id,
                browser_session_id: principal.session_id.unwrap(),
            },
            desktop: PhysicalDesktop::SignIn,
            desktop_incarnation: Uuid::new_v4(),
            capability: Capability::ViewScreen,
            peer_sha256: [36; 32],
        },
        start_before: OffsetDateTime::now_utc() + time::Duration::minutes(1),
    };
    assert!(matches!(
        reserve_live(&server.state, attempt, &principal).await,
        Err(flyw8t_server::error::AppError::Conflict(_))
    ));
    let mut raw =
        RawAgent::authenticate_with_capabilities(&server, &agent, false, &[CAP_DESKTOP_RECEIPTS])
            .await;
    drain(&mut raw).await;
    attempt.endpoint.connection_id = server.state.registry.current_conn(device_id).unwrap();
    let first = |binding| AgentMsg::DesktopReceipt {
        binding,
        report: EndpointReport::FirstFrameSent,
    };
    let end = |binding| AgentMsg::DesktopReceipt {
        binding,
        report: EndpointReport::Ended(EndReason::DesktopChanged),
    };
    // Even a matching receipt that arrived before reservation cannot be saved up.
    raw.send(&first(attempt.binding)).await;
    drain(&mut raw).await;
    let mut status = reserve_live(&server.state, attempt, &principal)
        .await
        .unwrap();
    raw.send(&end(attempt.binding)).await;
    raw.send(&first(Binding {
        peer_sha256: [88; 32],
        ..attempt.binding
    }))
    .await;
    raw.send(&first(Binding {
        capability: Capability::ControlInput,
        ..attempt.binding
    }))
    .await;
    drain(&mut raw).await;
    assert_eq!(*status.borrow(), State::AwaitingEndpoint);

    raw.send(&first(attempt.binding)).await;
    observed(&mut status, State::Started).await;
    raw.send(&first(attempt.binding)).await;
    raw.send(&end(attempt.binding)).await;
    raw.ws.close(None).await.unwrap();
    observed(&mut status, State::Ended(EndReason::DesktopChanged)).await;
    let completed = attempt.binding;
    let mut raw =
        RawAgent::authenticate_with_capabilities(&server, &agent, false, &[CAP_DESKTOP_RECEIPTS])
            .await;
    drain(&mut raw).await;
    attempt.endpoint.connection_id = server.state.registry.current_conn(device_id).unwrap();
    attempt.binding.attempt_id = Uuid::new_v4();
    let mut status = reserve_live(&server.state, attempt, &principal)
        .await
        .unwrap();
    raw.send(&first(completed)).await;
    drain(&mut raw).await;
    assert_eq!(*status.borrow(), State::AwaitingEndpoint);
    raw.send(&first(attempt.binding)).await;
    observed(&mut status, State::Started).await;

    // Replacement cannot inherit the old session or report its end.
    let mut replacement =
        RawAgent::authenticate_with_capabilities(&server, &agent, false, &[CAP_DESKTOP_RECEIPTS])
            .await;
    replacement.send(&end(attempt.binding)).await;
    drain(&mut replacement).await;
    observed(&mut status, State::OutcomeUnknown).await;
    let lost = attempt.binding;
    attempt.endpoint.connection_id = server.state.registry.current_conn(device_id).unwrap();
    attempt.binding.attempt_id = Uuid::new_v4();
    // A silent endpoint cannot keep the device reserved forever.
    let mut silent = attempt;
    silent.binding.attempt_id = Uuid::new_v4();
    silent.start_before = OffsetDateTime::now_utc() + time::Duration::milliseconds(250);
    let mut status = reserve_live(&server.state, silent, &principal)
        .await
        .unwrap();
    observed(&mut status, State::OutcomeUnknown).await;
    replacement.send(&first(silent.binding)).await;
    drain(&mut replacement).await;

    // A provider that disappears without a receipt cannot imply a clean stop.
    let mut abandoned = attempt;
    abandoned.binding.attempt_id = Uuid::new_v4();
    let status = reserve_live(&server.state, abandoned, &principal)
        .await
        .unwrap();
    drop(status);
    wait_for("abandoned desktop", Duration::from_secs(5), || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT state = to_jsonb('outcome_unknown'::text) FROM native_desktop_attempts
             WHERE organization_id = $1 AND device_id = $2 AND attempt_id = $3",
        )
        .bind(organization_id)
        .bind(device_id)
        .bind(abandoned.binding.attempt_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;

    let mut status = reserve_live(&server.state, attempt, &principal)
        .await
        .unwrap();
    // The correct session ID with a rotated cookie is no longer the authorized browser.
    sqlx::query("UPDATE sessions SET token_hash = $2 WHERE id = $1")
        .bind(principal.session_id.unwrap())
        .bind(vec![4u8; 32])
        .execute(&server.state.db)
        .await
        .unwrap();
    replacement.send(&first(attempt.binding)).await;
    observed(&mut status, State::OutcomeUnknown).await;

    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, detail FROM audit_events WHERE organization_id=$1 AND target_id=$2
         AND action LIKE 'device.native_desktop.%' ORDER BY id",
    )
    .bind(organization_id)
    .bind(device_id)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(rows.len(), 7);
    for ((action, detail), (expected, binding)) in rows.iter().zip([
        ("started", completed),
        ("ended", completed),
        ("started", lost),
        ("outcome_unknown", lost),
        ("outcome_unknown", silent.binding),
        ("outcome_unknown", abandoned.binding),
        ("outcome_unknown", attempt.binding),
    ]) {
        assert_eq!(action, &format!("device.native_desktop.{expected}"));
        assert_eq!(detail["attempt_id"], binding.attempt_id.to_string());
        assert_eq!(detail["technician_id"], principal.user_id.to_string());
        assert!(detail.get("peer_sha256").is_none());
    }
    assert_eq!(rows[1].1["reason"], "desktop_changed");
    assert_eq!(rows[3].1["start_observed"], true);
    for (_, detail) in &rows[4..] {
        assert_eq!(detail["start_observed"], false);
    }
    server.stop().await;
}
