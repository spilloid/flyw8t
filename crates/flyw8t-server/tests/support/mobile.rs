use super::*;

async fn pilot() -> (TestServer, Browser, Uuid) {
    let mut config = test_config(&fresh_database().await);
    config.is_alpha = true;
    let server = start(config).await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Pilot").await;
    (server, admin, org)
}

async fn issue(server: &TestServer, admin: &Browser, org: Uuid) -> Invite {
    let response = admin
        .post(
            server,
            "/support",
            &[("organization", &org.to_string()), ("capability", "mobile")],
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    Invite {
        session: extract(&response.body, r#"data-session="([0-9a-f-]{36})""#)
            .unwrap()
            .parse()
            .unwrap(),
        code: extract(&response.body, r#"(\d{3} \d{3} \d{3})<"#)
            .unwrap()
            .replace(' ', ""),
        link_token: extract(&response.body, r"/join#([A-Za-z0-9_-]{43})").unwrap(),
    }
}

async fn redeem(server: &TestServer, body: Value) -> common::Response {
    server
        .request(
            Request::post("/api/support/mobile/redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
}

async fn phone(server: &TestServer, token: &str) -> Option<Ws> {
    let mut req = format!("ws://{}/api/support/mobile/ws", server.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    tokio_tungstenite::connect_async(req)
        .await
        .ok()
        .map(|pair| pair.0)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn mobile_single_use_isolation_consent_and_timeout() {
    let (server, admin, org) = pilot().await;
    let inv = issue(&server, &admin, org).await;
    for path in ["/mobile", "/join", "/mobile/join"] {
        let response = server
            .request(
                Request::get(path)
                    .header(
                        header::USER_AGENT,
                        "Mozilla/5.0 (iPhone; CPU iPhone OS 26_6) Mobile/15E148",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(response.body.contains("iPhone or iPad"));
        assert!(!response.body.contains("android.apk"));
        assert_eq!(response.body.contains("<script"), path != "/mobile");
    }
    assert_eq!(db_state(&server, inv.session).await, "waiting");
    let mut tech = ws(
        &server,
        &format!("/api/support/{}/ws", inv.session),
        &admin.cookie,
        origin(&server),
    )
    .await
    .unwrap();
    until_state(&mut tech, "waiting").await;
    assert!(spend_code(&server, &inv.code).await.is_err());
    assert!(spend_link(&server, &inv.link_token).await.is_err());
    let (a, b) = tokio::join!(
        redeem(&server, json!({"invite":inv.link_token})),
        redeem(&server, json!({"code":inv.code}))
    );
    let (ok, other) = if a.status == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    assert!(ok.cookie().is_none());
    let body = ok.json();
    assert_eq!(body["organization"], "Pilot");
    assert_eq!(body["session"], inv.session.to_string());
    assert!(body["technician"].as_str().unwrap().contains(ADMIN_EMAIL));
    let token = body["token"].as_str().unwrap();
    assert!(ws(
        &server,
        "/api/support/participant/ws",
        &format!("flyw8t_support={token}"),
        origin(&server)
    )
    .await
    .is_err());
    let mut participant = phone(&server, token).await.unwrap();
    until_state(&mut participant, "authorizing").await;
    assert!(phone(&server, token).await.is_none());
    let commit = json!({"type":"signal","data":{"commit":"b".repeat(64)}});
    send(&mut tech, commit.clone()).await;
    assert_eq!(
        recv_kind(&mut tech, "error").await["message"],
        "not allowed before consent"
    );
    let approved = std::time::Instant::now();
    send(&mut participant, json!({"type":"approve"})).await;
    until_state(&mut tech, "connecting").await;
    until_state(&mut participant, "connecting").await;
    let left = recv_kind(&mut participant, "heartbeat").await["remaining_ms"]
        .as_i64()
        .unwrap();
    assert!((7_190_000..=7_200_000).contains(&left));
    send(&mut tech, commit).await;
    assert_eq!(
        recv_kind(&mut participant, "signal").await["data"]["commit"],
        "b".repeat(64)
    );
    for peer in [&mut tech, &mut participant] {
        send(peer, json!({"type":"media","state":"connected"})).await;
    }
    until_state(&mut tech, "connected").await;
    let api = super::screenshot::credential(&server, ADMIN_EMAIL, "support:screenshot").await;
    let status = server
        .api(
            axum::http::Method::GET,
            &format!("/api/v1/support/{}/status", inv.session),
            &api,
            None,
            None,
        )
        .await;
    assert_eq!(status.json()["screenshot_access"], "unavailable");
    if let Some(binary) = std::env::var_os("FLYW8T_TEST_MCP_BINARY") {
        let mut client = common::mcp::Mcp::start_screenshot(binary, &server).await;
        let status = client
            .call(
                "tools/call",
                json!({"name":"support_session_status","arguments":{"session_id":inv.session}}),
            )
            .await;
        assert_eq!(
            status["structuredContent"]["screenshot_access"],
            "unavailable"
        );
        let denied = client
            .call(
                "tools/call",
                json!({"name":"support_screenshot","arguments":{
                    "session_id":inv.session, "request_id":Uuid::new_v4()
                }}),
            )
            .await;
        assert_eq!(denied["isError"], true);
        assert!(denied["content"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["type"] != "image"));
        client.stop().await;
    }
    if std::env::var("FLYW8T_TEST_PHONE_WALL_CLOCK").as_deref() == Ok("1") {
        // Real server clock and both signaling sockets. This does not prove
        // that a physical device stopped its capture.
        async fn stay_present(ws: &mut Ws) {
            loop {
                let m = recv(ws).await;
                match m["type"].as_str() {
                    Some("heartbeat") => send(ws, json!({"type":"heartbeat"})).await,
                    Some("ended") => {
                        assert_eq!(m["state"], "closed");
                        break;
                    }
                    _ => {}
                }
            }
        }
        tokio::join!(stay_present(&mut tech), stay_present(&mut participant));
        assert!((7199..=7204).contains(&approved.elapsed().as_secs()));
    } else {
        sqlx::query(
            "UPDATE support_sessions SET consented_at=now()-interval '119 minutes' WHERE id=$1",
        )
        .bind(inv.session)
        .execute(&server.state.db)
        .await
        .unwrap();
        flyw8t_server::support::sweep(&server.state).await.unwrap();
        assert_eq!(db_state(&server, inv.session).await, "connected");
        sqlx::query(
            "UPDATE support_sessions SET consented_at=now()-interval '7201 seconds' WHERE id=$1",
        )
        .bind(inv.session)
        .execute(&server.state.db)
        .await
        .unwrap();
        flyw8t_server::support::sweep(&server.state).await.unwrap();
        for peer in [&mut tech, &mut participant] {
            assert_eq!(recv_kind(peer, "ended").await["state"], "closed");
        }
    }
    assert!(phone(&server, token).await.is_none());
    assert_eq!(
        redeem(&server, json!({"code":inv.code})).await.status,
        StatusCode::NOT_FOUND
    );
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn mobile_expired_denied_and_disconnected_sessions_cannot_resume() {
    let (server, admin, org) = pilot().await;
    let expired = issue(&server, &admin, org).await;
    sqlx::query(
        "UPDATE support_sessions SET invite_expires_at = now()-interval '1 second' WHERE id=$1",
    )
    .bind(expired.session)
    .execute(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        redeem(&server, json!({"invite":expired.link_token}))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    for mode in ["decline", "disconnect", "end", "heartbeat_limit"] {
        let inv = issue(&server, &admin, org).await;
        let mut tech = ws(
            &server,
            &format!("/api/support/{}/ws", inv.session),
            &admin.cookie,
            origin(&server),
        )
        .await
        .unwrap();
        until_state(&mut tech, "waiting").await;
        let body = redeem(&server, json!({"code":inv.code})).await.json();
        let mut part = phone(&server, body["token"].as_str().unwrap())
            .await
            .unwrap();
        until_state(&mut part, "authorizing").await;
        if mode == "decline" {
            send(&mut part, json!({"type":"decline"})).await;
            assert_eq!(recv_kind(&mut tech, "ended").await["state"], "rejected");
        } else {
            send(&mut part, json!({"type":"approve"})).await;
            until_state(&mut tech, "connecting").await;
            if mode == "disconnect" {
                drop(part);
                assert_eq!(recv_kind(&mut tech, "ended").await["state"], "closed");
                let reason: String =
                    sqlx::query_scalar("SELECT end_reason FROM support_sessions WHERE id=$1")
                        .bind(inv.session)
                        .fetch_one(&server.state.db)
                        .await
                        .unwrap();
                assert_eq!(reason, "participant left");
            } else if mode == "heartbeat_limit" {
                // Establish media before advancing the consent clock. Otherwise
                // the background connecting timeout races the sharing deadline.
                for peer in [&mut tech, &mut part] {
                    send(peer, json!({"type":"media","state":"connected"})).await;
                }
                until_state(&mut tech, "connected").await;
                sqlx::query("UPDATE support_sessions SET consented_at=now()-interval '7201 seconds' WHERE id=$1")
                    .bind(inv.session).execute(&server.state.db).await.unwrap();
                for peer in [&mut tech, &mut part] {
                    assert_eq!(recv_kind(peer, "ended").await["state"], "closed");
                }
                let reason: String =
                    sqlx::query_scalar("SELECT end_reason FROM support_sessions WHERE id=$1")
                        .bind(inv.session)
                        .fetch_one(&server.state.db)
                        .await
                        .unwrap();
                assert_eq!(reason, "phone sharing time limit reached");
            } else {
                send(&mut tech, json!({"type":"end"})).await;
                assert_eq!(recv_kind(&mut part, "ended").await["state"], "closed");
            }
        }
        assert_eq!(
            redeem(&server, json!({"invite":inv.link_token}))
                .await
                .status,
            StatusCode::NOT_FOUND
        );
    }
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn mobile_silent_participant_times_out_with_socket_still_open() {
    let (server, admin, org) = pilot().await;
    let inv = issue(&server, &admin, org).await;
    let mut tech = ws(
        &server,
        &format!("/api/support/{}/ws", inv.session),
        &admin.cookie,
        origin(&server),
    )
    .await
    .unwrap();
    until_state(&mut tech, "waiting").await;
    let body = redeem(&server, json!({"code":inv.code})).await.json();
    let started = std::time::Instant::now();
    let mut part = phone(&server, body["token"].as_str().unwrap())
        .await
        .unwrap();
    until_state(&mut part, "authorizing").await;
    send(&mut part, json!({"type":"approve"})).await;
    until_state(&mut tech, "connecting").await;
    // Leave the participant socket open without answering its
    // heartbeats. The technician remains responsive throughout.
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let message = recv(&mut tech).await;
            match message["type"].as_str() {
                Some("heartbeat") => send(&mut tech, json!({"type":"heartbeat"})).await,
                Some("ended") => {
                    assert_eq!(message["state"], "closed");
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("silent participant must be disconnected");
    assert!(started.elapsed() >= Duration::from_secs(15));
    let (reason, cleared): (String, bool) = sqlx::query_as(
        "SELECT end_reason, participant_hash IS NULL AND invite_hash IS NULL AND code_hash IS NULL
         FROM support_sessions WHERE id=$1",
    )
    .bind(inv.session)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(reason, "participant heartbeat timeout");
    assert!(cleared);
    assert_eq!(
        redeem(&server, json!({"invite":inv.link_token}))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn mobile_stop_keeps_the_authenticated_reporter_and_distinguishes_automatic_teardown() {
    let (server, admin, org) = pilot().await;
    for (participant_first, cause, expected) in [
        (true, json!("button"), "participant reported Stop"),
        (
            false,
            json!("track-ended"),
            "viewer observed remote track end",
        ),
        (false, json!("button"), "technician reported End"),
        (
            true,
            json!("track-ended"),
            "participant capture track ended",
        ),
        (
            true,
            json!({"reason":"untrusted"}),
            "participant client ended session",
        ),
    ] {
        let inv = issue(&server, &admin, org).await;
        let mut viewer = ws(
            &server,
            &format!("/api/support/{}/ws", inv.session),
            &admin.cookie,
            origin(&server),
        )
        .await
        .unwrap();
        until_state(&mut viewer, "waiting").await;
        let body = redeem(&server, json!({"code":inv.code})).await.json();
        let mut part = phone(&server, body["token"].as_str().unwrap())
            .await
            .unwrap();
        until_state(&mut part, "authorizing").await;
        send(&mut part, json!({"type":"approve"})).await;
        until_state(&mut viewer, "connecting").await;
        for peer in [&mut viewer, &mut part] {
            send(peer, json!({"type":"media","state":"connected"})).await;
        }
        until_state(&mut viewer, "connected").await;
        let first = if participant_first {
            &mut part
        } else {
            &mut viewer
        };
        send(
            first,
            json!({"type":"end", "cause":cause, "actor":"system"}),
        )
        .await;
        for peer in [&mut viewer, &mut part] {
            assert_eq!(recv_kind(peer, "ended").await["state"], "closed");
        }
        let (actor, reason, cleared): (String, String, bool) = sqlx::query_as(
            "SELECT ended_by, end_reason,
              participant_hash IS NULL AND invite_hash IS NULL AND code_hash IS NULL
             FROM support_sessions WHERE id=$1",
        )
        .bind(inv.session)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        if participant_first {
            assert_eq!(actor, "participant");
        } else {
            assert_eq!(actor, format!("user:{ADMIN_EMAIL}"));
        }
        assert_eq!(reason, expected);
        assert!(cleared);
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM support_events WHERE session_id=$1 AND kind='ended'
             AND actor=$2 AND detail->>'reason'=$3",
        )
        .bind(inv.session)
        .bind(&actor)
        .bind(expected)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
        assert_eq!(count, 2); // disconnecting and closed
    }
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn one_invitation_explicit_review_is_bound_to_one_device() {
    let (server, admin, org) = pilot().await;
    let inv = issue(&server, &admin, org).await;
    let origin = origin(&server).unwrap();
    let body = form(&[("code", &inv.code)]);
    for ua in ["Android", "iPhone", "Desktop"] {
        let response = server
            .request(
                Request::post("/join")
                    .header(header::HOST, server.addr.to_string())
                    .header(header::ORIGIN, "https://elsewhere.invalid")
                    .header(header::USER_AGENT, ua)
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(db_state(&server, inv.session).await, "waiting");
    let invalid = server
        .request(
            Request::post("/join")
                .header(header::HOST, server.addr.to_string())
                .header(header::ORIGIN, origin.as_str())
                .body(Body::from(format!("invite={}", "A".repeat(43))))
                .unwrap(),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::NOT_FOUND);
    assert!(invalid.body.contains(r#"href="/join""#) && !invalid.body.contains("action="));
    let response = server
        .request(
            Request::post("/join")
                .header(header::HOST, server.addr.to_string())
                .header(header::ORIGIN, origin.as_str())
                .header(header::USER_AGENT, "Android")
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.contains("Share screen"));
    assert!(!response.body.contains("screenshot-panel"));
    let cookie = response.cookie().unwrap();
    let raw = cookie.split_once('=').unwrap().1;
    assert!(!response.body.contains(raw));
    assert!(phone(&server, raw).await.is_none());
    assert!(ws(
        &server,
        "/api/support/mobile/ws",
        &cookie,
        Some("https://elsewhere.invalid".into())
    )
    .await
    .is_err());
    let mut part = ws(
        &server,
        "/api/support/mobile/ws",
        &cookie,
        Some(origin.clone()),
    )
    .await
    .unwrap();
    until_state(&mut part, "authorizing").await;
    assert!(ws(&server, "/api/support/mobile/ws", &cookie, Some(origin))
        .await
        .is_err());
    assert_eq!(
        redeem(&server, json!({"invite":inv.link_token}))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    send(&mut part, json!({"type":"decline"})).await;
    assert_eq!(recv_kind(&mut part, "ended").await["state"], "rejected");
    let computer = create_invite_in(&server, &admin, org).await;
    for path in ["/s".to_string(), format!("/s/{}", computer.link_token)] {
        let r = server
            .request(
                Request::get(&path)
                    .header(header::USER_AGENT, "iPhone")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert!(r.body.contains("invitation is for a computer"));
        assert!(!r.body.contains(&computer.link_token));
        assert!(!r.body.contains("<form"));
    }
    assert_eq!(db_state(&server, computer.session).await, "waiting");
    server.stop().await;
}
