use super::*;
use flyw8t_server::support::turn::TurnConfig;

const SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

async fn relay_server(alpha: bool, mobile: bool) -> TestServer {
    let mut cfg = test_config(&fresh_database().await);
    cfg.is_alpha = alpha;
    cfg.mobile_support = mobile;
    cfg.turn = TurnConfig::from_settings(|k| match k {
        "FLYW8T_TURN_PROVIDER" => Some("coturn".into()),
        "FLYW8T_TURN_SECRET" => Some(SECRET.into()),
        "FLYW8T_TURN_URLS" => Some(r#"["turn:relay.example:3478?transport=udp"]"#.into()),
        "FLYW8T_TURN_PARTICIPANT_URLS" if alpha => {
            Some(r#"["turn:outside.example:3478?transport=udp"]"#.into())
        }
        "FLYW8T_TURN_FORCE_RELAY" => Some(alpha.to_string()),
        _ => None,
    })
    .unwrap();
    start(cfg).await
}

fn has_relay(r: &common::Response) -> bool {
    assert!(!r.body.contains(SECRET));
    r.body.contains("turn:relay.example:3478")
}

async fn page(server: &TestServer, path: &str, cookie: &str) -> common::Response {
    server
        .request(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn product_turn_is_for_the_owner_and_bound_browser_only() {
    let server = relay_server(false, false).await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Relay").await;
    assert_eq!(
        page(&server, "/join", "").await.status,
        StatusCode::NOT_FOUND
    );
    let tech = add_user(
        &server,
        &admin,
        "relay@example.test",
        "technician",
        Some(org),
    )
    .await;
    let inv = create_invite_in(&server, &tech, org).await;
    let path = format!("/support/{}", inv.session);
    assert!(!has_relay(&page(&server, &path, "").await));
    assert!(!has_relay(
        &page(&server, "/s/session", "flyw8t_support=invalid").await
    ));
    assert!(!has_relay(
        &page(&server, &format!("/s/{}", inv.link_token), "").await
    ));
    for _ in 0..3 {
        assert!(!has_relay(&admin.get(&server, &path).await));
    }
    for _ in 0..3 {
        let owner = tech.get(&server, &path).await;
        assert!(has_relay(&owner));
        assert!(!owner.body.contains("iceTransportPolicy"));
        assert_eq!(owner.headers[header::CACHE_CONTROL], "no-store");
    }
    // The observer could not consume the owner's grant budget.
    assert!(!has_relay(&tech.get(&server, &path).await));
    let cookie = spend_link(&server, &inv.link_token).await.unwrap();
    let bound = page(&server, "/s/session", &cookie).await;
    assert!(has_relay(&bound));
    assert_eq!(bound.headers[header::CACHE_CONTROL], "no-store");
    let end = tech.post(&server, &format!("{path}/end"), &[]).await;
    assert_eq!(end.status, StatusCode::SEE_OTHER);
    assert!(!has_relay(&page(&server, "/s/session", &cookie).await));
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn unified_turn_requires_explicit_join_and_preserves_native_shape() {
    verify_invitation(true).await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn production_uses_automatic_ice_for_opted_in_mobile_sessions() {
    verify_invitation(false).await;
}

async fn verify_invitation(alpha: bool) {
    let server = relay_server(alpha, !alpha).await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Relay").await.to_string();
    for native in [true, false] {
        let invite = admin
            .post(
                &server,
                "/support",
                &[("organization", &org), ("capability", "mobile")],
            )
            .await;
        assert!(has_relay(&invite));
        assert!(!invite.body.contains("outside.example"));
        assert_eq!(invite.body.contains("iceTransportPolicy"), alpha);
        let token = extract(&invite.body, r"/join#([A-Za-z0-9_-]{43})").unwrap();
        assert!(!has_relay(&page(&server, "/join", "").await));
        let response = if native {
            server
                .request(
                    Request::post("/api/support/mobile/redeem")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json!({"invite":token}).to_string()))
                        .unwrap(),
                )
                .await
        } else {
            server
                .request(
                    Request::post("/join")
                        .header(header::HOST, server.addr.to_string())
                        .header(header::ORIGIN, origin(&server).unwrap())
                        .body(Body::from(form(&[("invite", &token)])))
                        .unwrap(),
                )
                .await
        };
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(has_relay(&response), !alpha);
        assert_eq!(response.body.contains("turn:outside.example:3478"), alpha);
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        if native {
            let ice = &response.json()["ice_servers"];
            assert!(ice.is_array());
            assert!(ice[0]["credential"].is_string());
            assert!(!response.body.contains("iceTransportPolicy"));
        } else {
            assert_eq!(response.body.contains("iceTransportPolicy"), alpha);
        }
    }
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL"]
async fn missing_cloudflare_permit_preserves_direct_support() {
    let root = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&fresh_database().await);
    cfg.mobile_support = true;
    cfg.mobile_ice_servers = Some(r#"[{"urls":"stun:direct.example:3478"}]"#.into());
    cfg.turn = TurnConfig::from_settings(|k| match k {
        "FLYW8T_TURN_PROVIDER" => Some("cloudflare".into()),
        "FLYW8T_TURN_KEY_ID" => Some("a".repeat(32)),
        "FLYW8T_TURN_API_TOKEN" => Some("b".repeat(64)),
        "FLYW8T_TURN_PERMIT_FILE" => Some(root.path().join("missing").display().to_string()),
        _ => None,
    })
    .unwrap();
    let server = start(cfg).await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Direct").await.to_string();
    let invite = admin
        .post(
            &server,
            "/support",
            &[("organization", &org), ("capability", "mobile")],
        )
        .await;
    assert_eq!(invite.status, StatusCode::OK);
    assert!(invite.body.contains("stun:direct.example:3478"));
    assert!(!invite.body.contains("turn.cloudflare.com"));
    assert!(!invite.body.contains("iceTransportPolicy"));
    assert!(!invite.body.contains(&"b".repeat(64)));
    server.stop().await;
}
