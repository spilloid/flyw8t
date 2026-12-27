//! The broadest API credential must still stop at browser and participant decisions.

mod common;

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use common::{enrolled, extract, fresh_database, mcp::Mcp, start, test_config};
use flyw8t_domain::Permission;
use flyw8t_server::auth::token_principal;
use serde_json::{json, Value};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL and FLYW8T_TEST_MCP_BINARY"]
async fn stdio_denies_private_browser_actions() {
    let binary = std::env::var_os("FLYW8T_TEST_MCP_BINARY").expect("set FLYW8T_TEST_MCP_BINARY");
    let mut config = test_config(&fresh_database().await);
    config.mobile_support = true;
    let server = start(config).await;
    let (admin, org, agent) = enrolled(&server).await;
    let reveal = admin
        .post(
            &server,
            "/admin/tokens",
            &[
                ("name", "Boundary fixture"),
                ("scope", "read"),
                ("scope", "jobs:run"),
                ("scope", "support:screenshot"),
                ("ttl_days", "1"),
            ],
        )
        .await;
    assert_eq!(reveal.status, StatusCode::OK);
    let token = extract(&reveal.body, r"(fw8_[A-Za-z0-9_-]{43})").unwrap();
    let mut headers = HeaderMap::new();
    let bearer = format!("Bearer {token}");
    headers.insert(header::AUTHORIZATION, bearer.parse().unwrap());
    let principal = token_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
    assert!(principal.can(Permission::ViewDevices));
    assert!(principal.can(Permission::RunDiagnostics));
    assert!(!principal.sudo);
    for permission in [
        Permission::ManageOrganizations,
        Permission::RunSupportSessions,
        Permission::RunControlSessions,
        Permission::EditScripts,
    ] {
        assert!(!principal.can(permission));
    }

    let device = agent.device_id;
    for (method, path) in [
        (Method::GET, format!("/devices/{device}/rdp/settings")),
        (Method::POST, format!("/devices/{device}/rdp/settings")),
        (Method::POST, format!("/devices/{device}/rdp")),
        (Method::GET, format!("/devices/{device}/join")),
        (Method::POST, "/support".to_owned()),
        (
            Method::POST,
            format!("/scripts/{}/revisions/1/approvals/passkey", Uuid::new_v4()),
        ),
    ] {
        let response = server
            .request(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::AUTHORIZATION, bearer.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert_eq!(response.location(), "/login");
    }

    let invitation = admin
        .post(
            &server,
            "/support",
            &[("organization", &org.to_string()), ("capability", "mobile")],
        )
        .await;
    assert_eq!(invitation.status, StatusCode::OK);
    let session: Uuid = extract(&invitation.body, r#"data-session="([0-9a-f-]{36})""#)
        .unwrap()
        .parse()
        .unwrap();
    let code = extract(&invitation.body, r#"(\d{3} \d{3} \d{3})<"#).unwrap();
    let link = extract(&invitation.body, r"/join#([A-Za-z0-9_-]{43})").unwrap();

    let mut client = Mcp::start(binary, &server, token, true);
    client.initialize().await;
    let list = client.call("tools/list", json!({})).await;
    let tools = list["tools"].as_array().unwrap();
    assert!(tools
        .iter()
        .any(|tool| tool["name"] == "support_screenshot"));
    // stdio_mcp_parity separately compares all discovery profiles with this contract.
    let contract: Value =
        serde_json::from_str(include_str!("../../../docs/mcp-parity-contract.json")).unwrap();
    for name in [
        "browser_rdp_settings",
        "browser_rdp_open",
        "desktop_console_launch",
        "support_device_join",
        "mobile_invitation",
        "mobile_redeem",
        "mobile_capture",
        "script_approve_passkey",
    ] {
        assert!(contract["tools"].get(name).is_none());
        assert!(!tools.iter().any(|tool| tool["name"] == name));
        let reply = client
            .rpc("tools/call", json!({"name":name,"arguments":{}}))
            .await;
        assert_eq!(reply["error"]["code"], -32602);
        assert_eq!(reply["error"]["message"], "Unknown tool.");
        assert!(reply.get("result").is_none());
    }

    let status = client
        .call(
            "tools/call",
            json!({"name":"support_session_status","arguments":{"session_id":session}}),
        )
        .await;
    assert_eq!(status["isError"], false);
    let expected = json!({
        "session_id":session, "state":"waiting", "screenshot_access":"unavailable"
    });
    assert!(status["structuredContent"] == expected);
    let screenshot = client
        .call(
            "tools/call",
            json!({"name":"support_screenshot","arguments":{
                "session_id":session,"request_id":Uuid::new_v4()
            }}),
        )
        .await;
    assert_eq!(screenshot["isError"], true);
    assert!(screenshot["structuredContent"].is_null());
    for result in [status, screenshot] {
        let text = result.to_string();
        assert!(!text.contains(&code));
        assert!(!text.contains(&code.replace(' ', "")));
        assert!(!text.contains(&link));
    }
    let state: String = sqlx::query_scalar("SELECT state FROM support_sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(state, "waiting");
    client.stop().await;
    server.stop().await;
}
