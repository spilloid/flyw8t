//! Checks the compiled adapter against the real HTTP control plane and disposable PostgreSQL.

mod common;

use axum::http::StatusCode;
use common::{enrolled, fresh_database, mcp::Mcp, start, test_config, wait_connected, wait_state};
use flyw8t_protocol::ServerMsg;
use flyw8t_server::{
    auth::{digest, random_secret},
    registry::{Conn, Registry},
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, ffi::OsStr, path::Path, time::Duration};
use tokio::{sync::mpsc, time::timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use common::{Browser, TestServer};

const WAIT: Duration = Duration::from_secs(20);
const ALL_SCOPES: &[&str] = &["read", "jobs:run", "support:screenshot"];

async fn fixture_user(server: &TestServer, admin: &Browser, role: &str, org: Uuid) -> Uuid {
    let email = format!("{role}@mcp-fixture.example.test");
    let created = admin
        .post(
            server,
            "/admin/users",
            &[
                ("email", &email),
                ("display_name", role),
                ("password", "fixture-password-only"),
                ("role", role),
                ("org", &org.to_string()),
            ],
        )
        .await;
    assert_eq!(created.location(), "/admin?m=user-created");
    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

// The token issuance form is admin-only. Seed synthetic credentials for the
// authorization matrix without granting non-admin callers token management.
async fn credential(server: &TestServer, user: Uuid, scopes: &[&str]) -> (Uuid, String, String) {
    let body = random_secret(32);
    let prefix = body[..8].to_string();
    let secret = format!("fw8_{body}");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_tokens (user_id, name, prefix, token_hash, scopes, expires_at)
         VALUES ($1, 'MCP parity fixture', $2, $3, $4, now() + interval '1 hour')
         RETURNING id",
    )
    .bind(user)
    .bind(&prefix)
    .bind(digest(&secret))
    .bind(scopes)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    (id, secret, prefix)
}

async fn discovery(client: &mut Mcp, contract: &Value, profile: &str) {
    let expected: BTreeSet<_> = contract["profiles"][profile]
        .as_array()
        .expect("profile in parity contract")
        .iter()
        .map(|entry| entry.as_str().expect("tool name in parity contract"))
        .collect();
    assert!(!expected.is_empty(), "empty parity profile {profile}");
    let response = client.call("tools/list", json!({})).await;
    let tools = response["tools"].as_array().expect("MCP tools array");
    let mut actual = BTreeSet::new();
    for tool in tools {
        let name = tool["name"].as_str().expect("discovered tool name");
        assert!(
            actual.insert(name),
            "duplicate MCP tool {name} in {profile}"
        );
        assert_eq!(
            tool, &contract["tools"][name],
            "tool schema changed for {name} in {profile}"
        );
    }
    assert_eq!(actual, expected, "MCP discovery differs for {profile}");
}

async fn success(client: &mut Mcp, name: &str, arguments: Value) -> Value {
    let result = client
        .call(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await;
    assert_eq!(result["isError"], false, "{name} did not succeed");
    assert!(
        result["structuredContent"].is_object(),
        "missing structured evidence from {name}"
    );
    result["structuredContent"].clone()
}

async fn denied(client: &mut Mcp, name: &str, arguments: Value, reason: &str) {
    let response = client
        .call(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await;
    assert_eq!(response["isError"], true, "{name} was allowed");
    assert_eq!(response["structuredContent"], Value::Null);
    let text = response["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains(reason),
        "unexpected refusal from {name}: {text}"
    );
}

fn listed_devices(list: &Value) -> BTreeSet<Uuid> {
    assert_eq!(list["truncated"], false);
    list["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|device| serde_json::from_value(device["id"].clone()).unwrap())
        .collect()
}

async fn job_count(server: &TestServer) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

async fn open_client(binary: &OsStr, server: &TestServer, token: String, opts: bool) -> Mcp {
    let mut client = Mcp::start(binary.to_owned(), server, token, opts);
    client.initialize().await;
    client
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires disposable PostgreSQL and FLYW8T_TEST_MCP_BINARY"]
async fn stdio_mcp_parity() {
    let binary = std::env::var_os("FLYW8T_TEST_MCP_BINARY").expect("set FLYW8T_TEST_MCP_BINARY");
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/mcp-parity-contract.json");
    let contract: Value =
        serde_json::from_str(&std::fs::read_to_string(file).expect("read parity contract"))
            .unwrap();

    let mut config = test_config(&fresh_database().await);
    config.delivery_window = Duration::from_secs(4);
    let server = start(config).await;
    let (admin, home_org, home) = enrolled(&server).await;
    let foreign_org = admin.create_org(&server, "Other MCP organization").await;
    let enrollment = admin
        .enrollment_token(&server, foreign_org, "60", "1")
        .await;
    let foreign = common::TestAgent::enroll(&server.url(), &enrollment)
        .await
        .unwrap();
    sqlx::query("UPDATE devices SET display_name = 'First MCP device' WHERE id = $1")
        .bind(home.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();

    let administrator: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(common::ADMIN_EMAIL)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    let technician = fixture_user(&server, &admin, "technician", home_org).await;
    let readonly = fixture_user(&server, &admin, "readonly", home_org).await;
    let (_, admin_secret, _) = credential(&server, administrator, ALL_SCOPES).await;
    let (tech_token, tech_secret, tech_prefix) = credential(&server, technician, ALL_SCOPES).await;
    let (_, read_secret, _) = credential(&server, administrator, &["read"]).await;
    let (_, readonly_secret, _) = credential(&server, readonly, ALL_SCOPES).await;
    let (_, jobs_secret, _) = credential(&server, technician, &["jobs:run"]).await;
    let (_, support_secret, _) = credential(&server, administrator, &["support:screenshot"]).await;

    let mut admin_client = open_client(&binary, &server, admin_secret.clone(), true).await;
    let mut tech_client = open_client(&binary, &server, tech_secret, true).await;
    let mut read_client = open_client(&binary, &server, read_secret, true).await;
    let mut readonly_client = open_client(&binary, &server, readonly_secret, true).await;
    let mut jobs_client = open_client(&binary, &server, jobs_secret, true).await;
    let mut support_client = open_client(&binary, &server, support_secret, true).await;
    let mut default_client = open_client(&binary, &server, admin_secret, false).await;
    for (profile, client) in [
        ("admin", &mut admin_client),
        ("technician", &mut tech_client),
        ("read", &mut read_client),
        ("readonly", &mut readonly_client),
        ("jobs", &mut jobs_client),
        ("screenshot", &mut support_client),
        ("screenshot", &mut default_client),
    ] {
        discovery(client, &contract, profile).await;
    }
    assert_eq!(
        default_client
            .rpc("tools/call", json!({"name":"device_list","arguments":{}}))
            .await["error"]["code"],
        -32602
    );

    let all = success(&mut admin_client, "device_list", json!({"query":null})).await;
    assert_eq!(
        listed_devices(&all),
        BTreeSet::from([home.device_id, foreign.device_id])
    );
    let scoped = success(&mut tech_client, "device_list", json!({})).await;
    assert_eq!(listed_devices(&scoped), BTreeSet::from([home.device_id]));
    assert_eq!(
        scoped["devices"][0]["connection"]["state"],
        "never_connected"
    );
    let searched = success(
        &mut read_client,
        "device_list",
        json!({"query":"First MCP device"}),
    )
    .await;
    assert_eq!(listed_devices(&searched), BTreeSet::from([home.device_id]));
    let absent = success(
        &mut tech_client,
        "device_list",
        json!({"query":"missing fixture"}),
    )
    .await;
    assert!(listed_devices(&absent).is_empty());
    denied(
        &mut tech_client,
        "device_list",
        json!({"q":"invalid"}),
        "optional device query",
    )
    .await;
    denied(
        &mut jobs_client,
        "device_list",
        json!({}),
        "lacks the required",
    )
    .await;

    let handoff = success(
        &mut tech_client,
        "device_terminal_handoff",
        json!({"device_id":home.device_id}),
    )
    .await;
    assert_eq!(
        handoff,
        json!({"device_id":home.device_id,"console_url":format!("{}/devices/{}#device-connection-options",server.url(),home.device_id)})
    );
    denied(
        &mut tech_client,
        "device_terminal_handoff",
        json!({"device_id":foreign.device_id}),
        "unavailable to the credential",
    )
    .await;

    let session = Uuid::new_v4();
    // Terminal metadata derives from a browser lifecycle event owned by the
    // caller. Simulate an ended session without running a shell.
    sqlx::query(
        "INSERT INTO audit_events (actor_type, actor_id, actor_label, channel, organization_id,
           action, target_type, target_id, outcome, detail)
         VALUES ('user', $1, 'MCP fixture', 'web', $2,
           'device.background_terminal.ended', 'device', $3, 'success', $4)",
    )
    .bind(technician)
    .bind(home_org)
    .bind(home.device_id)
    .bind(json!({
        "session_id": session, "agent_account": "signed_in_user", "reason": "closed"
    }))
    .execute(&server.state.db)
    .await
    .unwrap();
    let terminal_args = json!({"device_id":home.device_id,"session_id":session});
    let ended = success(
        &mut tech_client,
        "device_terminal_status",
        terminal_args.clone(),
    )
    .await;
    assert_eq!(ended["state"], "ended");
    assert_eq!(ended["reason"], "closed");
    denied(
        &mut admin_client,
        "device_terminal_status",
        terminal_args.clone(),
        "unavailable to the credential",
    )
    .await;
    denied(
        &mut readonly_client,
        "device_terminal_status",
        terminal_args,
        "lacks the required",
    )
    .await;

    let request_id = Uuid::new_v4();
    let request = json!({"device_id":home.device_id,"request_id":request_id});
    for client in [&mut read_client, &mut readonly_client] {
        denied(
            client,
            "device_system_info",
            request.clone(),
            "lacks the required",
        )
        .await;
    }
    denied(
        &mut tech_client,
        "device_system_info",
        json!({"device_id":foreign.device_id,"request_id":request_id}),
        "unavailable to the credential",
    )
    .await;
    denied(
        &mut readonly_client,
        "support_screenshot",
        json!({"session_id":session,"request_id":request_id}),
        "does not permit screenshots",
    )
    .await;
    assert_eq!(job_count(&server).await, 0);

    let (stop, running) = home.connect(&server.url());
    wait_connected(&server, home.device_id).await;
    let live = success(&mut tech_client, "device_list", json!({})).await;
    assert_eq!(live["devices"][0]["connection"]["state"], "connected");
    let submitted = success(&mut tech_client, "device_system_info", request.clone()).await;
    // Jobs-only credentials can replay the same request for their owner.
    let replay = success(&mut jobs_client, "device_system_info", request).await;
    assert_eq!(submitted, replay);
    assert_eq!(submitted["device_id"], home.device_id.to_string());
    assert_eq!(submitted["request_id"], request_id.to_string());
    assert_eq!(job_count(&server).await, 1);
    let job: Uuid = serde_json::from_value(submitted["job_id"].clone()).unwrap();
    wait_state(&server, job, "completed", WAIT).await;
    let status = success(
        &mut read_client,
        "device_system_info_status",
        json!({"job_id":job}),
    )
    .await;
    assert_eq!(status["job"]["verification"], "verified");
    assert_eq!(status["job"]["outcome"]["label"], "Succeeded");
    assert!(status["job"]["result"].is_object());
    assert_eq!(
        common::job_state(&server, job).await,
        ("completed".into(), "verified".into())
    );
    let audits: Vec<(Uuid, String, String, Uuid)> = sqlx::query_as(
        "SELECT actor_id, credential, channel, organization_id
         FROM audit_events WHERE action = 'job.create' AND target_id = $1 AND outcome = 'success'",
    )
    .bind(job)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        audits,
        vec![(
            technician,
            format!("token:{tech_prefix}"),
            "api".into(),
            home_org
        )]
    );
    let events = common::event_kinds(&server, job).await;
    assert_eq!(events.iter().filter(|e| e.as_str() == "started").count(), 1);

    // A fixture connection receives a real dispatch and never acknowledges.
    // The sweeper supplies the unknown outcome through the normal job lifecycle.
    let connection = Uuid::new_v4();
    let (tx, mut rx) = mpsc::channel(16);
    assert!(server.state.registry.register(
        foreign.device_id,
        Conn {
            conn_id: connection,
            seq: Registry::next_seq(),
            since: time::OffsetDateTime::now_utc(),
            tx,
            close: CancellationToken::new(),
            physical_console_check: false,
            capabilities: vec![],
        },
    ));
    let uncertain = success(
        &mut admin_client,
        "device_system_info",
        json!({"device_id":foreign.device_id,"request_id":Uuid::new_v4()}),
    )
    .await;
    let unknown_job: Uuid = serde_json::from_value(uncertain["job_id"].clone()).unwrap();
    assert!(matches!(
        timeout(WAIT, rx.recv()).await.unwrap(),
        Some(ServerMsg::JobOffer {job_id, ..}) if job_id == unknown_job
    ));
    server
        .state
        .registry
        .unregister(foreign.device_id, connection);
    wait_state(&server, unknown_job, "outcome_unknown", WAIT).await;
    let unknown_args = json!({"job_id":unknown_job});
    let unknown = success(
        &mut admin_client,
        "device_system_info_status",
        unknown_args.clone(),
    )
    .await;
    assert_eq!(unknown["job"]["outcome"]["label"], "Outcome unknown");
    assert_eq!(unknown["job"]["result"], Value::Null);
    denied(
        &mut tech_client,
        "device_system_info_status",
        unknown_args,
        "unavailable to the credential",
    )
    .await;

    // Change the existing token after it has advertised and executed the job
    // tool. A caller may keep the previous tool schema in memory indefinitely.
    sqlx::query("UPDATE api_tokens SET scopes = ARRAY['read'] WHERE id = $1")
        .bind(tech_token)
        .execute(&server.state.db)
        .await
        .unwrap();
    discovery(&mut tech_client, &contract, "read").await;
    let cached = json!({"device_id":home.device_id,"request_id":Uuid::new_v4()});
    denied(
        &mut tech_client,
        "device_system_info",
        cached,
        "lacks the required",
    )
    .await;
    let revoked = admin
        .post(&server, &format!("/admin/tokens/{tech_token}/revoke"), &[])
        .await;
    assert_eq!(revoked.status, StatusCode::SEE_OTHER);
    assert_eq!(
        tech_client.rpc("tools/list", json!({})).await["error"]["code"],
        -32000
    );
    denied(&mut tech_client, "device_list", json!({}), "revoked").await;
    assert_eq!(job_count(&server).await, 2);

    for client in [
        admin_client,
        tech_client,
        read_client,
        readonly_client,
        jobs_client,
        support_client,
        default_client,
    ] {
        client.stop().await;
    }
    stop.cancel();
    running.await.unwrap().unwrap();
    server.stop().await;
}
