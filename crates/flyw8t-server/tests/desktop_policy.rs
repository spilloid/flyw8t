mod common;

use axum::http::{header, HeaderMap, StatusCode};
use common::{start_fresh, Browser, Response, TestServer};
use serde_json::Value;
use uuid::Uuid;

async fn workstation(server: &TestServer, org: Uuid, key: u8) -> Uuid {
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO devices (organization_id, hostname, os_family)
         VALUES ($1, 'Policy test workstation', 'windows') RETURNING id",
    )
    .bind(org)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO device_credentials (device_id, algorithm, public_key) VALUES ($1, 'ed25519', $2)",
    )
    .bind(id)
    .bind(vec![key; 32])
    .execute(&server.state.db)
    .await
    .unwrap();
    id
}

async fn edit(
    server: &TestServer,
    actor: &Browser,
    path: &str,
    revision: i64,
    enabled: bool,
) -> Response {
    let revision = revision.to_string();
    let mut fields = vec![("revision", revision.as_str())];
    if enabled {
        fields.push(("policy", "enabled"));
    }
    actor.post(server, path, &fields).await
}

async fn preference(server: &TestServer, id: Uuid) -> (bool, i64) {
    sqlx::query_as(
        "SELECT desktop_unattended_allowed, desktop_policy_revision FROM devices WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

async fn company_requirement(server: &TestServer, org: Uuid) -> (bool, i64) {
    sqlx::query_as(
        "SELECT desktop_approval_required, desktop_policy_revision FROM organizations WHERE id = $1",
    )
    .bind(org)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn desktop_policy_edits_require_sudo_and_tightening_discards_exceptions() {
    let server = start_fresh().await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Policy pilot").await;
    let other_org = admin.create_org(&server, "Other company").await;
    let id = workstation(&server, org, 1).await;
    let foreign_id = workstation(&server, other_org, 2).await;
    let company = format!("/organizations/{org}");
    let device = format!("/devices/{id}");
    let foreign = format!("/devices/{foreign_id}");
    let org_edit = format!("{company}/desktop-policy");
    let device_edit = format!("{device}/desktop-policy");
    let foreign_edit = format!("{foreign}/desktop-policy");
    let initial = admin.get(&server, &device).await;
    assert_eq!(initial.status, StatusCode::OK, "{}", initial.body);
    assert!(initial.body.contains("Ask first"));
    assert!(initial.body.contains(&device_edit));
    let company_page = admin.get(&server, &company).await;
    assert!(company_page.body.contains(&org_edit));
    assert!(company_page
        .body
        .contains("Require user approval on every workstation"));
    assert_eq!(preference(&server, id).await, (false, 0));
    assert_eq!(company_requirement(&server, org).await, (false, 0));

    let email = "desktop-policy-tech@example.test";
    let password = "long-technician-password";
    let response = admin
        .post(
            &server,
            "/admin/users",
            &[
                ("email", email),
                ("display_name", "Policy technician"),
                ("password", password),
                ("role", "technician"),
                ("org", &org.to_string()),
            ],
        )
        .await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    let tech = server.login(email, password).await;
    let tech_device = tech.get(&server, &device).await;
    assert_eq!(tech_device.status, StatusCode::OK);
    assert!(!tech_device.body.contains(&device_edit));
    assert_eq!(
        tech.get(&server, &foreign).await.status,
        StatusCode::NOT_FOUND
    );
    for path in [&org_edit, &device_edit, &foreign_edit] {
        assert_eq!(
            edit(&server, &tech, path, 0, true).await.status,
            StatusCode::FORBIDDEN
        );
    }
    let missing_csrf = axum::http::Request::post(&device_edit)
        .header(header::COOKIE, &admin.cookie)
        .body(axum::body::Body::from("policy=enabled&revision=0"))
        .unwrap();
    assert_eq!(
        server.request(missing_csrf).await.status,
        StatusCode::FORBIDDEN
    );

    let expired = server.admin_sudo().await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, expired.cookie.parse().unwrap());
    let principal = flyw8t_server::auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
    assert!(principal.sudo);
    sqlx::query("UPDATE sessions SET sudo_until = now() - interval '1 second' WHERE id = $1")
        .bind(principal.session_id.unwrap())
        .execute(&server.state.db)
        .await
        .unwrap();
    for path in [&org_edit, &device_edit] {
        let response = edit(&server, &expired, path, 0, true).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER);
        assert!(response.location().starts_with("/sudo?next="));
    }
    assert_eq!(preference(&server, id).await, (false, 0));
    assert_eq!(company_requirement(&server, org).await, (false, 0));

    for path in [&device_edit, &foreign_edit] {
        let response = edit(&server, &admin, path, 0, true).await;
        assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
        assert!(response.location().contains("m=desktop-policy-saved"));
    }
    let (unattended, old_revision) = preference(&server, id).await;
    assert!(unattended && old_revision > 0);
    let outside = preference(&server, foreign_id).await;
    assert!(outside.0);
    let enrolled = admin.get(&server, &device).await;
    assert!(enrolled.body.contains("Unattended access requested"));
    assert!(!enrolled.body.contains("Notify with Stop"));
    assert!(!enrolled.body.contains("desktop-policy enable"));

    // Force the audit insert to fail and verify both policy rows are rolled back.
    sqlx::query(
        "ALTER TABLE audit_events ADD CONSTRAINT reject_policy_change
         CHECK (action <> 'organization.desktop_policy')",
    )
    .execute(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        edit(&server, &admin, &org_edit, 0, true).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(company_requirement(&server, org).await, (false, 0));
    assert_eq!(preference(&server, id).await, (true, old_revision));
    sqlx::query("ALTER TABLE audit_events DROP CONSTRAINT reject_policy_change")
        .execute(&server.state.db)
        .await
        .unwrap();

    let response = edit(&server, &admin, &org_edit, 0, true).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    let (required, tightened) = company_requirement(&server, org).await;
    assert!(required && tightened > old_revision);
    assert_eq!(preference(&server, id).await, (false, tightened));
    assert_eq!(preference(&server, foreign_id).await, outside);
    let locked = admin.get(&server, &device).await;
    assert!(locked.body.contains("Ask first"));
    assert!(locked.body.contains("Company policy"));
    assert!(locked
        .body
        .contains("Your company requires the person at the workstation"));
    assert_eq!(
        edit(&server, &admin, &device_edit, tightened, true)
            .await
            .status,
        StatusCode::CONFLICT
    );

    let response = edit(&server, &admin, &org_edit, tightened, false).await;
    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    let (required, relaxed) = company_requirement(&server, org).await;
    assert!(!required && relaxed > tightened);
    assert_eq!(
        edit(&server, &admin, &device_edit, old_revision, true)
            .await
            .status,
        StatusCode::CONFLICT
    );
    let restored = admin.get(&server, &device).await;
    assert!(restored.body.contains("Default policy"));
    assert!(!restored.body.contains("desktop-policy enable"));
    assert_eq!(preference(&server, id).await, (false, tightened));

    let audit: Vec<(String, Uuid, Value)> = sqlx::query_as(
        "SELECT action, target_id, detail FROM audit_events WHERE organization_id = $1
          AND action IN ('device.desktop_policy', 'organization.desktop_policy') ORDER BY id",
    )
    .bind(org)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0].0, "device.desktop_policy");
    assert_eq!(audit[0].1, id);
    assert_eq!(audit[0].2["to_unattended_allowed"], true);
    assert_eq!(audit[1].0, "organization.desktop_policy");
    assert_eq!(audit[1].1, org);
    assert_eq!(audit[1].2["workstation_exceptions_cleared"], 1);
    assert_eq!(audit[2].2["to_approval_required"], false);
    server.stop().await;
}
