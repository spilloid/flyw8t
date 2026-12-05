mod common;

use axum::http::{header, HeaderMap, StatusCode};
use common::{enrolled, start_fresh, wait_connected, wait_for, TestServer};
use flyw8t_domain::desktop::{
    Attempt, Binding, EndReason, Endpoint, EndpointReport, Event, PhysicalDesktop, Rejected, State,
    Technician,
};
use flyw8t_domain::support::Capability;
use flyw8t_server::auth;
use flyw8t_server::desktop_audit::{self, AttemptKey, ResultOfObservation};
use flyw8t_server::error::AppError;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

fn report(attempt: &Attempt, observation: EndpointReport) -> Event {
    Event::EndpointReport {
        from: attempt.endpoint,
        binding: attempt.binding,
        report: observation,
    }
}

async fn hold_device(server: &TestServer, id: Uuid) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut lock = server.state.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM devices WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    lock
}

async fn wait_for_receipt_device_lock(server: &TestServer) {
    wait_for("receipt waiting on enrollment lock", Duration::from_secs(5), || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
               AND wait_event_type = 'Lock' AND query LIKE 'SELECT d.id FROM devices d JOIN device_credentials c%')",
        )
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: set FLYW8T_TEST_DATABASE_URL"]
async fn native_receipts_are_atomic_scoped_idempotent_and_honest_on_disconnect() {
    let server = start_fresh().await;
    let (admin, organization_id, agent) = enrolled(&server).await;
    let device_id = agent.device_id;
    let other_org = admin.create_org(&server, "Other organization").await;
    let technician_email = "native-technician@example.test";
    let other_email = "other-technician@example.test";
    let password = "long-enough-password";
    for (email, org) in [
        (technician_email, organization_id),
        (other_email, other_org),
    ] {
        let created = admin
            .post(
                &server,
                "/admin/users",
                &[
                    ("email", email),
                    ("display_name", "Technician"),
                    ("password", password),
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
    }
    let outside_viewer = server.login(other_email, password).await;
    let technician = server.login(technician_email, password).await;
    let activity_path = format!("/devices/{device_id}/activity");
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, technician.cookie.parse().unwrap());
    let principal = auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
    let (stop, task) = agent.connect(&server.url());
    wait_connected(&server, device_id).await;
    // The real test agent reports this host's OS after connecting. Wait for that
    // initial inventory before setting the Windows fixture used by this store.
    wait_for("initial inventory", Duration::from_secs(10), || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM inventory_snapshots WHERE device_id = $1)",
        )
        .bind(device_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let attempt = Attempt {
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
            peer_sha256: [42; 32],
        },
        start_before: OffsetDateTime::now_utc() + time::Duration::minutes(2),
    };
    let key = AttemptKey::from(&attempt);
    let first = report(&attempt, EndpointReport::FirstFrameSent);
    let ended = report(&attempt, EndpointReport::Ended(EndReason::LocalStop));
    let observe = |key, event, viewer| desktop_audit::observe(&server.state, key, event, viewer);
    assert!(matches!(
        observe(key, first, Some(&principal)).await,
        Err(AppError::NotFound)
    ));
    desktop_audit::reserve(&server.state, &attempt, &principal)
        .await
        .unwrap();
    let outside = AttemptKey {
        organization_id: Uuid::new_v4(),
        ..key
    };
    assert!(matches!(
        observe(outside, first, Some(&principal)).await,
        Err(AppError::NotFound)
    ));
    let wrong_device = AttemptKey {
        device_id: Uuid::new_v4(),
        ..key
    };
    assert!(matches!(
        observe(wrong_device, first, Some(&principal)).await,
        Err(AppError::NotFound)
    ));
    assert_eq!(
        observe(key, ended, None).await.unwrap(),
        ResultOfObservation::Rejected(Rejected::EndBeforeStart)
    );
    let mut mismatched = attempt;
    mismatched.binding.technician.browser_session_id = Uuid::new_v4();
    assert_eq!(
        observe(
            key,
            report(&mismatched, EndpointReport::FirstFrameSent),
            Some(&principal)
        )
        .await
        .unwrap(),
        ResultOfObservation::Rejected(Rejected::WrongBinding)
    );
    assert!(matches!(
        observe(key, first, None).await,
        Err(AppError::Unauthorized)
    ));
    let mut wrong_browser = principal.clone();
    wrong_browser.session_id = Some(Uuid::new_v4());
    assert!(matches!(
        observe(key, first, Some(&wrong_browser)).await,
        Err(AppError::Forbidden)
    ));

    // Receipt admission must check the browser after waiting on an enrollment row.
    let short_browser = server.login(technician_email, password).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, short_browser.cookie.parse().unwrap());
    let short_principal = auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
    let session_id = short_principal.session_id.unwrap();
    let mut expiring = attempt;
    expiring.binding.attempt_id = Uuid::new_v4();
    expiring.binding.technician.browser_session_id = session_id;
    desktop_audit::reserve(&server.state, &expiring, &short_principal)
        .await
        .unwrap();
    let device_lock = hold_device(&server, device_id).await;
    let expiry = sqlx::query_scalar::<_, OffsetDateTime>(
        "UPDATE sessions SET expires_at = clock_timestamp() + interval '5 seconds'
         WHERE id = $1 RETURNING expires_at",
    )
    .bind(session_id)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    let state = server.state.clone();
    let pending = tokio::spawn(async move {
        desktop_audit::observe(
            &state,
            AttemptKey::from(&expiring),
            report(&expiring, EndpointReport::FirstFrameSent),
            Some(&short_principal),
        )
        .await
    });
    wait_for_receipt_device_lock(&server).await;
    let time_before_unlock = sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(
        time_before_unlock < expiry,
        "receipt must wait before expiry"
    );
    sqlx::query("SELECT pg_sleep_until($1)")
        .bind(expiry)
        .execute(&server.state.db)
        .await
        .unwrap();
    device_lock.commit().await.unwrap();
    assert!(matches!(
        pending.await.unwrap(),
        Err(AppError::Unauthorized)
    ));

    // An audit insert failure rolls back the transition itself.
    sqlx::query("ALTER TABLE audit_events ADD CONSTRAINT fixture_reject_native_start CHECK (action <> 'device.native_desktop.started')")
        .execute(&server.state.db).await.unwrap();
    assert!(observe(key, first, Some(&principal)).await.is_err());
    let stored = sqlx::query_scalar::<_, sqlx::types::Json<State>>(
        "SELECT state FROM native_desktop_attempts WHERE attempt_id = $1",
    )
    .bind(key.attempt_id)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(stored.0, State::AwaitingEndpoint);
    sqlx::query("ALTER TABLE audit_events DROP CONSTRAINT fixture_reject_native_start")
        .execute(&server.state.db)
        .await
        .unwrap();

    let (a, b) = tokio::join!(
        observe(key, first, Some(&principal)),
        observe(key, first, Some(&principal))
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    assert!(outcomes.contains(&ResultOfObservation::Applied(State::Started)));
    assert!(outcomes.contains(&ResultOfObservation::AlreadyObserved));
    assert!(matches!(
        desktop_audit::reserve(&server.state, &attempt, &principal).await,
        Err(AppError::Conflict(_))
    ));
    assert_eq!(
        observe(key, Event::StopRequested, None).await.unwrap(),
        ResultOfObservation::Applied(State::Stopping)
    );
    let stopping = admin.get(&server, &activity_path).await;
    assert_eq!(stopping.status, StatusCode::OK);
    assert!(stopping
        .body
        .contains("Device confirmed native desktop session start"));
    assert!(!stopping
        .body
        .contains("Device confirmed native desktop session end"));
    let mut device_lock = hold_device(&server, device_id).await;
    let state = server.state.clone();
    let pending_end =
        tokio::spawn(async move { desktop_audit::observe(&state, key, ended, None).await });
    wait_for_receipt_device_lock(&server).await;
    let before_end = sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
        .fetch_one(&mut *device_lock)
        .await
        .unwrap();
    device_lock.commit().await.unwrap();
    assert_eq!(
        pending_end.await.unwrap().unwrap(),
        ResultOfObservation::Applied(State::Ended(EndReason::LocalStop))
    );
    assert_eq!(
        observe(key, ended, None).await.unwrap(),
        ResultOfObservation::AlreadyObserved
    );

    let mut lost = attempt;
    lost.binding.attempt_id = Uuid::new_v4();
    let lost_key = AttemptKey::from(&lost);
    desktop_audit::reserve(&server.state, &lost, &principal)
        .await
        .unwrap();
    let mut no_start = attempt;
    no_start.binding.attempt_id = Uuid::new_v4();
    let no_start_key = AttemptKey::from(&no_start);
    desktop_audit::reserve(&server.state, &no_start, &principal)
        .await
        .unwrap();
    assert_eq!(
        observe(
            lost_key,
            report(&lost, EndpointReport::FirstFrameSent),
            Some(&principal)
        )
        .await
        .unwrap(),
        ResultOfObservation::Applied(State::Started)
    );
    stop.cancel();
    task.await.unwrap().unwrap();
    wait_for(
        "agent connection removal",
        Duration::from_secs(5),
        || async { server.state.registry.current_conn(device_id).is_none() },
    )
    .await;
    assert_eq!(
        observe(
            lost_key,
            report(&lost, EndpointReport::Ended(EndReason::LocalStop)),
            None
        )
        .await
        .unwrap(),
        ResultOfObservation::Rejected(Rejected::WrongEndpoint)
    );
    let loss = Event::ObservationLost(lost.endpoint);
    assert_eq!(
        observe(lost_key, loss, None).await.unwrap(),
        ResultOfObservation::Applied(State::OutcomeUnknown)
    );
    assert_eq!(
        observe(lost_key, loss, None).await.unwrap(),
        ResultOfObservation::AlreadyObserved
    );
    assert_eq!(
        observe(
            no_start_key,
            Event::ObservationLost(no_start.endpoint),
            None
        )
        .await
        .unwrap(),
        ResultOfObservation::Applied(State::OutcomeUnknown)
    );

    let entries: Vec<(
        String,
        String,
        Option<Uuid>,
        serde_json::Value,
        OffsetDateTime,
    )> = sqlx::query_as(
        "SELECT action, outcome, actor_id, detail, at FROM audit_events
         WHERE organization_id = $1 AND target_id = $2
           AND action LIKE 'device.native_desktop.%' ORDER BY id",
    )
    .bind(organization_id)
    .bind(device_id)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|(action, outcome, actor_id, _, _)| (action.as_str(), outcome.as_str(), *actor_id))
            .collect::<Vec<_>>(),
        [
            ("device.native_desktop.started", "success", Some(device_id)),
            ("device.native_desktop.ended", "success", Some(device_id)),
            ("device.native_desktop.started", "success", Some(device_id)),
            ("device.native_desktop.outcome_unknown", "failed", None),
            ("device.native_desktop.outcome_unknown", "failed", None),
        ]
    );
    assert_eq!(entries[1].3["reason"], "local_stop");
    assert_eq!(entries[3].3["start_observed"], true);
    assert_eq!(entries[4].3["start_observed"], false);
    assert!(entries.windows(2).all(|pair| pair[0].4 <= pair[1].4));
    assert!(entries[1].4 >= before_end);
    for (_, _, _, detail, _) in entries {
        assert_eq!(detail["technician_id"], principal.user_id.to_string());
        assert_eq!(detail["technician"], principal.email);
        assert_eq!(detail["desktop"], "sign_in");
        assert!(!detail.as_object().unwrap().contains_key("peer_sha256"));
        assert!(!detail
            .as_object()
            .unwrap()
            .contains_key("desktop_incarnation"));
    }
    let activity = admin.get(&server, &activity_path).await;
    assert_eq!(activity.status, StatusCode::OK);
    assert_eq!(activity.body.matches(technician_email).count(), 5);
    for (label, count) in [
        ("Device confirmed native desktop session start", 2),
        ("Device confirmed native desktop session end", 1),
        ("Native desktop session end outcome unknown", 1),
        ("Native desktop session start outcome unknown", 1),
        ("Windows sign-in desktop", 5),
    ] {
        assert_eq!(activity.body.matches(label).count(), count, "{label}");
    }
    for (attempt_id, count) in [
        (key.attempt_id, 2),
        (lost_key.attempt_id, 2),
        (no_start_key.attempt_id, 1),
    ] {
        assert_eq!(
            activity.body.matches(&attempt_id.to_string()).count(),
            count
        );
    }
    assert!(!activity.body.contains("outcome unknown (failed)"));
    assert_eq!(
        outside_viewer.get(&server, &activity_path).await.status,
        StatusCode::NOT_FOUND
    );
    server.stop().await;
}
