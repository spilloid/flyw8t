//! Manual acceptance with an installed Windows agent and a person at the PC.
//! No provider is armed. Only the isolated admin, browser and TLS listener are fixtures.
use super::*;
use crate::common::ADMIN_EMAIL;
use crate::desktop_pilot::{sign_in, wait_for_windows};
use flyw8t_protocol::desktop::{CAP_DESKTOP_LIVE, CAP_DESKTOP_RECEIPTS};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};
use tokio::time::{sleep, Instant};

const LONG: Duration = Duration::from_secs(900);

async fn snapshot(cdp: &mut Cdp, tab: &str) -> Value {
    cdp.eval(
        tab,
        r#"(() => {
      const root=document.querySelector('#desktop-alpha');
      const canvas=document.querySelector('#desktop-alpha-frame');
      const status=document.querySelector('#desktop-alpha-status')?.textContent;
      return {
        page:location.pathname==='/sudo'?'sudo':root?'device':'other',
        state:root?.dataset.state,
        frames:Number(canvas?.dataset.frames||0),
        visible:canvas?.hidden===false,
        control:root?.dataset.control==='true',
        available:document.querySelector('#desktop-alpha-control')?.disabled===false,
        sockets:Number(sessionStorage.getItem('openedDesktopSockets')||0),
        support:sessionStorage.getItem('visitedSupport')==='yes',
        denied:status?.includes('denied')===true,
        stopped:status?.includes('stopped the session')===true,
        timeout:status?.includes('did not approve')===true,
        unavailable:status?.includes('unavailable')===true,
        changed:status?.includes('changed')===true
      };
    })()"#,
    )
    .await
}

async fn pointer(cdp: &mut Cdp, tab: &str) {
    let center = cdp
        .eval(
            tab,
            r#"(() => {
        const c=document.querySelector('#desktop-alpha-frame');
        c.scrollIntoView({block:'center'});
        const r=c.getBoundingClientRect();
        return [r.left+r.width/2,r.top+r.height*0.65];
    })()"#,
        )
        .await;
    for (kind, buttons) in [("mousePressed", 1), ("mouseReleased", 0)] {
        cdp.call(Some(tab),"Input.dispatchMouseEvent",json!({"type":kind,"x":center[0],"y":center[1],"button":"left","buttons":buttons,"clickCount":1})).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "dedicated VM 104, isolated network, human approval and disposable PostgreSQL only"]
async fn installed_windows_console() {
    let dir = Path::new("/check/private");
    let meta = fs::symlink_metadata(dir).unwrap();
    assert!(meta.is_dir() && meta.permissions().mode() & 0o077 == 0);
    for name in ["enroll.json", "action", "status"] {
        assert!(!dir.join(name).exists());
    }
    let base = "https://localhost:19445";
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "10.0.2.100".into()]).unwrap();
    let pem = cert.cert.pem();
    let pin = STANDARD.encode(digest(&SHA256, &cert.key_pair.public_key_der()));
    let tls = tempfile::tempdir().unwrap();
    let crt = tls.path().join("lab.crt");
    let key = tls.path().join("lab.key");
    fs::write(&crt, &pem).unwrap();
    fs::write(&key, cert.key_pair.serialize_pem()).unwrap();
    let password = Uuid::new_v4().simple().to_string();
    let mut config = test_config(&fresh_database().await);
    config.bind = "127.0.0.1:19445".parse().unwrap();
    config.public_url = base.into();
    config.tls = Some((crt, key));
    config.bootstrap_admin = Some((ADMIN_EMAIL.into(), password.clone()));
    config.require_mfa = true;
    let server = start(config).await;
    let (admin, _factor) = sign_in(&server, &password).await;
    let (mut cdp, tab, mut child, _profile) = open_browser(base, &pin, &admin).await;
    cdp.call(Some(&tab), "WebAuthn.enable", json!({})).await;
    cdp.call(
        Some(&tab),
        "WebAuthn.addVirtualAuthenticator",
        json!({"options":{
            "protocol":"ctap2","transport":"internal","hasResidentKey":true,
            "hasUserVerification":true,"isUserVerified":true,"automaticPresenceSimulation":true
        }}),
    )
    .await;
    navigate(&mut cdp, &tab, &format!("{base}/account/passkeys/new")).await;
    cdp.wait_for(
        &tab,
        "registration",
        "!!document.querySelector('#webauthn button:enabled')",
        WAIT,
    )
    .await;
    cdp.eval(
        &tab,
        "document.querySelector('#webauthn input[name=name]').value='Lab browser'",
    )
    .await;
    cdp.click(&tab, CONFIRM).await;
    cdp.wait_for(
        &tab,
        "disposable browser passkey",
        "location.search==='?m=passkey-added'",
        WAIT,
    )
    .await;
    let org = admin.create_org(&server, "VM 104 installed agent").await;
    let token = admin.enrollment_token(&server, org, "15", "1").await;
    let mut handoff = tempfile::NamedTempFile::new_in(dir).unwrap();
    serde_json::to_writer(&mut handoff, &json!({"token":token,"ca_cert_pem":pem})).unwrap();
    handoff.flush().unwrap();
    handoff
        .into_temp_path()
        .persist_noclobber(dir.join("enroll.json"))
        .unwrap();
    println!("LAB awaiting installation");
    let device = wait_for_windows(&server, org, &flyw8t_server::auth::digest(&token), LONG).await;
    fs::remove_file(dir.join("enroll.json")).unwrap();
    let name: String = sqlx::query_scalar("SELECT hostname FROM devices WHERE id=$1")
        .bind(device)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(name.eq_ignore_ascii_case("FLYW8T-LAB"));
    assert!(
        !server.state.desktop_alpha.is_armed_for(device)
            && !server.state.desktop_pilot.is_armed_for(device)
    );
    let connection = server.state.registry.current_conn(device).unwrap();
    for cap in [CAP_DESKTOP_LIVE, CAP_DESKTOP_RECEIPTS] {
        assert!(server
            .state
            .registry
            .has_capability(device, connection, cap));
    }
    let path = format!("/devices/{device}");
    let url = format!("{base}{path}");
    navigate(&mut cdp, &tab, &url).await;
    cdp.wait_for(
        &tab,
        "device page",
        "!!document.querySelector('#desktop-alpha')",
        WAIT,
    )
    .await;
    let mut last = String::new();
    let mut observed = 0;
    let mut saw_view = false;
    let mut saw_stop = false;
    let mut saw_denial = false;
    let mut resumed_control = false;
    let mut saw_reconnect = false;
    let mut prompted = false;
    let mut requested = String::new();
    let mut submitted = 0;
    let mut launch = None;
    let mut expected_control = false;
    let mut sudo_pending = false;
    let mut requested_sockets = 0;
    let deadline = Instant::now() + Duration::from_secs(2700);
    loop {
        assert!(Instant::now() < deadline, "operator window ended");
        let state = snapshot(&mut cdp, &tab).await;
        assert_ne!(state["support"], true);
        let frames = state["frames"].as_u64().unwrap_or(0);
        if state["denied"] == true || state["timeout"] == true || state["stopped"] == true {
            assert_eq!(state["visible"], false);
            assert_eq!(frames, 0);
            saw_denial |= state["denied"] == true;
            saw_stop |= state["stopped"] == true;
        }
        if state["state"] == "waiting" {
            assert_eq!(state["visible"], false);
            assert_eq!(frames, 0);
        }
        let mut discreet = state.clone();
        discreet["frames"] = json!(frames.min(3));
        let label = discreet.to_string();
        if label != last {
            println!("LAB {label}");
            last = label;
        }
        if frames > 0 && state["visible"] == true {
            if let Some(started) = launch.take() {
                assert_eq!(state["control"], expected_control);
                assert_eq!(state["sockets"], requested_sockets);
                assert_eq!(cdp.eval(&tab, "location.pathname").await, path);
                assert_eq!(
                    cdp.eval(&tab, "sessionStorage.getItem('flyw8t.desktop.resume')")
                        .await,
                    Value::Null
                );
                println!(
                    "LAB first visible frame after {} ms including operator reaction",
                    Instant::now().duration_since(started).as_millis()
                );
                saw_view |= !expected_control;
                saw_reconnect |= requested == "reconnect" && expected_control;
                if requested == "expired-control" {
                    assert!(prompted, "control resumed without a passkey prompt");
                    resumed_control = true;
                }
                observed += 1;
            }
        }
        fs::write(dir.join("next"), state.to_string()).unwrap();
        fs::rename(dir.join("next"), dir.join("status")).unwrap();
        if sudo_pending && state["page"] == "sudo" {
            wait_for_sudo(&mut cdp, &tab).await;
            assert_eq!(state["sockets"], requested_sockets - 1);
            println!("LAB sudo prompted before socket");
            sudo_pending = false;
            prompted = true;
            cdp.click(&tab, CONFIRM).await;
        }
        if let Ok(input) = fs::read_to_string(dir.join("action")) {
            fs::remove_file(dir.join("action")).unwrap();
            let action = input.trim();
            match action {
                "refresh" if state["visible"] == false => navigate(&mut cdp, &tab, &url).await,
                "control" | "view" | "reconnect" | "expired-control"
                    if state["visible"] == false =>
                {
                    if action == "expired-control" {
                        sqlx::query("UPDATE sessions SET sudo_until=clock_timestamp()-interval '1 second' WHERE revoked_at IS NULL").execute(&server.state.db).await.unwrap();
                    }
                    let button = match action {
                        "view" => "view",
                        "reconnect" => "reconnect",
                        _ => "control",
                    };
                    let selector = format!("#desktop-alpha-{button}");
                    let enabled = cdp
                        .eval(
                            &tab,
                            &format!(
                                "!!document.querySelector('{selector}:enabled:not([hidden])')"
                            ),
                        )
                        .await;
                    if enabled == true {
                        if action != "reconnect" {
                            expected_control = action != "view";
                        }
                        requested = action.to_owned();
                        prompted = false;
                        sudo_pending = true;
                        requested_sockets = state["sockets"].as_u64().unwrap() + 1;
                        launch = Some(Instant::now());
                        cdp.click(&tab, &selector).await;
                        println!("LAB clicked {action}");
                    } else {
                        println!("LAB unavailable button");
                    }
                }
                "close" => cdp.click(&tab, "#desktop-alpha-close").await,
                "notepad"
                    if state["control"] == true
                        && state["visible"] == true
                        && state["state"] == "live" =>
                {
                    pointer(&mut cdp, &tab).await;
                    sleep(Duration::from_millis(350)).await;
                    let focused = cdp.eval(
                        &tab,
                        "document.hasFocus() && !document.hidden && document.activeElement === document.querySelector('#desktop-alpha-frame') && document.querySelector('#desktop-alpha').dataset.state==='live'",
                    ).await;
                    if focused == true {
                        sentence(&mut cdp, &tab).await;
                        submitted += 1;
                        println!("LAB submitted pointer and fixed typing trial");
                    }
                }
                "finish"
                    if matches!(state["state"].as_str(), Some("closed" | "idle" | "error")) =>
                {
                    break
                }
                _ => println!("LAB ignored unavailable action"),
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
    child.kill().await.unwrap();
    sleep(Duration::from_secs(6)).await;
    let invitations: i64 = sqlx::query_scalar("SELECT count(*) FROM support_sessions")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(invitations, 0);
    println!("LAB observations {observed}, invitations {invitations}");
    server.stop().await;
    // Delivery and text fidelity still require independent observation on Windows.
    assert!(
        saw_denial && saw_view && saw_stop,
        "incomplete local consent checks"
    );
    assert!(
        resumed_control && saw_reconnect && submitted > 0,
        "incomplete control checks"
    );
}
