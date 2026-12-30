//! Manual acceptance with an installed Windows agent and a person at the PC.
//! The default VM 104 mode expects FLYW8T-LAB at 10.0.2.100 and exercises Ask first.
//! FLYW8T_INSTALLED_WINDOWS_VM=107 selects FLYWAT-ALPHA. Set FLYW8T_TEST_AGENT_TLS_IP for the private TLS listener.
//! Both use a disposable database, enrollment, browser passkey and localhost:19445 TLS listener.
//! In VM 107 mode, opt in locally on VM 107 and use the handoff in /check/private.
//! The browser enables the matching workstation policy and waits for the agent to apply it.
//! Write commands atomically to /check/private/action and read /check/private/status.
//! Use view, close, expired-control, notepad, typing-confirmed, close, reconnect, local Stop,
//! policy-demote, and finish in that order, waiting for the reported state after each action.
//! Manual confirmation requires typing-confirmed <attempt UUID> after inspecting Notepad.
//! For the independent test page use FLYW8T_TEST_TYPING=1. See scripts/desktop-qa/README.md.
//! FLYW8T_TEST_CONSENT_MATRIX=1 on VM 107 starts in Ask first. See docs/desktop-acceptance.md.
//! FLYW8T_TEST_COLD_BOOT=1 tests only the isolated signed-out fixture. Additionally set
//! FLYW8T_TEST_POWER_CYCLE=1 to pause after policy confirmation for an independently
//! observed guest shutdown and cold start. A changed connection alone proves no reboot.
//! FLYW8T_TEST_STOP_SHORTCUT=1 adds an independent console Stop on view and
//! a browser keyboard Stop on control. Neither action authorizes a session.
//! Use the Windows notice's Stop button for local Stop. No provider is armed.
use super::*;
use crate::common::ADMIN_EMAIL;
use crate::desktop_pilot::{sign_in, wait_for_windows};
use flyw8t_protocol::desktop::{
    CAP_DESKTOP_LIVE, CAP_DESKTOP_PROMPT_OUTCOME, CAP_DESKTOP_RECEIPTS,
};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};
use tokio::time::{sleep, Instant};

#[derive(Clone, Copy)]
enum InstalledVm {
    AskFirst104,
    Notify107,
}

impl InstalledVm {
    fn selected() -> Self {
        match std::env::var("FLYW8T_INSTALLED_WINDOWS_VM") {
            Err(std::env::VarError::NotPresent) => Self::AskFirst104,
            Ok(value) if value == "107" => Self::Notify107,
            Ok(value) if value == "104" => Self::AskFirst104,
            _ => panic!("FLYW8T_INSTALLED_WINDOWS_VM must be 104 or 107"),
        }
    }

    fn identity(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::AskFirst104 => ("FLYW8T-LAB", "10.0.2.100", "VM 104 installed agent"),
            Self::Notify107 => ("FLYWAT-ALPHA", "10.107.0.100", "VM 107 installed agent"),
        }
    }
}

const LONG: Duration = Duration::from_secs(900);

async fn snapshot(cdp: &mut Cdp, tab: &str) -> Value {
    cdp.eval(
        tab,
        r#"(() => {
      const root=document.querySelector('#desktop-alpha');
      const canvas=document.querySelector('#desktop-alpha-frame');
      const status=document.querySelector('#desktop-alpha-status')?.textContent;
      const hint=document.querySelector('#desktop-availability')?.textContent;
      return {
        signIn:root?.dataset.signIn==='true',
        pending:hint?.includes('Waiting for') || hint?.includes('not applied'),
        uncertain:hint?.includes('could not verify'),
        unsupported:hint?.includes('cannot control'),
        signedOut:hint?.includes('Nobody is signed in') || hint?.includes('Windows is signed out'),
        locked:hint?.includes('Windows is locked'),
        offline:hint?.includes('device is offline'),
        notify:root?.dataset.unattended==='true',
        revoked:status?.includes('could no longer confirm'),
        page:location.pathname==='/sudo'?'sudo':root?'device':'other',
        state:root?.dataset.state,
        frames:Number(canvas?.dataset.frames||0),
        visible:canvas?.hidden===false,
        control:root?.dataset.control==='true',
        available:document.querySelector('#desktop-alpha-control')?.disabled===false,
        sockets:Number(sessionStorage.getItem('openedDesktopSockets')||0),
        support:sessionStorage.getItem('visitedSupport')==='yes',
        approval:sessionStorage.getItem('installedDesktopApproval'),
        endReason:sessionStorage.getItem('installedDesktopEnd'),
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

async fn set_workstation_policy(cdp: &mut Cdp, tab: &str, base: &str, path: &str, enabled: bool) {
    navigate(cdp, tab, &format!("{base}/sudo?next={path}")).await;
    wait_for_sudo(cdp, tab).await;
    press(cdp, tab, CONFIRM).await;
    save_policy(cdp, tab, path, enabled).await;
    verify_policy(cdp, tab, base, path, enabled).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "dedicated VM 104 or opt-in VM 107, isolated network, human approval and disposable PostgreSQL only"]
async fn installed_windows_console() {
    let vm = InstalledVm::selected();
    let cold = std::env::var("FLYW8T_TEST_COLD_BOOT").is_ok_and(|v| v == "1");
    assert!(!cold || matches!(vm, InstalledVm::AskFirst104));
    let power_cycle = cold && std::env::var("FLYW8T_TEST_POWER_CYCLE").is_ok_and(|v| v == "1");
    let notify_mode = cold || matches!(vm, InstalledVm::Notify107);
    let matrix = std::env::var("FLYW8T_TEST_CONSENT_MATRIX").is_ok_and(|v| v == "1");
    assert!(!matrix || notify_mode, "consent matrix requires VM 107");
    let automated = std::env::var("FLYW8T_TEST_TYPING").is_ok_and(|v| v == "1");
    assert!(
        !automated || (notify_mode && !matrix),
        "typing requires the isolated VM 107 Notify run"
    );
    assert!(!cold || (!matrix && !automated));
    let (hostname, ip, org_name) = vm.identity();
    let ip = match std::env::var("FLYW8T_TEST_AGENT_TLS_IP") {
        Ok(value) if notify_mode => {
            let address: std::net::Ipv4Addr = value.parse().expect("private test IPv4 address");
            assert!(address.is_private());
            address.to_string()
        }
        Err(std::env::VarError::NotPresent) => ip.to_owned(),
        _ => panic!("explicit TLS address is for the isolated VM 107 fixture only"),
    };
    let dir = Path::new("/check/private");
    let meta = fs::symlink_metadata(dir).unwrap();
    assert!(meta.is_dir() && meta.permissions().mode() & 0o077 == 0);
    let observer = dir.join("typing");
    if automated {
        let meta = fs::symlink_metadata(&observer).expect("private typing directory");
        assert!(meta.is_dir() && meta.permissions().mode() & 0o077 == 0);
        assert!(fs::read_dir(&observer).unwrap().next().is_none());
    }
    for name in ["enroll.json", "action", "status"] {
        assert!(!dir.join(name).exists());
    }
    let base = "https://localhost:19445";
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), ip]).unwrap();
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
    let public_key = cold.then(|| {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let private = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(private.as_ref()).unwrap();
        config.desktop_signer =
            Some(flyw8t_server::config::DesktopSigner::load(file.path()).unwrap());
        STANDARD.encode(key.public_key().as_ref())
    });
    let server = start(config).await;
    let (admin, _factor) = sign_in(&server, &password).await;
    let (mut cdp, tab, mut child, _profile) = open_browser(base, &pin, &admin).await;
    if notify_mode {
        cdp.call(
            Some(&tab),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({
                "source": r#"
                    const InstalledDesktopSocket = window.WebSocket;
                    window.WebSocket = class extends InstalledDesktopSocket {
                        constructor(url, ...options) {
                            super(url, ...options);
                            if (!/^\/api\/devices\/[^/]+\/desktop$/.test(new URL(url, location.href).pathname)) return;
                            sessionStorage.removeItem("installedDesktopApproval");
                            sessionStorage.removeItem("installedDesktopEnd");
                            this.addEventListener("message", ({data}) => {
                                if (typeof data !== "string") return;
                                const message = JSON.parse(data);
                                if (message.type === "ended" && /^[a-z_]{1,32}$/.test(message.reason)) {
                                    sessionStorage.setItem("installedDesktopEnd", message.reason);
                                }
                                if (message.type === "waiting") {
                                    sessionStorage.setItem("installedDesktopApproval", String(message.approval));
                                }
                            });
                        }
                    };
                "#
            }),
        )
        .await;
    }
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
    press(&mut cdp, &tab, CONFIRM).await;
    cdp.wait_for(
        &tab,
        "disposable browser passkey",
        "location.search==='?m=passkey-added'",
        WAIT,
    )
    .await;
    let org = admin.create_org(&server, org_name).await;
    let token = admin.enrollment_token(&server, org, "15", "1").await;
    let mut handoff = tempfile::NamedTempFile::new_in(dir).unwrap();
    let mut package = json!({"token":token,"ca_cert_pem":pem});
    if let Some(key) = public_key {
        package["public_key"] = json!(key);
        package["organization_id"] = json!(org);
    }
    serde_json::to_writer(&mut handoff, &package).unwrap();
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
    assert!(name.eq_ignore_ascii_case(hostname));
    assert!(
        !server.state.desktop_alpha.is_armed_for(device)
            && !server.state.desktop_pilot.is_armed_for(device)
    );
    let mut connection = server.state.registry.current_conn(device).unwrap();
    for cap in [CAP_DESKTOP_LIVE, CAP_DESKTOP_RECEIPTS] {
        assert!(server
            .state
            .registry
            .has_capability(device, connection, cap));
    }
    if matrix || !notify_mode {
        assert!(
            server
                .state
                .registry
                .has_capability(device, connection, CAP_DESKTOP_PROMPT_OUTCOME),
            "the installed Windows agent cannot confirm prompt outcomes"
        );
    }
    let path = format!("/devices/{device}");
    let url = format!("{base}{path}");
    if matrix {
        assert!(server
            .state
            .registry
            .has_capability(device, connection, CAP_CONSOLE_STATE));
    } else if notify_mode {
        set_workstation_policy(&mut cdp, &tab, base, &path, true).await;
        println!("LAB Notify with Stop policy applied");
        if power_cycle {
            println!("LAB waiting for independent cold start");
            let deadline = Instant::now() + LONG;
            loop {
                if let Some(next) = server
                    .state
                    .registry
                    .current_conn(device)
                    .filter(|c| *c != connection)
                {
                    connection = next;
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "no new connection after power cycle"
                );
                sleep(Duration::from_millis(250)).await;
            }
            // The socket can register while the service is still taking
            // initial inventory after a cold boot. Wait for actual policy
            // confirmation before timing the viewer.
            // Navigating to the same URL with just a fragment change can
            // reuse the pre-boot document. Prove the policy and sign-in
            // observation together on a newly fetched page for this device.
            navigate(&mut cdp, &tab, "about:blank").await;
            cdp.wait_for(
                &tab,
                "old device document retired",
                "location.href==='about:blank'",
                WAIT,
            )
            .await;
            navigate(&mut cdp, &tab, &url).await;
            cdp.wait_for(&tab, "fresh device header", "document.body?.hasAttribute('data-console-ready') && !!document.querySelector('#desktop-alpha')", WAIT).await;
            let initial = snapshot(&mut cdp, &tab).await;
            println!(
                "LAB pending policy on first device page {}",
                initial["pending"]
            );
            // The product itself must recover if the first document precedes
            // the policy report. The test never refreshes or issues a grant.
            cdp.wait_for(
                &tab,
                "confirmed Windows sign-in target",
                r#"
                document.querySelector('#desktop-alpha')?.dataset.signIn === 'true'
                && document.querySelector('#desktop-alpha')?.dataset.unattended === 'true'
                && document.querySelector('#desktop-alpha-control')?.disabled === false
            "#,
                Duration::from_secs(100),
            )
            .await;
            assert_eq!(server.state.registry.current_conn(device), Some(connection));
            assert_eq!(snapshot(&mut cdp, &tab).await["sockets"], 0);
            println!(
                "LAB same enrollment, sign-in target and opt-in confirmed on a new connection"
            );
        }
    }
    if !power_cycle {
        navigate(&mut cdp, &tab, &url).await;
    }
    cdp.wait_for(
        &tab,
        "device page",
        "!!document.querySelector('#desktop-alpha')",
        WAIT,
    )
    .await;
    if cold {
        assert!(server.state.registry.has_capability(
            device,
            connection,
            flyw8t_protocol::desktop::CAP_SIGN_IN
        ));
        device_ready(&mut cdp, &tab, &path).await;
        let shortcut = std::env::var("FLYW8T_TEST_STOP_SHORTCUT").is_ok_and(|v| v == "1");
        let mut observed_ids = Vec::<Uuid>::new();
        for (button, capability) in [
            ("view", "view_screen"),
            ("control", "control_input"),
            ("reconnect", "control_input"),
        ] {
            let started = Instant::now();
            press(&mut cdp, &tab, &format!("#desktop-alpha-{button}")).await;
            let mut confirmed = false;
            let state = loop {
                let state = snapshot(&mut cdp, &tab).await;
                if state["page"] == "sudo" && !confirmed {
                    wait_for_sudo(&mut cdp, &tab).await;
                    press(&mut cdp, &tab, CONFIRM).await;
                    confirmed = true;
                    continue;
                }
                if state["state"] == "live" && state["frames"].as_u64().unwrap_or_default() >= 3 {
                    break state;
                }
                assert!(
                    started.elapsed() < WAIT,
                    "no decoded sign-in pictures: {state}"
                );
                sleep(Duration::from_millis(100)).await;
            };
            assert_eq!(state["control"], button != "view");
            assert_eq!(state["approval"], "false");
            assert_eq!(state["visible"], true);
            assert_eq!(state["support"], false);
            // A blank capture can still be valid H.264. Reduce in the page,
            // returning only an assertion, never a pixel or screenshot.
            let varied = cdp
                .eval(
                    &tab,
                    r#"(() => {
                const src=document.querySelector('#desktop-alpha-frame');
                const probe=document.createElement('canvas');
                probe.width=64;
                probe.height=36;
                const ctx=probe.getContext('2d');
                ctx.drawImage(src,0,0,64,36);
                const pixels=ctx.getImageData(0,0,64,36).data;
                let min=765, max=0;
                for (let i=0;i<pixels.length;i+=4) {
                    const sum=pixels[i]+pixels[i+1]+pixels[i+2];
                    min=Math.min(min,sum);
                    max=Math.max(max,sum);
                }
                return max-min > 120;
            })()"#,
                )
                .await;
            assert_eq!(varied, true, "blank or near-uniform capture");
            // Reject stale evidence and ambiguous retries, including a second
            // control receipt that might otherwise be mistaken for reconnect.
            let attempts: Vec<(Uuid, Value)> = sqlx::query_as(
                "SELECT attempt_id,binding FROM native_desktop_attempts WHERE device_id=$1 AND NOT (attempt_id = ANY($2))"
            ).bind(device).bind(&observed_ids).fetch_all(&server.state.db).await.unwrap();
            assert_eq!(attempts.len(), 1, "expected one fresh attempt");
            let (id, binding) = attempts.into_iter().next().unwrap();
            observed_ids.push(id);
            assert_eq!(binding["desktop"], "sign_in");
            assert_eq!(binding["capability"], capability);
            println!(
                "LAB {button} three decoded sign-in frames in {} ms",
                started.elapsed().as_millis()
            );
            if button == "control" {
                let start = Instant::now();
                let soak = std::env::var("FLYW8T_TEST_SOAK").is_ok_and(|v| v == "1");
                let (samples, seconds) = if soak { (9, 5) } else { (1, 4) };
                let initial = state["frames"].as_u64().unwrap();
                let mut previous = initial;
                let mut minimum = u64::MAX;
                for _ in 0..samples {
                    sleep(Duration::from_secs(seconds)).await;
                    let later = snapshot(&mut cdp, &tab).await;
                    let frames = later["frames"].as_u64().unwrap();
                    assert!(
                        frames > previous && later["control"] == true && later["visible"] == true,
                        "stream failed after {:?}: {later}",
                        start.elapsed()
                    );
                    minimum = minimum.min(frames - previous);
                    previous = frames;
                }
                println!(
                    "LAB sustained control {:.1} decoded fps, minimum {minimum} pictures per {seconds}s sample",
                    (previous - initial) as f64 / start.elapsed().as_secs_f64()
                );
            }
            let expect_stop = shortcut && button != "reconnect";
            if expect_stop {
                if button == "view" {
                    println!("LAB waiting for console Stop shortcut");
                } else {
                    // Focus the canvas without clicking anything in Windows.
                    assert_eq!(cdp.eval(&tab,"(() => {const c=document.querySelector('#desktop-alpha-frame'); c.focus(); return document.hasFocus() && document.activeElement === c;})()").await, true);
                    for (kind, code, key, modifiers) in [
                        ("rawKeyDown", "ControlLeft", "Control", 2),
                        ("rawKeyDown", "ShiftLeft", "Shift", 10),
                        ("rawKeyDown", "F11", "F11", 10),
                        ("keyUp", "F11", "F11", 10),
                        ("keyUp", "ShiftLeft", "Shift", 2),
                        ("keyUp", "ControlLeft", "Control", 0),
                    ] {
                        cdp.call(
                            Some(&tab),
                            "Input.dispatchKeyEvent",
                            json!({
                                "type":kind,"key":key,"code":code,"modifiers":modifiers
                            }),
                        )
                        .await;
                    }
                }
                let deadline = Instant::now()
                    + if button == "view" {
                        Duration::from_secs(150)
                    } else {
                        WAIT
                    };
                loop {
                    let now = snapshot(&mut cdp, &tab).await;
                    if now["stopped"] == true {
                        break;
                    }
                    assert!(
                        Instant::now() < deadline && now["state"] == "live",
                        "no Stop confirmation: {now}"
                    );
                    sleep(Duration::from_millis(100)).await;
                }
            } else {
                press(&mut cdp, &tab, "#desktop-alpha-close").await;
            }
            let closed = snapshot(&mut cdp, &tab).await;
            assert_eq!(closed["visible"], false);
            assert_eq!(closed["frames"], 0);
            let end = Instant::now() + WAIT;
            loop {
                let state: Value = sqlx::query_scalar("SELECT state FROM native_desktop_attempts WHERE device_id=$1 AND attempt_id=$2")
                    .bind(device).bind(id).fetch_one(&server.state.db).await.unwrap();
                if let Ok(flyw8t_domain::desktop::State::Ended(reason)) =
                    serde_json::from_value::<flyw8t_domain::desktop::State>(state)
                {
                    if expect_stop {
                        assert_eq!(reason, flyw8t_domain::desktop::EndReason::LocalStop);
                        println!("LAB {button} Stop and endpoint cleanup confirmed");
                    }
                    break;
                }
                assert!(Instant::now() < end, "no endpoint cleanup receipt");
                sleep(Duration::from_millis(100)).await;
            }
        }
        set_workstation_policy(&mut cdp, &tab, base, &path, false).await;
        navigate(&mut cdp, &tab, &url).await;
        cdp.wait_for(&tab,"signed-out Ask first blocked","document.querySelector('#desktop-alpha-control')?.disabled && document.querySelector('#desktop-availability')?.textContent.includes('Nobody is signed in')",WAIT).await;
        // Also exercise admission itself from the same authorized browser
        // with stale unattended intent. Never open a socket for this check.
        let denied = cdp
            .eval(
                &tab,
                r#"(async () => {
            const {endpoint,csrf} = document.querySelector('#desktop-alpha').dataset;
            const reply = await fetch(endpoint + '/admit', {
                method: 'POST', headers: {'Content-Type':'application/json'},
                body: JSON.stringify({csrf, control:true, sign_in:true, unattended:true})
            });
            const body = await reply.json();
            return reply.status === 409 && body.error?.includes('Nobody is signed in')
                && !body.ticket && !body.resume;
        })()"#,
            )
            .await;
        assert_eq!(
            denied, true,
            "Ask first must reject a stale unattended request"
        );
        let total: i64 =
            sqlx::query_scalar("SELECT count(*) FROM native_desktop_attempts WHERE device_id=$1")
                .bind(device)
                .fetch_one(&server.state.db)
                .await
                .unwrap();
        assert_eq!(total as usize, observed_ids.len());
        let audited: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (
              SELECT d.attempt_id FROM native_desktop_attempts d
                JOIN audit_events a ON a.organization_id=d.organization_id
                    AND a.target_id=d.device_id AND a.actor_id=d.device_id
                    AND a.detail->>'attempt_id'=d.attempt_id::text
              WHERE d.device_id=$1 AND a.outcome='success'
              GROUP BY d.attempt_id
              HAVING count(*)=2 AND count(*) FILTER (WHERE a.action='device.native_desktop.started')=1
                  AND count(*) FILTER (WHERE a.action='device.native_desktop.ended'
                     AND a.detail->>'reason'=d.state->>'ended')=1
            ) observed"
        ).bind(device).fetch_one(&server.state.db).await.unwrap();
        assert_eq!(audited, total, "every receipt needs its own audit pair");
        println!("LAB Ask first rejected signed-out admission without a new attempt");
        child.kill().await.unwrap();
        server.stop().await;
        return;
    }
    let mut prior_attempts: Option<Vec<Uuid>> = None;
    let mut saw_timeout = false;
    let mut saw_attended = false;
    let mut saw_unattended = false;
    let mut saw_revocation = false;
    let mut saw_signed_out = false;
    let mut saw_offline = false;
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
    let mut manual_attempt = None;
    let mut typing_confirmed = false;
    let mut verified = None;
    let mut policy_demoted = false;
    let mut launch = None;
    let mut expected_control = false;
    let mut sudo_pending = false;
    let mut requested_sockets = 0;
    let deadline = Instant::now() + Duration::from_secs(2700);
    loop {
        assert!(Instant::now() < deadline, "operator window ended");
        let mut state = snapshot(&mut cdp, &tab).await;
        if let Some(id) = manual_attempt {
            state["manualAttempt"] = json!(id);
        }
        if let Some(id) = verified {
            state["testPageAttempt"] = json!(id);
        }
        assert_ne!(state["support"], true);
        let frames = state["frames"].as_u64().unwrap_or(0);
        if matrix {
            if state["signedOut"] == true || state["offline"] == true || state["locked"] == true {
                assert_eq!(state["available"], false);
                assert_eq!(state["visible"], false);
                saw_signed_out |= state["signedOut"] == true && state["offline"] == false;
                saw_offline |= state["offline"] == true;
            }
            if state["revoked"] == true && policy_demoted {
                assert_eq!(state["control"], false);
                assert_eq!(state["visible"], false);
                assert_eq!(frames, 0);
                saw_revocation = true;
            }
            let ended = state["state"] == "closed";
            if matches!(requested.as_str(), "allow-stop" | "deny" | "timeout")
                && state["approval"] == "true"
                && state["sockets"] == requested_sockets
            {
                if state["state"] == "waiting" && requested != "timeout" {
                    state["cue"] = json!(requested);
                }
                if state["visible"] == true {
                    assert_eq!(
                        requested, "allow-stop",
                        "unexpected approval, close the viewer"
                    );
                    state["cue"] = json!("local-stop");
                }
                if ended {
                    let outcome = match requested.as_str() {
                        "allow-stop" => "stopped",
                        "deny" => "denied",
                        _ => "timeout",
                    };
                    assert_eq!(
                        state[outcome], true,
                        "unexpected consent outcome, intended case pending"
                    );
                    if let Some(previous) = prior_attempts.take() {
                        // Only a fresh attempt for this click can satisfy the matrix.
                        let decisions: Vec<(String, String, String)> = sqlx::query_as(
                            "SELECT a.action, a.outcome, a.actor_type FROM native_desktop_attempts n
                             JOIN audit_events a ON a.target_id = n.device_id
                               AND a.organization_id = n.organization_id
                               AND a.detail->>'attempt_id' = n.attempt_id::text
                             WHERE n.organization_id = $1 AND n.device_id = $2
                               AND n.attempt_id <> ALL($3)
                               AND a.action LIKE 'device.native_desktop.%'",
                        )
                        .bind(org)
                        .bind(device)
                        .bind(previous)
                        .fetch_all(&server.state.db)
                        .await
                        .unwrap();
                        let action = if outcome == "timeout" {
                            "device.native_desktop.consent_timed_out"
                        } else {
                            "device.native_desktop.consent_declined"
                        };
                        assert_eq!(
                            decisions,
                            [(action.into(), "denied".into(), "device".into())]
                        );
                        saw_timeout |= outcome == "timeout";
                        saw_denial |= outcome == "denied";
                    }
                }
            }
        }
        if state["denied"] == true || state["timeout"] == true || state["stopped"] == true {
            assert_eq!(state["visible"], false);
            assert_eq!(state["control"], false);
            assert_eq!(frames, 0);
            saw_denial |= state["denied"] == true && !matrix;
            saw_stop |= state["stopped"] == true && (!matrix || requested == "allow-stop");
        }
        if state["state"] == "waiting" {
            assert_eq!(state["visible"], false);
            assert_eq!(state["control"], false);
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
                if matrix {
                    let notify = state["notify"] == true;
                    assert_eq!(state["approval"], if notify { "false" } else { "true" });
                    saw_attended |= expected_control && !notify;
                    saw_unattended |= expected_control && notify;
                } else if notify_mode {
                    assert_eq!(state["approval"], "false", "desktop prompted for approval");
                }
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
            if requested != "hold-passkey" {
                press(&mut cdp, &tab, CONFIRM).await;
            }
        }
        if automated
            && state["state"] == "live"
            && state["control"] == true
            && frames > 0
            && verified.is_none()
        {
            assert_eq!(state["approval"], "false");
            let attempt = typing::active(&server, device).await;
            use futures_util::FutureExt;
            let result = std::panic::AssertUnwindSafe(typing::series(
                &server, device, &mut cdp, &tab, &observer, attempt,
            ))
            .catch_unwind()
            .await;
            if let Err(error) = result {
                // Leaving the viewer also drops its input channel. Restore the
                // disposable preference before propagating the original failure.
                set_workstation_policy(&mut cdp, &tab, base, &path, false).await;
                std::panic::resume_unwind(error);
            }
            press(&mut cdp, &tab, "#desktop-alpha-close").await;
            let cleared = "document.querySelector('#desktop-alpha-frame').hidden
                && document.querySelector('#desktop-alpha').dataset.control==='false'
                && document.querySelector('#desktop-alpha-frame').dataset.frames==='0'";
            cdp.wait_for(&tab, "viewer cleared after typing", cleared, WAIT)
                .await;
            let end = Instant::now() + WAIT;
            loop {
                let ended: bool = sqlx::query_scalar(
                    "SELECT (state->>'ended'='revoked') IS TRUE
                     FROM native_desktop_attempts WHERE device_id=$1 AND attempt_id=$2",
                )
                .bind(device)
                .bind(attempt)
                .fetch_one(&server.state.db)
                .await
                .unwrap();
                if ended {
                    break;
                }
                assert!(Instant::now() < end, "missing end receipt after Close");
                sleep(Duration::from_millis(150)).await;
            }
            verified = Some(attempt);
            set_workstation_policy(&mut cdp, &tab, base, &path, false).await;
            policy_demoted = true;
            continue;
        }
        if let Ok(input) = fs::read_to_string(dir.join("action")) {
            fs::remove_file(dir.join("action")).unwrap();
            let action = input.trim();
            if automated
                && !matches!(
                    action,
                    "refresh" | "status" | "expired-control" | "close" | "finish"
                )
            {
                panic!("manual evidence cannot satisfy automated typing")
            }
            match action {
                "refresh" if state["visible"] == false => navigate(&mut cdp, &tab, &url).await,
                "notify" if matrix && state["visible"] == false && !policy_demoted => {
                    set_workstation_policy(&mut cdp, &tab, base, &path, true).await;
                }
                "confirm" if matrix && state["page"] == "sudo" && requested == "hold-passkey" => {
                    press(&mut cdp, &tab, CONFIRM).await;
                }
                "revoke" if matrix && state["visible"] == true && state["notify"] == true => {
                    let revision = cdp
                        .eval(
                            &tab,
                            "document.querySelector('#desktop-policy input[name=revision]').value",
                        )
                        .await;
                    let result = admin
                        .post(
                            &server,
                            &format!("{path}/desktop-policy"),
                            &[("revision", revision.as_str().unwrap())],
                        )
                        .await;
                    assert!(result.location().contains("m=desktop-policy-saved"));
                    policy_demoted = true;
                }
                "status" => println!("LAB {state}"),
                _ if notify_mode
                    && manual_attempt
                        .is_some_and(|id| action == format!("typing-confirmed {id}"))
                    && state["state"] == "live" =>
                {
                    assert_eq!(manual_attempt, Some(typing::active(&server, device).await));
                    typing_confirmed = true;
                    println!(
                        "LAB source=human attempt={} Notepad confirmed",
                        manual_attempt.unwrap()
                    );
                }
                "policy-demote"
                    if notify_mode
                        && saw_stop
                        && matches!(state["state"].as_str(), Some("closed" | "idle" | "error")) =>
                {
                    set_workstation_policy(&mut cdp, &tab, base, &path, false).await;
                    policy_demoted = true;
                    println!("LAB Ask first policy applied");
                }
                "control" | "view" | "reconnect" | "expired-control" | "hold-passkey"
                | "allow-stop" | "deny" | "timeout"
                    if state["visible"] == false
                        && !policy_demoted
                        && matches!(state["state"].as_str(), Some("idle" | "closed" | "error"))
                        && (matrix
                            || !matches!(
                                action,
                                "hold-passkey" | "allow-stop" | "deny" | "timeout"
                            )) =>
                {
                    if matches!(action, "expired-control" | "hold-passkey") {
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
                        prior_attempts = if matrix && matches!(action, "deny" | "timeout") {
                            Some(
                                sqlx::query_scalar(
                                    "SELECT attempt_id FROM native_desktop_attempts
                                 WHERE organization_id = $1 AND device_id = $2",
                                )
                                .bind(org)
                                .bind(device)
                                .fetch_all(&server.state.db)
                                .await
                                .unwrap(),
                            )
                        } else {
                            None
                        };
                        manual_attempt = None;
                        requested = action.to_owned();
                        prompted = false;
                        sudo_pending = true;
                        requested_sockets = state["sockets"].as_u64().unwrap() + 1;
                        launch = Some(Instant::now());
                        press(&mut cdp, &tab, &selector).await;
                        println!("LAB clicked {action}");
                    } else {
                        println!("LAB unavailable button");
                    }
                }
                "close" => press(&mut cdp, &tab, "#desktop-alpha-close").await,
                "notepad"
                    if manual_attempt.is_none()
                        && state["control"] == true
                        && state["visible"] == true
                        && state["state"] == "live" =>
                {
                    hit(&mut cdp, &tab, "#desktop-alpha-frame", 0.65).await;
                    sleep(Duration::from_millis(350)).await;
                    let focused = cdp.eval(
                        &tab,
                        "document.hasFocus() && !document.hidden && document.activeElement === document.querySelector('#desktop-alpha-frame') && document.querySelector('#desktop-alpha').dataset.state==='live'",
                    ).await;
                    if focused == true {
                        typing_confirmed = false;
                        let attempt = typing::active(&server, device).await;
                        sentence(&mut cdp, &tab).await;
                        manual_attempt = Some(attempt);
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
    if matrix {
        assert!(
            saw_signed_out && saw_offline,
            "missing online/offline comparison"
        );
        assert!(
            saw_denial && saw_timeout && saw_stop,
            "incomplete local outcomes"
        );
        assert!(
            saw_attended && saw_unattended && saw_revocation,
            "incomplete consent modes"
        );
        assert!(
            prior_attempts.is_none(),
            "consent receipt check still pending"
        );
        println!("LAB verified signed-out vs offline, denial, timeout, Stop, both control modes and live policy revocation");
        server.stop().await;
        return;
    }
    if notify_mode {
        let audit: Vec<(String, Value)> = sqlx::query_as(
            "SELECT action, detail FROM audit_events
             WHERE organization_id = $1 AND target_id = $2
               AND (action LIKE 'device.native_desktop.%' OR action = 'device.desktop_policy')
             ORDER BY id",
        )
        .bind(org)
        .bind(device)
        .fetch_all(&server.state.db)
        .await
        .unwrap();
        let audited = |event: &str| audit.iter().filter(|(action, _)| action == event).count();
        let changes: Vec<_> = audit
            .iter()
            .filter(|(action, _)| action == "device.desktop_policy")
            .map(|(_, detail)| detail["to_unattended_allowed"].clone())
            .collect();
        assert_eq!(changes, [json!(true), json!(false)]);
        if automated {
            let attempt = verified.expect("no verified typing series");
            assert!(policy_demoted && resumed_control);
            assert_eq!(audited("device.native_desktop.started"), 1);
            assert_eq!(audited("device.native_desktop.ended"), 1);
            assert_eq!(audited("device.native_desktop.outcome_unknown"), 0);
            println!("LAB source=test-page attempt={attempt} verified missing period, two complete trials, Close and policy restoration");
            server.stop().await;
            return;
        }
        assert!(audited("device.native_desktop.started") >= 3);
        assert!(audited("device.native_desktop.ended") >= 3);
        assert_eq!(audited("device.native_desktop.outcome_unknown"), 0);
        assert!(audit
            .iter()
            .any(|(action, detail)| action == "device.native_desktop.ended"
                && detail["reason"] == "local_stop"));
        assert!(
            typing_confirmed && policy_demoted,
            "incomplete VM 107 operator checks"
        );
    }
    println!("LAB observations {observed}, invitations {invitations}");
    server.stop().await;
    // This branch uses human evidence for the editor, never test-page evidence.
    assert!(
        (notify_mode || saw_denial) && saw_view && saw_stop,
        "incomplete local consent checks"
    );
    assert!(
        resumed_control && saw_reconnect && submitted > 0,
        "incomplete control checks"
    );
}
