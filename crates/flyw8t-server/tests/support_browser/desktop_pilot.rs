//! Disposable TLS server and separate Chromium for a dedicated Windows VM at sign-in.
#![cfg(target_os = "linux")]

use super::{http_json, Cdp};
use crate::common::{chrome_debug_port, extract, form, fresh_database, start, test_config};
use crate::common::{Browser, SoftKey, TestServer, ADMIN_EMAIL};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_server::{auth, totp};
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::time::{sleep, timeout, timeout_at, Instant};
use uuid::Uuid;

const BROWSER_ORIGIN: &str = "https://localhost:19445";
const VM_ORIGIN: &str = "https://10.0.2.100:19445";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PilotMode {
    View,
    Escape,
    Revoke,
    Close,
}

impl PilotMode {
    fn from_env() -> Self {
        let escape = std::env::var("FLYW8T_TEST_VM_ESCAPE").as_deref() == Ok("1");
        let revoke = std::env::var("FLYW8T_TEST_VM_REVOKE").as_deref() == Ok("1");
        let close = std::env::var("FLYW8T_TEST_VM_CLOSE").as_deref() == Ok("1");
        match (escape, revoke, close) {
            (false, false, false) => Self::View,
            (true, false, false) => Self::Escape,
            (false, true, false) => Self::Revoke,
            (false, false, true) => Self::Close,
            _ => panic!("choose only one VM pilot mode"),
        }
    }
}

struct EnrollmentFile(PathBuf);

impl EnrollmentFile {
    fn prepare_directory() -> &'static Path {
        let dir = Path::new("/check/pilot");
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => (),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => (),
            Err(error) => panic!("create private enrollment directory: {error}"),
        }
        let metadata = fs::symlink_metadata(dir).expect("inspect enrollment directory");
        assert!(metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0);
        dir
    }

    fn publish(dir: &Path, config: &Value) -> Self {
        let mut file =
            tempfile::NamedTempFile::new_in(dir).expect("create private enrollment file");
        serde_json::to_writer(&mut file, config).expect("write enrollment handoff");
        file.flush().expect("flush enrollment handoff");
        let path = dir.join("enroll.json");
        file.persist_noclobber(&path)
            .expect("publish enrollment handoff");
        Self(path)
    }
}

impl Drop for EnrollmentFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn sign_in(server: &TestServer, password: &str) -> (Browser, SoftKey) {
    // Provision the factor as test data. The password, TOTP and passkey routes still verify
    // each factor and issue the browser session and sudo grant.
    let secret = totp::new_secret();
    sqlx::query("UPDATE users SET totp_secret = $2, totp_enabled_at = now() WHERE email = $1")
        .bind(ADMIN_EMAIL)
        .bind(&secret)
        .execute(&server.state.db)
        .await
        .expect("provision pilot MFA factor");

    let password_step = server
        .request(server.login_request(ADMIN_EMAIL, password).await)
        .await;
    assert_eq!(password_step.location(), "/login/mfa");
    let partial_cookie = password_step.cookie().expect("partial login cookie");
    let challenge = server
        .request(
            Request::get("/login/mfa")
                .header(header::COOKIE, &partial_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(challenge.status, StatusCode::OK);
    let csrf = extract(&challenge.body, r#"name="csrf" value="([^"]+)""#).expect("MFA form CSRF");
    let login_step = totp::now_step();
    let code = totp::code_at(&secret, login_step);
    let mfa = server
        .request(
            Request::post("/login/mfa")
                .header(header::COOKIE, partial_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form(&[("csrf", &csrf), ("code", &code)])))
                .unwrap(),
        )
        .await;
    assert_eq!(mfa.status, StatusCode::SEE_OTHER, "pilot MFA login");
    let admin = server
        .browser(mfa.cookie().expect("MFA login cookie"))
        .await;
    let mut passkey = SoftKey::new(server);
    let code = totp::code_at(&secret, totp::now_step().max(login_step + 1));
    let added = admin
        .add_passkey(server, &passkey, &[("password", password), ("code", &code)])
        .await;
    assert_eq!(added.location(), "/account?m=passkey-added");
    let sudo = admin.confirm_sudo(server, &mut passkey, "/account").await;
    assert_eq!(sudo.location(), "/account");
    (admin, passkey)
}

async fn wait_for_windows(server: &TestServer, organization: Uuid, token_hash: &[u8]) -> Uuid {
    timeout(Duration::from_secs(6 * 60), async {
        loop {
            let device = sqlx::query_scalar::<_, Uuid>(
                "SELECT d.id FROM devices d
                 JOIN enrollment_tokens t ON t.id = d.enrolled_via
                 WHERE d.organization_id = $1 AND t.token_hash = $2
                   AND lower(d.os_family) = 'windows' AND d.last_connected_at IS NOT NULL
                   AND EXISTS (SELECT 1 FROM inventory_snapshots i WHERE i.device_id = d.id)",
            )
            .bind(organization)
            .bind(token_hash)
            .fetch_optional(&server.state.db)
            .await
            .expect("check Windows enrollment and inventory");
            if let Some(device) = device {
                if server.state.registry.connected_since(device).is_some() {
                    return device;
                }
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("Windows VM did not enroll, connect and send inventory within six minutes")
}

async fn wait_for_browser(
    cdp: &mut Cdp,
    tab: &str,
    predicate: &str,
    milestone: &str,
    deadline: Instant,
) {
    timeout_at(deadline, async {
        while cdp.eval(tab, predicate).await != json!(true) {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {milestone}"));
}

// Observe the frame counter before Open so slow CDP polling cannot substitute a later frame
// for frame 1. Only aggregate measurements leave Chromium.
const OBSERVE_FRAME_SEQUENCE: &str = r#"
    (() => {
        const canvas = document.querySelector('#desktop-pilot-frame');
        const panel = document.querySelector('#desktop-pilot');
        const endpoint = panel.dataset.endpoint;
        const escapeEndpoint = `${endpoint}/escape`;
        const send = window.fetch.bind(window);
        const evidence = window.pilotFrameEvidence = {maxFrames: 0, escapeRequests: 0};
        let first;
        let peer;

        window.fetch = async (url, options) => {
            if (url === endpoint && options?.method === 'POST') {
                peer = JSON.parse(options.body).peer;
            }
            if (url === escapeEndpoint && options?.method === 'POST') {
                evidence.escapeRequests++;
                const response = await send(url, options);
                evidence.escapeStatus = response.status;
                return response;
            }
            return send(url, options);
        };

        // Reuse the actual capture's public peer. Send directly so probes are distinct from
        // the single gesture request made by the application.
        window.pilotEscapeProbe = async () => {
            if (!peer) throw new Error('The pilot capture did not submit a peer');
            const response = await send(escapeEndpoint, {
                method: 'POST',
                mode: 'same-origin',
                credentials: 'same-origin',
                cache: 'no-store',
                redirect: 'error',
                headers: {'Content-Type': 'application/json', 'X-CSRF-Token': panel.dataset.csrf},
                body: JSON.stringify({peer}),
            });
            await response.body?.cancel();
            return response.status;
        };

        function summarize({width, height, data}) {
            const rect = canvas.getBoundingClientRect();
            const visible = !canvas.hidden && getComputedStyle(canvas).visibility === 'visible'
                && rect.width > 0 && rect.height > 0 && rect.right > 0 && rect.bottom > 0
                && rect.left < innerWidth && rect.top < innerHeight;
            let min = 255, max = 0, nonblack = 0, opaqueGrayscale = 0;
            for (let i = 0; i < data.length; i += 4) {
                const gray = data[i];
                min = Math.min(min, gray);
                max = Math.max(max, gray);
                if (gray > 0) nonblack++;
                if (gray === data[i + 1] && gray === data[i + 2] && data[i + 3] === 255) {
                    opaqueGrayscale++;
                }
            }
            return {visible, width, height, min, max, nonblack, opaqueGrayscale};
        }

        function clear() {
            first?.data.fill(0);
            first = undefined;
            observer.disconnect();
        }

        const observer = new MutationObserver(changes => {
            const frames = Number(canvas.dataset.frames);
            evidence.maxFrames = Math.max(evidence.maxFrames, frames,
                ...changes.map(change => Number(change.oldValue)));
            if (frames === 0) {
                clear();
            } else if (frames === 1 && !first) {
                canvas.scrollIntoView({block: 'center'});
                first = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
                evidence.first = summarize(first);
            } else if (frames === 8 && first) {
                const last = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
                try {
                    let changedPixels = null;
                    if (first.width === last.width && first.height === last.height) {
                        changedPixels = 0;
                        for (let i = 0; i < last.data.length; i += 4) {
                            if (first.data[i] !== last.data[i]) changedPixels++;
                        }
                    }
                    evidence.last = {...summarize(last), frames, changedPixels};
                } finally {
                    last.data.fill(0);
                    clear();
                }
            }
        });
        observer.observe(canvas, {
            attributes: true, attributeOldValue: true, attributeFilter: ['data-frames']
        });
        addEventListener('pagehide', clear, {once: true});
        return true;
    })()
"#;

fn assert_visible_grayscale(statistics: &Value) {
    let width = statistics["width"].as_u64().expect("frame width");
    let height = statistics["height"].as_u64().expect("frame height");
    assert_eq!(
        statistics["visible"], true,
        "canvas is visible in the viewport"
    );
    assert_eq!(statistics["opaqueGrayscale"], width * height);
    assert!(statistics["nonblack"].as_u64().unwrap() > 0);
    assert!(statistics["max"].as_u64().unwrap() > statistics["min"].as_u64().unwrap());
}

const VIEWER_CLEARED: &str = r#"
    (() => {
        const canvas = document.querySelector('#desktop-pilot-frame');
        return canvas?.hidden === true && canvas.width === 0 && canvas.height === 0
            && canvas.dataset.frames === '0' && canvas.dataset.escaped === 'false'
            && document.querySelector('#desktop-pilot-open')?.disabled === false;
    })()
"#;

async fn assert_escape_denied(cdp: &mut Cdp, tab: &str, status: StatusCode) {
    let actual = timeout(
        Duration::from_secs(5),
        cdp.eval(tab, "window.pilotEscapeProbe()"),
    )
    .await
    .expect("Escape denial response");
    assert_eq!(actual, json!(status.as_u16()), "Escape denial HTTP status");
}

async fn exercise_browser(
    server: &TestServer,
    device: Uuid,
    admin: &Browser,
    spki_pin: &str,
    mode: PilotMode,
) -> Option<u64> {
    let chrome = ["/usr/bin/google-chrome", "/usr/bin/chromium"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
        .expect("Chromium or Google Chrome for the pilot browser");
    let profile = tempfile::tempdir().expect("disposable Chromium profile");
    let mut child = tokio::process::Command::new(chrome)
        .args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--no-proxy-server",
            "--remote-debugging-port=0",
        ])
        .arg(format!("--ignore-certificate-errors-spki-list={spki_pin}"))
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("about:blank")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start pilot browser");
    let port = chrome_debug_port(&mut child, profile.path()).await;
    let version = http_json(port, "/json/version").await;
    let browser_version = version["Browser"]
        .as_str()
        .expect("installed browser version");
    println!("Pilot browser {browser_version} on disposable device {device}");
    let (ws, _) =
        tokio_tungstenite::connect_async(version["webSocketDebuggerUrl"].as_str().unwrap())
            .await
            .expect("attach to pilot browser");
    let mut cdp = Cdp { ws, next: 0 };
    let tab = cdp.open("about:blank").await;
    let (name, value) = admin
        .cookie
        .split_once('=')
        .expect("browser session cookie");
    let cookie = cdp
        .call(
            Some(&tab),
            "Network.setCookie",
            json!({
                "name": name, "value": value, "url": BROWSER_ORIGIN,
                "path": "/", "httpOnly": true, "secure": true, "sameSite": "Strict"
            }),
        )
        .await;
    assert_eq!(cookie["success"], true, "install the MFA session cookie");
    let device_path = format!("/devices/{device}");
    cdp.call(
        Some(&tab),
        "Page.navigate",
        json!({"url": format!("{BROWSER_ORIGIN}{device_path}")}),
    )
    .await;
    wait_for_browser(
        &mut cdp,
        &tab,
        &format!(
            "window.isSecureContext && location.pathname === '{device_path}' && document.querySelector('#desktop-pilot-open')?.disabled === false"
        ),
        "the desktop pilot on the enrolled device page",
        Instant::now() + Duration::from_secs(15),
    )
    .await;
    assert_eq!(
        cdp.eval(
            &tab,
            "document.querySelector('#desktop-pilot-frame')?.hidden === true"
        )
        .await,
        true,
        "the viewer starts closed"
    );
    assert_eq!(cdp.eval(&tab, OBSERVE_FRAME_SEQUENCE).await, true);
    assert_eq!(
        cdp.eval(&tab, "!!document.querySelector('#desktop-pilot-escape')")
            .await,
        mode == PilotMode::Escape,
        "Escape is displayed only for the separately approved lab grant"
    );

    let opened = Instant::now();
    let first_frame_deadline = opened + Duration::from_secs(15);
    let session_deadline = opened + Duration::from_secs(25);
    timeout_at(first_frame_deadline, cdp.click(&tab, "#desktop-pilot-open"))
        .await
        .expect("click Open before the first-frame deadline");
    wait_for_browser(
        &mut cdp,
        &tab,
        "window.pilotFrameEvidence?.first?.visible === true",
        "a fresh Windows sign-in frame",
        first_frame_deadline,
    )
    .await;
    println!(
        "First VM frame visible after {} ms",
        opened.elapsed().as_millis()
    );
    io::stdout().flush().expect("flush first-frame milestone");
    if matches!(mode, PilotMode::Revoke | PilotMode::Close) {
        let expected = if mode == PilotMode::Close {
            assert_escape_denied(&mut cdp, &tab, StatusCode::FORBIDDEN).await;
            cdp.click(&tab, "#desktop-pilot-close").await;
            StatusCode::FORBIDDEN
        } else {
            let signed_out = admin.post(server, "/logout", &[]).await;
            assert_eq!(signed_out.status, StatusCode::SEE_OTHER);
            assert_eq!(signed_out.location(), "/login");
            StatusCode::UNAUTHORIZED
        };
        wait_for_browser(
            &mut cdp,
            &tab,
            VIEWER_CLEARED,
            "the stream to clear the canvas after session revocation",
            session_deadline.min(Instant::now() + Duration::from_secs(5)),
        )
        .await;
        let evidence = cdp.eval(&tab, "window.pilotFrameEvidence").await;
        let rendered = evidence["maxFrames"]
            .as_u64()
            .expect("rendered frame count");
        assert_visible_grayscale(&evidence["first"]);
        assert!(
            (1..8).contains(&rendered),
            "the final frame must not render after revocation"
        );
        assert_escape_denied(&mut cdp, &tab, expected).await;
        // Leave the tab alive past another pull. Closing Chromium now could
        // accidentally make a broken Close action appear to cancel the stream.
        sleep(Duration::from_millis(1700)).await;
        assert_eq!(cdp.eval(&tab, VIEWER_CLEARED).await, true);
        println!("Viewer cleared. Frames displayed before interruption = {rendered}");
        child.kill().await.expect("stop the pilot browser");
        return None;
    }
    if mode == PilotMode::Escape {
        wait_for_browser(
            &mut cdp,
            &tab,
            r#"(() => {
                const button = document.querySelector('#desktop-pilot-escape');
                return button?.hidden === false && !button.disabled;
            })()"#,
            "the approved Escape control after the first frame",
            session_deadline,
        )
        .await;
        timeout_at(session_deadline, cdp.click(&tab, "#desktop-pilot-escape"))
            .await
            .expect("click Escape within the pilot session deadline");
    } else {
        assert_escape_denied(&mut cdp, &tab, StatusCode::FORBIDDEN).await;
    }
    wait_for_browser(
        &mut cdp,
        &tab,
        "window.pilotFrameEvidence?.last?.frames === 8",
        "all eight Windows sign-in frames",
        session_deadline,
    )
    .await;
    let elapsed_ms = opened.elapsed().as_millis();
    let evidence = timeout_at(session_deadline, async {
        let visible = cdp
            .eval(
                &tab,
                r#"(() => {
                    const canvas = document.querySelector('#desktop-pilot-frame');
                    return canvas?.hidden === false && canvas.dataset.frames === '8'
                        && document.querySelector('#desktop-pilot-close')?.hidden === false;
                })()"#,
            )
            .await;
        assert_eq!(visible, true, "the last frame stays open until Close");
        assert_eq!(
            cdp.eval(
                &tab,
                "document.querySelector('#desktop-pilot-frame')?.dataset.escaped === 'true'",
            )
            .await,
            mode == PilotMode::Escape,
            "the preview reports Escape only when a decrypted frame confirms it"
        );
        let evidence = cdp.eval(&tab, "window.pilotFrameEvidence").await;
        cdp.click(&tab, "#desktop-pilot-close").await;
        evidence
    })
    .await
    .expect("click Close within the pilot session deadline");
    wait_for_browser(
        &mut cdp,
        &tab,
        VIEWER_CLEARED,
        "Close to clear the frame and reset the viewer",
        session_deadline,
    )
    .await;
    assert_visible_grayscale(&evidence["first"]);
    assert_visible_grayscale(&evidence["last"]);
    if mode == PilotMode::Escape {
        assert_eq!(evidence["escapeRequests"], 1, "one browser gesture request");
        assert_eq!(
            evidence["escapeStatus"], 202,
            "the single gesture was accepted"
        );
        assert_escape_denied(&mut cdp, &tab, StatusCode::CONFLICT).await;
        println!("A frame carried one Escape acknowledgment and replay was denied");
    } else {
        assert_eq!(evidence["escapeRequests"], 0, "the viewer sent no gesture");
        println!("The view-only grant denied the Escape probe");
    }
    let changed = evidence["last"]["changedPixels"]
        .as_u64()
        .expect("first and last frames have the same dimensions");
    println!("Pilot displayed eight frames after {elapsed_ms} ms. {evidence}");
    child.kill().await.expect("stop the pilot browser");
    Some(changed)
}

type AuditRow = (String, String, Option<String>, Option<Uuid>, Option<bool>);

async fn verify_audit(server: &TestServer, org: Uuid, device: Uuid, mode: PilotMode) {
    let receipts = timeout(Duration::from_secs(5), async {
        loop {
            let rows: Vec<AuditRow> = sqlx::query_as(
                "SELECT action, outcome, detail->>'reason', (detail->>'attempt_id')::uuid,
                        (detail->>'start_observed')::boolean
                 FROM audit_events
                 WHERE organization_id = $1 AND target_id = $2
                   AND action LIKE 'device.native_desktop.%' ORDER BY id",
            )
            .bind(org)
            .bind(device)
            .fetch_all(&server.state.db)
            .await
            .expect("query pilot audit receipts");
            if rows.len() >= 2 {
                return rows;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("wait for desktop start and end receipts");
    assert_eq!(receipts.len(), 2, "one start and one terminal audit event");
    let (start, start_outcome, _, start_attempt, _) = &receipts[0];
    let (end, end_outcome, end_reason, end_attempt, start_observed) = &receipts[1];
    assert_eq!(start, "device.native_desktop.started");
    assert_eq!(start_outcome, "success");
    assert!(start_attempt.is_some() && start_attempt == end_attempt);
    if matches!(mode, PilotMode::Revoke | PilotMode::Close) {
        assert_eq!(end, "device.native_desktop.ended");
        assert_eq!(end_outcome, "success");
        assert_eq!(end_reason.as_deref(), Some("revoked"));
        assert!(start_observed.is_none());
        println!("Verified the endpoint confirmed cleanup after revocation");
    } else {
        assert_eq!(end, "device.native_desktop.ended");
        assert_eq!(end_outcome, "success");
        assert_eq!(end_reason.as_deref(), Some("worker_exited"));
        println!("Verified one successful start and end audit receipt for the same attempt");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a private Linux worker, PostgreSQL, Chromium and a Windows VM at sign-in"]
async fn vm_sign_in_frame() {
    let mode = PilotMode::from_env();
    let handoff_dir = EnrollmentFile::prepare_directory();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "10.0.2.100".into()])
        .expect("generate pilot TLS certificate");
    let cert_pem = cert.cert.pem();
    let spki_pin = STANDARD.encode(digest(&SHA256, &cert.key_pair.public_key_der()));
    let tls = tempfile::tempdir().expect("private TLS directory");
    let cert_path = tls.path().join("cert.pem");
    let key_path = tls.path().join("key.pem");
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let password = Uuid::new_v4().simple().to_string();
    let mut config = test_config(&fresh_database().await);
    config.bind = "0.0.0.0:19445".parse().unwrap();
    config.public_url = BROWSER_ORIGIN.into();
    config.tls = Some((cert_path, key_path));
    config.bootstrap_admin = Some((ADMIN_EMAIL.into(), password.clone()));
    config.require_mfa = true;
    let server = start(config).await;
    let (admin, mut passkey) = sign_in(&server, &password).await;
    let org = admin.create_org(&server, "Windows VM pilot").await;
    let token = admin.enrollment_token(&server, org, "15", "1").await;
    let token_hash = auth::digest(&token);

    let private_key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signing_key = Ed25519KeyPair::from_pkcs8(private_key.as_ref()).unwrap();
    let incarnation = Uuid::new_v4();
    let enrollment = EnrollmentFile::publish(
        handoff_dir,
        &json!({
            "url": VM_ORIGIN,
            "ca_cert_pem": cert_pem,
            "token": token,
            "signer": STANDARD.encode(signing_key.public_key().as_ref()),
            "incarnation": incarnation,
        }),
    );
    println!("Waiting for the Windows VM to enroll over TLS and send inventory.");
    let device = wait_for_windows(&server, org, &token_hash).await;
    drop(enrollment);
    let armed = if mode == PilotMode::Escape {
        server
            .state
            .desktop_pilot
            .arm_escape(device, incarnation, signing_key)
    } else {
        server
            .state
            .desktop_pilot
            .arm(device, incarnation, signing_key)
    };
    assert!(armed);

    let sudo = admin.confirm_sudo(&server, &mut passkey, "/account").await;
    assert_eq!(sudo.location(), "/account");
    let changed = exercise_browser(&server, device, &admin, &spki_pin, mode).await;
    verify_audit(&server, org, device, mode).await;
    server.stop().await;
    if mode == PilotMode::Escape {
        assert!(
            changed.is_some_and(|count| count > 0),
            "expected a pixel change after Escape"
        );
    } else if let Some(changed) = changed {
        if std::env::var("FLYW8T_EXPECT_CHANGE").as_deref() == Ok("1") {
            assert!(
                changed > 0,
                "expected a pixel change from the independent VM console stimulus"
            );
        }
    }
}
