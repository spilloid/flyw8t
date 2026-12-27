//! Attended support in a real browser: two Chrome tabs (technician and participant) pair,
//! consent, and stream a third tab over WebRTC. Needs Google Chrome and PostgreSQL:
//! `cargo test -p flyw8t-server --test support_browser -- --ignored`.
//! Set FLYW8T_TEST_TURN_SERVERS to an RTCIceServer JSON array with disposable
//! TURN client credentials to exercise the relayed path instead of local ICE.
//! FLYW8T_TEST_SYNTHETIC_CAPTURE=1 substitutes animated test pixels for the OS picker.
//! With synthetic capture, set FLYW8T_TEST_MCP_BINARY to the built adapter to test screenshots.
//!
//! Chrome is told to auto-select the tab titled `flyw8t-share-target` in the screen picker;
//! the participant's Allow click is a trusted input event, as browsers require.

#[cfg(all(unix, feature = "desktop-pilot"))]
#[path = "support_browser/alpha_acceptance.rs"]
mod alpha_acceptance;
#[cfg(all(unix, feature = "desktop-pilot"))]
#[path = "support_browser/alpha_provider.rs"]
mod alpha_provider;
mod common;
#[path = "support_browser/desktop_admission.rs"]
mod desktop_admission;
#[cfg(feature = "desktop-pilot")]
#[path = "support_browser/desktop_pilot.rs"]
mod desktop_pilot;
#[cfg(feature = "native-media-test")]
#[path = "support_browser/native_media.rs"]
mod native_media;
#[path = "support_browser/screenshot.rs"]
mod screenshot;

use axum::http::StatusCode;
use base64::Engine;
use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

// One 64×48 solid-blue H.264 keyframe generated with FFmpeg's color source and libx264,
// baseline level 3.1, with SEI removed. Contains no captured screen data.
#[cfg(any(target_os = "linux", feature = "native-media-test"))]
const BLUE_FRAME: &str = "000000016742c01fda11ec0440000003004000000423c60ca80000000168ce0fc80000016588843a118a00023171c00043ca38000805c9c9c9d75d75d75d75e0";

struct Cdp {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    next: u64,
}

impl Cdp {
    async fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        let reply = self.exchange(session, method, params).await;
        assert!(
            reply.get("error").is_none(),
            "CDP call failed for {method} (code {:?})",
            reply["error"]["code"].as_i64()
        );
        reply["result"].clone()
    }

    async fn exchange(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.ws.send(Message::text(msg.to_string())).await.unwrap();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
                .await
                .expect("CDP timeout")
                .unwrap()
                .unwrap();
            let v: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
            if v["id"] == id {
                return v;
            }
        }
    }

    async fn eval(&mut self, session: &str, expr: &str) -> Value {
        self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
        )
        .await["result"]["value"]
            .clone()
    }

    async fn open(&mut self, url: &str) -> String {
        self.open_target(json!({"url": url})).await
    }

    async fn open_target(&mut self, params: Value) -> String {
        let target = self.call(None, "Target.createTarget", params).await["targetId"]
            .as_str()
            .unwrap()
            .to_string();
        let session = self
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        self.call(Some(&session), "Runtime.enable", json!({})).await;
        self.call(Some(&session), "Page.enable", json!({})).await;
        session
    }

    /// Before navigating to either live support page, force the browser to use
    /// a relay. The application still receives its ICE servers from flyw8t.
    async fn require_relay(&mut self, tab: &str) {
        self.call(Some(tab), "Page.addScriptToEvaluateOnNewDocument", json!({
            "source": "window.RTCPeerConnection = class extends RTCPeerConnection { constructor(config) { super({...config, iceTransportPolicy: 'relay'}); } };"
        })).await;
    }

    async fn use_test_screen(&mut self, tab: &str) {
        self.call(Some(tab), "Page.addScriptToEvaluateOnNewDocument", json!({
            "source": r#"
                navigator.mediaDevices.getDisplayMedia = async () => {
                    if (!navigator.userActivation.isActive) throw new Error('Expected a participant click');
                    const screen = document.createElement('canvas');
                    screen.width = 640;
                    screen.height = 360;
                    const ctx = screen.getContext('2d');
                    function draw() {
                        ctx.fillStyle = '#17324c';
                        ctx.fillRect(0, 0, 640, 360);
                        ctx.fillStyle = 'white';
                        ctx.font = '32px sans-serif';
                        ctx.fillText('Shared test screen', 32, 75);
                        ctx.fillRect(32 + (performance.now() / 10) % 520, 112, 40, 8);
                        ctx.fillStyle = '#d84f3b';
                        ctx.fillRect(480, 270, 80, 90);
                    }
                    draw();
                    const stream = screen.captureStream(10);
                    const timer = setInterval(draw, 100);
                    addEventListener('pagehide', () => clearInterval(timer), {once: true});
                    return stream;
                };
            "#
        })).await;
    }

    async fn wait_for(&mut self, session: &str, what: &str, expr: &str, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // A form post can destroy the old execution context during a
            // read. Only poll the predicate again, never replay an action.
            let reply = self
                .exchange(
                    Some(session),
                    "Runtime.evaluate",
                    json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
                )
                .await;
            if let Some(error) = reply.get("error") {
                assert!(
                    error["code"] == -32000
                        && matches!(
                            error["message"].as_str(),
                            Some(
                                "Inspected target navigated or closed"
                                    | "Execution context was destroyed."
                                    | "Cannot find context with specified id"
                            )
                        ),
                    "CDP failed while waiting for {what} (code {:?})",
                    error["code"].as_i64()
                );
            } else if reply["result"]["result"]["value"] == true {
                return;
            }
            if tokio::time::Instant::now() > deadline {
                let state = self.eval(session, r#"
                    JSON.stringify({
                        page: location.pathname.split('/')[1],
                        errorVisible: Boolean(document.querySelector('.flash.bad, #error:not(:empty)')),
                        support: document.getElementById('support')?.dataset.state,
                        failure: document.getElementById('support')?.dataset.failure,
                        ice: window.testPeer?.iceConnectionState,
                        transport: window.testPeer?.connectionState,
                        playback: document.getElementById('remote')?.readyState,
                        paused: document.getElementById('remote')?.paused,
                        verified: Boolean(document.getElementById('sas')?.textContent?.trim()),
                        visibility: document.visibilityState,
                        passkeyForm: Boolean(document.getElementById('webauthn')),
                        desktop: document.getElementById('desktop-alpha')?.dataset.state,
                    })
                "#).await;
                panic!("timed out waiting for {what}: {state}");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Click an element as a person would: the page's own handler runs with transient user
    /// activation (CDP `userGesture`), which `getDisplayMedia` requires. Coordinate-based
    /// `Input.dispatchMouseEvent` did not reach the page in headless mode.
    async fn click(&mut self, session: &str, selector: &str) {
        self.call(Some(session), "Page.bringToFront", json!({}))
            .await;
        self.call(
            Some(session),
            "Runtime.evaluate",
            json!({"expression": format!("document.querySelector('{selector}').click()"), "userGesture": true}),
        )
        .await;
    }

    async fn screenshot(&mut self, session: &str, path: PathBuf) {
        // Headless Chrome can stall capturing a tab that is not in front.
        self.call(Some(session), "Page.bringToFront", json!({}))
            .await;
        let png = self
            .call(
                Some(session),
                "Page.captureScreenshot",
                json!({"format": "png"}),
            )
            .await;
        std::fs::write(
            path,
            base64::engine::general_purpose::STANDARD
                .decode(png["data"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
    }
}

async fn http_json(port: u16, path: &str) -> Value {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    text.split_once("\r\n\r\n")
        .and_then(|(_, b)| serde_json::from_str(b).ok())
        .unwrap_or(Value::Null)
}

/// Real HTTPS, sign-in, invitation controls and an independent signed-out
/// browser context. Never print or persist the link, QR, clipboard or code.
/// Generated browser video is regression coverage only. With disposable TURN
/// configured on the alpha fixture, FLYW8T_TEST_PHONE_ROUTE=direct checks the
/// local route, fallback withholds direct candidates during normal ICE, and
/// forced requires the server to request relay-only validation on both peers.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "launches Chromium and needs PostgreSQL"]
async fn mobile_invitation_and_signed_out_setup() {
    use desktop_admission::{chromium, press, start_tls_environment};
    const WAIT: Duration = Duration::from_secs(15);
    let (server, base, _, spki) = start_tls_environment(None, true).await;
    let route = std::env::var("FLYW8T_TEST_PHONE_ROUTE").unwrap_or_else(|_| "direct".into());
    assert!(matches!(route.as_str(), "direct" | "fallback" | "forced"));
    let admin = server.admin_sudo().await;
    admin.create_org(&server, "Sample").await;
    let (mut cdp, tech, mut child, _profile) = chromium(&spki).await;
    let guest = cdp
        .call(None, "Target.createBrowserContext", json!({}))
        .await;
    let phone = cdp
        .open_target(json!({
            "url": format!("{base}/mobile"),
            "browserContextId": guest["browserContextId"]
        }))
        .await;
    // Only change candidate availability in the fallback fixture. Keep the
    // actual browser policy, DTLS certificates, signaling and ICE stack.
    for tab in [&tech, &phone] {
        let probe = r#"
            window.RTCPeerConnection = class extends RTCPeerConnection {
                constructor(config) {
                    super(config);
                    window.testPeer = this;
                    window.icePolicy = this.getConfiguration().iceTransportPolicy;
                }
            };
            if (WITHHOLD_DIRECT) {
                window.directWithheld = 0;
                const send = WebSocket.prototype.send;
                WebSocket.prototype.send = function(text) {
                    const msg = JSON.parse(text);
                    if (msg.type === 'signal') {
                        const keep = line => {
                            if (/\btyp relay\b/.test(line)) return true;
                            window.directWithheld++;
                            return false;
                        };
                        if (msg.data.candidate && !keep(msg.data.candidate.candidate)) return;
                        if (msg.data.sdp) {
                            msg.data.sdp.sdp = msg.data.sdp.sdp.split('\r\n')
                                .filter(line => !line.startsWith('a=candidate:') || keep(line)).join('\r\n');
                        }
                    }
                    return send.call(this, JSON.stringify(msg));
                };
            }
        "#.replace("WITHHOLD_DIRECT", if route == "fallback" { "true" } else { "false" });
        cdp.call(
            Some(tab),
            "Page.addScriptToEvaluateOnNewDocument",
            json!({"source":probe}),
        )
        .await;
    }
    cdp.wait_for(
        &phone,
        "signed-out setup without capture",
        "document.querySelector('h1')?.innerText === 'Set up phone support' &&
         !document.querySelector('script,form,video')",
        WAIT,
    )
    .await;
    cdp.call(
        Some(&tech),
        "Page.navigate",
        json!({"url": format!("{base}/login")}),
    )
    .await;
    cdp.wait_for(
        &tech,
        "sign-in form",
        "!!document.querySelector('input[name=password]')",
        WAIT,
    )
    .await;
    cdp.eval(
        &tech,
        &format!(
            "document.querySelector('input[name=email]').value = {};
         document.querySelector('input[name=password]').value = {}; true",
            json!(ADMIN_EMAIL),
            json!(ADMIN_PASSWORD)
        ),
    )
    .await;
    press(&mut cdp, &tech, "form[action='/login'] button").await;
    cdp.wait_for(
        &tech,
        "console",
        "location.pathname === '/' && !!document.querySelector('header.top')",
        WAIT,
    )
    .await;
    cdp.call(
        Some(&tech),
        "Page.navigate",
        json!({"url": format!("{base}/support")}),
    )
    .await;
    cdp.wait_for(
        &tech,
        "phone invitation form",
        "document.querySelector('#mobile-create button')?.innerText === 'Create invitation'",
        WAIT,
    )
    .await;
    press(&mut cdp, &tech, "#mobile-create button").await;
    let issued = r#"(() => {
        const form = document.querySelector('#support');
        const qr = document.querySelector('#mobile-invite svg.qr');
        const link = document.querySelector('#mobile-link');
        return !!(form && form.dataset.mobile === '1' && form.dataset.state === 'waiting' &&
            location.pathname === '/support/' + form.dataset.session &&
            qr?.getBoundingClientRect().width >= 220 && qr.querySelector('path') &&
            qr.querySelector('rect').getAttribute('fill') === '#fff' &&
            link?.value.startsWith(location.origin + '/join#') &&
            new URL(link.value).hash.length === 44 &&
            /^\d{3} \d{3} \d{3}$/.test(document.querySelector('#mobile-code').innerText) &&
            document.querySelector('#state').innerText.includes('Waiting for them to join'));
    })()"#;
    cdp.wait_for(&tech, "one-time link and QR", issued, WAIT)
        .await;
    let previous = cdp
        .eval(&tech, "document.querySelector('#support').dataset.session")
        .await;
    let link = cdp
        .eval(&tech, "document.querySelector('#mobile-link').value")
        .await;
    press(&mut cdp, &tech, "#copy-mobile-link").await;
    cdp.wait_for(
        &tech,
        "browser clipboard write",
        "document.querySelector('#mobile-copy-status')?.innerText.startsWith('Link copied')",
        WAIT,
    )
    .await;
    // Same invitation, two environments. No device may consume it on load.
    let limited = cdp
        .open_target(json!({"url":"about:blank",
        "browserContextId": guest["browserContextId"]}))
        .await;
    cdp.call(
        Some(&limited),
        "Network.setUserAgentOverride",
        json!({"userAgent":"Mozilla/5.0 (Linux; Android 14) Mobile"}),
    )
    .await;
    cdp.call(Some(&limited), "Page.addScriptToEvaluateOnNewDocument",
        json!({"source":"Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {value:undefined})"})).await;
    cdp.call(Some(&limited), "Page.navigate", json!({"url":link}))
        .await;
    cdp.wait_for(
        &limited,
        "app offered only without browser capture",
        "document.querySelector('#join-fallback')?.hidden === false &&
         document.querySelector('#open-app')?.hidden === false &&
         document.querySelector('#missing-features')?.textContent.includes('getDisplayMedia') &&
         document.querySelector('#join-request')?.hidden === true &&
         [...document.links].every(a => !a.hash && !a.search)",
        WAIT,
    )
    .await;
    press(&mut cdp, &limited, "#open-app").await;
    cdp.wait_for(
        &limited,
        "manual fallback if the app is missing",
        "location.pathname === '/mobile/join' && location.hash.length === 44 &&
         document.querySelector('#open-app')?.hidden === true &&
         document.querySelector('#join-fallback')?.hidden === false",
        WAIT,
    )
    .await;
    assert!(
        cdp.eval(&limited, "location.href.replace('/mobile/join#','/join#')")
            .await
            == link
    );
    cdp.call(
        Some(&phone),
        "Network.setUserAgentOverride",
        json!({"userAgent":"Mozilla/5.0 (iPhone; CPU iPhone OS 27_0 like Mac OS X) Mobile/15E148"}),
    )
    .await;
    cdp.call(Some(&phone), "Page.navigate", json!({"url":link}))
        .await;
    cdp.wait_for(
        &phone,
        "web review on a mobile user agent without onward secrets",
        "location.pathname === '/join' &&
         document.querySelector('#join-request')?.hidden === false &&
         document.querySelector('#manual-code')?.hidden === true &&
         document.querySelector('#join-fallback')?.hidden === true &&
         !document.querySelector('video') &&
         [...document.links].every(a => !a.hash && !a.search && a.origin === location.origin)",
        WAIT,
    )
    .await;
    let untouched: bool = sqlx::query_scalar(
        "SELECT state = 'waiting' AND invite_hash IS NOT NULL AND code_hash IS NOT NULL
          AND participant_hash IS NULL FROM support_sessions WHERE id = $1::uuid",
    )
    .bind(previous.as_str().unwrap())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert!(
        untouched,
        "opening the copied invitation must not bind a participant"
    );
    press(&mut cdp, &tech, "#mobile-replace button").await;
    cdp.wait_for(
        &tech,
        "new invitation",
        &format!("({issued}) && document.querySelector('#support').dataset.session !== {previous}"),
        WAIT,
    )
    .await;
    assert!(
        cdp.eval(&tech, "document.querySelector('#mobile-link').value")
            .await
            != link
    );
    let invalidated: bool = sqlx::query_scalar(
        "SELECT state = 'revoked' AND invite_hash IS NULL AND code_hash IS NULL
          AND participant_hash IS NULL FROM support_sessions WHERE id = $1::uuid",
    )
    .bind(previous.as_str().unwrap())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert!(invalidated);
    let next = cdp
        .eval(&tech, "document.querySelector('#mobile-link').value")
        .await;
    // A new fragment on the same path may not cause a browser reload.
    cdp.call(Some(&phone), "Page.navigate", json!({"url":next}))
        .await;
    cdp.wait_for(
        &phone,
        "review button",
        "document.querySelector('#join-request')?.hidden === false",
        WAIT,
    )
    .await;
    press(&mut cdp, &phone, "#join-request button").await;
    cdp.wait_for(
        &phone,
        "verified browser review",
        "document.querySelector('#support')?.dataset.state === 'authorizing' &&
         document.querySelector('#allow')?.disabled === false &&
         !document.querySelector('#screenshot-panel') && !location.hash",
        WAIT,
    )
    .await;
    cdp.wait_for(&tech, "invitation spent on review only",
        "document.querySelector('#support').dataset.state==='authorizing' && !document.querySelector('#mobile-invite')", WAIT).await;
    // Isolated browser regression only. Neither the device picker nor
    // any real display is accessed. Physical acceptance is a separate test.
    cdp.eval(
        &phone,
        r#"(() => {
        const canvas = document.createElement('canvas');
        canvas.width = 320;
        canvas.height = 180;
        const ctx = canvas.getContext('2d');
        navigator.mediaDevices.getDisplayMedia = async () => {
            window.testStream = canvas.captureStream(10);
            let i = 0;
            window.testClock = setInterval(() => {
                ctx.fillStyle = ++i % 2 ? 'orange' : 'cyan';
                ctx.fillRect(0,0,320,180);
            }, 150);
            return window.testStream;
        };
        return true;
    })()"#,
    )
    .await;
    press(&mut cdp, &phone, "#allow").await;
    cdp.wait_for(&tech, "verified playback",
        "document.querySelector('#support').dataset.state === 'connected' &&
         document.querySelector('#remote').videoWidth > 0 && !document.querySelector('#remote').paused",
        WAIT).await;
    let comparison = "document.querySelector('#sas').innerText";
    let digits = cdp.eval(&tech, comparison).await;
    assert!(digits.as_str().is_some_and(|s| s.len() == 7));
    assert!(digits == cdp.eval(&phone, comparison).await);
    for tab in [&tech, &phone] {
        let policy = if route == "forced" { "relay" } else { "all" };
        assert_eq!(cdp.eval(tab, "window.icePolicy").await, json!(policy));
        if route == "fallback" {
            assert_eq!(cdp.eval(tab, "window.directWithheld > 0").await, true);
        }
    }
    press(&mut cdp, &tech, "#connection-details summary").await;
    let expected = if route == "direct" {
        "Direct"
    } else {
        "TURN relay"
    };
    cdp.wait_for(
        &tech,
        "a verified selected ICE pair",
        &format!("document.querySelector('#connection-route').textContent === '{expected}'"),
        WAIT,
    )
    .await;
    eprintln!("Browser regression with generated frames. Mode {route}, selected route {expected}.");
    press(&mut cdp, &tech, "#end-live").await;
    cdp.wait_for(
        &phone,
        "participant capture stopped",
        "document.querySelector('#support').dataset.state === 'ended' &&
         window.testStream.getVideoTracks()[0].readyState==='ended'",
        WAIT,
    )
    .await;
    cdp.eval(&phone, "clearInterval(window.testClock); true")
        .await;
    cdp.wait_for(
        &tech,
        "local invitation removal",
        "document.querySelector('#support')?.dataset.state === 'ended' &&
         !document.querySelector('#mobile-invite')",
        WAIT,
    )
    .await;
    wait_for("both invitations invalidated", WAIT, || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT count(*) = 2 AND bool_and(ended_at IS NOT NULL AND code_hash IS NULL
             AND invite_hash IS NULL AND participant_hash IS NULL) FROM support_sessions",
        )
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;
    let _ = child.kill().await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "launches Google Chrome and needs PostgreSQL"]
async fn two_browsers_pair_consent_and_share_a_tab() {
    let turn_servers = std::env::var("FLYW8T_TEST_TURN_SERVERS").ok();
    let require_relay = turn_servers.is_some();
    let mut out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-capture");
    if require_relay {
        out_dir.push("turn-relay");
    }
    std::fs::create_dir_all(&out_dir).unwrap();
    let mut config = test_config(&fresh_database().await);
    if let Some(servers) = turn_servers {
        config.ice_servers = servers;
    }
    let server = start(config).await;
    let admin = server.admin_sudo().await;
    let org = admin.create_org(&server, "Contoso Dental").await;
    let token = admin.enrollment_token(&server, org, "60", "1").await;
    let agent = TestAgent::enroll(&server.url(), &token).await.unwrap();
    sqlx::query("UPDATE devices SET display_name = 'Support test PC' WHERE id = $1")
        .bind(agent.device_id)
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = admin
        .post(
            &server,
            "/support",
            &[
                ("organization", &org.to_string()),
                ("device", &agent.device_id.to_string()),
                ("note", "Demo"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let session_id = extract(&r.body, r#"href="/support/([0-9a-f-]{36})""#).unwrap();
    let link_token = extract(&r.body, r"/s/([A-Za-z0-9_-]{43})").unwrap();
    let base = server.url();

    let chrome = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
    .expect("Google Chrome");
    let profile = tempfile::tempdir().unwrap();
    let mut chrome = tokio::process::Command::new(chrome);
    // A Linux runner has no display, so no real tab or screen can be captured
    // ("NotReadableError: Could not start video source"). There, Chrome's fake capture
    // device stands in. Windows keeps capturing a real tab.
    if cfg!(target_os = "linux") {
        chrome.arg("--use-fake-device-for-media-stream");
    }
    if require_relay && std::env::var("FLYW8T_TEST_LOOPBACK_TURN").as_deref() == Ok("1") {
        chrome.arg("--allow-loopback-in-peer-connection");
    }
    let mut child = chrome
        .arg("--headless=new")
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
        ])
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("--use-fake-ui-for-media-stream")
        .arg("--auto-select-tab-capture-source-by-title=flyw8t-share-target")
        .arg("--auto-select-desktop-capture-source=flyw8t-share-target")
        .arg("--auto-accept-this-tab-capture")
        .arg("--autoplay-policy=no-user-gesture-required")
        .arg("about:blank")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let port = chrome_debug_port(&mut child, profile.path()).await;
    let version = http_json(port, "/json/version").await;
    let (ws, _) =
        tokio_tungstenite::connect_async(version["webSocketDebuggerUrl"].as_str().unwrap())
            .await
            .unwrap();
    let mut cdp = Cdp { ws, next: 0 };

    // The technician signs in through the real form: a browser's own form post must pass the
    // cross-origin check (a `no-referrer` policy once made Chrome send `Origin: null` and every
    // console post was refused; only a real browser shows that).
    let tech = cdp.open(&format!("{base}/login")).await;
    if require_relay {
        cdp.require_relay(&tech).await;
    }
    cdp.wait_for(
        &tech,
        "sign-in form",
        "!!document.querySelector('input[name=password]')",
        Duration::from_secs(15),
    )
    .await;
    cdp.eval(
        &tech,
        &format!(
            "document.querySelector('input[name=email]').value = '{ADMIN_EMAIL}'; \
             document.querySelector('input[name=password]').value = '{ADMIN_PASSWORD}'; \
             document.querySelector('form[action=\"/login\"]').submit(); true"
        ),
    )
    .await;
    cdp.wait_for(
        &tech,
        "the console after sign-in",
        "location.pathname === '/' && !!document.querySelector('header.top')",
        Duration::from_secs(15),
    )
    .await;
    cdp.call(
        Some(&tech),
        "Page.navigate",
        json!({"url": format!("{base}/support/{session_id}")}),
    )
    .await;
    cdp.wait_for(
        &tech,
        "technician page",
        "document.getElementById('support')?.dataset.state === 'waiting'",
        Duration::from_secs(15),
    )
    .await;

    // The tab that will be shared.
    let _target = cdp.open("data:text/html,<title>flyw8t-share-target</title><body style='margin:0;background:%23c0392b;color:white;font:bold 72px sans-serif'><p style='padding:40px'>Shared tab</p></body>").await;

    // The participant follows the link, sees who is asking, and allows.
    let part = cdp.open(&format!("{base}/s/{link_token}")).await;
    if std::env::var("FLYW8T_TEST_SYNTHETIC_CAPTURE").as_deref() == Ok("1") {
        cdp.use_test_screen(&part).await;
    }
    if require_relay {
        cdp.require_relay(&part).await;
    }
    // Opening the link spends nothing; the person continues on purpose.
    cdp.wait_for(
        &part,
        "link page",
        "!!document.querySelector('form[action^=\"/s/\"] button')",
        Duration::from_secs(15),
    )
    .await;
    cdp.click(&part, "form[action^=\"/s/\"] button").await;
    cdp.wait_for(
        &part,
        "consent screen",
        "!document.getElementById('decide').hidden",
        Duration::from_secs(15),
    )
    .await;
    let consent_text = cdp.eval(&part, "document.body.innerText").await;
    assert!(consent_text
        .as_str()
        .unwrap()
        .contains("wants to see your screen"));
    cdp.screenshot(&part, out_dir.join("support-consent.png"))
        .await;
    cdp.click(&part, "#allow").await;

    // If media never connects, say what the participant's page shows (the picker is the
    // usual suspect on a new platform).
    let mut viewer_in_front = false;
    for _ in 0..150 {
        if !viewer_in_front
            && cdp
                .eval(&tech, "!!document.getElementById('remote')?.srcObject")
                .await
                == json!(true)
        {
            // A background tab can defer the video frame callback that declares the viewer ready.
            cdp.call(Some(&tech), "Page.bringToFront", json!({})).await;
            viewer_in_front = true;
        }
        if cdp
            .eval(
                &tech,
                "document.getElementById('support').dataset.state === 'connected'",
            )
            .await
            == json!(true)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let seen = cdp.eval(&part, "JSON.stringify({state: document.getElementById('state')?.textContent, error: document.getElementById('error')?.textContent, data: document.getElementById('support')?.dataset.state})").await;
    eprintln!("participant after Allow: {seen}");
    if seen
        .as_str()
        .is_some_and(|s| s.contains("Nothing was shared"))
    {
        let probe = cdp
            .call(Some(&part), "Runtime.evaluate", json!({"expression": "navigator.mediaDevices.getDisplayMedia({video: true}).then(s => 'ok ' + s.getTracks().length, e => e.name + ': ' + e.message)", "awaitPromise": true, "userGesture": true}))
            .await;
        eprintln!("direct getDisplayMedia: {}", probe["result"]["value"]);
    }
    cdp.wait_for(
        &tech,
        "media to connect",
        "document.getElementById('support').dataset.state === 'connected'",
        Duration::from_secs(30),
    )
    .await;
    // Everything that states the session's condition must agree with the live state.
    assert_eq!(
        cdp.eval(&tech, "document.getElementById('state-badge').textContent")
            .await,
        json!("Connected"),
        "the header badge must not keep showing the load-time state"
    );
    cdp.wait_for(
        &tech,
        "video frames",
        "document.getElementById('remote').videoWidth > 0",
        Duration::from_secs(30),
    )
    .await;
    cdp.click(&tech, "#connection-details summary").await;
    let expected = if require_relay {
        "TURN relay"
    } else {
        "Direct"
    };
    cdp.wait_for(
        &tech,
        expected,
        &format!("document.getElementById('connection-route')?.textContent === '{expected}'"),
        Duration::from_secs(10),
    )
    .await;
    cdp.wait_for(
        &part,
        "security code",
        "!document.getElementById('sas-box').hidden",
        Duration::from_secs(15),
    )
    .await;
    cdp.wait_for(
        &tech,
        "security code",
        "!document.getElementById('sas-box').hidden",
        Duration::from_secs(15),
    )
    .await;
    let sas_tech = cdp
        .eval(&tech, "document.getElementById('sas').textContent")
        .await;
    let sas_part = cdp
        .eval(&part, "document.getElementById('sas').textContent")
        .await;
    assert_eq!(
        sas_tech, sas_part,
        "both sides derive the same security code"
    );
    assert!(
        sas_tech.as_str().is_some_and(|s| s.len() == 7),
        "a six-digit code on both pages: {sas_tech}"
    );
    // The code came from the certificates in use, and the participant checked the technician's
    // commitment (a mismatch ends the session instead; tests/support.test.mjs).
    for tab in [&tech, &part] {
        assert_eq!(
            cdp.eval(tab, "document.getElementById('support').dataset.sas")
                .await,
            json!("shown")
        );
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    cdp.eval(
        &tech,
        "document.getElementById('connection-details').scrollIntoView({block: 'end'}); true",
    )
    .await;
    cdp.screenshot(&tech, out_dir.join("support-technician-connected.png"))
        .await;
    cdp.screenshot(&part, out_dir.join("support-participant-connected.png"))
        .await;

    let mcp = if let Some(binary) = std::env::var_os("FLYW8T_TEST_MCP_BINARY") {
        assert_eq!(
            std::env::var("FLYW8T_TEST_SYNTHETIC_CAPTURE").as_deref(),
            Ok("1")
        );
        Some(
            screenshot::exercise(
                &server,
                &mut cdp,
                &tech,
                &part,
                &session_id,
                &out_dir,
                binary,
            )
            .await,
        )
    } else {
        None
    };

    // The participant ends it; the technician's view goes dark and says so.
    cdp.click(&part, "#end").await;
    cdp.wait_for(
        &tech,
        "session end",
        "document.getElementById('support').dataset.state === 'ended'",
        Duration::from_secs(15),
    )
    .await;
    let after = cdp
        .eval(&tech, "JSON.stringify([document.getElementById('state-badge').textContent, document.getElementById('peer').textContent, document.getElementById('sas-box').hidden, document.getElementById('viewer').hidden])")
        .await;
    assert_eq!(
        after,
        json!(r#"["Ended","",true,true]"#),
        "nothing on an ended session may still read as live"
    );
    cdp.wait_for(
        &tech,
        "ended viewer released its media source and retained frame",
        "document.getElementById('remote').srcObject === null && document.getElementById('remote').readyState === 0 && document.getElementById('remote').videoWidth === 0",
        Duration::from_secs(5),
    )
    .await;
    if let Some(mcp) = mcp {
        screenshot::after_end(mcp, &session_id).await;
    }
    let (state,): (String,) =
        sqlx::query_as("SELECT state FROM support_sessions WHERE id = $1::uuid")
            .bind(&session_id)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(state, "closed");
    let activity = admin
        .get(&server, &format!("/devices/{}/activity", agent.device_id))
        .await;
    assert_eq!(activity.status, StatusCode::OK);
    assert!(activity.body.contains("Linked screen share connected"));
    assert!(activity.body.contains("Linked screen share ended"));
    assert_eq!(
        activity
            .body
            .matches(&format!(r#"href="/support/{session_id}""#))
            .count(),
        2
    );
    cdp.screenshot(&tech, out_dir.join("support-technician-ended.png"))
        .await;

    let _ = child.kill().await;
    server.stop().await;
}
