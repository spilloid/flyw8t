//! Browser admission and media through the desktop routes with a simulated endpoint.
#![cfg(target_os = "linux")]

use super::{http_json, Cdp, BLUE_FRAME};
use crate::common::{chrome_debug_port, fresh_database, start, test_config, Browser, TestServer};
#[cfg(feature = "desktop-pilot")]
use crate::common::{wait_connected, wait_for, TestAgent, ADMIN_PASSWORD};
use base64::{engine::general_purpose::STANDARD, Engine};
use flyw8t_agent::AgentConfig;
use flyw8t_protocol::{auth, AgentMsg, PROTOCOL_VERSION};
use flyw8t_protocol::{
    desktop::{
        AppliedPolicy, Capability, ConsentGrant, ConsentMode, ConsoleState, DesktopEvent,
        DesktopInput, DesktopStatus, EndReason, EndpointReport, CAP_CONSOLE_STATE,
        CAP_DESKTOP_LIVE, CAP_DESKTOP_PROMPT_OUTCOME, CAP_DESKTOP_RECEIPTS,
    },
    ServerMsg,
};
#[cfg(feature = "desktop-pilot")]
use flyw8t_server::desktop_alpha::{Provider, Stream};
use futures_util::{SinkExt, StreamExt};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::PathBuf;
#[cfg(feature = "desktop-pilot")]
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(feature = "desktop-pilot")]
use tokio::sync::mpsc;
#[cfg(feature = "desktop-pilot")]
use tokio::sync::oneshot;
use tokio_tungstenite::{tungstenite::Message, Connector, MaybeTlsStream, WebSocketStream};
#[cfg(feature = "desktop-pilot")]
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(15);
#[cfg(feature = "desktop-pilot")]
const CONFIRM: &str = "#webauthn button[type=submit]";
#[cfg(feature = "desktop-pilot")]
const RESUME_KEY: &str = "flyw8t.desktop.resume";

#[cfg(feature = "desktop-pilot")]
#[derive(Default)]
struct ProviderProbe {
    starts: Mutex<Vec<bool>>,
}

#[cfg(feature = "desktop-pilot")]
impl Provider for ProviderProbe {
    fn start(&self, control: bool) -> anyhow::Result<Stream> {
        self.starts.lock().unwrap().push(control);
        let (frames, frame_rx) = mpsc::channel(1);
        let (input, mut input_rx) = mpsc::channel(4);
        let (complete, done) = oneshot::channel();
        let stop = CancellationToken::new();
        let shutdown = stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    next = input_rx.recv() => {
                        if next.is_none() {
                            break;
                        }
                    }
                }
            }
            drop(frames);
            let _ = complete.send(());
        });
        Ok(Stream {
            frames: frame_rx,
            input,
            stop,
            done,
        })
    }
}

async fn navigate(cdp: &mut Cdp, tab: &str, url: &str) {
    cdp.call(Some(tab), "Page.navigate", json!({ "url": url }))
        .await;
}

// A DOM click would also succeed on a hidden tab or under an overlay.
async fn hit(cdp: &mut Cdp, tab: &str, selector: &str, fraction: f64) {
    cdp.call(Some(tab), "Page.bringToFront", json!({})).await;
    let stable = "document.fonts.ready.then(() => new Promise(resolve =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve(true)))))";
    assert_eq!(cdp.eval(tab, stable).await, true);
    let pos = cdp.eval(tab, &format!(r#"(() => {{
        const e = document.querySelector({});
        if (!e || e.matches(':disabled') || !e.checkVisibility({{checkOpacity:true,checkVisibilityCSS:true}})) return;
        e.scrollIntoView({{block:'center',behavior:'instant'}});
        const r=e.getBoundingClientRect(), x=r.left+r.width/2, y=r.top+r.height*{fraction};
        if (r.width && r.height && e.contains(document.elementFromPoint(x,y))) return [x,y];
    }})()"#, json!(selector))).await;
    assert!(pos.is_array(), "unreachable or covered control {selector}");
    for (kind, buttons) in [("mousePressed", 1), ("mouseReleased", 0)] {
        cdp.call(
            Some(tab),
            "Input.dispatchMouseEvent",
            json!({"type":kind, "x":pos[0], "y":pos[1],
            "button":"left", "buttons":buttons,"clickCount":1}),
        )
        .await;
    }
}

pub(super) async fn press(cdp: &mut Cdp, tab: &str, selector: &str) {
    hit(cdp, tab, selector, 0.5).await;
}

const TOGGLE: &str = "#desktop-policy input[name=policy]";
const SAVE: &str = "#desktop-policy button[type=submit]";
const MANAGE: &str = "a[data-device-tab][href='#device-management']";

async fn save_policy(cdp: &mut Cdp, tab: &str, path: &str, enabled: bool) {
    cdp.wait_for(
        tab,
        "device navigation",
        &format!(
            "location.pathname === '{path}' && document.body?.hasAttribute('data-console-ready')"
        ),
        WAIT,
    )
    .await;
    press(cdp, tab, MANAGE).await;
    cdp.wait_for(
        tab,
        "visible, labelled workstation preference",
        &format!(
            r#"(() => {{
        const e=document.querySelector('{TOGGLE}');
        return e?.labels[0]?.innerText.includes('Allow unattended access') && e.tabIndex >= 0
            && e.getAttribute('aria-describedby')==='desktop-policy-status'
            && document.querySelector('#desktop-policy-status')?.innerText.trim().length>0
            && document.querySelector('{SAVE}')?.innerText.trim()==='Save policy'
            && e.checked !== {enabled} && e.matches(':enabled') && e.getClientRects().length>0;
    }})()"#
        ),
        WAIT,
    )
    .await;
    press(cdp, tab, TOGGLE).await;
    let changed = format!(
        "document.activeElement.matches('{TOGGLE}')
        && document.activeElement.checked === {enabled}"
    );
    assert_eq!(cdp.eval(tab, &changed).await, true);
    press(cdp, tab, SAVE).await;
    let saved = format!(
        "location.pathname === '{path}' && location.search === '?m=desktop-policy-saved'
        && location.hash === '#desktop-policy'"
    );
    cdp.wait_for(tab, "workstation policy saved", &saved, WAIT)
        .await;
}

async fn verify_policy(cdp: &mut Cdp, tab: &str, base: &str, path: &str, enabled: bool) {
    let wait = tokio::time::Instant::now() + WAIT;
    navigate(cdp, tab, &format!("{base}{path}#device-management")).await;
    loop {
        let ready = "!window.previousPolicyPage
            && location.hash === '#device-management' && !location.search
            && document.body?.hasAttribute('data-console-ready')
            && document.querySelector('#device-management')?.hidden===false";
        cdp.wait_for(tab, "reloaded device management", ready, WAIT)
            .await;
        let expected = if enabled {
            "Notify with Stop"
        } else {
            "Ask first"
        };
        let effective = format!(
            r#"document.querySelector('{TOGGLE}')?.checked === {enabled}
             && document.querySelector('#desktop-alpha')?.dataset.unattended === '{enabled}'
             && document.querySelector('#desktop-policy-status')?.innerText.includes('{expected}')
             && document.querySelector('#desktop-header-policy')?.textContent.includes('Applied by the agent.')"#
        );
        if cdp.eval(tab, &effective).await == true {
            return;
        }
        if tokio::time::Instant::now() >= wait {
            let state = cdp.eval(tab, &format!(r#"({{
                checked:document.querySelector('{TOGGLE}')?.checked,
                notify:document.querySelector('#desktop-alpha')?.dataset.unattended,
                mode:document.querySelector('#desktop-policy-status')?.textContent.includes('{expected}'),
                applied:document.querySelector('#desktop-header-policy')?.textContent.includes('Applied by the agent.'),
                offline:document.querySelector('#desktop-availability')?.textContent.includes('offline'),
                localMissing:document.querySelector('#desktop-policy-status')?.textContent.includes('has not confirmed')
            }})"#)).await;
            panic!("agent did not apply saved policy: {state}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Navigating to the same fragment reuses the pending document. Reload
        // the GET and wait for a new window before reading the agent report.
        cdp.eval(tab, "window.previousPolicyPage = true").await;
        cdp.call(Some(tab), "Page.reload", json!({"ignoreCache": true}))
            .await;
    }
}

async fn device_ready(cdp: &mut Cdp, tab: &str, device_path: &str) {
    cdp.wait_for(
        tab,
        "the selected device header",
        &format!(
            "location.pathname === '{device_path}' && !location.hash
             && document.querySelector('#device-connection-options #desktop-alpha-control')?.disabled === false"
        ),
        WAIT,
    )
    .await;
}

#[cfg(feature = "desktop-pilot")]
async fn wait_for_sudo(cdp: &mut Cdp, tab: &str) {
    cdp.wait_for(
        tab,
        "the passkey prompt",
        "location.pathname === '/sudo' && !!document.querySelector('#webauthn button:enabled')",
        WAIT,
    )
    .await;
}

#[cfg(feature = "desktop-pilot")]
async fn wait_for_connection(cdp: &mut Cdp, tab: &str, device_path: &str, control: bool) {
    cdp.wait_for(
        tab,
        "the selected desktop mode to be accepted by the provider",
        &format!(
            "location.pathname === '{device_path}'
             && document.querySelector('#desktop-alpha')?.dataset.control === '{control}'
             && document.querySelector('#desktop-alpha-status')?.textContent.startsWith('Connected.')"
        ),
        WAIT,
    )
    .await;
}

async fn start_tls_server(
    signer: Option<flyw8t_server::config::DesktopSigner>,
) -> (TestServer, String, String, String) {
    start_tls_environment(signer, false).await
}

pub(super) async fn start_tls_environment(
    signer: Option<flyw8t_server::config::DesktopSigner>,
    alpha: bool,
) -> (TestServer, String, String, String) {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base = format!("https://localhost:{port}");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let spki_pin = STANDARD.encode(digest(&SHA256, &cert.key_pair.public_key_der()));
    let tls = tempfile::tempdir().unwrap();
    let cert_path = tls.path().join("cert.pem");
    let key_path = tls.path().join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let mut config = test_config(&fresh_database().await);
    config.bind = format!("127.0.0.1:{port}").parse().unwrap();
    config.public_url = base.clone();
    config.tls = Some((cert_path, key_path));
    config.desktop_signer = signer;
    config.is_alpha = alpha;
    if alpha && std::env::var_os("FLYW8T_TEST_PHONE_ROUTE").is_some() {
        config.turn = flyw8t_server::support::turn::TurnConfig::from_settings(|name| {
            std::env::var(name).ok()
        })
        .expect("invalid test TURN configuration");
    }
    let server = start(config).await;
    (server, base, cert_pem, spki_pin)
}

pub(super) async fn chromium(
    spki_pin: &str,
) -> (Cdp, String, tokio::process::Child, tempfile::TempDir) {
    let chrome = ["/usr/bin/google-chrome", "/usr/bin/chromium"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
        .expect("Chromium or Google Chrome");
    let profile = tempfile::tempdir().unwrap();
    let mut browser = tokio::process::Command::new(chrome);
    if !spki_pin.is_empty() {
        browser.arg(format!("--ignore-certificate-errors-spki-list={spki_pin}"));
    }
    let mut child = browser
        .args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--no-proxy-server",
            "--remote-debugging-port=0",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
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
    let tab = cdp.open("about:blank").await;
    (cdp, tab, child, profile)
}

async fn open_browser(
    base: &str,
    spki_pin: &str,
    admin: &Browser,
) -> (Cdp, String, tokio::process::Child, tempfile::TempDir) {
    let (mut cdp, tab, child, profile) = chromium(spki_pin).await;
    let (name, value) = admin.cookie.split_once('=').unwrap();
    let cookie = cdp
        .call(
            Some(&tab),
            "Network.setCookie",
            json!({
                "name": name, "value": value, "url": base, "path": "/",
                "httpOnly": true, "secure": true, "sameSite": "Strict"
            }),
        )
        .await;
    assert_eq!(cookie["success"], true);
    cdp.call(Some(&tab), "Page.addScriptToEvaluateOnNewDocument", json!({
        "source": r#"
            if (location.pathname.startsWith("/support")) sessionStorage.setItem("visitedSupport", "yes");
            const BrowserSocket = window.WebSocket;
            window.WebSocket = class extends BrowserSocket {
                constructor(url, ...options) {
                    super(url, ...options);
                    const count = Number(sessionStorage.getItem("openedDesktopSockets") || 0);
                    sessionStorage.setItem("openedDesktopSockets", count + 1);
                }
            };
        "#
    })).await;
    (cdp, tab, child, profile)
}

#[cfg(feature = "desktop-pilot")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Chromium and PostgreSQL"]
async fn desktop_header_admits_before_open_and_resumes_passkey_once() {
    let (server, base, cert_pem, spki_pin) = start_tls_server(None).await;
    let admin = server.admin().await;
    let (mut cdp, tab, mut child, _profile) = open_browser(&base, &spki_pin, &admin).await;
    cdp.call(Some(&tab), "WebAuthn.enable", json!({})).await;
    cdp.call(Some(&tab), "WebAuthn.addVirtualAuthenticator", json!({"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": true,
        "hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true,
    }})).await;
    navigate(&mut cdp, &tab, &format!("{base}/account/passkeys/new")).await;
    cdp.wait_for(
        &tab,
        "passkey registration",
        "!!document.querySelector('#webauthn button:enabled')",
        WAIT,
    )
    .await;
    assert_eq!(
        cdp.eval(
            &tab,
            &format!(
                "document.querySelector('#webauthn input[name=name]').value = 'Browser test key';
                 document.querySelector('#webauthn input[name=password]').value = {};
                 document.querySelector('#webauthn').checkValidity()",
                json!(ADMIN_PASSWORD)
            ),
        )
        .await,
        true,
        "the passkey registration form was filled successfully",
    );
    press(&mut cdp, &tab, CONFIRM).await;
    cdp.wait_for(
        &tab,
        "registered passkey",
        "location.pathname === '/account' && location.search === '?m=passkey-added'",
        WAIT,
    )
    .await;
    navigate(&mut cdp, &tab, &format!("{base}/sudo?next=/account")).await;
    wait_for_sudo(&mut cdp, &tab).await;
    press(&mut cdp, &tab, CONFIRM).await;
    cdp.wait_for(&tab, "fresh sudo", "location.pathname === '/account'", WAIT)
        .await;

    let org = admin
        .create_org(&server, "Desktop browser admission test")
        .await;
    let token = admin.enrollment_token(&server, org, "15", "1").await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        server_url: base.clone(),
        ca_cert_pem: Some(cert_pem),
        device_id: None,
        enrollment_scope: None,
        state_dir: dir.path().to_path_buf(),
    };
    let (device, _, _) = flyw8t_agent::enroll(cfg, &token, None).await.unwrap();
    let agent = TestAgent {
        dir,
        device_id: device,
    };
    let (disconnect, agent_task) = agent.connect(&base);
    wait_connected(&server, device).await;
    wait_for("initial inventory", WAIT, || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM inventory_snapshots WHERE device_id = $1)",
        )
        .bind(device)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;
    // Use an actual enrolled transport and set Windows metadata for the test-only provider.
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    let probe = Arc::new(ProviderProbe::default());
    assert!(server.state.desktop_alpha.arm(
        device,
        server.state.registry.current_conn(device).unwrap(),
        probe.clone(),
        true
    ));
    let device_path = format!("/devices/{device}");
    let device_url = format!("{base}{device_path}");
    let return_url = format!("{device_url}#desktop-resume");
    navigate(&mut cdp, &tab, &return_url).await;
    device_ready(&mut cdp, &tab, &device_path).await;
    assert!(probe.starts.lock().unwrap().is_empty());

    press(&mut cdp, &tab, "#desktop-alpha-control").await;
    wait_for_connection(&mut cdp, &tab, &device_path, true).await;
    assert_eq!(*probe.starts.lock().unwrap(), [true]);
    press(&mut cdp, &tab, "#desktop-alpha-close").await;
    wait_for("the mock provider to close", WAIT, || async {
        server.state.desktop_alpha.is_idle_for(device)
    })
    .await;
    sqlx::query("UPDATE sessions SET sudo_until = NULL")
        .execute(&server.state.db)
        .await
        .unwrap();

    press(&mut cdp, &tab, "#desktop-alpha-reconnect").await;
    wait_for_sudo(&mut cdp, &tab).await;
    let reconnect = cdp
        .eval(
            &tab,
            &format!("JSON.parse(sessionStorage.getItem('{RESUME_KEY}'))"),
        )
        .await;
    assert_eq!(reconnect["control"], true);
    assert_eq!(
        reconnect["target"],
        server
            .state
            .registry
            .current_conn(device)
            .unwrap()
            .to_string(),
    );
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('openedDesktopSockets')")
            .await,
        "1",
    );
    press(&mut cdp, &tab, &format!("a[href=\"{device_path}\"]")).await;
    device_ready(&mut cdp, &tab, &device_path).await;
    assert_eq!(
        cdp.eval(&tab, &format!("sessionStorage.getItem('{RESUME_KEY}')"))
            .await,
        Value::Null
    );
    assert_eq!(*probe.starts.lock().unwrap(), [true]);

    press(&mut cdp, &tab, "#desktop-alpha-view").await;
    wait_for_sudo(&mut cdp, &tab).await;
    let pending = cdp
        .eval(&tab, &format!("sessionStorage.getItem('{RESUME_KEY}')"))
        .await;
    assert!(pending.is_string());
    press(&mut cdp, &tab, CONFIRM).await;
    wait_for_connection(&mut cdp, &tab, &device_path, false).await;
    assert_eq!(*probe.starts.lock().unwrap(), [true, false]);
    assert_eq!(
        cdp.eval(&tab, &format!("sessionStorage.getItem('{RESUME_KEY}')"))
            .await,
        Value::Null
    );
    press(&mut cdp, &tab, "#desktop-alpha-close").await;
    wait_for("the resumed mock provider to close", WAIT, || async {
        server.state.desktop_alpha.is_idle_for(device)
    })
    .await;

    navigate(&mut cdp, &tab, &format!("{base}/account")).await;
    cdp.wait_for(
        &tab,
        "account page",
        "location.pathname === '/account'",
        WAIT,
    )
    .await;
    cdp.eval(
        &tab,
        &format!("sessionStorage.setItem('{RESUME_KEY}', {pending})"),
    )
    .await;
    navigate(&mut cdp, &tab, &return_url).await;
    cdp.wait_for(
        &tab,
        "replayed resume to be rejected",
        &format!("location.pathname === '{device_path}' && document.querySelector('#desktop-alpha')?.dataset.state === 'error'"),
        WAIT,
    ).await;
    assert_eq!(*probe.starts.lock().unwrap(), [true, false]);
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('openedDesktopSockets')")
            .await,
        "2"
    );
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('visitedSupport')")
            .await,
        Value::Null
    );
    let invitations: i64 = sqlx::query_scalar("SELECT count(*) FROM support_sessions")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(invitations, 0);

    child.kill().await.unwrap();
    disconnect.cancel();
    agent_task.await.unwrap().unwrap();
    server.stop().await;
}

// Exercise the same TLS connection and policy negotiation as the installed agent.
// Only the observations and the synthetic H.264 picture originate in the fixture.
struct Endpoint(
    WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    flyw8t_agent::desktop_policy::DesktopAuthority,
);
impl Endpoint {
    async fn send(&mut self, msg: AgentMsg) {
        self.0
            .send(Message::text(serde_json::to_string(&msg).unwrap()))
            .await
            .unwrap();
    }
    async fn recv(&mut self) -> Option<ServerMsg> {
        while let Some(frame) = self.0.next().await {
            match frame.unwrap() {
                Message::Text(data) => return Some(serde_json::from_str(&data).unwrap()),
                Message::Close(_) => return None,
                _ => continue,
            }
        }
        None
    }
    async fn handshake(
        cfg: &AgentConfig,
        device: Uuid,
        org: Uuid,
        authority: flyw8t_agent::desktop_policy::DesktopAuthority,
    ) -> (Self, AppliedPolicy) {
        let tls = flyw8t_agent::tls::client_config(cfg.ca_cert_pem.as_deref()).unwrap();
        let (socket, _) = tokio_tungstenite::connect_async_tls_with_config(
            cfg.ws_url().unwrap(),
            None,
            false,
            Some(Connector::Rustls(tls)),
        )
        .await
        .unwrap();
        let mut endpoint = Self(socket, authority);
        let Some(ServerMsg::Challenge { nonce, .. }) = endpoint.recv().await else {
            panic!("missing challenge")
        };
        let key = flyw8t_agent::identity::DeviceKey::load(&cfg.key_path()).unwrap();
        endpoint
            .send(AgentMsg::Authenticate {
                protocol_version: PROTOCOL_VERSION,
                device_id: device,
                signature: key.sign_b64(&auth::auth_message(
                    &STANDARD.decode(nonce).unwrap(),
                    device,
                )),
                agent_version: "desktop-fixture".into(),
                physical_console_check: false,
                capabilities: {
                    let mut caps = vec![
                        CAP_DESKTOP_LIVE.into(),
                        CAP_DESKTOP_RECEIPTS.into(),
                        CAP_CONSOLE_STATE.into(),
                        CAP_DESKTOP_PROMPT_OUTCOME.into(),
                    ];
                    authority.advertise(&mut caps);
                    caps
                },
            })
            .await;
        assert!(
            matches!(endpoint.recv().await,Some(ServerMsg::Welcome{device_id,..}) if device_id==device)
        );
        endpoint
            .send(AgentMsg::Heartbeat {
                agent_version: "desktop-fixture".into(),
                uptime_secs: 0,
                running_jobs: 0,
            })
            .await;
        loop {
            let Some(msg) = endpoint.recv().await else {
                panic!("fixture disconnected")
            };
            if let ServerMsg::DesktopPolicy {
                organization_id,
                device_id,
                policy,
                report_console: true,
            } = msg
            {
                assert_eq!((organization_id, device_id), (org, device));
                assert_eq!(
                    policy,
                    AppliedPolicy {
                        revision: 0,
                        mode: ConsentMode::AskFirst
                    }
                );
                return (endpoint, policy);
            }
        }
    }
}

async fn next_grant(endpoint: &mut Endpoint) -> ConsentGrant {
    tokio::time::timeout(WAIT, async {
        while let Some(message) = endpoint.recv().await {
            if let ServerMsg::DesktopOpen {
                grant,
                technician,
                signature,
            } = message
            {
                assert!(
                    endpoint
                        .1
                        .verifies(&grant, &technician, signature.as_deref()),
                    "the endpoint must verify the live signed grant"
                );
                return *grant;
            }
        }
        panic!("desktop endpoint disconnected");
    })
    .await
    .expect("the enrolled endpoint received the desktop request")
}

async fn next_input(endpoint: &mut Endpoint, grant: ConsentGrant) -> DesktopInput {
    while let Some(message) = endpoint.recv().await {
        if let ServerMsg::DesktopInput { binding, input } = message {
            if binding == grant.binding {
                return input;
            }
        }
    }
    panic!("desktop endpoint disconnected");
}

const TEST_SENTENCE: &str = "The factory is still running.";

async fn sentence(cdp: &mut Cdp, tab: &str) {
    for c in TEST_SENTENCE.chars() {
        character(cdp, tab, c).await;
    }
}

async fn character(cdp: &mut Cdp, tab: &str, c: char) {
    let code = match c {
        ' ' => "Space".into(),
        '.' => "Period".into(),
        _ => format!("Key{}", c.to_ascii_uppercase()),
    };
    if c.is_ascii_uppercase() {
        cdp.call(
            Some(tab),
            "Input.dispatchKeyEvent",
            json!({"type":"rawKeyDown","key":"Shift","code":"ShiftLeft","modifiers":8}),
        )
        .await;
    }
    for kind in ["rawKeyDown", "keyUp"] {
        cdp.call(Some(tab),"Input.dispatchKeyEvent",json!({"type":kind,"key":c.to_string(),"code":code,"modifiers":if c.is_ascii_uppercase(){8}else{0}})).await;
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
    if c.is_ascii_uppercase() {
        cdp.call(
            Some(tab),
            "Input.dispatchKeyEvent",
            json!({"type":"keyUp","key":"Shift","code":"ShiftLeft"}),
        )
        .await;
    }
}

async fn send_key(cdp: &mut Cdp, tab: &str, down: bool) {
    cdp.call(
        Some(tab),
        "Input.dispatchKeyEvent",
        json!({
            "type": if down { "rawKeyDown" } else { "keyUp" },
            "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65
        }),
    )
    .await;
}

async fn cleared(cdp: &mut Cdp, tab: &str, reason: &str) {
    check_cleared(cdp, tab, reason, false).await;
}

async fn check_cleared(cdp: &mut Cdp, tab: &str, reason: &str, refresh: bool) {
    let condition = format!(
        "document.querySelector('#desktop-alpha-status').innerText.includes('{reason}')
        && document.querySelector('#desktop-alpha').dataset.control==='false'
        && document.querySelector('#desktop-alpha-frame').hidden
        && document.querySelector('#desktop-alpha-frame').dataset.frames==='0'
        && document.querySelector('#desktop-alpha-frame').width===0
        && document.querySelector('#desktop-alpha-control').disabled==={refresh}
        && document.querySelector('#desktop-alpha-view').disabled==={refresh}"
    );
    cdp.wait_for(tab, reason, &condition, WAIT).await;
    if refresh {
        assert_eq!(
            cdp.eval(
                tab,
                "document.querySelector('#desktop-alpha-reauthenticate').hidden
                 && !document.querySelector('#desktop-alpha-reconnect').hidden
                 && document.querySelector('#desktop-alpha-reconnect').innerText==='Refresh Windows session'
                 && !document.querySelector('#desktop-alpha-target').options.length"
            )
            .await,
            true
        );
    }
}

async fn approve_and_render(
    endpoint: &mut Endpoint,
    grant: ConsentGrant,
    cdp: &mut Cdp,
    tab: &str,
    control: bool,
    mode: ConsentMode,
) {
    assert_eq!(grant.policy.mode, mode);
    let waiting = if grant.policy.mode == ConsentMode::NotifyWithStop {
        "display the connection notice"
    } else {
        "Waiting for approval"
    };
    assert_eq!(
        grant.binding.capability,
        if control {
            Capability::ControlInput
        } else {
            Capability::ViewScreen
        },
    );
    cdp.wait_for(
        tab,
        "correct consent with no picture or input",
        &format!(
            "document.querySelector('#desktop-alpha')?.dataset.state === 'waiting'
         && document.querySelector('#desktop-alpha-status')?.textContent.includes('{waiting}')
         && document.querySelector('#desktop-alpha').dataset.control === 'false'
         && document.querySelector('#desktop-alpha-frame')?.hidden === true"
        ),
        WAIT,
    )
    .await;
    endpoint
        .send(AgentMsg::DesktopEvent {
            binding: grant.binding,
            event: DesktopEvent::Frame {
                annex_b: STANDARD.encode(hex::decode(BLUE_FRAME).unwrap()),
            },
        })
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        cdp.eval(tab, "document.querySelector('#desktop-alpha-frame').hidden")
            .await,
        true
    );
    endpoint
        .send(AgentMsg::DesktopReceipt {
            binding: grant.binding,
            report: EndpointReport::FirstFrameSent,
        })
        .await;
    cdp.wait_for(
        tab,
        "decoded synthetic blue H.264 picture on the enrolled device page",
        &format!(
            r#"(() => {{
            const viewer = document.querySelector('#desktop-alpha');
            const canvas = document.querySelector('#desktop-alpha-frame');
            if (location.pathname !== '/devices/{}' || viewer?.dataset.state !== 'live'
                || viewer.dataset.control !== '{control}' || canvas?.hidden !== false
                || canvas.width !== 64 || canvas.height !== 48) return false;
            const [red, green, blue] = canvas.getContext('2d').getImageData(8, 8, 1, 1).data;
            return blue > 200 && red < 40 && green < 40;
        }})()"#,
            grant.device_id
        ),
        WAIT,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires Chromium with H.264 WebCodecs and PostgreSQL"]
async fn enrolled_desktop_header_decodes_video_relays_control_and_reconnects() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::Write;
    let private = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(private.as_ref()).unwrap();
    let authority = flyw8t_agent::desktop_policy::DesktopAuthority::Pinned(
        key.public_key().as_ref().try_into().unwrap(),
    );
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(private.as_ref()).unwrap();
    let signer = flyw8t_server::config::DesktopSigner::load(file.path()).unwrap();
    drop(file);
    let (server, base, cert_pem, spki_pin) = start_tls_server(Some(signer)).await;
    let admin = server.admin_sudo().await;
    let org = admin
        .create_org(&server, "Enrolled desktop browser relay")
        .await;
    let token = admin.enrollment_token(&server, org, "15", "1").await;
    let dir = tempfile::tempdir().unwrap();
    let (device, _, _) = flyw8t_agent::enroll(
        AgentConfig {
            server_url: base.clone(),
            ca_cert_pem: Some(cert_pem),
            device_id: None,
            enrollment_scope: None,
            state_dir: dir.path().to_path_buf(),
        },
        &token,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE devices SET hostname='workstation.example.test', display_name='Studio PC', os_family='windows' WHERE id = $1")
        .bind(device)
        .execute(&server.state.db)
        .await
        .unwrap();
    crate::common::seed_console_inventory(&server, device).await;

    let target = Uuid::new_v4();
    let cfg = AgentConfig::load(dir.path()).unwrap();
    let (mut endpoint, policy) =
        tokio::time::timeout(WAIT, Endpoint::handshake(&cfg, device, org, authority))
            .await
            .unwrap();
    let (mut cdp, tab, mut child, _profile) = open_browser(&base, &spki_pin, &admin).await;
    let device_path = format!("/devices/{device}");
    navigate(&mut cdp, &tab, &format!("{base}{device_path}")).await;
    cdp.wait_for(&tab, "pending policy disables control before acknowledgment",
        "document.querySelector('#desktop-header-policy')?.dataset.policyPending === 'true' && document.querySelector('#desktop-alpha-control')?.disabled === true", WAIT).await;
    endpoint
        .send(AgentMsg::DesktopStatus {
            status: DesktopStatus {
                policy,
                opted_in: false,
                targets: vec![target],
                console: Some(ConsoleState::Unlocked),
            },
        })
        .await;
    // A late report must recover the untouched page without opening a socket.
    device_ready(&mut cdp, &tab, &device_path).await;
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('openedDesktopSockets')")
            .await,
        Value::Null
    );

    // Keep an edited form open across a real authenticated transport change.
    // The status must recover without replacing the page or starting a viewer.
    press(&mut cdp, &tab, MANAGE).await;
    let notes = "#device-management textarea[name=notes]";
    press(&mut cdp, &tab, notes).await;
    cdp.call(
        Some(&tab),
        "Input.insertText",
        json!({"text":"unsaved fixture"}),
    )
    .await;
    endpoint.0.close(None).await.unwrap();
    cdp.wait_for(
        &tab,
        "transport closed while editing",
        "document.querySelector('[data-device-presence]').innerText.includes('Offline')
         && document.querySelector('[data-device-connection]').innerText.includes('Last authenticated')
         && document.querySelector('#desktop-alpha-control').disabled",
        WAIT,
    )
    .await;
    let (mut endpoint, policy) =
        tokio::time::timeout(WAIT, Endpoint::handshake(&cfg, device, org, authority))
            .await
            .unwrap();
    endpoint
        .send(AgentMsg::DesktopStatus {
            status: DesktopStatus {
                policy,
                opted_in: false,
                targets: vec![target],
                console: Some(ConsoleState::Unlocked),
            },
        })
        .await;
    cdp.wait_for(
        &tab,
        "live status recovered with edit and focus intact",
        "document.querySelector('[data-device-presence]').innerText.includes('Connected · live')
         && document.activeElement?.name==='notes'
         && document.activeElement.value.includes('unsaved fixture')
         && !document.querySelector('.device-refresh').hidden
         && !sessionStorage.getItem('openedDesktopSockets')",
        WAIT,
    )
    .await;
    press(&mut cdp, &tab, ".device-refresh").await;
    device_ready(&mut cdp, &tab, &device_path).await;
    // The header uses the live registry. Inventory is intentionally older.
    cdp.wait_for(&tab, "independent live and report signals",
        "document.body.hasAttribute('data-console-ready') && document.querySelector('.device-heading').textContent.includes('Connected · live') && document.querySelector('.device-snapshot time').textContent.includes('24 min ago')", WAIT).await;
    if std::env::var_os("FLYW8T_CAPTURE_SIMULATED_CONSOLE").is_some() {
        cdp.call(
            Some(&tab),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width":1366,"height":980,"deviceScaleFactor":1,"mobile":false
            }),
        )
        .await;
        cdp.eval(&tab, "document.fonts.ready.then(()=>Promise.all([...document.images].map(img=>img.decode())))").await;
        let shot = cdp
            .call(
                Some(&tab),
                "Page.captureScreenshot",
                json!({"format":"png","captureBeyondViewport":true}),
            )
            .await;
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-capture");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("console-connected.png"),
            STANDARD.decode(shot["data"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
    }
    // An initial failure before admission has no target to reconnect to.
    // Simulate losing the admission response, without a socket or a grant.
    cdp.eval(
        &tab,
        r#"(() => {
            const original = window.fetch;
            window.fetch = function(url, ...args) {
                if (new URL(url, location.href).pathname.endsWith('/desktop/admit')) {
                    window.fetch = original;
                    return Promise.reject(new Error('fixture admission transport failure'));
                }
                return original.call(this, url, ...args);
            };
        })()"#,
    )
    .await;
    press(&mut cdp, &tab, "#desktop-alpha-control").await;
    cleared(&mut cdp, &tab, "could not be opened").await;
    assert_eq!(
        cdp.eval(&tab, "document.querySelector('#desktop-alpha-reconnect').hidden && document.activeElement.id === 'desktop-alpha-control'").await,
        true,
        "an unbound retry would silently choose the next available Windows logon"
    );

    // Keyboard shortcuts must reach the same policy check and picker as a click.
    // Intercept only this test's default navigation, leaving the application intact.
    assert_eq!(cdp.eval(&tab,r#"(() => {
        const seen = [];
        const check = document.querySelector('[data-console-action=terminal]').form;
        const picker = document.querySelector('[data-console-action=script]');
        check.addEventListener('submit', e => { e.preventDefault(); seen.push(check.action); }, {once:true});
        picker.addEventListener('click', e => { e.preventDefault(); seen.push(picker.href); }, {once:true});
        for (const key of ['t','r']) document.body.dispatchEvent(new KeyboardEvent('keydown',{key,bubbles:true}));
        return seen.map(url=>new URL(url).pathname);
    })()"#).await, json!([format!("{device_path}/background-terminal/check"),format!("{device_path}/scripts")]));

    // Closing an admission also discards a response whose body parsing was
    // already in flight. Deliver it while the replacement is waiting.
    cdp.eval(
        &tab,
        r#"(() => {
            const original = window.fetch;
            window.fetch = function(url, ...args) {
                if (new URL(url, location.href).pathname.endsWith('/desktop/admit')) {
                    window.fetch = original;
                    return Promise.resolve({
                        ok: false, status: 409,
                        json: () => new Promise(resolve => {
                            window.deliverRetiredAdmission = () => resolve({
                                targets: [{id: crypto.randomUUID(), label: 'Retired choice'}]
                            });
                        })
                    });
                }
                return original.call(this, url, ...args);
            };
            const BrowserSocket = window.WebSocket;
            window.WebSocket = class extends BrowserSocket {
                constructor(...args) {
                    super(...args);
                    if (new URL(this.url).pathname.endsWith('/desktop')) {
                        this.addEventListener('message', event => {
                            if (event.data instanceof ArrayBuffer && !window.stallDecoder) {
                                window.testDesktopSocket = this;
                                window.testKeyPicture = event.data;
                            }
                        });
                    }
                }
            };
            const BrowserDecoder = window.VideoDecoder;
            window.VideoDecoder = class extends BrowserDecoder {
                static isConfigSupported(config) {
                    return BrowserDecoder.isConfigSupported(config);
                }
                decode(chunk) {
                    if (window.stallDecoder) {
                        window.stalledDecodes++;
                        return;
                    }
                    super.decode(chunk);
                }
                constructor({output, error}) {
                    super({output: frame => {
                        if (!window.holdDesktopFrame) {
                            output(frame);
                            return;
                        }
                        window.holdDesktopFrame = false;
                        window.deliverRetiredDesktopFrame = () => {
                            output(frame);
                            return frame.displayWidth === 0;
                        };
                    }, error});
                }
            };
        })()"#,
    )
    .await;
    press(&mut cdp, &tab, "#desktop-alpha-view").await;
    cdp.wait_for(
        &tab,
        "deferred admission response",
        "typeof window.deliverRetiredAdmission === 'function'",
        WAIT,
    )
    .await;
    press(&mut cdp, &tab, "#desktop-alpha-close").await;

    press(&mut cdp, &tab, "#desktop-alpha-control").await;
    let control = next_grant(&mut endpoint).await;
    assert_eq!(control.device_id, device);
    assert_eq!(control.organization_id, org);
    assert_eq!(control.binding.desktop_incarnation, target);
    cdp.wait_for(
        &tab,
        "replacement waiting for approval",
        "document.querySelector('#desktop-alpha').dataset.state === 'waiting'",
        WAIT,
    )
    .await;
    assert_eq!(
        cdp.eval(
            &tab,
            r#"(async () => {
                window.deliverRetiredAdmission();
                await new Promise(resolve => setTimeout(resolve, 0));
                return document.querySelector('#desktop-alpha-target-form').hidden
                    && document.querySelector('#desktop-alpha').dataset.state === 'waiting'
                    && sessionStorage.getItem('openedDesktopSockets') === '1';
            })()"#,
        )
        .await,
        true,
    );
    approve_and_render(
        &mut endpoint,
        control,
        &mut cdp,
        &tab,
        true,
        ConsentMode::AskFirst,
    )
    .await;
    assert_eq!(cdp.eval(&tab, "document.querySelector('#desktop-alpha-stats').textContent.includes('64 × 48') && document.querySelector('#desktop-alpha-stats').textContent.includes('Clipboard sharing off')").await,true);
    cdp.call(Some(&tab),"Runtime.evaluate",json!({"expression":"document.documentElement.requestFullscreen()","userGesture":true,"awaitPromise":true})).await;
    cdp.wait_for(
        &tab,
        "native full screen keeps Close reachable",
        r#"(() => {
        const panel=document.querySelector('#desktop-alpha');
        const button=document.querySelector('#desktop-alpha-close').getBoundingClientRect();
        return document.fullscreenElement && getComputedStyle(panel).position==='fixed' &&
          button.width>0 && button.top>=0 && button.bottom<=innerHeight;
    })()"#,
        WAIT,
    )
    .await;
    cdp.eval(&tab, "document.exitFullscreen().then(()=>true)")
        .await;
    cdp.wait_for(&tab,"returned to embedded mode","!document.fullscreenElement && getComputedStyle(document.querySelector('#desktop-alpha')).position!=='fixed'",WAIT).await;
    press(&mut cdp, &tab, "#desktop-alpha-frame").await;
    let focused = "document.hasFocus() && document.activeElement === document.querySelector('#desktop-alpha-frame')";
    assert_eq!(cdp.eval(&tab, focused).await, true);
    for buttons in [1, 0] {
        let pointer = tokio::time::timeout(WAIT, next_input(&mut endpoint, control))
            .await
            .unwrap();
        assert!(
            matches!(pointer,DesktopInput::Pointer{x:31..=32,y:23..=24,buttons:b} if b==buttons)
        );
    }
    for down in [true, false] {
        send_key(&mut cdp, &tab, down).await;
        assert_eq!(
            tokio::time::timeout(WAIT, next_input(&mut endpoint, control))
                .await
                .unwrap(),
            DesktopInput::Key {
                code: "KeyA".into(),
                down
            },
        );
    }
    // Compare the complete burst against the VM test, including repeated letters,
    // modifiers and punctuation. Check releases before accepting subsequent keys.
    sentence(&mut cdp, &tab).await;
    let expected = [
        "KeyT", "KeyH", "KeyE", "Space", "KeyF", "KeyA", "KeyC", "KeyT", "KeyO", "KeyR", "KeyY",
        "Space", "KeyI", "KeyS", "Space", "KeyS", "KeyT", "KeyI", "KeyL", "KeyL", "Space", "KeyR",
        "KeyU", "KeyN", "KeyN", "KeyI", "KeyN", "KeyG", "Period",
    ];
    tokio::time::timeout(WAIT, async {
        for (index, code) in expected.into_iter().enumerate() {
            if index == 0 {
                assert_eq!(
                    next_input(&mut endpoint, control).await,
                    DesktopInput::Key {
                        code: "ShiftLeft".into(),
                        down: true
                    }
                );
            }
            for down in [true, false] {
                assert_eq!(
                    next_input(&mut endpoint, control).await,
                    DesktopInput::Key {
                        code: code.to_string(),
                        down
                    }
                );
            }
            if index == 0 {
                assert_eq!(
                    next_input(&mut endpoint, control).await,
                    DesktopInput::Key {
                        code: "ShiftLeft".into(),
                        down: false
                    }
                );
            }
        }
    })
    .await
    .expect("timed out receiving the complete keyboard trial");
    typing::simulated(&server, &mut endpoint, control, &mut cdp, &tab).await;
    // A single browser task avoids the pacing of DevTools round trips. End
    // with a held key and verify blur releases it before the viewer closes.
    assert_eq!(
        cdp.eval(
            &tab,
            r#"(() => {
        const frame = document.querySelector('#desktop-alpha-frame');
        if (document.activeElement !== frame) return false;
        const key = (type, code) => frame.dispatchEvent(new KeyboardEvent(type, {
            code, bubbles: true, cancelable: true
        }));
        for (let i = 0; i < 30; i++) {
            const code = i % 2 ? "KeyT" : "KeyR";
            key("keydown", code);
            key("keyup", code);
        }
        key("keydown", "ShiftLeft");
        frame.blur();
        return document.activeElement !== frame;
    })()"#
        )
        .await,
        true
    );
    tokio::time::timeout(WAIT, async {
        for i in 0..30 {
            let code = if i % 2 == 0 { "KeyR" } else { "KeyT" };
            for down in [true, false] {
                assert_eq!(
                    next_input(&mut endpoint, control).await,
                    DesktopInput::Key {
                        code: code.into(),
                        down
                    }
                );
            }
        }
        assert_eq!(
            next_input(&mut endpoint, control).await,
            DesktopInput::Key {
                code: "ShiftLeft".into(),
                down: true
            }
        );
        assert_eq!(
            next_input(&mut endpoint, control).await,
            DesktopInput::Release
        );
    })
    .await
    .expect("ordered key burst and blur release");

    // Withhold decoder output. The viewer must erase the stale frame, ignore
    // deltas, and restore control only after a real key picture is decoded.
    assert_eq!(cdp.eval(&tab, r#"(() => {
        const canvas = document.querySelector('#desktop-alpha-frame');
        const viewer = document.querySelector('#desktop-alpha');
        const deliver = data => testDesktopSocket.dispatchEvent(new MessageEvent('message', {data}));
        const delta = new Uint8Array([0,0,1,1,0]).buffer;
        window.stallDecoder = true;
        window.stalledDecodes = 0;
        for (let i = 0; i < 14; i++) deliver(delta);
        const paused = window.stalledDecodes === 12 && canvas.hidden
            && viewer.dataset.control === 'false' && viewer.dataset.state === 'connecting';
        window.stallDecoder = false;
        deliver(window.testKeyPicture);
        return paused && canvas.hidden;
    })()"#).await,true);
    cdp.wait_for(&tab, "fresh picture after decoder recovery",
        "document.querySelector('#desktop-alpha').dataset.control === 'true' && !document.querySelector('#desktop-alpha-frame').hidden", WAIT).await;

    cdp.eval(&tab, "window.holdDesktopFrame = true").await;
    endpoint
        .send(AgentMsg::DesktopEvent {
            binding: control.binding,
            event: DesktopEvent::Frame {
                annex_b: STANDARD.encode(hex::decode(BLUE_FRAME).unwrap()),
            },
        })
        .await;
    cdp.wait_for(
        &tab,
        "deferred decoded frame",
        "typeof window.deliverRetiredDesktopFrame === 'function'",
        WAIT,
    )
    .await;
    cdp.eval(
        &tab,
        "document.querySelector('#desktop-alpha-frame').focus()",
    )
    .await;
    send_key(&mut cdp, &tab, true).await;
    assert_eq!(
        tokio::time::timeout(WAIT, next_input(&mut endpoint, control))
            .await
            .unwrap(),
        DesktopInput::Key {
            code: "KeyA".into(),
            down: true,
        },
    );
    press(&mut cdp, &tab, "#desktop-alpha-close").await;
    for input in [DesktopInput::Release, DesktopInput::Stop] {
        assert_eq!(
            tokio::time::timeout(WAIT, next_input(&mut endpoint, control))
                .await
                .unwrap(),
            input,
        );
    }
    endpoint
        .send(AgentMsg::DesktopReceipt {
            binding: control.binding,
            report: EndpointReport::Ended(EndReason::Revoked),
        })
        .await;

    press(&mut cdp, &tab, "#desktop-alpha-reconnect").await;
    let reconnect = next_grant(&mut endpoint).await;
    assert_eq!(reconnect.device_id, device);
    assert_eq!(reconnect.binding.desktop_incarnation, target);
    assert_ne!(reconnect.binding.attempt_id, control.binding.attempt_id);
    cdp.wait_for(
        &tab,
        "reconnect waiting for approval",
        "document.querySelector('#desktop-alpha').dataset.state === 'waiting'",
        WAIT,
    )
    .await;
    assert_eq!(
        cdp.eval(
            &tab,
            r#"(() => {
                const canvas = document.querySelector('#desktop-alpha-frame');
                return window.deliverRetiredDesktopFrame()
                    && canvas.hidden && canvas.dataset.frames === '0'
                    && document.querySelector('#desktop-alpha').dataset.control === 'false';
            })()"#,
        )
        .await,
        true,
        "a decoded frame from a retired attempt must be closed without being displayed",
    );
    approve_and_render(
        &mut endpoint,
        reconnect,
        &mut cdp,
        &tab,
        true,
        ConsentMode::AskFirst,
    )
    .await;
    assert_eq!(
        cdp.eval(
            &tab,
            r#"(() => {
                const canvas = document.querySelector('#desktop-alpha-frame');
                canvas.focus();
                if (!document.hasFocus() || document.activeElement !== canvas) return false;
                canvas.dispatchEvent(new KeyboardEvent('keydown', {code: 'KeyA', repeat: true}));
                canvas.dispatchEvent(new KeyboardEvent('keyup', {code: 'KeyA'}));
                canvas.dispatchEvent(new PointerEvent('pointermove', {
                    isPrimary: true, pointerId: 1, buttons: 1,
                }));
                canvas.dispatchEvent(new PointerEvent('pointerup', {
                    isPrimary: true, pointerId: 1, buttons: 0,
                }));
                return true;
            })()"#,
        )
        .await,
        true,
    );
    for down in [true, false] {
        send_key(&mut cdp, &tab, down).await;
        assert_eq!(
            tokio::time::timeout(WAIT, next_input(&mut endpoint, reconnect))
                .await
                .unwrap(),
            DesktopInput::Key {
                code: "KeyA".into(),
                down,
            },
            "input held before reconnect must not reach the replacement attempt",
        );
    }
    endpoint
        .send(AgentMsg::DesktopReceipt {
            binding: reconnect.binding,
            report: EndpointReport::Ended(EndReason::LocalStop),
        })
        .await;
    cleared(&mut cdp, &tab, "stopped the session").await;

    // The same enrolled device can now have a different Windows logon.
    // Reconnect must never silently select it even when it is the only choice.
    let target = Uuid::new_v4();
    endpoint
        .send(AgentMsg::DesktopStatus {
            status: DesktopStatus {
                policy: reconnect.policy,
                opted_in: false,
                targets: vec![target],
                console: Some(ConsoleState::Unlocked),
            },
        })
        .await;
    // Ordered heartbeat response proves the gateway has processed the change.
    endpoint
        .send(AgentMsg::Heartbeat {
            agent_version: "desktop-fixture".into(),
            uptime_secs: 8,
            running_jobs: 0,
        })
        .await;
    tokio::time::timeout(WAIT, async {
        loop {
            match endpoint.recv().await {
                Some(ServerMsg::DesktopPolicy { .. }) => break,
                Some(_) => (),
                None => panic!("lost endpoint"),
            }
        }
    })
    .await
    .unwrap();
    let sockets = "sessionStorage.getItem('openedDesktopSockets')";
    let before = cdp.eval(&tab, sockets).await;
    let attempts = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM native_desktop_attempts WHERE device_id = $1",
        )
        .bind(device)
        .fetch_one(&server.state.db)
    };
    let count = attempts().await.unwrap();
    press(&mut cdp, &tab, "#desktop-alpha-reconnect").await;
    cdp.wait_for(
        &tab,
        "reconnect stopped or requested approval",
        "['error','waiting'].includes(document.querySelector('#desktop-alpha').dataset.state)",
        WAIT,
    )
    .await;
    assert_eq!(
        cdp.eval(&tab, sockets).await,
        before,
        "Reconnect crossed into a replacement desktop"
    );
    check_cleared(&mut cdp, &tab, "expired or changed", true).await;
    assert_eq!(
        cdp.eval(&tab, "document.activeElement.id").await,
        "desktop-alpha-reconnect"
    );
    press(&mut cdp, &tab, "#desktop-alpha-reconnect").await;
    cdp.wait_for(&tab, "fresh device page without a carried request",
        "document.querySelector('#desktop-alpha')?.dataset.state === 'idle' && document.querySelector('#desktop-alpha-view')?.matches(':enabled')",
        WAIT).await;
    assert_eq!(cdp.eval(&tab, sockets).await, before);
    assert_eq!(attempts().await.unwrap(), count);
    press(&mut cdp, &tab, "#desktop-alpha-view").await;
    let view = next_grant(&mut endpoint).await;
    assert_eq!(view.binding.desktop_incarnation, target);
    approve_and_render(
        &mut endpoint,
        view,
        &mut cdp,
        &tab,
        false,
        ConsentMode::AskFirst,
    )
    .await;
    press(&mut cdp, &tab, "#desktop-alpha-frame").await;
    assert_eq!(cdp.eval(&tab, focused).await, true);
    send_key(&mut cdp, &tab, true).await;
    send_key(&mut cdp, &tab, false).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), next_input(&mut endpoint, view))
            .await
            .is_err(),
        "a view-only browser must not send keyboard input",
    );
    press(&mut cdp, &tab, "#desktop-alpha-close").await;
    assert_eq!(
        tokio::time::timeout(WAIT, next_input(&mut endpoint, view))
            .await
            .unwrap(),
        DesktopInput::Stop,
    );
    endpoint
        .send(AgentMsg::DesktopReceipt {
            binding: view.binding,
            report: EndpointReport::Ended(EndReason::Revoked),
        })
        .await;
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('openedDesktopSockets')")
            .await,
        "3"
    );
    assert_eq!(
        cdp.eval(&tab, "sessionStorage.getItem('visitedSupport')")
            .await,
        Value::Null
    );
    // A live Windows session change must retire input and the selection even
    // when no new status has arrived. Refresh itself must not start a grant.
    press(&mut cdp, &tab, "#desktop-alpha-control").await;
    let changed = next_grant(&mut endpoint).await;
    approve_and_render(
        &mut endpoint,
        changed,
        &mut cdp,
        &tab,
        true,
        ConsentMode::AskFirst,
    )
    .await;
    press(&mut cdp, &tab, "#desktop-alpha-frame").await;
    let count = attempts().await.unwrap();
    let before = cdp.eval(&tab, sockets).await;
    endpoint
        .send(AgentMsg::DesktopReceipt {
            binding: changed.binding,
            report: EndpointReport::Ended(EndReason::DesktopChanged),
        })
        .await;
    check_cleared(&mut cdp, &tab, "Windows session changed", true).await;
    assert_eq!(
        cdp.eval(&tab, "document.activeElement.id").await,
        "desktop-alpha-reconnect"
    );
    press(&mut cdp, &tab, "#desktop-alpha-reconnect").await;
    device_ready(&mut cdp, &tab, &device_path).await;
    assert_eq!(cdp.eval(&tab, sockets).await, before);
    assert_eq!(attempts().await.unwrap(), count);
    for (event, reason, outcome) in [
        (DesktopEvent::Declined, "denied", "consent_declined"),
        (
            DesktopEvent::Timeout,
            "did not approve",
            "consent_timed_out",
        ),
    ] {
        press(&mut cdp, &tab, "#desktop-alpha-control").await;
        let grant = next_grant(&mut endpoint).await;
        let pending = "document.querySelector('#desktop-alpha').dataset.state==='waiting'
            && document.querySelector('#desktop-alpha').dataset.control==='false'
            && document.querySelector('#desktop-alpha-frame').hidden";
        cdp.wait_for(&tab, "approval with no input or frame", pending, WAIT)
            .await;
        endpoint
            .send(AgentMsg::DesktopEvent {
                binding: grant.binding,
                event,
            })
            .await;
        cleared(&mut cdp, &tab, reason).await;
        let audit: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT action, outcome, actor_type FROM audit_events
             WHERE organization_id = $1 AND target_id = $2 AND detail->>'attempt_id' = $3
               AND action LIKE 'device.native_desktop.%'",
        )
        .bind(org)
        .bind(grant.device_id)
        .bind(grant.binding.attempt_id.to_string())
        .fetch_all(&server.state.db)
        .await
        .unwrap();
        assert_eq!(
            audit,
            [(
                format!("device.native_desktop.{outcome}"),
                "denied".into(),
                "device".into()
            )]
        );
    }
    for enabled in [true, false] {
        let mut revoke = None;
        if !enabled {
            // A separate tab can revoke the preference while the viewer is live.
            let viewer = cdp.open("about:blank").await;
            navigate(&mut cdp, &viewer, &format!("{base}{device_path}")).await;
            device_ready(&mut cdp, &viewer, &device_path).await;
            press(&mut cdp, &viewer, "#desktop-alpha-control").await;
            let grant = next_grant(&mut endpoint).await;
            approve_and_render(
                &mut endpoint,
                grant,
                &mut cdp,
                &viewer,
                true,
                ConsentMode::NotifyWithStop,
            )
            .await;
            revoke = Some((viewer, grant));
        }
        save_policy(&mut cdp, &tab, &device_path, enabled).await;
        if let Some((viewer, grant)) = revoke {
            assert_eq!(
                tokio::time::timeout(WAIT, next_input(&mut endpoint, grant))
                    .await
                    .unwrap(),
                DesktopInput::Stop
            );
            endpoint
                .send(AgentMsg::DesktopReceipt {
                    binding: grant.binding,
                    report: EndpointReport::Ended(EndReason::Revoked),
                })
                .await;
            check_cleared(&mut cdp, &viewer, "could no longer confirm", true).await;
            // The Stop reader may have consumed the policy push. Exercise
            // heartbeat recovery on revocation, immediate delivery on enable.
            endpoint
                .send(AgentMsg::Heartbeat {
                    agent_version: "desktop-fixture".into(),
                    uptime_secs: 10,
                    running_jobs: 0,
                })
                .await;
        }
        let policy = tokio::time::timeout(WAIT, async {
            while let Some(msg) = endpoint.recv().await {
                if let ServerMsg::DesktopPolicy { policy, .. } = msg {
                    return policy;
                }
            }
            panic!("lost fixture")
        })
        .await
        .unwrap();
        assert_eq!(policy.mode == ConsentMode::NotifyWithStop, enabled);
        if enabled {
            // Force the page to win the race against the endpoint report.
            let url = format!("{base}{device_path}#device-management");
            navigate(&mut cdp, &tab, &url).await;
            cdp.wait_for(
                &tab,
                "saved preference still awaiting endpoint confirmation",
                "location.hash === '#device-management' && !location.search
                 && document.querySelector('#desktop-header-policy')?.dataset.policyPending === 'true'
                 && document.querySelector('#desktop-alpha')?.dataset.unattended === 'false'",
                WAIT,
            )
            .await;
        }
        endpoint
            .send(AgentMsg::DesktopStatus {
                status: DesktopStatus {
                    policy,
                    opted_in: true,
                    targets: vec![target],
                    console: Some(ConsoleState::Unlocked),
                },
            })
            .await;
        verify_policy(&mut cdp, &tab, &base, &device_path, enabled).await;
    }
    let invitations: i64 = sqlx::query_scalar("SELECT count(*) FROM support_sessions")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(invitations, 0);
    child.kill().await.unwrap();
    endpoint.0.close(None).await.unwrap();
    server.stop().await;
}

#[cfg(feature = "desktop-pilot")]
#[path = "installed_windows.rs"]
mod installed_windows;

#[path = "typing.rs"]
mod typing;
