//! STD-008 UI capture and validation. Needs Google Chrome and PostgreSQL:
//! `cargo test -p flyw8t-server --test ui_capture -- --ignored`.
//!
//! Signs in, builds real state (an enrolled agent, verified, queued, cancelled and
//! outcome-unknown jobs), then renders every console page at desktop, tablet and phone widths
//! in light and dark. Fails on horizontal page overflow or any browser error. Screenshots go to
//! `target/ui-capture/`; with `FLYW8T_PUBLISH_SCREENSHOTS=1` a selection is copied to `docs/img/`
//! (git-ignored: these captures show the test machine's real hostname, addresses and network
//! configuration, so they must not be published until captures use a synthetic device).

mod common;
#[path = "ui_capture/lookout.rs"]
mod lookout;

use base64::Engine;
use common::*;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

const SIZES: [(u32, u32, &str); 3] = [
    (1280, 860, "desktop"),
    (820, 1100, "tablet"),
    (390, 844, "phone"),
];
const THEMES: [&str; 2] = ["light", "dark"];

struct Cdp {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    next: u64,
    errors: Vec<String>,
}

impl Cdp {
    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.ws
            .send(Message::text(
                json!({"id": id, "method": method, "params": params}).to_string(),
            ))
            .await
            .unwrap();
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
                .await
                .expect("CDP timeout")
                .unwrap()
                .unwrap();
            let v: Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            match v["method"].as_str() {
                Some("Runtime.exceptionThrown") => self
                    .errors
                    .push(v["params"]["exceptionDetails"].to_string()),
                Some("Runtime.consoleAPICalled") if v["params"]["type"] == "error" => {
                    self.errors.push(v["params"]["args"].to_string())
                }
                Some("Log.entryAdded") if v["params"]["entry"]["level"] == "error" => {
                    self.errors.push(v["params"]["entry"]["text"].to_string())
                }
                _ => {}
            }
            if v["id"] == id {
                return v["result"].clone();
            }
        }
    }

    // A navigation acknowledgement can precede the new document. Repeated captures
    // of the same URL must also wait for the new loader, even on a slow worker.
    async fn navigate(&mut self, base: &str, path: &str) {
        let nav = self
            .call("Page.navigate", json!({"url": format!("{base}{path}")}))
            .await;
        let loader = nav["loaderId"].as_str().expect("document navigation");
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let frame = self.call("Page.getFrameTree", json!({})).await;
                if frame["frameTree"]["frame"]["loaderId"] == loader
                    && self.eval("document.readyState === 'complete'").await == true
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("document did not load");
        let actual = self
            .eval("document.fonts.ready.then(() => location.pathname + location.search)")
            .await;
        assert_eq!(actual, path, "unexpected capture destination");
    }

    async fn eval(&mut self, expr: &str) -> Value {
        self.call(
            "Runtime.evaluate",
            json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
        )
        .await["result"]["value"]
            .clone()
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

fn find_chrome() -> PathBuf {
    let candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .expect("Google Chrome")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "launches Google Chrome and needs PostgreSQL"]
async fn console_renders_cleanly_everywhere() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-capture");
    std::fs::create_dir_all(&out_dir).unwrap();
    let publish = std::env::var("FLYW8T_PUBLISH_SCREENSHOTS").as_deref() == Ok("1");
    let docs_img = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/img");

    // Real state to look at.
    // Configure the external links in console preferences.
    let mut config = test_config(&fresh_database().await);
    config.family_links = vec![
        flyw8t_server::config::FamilyLink {
            label: "AnchorDesk".into(),
            url: "https://desk.example.com/".into(),
        },
        flyw8t_server::config::FamilyLink {
            label: "PortGlass".into(),
            url: "https://portglass.example.com/".into(),
        },
    ];
    let server = start(config).await;
    let (admin, org, agent) = enrolled(&server).await;
    // Users to look at: a technician holding a temporary password, and a disabled account. Their passwords are not
    // usable: nobody signs in as them here.
    let (technician,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO users (email, display_name, password_hash, role, password_changed_at, password_temporary)
         VALUES ('riley@example.com', 'Riley Okafor', 'x', 'technician', now() - interval '3 hours', true) RETURNING id",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO user_organizations (user_id, organization_id) VALUES ($1, $2)")
        .bind(technician)
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    let (former,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO users (email, display_name, password_hash, role, disabled_at)
         VALUES ('former.colleague@example.com', 'A Former Colleague With A Long Name', 'x', 'readonly', now() - interval '9 days')
         RETURNING id",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    let (myself,): (uuid::Uuid,) = sqlx::query_as("SELECT id FROM users WHERE email = $1")
        .bind(ADMIN_EMAIL)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    let (stop, task) = agent.connect(&server.url());
    wait_connected(&server, agent.device_id).await;
    let success_action: &[(&str, &str)] = if cfg!(target_os = "macos") {
        &[("action", "process.top"), ("limit", "5")]
    } else {
        &[("action", "net.ipconfig")]
    };
    let ok = admin.run(&server, agent.device_id, success_action).await;
    wait_state(&server, ok, "completed", Duration::from_secs(30)).await;
    let info = admin
        .run(&server, agent.device_id, &[("action", "system.info")])
        .await;
    wait_state(&server, info, "completed", Duration::from_secs(30)).await;
    #[cfg(not(target_os = "macos"))]
    {
        let ping = admin
            .run(
                &server,
                agent.device_id,
                &[("action", "net.ping"), ("target", "127.0.0.1")],
            )
            .await;
        wait_state(&server, ping, "completed", Duration::from_secs(30)).await;
    }
    stop.cancel();
    task.await.unwrap().unwrap();
    wait_for("disconnect", Duration::from_secs(10), || {
        let st = server.state.clone();
        let id = agent.device_id;
        async move { st.registry.connected_since(id).is_none() }
    })
    .await;
    let queued = admin
        .run(
            &server,
            agent.device_id,
            &[("action", "process.top"), ("limit", "10")],
        )
        .await;
    let cancelled = admin
        .run(&server, agent.device_id, &[("action", "net.ipconfig")])
        .await;
    admin
        .post(&server, &format!("/jobs/{cancelled}/cancel"), &[])
        .await;
    // An unknown outcome, as the sweeper would leave it.
    let unknown = admin
        .run(&server, agent.device_id, &[("action", "system.info")])
        .await;
    sqlx::query("UPDATE jobs SET state = 'dispatched', dispatch_count = 1, first_dispatched_at = now() WHERE id = $1")
        .bind(unknown)
        .execute(&server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE jobs SET deliver_by = now() WHERE id = $1")
        .bind(unknown)
        .execute(&server.state.db)
        .await
        .unwrap();
    wait_state(&server, unknown, "outcome_unknown", Duration::from_secs(10)).await;
    let org_b = admin
        .create_org(&server, "Contoso Dental — Northside Clinic")
        .await;
    let _ = admin.enrollment_token(&server, org_b, "60", "5").await;
    // A script with two revisions, a parameter and a long line (the editor must not widen the page).
    let r = admin
        .post(
            &server,
            "/scripts",
            &[
                ("name", "Clear print queue"),
                ("scope", "global"),
                ("language", "powershell"),
            ],
        )
        .await;
    let script = extract(&r.location(), r"/scripts/([0-9a-f-]{36})").unwrap();
    for (base, source) in [
        ("0", "Stop-Service Spooler\nRemove-Item C:\\Windows\\System32\\spool\\PRINTERS\\* -Force\nStart-Service Spooler\n"),
        ("1", "param($Reason)\nWrite-Output \"Clearing the print queue because: $Reason, on a line long enough to scroll sideways in the editor\"\nStop-Service Spooler\nRemove-Item C:\\Windows\\System32\\spool\\PRINTERS\\* -Force\nStart-Service Spooler\n"),
    ] {
        let r = admin
            .post(
                &server,
                &format!("/scripts/{script}/revisions"),
                &[("base", base), ("source", source), ("parameters", "Reason = ask \"Why?\""), ("risk_class", "C1"), ("note", "")],
            )
            .await;
        assert_eq!(r.status, axum::http::StatusCode::SEE_OTHER, "{}", r.body);
    }

    let (site,): (uuid::Uuid,) =
        sqlx::query_as("SELECT id FROM sites WHERE organization_id = $1 LIMIT 1")
            .bind(org)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    // The network workspace uses synthetic LAN observations, never a scan of the host LAN.
    let registered = admin
        .post(
            &server,
            &format!("/sites/{site}/network-collectors"),
            &[
                ("name", "Office discovery"),
                ("cidr", "192.168.40.0/24"),
                ("interval_secs", "60"),
                ("portglass_fingerprint", &"ab".repeat(32)),
            ],
        )
        .await;
    assert_eq!(
        registered.status,
        axum::http::StatusCode::OK,
        "{}",
        registered.body
    );
    let network_key = extract(&registered.body, r"(fw8n_[A-Za-z0-9_-]{43})").unwrap();
    let collector = extract(&registered.body, r"/network/collectors/([0-9a-f-]{36})").unwrap();
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let batch = json!({"devices":[
        {"ip":"192.168.40.1","mac":"02:40:00:00:00:01","hostname":"Office gateway","vendor":"Example Networks","deviceType":"router","status":"up","openPorts":[80,443],"lastSeen":timestamp},
        {"ip":"192.168.40.20","mac":"02:40:00:00:00:20","hostname":"Reception printer","vendor":"Example Printing","deviceType":"printer","status":"up","openPorts":[80,443,631,9100],"lastSeen":timestamp}
    ]});
    let received = server
        .request(
            axum::http::Request::post("/probe/devices")
                .header("x-probe-key", network_key)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(batch.to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(
        received.status,
        axum::http::StatusCode::OK,
        "{}",
        received.body
    );
    let (network_asset,): (uuid::Uuid,) =
        sqlx::query_as("SELECT id FROM network_assets WHERE site_id=$1 AND ip='192.168.40.20'")
            .bind(site)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    let session_value = admin.cookie.split_once('=').unwrap().1.to_string();
    let windows_token = admin.enrollment_token(&server, org, "60", "1").await;
    let windows_device = TestAgent::enroll(&server.url(), &windows_token)
        .await
        .unwrap()
        .device_id;
    sqlx::query(
        "UPDATE devices SET hostname = 'workstation.example.test', os_family = 'windows' WHERE id = $1",
    )
    .bind(windows_device)
    .execute(&server.state.db)
    .await
    .unwrap();
    let native_attempt = uuid::Uuid::new_v4();
    let native_detail = json!({
        "attempt_id": native_attempt,
        "technician_id": myself,
        "technician": "technician@example.test",
        "desktop": "sign_in",
        "start_observed": true,
    });
    use flyw8t_server::audit::Audit;
    for event in [
        Audit::device(
            windows_device,
            "workstation.example.test",
            "device.native_desktop.started",
        ),
        Audit::system("device.native_desktop.outcome_unknown").failed(),
    ] {
        event
            .org(org)
            .target("device", windows_device)
            .detail(native_detail.clone())
            .record(&server.state.db)
            .await
            .unwrap();
    }
    // Synthetic completed script result: no PowerShell runs on this test agent.
    let (script_job,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO jobs (organization_id, device_id, action, request, timeout_secs, requested_by, request_channel, state, verification, deliver_by, started_at, finished_at, terminal_at, exit_code, stdout, result)
         VALUES ($1, $2, 'script.run', '{\"script\":\"Echo\",\"revision\":1}', 300, $3, 'web', 'completed', 'not_applicable', now(), now(), now(), now(), 0, 'hello <script>alert(1)</script> & goodbye', '{\"windows_account\":\"local_system\"}') RETURNING id",
    )
    .bind(org)
    .bind(windows_device)
    .bind(myself)
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    seed_console_inventory(&server, windows_device).await;
    let pages: Vec<(String, &str)> = vec![
        ("/".into(), "overview"),
        ("/devices".into(), "devices"),
        (format!("/devices/{}", agent.device_id), "device"),
        (format!("/devices/{windows_device}"), "windows-device"),
        (format!("/devices/{windows_device}/scripts"), "run-script"),
        (
            format!("/devices/{windows_device}/schedules"),
            "script-schedules",
        ),
        (
            format!("/devices/{}/activity", agent.device_id),
            "device-activity",
        ),
        (
            format!("/devices/{windows_device}/activity"),
            "windows-device-activity",
        ),
        ("/jobs".into(), "jobs"),
        (format!("/jobs/{ok}"), "job-succeeded"),
        (format!("/jobs/{script_job}"), "job-script-result"),
        (format!("/jobs/{info}"), "job-structured"),
        (format!("/jobs/{queued}"), "job-queued"),
        (format!("/jobs/{cancelled}"), "job-cancelled"),
        (format!("/jobs/{unknown}"), "job-unknown"),
        ("/organizations".into(), "organizations"),
        (format!("/organizations/{org}"), "organization"),
        (format!("/sites/{site}"), "site"),
        ("/network".into(), "network"),
        (format!("/network?site={site}"), "network-site"),
        (format!("/network/assets/{network_asset}"), "network-asset"),
        (
            format!("/network/collectors/{collector}"),
            "network-collector",
        ),
        ("/audit".into(), "audit"),
        (
            "/audit?action=organization.&outcome=success&from=2026-01-01".into(),
            "audit-filtered",
        ),
        ("/audit?actor=nobody-by-that-name".into(), "audit-empty"),
        ("/admin".into(), "admin"),
        (format!("/admin/users/{technician}"), "user"),
        (format!("/admin/users/{former}"), "user-disabled"),
        (format!("/admin/users/{myself}"), "user-self"),
        ("/admin/fields".into(), "admin-fields"),
        ("/scripts".into(), "scripts"),
        ("/scripts/devices".into(), "script-devices"),
        (format!("/scripts/{script}"), "script"),
        (format!("/scripts/{script}/revisions/2"), "script-revision"),
        ("/support".into(), "support"),
        ("/account".into(), "account"),
        ("/account/mfa".into(), "mfa-setup"),
        ("/account/passkeys/new".into(), "passkey-new"),
        ("/sudo?next=/admin".into(), "sudo"),
        (
            "/devices/00000000-0000-0000-0000-000000000000".into(),
            "not-found",
        ),
    ];

    let profile = tempfile::tempdir().unwrap();
    let mut child = tokio::process::Command::new(find_chrome())
        .arg("--headless=new")
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
        ])
        .arg("--remote-debugging-port=0")
        .arg("--hide-scrollbars")
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("about:blank")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let port = chrome_debug_port(&mut child, profile.path()).await;
    let mut ws_url = None;
    for _ in 0..50 {
        ws_url = http_json(port, "/json/list")
            .await
            .as_array()
            .and_then(|a| a.iter().find(|t| t["type"] == "page").cloned())
            .and_then(|t| t["webSocketDebuggerUrl"].as_str().map(str::to_owned));
        if ws_url.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (ws, _) = tokio_tungstenite::connect_async(ws_url.unwrap())
        .await
        .unwrap();
    let mut cdp = Cdp {
        ws,
        next: 0,
        errors: Vec::new(),
    };
    cdp.call("Runtime.enable", json!({})).await;
    cdp.call("Log.enable", json!({})).await;
    cdp.call("Page.enable", json!({})).await;
    cdp.call("Network.enable", json!({})).await;

    let base = server.url();
    let mut failures = Vec::new();
    let mut shots = 0;

    let save = |cdp_errors: Vec<String>,
                name: String,
                overflow: Value,
                png: Value|
     -> (bool, Vec<String>) {
        let mut problems = Vec::new();
        let mut saved = false;
        if let Some(b64) = png["data"].as_str() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            std::fs::write(out_dir.join(format!("{name}.png")), &bytes).unwrap();
            const PUBLISHED: [&str; 6] = [
                "overview-desktop-dark",
                "device-desktop-light",
                "job-succeeded-desktop-light",
                "job-unknown-desktop-light",
                "support-desktop-light",
                "device-phone-dark",
            ];
            if publish && PUBLISHED.contains(&name.as_str()) {
                std::fs::create_dir_all(&docs_img).unwrap();
                std::fs::write(docs_img.join(format!("{name}.png")), &bytes).unwrap();
            }
            saved = true;
        }
        if overflow.as_bool() != Some(false) {
            problems.push(format!("{name}: horizontal overflow ({overflow})"));
        }
        for e in cdp_errors {
            problems.push(format!("{name}: browser error {e}"));
        }
        (saved, problems)
    };

    // The sign-in pages, signed out.
    for (path, name) in [("/login", "login"), ("/login/passkey", "passkey-sign-in")] {
        for theme in THEMES {
            for (w, h, size) in SIZES {
                cdp.call(
                    "Emulation.setDeviceMetricsOverride",
                    json!({"width": w, "height": h, "deviceScaleFactor": 1, "mobile": w < 600}),
                )
                .await;
                cdp.call(
                    "Emulation.setEmulatedMedia",
                    json!({"features": [{"name": "prefers-color-scheme", "value": theme}]}),
                )
                .await;
                cdp.navigate(&base, path).await;
                let overflow = cdp
                    .eval("document.documentElement.scrollWidth > window.innerWidth")
                    .await;
                let png = cdp
                    .call("Page.captureScreenshot", json!({"format": "png"}))
                    .await;
                let errs = std::mem::take(&mut cdp.errors);
                let (saved, problems) = save(errs, format!("{name}-{size}-{theme}"), overflow, png);
                shots += usize::from(saved);
                failures.extend(problems);
            }
        }
    }

    cdp.call("Network.setCookie", json!({"name": "flyw8t_session", "value": session_value, "url": base, "httpOnly": true, "sameSite": "Strict"})).await;

    // Only the synthetic workstation is safe to share. Exercise narrow layouts and
    // the effective CSS viewport of a 1366px display at 200% zoom.
    for (width, height, scale) in [
        (320, 740, 1),
        (390, 844, 1),
        (683, 490, 2),
        (820, 1100, 1),
        (1366, 980, 1),
        (1780, 1050, 1),
    ] {
        cdp.call(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width":width, "height":height, "deviceScaleFactor":scale, "mobile":width<600
            }),
        )
        .await;
        cdp.call(
            "Emulation.setEmulatedMedia",
            json!({"features":[
                {"name":"prefers-reduced-motion","value":"reduce"},
                {"name":"prefers-color-scheme","value":"dark"}
            ]}),
        )
        .await;
        cdp.navigate(&base, &format!("/devices/{windows_device}"))
            .await;
        let fits = cdp.eval(r##"document.fonts.ready.then(() => {
            const tabs = document.querySelector(".device-tabs");
            const header = document.querySelector(".device-action-group");
            if (!tabs || !header || !document.body.hasAttribute("data-console-ready")) return false;
            const footer = document.querySelector(".console-footer");
            if (!footer?.textContent.includes("Flyw8t Server ") ||
                document.querySelector(".console-routes").textContent.includes("Products")) return false;
            const summary = footer.querySelector("summary");
            summary.click();
            if (!footer.querySelector("details").open || !footer.innerText.includes("session cookie") ||
                document.documentElement.scrollWidth > innerWidth) return false;
            summary.click();
            if (document.documentElement.scrollWidth > innerWidth ||
                [...tabs.children].some(tab => tab.scrollWidth > tab.clientWidth + 1) ||
                getComputedStyle(document.querySelector(".device-scenery > div"), "::after").animationName !== "none")
                return false;
            return [...header.children].every(el => el.getBoundingClientRect().right <= innerWidth);
        })"##).await;
        let png = cdp
            .call(
                "Page.captureScreenshot",
                json!({"format":"png", "captureBeyondViewport":true}),
            )
            .await;
        let (saved, issues) = save(
            std::mem::take(&mut cdp.errors),
            format!("console-{width}"),
            json!(fits != true),
            png,
        );
        assert!(
            saved && issues.is_empty(),
            "console at {width}px: {issues:?}"
        );

        let layout = cdp
            .eval(
                r##"(() => {
            const overflow = document.querySelector(".device-overflow");
            overflow.open = true;
            const box = overflow.querySelector(".device-overflow-menu").getBoundingClientRect();
            if (box.left < 0 || box.right > innerWidth) return false;
            const links = overflow.querySelectorAll('a[href^="flyw8t://open/"]');
            if (links.length !== 4) return "missing desktop links";
            for (const link of links) {
                link.scrollIntoView({block: "center", behavior: "instant"});
                const r = link.getBoundingClientRect();
                const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
                if (!link.contains(hit)) return [link.pathname, link.getClientRects().length, hit?.tagName, hit?.className];
            }
            overflow.open = false;
            for (const tab of document.querySelectorAll(".device-tabs [data-device-tab]")) {
                tab.click();
                if (document.querySelector(tab.hash).hidden || !tab.matches("[aria-current]") ||
                    document.documentElement.scrollWidth > innerWidth) return tab.hash;
            }
            return true;
        })()"##,
            )
            .await;
        assert_eq!(layout, true, "device sections at {width}px");
    }
    lookout::verify(&mut cdp).await;
    let tested = cdp.eval(r##"(async () => {
        const wait = async fn => {
            for(let i=0; i<80; i++) {
                if(fn()) return true;
                await new Promise(resolve => setTimeout(resolve,50));
            }
            return false;
        };
        const button = document.querySelector("[data-console-search]");
        const dialog = document.querySelector("#console-palette");
        const input = dialog.querySelector("input");
        const press = (node,key,opts={}) => node.dispatchEvent(new KeyboardEvent("keydown",
            {key, bubbles:true, cancelable:true, ...opts}));
        button.focus();
        press(button, "k", {ctrlKey:true});
        if(!dialog.open || document.activeElement!==input) return "palette focus";
        input.value="192.0.2.12";
        input.dispatchEvent(new Event("input"));
        if(!await wait(()=>dialog.textContent.includes("workstation.example.test"))) return "address lookup";
        press(input,"r");
        if(!dialog.open) return "editable shortcut";
        dialog.querySelector("button").click();
        if(!await wait(()=>document.activeElement===button)) return "focus restoration";
        const star = document.querySelector("[data-favorite-device]");
        star.click();
        if(!await wait(()=>document.querySelector("[data-console-favorites] a"))) return "favorite";
        star.click();
        if(!await wait(()=>!document.querySelector("[data-console-favorites] a"))) return "unfavorite";
        const art = document.querySelector("[data-console-hide-artwork]");
        art.click();
        if(getComputedStyle(document.querySelector(".device-scenery")).display!=="none") return "artwork";
        art.click();
        history.back();
        if(!await wait(()=>location.hash==="#device-jobs" && !document.querySelector("#device-jobs").hidden)) return "back";
        return "checked";
    })()"##).await;
    assert_eq!(tested, "checked");
    cdp.call("Emulation.setEmulatedMedia", json!({"features":[]}))
        .await;

    // Follow the normal library entry point in the authenticated browser.
    cdp.navigate(&base, "/scripts").await;
    for (selector, expected) in [
        (
            "a[href='/scripts/devices']".to_string(),
            "/scripts/devices".to_string(),
        ),
        (
            format!("a[href='/devices/{windows_device}/scripts']"),
            format!("/devices/{windows_device}/scripts"),
        ),
    ] {
        let clicked = cdp.eval(&format!("(() => {{ const a = document.querySelector({}); if (!a) return false; a.click(); return true; }})()", json!(selector))).await;
        assert_eq!(clicked, true, "missing script entry to {expected}");
        let ready = format!(
            "location.pathname === {} && document.readyState === 'complete'",
            json!(expected)
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while cdp.eval(&ready).await != true {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("script entry navigation");
    }

    // Chrome itself judges the console installable (ADR-0011): it parsed the manifest and
    // found usable icons. Errors here mean "Add to Home Screen" would not offer an app.
    cdp.call("Page.navigate", json!({"url": format!("{base}/")}))
        .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let manifest = cdp.call("Page.getAppManifest", json!({})).await;
    let manifest_errors = &manifest["errors"];
    if manifest_errors.as_array().is_none_or(|e| !e.is_empty()) {
        failures.push(format!("manifest errors: {manifest_errors}"));
    }
    let install = cdp.call("Page.getInstallabilityErrors", json!({})).await;
    eprintln!("installability: {install}");
    if install["installabilityErrors"]
        .as_array()
        .is_none_or(|e| !e.is_empty())
    {
        failures.push(format!("not installable: {install}"));
    }

    for (path, name) in &pages {
        // A full sweep can outlast sudo. Confirm with the fixture's registered
        // passkey so we capture registration itself, never its redirect to /sudo.
        if *name == "passkey-new" {
            let mut key = server.admin_key.lock().unwrap().take().unwrap();
            let confirmation = admin.confirm_sudo(&server, &mut key, path).await;
            assert_eq!(confirmation.location(), path.as_str());
            *server.admin_key.lock().unwrap() = Some(key);
        }
        for theme in THEMES {
            for (w, h, size) in SIZES {
                cdp.call(
                    "Emulation.setDeviceMetricsOverride",
                    json!({"width": w, "height": h, "deviceScaleFactor": 1, "mobile": w < 600}),
                )
                .await;
                cdp.call(
                    "Emulation.setEmulatedMedia",
                    json!({"features": [{"name": "prefers-color-scheme", "value": theme}]}),
                )
                .await;
                cdp.navigate(&base, path).await;
                // Set-up is a standalone card (it also serves sessions not yet in the console).
                let marker = if *name == "mfa-setup" {
                    "#totp-key"
                } else {
                    "header.top"
                };
                let signed_in = cdp
                    .eval(&format!("!!document.querySelector('{marker}')"))
                    .await;
                if signed_in != Value::Bool(true) {
                    failures.push(format!("{name}-{size}-{theme}: rendered without {marker}"));
                }
                let script_entry = match *name {
                    "windows-device" => {
                        Some((format!("/devices/{windows_device}/scripts"), "Run script"))
                    }
                    "scripts" => Some(("/scripts/devices".into(), "Run on a device")),
                    "script-devices" => Some((
                        format!("/devices/{windows_device}/scripts"),
                        "workstation.example.test",
                    )),
                    "run-script" => Some(("/scripts".into(), "Browse script library")),
                    _ => None,
                };
                if let Some((href, label)) = script_entry {
                    let target = json!(format!("a[href='{href}']"));
                    let label = json!(label);
                    let visible = cdp.eval(&format!(
                        "Array.from(document.querySelectorAll({target})).some(link => link.getClientRects().length && link.textContent.trim().includes({label}))"
                    )).await;
                    if visible != Value::Bool(true) {
                        failures.push(format!("{name}: missing visible script link to {href}"));
                    }
                }
                if *name == "run-script" && size == "phone" {
                    let bounds = cdp
                        .eval(
                            r#"(() => {
                                const key = document.querySelector('.device-signing-key');
                                const card = key?.closest('details.card');
                                if (!key || !card) return false;
                                card.open = true;
                                const outer = card.getBoundingClientRect();
                                const range = document.createRange();
                                range.selectNodeContents(key);
                                const fragments = [...range.getClientRects()];
                                if (!fragments.length || fragments.some(r => r.left < outer.left - 1 || r.right > outer.right + 1))
                                    return false;
                                return [innerWidth, document.documentElement.clientWidth, visualViewport.width,
                                    document.documentElement.scrollWidth];
                            })()"#,
                        )
                        .await;
                    if bounds != json!([w, w, w, w]) {
                        failures
                            .push("run-script: device key exceeds its card at phone width".into());
                    }
                }
                if *name == "job-script-result" {
                    let visible = cdp.eval(r#"(() => {
                        const body = document.body.innerText;
                        const output = [...document.querySelectorAll('pre')].find(p => p.textContent.includes('hello <script>alert(1)</script> & goodbye'));
                        return body.includes('completed') && body.includes('not_applicable') &&
                            body.includes("A script's result is its exit code and output; read them.") &&
                            !!output && !output.querySelector('script');
                    })()"#).await;
                    if visible != Value::Bool(true) {
                        failures.push(
                            "script job: missing status, contract, or safely rendered output"
                                .into(),
                        );
                    }
                }
                if *name == "organization" {
                    let linked = cdp
                        .eval(
                            r#"(() => {
                                const button = document.querySelector('button[name="download"][value="intune"]');
                                if (!button || !button.closest('details')) return false;
                                button.closest('details').open = true;
                                return button.form?.id === 'windows-enrollment-form';
                            })()"#,
                        )
                        .await;
                    if linked != Value::Bool(true) {
                        failures.push(format!(
                            "{name}: Intune download is missing its enrollment form"
                        ));
                    }
                }
                if matches!(*name, "organization" | "device") {
                    let editable = cdp
                        .eval(
                            r#"(() => {
                        const policy = document.querySelector('#agent-update-policy');
                        if (!policy) return false;
                        policy.open = true;
                        return !!policy.querySelector('form select[name="policy"]');
                    })()"#,
                        )
                        .await;
                    if editable != Value::Bool(true) {
                        failures.push(format!("{name}: automatic update settings are unavailable"));
                    }
                }
                let overflow = cdp
                    .eval("document.documentElement.scrollWidth > window.innerWidth")
                    .await;
                let png = cdp
                    .call(
                        "Page.captureScreenshot",
                        json!({"format": "png", "captureBeyondViewport": true}),
                    )
                    .await;
                let mut errs = std::mem::take(&mut cdp.errors);
                // The deliberate 404 page logs the failed load; that is the page working.
                if *name == "not-found" {
                    errs.retain(|e| !e.contains("404"));
                }
                let (saved, problems) = save(errs, format!("{name}-{size}-{theme}"), overflow, png);
                shots += usize::from(saved);
                failures.extend(problems);
            }
        }
    }

    let _ = child.kill().await;
    server.stop().await;
    println!("captured {shots} screenshots in {}", out_dir.display());
    assert!(
        failures.is_empty(),
        "UI validation failures:\n{}",
        failures.join("\n")
    );
    assert_eq!(shots, (pages.len() + 2) * SIZES.len() * THEMES.len());
}
