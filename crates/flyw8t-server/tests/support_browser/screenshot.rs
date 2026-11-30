//! Exercise the shipped stdio executable across an authenticated, attended browser session.
use super::{common::*, Cdp};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{ffi::OsString, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};
use uuid::Uuid;

pub(super) struct Mcp {
    child: Child,
    replies: Lines<BufReader<ChildStdout>>,
    id: u32,
}

impl Mcp {
    async fn start(binary: OsString, server: &TestServer) -> Self {
        let admin = server.admin_sudo().await;
        let reveal = admin
            .post(
                server,
                "/admin/tokens",
                &[
                    ("name", "Support assistant"),
                    ("scope", "support:screenshot"),
                    ("ttl_days", "1"),
                ],
            )
            .await;
        assert_eq!(
            reveal.status.as_u16(),
            200,
            "could not issue fixture credential"
        );
        let token =
            extract(&reveal.body, r"(fw8_[A-Za-z0-9_-]{43})").expect("new fixture credential");
        let mut child = Command::new(binary)
            .env("FLYW8T_SERVER_URL", server.url())
            .env("FLYW8T_MCP_TOKEN", token)
            .env_remove("FLYW8T_MCP_TOKEN_FILE")
            .env_remove("FLYW8T_MCP_CA_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start flyw8t-mcp");
        let replies = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut client = Self {
            child,
            replies,
            id: 0,
        };
        let init = client
            .call(
                "initialize",
                json!({
                    "protocolVersion":"2025-11-25", "capabilities":{},
                    "clientInfo":{"name":"flyw8t-browser-test","version":"1"}
                }),
            )
            .await;
        assert_eq!(init["serverInfo"]["name"], "flyw8t-mcp");
        client
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        let list = client.call("tools/list", json!({})).await;
        for name in ["support_screenshot", "support_session_status"] {
            assert!(list["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == name));
        }
        client
    }

    async fn send(&mut self, message: Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let line = tokio::time::timeout(Duration::from_secs(35), self.replies.next_line())
            .await
            .expect("MCP reply timeout")
            .unwrap()
            .expect("adapter exited");
        let reply: Value = serde_json::from_str(&line).expect("JSON-RPC response");
        assert_eq!(reply["id"], self.id);
        assert!(
            reply["result"].is_object(),
            "missing tool result for {method}"
        );
        reply["result"].clone()
    }

    async fn shot(&mut self, session_id: &str, request_id: Uuid) -> Value {
        self.call(
            "tools/call",
            json!({"name":"support_screenshot","arguments":{
                "session_id":session_id,"request_id":request_id,
                "crop":{"x":0.75,"y":0.75,"width":0.25,"height":0.25}
            }}),
        )
        .await
    }
}

fn assert_no_image(result: &Value) {
    assert_eq!(result["isError"], true);
    assert!(result["content"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["type"] != "image"));
}

pub(super) async fn exercise(
    server: &TestServer,
    cdp: &mut Cdp,
    tech: &str,
    part: &str,
    session_id: &str,
    out: &Path,
    binary: OsString,
) -> Mcp {
    let mut mcp = Mcp::start(binary, server).await;
    let request = Uuid::new_v4();
    let status = mcp
        .call(
            "tools/call",
            json!({"name":"support_session_status","arguments":{"session_id":session_id}}),
        )
        .await;
    assert_eq!(
        status["structuredContent"],
        json!({
            "session_id":session_id,"state":"connected","screenshot_access":"consent_required"
        })
    );
    assert_no_image(&mcp.shot(session_id, request).await);

    cdp.call(
        Some(part),
        "Emulation.setDeviceMetricsOverride",
        json!({"width":390,"height":844,"deviceScaleFactor":1,"mobile":true}),
    )
    .await;
    cdp.wait_for(part, "named assistant consent",
        "!!document.getElementById('screenshot-allow')?.getClientRects().length && document.getElementById('screenshot-recipient')?.textContent.includes('Support assistant')", Duration::from_secs(10)).await;
    assert_eq!(
        cdp.eval(part, "document.documentElement.scrollWidth <= innerWidth")
            .await,
        true
    );
    cdp.eval(
        part,
        "document.getElementById('screenshot-panel').scrollIntoView({block:'center'}); true",
    )
    .await;
    cdp.screenshot(part, out.join("mcp-participant-consent.png"))
        .await;
    cdp.click(part, "#screenshot-allow").await;
    cdp.wait_for(
        part,
        "active revocation control",
        "!!document.getElementById('screenshot-revoke')?.getClientRects().length",
        Duration::from_secs(10),
    )
    .await;

    cdp.call(Some(tech), "Page.bringToFront", json!({})).await;
    cdp.eval(
        tech,
        "document.getElementById('remote').scrollIntoView({block:'center'}); true",
    )
    .await;
    let result = mcp.shot(session_id, request).await;
    let content = result["content"].as_array().expect("tool content");
    let images: Vec<_> = content.iter().filter(|c| c["type"] == "image").collect();
    if images.len() != 1 {
        let reason = content
            .iter()
            .find_map(|c| c["text"].as_str())
            .unwrap_or("no explanation");
        panic!(
            "expected a single screenshot, got {}: {}",
            images.len(),
            reason.chars().take(240).collect::<String>()
        );
    }
    assert_eq!(images[0]["mimeType"], "image/png");
    let encoded = images[0]["data"].as_str().unwrap();
    let png = STANDARD.decode(encoded).unwrap();
    assert!(png.len() <= 512 * 1024);
    std::fs::write(out.join("mcp-returned-crop.png"), &png).unwrap();

    // Decode the actual MCP result. The selected corner contains a rust-red rectangle over blue.
    // Both colors survive WebRTC compression; wrong crops and capturing browser chrome fail here.
    let probe = format!(
        r#"(async () => {{
        const bytes = Uint8Array.from(atob('{encoded}'), c => c.charCodeAt(0));
        const bitmap = await createImageBitmap(new Blob([bytes], {{type:'image/png'}}));
        const ctx = new OffscreenCanvas(bitmap.width, bitmap.height).getContext('2d');
        ctx.drawImage(bitmap, 0, 0);
        const pixel = (fraction) => [...ctx.getImageData(Math.floor(bitmap.width * fraction), Math.floor(bitmap.height / 2), 1, 1).data];
        return [bitmap.width, bitmap.height, pixel(0.25), pixel(0.75)];
    }})()"#
    );
    let pixel = cdp.eval(tech, &probe).await;
    assert_eq!(pixel[0], 160);
    assert_eq!(pixel[1], 90);
    assert!(
        pixel[2][0].as_u64().unwrap() > 160 && pixel[2][2].as_u64().unwrap() < 125,
        "missing red landmark"
    );
    assert!(
        pixel[3][0].as_u64().unwrap() < 70 && pixel[3][2].as_u64().unwrap() > 50,
        "missing blue background"
    );

    assert_no_image(&mcp.shot(session_id, request).await);

    // Hold a real encrypted browser frame at the upload boundary. Revocation must
    // cancel both the waiting MCP request and the browser's original upload signal.
    let pending = Uuid::new_v4();
    let path = format!("/support/{session_id}/screenshot/{pending}");
    let intercept = format!(
        r#"(() => {{
        const original = window.fetch.bind(window);
        window.fetch = (url, options) => {{
            if (url !== {path}) return original(url, options);
            const body = JSON.parse(options.body);
            if (!body.envelope?.ciphertext) throw new Error('expected encrypted fixture frame');
            let release;
            const held = new Promise(resolve => {{ release = resolve; }});
            const capture = {{
                signal: options.signal,
                release: () => {{ window.fetch = original; release(); }},
            }};
            window.heldScreenshot = capture;
            return held.then(() => original(url, options)).catch(error => {{
                capture.uploadError = error.name;
                throw error;
            }});
        }};
        return true;
    }})()"#,
        path = json!(path)
    );
    assert_eq!(cdp.eval(tech, &intercept).await, true);
    let ((answered_at, revoked), revoked_at) = tokio::join!(
        async {
            let reply = mcp.shot(session_id, pending).await;
            (tokio::time::Instant::now(), reply)
        },
        async {
            cdp.wait_for(
                tech,
                "encrypted screenshot held before upload",
                "!!window.heldScreenshot && !window.heldScreenshot.signal.aborted",
                Duration::from_secs(10),
            )
            .await;
            let started = tokio::time::Instant::now();
            cdp.click(part, "#screenshot-revoke").await;
            started
        }
    );
    assert_no_image(&revoked);
    assert!(
        answered_at
            .checked_duration_since(revoked_at)
            .is_some_and(|elapsed| elapsed < Duration::from_secs(3)),
        "revocation must cancel the pending request without waiting for capture expiry"
    );
    cdp.wait_for(
        tech,
        "viewer cancelled the revoked screenshot upload",
        "window.heldScreenshot.signal.aborted",
        Duration::from_secs(3),
    )
    .await;
    cdp.eval(tech, "window.heldScreenshot.release(); true")
        .await;
    cdp.wait_for(
        tech,
        "original screenshot upload rejected the aborted signal",
        "window.heldScreenshot.uploadError === 'AbortError'",
        Duration::from_secs(3),
    )
    .await;
    cdp.eval(tech, "window.heldScreenshot = null; true").await;
    cdp.wait_for(
        part,
        "screenshot access turned off",
        "!document.getElementById('screenshot-revoke')?.getClientRects().length",
        Duration::from_secs(10),
    )
    .await;
    let (released,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM audit_events WHERE action = 'support.screenshot.release_authorized'
           AND target_id = $1::uuid AND detail->>'request_id' = $2",
    )
    .bind(session_id)
    .bind(pending.to_string())
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(released, 0);
    assert_no_image(&mcp.shot(session_id, request).await);
    assert_no_image(&mcp.shot(session_id, pending).await);
    assert_no_image(&mcp.shot(session_id, Uuid::new_v4()).await);
    mcp
}

pub(super) async fn after_end(mut mcp: Mcp, session_id: &str) {
    let status = mcp
        .call(
            "tools/call",
            json!({"name":"support_session_status","arguments":{"session_id":session_id}}),
        )
        .await;
    assert_eq!(
        status["structuredContent"],
        json!({"session_id":session_id,"state":"closed","screenshot_access":"unavailable"})
    );
    assert_no_image(&mcp.shot(session_id, Uuid::new_v4()).await);
    drop(mcp.child.stdin.take());
    let exit = tokio::time::timeout(Duration::from_secs(5), mcp.child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.success());
}
