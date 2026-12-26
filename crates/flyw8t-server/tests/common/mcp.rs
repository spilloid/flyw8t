use super::TestServer;
use serde_json::{json, Value};
use std::{ffi::OsString, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdout, Command},
};

pub struct Mcp {
    child: Child,
    replies: Lines<BufReader<ChildStdout>>,
    id: u32,
    pub successful_calls: std::collections::BTreeSet<String>,
}

impl Mcp {
    pub async fn start_screenshot(binary: OsString, server: &TestServer) -> Self {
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
        let token = super::extract(&reveal.body, r"(fw8_[A-Za-z0-9_-]{43})")
            .expect("new fixture credential");
        let mut client = Self::start(binary, server, token, false);
        client.initialize().await;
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

    pub fn start(binary: OsString, server: &TestServer, token: String, diagnostics: bool) -> Self {
        let mut child = Command::new(binary)
            .env("FLYW8T_SERVER_URL", server.url())
            .env("FLYW8T_MCP_TOKEN", token)
            .env_remove("FLYW8T_MCP_TOKEN_FILE")
            .env_remove("FLYW8T_MCP_CA_FILE")
            .env_remove("FLYW8T_MCP_DEVICE_DIAGNOSTICS")
            .args(diagnostics.then_some("--device-diagnostics"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start flyw8t-mcp");
        let replies = BufReader::new(child.stdout.take().unwrap()).lines();
        Self {
            child,
            replies,
            id: 0,
            successful_calls: Default::default(),
        }
    }

    pub async fn initialize(&mut self) {
        let init = self
            .call(
                "initialize",
                json!({
                    "protocolVersion":"2025-11-25", "capabilities":{},
                    "clientInfo":{"name":"flyw8t-integration-test","version":"1"}
                }),
            )
            .await;
        assert_eq!(init["serverInfo"]["name"], "flyw8t-mcp");
        assert_eq!(init["protocolVersion"], "2025-11-25");
        assert!(init["capabilities"]["tools"].is_object());
        self.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
    }

    async fn send(&mut self, message: Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
    }

    pub async fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}))
            .await;
        let line = tokio::time::timeout(Duration::from_secs(35), self.replies.next_line())
            .await
            .expect("MCP reply timeout")
            .unwrap()
            .expect("adapter exited");
        let reply: Value = serde_json::from_str(&line).expect("JSON-RPC response");
        assert_eq!(reply["jsonrpc"], "2.0");
        assert_eq!(reply["id"], self.id);
        reply
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        let tool = params["name"].as_str().map(str::to_owned);
        let reply = self.rpc(method, params).await;
        if method == "tools/call" && reply["result"]["isError"] == false {
            self.successful_calls.insert(tool.expect("tool name"));
        }
        assert!(
            reply["result"].is_object(),
            "missing tool result for {method}"
        );
        reply["result"].clone()
    }

    pub async fn stop(mut self) {
        drop(self.child.stdin.take());
        let exit = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("adapter must finish after EOF")
            .unwrap();
        assert!(exit.success());
    }
}
