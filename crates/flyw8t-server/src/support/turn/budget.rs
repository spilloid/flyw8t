//! A separate usage monitor replaces a permit file on a read-only volume.
//! Revocation is best effort. The provider TTL still limits credentials after
//! process loss. Neither a provider outage nor revocation blocks direct ICE.
use reqwest::{Client, StatusCode, Url};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Notify, Semaphore};

const LIMIT: usize = 4096;
const GAP: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(super) struct Budget(Arc<Inner>);

struct Inner {
    path: PathBuf,
    reads: Arc<Semaphore>,
    state: Mutex<State>,
    wake: Notify,
    endpoint: Url,
}

#[derive(Default)]
struct State {
    grants: HashMap<String, Grant>,
    running: bool,
}

struct Grant {
    expires: Instant,
    revoke_at: Option<Instant>,
}

fn expiry(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_suffix(b"\n")?;
    if digits.is_empty() || digits[0] == b'0' || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn read_expiry(path: &Path) -> Option<u64> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || !(2..=21).contains(&meta.len()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(22);
    file.take(22).read_to_end(&mut bytes).ok()?;
    expiry(&bytes)
}

fn fresh(until: u64, now: u64) -> bool {
    until > now && until - now <= 180
}

impl Budget {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(Arc::new(Inner {
            path,
            reads: Arc::new(Semaphore::new(8)),
            state: Mutex::default(),
            wake: Notify::new(),
            endpoint: Url::parse("https://rtc.live.cloudflare.com/v1/turn/keys").unwrap(),
        }))
    }

    async fn current(&self) -> bool {
        // Even a stuck filesystem cannot create an unbounded blocking queue.
        let Ok(slot) = self.0.reads.clone().try_acquire_owned() else {
            return false;
        };
        let path = self.0.path.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            read_expiry(&path)
        });
        let Ok(Ok(Some(until))) = tokio::time::timeout(Duration::from_millis(250), read).await
        else {
            return false;
        };
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|now| fresh(until, now.as_secs()))
    }

    pub(super) async fn permitted(&self) -> bool {
        if self.current().await {
            return true;
        }
        let mut state = self.0.state.lock().await;
        self.deny(&mut state);
        false
    }

    fn deny(&self, state: &mut State) {
        let now = Instant::now();
        for grant in state.grants.values_mut() {
            // A renewed permit never clears an older revocation or its backoff.
            grant.revoke_at.get_or_insert(now);
        }
        self.0.wake.notify_one();
    }

    // Call only with the projected output of cloudflare_servers. Never retain
    // TURN passwords, provider response bodies or session identifiers.
    pub(super) async fn register(
        &self,
        key: &str,
        token: &str,
        ttl: u64,
        servers: &[Value],
    ) -> bool {
        if !(1..=172800).contains(&ttl) || servers.len() > 64 {
            return false;
        }
        let names: Vec<_> = servers
            .iter()
            .filter_map(|s| s.get("username").and_then(Value::as_str))
            .collect();
        if names.is_empty()
            || names.iter().any(|s| {
                matches!(*s, "" | "." | "..")
                    || s.len() > 1024
                    || !s.bytes().all(|b| b.is_ascii_graphic())
            })
        {
            return false;
        }

        let allowed = self.current().await;
        let mut state = self.0.state.lock().await;
        let now = Instant::now();
        state.grants.retain(|_, g| g.expires > now);
        if !allowed {
            self.deny(&mut state);
        }
        if state.grants.len() + names.len() > LIMIT {
            return false;
        }
        let expires = now + Duration::from_secs(ttl);
        let mut deliver = allowed;
        for name in names {
            let grant = state.grants.entry(name.to_owned()).or_insert(Grant {
                expires,
                revoke_at: (!allowed).then_some(now),
            });
            grant.expires = grant.expires.max(expires);
            deliver &= grant.revoke_at.is_none();
        }
        if !state.running {
            state.running = true;
            let budget = self.clone();
            let key = key.to_owned();
            let token = token.to_owned();
            tokio::spawn(async move { budget.watch(key, token).await });
        }
        self.0.wake.notify_one();
        deliver
    }

    // Exactly one worker for this immutable provider configuration. No mutex
    // is held during an HTTP request, file read, sleep or retry delay.
    async fn watch(&self, key: String, token: String) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .https_only(self.0.endpoint.scheme() == "https")
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .ok();
        loop {
            let mut state = self.0.state.lock().await;
            let now = Instant::now();
            state.grants.retain(|_, grant| grant.expires > now);
            if state.grants.is_empty() {
                state.running = false;
                return;
            }
            let next = state
                .grants
                .iter()
                .filter_map(|(name, grant)| Some((name, grant.revoke_at?)))
                .filter(|(_, at)| *at <= now)
                .min_by_key(|(_, at)| *at)
                .map(|(name, _)| name.clone());
            drop(state);
            let Some(name) = next else {
                tokio::select! {
                    _ = self.0.wake.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(2)) => { self.permitted().await; }
                }
                continue;
            };
            let mut url = self.0.endpoint.clone();
            url.path_segments_mut()
                .unwrap()
                .extend([&key, "credentials", &name, "revoke"]);
            let success = match &client {
                Some(client) => client
                    .post(url)
                    .bearer_auth(&token)
                    .send()
                    .await
                    .is_ok_and(|r| r.status() == StatusCode::NO_CONTENT),
                None => false,
            };
            let mut state = self.0.state.lock().await;
            if success {
                state.grants.remove(&name);
            } else if let Some(grant) = state.grants.get_mut(&name) {
                grant.revoke_at = Some(Instant::now() + RETRY);
            }
            drop(state);
            tokio::time::sleep(GAP).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn issue(path: &Path) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        fs::write(path, format!("{}\n", now + 120)).unwrap();
    }

    #[test]
    fn exact_ascii_lease_with_strict_bounds() {
        for input in [
            &b""[..],
            b"\n",
            b"42",
            b"42\n\n",
            b"42\r\n",
            b" 42\n",
            b"+42\n",
            b"-42\n",
            b"0042\n",
            b"42\0\n",
            b"18446744073709551616\n",
            b"\xff\n",
        ] {
            assert_eq!(expiry(input), None);
        }
        assert_eq!(expiry(b"42\n"), Some(42));
        assert!(!fresh(41, 42));
        assert!(!fresh(42, 42));
        assert!(fresh(43, 42));
        assert!(fresh(222, 42));
        assert!(!fresh(223, 42));
    }

    #[tokio::test]
    async fn rereads_each_time_and_refuses_nonfiles_and_oversize() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lease");
        let budget = Budget::new(path.clone());
        assert!(!budget.permitted().await);
        assert!(!Budget::new(dir.path().into()).permitted().await);
        issue(&path);
        assert!(budget.permitted().await);
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(!Budget::new(link).permitted().await);
        }
        fs::write(&path, "1\n").unwrap();
        assert!(!budget.clone().permitted().await);
        fs::write(&path, [b'1'; 1024]).unwrap();
        assert!(!budget.permitted().await);
        issue(&path);
        assert!(budget.permitted().await);
        fs::remove_file(path).unwrap();
        assert!(!budget.permitted().await);
    }

    #[tokio::test]
    async fn loss_revokes_deduplicated_usernames_and_rejects_late_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lease");
        issue(&path);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut budget = Budget::new(path.clone());
        let base = format!("http://{}/v1/turn/keys", listener.local_addr().unwrap());
        Arc::get_mut(&mut budget.0).unwrap().endpoint = Url::parse(&base).unwrap();
        let servers = [
            json!({"urls":["stun:test"]}),
            json!({"username":"one/a?b#c%"}),
            json!({"username":"one/a?b#c%"}),
        ];
        assert!(budget.register("key", "synthetic", 60, &servers).await);
        assert_eq!(budget.0.state.lock().await.grants.len(), 1);
        fs::remove_file(path).unwrap();
        assert!(!budget.permitted().await);
        assert!(
            !budget
                .register("key", "synthetic", 60, &[json!({"username":"late"})])
                .await
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 2048];
                let mut n=0;
                while !buf[..n].ends_with(b"\r\n\r\n") {
                    let read=socket.read(&mut buf[n..]).await.unwrap();
                    assert!(read>0);
                    n+=read;
                }
                let request = std::str::from_utf8(&buf[..n]).unwrap();
                assert!(request.to_lowercase().contains("authorization: bearer synthetic\r\n"));
                let status = if request.starts_with("POST /v1/turn/keys/key/credentials/one%2Fa%3Fb%23c%25/revoke HTTP/1.1") {
                    "204 No Content"
                } else {
                    assert!(request.starts_with("POST /v1/turn/keys/key/credentials/late/revoke HTTP/1.1"));
                    "307 Temporary Redirect"
                };
                socket.write_all(format!("HTTP/1.1 {status}\r\nLocation: /never\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            }
            loop {
                let state = budget.0.state.lock().await;
                if state.grants.len()==1 && state.grants["late"].revoke_at.unwrap()>Instant::now() {
                    break;
                }
                drop(state);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        assert!(!budget.permitted().await);
        assert!(
            tokio::time::timeout(Duration::from_millis(400), listener.accept())
                .await
                .is_err()
        );
        let mut state = budget.0.state.lock().await;
        state.grants.get_mut("late").unwrap().expires = Instant::now();
        drop(state);
        budget.0.wake.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while budget.0.state.lock().await.running {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(budget.0.state.lock().await.grants.is_empty());
    }
}
