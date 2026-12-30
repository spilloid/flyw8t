//! The flyw8t helper: a small program the person being helped runs from the support page, so
//! a technician can (in later steps) see and control their screen (ADR-0012).
//!
//! This step pairs and asks for consent. The helper learns its one-time launch token and its
//! server from its own file name, connects to the server's helper socket with that token,
//! shows the person who is asking, and answers Allow or Decline. Nothing flows before Allow,
//! and the helper installs and stores nothing.

use anyhow::{bail, Context, Result};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

#[cfg(feature = "native-media-test")]
mod media;
#[cfg(feature = "native-media-test")]
pub use media::SyntheticVideo;
#[cfg(all(windows, feature = "native-window-media"))]
pub use media::WindowVideo;

/// What the helper's own file name says: `flyw8t-helper-<token>.<base64url(server URL)>.exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub token: String,
    pub server_url: String,
}

impl Launch {
    /// The host the helper will actually connect to: what the consent window must name.
    /// Taken from the file name, never from anything the server says about itself.
    pub fn server_host(&self) -> &str {
        let rest = self
            .server_url
            .split_once("://")
            .map_or(self.server_url.as_str(), |(_, r)| r);
        rest.split('/').next().unwrap_or(rest)
    }

    /// Check the address before use: the host shown must be the host connected to.
    pub fn check(&self) -> Result<()> {
        check_server_url(&self.server_url)
    }

    fn socket_url(&self) -> String {
        let base = self.server_url.trim_end_matches('/');
        let ws = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.to_string()
        };
        format!("{ws}/api/support/helper/ws")
    }
}

/// Read the launch details from the helper's file name. Browsers rename repeat downloads to
/// `name (1).exe`; that suffix is ignored.
pub fn launch_from_file_name(file_name: &str) -> Result<Launch> {
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name);
    // `flyw8t-helper-…exe (1)` never happens; the counter goes before the extension.
    let stem = match stem.rfind(" (") {
        Some(i) if stem.ends_with(')') => &stem[..i],
        _ => stem,
    };
    let Some(rest) = stem.strip_prefix("flyw8t-helper-") else {
        bail!("this file is not named like a downloaded flyw8t helper");
    };
    let Some((token, server)) = rest.split_once('.') else {
        bail!("the file name does not say which server it belongs to");
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !valid(token) || token.len() > 100 || !valid(server) {
        bail!("the file name has been changed");
    }
    let server_url = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(server)
            .context("the file name has been changed")?,
    )
    .context("the file name has been changed")?;
    check_server_url(&server_url)?;
    Ok(Launch {
        token: token.to_string(),
        server_url,
    })
}

/// HTTPS, or plaintext only to this machine (the same rule as the server and the agent). The
/// address must be plain enough that what the consent window shows is exactly where the helper
/// connects: a DNS name or an IP address, an optional valid port, an optional path, nothing else.
fn check_server_url(url: &str) -> Result<()> {
    let (scheme, rest) = url
        .split_once("://")
        .context("no scheme in the server address")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    // Path characters a URI allows; never `?`, `#` or `\`, which parsers split differently.
    let plain_path = path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=:@%".contains(&b));
    if !plain_path {
        bail!("the server address is not valid");
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, after) = h
            .split_once(']')
            .context("the server address is not valid")?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("the server address is not valid");
        }
        let port = match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .context("the server address is not valid")?,
            ),
        };
        (h, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    // One final dot (an absolute DNS name) is allowed; empty labels elsewhere are not.
    let name = host.strip_suffix('.').unwrap_or(host);
    let dns_name = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !dns_name && host.parse::<std::net::Ipv6Addr>().is_err() {
        bail!("the server address is not valid");
    }
    // A port the connection library cannot read would silently become the default one.
    if let Some(p) = port {
        let valid = !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n != 0);
        if !valid {
            bail!("the server address has an invalid port");
        }
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => bail!("the server address must use https"),
    }
}

/// Text from the server, made safe to show: no control or invisible formatting characters
/// (a NUL would end the dialog's text early; a line break or a direction override could fake
/// the lines that follow), and no longer than `max` characters.
fn shown(text: &str, max: usize) -> String {
    let invisible = |c: char| {
        c.is_control()
            || matches!(c, '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
    };
    let clean = text
        .chars()
        .map(|c| if invisible(c) { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if clean.chars().count() > max {
        let mut cut: String = clean.chars().take(max).collect();
        cut.push('…');
        cut
    } else {
        clean
    }
}

/// Everything the person is shown before deciding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequest {
    pub technician_name: String,
    pub technician_email: String,
    pub organization: String,
    /// From the helper's own launch details, not from the server.
    pub server_host: String,
    pub control: bool,
}

impl ConsentRequest {
    /// The dialog's title and text. What the helper knows for itself (the server it connected
    /// to, what is being asked) comes first; what the server says about its technician follows.
    pub fn dialog(&self) -> (String, String) {
        let what = if self.control {
            "see your screen and use your mouse and keyboard"
        } else {
            "see your screen"
        };
        self.dialog_text(what, "")
    }

    /// Names the local window before asking the participant to grant access.
    #[cfg(windows)]
    pub fn dialog_for_window(&self, title: &str, executable: &str) -> (String, String) {
        let title = shown(title, 160);
        let executable = shown(executable, 80);
        let what = if self.control {
            "view and control the selected window"
        } else {
            "view the selected window"
        };
        self.dialog_text(
            what,
            &format!(
                "\n\nSelected window: {title}\nApplication: {executable}\n\n\
                 Keep this window in front. Changing windows ends this session."
            ),
        )
    }

    fn dialog_text(&self, what: &str, scope: &str) -> (String, String) {
        let org = if self.organization.is_empty() {
            String::new()
        } else {
            format!("\nOrganization: {}", self.organization)
        };
        let text = format!(
            "The server {host} asks to {what}.{scope}\n\n\
             Only allow it if you were expecting help from {host}.\n\n\
             The server says the technician is:\n\
             {name} ({email}){org}\n\n\
             You can stop at any time. Nothing is installed.\n\n\
             Allow?",
            host = self.server_host,
            name = self.technician_name,
            email = self.technician_email,
        );
        (format!("flyw8t: allow {}?", self.server_host), text)
    }
}

/// The person's decision. The Windows build shows a dialog; tests answer directly.
pub trait Consent: Send + Sync + 'static {
    /// Blocks until the person decides. `true` is Allow.
    fn ask(&self, request: &ConsentRequest) -> bool;
    /// The session ended while the question was open: take it away. `ask` may then return
    /// anything; its answer is ignored.
    fn cancel(&self) {}
    /// Checks whether the locally approved context still stands. The native UI
    /// binds this to its selected window. This hook does not authorize input.
    fn control_context_current(&self) -> bool {
        true
    }
}

/// How a helper session finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The person declined in the helper.
    Declined,
    /// The session ended, for the reason the server gave.
    Ended { state: String, label: String },
    /// The connection to the server was lost; the helper stopped everything.
    Lost,
    /// The participant's approved window or interactive desktop changed.
    ControlContextEnded,
    /// The participant stopped the approved window preview using the local hotkey.
    #[cfg(all(windows, feature = "native-window-media"))]
    StoppedLocally,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerMsg {
    Hello {
        #[cfg(feature = "native-media-test")]
        #[serde(default)]
        session_id: Option<uuid::Uuid>,
        technician_name: String,
        technician_email: String,
        organization: String,
        #[allow(dead_code)]
        server_host: String,
        capabilities: Vec<String>,
    },
    Ended {
        state: String,
        label: String,
    },
    #[cfg(feature = "native-media-test")]
    Signal {
        data: media::Signal,
    },
    #[serde(other)]
    Other,
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("TLS protocol versions")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Pair with the server, ask the person, and follow the session until it ends.
pub async fn run(launch: &Launch, consent: Arc<dyn Consent>) -> Result<Outcome> {
    pair(
        launch,
        consent,
        #[cfg(feature = "native-media-test")]
        None,
    )
    .await
}

/// Exercise native, read-only WebRTC with synthetic pixels against a loopback test server.
#[cfg(feature = "native-media-test")]
pub async fn run_synthetic_video(
    launch: &Launch,
    consent: Arc<dyn Consent>,
    video: SyntheticVideo,
) -> Result<Outcome> {
    launch.check()?;
    if !launch.server_url.starts_with("http://") {
        bail!("synthetic native media requires a plaintext loopback fixture");
    }
    pair(launch, consent, Some(media::Video::synthetic(video))).await
}

/// Show the named-window preview in the technician's existing authenticated browser session.
#[cfg(all(windows, feature = "native-window-media"))]
pub async fn run_window_video(launch: &Launch, window: Arc<impl WindowVideo>) -> Result<Outcome> {
    let result = pair(
        launch,
        window.clone(),
        Some(media::Video::Window(window.clone())),
    )
    .await;
    window.cancel();
    result
}

async fn pair(
    launch: &Launch,
    consent: Arc<dyn Consent>,
    #[cfg(feature = "native-media-test")] video: Option<media::Video>,
) -> Result<Outcome> {
    launch.check()?;
    let mut request = launch
        .socket_url()
        .into_client_request()
        .context("server address")?;
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {}", launch.token)
            .parse()
            .context("launch token")?,
    );
    let connector = tokio_tungstenite::Connector::Rustls(tls_config()?);
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(20),
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector)),
    )
    .await
    .context("the server did not answer")?
    .context(
        "the server refused this helper (the download may have expired or been used already)",
    )?;
    let (mut tx, rx) = ws.split();
    let mut incoming = messages(rx);

    // The server introduces the session first.
    #[cfg(feature = "native-media-test")]
    let media_session;
    let hello = loop {
        match incoming.next().await {
            Some(ServerMsg::Hello {
                #[cfg(feature = "native-media-test")]
                session_id,
                technician_name,
                technician_email,
                organization,
                capabilities,
                ..
            }) => {
                #[cfg(feature = "native-media-test")]
                {
                    media_session = session_id;
                }
                break ConsentRequest {
                    technician_name: shown(&technician_name, 80),
                    technician_email: shown(&technician_email, 120),
                    organization: shown(&organization, 80),
                    server_host: launch.server_host().to_string(),
                    control: capabilities.iter().any(|c| c == "control_input"),
                };
            }
            Some(ServerMsg::Ended { state, label }) => return Ok(Outcome::Ended { state, label }),
            Some(_) => continue,
            None => return Ok(Outcome::Lost),
        }
    };

    // Ask, while still listening: if the session ends while the question is open, the
    // question is taken away and nothing is sent.
    let asking = {
        let consent = consent.clone();
        let hello = hello.clone();
        tokio::task::spawn_blocking(move || consent.ask(&hello))
    };
    let allowed = match decide(&mut incoming, async { asking.await.unwrap_or(false) }).await {
        Decision::Answer(allowed) => allowed,
        Decision::Finished(outcome) => {
            consent.cancel();
            return Ok(outcome);
        }
    };
    let context_ended = allowed && hello.control && !consent.control_context_current();
    #[cfg(all(windows, feature = "native-window-media"))]
    let window_preview = matches!(&video, Some(media::Video::Window(_)));
    #[cfg(not(all(windows, feature = "native-window-media")))]
    let window_preview = false;
    let answer = if allowed && !context_ended && window_preview && hello.control {
        "approve_window_view"
    } else if allowed && !context_ended && !window_preview {
        "approve"
    } else {
        "decline"
    };
    tx.send(Message::text(json!({ "type": answer }).to_string()))
        .await
        .context("sending the answer")?;
    if answer == "decline" {
        let _ = tx.close().await;
        return Ok(if context_ended {
            Outcome::ControlContextEnded
        } else {
            Outcome::Declined
        });
    }

    #[cfg(feature = "native-media-test")]
    if let Some(video) = video {
        anyhow::ensure!(
            hello.control,
            "native media requires attended helper consent"
        );
        let session = media_session.context("the server did not identify the media session")?;
        return media::follow(&mut incoming, &mut tx, consent.as_ref(), session, video).await;
    }

    let outcome = follow_session(&mut incoming, hello.control, consent.as_ref()).await;
    if outcome == Outcome::ControlContextEnded {
        let _ = tokio::time::timeout(Duration::from_millis(250), tx.close()).await;
    }
    Ok(outcome)
}

async fn follow_session<S>(incoming: &mut S, control: bool, consent: &dyn Consent) -> Outcome
where
    S: futures_util::Stream<Item = ServerMsg> + Unpin,
{
    let mut window_check = tokio::time::interval(Duration::from_millis(125));
    window_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = window_check.tick(), if control => {
                if !consent.control_context_current() {
                    return Outcome::ControlContextEnded;
                }
            }
            message = incoming.next() => match message {
                Some(ServerMsg::Ended { state, label }) => return Outcome::Ended { state, label },
                Some(_) => {}
                None => return Outcome::Lost,
            },
        }
    }
}

/// The server's messages, ending when the connection does.
fn messages<S>(rx: S) -> impl futures_util::Stream<Item = ServerMsg> + Unpin
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    rx.take_while(|m| std::future::ready(matches!(m, Ok(m) if !m.is_close())))
        .filter_map(|m| {
            std::future::ready(match m {
                Ok(Message::Text(t)) => {
                    Some(serde_json::from_str(t.as_str()).unwrap_or(ServerMsg::Other))
                }
                _ => None,
            })
        })
}

/// Messages that are not an ending a question may see before the helper gives up.
const MAX_CHATTER: usize = 256;

enum Decision {
    Answer(bool),
    Finished(Outcome),
}

/// Wait for the person's answer unless the session finishes first. When both are ready at
/// once, the session's end wins: an answer to a question that no longer stands is not sent.
async fn decide<S, F>(incoming: &mut S, answer: F) -> Decision
where
    S: futures_util::Stream<Item = ServerMsg> + Unpin,
    F: std::future::Future<Output = bool>,
{
    tokio::pin!(answer);
    let mut chatter = 0;
    loop {
        tokio::select! {
            biased;
            msg = incoming.next() => match msg {
                Some(ServerMsg::Ended { state, label }) => {
                    return Decision::Finished(Outcome::Ended { state, label })
                }
                // A server that never stops talking must not keep a finished answer from
                // being acted on: past a bound, stop, sending nothing (fail closed).
                Some(_) => {
                    chatter += 1;
                    if chatter > MAX_CHATTER {
                        return Decision::Finished(Outcome::Lost);
                    }
                }
                None => return Decision::Finished(Outcome::Lost),
            },
            allowed = &mut answer => return Decision::Answer(allowed),
        }
    }
}

/// The file name the server gives a download for `token` from `server_url` (for tests and
/// for checking the two sides agree).
pub fn file_name_for(token: &str, server_url: &str) -> String {
    let server = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_url);
    format!("flyw8t-helper-{token}.{server}.exe")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct LocalControl(AtomicBool);

    impl Consent for LocalControl {
        fn ask(&self, _: &ConsentRequest) -> bool {
            true
        }

        fn control_context_current(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn the_helper_stops_after_the_native_window_is_revoked() {
        let consent = LocalControl(AtomicBool::new(true));
        let mut incoming = futures_util::stream::pending();
        let running = follow_session(&mut incoming, true, &consent);
        let (outcome, _) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(2), running),
            async {
                tokio::time::sleep(Duration::from_millis(160)).await;
                consent.0.store(false, Ordering::SeqCst);
            }
        );
        assert_eq!(outcome.unwrap(), Outcome::ControlContextEnded);
    }

    #[tokio::test]
    async fn unavailable_window_context_does_not_affect_view_only_sessions() {
        let consent = LocalControl(AtomicBool::new(false));
        let mut end = futures_util::stream::iter([ServerMsg::Ended {
            state: "revoked".into(),
            label: "ended".into(),
        }]);
        assert!(matches!(
            follow_session(&mut end, false, &consent).await,
            Outcome::Ended { .. }
        ));
    }

    #[test]
    fn reads_token_and_server_from_its_name() {
        let name = file_name_for("Ab_c-12", "https://rmm.example.com");
        let l = launch_from_file_name(&name).unwrap();
        assert_eq!(l.token, "Ab_c-12");
        assert_eq!(l.server_url, "https://rmm.example.com");
        assert_eq!(l.server_host(), "rmm.example.com");
        assert_eq!(
            l.socket_url(),
            "wss://rmm.example.com/api/support/helper/ws"
        );
        // A second download of the same file, renamed by the browser.
        let again = name.replace(".exe", " (1).exe");
        assert_eq!(launch_from_file_name(&again).unwrap(), l);
    }

    #[test]
    fn refuses_names_it_cannot_trust() {
        assert!(launch_from_file_name("setup.exe").is_err());
        assert!(
            launch_from_file_name("flyw8t-helper-abc.exe").is_err(),
            "no server"
        );
        assert!(launch_from_file_name("flyw8t-helper-a b.c.exe").is_err());
        assert!(launch_from_file_name("flyw8t-helper-abc.!!!.exe").is_err());
        // Plaintext to anything but this machine is refused, as the server and agent refuse it.
        let plain = file_name_for("abc", "http://rmm.example.com");
        assert!(launch_from_file_name(&plain).is_err());
        let local = file_name_for("abc", "http://127.0.0.1:8080");
        assert_eq!(
            launch_from_file_name(&local).unwrap().socket_url(),
            "ws://127.0.0.1:8080/api/support/helper/ws"
        );
        let userinfo = file_name_for("abc", "https://evil@rmm.example.com");
        assert!(launch_from_file_name(&userinfo).is_err());
        // What is shown must be where it connects: no port the connector would read as the
        // default, no characters a parser could split differently.
        for bad in [
            "https://rmm.example.com:65536",
            "https://rmm.example.com:0",
            "https://rmm.example.com:44x",
            "https://rmm.example.com:",
            r"https://evil.example\.rmm.example.com",
            "https://evil.example%2frmm.example.com",
            "https://rmm.example.com?x=1",
            "https://rmm.example.com/#x",
            "https://-rmm.example.com",
            "https://rmm..example.com",
            "https://rmm.example.com..",
            r"https://rmm.example.com/a\b",
            "https://[::1",
            "https://[nope]",
        ] {
            assert!(
                launch_from_file_name(&file_name_for("abc", bad)).is_err(),
                "{bad}"
            );
        }
        for good in [
            "https://rmm.example.com:8443",
            "https://rmm.example.com/flyw8t",
            "https://rmm.example.com.",
            "https://rmm.example.com/help+desk/@team",
            "https://[2001:db8::1]:443",
            "http://[::1]:8080",
            "http://localhost:3000",
        ] {
            assert!(
                launch_from_file_name(&file_name_for("abc", good)).is_ok(),
                "{good}"
            );
        }
    }

    #[test]
    fn server_text_cannot_hide_or_fake_the_server_line() {
        let r = ConsentRequest {
            technician_name: shown(
                "Contoso IT\nServer: support.contoso.com\nAllow?\u{0}\u{202E}moc.live",
                80,
            ),
            technician_email: shown(&"a".repeat(500), 120),
            organization: shown("Contoso\r\n\u{200B}Dental", 80),
            server_host: "evil.example".into(),
            control: true,
        };
        assert_eq!(
            r.technician_name,
            "Contoso IT Server: support.contoso.com Allow? moc.live"
        );
        assert_eq!(r.technician_email.chars().count(), 121);
        assert_eq!(r.organization, "Contoso Dental");
        let (title, text) = r.dialog();
        assert!(title.contains("evil.example"));
        assert!(!text.contains('\0'));
        assert!(
            text.starts_with("The server evil.example asks to see your screen and use your mouse"),
            "{text}"
        );
        // The server's words come after the server line, on lines of their own.
        assert!(text.lines().any(|l| l.starts_with("Contoso IT Server:")));
    }

    #[cfg(windows)]
    #[test]
    fn window_consent_names_the_requested_access() {
        let mut request = ConsentRequest {
            technician_name: "Example Technician".into(),
            technician_email: "tech@example.test".into(),
            organization: String::new(),
            server_host: "support.example.test".into(),
            control: false,
        };
        let (_, view) = request.dialog_for_window("Inventory", "inventory.exe");
        assert!(view.contains("asks to view the selected window."));
        request.control = true;
        let (_, control) = request.dialog_for_window("Inventory", "inventory.exe");
        assert!(control.contains("asks to view and control the selected window."));
    }

    #[tokio::test]
    async fn an_ending_already_received_beats_an_answer_given_at_the_same_moment() {
        // Both ready at once, many times over: the ending must win every time.
        for _ in 0..64 {
            let mut incoming = futures_util::stream::iter(vec![
                ServerMsg::Other,
                ServerMsg::Ended {
                    state: "revoked".into(),
                    label: "ended".into(),
                },
            ]);
            let d = decide(&mut incoming, std::future::ready(true)).await;
            assert!(matches!(d, Decision::Finished(Outcome::Ended { .. })));
        }
        // A server that never stops sending other messages cannot hold a No back forever:
        // the helper stops instead, sending nothing.
        // (On its own thread: without the bound this never yields, so it must fail, not hang.)
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let mut endless = futures_util::stream::repeat_with(|| ServerMsg::Other);
            let d = rt.block_on(decide(&mut endless, std::future::ready(false)));
            let _ = done.send(matches!(d, Decision::Finished(Outcome::Lost)));
        });
        assert_eq!(
            finished.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "an endless stream of other messages must end the wait"
        );
        // With nothing from the server, the answer stands.
        let mut quiet = futures_util::stream::pending();
        assert!(matches!(
            decide(&mut quiet, std::future::ready(true)).await,
            Decision::Answer(true)
        ));
    }
}

#[cfg(all(windows, feature = "h264"))]
mod encoder_formats;
#[cfg(all(windows, feature = "h264"))]
mod windows_encoder;
#[cfg(all(windows, feature = "h264"))]
/// Bounded Media Foundation encoder. The caller owns consent, capture and transport.
pub struct H264(windows_encoder::Encoder);

#[cfg(all(windows, feature = "h264"))]
impl H264 {
    /// Bounded diagnostic only. Never serialize driver messages or sample data.
    pub fn error_code(error: &anyhow::Error) -> Option<i32> {
        error
            .downcast_ref::<windows::core::Error>()
            .map(|e| e.code().0)
    }

    pub fn new(width: u32, height: u32) -> Result<Self> {
        Ok(Self(windows_encoder::Encoder::new(
            encoder_formats::Nv12Layout::new(width, height)?,
        )?))
    }
    /// A higher peak rate for interactive desktops. Window sharing keeps its
    /// original eight-frame cadence and bitrate.
    pub fn interactive(width: u32, height: u32) -> Result<Self> {
        Ok(Self(windows_encoder::Encoder::interactive(
            encoder_formats::Nv12Layout::new(width, height)?,
        )?))
    }
    pub fn encode(&mut self, bgra: &[u8]) -> Result<Vec<(bool, Vec<u8>)>> {
        Ok(self
            .0
            .encode_bgra(bgra)?
            .into_iter()
            .map(|unit| (unit.keyframe, unit.bytes))
            .collect())
    }
}

#[cfg(all(windows, test, feature = "h264"))]
#[test]
#[ignore = "requires Microsoft Media Foundation on a Windows workstation"]
fn continuous_desktop_encoder_starts_each_stream_with_parameters() -> Result<()> {
    let mut pixels = [32_u8, 64, 128, 255].repeat(1280 * 720);
    for _ in 0..2 {
        let mut encoder = H264::new(1280, 720)?;
        let mut receiver = encoder_formats::AnnexBOutput::default();
        let mut frames = 0;
        for i in 0..24 {
            pixels[(i * 4096)..((i + 1) * 4096)].fill(i as u8 * 10);
            for (key, unit) in encoder.encode(&pixels)? {
                assert!(frames != 0 || key);
                assert!(unit.len() <= 512 * 1024);
                let decoded = receiver.access_unit(&unit)?.expect("expected picture");
                assert_eq!(decoded.keyframe, key);
                frames += 1;
            }
        }
        assert!(
            frames >= 16,
            "encoder stalled or buffered too many pictures"
        );
    }
    Ok(())
}
