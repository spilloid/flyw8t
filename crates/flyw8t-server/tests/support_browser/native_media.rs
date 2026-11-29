use super::*;
use flyw8t_helper::{
    launch_from_file_name, Consent, ConsentRequest, Launch, Outcome, SyntheticVideo,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct FixtureWindow(AtomicBool);

impl Consent for FixtureWindow {
    fn ask(&self, request: &ConsentRequest) -> bool {
        assert!(request.control);
        self.control_context_current()
    }

    fn control_context_current(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

// One 64×48 solid-blue H.264 keyframe. Generated from FFmpeg's color source with libx264,
// baseline at level 3.1 and filter_units=remove_types=6. Contains no captured screen data.
const BLUE_FRAME: &str = "000000016742c01fda11ec0440000003004000000423c60ca80000000168ce0fc80000016588843a118a00023171c00043ca38000805c9c9c9d75d75d75d75e0";

fn synthetic_keyframe() -> (&'static str, Vec<u8>) {
    use std::env::{var, VarError};
    match var("FLYW8T_TEST_SYNTHETIC_H264_HEX") {
        Ok(value) => {
            assert!(
                (2..=32 * 1024).contains(&value.len()),
                "invalid synthetic H.264 fixture size"
            );
            (
                "supplied",
                hex::decode(value).expect("invalid synthetic H.264 fixture hex"),
            )
        }
        Err(VarError::NotPresent) => ("reference", hex::decode(BLUE_FRAME).unwrap()),
        Err(VarError::NotUnicode(_)) => panic!("invalid synthetic H.264 fixture encoding"),
    }
}

async fn observe_support_socket(cdp: &mut Cdp, tab: &str) {
    cdp.call(
        Some(tab),
        "Page.addScriptToEvaluateOnNewDocument",
        json!({"source": r#"
        window.WebSocket = class extends WebSocket {
          constructor(url, ...args) {
            super(url, ...args);
            if (new URL(url).pathname.startsWith('/api/support/')) {
              this.addEventListener('open', () => { window.supportSocketOpened = true; });
            }
          }
        };
    "#}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "launches Google Chrome and needs an isolated PostgreSQL database"]
async fn consented_native_peer_reaches_the_real_technician_viewer() {
    let (keyframe_source, keyframe) = synthetic_keyframe();
    let keyframe_size = keyframe.len();
    let keyframe_sha256 = hex::encode(ring::digest::digest(&ring::digest::SHA256, &keyframe));
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"MZ").unwrap();
    let mut config = test_config(&fresh_database().await);
    config.helper_path = Some(file.path().to_path_buf());
    let server = start(config).await;
    let base = server.url();
    let admin = server.admin().await;
    let org = admin.create_org(&server, "Native media test").await;
    let invitation = admin
        .post(
            &server,
            "/support",
            &[
                ("organization", &org.to_string()),
                ("capability", "control"),
            ],
        )
        .await;
    assert_eq!(invitation.status, StatusCode::OK);
    let id = extract(&invitation.body, r#"href="/support/([0-9a-f-]{36})""#).unwrap();
    let token = extract(&invitation.body, r"/s/([A-Za-z0-9_-]{43})").unwrap();

    let chrome = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|path| path.exists())
    .expect("Google Chrome");
    let profile = tempfile::tempdir().unwrap();
    let mut browser = tokio::process::Command::new(chrome)
        .args([
            "--headless=new",
            "--no-first-run",
            "--disable-background-networking",
            "--remote-debugging-port=0",
            "--autoplay-policy=no-user-gesture-required",
            "--allow-loopback-in-peer-connection",
            "--disable-features=WebRtcHideLocalIpsWithMdns",
        ])
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg("about:blank")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let port = chrome_debug_port(&mut browser, profile.path()).await;
    let version = http_json(port, "/json/version").await;
    let (ws, _) =
        tokio_tungstenite::connect_async(version["webSocketDebuggerUrl"].as_str().unwrap())
            .await
            .unwrap();
    let mut cdp = Cdp { ws, next: 0 };
    let tech = cdp.open("about:blank").await;
    observe_support_socket(&mut cdp, &tech).await;
    let (name, value) = admin.cookie.split_once('=').unwrap();
    let added = cdp.call(Some(&tech), "Network.setCookie", json!({"url": base, "name": name, "value": value, "httpOnly": true, "sameSite": "Strict"})).await;
    assert_eq!(added["success"], true);
    cdp.call(
        Some(&tech),
        "Page.navigate",
        json!({"url": format!("{base}/support/{id}")}),
    )
    .await;
    cdp.wait_for(
        &tech,
        "technician viewer",
        "window.supportSocketOpened === true && document.getElementById('support')?.dataset.state === 'waiting'",
        Duration::from_secs(15),
    )
    .await;

    let part = cdp.open(&format!("{base}/s/{token}")).await;
    observe_support_socket(&mut cdp, &part).await;
    cdp.wait_for(
        &part,
        "invitation",
        "!!document.querySelector('form[action^=\"/s/\"] button')",
        Duration::from_secs(15),
    )
    .await;
    cdp.click(&part, "form[action^=\"/s/\"] button").await;
    cdp.wait_for(
        &part,
        "browser consent",
        "window.supportSocketOpened === true && document.querySelector('#decide')?.hidden === false",
        Duration::from_secs(15),
    )
    .await;
    cdp.click(&part, "#allow").await;
    cdp.wait_for(
        &part,
        "attended helper download",
        "document.querySelector('#helper-box')?.hidden === false",
        Duration::from_secs(15),
    )
    .await;

    let name = cdp
        .eval(
            &part,
            r#"(async()=>{
        const r = await fetch(document.querySelector('#helper-link').href);
        return r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1];
    })()"#,
        )
        .await;
    let mut launch: Launch = launch_from_file_name(name.as_str().unwrap()).unwrap();
    launch.server_url = base;
    let window = Arc::new(FixtureWindow(AtomicBool::new(true)));
    let participant = window.clone();
    let (shown_code, code) = tokio::sync::oneshot::channel();
    let (approve, confirmed) = tokio::sync::oneshot::channel();
    let helper = tokio::spawn(async move {
        let outcome = flyw8t_helper::run_synthetic_video(
            &launch,
            participant,
            SyntheticVideo {
                keyframe,
                shown_code,
                confirmed,
            },
        )
        .await;
        if let Err(error) = &outcome {
            eprintln!("native media fixture stopped: {error:#}");
        }
        outcome
    });
    cdp.call(Some(&tech), "Page.bringToFront", json!({})).await;
    cdp.wait_for(
        &tech,
        "technician security code",
        "document.querySelector('#support')?.dataset.sas === 'shown'",
        Duration::from_secs(15),
    )
    .await;
    let native_code = tokio::time::timeout(Duration::from_secs(5), code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        cdp.eval(&tech, "document.querySelector('#sas')?.textContent")
            .await,
        json!(native_code)
    );
    // Allow several frame intervals to show that a connected transport alone shares nothing.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        cdp.eval(&tech, "document.querySelector('#remote')?.videoWidth")
            .await,
        0,
        "no pixels before code verification"
    );
    approve.send(true).unwrap();
    cdp.wait_for(&tech, "decoded native video at 64×48", "document.querySelector('#remote')?.videoWidth === 64 && document.querySelector('#remote')?.videoHeight === 48", Duration::from_secs(30)).await;
    cdp.wait_for(
        &tech,
        "both media reports",
        "document.querySelector('#support')?.dataset.state === 'connected'",
        Duration::from_secs(15),
    )
    .await;
    window.0.store(false, Ordering::SeqCst);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), helper)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Outcome::ControlContextEnded
    );
    cdp.wait_for(&tech, "cleared video after window revocation", "document.querySelector('#remote')?.srcObject === null && document.querySelector('#support')?.dataset.state === 'ended'", Duration::from_secs(15)).await;
    println!("Decoded synthetic H.264 source={keyframe_source} bytes={keyframe_size} sha256={keyframe_sha256}");
}
