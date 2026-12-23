use super::*;
use axum::http::{header, HeaderMap};
use flyw8t_domain::desktop::{
    Attempt, Binding, EndReason, Endpoint, PhysicalDesktop, State, Technician,
};
use flyw8t_domain::support::Capability;
use flyw8t_helper::{
    launch_from_file_name, Consent, ConsentRequest, Launch, Outcome, SyntheticVideo,
};
use flyw8t_server::desktop_receipts::reserve_live;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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
        // Observe the browser's own certificate independently of the native sender.
        window.RTCPeerConnection = class extends RTCPeerConnection {
          constructor(config) {
            super(config);
            const fp = config.certificates[0].getFingerprints().find(f => f.algorithm === 'sha-256');
            window.fixturePeer = fp.value.replaceAll(':', '').toLowerCase();
          }
        };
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
    let (admin, org, agent) = enrolled(&server).await;
    let device_id = agent.device_id;
    let runtime = agent.load(&base);
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let (provider, reporter) = oneshot::channel();
    let connection = tokio::spawn(async move {
        runtime
            .run_session_with_receipts(&shutdown, Some(provider))
            .await
    });
    let reporter = tokio::time::timeout(Duration::from_secs(15), reporter)
        .await
        .unwrap()
        .unwrap();
    wait_connected(&server, device_id).await;
    // Only the fixture labels the enrolled test agent as Windows. No OS capture runs.
    wait_for("initial inventory", Duration::from_secs(10), || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM inventory_snapshots WHERE device_id = $1)",
        )
        .bind(device_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
    })
    .await;
    sqlx::query("UPDATE devices SET os_family = 'windows' WHERE id = $1 AND organization_id = $2")
        .bind(device_id)
        .bind(org)
        .execute(&server.state.db)
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, admin.cookie.parse().unwrap());
    let principal = flyw8t_server::auth::session_principal(&server.state, &headers)
        .await
        .unwrap()
        .unwrap();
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
    let (approve, confirmed) = oneshot::channel();
    let (first_frame, mut written) = oneshot::channel();
    let helper = tokio::spawn(async move {
        let outcome = flyw8t_helper::run_synthetic_video(
            &launch,
            participant,
            SyntheticVideo {
                keyframe,
                shown_code,
                confirmed,
                first_frame,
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
    let peer = cdp.eval(&tech, "window.fixturePeer").await;
    let mut peer_sha256 = [0; 32];
    hex::decode_to_slice(peer.as_str().unwrap(), &mut peer_sha256).unwrap();
    let binding = Binding {
        attempt_id: Uuid::new_v4(),
        technician: Technician {
            user_id: principal.user_id,
            browser_session_id: principal.session_id.unwrap(),
        },
        desktop: PhysicalDesktop::SignedIn,
        desktop_incarnation: Uuid::new_v4(),
        capability: Capability::ViewScreen,
        peer_sha256,
    };
    let attempt = Attempt {
        endpoint: Endpoint {
            organization_id: org,
            device_id,
            connection_id: server.state.registry.current_conn(device_id).unwrap(),
        },
        binding,
        start_before: time::OffsetDateTime::now_utc() + time::Duration::seconds(30),
    };
    let mut status = reserve_live(&server.state, attempt, &principal)
        .await
        .unwrap();
    assert!(matches!(
        written.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(*status.borrow(), State::AwaitingEndpoint);
    approve.send(true).unwrap();
    let observed = tokio::time::timeout(Duration::from_secs(10), written)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed, peer_sha256);
    let mut wrong_peer = observed;
    wrong_peer[0] ^= 1;
    assert!(reporter.first_frame_sent(binding, wrong_peer).is_err());
    let started = reporter.first_frame_sent(binding, observed).unwrap();
    tokio::time::timeout(Duration::from_secs(5), status.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*status.borrow_and_update(), State::Started);
    cdp.wait_for(&tech, "decoded native video at 64×48", "document.querySelector('#remote')?.videoWidth === 64 && document.querySelector('#remote')?.videoHeight === 48", Duration::from_secs(30)).await;
    cdp.wait_for(
        &tech,
        "both media reports",
        "document.querySelector('#support')?.dataset.state === 'connected'",
        Duration::from_secs(15),
    )
    .await;
    // Observe two frames delivered to the compositor after connection.
    cdp.eval(
        &tech,
        r#"(() => {
        const video = document.querySelector('#remote');
        video.requestVideoFrameCallback(() => video.requestVideoFrameCallback(() => {
            window.fixturePlaying = true;
        }));
    })()"#,
    )
    .await;
    cdp.wait_for(
        &tech,
        "continued playback",
        "window.fixturePlaying === true",
        Duration::from_secs(10),
    )
    .await;
    if keyframe_source == "reference" {
        let reference_is_blue = cdp
            .eval(
                &tech,
                r#"(() => {
            const video = document.querySelector('#remote');
            const ctx = new OffscreenCanvas(1, 1).getContext('2d');
            ctx.drawImage(video, video.videoWidth / 2, video.videoHeight / 2, 1, 1, 0, 0, 1, 1);
            const [red, green, blue, alpha] = ctx.getImageData(0, 0, 1, 1).data;
            return red < 70 && green < 70 && blue > 180 && alpha === 255;
        })()"#,
            )
            .await;
        assert_eq!(
            reference_is_blue,
            true,
            "expected an opaque blue center pixel in the technician viewer for the built-in H.264 frame"
        );
    }
    window.0.store(false, Ordering::SeqCst);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), helper)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Outcome::ControlContextEnded
    );
    started.ended(EndReason::DesktopChanged).unwrap();
    tokio::time::timeout(Duration::from_secs(5), status.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *status.borrow_and_update(),
        State::Ended(EndReason::DesktopChanged)
    );
    cdp.wait_for(&tech, "cleared video after window revocation", "document.querySelector('#remote')?.srcObject === null && document.querySelector('#support')?.dataset.state === 'ended'", Duration::from_secs(15)).await;
    let activity = cdp
        .open(&format!("{}/devices/{device_id}/activity", server.url()))
        .await;
    cdp.wait_for(
        &activity,
        "confirmed start and end",
        "document.body?.innerText.includes('Device confirmed native desktop session end')",
        Duration::from_secs(10),
    )
    .await;
    let page = cdp.eval(&activity, "document.body.innerText").await;
    let page = page.as_str().unwrap();
    assert!(page.contains("Device confirmed native desktop session start"));
    assert_eq!(page.matches(&binding.attempt_id.to_string()).count(), 2);
    assert!(!page.contains("outcome unknown"));
    stop.cancel();
    connection.await.unwrap().unwrap();
    assert!(reporter.first_frame_sent(binding, observed).is_err());
    server.stop().await;
    println!("Decoded synthetic H.264 source={keyframe_source} bytes={keyframe_size} sha256={keyframe_sha256}");
}
