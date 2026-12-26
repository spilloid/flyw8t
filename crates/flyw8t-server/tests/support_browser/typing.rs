//! Only the target page can attest delivery. The viewer, observer and receipt
//! each supply different evidence. None of these messages contains input text.
use super::*;
use std::{collections::HashSet, fs, path::Path};
use tokio::time::{sleep, timeout, Instant};

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum Stage {
    Wait,
    Ready,
    Prefix(usize),
    Match,
}

fn parse(title: &str) -> Option<(&str, Stage)> {
    let mut fields = title.strip_prefix("Flyw8tQA ")?.split(' ');
    let id = fields.next()?;
    if id.len() != 12
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let status = fields.next()?;
    let count = fields.next()?.strip_suffix("/29")?.parse::<usize>().ok()?;
    if fields.next().is_some() {
        return None;
    }
    Some((
        id,
        match (status, count) {
            ("WAIT", 0) => Stage::Wait,
            ("READY", 0) => Stage::Ready,
            ("TYPING", 1..=28) => Stage::Prefix(count),
            ("MATCH", 29) => Stage::Match,
            _ => return None,
        },
    ))
}

pub(super) async fn active(server: &TestServer, device: Uuid) -> Uuid {
    let connection = server
        .state
        .registry
        .current_conn(device)
        .expect("agent offline");
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT attempt_id FROM native_desktop_attempts WHERE device_id=$1 AND connection_id=$2
        AND binding->>'capability'='control_input' AND state='\"started\"'::jsonb",
    )
    .bind(device)
    .bind(connection)
    .fetch_all(&server.state.db)
    .await
    .unwrap();
    assert_eq!(ids.len(), 1, "expected one active control receipt");
    ids[0]
}

// A new probe after each action prevents a retained file or stopped observer
// from satisfying a later check. Give the guest only the typing subdirectory.
struct Observer<'a> {
    dir: &'a Path,
    attempt: Uuid,
}
impl Drop for Observer<'_> {
    fn drop(&mut self) {
        // End the read-only observer as soon as this attempt finishes or fails.
        let _ = fs::remove_file(self.dir.join("probe"));
        let _ = fs::remove_file(self.dir.join("sample"));
    }
}
impl Observer<'_> {
    async fn sample(&self) -> (String, Stage) {
        let challenge = format!("{} {}", self.attempt, Uuid::new_v4());
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new_in(self.dir).unwrap();
        file.write_all(challenge.as_bytes()).unwrap();
        file.persist(self.dir.join("probe")).unwrap();
        timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(data) = fs::read_to_string(self.dir.join("sample")) {
                    if let Some(title) = data
                        .strip_prefix(&challenge)
                        .and_then(|s| s.strip_prefix(' '))
                    {
                        let (id, stage) =
                            parse(title).expect("lost, covered or failed typing target");
                        return (id.to_owned(), stage);
                    }
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("no fresh endpoint observation")
    }

    async fn same(&self, id: &str) -> Stage {
        let (actual, stage) = self.sample().await;
        assert_eq!(actual, id, "typing target changed mid-trial");
        stage
    }
}

async fn focus(cdp: &mut Cdp, tab: &str) {
    assert_eq!(
        cdp.eval(
            tab,
            "document.hasFocus() && !document.hidden &&
        document.activeElement === document.querySelector('#desktop-alpha-frame:not([hidden])') &&
        document.querySelector('#desktop-alpha[data-state=live][data-control=true]') !== null"
        )
        .await,
        true,
        "viewer lost control or focus"
    );
}

// A negative trial must reach exactly 28. An unavailable observer, wrong input
// or timeout while waiting for the prefix is a fixture failure.
async fn delivery(observer: &Observer<'_>, id: &str) -> Stage {
    let mut observed = Stage::Ready;
    let mut since = Instant::now();
    let deadline = since + Duration::from_secs(3);
    loop {
        let stage = observer.same(id).await;
        assert!(Instant::now() < deadline, "delivery deadline");
        if stage != observed {
            match (observed, stage) {
                (Stage::Ready, Stage::Prefix(_) | Stage::Match)
                | (Stage::Prefix(_), Stage::Match) => {}
                (Stage::Prefix(a), Stage::Prefix(b)) if b > a => {}
                _ => panic!("interrupted input"),
            }
            observed = stage;
            since = Instant::now();
        }
        if (stage == Stage::Match && since.elapsed() >= Duration::from_secs(1))
            || (stage == Stage::Prefix(28)
                && since.elapsed() >= Duration::from_secs(1)
                && deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(1))
        {
            return stage;
        }
        sleep(Duration::from_millis(80)).await;
    }
}

pub(super) async fn series(
    server: &TestServer,
    device: Uuid,
    cdp: &mut Cdp,
    tab: &str,
    dir: &Path,
    attempt: Uuid,
) {
    let observer = Observer { dir, attempt };
    let mut seen = HashSet::new();
    let mut previous = None;
    for expected in [Stage::Prefix(28), Stage::Match, Stage::Match] {
        assert_eq!(active(server, device).await, attempt);
        let id = timeout(Duration::from_secs(8), async {
            loop {
                let (id, stage) = observer.sample().await;
                if previous.as_ref() != Some(&(id.clone(), stage)) {
                    assert_eq!(stage, Stage::Wait, "expected blank target");
                    assert!(seen.insert(id.clone()), "reused typing target");
                    return id;
                }
                sleep(Duration::from_millis(80)).await;
            }
        })
        .await
        .expect("no new trial");
        hit(cdp, tab, "#desktop-alpha-frame", 0.65).await;
        timeout(Duration::from_secs(2), async {
            while observer.same(&id).await == Stage::Wait {
                sleep(Duration::from_millis(35)).await;
            }
        })
        .await
        .expect("viewer click did not reach test field");
        assert_eq!(observer.same(&id).await, Stage::Ready);
        assert_eq!(active(server, device).await, attempt);
        let count = if expected == Stage::Match {
            TEST_SENTENCE.len()
        } else {
            TEST_SENTENCE.len() - 1
        };
        for (index, c) in TEST_SENTENCE.chars().take(count).enumerate() {
            focus(cdp, tab).await;
            match observer.same(&id).await {
                Stage::Ready => {}
                Stage::Prefix(n) if n <= index => {}
                _ => panic!("unexpected target state before key"),
            }
            character(cdp, tab, c).await;
        }
        let result = delivery(&observer, &id).await;
        assert_eq!(
            result, expected,
            "target did not receive the intended trial"
        );
        focus(cdp, tab).await;
        assert_eq!(active(server, device).await, attempt);
        assert_eq!(observer.same(&id).await, result);
        println!(
            "QA source=test-page attempt={attempt} trial={id} result={}",
            if result == Stage::Match {
                "MATCH"
            } else {
                "INCOMPLETE"
            }
        );
        previous = Some((id, result));
    }
}

#[test]
fn rejects_bad_title_or_missing_period() {
    for title in [
        "Flyw8tQA 0123456789ab FAIL 29/29",
        "Flyw8tQA 0123456789ab MATCH 28/29",
        "Flyw8tQA short MATCH 29/29",
        "Flyw8tQA 0123456789ab READY 1/29",
        "Flyw8tQA 0123456789ab MATCH 29/29 extra",
        "",
    ] {
        assert!(parse(title).is_none());
    }
    assert_eq!(
        parse("Flyw8tQA 0123456789ab TYPING 28/29").unwrap().1,
        Stage::Prefix(28)
    );
}

#[tokio::test]
#[should_panic(expected = "no fresh endpoint observation")]
async fn old_match_cannot_replace_a_live_observer() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path();
    let observer = Observer {
        dir,
        attempt: Uuid::new_v4(),
    };
    fs::write(
        dir.join("sample"),
        format!(
            "{} {} Flyw8tQA 0123456789ab MATCH 29/29",
            observer.attempt,
            Uuid::new_v4()
        ),
    )
    .unwrap();
    observer.sample().await;
}

async fn fault(after_match: &str) {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path();
    let observer = Observer {
        dir,
        attempt: Uuid::new_v4(),
    };
    let mut last = String::new();
    let responses = async {
        for title in ["Flyw8tQA 0123456789ab MATCH 29/29", after_match] {
            loop {
                if let Ok(key) = fs::read_to_string(dir.join("probe")) {
                    if key != last {
                        fs::write(dir.join("sample"), format!("{key} {title}")).unwrap();
                        last = key;
                        break;
                    }
                }
                sleep(Duration::from_millis(5)).await;
            }
        }
    };
    tokio::join!(delivery(&observer, "0123456789ab"), responses);
}

#[tokio::test]
#[should_panic(expected = "changed mid-trial")]
async fn rotated_match_is_stale() {
    fault("Flyw8tQA 123456789abc MATCH 29/29").await;
}

#[tokio::test]
#[should_panic(expected = "failed typing target")]
async fn extra_character_after_match_is_a_failure() {
    fault("Flyw8tQA 0123456789ab FAIL 29/29").await;
}

// Ordinary CI uses a second isolated Chromium process as the simulated Windows
// application. Only relay events drive it. The observer reads the title alone.
pub(super) async fn simulated(
    server: &TestServer,
    endpoint: &mut Endpoint,
    grant: ConsentGrant,
    viewer: &mut Cdp,
    tab: &str,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let target = path.join("typing-target.html");
    fs::write(
        &target,
        include_str!("../../../../scripts/desktop-qa/typing-target.html"),
    )
    .unwrap();
    let (mut page, window, mut child, _profile) = chromium("").await;
    page.call(
        Some(&window),
        "Emulation.setDeviceMetricsOverride",
        json!({"width":1280,"height":800,"deviceScaleFactor":1,"mobile":false}),
    )
    .await;
    navigate(
        &mut page,
        &window,
        &format!("file://{}#series", target.display()),
    )
    .await;
    page.wait_for(
        &window,
        "fresh application",
        "document.title.endsWith(' WAIT 0/29') && document.hasFocus()",
        WAIT,
    )
    .await;
    let mut shift = false;
    let mut last = String::new();
    let mut frames = tokio::time::interval(Duration::from_secs(2));
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    let run = series(
        server,
        grant.device_id,
        viewer,
        tab,
        path,
        grant.binding.attempt_id,
    );
    tokio::pin!(run);
    loop {
        tokio::select! {
            ()=&mut run=>break,
            _=frames.tick()=> endpoint.send(AgentMsg::DesktopEvent {
                binding:grant.binding,
                event:DesktopEvent::Frame{annex_b:STANDARD.encode(hex::decode(BLUE_FRAME).unwrap())},
            }).await,
            _=tick.tick()=>{
                let Ok(request)=fs::read_to_string(path.join("probe")) else {continue};
                if request==last {continue}
                let title=page.eval(&window,"document.title").await;
                fs::write(path.join("sample"),format!("{request} {}",title.as_str().unwrap())).unwrap();
                last=request;
            }
            input=next_input(endpoint,grant)=>match input{
                DesktopInput::Pointer{x,y,buttons}=>{
                    let kind=if buttons==1 {"mousePressed"}else{"mouseReleased"};
                    page.call(Some(&window),"Input.dispatchMouseEvent",json!({"type":kind,"x":x*20,"y":u32::from(y)*800/48,"button":"left","buttons":buttons,"clickCount":1})).await;
                }
                DesktopInput::Key{code,down} if code=="ShiftLeft"=>shift=down,
                DesktopInput::Key{code,down:true}=>{
                    let mut key=match code.as_str() {
                        "Space"=>" ".to_owned(), "Period"=>".".to_owned(),
                        _=>code.strip_prefix("Key").unwrap().to_lowercase(),
                    };
                    if shift { key.make_ascii_uppercase(); }
                    for kind in ["keyDown","keyUp"]{
                        page.call(Some(&window),"Input.dispatchKeyEvent",json!({"type":kind,"code":code,"key":key,"text":if kind=="keyDown"{&key}else{""}})).await;
                    }
                }
                DesktopInput::Key{..}=>{},
                _=>panic!("unexpected input during typing check"),
            }
        }
    }
    assert!(!shift);
    // The run future owns the observer, which removes the final probe when done.
    assert!(!path.join("probe").exists() && !path.join("sample").exists());
    child.kill().await.unwrap();
}
