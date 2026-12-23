//! VM acceptance only. Drive the focused browser canvas with CDP input, and read
//! back the *rendered* image in memory. Never log screen text or credentials.
use super::Cdp;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::time::{sleep, timeout, Duration, Instant};

const SENTENCE: &str = "The factory is still running.";
const ACCOUNT: &str = "f8alpha";

struct Word {
    text: String,
    x: u32,
    y: u32,
}

async fn observe(cdp: &mut Cdp, tab: &str) -> Vec<Word> {
    let data = cdp
        .eval(
            tab,
            r#"(() => {
        const canvas = document.getElementById('desktop-alpha-frame');
        if (canvas.hidden || canvas.width !== 1280 || canvas.height !== 800) return null;
        const copy = document.createElement('canvas');
        copy.width = 2560;
        copy.height = 1600;
        copy.getContext('2d').drawImage(canvas, 0, 0, copy.width, copy.height);
        const png = copy.toDataURL('image/png').split(',')[1];
        copy.width = 0;
        return png;
    })()"#,
        )
        .await;
    recognize(data, "11").await
}

async fn recognize(data: serde_json::Value, mode: &str) -> Vec<Word> {
    let png = STANDARD
        .decode(data.as_str().expect("live VM canvas missing"))
        .expect("canvas format");
    let mut child = tokio::process::Command::new("tesseract")
        .args(["stdin", "stdout", "-l", "eng", "--psm", mode, "tsv"])
        .env("OMP_THREAD_LIMIT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("worker requires Tesseract");
    child.stdin.take().unwrap().write_all(&png).await.unwrap();
    let result = timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(result.status.success(), "OCR failed");
    String::from_utf8_lossy(&result.stdout)
        .lines()
        .filter_map(|line| {
            let r: Vec<_> = line.split('\t').collect();
            if r.len() != 12 || r[0] != "5" || r[11].is_empty() {
                return None;
            }
            let value = |n: usize| r[n].parse::<u32>().ok();
            Some(Word {
                text: r[11].to_ascii_lowercase(),
                x: (2 * value(6)? + value(8)?) / 4,
                y: (2 * value(7)? + value(9)?) / 4,
            })
        })
        .collect()
}

async fn edge(cdp: &mut Cdp, tab: &str, code: &str, down: bool) {
    cdp.call(
        Some(tab),
        "Input.dispatchKeyEvent",
        json!({
            "type": if down {"rawKeyDown"} else {"keyUp"}, "code":code
        }),
    )
    .await;
}

async fn press(cdp: &mut Cdp, tab: &str, code: &str) {
    edge(cdp, tab, code, true).await;
    sleep(Duration::from_millis(35)).await;
    edge(cdp, tab, code, false).await;
}

async fn type_text(cdp: &mut Cdp, tab: &str, text: &str) {
    for c in text.chars() {
        let code = match c {
            'a'..='z' | 'A'..='Z' => format!("Key{}", c.to_ascii_uppercase()),
            '0'..='9' => format!("Digit{c}"),
            '!' | '@' | '#' | '$' | '%' => format!("Digit{}", "!@#$%".find(c).unwrap() + 1),
            ' ' => "Space".into(),
            '.' => "Period".into(),
            _ => panic!("unsupported lab keyboard layout"),
        };
        let shift = c.is_ascii_uppercase() || "!@#$%".contains(c);
        if shift {
            edge(cdp, tab, "ShiftLeft", true).await;
        }
        press(cdp, tab, &code).await;
        if shift {
            edge(cdp, tab, "ShiftLeft", false).await;
        }
        sleep(Duration::from_millis(35)).await;
    }
}

async fn click(cdp: &mut Cdp, tab: &str, word: &Word) {
    let point = cdp
        .eval(
            tab,
            &format!(
                r#"(() => {{
        const canvas = document.getElementById('desktop-alpha-frame');
        canvas.scrollIntoView({{block:'center'}});
        const r = canvas.getBoundingClientRect();
        const x=r.left+r.width*{}/canvas.width, y=r.top+r.height*{}/canvas.height;
        return document.elementFromPoint(x,y)===canvas ? {{x,y}} : null;
    }})()"#,
                word.x, word.y
            ),
        )
        .await;
    assert!(point.is_object(), "VM control outside browser viewport");
    cdp.call(
        Some(tab),
        "Input.dispatchMouseEvent",
        json!({
            "type":"mouseMoved","x":point["x"],"y":point["y"],"buttons":0
        }),
    )
    .await;
    sleep(Duration::from_millis(200)).await;
    for (kind, buttons) in [("mousePressed", 1), ("mouseReleased", 0)] {
        cdp.call(
            Some(tab),
            "Input.dispatchMouseEvent",
            json!({"type":kind,"button":"left",
            "clickCount":1,"buttons":buttons,"x":point["x"],"y":point["y"]}),
        )
        .await;
        sleep(Duration::from_millis(100)).await;
    }
}

fn contains(words: &[Word], text: &str) -> bool {
    words.iter().any(|w| w.text.contains(text))
}

async fn wait_for(
    cdp: &mut Cdp,
    tab: &str,
    secs: u64,
    condition: impl Fn(&[Word]) -> bool,
    label: &str,
) -> Vec<Word> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        sleep(Duration::from_millis(850)).await;
        let words = observe(cdp, tab).await;
        if condition(&words) {
            return words;
        }
        assert!(
            Instant::now() < deadline,
            "expected {label} in rendered Windows frames"
        );
    }
}

async fn verify_note(cdp: &mut Cdp, tab: &str) -> Vec<Word> {
    wait_for(
        cdp,
        tab,
        18,
        |words| {
            let text = words
                .iter()
                .map(|w| w.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            text.contains(&SENTENCE.to_ascii_lowercase())
                && contains(words, "file")
                && contains(words, "edit")
        },
        "Notepad menus and the complete test sentence",
    )
    .await
}

// Read only the account heading, using a high-contrast crop for the
// isolated 1280×800 VM. Never substitute a fuzzy match for the account.
async fn selected_user(cdp: &mut Cdp, tab: &str) -> bool {
    let crop = cdp
        .eval(
            tab,
            r#"(() => {
        const src=document.getElementById("desktop-alpha-frame");
        if(src.hidden || src.width !== 1280 || src.height !== 800) return null;
        const canvas=document.createElement("canvas");
        canvas.width=1020; canvas.height=174;
        const ctx=canvas.getContext("2d");
        ctx.filter="grayscale(1) invert(1) contrast(250%)";
        ctx.drawImage(src,470,370,340,58,0,0,1020,174);
        return canvas.toDataURL().split(",")[1];
    })()"#,
        )
        .await;
    let words = recognize(crop, "7").await;
    words.iter().map(|w| w.text.as_str()).collect::<String>() == ACCOUNT
}

async fn password_label(cdp: &mut Cdp, tab: &str) -> Option<Word> {
    let crop = cdp
        .eval(
            tab,
            r#"(() => {
        const src=document.getElementById("desktop-alpha-frame");
        if(src.hidden || src.width !== 1280 || src.height !== 800) return null;
        const canvas=document.createElement("canvas");
        canvas.width=432; canvas.height=135;
        const ctx=canvas.getContext("2d");
        ctx.filter="grayscale(1) invert(1)";
        ctx.drawImage(src,486,434,144,45,0,0,432,135);
        return canvas.toDataURL().split(",")[1];
    })()"#,
        )
        .await;
    recognize(crop, "7")
        .await
        .into_iter()
        .find(|w| w.text.trim_matches(|c: char| !c.is_alphabetic()) == "password")
        .map(|w| Word {
            text: w.text,
            x: 486 + w.x * 2 / 3,
            y: 434 + w.y * 2 / 3,
        })
}

pub(super) async fn before_disconnect(cdp: &mut Cdp, tab: &str) {
    cdp.call(
        Some(tab),
        "Emulation.setDeviceMetricsOverride",
        json!({
            "width":1600,"height":1200,"deviceScaleFactor":1,"mobile":false
        }),
    )
    .await;
    assert_eq!(
        cdp.eval(
            tab,
            "document.activeElement?.id === 'desktop-alpha-frame' && document.hasFocus()"
        )
        .await,
        true
    );
    press(cdp, tab, "Escape").await;
    let words = wait_for(
        cdp,
        tab,
        15,
        |w| contains(w, ACCOUNT),
        "disposable Windows account",
    )
    .await;
    if !words
        .iter()
        .any(|w| w.text == ACCOUNT && (480..800).contains(&w.x))
    {
        let tile = words
            .iter()
            .find(|w| w.text == ACCOUNT && w.x < 360 && w.y > 400)
            .expect("disposable account tile");
        click(cdp, tab, tile).await;
        println!("Selected the disposable account with a browser pointer click.");
    }
    let mut prompt = None;
    let mut identified = false;
    for _ in 0..5 {
        sleep(Duration::from_millis(950)).await;
        let words = observe(cdp, tab).await;
        let centered = words
            .iter()
            .any(|w| w.text == ACCOUNT && (480..800).contains(&w.x));
        let field = words.into_iter().find(|w| {
            w.text.trim_matches(|c: char| !c.is_alphabetic()) == "password"
                && (425..840).contains(&w.x)
                && (420..540).contains(&w.y)
        });
        identified = centered || selected_user(cdp, tab).await;
        let field = if identified && field.is_none() {
            password_label(cdp, tab).await
        } else {
            field
        };
        if identified && field.is_some() {
            prompt = field;
            break;
        }
        println!("Sign-in verification. Disposable heading matched = {identified}. Password label matched = {}",field.is_some());
    }
    assert!(
        identified,
        "refusing input until the selected account matches"
    );
    let prompt = prompt.as_ref().expect("password field missing");
    click(cdp, tab, prompt).await;
    assert!(
        selected_user(cdp, tab).await,
        "account changed before sign-in"
    );
    let path = "/check/private/password";
    let metadata = std::fs::symlink_metadata(path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert!(metadata.is_file() && metadata.permissions().mode() & 0o077 == 0);
    let mut password = std::fs::read(path).expect("private lab handoff missing");
    assert_eq!(password.len(), 25);
    type_text(
        cdp,
        tab,
        std::str::from_utf8(&password).expect("expected US keyboard fixture"),
    )
    .await;
    password.fill(0);
    press(cdp, tab, "Enter").await;
    println!("Submitted the disposable account on the verified sign-in screen.");
    wait_for(
        cdp,
        tab,
        150,
        |w| {
            assert!(
                !contains(w, "incorrect"),
                "Windows refused sign-in. No retry."
            );
            contains(w, "recycle") || contains(w, "search")
        },
        "signed-in Windows desktop",
    )
    .await;
    println!("Observed the signed-in desktop in the browser.");
    // Time the first substantial change near the Run dialog. This measures
    // browser input to canvas update, including VM and decoder scheduling.
    // A separate text check below verifies that the dialog actually appeared.
    assert_eq!(
        cdp.eval(
            tab,
            r#"(() => {
        const src=document.getElementById('desktop-alpha-frame');
        const sample=document.createElement('canvas');
        sample.width=160;
        sample.height=100;
        const ctx=sample.getContext('2d',{willReadFrequently:true});
        function pixels(){
            ctx.drawImage(src,0,400,640,400,0,0,160,100);
            return ctx.getImageData(0,0,160,100).data;
        }
        const onKey = event => {
            if(event.code !== 'KeyR') return;
            src.removeEventListener('keydown',onKey,true);
            const start=performance.now();
            const prior=pixels();
            const observer=new MutationObserver(() => {
                const next=pixels();
                let changed=0;
                for(let i=0;i<next.length;i+=4) {
                    if(Math.abs(next[i+1]-prior[i+1]) > 30) changed++;
                }
                if(changed >= 400){
                    window.runChangeMs=Math.round(performance.now()-start);
                    observer.disconnect();
                }
            });
            observer.observe(src,{attributes:true,attributeFilter:['data-frames']});
            setTimeout(()=>observer.disconnect(),12000);
        };
        src.addEventListener('keydown',onKey,true);
        return document.activeElement === src;
    })()"#
        )
        .await,
        true
    );
    edge(cdp, tab, "MetaLeft", true).await;
    press(cdp, tab, "KeyR").await;
    edge(cdp, tab, "MetaLeft", false).await;
    wait_for(
        cdp,
        tab,
        12,
        |w| contains(w, "open") && contains(w, "run"),
        "Windows Run dialog",
    )
    .await;
    if let Some(ms) = cdp.eval(tab, "window.runChangeMs").await.as_u64() {
        println!("Run shortcut to first substantial canvas change in {ms} ms");
    }
    type_text(cdp, tab, "notepad").await;
    press(cdp, tab, "Enter").await;
    wait_for(
        cdp,
        tab,
        30,
        |w| {
            contains(w, "file")
                && contains(w, "edit")
                && (contains(w, "notepad") || contains(w, "untitled"))
        },
        "Notepad window",
    )
    .await;
    // Windows 11 may restore tabs on launch. Start a fresh unsaved note.
    edge(cdp, tab, "ControlLeft", true).await;
    press(cdp, tab, "KeyN").await;
    edge(cdp, tab, "ControlLeft", false).await;
    wait_for(
        cdp,
        tab,
        10,
        |w| contains(w, "untitled") && contains(w, "edit"),
        "fresh Notepad tab",
    )
    .await;
    type_text(cdp, tab, SENTENCE).await;
    verify_note(cdp, tab).await;
    println!("Notepad sentence verified on the first connection.");
    sleep(Duration::from_secs(3)).await;
}

// Measure the actual selection and deselection of a word on the rendered
// Notepad line. Restrict the sample to the word so that clocks, caret blinks
// and unrelated animation cannot qualify as feedback.
async fn selection_response(cdp: &mut Cdp, tab: &str, word: &Word) {
    assert_eq!(
        cdp.eval(
            tab,
            &format!(
                r#"(() => {{
        const canvas=document.querySelector('#desktop-alpha-frame');
        canvas.focus({{preventScroll:true}});
        const ctx=canvas.getContext('2d');
        const pixels=()=>ctx.getImageData({}-16,{}-4,32,8).data;
        window.sampleSelection=code=>{{
            const listener=event=>{{
                if(event.code!==code) return;
                canvas.removeEventListener('keydown',listener,true);
                const start=performance.now();
                const before=pixels();
                window.selectionResult=new Promise(resolve=>{{
                    const observer=new MutationObserver(()=>{{
                        const after=pixels();
                        let changed=0;
                        for(let i=0;i<before.length;i+=4){{
                            if(Math.abs(after[i]-before[i])+Math.abs(after[i+1]-before[i+1])
                                +Math.abs(after[i+2]-before[i+2])>80) changed++;
                        }}
                        if(changed>96){{
                            observer.disconnect();
                            clearTimeout(timer);
                            resolve(Math.round(performance.now()-start));
                        }}
                    }});
                    observer.observe(canvas,{{attributes:true,attributeFilter:['data-frames']}});
                    const timer=setTimeout(()=>{{observer.disconnect(); resolve(null);}},3000);
                }});
            }};
            window.selectionResult=null;
            canvas.addEventListener('keydown',listener,true);
        }};
        return document.activeElement===canvas && document.hasFocus();
    }})()"#,
                word.x, word.y
            )
        )
        .await,
        true
    );
    let mut timings = Vec::new();
    for _ in 0..10 {
        for code in ["KeyA", "ArrowRight"] {
            sleep(Duration::from_millis(120)).await;
            cdp.eval(tab, &format!("window.sampleSelection('{code}')"))
                .await;
            if code == "KeyA" {
                edge(cdp, tab, "ControlLeft", true).await;
            }
            press(cdp, tab, code).await;
            if code == "KeyA" {
                edge(cdp, tab, "ControlLeft", false).await;
            }
            let ms = cdp.eval(tab, "window.selectionResult").await;
            timings.push(ms.as_u64().expect("missing Notepad selection change"));
        }
    }
    timings.sort_unstable();
    println!(
        "Notepad selection response over 20 changes in ms. Median {} p95 {} maximum {}",
        (timings[9] + timings[10]) / 2,
        timings[18],
        timings[19]
    );
}

pub(super) async fn after_reconnect(cdp: &mut Cdp, tab: &str) {
    let words = verify_note(cdp, tab).await;
    println!("Notepad sentence verified before any keyboard input on reconnect.");
    sleep(Duration::from_secs(1)).await;
    let word = words
        .iter()
        .rev()
        .find(|w| w.text == "factory")
        .expect("sample word in note");
    selection_response(cdp, tab, word).await;
    verify_note(cdp, tab).await;
}
