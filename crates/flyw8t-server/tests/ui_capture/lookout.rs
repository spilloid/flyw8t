//! Check the real sidebar independently of the animated device panorama.
use super::{json, Cdp, Value};
use base64::Engine;
use std::io::Cursor;

async fn bounds(cdp: &mut Cdp) -> Value {
    cdp.eval(r#"(() => {
        const home = document.querySelector('.console-brand[aria-label="flyw8t home"][href="/"]');
        const box = el => el.getBoundingClientRect().toJSON();
        return [box(home), box(home.querySelector('.fw-lookout')), box(home.querySelector('.fw-word'))];
    })()"#).await
}

async fn crop(cdp: &mut Cdp, layout: &Value) -> Vec<u8> {
    assert_eq!(&bounds(cdp).await, layout, "brand moved");
    let mark = &layout[1];
    let shot = cdp
        .call(
            "Page.captureScreenshot",
            json!({"format":"png", "clip":{
                "x":mark["x"], "y":mark["y"], "width":34, "height":34, "scale":1
            }}),
        )
        .await;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(shot["data"].as_str().unwrap())
        .unwrap();
    let mut reader = png::Decoder::new(Cursor::new(bytes)).read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!((info.width, info.height), (34, 34));
    pixels
}

async fn sample(cdp: &mut Cdp, layout: &Value, ms: u32) -> Vec<u8> {
    // Seek the browser's animation, avoiding a race with the capture clock.
    let pulse = cdp
        .eval(&format!(
            r#"(() => {{
        const a = document.getAnimations().filter(a => a.animationName === 'fw8-lookout-pulse');
        if (a.length !== 1) return false;
        a[0].pause();
        a[0].currentTime = {ms};
        const timing = a[0].effect.getTiming();
        return timing.duration === 3000 && timing.iterations === Infinity;
    }})()"#
        ))
        .await;
    assert_eq!(pulse, true);
    crop(cdp, layout).await
}

pub(super) async fn verify(cdp: &mut Cdp) {
    // Enter on the desktop at 1x, with reduced motion enabled.
    let layout = bounds(cdp).await;
    let mark = &layout[1];
    assert_eq!(mark["width"], 34);
    assert_eq!(mark["height"], 34);
    assert_eq!(
        layout[2]["left"].as_f64().unwrap() - mark["right"].as_f64().unwrap(),
        8.
    );
    cdp.call("Page.bringToFront", json!({})).await;
    cdp.eval("document.querySelector('.skip').focus()").await;
    for event in ["rawKeyDown", "keyUp"] {
        cdp.call(
            "Input.dispatchKeyEvent",
            json!({"type":event, "key":"Tab", "code":"Tab", "windowsVirtualKeyCode":9}),
        )
        .await;
    }
    let focused = cdp
        .eval(
            r#"(async () => {
        const home = document.activeElement;
        // Reduced motion still leaves a short CSS transition before the next paint.
        await Promise.all(home.getAnimations().filter(a => a instanceof CSSTransition).map(a => a.finished));
        const style = getComputedStyle(home);
        if (!home.matches('.console-brand:focus-visible')) return ['focus', home.tagName, home.className];
        if (style.outlineStyle === 'none' || parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth) > 0)
            return ['outline', style.outlineStyle, style.outlineOffset, style.outlineWidth];
        return true;
    })()"#,
        )
        .await;
    assert_eq!(focused, true, "home link keyboard focus");
    let folded = cdp
        .eval(
            r#"(() => {
        const toggle = document.querySelector('[data-console-rail]');
        toggle.click();
        const rail = document.querySelector('.console-sidebar').getBoundingClientRect();
        const mark = document.querySelector('.fw-lookout').getBoundingClientRect();
        const hidden = !document.querySelector('.fw-word').getClientRects().length;
        toggle.click();
        return hidden && Math.abs(mark.left + mark.width/2 - rail.left - rail.width/2) < 1;
    })()"#,
        )
        .await;
    assert_eq!(folded, true, "folded rail");
    let still = crop(cdp, &layout).await;
    tokio::time::sleep(std::time::Duration::from_millis(330)).await;
    assert!(still == crop(cdp, &layout).await, "reduced motion changed");
    assert_eq!(
        cdp.eval(
            "getComputedStyle(document.querySelector('.fw-lookout'), '::after').animationName"
        )
        .await,
        "none"
    );
    cdp.call(
        "Emulation.setEmulatedMedia",
        json!({"features":[
            {"name":"prefers-reduced-motion","value":"no-preference"},
            {"name":"prefers-color-scheme","value":"dark"}
        ]}),
    )
    .await;
    let rest = sample(cdp, &layout, 0).await;
    let peak = sample(cdp, &layout, 330).await;
    assert!(rest == still && rest == sample(cdp, &layout, 810).await);
    assert!(peak == sample(cdp, &layout, 3330).await);
    let channels = rest.len() / (34 * 34);
    let mut changes = 0;
    for (i, (a, b)) in rest
        .chunks_exact(channels)
        .zip(peak.chunks_exact(channels))
        .enumerate()
    {
        if a != b {
            assert!(
                (21..=25).contains(&(i % 34)) && i / 34 < 4,
                "pixel {i} outside beacon"
            );
            changes += 1;
        }
    }
    assert!(changes > 0, "beacon never lit");
    println!("Lookout: {changes} beacon pixels changed, none with reduced motion");
}
