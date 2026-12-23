//! The default probe reports dimensions only. The opt-in lab build can seal one VM frame.

#[cfg(any(windows, test))]
mod frame_result;
#[cfg(all(windows, feature = "desktop-pilot"))]
mod pilot;
#[cfg(windows)]
mod windows_probe;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    #[cfg(feature = "desktop-pilot")]
    let mut recipient = None;
    #[cfg(feature = "desktop-pilot")]
    let mut escape = false;
    let supervisor = match args.next() {
        #[cfg(feature = "desktop-pilot")]
        Some(flag) if flag == "--lab-frame" => {
            recipient = Some(pilot::Recipient::parse(
                args.next(),
                args.next(),
                args.next(),
            )?);
            escape = match args.next() {
                None => false,
                Some(flag) if flag == "--escape-once" => true,
                _ => return Err("unsupported lab action".into()),
            };
            if args.next().is_some() {
                return Err("unsupported arguments".into());
            }
            true
        }
        None => false,
        Some(flag) if flag == "--report-dimensions" && args.next().is_none() => true,
        _ => return Err("unsupported probe arguments".into()),
    };
    let mut stage = frame_result::Stage::Desktop;
    let (width, height) = match windows_probe::observe_frame(
        &mut stage,
        #[cfg(feature = "desktop-pilot")]
        recipient.as_mut(),
        #[cfg(feature = "desktop-pilot")]
        escape,
    ) {
        Ok(size) => size,
        Err(error) if supervisor => {
            let hresult = error
                .downcast_ref::<windows::core::Error>()
                .map(|e| e.code().0);
            std::process::exit(stage.failure(hresult) as i32);
        }
        Err(error) => return Err(error),
    };
    #[cfg(feature = "desktop-pilot")]
    if let Some(recipient) = recipient {
        recipient.publish()?;
    }
    if supervisor {
        let code = frame_result::encode(width, height)
            .ok_or("the acquired frame exceeds the diagnostic dimension range")?;
        debug_assert_eq!(frame_result::decode(code), Some((width, height)));
        std::process::exit(code as i32);
    }
    println!("The active Windows secure desktop returned a {width}x{height} DXGI frame.");
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("This probe requires Windows.");
    std::process::exit(1);
}
