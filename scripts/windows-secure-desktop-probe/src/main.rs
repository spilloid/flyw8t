//! Observe a DXGI frame on the active Windows sign-in desktop without reading its pixels.

#[cfg(windows)]
mod frame_result;
#[cfg(windows)]
mod windows_probe;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let supervisor = match args.next() {
        None => false,
        Some(flag) if flag == "--report-dimensions" && args.next().is_none() => true,
        _ => return Err("unsupported probe arguments".into()),
    };
    let (width, height) = windows_probe::observe_frame()?;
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
