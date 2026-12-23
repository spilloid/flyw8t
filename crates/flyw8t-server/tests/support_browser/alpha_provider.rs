//! Test-only adapter to the fixed lab console helper.

use flyw8t_server::desktop_alpha::{Input, Provider, Stream};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{self, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const WIDTH: u16 = 1280;
const HEIGHT: u16 = 800;
const MAX_FRAME: usize = 2 * 1024 * 1024;
const PIPE_TIMEOUT: Duration = Duration::from_secs(1);
const EXIT_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct VmProvider;

impl Provider for VmProvider {
    fn start(&self, control: bool) -> anyhow::Result<Stream> {
        let mut child = Command::new("/check/bin/console")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().expect("piped console stdin");
        let stdout = child.stdout.take().expect("piped console stdout");
        let (frames, frame_rx) = mpsc::channel(3);
        let (input, input_rx) = mpsc::channel(32);
        let (complete, done) = oneshot::channel();
        let stop = CancellationToken::new();
        let reader = tokio::spawn(relay_frames(stdout, frames, stop.clone()));
        let shutdown = stop.clone();
        tokio::spawn(async move {
            let clean = run_console(child, stdin, input_rx, shutdown, control).await;
            let mut reader = reader;
            if !matches!(timeout(PIPE_TIMEOUT, &mut reader).await, Ok(Ok(()))) {
                reader.abort();
            } else if clean {
                let _ = complete.send(());
            }
        });
        Ok(Stream {
            frames: frame_rx,
            input,
            stop,
            done,
        })
    }
}

async fn relay_frames(
    mut stdout: ChildStdout,
    frames: mpsc::Sender<Vec<u8>>,
    stop: CancellationToken,
) {
    while !stop.is_cancelled() {
        let Ok(length) = stdout.read_u32().await else {
            break;
        };
        let length = length as usize;
        if !(1..=MAX_FRAME).contains(&length) {
            break;
        }
        let mut frame = vec![0; length];
        if stdout.read_exact(&mut frame).await.is_err()
            || !(frame.starts_with(&[0, 0, 1]) || frame.starts_with(&[0, 0, 0, 1]))
        {
            break;
        }
        let sent = tokio::select! {
            biased;
            _ = stop.cancelled() => false,
            result = timeout(PIPE_TIMEOUT, frames.send(frame)) => matches!(result, Ok(Ok(()))),
        };
        if !sent {
            break;
        }
    }

    stop.cancel();
    drop(frames);
    // Free the helper's stdout pipe so it can process any pending releases and the shutdown fence.
    let _ = io::copy(&mut stdout, &mut io::sink()).await;
}

async fn run_console(
    mut child: Child,
    mut stdin: ChildStdin,
    mut incoming: mpsc::Receiver<Input>,
    stop: CancellationToken,
    control: bool,
) -> bool {
    let mut held = HeldInput::default();
    let mut writable = true;
    loop {
        let input = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            input = incoming.recv() => input,
        };
        let Some(input) = input else { break };
        if matches!(input, Input::Stop) {
            break;
        }
        if control && !write_records(&mut stdin, held.apply(input)).await {
            writable = false;
            break;
        }
    }

    stop.cancel();
    let fenced = writable
        && write_records(&mut stdin, held.release().into_iter().chain([Record::STOP])).await;
    drop(stdin);
    let Ok(Ok(status)) = timeout(EXIT_TIMEOUT, child.wait()).await else {
        // kill_on_drop also covers cancellation or a stuck helper.
        return false;
    };
    match status.code() {
        Some(0) => fenced,
        Some(2..=4) => true,
        _ => false,
    }
}

async fn write_records(stdin: &mut ChildStdin, records: impl IntoIterator<Item = Record>) -> bool {
    for record in records {
        let bytes = record.bytes();
        // A short write leaves the command boundary unknown. Never append another record to it.
        if !matches!(timeout(PIPE_TIMEOUT, stdin.write(&bytes)).await, Ok(Ok(5))) {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record(u8, u32);

impl Record {
    const STOP: Self = Self(0xff, 0);

    fn key(keysym: u32, down: bool) -> Self {
        Self(u8::from(down), keysym)
    }

    fn pointer(position: u32, buttons: u8) -> Self {
        Self(0x80 | buttons, position)
    }

    fn bytes(self) -> [u8; 5] {
        let [a, b, c, d] = self.1.to_be_bytes();
        [self.0, a, b, c, d]
    }
}

#[derive(Default)]
struct HeldInput {
    keys: BTreeMap<u32, u32>,
    position: u32,
    buttons: u8,
}

impl HeldInput {
    fn apply(&mut self, input: Input) -> Vec<Record> {
        match input {
            Input::Key { code, down } => {
                let Some(keysym) = keysym(&code) else {
                    return Vec::new();
                };
                // RFB sends the resulting keysym. Keep the down symbol paired
                // with its physical key even if Shift is released first.
                let symbol = if down {
                    let shift = self.keys.contains_key(&0xffe1) || self.keys.contains_key(&0xffe2);
                    *self.keys.entry(keysym).or_insert_with(|| {
                        if shift {
                            shifted(keysym)
                        } else {
                            keysym
                        }
                    })
                } else if let Some(symbol) = self.keys.remove(&keysym) {
                    symbol
                } else {
                    return Vec::new();
                };
                vec![Record::key(symbol, down)]
            }
            Input::Pointer { x, y, buttons } => {
                self.position = (u32::from(x.min(WIDTH - 1)) << 16) | u32::from(y.min(HEIGHT - 1));
                // DOM left/right/middle is 1/2/4 and RFB assigns 1/4/2.
                self.buttons = (buttons & 1) | ((buttons & 2) << 1) | ((buttons & 4) >> 1);
                vec![Record::pointer(self.position, self.buttons)]
            }
            Input::Wheel { delta } => {
                let wheel = if delta > 0 { 8 } else { 16 };
                let pair = [
                    Record::pointer(self.position, self.buttons | wheel),
                    Record::pointer(self.position, self.buttons),
                ];
                (0..delta.unsigned_abs().min(8))
                    .flat_map(|_| pair)
                    .collect()
            }
            Input::Release => self.release(),
            Input::Stop => Vec::new(),
        }
    }

    fn release(&mut self) -> Vec<Record> {
        let mut releases: Vec<_> = std::mem::take(&mut self.keys)
            .into_values()
            .map(|keysym| Record::key(keysym, false))
            .collect();
        if std::mem::take(&mut self.buttons) != 0 {
            releases.push(Record::pointer(self.position, 0));
        }
        releases
    }
}

fn shifted(key: u32) -> u32 {
    let Ok(byte) = u8::try_from(key) else {
        return key;
    };
    const BASE: &[u8] = b"1234567890-=[]\\;',./`";
    const SHIFT: &[u8] = b"!@#$%^&*()_+{}|:\"<>?~";
    match BASE.iter().position(|&b| b == byte) {
        Some(index) => SHIFT[index].into(),
        None => byte.to_ascii_uppercase().into(),
    }
}

fn keysym(code: &str) -> Option<u32> {
    let symbol = match code.as_bytes() {
        [b'K', b'e', b'y', letter @ b'A'..=b'Z'] => u32::from(letter.to_ascii_lowercase()),
        [b'D', b'i', b'g', b'i', b't', digit @ b'0'..=b'9'] => u32::from(*digit),
        [b'N', b'u', b'm', b'p', b'a', b'd', digit @ b'0'..=b'9'] => {
            0xffb0 + u32::from(*digit - b'0')
        }
        [b'F', digit @ b'1'..=b'9'] => 0xffbe + u32::from(*digit - b'1'),
        [b'F', b'1', digit @ b'0'..=b'2'] => 0xffc7 + u32::from(*digit - b'0'),
        _ => match code {
            "Backquote" => 0x60,
            "Minus" => 0x2d,
            "Equal" => 0x3d,
            "BracketLeft" => 0x5b,
            "BracketRight" => 0x5d,
            "Backslash" => 0x5c,
            "Semicolon" => 0x3b,
            "Quote" => 0x27,
            "Comma" => 0x2c,
            "Period" => 0x2e,
            "Slash" => 0x2f,
            "Space" => 0x20,
            "Enter" => 0xff0d,
            "Tab" => 0xff09,
            "Backspace" => 0xff08,
            "Escape" => 0xff1b,
            "CapsLock" => 0xffe5,
            "ShiftLeft" => 0xffe1,
            "ShiftRight" => 0xffe2,
            "ControlLeft" => 0xffe3,
            "ControlRight" => 0xffe4,
            "AltLeft" => 0xffe9,
            "AltRight" => 0xffea,
            "MetaLeft" => 0xffeb,
            "MetaRight" => 0xffec,
            "ContextMenu" => 0xff67,
            "Insert" => 0xff63,
            "Delete" => 0xffff,
            "Home" => 0xff50,
            "End" => 0xff57,
            "PageUp" => 0xff55,
            "PageDown" => 0xff56,
            "ArrowLeft" => 0xff51,
            "ArrowRight" => 0xff53,
            "ArrowUp" => 0xff52,
            "ArrowDown" => 0xff54,
            "PrintScreen" => 0xff61,
            "ScrollLock" => 0xff14,
            "Pause" => 0xff13,
            "NumLock" => 0xff7f,
            "NumpadAdd" => 0xffab,
            "NumpadSubtract" => 0xffad,
            "NumpadMultiply" => 0xffaa,
            "NumpadDivide" => 0xffaf,
            "NumpadDecimal" => 0xffae,
            "NumpadEnter" => 0xff8d,
            _ => return None,
        },
    };
    Some(symbol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shifted_symbols_keep_their_original_releases() {
        let mut held = HeldInput::default();
        let key = |code: &str, down| Input::Key {
            code: code.into(),
            down,
        };
        held.apply(key("ShiftLeft", true));
        assert_eq!(held.apply(key("KeyF", true)), [Record::key(70, true)]);
        assert_eq!(held.apply(key("Digit2", true)), [Record::key(64, true)]);
        held.apply(key("ShiftLeft", false));
        assert_eq!(held.apply(key("Digit2", false)), [Record::key(64, false)]);
        assert_eq!(held.release(), [Record::key(70, false)]);
        assert_eq!(shifted(b'/' as u32), b'?' as u32);
    }

    #[test]
    fn physical_us_keys_encode_as_x11_keysyms() {
        assert_eq!(keysym("KeyZ"), Some(u32::from(b'z')));
        assert_eq!(keysym("Digit0"), Some(u32::from(b'0')));
        assert_eq!(keysym("ShiftRight"), Some(0xffe2));
        assert_eq!(keysym("F12"), Some(0xffc9));
        assert_eq!(keysym("Numpad0"), Some(0xffb0));
        assert_eq!(keysym("Unidentified"), None);
        assert_eq!(Record::key(0xff1b, true).bytes(), [1, 0, 0, 0xff, 0x1b]);
    }

    #[test]
    fn wheel_and_release_preserve_or_clear_the_held_button_mask() {
        let mut held = HeldInput::default();
        let _ = held.apply(Input::Key {
            code: "KeyA".into(),
            down: true,
        });
        let position = (1279 << 16) | 799;
        assert_eq!(
            held.apply(Input::Pointer {
                x: u16::MAX,
                y: u16::MAX,
                buttons: 2
            }),
            [Record(0x84, position)]
        );
        assert_eq!(
            held.apply(Input::Wheel { delta: 1 }),
            [Record(0x8c, position), Record(0x84, position)]
        );
        let down = held.apply(Input::Wheel { delta: i16::MIN });
        assert_eq!(down.len(), 16);
        assert_eq!(down[..2], [Record(0x94, position), Record(0x84, position)]);
        assert_eq!(
            held.apply(Input::Release),
            [Record(0, u32::from(b'a')), Record(0x80, position)]
        );
        assert!(held.release().is_empty());
        assert_eq!(Record::STOP.bytes(), [0xff, 0, 0, 0, 0]);
    }
}
