//! VM acceptance only. Encrypt before crossing the Windows session boundary.
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    aead, agreement, digest,
    rand::{SecureRandom, SystemRandom},
};
use std::{ffi::OsString, io::Write};
use windows::Win32::Graphics::{Direct3D11::*, Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub struct Recipient {
    id: String,
    sequence: u8,
    peer: Vec<u8>,
    sealed: Option<Vec<u8>>,
}

impl Recipient {
    pub fn parse(
        id: Option<OsString>,
        peer: Option<OsString>,
        sequence: Option<OsString>,
    ) -> Result<Self> {
        let sequence = sequence
            .and_then(|s| s.into_string().ok())
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|s| *s < 8)
            .ok_or("invalid sequence")?;
        let id = id.and_then(|s| s.into_string().ok()).ok_or("missing id")?;
        let peer = STANDARD.decode(
            peer.and_then(|s| s.into_string().ok())
                .ok_or("missing peer")?,
        )?;
        if id.len() != 32
            || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || peer.len() != 65
            || peer[0] != 4
        {
            return Err("invalid lab recipient".into());
        }
        Ok(Self {
            id,
            sequence,
            peer,
            sealed: None,
        })
    }

    pub fn after_first(&self) -> bool {
        self.sequence > 0
    }

    pub fn seal(
        &mut self,
        device: &ID3D11Device,
        context: &ID3D11DeviceContext,
        texture: &ID3D11Texture2D,
        mut desc: D3D11_TEXTURE2D_DESC,
    ) -> Result<()> {
        let rng = SystemRandom::new();
        let private = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
            .map_err(|_| "rng")?;
        let public = private.compute_public_key().map_err(|_| "public key")?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &self.peer);
        let key = agreement::agree_ephemeral(private, &peer, |secret| {
            aead::UnboundKey::new(
                &aead::AES_256_GCM,
                digest::digest(&digest::SHA256, secret).as_ref(),
            )
        })
        .map_err(|_| "invalid peer")?
        .map_err(|_| "key")?;
        let mut nonce = [0; 12];
        rng.fill(&mut nonce).map_err(|_| "rng")?;
        // This fixture is deliberately limited to the lab's 1280x800 display.
        if (desc.Width, desc.Height) != (1280, 800)
            || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
            || desc.ArraySize != 1
            || desc.MipLevels != 1
            || desc.SampleDesc.Count != 1
        {
            return Err("unexpected VM display".into());
        }
        desc.Usage = D3D11_USAGE_STAGING;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.BindFlags = 0;
        desc.MiscFlags = 0;
        let mut staging = None;
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        let mut data = Vec::with_capacity(8 + 640 * 400 + 16);
        data.extend(640u32.to_le_bytes());
        data.extend(400u32.to_le_bytes());
        // SAFETY: staging matches the acquired BGRA source. Only map after the
        // copy. Sample within each checked row, and unmap before release.
        unsafe {
            device.CreateTexture2D(&desc, None, Some(&mut staging))?;
            let staging = staging.ok_or("no staging texture")?;
            context.CopyResource(&staging, texture);
            context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            if mapped.pData.is_null() || !(5120..=65536).contains(&mapped.RowPitch) {
                context.Unmap(&staging, 0);
                return Err("unexpected stride".into());
            }
            for y in (0..800).step_by(2) {
                let row = std::slice::from_raw_parts(
                    mapped.pData.cast::<u8>().add(y * mapped.RowPitch as usize),
                    5120,
                );
                for pixel in row.as_chunks::<8>().0 {
                    data.push(
                        ((29 * pixel[0] as u32 + 150 * pixel[1] as u32 + 77 * pixel[2] as u32) >> 8)
                            as u8,
                    );
                }
            }
            context.Unmap(&staging, 0);
        }
        data.push(self.sequence);
        aead::LessSafeKey::new(key)
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::empty(),
                &mut data,
            )
            .map_err(|_| "seal")?;
        let mut bytes = public.as_ref().to_vec();
        bytes.extend(nonce);
        bytes.extend(data);
        self.sealed = Some(bytes);
        Ok(())
    }

    pub fn publish(self) -> Result<()> {
        let bytes = self.sealed.ok_or("no frame")?;
        let mut output = std::fs::File::create_new(format!("{}.sealed", self.id))?;
        output.write_all(&bytes)?;
        Ok(())
    }
}

/// The only gesture the VM acceptance worker supports. Never accept key codes,
/// text, coordinates or a duration from the viewer.
pub fn escape_once() -> Result<()> {
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    let event = |flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VK_ESCAPE,
                dwFlags: flags,
                ..Default::default()
            },
        },
    };
    let pair = [event(KEYBD_EVENT_FLAGS(0)), event(KEYEVENTF_KEYUP)];
    let size = std::mem::size_of::<INPUT>() as i32;
    // SAFETY: both records are initialized and live for the synchronous call.
    unsafe {
        for key in [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN, VK_ESCAPE] {
            if GetAsyncKeyState(key.0 as i32) < 0 {
                return Err("local key held".into());
            }
        }
        match SendInput(&pair, size) {
            2 => Ok(()),
            1 => {
                let _ = SendInput(&pair[1..], size);
                Err("partial gesture".into())
            }
            _ => Err("gesture declined".into()),
        }
    }
}
