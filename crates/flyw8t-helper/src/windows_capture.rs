//! Windows Graphics Capture acquisition of the exact locally approved window.

#[cfg(test)]
use super::windows::Open;
use super::{capture_layout::BgraLayout, windows_surface::Surface};
use anyhow::{ensure, Context, Result};
#[cfg(test)]
use flyw8t_helper::ConsentRequest;
use std::cell::Cell;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows::core::{factory, IInspectable, Interface};
use windows::Foundation::TypedEventHandler;
use windows::Graphics::Capture::{
    Direct3D11CaptureFrame, Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::{Direct3D11::IDirect3DDevice, DirectXPixelFormat};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};

#[cfg(test)]
const FIXTURE_MARKER_BGR: [u8; 3] = [208, 168, 32];
#[cfg(test)]
const FIXTURE_MARKER_PIXELS: usize = 1024;

pub(super) struct CaptureConsent {
    selected: Arc<Surface>,
    active: Cell<bool>,
}

impl CaptureConsent {
    pub(super) fn new(selected: Arc<Surface>) -> Self {
        Self {
            selected,
            active: Cell::new(true),
        }
    }

    #[cfg(test)]
    fn ask() -> Result<Self> {
        let selected = Surface::foreground().context("no eligible foreground window")?;
        let request = ConsentRequest {
            technician_name: "Local capture fixture".into(),
            technician_email: "capture-test@example.test".into(),
            organization: String::new(),
            server_host: "localhost".into(),
            control: false,
        };
        let (window, executable) = selected.label();
        ensure!(
            window.starts_with("Flyw8t local capture fixture"),
            "the synthetic capture fixture is not the foreground window"
        );
        let (title, text) = request.dialog_for_window(window, executable);
        let text = format!("This test captures one local image in memory.\n\n{text}");
        ensure!(
            Open::default().ask_yes_no(&title, &text),
            "capture declined"
        );
        ensure!(
            selected.wait_for_focus(),
            "the selected window did not regain focus after consent"
        );
        let grant = Self::new(Arc::new(selected));
        grant.current_window()?;
        Ok(grant)
    }

    pub(super) fn current_window(&self) -> Result<HWND> {
        ensure!(self.active.get(), "capture consent ended");
        let raw = self
            .selected
            .capture_handle()
            .context("approved window lost its context")?;
        let hwnd = HWND(raw as *mut _);
        let mut cloaked = 0_u32;
        // The approved foreground handle was checked above; the output points to one DWORD.
        unsafe {
            DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, (&mut cloaked as *mut u32).cast(), 4)?
        };
        ensure!(cloaked == 0, "approved window became invisible");
        Ok(hwnd)
    }
}

/// Owns the calling thread's WinRT initialization for the lifetime of the graphics objects.
struct Apartment(PhantomData<Rc<()>>);

impl Apartment {
    fn enter() -> Result<Self> {
        // A successful call is balanced on this thread by Drop.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
        Ok(Self(PhantomData))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { RoUninitialize() };
    }
}

pub(super) struct WindowFrames<'a> {
    grant: &'a CaptureConsent,
    pipeline: Option<FramePipeline>,
    _apartment: Apartment,
}

impl<'a> WindowFrames<'a> {
    pub(super) fn start(grant: &'a CaptureConsent) -> Result<Self> {
        let hwnd = grant.current_window()?;
        let apartment = Apartment::enter()?;
        ensure!(
            GraphicsCaptureSession::IsSupported()?,
            "Windows capture is unavailable"
        );
        let pipeline = FramePipeline::new(hwnd)?;
        grant.current_window()?;
        pipeline.session.StartCapture()?;
        Ok(Self {
            grant,
            pipeline: Some(pipeline),
            _apartment: apartment,
        })
    }

    #[cfg(feature = "native-window-media")]
    pub(super) fn layout(&self) -> Result<BgraLayout> {
        Ok(self
            .pipeline
            .as_ref()
            .context("capture already stopped")?
            .layout)
    }

    pub(super) fn next(&mut self) -> Result<Option<Vec<u8>>> {
        let result = (|| {
            self.grant.current_window()?;
            let pipeline = self.pipeline.as_ref().context("capture already stopped")?;
            let pixels = pipeline.next(self.grant)?;
            self.grant.current_window()?;
            Ok(pixels)
        })();
        if result.is_err() {
            self.pipeline.take();
        }
        result
    }
}

struct FramePipeline {
    item: GraphicsCaptureItem,
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    item_closed: Arc<AtomicBool>,
    closed_token: i64,
    context: ID3D11DeviceContext,
    staging: ID3D11Texture2D,
    layout: BgraLayout,
}

impl FramePipeline {
    fn new(hwnd: HWND) -> Result<Self> {
        let interop = factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()?;
        // The grant supplies one HWND. This factory call never targets a monitor or a desktop.
        let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(hwnd)? };
        let size = item.Size()?;
        let layout = BgraLayout::new(size.Width, size.Height)?;
        let (device, context) = d3d_device()?;
        let dxgi: IDXGIDevice = device.cast()?;
        // The Direct3D device is owned here and stays valid for the WinRT projection.
        let runtime_device: IDirect3DDevice =
            unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi)? }.cast()?;
        let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &runtime_device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            2,
            size,
        )?;
        let session = pool.CreateCaptureSession(&item)?;
        session.SetIsCursorCaptureEnabled(false)?;
        let description = D3D11_TEXTURE2D_DESC {
            Width: layout.width,
            Height: layout.height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut staging = None;
        // The input descriptor and output slot remain valid throughout this synchronous call.
        unsafe { device.CreateTexture2D(&description, None, Some(&mut staging))? };
        let staging = staging.context("Direct3D returned no staging texture")?;
        let item_closed = Arc::new(AtomicBool::new(false));
        let closed = item_closed.clone();
        let handler = TypedEventHandler::<GraphicsCaptureItem, IInspectable>::new(move |_, _| {
            closed.store(true, Ordering::Release);
            Ok(())
        });
        let closed_token = item.Closed(&handler)?;
        Ok(Self {
            item,
            pool,
            session,
            item_closed,
            closed_token,
            context,
            staging,
            layout,
        })
    }

    fn next(&self, grant: &CaptureConsent) -> Result<Option<Vec<u8>>> {
        ensure!(
            !self.item_closed.load(Ordering::Acquire),
            "approved window closed"
        );
        let frame = match self.pool.TryGetNextFrame() {
            Ok(frame) => frame,
            // windows-rs projects the nullable WinRT result as its specific empty error.
            Err(error) if error.code() == windows::core::Error::empty().code() => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let pixels = self.copy_frame(&frame, grant);
        frame.Close()?;
        ensure!(
            !self.item_closed.load(Ordering::Acquire),
            "approved window closed"
        );
        pixels.map(Some)
    }

    fn copy_frame(
        &self,
        frame: &Direct3D11CaptureFrame,
        grant: &CaptureConsent,
    ) -> Result<Vec<u8>> {
        grant.current_window()?;
        let size = frame.ContentSize()?;
        ensure!(
            BgraLayout::new(size.Width, size.Height)? == self.layout,
            "approved window resized"
        );
        let access: IDirect3DDxgiInterfaceAccess = frame.Surface()?.cast()?;
        // The frame owns the surface and supports the documented D3D11 interop interface.
        let texture: ID3D11Texture2D = unsafe { access.GetInterface()? };
        let mut description = D3D11_TEXTURE2D_DESC::default();
        // GetDesc fills this descriptor for the still-owned texture.
        unsafe { texture.GetDesc(&mut description) };
        ensure!(
            description.Width == self.layout.width
                && description.Height == self.layout.height
                && description.MipLevels == 1
                && description.ArraySize == 1
                && description.SampleDesc.Count == 1
                && description.Format == DXGI_FORMAT_B8G8R8A8_UNORM,
            "capture surface does not match the approved layout"
        );
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // Both textures belong to the same owned device and use the same checked layout.
        unsafe {
            self.context.CopyResource(&self.staging, &texture);
            self.context
                .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        }
        let _map = MappedTexture {
            context: &self.context,
            texture: &self.staging,
        };
        grant.current_window()?;
        let source = NonNull::new(mapped.pData.cast::<u8>()).context("mapped image has no data")?;
        let mut pixels = Vec::with_capacity(self.layout.packed_bytes);
        for offset in self.layout.rows(mapped.RowPitch as usize)? {
            // The live map has `height` rows. Copy only initialized pixel bytes in each row.
            let row = unsafe {
                std::slice::from_raw_parts(source.as_ptr().add(offset), self.layout.row_bytes)
            };
            pixels.extend_from_slice(row);
        }
        Ok(pixels)
    }
}

impl Drop for FramePipeline {
    fn drop(&mut self) {
        let _ = self.session.Close();
        let _ = self.pool.Close();
        let _ = self.item.RemoveClosed(self.closed_token);
    }
}

struct MappedTexture<'a> {
    context: &'a ID3D11DeviceContext,
    texture: &'a ID3D11Texture2D,
}

impl Drop for MappedTexture<'_> {
    fn drop(&mut self) {
        // The helper creates this guard only after successfully mapping subresource zero.
        unsafe { self.context.Unmap(self.texture, 0) };
    }
}

fn d3d_device() -> Result<(ID3D11Device, ID3D11DeviceContext)> {
    let (mut device, mut context) = (None, None);
    // The device and context output slots are initialized and the chosen adapter is the default.
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            Default::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )?;
    }
    Ok((
        device.context("Direct3D device unavailable")?,
        context.context("Direct3D context unavailable")?,
    ))
}

#[test]
#[ignore = "requires a consenting Windows participant and a benign foreground fixture window"]
fn captures_one_consented_window_and_stops_on_local_revocation() -> Result<()> {
    use std::time::{Duration, Instant};
    ensure!(
        std::env::var("FLYW8T_LOCAL_CAPTURE_FIXTURE").as_deref() == Ok("1"),
        "set the explicit local fixture flag with a benign window in the foreground"
    );
    let grant = CaptureConsent::ask()?;
    let mut capture = WindowFrames::start(&grant)?;
    let expected = capture
        .pipeline
        .as_ref()
        .context("capture ended early")?
        .layout;
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut frames, mut exact, mut near, mut nonzero) = (0, 0, 0, 0);
    while Instant::now() < deadline {
        if let Some(frame) = capture.next()? {
            assert_eq!(frame.len(), expected.packed_bytes);
            let pixels = frame.as_chunks::<4>().0;
            frames += 1;
            exact = exact.max(
                pixels
                    .iter()
                    .filter(|pixel| pixel[..3] == FIXTURE_MARKER_BGR)
                    .count(),
            );
            if exact >= FIXTURE_MARKER_PIXELS {
                break;
            }
            near = near.max(
                pixels
                    .iter()
                    .filter(|pixel| {
                        pixel[0].abs_diff(208) <= 5
                            && pixel[1].abs_diff(168) <= 5
                            && pixel[2].abs_diff(32) <= 5
                    })
                    .count(),
            );
            nonzero = nonzero.max(
                pixels
                    .iter()
                    .filter(|pixel| pixel[..3] != [0, 0, 0])
                    .count(),
            );
        }
        std::thread::sleep(Duration::from_millis(16));
    }
    grant.active.set(false);
    assert!(capture.next().is_err());
    assert!(capture.pipeline.is_none());
    eprintln!(
        "{}x{}: {frames} frames, {exact} marker pixels, {near} near-marker pixels.",
        expected.width, expected.height
    );
    eprintln!(
        "{nonzero} nonzero-color pixels in frames without the marker. Revocation released capture."
    );
    ensure!(
        exact >= FIXTURE_MARKER_PIXELS,
        "the approved window's synthetic color marker is missing"
    );
    Ok(())
}

#[cfg(feature = "native-encoder-test")]
#[test]
#[ignore = "requires a consenting Windows participant and the synthetic foreground fixture"]
fn captures_and_encodes_one_consented_synthetic_window() -> Result<()> {
    use super::windows_encoder::Encoder;
    use std::time::{Duration, Instant};

    ensure!(
        std::env::var("FLYW8T_LOCAL_CAPTURE_ENCODE_FIXTURE").as_deref() == Ok("1"),
        "set the local capture-and-encode fixture flag with the synthetic window in the foreground"
    );
    let grant = CaptureConsent::ask()?;
    let mut capture = WindowFrames::start(&grant)?;
    let source = capture
        .pipeline
        .as_ref()
        .context("capture ended early")?
        .layout;
    let deadline = Instant::now() + Duration::from_secs(3);
    let (layout, pixels) = loop {
        ensure!(
            Instant::now() < deadline,
            "the synthetic marker was absent from the encoder crop"
        );
        if let Some(frame) = capture.next()? {
            let (layout, pixels) = source.crop_for_encoder(frame)?;
            let markers = pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|pixel| pixel[..3] == FIXTURE_MARKER_BGR)
                .take(FIXTURE_MARKER_PIXELS)
                .count();
            if markers == FIXTURE_MARKER_PIXELS {
                break (layout, pixels);
            }
        }
        std::thread::sleep(Duration::from_millis(16));
    };

    // Capture and the Media Foundation transform live on the same owning MTA thread.
    grant.current_window()?;
    let mut encoder = Encoder::new(layout)?;
    grant.current_window()?;
    let mut encoded = encoder.encode_bgra(&pixels)?;
    drop(pixels);
    grant.current_window()?;
    encoded.extend(encoder.finish()?);
    grant.current_window()?;
    ensure!(
        encoded.len() == 1 && encoded[0].keyframe,
        "expected exactly one H.264 IDR access unit"
    );
    let output_bytes = encoded[0].bytes.len();
    drop(encoded);

    grant.active.set(false);
    assert!(capture.next().is_err());
    assert!(capture.pipeline.is_none());
    println!(
        "Consented synthetic window {}x{} encoded as {}x{} H.264 IDR ({output_bytes} bytes). Revocation released capture.",
        source.width, source.height, layout.width, layout.height
    );
    Ok(())
}
