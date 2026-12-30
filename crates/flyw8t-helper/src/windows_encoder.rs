//! Bounded Microsoft Media Foundation H.264 encoding for the approved window.

use super::encoder_formats::{
    AccessUnit, AnnexBOutput, Nv12Layout, MAX_ACCESS_UNIT_BYTES, MAX_SEQUENCE_HEADER_BYTES,
};
use anyhow::{ensure, Context, Result};
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::ptr;
use std::rc::Rc;
use windows::core::{Interface, GUID};
use windows::Win32::Foundation::E_INVALIDARG;
use windows::Win32::Media::MediaFoundation::{
    eAVEncH264VLevel3_1, eAVEncH264VProfile_Base, eAVEncH264VProfile_ConstrainedBase,
    CMSH264EncoderMFT, IMFMediaBuffer, IMFMediaType, IMFSample, IMFTransform,
    MFCreateAlignedMemoryBuffer, MFCreateMediaType, MFCreateSample, MFMediaType_Video,
    MFNominalRange_16_235, MFShutdown, MFStartup, MFVideoFormat_H264, MFVideoFormat_NV12,
    MFVideoInterlace_Progressive, MFVideoTransferMatrix_BT601, MFSTARTUP_NOSOCKET,
    MFT_INPUT_STREAM_INFO, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, MFT_MESSAGE_NOTIFY_END_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER, MFT_OUTPUT_DATA_BUFFER_INCOMPLETE,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MF_E_ATTRIBUTENOTFOUND, MF_E_INVALIDMEDIATYPE, MF_E_TRANSFORM_NEED_MORE_INPUT,
    MF_MT_ALL_SAMPLES_INDEPENDENT, MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE,
    MF_MT_FIXED_SIZE_SAMPLES, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE,
    MF_MT_MAJOR_TYPE, MF_MT_MPEG2_LEVEL, MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER,
    MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SAMPLE_SIZE, MF_MT_SUBTYPE, MF_MT_VIDEO_NOMINAL_RANGE,
    MF_MT_YUV_MATRIX, MF_VERSION,
};
use windows::Win32::Media::MediaFoundation::{
    IMFActivate, IMFMediaEventGenerator, METransformHaveOutput, METransformNeedInput, MFTEnumEx,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER,
    MFT_REGISTER_TYPE_INFO, MF_EVENT_FLAG_NO_WAIT, MF_E_NO_EVENTS_AVAILABLE, MF_LOW_LATENCY,
    MF_TRANSFORM_ASYNC_UNLOCK,
};
#[cfg(all(test, feature = "native-encoder-test"))]
use windows::Win32::Media::MediaFoundation::{
    MFT_MESSAGE_COMMAND_DRAIN, MFT_MESSAGE_NOTIFY_END_OF_STREAM,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

const FPS: u32 = 8;
const MAX_TRANSFORM_BUFFER: u32 = 4 * 1024 * 1024;
const MAX_TRANSFORM_SAMPLES: usize = 8;

struct MediaFoundation(PhantomData<Rc<()>>);

impl MediaFoundation {
    fn start() -> Result<Self> {
        // SAFETY: the encoder owns this thread's MTA initialization and balances it on Drop.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        // SAFETY: Media Foundation is started once on this initialized application thread.
        if let Err(error) = unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) } {
            unsafe { CoUninitialize() };
            return Err(error).context("Media Foundation startup failed");
        }
        Ok(Self(PhantomData))
    }
}

impl Drop for MediaFoundation {
    fn drop(&mut self) {
        // SAFETY: this thread successfully acquired both initializations.
        unsafe {
            let _ = MFShutdown();
            CoUninitialize();
        }
    }
}

/// Async hardware transforms issue one credit per input or output event.
/// Poll without blocking the input loop. Allow only a small pipeline before
/// falling back to software on a stalled or incompatible driver.
struct Hardware {
    activation: IMFActivate,
    events: IMFMediaEventGenerator,
    credits: usize,
    last_picture: std::time::Instant,
}

impl Drop for Hardware {
    fn drop(&mut self) {
        // SAFETY: this activation belongs to this encoder on the current MTA.
        unsafe {
            let _ = self.activation.ShutdownObject();
        }
    }
}

impl Hardware {
    fn open() -> Result<(IMFTransform, Self)> {
        let media = |subtype| MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: subtype,
        };
        let mut activations = ptr::null_mut();
        let mut count = 0;
        // SAFETY: both media descriptors and the two output slots are live.
        unsafe {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&media(MFVideoFormat_NV12)),
                Some(&media(MFVideoFormat_H264)),
                &mut activations,
                &mut count,
            )?;
        }
        ensure!(!activations.is_null(), "no hardware encoder");
        // SAFETY: enumeration transfers one reference per element and the
        // COM array. Release all entries and free the array before activation.
        let first = unsafe {
            let entries = std::slice::from_raw_parts_mut(activations, count as usize);
            let first = entries.iter().flatten().next().cloned();
            for entry in entries {
                drop(entry.take());
            }
            windows::Win32::System::Com::CoTaskMemFree(Some(activations.cast()));
            first.context("no hardware encoder")?
        };
        // SAFETY: activate a registered video encoder on the owning MTA.
        let transform: IMFTransform = unsafe { first.ActivateObject()? };
        let setup = || -> Result<IMFMediaEventGenerator> {
            // SAFETY: unlock asynchronous processing before configuring types.
            unsafe {
                let attributes = transform.GetAttributes()?;
                attributes.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)?;
                let _ = attributes.SetUINT32(&MF_LOW_LATENCY, 1);
            }
            Ok(transform.cast()?)
        };
        let events = setup().inspect_err(|_| unsafe {
            let _ = first.ShutdownObject();
        })?;
        Ok((
            transform,
            Self {
                activation: first,
                events,
                credits: 0,
                last_picture: std::time::Instant::now(),
            },
        ))
    }
}

pub(super) struct Encoder {
    hardware: Option<Hardware>,
    transform: IMFTransform,
    layout: Nv12Layout,
    output: AnnexBOutput,
    next_time: i64,
    duration: i64,
    _foundation: MediaFoundation,
}

impl Encoder {
    pub(super) fn new(layout: Nv12Layout) -> Result<Self> {
        Self::configured(layout, FPS, 1_000_000, false)
    }

    pub(super) fn interactive(layout: Nv12Layout) -> Result<Self> {
        Self::configured(layout, 24, 3_000_000, true).or_else(|_| Self::software(layout))
    }

    fn software(layout: Nv12Layout) -> Result<Self> {
        Self::configured(layout, 24, 3_000_000, false).or_else(|_| Self::new(layout))
    }

    fn configured(layout: Nv12Layout, fps: u32, bitrate: u32, accelerated: bool) -> Result<Self> {
        let foundation = MediaFoundation::start()?;
        let (transform, hardware) = if accelerated {
            let (transform, driver) = Hardware::open()?;
            (transform, Some(driver))
        } else {
            // SAFETY: activate the Microsoft software encoder on the owned MTA.
            let transform: IMFTransform =
                unsafe { CoCreateInstance(&CMSH264EncoderMFT, None, CLSCTX_INPROC_SERVER) }
                    .context("Microsoft H.264 Media Foundation encoder unavailable")?;
            (transform, None)
        };
        let output = video_type(layout, &MFVideoFormat_H264, fps)?;
        let input = video_type(layout, &MFVideoFormat_NV12, fps)?;
        // SAFETY: all media objects remain live, attributes use their documented value types,
        // and this Microsoft encoder exposes one input and one output at stream zero.
        unsafe {
            output.SetUINT32(&MF_MT_AVG_BITRATE, bitrate)?;
            output.SetUINT32(&MF_MT_MPEG2_LEVEL, eAVEncH264VLevel3_1.0 as u32)?;
            output.SetUINT32(
                &MF_MT_MPEG2_PROFILE,
                eAVEncH264VProfile_ConstrainedBase.0 as u32,
            )?;
            if let Err(error) = transform.SetOutputType(0, &output, 0) {
                if !matches!(error.code(), MF_E_INVALIDMEDIATYPE | E_INVALIDARG) {
                    return Err(error).context("configuring the H.264 output type");
                }
                // Some boxes advertise Baseline through the media type. Every resulting
                // SPS still has to satisfy the negotiated constrained-baseline profile.
                output.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)?;
                transform.SetOutputType(0, &output, 0)?;
            }
            input.SetUINT32(&MF_MT_DEFAULT_STRIDE, layout.width)?;
            input.SetUINT32(&MF_MT_SAMPLE_SIZE, layout.byte_len() as u32)?;
            input.SetUINT32(&MF_MT_FIXED_SIZE_SAMPLES, 1)?;
            input.SetUINT32(&MF_MT_ALL_SAMPLES_INDEPENDENT, 1)?;
            transform.SetInputType(0, &input, 0)?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
        }
        Ok(Self {
            hardware,
            transform,
            layout,
            output: AnnexBOutput::default(),
            next_time: 0,
            duration: 10_000_000 / i64::from(fps),
            _foundation: foundation,
        })
    }

    pub(super) fn encode_bgra(&mut self, bgra: &[u8]) -> Result<Vec<AccessUnit>> {
        let nv12 = self.layout.convert_bgra(bgra)?;
        match self.encode_nv12(&nv12) {
            Err(_) if self.hardware.is_some() => {
                tracing::warn!("Hardware video unavailable, switching to software H.264");
                // Reset the Annex B sequence too. The first software picture
                // must have its own SPS, PPS and IDR before it can be sent.
                *self = Self::software(self.layout)?;
                self.encode_nv12(&nv12)
            }
            result => result,
        }
    }

    fn poll_hardware(&mut self) -> Result<Vec<AccessUnit>> {
        let mut frames = Vec::new();
        for _ in 0..32 {
            let driver = self.hardware.as_mut().context("missing encoder events")?;
            // SAFETY: the event generator belongs to the active transform.
            let kind = unsafe {
                let event = match driver.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                    Ok(event) => event,
                    Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => break,
                    Err(e) => return Err(e.into()),
                };
                event.GetStatus()?.ok()?;
                event.GetType()?
            };
            if kind == METransformNeedInput.0 as u32 {
                driver.credits += 1;
                ensure!(
                    driver.credits <= MAX_TRANSFORM_SAMPLES,
                    "excess encoder input requests"
                );
            } else if kind == METransformHaveOutput.0 as u32 {
                let sample = self.output_sample()?.context("missing encoder output")?;
                if let Some(frame) = self.access_unit(&sample)? {
                    frames.push(frame);
                    break;
                }
            }
        }
        let driver = self.hardware.as_mut().context("missing encoder events")?;
        if !frames.is_empty() {
            driver.last_picture = std::time::Instant::now();
        }
        ensure!(
            driver.last_picture.elapsed() < std::time::Duration::from_millis(750),
            "encoder stalled"
        );
        Ok(frames)
    }

    fn encode_nv12(&mut self, nv12: &[u8]) -> Result<Vec<AccessUnit>> {
        self.layout.check(nv12)?;
        let pending = if self.hardware.is_some() {
            let frames = self.poll_hardware()?;
            let driver = self.hardware.as_mut().context("missing encoder events")?;
            if driver.credits == 0 {
                return Ok(frames);
            }
            driver.credits -= 1;
            Some(frames)
        } else {
            None
        };
        let time = self.next_time;
        let next = time
            .checked_add(self.duration)
            .context("encoder timestamp overflow")?;
        let mut info = MFT_INPUT_STREAM_INFO::default();
        // SAFETY: stream zero is configured and info is a writable SDK descriptor.
        unsafe { self.transform.GetInputStreamInfo(0, &mut info)? };
        ensure!(
            info.cbSize as usize <= nv12.len() && info.cbAlignment <= 65_535,
            "H.264 input buffer request does not match the bounded NV12 layout"
        );
        // SAFETY: size is bounded by Nv12Layout and sample initialization occurs before input.
        let buffer = unsafe { MFCreateAlignedMemoryBuffer(nv12.len() as u32, info.cbAlignment)? };
        {
            let locked = LockedBuffer::new(&buffer)?;
            ensure!(
                nv12.len() <= locked.capacity,
                "encoder input buffer is shorter than requested"
            );
            // SAFETY: the destination is writable for the checked length and independent of nv12.
            unsafe { ptr::copy_nonoverlapping(nv12.as_ptr(), locked.data, nv12.len()) };
        }
        // SAFETY: exactly the announced bytes were initialized before locking was released.
        unsafe {
            buffer.SetCurrentLength(nv12.len() as u32)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(time)?;
            sample.SetSampleDuration(self.duration)?;
            self.transform.ProcessInput(0, &sample, 0)?;
        }
        self.next_time = next;
        match pending {
            Some(frames) => Ok(frames),
            None => self.collect(),
        }
    }

    #[cfg(all(test, feature = "native-encoder-test"))]
    pub(super) fn finish(mut self) -> Result<Vec<AccessUnit>> {
        // SAFETY: this is the final operation on the configured synchronous transform.
        unsafe {
            self.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0)?;
            self.transform
                .ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0)?;
        }
        self.collect()
    }

    fn collect(&mut self) -> Result<Vec<AccessUnit>> {
        let mut frames = Vec::new();
        for _ in 0..=MAX_TRANSFORM_SAMPLES {
            let Some(sample) = self.output_sample()? else {
                return Ok(frames);
            };
            ensure!(
                frames.len() < MAX_TRANSFORM_SAMPLES,
                "H.264 encoder output batch exceeds the limit"
            );
            if let Some(frame) = self.access_unit(&sample)? {
                frames.push(frame);
            }
        }
        anyhow::bail!("H.264 encoder output did not drain within the sample limit")
    }

    fn access_unit(&mut self, sample: &IMFSample) -> Result<Option<AccessUnit>> {
        self.check_sequence_header()?;
        self.output.access_unit(&sample_bytes(sample)?)
    }

    fn check_sequence_header(&mut self) -> Result<()> {
        // SAFETY: query the owned transform for the exact active type and documented blob.
        let media = unsafe { self.transform.GetOutputCurrentType(0)? };
        let size = match unsafe { media.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) } {
            Ok(0) => return Ok(()),
            Ok(size) => size as usize,
            Err(error) if error.code() == MF_E_ATTRIBUTENOTFOUND => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            size <= MAX_SEQUENCE_HEADER_BYTES,
            "H.264 sequence header exceeds the memory limit"
        );
        let mut bytes = vec![0; size];
        let mut written = 0;
        // SAFETY: the slice and the returned-length slot are writable for the duration of GetBlob.
        unsafe { media.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut bytes, Some(&mut written))? };
        ensure!(
            written as usize == size,
            "H.264 sequence header size changed"
        );
        self.output.sequence_header(&bytes)
    }

    fn output_sample(&self) -> Result<Option<IMFSample>> {
        // SAFETY: the Microsoft H.264 transform is initialized with output stream zero.
        let info = unsafe { self.transform.GetOutputStreamInfo(0)? };
        let self_allocates = info.dwFlags
            & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0)
                as u32
            != 0;
        let caller_sample = if self_allocates {
            None
        } else {
            ensure!(
                info.cbSize > 0
                    && info.cbSize <= MAX_TRANSFORM_BUFFER
                    && info.cbAlignment <= 65_535,
                "H.264 output buffer request exceeds the limit"
            );
            // SAFETY: the transform supplied these bounded size and alignment values.
            Some(unsafe {
                let buffer = MFCreateAlignedMemoryBuffer(info.cbSize, info.cbAlignment)?;
                let sample = MFCreateSample()?;
                sample.AddBuffer(&buffer)?;
                sample
            })
        };
        let mut output = [MFT_OUTPUT_DATA_BUFFER {
            pSample: ManuallyDrop::new(caller_sample),
            ..Default::default()
        }];
        let mut status = 0;
        // SAFETY: output and status are writable and contain one slot for stream zero.
        let result = unsafe { self.transform.ProcessOutput(0, &mut output, &mut status) };
        // SAFETY: the generated descriptor's COM fields are ManuallyDrop; take each once.
        let sample = unsafe { ManuallyDrop::take(&mut output[0].pSample) };
        let events = unsafe { ManuallyDrop::take(&mut output[0].pEvents) };
        drop(events);
        match result {
            Err(error) if error.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(None),
            Err(error) => Err(error).context("H.264 output failed or its format changed"),
            Ok(()) => {
                ensure!(
                    status == 0
                        && output[0].dwStatus & !(MFT_OUTPUT_DATA_BUFFER_INCOMPLETE.0 as u32) == 0,
                    "unexpected H.264 output status"
                );
                Ok(Some(
                    sample.context("H.264 encoder returned no output sample")?,
                ))
            }
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: the owned transform remains initialized until after this callback.
        let _ = unsafe {
            self.transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0)
        };
    }
}

fn video_type(layout: Nv12Layout, subtype: &GUID, fps: u32) -> Result<IMFMediaType> {
    // SAFETY: the caller initialized Media Foundation on this thread. The size and ratios
    // follow the documented 32-bit upper/lower layout for Media Foundation UINT64 attributes.
    unsafe {
        let media = MFCreateMediaType()?;
        media.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        media.SetGUID(&MF_MT_SUBTYPE, subtype)?;
        media.SetUINT64(&MF_MT_FRAME_SIZE, pair(layout.width, layout.height))?;
        media.SetUINT64(&MF_MT_FRAME_RATE, pair(fps, 1))?;
        media.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1))?;
        media.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
        media.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_16_235.0 as u32)?;
        media.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT601.0 as u32)?;
        Ok(media)
    }
}

fn pair(upper: u32, lower: u32) -> u64 {
    (u64::from(upper) << 32) | u64::from(lower)
}

fn sample_bytes(sample: &IMFSample) -> Result<Vec<u8>> {
    // SAFETY: the sample is an owned output of the configured encoder.
    let total = unsafe { sample.GetTotalLength()? } as usize;
    ensure!(
        (1..=MAX_ACCESS_UNIT_BYTES).contains(&total),
        "H.264 sample exceeds the output limit"
    );
    // SAFETY: the sample total was checked before asking Media Foundation for a bounded copy.
    let buffer = unsafe { sample.ConvertToContiguousBuffer()? };
    let locked = LockedBuffer::new(&buffer)?;
    ensure!(locked.len == total, "H.264 sample length changed");
    // SAFETY: the buffer stays locked and reports `total` initialized bytes.
    Ok(unsafe { std::slice::from_raw_parts(locked.data, total) }.to_vec())
}

struct LockedBuffer<'a> {
    original: &'a IMFMediaBuffer,
    data: *mut u8,
    capacity: usize,
    len: usize,
}

impl<'a> LockedBuffer<'a> {
    fn new(original: &'a IMFMediaBuffer) -> Result<Self> {
        let (mut data, mut capacity, mut len) = (ptr::null_mut(), 0, 0);
        // SAFETY: each slot is initialized and writable for the duration of the COM call.
        unsafe { original.Lock(&mut data, Some(&mut capacity), Some(&mut len))? };
        let locked = Self {
            original,
            data,
            capacity: capacity as usize,
            len: len as usize,
        };
        ensure!(
            !locked.data.is_null() && locked.len <= locked.capacity,
            "invalid Media Foundation buffer mapping"
        );
        Ok(locked)
    }
}

impl Drop for LockedBuffer<'_> {
    fn drop(&mut self) {
        // SAFETY: the guard is constructed exactly once after every successful Lock call.
        let _ = unsafe { self.original.Unlock() };
    }
}

#[cfg(feature = "native-encoder-test")]
#[test]
#[ignore = "requires the native Microsoft H.264 Media Foundation encoder"]
fn encodes_synthetic_bgra_and_nv12_as_chrome_compatible_annex_b() -> Result<()> {
    let layout = Nv12Layout::new(64, 48)?;
    let mut encoder = Encoder::new(layout)?;
    let mut frames = Vec::new();
    for color in [32_u8, 72, 120, 180] {
        let bgra = [color, 100, 50, 255].repeat((layout.width * layout.height) as usize);
        if color <= 72 {
            frames.extend(encoder.encode_bgra(&bgra)?);
        } else {
            let nv12 = layout.convert_bgra(&bgra)?;
            frames.extend(encoder.encode_nv12(&nv12)?);
        }
    }
    frames.extend(encoder.finish()?);
    assert_eq!(frames.len(), 4);
    assert!(frames[0].keyframe);
    assert!(frames
        .iter()
        .all(|frame| !frame.bytes.is_empty() && frame.bytes.len() <= MAX_ACCESS_UNIT_BYTES));
    // Re-check the exact emitted frame boundaries, with no out-of-band parameter state.
    let mut receiver = AnnexBOutput::default();
    for frame in &frames {
        let verified = receiver
            .access_unit(&frame.bytes)?
            .context("encoded frame contains no picture")?;
        assert_eq!(verified.keyframe, frame.keyframe);
    }
    if std::env::var("FLYW8T_EXPORT_SYNTHETIC_H264").as_deref() == Ok("1") {
        // Export a single verified keyframe from the generated colors above. There is
        // no input file or window-capture path in this test.
        let keyframe = &frames[0].bytes;
        ensure!(
            keyframe.len() <= 16 * 1024,
            "synthetic fixture keyframe exceeds the export limit"
        );
        println!(
            "FLYW8T_SYNTHETIC_H264_V1 {} {}",
            keyframe.len(),
            hex::encode(keyframe)
        );
    }
    Ok(())
}

#[cfg(feature = "native-encoder-test")]
#[test]
#[ignore = "requires Windows Media Foundation"]
fn interactive_encoder_emits_self_contained_video_with_software_fallback() -> Result<()> {
    let layout = Nv12Layout::new(640, 360)?;
    // Exercise both the preferred backend and the known software path. A
    // hardware activation without usable output does not count as acceleration.
    for prefer_hardware in [true, false] {
        let mut encoder = if prefer_hardware {
            Encoder::interactive(layout)?
        } else {
            Encoder::software(layout)?
        };
        let mut receiver = AnnexBOutput::default();
        let mut delivered = 0;
        let mut accelerated = 0;
        let start = std::time::Instant::now();
        for color in 0..32u8 {
            let bgra = [color * 7, 125, 72, 255].repeat((layout.width * layout.height) as usize);
            for output in encoder.encode_bgra(&bgra)? {
                let decoded = receiver
                    .access_unit(&output.bytes)?
                    .context("missing H.264 picture")?;
                assert!(delivered > 0 || decoded.keyframe);
                assert_eq!(decoded.keyframe, output.keyframe);
                delivered += 1;
                if encoder.hardware.is_some() {
                    accelerated += 1;
                }
            }
            if encoder.hardware.is_some() {
                std::thread::sleep(std::time::Duration::from_millis(42));
            }
        }
        assert!(delivered >= 12, "no sustained picture output");
        println!(
            "synthetic 640x360: {delivered} pictures, {accelerated} hardware, {} ms",
            start.elapsed().as_millis()
        );
    }
    Ok(())
}
