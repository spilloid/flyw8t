//! Input and output bounds for the H.264 encoder.

use anyhow::{bail, ensure, Context, Result};

pub(super) const MAX_ACCESS_UNIT_BYTES: usize = 512 * 1024;
pub(super) const MAX_SEQUENCE_HEADER_BYTES: usize = 8 * 1024;
pub(super) const MAX_NV12_WIDTH: u32 = 1280;
pub(super) const MAX_NV12_HEIGHT: u32 = 720;
const MAX_PARAMETER_SET_BYTES: usize = 4 * 1024;
const MAX_NALS: usize = 64;
const START_CODE: [u8; 4] = [0, 0, 0, 1];

#[derive(Clone, Copy)]
pub(super) struct Nv12Layout {
    pub width: u32,
    pub height: u32,
}

impl Nv12Layout {
    pub(super) fn new(width: u32, height: u32) -> Result<Self> {
        ensure!(
            (2..=MAX_NV12_WIDTH).contains(&width)
                && (2..=MAX_NV12_HEIGHT).contains(&height)
                && width.is_multiple_of(2)
                && height.is_multiple_of(2),
            "NV12 requires even dimensions within 1280x720"
        );
        Ok(Self { width, height })
    }

    pub(super) fn byte_len(self) -> usize {
        (self.width * self.height * 3 / 2) as usize
    }

    pub(super) fn check(self, nv12: &[u8]) -> Result<()> {
        ensure!(
            nv12.len() == self.byte_len(),
            "NV12 buffer has the wrong size"
        );
        Ok(())
    }

    pub(super) fn convert_bgra(self, bgra: &[u8]) -> Result<Vec<u8>> {
        let width = self.width as usize;
        let height = self.height as usize;
        let luma_bytes = width * height;
        ensure!(
            bgra.len() == luma_bytes * 4,
            "BGRA buffer has the wrong size"
        );
        let mut nv12 = vec![0; self.byte_len()];
        let (luma, chroma) = nv12.split_at_mut(luma_bytes);
        for (y, pixel) in luma.iter_mut().zip(bgra.as_chunks::<4>().0) {
            let [b, g, r, _] = pixel.map(i32::from);
            *y = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
        }
        // BT.601 studio range. Average the RGB values over each 2x2 chroma block.
        for row in (0..height).step_by(2) {
            for col in (0..width).step_by(2) {
                let mut sum = [0; 3];
                for index in [row * width + col, (row + 1) * width + col] {
                    for (channel, total) in sum.iter_mut().enumerate() {
                        *total += i32::from(bgra[index * 4 + channel])
                            + i32::from(bgra[(index + 1) * 4 + channel]);
                    }
                }
                let [b, g, r] = sum.map(|value| (value + 2) / 4);
                let offset = row / 2 * width + col;
                chroma[offset] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
                chroma[offset + 1] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
            }
        }
        Ok(nv12)
    }
}

pub(super) struct AccessUnit {
    pub bytes: Vec<u8>,
    pub keyframe: bool,
}

#[derive(Default)]
pub(super) struct AnnexBOutput {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
    first_idr_seen: bool,
}

impl AnnexBOutput {
    pub(super) fn sequence_header(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= MAX_SEQUENCE_HEADER_BYTES,
            "H.264 sequence header is too large"
        );
        for nal in annex_b_nals(bytes)? {
            self.parameter_set(nal)?;
        }
        ensure!(
            self.sps.is_some() && self.pps.is_some(),
            "sequence header lacks SPS or PPS"
        );
        Ok(())
    }

    fn parameter_set(&mut self, nal: &[u8]) -> Result<()> {
        ensure!(
            nal.len() <= MAX_PARAMETER_SET_BYTES && nal[0] & 0x60 != 0,
            "invalid H.264 parameter set"
        );
        let (name, stored) = match nal[0] & 0x1f {
            7 => {
                ensure!(
                    nal.len() >= 5 && nal[1] == 0x42 && nal[2] & 0x4f == 0x40
                        && matches!(nal[3], 10..=13 | 20..=22 | 30..=31),
                    "H.264 SPS is outside Chrome's negotiated constrained-baseline profile at level 3.1 or lower"
                );
                ("SPS", &mut self.sps)
            }
            8 => ("PPS", &mut self.pps),
            _ => bail!("the H.264 sequence header contains a non-parameter NAL"),
        };
        if let Some(stored) = stored {
            ensure!(stored == nal, "the encoder changed its H.264 {name}");
        } else {
            *stored = Some(nal.to_vec());
        }
        Ok(())
    }

    pub(super) fn access_unit(&mut self, input: &[u8]) -> Result<Option<AccessUnit>> {
        let mut picture = None;
        let mut payload = Vec::new();
        for nal in annex_b_nals(input)? {
            match nal[0] & 0x1f {
                7 | 8 => self.parameter_set(nal)?,
                1 | 5 => {
                    let idr = nal[0] & 0x1f == 5;
                    ensure!(!idr || nal[0] & 0x60 != 0, "invalid H.264 IDR header");
                    ensure!(
                        picture.is_none_or(|kind| kind == idr),
                        "mixed H.264 picture types"
                    );
                    picture = Some(idr);
                    payload.push(nal);
                }
                6 => payload.push(nal),
                9..=12 => (), // AUD, end markers, and filler are unnecessary for RTP.
                _ => bail!("unexpected H.264 NAL type"),
            }
        }
        let Some(keyframe) = picture else {
            return Ok(None);
        };
        ensure!(
            self.first_idr_seen || keyframe,
            "H.264 must begin with an IDR keyframe"
        );
        let sps = self
            .sps
            .as_deref()
            .context("H.264 picture is missing an SPS")?;
        let pps = self
            .pps
            .as_deref()
            .context("H.264 picture is missing a PPS")?;
        let mut bytes = Vec::new();
        if keyframe {
            append_nal(&mut bytes, sps)?;
            append_nal(&mut bytes, pps)?;
        }
        for nal in payload {
            append_nal(&mut bytes, nal)?;
        }
        self.first_idr_seen = true;
        Ok(Some(AccessUnit { bytes, keyframe }))
    }
}

fn append_nal(output: &mut Vec<u8>, nal: &[u8]) -> Result<()> {
    ensure!(
        output.len() + START_CODE.len() + nal.len() <= MAX_ACCESS_UNIT_BYTES,
        "normalized H.264 access unit exceeds the output limit"
    );
    output.extend_from_slice(&START_CODE);
    output.extend_from_slice(nal);
    Ok(())
}

fn annex_b_nals(input: &[u8]) -> Result<Vec<&[u8]>> {
    ensure!(
        !input.is_empty() && input.len() <= MAX_ACCESS_UNIT_BYTES,
        "H.264 access unit size is invalid"
    );
    let first = start_code(input).context("expected H.264 Annex B with start codes")?;
    ensure!(
        input[..first].iter().all(|byte| *byte == 0),
        "unexpected H.264 data before the start code"
    );
    let mut body = &input[first + 3..];
    let mut nals = Vec::new();
    loop {
        let next = start_code(body);
        let content = &body[..next.unwrap_or(body.len())];
        let last = content
            .iter()
            .rposition(|b| *b != 0)
            .context("empty H.264 NAL")?;
        let nal = &content[..=last];
        ensure!(
            nal.len() >= 2 && nal[0] & 0x80 == 0,
            "invalid H.264 NAL header"
        );
        ensure!(nals.len() < MAX_NALS, "too many H.264 NAL units");
        nals.push(nal);
        let Some(offset) = next else { return Ok(nals) };
        body = &body[offset + 3..];
    }
}

fn start_code(data: &[u8]) -> Option<usize> {
    data.windows(3).position(|bytes| bytes == [0, 0, 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPS: &[u8] = &[
        0x67, 0x42, 0xc0, 0x1f, 0xda, 0x11, 0xec, 4, 0x40, 0, 0, 3, 0, 0x40, 0, 0, 4, 0x23, 0xc6,
        0x0c, 0xa8,
    ];
    const PPS: &[u8] = &[0x68, 0xce, 0x0f, 0xc8];
    const AUD: &[u8] = &[0x09, 0xf0];
    const IDR: &[u8] = &[
        0x65, 0x88, 0x84, 0x3a, 0x11, 0x8a, 0, 2, 0x31, 0x71, 0xc0, 0, 0x43, 0xca, 0x38, 0, 8, 5,
        0xc9, 0xc9, 0xc9, 0xd7, 0x5d, 0x75, 0xd7, 0x5d, 0x75, 0xe0,
    ];

    fn annex_b(nals: &[&[u8]]) -> Vec<u8> {
        nals.iter()
            .flat_map(|nal| START_CODE.iter().chain(nal.iter()).copied())
            .collect()
    }

    #[test]
    fn bgra_conversion_checks_size_and_produces_packed_nv12() {
        let shape = Nv12Layout::new(2, 2).unwrap();
        let red = [0, 0, 255, 255].repeat(4);
        let packed = shape.convert_bgra(&red).unwrap();
        assert_eq!(packed, [82, 82, 82, 82, 90, 240]);
        assert!(shape.check(&packed).is_ok());
        assert!(shape.check(&packed[..5]).is_err());
        assert!(shape.convert_bgra(&red[..15]).is_err());
        assert!(Nv12Layout::new(5, 4).is_err());
        assert!(Nv12Layout::new(1282, 720).is_err());
        assert!(Nv12Layout::new(1280, 722).is_err());
    }

    #[test]
    fn chrome_reference_normalizes_identically_with_out_of_band_parameters() {
        let mut stream = AnnexBOutput::default();
        let mut header = annex_b(&[SPS]);
        header.extend_from_slice(&[0, 0, 1]);
        header.extend_from_slice(PPS);
        stream.sequence_header(&header).unwrap();
        let frame = stream.access_unit(&annex_b(&[IDR])).unwrap().unwrap();
        assert!(frame.keyframe);
        assert_eq!(frame.bytes, annex_b(&[SPS, PPS, IDR]));
    }

    #[test]
    fn rejects_absent_or_changed_parameter_sets_and_profiles() {
        assert!(AnnexBOutput::default()
            .access_unit(&annex_b(&[SPS, IDR]))
            .is_err());
        assert!(AnnexBOutput::default()
            .access_unit(&annex_b(&[PPS, IDR]))
            .is_err());
        let mut stream = AnnexBOutput::default();
        let mut changed_sps = SPS.to_vec();
        changed_sps[2] = 0x80;
        assert!(stream
            .sequence_header(&annex_b(&[&changed_sps, PPS]))
            .is_err());
        changed_sps[2] = 0xc0;
        changed_sps[3] = 32;
        assert!(stream
            .sequence_header(&annex_b(&[&changed_sps, PPS]))
            .is_err());
        stream.sequence_header(&annex_b(&[SPS, PPS])).unwrap();
        changed_sps[3] = 30;
        assert!(stream.access_unit(&annex_b(&[&changed_sps, IDR])).is_err());
        assert!(stream
            .access_unit(&annex_b(&[&[0x68, 0xce, 0x0f, 0xc9], IDR]))
            .is_err());
        assert!(stream.access_unit(&annex_b(&[&[0x41, 1]])).is_err());
    }

    #[test]
    fn rejects_input_and_normalized_output_past_the_limit() {
        let mut stream = AnnexBOutput::default();
        stream.sequence_header(&annex_b(&[SPS, PPS])).unwrap();
        assert!(stream
            .access_unit(&vec![0; MAX_ACCESS_UNIT_BYTES + 1])
            .is_err());
        let mut huge_idr = vec![1; MAX_ACCESS_UNIT_BYTES - START_CODE.len()];
        huge_idr[0] = 0x65;
        let result = stream.access_unit(&annex_b(&[&huge_idr]));
        assert!(result.err().unwrap().to_string().contains("normalized"));
        assert!(stream.access_unit(&annex_b(&[AUD; MAX_NALS + 1])).is_err());
    }
}
