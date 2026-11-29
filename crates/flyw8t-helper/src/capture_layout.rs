//! Bounds and pixel layout for frames acquired from an approved window.

#[cfg(feature = "native-encoder-test")]
use super::encoder_formats::{Nv12Layout, MAX_NV12_HEIGHT, MAX_NV12_WIDTH};
use anyhow::{ensure, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BgraLayout {
    pub width: u32,
    pub height: u32,
    pub row_bytes: usize,
    pub packed_bytes: usize,
}

impl BgraLayout {
    pub(super) fn new(width: i32, height: i32) -> Result<Self> {
        ensure!(
            (1..=3840).contains(&width) && (1..=2160).contains(&height),
            "selected window size is outside the capture fixture bounds"
        );
        let row_bytes = width as usize * 4;
        Ok(Self {
            width: width as u32,
            height: height as u32,
            row_bytes,
            packed_bytes: row_bytes * height as usize,
        })
    }

    pub(super) fn rows(self, pitch: usize) -> Result<impl Iterator<Item = usize>> {
        ensure!(
            (self.row_bytes..=65_536).contains(&pitch),
            "invalid row pitch in captured texture"
        );
        Ok((0..self.height as usize).map(move |row| row * pitch))
    }

    #[cfg(feature = "native-encoder-test")]
    pub(super) fn crop_for_encoder(self, bgra: Vec<u8>) -> Result<(Nv12Layout, Vec<u8>)> {
        ensure!(
            bgra.len() == self.packed_bytes,
            "captured BGRA length does not match its layout"
        );
        let width = self.width.min(MAX_NV12_WIDTH) & !1;
        let height = self.height.min(MAX_NV12_HEIGHT) & !1;
        let output = Nv12Layout::new(width, height)?;
        if width == self.width && height == self.height {
            return Ok((output, bgra));
        }

        // A centered crop only reads pixels already acquired from the approved window.
        let left = ((self.width - width) / 2 * 4) as usize;
        let top = ((self.height - height) / 2) as usize;
        let output_stride = width as usize * 4;
        let mut cropped = Vec::with_capacity(output_stride * height as usize);
        for row in bgra
            .chunks_exact(self.row_bytes)
            .skip(top)
            .take(height as usize)
        {
            cropped.extend_from_slice(&row[left..left + output_stride]);
        }
        Ok((output, cropped))
    }
}

#[test]
fn capture_layout_bounds_the_dimensions_and_pixel_allocation() {
    assert!(BgraLayout::new(0, 1).is_err());
    assert!(BgraLayout::new(3841, 2160).is_err());
    assert!(BgraLayout::new(3840, 2161).is_err());
    let layout = BgraLayout::new(3840, 2160).unwrap();
    assert_eq!((layout.width, layout.height), (3840, 2160));
    assert_eq!(layout.row_bytes, 15_360);
    assert_eq!(layout.packed_bytes, 33_177_600);
}

#[test]
fn capture_rows_follow_gpu_pitch_without_including_padding() {
    let layout = BgraLayout::new(3, 4).unwrap();
    assert!(layout.rows(11).is_err());
    assert!(layout.rows(usize::MAX).is_err());
    assert_eq!(
        layout.rows(16).unwrap().collect::<Vec<_>>(),
        [0, 16, 32, 48]
    );
    assert_eq!(layout.packed_bytes, 48);
}

#[cfg(feature = "native-encoder-test")]
#[test]
fn crops_odd_frames_to_even_encoder_geometry() {
    let source = BgraLayout::new(5, 3).unwrap();
    let pixels = (0..15_u8).flat_map(|pixel| [pixel, 0, 0, 255]).collect();
    let (output, cropped) = source.crop_for_encoder(pixels).unwrap();
    assert_eq!((output.width, output.height), (4, 2));
    let blue: Vec<u8> = cropped
        .as_chunks::<4>()
        .0
        .iter()
        .map(|pixel| pixel[0])
        .collect();
    assert_eq!(blue, [0, 1, 2, 3, 5, 6, 7, 8]);
    assert!(source
        .crop_for_encoder(vec![0; source.packed_bytes - 1])
        .is_err());
}

#[cfg(feature = "native-encoder-test")]
#[test]
fn caps_the_crop_and_preserves_its_first_and_last_source_pixels() {
    let source = BgraLayout::new(1284, 722).unwrap();
    let mut pixels = vec![0; source.packed_bytes];
    let first = source.row_bytes + 8;
    let last = source.row_bytes * 720 + 4 * 1281;
    pixels[first..first + 4].copy_from_slice(&[10, 20, 30, 255]);
    pixels[last..last + 4].copy_from_slice(&[40, 50, 60, 255]);
    let (output, cropped) = source.crop_for_encoder(pixels).unwrap();
    assert_eq!((output.width, output.height), (1280, 720));
    assert_eq!(&cropped[..4], &[10, 20, 30, 255]);
    assert_eq!(&cropped[cropped.len() - 4..], &[40, 50, 60, 255]);
}
