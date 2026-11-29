//! Bounds shared by the capture fixture and its row-layout tests.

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
