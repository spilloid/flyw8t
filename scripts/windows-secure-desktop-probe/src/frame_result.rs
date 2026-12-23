//! Carry the two dimensions across Windows sessions without inheriting a pipe.
//! The supervisor accepts this code only from its own completed pinned worker.

const FRAME_TAG: u32 = 0x4000_0000;
const TAG_MASK: u32 = 0xc000_0000;
const DIMENSION_BITS: u32 = 15;
const MAX_DIMENSION: u32 = (1 << DIMENSION_BITS) - 1;

pub fn encode(width: u32, height: u32) -> Option<u32> {
    if !(1..=MAX_DIMENSION).contains(&width) || !(1..=MAX_DIMENSION).contains(&height) {
        return None;
    }
    Some(FRAME_TAG | (width << DIMENSION_BITS) | height)
}

pub fn decode(code: u32) -> Option<(u32, u32)> {
    if code & TAG_MASK != FRAME_TAG {
        return None;
    }
    let width = (code >> DIMENSION_BITS) & MAX_DIMENSION;
    let height = code & MAX_DIMENSION;
    (width != 0 && height != 0).then_some((width, height))
}

// Keep all failures outside the frame tag. The high byte identifies the
// failing operation. Only fixed numeric error codes cross the process boundary.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Stage {
    Desktop = 1,
    Output,
    Device,
    Duplicate,
    Acquire,
    Texture,
    Release,
    Recheck,
    DisplayRequest,
}

impl Stage {
    pub fn failure(self, hresult: Option<i32>) -> u32 {
        (self as u32) << 24 | (hresult.unwrap_or_default() as u32 & 0x00ff_ffff)
    }
}

/// Mouse-only notifications have no desktop presentation time.
pub fn desktop_updated(last_present: i64, accumulated: u32) -> bool {
    last_present > 0 && accumulated > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_only_and_incomplete_updates_are_not_frames() {
        assert!(!desktop_updated(0, 0));
        assert!(!desktop_updated(1, 0));
        assert!(!desktop_updated(0, 1));
        assert!(desktop_updated(123, 2));
    }

    #[test]
    fn failure_stages_cannot_look_like_dimensions() {
        for stage in [
            Stage::Desktop,
            Stage::Output,
            Stage::Device,
            Stage::Duplicate,
            Stage::Acquire,
            Stage::Texture,
            Stage::Release,
            Stage::Recheck,
            Stage::DisplayRequest,
        ] {
            for status in [None, Some(-1), Some(0x887a0027_u32 as i32)] {
                assert_eq!(decode(stage.failure(status)), None);
            }
        }
        assert_eq!(
            Stage::Acquire.failure(Some(0x887a0027_u32 as i32)),
            0x057a0027
        );
    }

    #[test]
    fn only_frame_results_decode_as_evidence() {
        for dimensions in [(1, 1), (1920, 1080), (MAX_DIMENSION, MAX_DIMENSION)] {
            assert_eq!(
                decode(encode(dimensions.0, dimensions.1).unwrap()),
                Some(dimensions)
            );
        }
        for dimensions in [(0, 1), (1, 0), (MAX_DIMENSION + 1, 1), (1, u32::MAX)] {
            assert_eq!(encode(dimensions.0, dimensions.1), None);
        }
        for status in [0, 1, 259, FRAME_TAG, FRAME_TAG | 1, 0xc000_0005] {
            assert_eq!(decode(status), None);
        }
    }
}
