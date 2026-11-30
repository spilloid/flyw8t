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

#[cfg(test)]
mod tests {
    use super::*;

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
