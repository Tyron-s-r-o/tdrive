// SPDX-License-Identifier: Apache-2.0
//! Deterministic test data: any byte range can be regenerated without the rest.

/// Fills `buf` with the bytes at `offset..offset + buf.len()` of stream `seed`.
pub fn pattern_into(seed: u64, offset: u64, buf: &mut [u8]) {
    let mut pos = offset;
    let mut i = 0;
    while i < buf.len() {
        let word = mix(seed ^ (pos / 8).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes();
        #[allow(clippy::cast_possible_truncation, reason = "pos % 8 < 8")]
        let start = (pos % 8) as usize;
        let n = (8 - start).min(buf.len() - i);
        buf[i..i + n].copy_from_slice(&word[start..start + n]);
        i += n;
        pos += n as u64;
    }
}

/// The bytes at `offset..offset + len` of stream `seed`.
#[must_use]
pub fn pattern(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    pattern_into(seed, offset, &mut buf);
    buf
}

const fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_agree_with_the_whole() {
        let whole = pattern(7, 0, 1000);
        for (off, len) in [(0, 1), (3, 17), (8, 8), (999, 1), (123, 456)] {
            assert_eq!(pattern(7, off as u64, len), whole[off..off + len]);
        }
        assert_ne!(pattern(8, 0, 64), whole[..64]);
    }
}
