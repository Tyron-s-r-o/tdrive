//! Canonical base64url without padding (RFC 4648 §5) and lower-case hex.
//!
//! `shares.md` §2: parsers refuse padding, characters outside the alphabet and non-canonical
//! encodings (unused low bits of the last character set), so a value has exactly one text form.
//! Decoding goes through `base64ct` (constant time, it handles the secret) and is followed by a
//! re-encoding comparison, which refuses every non-canonical input.

use base64ct::{Base64UrlUnpadded, Encoding};

/// Encodes `bytes` as base64url without padding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// Decodes exactly `N` bytes from canonical base64url without padding.
pub(crate) fn decode_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != (4 * N).div_ceil(3) {
        return None;
    }
    let mut out = [0u8; N];
    let decoded = Base64UrlUnpadded::decode(text.as_bytes(), &mut out).ok()?;
    if decoded.len() != N {
        return None;
    }
    // Canonical: the unused low bits of the last character must be zero.
    let mut check = [0u8; 128];
    let again = Base64UrlUnpadded::encode(&out, &mut check).ok()?;
    if again != text {
        zeroize::Zeroize::zeroize(&mut out);
        return None;
    }
    Some(out)
}

/// Lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Decodes exactly `N` bytes from lower-case hex (upper case is refused: one text form).
pub(crate) fn unhex_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != 2 * N {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(encode(&[0u8; 16]).len(), 22);
        assert_eq!(encode(&[0u8; 32]).len(), 43);
        assert_eq!(encode(&[0u8; 64]).len(), 86);
    }

    #[test]
    fn refuses_non_canonical_and_padding() {
        let id = [0xffu8; 16];
        let text = encode(&id);
        assert_eq!(decode_exact::<16>(&text), Some(id));
        // Last character of a 16-byte value carries 2 data bits and 4 unused bits.
        let mut bad = text.clone();
        bad.pop();
        bad.push('x');
        assert_eq!(decode_exact::<16>(&bad), None);
        assert_eq!(decode_exact::<16>(&format!("{text}==")), None);
        assert_eq!(decode_exact::<16>(&text.replace('_', "/")), None);
        assert_eq!(decode_exact::<16>(&text[..21]), None);
        assert_eq!(decode_exact::<32>(&encode(&[0u8; 32]).replace('A', "+")), None);
    }

    #[test]
    fn hex_round_trip_lower_case_only() {
        let v = [0xab, 0x01];
        assert_eq!(hex(&v), "ab01");
        assert_eq!(unhex_exact::<2>("ab01"), Some(v));
        assert_eq!(unhex_exact::<2>("AB01"), None);
        assert_eq!(unhex_exact::<2>("ab0"), None);
    }
}
// SPDX-License-Identifier: Apache-2.0
