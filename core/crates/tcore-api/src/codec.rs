// SPDX-License-Identifier: Apache-2.0
//! Wire encodings: base64url without padding for binary values, lower-case
//! hyphenated UUIDs for ids, unix seconds for times. Decoders are bounded and never panic.

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::Zeroizing;

use crate::{ApiError, Violation};

/// base64url without padding.
#[must_use]
pub(crate) fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// base64url of a secret, in a zeroising string.
#[must_use]
pub(crate) fn b64_secret(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(Base64UrlUnpadded::encode_string(bytes))
}

/// Decodes base64url without padding into at most `max` bytes; `None` if malformed, padded,
/// too long or (unless `allow_empty`) empty. The length is checked before decoding, so a hostile
/// value cannot make the decoder allocate more than `max` bytes.
#[must_use]
pub(crate) fn unb64(text: &str, max: usize, allow_empty: bool) -> Option<Vec<u8>> {
    if text.len() > max.div_ceil(3).saturating_mul(4) {
        return None;
    }
    let bytes = Base64UrlUnpadded::decode_vec(text).ok()?;
    if (bytes.is_empty() && !allow_empty) || bytes.len() > max {
        return None;
    }
    Some(bytes)
}

/// Decodes a required binary field of a server response.
///
/// # Errors
///
/// [`Violation::InvalidField`] naming `field`.
pub(crate) fn field_b64(field: &'static str, text: &str, max: usize) -> Result<Vec<u8>, ApiError> {
    unb64(text, max, false).ok_or(ApiError::ProtocolViolation(Violation::InvalidField(field)))
}

/// Parses an id field of a server response.
///
/// # Errors
///
/// [`Violation::InvalidField`] naming `field`.
pub(crate) fn field_id<T: std::str::FromStr>(
    field: &'static str,
    text: &str,
) -> Result<T, ApiError> {
    text.parse().map_err(|_| ApiError::ProtocolViolation(Violation::InvalidField(field)))
}

/// A non-negative integer field of a server response.
///
/// # Errors
///
/// [`Violation::InvalidField`] naming `field`.
pub(crate) fn field_u64(field: &'static str, value: i64) -> Result<u64, ApiError> {
    u64::try_from(value).map_err(|_| ApiError::ProtocolViolation(Violation::InvalidField(field)))
}

/// A request integer: the server stores `i64`.
///
/// # Errors
///
/// [`ApiError::InvalidInput`] above `i64::MAX`.
pub(crate) fn request_i64(what: &'static str, value: u64) -> Result<i64, ApiError> {
    i64::try_from(value).map_err(|_| ApiError::InvalidInput(what))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_unpadded_strict_and_bounded() {
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
        assert_eq!(unb64("-_8", 2, false), Some(vec![0xfb, 0xff]));
        assert_eq!(unb64("-_8=", 2, false), None, "padding");
        assert_eq!(unb64("+/8", 2, false), None, "standard alphabet");
        assert_eq!(unb64("-_8", 1, false), None, "too long");
        assert_eq!(unb64("", 8, false), None, "empty");
        assert_eq!(unb64("", 8, true), Some(vec![]));
        let huge = "A".repeat(10_000_000);
        assert_eq!(unb64(&huge, 64, false), None, "rejected before decoding");
    }

    #[test]
    fn fields_map_to_violations() {
        assert!(matches!(
            field_u64("seq", -1),
            Err(ApiError::ProtocolViolation(Violation::InvalidField("seq")))
        ));
        assert_eq!(field_u64("seq", 5).unwrap(), 5);
        assert!(field_id::<tcore_crypto::DeviceId>("device_id", "nope").is_err());
        assert!(request_i64("cursor", u64::MAX).is_err());
    }
}
