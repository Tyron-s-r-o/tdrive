//! The 8-byte header that starts every standalone binary object of the format.
//!
//! ```text
//! offset size field
//! 0      4    magic  "TDRV"
//! 4      1    major  format major version (1)
//! 5      1    minor  format minor version of the writer (0)
//! 6      1    kind   object kind (ObjectKind)
//! 7      1    flags  reserved, 0 in format 1.0
//! ```
//!
//! The header is always part of the authenticated data of the object it starts, so its bytes
//! cannot be changed without detection. A different major version is refused before any
//! cryptography runs; a higher minor version is accepted (minor versions only add kinds and
//! flags, which older readers refuse individually); unknown flag bits are refused.

use crate::CryptoError;

/// Format major version written and read by this build.
pub const FORMAT_MAJOR: u8 = 1;
/// Format minor version written by this build.
pub const FORMAT_MINOR: u8 = 0;
/// Magic bytes at the start of every object.
pub const MAGIC: [u8; 4] = *b"TDRV";
/// Encoded length of [`ObjectHeader`].
pub const HEADER_LEN: usize = 8;

/// Kind of a standalone object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    /// One segment of file content (`tcore-format::content`).
    ContentSegment = 0x01,
    /// A pack blob holding small entries (`tcore-format::pack`).
    Pack = 0x02,
    /// A wrapped or sealed key ([`crate::wrap`]).
    WrappedKey = 0x03,
    /// A small encrypted metadata object: op, checkpoint, … (`tcore-format::envelope`).
    SealedObject = 0x04,
    /// The key envelope of an upload sealed by the gateway (`tcore-format::upload`).
    UploadEnvelope = 0x05,
}

impl ObjectKind {
    /// The kind for a byte value.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnknownKind`] for values this build does not know.
    pub const fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        Ok(match byte {
            0x01 => Self::ContentSegment,
            0x02 => Self::Pack,
            0x03 => Self::WrappedKey,
            0x04 => Self::SealedObject,
            0x05 => Self::UploadEnvelope,
            other => return Err(CryptoError::UnknownKind(other)),
        })
    }

    /// The byte value.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// A decoded object header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectHeader {
    /// Format major version.
    pub major: u8,
    /// Format minor version of the writer.
    pub minor: u8,
    /// Object kind.
    pub kind: ObjectKind,
    /// Flag bits (none defined in 1.0).
    pub flags: u8,
}

impl ObjectHeader {
    /// The header this build writes for `kind`.
    #[must_use]
    pub const fn current(kind: ObjectKind) -> Self {
        Self { major: FORMAT_MAJOR, minor: FORMAT_MINOR, kind, flags: 0 }
    }

    /// Encodes the header.
    #[must_use]
    pub const fn encode(self) -> [u8; HEADER_LEN] {
        [
            MAGIC[0],
            MAGIC[1],
            MAGIC[2],
            MAGIC[3],
            self.major,
            self.minor,
            self.kind.to_byte(),
            self.flags,
        ]
    }

    /// Decodes and validates the header at the start of `bytes`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] if shorter than [`HEADER_LEN`], [`CryptoError::BadMagic`],
    /// [`CryptoError::UnsupportedVersion`] for another major version,
    /// [`CryptoError::UnknownKind`], or [`CryptoError::UnsupportedFlags`] for any flag bit.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let Some(head) = bytes.get(..HEADER_LEN) else {
            return Err(CryptoError::Malformed { what: "object shorter than its header" });
        };
        if head[..4] != MAGIC {
            return Err(CryptoError::BadMagic);
        }
        let (major, minor) = (head[4], head[5]);
        if major != FORMAT_MAJOR {
            return Err(CryptoError::UnsupportedVersion { major, minor });
        }
        let kind = ObjectKind::from_byte(head[6])?;
        if head[7] != 0 {
            return Err(CryptoError::UnsupportedFlags(head[7]));
        }
        Ok(Self { major, minor, kind, flags: 0 })
    }

    /// Decodes the header and checks that it is of `kind`.
    ///
    /// # Errors
    ///
    /// As [`ObjectHeader::decode`], plus [`CryptoError::WrongKind`].
    pub fn decode_kind(bytes: &[u8], kind: ObjectKind) -> Result<Self, CryptoError> {
        let header = Self::decode(bytes)?;
        if header.kind != kind {
            return Err(CryptoError::WrongKind {
                expected: kind.to_byte(),
                found: header.kind.to_byte(),
            });
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for kind in [
            ObjectKind::ContentSegment,
            ObjectKind::Pack,
            ObjectKind::WrappedKey,
            ObjectKind::SealedObject,
            ObjectKind::UploadEnvelope,
        ] {
            let header = ObjectHeader::current(kind);
            assert_eq!(ObjectHeader::decode(&header.encode()), Ok(header));
        }
    }

    #[test]
    fn version_rules() {
        let mut bytes = ObjectHeader::current(ObjectKind::Pack).encode();
        bytes[5] = 9; // a newer minor version is readable
        assert_eq!(ObjectHeader::decode(&bytes).unwrap().minor, 9);
        bytes[4] = 2; // a newer major version is not
        assert_eq!(
            ObjectHeader::decode(&bytes),
            Err(CryptoError::UnsupportedVersion { major: 2, minor: 9 })
        );
        bytes[4] = 0;
        assert_eq!(
            ObjectHeader::decode(&bytes),
            Err(CryptoError::UnsupportedVersion { major: 0, minor: 9 })
        );
    }

    #[test]
    fn rejects_bad_input() {
        let good = ObjectHeader::current(ObjectKind::Pack).encode();
        assert!(matches!(ObjectHeader::decode(&good[..7]), Err(CryptoError::Malformed { .. })));
        let mut bad = good;
        bad[0] = b'X';
        assert_eq!(ObjectHeader::decode(&bad), Err(CryptoError::BadMagic));
        let mut bad = good;
        bad[6] = 0x7f;
        assert_eq!(ObjectHeader::decode(&bad), Err(CryptoError::UnknownKind(0x7f)));
        let mut bad = good;
        bad[7] = 1;
        assert_eq!(ObjectHeader::decode(&bad), Err(CryptoError::UnsupportedFlags(1)));
        assert_eq!(
            ObjectHeader::decode_kind(&good, ObjectKind::WrappedKey),
            Err(CryptoError::WrongKind { expected: 0x03, found: 0x02 })
        );
    }
}
// SPDX-License-Identifier: Apache-2.0
