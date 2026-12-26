//! 16-byte random identifiers bound into derivations and associated data.
//!
//! Identifiers are not secret. Generated ones are UUID version 4 (122 random bits), matching
//! the server's ids; any 16 bytes are accepted when decoding. The text form is the lower-case
//! hyphenated UUID form; parsing accepts either case.
//!
//! **Encoding rule of the format:** wherever an identifier enters a key derivation, associated
//! data or a hash, it is its 16 raw bytes in RFC 9562 order ([`AccountId::as_bytes`] etc.),
//! never the text form. Text appears only in JSON.

use std::fmt;
use std::str::FromStr;

use crate::CryptoError;
use crate::rng::SecureRandom;

/// Length in bytes of every identifier.
pub const ID_LEN: usize = 16;

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub [u8; ID_LEN]);

        impl $name {
            /// A new random identifier (UUID version 4).
            ///
            /// # Errors
            ///
            /// [`CryptoError::RandomSource`] if the random source fails.
            pub fn random(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
                let mut bytes = [0u8; ID_LEN];
                rng.fill(&mut bytes)?;
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                Ok(Self(bytes))
            }

            /// The raw bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
                &self.0
            }

            /// Reads an identifier from exactly 16 bytes.
            ///
            /// # Errors
            ///
            /// [`CryptoError::Malformed`] if `bytes` is not 16 bytes long.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
                <[u8; ID_LEN]>::try_from(bytes)
                    .map(Self)
                    .map_err(|_| CryptoError::Malformed { what: "identifier is not 16 bytes" })
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_uuid(f, &self.0)
            }
        }

        impl FromStr for $name {
            type Err = CryptoError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_uuid(s).map(Self)
            }
        }
    };
}

id_type!(
    /// An account on the coordination server.
    AccountId
);
id_type!(
    /// A device of an account.
    DeviceId
);
id_type!(
    /// A collection (folder tree root or album) whose key wraps its files' keys.
    CollectionId
);
id_type!(
    /// One immutable content object (a version of a file), bound into every block's AAD.
    FileId
);
id_type!(
    /// The random name of a blob on storage. Carries no information about the content.
    BlobId
);
id_type!(
    /// The client-generated id of an op-log operation (`client_op_id`).
    OpId
);
id_type!(
    /// A storage root (`tdrive/v1/` on one storage connection), named in `format.json`.
    StorageId
);
id_type!(
    /// Any other object bound into a derivation or AAD (pack entries, metadata blobs).
    ObjectId
);
id_type!(
    /// A pairing link on the coordination server (keys.md §3.2).
    LinkId
);

fn write_uuid(f: &mut fmt::Formatter<'_>, bytes: &[u8; ID_LEN]) -> fmt::Result {
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            f.write_str("-")?;
        }
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

fn parse_uuid(s: &str) -> Result<[u8; ID_LEN], CryptoError> {
    const BAD: CryptoError = CryptoError::Malformed { what: "identifier is not a UUID string" };
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return Err(BAD);
    }
    let mut out = [0u8; ID_LEN];
    let mut nibbles = 0usize;
    for (i, &c) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return Err(BAD);
            }
            continue;
        }
        let value = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            // RFC 9562 §4: input is case-insensitive; output is always lower case.
            b'A'..=b'F' => c - b'A' + 10,
            _ => return Err(BAD),
        };
        let byte = &mut out[nibbles / 2];
        *byte = (*byte << 4) | value;
        nibbles += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRandom;

    #[test]
    fn uuid_text_round_trip() {
        let id = FileId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ]);
        assert_eq!(id.to_string(), "01234567-89ab-cdef-1032-547698badcfe");
        assert_eq!("01234567-89ab-cdef-1032-547698badcfe".parse::<FileId>().unwrap(), id);
        assert_eq!("01234567-89AB-CDEF-1032-547698BADCFE".parse::<FileId>().unwrap(), id);
        assert_eq!(format!("{id:?}"), "FileId(01234567-89ab-cdef-1032-547698badcfe)");
    }

    #[test]
    fn rejects_malformed_text() {
        for bad in [
            "",
            "01234567-89ab-cdef-1032-547698badcf",
            "01234567x89ab-cdef-1032-547698badcfe",
            "01234567-89ag-cdef-1032-547698badcfe",
            "01234567-89ab-cdef-1032-547698badcfé",
        ] {
            assert!(bad.parse::<AccountId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn random_ids_are_uuid_v4() {
        let id = DeviceId::random(&mut OsRandom).unwrap();
        assert_eq!(id.0[6] >> 4, 4);
        assert_eq!(id.0[8] >> 6, 0b10);
        assert_ne!(id, DeviceId::random(&mut OsRandom).unwrap());
    }
}
// SPDX-License-Identifier: Apache-2.0
