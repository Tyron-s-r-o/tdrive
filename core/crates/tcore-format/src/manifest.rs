//! `meta/format.json`: the authenticated, versioned description of a storage root.
//!
//! ```json
//! {"manifest":{"format":"tdrive","version":{"major":1,"minor":0},
//!              "storage_id":"…uuid…","revision":1,"created_at":1765000000,
//!              "content":{"block_size":1048576,"segment_blocks":256},
//!              "pack_threshold":131072},
//!  "mac":"<base64url, no padding>"}
//! ```
//!
//! `mac = HMAC-SHA256(manifest_key, "tdrive/manifest" ‖ M)` where `M` is the exact byte
//! sequence of the `manifest` value as stored (no re-serialisation), and `manifest_key` is
//! derived from the master key with a label that has no version in it — the envelope and its
//! MAC never change, so any version can be verified before it is interpreted.
//!
//! Version rules ([`negotiate`]):
//!
//! - **major** = incompatible. A newer major: refuse to read and write, ask for an app
//!   update. An older major: only a build that still reads it may open it (none for 1).
//! - **minor** = additive (new object kinds or flags, which older readers refuse one object
//!   at a time). A newer minor: read and write own objects, never rewrite the manifest.
//! - **downgrade protection**: the MAC stops forgery; replay of an older genuine manifest is
//!   caught by the high-water mark (storage id, version, revision) each device persists,
//!   which never moves down. A rewrite always increments `revision`.

use base64ct::Encoding as _;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use tcore_crypto::{ManifestKey, StorageId, hash};

use crate::content::ContentParams;
use crate::pack::SMALL_FILE_THRESHOLD;
use crate::{FORMAT_MAJOR, FORMAT_MINOR};

/// Largest `format.json` accepted.
pub const MAX_MANIFEST_LEN: usize = 64 * 1024;
/// The value of the `format` field.
pub const FORMAT_NAME: &str = "tdrive";
/// Domain-separation prefix of the MAC input.
pub const MAC_LABEL: &[u8] = b"tdrive/manifest";

/// Why a manifest was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    /// Larger than [`MAX_MANIFEST_LEN`].
    TooLarge,
    /// Not valid JSON of the expected shape, or authentic but invalid content.
    Malformed(&'static str),
    /// The MAC does not verify: wrong account or modified file.
    BadMac,
    /// Written by a newer, incompatible format; update the app.
    NewerMajor {
        /// Major version found.
        major: u8,
    },
    /// Written by an older format this build cannot read.
    OlderMajor {
        /// Major version found.
        major: u8,
    },
    /// Older than a manifest this device has already seen: a rollback.
    Rollback {
        /// The high-water mark this device holds.
        seen: HighWater,
    },
    /// The manifest belongs to another storage root.
    StorageMismatch,
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("format.json is too large"),
            Self::Malformed(what) => write!(f, "format.json is malformed: {what}"),
            Self::BadMac => f.write_str("format.json failed authentication"),
            Self::NewerMajor { major } => write!(f, "storage uses format {major}; update the app"),
            Self::OlderMajor { major } => write!(f, "storage uses old format {major}"),
            Self::Rollback { .. } => f.write_str("format.json was rolled back"),
            Self::StorageMismatch => f.write_str("format.json belongs to another storage root"),
        }
    }
}

impl std::error::Error for ManifestError {}

/// A format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FormatVersion {
    /// Incompatible changes.
    pub major: u8,
    /// Additive changes.
    pub minor: u8,
}

impl FormatVersion {
    /// The version this build writes.
    pub const CURRENT: Self = Self { major: FORMAT_MAJOR, minor: FORMAT_MINOR };
}

/// Default content parameters for new files in this root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDefaults {
    /// Plaintext bytes per block.
    pub block_size: u32,
    /// Blocks per segment.
    pub segment_blocks: u32,
}

/// The content of `format.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Always [`FORMAT_NAME`].
    pub format: String,
    /// Highest format version written to this root.
    pub version: FormatVersion,
    /// Random id of the storage root, chosen at creation.
    #[serde(with = "uuid_text")]
    pub storage_id: StorageId,
    /// Incremented on every rewrite.
    pub revision: u64,
    /// Unix seconds of creation.
    pub created_at: u64,
    /// Defaults for new files (each segment header records its own).
    pub content: ContentDefaults,
    /// Files below this size are packed.
    pub pack_threshold: u64,
}

impl Manifest {
    /// The manifest of a new storage root.
    #[must_use]
    pub fn new(storage_id: StorageId, created_at: u64) -> Self {
        let v1 = ContentParams::V1;
        Self {
            format: FORMAT_NAME.to_owned(),
            version: FormatVersion::CURRENT,
            storage_id,
            revision: 1,
            created_at,
            content: ContentDefaults {
                block_size: v1.block_size(),
                segment_blocks: v1.segment_blocks(),
            },
            pack_threshold: SMALL_FILE_THRESHOLD,
        }
    }

    /// The same manifest with the next revision, for a rewrite.
    #[must_use]
    pub fn next_revision(&self) -> Self {
        Self { revision: self.revision.saturating_add(1), ..self.clone() }
    }

    /// The validated content defaults.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Malformed`] if they are out of range.
    pub fn content_params(&self) -> Result<ContentParams, ManifestError> {
        ContentParams::new(self.content.block_size, self.content.segment_blocks)
            .map_err(|_| ManifestError::Malformed("content parameters out of range"))
    }

    fn validate(&self) -> Result<(), ManifestError> {
        if self.format != FORMAT_NAME {
            return Err(ManifestError::Malformed("not a tDrive manifest"));
        }
        self.content_params()?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct Outer<'a> {
    #[serde(borrow)]
    manifest: &'a RawValue,
    mac: String,
}

fn mac(key: &ManifestKey, raw: &str) -> [u8; 32] {
    hash::hmac_sha256(key.expose_secret(), &[MAC_LABEL, raw.as_bytes()])
}

/// Serialises and authenticates a manifest: the bytes of `format.json`.
///
/// # Errors
///
/// [`ManifestError::Malformed`] if serialisation fails.
pub fn encode(key: &ManifestKey, manifest: &Manifest) -> Result<Vec<u8>, ManifestError> {
    let raw = serde_json::to_string(manifest).map_err(|_| ManifestError::Malformed("serialise"))?;
    let tag = base64ct::Base64UrlUnpadded::encode_string(&mac(key, &raw));
    Ok(format!("{{\"manifest\":{raw},\"mac\":\"{tag}\"}}").into_bytes())
}

/// Verifies and parses `format.json`. The MAC is checked before the content is interpreted.
///
/// # Errors
///
/// [`ManifestError::TooLarge`], [`ManifestError::Malformed`], [`ManifestError::BadMac`].
pub fn decode(key: &ManifestKey, bytes: &[u8]) -> Result<Manifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST_LEN {
        return Err(ManifestError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ManifestError::Malformed("not UTF-8"))?;
    let outer: Outer<'_> = serde_json::from_str(text)
        .map_err(|_| ManifestError::Malformed("not a manifest envelope"))?;
    let tag = base64ct::Base64UrlUnpadded::decode_vec(&outer.mac)
        .map_err(|_| ManifestError::Malformed("mac is not base64url"))?;
    let raw = outer.manifest.get();
    if !hash::hmac_sha256_verify(key.expose_secret(), &[MAC_LABEL, raw.as_bytes()], &tag) {
        return Err(ManifestError::BadMac);
    }
    let manifest: Manifest =
        serde_json::from_str(raw).map_err(|_| ManifestError::Malformed("manifest fields"))?;
    manifest.validate()?;
    Ok(manifest)
}

/// The newest manifest a device has accepted for a storage root. Persist it (it serialises
/// with serde) and pass it to [`negotiate`] every time `format.json` is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighWater {
    /// The storage root.
    #[serde(with = "uuid_text")]
    pub storage_id: StorageId,
    /// Highest version seen.
    pub version: FormatVersion,
    /// Highest revision seen at that version.
    pub revision: u64,
}

/// What this build may do with a storage root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compatibility {
    /// Same version or older minor: read, write and (when upgrading) rewrite the manifest.
    Full,
    /// Newer minor: read; write objects of this build's minor; do not rewrite the manifest.
    /// Objects of unknown kinds or flags fail individually.
    NewerMinor {
        /// The manifest's minor version.
        minor: u8,
    },
}

impl Compatibility {
    /// Whether this build may write objects.
    #[must_use]
    pub const fn may_write(self) -> bool {
        matches!(self, Self::Full | Self::NewerMinor { .. })
    }

    /// Whether this build may rewrite `format.json`.
    #[must_use]
    pub const fn may_rewrite_manifest(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Applies the version rules and the rollback check to an authentic manifest. Returns what
/// this build may do and the new high-water mark to persist.
///
/// # Errors
///
/// [`ManifestError::StorageMismatch`], [`ManifestError::Rollback`],
/// [`ManifestError::NewerMajor`], [`ManifestError::OlderMajor`].
pub fn negotiate(
    manifest: &Manifest,
    seen: Option<&HighWater>,
) -> Result<(Compatibility, HighWater), ManifestError> {
    let found = HighWater {
        storage_id: manifest.storage_id,
        version: manifest.version,
        revision: manifest.revision,
    };
    if let Some(seen) = seen {
        if seen.storage_id != manifest.storage_id {
            return Err(ManifestError::StorageMismatch);
        }
        if (found.version, found.revision) < (seen.version, seen.revision) {
            return Err(ManifestError::Rollback { seen: *seen });
        }
    }
    let major = manifest.version.major;
    if major > FORMAT_MAJOR {
        return Err(ManifestError::NewerMajor { major });
    }
    if major < FORMAT_MAJOR {
        return Err(ManifestError::OlderMajor { major });
    }
    let compatibility = if manifest.version.minor > FORMAT_MINOR {
        Compatibility::NewerMinor { minor: manifest.version.minor }
    } else {
        Compatibility::Full
    };
    Ok((compatibility, found))
}

mod uuid_text {
    use serde::{Deserialize, Deserializer, Serializer};
    use tcore_crypto::StorageId;

    pub fn serialize<S: Serializer>(id: &StorageId, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<StorageId, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(|_| serde::de::Error::custom("storage_id is not a UUID"))
    }
}
// SPDX-License-Identifier: Apache-2.0
