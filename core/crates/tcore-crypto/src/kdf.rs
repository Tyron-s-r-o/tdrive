//! HKDF-SHA256 (RFC 5869) and the derivation labels of the format.
//!
//! Every derivation is `HKDF-SHA256(ikm, salt, info = label ‖ context)` where the label is a
//! fixed ASCII string from the table below and the context is a fixed-length sequence of
//! fields, so no two derivations can share an `info` string. The salt is empty unless stated.
//! `docs/format/keys.md` is the normative copy of this table.

use sha2::Sha256;

use crate::CryptoError;
use crate::aead::{AeadKey, KEY_LEN};
use crate::keys::SecretMaterial;

/// HKDF info labels. Each is followed only by the fixed-length context named in its doc.
pub mod label {
    /// KEK from the OPAQUE `export_key`; context `account_id`.
    pub const KEK: &[u8] = b"tdrive/v1/kek";
    /// Recovery wrapping key from the phrase entropy; no context.
    pub const RECOVERY_WRAP: &[u8] = b"tdrive/v1/recovery-wrap";
    /// Recovery authentication key from the phrase entropy; no context.
    pub const RECOVERY_AUTH: &[u8] = b"tdrive/v1/recovery-auth";
    /// Metadata key from the master key; no context.
    pub const METADATA: &[u8] = b"tdrive/v1/derive/metadata";
    /// X25519 identity secret from the master key; no context.
    pub const IDENTITY_X25519: &[u8] = b"tdrive/v1/derive/identity-x25519";
    /// Ed25519 account signing seed from the master key; no context (shared albums,
    /// `shared-albums.md` §2).
    pub const IDENTITY_ED25519: &[u8] = b"tdrive/v1/derive/identity-ed25519";
    /// Collection key from the master key; context `collection_id ‖ epoch (u32 BE)`.
    pub const COLLECTION: &[u8] = b"tdrive/v1/derive/collection";
    /// Key of a metadata blob (snapshot, log segment) from the metadata key; context
    /// `object_id`.
    pub const METADATA_BLOB: &[u8] = b"tdrive/v1/derive/blob";
    /// `format.json` MAC key from the master key. Deliberately without a version: the
    /// manifest must be verifiable before its version is known.
    pub const MANIFEST_MAC: &[u8] = b"tdrive/manifest/mac-key";
    /// Key and nonce of a sealed (X25519) key; salt `ephemeral_pk ‖ recipient_pk`.
    pub const SEAL: &[u8] = b"tdrive/v1/seal";
    /// Segment key and nonce prefix of file content; salt = the segment header's random salt;
    /// context `file_id ‖ segment_index (u32 BE)`.
    pub const CONTENT: &[u8] = b"tdrive/v1/content";
    /// Key and nonce of a pack entry; salt = the entry's random salt; context `object_id`.
    pub const PACK_ENTRY: &[u8] = b"tdrive/v1/pack-entry";
    /// AEAD key of sealed metadata objects (ops, checkpoints, …) from the metadata key; no
    /// context.
    pub const OBJECT: &[u8] = b"tdrive/v1/derive/object";

    // Device pairing (keys.md §3.2). `PAIR_CODE` and `PAIR_SEAL` are HKDF info labels; the other
    // three prefix associated data or an HMAC message and are listed here so that one test keeps
    // every label of the format prefix-free.

    /// Confirmation code from the pairing secret; salt `link_id`; context
    /// `hello_nonce ‖ tv_public_key ‖ SHA-256(server_origin)`, 8 bytes of output.
    pub const PAIR_CODE: &[u8] = b"tdrive/v1/pair/code";
    /// Key and nonce of a sealed pairing grant; ikm `shared ‖ pairing_secret`, salt
    /// `ephemeral_pk ‖ tv_public_key`; context `link_id`.
    pub const PAIR_SEAL: &[u8] = b"tdrive/v1/pair/seal";
    /// AEAD associated data of the grant: `label ‖ link_id ‖ account_id ‖ SHA-256(origin)`.
    pub const PAIR_GRANT: &[u8] = b"tdrive/v1/pair/grant";
    /// AEAD associated data of the challenge: `label ‖ link_id ‖ approver device_id`.
    pub const PAIR_CHALLENGE: &[u8] = b"tdrive/v1/pair/challenge";
    /// HMAC message prefix of the challenge response: `label ‖ link_id ‖ SHA-256(grant)`.
    pub const PAIR_RESPONSE: &[u8] = b"tdrive/v1/pair/response";

    /// Every label, for the uniqueness test and the specification.
    pub const ALL: &[&[u8]] = &[
        KEK,
        RECOVERY_WRAP,
        RECOVERY_AUTH,
        METADATA,
        IDENTITY_X25519,
        IDENTITY_ED25519,
        COLLECTION,
        METADATA_BLOB,
        MANIFEST_MAC,
        SEAL,
        CONTENT,
        PACK_ENTRY,
        OBJECT,
        PAIR_CODE,
        PAIR_SEAL,
        PAIR_GRANT,
        PAIR_CHALLENGE,
        PAIR_RESPONSE,
    ];
}

/// Maximum HKDF-SHA256 output length (255 × 32 bytes).
pub const MAX_OUTPUT: usize = 255 * 32;

/// HKDF-SHA256 with `info` given as parts that are concatenated.
///
/// # Errors
///
/// [`CryptoError::KdfOutputTooLong`] if `okm` is longer than [`MAX_OUTPUT`].
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
    okm: &mut [u8],
) -> Result<(), CryptoError> {
    hkdf::Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand_multi_info(info, okm)
        .map_err(|_| CryptoError::KdfOutputTooLong)
}

/// Derives a 32-byte secret. Cannot fail: 32 bytes is far below the HKDF output limit, so
/// the `expect` documents an impossibility, not an input-dependent panic.
pub(crate) fn derive_32(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_sha256(ikm, salt, info, &mut out).expect("32 bytes is within the HKDF-SHA256 limit");
    out
}

/// Derives an AEAD key and `nonce_material.len()` further bytes (a nonce or nonce prefix)
/// from a secret: `okm = HKDF-SHA256(secret, salt, info)`, key = `okm[0..32]`,
/// nonce material = `okm[32..]`.
///
/// This is how `tcore-format` keys content segments and pack entries without handling raw
/// key bytes.
///
/// # Errors
///
/// [`CryptoError::KdfOutputTooLong`] if `nonce_material` is longer than 8128 bytes.
pub fn derive_aead(
    secret: &impl SecretMaterial,
    salt: &[u8],
    info: &[&[u8]],
    nonce_material: &mut [u8],
) -> Result<AeadKey, CryptoError> {
    derive_aead_from_bytes(secret.material(), salt, info, nonce_material)
}

pub(crate) fn derive_aead_from_bytes(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
    nonce_material: &mut [u8],
) -> Result<AeadKey, CryptoError> {
    let len = KEY_LEN + nonce_material.len();
    if len > MAX_OUTPUT {
        return Err(CryptoError::KdfOutputTooLong);
    }
    let mut okm = zeroize::Zeroizing::new(vec![0u8; len]);
    hkdf_sha256(ikm, salt, info, &mut okm)?;
    let mut key = zeroize::Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&okm[..KEY_LEN]);
    nonce_material.copy_from_slice(&okm[KEY_LEN..]);
    Ok(AeadKey::from_bytes(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_label_is_a_prefix_of_another() {
        for (i, a) in label::ALL.iter().enumerate() {
            for (j, b) in label::ALL.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
        }
    }

    #[test]
    fn derive_aead_splits_the_output() {
        let mut nonce = [0u8; 16];
        let key = derive_aead_from_bytes(b"ikm", b"salt", &[b"info"], &mut nonce).unwrap();
        let mut okm = [0u8; 48];
        hkdf_sha256(b"ikm", b"salt", &[b"info"], &mut okm).unwrap();
        assert_eq!(nonce, okm[32..]);
        let expected = AeadKey::from_bytes(okm[..32].try_into().unwrap());
        let n = [0u8; 24];
        assert_eq!(key.seal(&n, b"", b"x").unwrap(), expected.seal(&n, b"", b"x").unwrap());
    }
}
// SPDX-License-Identifier: Apache-2.0
