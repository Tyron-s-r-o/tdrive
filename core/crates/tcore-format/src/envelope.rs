//! Sealed metadata objects: op-log operations, box checkpoints, the storage connection and
//! other small objects encrypted under the metadata key.
//!
//! ```text
//! 0   8  object header (kind 0x04)
//! 8   1  purpose
//! 9  24  nonce (random)
//! 33  …  XChaCha20-Poly1305(object_key, nonce, aad, padded plaintext) ‖ tag (16)
//!
//! object_key = HKDF-SHA256(metadata_key, "", "tdrive/v1/derive/object")
//! aad        = bytes[0..9] ‖ purpose label ‖ purpose context
//! padded     = plaintext ‖ 0x80 ‖ 0x00 …   to the next multiple of 128 bytes (ISO/IEC 7816-4)
//! ```
//!
//! | purpose | object | label | context |
//! |---|---|---|---|
//! | 0x01 | op-log operation | `tdrive-op-v1` | `account_id ‖ device_id ‖ client_op_id` |
//! | 0x02 | checkpoint `meta/heads/<device_id>` | `tdrive/v1/obj/checkpoint` | `device_id` |
//! | 0x03 | storage connection | `tdrive/v1/obj/storage-connection` | `account_id ‖ version (u64 BE)` |
//! | 0x04 | device display name | `tdrive/v1/obj/device-name` | `account_id ‖ device_id` |
//! | 0x05 | snapshot locator | `tdrive/v1/obj/snapshot-locator` | `account_id ‖ seq (u64 BE)` |
//! | 0x06 | share record (`shares.md` §8) | `tdrive/v1/obj/share-record` | `account_id ‖ share_id ‖ version (u64 BE)` |
//!
//! Padding hides the exact length of names inside ops from the server, which sees every op.
//! The plaintext body itself (operation encoding) belongs to the metadata layer.

use tcore_crypto::aead::{NONCE_LEN, TAG_LEN};
use tcore_crypto::header::{HEADER_LEN, ObjectHeader, ObjectKind};
use tcore_crypto::kdf::{derive_aead, label};
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{AccountId, AeadKey, CryptoError, DeviceId, MetadataKey, OpId};
use zeroize::Zeroizing;

use crate::FormatError;

/// Plaintext is padded to a multiple of this many bytes.
pub const PADDING_BUCKET: usize = 128;
/// Length of header, purpose and nonce.
pub const PREFIX_LEN: usize = HEADER_LEN + 1 + NONCE_LEN;
/// Bytes a sealed object adds besides padding.
pub const OVERHEAD: usize = PREFIX_LEN + TAG_LEN;
/// Largest sealed op the server accepts.
pub const MAX_OP_PAYLOAD: usize = 64 * 1024;
/// Largest sealed object of any other purpose.
pub const MAX_OBJECT_LEN: usize = 1 << 20;
/// Largest sealed share record (`shares.md` §8).
pub const MAX_SHARE_RECORD_LEN: usize = 32 * 1024;

/// What a sealed object is and the context it is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectContext {
    /// An op-log operation.
    Op {
        /// Account.
        account: AccountId,
        /// Authoring device (the outer `device_id` the server returns).
        device: DeviceId,
        /// The op's `client_op_id`.
        op: OpId,
    },
    /// A device's checkpoint on the box (`meta/heads/<device_id>`).
    Checkpoint {
        /// The device that wrote it.
        device: DeviceId,
    },
    /// The storage connection (provider, host, user, SSH key) kept on the server.
    StorageConnection {
        /// Account.
        account: AccountId,
        /// The version the server will assign (`expected_version + 1`).
        version: u64,
    },
    /// A device's display name kept on the server.
    DeviceName {
        /// Account.
        account: AccountId,
        /// The device named.
        device: DeviceId,
    },
    /// The locator of a snapshot registered with the server.
    SnapshotLocator {
        /// Account.
        account: AccountId,
        /// The snapshot's sequence number.
        seq: u64,
    },
    /// The record of a share link kept on the server (`shares.md` §8).
    ShareRecord {
        /// Account.
        account: AccountId,
        /// The share id (16 raw bytes, `shares.md` §2).
        share: [u8; 16],
        /// The `record_version` the server will assign (1 at creation, then
        /// `expected_version + 1`).
        version: u64,
    },
}

impl ObjectContext {
    /// The purpose byte.
    #[must_use]
    pub const fn purpose(&self) -> u8 {
        match self {
            Self::Op { .. } => 0x01,
            Self::Checkpoint { .. } => 0x02,
            Self::StorageConnection { .. } => 0x03,
            Self::DeviceName { .. } => 0x04,
            Self::SnapshotLocator { .. } => 0x05,
            Self::ShareRecord { .. } => 0x06,
        }
    }

    /// The AAD label.
    #[must_use]
    pub const fn label(&self) -> &'static [u8] {
        match self {
            Self::Op { .. } => b"tdrive-op-v1",
            Self::Checkpoint { .. } => b"tdrive/v1/obj/checkpoint",
            Self::StorageConnection { .. } => b"tdrive/v1/obj/storage-connection",
            Self::DeviceName { .. } => b"tdrive/v1/obj/device-name",
            Self::SnapshotLocator { .. } => b"tdrive/v1/obj/snapshot-locator",
            Self::ShareRecord { .. } => b"tdrive/v1/obj/share-record",
        }
    }

    fn context(&self) -> Vec<u8> {
        match self {
            Self::Op { account, device, op } => {
                [account.as_bytes().as_slice(), device.as_bytes(), op.as_bytes()].concat()
            }
            Self::Checkpoint { device } => device.as_bytes().to_vec(),
            Self::StorageConnection { account, version } => {
                [account.as_bytes().as_slice(), &version.to_be_bytes()].concat()
            }
            Self::DeviceName { account, device } => {
                [account.as_bytes().as_slice(), device.as_bytes()].concat()
            }
            Self::SnapshotLocator { account, seq } => {
                [account.as_bytes().as_slice(), &seq.to_be_bytes()].concat()
            }
            Self::ShareRecord { account, share, version } => {
                [account.as_bytes().as_slice(), share, &version.to_be_bytes()].concat()
            }
        }
    }

    const fn limit(&self) -> usize {
        match self {
            Self::Op { .. } => MAX_OP_PAYLOAD,
            Self::ShareRecord { .. } => MAX_SHARE_RECORD_LEN,
            _ => MAX_OBJECT_LEN,
        }
    }
}

const fn padded_len(plaintext_len: usize) -> usize {
    (plaintext_len / PADDING_BUCKET + 1) * PADDING_BUCKET
}

/// Length of the sealed object for a plaintext of `plaintext_len` bytes.
#[must_use]
pub const fn sealed_len(plaintext_len: usize) -> usize {
    OVERHEAD + padded_len(plaintext_len)
}

/// Largest plaintext that fits the limit of this kind of object.
#[must_use]
pub const fn max_plaintext(context: &ObjectContext) -> usize {
    let body = context.limit() - OVERHEAD;
    body - body % PADDING_BUCKET - 1
}

fn object_key(key: &MetadataKey) -> Result<AeadKey, FormatError> {
    Ok(derive_aead(key, &[], &[label::OBJECT], &mut [])?)
}

fn aad(prefix: &[u8], context: &ObjectContext) -> Vec<u8> {
    [prefix, context.label(), &context.context()].concat()
}

/// Seals a metadata object.
///
/// # Errors
///
/// [`FormatError::TooLarge`] past the limit of the purpose (64 KiB for ops, sealed size);
/// random-source failures.
pub fn seal(
    key: &MetadataKey,
    context: &ObjectContext,
    plaintext: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, FormatError> {
    if plaintext.len() > max_plaintext(context) {
        return Err(FormatError::TooLarge { limit: max_plaintext(context) });
    }
    let nonce: [u8; NONCE_LEN] = random_array(rng)?;
    let mut out = Vec::with_capacity(sealed_len(plaintext.len()));
    out.extend_from_slice(&ObjectHeader::current(ObjectKind::SealedObject).encode());
    out.push(context.purpose());
    out.extend_from_slice(&nonce);
    let mut body = Zeroizing::new(Vec::with_capacity(padded_len(plaintext.len()) + TAG_LEN));
    body.extend_from_slice(plaintext);
    body.push(0x80);
    body.resize(padded_len(plaintext.len()), 0);
    object_key(key)?.seal_in_place(&nonce, &aad(&out, context), &mut body)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed metadata object.
///
/// # Errors
///
/// Object-header errors and [`CryptoError::AuthenticationFailed`] as [`FormatError::Crypto`];
/// [`FormatError::WrongPurpose`]; [`FormatError::Malformed`] for a wrong length or padding.
pub fn open(
    key: &MetadataKey,
    context: &ObjectContext,
    sealed: &[u8],
) -> Result<Vec<u8>, FormatError> {
    ObjectHeader::decode_kind(sealed, ObjectKind::SealedObject)?;
    let Some(&purpose) = sealed.get(HEADER_LEN) else {
        return Err(FormatError::Malformed { what: "sealed object shorter than its prefix" });
    };
    if !(0x01..=0x06).contains(&purpose) {
        return Err(FormatError::Malformed { what: "unknown sealed-object purpose" });
    }
    if purpose != context.purpose() {
        return Err(FormatError::WrongPurpose { expected: context.purpose(), found: purpose });
    }
    if sealed.len() < OVERHEAD + PADDING_BUCKET
        || !(sealed.len() - OVERHEAD).is_multiple_of(PADDING_BUCKET)
        || sealed.len() > context.limit()
    {
        return Err(FormatError::Malformed { what: "sealed object length" });
    }
    let (prefix, body) = sealed.split_at(PREFIX_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&prefix[HEADER_LEN + 1..]);
    let mut buffer = Zeroizing::new(body.to_vec());
    object_key(key)?
        .open_in_place(&nonce, &aad(prefix, context), &mut buffer)
        .map_err(|_| FormatError::Crypto(CryptoError::AuthenticationFailed))?;
    let Some(end) = buffer.iter().rposition(|&b| b != 0) else {
        return Err(FormatError::Malformed { what: "padding" });
    };
    if buffer[end] != 0x80 {
        return Err(FormatError::Malformed { what: "padding" });
    }
    Ok(buffer[..end].to_vec())
}
// SPDX-License-Identifier: Apache-2.0
