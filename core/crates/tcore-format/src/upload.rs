//! "Seal on arrival": what the upload gateway writes in the Automatic photo-backup mode.
//!
//!
//! The gateway receives plaintext and must never keep it. At upload creation it draws a
//! random file id and file key, seals the key to the account's X25519 public key and
//! discards everything but the sealed copy and the running encryptor. The body is encrypted
//! block by block as it arrives into **ordinary content segments** ([`crate::content`]), so
//! the client adopts the upload by re-wrapping one key — no re-encryption, no download.
//!
//! ```text
//! upload envelope (114 bytes), stored next to the segment blobs
//! 0   8  object header (kind 0x05)
//! 8  16  file_id
//! 24 90  wrapped key, scheme 0x02 (sealed), purpose 0x04,
//!        context file_id ‖ binding, binding = the envelope's 8-byte object header
//! ```
//!
//! The envelope's header and file id are authenticated by the sealed key's AAD. Sealing does not
//! authenticate the sender: anyone holding the public key (the gateway, by design) can make
//! an envelope, so a client adopts only uploads its server lists.
//!
//! This module and [`crate::content`] need only `tcore-crypto` without default features:
//! the server depends on `tcore-format` with `default-features = false`.

use std::fmt;

use tcore_crypto::header::{HEADER_LEN, ObjectHeader, ObjectKind};
use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{FileId, FileKey, IdentityKeyPair, IdentityPublicKey, wrap};

use crate::FormatError;
use crate::content::{CiphertextChunk, ContentParams, StreamEncryptor};

/// Length of an upload envelope.
pub const ENVELOPE_LEN: usize = HEADER_LEN + 16 + wrap::SEALED_LEN;

/// The gateway side of one sealed upload: holds the encryptor (and so the file key) in RAM
/// only, never the plaintext beyond the current block.
pub struct SealedUpload {
    file_id: FileId,
    envelope: Vec<u8>,
    encryptor: StreamEncryptor,
}

impl SealedUpload {
    /// Starts an upload: new file id and key, the key sealed to `account_public_key`.
    ///
    /// # Errors
    ///
    /// [`tcore_crypto::CryptoError::WeakPublicKey`] for a low-order key; random-source
    /// failures.
    pub fn start(
        account_public_key: &IdentityPublicKey,
        params: ContentParams,
        rng: &mut impl SecureRandom,
    ) -> Result<Self, FormatError> {
        let file_id = FileId::random(rng)?;
        let file_key = FileKey::generate(rng)?;
        let header = ObjectHeader::current(ObjectKind::UploadEnvelope).encode();
        let sealed = wrap::seal_file_key(account_public_key, &file_id, &header, &file_key, rng)?;
        let mut envelope = Vec::with_capacity(ENVELOPE_LEN);
        envelope.extend_from_slice(&header);
        envelope.extend_from_slice(file_id.as_bytes());
        envelope.extend_from_slice(&sealed);
        Ok(Self { file_id, envelope, encryptor: StreamEncryptor::new(file_key, file_id, params) })
    }

    /// The upload's file id (also inside the envelope).
    #[must_use]
    pub const fn file_id(&self) -> FileId {
        self.file_id
    }

    /// The envelope to store with the segments (for example `<name>.env` in the inbox).
    #[must_use]
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    /// Encrypts received plaintext; returns the ciphertext to append to the segment blobs.
    ///
    /// # Errors
    ///
    /// As [`StreamEncryptor::update`].
    pub fn update(
        &mut self,
        plaintext: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<Vec<CiphertextChunk>, FormatError> {
        self.encryptor.update(plaintext, rng)
    }

    /// Plaintext bytes received so far: the `Upload-Offset` to report.
    #[must_use]
    pub fn plaintext_accepted(&self) -> u64 {
        self.encryptor.plaintext_accepted()
    }

    /// Plaintext bytes held in RAM (at most one block).
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.encryptor.buffered_len()
    }

    /// Encrypts the final block once the body is complete. The file key is dropped
    /// (and zeroised) with `self`.
    ///
    /// # Errors
    ///
    /// As [`StreamEncryptor::finish`].
    pub fn finish(self, rng: &mut impl SecureRandom) -> Result<Vec<CiphertextChunk>, FormatError> {
        self.encryptor.finish(rng)
    }
}

impl fmt::Debug for SealedUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedUpload")
            .field("file_id", &self.file_id)
            .field("accepted", &self.plaintext_accepted())
            .finish_non_exhaustive()
    }
}

/// The file id recorded in an envelope (no key needed; authenticated only by
/// [`open_envelope`]).
///
/// # Errors
///
/// Object-header errors; [`FormatError::Malformed`] for a wrong length.
pub fn envelope_file_id(envelope: &[u8]) -> Result<FileId, FormatError> {
    ObjectHeader::decode_kind(envelope, ObjectKind::UploadEnvelope)?;
    if envelope.len() != ENVELOPE_LEN {
        return Err(FormatError::Malformed { what: "upload envelope length" });
    }
    Ok(FileId::from_slice(&envelope[HEADER_LEN..HEADER_LEN + 16])?)
}

/// The client side: opens an envelope with the account's identity key pair.
///
/// # Errors
///
/// As [`envelope_file_id`], plus the errors of [`wrap::open_sealed_file_key`].
pub fn open_envelope(
    identity: &IdentityKeyPair,
    envelope: &[u8],
) -> Result<(FileId, FileKey), FormatError> {
    let file_id = envelope_file_id(envelope)?;
    let key = wrap::open_sealed_file_key(
        identity,
        &file_id,
        &envelope[..HEADER_LEN],
        &envelope[HEADER_LEN + 16..],
    )?;
    Ok((file_id, key))
}
// SPDX-License-Identifier: Apache-2.0
