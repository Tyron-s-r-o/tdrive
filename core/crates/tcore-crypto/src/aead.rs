//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03; libsodium's
//! `crypto_aead_xchacha20poly1305_ietf`): 32-byte key, 24-byte nonce, 16-byte tag appended to
//! the ciphertext.
//!
//! Nonces are never chosen by callers outside this crate and `tcore-format`: they come from
//! the key schedules in [`crate::kdf`] or from the random source.

use std::fmt;

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{Key, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CryptoError;

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 24;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// An XChaCha20-Poly1305 key. Zeroised on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct AeadKey(XChaCha20Poly1305);

impl ZeroizeOnDrop for AeadKey {}

impl AeadKey {
    /// A key from raw bytes (used for known-answer tests and by the key schedules).
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let bytes = Zeroizing::new(bytes);
        Self(XChaCha20Poly1305::new(Key::from_slice(&bytes[..])))
    }

    /// Encrypts `buffer` in place and appends the tag.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] if the message exceeds the cipher's limit (2^38 bytes),
    /// which no caller of the format produces.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let tag = self
            .0
            .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, buffer.as_mut_slice())
            .map_err(|_| CryptoError::Malformed { what: "message too long for the AEAD" })?;
        buffer.extend_from_slice(&tag);
        Ok(())
    }

    /// Verifies and decrypts `buffer` (ciphertext ‖ tag) in place; on success `buffer` holds
    /// the plaintext. On failure `buffer` is cleared.
    ///
    /// # Errors
    ///
    /// [`CryptoError::AuthenticationFailed`] if the tag does not verify or `buffer` is shorter
    /// than a tag.
    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let Some(split) = buffer.len().checked_sub(TAG_LEN) else {
            buffer.clear();
            return Err(CryptoError::AuthenticationFailed);
        };
        let (body, tag) = buffer.split_at_mut(split);
        let tag = Tag::clone_from_slice(tag);
        if self.0.decrypt_in_place_detached(XNonce::from_slice(nonce), aad, body, &tag).is_err() {
            buffer.zeroize();
            buffer.clear();
            return Err(CryptoError::AuthenticationFailed);
        }
        buffer.truncate(split);
        Ok(())
    }

    /// Encrypts `plaintext`; returns ciphertext ‖ tag.
    ///
    /// # Errors
    ///
    /// As [`AeadKey::seal_in_place`].
    pub fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut buffer = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buffer.extend_from_slice(plaintext);
        self.seal_in_place(nonce, aad, &mut buffer)?;
        Ok(buffer)
    }

    /// Verifies and decrypts ciphertext ‖ tag.
    ///
    /// # Errors
    ///
    /// [`CryptoError::AuthenticationFailed`] if the tag does not verify.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut buffer = ciphertext.to_vec();
        self.open_in_place(nonce, aad, &mut buffer)?;
        Ok(buffer)
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}
// SPDX-License-Identifier: Apache-2.0
