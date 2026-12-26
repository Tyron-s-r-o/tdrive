//! Anonymous public-key encryption to an X25519 key ("sealing").
//!
//! The construction is the X25519 recipient stanza of age (age-encryption.org/v1), with our
//! label, XChaCha20-Poly1305 and associated data:
//!
//! ```text
//! esk          = 32 random bytes (clamped by X25519)
//! epk          = X25519(esk, 9)
//! shared       = X25519(esk, recipient_pk)          refused if all-zero (low-order key)
//! okm          = HKDF-SHA256(ikm = shared, salt = epk ‖ recipient_pk,
//!                            info = "tdrive/v1/seal"), 56 bytes
//! key, nonce   = okm[0..32], okm[32..56]
//! output       = epk ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext)
//! ```
//!
//! Each ephemeral key is used for exactly one message, so the derived nonce is never reused.
//! Unlike libsodium's `crypto_box_seal` this binds associated data (the purpose and the file
//! id), needs no `XSalsa20` or `BLAKE2b`, and has the same structure as every other key schedule
//! of the format. Anyone who knows the public key can seal: sealing authenticates nothing
//! about the sender.

use zeroize::Zeroizing;

use crate::CryptoError;
use crate::aead::TAG_LEN;
use crate::kdf::{derive_aead_from_bytes, label};
use crate::keys::{IdentityKeyPair, IdentityPublicKey};
use crate::rng::{SecureRandom, random_array};

/// Length of the ephemeral public key that starts every sealed message.
pub const EPHEMERAL_LEN: usize = 32;
/// Bytes a sealed message adds to its plaintext.
pub const OVERHEAD: usize = EPHEMERAL_LEN + TAG_LEN;

/// Seals `plaintext` to `recipient`, binding `aad`. Returns `epk ‖ ciphertext ‖ tag`.
///
/// # Errors
///
/// [`CryptoError::WeakPublicKey`] for a low-order recipient key,
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn seal(
    recipient: &IdentityPublicKey,
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    seal_with_psk(recipient, &[], &[label::SEAL], aad, plaintext, rng)
}

/// Opens a message made by [`seal`] with the recipient's key pair.
///
/// # Errors
///
/// [`CryptoError::Malformed`] if shorter than [`OVERHEAD`], [`CryptoError::WeakPublicKey`]
/// for a low-order ephemeral key, [`CryptoError::AuthenticationFailed`] otherwise.
pub fn open(identity: &IdentityKeyPair, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_with_psk(identity, &[], &[label::SEAL], aad, sealed)
}

/// The construction above with `ikm = shared ‖ psk` and `info` given as parts. With an empty
/// `psk` and `info = [label::SEAL]` it is exactly [`seal`]; device pairing (keys.md §3.2) mixes
/// in the pairing secret and uses its own label.
pub(crate) fn seal_with_psk(
    recipient: &IdentityPublicKey,
    psk: &[u8],
    info: &[&[u8]],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let ephemeral = IdentityKeyPair::from_secret_bytes(random_array(rng)?);
    let epk = ephemeral.public_key();
    let shared = ephemeral.diffie_hellman(recipient)?;
    let ikm = Zeroizing::new([shared.as_slice(), psk].concat());
    let mut nonce = [0u8; 24];
    let key = derive_aead_from_bytes(
        &ikm,
        &[epk.as_bytes().as_slice(), recipient.as_bytes()].concat(),
        info,
        &mut nonce,
    )?;
    let mut body = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
    body.extend_from_slice(plaintext);
    key.seal_in_place(&nonce, aad, &mut body)?;
    let mut out = Vec::with_capacity(OVERHEAD + plaintext.len());
    out.extend_from_slice(epk.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a message made by [`seal_with_psk`] with the same `psk` and `info`.
pub(crate) fn open_with_psk(
    identity: &IdentityKeyPair,
    psk: &[u8],
    info: &[&[u8]],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < OVERHEAD {
        return Err(CryptoError::Malformed { what: "sealed message shorter than its overhead" });
    }
    let (epk, body) = sealed.split_at(EPHEMERAL_LEN);
    let epk = IdentityPublicKey::from_slice(epk)?;
    let shared = identity.diffie_hellman(&epk)?;
    let ikm = Zeroizing::new([shared.as_slice(), psk].concat());
    let mut nonce = [0u8; 24];
    let key = derive_aead_from_bytes(
        &ikm,
        &[epk.as_bytes().as_slice(), identity.public_key().as_bytes()].concat(),
        info,
        &mut nonce,
    )?;
    let mut buffer = body.to_vec();
    key.open_in_place(&nonce, aad, &mut buffer)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRandom;

    #[test]
    fn round_trip_and_aad_binding() {
        let identity = IdentityKeyPair::from_secret_bytes([7; 32]);
        let sealed = seal(&identity.public_key(), b"aad", b"secret", &mut OsRandom).unwrap();
        assert_eq!(sealed.len(), OVERHEAD + 6);
        assert_eq!(open(&identity, b"aad", &sealed).unwrap(), b"secret");
        assert_eq!(open(&identity, b"other", &sealed), Err(CryptoError::AuthenticationFailed));
        assert!(matches!(
            open(&identity, b"aad", &sealed[..47]),
            Err(CryptoError::Malformed { .. })
        ));
    }

    #[test]
    fn low_order_ephemeral_key_is_refused() {
        let identity = IdentityKeyPair::from_secret_bytes([7; 32]);
        let mut forged = vec![0u8; OVERHEAD + 4];
        forged[0] = 1; // u = 1 is a low-order point
        assert_eq!(open(&identity, b"", &forged), Err(CryptoError::WeakPublicKey));
    }
}
// SPDX-License-Identifier: Apache-2.0
