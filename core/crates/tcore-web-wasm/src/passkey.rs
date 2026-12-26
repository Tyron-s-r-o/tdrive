// SPDX-License-Identifier: Apache-2.0
//! The master key wrapped under a passkey's PRF output (`docs/format/keys.md` §7).
//!
//! ```text
//! cred_hash = SHA-256(credential_id)
//! key       = HKDF-SHA256(ikm = prf_output[32], salt = —,
//!                         info = "tdrive/v1/web/passkey/kek" ‖ account_id[16] ‖ cred_hash[32], L = 32)
//! blob      = version 0x01 ‖ nonce[24] ‖ XChaCha20-Poly1305(key, nonce, aad, MK[32])   73 bytes
//! aad       = "tdrive/v1/web/passkey/mk" ‖ version ‖ account_id[16] ‖ cred_hash[32]
//! ```
//!
//! After unwrapping, the caller compares the identity public key derived from the master key
//! with the key bundle's `public_key` ([`unwrap`] does it), so a server that swapped the blob
//! for one wrapping another key is refused.

use tcore_crypto::hash::{ct_eq, sha256};
use tcore_crypto::kdf::hkdf_sha256;
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{AccountId, AeadKey, CryptoError, IdentityPublicKey, MasterKey};
use zeroize::Zeroizing;

/// Version byte of the blob written by this build.
pub const VERSION: u8 = 1;
/// Length of a wrapped blob.
pub const BLOB_LEN: usize = 1 + 24 + 32 + 16;
/// Length of the PRF output accepted (`WebAuthn` PRF `first`, 32 bytes).
pub const PRF_LEN: usize = 32;
/// Longest credential id accepted (`WebAuthn` allows 1023 bytes).
pub const CREDENTIAL_ID_MAX: usize = 1023;

const KEK_LABEL: &[u8] = b"tdrive/v1/web/passkey/kek";
const AAD_LABEL: &[u8] = b"tdrive/v1/web/passkey/mk";

/// Errors of the passkey wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyError {
    /// Bad input length (PRF output, credential id, blob).
    Input(&'static str),
    /// Unknown version byte.
    Version,
    /// The blob did not authenticate (wrong passkey, account, credential or a tampered blob).
    Authentication,
    /// The unwrapped key does not belong to the key bundle's identity.
    IdentityMismatch,
    /// No randomness.
    Random,
}

fn kek(prf: &[u8], account: &AccountId, cred_hash: &[u8; 32]) -> Result<AeadKey, PasskeyError> {
    if prf.len() != PRF_LEN {
        return Err(PasskeyError::Input("PRF output must be 32 bytes"));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(prf, &[], &[KEK_LABEL, account.as_bytes(), cred_hash], &mut key[..])
        .map_err(|_| PasskeyError::Input("HKDF"))?;
    Ok(AeadKey::from_bytes(*key))
}

fn cred_hash(credential_id: &[u8]) -> Result<[u8; 32], PasskeyError> {
    if credential_id.is_empty() || credential_id.len() > CREDENTIAL_ID_MAX {
        return Err(PasskeyError::Input("credential id must be 1 … 1023 bytes"));
    }
    Ok(sha256(&[credential_id]))
}

fn aad(account: &AccountId, cred_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_LABEL.len() + 1 + 16 + 32);
    aad.extend_from_slice(AAD_LABEL);
    aad.push(VERSION);
    aad.extend_from_slice(account.as_bytes());
    aad.extend_from_slice(cred_hash);
    aad
}

/// Wraps `mk` under a passkey's PRF output.
///
/// # Errors
///
/// [`PasskeyError::Input`] for bad lengths, [`PasskeyError::Random`].
pub fn wrap(
    mk: &MasterKey,
    prf: &[u8],
    credential_id: &[u8],
    account: &AccountId,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, PasskeyError> {
    let cred_hash = cred_hash(credential_id)?;
    let key = kek(prf, account, &cred_hash)?;
    let nonce: [u8; 24] = random_array(rng).map_err(|_| PasskeyError::Random)?;
    let ct = key
        .seal(&nonce, &aad(account, &cred_hash), mk.expose_secret())
        .map_err(|_| PasskeyError::Input("seal"))?;
    let mut blob = Vec::with_capacity(BLOB_LEN);
    blob.push(VERSION);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    debug_assert_eq!(blob.len(), BLOB_LEN);
    Ok(blob)
}

/// Unwraps a blob from [`wrap`] and checks the master key against the key bundle's identity
/// public key (constant time).
///
/// # Errors
///
/// [`PasskeyError`] for anything wrong; nothing is returned unless every check passed.
pub fn unwrap(
    blob: &[u8],
    prf: &[u8],
    credential_id: &[u8],
    account: &AccountId,
    bundle_public_key: &IdentityPublicKey,
) -> Result<MasterKey, PasskeyError> {
    if blob.len() != BLOB_LEN {
        return Err(PasskeyError::Input("wrapped key must be 73 bytes"));
    }
    if blob[0] != VERSION {
        return Err(PasskeyError::Version);
    }
    let cred_hash = cred_hash(credential_id)?;
    let key = kek(prf, account, &cred_hash)?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&blob[1..25]);
    let plain = Zeroizing::new(
        key.open(&nonce, &aad(account, &cred_hash), &blob[25..])
            .map_err(|_: CryptoError| PasskeyError::Authentication)?,
    );
    let mk = MasterKey::from_slice(&plain).map_err(|_| PasskeyError::Authentication)?;
    check_identity(&mk, bundle_public_key)?;
    Ok(mk)
}

/// Compares the identity public key derived from `mk` with the key bundle's (constant time).
///
/// # Errors
///
/// [`PasskeyError::IdentityMismatch`].
pub fn check_identity(mk: &MasterKey, bundle: &IdentityPublicKey) -> Result<(), PasskeyError> {
    if ct_eq(mk.identity().public_key().as_bytes(), bundle.as_bytes()) {
        Ok(())
    } else {
        Err(PasskeyError::IdentityMismatch)
    }
}
