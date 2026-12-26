//! Account-level key flows of the sign-in protocol, built from [`crate::wrap`].
//!
//! The master key never changes: signup creates it, and password change and recovery only
//! re-wrap it, so everything encrypted under keys derived from it stays readable.

use crate::ids::AccountId;
use crate::keys::{IdentityPublicKey, Kek, MasterKey};
use crate::recovery::RecoveryPhrase;
use crate::rng::SecureRandom;
use crate::{CryptoError, wrap};

/// What the client uploads as `key_bundle` at signup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundle {
    /// The master key under the password KEK (82 bytes, purpose 0x01).
    pub wrapped_master_key: Vec<u8>,
    /// The master key under the recovery key (82 bytes, purpose 0x02).
    pub recovery_wrapped_master_key: Vec<u8>,
    /// SHA-256 of the recovery authentication key.
    pub recovery_auth_hash: [u8; 32],
    /// The X25519 identity public key derived from the master key.
    pub public_key: IdentityPublicKey,
}

/// Everything signup produces on the client.
#[derive(Debug)]
pub struct NewAccount {
    /// The new master key; keep it in the keychain.
    pub master_key: MasterKey,
    /// The recovery phrase; show it to the user once, never store it.
    pub recovery_phrase: RecoveryPhrase,
    /// What goes to the server.
    pub bundle: KeyBundle,
}

/// A replacement recovery phrase (`PUT /v1/account/recovery`).
#[derive(Debug)]
pub struct RecoveryUpdate {
    /// The new phrase; show it once.
    pub phrase: RecoveryPhrase,
    /// The master key under the new recovery key.
    pub recovery_wrapped_master_key: Vec<u8>,
    /// SHA-256 of the new recovery authentication key.
    pub recovery_auth_hash: [u8; 32],
}

/// Signup: a random master key and recovery phrase, both wraps and the public key.
///
/// # Errors
///
/// [`CryptoError::InvalidExportKey`], [`CryptoError::RandomSource`].
pub fn create(
    export_key: &[u8],
    account_id: &AccountId,
    rng: &mut impl SecureRandom,
) -> Result<NewAccount, CryptoError> {
    let kek = Kek::derive(export_key, account_id)?;
    let master_key = MasterKey::generate(rng)?;
    let recovery = replace_recovery_phrase(account_id, &master_key, rng)?;
    let bundle = KeyBundle {
        wrapped_master_key: wrap::wrap_master_key(&kek, account_id, &master_key, rng)?,
        recovery_wrapped_master_key: recovery.recovery_wrapped_master_key,
        recovery_auth_hash: recovery.recovery_auth_hash,
        public_key: master_key.identity().public_key(),
    };
    Ok(NewAccount { master_key, recovery_phrase: recovery.phrase, bundle })
}

/// Login: the master key from the OPAQUE `export_key` and the served `wrapped_master_key`.
///
/// # Errors
///
/// [`CryptoError::InvalidExportKey`] or any [`wrap::unwrap_master_key`] error.
pub fn unlock(
    export_key: &[u8],
    account_id: &AccountId,
    wrapped_master_key: &[u8],
) -> Result<MasterKey, CryptoError> {
    let kek = Kek::derive(export_key, account_id)?;
    wrap::unwrap_master_key(&kek, account_id, wrapped_master_key)
}

/// Password change: the same master key under the KEK of the new `export_key`.
///
/// # Errors
///
/// [`CryptoError::InvalidExportKey`], [`CryptoError::RandomSource`].
pub fn change_password(
    new_export_key: &[u8],
    account_id: &AccountId,
    master_key: &MasterKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let kek = Kek::derive(new_export_key, account_id)?;
    wrap::wrap_master_key(&kek, account_id, master_key, rng)
}

/// Recovery: the master key from the phrase and the served `recovery_wrapped_master_key`.
/// Follow with [`change_password`] for the new password and [`replace_recovery_phrase`].
///
/// # Errors
///
/// Any [`wrap::unwrap_master_key_for_recovery`] error.
pub fn recover(
    phrase: &RecoveryPhrase,
    account_id: &AccountId,
    recovery_wrapped_master_key: &[u8],
) -> Result<MasterKey, CryptoError> {
    wrap::unwrap_master_key_for_recovery(
        &phrase.wrap_key(),
        account_id,
        recovery_wrapped_master_key,
    )
}

/// A new recovery phrase wrapping the same master key.
///
/// # Errors
///
/// [`CryptoError::RandomSource`].
pub fn replace_recovery_phrase(
    account_id: &AccountId,
    master_key: &MasterKey,
    rng: &mut impl SecureRandom,
) -> Result<RecoveryUpdate, CryptoError> {
    let phrase = RecoveryPhrase::generate(rng)?;
    let recovery_wrapped_master_key =
        wrap::wrap_master_key_for_recovery(&phrase.wrap_key(), account_id, master_key, rng)?;
    let recovery_auth_hash = phrase.auth_key().server_hash();
    Ok(RecoveryUpdate { phrase, recovery_wrapped_master_key, recovery_auth_hash })
}

/// Checks a public key served by the server against the one derived from the master key
/// (key substitution).
///
/// # Errors
///
/// [`CryptoError::PublicKeyMismatch`].
pub fn check_public_key(
    master_key: &MasterKey,
    served: &IdentityPublicKey,
) -> Result<(), CryptoError> {
    let derived = master_key.identity().public_key();
    if crate::hash::ct_eq(derived.as_bytes(), served.as_bytes()) {
        Ok(())
    } else {
        Err(CryptoError::PublicKeyMismatch)
    }
}
// SPDX-License-Identifier: Apache-2.0
