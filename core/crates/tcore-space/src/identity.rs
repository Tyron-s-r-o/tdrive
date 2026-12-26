// SPDX-License-Identifier: Apache-2.0
//! The account signing key, the identity card and the safety code (`shared-albums.md` §2).
//!
//! ```text
//! ed25519 seed  = HKDF-SHA256(MK, "", "tdrive/v1/derive/identity-ed25519")      (tcore-crypto)
//! card          = account_id[16] ‖ x25519_pk[32] ‖ ed25519_pk[32] ‖ sig[64]        144 bytes
//! sig           = Ed25519(seed, "tdrive/v1/space/card" ‖ account_id ‖ x25519_pk ‖ ed25519_pk)
//! fingerprint   = SHA-256("tdrive/v1/space/safety" ‖ account_id ‖ x25519_pk ‖ ed25519_pk)
//! safety code   = the two 30-digit fingerprint codes, the smaller first (60 digits)
//! ```
//!
//! The master key never changes, so neither do an account's keys: a different card for an
//! account that was seen before is never legitimate (re-created accounts get new ids).

use std::fmt;
use std::fmt::Write as _;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tcore_crypto::hash::sha256;
use tcore_crypto::{IdentityPublicKey, MasterKey};

use crate::SpaceError;

/// Labels of `shared-albums.md` §2–§5 (every label of this crate; prefix-free, tested).
pub mod label {
    /// Ed25519 message prefix of an identity card.
    pub const CARD: &[u8] = b"tdrive/v1/space/card";
    /// SHA-256 prefix of a safety-code fingerprint.
    pub const SAFETY: &[u8] = b"tdrive/v1/space/safety";
    /// HKDF info of the server token of an invite; followed by `space_id`.
    pub const INVITE_TOKEN: &[u8] = b"tdrive/v1/space/invite-token";
    /// HKDF info of the join MAC key of an invite; followed by `space_id`.
    pub const INVITE_MAC: &[u8] = b"tdrive/v1/space/invite-mac";
    /// HMAC message prefix of a join request; followed by `space_id ‖ card`.
    pub const JOIN: &[u8] = b"tdrive/v1/space/join";
    /// Sealing AAD prefix of an album-key grant; followed by
    /// `space_id ‖ key_version ‖ recipient account ‖ owner ed25519 key`.
    pub const GRANT: &[u8] = b"tdrive/v1/space/grant";
    /// Ed25519 message prefix of a log entry; followed by `header ‖ body`.
    pub const ENTRY: &[u8] = b"tdrive/v1/space/entry";
    /// SHA-256 prefix of the chain hash of an entry; followed by the whole entry.
    pub const CHAIN: &[u8] = b"tdrive/v1/space/chain";
    /// HKDF info of the album metadata key; followed by `space_id ‖ key_version`.
    pub const META: &[u8] = b"tdrive/v1/space/meta";
    /// Ed25519 message prefix of a signed head; followed by
    /// `space_id ‖ seq ‖ hash ‖ issued_ms`.
    pub const HEAD: &[u8] = b"tdrive/v1/space/head";

    /// Every label.
    pub const ALL: &[&[u8]] =
        &[CARD, SAFETY, INVITE_TOKEN, INVITE_MAC, JOIN, GRANT, ENTRY, CHAIN, META, HEAD];
}

/// Length of an identity card.
pub const CARD_LEN: usize = 16 + 32 + 32 + 64;

/// An Ed25519 public key (verifying key).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SigningPublicKey(pub [u8; 32]);

impl SigningPublicKey {
    /// Verifies `signature` over the concatenation of `parts` with RFC 8032 strict checks.
    ///
    /// # Errors
    ///
    /// [`SpaceError::BadSignature`].
    pub fn verify(&self, parts: &[&[u8]], signature: &[u8; 64]) -> Result<(), SpaceError> {
        let key = VerifyingKey::from_bytes(&self.0).map_err(|_| SpaceError::BadSignature)?;
        if key.is_weak() {
            return Err(SpaceError::BadSignature);
        }
        key.verify_strict(&parts.concat(), &Signature::from_bytes(signature))
            .map_err(|_| SpaceError::BadSignature)
    }
}

impl fmt::Debug for SigningPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningPublicKey({})", crate::text::hex(&self.0))
    }
}

/// The account's Ed25519 signing key, derived from the master key. Zeroised on drop.
pub struct AccountSigningKey {
    account: [u8; 16],
    key: SigningKey,
    x25519: IdentityPublicKey,
}

impl AccountSigningKey {
    /// The signing key of the account owning `master_key`.
    #[must_use]
    pub fn derive(master_key: &MasterKey, account: [u8; 16]) -> Self {
        let seed = master_key.signing_seed();
        Self {
            account,
            key: SigningKey::from_bytes(seed.expose_secret()),
            x25519: master_key.identity().public_key(),
        }
    }

    /// The account id.
    #[must_use]
    pub const fn account(&self) -> [u8; 16] {
        self.account
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> SigningPublicKey {
        SigningPublicKey(self.key.verifying_key().to_bytes())
    }

    /// Signs the concatenation of `parts`.
    #[must_use]
    pub fn sign(&self, parts: &[&[u8]]) -> [u8; 64] {
        self.key.sign(&parts.concat()).to_bytes()
    }

    /// The account's identity card (both public keys, self-signed).
    #[must_use]
    pub fn card(&self) -> IdentityCard {
        let ed = self.public_key();
        let sig = self.sign(&[label::CARD, &self.account, self.x25519.as_bytes(), &ed.0]);
        IdentityCard { account: self.account, x25519: self.x25519, ed25519: ed, signature: sig }
    }
}

impl fmt::Debug for AccountSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountSigningKey")
            .field("public", &self.public_key())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// An account's public keys, bound by its own signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityCard {
    /// The account.
    pub account: [u8; 16],
    /// The X25519 key album keys are sealed to.
    pub x25519: IdentityPublicKey,
    /// The Ed25519 key that signs log entries.
    pub ed25519: SigningPublicKey,
    /// Ed25519 by `ed25519` over the card label and the three fields.
    pub signature: [u8; 64],
}

impl fmt::Debug for IdentityCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityCard")
            .field("account", &crate::text::hex(&self.account))
            .field("ed25519", &self.ed25519)
            .finish_non_exhaustive()
    }
}

impl IdentityCard {
    /// The 144-byte encoding.
    #[must_use]
    pub fn encode(&self) -> [u8; CARD_LEN] {
        let mut out = [0u8; CARD_LEN];
        out[..16].copy_from_slice(&self.account);
        out[16..48].copy_from_slice(self.x25519.as_bytes());
        out[48..80].copy_from_slice(&self.ed25519.0);
        out[80..].copy_from_slice(&self.signature);
        out
    }

    /// Decodes and verifies a card (its self-signature and that the X25519 key is usable).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for a wrong length or a low-order X25519 key,
    /// [`SpaceError::BadSignature`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SpaceError> {
        let bytes: &[u8; CARD_LEN] =
            bytes.try_into().map_err(|_| SpaceError::Invalid { what: "identity card length" })?;
        let mut account = [0u8; 16];
        account.copy_from_slice(&bytes[..16]);
        let mut x = [0u8; 32];
        x.copy_from_slice(&bytes[16..48]);
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&bytes[48..80]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[80..]);
        let card = Self {
            account,
            x25519: IdentityPublicKey::from_bytes(x),
            ed25519: SigningPublicKey(ed),
            signature,
        };
        if card.x25519.is_low_order() {
            return Err(SpaceError::Invalid { what: "low-order X25519 key" });
        }
        card.ed25519.verify(&[label::CARD, &account, &x, &ed], &signature)?;
        Ok(card)
    }

    /// Whether both public keys equal the other card's (the account must be the same).
    #[must_use]
    pub fn same_keys(&self, other: &Self) -> bool {
        self.account == other.account
            && self.x25519 == other.x25519
            && self.ed25519 == other.ed25519
    }

    /// This account's half of the safety code: 30 decimal digits.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest =
            sha256(&[label::SAFETY, &self.account, self.x25519.as_bytes(), &self.ed25519.0]);
        let mut out = String::with_capacity(30);
        for chunk in digest[..30].chunks(5) {
            let mut v = 0u64;
            for b in chunk {
                v = (v << 8) | u64::from(*b);
            }
            let _ = write!(out, "{:05}", v % 100_000);
        }
        out
    }
}

/// The 60-digit safety code of two accounts, the same on both sides: the two fingerprints, the
/// smaller first. Apps show it in 12 groups of 5 digits and as a QR code.
#[must_use]
pub fn safety_code(a: &IdentityCard, b: &IdentityCard) -> String {
    let (fa, fb) = (a.fingerprint(), b.fingerprint());
    if fa <= fb { fa + &fb } else { fb + &fa }
}
