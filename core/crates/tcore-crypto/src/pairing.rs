//! Device pairing by QR code: the byte formats of `docs/format/keys.md` §3.2.
//!
//! One implementation for the three parties, so that they cannot drift: the TV (new device)
//! shows the code and opens the grant, the phone (approving full device) computes the code,
//! opens the challenge, seals the grant and answers the challenge, the server seals the
//! challenge and checks the response. Protocol, routes and checks: `tcore-api`, `pairing`;
//! nothing here does I/O or knows the server or client types.
//!
//! ```text
//! code   = HKDF(ikm = pairing_secret, salt = link_id,
//!               info = "tdrive/v1/pair/code" ‖ hello_nonce ‖ tv_pk ‖ SHA-256(origin), L = 8)
//!          → u64 BE mod 1 000 000 → six ASCII digits
//! grant  = epk ‖ XChaCha20-Poly1305(okm[0..32], okm[32..56], aad, plaintext[512])   560 bytes
//!          okm = HKDF(ikm = X25519(esk, tv_pk) ‖ pairing_secret, salt = epk ‖ tv_pk,
//!                     info = "tdrive/v1/pair/seal" ‖ link_id, L = 56)
//!          aad = "tdrive/v1/pair/grant" ‖ link_id ‖ account_id ‖ SHA-256(origin)
//! ch     = seal(identity_pk, "tdrive/v1/pair/challenge" ‖ link_id ‖ device_id, c[32])  80 bytes
//! r      = HMAC-SHA256(c, "tdrive/v1/pair/response" ‖ link_id ‖ SHA-256(grant))
//! ```
//!
//! **Origin.** Every function that takes `server_origin` hashes the string it is given byte for
//! byte. The caller passes the canonical origin of the pairing protocol
//! (`https://drive.example.com`); deriving and checking that form is `tcore-api`'s job,
//! not this module's.

use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ids::{AccountId, DeviceId, ID_LEN, LinkId};
use crate::kdf::{hkdf_sha256, label};
use crate::keys::{IdentityKeyPair, IdentityPublicKey, MasterKey};
use crate::rng::{SecureRandom, random_array};
use crate::{CryptoError, hash, seal};

/// Length of the pairing secret carried by the QR code.
pub const PAIRING_SECRET_LEN: usize = 32;
/// Length of the phone's hello nonce.
pub const HELLO_NONCE_LEN: usize = 16;
/// Number of digits of the confirmation code.
pub const CODE_DIGITS: usize = 6;
/// Length of the grant plaintext.
pub const GRANT_PLAINTEXT_LEN: usize = 512;
/// Length of a sealed grant: ephemeral key, plaintext, tag.
pub const SEALED_GRANT_LEN: usize = seal::OVERHEAD + GRANT_PLAINTEXT_LEN;
/// Version byte of the grant plaintext.
pub const GRANT_VERSION: u8 = 0x01;
/// Longest account e-mail a grant carries, in bytes of UTF-8.
pub const MAX_EMAIL_LEN: usize = 254;
/// Length of the grant's associated data.
pub const GRANT_AAD_LEN: usize = 20 + 2 * ID_LEN + hash::DIGEST_LEN;
/// Length of the challenge value `c`.
pub const CHALLENGE_LEN: usize = 32;
/// Length of a sealed challenge.
pub const SEALED_CHALLENGE_LEN: usize = seal::OVERHEAD + CHALLENGE_LEN;
/// Length of the challenge's associated data.
pub const CHALLENGE_AAD_LEN: usize = 24 + 2 * ID_LEN;
/// Length of the challenge response.
pub const RESPONSE_LEN: usize = hash::DIGEST_LEN;

/// Offsets of the grant plaintext (keys.md §3.2, "Grant plaintext").
mod offset {
    pub const VERSION: usize = 0;
    pub const ACCOUNT_ID: usize = 1;
    pub const MASTER_KEY: usize = 17;
    pub const KEY_BUNDLE: usize = 49;
    pub const STORAGE_CONNECTION: usize = 57;
    pub const OP_HEAD: usize = 65;
    pub const COMPACTED_THROUGH: usize = 73;
    pub const APPROVER: usize = 81;
    pub const ISSUED_AT: usize = 97;
    pub const EMAIL_LEN: usize = 105;
    pub const EMAIL: usize = 106;
}

/// The 32-byte secret the TV puts in its QR code, fresh per link. Never sent to the server.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingSecret([u8; PAIRING_SECRET_LEN]);

impl PairingSecret {
    /// A new random secret (the TV, once per link).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut secret = Self([0; PAIRING_SECRET_LEN]);
        rng.fill(&mut secret.0)?;
        Ok(secret)
    }

    /// Wraps raw bytes (the phone, from the decoded QR code).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PAIRING_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a secret out of a slice.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyLength`] if `bytes` is not 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; PAIRING_SECRET_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidKeyLength { actual: bytes.len() })
    }

    /// The raw bytes, to encode into the QR code. Never log them.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; PAIRING_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingSecret(<redacted>)")
    }
}

/// The 16 random bytes the phone sends with `hello` (not secret: the server relays it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HelloNonce([u8; HELLO_NONCE_LEN]);

impl HelloNonce {
    /// A new random nonce (the phone, once per link; a retried `hello` reuses it).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn random(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        random_array(rng).map(Self)
    }

    /// A nonce from its 16 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HELLO_NONCE_LEN]) -> Self {
        Self(bytes)
    }

    /// Reads a nonce from exactly 16 bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] if `bytes` is not 16 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; HELLO_NONCE_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::Malformed { what: "hello nonce is not 16 bytes" })
    }

    /// The 16 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; HELLO_NONCE_LEN] {
        &self.0
    }
}

/// A fresh X25519 key pair for the TV, one per link (it goes into the QR code and opens the
/// grant). Kept in memory only.
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn generate_tv_key_pair(rng: &mut impl SecureRandom) -> Result<IdentityKeyPair, CryptoError> {
    let secret = Zeroizing::new(random_array::<32>(rng)?);
    Ok(IdentityKeyPair::from_secret_bytes(*secret))
}

/// The six-digit confirmation code: ASCII digits with leading zeros ("048213"). Grouping it as
/// "048 213" for display is the UI's job. Zeroised on drop and not printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ConfirmationCode([u8; CODE_DIGITS]);

impl ConfirmationCode {
    /// The six digits.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Always ASCII digits by construction; the fallback is unreachable.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Compares what the person typed with the code, in constant time (the length is not
    /// secret). The caller strips spaces or grouping first.
    #[must_use]
    pub fn matches(&self, typed: &str) -> bool {
        hash::ct_eq(&self.0, typed.as_bytes())
    }
}

impl fmt::Debug for ConfirmationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfirmationCode(<redacted>)")
    }
}

/// The confirmation code (keys.md §3.2). The TV shows it; the phone computes it and compares
/// it with what the person typed ([`ConfirmationCode::matches`]). The server cannot compute it.
///
/// `server_origin` is the canonical origin string (module docs).
#[must_use]
pub fn confirmation_code(
    secret: &PairingSecret,
    link_id: &LinkId,
    hello_nonce: &HelloNonce,
    tv_public_key: &IdentityPublicKey,
    server_origin: &str,
) -> ConfirmationCode {
    let origin_hash = hash::sha256(&[server_origin.as_bytes()]);
    let mut okm = Zeroizing::new([0u8; 8]);
    hkdf_sha256(
        &secret.0,
        link_id.as_bytes(),
        &[label::PAIR_CODE, hello_nonce.as_bytes(), tv_public_key.as_bytes(), &origin_hash],
        &mut *okm,
    )
    .unwrap_or_else(|_| unreachable!("8 bytes is within the HKDF-SHA256 limit"));
    let mut value = Zeroizing::new(u64::from_be_bytes(*okm) % 1_000_000);
    let mut digits = [b'0'; CODE_DIGITS];
    for digit in digits.iter_mut().rev() {
        // `% 10` is below 10, so the cast cannot truncate.
        #[allow(clippy::cast_possible_truncation)]
        let d = (*value % 10) as u8;
        *digit = b'0' + d;
        *value /= 10;
    }
    let code = ConfirmationCode(digits);
    digits.zeroize();
    code
}

/// The four rollback floors the approving device keeps per account;
/// the new device starts from them. Field names follow `tcore-api`'s `Floors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct GrantFloors {
    /// Key-bundle version floor.
    pub key_bundle_version: u64,
    /// Storage-connection version floor (0 = none).
    pub storage_connection_version: u64,
    /// Op-log head floor.
    pub op_head: u64,
    /// Op-log `compacted_through` floor.
    pub compacted_through: u64,
}

/// What the phone gives the TV: the fixed 512-byte grant plaintext (keys.md §3.2).
///
/// Zeroised on drop. `Debug` prints neither the master key nor the e-mail.
pub struct GrantPlaintext {
    /// The account.
    pub account_id: AccountId,
    /// The account's master key.
    pub master_key: MasterKey,
    /// The approving device's floors.
    pub floors: GrantFloors,
    /// The approving device.
    pub approver_device_id: DeviceId,
    /// Unix seconds when the phone sealed the grant (informational, not checked).
    pub issued_at: u64,
    /// The account e-mail, display only, at most [`MAX_EMAIL_LEN`] bytes of UTF-8.
    pub email: Zeroizing<String>,
}

impl ZeroizeOnDrop for GrantPlaintext {}

impl fmt::Debug for GrantPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantPlaintext")
            .field("account_id", &self.account_id)
            .field("master_key", &"<redacted>")
            .field("floors", &self.floors)
            .field("approver_device_id", &self.approver_device_id)
            .field("issued_at", &self.issued_at)
            .field("email", &"<redacted>")
            .finish()
    }
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[at..at + 8]);
    u64::from_be_bytes(b)
}

impl GrantPlaintext {
    /// The 512-byte encoding.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] if the e-mail is longer than [`MAX_EMAIL_LEN`] bytes.
    pub fn encode(&self) -> Result<Zeroizing<[u8; GRANT_PLAINTEXT_LEN]>, CryptoError> {
        let email = self.email.as_bytes();
        let n = u8::try_from(email.len())
            .ok()
            .filter(|&n| usize::from(n) <= MAX_EMAIL_LEN)
            .ok_or(CryptoError::Malformed { what: "grant e-mail longer than 254 bytes" })?;
        let mut out = Zeroizing::new([0u8; GRANT_PLAINTEXT_LEN]);
        out[offset::VERSION] = GRANT_VERSION;
        out[offset::ACCOUNT_ID..offset::MASTER_KEY].copy_from_slice(self.account_id.as_bytes());
        out[offset::MASTER_KEY..offset::KEY_BUNDLE]
            .copy_from_slice(self.master_key.expose_secret());
        for (at, value) in [
            (offset::KEY_BUNDLE, self.floors.key_bundle_version),
            (offset::STORAGE_CONNECTION, self.floors.storage_connection_version),
            (offset::OP_HEAD, self.floors.op_head),
            (offset::COMPACTED_THROUGH, self.floors.compacted_through),
        ] {
            out[at..at + 8].copy_from_slice(&value.to_be_bytes());
        }
        out[offset::APPROVER..offset::ISSUED_AT]
            .copy_from_slice(self.approver_device_id.as_bytes());
        out[offset::ISSUED_AT..offset::EMAIL_LEN].copy_from_slice(&self.issued_at.to_be_bytes());
        out[offset::EMAIL_LEN] = n;
        out[offset::EMAIL..offset::EMAIL + email.len()].copy_from_slice(email);
        Ok(out)
    }

    /// Decodes and checks a grant plaintext, in the order of keys.md §3.2: length, version,
    /// account id (must equal `expected_account`, the claim answer's), e-mail length, UTF-8,
    /// padding.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Malformed`] for any violation.
    pub fn decode(bytes: &[u8], expected_account: &AccountId) -> Result<Self, CryptoError> {
        if bytes.len() != GRANT_PLAINTEXT_LEN {
            return Err(CryptoError::Malformed { what: "grant plaintext is not 512 bytes" });
        }
        if bytes[offset::VERSION] != GRANT_VERSION {
            return Err(CryptoError::Malformed { what: "unknown grant version" });
        }
        let account_id = AccountId::from_slice(&bytes[offset::ACCOUNT_ID..offset::MASTER_KEY])?;
        if account_id != *expected_account {
            return Err(CryptoError::Malformed { what: "grant is for another account" });
        }
        let n = usize::from(bytes[offset::EMAIL_LEN]);
        if n > MAX_EMAIL_LEN {
            return Err(CryptoError::Malformed { what: "grant e-mail longer than 254 bytes" });
        }
        let email = std::str::from_utf8(&bytes[offset::EMAIL..offset::EMAIL + n])
            .map_err(|_| CryptoError::Malformed { what: "grant e-mail is not UTF-8" })?;
        if bytes[offset::EMAIL + n..].iter().any(|&b| b != 0) {
            return Err(CryptoError::Malformed { what: "grant padding is not zero" });
        }
        Ok(Self {
            account_id,
            master_key: MasterKey::from_slice(&bytes[offset::MASTER_KEY..offset::KEY_BUNDLE])?,
            floors: GrantFloors {
                key_bundle_version: read_u64(bytes, offset::KEY_BUNDLE),
                storage_connection_version: read_u64(bytes, offset::STORAGE_CONNECTION),
                op_head: read_u64(bytes, offset::OP_HEAD),
                compacted_through: read_u64(bytes, offset::COMPACTED_THROUGH),
            },
            approver_device_id: DeviceId::from_slice(&bytes[offset::APPROVER..offset::ISSUED_AT])?,
            issued_at: read_u64(bytes, offset::ISSUED_AT),
            email: Zeroizing::new(email.to_owned()),
        })
    }
}

/// The grant's associated data: `"tdrive/v1/pair/grant" ‖ link_id ‖ account_id ‖
/// SHA-256(server_origin)`, 84 bytes.
#[must_use]
pub fn grant_aad(
    link_id: &LinkId,
    account_id: &AccountId,
    server_origin: &str,
) -> [u8; GRANT_AAD_LEN] {
    let mut aad = [0u8; GRANT_AAD_LEN];
    let parts: [&[u8]; 4] = [
        label::PAIR_GRANT,
        link_id.as_bytes(),
        account_id.as_bytes(),
        &hash::sha256(&[server_origin.as_bytes()]),
    ];
    let mut at = 0;
    for part in parts {
        aad[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    aad
}

/// Seals a grant to the TV's public key with the pairing secret mixed into the key schedule
/// (the phone). The associated data binds `link_id`, the plaintext's `account_id` and the
/// origin. Draws one 32-byte ephemeral secret from `rng`. Returns [`SEALED_GRANT_LEN`] bytes.
///
/// # Errors
///
/// [`CryptoError::Malformed`] if the e-mail is too long, [`CryptoError::WeakPublicKey`] for a
/// low-order TV key, [`CryptoError::RandomSource`] if the random source fails.
pub fn seal_grant(
    tv_public_key: &IdentityPublicKey,
    secret: &PairingSecret,
    link_id: &LinkId,
    server_origin: &str,
    plaintext: &GrantPlaintext,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let encoded = plaintext.encode()?;
    let aad = grant_aad(link_id, &plaintext.account_id, server_origin);
    let sealed = seal::seal_with_psk(
        tv_public_key,
        &secret.0,
        &[label::PAIR_SEAL, link_id.as_bytes()],
        &aad,
        &encoded[..],
        rng,
    )?;
    debug_assert_eq!(sealed.len(), SEALED_GRANT_LEN);
    Ok(sealed)
}

/// Opens and decodes a grant (the TV) with its key pair, the pairing secret, its own link id,
/// the `account_id` of the claim answer and its own origin string.
///
/// # Errors
///
/// [`CryptoError::Malformed`] if `sealed` is not exactly [`SEALED_GRANT_LEN`] bytes (checked
/// before any computation) or the plaintext violates the layout,
/// [`CryptoError::WeakPublicKey`] for a low-order ephemeral key,
/// [`CryptoError::AuthenticationFailed`] for a wrong key, secret, link, account, origin or
/// tampered bytes.
pub fn open_grant(
    tv: &IdentityKeyPair,
    secret: &PairingSecret,
    link_id: &LinkId,
    account_id: &AccountId,
    server_origin: &str,
    sealed: &[u8],
) -> Result<GrantPlaintext, CryptoError> {
    if sealed.len() != SEALED_GRANT_LEN {
        return Err(CryptoError::Malformed { what: "sealed grant is not 560 bytes" });
    }
    let aad = grant_aad(link_id, account_id, server_origin);
    let plaintext = Zeroizing::new(seal::open_with_psk(
        tv,
        &secret.0,
        &[label::PAIR_SEAL, link_id.as_bytes()],
        &aad,
        sealed,
    )?);
    GrantPlaintext::decode(&plaintext, account_id)
}

/// The server's random challenge value `c`. Zeroised on drop and not printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChallengeSecret([u8; CHALLENGE_LEN]);

impl ChallengeSecret {
    /// A new random value (the server, at `hello`).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut c = Self([0; CHALLENGE_LEN]);
        rng.fill(&mut c.0)?;
        Ok(c)
    }

    /// Wraps raw bytes (for example, kept by the server between `hello` and `approve`).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; CHALLENGE_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes. Never log them.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; CHALLENGE_LEN] {
        &self.0
    }

    /// Constant-time equality.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl fmt::Debug for ChallengeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChallengeSecret(<redacted>)")
    }
}

/// The challenge's associated data: `"tdrive/v1/pair/challenge" ‖ link_id ‖ device_id` of the
/// approving device, 56 bytes.
#[must_use]
pub fn challenge_aad(link_id: &LinkId, approver_device_id: &DeviceId) -> [u8; CHALLENGE_AAD_LEN] {
    let mut aad = [0u8; CHALLENGE_AAD_LEN];
    let (l, rest) = aad.split_at_mut(label::PAIR_CHALLENGE.len());
    l.copy_from_slice(label::PAIR_CHALLENGE);
    let (link, device) = rest.split_at_mut(ID_LEN);
    link.copy_from_slice(link_id.as_bytes());
    device.copy_from_slice(approver_device_id.as_bytes());
    aad
}

/// Draws `c` and seals it to the account's identity public key (the server, at `hello`):
/// plain scheme-2 sealing (keys.md §3.1) with [`challenge_aad`]. Draws `c` (32 bytes), then the
/// ephemeral secret (32 bytes) from `rng`. Returns `c` and the [`SEALED_CHALLENGE_LEN`]-byte
/// challenge.
///
/// # Errors
///
/// [`CryptoError::WeakPublicKey`] for a low-order identity key,
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn seal_challenge(
    identity_public_key: &IdentityPublicKey,
    link_id: &LinkId,
    approver_device_id: &DeviceId,
    rng: &mut impl SecureRandom,
) -> Result<(ChallengeSecret, Vec<u8>), CryptoError> {
    let c = ChallengeSecret::generate(rng)?;
    let sealed =
        seal::seal(identity_public_key, &challenge_aad(link_id, approver_device_id), &c.0, rng)?;
    Ok((c, sealed))
}

/// Opens a challenge with the identity key pair derived from the master key (the phone).
/// Never return what this opens to anyone: answer with [`challenge_response`] only.
///
/// # Errors
///
/// [`CryptoError::Malformed`] unless `sealed` is exactly [`SEALED_CHALLENGE_LEN`] bytes,
/// [`CryptoError::WeakPublicKey`] for a low-order ephemeral key,
/// [`CryptoError::AuthenticationFailed`] for another key, link, device or any other sealed
/// blob (such as a purpose-`0x04` file key).
pub fn open_challenge(
    identity: &IdentityKeyPair,
    link_id: &LinkId,
    approver_device_id: &DeviceId,
    sealed: &[u8],
) -> Result<ChallengeSecret, CryptoError> {
    if sealed.len() != SEALED_CHALLENGE_LEN {
        return Err(CryptoError::Malformed { what: "sealed challenge is not 80 bytes" });
    }
    let opened =
        Zeroizing::new(seal::open(identity, &challenge_aad(link_id, approver_device_id), sealed)?);
    let mut c = ChallengeSecret([0; CHALLENGE_LEN]);
    if opened.len() != CHALLENGE_LEN {
        return Err(CryptoError::Malformed { what: "challenge is not 32 bytes" });
    }
    c.0.copy_from_slice(&opened);
    Ok(c)
}

/// The response `HMAC-SHA256(c, "tdrive/v1/pair/response" ‖ link_id ‖ SHA-256(grant))` (the
/// phone), over the exact sealed grant it sends with `approve`.
#[must_use]
pub fn challenge_response(
    c: &ChallengeSecret,
    link_id: &LinkId,
    sealed_grant: &[u8],
) -> [u8; RESPONSE_LEN] {
    hash::hmac_sha256(
        &c.0,
        &[label::PAIR_RESPONSE, link_id.as_bytes(), &hash::sha256(&[sealed_grant])],
    )
}

/// Checks a response in constant time (the server, at `approve`; one attempt per link).
#[must_use]
pub fn verify_challenge_response(
    c: &ChallengeSecret,
    link_id: &LinkId,
    sealed_grant: &[u8],
    response: &[u8],
) -> bool {
    hash::hmac_sha256_verify(
        &c.0,
        &[label::PAIR_RESPONSE, link_id.as_bytes(), &hash::sha256(&[sealed_grant])],
        response,
    )
}
// SPDX-License-Identifier: Apache-2.0
