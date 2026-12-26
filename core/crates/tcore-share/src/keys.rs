//! The per-share secret, signing key, share id and the derivations of `shares.md` §3.
//!
//! ```text
//! share id            = SHA-256("tdrive/v1/share/id" ‖ public_key[32])[0..16]
//! access token        = HKDF-SHA256(secret, "", "tdrive/v1/share/access"   ‖ share_id, 32)
//! share manifest key  = HKDF-SHA256(secret, "", "tdrive/v1/share/manifest" ‖ share_id ‖ object_id, 32)
//! thumbnail entry key = HKDF-SHA256(secret, "", "tdrive/v1/share/thumb"    ‖ share_id ‖ object_id ‖ item_index (u32 BE), 32)
//! signature           = Ed25519(seed, "tdrive/v1/share/sig" ‖ share_id ‖ object_id ‖ json)
//! ```

use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tcore_crypto::hash::sha256;
use tcore_crypto::kdf::hkdf_sha256;
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{FileKey, ObjectId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ShareError, b64};

/// Labels of `shares.md` §3.1.
pub mod label {
    /// HKDF info of the access token; followed by `share_id[16]`.
    pub const ACCESS: &[u8] = b"tdrive/v1/share/access";
    /// HKDF info of the share manifest key; followed by `share_id[16] ‖ object_id[16]`.
    pub const MANIFEST: &[u8] = b"tdrive/v1/share/manifest";
    /// HKDF info of a thumbnail entry key; followed by
    /// `share_id[16] ‖ object_id[16] ‖ item_index[4]`.
    pub const THUMB: &[u8] = b"tdrive/v1/share/thumb";
    /// SHA-256 input of the share id; followed by `public_key[32]`.
    pub const ID: &[u8] = b"tdrive/v1/share/id";
    /// Ed25519 message prefix; followed by `share_id[16] ‖ object_id[16] ‖ json`.
    pub const SIG: &[u8] = b"tdrive/v1/share/sig";
    /// Sealed-object AAD label of the share record (purpose `0x06`).
    pub const RECORD: &[u8] = b"tdrive/v1/obj/share-record";

    /// Every label of this crate.
    pub const ALL: &[&[u8]] = &[ACCESS, MANIFEST, THUMB, ID, SIG, RECORD];
}

/// Length of the secret, of a seed, of a public key and of the access token.
pub const KEY_LEN: usize = 32;
/// Length of the share id.
pub const SHARE_ID_LEN: usize = 16;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// The share id: 16 bytes, text form 22 characters of canonical base64url (§2), box form 32
/// lower-case hex digits (§5).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShareId(pub [u8; SHARE_ID_LEN]);

impl ShareId {
    /// The share id of a public key: `SHA-256("tdrive/v1/share/id" ‖ pk)[0..16]`.
    #[must_use]
    pub fn for_public_key(public_key: &[u8; KEY_LEN]) -> Self {
        let digest = sha256(&[label::ID, public_key]);
        let mut id = [0u8; SHARE_ID_LEN];
        id.copy_from_slice(&digest[..SHARE_ID_LEN]);
        Self(id)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHARE_ID_LEN] {
        &self.0
    }

    /// The 22-character base64url text form (link, API).
    #[must_use]
    pub fn to_base64(self) -> String {
        b64::encode(&self.0)
    }

    /// Parses the canonical 22-character text form.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] for any other text.
    pub fn from_base64(text: &str) -> Result<Self, ShareError> {
        b64::decode_exact(text).map(Self).ok_or(ShareError::Invalid { what: "share id" })
    }

    /// The folder name on the box: 32 lower-case hex digits.
    #[must_use]
    pub fn to_hex(self) -> String {
        b64::hex(&self.0)
    }
}

impl fmt::Debug for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareId({})", self.to_base64())
    }
}

impl fmt::Display for ShareId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

/// The 32-byte secret of a share (the link's fragment). Zeroised on drop, `Debug`-redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShareSecret([u8; KEY_LEN]);

impl ShareSecret {
    /// A fresh secret from a CSPRNG (once per share, never reused).
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, ShareError> {
        Ok(Self(random_array(rng)?))
    }

    /// Wraps raw secret bytes (from a share record).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes, for the share record. Never log them.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// The 43-character fragment of the link. Never log it.
    #[must_use]
    pub fn to_fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(&self.0))
    }

    /// Parses a canonical 43-character fragment.
    pub(crate) fn from_fragment(text: &str) -> Option<Self> {
        b64::decode_exact(text).map(Self)
    }
}

impl fmt::Debug for ShareSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareSecret(<redacted>)")
    }
}

/// The per-share Ed25519 signing key (RFC 8032), from a random 32-byte seed kept only in the
/// share record (§8).
pub struct ShareSigningKey {
    seed: Zeroizing<[u8; KEY_LEN]>,
    key: SigningKey,
}

impl ShareSigningKey {
    /// A fresh key pair from a random seed.
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, ShareError> {
        let seed: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(random_array(rng)?);
        Ok(Self::from_seed(*seed))
    }

    /// The key pair of a seed (from a share record).
    #[must_use]
    pub fn from_seed(seed: [u8; KEY_LEN]) -> Self {
        let seed = Zeroizing::new(seed);
        let key = SigningKey::from_bytes(&seed);
        Self { seed, key }
    }

    /// The seed, for the share record. Never log it.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8; KEY_LEN] {
        &self.seed
    }

    /// The public key (sent to the server at registration and written into the manifest).
    #[must_use]
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.key.verifying_key().to_bytes()
    }

    /// The share id of this key.
    #[must_use]
    pub fn share_id(&self) -> ShareId {
        ShareId::for_public_key(&self.public_key())
    }

    /// Signs a manifest: `Ed25519("tdrive/v1/share/sig" ‖ share_id ‖ object_id ‖ json)`.
    #[must_use]
    pub fn sign_manifest(&self, manifest_object_id: &ObjectId, json: &[u8]) -> [u8; SIGNATURE_LEN] {
        let message = signed_message(&self.share_id(), manifest_object_id, json);
        self.key.sign(&message).to_bytes()
    }
}

impl fmt::Debug for ShareSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareSigningKey")
            .field("share_id", &self.share_id())
            .field("seed", &"<redacted>")
            .finish()
    }
}

fn signed_message(share_id: &ShareId, object_id: &ObjectId, json: &[u8]) -> Vec<u8> {
    [label::SIG, share_id.as_bytes(), object_id.as_bytes(), json].concat()
}

/// Checks, in the order §3 requires, that `public_key` hashes to `share_id` and that
/// `signature` is a strict Ed25519 signature of the manifest by it.
///
/// # Errors
///
/// [`ShareError::ShareIdMismatch`], [`ShareError::WeakPublicKey`] (non-canonical encoding,
/// not on the curve, small order), [`ShareError::BadSignature`] (also for a non-canonical `S`
/// or `R`).
pub fn verify_manifest_signature(
    share_id: &ShareId,
    manifest_object_id: &ObjectId,
    public_key: &[u8; KEY_LEN],
    signature: &[u8; SIGNATURE_LEN],
    json: &[u8],
) -> Result<(), ShareError> {
    if ShareId::for_public_key(public_key) != *share_id {
        return Err(ShareError::ShareIdMismatch);
    }
    // `VerifyingKey::from_bytes` keeps the bytes it was given; require that they are the
    // canonical encoding of the decoded point, and that the point is not of small order.
    let point = CompressedEdwardsY(*public_key).decompress().ok_or(ShareError::WeakPublicKey)?;
    if point.compress().to_bytes() != *public_key {
        return Err(ShareError::WeakPublicKey);
    }
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| ShareError::WeakPublicKey)?;
    if key.is_weak() {
        return Err(ShareError::WeakPublicKey);
    }
    let signature = Signature::from_bytes(signature);
    let message = signed_message(share_id, manifest_object_id, json);
    // RFC 8032 §5.1.7 with the strict checks: canonical S, R and A not of small order, R
    // compared in its canonical encoding.
    key.verify_strict(&message, &signature).map_err(|_| ShareError::BadSignature)
}

/// The access token: the bearer credential of the public API (`Authorization: TDShare <43
/// base64url>`). The server stores only [`AccessToken::hash`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AccessToken([u8; KEY_LEN]);

impl AccessToken {
    /// The raw bytes.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// The 43-character text form for the `Authorization` header.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(b64::encode(&self.0))
    }

    /// `SHA-256(access token)`, the `access_hash` sent at registration.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[&self.0])
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

/// The keys a link opens: the secret bound to its share id.
#[derive(Clone)]
pub struct ShareKeys {
    secret: ShareSecret,
    share_id: ShareId,
}

impl ShareKeys {
    /// The keys of `secret` for the share `share_id`.
    #[must_use]
    pub fn new(secret: &ShareSecret, share_id: ShareId) -> Self {
        Self { secret: secret.clone(), share_id }
    }

    /// The share id.
    #[must_use]
    pub const fn share_id(&self) -> &ShareId {
        &self.share_id
    }

    fn derive(&self, info: &[&[u8]]) -> Zeroizing<[u8; KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        // 32 bytes are far below the HKDF-SHA256 output limit, so this cannot fail.
        if hkdf_sha256(&self.secret.0, &[], info, &mut out[..]).is_err() {
            unreachable!("32 bytes is within the HKDF-SHA256 limit");
        }
        out
    }

    /// The access token.
    #[must_use]
    pub fn access_token(&self) -> AccessToken {
        AccessToken(*self.derive(&[label::ACCESS, self.share_id.as_bytes()]))
    }

    /// The share manifest key of manifest object `object_id`: the file key of the manifest
    /// object (file id = `object_id`).
    #[must_use]
    pub fn manifest_key(&self, object_id: &ObjectId) -> FileKey {
        FileKey::from_bytes(*self.derive(&[
            label::MANIFEST,
            self.share_id.as_bytes(),
            object_id.as_bytes(),
        ]))
    }

    /// The thumbnail entry key of item `item_index` of manifest `object_id`.
    #[must_use]
    pub fn thumb_key(&self, object_id: &ObjectId, item_index: u32) -> FileKey {
        FileKey::from_bytes(*self.derive(&[
            label::THUMB,
            self.share_id.as_bytes(),
            object_id.as_bytes(),
            &item_index.to_be_bytes(),
        ]))
    }
}

impl fmt::Debug for ShareKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareKeys")
            .field("share_id", &self.share_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}
// SPDX-License-Identifier: Apache-2.0
