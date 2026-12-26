// SPDX-License-Identifier: Apache-2.0
//! Invites (`shared-albums.md` §4).
//!
//! The owner's device draws a 32-byte secret and shows a link (or the same text as a QR code):
//!
//! ```text
//! https://<host>/a/<space id, 22 b64url>#<secret, 43>.<owner account, 22>.<owner ed25519 key, 43>
//! token     = HKDF-SHA256(secret, "", "tdrive/v1/space/invite-token" ‖ space_id)   → server keeps SHA-256(token)
//! mac key   = HKDF-SHA256(secret, "", "tdrive/v1/space/invite-mac"   ‖ space_id)
//! join MAC  = HMAC-SHA256(mac key, "tdrive/v1/space/join" ‖ space_id ‖ card)
//! ```
//!
//! The fragment never reaches the server. The member's app presents the token (the server
//! checks its hash) and sends its card with the join MAC; the owner's device accepts the card
//! only if the MAC verifies, so a server that does not know the secret cannot put its own key in
//! the album. The member pins the owner's signing key from the link and refuses an album whose
//! genesis entry is not signed by it.

use std::fmt;

use tcore_crypto::hash::{hmac_sha256, hmac_sha256_verify, sha256};
use tcore_crypto::kdf::hkdf_sha256;
use tcore_crypto::rng::{SecureRandom, random_array};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{IdentityCard, SigningPublicKey, label};
use crate::text::{b64, unb64_exact};
use crate::{SpaceError, SpaceId};

/// The 32-byte invite secret. Zeroised on drop, `Debug`-redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InviteSecret([u8; 32]);

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteSecret(<redacted>)")
    }
}

impl InviteSecret {
    /// A fresh secret.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Crypto`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, SpaceError> {
        Ok(Self(random_array(rng)?))
    }

    /// From stored bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes (for the owner's local store). Never log them.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    fn derive(&self, info: &[u8], space: &SpaceId) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        hkdf_sha256(&self.0, &[], &[info, space], out.as_mut())
            .expect("32 bytes is within the HKDF limit");
        out
    }

    /// The token the member's app presents to the server.
    #[must_use]
    pub fn token(&self, space: &SpaceId) -> [u8; 32] {
        *self.derive(label::INVITE_TOKEN, space)
    }

    /// What the server stores: `SHA-256(token)`.
    #[must_use]
    pub fn token_hash(&self, space: &SpaceId) -> [u8; 32] {
        sha256(&[&self.token(space)])
    }

    /// The join MAC over a member's card.
    #[must_use]
    pub fn join_mac(&self, space: &SpaceId, card: &IdentityCard) -> [u8; 32] {
        let key = self.derive(label::INVITE_MAC, space);
        hmac_sha256(key.as_ref(), &[label::JOIN, space, &card.encode()])
    }

    /// Checks a join request made with this invite and returns its verified card.
    ///
    /// # Errors
    ///
    /// [`SpaceError::BadInvite`] if the MAC does not verify (wrong invite, or a card the server
    /// substituted); card errors as [`IdentityCard::decode`].
    pub fn verify_join(&self, request: &JoinRequest) -> Result<IdentityCard, SpaceError> {
        let card = IdentityCard::decode(&request.card)?;
        let key = self.derive(label::INVITE_MAC, &request.space);
        if !hmac_sha256_verify(
            key.as_ref(),
            &[label::JOIN, &request.space, &request.card],
            &request.mac,
        ) {
            return Err(SpaceError::BadInvite);
        }
        Ok(card)
    }
}

/// What the member's app sends (through the server) to join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequest {
    /// The album.
    pub space: SpaceId,
    /// The member's identity card (144 bytes).
    pub card: Vec<u8>,
    /// [`InviteSecret::join_mac`].
    pub mac: [u8; 32],
}

/// A parsed invite link.
#[derive(Clone)]
pub struct InviteLink {
    /// Origin, e.g. `https://tydrive.eu` (no trailing slash).
    pub origin: String,
    /// The album.
    pub space: SpaceId,
    /// The secret.
    pub secret: InviteSecret,
    /// The owner's account.
    pub owner: [u8; 16],
    /// The owner's signing key, pinned by the member.
    pub owner_key: SigningPublicKey,
}

impl fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteLink")
            .field("origin", &self.origin)
            .field("space", &crate::text::hex(&self.space))
            .finish_non_exhaustive()
    }
}

impl InviteLink {
    /// The link text. Contains the secret: never log it.
    #[must_use]
    pub fn to_url(&self) -> Zeroizing<String> {
        self.to_url_of(crate::body::SpaceKind::Album)
    }

    /// The link text for a space of `kind`: `/a/` for an album, `/s/` for a shared folder
    /// (`/f/` is taken by tDrive's file share links).
    /// (`shared-folders.md` §3). Contains the secret: never log it.
    #[must_use]
    pub fn to_url_of(&self, kind: crate::body::SpaceKind) -> Zeroizing<String> {
        let path = match kind {
            crate::body::SpaceKind::Album => "a",
            crate::body::SpaceKind::Folder => "s",
        };
        Zeroizing::new(format!(
            "{}/{path}/{}#{}.{}.{}",
            self.origin.trim_end_matches('/'),
            b64(&self.space),
            b64(self.secret.expose_secret()),
            b64(&self.owner),
            b64(&self.owner_key.0)
        ))
    }

    /// Parses a link (also as scanned from a QR code, with surrounding whitespace).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for anything that is not an invite link.
    pub fn parse(text: &str) -> Result<Self, SpaceError> {
        match Self::parse_any(text)? {
            (link, crate::body::SpaceKind::Album) => Ok(link),
            _ => Err(SpaceError::Invalid { what: "invite link" }),
        }
    }

    /// Parses an album (`/a/`) or shared-folder (`/s/`) link; returns the kind it announces
    /// (the member's verifier refuses a genesis of another kind).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for anything that is not an invite link.
    pub fn parse_any(text: &str) -> Result<(Self, crate::body::SpaceKind), SpaceError> {
        const BAD: SpaceError = SpaceError::Invalid { what: "invite link" };
        let text = text.trim();
        let (scheme, rest) = if let Some(r) = text.strip_prefix("https://") {
            ("https", r)
        } else if let Some(r) = text.strip_prefix("http://") {
            ("http", r)
        } else {
            return Err(BAD);
        };
        let (host, path) = rest.split_once('/').ok_or(BAD)?;
        if host.is_empty() || host.contains(['#', '?', '@']) {
            return Err(BAD);
        }
        // Plain http only for a development server on this machine.
        let name = host.rsplit_once(':').map_or(host, |(h, _)| h);
        if scheme == "http" && !matches!(name, "127.0.0.1" | "localhost" | "[::1]") {
            return Err(BAD);
        }
        let (kind, path) = if let Some(p) = path.strip_prefix("a/") {
            (crate::body::SpaceKind::Album, p)
        } else if let Some(p) = path.strip_prefix("s/") {
            (crate::body::SpaceKind::Folder, p)
        } else {
            return Err(BAD);
        };
        let (id, fragment) = path.split_once('#').ok_or(BAD)?;
        let space: SpaceId = unb64_exact(id).ok_or(BAD)?;
        let mut parts = fragment.split('.');
        let secret: [u8; 32] = unb64_exact(parts.next().ok_or(BAD)?).ok_or(BAD)?;
        let owner: [u8; 16] = unb64_exact(parts.next().ok_or(BAD)?).ok_or(BAD)?;
        let key: [u8; 32] = unb64_exact(parts.next().ok_or(BAD)?).ok_or(BAD)?;
        if parts.next().is_some() {
            return Err(BAD);
        }
        Ok((
            Self {
                origin: format!("{scheme}://{host}"),
                space,
                secret: InviteSecret::from_bytes(secret),
                owner,
                owner_key: SigningPublicKey(key),
            },
            kind,
        ))
    }

    /// The join request for a member's card.
    #[must_use]
    pub fn join_request(&self, card: &IdentityCard) -> JoinRequest {
        JoinRequest {
            space: self.space,
            card: card.encode().to_vec(),
            mac: self.secret.join_mac(&self.space, card),
        }
    }
}
