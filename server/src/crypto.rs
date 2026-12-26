// SPDX-License-Identifier: AGPL-3.0-or-later
//! Small cryptographic helpers: randomness, ids, bearer tokens, hashing, HMAC sub-keys and the
//! wire encodings (base64url without padding, lower-case UUID strings).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fills a fixed-size array from the operating system CSPRNG.
#[must_use]
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

/// A random 16-byte id with `UUIDv4` version and variant bits.
#[must_use]
pub fn new_id() -> [u8; 16] {
    uuid::Builder::from_random_bytes(random_bytes()).into_uuid().into_bytes()
}

/// Lower-case hyphenated UUID string of a 16-byte id.
#[must_use]
pub fn uuid_string(id: &[u8]) -> String {
    <[u8; 16]>::try_from(id)
        .map(|b| uuid::Uuid::from_bytes(b).hyphenated().to_string())
        .unwrap_or_default()
}

/// Parses a hyphenated UUID string (any case) into its 16 bytes.
#[must_use]
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    if text.len() != 36 {
        return None;
    }
    uuid::Uuid::try_parse(text).ok().map(uuid::Uuid::into_bytes)
}

/// base64url without padding (RFC 4648 section 5), the encoding of every binary API value.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding; rejects padding and other alphabets.
#[must_use]
pub fn unb64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// SHA-256.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Constant-time equality of two byte strings (length is not secret).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Bearer token kinds and their wire prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Device session, `tds1_`.
    Session,
    /// Upload scope, `tdu1_`.
    Upload,
    /// Single-use flow ticket, `tdt1_`.
    Ticket,
    /// Push-relay installation secret, `tdr1_` (relay role).
    Relay,
}

impl TokenKind {
    /// The wire prefix.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Session => "tds1_",
            Self::Upload => "tdu1_",
            Self::Ticket => "tdt1_",
            Self::Relay => "tdr1_",
        }
    }
}

/// A freshly minted bearer token: the value goes to the client once, only the hash is stored.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NewToken {
    /// The token as sent to the client.
    pub value: String,
    /// SHA-256 of `value`, the only thing persisted.
    #[zeroize(skip)]
    pub hash: [u8; 32],
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewToken(<redacted>)")
    }
}

impl NewToken {
    /// Mints `prefix ‖ base64url(32 random bytes)`.
    #[must_use]
    pub fn mint(kind: TokenKind) -> Self {
        let mut raw: [u8; 32] = random_bytes();
        let value = format!("{}{}", kind.prefix(), b64(&raw));
        raw.zeroize();
        let hash = sha256(value.as_bytes());
        Self { value, hash }
    }
}

/// Validates the shape of a presented token and returns its storage hash. A fast hash is fine:
/// the input has 256 bits of entropy.
#[must_use]
pub fn token_hash(kind: TokenKind, presented: &str) -> Option<[u8; 32]> {
    let body = presented.strip_prefix(kind.prefix())?;
    if body.len() != 43
        || !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(sha256(presented.as_bytes()))
}

/// A 256-bit HMAC-SHA256 key; sub-keys are derived per purpose so one secret serves several
/// independent uses.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HmacKey([u8; 32]);

impl std::fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HmacKey(<redacted>)")
    }
}

impl HmacKey {
    /// Wraps raw key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// HMAC-SHA256 over the concatenation of `parts`.
    #[must_use]
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(&self.0) else {
            unreachable!("HMAC accepts keys of any length")
        };
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// Derives an independent sub-key for `label`.
    #[must_use]
    pub fn derive(&self, label: &str) -> Self {
        Self(self.mac(&[b"tdrive/v1/subkey/", label.as_bytes()]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_v4_uuids_and_round_trip() {
        let id = new_id();
        let text = uuid_string(&id);
        assert_eq!(text.len(), 36);
        assert_eq!(&text[14..15], "4");
        assert_eq!(text, text.to_lowercase());
        assert_eq!(parse_uuid(&text), Some(id));
        assert_eq!(parse_uuid(&text.to_uppercase()), Some(id));
        assert_eq!(parse_uuid("3f1c6a526f0e4c8e9a510b8e4f1d2c3a"), None, "simple form rejected");
        assert_eq!(parse_uuid("not-a-uuid"), None);
    }

    #[test]
    fn tokens_have_prefix_and_hash_matches() {
        let token = NewToken::mint(TokenKind::Session);
        assert!(token.value.starts_with("tds1_"));
        assert_eq!(token.value.len(), 5 + 43);
        assert_eq!(token_hash(TokenKind::Session, &token.value), Some(token.hash));
        assert_eq!(token_hash(TokenKind::Ticket, &token.value), None, "wrong kind");
        assert_eq!(token_hash(TokenKind::Session, "tds1_short"), None);
        assert_eq!(token_hash(TokenKind::Session, &format!("{}=", &token.value[..47])), None);
        assert!(!format!("{token:?}").contains(&token.value));
    }

    #[test]
    fn base64url_is_unpadded_and_strict() {
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
        assert_eq!(unb64("-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(unb64("-_8="), None);
        assert_eq!(unb64("+/8"), None);
    }

    #[test]
    fn hmac_subkeys_are_independent() {
        let key = HmacKey::from_bytes([7; 32]);
        assert_ne!(key.derive("a").mac(&[b"x"]), key.derive("b").mac(&[b"x"]));
        assert_eq!(key.mac(&[b"ab", b"c"]), key.mac(&[b"a", b"bc"]), "concatenation semantics");
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
    }
}
