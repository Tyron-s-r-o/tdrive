//! The share link (`shares.md` §2).
//!
//! ```text
//! link     = "https://" host "/" letter "/" share-id [ "/" ] [ "?" query ] "#" secret
//! letter   = "p" (photos) | "f" (files)
//! share-id = 22 characters canonical base64url  → 16 bytes
//! secret   = 43 characters canonical base64url  → 32 bytes   (any other length: newer version)
//! ```
//!
//! The parser is strict: the whole link must be printable ASCII (so bidirectional, zero-width
//! and other invisible characters, spaces and control characters are refused); only ASCII
//! whitespace around the link is trimmed. The host is ASCII letters, digits, `.` and `-`
//! (internationalised names in their `xn--` form) with an optional port; user info (`@`) is
//! refused, so `https://share.example@evil.example/…` cannot pass as another host.

use std::fmt;

use zeroize::Zeroizing;

use crate::b64;
use crate::keys::{ShareId, ShareKeys, ShareSecret};

/// The kind of a share (§4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Photos, videos and Live Photos (`/p/`, tPhotos).
    Photos,
    /// Files and folders (`/f/`, tDrive).
    Files,
}

impl Kind {
    /// The path letter.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Photos => 'p',
            Self::Files => 'f',
        }
    }

    /// The manifest and API name (`photos`, `files`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Photos => "photos",
            Self::Files => "files",
        }
    }

    /// Parses the manifest and API name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "photos" => Some(Self::Photos),
            "files" => Some(Self::Files),
            _ => None,
        }
    }

    /// The share record's kind byte (§8).
    #[must_use]
    pub const fn record_byte(self) -> u8 {
        match self {
            Self::Photos => 1,
            Self::Files => 2,
        }
    }
}

/// Why a link was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkError {
    /// Empty input, or a character that is not printable ASCII (spaces, controls,
    /// bidirectional and zero-width characters, any non-ASCII).
    Characters,
    /// Not `https://` (or `http://localhost` where allowed).
    Scheme,
    /// The host is empty or has characters outside `[A-Za-z0-9.-]`, a bad port, or user info.
    Host,
    /// The path is not `/<letter>/<22 characters>[/]`.
    Path,
    /// The path letter is neither `p` nor `f`.
    UnknownKind,
    /// The share id is not 22 characters of canonical base64url.
    ShareId,
    /// No fragment (`#…`) or an empty one.
    MissingSecret,
    /// The 43-character fragment is not canonical base64url.
    Secret,
    /// The fragment has another length than 43: a later link version ("this link needs a
    /// newer app"). Nothing else of the link was interpreted.
    NewerVersion,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Characters => "the link contains characters a link cannot have",
            Self::Scheme => "the link must start with https://",
            Self::Host => "the link has an invalid host",
            Self::Path => "the link has an invalid path",
            Self::UnknownKind => "the link is neither a photo nor a file link",
            Self::ShareId => "the link has an invalid share id",
            Self::MissingSecret => "the link has no key",
            Self::Secret => "the link has an invalid key",
            Self::NewerVersion => "this link needs a newer app",
        })
    }
}

impl std::error::Error for LinkError {}

/// Options of [`Link::parse_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinkOptions {
    /// Accept `http://localhost[:port]` (development builds only, §2).
    pub allow_http_localhost: bool,
}

/// A parsed share link. `Debug` redacts the secret; [`Link::to_url`] is the only text form
/// that contains it.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// The kind the link's letter claims. Only routing: the manifest's `kind` is authoritative.
    pub kind: Kind,
    /// The host, lower case, with the port if one was given.
    pub host: String,
    /// `true` for an `http://localhost` link (development builds).
    pub insecure: bool,
    /// The share id.
    pub id: ShareId,
    secret: [u8; 32],
}

impl Drop for Link {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

impl Link {
    /// A link for a new share.
    #[must_use]
    pub fn new(kind: Kind, host: &str, id: ShareId, secret: &ShareSecret) -> Self {
        Self {
            kind,
            host: host.to_ascii_lowercase(),
            insecure: false,
            id,
            secret: *secret.expose_secret(),
        }
    }

    /// Parses a link as production builds do (`https` only).
    ///
    /// # Errors
    ///
    /// The first [`LinkError`] found.
    pub fn parse(text: &str) -> Result<Self, LinkError> {
        Self::parse_with(text, LinkOptions::default())
    }

    /// Parses a link.
    ///
    /// # Errors
    ///
    /// The first [`LinkError`] found. A fragment of another length than 43 is
    /// [`LinkError::NewerVersion`], checked before anything after the scheme.
    pub fn parse_with(text: &str, options: LinkOptions) -> Result<Self, LinkError> {
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
        if text.is_empty() || !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(LinkError::Characters);
        }
        let (rest, insecure) = if let Some(rest) = strip_prefix_ci(text, "https://") {
            (rest, false)
        } else if let Some(rest) = strip_prefix_ci(text, "http://") {
            if !options.allow_http_localhost {
                return Err(LinkError::Scheme);
            }
            (rest, true)
        } else {
            return Err(LinkError::Scheme);
        };
        let Some((before, fragment)) = rest.split_once('#') else {
            return Err(LinkError::MissingSecret);
        };
        if fragment.is_empty() {
            return Err(LinkError::MissingSecret);
        }
        if fragment.len() != 43 {
            return Err(LinkError::NewerVersion);
        }
        // The query part is ignored (messengers append one).
        let before = before.split_once('?').map_or(before, |(path, _)| path);
        let (host, path) = before.split_once('/').ok_or(LinkError::Path)?;
        let host = parse_host(host)?;
        if insecure && !(host == "localhost" || host.starts_with("localhost:")) {
            return Err(LinkError::Scheme);
        }
        let (letter, id) = path.split_once('/').ok_or(LinkError::Path)?;
        let kind = match letter {
            "p" => Kind::Photos,
            "f" => Kind::Files,
            _ if letter.len() == 1 => return Err(LinkError::UnknownKind),
            _ => return Err(LinkError::Path),
        };
        let id = id.strip_suffix('/').unwrap_or(id);
        if id.contains('/') {
            return Err(LinkError::Path);
        }
        let id = b64::decode_exact::<16>(id).map(ShareId).ok_or(LinkError::ShareId)?;
        let secret = ShareSecret::from_fragment(fragment).ok_or(LinkError::Secret)?;
        Ok(Self { kind, host, insecure, id, secret: *secret.expose_secret() })
    }

    /// The secret.
    #[must_use]
    pub fn secret(&self) -> ShareSecret {
        ShareSecret::from_bytes(self.secret)
    }

    /// The keys the link opens.
    #[must_use]
    pub fn keys(&self) -> ShareKeys {
        ShareKeys::new(&self.secret(), self.id)
    }

    /// The API base: `https://<host>` (`http://` for a development localhost link).
    #[must_use]
    pub fn api_base(&self) -> String {
        format!("{}://{}", if self.insecure { "http" } else { "https" }, self.host)
    }

    /// The full link, with the secret. Display and copy it only as a whole; never log it.
    #[must_use]
    pub fn to_url(&self) -> Zeroizing<String> {
        let secret = self.secret().to_fragment();
        Zeroizing::new(format!(
            "{}/{}/{}#{}",
            self.api_base(),
            self.kind.letter(),
            self.id.to_base64(),
            secret.as_str()
        ))
    }
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("insecure", &self.insecure)
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

fn parse_host(host: &str) -> Result<String, LinkError> {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if name.is_empty() || name.len() > 253 || !name.split('.').all(label_ok) {
        return Err(LinkError::Host);
    }
    if let Some(port) = port {
        let valid = !port.is_empty()
            && port.len() <= 5
            && !port.starts_with('0')
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p));
        if !valid {
            return Err(LinkError::Host);
        }
    }
    Ok(host.to_ascii_lowercase())
}
// SPDX-License-Identifier: Apache-2.0
