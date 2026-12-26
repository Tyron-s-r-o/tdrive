// SPDX-License-Identifier: Apache-2.0
//! The QR payload. Pure: no I/O, no network types, never panics.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use base64ct::{Base64UrlUnpadded, Encoding};
use tcore_crypto::pairing::{PAIRING_SECRET_LEN, PairingSecret};
use tcore_crypto::{IdentityPublicKey, LinkId};
use zeroize::Zeroizing;

/// The literal that starts every payload.
pub const PAYLOAD_PREFIX: &str = "TDPAIR1";

/// Longest TV name in UTF-8 bytes.
pub const MAX_TV_NAME_BYTES: usize = 64;

/// Longest server origin in bytes.
pub const MAX_ORIGIN_BYTES: usize = 255;

/// Longest payload text the parser looks at: prefix, five dots and the five fields at their
/// longest base64url lengths (22 + 43 + 43 + 340 + 86).
const MAX_PAYLOAD_LEN: usize = 7 + 5 + 22 + 43 + 43 + 340 + 86;

/// Why a payload was refused. Fixed reasons only (the payload is untrusted input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PayloadError {
    /// Not `TDPAIR1.` (another QR code, or a later version of the format).
    Prefix,
    /// Not exactly five fields.
    FieldCount,
    /// A field is not canonical base64url without padding.
    Encoding(&'static str),
    /// A decoded field has a length outside its range.
    Length(&'static str),
    /// The origin is not in the canonical form (or `http` where it is not allowed).
    Origin,
    /// The TV name is not valid UTF-8.
    Name,
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix => f.write_str("not a pairing code"),
            Self::FieldCount => f.write_str("pairing code has the wrong number of fields"),
            Self::Encoding(field) => write!(f, "pairing code field {field} is not base64url"),
            Self::Length(field) => write!(f, "pairing code field {field} has the wrong length"),
            Self::Origin => f.write_str("pairing code names a server address in the wrong form"),
            Self::Name => f.write_str("pairing code TV name is not UTF-8"),
        }
    }
}

impl std::error::Error for PayloadError {}

/// The content of the TV's QR code. Holds the pairing secret: not `Clone`, the secret is
/// wiped on drop and `Debug` shows neither the secret nor the link id.
pub struct PairingPayload {
    /// The link (raw 16 bytes of the server's UUID).
    pub link_id: LinkId,
    /// The TV's X25519 public key for this link.
    pub tv_public_key: IdentityPublicKey,
    /// The pairing secret (32 random bytes, only in the QR).
    pub secret: PairingSecret,
    /// The TV's server origin in canonical form ([`is_canonical_origin`]).
    pub server_origin: String,
    /// The TV's name: untrusted text, at most [`MAX_TV_NAME_BYTES`]; after [`parse`] with
    /// control, format and line/paragraph-separator characters replaced by U+FFFD
    /// ([`sanitize_tv_name`]). Show it quoted.
    ///
    /// [`parse`]: PairingPayload::parse
    pub tv_name: String,
}

impl fmt::Debug for PairingPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingPayload")
            .field("link_id", &"<redacted>")
            .field("secret", &"<redacted>")
            .field("server_origin", &self.server_origin)
            .field("tv_name", &self.tv_name)
            .finish_non_exhaustive()
    }
}

impl PairingPayload {
    /// The QR text: `TDPAIR1.` and five base64url fields. Contains the secret.
    ///
    /// # Errors
    ///
    /// [`PayloadError::Origin`] if `server_origin` is not canonical (`http` loopback origins
    /// are written as given; the reader decides whether it accepts them),
    /// [`PayloadError::Length`] for a name over [`MAX_TV_NAME_BYTES`].
    pub fn format(&self) -> Result<Zeroizing<String>, PayloadError> {
        if !is_canonical_origin(&self.server_origin, true) {
            return Err(PayloadError::Origin);
        }
        if self.tv_name.len() > MAX_TV_NAME_BYTES {
            return Err(PayloadError::Length("tv_name"));
        }
        let mut out = Zeroizing::new(String::with_capacity(MAX_PAYLOAD_LEN));
        out.push_str(PAYLOAD_PREFIX);
        for field in [
            &self.link_id.0[..],
            &self.tv_public_key.as_bytes()[..],
            &self.secret.expose_secret()[..],
            self.server_origin.as_bytes(),
            self.tv_name.as_bytes(),
        ] {
            out.push('.');
            let encoded = Zeroizing::new(Base64UrlUnpadded::encode_string(field));
            out.push_str(&encoded);
        }
        Ok(out)
    }

    /// Parses and validates a scanned payload. Refuses: another prefix
    /// or version, a field count other than five, non-canonical base64url (padding, foreign
    /// characters, non-zero trailing bits), decoded lengths outside link 16, key 32, secret 32,
    /// origin 1–255, name 0–64 bytes, an origin not in canonical form (not normalised here), a
    /// name that is not UTF-8. `http` origins are accepted only for loopback hosts, only when
    /// `allow_loopback_http` is set **and** this is a debug build. Never panics.
    ///
    /// # Errors
    ///
    /// [`PayloadError`].
    pub fn parse(text: &str, allow_loopback_http: bool) -> Result<Self, PayloadError> {
        let text = text.trim_matches(|c: char| c == '\n' || c == '\r' || c == ' ');
        let rest = text
            .strip_prefix(PAYLOAD_PREFIX)
            .and_then(|r| r.strip_prefix('.'))
            .ok_or(PayloadError::Prefix)?;
        if text.len() > MAX_PAYLOAD_LEN {
            return Err(PayloadError::Length("payload"));
        }
        let fields: Vec<&str> = rest.split('.').collect();
        let [link, key, secret, origin, name] = fields[..] else {
            return Err(PayloadError::FieldCount);
        };
        let link = decode_exact::<16>("link_id", link)?;
        let key = decode_exact::<32>("tv_public_key", key)?;
        // A low-order key could never receive a grant: refuse it before any request, code or
        // Face ID instead of failing at sealing.
        if IdentityPublicKey::from_bytes(key).is_low_order() {
            return Err(PayloadError::Length("tv_public_key"));
        }
        let secret = Zeroizing::new(decode_exact::<PAIRING_SECRET_LEN>("pairing_secret", secret)?);
        let origin = decode("server_origin", origin, MAX_ORIGIN_BYTES)?;
        if origin.is_empty() {
            return Err(PayloadError::Length("server_origin"));
        }
        let origin = String::from_utf8(origin).map_err(|_| PayloadError::Origin)?;
        let allow_http = allow_loopback_http && cfg!(debug_assertions);
        if !is_canonical_origin(&origin, allow_http) {
            return Err(PayloadError::Origin);
        }
        let name = decode("tv_name", name, MAX_TV_NAME_BYTES)?;
        let name = String::from_utf8(name).map_err(|_| PayloadError::Name)?;
        Ok(Self {
            link_id: LinkId(link),
            tv_public_key: IdentityPublicKey::from_bytes(key),
            secret: PairingSecret::from_bytes(*secret),
            server_origin: origin,
            tv_name: sanitize_tv_name(&name),
        })
    }

    /// `host[:port]` of [`server_origin`](Self::server_origin), for "This TV uses another
    /// server (host)".
    #[must_use]
    pub fn server_authority(&self) -> &str {
        origin_authority(&self.server_origin)
    }
}

/// Decodes canonical base64url without padding into at most `max` bytes.
fn decode(field: &'static str, text: &str, max: usize) -> Result<Vec<u8>, PayloadError> {
    if text.len() > max.div_ceil(3).saturating_mul(4) {
        return Err(PayloadError::Length(field));
    }
    if !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(PayloadError::Encoding(field));
    }
    let bytes = Base64UrlUnpadded::decode_vec(text).map_err(|_| PayloadError::Encoding(field))?;
    // Canonical: re-encoding gives the same text (rejects non-zero trailing bits whatever the
    // decoder tolerates).
    if Zeroizing::new(Base64UrlUnpadded::encode_string(&bytes)).as_str() != text {
        return Err(PayloadError::Encoding(field));
    }
    if bytes.len() > max {
        return Err(PayloadError::Length(field));
    }
    Ok(bytes)
}

fn decode_exact<const N: usize>(field: &'static str, text: &str) -> Result<[u8; N], PayloadError> {
    let bytes = Zeroizing::new(decode(field, text, N)?);
    <[u8; N]>::try_from(&bytes[..]).map_err(|_| PayloadError::Length(field))
}

/// Replaces characters of the Unicode categories Cc, Cf (bidirectional controls included), Zl
/// and Zp with U+FFFD, and truncates to [`MAX_TV_NAME_BYTES`] at a character boundary.
#[must_use]
pub fn sanitize_tv_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_TV_NAME_BYTES));
    for c in name.chars() {
        let c = if is_hidden(c) { '\u{FFFD}' } else { c };
        if out.len() + c.len_utf8() > MAX_TV_NAME_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

/// Cc, Cf, Zl, Zp (Unicode 15.1 `Cf` list).
fn is_hidden(c: char) -> bool {
    const CF: &[(u32, u32)] = &[
        (0x00AD, 0x00AD),
        (0x0600, 0x0605),
        (0x061C, 0x061C),
        (0x06DD, 0x06DD),
        (0x070F, 0x070F),
        (0x0890, 0x0891),
        (0x08E2, 0x08E2),
        (0x180E, 0x180E),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2066, 0x206F),
        (0xFEFF, 0xFEFF),
        (0xFFF9, 0xFFFB),
        (0x110BD, 0x110BD),
        (0x110CD, 0x110CD),
        (0x13430, 0x1343F),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0001, 0xE0001),
        (0xE0020, 0xE007F),
    ];
    if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
        return true;
    }
    let v = u32::from(c);
    CF.iter().any(|&(lo, hi)| (lo..=hi).contains(&v))
}

/// `host[:port]` of a canonical origin (everything after `://`); the whole text if it has no
/// scheme.
#[must_use]
pub fn origin_authority(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, rest)| rest)
}

/// Whether `origin` is in the canonical form of the pairing protocol: `https://host[:port]`
/// (`http://` only for a loopback host and only if `allow_loopback_http`), host in lower-case
/// ASCII (A-labels for international names; an IPv4 address in dotted decimal; an IPv6 literal
/// in brackets in RFC 5952 form), the port without leading zeros and omitted when it is the
/// scheme's default, no user info, path, query, fragment, trailing dot or trailing `/`.
#[must_use]
pub fn is_canonical_origin(origin: &str, allow_loopback_http: bool) -> bool {
    if origin.is_empty() || origin.len() > MAX_ORIGIN_BYTES || !origin.is_ascii() {
        return false;
    }
    let (tls, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((literal, after)) = rest.split_once(']') else { return false };
        let Ok(ip) = literal.parse::<Ipv6Addr>() else { return false };
        if ip.to_string() != literal {
            return false;
        }
        let port = match after {
            "" => None,
            p => match p.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            },
        };
        (Host::V6(ip), port)
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((n, p)) => (n, Some(p)),
            None => (authority, None),
        };
        let Some(host) = check_name(name) else { return false };
        (host, port)
    };
    let default = if tls { 443 } else { 80 };
    if let Some(port) = port {
        if port.is_empty()
            || port.len() > 5
            || port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        match port.parse::<u16>() {
            Ok(p) if p != default => {}
            _ => return false,
        }
    }
    tls || (allow_loopback_http && host.is_loopback())
}

enum Host {
    Name(bool),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl Host {
    fn is_loopback(&self) -> bool {
        match self {
            Self::Name(localhost) => *localhost,
            Self::V4(ip) => ip.is_loopback(),
            Self::V6(ip) => ip.is_loopback(),
        }
    }
}

/// A lower-case DNS name or a dotted-decimal IPv4 address.
fn check_name(name: &str) -> Option<Host> {
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return None;
    }
    let last = name.rsplit('.').next().unwrap_or_default();
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        // Ends in a number: only a canonical IPv4 address (as a URL parser would read it).
        let ip = name.parse::<Ipv4Addr>().ok()?;
        return (ip.to_string() == name).then_some(Host::V4(ip));
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    Some(Host::Name(name == "localhost"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(origin: &str, name: &str) -> PairingPayload {
        PairingPayload {
            link_id: LinkId([7; 16]),
            tv_public_key: IdentityPublicKey::from_bytes([9; 32]),
            secret: PairingSecret::from_bytes([3; 32]),
            server_origin: origin.to_owned(),
            tv_name: name.to_owned(),
        }
    }

    #[test]
    fn round_trip_and_exact_text() {
        let p = sample("https://drive.example.com", "Living room");
        let text = p.format().unwrap();
        let fields: Vec<&str> = text.split('.').collect();
        assert_eq!(fields[0], "TDPAIR1");
        assert_eq!(fields.len(), 6);
        assert_eq!(fields[1].len(), 22);
        assert_eq!(fields[2].len(), 43);
        assert_eq!(fields[3].len(), 43);
        assert_eq!(fields[4], Base64UrlUnpadded::encode_string(b"https://drive.example.com"));
        let back = PairingPayload::parse(&text, false).unwrap();
        assert_eq!(back.link_id, p.link_id);
        assert_eq!(back.tv_public_key.as_bytes(), p.tv_public_key.as_bytes());
        assert_eq!(back.secret.expose_secret(), p.secret.expose_secret());
        assert_eq!(back.server_origin, p.server_origin);
        assert_eq!(back.tv_name, p.tv_name);
        assert_eq!(back.server_authority(), "drive.example.com");
        // An empty name is an empty last field.
        let empty = sample("https://a.example:8443", "").format().unwrap();
        assert!(empty.ends_with('.'));
        assert_eq!(PairingPayload::parse(&empty, false).unwrap().tv_name, "");
    }

    /// A QR code with a low-order TV key is refused when read, in every
    /// encoding of the small-order points (also non-canonical u ≥ p and a set top bit).
    #[test]
    fn low_order_tv_keys_are_refused_when_read() {
        fn hex(s: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        }
        let mut p_minus_1 = [0xff; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;
        let mut p = p_minus_1;
        p[0] = 0xed;
        let mut p_plus_1 = p_minus_1;
        p_plus_1[0] = 0xee;
        let mut one = [0u8; 32];
        one[0] = 1;
        let order8_a = hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
        let order8_b = hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");
        let mut top_bit = order8_a;
        top_bit[31] |= 0x80;
        for key in [[0u8; 32], one, p_minus_1, p, p_plus_1, order8_a, order8_b, top_bit] {
            let mut payload = sample("https://drive.example.com", "TV");
            payload.tv_public_key = IdentityPublicKey::from_bytes(key);
            let text = payload.format().unwrap();
            assert!(
                matches!(
                    PairingPayload::parse(&text, false),
                    Err(PayloadError::Length("tv_public_key"))
                ),
                "{key:02x?}"
            );
        }
        // a real key still reads
        let real = tcore_crypto::IdentityKeyPair::from_secret_bytes([5; 32]).public_key();
        let mut payload = sample("https://drive.example.com", "TV");
        payload.tv_public_key = real;
        assert!(PairingPayload::parse(&payload.format().unwrap(), false).is_ok());
    }

    fn with_field(i: usize, value: &str) -> String {
        let text = sample("https://drive.example.com", "TV").format().unwrap();
        let mut fields: Vec<String> = text.split('.').map(str::to_owned).collect();
        fields[i] = value.to_owned();
        fields.join(".")
    }

    #[test]
    fn refusals() {
        let good = sample("https://drive.example.com", "TV").format().unwrap();
        assert!(PairingPayload::parse(&good, false).is_ok());
        let e = |t: &str| PairingPayload::parse(t, false).unwrap_err();
        assert_eq!(e(&good.replacen("TDPAIR1", "TDPAIR2", 1)), PayloadError::Prefix);
        assert_eq!(e(&good.replacen("TDPAIR1", "tdpair1", 1)), PayloadError::Prefix);
        assert_eq!(e("https://example.com"), PayloadError::Prefix);
        assert_eq!(e(""), PayloadError::Prefix);
        assert_eq!(e(&format!("{}.x", good.as_str())), PayloadError::FieldCount);
        assert_eq!(
            e(with_field(5, "").replace("..", ".").trim_end_matches('.')),
            PayloadError::FieldCount
        );
        // Wrong lengths.
        assert_eq!(e(&with_field(1, "AAAA")), PayloadError::Length("link_id"));
        assert_eq!(e(&with_field(2, &"A".repeat(42))), PayloadError::Length("tv_public_key"));
        assert_eq!(e(&with_field(3, &"A".repeat(44))), PayloadError::Length("pairing_secret"));
        assert_eq!(e(&with_field(4, "")), PayloadError::Length("server_origin"));
        let long = Base64UrlUnpadded::encode_string(&[b'a'; 65]);
        assert_eq!(e(&with_field(5, &long)), PayloadError::Length("tv_name"));
        // Padding, foreign characters, non-zero trailing bits.
        let link = with_field(1, "BwcHBwcHBwcHBwcHBwcHBw==");
        assert_eq!(e(&link), PayloadError::Encoding("link_id"));
        assert_eq!(e(&with_field(1, "BwcHBwcHBwcHBwcHBwcHBw+")), PayloadError::Encoding("link_id"));
        assert_eq!(e(&with_field(1, "BwcHBwcHBwcHBwcHBwcH+w")), PayloadError::Encoding("link_id"));
        assert_eq!(e(&with_field(1, "BwcHBwcHBwcHBwcHBwcHBx")), PayloadError::Encoding("link_id"));
        // Not UTF-8.
        let bad_name = Base64UrlUnpadded::encode_string(&[0xff, 0xfe]);
        assert_eq!(e(&with_field(5, &bad_name)), PayloadError::Name);
        // Non-canonical origins are refused, not normalised.
        for origin in [
            "HTTPS://drive.example.com",
            "https://Drive.example.com",
            "https://drive.example.com/",
            "https://drive.example.com:443",
            "https://drive.example.com:0443",
            "https://drive.example.com.",
            "https://user@drive.example.com",
            "https://drive.example.com/tdrive",
            "https://drive.example.com?x",
            "https://[::0001]",
            "https://[0:0:0:0:0:0:0:1]",
            "https://127.000.0.1",
            "https://1.2.3.4.5",
            "ftp://drive.example.com",
            "http://drive.example.com",
            "https://drïve.example.com",
            "https://",
            "https://a..b",
            "https://-a.example",
            "https://a.example:",
            "https://a.example:65536",
        ] {
            let enc = Base64UrlUnpadded::encode_string(origin.as_bytes());
            assert_eq!(e(&with_field(4, &enc)), PayloadError::Origin, "{origin}");
        }
    }

    #[test]
    fn loopback_http_only_when_allowed_in_debug_builds() {
        for origin in ["http://127.0.0.1:8080", "http://localhost:3000", "http://[::1]:9"] {
            let text = sample(origin, "TV").format().unwrap();
            assert_eq!(PairingPayload::parse(&text, false).unwrap_err(), PayloadError::Origin);
            let parsed = PairingPayload::parse(&text, true);
            assert_eq!(parsed.is_ok(), cfg!(debug_assertions), "{origin}");
        }
        assert_eq!(
            sample("http://10.0.0.1:8080", "TV").format().unwrap_err(),
            PayloadError::Origin
        );
        let text = with_field(4, &Base64UrlUnpadded::encode_string(b"http://10.0.0.1:8080"));
        assert_eq!(PairingPayload::parse(&text, true).unwrap_err(), PayloadError::Origin);
    }

    #[test]
    fn canonical_origins() {
        for ok in [
            "https://drive.example.com",
            "https://xn--drve-zoa.example.com",
            "https://drive.example.com:8443",
            "https://192.0.2.1",
            "https://[2001:db8::1]",
            "https://[2001:db8::1]:8443",
            "https://localhost",
        ] {
            assert!(is_canonical_origin(ok, false), "{ok}");
        }
        assert_eq!(origin_authority("https://[2001:db8::1]:8443"), "[2001:db8::1]:8443");
    }

    #[test]
    fn names_are_sanitised() {
        assert_eq!(
            sanitize_tv_name("A\u{202E}B\nC\u{200B}D\u{2028}"),
            "A\u{FFFD}B\u{FFFD}C\u{FFFD}D\u{FFFD}"
        );
        assert_eq!(sanitize_tv_name("Obývačka 📺"), "Obývačka 📺");
        let long = "é".repeat(40);
        let cut = sanitize_tv_name(&long);
        assert_eq!(cut.len(), 64);
        let text = sample("https://a.example", "x\u{202E}y").format().unwrap();
        assert_eq!(PairingPayload::parse(&text, false).unwrap().tv_name, "x\u{FFFD}y");
    }

    #[test]
    fn debug_hides_the_secret_and_link() {
        let p = sample("https://a.example", "TV");
        let text = format!("{p:?}");
        assert!(!text.contains("[3, 3") && !text.contains("[7, 7") && text.contains("redacted"));
        let qr = p.format().unwrap();
        assert!(!text.contains(qr.split('.').nth(3).unwrap()));
    }

    /// Seeded xorshift; no dependency needed.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % (n as u64)).unwrap()
        }
    }

    #[test]
    fn random_and_mutated_inputs_never_panic() {
        let mut rng = Rng(0x5eed_1607_dead_beef);
        let good = sample("https://drive.example.com:8443", "Living room").format().unwrap();
        let alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \n\xff";
        let mut accepted = 0;
        for i in 0..10_000 {
            let mut bytes = good.as_bytes().to_vec();
            match i % 4 {
                0 => {
                    let n = rng.below(4) + 1;
                    for _ in 0..n {
                        let at = rng.below(bytes.len());
                        bytes[at] = alphabet[rng.below(alphabet.len())];
                    }
                }
                1 => {
                    let at = rng.below(bytes.len());
                    bytes.truncate(at);
                }
                2 => {
                    let at = rng.below(bytes.len());
                    bytes.insert(at, alphabet[rng.below(alphabet.len())]);
                }
                _ => {
                    let len = rng.below(700);
                    bytes = (0..len).map(|_| alphabet[rng.below(alphabet.len())]).collect();
                    if rng.below(2) == 0 {
                        bytes.splice(0..0, b"TDPAIR1.".iter().copied());
                    }
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            if PairingPayload::parse(&text, true).is_ok() {
                accepted += 1;
            }
        }
        // Some single-character mutations of the name field stay valid; most inputs do not.
        assert!(accepted < 2_000, "{accepted}");
    }
}
