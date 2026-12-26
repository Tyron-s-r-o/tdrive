//! Names: the box layout of a share (§5), the rules for names in a manifest and the sanitising
//! and media-type rules a viewer applies (§6.6).

use crate::ShareId;
use crate::manifest::{ObjectRef, valid_mime};

/// The share folder under the storage root: `shares/<share id, 32 hex>`.
#[must_use]
pub fn share_dir(share_id: &ShareId) -> String {
    format!("shares/{}", share_id.to_hex())
}

/// The name of thumbnail pack `n`: `t-<n>`.
#[must_use]
pub fn pack_name(n: u32) -> String {
    format!("t-{n}")
}

/// The name of segment `k` of content object `object`: `c-<object id>.s<k>`.
#[must_use]
pub fn segment_name(object: &ObjectRef, k: u32) -> String {
    object.segment_name(k)
}

/// Whether `name` is a server-servable name of §5:
/// `m-[0-9]{20}-[0-9a-f]{32}`, `t-(0|[1-9][0-9]{0,3})` or `c-[0-9a-f]{32}.s(0|[1-9][0-9]{0,4})`
/// with `k ≤ 65 535`.
#[must_use]
pub fn is_servable_name(name: &str) -> bool {
    let decimal = |s: &str, max_len: usize, max: u32| {
        !s.is_empty()
            && s.len() <= max_len
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'))
            && s.parse::<u32>().is_ok_and(|v| v <= max)
    };
    if let Some(n) = name.strip_prefix("t-") {
        return decimal(n, 4, 9999);
    }
    if let Some(rest) = name.strip_prefix("c-") {
        return rest
            .split_once(".s")
            .is_some_and(|(hex, k)| ObjectRef::from_hex(hex).is_ok() && decimal(k, 5, 65_535));
    }
    if let Some(rest) = name.strip_prefix("m-") {
        // The grammar admits any 20 digits; the server serves only the registered name.
        return rest.is_ascii()
            && rest.len() == 53
            && rest.as_bytes()[20] == b'-'
            && rest[..20].bytes().all(|b| b.is_ascii_digit())
            && ObjectRef::from_hex(&rest[21..]).is_ok();
    }
    false
}

/// Whether a manifest may carry `name` as an item name (§6.6 and §6.3.1): 1 … 255 bytes, no
/// U+0000–U+001F, U+007F, `/` or `\`, and not `.` or `..`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= crate::manifest::MAX_NAME
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}' || c == '/' || c == '\\')
}

fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Makes a sender-supplied name safe as a local file name (§6.6): controls, `/`, `\`, `:` and
/// the bidirectional and zero-width controls become `_`; leading dots and trailing dots and
/// spaces are stripped; Windows reserved names get a `_` prefix; the result is cut to 255
/// bytes at a character boundary. Never empty (`_`).
#[must_use]
pub fn sanitize_file_name(name: &str) -> String {
    let replaced: String = name
        .chars()
        .map(|c| {
            if c <= '\u{1f}'
                || c == '\u{7f}'
                || matches!(c, '/' | '\\' | ':')
                || is_bidi_or_zero_width(c)
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = replaced.trim_start_matches('.').trim_end_matches(['.', ' ']);
    let mut out = if trimmed.is_empty() { "_".to_owned() } else { trimmed.to_owned() };
    let stem = out.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        out.insert(0, '_');
    }
    if out.len() > 255 {
        let mut cut = 255;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        let kept = out.trim_end_matches(['.', ' ']).len();
        out.truncate(kept);
        if out.is_empty() {
            out.push('_');
        }
    }
    out
}

/// Media types a viewer may display inline (§6.6). `image/heic` only where the platform
/// decodes it; `text/plain` only up to 1 MiB and as text. Everything else is offered for
/// download only, as `application/octet-stream`.
pub const INLINE_MIME: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/heic",
    "video/mp4",
    "video/quicktime",
    "audio/mpeg",
    "audio/mp4",
    "audio/aac",
    "audio/wav",
    "text/plain",
];

/// Whether `mime` may be displayed inline (§6.6).
#[must_use]
pub fn is_inline_mime(mime: &str) -> bool {
    valid_mime(mime) && INLINE_MIME.contains(&mime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servable_names() {
        let hex = "0123456789abcdef0123456789abcdef";
        for ok in [
            "t-0".to_owned(),
            "t-9999".to_owned(),
            format!("c-{hex}.s0"),
            format!("c-{hex}.s65535"),
            format!("m-00000000000000000001-{hex}"),
        ] {
            assert!(is_servable_name(&ok), "{ok}");
        }
        for bad in [
            "t-01".to_owned(),
            "t-10000".to_owned(),
            "t-".to_owned(),
            format!("c-{hex}.s65536"),
            format!("c-{hex}.s01"),
            format!("c-{}.s0", hex.to_uppercase()),
            format!("c-{hex}.s0.part"),
            format!("m-0000000000000000001-{hex}"),
            format!("m-00000000000000000001-{hex}.part"),
            "probe-x".to_owned(),
            "../x".to_owned(),
        ] {
            assert!(!is_servable_name(&bad), "{bad}");
        }
    }

    #[test]
    fn names_and_sanitising() {
        assert!(valid_name("Report 2026.pdf"));
        for bad in ["", ".", "..", "a/b", "a\\b", "a\u{0}", "a\u{7f}", &"x".repeat(256)] {
            assert!(!valid_name(bad), "{bad:?}");
        }
        assert_eq!(sanitize_file_name("..hidden. "), "hidden");
        assert_eq!(sanitize_file_name("a:b\u{202e}gpj.exe"), "a_b_gpj.exe");
        assert_eq!(sanitize_file_name("x\u{200b}y"), "x_y");
        assert_eq!(sanitize_file_name("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_file_name("com1"), "_com1");
        assert_eq!(sanitize_file_name("console"), "console");
        assert_eq!(sanitize_file_name("..."), "_");
        let long = "é".repeat(200);
        let s = sanitize_file_name(&long);
        assert!(s.len() <= 255 && s.is_char_boundary(s.len()));
    }

    #[test]
    fn inline_types() {
        assert!(is_inline_mime("image/jpeg"));
        assert!(!is_inline_mime("application/pdf"));
        assert!(!is_inline_mime("image/svg+xml"));
        assert!(!is_inline_mime("text/html"));
        assert!(!is_inline_mime("IMAGE/JPEG"));
    }
}
// SPDX-License-Identifier: Apache-2.0
