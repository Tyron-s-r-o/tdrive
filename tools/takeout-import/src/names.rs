// SPDX-License-Identifier: Apache-2.0
//! File-name analysis: extensions, duplicate counters, edit suffixes and the
//! sidecar-name rules (including Google's length truncation).
//!
//! All comparisons use a "key": NFC-normalised and lower-cased. File names in
//! plans are never altered; keys are only used to look things up.

use crate::locale::Locale;
use unicode_normalization::UnicodeNormalization;

/// Google cuts `name.ext[.supplemental-metadata]` to this many characters
/// before appending `.json` (51 characters in total for the sidecar name).
pub const TRUNCATION_LIMIT: usize = 46;

/// The literal Google appends to sidecar names since late 2024.
pub const SUPPLEMENTAL: &str = ".supplemental-metadata";

/// NFC-normalise and lower-case.
pub fn nfc_lower(s: &str) -> String {
    s.nfc().collect::<String>().to_lowercase()
}

/// Reduce a name to its alphanumeric characters, lower-cased. Used for the
/// title fallback, where Google replaced punctuation inconsistently.
pub fn alnum_key(s: &str) -> String {
    s.nfc().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// What kind of file an extension denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileClass {
    /// Still image (including RAW).
    Image,
    /// Video.
    Video,
    /// Pixel `.MP` / `.MV` motion video (an MP4 container).
    Motion,
    /// `.json`.
    Json,
    /// Known junk that is skipped but counted.
    Junk,
    /// Anything else.
    Other,
}

const IMAGE_EXTS: &[&str] = &[
    "jpg", "jpeg", "jpe", "jfif", "png", "gif", "webp", "heic", "heif", "avif", "bmp", "tif",
    "tiff", "dng", "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf", "srw", "pef",
];
const VIDEO_EXTS: &[&str] = &[
    "mp4", "mov", "m4v", "3gp", "3g2", "avi", "mkv", "webm", "mpg", "mpeg", "mts", "m2ts", "wmv",
    "asf", "flv", "mpe", "vob", "ogv", "divx",
];
/// Image extensions a Live Photo still may have.
pub const LIVE_STILL_EXTS: &[&str] = &["jpg", "jpeg", "heic", "heif"];
/// Video extensions a Live Photo motion half may have.
pub const LIVE_VIDEO_EXTS: &[&str] = &["mov", "mp4", "m4v"];
/// Extensions tried when a sidecar of a missing still is borrowed.
pub const BORROW_EXTS: &[&str] =
    &["jpg", "jpeg", "heic", "heif", "png", "webp", "gif", "avif", "dng", "tif", "tiff", "bmp"];

/// Classify by lower-case extension.
pub fn classify_ext(ext_lower: &str) -> FileClass {
    if ext_lower == "json" {
        FileClass::Json
    } else if ext_lower == "mp" || ext_lower == "mv" {
        FileClass::Motion
    } else if IMAGE_EXTS.contains(&ext_lower) {
        FileClass::Image
    } else if VIDEO_EXTS.contains(&ext_lower) {
        FileClass::Video
    } else {
        FileClass::Other
    }
}

/// Files that are never photos and are skipped without a warning.
pub fn junk_reason(file_name: &str, dir_components: &[&str]) -> Option<&'static str> {
    let l = file_name.to_lowercase();
    if l == ".ds_store" || l == "thumbs.db" || l == "desktop.ini" || l.starts_with("._") {
        return Some("os-metadata-file");
    }
    if l == "archive_browser.html" {
        return Some("archive-browser");
    }
    if l.ends_with(".crdownload") || l.ends_with(".tmp") || l.ends_with(".part") {
        return Some("partial-download");
    }
    if dir_components.iter().any(|c| *c == "@eaDir" || *c == "__MACOSX") {
        return Some("os-metadata-folder");
    }
    None
}

/// Split `name` into stem and extension. The extension is what follows the
/// last dot when it is 1 to 5 alphanumeric characters and the stem is not
/// empty.
pub fn split_ext(name: &str) -> (&str, &str) {
    if let Some(i) = name.rfind('.') {
        let ext = &name[i + 1..];
        if i > 0
            && !ext.is_empty()
            && ext.len() <= 5
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return (&name[..i], ext);
        }
    }
    (name, "")
}

/// Strip a trailing `(n)` counter. Returns the rest and the counter.
pub fn strip_counter(s: &str) -> (&str, Option<u32>) {
    if let Some(inner) = s.strip_suffix(')')
        && let Some(open) = inner.rfind('(')
    {
        let digits = &inner[open + 1..];
        if !digits.is_empty()
            && digits.len() <= 6
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = digits.parse::<u32>()
        {
            return (&inner[..open], Some(n));
        }
    }
    (s, None)
}

/// A parsed media file name.
#[derive(Debug, Clone)]
pub struct MediaName {
    /// The file name exactly as stored.
    pub full: String,
    /// Stem without extension, with counter and edit suffix still attached.
    pub stem: String,
    /// Extension as stored (may be empty).
    pub ext: String,
    /// Lower-case extension.
    pub ext_lower: String,
    /// Duplicate counter in the media name (`IMG_1(1).jpg` gives 1).
    pub counter: Option<u32>,
    /// Stem without the counter (and with the edit suffix, if any).
    pub base: String,
    /// If the name carries an edit suffix, the original's base and counter.
    pub edit_of: Option<EditOf>,
}

/// Where an edited copy's original would be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditOf {
    /// Key of the original's base name (no counter).
    pub base_key: String,
    /// The original's counter.
    pub counter: Option<u32>,
    /// Which suffix matched.
    pub suffix: String,
}

impl MediaName {
    /// Parse `file_name`.
    pub fn parse(file_name: &str, locale: &Locale) -> MediaName {
        let (stem, ext) = split_ext(file_name);
        let (base, counter) = strip_counter(stem);
        let base_key = nfc_lower(base);
        let mut edit_of = None;
        for suf in &locale.edit_suffixes {
            if let Some(orig) = base_key.strip_suffix(suf.as_str())
                && !orig.is_empty()
            {
                // Form A: `X(1)-edited`; form B: `X-edited(1)` (counter after
                // the suffix numbers the edits, not the original).
                let (ob, oc) = strip_counter(orig);
                if !ob.is_empty() {
                    edit_of =
                        Some(EditOf { base_key: ob.to_string(), counter: oc, suffix: suf.clone() });
                    break;
                }
            }
        }
        MediaName {
            full: file_name.to_string(),
            stem: stem.to_string(),
            ext: ext.to_string(),
            ext_lower: ext.to_lowercase(),
            counter,
            base: base.to_string(),
            edit_of,
        }
    }

    /// Key of `base` for grouping (NFC lower-case).
    pub fn base_key(&self) -> String {
        nfc_lower(&self.base)
    }

    /// The name Google would have used for the sidecar's media part: the base
    /// name (counter removed) plus extension.
    pub fn name_without_counter(&self) -> String {
        if self.ext.is_empty() { self.base.clone() } else { format!("{}.{}", self.base, self.ext) }
    }
}

/// Truncate to `limit` Unicode scalar values.
pub fn truncate_chars(s: &str, limit: usize) -> &str {
    match s.char_indices().nth(limit) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Truncate to `limit` UTF-16 code units (never splitting a scalar value).
pub fn truncate_utf16(s: &str, limit: usize) -> &str {
    let mut units = 0;
    for (i, c) in s.char_indices() {
        units += c.len_utf16();
        if units > limit {
            return &s[..i];
        }
    }
    s
}

/// How a sidecar name relates to the media name. Lower is better.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SidecarRank {
    /// `name.ext.supplemental-metadata.json`, untruncated.
    SupplementalFull = 0,
    /// `name.ext.json`, untruncated.
    LegacyFull = 1,
    /// `name.ext.supplemental-metadata` cut to the length limit.
    SupplementalTruncated = 2,
    /// `name.ext` cut to the length limit.
    LegacyTruncated = 3,
    /// `name.json` (no media extension).
    NoExtension = 4,
    /// Matched through the sidecar's `title` only.
    Title = 5,
}

/// Every sidecar stem (without `.json`) that may belong to media named
/// `name_without_counter` with duplicate counter `counter`, with its rank.
/// Keys are NFC lower-case. Deterministic order.
pub fn sidecar_stems(
    name_without_counter: &str,
    base: &str,
    counter: Option<u32>,
) -> Vec<(String, SidecarRank)> {
    let ctr = counter.map(|c| format!("({c})")).unwrap_or_default();
    let mut out: Vec<(String, SidecarRank)> = Vec::new();
    let mut push = |s: String, r: SidecarRank| {
        let key = nfc_lower(&format!("{s}{ctr}"));
        if let Some(e) = out.iter_mut().find(|(k, _)| *k == key) {
            if r < e.1 {
                e.1 = r;
            }
        } else {
            out.push((key, r));
        }
    };
    let supp = format!("{name_without_counter}{SUPPLEMENTAL}");
    for (full, rank_full, rank_trunc) in [
        (&supp, SidecarRank::SupplementalFull, SidecarRank::SupplementalTruncated),
        (&name_without_counter.to_string(), SidecarRank::LegacyFull, SidecarRank::LegacyTruncated),
    ] {
        push(full.clone(), rank_full);
        for t in [truncate_chars(full, TRUNCATION_LIMIT), truncate_utf16(full, TRUNCATION_LIMIT)] {
            if t.len() != full.len() {
                push(t.to_string(), rank_trunc);
            }
        }
    }
    if base != name_without_counter {
        push(base.to_string(), SidecarRank::NoExtension);
    }
    out
}

/// Parse a sidecar file name (`....json`) into its key and trailing counter.
/// Returns `None` if the name does not end in `.json`.
pub fn sidecar_file_key(file_name: &str) -> Option<(String, Option<u32>)> {
    let lower = file_name.to_lowercase();
    if !lower.ends_with(".json") {
        return None;
    }
    let stem = &file_name[..file_name.len() - 5];
    let (_, ctr) = strip_counter(stem);
    Some((nfc_lower(stem), ctr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> Locale {
        Locale::default()
    }

    #[test]
    fn counters_and_ext() {
        let m = MediaName::parse("IMG_3479(1).JPG", &loc());
        assert_eq!((m.base.as_str(), m.counter, m.ext.as_str()), ("IMG_3479", Some(1), "JPG"));
        assert_eq!(m.name_without_counter(), "IMG_3479.JPG");
        let m = MediaName::parse("a(b).jpg", &loc());
        assert_eq!(m.counter, None);
        let m = MediaName::parse("noext", &loc());
        assert_eq!(m.ext, "");
        let m = MediaName::parse("PXL_1.MP.jpg", &loc());
        assert_eq!(m.base, "PXL_1.MP");
    }

    #[test]
    fn edit_forms() {
        let m = MediaName::parse("IMG_1-edited.jpg", &loc());
        assert_eq!(m.edit_of.unwrap().base_key, "img_1");
        let m = MediaName::parse("IMG_1(1)-edited.jpg", &loc());
        let e = m.edit_of.unwrap();
        assert_eq!((e.base_key.as_str(), e.counter), ("img_1", Some(1)));
        let m = MediaName::parse("IMG_1-edited(2).jpg", &loc());
        let e = m.edit_of.unwrap();
        assert_eq!((e.base_key.as_str(), e.counter), ("img_1", None));
        let m = MediaName::parse("IMG_1-modifié.jpg", &loc());
        assert!(m.edit_of.is_some());
        // decomposed accent still matches
        let m = MediaName::parse("IMG_1-modifie\u{301}.jpg", &loc());
        assert!(m.edit_of.is_some());
        assert!(MediaName::parse("-edited.jpg", &loc()).edit_of.is_none());
        assert!(MediaName::parse("IMG_1.jpg", &loc()).edit_of.is_none());
    }

    #[test]
    fn truncation_boundaries() {
        // 46-char media name keeps the legacy sidecar untruncated.
        let name46 = format!("{}.jpg", "a".repeat(42));
        assert_eq!(name46.len(), 46);
        let s = sidecar_stems(&name46, &name46[..42], None);
        assert!(s.contains(&(name46.clone(), SidecarRank::LegacyFull)));
        // 47-char name: legacy sidecar loses its last character.
        let name47 = format!("{}.jpg", "a".repeat(43));
        let s = sidecar_stems(&name47, &name47[..43], None);
        // both truncation rules give the same string here; the better rank wins
        assert!(s.iter().any(|(k, r)| *k == name47[..46] && *r <= SidecarRank::LegacyTruncated));
        // short name: suffix cut inside the supplemental literal.
        let n = "Screenshot_20200301-161151.png";
        let s = sidecar_stems(n, &n[..26], None);
        assert!(s.contains(&(
            "screenshot_20200301-161151.png.supplemental-me".into(),
            SidecarRank::SupplementalTruncated
        )));
        // counter goes after the truncation
        let n = "Screenshot_20231027_123303_Facebook.jpg";
        let s = sidecar_stems(n, &n[..35], Some(1));
        assert!(s.iter().any(|(k, _)| k == "screenshot_20231027_123303_facebook.jpg.supple(1)"));
    }

    #[test]
    fn utf16_vs_scalar() {
        let s = "a😋😋";
        assert_eq!(truncate_chars(s, 2), "a😋");
        assert_eq!(truncate_utf16(s, 3), "a😋");
        assert_eq!(truncate_utf16(s, 4), "a😋");
        assert_eq!(truncate_utf16(s, 5), "a😋😋");
    }

    #[test]
    fn sidecar_keys() {
        assert_eq!(
            sidecar_file_key("IMG_3479.JPG(1).json"),
            Some(("img_3479.jpg(1)".into(), Some(1)))
        );
        assert_eq!(sidecar_file_key("x.txt"), None);
    }
}
