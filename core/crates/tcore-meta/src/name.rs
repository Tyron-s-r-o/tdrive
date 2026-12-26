// SPDX-License-Identifier: Apache-2.0
//! Names: sanitising, comparison keys and conflict suffixes.
//!
//! - A stored name is Unicode NFC, at most [`MAX_NAME`] bytes, contains no `/`, NUL or other
//!   control character, and is neither empty, `.` nor `..`. [`sanitize`] maps any string to
//!   such a name deterministically (operations from other clients are sanitised the same way
//!   on every device).
//! - Two names collide in a folder when their [`key`]s are equal: NFC of the lower-cased NFC
//!   form, so `Report.pdf`, `report.pdf` and a decomposed `é` collide, as they would on APFS and
//!   NTFS.
//! - [`conflict_name`] gives `stem (conflict)ext`, `stem (conflict 2)ext`, … within the length
//!   limit.

use unicode_normalization::UnicodeNormalization;

/// Longest stored name in bytes (APFS and most file systems allow 255 bytes).
pub const MAX_NAME: usize = 255;

/// Maps any string to a valid stored name.
#[must_use]
pub fn sanitize(raw: &str) -> String {
    let nfc: String = raw.nfc().collect();
    let mut out: String =
        nfc.chars().map(|c| if c == '/' || c.is_control() { '_' } else { c }).collect();
    if out.is_empty() {
        "unnamed".clone_into(&mut out);
    }
    if out == "." || out == ".." {
        out = out.replace('.', "_");
    }
    truncate(&mut out, MAX_NAME);
    out
}

fn truncate(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

/// The comparison key of a name (case- and normalisation-insensitive).
#[must_use]
pub fn key(name: &str) -> String {
    let nfc: String = name.nfc().collect();
    nfc.to_lowercase().nfc().collect()
}

/// Whether `name` is already a valid stored name (what [`sanitize`] would return unchanged).
#[must_use]
pub fn is_valid(name: &str) -> bool {
    sanitize(name) == name
}

fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name.split_at(i),
        _ => (name, ""),
    }
}

/// The `n`-th conflict variant of `name` (`n ≥ 1`): `stem (conflict)ext` for 1,
/// `stem (conflict n)ext` above; the stem is shortened so the result fits [`MAX_NAME`].
#[must_use]
pub fn conflict_name(name: &str, n: u32) -> String {
    let (stem, ext) = split_ext(name);
    let suffix = if n <= 1 { " (conflict)".to_owned() } else { format!(" (conflict {n})") };
    let mut ext = ext.to_owned();
    truncate(&mut ext, MAX_NAME / 2);
    let mut stem = stem.to_owned();
    truncate(&mut stem, MAX_NAME - suffix.len() - ext.len());
    format!("{stem}{suffix}{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_cases() {
        assert_eq!(sanitize("a/b\0c"), "a_b_c");
        assert_eq!(sanitize(""), "unnamed");
        assert_eq!(sanitize("."), "_");
        assert_eq!(sanitize(".."), "__");
        assert_eq!(sanitize("e\u{301}"), "\u{e9}");
        let long = "ä".repeat(200);
        let s = sanitize(&long);
        assert!(s.len() <= MAX_NAME && s.is_char_boundary(s.len()));
        assert!(is_valid("Report.pdf"));
        assert!(!is_valid("a/b"));
    }

    #[test]
    fn keys_fold_case_and_normalisation() {
        assert_eq!(key("Report.PDF"), key("report.pdf"));
        assert_eq!(key("Cafe\u{301}"), key("CAFÉ"));
        assert_ne!(key("a"), key("b"));
    }

    #[test]
    fn conflict_names() {
        assert_eq!(conflict_name("report.pdf", 1), "report (conflict).pdf");
        assert_eq!(conflict_name("report.pdf", 3), "report (conflict 3).pdf");
        assert_eq!(conflict_name("Makefile", 1), "Makefile (conflict)");
        assert_eq!(conflict_name(".bashrc", 1), ".bashrc (conflict)");
        let long = format!("{}.txt", "x".repeat(300));
        let c = conflict_name(&long, 12);
        assert!(c.len() <= MAX_NAME && c.ends_with(" (conflict 12).txt"));
    }
}
