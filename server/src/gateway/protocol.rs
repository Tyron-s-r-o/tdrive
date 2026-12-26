// SPDX-License-Identifier: AGPL-3.0-or-later
//! Resumable-upload draft dialects (draft-ietf-httpbis-resumable-upload, interop 3–11) and the
//! header helpers the listener needs.
//!
//! | interop | drafts | wire change that matters |
//! |---|---|---|
//! | 3 | -01 | `Upload-Incomplete`, server-generated upload URL (iOS 17 era) |
//! | 4 | -02 | `Upload-Complete` replaces `Upload-Incomplete` |
//! | 5 | -03 | progress via 104 |
//! | 6 | -04, -05 | `application/partial-upload` for PATCH, `Upload-Limit`; `Upload-Length` |
//! | 7 | -06 … -08 | limit `expires` renamed `max-age` |
//! | 8 | -09 … -11 | `Upload-Limit` required in OPTIONS |
//! | 9 | -12 | |
//! | 10 | -13 … -15 | |
//! | 11 | -16 | `Upload-Complete: ?0` required on incomplete creation responses |
//!
//! Apple's `PhotoKit` article shows yet another shape: `Upload-Incomplete: ?0` without an interop
//! header and a bare-integer `Upload-Limit`. Every request is answered in the dialect it used.

use super::http1::RequestHead;
use crate::config::InteropPolicy;

/// How a request signals completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `Upload-Incomplete` (interop ≤ 3), inverted boolean.
    Incomplete,
    /// `Upload-Complete` (interop ≥ 4).
    Complete,
}

/// The resumable-upload dialect of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dialect {
    /// Interop version sent by the client, if supported.
    pub interop: Option<u32>,
    /// Interop version sent but not supported (no 104 for it).
    pub unsupported_interop: Option<u32>,
    /// Completeness field family.
    pub family: Family,
    /// Completeness from the request, normalised (`true` = complete).
    pub complete: Option<bool>,
}

impl Dialect {
    /// Reads the dialect from request headers.
    #[must_use]
    pub fn from_headers(head: &RequestHead, supported: &[u32]) -> Self {
        let raw = head.header("upload-draft-interop-version").and_then(parse_sf_integer);
        let (interop, unsupported_interop) = match raw {
            Some(v) if v >= 0 && u32::try_from(v).is_ok_and(|v| supported.contains(&v)) => {
                (u32::try_from(v).ok(), None)
            }
            Some(v) => (None, Some(u32::try_from(v.clamp(0, i64::from(u32::MAX))).unwrap_or(0))),
            None => (None, None),
        };
        let complete_hdr = head.header("upload-complete").and_then(parse_sf_bool);
        let incomplete_hdr = head.header("upload-incomplete").and_then(parse_sf_bool);
        let family = match (interop.or(unsupported_interop), complete_hdr, incomplete_hdr) {
            (Some(v), _, _) if v <= 3 => Family::Incomplete,
            (Some(_) | None, Some(_), _) | (Some(_), None, _) | (None, None, None) => {
                Family::Complete
            }
            (None, None, Some(_)) => Family::Incomplete,
        };
        let complete = match family {
            Family::Complete => complete_hdr,
            Family::Incomplete => incomplete_hdr.map(|b| !b),
        };
        Self { interop, unsupported_interop, family, complete }
    }

    /// Whether the request carries a completeness field at all.
    #[must_use]
    pub fn is_resumable_request(&self) -> bool {
        self.complete.is_some()
    }

    /// The completeness header for a response in this dialect.
    #[must_use]
    pub fn completeness(&self, complete: bool) -> (&'static str, &'static str) {
        match self.family {
            Family::Complete => ("Upload-Complete", sf_bool(complete)),
            Family::Incomplete => ("Upload-Incomplete", sf_bool(!complete)),
        }
    }

    /// The `Upload-Draft-Interop-Version` echo, if the client sent a supported one.
    #[must_use]
    pub fn interop_header(&self) -> Option<(&'static str, String)> {
        self.interop.map(|v| ("Upload-Draft-Interop-Version", v.to_string()))
    }

    /// Short label for metrics and logs (no user data).
    #[must_use]
    pub fn label(&self) -> &'static str {
        match (self.interop, self.family, self.complete.is_some()) {
            (Some(3), _, _) => "interop-3",
            (Some(4..=5), _, _) => "interop-4-5",
            (Some(6..=10), _, _) => "interop-6-10",
            (Some(_), _, _) => "interop-11+",
            (None, _, false) => "plain",
            (None, Family::Incomplete, true) => "headerless-incomplete",
            (None, Family::Complete, true) => "headerless-complete",
        }
    }

    /// Whether a `104` goes to this request (draft Appendix B vs. Apple's article).
    #[must_use]
    pub fn wants_104(&self, head: &RequestHead, policy: InteropPolicy) -> bool {
        if head.minor_version == 0
            || !self.is_resumable_request()
            || self.unsupported_interop.is_some()
        {
            return false;
        }
        match policy {
            InteropPolicy::Apple => true,
            InteropPolicy::Strict => self.interop.is_some(),
        }
    }

    /// `Upload-Limit`: a Dictionary when the client sent an interop version, a bare integer
    /// (as in Apple's article) for header-less requests.
    #[must_use]
    pub fn limit_value(&self, max_size: u64, max_age_secs: i64) -> String {
        if self.interop.is_some() {
            format!("max-size={max_size}, min-size=0, max-age={max_age_secs}")
        } else {
            max_size.to_string()
        }
    }
}

/// Structured-field Boolean (`?0` / `?1`), parameters ignored.
#[must_use]
pub fn parse_sf_bool(v: &str) -> Option<bool> {
    match v.split(';').next()?.trim() {
        "?1" => Some(true),
        "?0" => Some(false),
        _ => None,
    }
}

/// Structured-field Integer (at most 15 digits), parameters ignored.
#[must_use]
pub fn parse_sf_integer(v: &str) -> Option<i64> {
    let s = v.split(';').next()?.trim();
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || digits.len() > 15 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `?1` / `?0`.
#[must_use]
pub const fn sf_bool(b: bool) -> &'static str {
    if b { "?1" } else { "?0" }
}

/// RFC 9457 problem document for an offset mismatch (draft §14.1).
#[must_use]
pub fn problem_mismatching_offset(expected: u64, provided: u64) -> Vec<u8> {
    serde_json::json!({
        "type": "https://iana.org/assignments/http-problem-types#mismatching-upload-offset",
        "title": "offset from request does not match offset of resource",
        "expected-offset": expected,
        "provided-offset": provided,
    })
    .to_string()
    .into_bytes()
}

/// RFC 9457 problem document for inconsistent lengths (draft §14.2).
#[must_use]
pub fn problem_inconsistent_length() -> Vec<u8> {
    serde_json::json!({
        "type": "https://iana.org/assignments/http-problem-types#inconsistent-upload-length",
        "title": "inconsistent length values for upload",
    })
    .to_string()
    .into_bytes()
}

/// A tDrive problem document (`code` as in the HTTP API).
#[must_use]
pub fn problem(status: u16, code: &str) -> Vec<u8> {
    serde_json::json!({"type": "about:blank", "status": status, "code": code})
        .to_string()
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(h: &[(&str, &str)]) -> RequestHead {
        RequestHead {
            method: "POST".into(),
            target: "/v1/uploads".into(),
            minor_version: 1,
            headers: h.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect(),
        }
    }

    #[test]
    fn dialects() {
        let all: Vec<u32> = (3..=11).collect();
        let d = Dialect::from_headers(
            &head(&[("Upload-Draft-Interop-Version", "3"), ("Upload-Incomplete", "?0")]),
            &all,
        );
        assert_eq!((d.family, d.complete), (Family::Incomplete, Some(true)));
        assert_eq!(d.completeness(true), ("Upload-Incomplete", "?0"));
        let d = Dialect::from_headers(
            &head(&[("Upload-Draft-Interop-Version", "11"), ("Upload-Complete", "?0")]),
            &all,
        );
        assert_eq!((d.interop, d.family, d.complete), (Some(11), Family::Complete, Some(false)));
        let d = Dialect::from_headers(&head(&[("Upload-Incomplete", "?0")]), &all);
        assert_eq!((d.interop, d.family, d.complete), (None, Family::Incomplete, Some(true)));
        let d = Dialect::from_headers(
            &head(&[("Upload-Draft-Interop-Version", "99"), ("Upload-Complete", "?1")]),
            &all,
        );
        assert_eq!((d.interop, d.unsupported_interop), (None, Some(99)));
        assert!(!Dialect::from_headers(&head(&[]), &all).is_resumable_request());
        assert_eq!(parse_sf_integer("12345678901234567"), None);
        assert_eq!(parse_sf_bool("?1;x"), Some(true));
    }
}
