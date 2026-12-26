// SPDX-License-Identifier: Apache-2.0
//! Validated blob paths.

use std::fmt;

use crate::error::{StoreError, StoreResult};

/// Path of a blob or directory relative to the store root, e.g. `blobs/ab/cd/<id>`.
///
/// Segments are separated by `/` and use only `A–Z a–z 0–9 . _ -`; empty
/// segments, `.` and `..` are rejected. The restricted alphabet keeps every
/// path safe to pass to the Storage Box's restricted shell (`sha256sum <path>`)
/// without quoting, and makes escaping the store root impossible. The empty
/// path is the store root ([`BlobPath::root`]); it can be listed but not
/// written.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct BlobPath(String);

impl BlobPath {
    /// Longest accepted path in bytes.
    pub const MAX_LEN: usize = 1024;

    /// Validates and wraps a relative path. `""` is the root.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the path is too long, absolute, has
    /// empty, `.` or `..` segments, or uses characters outside the alphabet.
    pub fn new(path: impl Into<String>) -> StoreResult<Self> {
        let path = path.into();
        validate(&path)?;
        Ok(Self(path))
    }

    /// The store root.
    #[must_use]
    pub const fn root() -> Self {
        Self(String::new())
    }

    /// The path as a string slice (`""` for the root).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the store root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// Appends one or more segments (`name` may contain `/`).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the result is not a valid path.
    pub fn join(&self, name: &str) -> StoreResult<Self> {
        if self.is_root() { Self::new(name) } else { Self::new(format!("{}/{name}", self.0)) }
    }

    /// The path with `suffix` appended to its last segment (e.g. `.part`).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] for the root or an invalid suffix.
    pub fn with_suffix(&self, suffix: &str) -> StoreResult<Self> {
        if self.is_root() {
            return Err(StoreError::InvalidArgument("the root has no file name".into()));
        }
        Self::new(format!("{}{suffix}", self.0))
    }

    /// The parent directory; `None` for the root. A top-level name has the root as parent.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => Self(self.0[..i].to_owned()),
            None => Self::root(),
        })
    }

    /// The last segment (`""` for the root).
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or("")
    }

    /// The path's segments, outermost first.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }

    /// The non-root ancestors including `self`, outermost first
    /// (`a`, `a/b`, `a/b/c` for `a/b/c`).
    #[must_use]
    pub fn ancestors_and_self(&self) -> Vec<Self> {
        let mut out = Vec::new();
        let mut end = 0;
        for seg in self.segments() {
            end += seg.len();
            out.push(Self(self.0[..end].to_owned()));
            end += 1;
        }
        out
    }

    /// Whether `self` is `other` or lies below it.
    #[must_use]
    pub fn starts_with(&self, other: &Self) -> bool {
        other.is_root()
            || self.0 == other.0
            || (self.0.starts_with(&other.0) && self.0.as_bytes().get(other.0.len()) == Some(&b'/'))
    }
}

fn validate(path: &str) -> StoreResult<()> {
    if path.is_empty() {
        return Ok(());
    }
    if path.len() > BlobPath::MAX_LEN {
        return Err(StoreError::InvalidArgument(format!(
            "path longer than {} bytes",
            BlobPath::MAX_LEN
        )));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(StoreError::InvalidArgument(format!("invalid path segment in {path:?}")));
        }
        if !seg.bytes().all(is_path_byte) {
            return Err(StoreError::InvalidArgument(format!("invalid character in {path:?}")));
        }
    }
    Ok(())
}

/// Bytes allowed in a path segment (also used for remote root directories).
pub(crate) const fn is_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

impl fmt::Debug for BlobPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobPath({:?})", self.0)
    }
}

impl fmt::Display for BlobPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.is_root() { "<root>" } else { &self.0 })
    }
}

impl TryFrom<&str> for BlobPath {
    type Error = StoreError;

    fn try_from(value: &str) -> StoreResult<Self> {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_layout_paths() {
        for p in ["blobs/ab/cd/0123-abc", "meta/format.json", "thumbs/ab/x.part", "a"] {
            assert_eq!(BlobPath::new(p).unwrap().as_str(), p);
        }
        assert!(BlobPath::new("").unwrap().is_root());
    }

    #[test]
    fn rejects_escapes_and_odd_characters() {
        for p in [
            "/abs", "a/", "a//b", "../x", "a/../b", "./a", "a b", "a;rm", "a|b", "ä", "a\\b",
            "a\nb", "$(x)", "a*",
        ] {
            assert!(
                matches!(BlobPath::new(p), Err(StoreError::InvalidArgument(_))),
                "{p:?} accepted"
            );
        }
        assert!(BlobPath::new("x".repeat(BlobPath::MAX_LEN + 1)).is_err());
    }

    #[test]
    fn navigation() {
        let p = BlobPath::new("blobs/ab/cd/id").unwrap();
        assert_eq!(p.parent().unwrap().as_str(), "blobs/ab/cd");
        assert_eq!(p.file_name(), "id");
        assert_eq!(BlobPath::new("top").unwrap().parent(), Some(BlobPath::root()));
        assert_eq!(BlobPath::root().parent(), None);
        assert_eq!(p.with_suffix(".part").unwrap().as_str(), "blobs/ab/cd/id.part");
        let anc: Vec<_> = p.ancestors_and_self().iter().map(|a| a.as_str().to_owned()).collect();
        assert_eq!(anc, ["blobs", "blobs/ab", "blobs/ab/cd", "blobs/ab/cd/id"]);
        assert!(p.starts_with(&BlobPath::new("blobs/ab").unwrap()));
        assert!(!p.starts_with(&BlobPath::new("blobs/a").unwrap()));
        assert!(p.starts_with(&BlobPath::root()));
        assert_eq!(BlobPath::root().join("x/y").unwrap().as_str(), "x/y");
        assert!(BlobPath::root().with_suffix(".part").is_err());
    }
}
