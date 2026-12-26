// SPDX-License-Identifier: Apache-2.0
//! Value types of the [`BlobStore`](crate::BlobStore) API.

use std::fmt;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::error::{StoreError, StoreResult};

/// Which part of a pooled store's connection budget a call uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lane {
    /// Something the user waits for: listing, metadata, thumbnails, opening a file.
    /// Served by its own connection, so bulk transfers never queue in front of it.
    Interactive,
    /// Background transfers: uploads, downloads, garbage collection.
    Bulk,
}

/// A byte range of a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    /// Offset of the first byte.
    pub offset: u64,
    /// Number of bytes.
    pub len: u64,
}

impl ByteRange {
    /// A range of `len` bytes starting at `offset`.
    #[must_use]
    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }

    /// Offset one past the last byte (saturating).
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    /// The part of this range inside a blob of `size` bytes.
    #[must_use]
    pub fn clamp_to(&self, size: u64) -> Self {
        let offset = self.offset.min(size);
        Self { offset, len: self.end().min(size) - offset }
    }
}

/// Result of [`BlobStore::stat`](crate::BlobStore::stat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobStat {
    /// Size in bytes (0 for directories on some providers).
    pub size: u64,
    /// Whether the path is a directory.
    pub is_dir: bool,
    /// Last modification time, if the provider reports one.
    pub modified: Option<SystemTime>,
}

/// Result of [`BlobStore::space`](crate::BlobStore::space).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceInfo {
    /// Total capacity in bytes. On a Storage Box sub-account this is the whole box.
    pub total: u64,
    /// Capacity available to this account in bytes.
    pub free: u64,
}

/// Kind of a [`ListEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// A regular file (blob).
    File,
    /// A directory.
    Dir,
    /// Anything else (symlink, device); never created by tDrive.
    Other,
}

/// One child of a listed directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    /// Name inside the listed directory (one segment).
    pub name: String,
    /// File, directory or other.
    pub kind: EntryKind,
    /// Size in bytes, if reported.
    pub size: Option<u64>,
    /// Last modification time, if the provider reports it (garbage collection uses it to
    /// leave young blobs and `.part` files alone).
    pub modified: Option<SystemTime>,
}

/// Opaque position in a paged listing; persistable through [`ListCursor::as_str`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListCursor(String);

impl ListCursor {
    /// Rebuilds a cursor from [`ListCursor::as_str`].
    #[must_use]
    pub fn from_string(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    /// The cursor's persistable form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn after(name: &str) -> Self {
        Self(name.to_owned())
    }
}

/// One page of [`BlobStore::list`](crate::BlobStore::list), sorted by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListPage {
    /// Entries of this page, in byte order of their names.
    pub entries: Vec<ListEntry>,
    /// Cursor for the next page; `None` when this was the last page.
    pub next: Option<ListCursor>,
}

impl ListPage {
    /// Sorts `entries`, skips those at or before `cursor` and cuts a page of `limit`.
    pub(crate) fn paginate(
        mut entries: Vec<ListEntry>,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> Self {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        if let Some(c) = cursor {
            entries.retain(|e| e.name.as_str() > c.as_str());
        }
        let limit = limit.max(1);
        let next = (entries.len() > limit).then(|| ListCursor::after(&entries[limit - 1].name));
        entries.truncate(limit);
        Self { entries, next }
    }
}

/// What a provider can do; callers adapt instead of failing.
#[allow(clippy::struct_excessive_bools, reason = "independent capability flags")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// [`remote_sha256`](crate::BlobStore::remote_sha256) is expected to work. A provider
    /// may still discover at run time that it does not (it then returns
    /// [`StoreError::Unsupported`]).
    pub remote_sha256: bool,
    /// Writers can resume an existing blob at its current size.
    pub offset_writes: bool,
    /// Writers can truncate (needed to cut a resumed blob back to a block boundary).
    pub truncate: bool,
    /// [`RenameMode::Replace`] replaces the target atomically.
    pub atomic_replace: bool,
    /// [`space`](crate::BlobStore::space) is available.
    pub free_space: bool,
    /// [`put_many`](crate::BlobStore::put_many) pipelines (much faster than one by one).
    pub pipelined_small_writes: bool,
    /// Streams that can usefully run at once on the interactive lane.
    pub interactive_streams: usize,
    /// Streams that can usefully run at once on the bulk lane.
    pub bulk_streams: usize,
    /// [`hard_link`](crate::BlobStore::hard_link) is expected to work (SFTP:
    /// `hardlink@openssh.com` advertised). Callers fall back to copying otherwise.
    pub hard_link: bool,
}

/// How [`open_writer`](crate::BlobStore::open_writer) treats an existing blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteMode {
    /// Create; fail with [`StoreError::AlreadyExists`] if the blob exists.
    CreateNew,
    /// Create, or truncate an existing blob to zero.
    Truncate,
    /// Create, or keep an existing blob; the writer starts at its current size.
    Resume,
}

/// Whether [`rename`](crate::BlobStore::rename) may replace an existing target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RenameMode {
    /// Fail with [`StoreError::AlreadyExists`] if the target exists (immutable blobs).
    NoReplace,
    /// Replace the target atomically (metadata files, `posix-rename` on SFTP).
    Replace,
}

/// Options of [`put_many`](crate::BlobStore::put_many).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutManyOptions {
    /// Write each object under `<path>.part` and rename it into place, so a broken
    /// connection never leaves a partial object under its final name.
    pub atomic: bool,
    /// Objects in flight at once (pipelining depth).
    pub in_flight: usize,
    /// Fail objects whose final path already exists instead of overwriting them.
    pub no_replace: bool,
}

impl Default for PutManyOptions {
    fn default() -> Self {
        Self { atomic: true, in_flight: 32, no_replace: false }
    }
}

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    /// Digest of `data`.
    #[must_use]
    pub fn of(data: &[u8]) -> Self {
        Self::from_hasher(Sha256::new_with_prefix(data))
    }

    /// Finishes a running hasher.
    #[must_use]
    pub fn from_hasher(hasher: Sha256) -> Self {
        let out = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&out);
        Self(bytes)
    }

    /// Lower-case hex, as printed by `sha256sum`.
    #[must_use]
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        s
    }

    /// Parses 64 hex digits.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if `s` is not 64 hex digits.
    pub fn from_hex(s: &str) -> StoreResult<Self> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return Err(StoreError::Backend(format!("not a SHA-256 hex digest: {s:?}")));
        }
        let mut out = [0u8; 32];
        for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_val(pair[0]);
            let lo = hex_val(pair[1]);
            match (hi, lo) {
                (Some(h), Some(l)) => out[i] = (h << 4) | l,
                _ => return Err(StoreError::Backend(format!("not a SHA-256 hex digest: {s:?}"))),
            }
        }
        Ok(Self(out))
    }
}

const fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({})", self.to_hex())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_hex_round_trip() {
        let d = Sha256Digest::of(b"abc");
        assert_eq!(d.to_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(Sha256Digest::from_hex(&d.to_hex()).unwrap(), d);
        assert_eq!(Sha256Digest::from_hex(&d.to_hex().to_uppercase()).unwrap(), d);
        assert!(Sha256Digest::from_hex("abc").is_err());
        assert!(Sha256Digest::from_hex(&"g".repeat(64)).is_err());
    }

    #[test]
    fn ranges_clamp() {
        assert_eq!(ByteRange::new(5, 10).clamp_to(8), ByteRange::new(5, 3));
        assert_eq!(ByteRange::new(9, 10).clamp_to(8), ByteRange::new(8, 0));
        assert_eq!(ByteRange::new(u64::MAX, 10).end(), u64::MAX);
    }

    #[test]
    fn pagination_is_sorted_and_resumable() {
        let e = |n: &str| ListEntry {
            name: n.into(),
            kind: EntryKind::File,
            size: Some(1),
            modified: None,
        };
        let all = vec![e("c"), e("a"), e("d"), e("b")];
        let p1 = ListPage::paginate(all.clone(), None, 2);
        assert_eq!(p1.entries, vec![e("a"), e("b")]);
        let p2 = ListPage::paginate(all.clone(), p1.next.as_ref(), 2);
        assert_eq!(p2.entries, vec![e("c"), e("d")]);
        assert_eq!(p2.next, None);
        let restored = ListCursor::from_string(p1.next.unwrap().as_str());
        assert_eq!(ListPage::paginate(all, Some(&restored), 10).entries.len(), 2);
    }
}
