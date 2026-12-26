// SPDX-License-Identifier: Apache-2.0
//! State carried between runs: the hash cache (so each file is hashed once and
//! interrupted runs resume) and the set of items already planned (so a re-run
//! produces only what is new).

use crate::error::{Error, Result};
use crate::plan::{Item, Plan};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

/// State format version.
pub const STATE_FORMAT_VERSION: u32 = 1;

/// A cached file hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HashRecord {
    /// Archive id.
    pub archive: String,
    /// Entry path.
    pub path: String,
    /// Size when hashed.
    pub size: u64,
    /// CRC-32 stored in the container when hashed (ZIP), else `null`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub crc32: Option<u32>,
    /// Modification time for containers without CRC (directories), else `null`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mtime: Option<i64>,
    /// SHA-256, lower-case hex.
    pub sha256: String,
    /// Results of the embedded-metadata and fingerprint hooks, if any were configured.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub extras: Option<Extras>,
}

/// Hook results cached next to a hash so that a cache hit needs no re-read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Extras {
    /// Embedded metadata, if a reader was configured and found something.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub embedded: Option<crate::hooks::EmbeddedMetadata>,
    /// Fingerprint, if a fingerprinter was configured and produced one.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub fingerprint: Option<crate::plan::Fingerprint>,
}

/// What the state remembers about an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownItem {
    /// Digest of the item's metadata, memberships and component hashes.
    pub digest: String,
    /// Albums the item was last seen in.
    pub albums: Vec<String>,
}

/// Persistent state. Create with [`State::default`], update with
/// [`Scanner::scan`](crate::scan::Scanner::scan), store as JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// [`STATE_FORMAT_VERSION`] (0 in a default state is accepted).
    #[serde(default)]
    pub format_version: u32,
    /// Hash cache, sorted by (archive, path).
    #[serde(default)]
    pub hashes: Vec<HashRecord>,
    /// Items planned so far, by item id.
    #[serde(default)]
    pub items: BTreeMap<String, KnownItem>,
}

impl State {
    /// Bootstrap a state from a previous plan alone (no hash cache).
    pub fn from_plan(plan: &Plan) -> State {
        let mut s = State { format_version: STATE_FORMAT_VERSION, ..Default::default() };
        for it in plan.items.iter().chain(plan.updates.iter().map(|u| &u.item)) {
            s.items.insert(it.id.clone(), known_item(it));
        }
        s
    }

    /// Forget items, for example those whose import failed, so the next run
    /// plans them again.
    pub fn forget_items<'a>(&mut self, ids: impl IntoIterator<Item = &'a str>) {
        for id in ids {
            self.items.remove(id);
        }
    }

    /// Serialise to pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("state serialises")
    }

    /// Write as JSON without building the whole text in memory.
    pub fn write_json<W: std::io::Write>(&self, w: W, pretty: bool) -> std::io::Result<()> {
        if pretty { serde_json::to_writer_pretty(w, self) } else { serde_json::to_writer(w, self) }
            .map_err(std::io::Error::other)
    }

    /// Parse from JSON.
    pub fn from_json(s: &str) -> Result<State> {
        let st: State = serde_json::from_str(s).map_err(|e| Error::State(e.to_string()))?;
        if st.format_version > STATE_FORMAT_VERSION {
            return Err(Error::State(format!(
                "state format {} is newer than supported {}",
                st.format_version, STATE_FORMAT_VERSION
            )));
        }
        Ok(st)
    }
}

/// Index over [`HashRecord`]s used during a scan.
#[derive(Default)]
pub(crate) struct HashIndex {
    exact: HashMap<(String, String), HashRecord>,
    by_content: HashMap<(String, u64, u32), (String, String)>,
}

impl HashIndex {
    pub(crate) fn new(records: &[HashRecord]) -> HashIndex {
        let mut ix = HashIndex::default();
        for r in records {
            ix.insert(r.clone());
        }
        ix
    }

    pub(crate) fn insert(&mut self, r: HashRecord) {
        if let Some(c) = r.crc32 {
            self.by_content
                .insert((r.path.clone(), r.size, c), (r.archive.clone(), r.path.clone()));
        }
        self.exact.insert((r.archive.clone(), r.path.clone()), r);
    }

    /// Look up a record. `crc32`/`mtime` must match the cached record; with
    /// `across_archives` a record from another archive with the same path,
    /// size and CRC-32 is accepted (CRC-32 is not collision resistant: opt-in).
    pub(crate) fn get(
        &self,
        archive: &str,
        path: &str,
        size: u64,
        crc32: Option<u32>,
        mtime: Option<i64>,
        across_archives: bool,
    ) -> Option<&HashRecord> {
        if let Some(r) = self.exact.get(&(archive.to_string(), path.to_string()))
            && r.size == size
            && r.crc32 == crc32
            && (crc32.is_some() || r.mtime == mtime)
        {
            return Some(r);
        }
        if across_archives
            && let Some(c) = crc32
            && let Some(k) = self.by_content.get(&(path.to_string(), size, c))
        {
            return self.exact.get(k);
        }
        None
    }
}

/// Digest of everything about an item that a re-import would want to know,
/// except album memberships and file locations.
pub fn item_digest(item: &Item) -> String {
    let mut h = Sha256::new();
    h.update(b"tphotos.takeout.item-digest.v1\0");
    let mut copy = item.clone();
    // File locations differ between exports; content and metadata do not.
    for c in &mut copy.components {
        c.copies.clear();
        c.file.archive = std::sync::Arc::from("");
        c.file.path.clear();
        c.sidecar = None;
        c.fingerprint = None;
    }
    // Albums are tracked separately; fallback times that merely echo the
    // archive's own timestamp differ between exports and mean nothing.
    copy.albums.clear();
    if let Some(cap) = &mut copy.capture {
        cap.alternatives.clear();
        if cap.source == crate::plan::TimeSource::ArchiveTimestamp {
            cap.utc = 0;
            cap.rfc3339.clear();
        }
    }
    h.update(serde_json::to_vec(&copy).expect("item serialises"));
    hex(&h.finalize())
}

pub(crate) fn known_item(item: &Item) -> KnownItem {
    KnownItem {
        digest: item_digest(item),
        albums: item.albums.iter().map(|m| m.album.clone()).collect(),
    }
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}
