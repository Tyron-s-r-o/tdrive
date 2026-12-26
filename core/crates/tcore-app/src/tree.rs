// SPDX-License-Identifier: Apache-2.0
//! What the file browser lists: entries of the local view (pending changes included), sorting,
//! paging, and folder watches that turn changes into deltas.

use std::collections::BTreeMap;

use tcore_crypto::FileId;
use tcore_meta::db::LocalEntry;
use tcore_meta::{NodeId, NodeKind};
use tokio::sync::watch;

use crate::error::{AppError, AppResult};

/// File or folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// A folder.
    Folder,
    /// A file.
    File,
}

/// One item of the drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Stable id (never changes with renames or moves).
    pub id: NodeId,
    /// Parent folder.
    pub parent: NodeId,
    /// Name.
    pub name: String,
    /// File or folder.
    pub kind: EntryKind,
    /// Size of the current version (files).
    pub size: Option<u64>,
    /// Files: modification time of the current version (unix ms), as its author recorded it.
    /// Folders: when the folder was created, renamed or moved, or an entry was added, removed
    /// or renamed in it (newest author's clock); `None` if not known.
    pub modified_ms: Option<u64>,
    /// Current version (files).
    pub version: Option<FileId>,
    /// The item itself was moved to the trash (items inside a trashed folder are not marked).
    pub trashed: bool,
    /// A content-conflict copy: the file it split from.
    pub conflict_of: Option<NodeId>,
    /// Files: SHA-256 of the current version's plaintext, when its uploader recorded one
    /// (`tdrive.sha256`, format revision 5) for exactly this version.
    pub content_sha256: Option<[u8; 32]>,
    /// Files: this device's new file or new version whose content has not reached the storage
    /// yet (pending; an interrupted upload resumes in the background).
    pub uploading: bool,
}

impl From<LocalEntry> for Entry {
    fn from(e: LocalEntry) -> Self {
        let content_sha256 = e
            .content_digest
            .as_deref()
            .and_then(tcore_sync::decode_content_digest)
            .filter(|(version, _)| e.head == Some(*version))
            .map(|(_, digest)| digest);
        Self {
            id: e.id,
            parent: e.parent,
            name: e.name,
            kind: if e.kind == NodeKind::Folder { EntryKind::Folder } else { EntryKind::File },
            size: e.size,
            modified_ms: e.modified_ms,
            version: e.head,
            trashed: e.trashed,
            conflict_of: e.conflict_of,
            content_sha256,
            uploading: e.uploading,
        }
    }
}

/// Sort order of a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SortKey {
    /// By name (Unicode-normalised, case-insensitive).
    #[default]
    Name,
    /// By size (folders count as 0).
    Size,
    /// By modification time.
    Modified,
}

/// How to list a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListOptions {
    /// Sort key.
    pub sort: SortKey,
    /// Ascending (A–Z, small first, old first).
    pub ascending: bool,
    /// Folders before files.
    pub folders_first: bool,
    /// Entries to skip.
    pub offset: usize,
    /// Most entries to return (0 = all).
    pub limit: usize,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self { sort: SortKey::Name, ascending: true, folders_first: true, offset: 0, limit: 0 }
    }
}

/// One page of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The entries.
    pub entries: Vec<Entry>,
    /// Entries in the folder in total.
    pub total: usize,
}

/// Sorts and pages `entries` (already filtered).
pub(crate) fn page(mut entries: Vec<Entry>, o: ListOptions) -> Page {
    let key = |e: &Entry| tcore_meta::name::key(&e.name);
    entries.sort_by(|a, b| {
        let folders = if o.folders_first {
            (a.kind != EntryKind::Folder).cmp(&(b.kind != EntryKind::Folder))
        } else {
            std::cmp::Ordering::Equal
        };
        let primary = match o.sort {
            SortKey::Name => key(a).cmp(&key(b)),
            SortKey::Size => a.size.unwrap_or(0).cmp(&b.size.unwrap_or(0)),
            SortKey::Modified => a.modified_ms.unwrap_or(0).cmp(&b.modified_ms.unwrap_or(0)),
        };
        let primary = if o.ascending { primary } else { primary.reverse() };
        folders.then(primary).then_with(|| key(a).cmp(&key(b))).then(a.id.cmp(&b.id))
    });
    let total = entries.len();
    let entries: Vec<Entry> = entries
        .into_iter()
        .skip(o.offset)
        .take(if o.limit == 0 { usize::MAX } else { o.limit })
        .collect();
    Page { entries, total }
}

/// What this account's own tree holds (local view: pending changes included). Unlike
/// [`crate::StorageSpace`], which on a sub-account is the whole box, it counts only this
/// account's files: the sizes of their current versions (earlier versions, thumbnails and the
/// op log are not counted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeUsage {
    /// Files and folders of the drive outside the trash (the photo library not included).
    pub items: u64,
    /// Bytes of the drive's files outside the trash.
    pub file_bytes: u64,
    /// Bytes of the files in the trash, inside trashed folders too (the photo library not
    /// included).
    pub trash_bytes: u64,
    /// Bytes of the photo library's files (its trash included).
    pub library_bytes: u64,
    /// Of `file_bytes`: files whose current content is not stored on the storage yet (its
    /// upload is queued, running, paused or retrying). "Uploaded" = `file_bytes - file_pending_bytes`.
    pub file_pending_bytes: u64,
    /// Of `library_bytes`: the same for the photo library.
    pub library_pending_bytes: u64,
    /// Files counted in `file_pending_bytes` ("120 of 1,000 files").
    pub file_pending_count: u64,
    /// Files counted in `library_pending_bytes`.
    pub library_pending_count: u64,
}

impl TreeUsage {
    /// Everything the tree holds: the drive, its trash and the photo library.
    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.file_bytes.saturating_add(self.trash_bytes).saturating_add(self.library_bytes)
    }
}

/// What an item holds, for "Get Info" ([`crate::Profile::folder_usage`]): a folder counts
/// everything below it outside the trash (pending changes included, the folder itself not
/// counted); a file counts itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FolderUsage {
    /// Files.
    pub files: u64,
    /// Folders below the item.
    pub folders: u64,
    /// Bytes of the files' current versions.
    pub bytes: u64,
    /// Of `files`: this device's content not on the storage yet ([`Entry::uploading`]).
    pub uploading_files: u64,
    /// Of `bytes`: the uploading files' bytes.
    pub uploading_bytes: u64,
}

impl From<tcore_meta::db::LocalUsage> for FolderUsage {
    fn from(u: tcore_meta::db::LocalUsage) -> Self {
        Self {
            files: u.files,
            folders: u.folders,
            bytes: u.bytes,
            uploading_files: u.uploading_files,
            uploading_bytes: u.uploading_bytes,
        }
    }
}

/// Sums every present node of the local view by where it lies: the photo library (the library
/// root or below it), the trash (its own trash mark or a trashed ancestor; a missing ancestor
/// counts as trashed, as for listings) or the drive. One pass; each node's place is computed
/// once. `pending`: nodes whose content waits for its upload (counted again as pending bytes).
pub(crate) fn usage_of(
    entries: &[LocalEntry],
    pending: &std::collections::HashSet<NodeId>,
) -> TreeUsage {
    #[derive(Clone, Copy)]
    struct Place {
        library: bool,
        trash: bool,
    }
    const DETACHED: Place = Place { library: false, trash: true };
    let by_id: std::collections::HashMap<NodeId, &LocalEntry> =
        entries.iter().map(|e| (e.id, e)).collect();
    let mut places: std::collections::HashMap<NodeId, Place> =
        std::collections::HashMap::with_capacity(entries.len() + 1);
    places.insert(NodeId::ROOT, Place { library: false, trash: false });
    let mut usage = TreeUsage::default();
    let mut chain: Vec<&LocalEntry> = Vec::new();
    for e in entries {
        chain.clear();
        let mut at = e.id;
        // Up to the first node whose place is known (the root at the latest)…
        let mut place = loop {
            if let Some(known) = places.get(&at) {
                break *known;
            }
            match by_id.get(&at) {
                Some(node) if chain.len() < 4096 => {
                    chain.push(node);
                    at = node.parent;
                }
                _ => break DETACHED,
            }
        };
        // …then down again, recording every node on the way.
        for node in chain.iter().rev() {
            place = Place {
                library: place.library || node.id == tcore_meta::photo::LIBRARY_ROOT,
                trash: place.trash || node.trashed,
            };
            places.insert(node.id, place);
        }
        let bytes = if e.kind == NodeKind::Folder { 0 } else { e.size.unwrap_or(0) };
        let waiting = bytes > 0 && pending.contains(&e.id);
        if place.library {
            usage.library_bytes = usage.library_bytes.saturating_add(bytes);
            if waiting {
                usage.library_pending_bytes = usage.library_pending_bytes.saturating_add(bytes);
                usage.library_pending_count += 1;
            }
        } else if place.trash {
            usage.trash_bytes = usage.trash_bytes.saturating_add(bytes);
        } else {
            usage.file_bytes = usage.file_bytes.saturating_add(bytes);
            if waiting {
                usage.file_pending_bytes = usage.file_pending_bytes.saturating_add(bytes);
                usage.file_pending_count += 1;
            }
            usage.items += 1;
        }
    }
    usage
}

/// The nodes of the photo library (its root and everything below it) among `entries`.
pub(crate) fn library_nodes(entries: &[LocalEntry]) -> std::collections::HashSet<NodeId> {
    let by_id: std::collections::HashMap<NodeId, &LocalEntry> =
        entries.iter().map(|e| (e.id, e)).collect();
    let mut known: std::collections::HashMap<NodeId, bool> =
        std::collections::HashMap::with_capacity(entries.len());
    known.insert(NodeId::ROOT, false);
    known.insert(tcore_meta::photo::LIBRARY_ROOT, true);
    let mut chain = Vec::new();
    for e in entries {
        chain.clear();
        let mut at = e.id;
        let inside = loop {
            if let Some(k) = known.get(&at) {
                break *k;
            }
            match by_id.get(&at) {
                Some(n) if chain.len() < 4096 => {
                    chain.push(at);
                    at = n.parent;
                }
                _ => break false,
            }
        };
        for n in &chain {
            known.insert(*n, inside);
        }
    }
    known.into_iter().filter(|(_, inside)| *inside).map(|(id, _)| id).collect()
}

/// Changes of a watched folder since the previous batch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderChanges {
    /// First batch (or after the watch fell behind): `added` holds the whole folder.
    pub reset: bool,
    /// New entries (or every entry on a reset).
    pub added: Vec<Entry>,
    /// Entries that changed (name, size, version, trash mark, …).
    pub changed: Vec<Entry>,
    /// Entries that left the folder.
    pub removed: Vec<NodeId>,
    /// The folder itself no longer exists or went to the trash.
    pub gone: bool,
}

impl FolderChanges {
    fn is_empty(&self) -> bool {
        !self.reset
            && self.added.is_empty()
            && self.changed.is_empty()
            && self.removed.is_empty()
            && !self.gone
    }
}

/// Lists a folder for a watch: the folder's present, untrashed children; `None` if the folder
/// itself is gone.
pub(crate) type Lister = dyn Fn(NodeId) -> AppResult<Option<Vec<Entry>>> + Send + Sync;

/// A stream of [`FolderChanges`] for one folder. The first [`next`](Self::next) returns the
/// whole folder (`reset`); later ones wait until something in the folder changed.
pub struct FolderWatch {
    folder: NodeId,
    generations: watch::Receiver<u64>,
    lister: std::sync::Arc<Lister>,
    last: Option<BTreeMap<NodeId, Entry>>,
    gone: bool,
}

impl std::fmt::Debug for FolderWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderWatch").field("folder", &self.folder).finish_non_exhaustive()
    }
}

impl FolderWatch {
    pub(crate) fn new(
        folder: NodeId,
        generations: watch::Receiver<u64>,
        lister: std::sync::Arc<Lister>,
    ) -> Self {
        Self { folder, generations, lister, last: None, gone: false }
    }

    /// The watched folder.
    #[must_use]
    pub const fn folder(&self) -> NodeId {
        self.folder
    }

    /// The next batch of changes; `Ok(None)` after the folder is gone or the profile closed.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn next(&mut self) -> AppResult<Option<FolderChanges>> {
        if self.gone {
            return Ok(None);
        }
        loop {
            if self.last.is_some() && self.generations.changed().await.is_err() {
                return Ok(None);
            }
            self.generations.borrow_and_update();
            let changes = self.poll()?;
            if !changes.is_empty() {
                return Ok(Some(changes));
            }
        }
    }

    fn poll(&mut self) -> AppResult<FolderChanges> {
        let Some(now) = (self.lister)(self.folder)? else {
            self.gone = true;
            return Ok(FolderChanges {
                gone: true,
                removed: self.last.take().map(|m| m.into_keys().collect()).unwrap_or_default(),
                ..FolderChanges::default()
            });
        };
        let now: BTreeMap<NodeId, Entry> = now.into_iter().map(|e| (e.id, e)).collect();
        let Some(prev) = self.last.replace(now.clone()) else {
            return Ok(FolderChanges {
                reset: true,
                added: page(now.into_values().collect(), ListOptions::default()).entries,
                ..FolderChanges::default()
            });
        };
        let mut c = FolderChanges::default();
        for (id, e) in &now {
            match prev.get(id) {
                None => c.added.push(e.clone()),
                Some(old) if old != e => c.changed.push(e.clone()),
                Some(_) => {}
            }
        }
        c.removed = prev.keys().filter(|id| !now.contains_key(id)).copied().collect();
        Ok(c)
    }
}

/// Parses a node id from its 32-hex (or hyphenated UUID) text.
///
/// # Errors
///
/// [`AppError::InvalidInput`].
pub fn parse_node_id(text: &str) -> AppResult<NodeId> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    tcore_meta::sealed::parse_id_hex(&hex.to_ascii_lowercase())
        .map(NodeId)
        .ok_or_else(|| AppError::InvalidInput("node id".into()))
}

/// The 32-hex text form of a node id.
#[must_use]
pub fn node_id_text(id: NodeId) -> String {
    tcore_meta::sealed::id_hex(id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(id: u8, name: &str, kind: EntryKind, size: u64, modified: u64) -> Entry {
        Entry {
            id: NodeId([id; 16]),
            parent: NodeId::ROOT,
            name: name.into(),
            kind,
            size: Some(size),
            modified_ms: Some(modified),
            version: None,
            trashed: false,
            conflict_of: None,
            content_sha256: None,
            uploading: false,
        }
    }

    #[test]
    fn a_digest_counts_only_for_the_head_version() {
        let head = FileId([7; 16]);
        let digest = [9u8; 32];
        let entry = |attr: Option<Vec<u8>>| {
            Entry::from(LocalEntry {
                id: NodeId([1; 16]),
                present: true,
                kind: NodeKind::File,
                parent: NodeId::ROOT,
                name: "f".into(),
                head: Some(head),
                trashed: false,
                size: Some(1),
                modified_ms: Some(1),
                conflict_of: None,
                content_digest: attr,
                uploading: false,
            })
        };
        let bound = tcore_sync::encode_content_digest(head, &digest);
        assert_eq!(entry(Some(bound.clone())).content_sha256, Some(digest));
        // A later version written without a digest (an older client): the old one is stale.
        let stale = tcore_sync::encode_content_digest(FileId([6; 16]), &digest);
        assert_eq!(entry(Some(stale)).content_sha256, None);
        // Another layout version or a malformed value is ignored.
        let mut other = bound.clone();
        other[0] = 2;
        assert_eq!(entry(Some(other)).content_sha256, None);
        assert_eq!(entry(Some(bound[..20].to_vec())).content_sha256, None);
        assert_eq!(entry(None).content_sha256, None);
    }

    #[test]
    fn sorting_and_paging() {
        let all = vec![
            e(1, "b.txt", EntryKind::File, 10, 3),
            e(2, "A", EntryKind::Folder, 0, 1),
            e(3, "a.txt", EntryKind::File, 30, 2),
            e(4, "Z", EntryKind::Folder, 0, 9),
        ];
        let names = |p: &Page| p.entries.iter().map(|e| e.name.clone()).collect::<Vec<_>>();
        let p = page(all.clone(), ListOptions::default());
        assert_eq!(names(&p), ["A", "Z", "a.txt", "b.txt"]);
        let p = page(
            all.clone(),
            ListOptions {
                sort: SortKey::Size,
                ascending: false,
                folders_first: false,
                ..ListOptions::default()
            },
        );
        assert_eq!(names(&p), ["a.txt", "b.txt", "A", "Z"]);
        let p = page(
            all.clone(),
            ListOptions {
                sort: SortKey::Modified,
                folders_first: false,
                offset: 1,
                limit: 2,
                ..ListOptions::default()
            },
        );
        assert_eq!(names(&p), ["a.txt", "b.txt"]);
        assert_eq!(p.total, 4);
        assert_eq!(parse_node_id(&node_id_text(NodeId([0xab; 16]))).unwrap(), NodeId([0xab; 16]));
        assert!(parse_node_id("xyz").is_err());
    }

    fn node(
        id: NodeId,
        parent: NodeId,
        kind: NodeKind,
        trashed: bool,
        size: Option<u64>,
    ) -> LocalEntry {
        LocalEntry {
            id,
            present: true,
            kind,
            parent,
            name: String::new(),
            head: None,
            trashed,
            size,
            modified_ms: None,
            conflict_of: None,
            content_digest: None,
            uploading: false,
        }
    }

    #[test]
    fn usage_counts_the_drive_the_trash_and_the_library_apart() {
        let none = std::collections::HashSet::new();
        assert_eq!(usage_of(&[], &none), TreeUsage::default(), "an empty account holds nothing");
        let id = |n: u8| NodeId([n; 16]);
        let library = tcore_meta::photo::LIBRARY_ROOT;
        let (docs, old, inner, asset) = (id(1), id(2), id(3), id(4));
        // Children before their parents, so places are found both ways round.
        let entries = [
            node(id(10), docs, NodeKind::File, false, Some(1_900_000)),
            node(id(11), NodeId::ROOT, NodeKind::File, false, Some(177_700_000)),
            node(docs, NodeId::ROOT, NodeKind::Folder, false, None),
            // A trashed folder: its contents count as trash, at any depth.
            node(id(12), inner, NodeKind::File, false, Some(300)),
            node(inner, old, NodeKind::Folder, false, None),
            node(old, NodeId::ROOT, NodeKind::Folder, true, None),
            node(id(13), old, NodeKind::File, false, Some(20)),
            // A file trashed on its own.
            node(id(14), docs, NodeKind::File, true, Some(4)),
            // The photo library, a trashed resource in it included.
            node(library, NodeId::ROOT, NodeKind::Folder, false, None),
            node(asset, library, NodeKind::Folder, false, None),
            node(id(15), asset, NodeKind::File, false, Some(5_000)),
            node(id(16), asset, NodeKind::File, true, Some(600)),
            // Below a parent this device does not have: counted as trash, like listings do.
            node(id(17), id(99), NodeKind::File, false, Some(7)),
            // A file without a known size yet.
            node(id(18), docs, NodeKind::File, false, None),
        ];
        let usage = usage_of(&entries, &none);
        assert_eq!(
            usage,
            TreeUsage {
                items: 4,
                file_bytes: 179_600_000,
                trash_bytes: 300 + 20 + 4 + 7,
                library_bytes: 5_600,
                ..TreeUsage::default()
            }
        );
        assert_eq!(usage.total_bytes(), 179_600_000 + 331 + 5_600);
        // Content still uploading: counted in the totals and again as pending (a trashed one
        // only in the trash).
        let pending: std::collections::HashSet<NodeId> =
            [id(11), id(14), id(15)].into_iter().collect();
        let usage = usage_of(&entries, &pending);
        assert_eq!(
            (usage.file_bytes, usage.file_pending_bytes, usage.file_pending_count),
            (179_600_000, 177_700_000, 1)
        );
        assert_eq!(
            (usage.library_bytes, usage.library_pending_bytes, usage.library_pending_count),
            (5_600, 5_000, 1)
        );
        let in_library = library_nodes(&entries);
        assert_eq!(in_library, [library, asset, id(15), id(16)].into_iter().collect());
        assert_eq!(usage.trash_bytes, 331);
    }

    #[test]
    fn usage_survives_a_cycle() {
        let (a, b) = (NodeId([1; 16]), NodeId([2; 16]));
        let usage = usage_of(
            &[node(a, b, NodeKind::Folder, false, None), node(b, a, NodeKind::Folder, false, None)],
            &std::collections::HashSet::new(),
        );
        assert_eq!(usage.items, 0);
    }
}
