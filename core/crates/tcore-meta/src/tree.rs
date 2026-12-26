// SPDX-License-Identifier: Apache-2.0
//! The tree state and the storage interface the apply rules work on.
//!
//! [`TreeRead`] / [`TreeWrite`] are implemented by the in-memory [`MemTree`] (tests, the local
//! view overlay, snapshots) and by the SQLite store (`crate::db`). The rules in
//! [`mod@crate::apply`] are written once against these traits, so every store behaves the same.

use std::collections::{BTreeMap, BTreeSet};

use tcore_crypto::{BlobId, FileId};

use crate::error::MetaResult;
use crate::ids::{NodeId, Stamp};
use crate::name;
use crate::op::Version;

/// File or folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    /// A folder.
    Folder,
    /// A file.
    File,
}

impl NodeKind {
    /// Stable numeric code (database, snapshots).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Folder => 1,
            Self::File => 2,
        }
    }

    /// From [`code`](Self::code).
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Folder),
            2 => Some(Self::File),
            _ => None,
        }
    }
}

/// A node's own trash mark: which op put it in the trash, and when (author's clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrashMark {
    /// The trash op.
    pub stamp: Stamp,
    /// Author's wall clock at trashing (unix ms); starts the retention period.
    pub at_ms: u64,
}

/// A live node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Node {
    /// Identifier.
    pub id: NodeId,
    /// File or folder.
    pub kind: NodeKind,
    /// Parent folder (the root is its own parent).
    pub parent: NodeId,
    /// Stored name (valid per [`name::sanitize`]).
    pub name: String,
    /// The op that created the node.
    pub created: Stamp,
    /// The op that put the node at its current parent (create, move, rescue, restore).
    pub placed: Stamp,
    /// The op that set the current content (files only).
    pub content: Option<Stamp>,
    /// Current version (files only).
    pub head: Option<FileId>,
    /// Own trash mark. A node is *in the trash* if it or an ancestor has one.
    pub trash: Option<TrashMark>,
}

impl Node {
    /// The root folder.
    #[must_use]
    pub fn root() -> Self {
        Self {
            id: NodeId::ROOT,
            kind: NodeKind::Folder,
            parent: NodeId::ROOT,
            name: String::new(),
            created: Stamp::GENESIS,
            placed: Stamp::GENESIS,
            content: None,
            head: None,
            trash: None,
        }
    }

    /// Comparison key of the name.
    #[must_use]
    pub fn key(&self) -> String {
        name::key(&self.name)
    }
}

/// What remains of a permanently deleted node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tomb {
    /// Identifier.
    pub id: NodeId,
    /// File or folder.
    pub kind: NodeKind,
    /// Parent at deletion.
    pub parent: NodeId,
    /// Name at deletion.
    pub name: String,
    /// The op that deleted it (for a create dropped into a deleted folder: that folder's
    /// deleting op).
    pub deleted: Stamp,
}

/// A version attached to a file node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VersionRec {
    /// The file.
    pub node: NodeId,
    /// The version.
    pub version: Version,
    /// The op that added it.
    pub stamp: Stamp,
}

/// Read access to a tree state.
pub trait TreeRead {
    /// A live node.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn node(&self, id: NodeId) -> MetaResult<Option<Node>>;

    /// A tombstone.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn tomb(&self, id: NodeId) -> MetaResult<Option<Tomb>>;

    /// Live children of `parent` (trashed ones included), ordered by id.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn children(&self, parent: NodeId) -> MetaResult<Vec<Node>>;

    /// Whether a live child of `parent` other than `except`, without its own trash mark, has
    /// the name key `key`.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn name_taken(&self, parent: NodeId, key: &str, except: NodeId) -> MetaResult<bool>;

    /// Ids of the live children of `parent` without their own trash mark whose name key is
    /// `key` (a layer over this tree checks a name against these only, not against every child:
    /// the photo library's root has one child per photo).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn children_named(&self, parent: NodeId, key: &str) -> MetaResult<Vec<NodeId>> {
        Ok(self
            .children(parent)?
            .into_iter()
            .filter(|n| !n.id.is_root() && n.trash.is_none() && n.key() == key)
            .map(|n| n.id)
            .collect())
    }

    /// Versions of a file, oldest first.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn versions(&self, node: NodeId) -> MetaResult<Vec<VersionRec>>;

    /// Metadata attributes of a node.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn meta(&self, node: NodeId) -> MetaResult<BTreeMap<String, Vec<u8>>>;

    /// Display time of a node (unix ms): the newest author's wall clock among the ops that
    /// created, renamed or moved it, or added, removed or renamed one of its entries
    /// ([`TreeWrite::touch`]). Display only: not part of the canonical state ([`crate::sealed`]
    /// encodings do not carry it). `None` when unknown; stores that keep no times return `None`.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn modified(&self, node: NodeId) -> MetaResult<Option<u64>> {
        let _ = node;
        Ok(None)
    }
}

/// Write access to a tree state.
pub trait TreeWrite: TreeRead {
    /// Inserts or replaces a live node.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn put_node(&mut self, node: &Node) -> MetaResult<()>;

    /// Removes a live node with its versions (releasing their blob references) and metadata.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn remove_node(&mut self, id: NodeId) -> MetaResult<()>;

    /// Inserts or replaces a tombstone.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn put_tomb(&mut self, tomb: &Tomb) -> MetaResult<()>;

    /// Removes a tombstone (the node is resurrected).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn remove_tomb(&mut self, id: NodeId) -> MetaResult<()>;

    /// Attaches a version (adding its blob references).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn add_version(&mut self, rec: &VersionRec) -> MetaResult<()>;

    /// Sets or removes a metadata attribute.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn set_meta(&mut self, node: NodeId, key: &str, value: Option<&[u8]>) -> MetaResult<()>;

    /// Raises the display time of a live node ([`TreeRead::modified`]) to `at_ms`; an older
    /// time, or a node that does not exist, changes nothing. Stores that keep no times ignore it.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn touch(&mut self, node: NodeId, at_ms: u64) -> MetaResult<()> {
        let _ = (node, at_ms);
        Ok(())
    }
}

/// An in-memory tree state. Ordered maps, so iteration and encodings are deterministic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemTree {
    /// Live nodes.
    pub nodes: BTreeMap<NodeId, Node>,
    /// Tombstones.
    pub tombs: BTreeMap<NodeId, Tomb>,
    /// Versions by file, oldest first.
    pub versions: BTreeMap<NodeId, Vec<VersionRec>>,
    /// Metadata by node.
    pub meta: BTreeMap<NodeId, BTreeMap<String, Vec<u8>>>,
    /// Blob reference counts.
    pub blob_refs: BTreeMap<BlobId, u64>,
    /// Display times by node ([`TreeRead::modified`]); not part of the canonical encoding.
    pub modified: BTreeMap<NodeId, u64>,
    children: BTreeMap<NodeId, BTreeSet<NodeId>>,
}

impl Default for MemTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MemTree {
    /// A tree holding only the root.
    #[must_use]
    pub fn new() -> Self {
        let mut t = Self {
            nodes: BTreeMap::new(),
            tombs: BTreeMap::new(),
            versions: BTreeMap::new(),
            meta: BTreeMap::new(),
            blob_refs: BTreeMap::new(),
            modified: BTreeMap::new(),
            children: BTreeMap::new(),
        };
        t.nodes.insert(NodeId::ROOT, Node::root());
        t
    }

    /// Rebuilds the child index (after the public maps were filled directly).
    pub fn reindex(&mut self) {
        self.children.clear();
        for n in self.nodes.values() {
            if !n.id.is_root() {
                self.children.entry(n.parent).or_default().insert(n.id);
            }
        }
    }

    fn change_blob_refs(&mut self, version: &Version, add: bool) {
        for blob in version.content.blobs() {
            let e = self.blob_refs.entry(blob).or_insert(0);
            if add {
                *e += 1;
            } else {
                *e = e.saturating_sub(1);
                if *e == 0 {
                    self.blob_refs.remove(&blob);
                }
            }
        }
    }
}

impl TreeRead for MemTree {
    fn node(&self, id: NodeId) -> MetaResult<Option<Node>> {
        Ok(self.nodes.get(&id).cloned())
    }

    fn tomb(&self, id: NodeId) -> MetaResult<Option<Tomb>> {
        Ok(self.tombs.get(&id).cloned())
    }

    fn children(&self, parent: NodeId) -> MetaResult<Vec<Node>> {
        Ok(self
            .children
            .get(&parent)
            .map(|set| set.iter().filter_map(|id| self.nodes.get(id).cloned()).collect())
            .unwrap_or_default())
    }

    fn name_taken(&self, parent: NodeId, key: &str, except: NodeId) -> MetaResult<bool> {
        Ok(self.children.get(&parent).is_some_and(|set| {
            set.iter().any(|id| {
                *id != except
                    && self.nodes.get(id).is_some_and(|n| n.trash.is_none() && n.key() == key)
            })
        }))
    }

    fn versions(&self, node: NodeId) -> MetaResult<Vec<VersionRec>> {
        Ok(self.versions.get(&node).cloned().unwrap_or_default())
    }

    fn meta(&self, node: NodeId) -> MetaResult<BTreeMap<String, Vec<u8>>> {
        Ok(self.meta.get(&node).cloned().unwrap_or_default())
    }

    fn modified(&self, node: NodeId) -> MetaResult<Option<u64>> {
        Ok(self.modified.get(&node).copied())
    }
}

impl TreeWrite for MemTree {
    fn put_node(&mut self, node: &Node) -> MetaResult<()> {
        if let Some(old) = self.nodes.get(&node.id)
            && !old.id.is_root()
            && let Some(set) = self.children.get_mut(&old.parent)
        {
            set.remove(&old.id);
        }
        if !node.id.is_root() {
            self.children.entry(node.parent).or_default().insert(node.id);
        }
        self.nodes.insert(node.id, node.clone());
        Ok(())
    }

    fn remove_node(&mut self, id: NodeId) -> MetaResult<()> {
        if let Some(old) = self.nodes.remove(&id)
            && let Some(set) = self.children.get_mut(&old.parent)
        {
            set.remove(&id);
        }
        if let Some(vs) = self.versions.remove(&id) {
            for v in vs {
                self.change_blob_refs(&v.version, false);
            }
        }
        self.meta.remove(&id);
        self.modified.remove(&id);
        Ok(())
    }

    fn put_tomb(&mut self, tomb: &Tomb) -> MetaResult<()> {
        self.tombs.insert(tomb.id, tomb.clone());
        Ok(())
    }

    fn remove_tomb(&mut self, id: NodeId) -> MetaResult<()> {
        self.tombs.remove(&id);
        Ok(())
    }

    fn add_version(&mut self, rec: &VersionRec) -> MetaResult<()> {
        self.change_blob_refs(&rec.version, true);
        self.versions.entry(rec.node).or_default().push(rec.clone());
        Ok(())
    }

    fn set_meta(&mut self, node: NodeId, key: &str, value: Option<&[u8]>) -> MetaResult<()> {
        match value {
            Some(v) => {
                self.meta.entry(node).or_default().insert(key.to_owned(), v.to_vec());
            }
            None => {
                if let Some(m) = self.meta.get_mut(&node) {
                    m.remove(key);
                    if m.is_empty() {
                        self.meta.remove(&node);
                    }
                }
            }
        }
        Ok(())
    }

    fn touch(&mut self, node: NodeId, at_ms: u64) -> MetaResult<()> {
        if self.nodes.contains_key(&node) {
            let e = self.modified.entry(node).or_insert(at_ms);
            *e = (*e).max(at_ms);
        }
        Ok(())
    }
}
