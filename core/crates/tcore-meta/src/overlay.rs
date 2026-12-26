// SPDX-License-Identifier: Apache-2.0
//! A copy-on-write layer over a tree state: the local view (remote tree + pending ops) and
//! "what would this op do" checks, without touching the base.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::MetaResult;
use crate::ids::NodeId;
use crate::name;
use crate::tree::{Node, Tomb, TreeRead, TreeWrite, VersionRec};

/// Changes on top of a base tree. Reads fall through to the base unless the layer changed the
/// entry.
pub struct Overlay<'a, B: TreeRead + ?Sized> {
    base: &'a B,
    /// Changed nodes (`None`: removed).
    pub nodes: BTreeMap<NodeId, Option<Node>>,
    /// Changed tombstones (`None`: removed).
    pub tombs: BTreeMap<NodeId, Option<Tomb>>,
    /// Versions added by the layer.
    pub added_versions: BTreeMap<NodeId, Vec<VersionRec>>,
    /// Nodes whose versions were removed by the layer.
    pub removed_versions: BTreeSet<NodeId>,
    /// Changed metadata (`None`: removed).
    pub meta: BTreeMap<(NodeId, String), Option<Vec<u8>>>,
    /// Display times raised by the layer ([`TreeWrite::touch`]).
    pub modified: BTreeMap<NodeId, u64>,
    /// Every node the layer put under a parent, by that parent (it may have moved on since:
    /// readers check `nodes`). Name checks look at a folder's own layer children, not at every
    /// node of the layer (an import's outbox holds hundreds of photo folders).
    placed: BTreeMap<NodeId, BTreeSet<NodeId>>,
    /// The same by parent and name key, for name checks.
    named: BTreeMap<(NodeId, String), BTreeSet<NodeId>>,
}

impl<B: TreeRead + ?Sized> std::fmt::Debug for Overlay<'_, B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Overlay").field("nodes", &self.nodes.len()).finish_non_exhaustive()
    }
}

impl<'a, B: TreeRead + ?Sized> Overlay<'a, B> {
    /// One attribute of a node in the layered view (a look-up, not a pass over the layer's
    /// attributes).
    ///
    /// # Errors
    ///
    /// Storage failures.
    pub fn attr(&self, node: NodeId, key: &str) -> MetaResult<Option<Vec<u8>>> {
        if let Some(v) = self.meta.get(&(node, key.to_owned())) {
            return Ok(v.clone());
        }
        if matches!(self.nodes.get(&node), Some(None)) {
            return Ok(None);
        }
        Ok(self.base.meta(node)?.remove(key))
    }

    /// An empty layer over `base`.
    pub const fn new(base: &'a B) -> Self {
        Self {
            base,
            nodes: BTreeMap::new(),
            tombs: BTreeMap::new(),
            added_versions: BTreeMap::new(),
            removed_versions: BTreeSet::new(),
            meta: BTreeMap::new(),
            modified: BTreeMap::new(),
            placed: BTreeMap::new(),
            named: BTreeMap::new(),
        }
    }

    /// The layer's live nodes under `parent`.
    fn layer_children(&self, parent: NodeId) -> impl Iterator<Item = &Node> {
        self.placed.get(&parent).into_iter().flatten().filter_map(move |id| {
            self.nodes.get(id).and_then(Option::as_ref).filter(|n| n.parent == parent)
        })
    }
}

impl<B: TreeRead + ?Sized> TreeRead for Overlay<'_, B> {
    fn node(&self, id: NodeId) -> MetaResult<Option<Node>> {
        match self.nodes.get(&id) {
            Some(n) => Ok(n.clone()),
            None => self.base.node(id),
        }
    }

    fn tomb(&self, id: NodeId) -> MetaResult<Option<Tomb>> {
        match self.tombs.get(&id) {
            Some(t) => Ok(t.clone()),
            None => self.base.tomb(id),
        }
    }

    fn children(&self, parent: NodeId) -> MetaResult<Vec<Node>> {
        let mut out: BTreeMap<NodeId, Node> = BTreeMap::new();
        for n in self.base.children(parent)? {
            if !self.nodes.contains_key(&n.id) {
                out.insert(n.id, n);
            }
        }
        for n in self.layer_children(parent) {
            if !n.id.is_root() {
                out.insert(n.id, n.clone());
            }
        }
        Ok(out.into_values().collect())
    }

    fn name_taken(&self, parent: NodeId, key: &str, except: NodeId) -> MetaResult<bool> {
        for id in self.named.get(&(parent, key.to_owned())).into_iter().flatten() {
            if let Some(Some(n)) = self.nodes.get(id)
                && n.parent == parent
                && n.id != except
                && !n.id.is_root()
                && n.trash.is_none()
                && name::key(&n.name) == key
            {
                return Ok(true);
            }
        }
        // Base candidates that the layer did not change: only the base's children with this
        // name key (an index look-up), not every child of `parent`.
        for id in self.base.children_named(parent, key)? {
            if id != except && !self.nodes.contains_key(&id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn versions(&self, node: NodeId) -> MetaResult<Vec<VersionRec>> {
        let mut v = if self.removed_versions.contains(&node) {
            Vec::new()
        } else {
            self.base.versions(node)?
        };
        if let Some(added) = self.added_versions.get(&node) {
            v.extend(added.iter().cloned());
        }
        Ok(v)
    }

    fn meta(&self, node: NodeId) -> MetaResult<BTreeMap<String, Vec<u8>>> {
        let mut m = self.base.meta(node)?;
        for ((n, k), v) in &self.meta {
            if *n == node {
                match v {
                    Some(v) => {
                        m.insert(k.clone(), v.clone());
                    }
                    None => {
                        m.remove(k);
                    }
                }
            }
        }
        Ok(m)
    }

    fn modified(&self, node: NodeId) -> MetaResult<Option<u64>> {
        if matches!(self.nodes.get(&node), Some(None)) {
            return Ok(None);
        }
        match self.modified.get(&node) {
            Some(t) => Ok(Some(*t)),
            None => self.base.modified(node),
        }
    }
}

impl<B: TreeRead + ?Sized> TreeWrite for Overlay<'_, B> {
    fn put_node(&mut self, node: &Node) -> MetaResult<()> {
        self.placed.entry(node.parent).or_default().insert(node.id);
        self.named.entry((node.parent, node.key())).or_default().insert(node.id);
        self.nodes.insert(node.id, Some(node.clone()));
        Ok(())
    }

    fn remove_node(&mut self, id: NodeId) -> MetaResult<()> {
        self.nodes.insert(id, None);
        self.modified.remove(&id);
        self.removed_versions.insert(id);
        self.added_versions.remove(&id);
        let keys: Vec<_> = self.base.meta(id)?.into_keys().collect();
        for k in keys {
            self.meta.insert((id, k), None);
        }
        Ok(())
    }

    fn put_tomb(&mut self, tomb: &Tomb) -> MetaResult<()> {
        self.tombs.insert(tomb.id, Some(tomb.clone()));
        Ok(())
    }

    fn remove_tomb(&mut self, id: NodeId) -> MetaResult<()> {
        self.tombs.insert(id, None);
        Ok(())
    }

    fn add_version(&mut self, rec: &VersionRec) -> MetaResult<()> {
        self.added_versions.entry(rec.node).or_default().push(rec.clone());
        Ok(())
    }

    fn set_meta(&mut self, node: NodeId, key: &str, value: Option<&[u8]>) -> MetaResult<()> {
        self.meta.insert((node, key.to_owned()), value.map(<[u8]>::to_vec));
        Ok(())
    }

    fn touch(&mut self, node: NodeId, at_ms: u64) -> MetaResult<()> {
        if self.node(node)?.is_none() {
            return Ok(());
        }
        if self.modified(node)?.is_none_or(|t| at_ms > t) {
            self.modified.insert(node, at_ms);
        }
        Ok(())
    }
}
