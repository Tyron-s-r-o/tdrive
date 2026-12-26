// SPDX-License-Identifier: Apache-2.0
//! Albums inside albums (`docs/format/photos.md` `p.in`).
//!
//! A sub-album stays in the tree next to its parent album (same folder of albums, or the top)
//! and names its parent with `p.in` ([`tcore_meta::photo::nest`]). Older apps list it as an
//! album of that folder; this core shows it inside its parent. Moves keep a whole sub-tree in
//! one folder, so the folder an album is in is always its top album's folder.

use std::collections::BTreeMap;

use tcore_meta::NodeId;
use tcore_meta::db::StateRead;
use tcore_meta::photo::nest::{self, K_IN, MAX_NESTED_DEPTH};
use tcore_meta::photo::{self, ALBUMS_ROOT, K_ALBUM, K_NAME, K_ORDER};
use tcore_sync::Intent;

use super::super::{Profile, Running};
use super::AlbumEntry;
use crate::error::{AppError, AppResult};

/// One album or folder of a folder of albums, as read.
pub(super) struct Slot {
    pub id: NodeId,
    pub folder: bool,
    pub name: String,
    pub order: String,
    pub count: u64,
    /// The chosen or first own member.
    pub own_cover: Option<NodeId>,
}

/// The albums and folders physically in one folder of albums, with the nesting of its albums.
pub(super) struct Container {
    pub id: NodeId,
    /// In `(order, id)` order.
    pub slots: Vec<Slot>,
    /// Album → the album it sits in (only albums that sit in one).
    pub parent_of: BTreeMap<NodeId, NodeId>,
}

impl Container {
    fn slot(&self, id: NodeId) -> Option<&Slot> {
        self.slots.iter().find(|s| s.id == id)
    }

    /// Direct children of `album` (`None`: the folder's own top level), in order.
    pub fn children(&self, album: Option<NodeId>) -> impl Iterator<Item = &Slot> {
        self.slots.iter().filter(move |s| self.parent_of.get(&s.id).copied() == album)
    }

    /// Every album below `album`, breadth first.
    pub fn descendants(&self, album: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut i = 0;
        let mut frontier = vec![album];
        while i < frontier.len() {
            let at = frontier[i];
            i += 1;
            for c in self.children(Some(at)) {
                out.push(c.id);
                frontier.push(c.id);
            }
        }
        out
    }

    /// `album` and the albums it sits in, nearest first.
    pub fn chain(&self, album: NodeId) -> Vec<NodeId> {
        let mut out = vec![album];
        let mut at = album;
        while let Some(p) = self.parent_of.get(&at) {
            if out.contains(p) || out.len() > 64 {
                break;
            }
            out.push(*p);
            at = *p;
        }
        out
    }

    /// Levels of `album`'s sub-tree (an album without sub-albums is 1).
    pub fn height(&self, album: NodeId) -> usize {
        self.height_at(album, 0)
    }

    fn height_at(&self, album: NodeId, guard: usize) -> usize {
        if guard > 64 {
            return 1;
        }
        1 + self.children(Some(album)).map(|c| self.height_at(c.id, guard + 1)).max().unwrap_or(0)
    }

    /// The cover of `album`: its own (chosen, else first member), else the cover of its first
    /// sub-album that has one.
    pub fn cover(&self, album: NodeId) -> Option<NodeId> {
        self.cover_at(album, 0)
    }

    fn cover_at(&self, album: NodeId, guard: usize) -> Option<NodeId> {
        if guard > 64 {
            return None;
        }
        self.slot(album)?
            .own_cover
            .or_else(|| self.children(Some(album)).find_map(|c| self.cover_at(c.id, guard + 1)))
    }

    pub fn entry(&self, s: &Slot, parent: NodeId) -> AlbumEntry {
        AlbumEntry {
            id: s.id,
            parent,
            name: s.name.clone(),
            folder: s.folder,
            order: s.order.clone(),
            count: s.count,
            cover: if s.folder { None } else { self.cover(s.id) },
            albums: if s.folder { 0 } else { self.children(Some(s.id)).count() as u64 },
        }
    }
}

impl Profile {
    /// `Some(1)` album, `Some(2)` folder, `None` neither (the albums root, an asset, gone).
    pub(super) fn album_kind(r: &Running, node: NodeId) -> AppResult<Option<u8>> {
        if node == ALBUMS_ROOT {
            return Ok(None);
        }
        Ok(Self::meta_view(r, node)?.get(K_ALBUM).and_then(|v| v.first().copied()))
    }

    /// The tree parent of `node`.
    pub(super) fn tree_parent(r: &Running, node: NodeId) -> AppResult<NodeId> {
        Ok(r.read(|c| c.local_node(node))?.ok_or(AppError::NotFound)?.parent)
    }

    /// Reads the folder of albums `container` (the albums root, a folder, or — for apps that
    /// nested albums in the tree — an album).
    pub(super) fn album_container(&self, r: &Running, container: NodeId) -> AppResult<Container> {
        let mut slots = Vec::new();
        let mut paths: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        if r.read(|c| c.local_node(container))?.is_some() {
            let entries = match self.list(
                container,
                crate::tree::ListOptions { limit: 100_000, ..crate::tree::ListOptions::default() },
            ) {
                Ok(p) => p.entries,
                Err(AppError::NotFound) => Vec::new(),
                Err(e) => return Err(e),
            };
            for e in entries {
                let m = Self::meta_view(r, e.id)?;
                let Some(kind) = m.get(K_ALBUM).and_then(|v| v.first().copied()) else {
                    continue;
                };
                let folder = kind == 2;
                if !folder {
                    paths.insert(
                        e.id,
                        m.get(K_IN).map(|v| nest::in_of_value(v)).unwrap_or_default(),
                    );
                }
                slots.push(Slot {
                    id: e.id,
                    folder,
                    name: m
                        .get(K_NAME)
                        .and_then(|v| String::from_utf8(v.clone()).ok())
                        .unwrap_or(e.name),
                    order: m
                        .get(K_ORDER)
                        .and_then(|v| String::from_utf8(v.clone()).ok())
                        .unwrap_or_default(),
                    count: m.keys().filter(|k| k.starts_with(photo::MEMBER_PREFIX)).count() as u64,
                    own_cover: if folder { None } else { Self::album_cover(r, &m) },
                });
            }
        }
        slots.sort_by(|a, b| (a.order.as_str(), a.id).cmp(&(b.order.as_str(), b.id)));
        Ok(Container { id: container, slots, parent_of: nest::resolve_parents(&paths) })
    }

    /// Albums and folders directly in `parent` (the albums root, a folder, or an album).
    pub(super) fn albums_in(&self, r: &Running, parent: NodeId) -> AppResult<Vec<AlbumEntry>> {
        if r.read(|c| c.local_node(parent))?.is_none() {
            return Ok(Vec::new());
        }
        if Self::album_kind(r, parent)? == Some(1) {
            let c = self.album_container(r, Self::tree_parent(r, parent)?)?;
            let mut out: Vec<AlbumEntry> =
                c.children(Some(parent)).map(|s| c.entry(s, parent)).collect();
            // Albums some app nested in the tree itself (not written by this core) still show.
            let own = self.album_container(r, parent)?;
            if !own.slots.is_empty() {
                out.extend(own.children(None).map(|s| own.entry(s, parent)));
                out.sort_by(|a, b| (a.order.as_str(), a.id).cmp(&(b.order.as_str(), b.id)));
            }
            return Ok(out);
        }
        let c = self.album_container(r, parent)?;
        Ok(c.children(None).map(|s| c.entry(s, parent)).collect())
    }

    /// Levels of an album below the albums root, folders and albums counted (top album 1).
    pub(super) fn nested_depth(r: &Running, c: &Container, album: NodeId) -> AppResult<usize> {
        Ok(Self::album_depth(r, c.id)? + c.chain(album).len())
    }

    /// Creates an album inside the album `parent`. Returns its id.
    pub(super) async fn create_sub_album(
        &self,
        r: &Running,
        parent: NodeId,
        name: String,
        after: Option<NodeId>,
    ) -> AppResult<NodeId> {
        let c = self.album_container(r, Self::tree_parent(r, parent)?)?;
        if Self::nested_depth(r, &c, parent)? + 1 > MAX_NESTED_DEPTH {
            return Err(AppError::Rejected("albums nest at most eight levels deep".into()));
        }
        let siblings: Vec<AlbumEntry> =
            c.children(Some(parent)).map(|s| c.entry(s, parent)).collect();
        let order = self.sibling_key(&siblings, after)?;
        let id = NodeId::random(&mut tcore_crypto::rng::OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut intents = self.library_roots(r)?;
        intents.push(Intent::CreateFolderAt {
            node: id,
            parent: c.id,
            name: super::hex(id.as_bytes()),
        });
        intents.push(Intent::SetMeta { node: id, key: K_ALBUM.into(), value: Some(vec![1]) });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_NAME.into(),
            value: Some(name.into_bytes()),
        });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_ORDER.into(),
            value: Some(order.into_bytes()),
        });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_IN.into(),
            value: Some(nest::in_value(&c.chain(parent))),
        });
        self.submit_photo(r, intents).await?;
        Ok(id)
    }

    /// Moves the album `album` (with its sub-albums) into `target` (the albums root, a
    /// folder, or an album) after `after`.
    pub(super) async fn move_album_tree(
        &self,
        r: &Running,
        album: NodeId,
        target: NodeId,
        after: Option<NodeId>,
    ) -> AppResult<()> {
        let src = self.album_container(r, Self::tree_parent(r, album)?)?;
        let mut subtree = vec![album];
        subtree.extend(src.descendants(album));
        let height = src.height(album);
        let target_is_album = Self::album_kind(r, target)? == Some(1);
        let (dst_id, new_chain) = if target_is_album {
            if subtree.contains(&target) {
                return Err(AppError::Rejected("an album cannot go inside itself".into()));
            }
            (Self::tree_parent(r, target)?, None)
        } else {
            Self::check_folder(r, target)?;
            if Self::album_depth(r, target)? + 1 > photo::MAX_ALBUM_DEPTH {
                return Err(AppError::Rejected("albums nest at most five levels deep".into()));
            }
            (target, Some(Vec::new()))
        };
        let dst = if dst_id == src.id { None } else { Some(self.album_container(r, dst_id)?) };
        let d = dst.as_ref().unwrap_or(&src);
        let new_chain = match new_chain {
            Some(c) => c,
            None => {
                if Self::nested_depth(r, d, target)? + height > MAX_NESTED_DEPTH {
                    return Err(AppError::Rejected("albums nest at most eight levels deep".into()));
                }
                d.chain(target)
            }
        };
        if !target_is_album && Self::album_depth(r, target)? + height > MAX_NESTED_DEPTH {
            return Err(AppError::Rejected("albums nest at most eight levels deep".into()));
        }
        let siblings: Vec<AlbumEntry> = if target_is_album {
            d.children(Some(target)).filter(|s| s.id != album).map(|s| d.entry(s, target)).collect()
        } else {
            d.children(None).filter(|s| s.id != album).map(|s| d.entry(s, target)).collect()
        };
        let order = self.sibling_key(&siblings, after)?;
        let mut intents = Vec::new();
        if dst_id != src.id {
            for n in &subtree {
                intents.push(Intent::Move { node: *n, parent: dst_id, name: None });
            }
        }
        let had_in = Self::meta_view(r, album)?.contains_key(K_IN);
        if !new_chain.is_empty() {
            intents.push(Intent::SetMeta {
                node: album,
                key: K_IN.into(),
                value: Some(nest::in_value(&new_chain)),
            });
        } else if had_in {
            intents.push(Intent::SetMeta { node: album, key: K_IN.into(), value: None });
        }
        // Sub-albums keep their place below `album`; their paths now continue past it.
        for n in subtree.iter().skip(1) {
            let mut path: Vec<NodeId> = src.chain(*n).into_iter().skip(1).collect();
            if let Some(cut) = path.iter().position(|p| *p == album) {
                path.truncate(cut + 1);
            }
            path.extend(new_chain.iter().copied());
            intents.push(Intent::SetMeta {
                node: *n,
                key: K_IN.into(),
                value: Some(nest::in_value(&path)),
            });
        }
        intents.push(Intent::SetMeta {
            node: album,
            key: K_ORDER.into(),
            value: Some(order.into_bytes()),
        });
        self.submit_photo(r, intents).await
    }

    /// Deletes an album or folder. Sub-albums move up one level (`delete_sub_albums` false)
    /// or are deleted too; photos always stay in the library.
    pub(super) async fn delete_album_node(
        &self,
        r: &Running,
        album: NodeId,
        delete_sub_albums: bool,
    ) -> AppResult<()> {
        let kind = Self::album_kind(r, album)?.ok_or(AppError::NotFound)?;
        let parent = Self::tree_parent(r, album)?;
        let mut intents: Vec<Intent> = Vec::new();
        // What sits in the node in the tree (a folder's albums and folders; albums some app
        // nested in the tree) moves up to its parent.
        for child in self.album_container(r, album)?.slots {
            intents.push(Intent::Move { node: child.id, parent, name: None });
        }
        if kind == 1 {
            let c = self.album_container(r, parent)?;
            if delete_sub_albums {
                for d in c.descendants(album) {
                    intents.push(Intent::Trash { node: d });
                    intents.push(Intent::Delete { node: d });
                }
            } else {
                let up: Vec<NodeId> = c.chain(album).into_iter().skip(1).collect();
                for child in c.children(Some(album)) {
                    intents.push(Intent::SetMeta {
                        node: child.id,
                        key: K_IN.into(),
                        value: (!up.is_empty()).then(|| nest::in_value(&up)),
                    });
                }
            }
        }
        intents.push(Intent::Trash { node: album });
        intents.push(Intent::Delete { node: album });
        self.submit_photo(r, intents).await
    }
}
