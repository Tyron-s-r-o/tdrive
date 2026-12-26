// SPDX-License-Identifier: Apache-2.0
//! Shared folders (`shared-folders.md`): the folder tree in the log, its rules and the change
//! feed.
//!
//! Items of a space of kind `folder` are `dir`s and `file`s with a `name` and a `parent` (a dir
//! item, absent = the shared folder's root). Every rule is checked on the state at the entry's
//! position, so every device reaches the same tree; an entry that breaks one has no effect
//! ([`super::Applied::Ignored`]):
//!
//! - names: 1–255 bytes of UTF-8, no `/`, no control character, not `.` or `..` (D7);
//! - a parent exists, is a dir and is not in the trash (itself or above); a move never puts an
//!   item into itself or below itself; no item is deeper than [`MAX_DEPTH`] (D7);
//! - a `file` has exactly one file, the `original`; a `dir` has none (D2);
//! - a new version (`EditItem` with `files`) names the version it was made from in `base`: a
//!   base that is not the current version has no effect (D6);
//! - trashing a dir hides what is below it; purging a dir purges what is below it (D7).
//!
//! Two items with one name in one folder are both kept; they are told apart when shown
//! ([`SpaceState::children`]): the one that took the name later (log position) gets a number.

use std::collections::{BTreeMap, BTreeSet};

use super::{Item, SpaceState, claimed};
use crate::body::{self, EditBody, FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody};
use crate::entry::{Header, Kind};
use crate::text::{hex, unhex};
use crate::{ItemId, SpaceError};

/// Deepest an item may be below the shared folder's root (its children are at depth 1).
pub const MAX_DEPTH: usize = 64;
/// Longest name in bytes (UTF-8).
pub const MAX_NAME: usize = 255;
/// Item kind of a folder.
pub const DIR: &str = "dir";
/// Item kind of a file.
pub const FILE: &str = "file";

/// Whether `name` is a valid item name (D7): 1–255 bytes, no `/`, no control character (NUL,
/// line breaks, tabs, escapes: the drive's own rule, `tcore_meta::name`), not `.` or `..`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.contains(|c: char| c == '/' || c.is_control())
        && name != "."
        && name != ".."
}

/// The key two names collide on: Unicode lower case (the same on every device: all run this
/// code).
#[must_use]
pub fn name_key(name: &str) -> String {
    name.to_lowercase()
}

/// `parent` of a manifest or an edit: `None` or `""` is the root.
fn parse_parent(p: Option<&str>) -> Result<Option<ItemId>, SpaceError> {
    match p {
        None | Some("") => Ok(None),
        Some(t) => unhex::<16>(t).map(Some).ok_or(SpaceError::Invalid { what: "parent" }),
    }
}

fn parent_of(item: &Item) -> Option<ItemId> {
    parse_parent(item.manifest.parent.as_deref()).ok().flatten()
}

fn bad(what: &'static str) -> SpaceError {
    SpaceError::Invalid { what }
}

/// The number shown after a name that another item in the same folder took first:
/// `a.txt` → `a (2).txt`; dirs and names without an extension get it at the end.
///
/// The result is itself a name of at most [`MAX_NAME`] bytes: a long name is cut (at a
/// character) to make room for the number, and an "extension" too long to keep is not treated
/// as one. File systems and the system file providers refuse longer names.
#[must_use]
pub fn numbered(name: &str, n: u32, is_dir: bool) -> String {
    let tail = format!(" ({n})");
    let split = if is_dir { None } else { name.rfind('.').filter(|&i| i > 0) };
    let (stem, ext) = match split {
        Some(i) if name.len() - i + tail.len() < MAX_NAME => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let mut cut = stem.len().min(MAX_NAME.saturating_sub(tail.len() + ext.len()));
    while !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{tail}{ext}", &stem[..cut])
}

/// What the replay keeps beside the items so that one entry costs what it touches, not the
/// whole folder: the children of every folder, the items of every name group
/// (the items one folder shows under one name key) and the bytes members contributed. Derived
/// from the items alone, so it is rebuilt, not stored, when a snapshot is read.
#[derive(Debug, Clone, Default)]
pub(crate) struct Index {
    children: BTreeMap<Option<ItemId>, BTreeSet<ItemId>>,
    groups: BTreeMap<(Option<ItemId>, String), BTreeSet<ItemId>>,
    /// Sum without saturation: [`Index::contributed`] clamps, as a saturating sum over every
    /// item would.
    contributed: u128,
}

/// Stored bytes of members' files (the inbox) an item holds, history included.
fn item_contributed(it: &Item) -> u128 {
    it.manifest
        .files
        .iter()
        .chain(&it.history)
        .flat_map(|f| &f.segments)
        .filter(|s| crate::names::is_inbox(&s.name))
        .map(|s| u128::from(s.size))
        .sum()
}

impl Index {
    /// The index of `items`.
    pub(crate) fn build(items: &BTreeMap<ItemId, Item>) -> Self {
        let mut idx = Self::default();
        for (id, it) in items {
            idx.insert(id, it);
        }
        idx
    }

    /// Adds an item as it is now (after a change: call [`Index::remove`] before it).
    pub(crate) fn insert(&mut self, id: &ItemId, it: &Item) {
        let (parent, key) = placement(it);
        self.children.entry(parent).or_default().insert(*id);
        self.groups.entry((parent, key)).or_default().insert(*id);
        self.contributed += item_contributed(it);
    }

    /// Removes an item as it is now.
    pub(crate) fn remove(&mut self, id: &ItemId, it: &Item) {
        let (parent, key) = placement(it);
        if let Some(set) = self.children.get_mut(&parent) {
            set.remove(id);
            if set.is_empty() {
                self.children.remove(&parent);
            }
        }
        let gk = (parent, key);
        if let Some(set) = self.groups.get_mut(&gk) {
            set.remove(id);
            if set.is_empty() {
                self.groups.remove(&gk);
            }
        }
        self.contributed = self.contributed.saturating_sub(item_contributed(it));
    }

    /// Stored bytes members contributed (saturating at `u64::MAX`).
    pub(crate) fn contributed(&self) -> u64 {
        u64::try_from(self.contributed).unwrap_or(u64::MAX)
    }

    fn children_of(&self, parent: Option<ItemId>) -> impl Iterator<Item = &ItemId> {
        self.children.get(&parent).into_iter().flatten()
    }
}

/// Depth of `id` (children of the root are at 1); `None` for a broken chain.
fn depth(items: &BTreeMap<ItemId, Item>, id: &ItemId) -> Option<usize> {
    let mut d = 0;
    let mut cur = Some(*id);
    while let Some(c) = cur {
        d += 1;
        if d > MAX_DEPTH + 1 {
            return None;
        }
        cur = parent_of(items.get(&c)?);
    }
    Some(d)
}

/// `id` or one of the dirs above it is in the trash.
fn hidden(items: &BTreeMap<ItemId, Item>, id: &ItemId) -> bool {
    let mut cur = Some(*id);
    let mut steps = 0;
    while let Some(c) = cur {
        let Some(it) = items.get(&c) else { return true };
        if it.trashed {
            return true;
        }
        steps += 1;
        if steps > MAX_DEPTH + 1 {
            return true;
        }
        cur = parent_of(it);
    }
    false
}

/// Whether `anc` is `id` or above it.
fn is_at_or_above(items: &BTreeMap<ItemId, Item>, anc: &ItemId, id: &ItemId) -> bool {
    let mut cur = Some(*id);
    let mut steps = 0;
    while let Some(c) = cur {
        if c == *anc {
            return true;
        }
        steps += 1;
        if steps > MAX_DEPTH + 1 {
            return true;
        }
        cur = items.get(&c).and_then(parent_of);
    }
    false
}

/// `id` and everything below it.
fn subtree(idx: &Index, id: &ItemId) -> Vec<ItemId> {
    let mut out = vec![*id];
    let mut next = 0;
    while next < out.len() {
        let c: Vec<ItemId> = idx.children_of(Some(out[next])).copied().collect();
        out.extend(c);
        next += 1;
    }
    out
}

/// Levels below `id` (0 for a file or an empty dir).
fn height(items: &BTreeMap<ItemId, Item>, idx: &Index, id: &ItemId) -> usize {
    let base = depth(items, id).unwrap_or(0);
    subtree(idx, id)
        .iter()
        .filter_map(|i| depth(items, i))
        .max()
        .map_or(0, |d| d.saturating_sub(base))
}

/// A parent that may receive an item: the root, or a dir outside the trash.
fn check_parent(items: &BTreeMap<ItemId, Item>, parent: Option<&ItemId>) -> Result<(), SpaceError> {
    let Some(p) = parent else { return Ok(()) };
    let it = items.get(p).ok_or(bad("parent missing"))?;
    if it.manifest.kind != DIR {
        return Err(bad("parent is not a folder"));
    }
    if hidden(items, p) {
        return Err(bad("parent in the trash"));
    }
    Ok(())
}

/// A file item's files: exactly one, the original.
fn check_file_files(files: &[FileEntry]) -> Result<(), SpaceError> {
    if files.len() != 1 || files[0].role != FileRole::Original {
        return Err(bad("a file has one original"));
    }
    Ok(())
}

/// Marks every item shown in `parent` under the name key `key` as changed: their numbers may
/// change with this entry.
fn touch_group(
    items: &mut BTreeMap<ItemId, Item>,
    idx: &Index,
    parent: Option<ItemId>,
    key: &str,
    seq: u64,
) {
    let Some(group) = idx.groups.get(&(parent, key.to_owned())) else { return };
    for id in group {
        if let Some(it) = items.get_mut(id) {
            it.changed_seq = seq;
        }
    }
}

/// Marks `id` and everything below it as changed.
fn touch_subtree(items: &mut BTreeMap<ItemId, Item>, idx: &Index, id: &ItemId, seq: u64) {
    for i in subtree(idx, id) {
        if let Some(it) = items.get_mut(&i) {
            it.changed_seq = seq;
        }
    }
}

/// What a folder entry needs to know about the item it moves or renames before and after.
fn placement(item: &Item) -> (Option<ItemId>, String) {
    (parent_of(item), item.manifest.name.as_deref().map(name_key).unwrap_or_default())
}

/// A folder entry that passed every check: what it changes.
pub(crate) enum FolderOp {
    Add(ItemManifest),
    #[allow(clippy::option_option, reason = "no move / to the root / into a folder")]
    Edit {
        e: EditBody,
        new_parent: Option<Option<ItemId>>,
    },
    Trash(ItemId),
    Restore {
        id: ItemId,
        to_root: bool,
    },
    Purge(ItemId),
}

/// The parts of the state a folder entry reads.
pub(crate) struct View<'a> {
    pub(crate) items: &'a BTreeMap<ItemId, Item>,
    pub(crate) idx: &'a Index,
    pub(crate) info: &'a InfoBody,
    pub(crate) tombstones: &'a BTreeMap<ItemId, u64>,
}

impl SpaceState {
    /// Checks an item entry of a shared folder (after the permission check and decryption)
    /// without changing anything: what it would change, or why it has no effect. Costs what the
    /// entry touches (its folder's name group, the subtree it moves), not the whole folder, so a
    /// writer's check and a replay stay linear.
    pub(crate) fn plan_folder(
        &self,
        h: &Header,
        json: &[u8],
        v: &View<'_>,
    ) -> Result<FolderOp, SpaceError> {
        let items = v.items;
        match h.kind {
            Kind::AddItem => {
                let m: ItemManifest = body::from_json(json)?;
                if items.contains_key(&m.item) || v.tombstones.contains_key(&m.item) {
                    return Err(bad("item exists"));
                }
                if m.from.is_some() {
                    return Err(bad("contributor in a folder"));
                }
                let name = m.name.as_deref().ok_or(bad("name"))?;
                if !valid_name(name) {
                    return Err(bad("name"));
                }
                match m.kind.as_str() {
                    DIR if m.files.is_empty() => {}
                    FILE => check_file_files(&m.files)?,
                    _ => return Err(bad("item kind")),
                }
                let parent = parse_parent(m.parent.as_deref())?;
                check_parent(items, parent.as_ref())?;
                let d = parent.as_ref().map_or(Some(0), |p| depth(items, p)).ok_or(bad("depth"))?;
                if d + 1 > MAX_DEPTH {
                    return Err(bad("too deep"));
                }
                self.check_files(&h.author, h.key_version, &m.files)?;
                if h.author != self.owner
                    && v.idx.contributed().saturating_add(claimed(&m.files))
                        > v.info.contribution_limit
                {
                    return Err(SpaceError::NotAllowed { what: "contribution limit" });
                }
                Ok(FolderOp::Add(m))
            }
            Kind::EditItem => {
                let e: EditBody = body::from_json(json)?;
                self.plan_folder_edit(h, e, v)
            }
            Kind::TrashItem | Kind::RestoreItem | Kind::PurgeItem => {
                let r: ItemRefBody = body::from_json(json)?;
                let item = items.get(&r.item).ok_or(bad("no such item"))?;
                match h.kind {
                    Kind::TrashItem => {
                        if hidden(items, &r.item) {
                            return Err(bad("item state"));
                        }
                        Ok(FolderOp::Trash(r.item))
                    }
                    Kind::RestoreItem => {
                        if !item.trashed {
                            return Err(bad("item state"));
                        }
                        // Its folder went to the trash too (or is gone): back to the root.
                        let to_root =
                            parent_of(item).is_some_and(|p| check_parent(items, Some(&p)).is_err());
                        Ok(FolderOp::Restore { id: r.item, to_root })
                    }
                    _ => Ok(FolderOp::Purge(r.item)),
                }
            }
            _ => Err(bad("kind")),
        }
    }

    fn plan_folder_edit(
        &self,
        h: &Header,
        e: EditBody,
        v: &View<'_>,
    ) -> Result<FolderOp, SpaceError> {
        let items = v.items;
        let item = items.get(&e.item).ok_or(bad("no such item"))?;
        if hidden(items, &e.item) {
            return Err(bad("item in trash"));
        }
        if e.caption.is_some() || e.taken_ms.is_some() || e.loc.is_some() {
            return Err(bad("photo fields in a folder"));
        }
        let is_dir = item.manifest.kind == DIR;
        if let Some(n) = &e.name
            && !valid_name(n)
        {
            return Err(bad("name"));
        }
        let new_parent = match e.parent.as_deref() {
            None => None,
            Some(p) => Some(parse_parent(Some(p))?),
        };
        if let Some(np) = &new_parent {
            check_parent(items, np.as_ref())?;
            if let Some(p) = np
                && is_at_or_above(items, &e.item, p)
            {
                return Err(bad("cycle"));
            }
            let d = np.as_ref().map_or(Some(0), |p| depth(items, p)).ok_or(bad("depth"))?;
            if d + 1 + height(items, v.idx, &e.item) > MAX_DEPTH {
                return Err(bad("too deep"));
            }
        }
        if !e.files.is_empty() {
            if is_dir {
                return Err(bad("a folder has no content"));
            }
            check_file_files(&e.files)?;
            let current = item
                .manifest
                .files
                .iter()
                .find(|f| f.role == FileRole::Original)
                .map(|f| hex(&f.file_id));
            let base = e.base.as_deref().ok_or(bad("base"))?;
            if current.as_deref() != Some(base) {
                return Err(SpaceError::NotAllowed { what: "stale base" });
            }
            self.check_files(&h.author, h.key_version, &e.files)?;
            if h.author != self.owner
                && v.idx.contributed().saturating_add(claimed(&e.files)) > v.info.contribution_limit
            {
                return Err(SpaceError::NotAllowed { what: "contribution limit" });
            }
        } else if e.base.is_some() {
            return Err(bad("base without content"));
        }
        Ok(FolderOp::Edit { e, new_parent })
    }

    /// Applies a planned folder entry ([`Self::plan_folder`]); every check already passed.
    pub(crate) fn commit_folder(
        h: &Header,
        op: FolderOp,
        items: &mut BTreeMap<ItemId, Item>,
        idx: &mut Index,
        tombstones: &mut BTreeMap<ItemId, u64>,
    ) {
        match op {
            FolderOp::Add(m) => {
                let parent = parse_parent(m.parent.as_deref()).ok().flatten();
                let key = m.name.as_deref().map(name_key).unwrap_or_default();
                let id = m.item;
                let item = Item {
                    manifest: m,
                    added_by: h.author,
                    edited_by: None,
                    trashed: false,
                    history: vec![],
                    added_seq: h.seq,
                    placed_seq: h.seq,
                    changed_seq: h.seq,
                    version_by: h.author,
                    version_seq: h.seq,
                    history_by: vec![],
                };
                idx.insert(&id, &item);
                items.insert(id, item);
                touch_group(items, idx, parent, &key, h.seq);
            }
            FolderOp::Edit { e, new_parent } => {
                let Some(item) = items.get_mut(&e.item) else { return };
                let (old_parent, old_key) = placement(item);
                idx.remove(&e.item, item);
                let placed = e.name.is_some() || new_parent.is_some();
                if let Some(n) = e.name {
                    item.manifest.name = Some(n);
                }
                if let Some(np) = new_parent {
                    item.manifest.parent = np.map(|p| hex(&p));
                }
                for f in e.files {
                    if let Some(pos) = item.manifest.files.iter().position(|o| o.role == f.role) {
                        let old = std::mem::replace(&mut item.manifest.files[pos], f);
                        item.history.push(old);
                        item.history_by.push((item.version_by, item.manifest.modified_ms));
                    } else {
                        item.manifest.files.push(f);
                    }
                    item.version_by = h.author;
                    item.version_seq = h.seq;
                    item.manifest.modified_ms = e.modified_ms;
                }
                item.edited_by = Some(h.author);
                item.changed_seq = h.seq;
                if placed {
                    item.placed_seq = h.seq;
                }
                let (new_parent, new_key) = placement(item);
                idx.insert(&e.item, item);
                if placed {
                    if new_parent != old_parent {
                        // Its descendants keep their place but their path changed.
                        touch_subtree(items, idx, &e.item, h.seq);
                    }
                    touch_group(items, idx, old_parent, &old_key, h.seq);
                    touch_group(items, idx, new_parent, &new_key, h.seq);
                }
            }
            FolderOp::Trash(id) => {
                let Some(item) = items.get(&id) else { return };
                let (parent, key) = placement(item);
                touch_subtree(items, idx, &id, h.seq);
                if let Some(it) = items.get_mut(&id) {
                    it.trashed = true;
                }
                touch_group(items, idx, parent, &key, h.seq);
            }
            FolderOp::Restore { id, to_root } => {
                let Some(item) = items.get_mut(&id) else { return };
                let (parent, key) = placement(item);
                idx.remove(&id, item);
                item.trashed = false;
                if to_root {
                    item.manifest.parent = None;
                    item.placed_seq = h.seq;
                }
                idx.insert(&id, item);
                touch_subtree(items, idx, &id, h.seq);
                touch_group(items, idx, if to_root { None } else { parent }, &key, h.seq);
            }
            FolderOp::Purge(id) => {
                let Some(item) = items.get(&id) else { return };
                let (parent, key) = placement(item);
                for i in subtree(idx, &id) {
                    if let Some(it) = items.remove(&i) {
                        idx.remove(&i, &it);
                    }
                    tombstones.insert(i, h.seq);
                }
                touch_group(items, idx, parent, &key, h.seq);
            }
        }
    }

    // ---- queries ----

    /// The parent of an item (`None` = the root).
    #[must_use]
    pub fn parent_of(&self, id: &ItemId) -> Option<ItemId> {
        self.items.get(id).and_then(parent_of)
    }

    /// The item or a folder above it is in the trash.
    #[must_use]
    pub fn is_hidden(&self, id: &ItemId) -> bool {
        hidden(&self.items, id)
    }

    /// The item and everything below it (for the owner's clean-up of a purge).
    #[must_use]
    pub fn subtree(&self, id: &ItemId) -> Vec<ItemId> {
        if self.items.contains_key(id) { subtree(&self.index, id) } else { vec![] }
    }

    /// The items shown in a folder (`None` = the root; the trash and what is below a trashed
    /// folder are not shown) with their display names (D7): of two items with one name, the
    /// one that took it later (log position) is shown with a number.
    #[must_use]
    pub fn children(&self, parent: Option<&ItemId>) -> Vec<(ItemId, String)> {
        let list: Vec<(&ItemId, &Item)> = self
            .index
            .children_of(parent.copied())
            .filter_map(|id| self.items.get_key_value(id))
            .filter(|(id, it)| !it.trashed && !hidden(&self.items, id))
            .collect();
        display_names(&list)
    }

    /// The display name of an item in its folder ([`Self::children`]); its own name in the
    /// trash.
    #[must_use]
    pub fn display_name(&self, id: &ItemId) -> Option<String> {
        let it = self.items.get(id)?;
        if self.is_hidden(id) {
            return it.manifest.name.clone();
        }
        self.children(parent_of(it).as_ref()).into_iter().find(|(i, _)| i == id).map(|(_, n)| n)
    }

    /// Items trashed themselves (the folder trash shows these; what is below a trashed folder
    /// comes back with it).
    #[must_use]
    pub fn trashed(&self) -> Vec<ItemId> {
        self.items.iter().filter(|(_, it)| it.trashed).map(|(id, _)| *id).collect()
    }

    /// The change feed (D10): items shown and changed after log position `since`, and items no
    /// longer shown (trashed, below a trashed folder, purged) since then.
    #[must_use]
    pub fn changes_since(&self, since: u64) -> (Vec<ItemId>, Vec<ItemId>) {
        let mut updated = Vec::new();
        let mut deleted = Vec::new();
        for (id, it) in &self.items {
            if it.changed_seq > since {
                if self.is_hidden(id) {
                    deleted.push(*id);
                } else {
                    updated.push(*id);
                }
            }
        }
        deleted.extend(self.tombstones.iter().filter(|(_, s)| **s > since).map(|(id, _)| *id));
        (updated, deleted)
    }

    /// The log position of the head (0 before any entry): the anchor of the change feed.
    #[must_use]
    pub fn head_seq(&self) -> u64 {
        self.head().map_or(0, |(s, _)| s)
    }
}

/// Display names of the items of one folder.
fn display_names(list: &[(&ItemId, &Item)]) -> Vec<(ItemId, String)> {
    let mut groups: BTreeMap<String, Vec<(u64, ItemId, String, bool)>> = BTreeMap::new();
    for (id, it) in list {
        let name = it.manifest.name.clone().unwrap_or_default();
        groups.entry(name_key(&name)).or_default().push((
            it.placed_seq,
            **id,
            name,
            it.manifest.kind == DIR,
        ));
    }
    let mut used: BTreeSet<String> = groups.keys().cloned().collect();
    let mut out = Vec::new();
    for group in groups.values_mut() {
        group.sort();
        for (i, (_, id, name, is_dir)) in group.iter().enumerate() {
            if i == 0 {
                out.push((*id, name.clone()));
                continue;
            }
            let mut n = 2u32;
            loop {
                let candidate = numbered(name, n, *is_dir);
                if used.insert(name_key(&candidate)) {
                    out.push((*id, candidate));
                    break;
                }
                n += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_numbers() {
        for ok in ["a", "a.txt", ".hidden", "ž ř.pdf", &"x".repeat(255)] {
            assert!(valid_name(ok), "{ok}");
        }
        for no in [
            "",
            ".",
            "..",
            "a/b",
            "a\0",
            "a\nb",
            "tab\t",
            "\u{1b}[2J",
            "del\u{7f}",
            &"x".repeat(256),
        ] {
            assert!(!valid_name(no), "{no}");
        }
        assert_eq!(numbered("a.txt", 2, false), "a (2).txt");
        assert_eq!(numbered(".bashrc", 2, false), ".bashrc (2)");
        assert_eq!(numbered("v1.0", 3, true), "v1.0 (3)");
        assert_eq!(numbered("archive.tar.gz", 2, false), "archive.tar (2).gz");
        // A number never makes a name longer than a name may be.
        let long = "x".repeat(255);
        let accents = "é".repeat(127); // 254 bytes
        let long_ext = format!("a.{}", "e".repeat(253));
        for (name, is_dir) in [
            (long.as_str(), false),
            (long.as_str(), true),
            (accents.as_str(), false),
            (long_ext.as_str(), false),
            ("x.txt", false),
        ] {
            for n in [2, 10, 4_000_000_000] {
                let shown = numbered(name, n, is_dir);
                assert!(valid_name(&shown), "{} bytes for {n}", shown.len());
                assert!(shown.contains(&format!(" ({n})")), "{shown}");
            }
        }
        assert_eq!(numbered(&format!("{}.txt", "x".repeat(251)), 2, false).len(), 255);
        assert!(numbered(&format!("{}.txt", "x".repeat(251)), 2, false).ends_with(" (2).txt"));
    }
}
