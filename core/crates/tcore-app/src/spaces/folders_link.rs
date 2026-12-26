// SPDX-License-Identifier: Apache-2.0
//! In-place shared folders: a drive folder the
//! owner shares stays where it is, under its name. It carries the drive attribute
//! `SPACE_ATTR` (the space id, a sealed `SetMeta` like every attribute, so every device of the
//! account sees it) and its content *is* the shared folder's tree: the drive children are
//! published into the space (segments hard-linked, small packed files re-encrypted, every
//! version carried into the item's history) and then removed from the drive without passing
//! through the trash. Stopping the share writes the space's current tree back as normal drive
//! items under the same folder and deletes the space.
//!
//! Both directions keep a sealed journal under `<profile>/spaces/links/`, so an interrupted share
//! or unshare continues where it stopped when it is called again; a share publishes in passes
//! until nothing changed (the owner may keep working in the folder meanwhile), appending many
//! entries per log fetch.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tcore_api::CancelToken;
use tcore_api::spaces::is_log_conflict;
use tcore_crypto::OsRandom;
use tcore_crypto::rng::random_array;
use tcore_meta::db::StateRead;
use tcore_meta::op::Version;
use tcore_meta::{NodeId, TreeOp, TreeRead};
use tcore_space::body::{
    EditBody, FileEntry, FileRole, ItemManifest, ItemRefBody, Perm, SpaceKind,
};
use tcore_space::entry::{Entry, Kind};
use tcore_space::state::tree::{DIR, FILE, MAX_DEPTH, valid_name};
use tcore_space::state::{Applied, SpaceState};
use tcore_space::{ItemId, SpaceError, SpaceId, names};
use tcore_sync::Intent;

use super::folders::FolderProgress;
use super::local::{LocalSpace, Store};
use super::{Me, hex, space_error, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::{Profile, Running};
use crate::tree::{EntryKind, ListOptions};

/// Drive attribute of a folder whose content is a shared folder: the space id (16 bytes).
pub const SPACE_ATTR: &str = "tdrive.space";

const JOURNAL_AAD: &[u8] = b"tdrive/v1/space/link-journal";

/// Entries appended per log fetch.
const CHUNK: usize = 64;

/// What a share published for one drive node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Done {
    item: String,
    name: String,
    /// Parent item (hex), `""` = the folder's top level.
    parent: String,
    /// Files: the newest drive version carried over (hex file id).
    version: String,
    /// Files: its file id in the space (a re-encrypted small file gets a new one); the `base`
    /// of the next version.
    #[serde(default)]
    space_version: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ShareJournal {
    space: String,
    /// Drive node (hex) → what was published for it.
    done: BTreeMap<String, Done>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct UnshareJournal {
    /// Drive folder (hex) that receives the tree.
    node: String,
    /// Space item (hex) → drive node (hex), written completely (every version).
    done: BTreeMap<String, String>,
    /// Files being written: space item (hex) → (drive node (hex), versions written so far).
    #[serde(default)]
    partial: BTreeMap<String, (String, usize)>,
    /// Space items (hex) that were in the folder trash and are in the drive trash now.
    #[serde(default)]
    trashed: BTreeSet<String>,
}

/// One entry to append.
enum Op {
    Add(ItemManifest),
    Edit(EditBody),
    Trash(ItemRefBody),
}

impl Op {
    fn entry(&self, s: &SpaceState, me: &Me) -> Result<Entry, SpaceError> {
        match self {
            Self::Add(m) => s.encrypted(Kind::AddItem, &me.sk, me.device, m, &mut OsRandom),
            Self::Edit(e) => s.encrypted(Kind::EditItem, &me.sk, me.device, e, &mut OsRandom),
            Self::Trash(r) => s.encrypted(Kind::TrashItem, &me.sk, me.device, r, &mut OsRandom),
        }
    }
}

/// The journal after an op was appended.
enum After {
    Set(String, Done),
    Remove(String),
}

/// A drive node collected for sharing.
struct Collected {
    id: NodeId,
    parent: Option<NodeId>,
    name: String,
    modified_ms: Option<u64>,
    /// Files: every version, oldest first, the current one last. `None` for folders.
    versions: Option<Vec<Version>>,
}

fn space_of(v: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(v).ok()
}

fn node_of(s: &str) -> Option<NodeId> {
    unhex16(s).ok().map(NodeId)
}

fn new_id() -> AppResult<[u8; 16]> {
    random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))
}

fn ms(v: Option<u64>) -> Option<i64> {
    v.and_then(|m| i64::try_from(m).ok())
}

impl Profile {
    /// Moves the shared-folder revision ([`Self::shared_folders_changed`]).
    pub(crate) fn bump_shared_folders(&self) {
        self.inner.spaces_rev.send_modify(|v| *v += 1);
    }

    /// Waits until the shared-folder revision is greater than `after` and returns it (at once
    /// when it already is). It moves when the server pushes a shared-folder change or join
    /// request and after this profile's own shared-folder writes; apps loop it to refresh lists
    /// and to signal the File Provider / `DocumentsProvider`.
    ///
    /// # Errors
    ///
    /// [`AppError::Cancelled`] when the profile was shut down.
    pub async fn shared_folders_changed(&self, after: u64) -> AppResult<u64> {
        let mut rx = self.inner.spaces_rev.subscribe();
        loop {
            let v = *rx.borrow_and_update();
            if self.inner.closed.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(AppError::Cancelled);
            }
            if v > after {
                return Ok(v);
            }
            if rx.changed().await.is_err() {
                return Err(AppError::Cancelled);
            }
        }
    }

    /// A pending (outbox) change of the link of `node`: `Some(Some(space))` linked, `Some(None)`
    /// unlinked, `None` no pending change.
    #[allow(clippy::option_option, reason = "no change / unlinked / linked")]
    fn pending_link(r: &Running, node: NodeId) -> AppResult<Option<Option<[u8; 16]>>> {
        r.read(|c| -> AppResult<_> {
            for row in c.outbox_for(node)?.into_iter().rev() {
                if let TreeOp::SetMeta { node: n, key, value } = &row.op
                    && *n == node
                    && key == SPACE_ATTR
                {
                    return Ok(Some(value.as_deref().and_then(space_of)));
                }
            }
            Ok(None)
        })
    }

    /// The shared folder (space id, 32 hex) whose content the drive folder `node` shows, if any.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn drive_folder_space(&self, node: NodeId) -> AppResult<Option<String>> {
        let r = self.inner.running()?;
        if let Some(p) = Self::pending_link(&r, node)? {
            return Ok(p.map(|s| hex(&s)));
        }
        let v = r.read(|c| -> AppResult<_> {
            Ok(tcore_meta::db::SqlTree::new(c, None).meta(node)?.remove(SPACE_ATTR))
        })?;
        Ok(v.as_deref().and_then(space_of).map(|s| hex(&s)))
    }

    /// Every drive folder linked to a shared folder: (drive node, space id).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn drive_space_links(&self) -> AppResult<Vec<(NodeId, String)>> {
        let r = self.inner.running()?;
        let mut map: BTreeMap<NodeId, [u8; 16]> = r.read(|c| -> AppResult<_> {
            Ok(tcore_meta::db::SqlTree::new(c, None)
                .meta_by_key(SPACE_ATTR)?
                .into_iter()
                .filter_map(|(n, v)| space_of(&v).map(|s| (n, s)))
                .collect())
        })?;
        let pending: Vec<NodeId> = self
            .inner
            .space_links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        for node in pending {
            match Self::pending_link(&r, node)? {
                Some(Some(s)) => {
                    map.insert(node, s);
                }
                Some(None) => {
                    map.remove(&node);
                }
                None => {
                    // Confirmed (or dropped): the remote tree answers from now on.
                    self.inner
                        .space_links
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&node);
                }
            }
        }
        Ok(map.into_iter().map(|(n, s)| (n, hex(&s))).collect())
    }

    /// Refuses drive creates and moves into a linked folder: its content lives in the space.
    pub(crate) fn refuse_into_linked(&self, intent: &Intent) -> AppResult<()> {
        let parent = match intent {
            Intent::CreateFolder { parent, .. }
            | Intent::CreateFile { parent, .. }
            | Intent::Move { parent, .. } => *parent,
            // Out of the drive trash back into a folder that was shared meanwhile: it would be
            // a drive item nobody sees (the folder shows the shared folder's content).
            Intent::Restore { node } => match self.item(*node) {
                Ok(it) => it.parent,
                Err(_) => return Ok(()),
            },
            _ => return Ok(()),
        };
        if parent != NodeId::ROOT && self.drive_folder_space(parent)?.is_some() {
            return Err(AppError::Rejected(
                "shared folder: write through the shared folder calls".into(),
            ));
        }
        Ok(())
    }

    fn link_journal(&self, what: &str, id: &[u8]) -> AppResult<PathBuf> {
        let dir = self.directory().join("spaces").join("links");
        std::fs::create_dir_all(&dir)?;
        let h = tcore_crypto::hash::sha256(&[JOURNAL_AAD, what.as_bytes(), id]);
        Ok(dir.join(format!("{}.j", hex(&h[..16]))))
    }

    fn load_sealed<T: DeserializeOwned>(&self, path: &Path) -> Option<T> {
        let raw = std::fs::read(path).ok()?;
        let nonce: [u8; 24] = raw.get(..24)?.try_into().ok()?;
        let plain = self.journal_key().ok()?.open(&nonce, JOURNAL_AAD, &raw[24..]).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    fn save_sealed<T: Serialize>(&self, path: &Path, v: &T) -> AppResult<()> {
        let internal = |e: &dyn std::fmt::Display| AppError::Internal(e.to_string());
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(v).map_err(|e| internal(&e))?);
        let nonce: [u8; 24] = random_array(&mut OsRandom).map_err(|e| internal(&e))?;
        let ct = self.journal_key()?.seal(&nonce, JOURNAL_AAD, &plain).map_err(|e| internal(&e))?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, [nonce.to_vec(), ct].concat())?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Every version of a file, oldest first, the current one last.
    fn all_versions(r: &Running, node: NodeId) -> AppResult<Vec<Version>> {
        let head = Self::head_version(r, node)?;
        let mut v: Vec<Version> = r.read(|c| -> AppResult<_> {
            Ok(tcore_meta::db::SqlTree::new(c, None)
                .versions(node)?
                .into_iter()
                .map(|v| v.version)
                .collect())
        })?;
        v.retain(|x| x.id != head.id);
        v.push(head);
        Ok(v)
    }

    /// Appends `ops` in order, many per log fetch; `after(i)` runs once op `i` is stored.
    async fn space_append_ops(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
        ops: &[Op],
        mut after: impl FnMut(usize) -> AppResult<()>,
    ) -> AppResult<()> {
        let mut i = 0;
        let mut conflicts = 0;
        while i < ops.len() {
            let _one_writer = store.lock().await;
            let (mut state, local) = self.space_pull_locked(store, space, me, cancel).await?;
            if let Some(why) = local.blocked {
                return Err(AppError::Rejected(format!("shared folder blocked: {why}")));
            }
            if local.gone {
                return Err(AppError::NotFound);
            }
            let end = (i + CHUNK).min(ops.len());
            while i < end {
                let entry = ops[i].entry(&state, me).map_err(space_error)?;
                let pins = store.pins()?;
                if let Applied::Ignored(e) =
                    state.check(&entry, &me.id, &pins).map_err(space_error)?
                {
                    // To the trash, but it is not shown any more (below a folder trashed just
                    // before, or purged): done. Refusing it would stop the share for good, as
                    // the journal would ask for the same entry at every retry.
                    if matches!(ops[i], Op::Trash(_)) {
                        after(i)?;
                        i += 1;
                        continue;
                    }
                    return Err(space_error(e));
                }
                match self.inner.api.append_space_entry(space, &entry.encode(), cancel).await {
                    Ok(_) => {
                        let mut pins = pins;
                        state.apply(&entry, &me.id, &mut pins).map_err(space_error)?;
                        store.append_entry(space, &entry)?;
                        store.save_pins(&pins)?;
                        after(i)?;
                        i += 1;
                    }
                    Err(e) if is_log_conflict(&e) => {
                        conflicts += 1;
                        if conflicts > 12 {
                            return Err(AppError::Rejected(
                                "the shared folder changed too often; try again".into(),
                            ));
                        }
                        break; // fetch the newer entries, then go on
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if !ops.is_empty() {
            self.bump_shared_folders();
        }
        Ok(())
    }

    /// A new, empty shared folder owned by this account.
    async fn new_folder_space(
        &self,
        store: &Store,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<SpaceId> {
        let space: SpaceId = new_id()?;
        let (mut state, genesis) =
            SpaceState::genesis_of(space, SpaceKind::Folder, &me.sk, me.device, &mut OsRandom)
                .map_err(space_error)?;
        let mut pins = store.pins()?;
        state.apply(&genesis, &me.id, &mut pins).map_err(space_error)?;
        self.inner.api.create_space(&genesis.encode(), cancel).await?;
        let mut local = LocalSpace::new(me.account, me.sk.public_key().0);
        local.kind = Some("folder".into());
        store.save_local(&space, &local)?;
        store.append_entry(&space, &genesis)?;
        store.save_pins(&pins)?;
        Ok(space)
    }

    /// Shares an existing drive folder (owner). The folder stays where it is, under its name;
    /// its content becomes the shared folder's tree (segments hard-linked, small files
    /// re-encrypted, every version carried into the history), the drive children are removed
    /// without going through the trash, and the folder carries `SPACE_ATTR`. Calling it again
    /// after an interruption continues; a folder already shared returns its shared folder.
    /// Returns the shared folder's id.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] when the storage is not set up or a file is still uploading,
    /// storage and network errors.
    pub async fn share_drive_folder(
        &self,
        folder: NodeId,
        title: &str,
        limit_bytes: u64,
    ) -> AppResult<String> {
        self.ensure_writable()?;
        let top = self.item(folder)?;
        if top.kind != EntryKind::Folder || folder == NodeId::ROOT {
            return Err(AppError::InvalidInput("not a folder".into()));
        }
        if let Some(id) = self.drive_folder_space(folder)? {
            return Ok(id);
        }
        self.wait_space_storage().await?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let jpath = self.link_journal("share", &folder.0)?;
        let mut j: ShareJournal = self.load_sealed(&jpath).unwrap_or_default();
        let resumed = unhex16(&j.space).ok().filter(|s| {
            matches!(self.space_state(&store, s, &me),
                Ok((st, l)) if st.is_owner() && !st.closed() && !l.gone && l.blocked.is_none()
                    && st.kind() == SpaceKind::Folder)
        });
        let space = if let Some(s) = resumed {
            s
        } else {
            j = ShareJournal::default();
            let s = self.new_folder_space(&store, &me, &cancel).await?;
            j.space = hex(&s);
            self.save_sealed(&jpath, &j)?;
            self.set_shared_album_info(&j.space, title, limit_bytes).await?;
            s
        };
        // Passes until a pass finds nothing new (the owner may work in the folder meanwhile).
        // Linking removes the drive children for good, so a folder is linked only right after
        // a pass that found everything published: what a pass has not carried over would be
        // lost. The head is signed in between (a round trip), hence the
        // last pass after it; a pass that finds nothing does not touch the network.
        let mut settled = false;
        for _ in 0..8 {
            if self.share_pass(folder, &space, &store, &me, &cancel, &mut j, &jpath).await? > 0 {
                continue;
            }
            self.space_sign_head(&store, &space, &me, &cancel).await?;
            if self.share_pass(folder, &space, &store, &me, &cancel, &mut j, &jpath).await? == 0 {
                settled = true;
                break;
            }
        }
        if !settled {
            // The journal stays: the next call continues from here.
            return Err(AppError::Rejected(
                "the folder keeps changing; try again when it is quiet".into(),
            ));
        }
        // Link the folder and remove its drive children in one batch: nothing stays in the
        // trash, the content is the space's (its segments are hard links of their own).
        let children = self.list(folder, ListOptions::default())?.entries;
        let mut intents = vec![Intent::SetMeta {
            node: folder,
            key: SPACE_ATTR.into(),
            value: Some(space.to_vec()),
        }];
        for c in &children {
            intents.push(Intent::Trash { node: c.id });
            intents.push(Intent::Delete { node: c.id });
        }
        self.inner
            .space_links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(folder, Some(space));
        let r = self.inner.running()?;
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(&r).await;
        self.inner.bump();
        if let Some(Err(reason)) = results.into_iter().next() {
            return Err(AppError::rejected(reason));
        }
        // The head after the last pass (entries a late pass appended).
        let _ = self.space_sign_head(&store, &space, &me, &cancel).await;
        let _ = std::fs::remove_file(&jpath);
        self.bump_shared_folders();
        Ok(hex(&space))
    }

    /// Redirects drive items found inside a linked folder into its shared folder (owner).
    /// A device of the owner that has not synced the link yet still accepts
    /// drive creates and moves into the folder (only synced devices refuse them), and a file
    /// another device created in the instant of the link stays behind as a drive child. Such
    /// items would sit unseen in a folder that shows the shared folder's content. Every owner
    /// device that sees them publishes them into the shared folder (top level; a taken name is
    /// shown with a number) and then removes them from the drive, as the share itself does.
    /// Resumable (a sealed journal per folder); a folder that is still uploading, blocked or not
    /// this account's is left for the next call. Returns how many items were redirected.
    ///
    /// # Errors
    ///
    /// Database failures; per-folder failures are skipped.
    pub async fn redirect_stray_drive_items(&self) -> AppResult<usize> {
        if self.inner.viewer() || self.ensure_writable().is_err() {
            return Ok(0);
        }
        let mut moved = 0;
        for (folder, id) in self.drive_space_links()? {
            if self.list(folder, ListOptions::default()).map_or(true, |l| l.entries.is_empty()) {
                continue;
            }
            // A folder that fails (uploading, offline, blocked) is retried at the next call.
            if let Ok(n) = self.redirect_strays_of(folder, &id).await {
                moved += n;
            }
        }
        Ok(moved)
    }

    /// Tests: what a device of the owner that has not synced the link yet does — a drive create
    /// into the folder, which a synced device refuses ([`Self::refuse_into_linked`]).
    ///
    /// # Errors
    ///
    /// Local file failures, [`AppError::Rejected`].
    #[cfg(feature = "test-util")]
    pub async fn import_unsynced_for_tests(
        &self,
        parent: NodeId,
        source: &Path,
    ) -> AppResult<NodeId> {
        let name = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| AppError::InvalidInput("file name".into()))?;
        let (content, modified_ms, staged) =
            self.content_for(source, crate::SourceRule::Any).await?;
        let digest = Some(content.digest());
        let r = self.inner.running()?;
        let intent = Intent::CreateFile { parent, name, content, modified_ms, digest };
        let mut results = r.driver.submit(vec![intent], &r.cancel).await?;
        drop(staged);
        self.refresh(&r).await;
        self.inner.bump();
        match results.pop() {
            Some(Ok(a)) => Ok(a.node),
            Some(Err(reason)) => Err(AppError::rejected(reason)),
            None => Err(AppError::Internal("no result".into())),
        }
    }

    async fn redirect_strays_of(&self, folder: NodeId, id: &str) -> AppResult<usize> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let (st, local) = self.space_state(&store, &space, &me)?;
        if !st.is_owner() || st.closed() || local.gone || local.blocked.is_some() {
            return Ok(0);
        }
        if st.kind() != SpaceKind::Folder {
            return Ok(0);
        }
        let cancel = CancelToken::new();
        let jpath = self.link_journal("strays", &folder.0)?;
        let mut j: ShareJournal = self.load_sealed(&jpath).unwrap_or_default();
        if j.space != id {
            j = ShareJournal { space: id.to_owned(), done: BTreeMap::new() };
        }
        // Items redirected before are gone from the drive: forget them (the pass would put an
        // item it no longer finds into the shared folder's trash).
        j.done.retain(|k, _| node_of(k).is_some_and(|n| self.item(n).is_ok()));
        self.share_pass(folder, &space, &store, &me, &cancel, &mut j, &jpath).await?;
        // Remove from the drive only what was published, and only while the folder is still
        // linked to this shared folder (a stop that unlinked it meanwhile owns the children).
        if self.drive_folder_space(folder)?.as_deref() != Some(id) {
            return Ok(0);
        }
        let published: BTreeSet<String> = j.done.keys().cloned().collect();
        let children: Vec<NodeId> = self
            .list(folder, ListOptions::default())?
            .entries
            .into_iter()
            .map(|e| e.id)
            .filter(|n| published.contains(&hex(&n.0)))
            .collect();
        if children.is_empty() {
            let _ = std::fs::remove_file(&jpath);
            return Ok(0);
        }
        let intents: Vec<Intent> = children
            .iter()
            .flat_map(|n| [Intent::Trash { node: *n }, Intent::Delete { node: *n }])
            .collect();
        let r = self.inner.running()?;
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(&r).await;
        self.inner.bump();
        if let Some(Err(reason)) = results.into_iter().find(Result::is_err) {
            return Err(AppError::rejected(reason));
        }
        let _ = self.space_sign_head(&store, &space, &me, &cancel).await;
        let _ = std::fs::remove_file(&jpath);
        self.bump_shared_folders();
        Ok(children.len())
    }

    /// One publishing pass: what is new or changed in the drive folder since the journal goes
    /// into the space; returns how many entries it appended.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn share_pass(
        &self,
        folder: NodeId,
        space: &SpaceId,
        store: &Store,
        me: &Me,
        cancel: &CancelToken,
        j: &mut ShareJournal,
        jpath: &Path,
    ) -> AppResult<usize> {
        let r = self.inner.running()?;
        // Collect the tree first (parents before children): a file still uploading stops it.
        let mut nodes: Vec<Collected> = Vec::new();
        let mut queue = vec![(folder, 0usize)];
        let mut next = 0;
        while next < queue.len() {
            let (node, depth) = queue[next];
            next += 1;
            if depth >= MAX_DEPTH {
                return Err(AppError::Rejected("the folder is nested too deeply to share".into()));
            }
            for e in self.list(node, ListOptions::default())?.entries {
                if !valid_name(&e.name) {
                    return Err(AppError::Rejected(format!("a name cannot be shared: {}", e.name)));
                }
                let parent = (node != folder).then_some(node);
                let versions = match e.kind {
                    EntryKind::Folder => {
                        // A folder inside that is shared itself: publishing it would put an
                        // empty folder into this share and delete the drive folder that holds
                        // the other share in place.
                        if self.drive_folder_space(e.id)?.is_some() {
                            return Err(AppError::Rejected(format!(
                                "the folder contains a shared folder: {}",
                                e.name
                            )));
                        }
                        queue.push((e.id, depth + 1));
                        None
                    }
                    EntryKind::File => {
                        if e.uploading {
                            return Err(AppError::Rejected(
                                "a file is still uploading; try again".into(),
                            ));
                        }
                        Some(Self::all_versions(&r, e.id)?)
                    }
                };
                nodes.push(Collected {
                    id: e.id,
                    parent,
                    name: e.name,
                    modified_ms: e.modified_ms,
                    versions,
                });
            }
        }
        let (st, _) = self.space_state(store, space, me)?;
        let dir = names::folder(space);
        let mut item_of: BTreeMap<NodeId, String> =
            j.done.iter().filter_map(|(k, d)| node_of(k).map(|n| (n, d.item.clone()))).collect();
        let mut ops: Vec<(Op, After)> = Vec::new();
        let mut seen = BTreeSet::new();
        for n in nodes {
            let key = hex(&n.id.0);
            seen.insert(key.clone());
            let parent_hex = match n.parent {
                Some(p) => item_of
                    .get(&p)
                    .cloned()
                    .ok_or_else(|| AppError::Internal("a parent was not published first".into()))?,
                None => String::new(),
            };
            let prev = j.done.get(&key).cloned();
            let item_hex = prev.as_ref().map_or(hex(&new_id()?), |d| d.item.clone());
            let item = unhex16(&item_hex)?;
            item_of.insert(n.id, item_hex.clone());
            let mut done = Done {
                item: item_hex.clone(),
                name: n.name.clone(),
                parent: parent_hex.clone(),
                version: prev.as_ref().map(|d| d.version.clone()).unwrap_or_default(),
                space_version: prev.as_ref().map(|d| d.space_version.clone()).unwrap_or_default(),
            };
            // New items, renames and moves.
            match &prev {
                None if n.versions.is_none() => {
                    ops.push((
                        Op::Add(ItemManifest {
                            item,
                            kind: DIR.into(),
                            name: Some(n.name.clone()),
                            parent: (!parent_hex.is_empty()).then(|| parent_hex.clone()),
                            modified_ms: ms(n.modified_ms),
                            ..ItemManifest::default()
                        }),
                        After::Set(key.clone(), done.clone()),
                    ));
                }
                None => {}
                Some(d) if d.name != n.name || d.parent != parent_hex => {
                    let e = EditBody {
                        item,
                        name: (d.name != n.name).then(|| n.name.clone()),
                        parent: (d.parent != parent_hex).then(|| parent_hex.clone()),
                        ..EditBody::default()
                    };
                    ops.push((Op::Edit(e), After::Set(key.clone(), done.clone())));
                }
                Some(_) => {}
            }
            // File versions not carried over yet, oldest first.
            let Some(versions) = n.versions else { continue };
            let start = if done.version.is_empty() {
                0
            } else {
                versions
                    .iter()
                    .position(|v| hex(&v.id.0) == done.version)
                    .map_or(versions.len().saturating_sub(1), |p| p + 1)
            };
            let last = versions.len().saturating_sub(1);
            for (k, v) in versions.iter().enumerate().skip(start) {
                let f = match self
                    .space_file(&r, &st, &dir, &item, FileRole::Original, v, None)
                    .await
                {
                    Ok(Some(f)) => f,
                    Ok(None) => {
                        return Err(AppError::Rejected(
                            "a file is still uploading; try again".into(),
                        ));
                    }
                    // An old version whose content is gone (pruned) is left out.
                    Err(AppError::NotFound) if k < last => continue,
                    Err(e) => return Err(e),
                };
                let fid = hex(&v.id.0);
                let space_fid = hex(&f.file_id);
                let op = if prev.is_none() && done.version.is_empty() {
                    Op::Add(ItemManifest {
                        item,
                        kind: FILE.into(),
                        name: Some(n.name.clone()),
                        parent: (!parent_hex.is_empty()).then(|| parent_hex.clone()),
                        files: vec![f],
                        modified_ms: ms(n.modified_ms).filter(|_| k == last),
                        ..ItemManifest::default()
                    })
                } else {
                    Op::Edit(EditBody {
                        item,
                        files: vec![f],
                        base: Some(done.space_version.clone()),
                        modified_ms: ms(n.modified_ms).filter(|_| k == last),
                        ..EditBody::default()
                    })
                };
                done.version = fid;
                done.space_version = space_fid;
                ops.push((op, After::Set(key.clone(), done.clone())));
            }
        }
        // Removed from the drive folder since an earlier pass: to the space's trash.
        for (key, d) in &j.done {
            if !seen.contains(key) {
                ops.push((
                    Op::Trash(ItemRefBody { item: unhex16(&d.item)? }),
                    After::Remove(key.clone()),
                ));
            }
        }
        let count = ops.len();
        let (entries, afters): (Vec<Op>, Vec<After>) = ops.into_iter().unzip();
        let mut afters: Vec<Option<After>> = afters.into_iter().map(Some).collect();
        self.space_append_ops(store, space, me, cancel, &entries, |i| {
            match afters[i].take() {
                Some(After::Set(k, d)) => {
                    j.done.insert(k, d);
                }
                Some(After::Remove(k)) => {
                    j.done.remove(&k);
                }
                None => {}
            }
            self.save_sealed(jpath, &*j)
        })
        .await?;
        Ok(count)
    }

    /// A free name for a new item in a drive folder (`name`, `name (2)`, …).
    fn free_drive_name(&self, parent: NodeId, name: &str) -> AppResult<String> {
        let taken: BTreeSet<String> = self
            .list(parent, ListOptions::default())?
            .entries
            .into_iter()
            .map(|e| tcore_meta::name::key(&e.name))
            .collect();
        // The drive's own name key (NFC + lower case): a composed and a decomposed accent are
        // one name in the drive though two in a shared folder.
        if !taken.contains(&tcore_meta::name::key(name)) {
            return Ok(name.to_owned());
        }
        let (stem, ext) = match name.rfind('.') {
            Some(i) if i > 0 => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        for k in 2..1000 {
            let n = format!("{stem} ({k}){ext}");
            if !taken.contains(&tcore_meta::name::key(&n)) {
                return Ok(n);
            }
        }
        Err(AppError::Rejected("no free name".into()))
    }

    /// Stops sharing a folder (owner): its current tree becomes normal drive items again under
    /// the drive folder it is linked to (a new folder named after the title in the root when
    /// that folder is gone), the link is removed and the shared folder is deleted for everyone.
    /// Calling it again after an interruption continues. Returns the drive folder.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] for a member, network, storage and local file errors.
    #[allow(clippy::too_many_lines)]
    pub async fn unshare_shared_folder(
        &self,
        id: &str,
        progress: Option<FolderProgress>,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (_, state, local) = self.folder_pull(&space, &me, &cancel).await?;
        if !state.is_owner() {
            return Err(AppError::Rejected("only the owner can stop sharing".into()));
        }
        // Freeze first: every member becomes read-only (the server refuses their writes from
        // that log position on, every device ignores them), so the tree copied below is all
        // the folder will ever hold. Without it a file or a version a member wrote while the
        // copy ran was acknowledged and then deleted with the space. An
        // interrupted stop leaves the members read-only; calling it again continues.
        // (The owner's upkeep first: it takes members whose account is gone out of the log, for
        // whom the server would refuse a permission change.)
        let state = {
            let store = self.space_store()?;
            let _ = self.space_owner_sync(&store, &space, &me, &cancel).await;
            self.space_state(&store, &space, &me).map_or(state, |(s, _)| s)
        };
        let editors: Vec<[u8; 16]> = state
            .members()
            .iter()
            .filter(|(a, m)| m.active && **a != state.owner() && m.perm == Perm::Edit)
            .map(|(a, _)| *a)
            .collect();
        for account in &editors {
            self.set_shared_folder_permission(
                id,
                &hex(account),
                super::folders::SharedFolderPermission::Read,
            )
            .await?;
        }
        let (state, local) = if editors.is_empty() {
            (state, local)
        } else {
            let (_, st, l) = self.folder_pull(&space, &me, &cancel).await?;
            (st, l)
        };
        let title = super::summary(&state, &local, 0, 0).title;
        let jpath = self.link_journal("unshare", &space)?;
        let mut j: UnshareJournal = self.load_sealed(&jpath).unwrap_or_default();
        let exists = |n: NodeId| self.list(n, ListOptions::default()).is_ok();
        let linked: Vec<NodeId> = self
            .drive_space_links()?
            .into_iter()
            .filter(|(_, s)| s == id)
            .map(|(n, _)| n)
            .collect();
        let found = node_of(&j.node)
            .filter(|n| exists(*n))
            .or_else(|| linked.iter().copied().find(|n| exists(*n)));
        let target = if let Some(n) = found {
            n
        } else {
            let base = if title.trim().is_empty() { "Shared folder" } else { title.trim() };
            let name = self.free_drive_name(NodeId::ROOT, base)?;
            j.done.clear();
            self.create_folder(NodeId::ROOT, &name).await?
        };
        j.node = hex(&target.0);
        self.save_sealed(&jpath, &j)?;
        // Unlink first: the folder takes normal drive items from here on.
        for n in linked {
            self.inner.space_links.lock().unwrap_or_else(PoisonError::into_inner).insert(n, None);
            self.submit_one(Intent::SetMeta { node: n, key: SPACE_ATTR.into(), value: None })
                .await?;
        }
        // The whole folder comes back, not only what it shows: every file
        // with its versions (oldest first, each a drive version of one drive file) and what is in
        // the folder trash (written back, then moved to the drive trash, where it can be
        // restored). Walked on the verified state frozen above: members are read-only now.
        let items = state.items();
        let mut kids: BTreeMap<Option<ItemId>, Vec<ItemId>> = BTreeMap::new();
        for id in items.keys() {
            kids.entry(state.parent_of(id)).or_default().push(*id);
        }
        for list in kids.values_mut() {
            // The earlier item keeps the name, as the folder showed it.
            list.sort_by_key(|i| (items.get(i).map_or(0, |it| it.placed_seq), *i));
        }
        let versions_of = |it: &tcore_space::state::Item| -> Vec<(FileEntry, Option<i64>)> {
            let mut v: Vec<(FileEntry, Option<i64>)> = it
                .history
                .iter()
                .zip(it.history_by.iter().map(|(_, m)| *m).chain(std::iter::repeat(None)))
                .filter(|(f, _)| f.role == FileRole::Original)
                .map(|(f, m)| (f.clone(), m))
                .collect();
            if let Some(f) = it.manifest.files.iter().find(|f| f.role == FileRole::Original) {
                v.push((f.clone(), it.manifest.modified_ms));
            }
            v
        };
        let total: u64 = items
            .values()
            .filter(|it| it.manifest.kind == FILE)
            .flat_map(|it| versions_of(it).into_iter().map(|(f, _)| f.size))
            .sum();
        let mut done_bytes = 0u64;
        let tmp_dir = self.directory().join("spaces").join("unshare");
        std::fs::create_dir_all(&tmp_dir)?;
        let mut depth_of: BTreeMap<ItemId, (usize, NodeId)> = BTreeMap::new();
        let mut queue: Vec<(Option<ItemId>, NodeId, usize)> = vec![(None, target, 0)];
        let mut next = 0;
        while next < queue.len() {
            let (parent_item, node, depth) = queue[next];
            next += 1;
            for item in kids.get(&parent_item).cloned().unwrap_or_default() {
                let Some(it) = items.get(&item) else { continue };
                let key = hex(&item);
                let name = it.manifest.name.clone().unwrap_or_else(|| "Untitled".into());
                let is_dir = it.manifest.kind == DIR;
                let versions = if is_dir { vec![] } else { versions_of(it) };
                if let Some(n) = j.done.get(&key).and_then(|n| node_of(n)) {
                    depth_of.insert(item, (depth, n));
                    if is_dir {
                        queue.push((Some(item), n, depth + 1));
                    } else {
                        done_bytes += versions.iter().map(|(f, _)| f.size).sum::<u64>();
                    }
                    continue;
                }
                let made = if is_dir {
                    let fresh = self.free_drive_name(node, &name)?;
                    let n = self.create_folder(node, &fresh).await?;
                    queue.push((Some(item), n, depth + 1));
                    n
                } else {
                    let (mut made, mut written) = j
                        .partial
                        .get(&key)
                        .and_then(|(n, k)| node_of(n).map(|n| (Some(n), *k)))
                        .unwrap_or((None, 0));
                    let last = versions.len().saturating_sub(1);
                    for (k, (f, modified)) in versions.iter().enumerate() {
                        if k < written {
                            done_bytes += f.size;
                            continue;
                        }
                        let tmp = tmp_dir.join(&key);
                        let base = done_bytes;
                        let p = progress.clone().map(|p| {
                            Arc::new(move |d: u64, _t: u64| p(base + d, total)) as FolderProgress
                        });
                        let got = self
                            .shared_folder_download(
                                id,
                                &key,
                                Some(&hex(&f.file_id)),
                                &tmp.to_string_lossy(),
                                p,
                            )
                            .await;
                        match got {
                            Ok(_) => {}
                            // An old version that cannot be read any more is left out; the
                            // current one must come back.
                            Err(AppError::NotFound | AppError::Integrity(_)) if k < last => {
                                done_bytes += f.size;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                        if let Some(m) = modified.and_then(|m| u64::try_from(m).ok())
                            && let Ok(fh) = std::fs::File::options().write(true).open(&tmp)
                        {
                            let _ = fh.set_modified(
                                std::time::UNIX_EPOCH + std::time::Duration::from_millis(m),
                            );
                        }
                        let r = match made {
                            None => {
                                let fresh = self.free_drive_name(node, &name)?;
                                self.import_file(node, &tmp, Some(&fresh)).await.map(Some)
                            }
                            Some(n) => self.update_file(n, &tmp).await.map(|()| Some(n)),
                        };
                        let _ = std::fs::remove_file(&tmp);
                        made = r?;
                        written = k + 1;
                        if let Some(n) = made {
                            j.partial.insert(key.clone(), (hex(&n.0), written));
                            self.save_sealed(&jpath, &j)?;
                        }
                        done_bytes += f.size;
                        if let Some(p) = &progress {
                            p(done_bytes, total);
                        }
                    }
                    made.ok_or_else(|| {
                        AppError::Integrity("a file has no readable version".into())
                    })?
                };
                depth_of.insert(item, (depth, made));
                j.partial.remove(&key);
                j.done.insert(key, hex(&made.0));
                self.save_sealed(&jpath, &j)?;
            }
        }
        // The folder trash into the drive trash, deepest first (a folder trashed after an item
        // inside it was trashed on its own, as in the shared folder).
        let mut trashed: Vec<(usize, ItemId, NodeId)> = state
            .trashed()
            .into_iter()
            .filter_map(|i| depth_of.get(&i).map(|(d, n)| (*d, i, *n)))
            .collect();
        trashed.sort_by_key(|t| std::cmp::Reverse(t.0));
        for (_, item, node) in trashed {
            let key = hex(&item);
            if j.trashed.contains(&key) {
                continue;
            }
            self.trash(node).await?;
            j.trashed.insert(key);
            self.save_sealed(&jpath, &j)?;
        }
        self.delete_space_for_good(id).await?;
        let _ = std::fs::remove_file(&jpath);
        self.bump_shared_folders();
        Ok(target)
    }
}
