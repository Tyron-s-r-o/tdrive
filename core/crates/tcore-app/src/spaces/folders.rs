// SPDX-License-Identifier: Apache-2.0
//! Shared folders of tDrive (`docs/format/shared-folders.md`): a space of kind
//! `folder` in the same machinery as shared albums — invites, the owner's Allow, safety codes,
//! the verified log, removal with a new key — with a folder tree in the log, per-member
//! permissions, versions with a base (conflict copies) and a change feed for the File Provider.
//!
//! Content moves through [`super::folders_io`]: members upload segment by segment into the
//! inbox through the server, the owner writes its own box directly; every download is checked
//! against the signed manifest before its plaintext is kept.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tcore_api::CancelToken;
use tcore_crypto::OsRandom;
use tcore_crypto::rng::random_array;
use tcore_space::body::{
    EditBody, FileEntry, FileRole, ItemManifest, ItemRefBody, Perm, SpaceKind,
};
use tcore_space::entry::Kind;
use tcore_space::state::tree::{DIR, FILE, valid_name};
use tcore_space::state::{Item, SpaceState};
use tcore_space::{SpaceId, names};

use super::folders_io::{CheckedFolderWrite, FolderSource};
use super::local::{LocalSpace, Store};
use super::{Me, SharedAlbumStatus, SharedInvite, hex, space_error, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// Progress of a transfer: bytes done of the total.
pub type FolderProgress = Arc<dyn Fn(u64, u64) + Send + Sync>;

/// A member's permission in a shared folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedFolderPermission {
    /// May read only.
    Read,
    /// May create, change, move and delete.
    Edit,
}

impl From<Perm> for SharedFolderPermission {
    fn from(p: Perm) -> Self {
        match p {
            Perm::Read => Self::Read,
            Perm::Edit => Self::Edit,
        }
    }
}

impl From<SharedFolderPermission> for Perm {
    fn from(p: SharedFolderPermission) -> Self {
        match p {
            SharedFolderPermission::Read => Self::Read,
            SharedFolderPermission::Edit => Self::Edit,
        }
    }
}

/// One shared folder as the apps list it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolder {
    /// Id (32 hex).
    pub id: String,
    /// Title.
    pub title: String,
    /// This account owns it.
    pub is_owner: bool,
    /// Owner account (32 hex).
    pub owner: String,
    /// Owner's e-mail, `""` if unknown.
    pub owner_email: String,
    /// This account's permission.
    pub my_permission: SharedFolderPermission,
    /// Status (as albums).
    pub status: SharedAlbumStatus,
    /// Active members, owner included.
    pub member_count: u64,
    /// Files shown (not in the trash).
    pub file_count: u64,
    /// Bytes of the files shown (current versions).
    pub total_bytes: u64,
    /// Members' limit in bytes (history and trash count).
    pub limit_bytes: u64,
    /// Members' bytes so far.
    pub used_bytes: u64,
    /// Owner: join requests waiting.
    pub pending_joins: u32,
    /// Head of the verified log (the change feed's anchor).
    pub head_seq: u64,
}

/// One file or folder of a shared folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderEntry {
    /// Item id (32 hex).
    pub id: String,
    /// Parent folder item, `None` = the shared folder's root.
    pub parent: Option<String>,
    /// Display name (two items with one name are told apart, D7).
    pub name: String,
    /// A folder.
    pub is_dir: bool,
    /// Size of the current version (0 for folders).
    pub size: u64,
    /// Modification time of the content (Unix ms).
    pub modified_ms: Option<i64>,
    /// File id of the current version (32 hex), `""` for folders.
    pub version: String,
    /// Who added it (32 hex).
    pub added_by: String,
    /// Who changed it last (32 hex).
    pub edited_by: Option<String>,
    /// This account added it.
    pub mine: bool,
    /// In the folder trash (itself).
    pub trashed: bool,
    /// Log position of its last change.
    pub changed_seq: u64,
}

/// What changed after an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderChanges {
    /// The new anchor (head of the log).
    pub anchor: u64,
    /// Items shown and changed.
    pub updated: Vec<SharedFolderEntry>,
    /// Items no longer shown (trashed, below a trashed folder, purged).
    pub deleted: Vec<String>,
}

/// One version of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderVersion {
    /// File id (32 hex).
    pub version: String,
    /// Size.
    pub size: u64,
    /// Modification time.
    pub modified_ms: Option<i64>,
    /// Writer (32 hex).
    pub by: String,
    /// The current version.
    pub current: bool,
}

/// What a write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderWrite {
    /// The item written (the conflict copy's when `conflict`).
    pub item: String,
    /// The new version.
    pub version: String,
    /// Someone else changed the file first: written as a conflict copy next to it.
    pub conflict: bool,
}

/// A member of a shared folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderMember {
    /// Account (32 hex).
    pub account: String,
    /// E-mail.
    pub email: String,
    /// The owner.
    pub is_owner: bool,
    /// This account.
    pub is_me: bool,
    /// Permission.
    pub permission: SharedFolderPermission,
    /// 60-digit safety code (empty for oneself).
    pub safety_code: String,
    /// The code was compared.
    pub verified: bool,
}

/// The error of a write by a read-only member; apps show "You can only view this folder".
pub(crate) fn read_only() -> AppError {
    AppError::Rejected("read_only: you can only view this folder".into())
}

/// Turns the verifier's and the server's read-only refusals into [`read_only`].
pub(crate) fn map_ro(e: AppError) -> AppError {
    match e {
        AppError::Internal(m) | AppError::Rejected(m)
            if m.contains("read_only") || m.contains("read only") =>
        {
            read_only()
        }
        e => e,
    }
}

/// `"<stem> (conflict – <writer>)<.ext>"` (D6), shortened to a valid name.
#[must_use]
pub fn conflict_name(name: &str, writer: &str) -> String {
    // At most 64 bytes of the writer's name (an address may hold wider characters).
    let mut short = String::new();
    for c in writer.chars().filter(|c| *c != '/' && *c != '\0') {
        if short.len() + c.len_utf8() > 64 {
            break;
        }
        short.push(c);
    }
    let writer = short;
    let tail = format!(" (conflict – {writer})");
    // An "extension" too long to keep beside the tail is not treated as one: the result must
    // be a valid name, or the conflict copy could not be written at all.
    let split = name.rfind('.').filter(|&i| i > 0 && name.len() - i + tail.len() < 255);
    let (stem, ext) = split.map_or((name, ""), |i| (&name[..i], &name[i..]));
    let room = 255usize.saturating_sub(tail.len() + ext.len());
    let mut cut = String::new();
    for c in stem.chars() {
        if cut.len() + c.len_utf8() > room {
            break;
        }
        cut.push(c);
    }
    format!("{cut}{tail}{ext}")
}

/// A name as the apps hand it over, with control characters (line breaks, tabs: macOS's
/// `Icon\r` is a real file name) replaced by `_`, as the drive stores names
/// (`tcore_meta::name::sanitize`). Item names never hold control characters
/// (`tcore_space::state::tree::valid_name`); everything else invalid stays an error.
fn clean_name(name: &str) -> String {
    name.chars().map(|c| if c.is_control() && c != '\0' { '_' } else { c }).collect()
}

fn original(it: &Item) -> Option<&FileEntry> {
    it.manifest.files.iter().find(|f| f.role == FileRole::Original)
}

fn entry_of(me: &[u8; 16], id: &[u8; 16], it: &Item, name: String) -> SharedFolderEntry {
    let file = original(it);
    SharedFolderEntry {
        id: hex(id),
        parent: it.manifest.parent.clone().filter(|p| !p.is_empty()),
        name,
        is_dir: it.manifest.kind == DIR,
        size: file.map_or(0, |f| f.size),
        modified_ms: it.manifest.modified_ms,
        version: file.map(|f| hex(&f.file_id)).unwrap_or_default(),
        added_by: hex(&it.added_by),
        edited_by: it.edited_by.map(|e| hex(&e)),
        mine: it.added_by == *me,
        trashed: it.trashed,
        changed_seq: it.changed_seq,
    }
}

fn parent_arg(parent: Option<&str>) -> AppResult<Option<[u8; 16]>> {
    match parent {
        None | Some("") => Ok(None),
        Some(p) => unhex16(p).map(Some),
    }
}

/// A folder of the tree that may receive an item.
fn check_parent(state: &SpaceState, parent: Option<&[u8; 16]>) -> AppResult<()> {
    let Some(p) = parent else { return Ok(()) };
    let it = state.items().get(p).ok_or(AppError::NotFound)?;
    if it.manifest.kind != DIR || state.is_hidden(p) {
        return Err(AppError::InvalidInput("parent".into()));
    }
    Ok(())
}

fn ensure_edit(state: &SpaceState) -> AppResult<()> {
    if state.my_perm() == Perm::Read {
        return Err(read_only());
    }
    Ok(())
}

fn new_id() -> AppResult<[u8; 16]> {
    random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))
}

pub(crate) fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0)
}

impl Profile {
    /// Syncs a folder and checks it is one and not blocked.
    pub(crate) async fn folder_pull(
        &self,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<(Store, SpaceState, LocalSpace)> {
        let store = self.space_store()?;
        let (state, local) = self.space_pull(&store, space, me, cancel).await?;
        if let Some(why) = &local.blocked {
            return Err(AppError::Rejected(format!("shared folder blocked: {why}")));
        }
        if local.gone || state.removed() {
            return Err(AppError::NotFound);
        }
        if state.kind() != SpaceKind::Folder {
            return Err(AppError::NotFound);
        }
        Ok((store, state, local))
    }

    /// The state for a read (list, entry, changes, trash, versions, download): synced, or — for
    /// the owner when our server is unreachable — the state this device already verified, so the
    /// owner can read its own folder from its own box like the rest of its drive.
    /// Members always need the server.
    pub(crate) async fn folder_read_state(
        &self,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<SpaceState> {
        match self.folder_pull(space, me, cancel).await {
            Ok((_, state, _)) => Ok(state),
            Err(AppError::Offline) => {
                let store = self.space_store()?;
                match self.space_state(&store, space, me) {
                    Ok((s, l))
                        if s.is_owner()
                            && s.kind() == SpaceKind::Folder
                            && l.blocked.is_none()
                            && !l.gone =>
                    {
                        Ok(s)
                    }
                    _ => Err(AppError::Offline),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Every shared folder of this account (owned, joined, pending), after syncing each.
    ///
    /// # Errors
    ///
    /// Network and server errors (a folder that fails is reported in its status).
    pub async fn shared_folders(&self) -> AppResult<Vec<SharedFolder>> {
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let list = self.inner.api.list_spaces(&cancel).await?;
        let mut waiting: BTreeMap<SpaceId, u32> = BTreeMap::new();
        if list.spaces.iter().any(|s| s.is_owner && s.kind == "folder") {
            for j in self.inner.api.all_space_joins(&cancel).await.unwrap_or_default() {
                *waiting.entry(j.space).or_default() += 1;
            }
        }
        if list.spaces.iter().any(|s| s.is_owner && s.kind == "folder") {
            // Drive items an unsynced device put into a shared folder.
            let _ = self.redirect_stray_drive_items().await;
        }
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for s in &list.spaces {
            seen.insert(s.space);
            if s.kind != "folder" {
                continue;
            }
            let synced = async {
                if s.is_owner && store.local(&s.space)?.is_none() {
                    let mut l = LocalSpace::new(me.account, me.sk.public_key().0);
                    l.kind = Some("folder".into());
                    store.save_local(&s.space, &l)?;
                }
                if store.local(&s.space)?.is_none() {
                    return Ok(None); // joined on another device
                }
                if s.is_owner {
                    let _ = self.space_owner_sync(&store, &s.space, &me, &cancel).await;
                }
                self.space_pull(&store, &s.space, &me, &cancel).await.map(Some)
            }
            .await;
            let limit = s.contribution_limit;
            let used = s.contributed_bytes;
            let mut f = match synced {
                Ok(None) => continue,
                // The verified genesis decides, not the server's list (an album is tPhotos').
                Ok(Some((state, _))) if state.kind() != SpaceKind::Folder => continue,
                Ok(Some((state, local))) => folder_summary(&state, &local, &me, limit, used),
                Err(e) => {
                    let mut f = match self.space_state(&store, &s.space, &me) {
                        Ok((state, local)) => folder_summary(&state, &local, &me, limit, used),
                        Err(_) => SharedFolder {
                            id: hex(&s.space),
                            title: String::new(),
                            is_owner: s.is_owner,
                            owner: hex(&s.owner),
                            owner_email: String::new(),
                            my_permission: if s.permission == "read" {
                                SharedFolderPermission::Read
                            } else {
                                SharedFolderPermission::Edit
                            },
                            status: SharedAlbumStatus::Active,
                            member_count: 0,
                            file_count: 0,
                            total_bytes: 0,
                            limit_bytes: limit,
                            used_bytes: used,
                            pending_joins: 0,
                            head_seq: 0,
                        },
                    };
                    if !matches!(f.status, SharedAlbumStatus::Blocked { .. }) {
                        f.status = SharedAlbumStatus::Unavailable { reason: e.to_string() };
                    }
                    f
                }
            };
            f.pending_joins = waiting.get(&s.space).copied().unwrap_or(0);
            out.push(f);
        }
        for p in &list.pending {
            seen.insert(*p);
            if let Ok(Some(local)) = store.local(p)
                && local.kind.as_deref() == Some("folder")
            {
                out.push(SharedFolder {
                    id: hex(p),
                    title: String::new(),
                    is_owner: false,
                    owner: local.owner().map(|o| hex(&o)).unwrap_or_default(),
                    owner_email: String::new(),
                    my_permission: SharedFolderPermission::Read,
                    status: SharedAlbumStatus::Pending,
                    member_count: 0,
                    file_count: 0,
                    total_bytes: 0,
                    limit_bytes: 0,
                    used_bytes: 0,
                    pending_joins: 0,
                    head_seq: 0,
                });
            }
        }
        // Folders this device knew that the server no longer lists: removed, left or deleted.
        for space in store.known().unwrap_or_default() {
            if seen.contains(&space) {
                continue;
            }
            if let Ok((state, local)) = self.space_state(&store, &space, &me) {
                if state.kind() != SpaceKind::Folder && local.kind.as_deref() != Some("folder") {
                    continue;
                }
                let mut f = folder_summary(&state, &local, &me, 0, 0);
                if !matches!(f.status, SharedAlbumStatus::Blocked { .. }) {
                    f.status = if state.closed() || state.is_owner() {
                        SharedAlbumStatus::Closed
                    } else {
                        SharedAlbumStatus::Removed
                    };
                }
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Waits for the space storage on Tyron storage (five minutes: setting it up takes about two);
    /// refuses when it needs setting up.
    pub(crate) async fn wait_space_storage(&self) -> AppResult<()> {
        for _ in 0..100 {
            match self.shared_album_storage().await? {
                super::SharedAlbumStorage::Ready => return Ok(()),
                super::SharedAlbumStorage::Preparing => {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
                super::SharedAlbumStorage::NeedsPassword => break,
            }
        }
        Err(AppError::Rejected("set up album storage first".into()))
    }

    /// Asks to join a shared folder with its `/s/` link (the owner allows it).
    ///
    /// # Errors
    ///
    /// As [`Self::accept_shared_album_invite`].
    pub async fn join_shared_folder(&self, link: &str) -> AppResult<super::AcceptedInvite> {
        self.accept_space_invite(link, SpaceKind::Folder).await
    }

    /// Creates an invite (owner) giving `permission` to whoever the owner allows.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn create_shared_folder_invite(
        &self,
        id: &str,
        days: u32,
        permission: SharedFolderPermission,
    ) -> AppResult<SharedInvite> {
        self.create_space_invite_with(id, days, Some(permission.into())).await
    }

    /// Members with permissions and safety codes.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_folder_members(&self, id: &str) -> AppResult<Vec<SharedFolderMember>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let base = self.shared_album_members(id).await?;
        let store = self.space_store()?;
        let (state, _) = self.space_state(&store, &space, &me)?;
        Ok(base
            .into_iter()
            .map(|m| {
                let account = unhex16(&m.account).unwrap_or([0; 16]);
                SharedFolderMember {
                    permission: state.perm_of(&account).into(),
                    account: m.account,
                    email: m.email,
                    is_owner: m.is_owner,
                    is_me: m.is_me,
                    safety_code: m.safety_code,
                    verified: m.verified,
                }
            })
            .collect())
    }

    /// Sets a member's permission (owner).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] (not the owner, not a member), network errors.
    pub async fn set_shared_folder_permission(
        &self,
        id: &str,
        account: &str,
        permission: SharedFolderPermission,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let account = unhex16(account)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.set_permission(&me.sk, me.device, account, permission.into())
        })
        .await?;
        self.space_sign_head(&store, &space, &me, &cancel).await
    }

    /// Title and members' limit (owner).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn set_shared_folder_info(
        &self,
        id: &str,
        title: &str,
        limit_bytes: u64,
    ) -> AppResult<()> {
        self.set_shared_album_info(id, title, limit_bytes).await
    }

    /// The items shown in a folder of a shared folder (`None` = its root).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], network errors.
    pub async fn shared_folder_list(
        &self,
        id: &str,
        parent: Option<&str>,
    ) -> AppResult<Vec<SharedFolderEntry>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let state = self.folder_read_state(&space, &me, &CancelToken::new()).await?;
        let parent = parent_arg(parent)?;
        if let Some(p) = &parent
            && (!state.items().contains_key(p) || state.is_hidden(p))
        {
            return Err(AppError::NotFound);
        }
        Ok(state
            .children(parent.as_ref())
            .into_iter()
            .filter_map(|(i, n)| state.items().get(&i).map(|it| entry_of(&me.account, &i, it, n)))
            .collect())
    }

    /// One item (also in the trash), `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_folder_entry(
        &self,
        id: &str,
        item: &str,
    ) -> AppResult<Option<SharedFolderEntry>> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let state = self.folder_read_state(&space, &me, &CancelToken::new()).await?;
        Ok(state.items().get(&item).map(|it| {
            let name = state.display_name(&item).unwrap_or_default();
            entry_of(&me.account, &item, it, name)
        }))
    }

    /// The change feed after `since` (D10).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_folder_changes(
        &self,
        id: &str,
        since: u64,
    ) -> AppResult<SharedFolderChanges> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let state = self.folder_read_state(&space, &me, &CancelToken::new()).await?;
        let (updated, deleted) = state.changes_since(since);
        // Display names per parent, computed once each.
        let mut names: BTreeMap<Option<[u8; 16]>, BTreeMap<[u8; 16], String>> = BTreeMap::new();
        let mut out = Vec::new();
        for i in updated {
            let Some(it) = state.items().get(&i) else { continue };
            let p = state.parent_of(&i);
            let group =
                names.entry(p).or_insert_with(|| state.children(p.as_ref()).into_iter().collect());
            let name = group.get(&i).cloned().unwrap_or_default();
            out.push(entry_of(&me.account, &i, it, name));
        }
        Ok(SharedFolderChanges {
            anchor: state.head_seq(),
            updated: out,
            deleted: deleted.iter().map(|d| hex(d)).collect(),
        })
    }

    /// Items trashed themselves (the folder trash).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_folder_trash(&self, id: &str) -> AppResult<Vec<SharedFolderEntry>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let state = self.folder_read_state(&space, &me, &CancelToken::new()).await?;
        Ok(state
            .trashed()
            .into_iter()
            .filter_map(|i| {
                let it = state.items().get(&i)?;
                Some(entry_of(&me.account, &i, it, it.manifest.name.clone().unwrap_or_default()))
            })
            .collect())
    }

    /// Versions of a file, newest first.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], network errors.
    pub async fn shared_folder_versions(
        &self,
        id: &str,
        item: &str,
    ) -> AppResult<Vec<SharedFolderVersion>> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let state = self.folder_read_state(&space, &me, &CancelToken::new()).await?;
        let it = state.items().get(&item).ok_or(AppError::NotFound)?;
        let mut out = Vec::new();
        if let Some(f) = original(it) {
            out.push(SharedFolderVersion {
                version: hex(&f.file_id),
                size: f.size,
                modified_ms: it.manifest.modified_ms,
                by: hex(&it.version_by),
                current: true,
            });
        }
        for (i, f) in it.history.iter().enumerate().rev() {
            if f.role != FileRole::Original {
                continue;
            }
            let (by, modified) = it.history_by.get(i).copied().unwrap_or((it.added_by, None));
            out.push(SharedFolderVersion {
                version: hex(&f.file_id),
                size: f.size,
                modified_ms: modified,
                by: hex(&by),
                current: false,
            });
        }
        Ok(out)
    }

    /// Creates a folder; returns its item id.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] `read_only`, [`AppError::InvalidInput`], network errors.
    pub async fn shared_folder_create_dir(
        &self,
        id: &str,
        parent: Option<&str>,
        name: &str,
    ) -> AppResult<String> {
        self.ensure_writable()?;
        let name = clean_name(name);
        if !valid_name(&name) {
            return Err(AppError::InvalidInput("name".into()));
        }
        let space = unhex16(id)?;
        let parent = parent_arg(parent)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (store, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        ensure_edit(&state)?;
        check_parent(&state, parent.as_ref())?;
        let item = new_id()?;
        let m = ItemManifest {
            item,
            kind: DIR.into(),
            name: Some(name),
            parent: parent.map(|p| hex(&p)),
            modified_ms: Some(now_ms()),
            ..ItemManifest::default()
        };
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(Kind::AddItem, &me.sk, me.device, &m, &mut OsRandom)
        })
        .await
        .map_err(map_ro)?;
        Ok(hex(&item))
    }

    /// Uploads a new file into `parent` (resumable: an interrupted upload continues after the
    /// segments already stored when it is called again with the same file).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] `read_only`, [`AppError::StorageFull`] over the limit, local file
    /// and network errors.
    pub async fn shared_folder_upload(
        &self,
        id: &str,
        parent: Option<&str>,
        name: &str,
        src: &str,
        progress: Option<FolderProgress>,
    ) -> AppResult<SharedFolderWrite> {
        let (cancel, how) = (CancelToken::new(), FolderSource::default());
        self.folder_upload_with(id, parent, name, src, how, progress, None, &cancel)
            .await
            .map(|(w, _)| w.write)
    }

    /// [`Self::shared_folder_upload`] that stops when `cancel` fires. The upload stays resumable
    /// (or [`Self::shared_folder_discard_upload`] forgets it); once the file is being announced
    /// it is no longer cancelled, so [`AppError::Cancelled`] always means nothing was added.
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_upload`]; [`AppError::Cancelled`].
    #[allow(clippy::too_many_arguments)]
    pub async fn shared_folder_upload_cancellable(
        &self,
        id: &str,
        parent: Option<&str>,
        name: &str,
        src: &str,
        how: FolderSource,
        progress: Option<FolderProgress>,
        cancel: &CancelToken,
    ) -> AppResult<CheckedFolderWrite> {
        self.folder_upload_with(id, parent, name, src, how, progress, None, cancel)
            .await
            .map(|(w, _)| w)
    }

    /// Tests: [`Self::shared_folder_upload`] that stops with an error after `stop_after` new
    /// segments (an interruption); returns the write and the segments sent by this call.
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_upload`]; [`AppError::Cancelled`] at the interruption.
    #[cfg(feature = "test-util")]
    pub async fn shared_folder_upload_for_tests(
        &self,
        id: &str,
        parent: Option<&str>,
        name: &str,
        src: &str,
        stop_after: Option<usize>,
    ) -> AppResult<(SharedFolderWrite, usize)> {
        let (cancel, how) = (CancelToken::new(), FolderSource::default());
        self.folder_upload_with(id, parent, name, src, how, None, stop_after, &cancel)
            .await
            .map(|(w, n)| (w.write, n))
    }

    #[allow(clippy::too_many_arguments)]
    async fn folder_upload_with(
        &self,
        id: &str,
        parent: Option<&str>,
        name: &str,
        src: &str,
        how: FolderSource,
        progress: Option<FolderProgress>,
        stop_after: Option<usize>,
        cancel: &CancelToken,
    ) -> AppResult<(CheckedFolderWrite, usize)> {
        self.ensure_writable()?;
        let name = clean_name(name);
        if !valid_name(&name) {
            return Err(AppError::InvalidInput("name".into()));
        }
        let space = unhex16(id)?;
        let parent = parent_arg(parent)?;
        let me = self.space_me()?;
        let (store, state, _) = self.folder_pull(&space, &me, cancel).await?;
        ensure_edit(&state)?;
        check_parent(&state, parent.as_ref())?;
        // In the trash by now: a checked caller is told of its file, another one uploads again.
        let accept = |item: &[u8; 16]| {
            state.items().get(item).is_some_and(|it| {
                it.manifest.name.as_deref() == Some(name.as_str())
                    && it.manifest.parent.as_deref().filter(|p| !p.is_empty())
                        == parent.map(|p| hex(&p)).as_deref()
            }) && (how.checked || !state.is_hidden(item))
        };
        if let Some((item, fid, sha256)) =
            self.folder_announced(&space, &state, src, how, accept, cancel).await?
        {
            let write = SharedFolderWrite { item: hex(&item), version: hex(&fid), conflict: false };
            return Ok((CheckedFolderWrite { write, sha256 }, 0));
        }
        let up = self
            .folder_upload_content(&space, &state, src, how, progress, stop_after, cancel)
            .await
            .map_err(map_ro)?;
        let item = new_id()?;
        // Not cancelled from here on: an answer lost to a cancel could be a file that was added.
        let announce = CancelToken::new();
        self.space_append(&store, &space, &me, &announce, |s| {
            let f = up.entry(s, &item)?;
            let m = ItemManifest {
                item,
                kind: FILE.into(),
                name: Some(name.clone()),
                parent: parent.map(|p| hex(&p)),
                files: vec![f],
                modified_ms: Some(up.modified_ms),
                ..ItemManifest::default()
            };
            s.encrypted(Kind::AddItem, &me.sk, me.device, &m, &mut OsRandom)
        })
        .await
        .map_err(map_ro)?;
        up.finished(self);
        Ok((
            CheckedFolderWrite {
                write: SharedFolderWrite {
                    item: hex(&item),
                    version: hex(&up.file_id),
                    conflict: false,
                },
                sha256: up.sha256,
            },
            up.sent,
        ))
    }

    /// Writes a new version of a file (D6). `base_version`: the version the content was made
    /// from (default: the current one now). When someone else wrote a newer version first, the
    /// content is written as a conflict copy next to the file instead.
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_upload`].
    pub async fn shared_folder_update(
        &self,
        id: &str,
        item: &str,
        src: &str,
        base_version: Option<&str>,
        progress: Option<FolderProgress>,
    ) -> AppResult<SharedFolderWrite> {
        let (cancel, how) = (CancelToken::new(), FolderSource::default());
        self.shared_folder_update_cancellable(id, item, src, how, base_version, progress, &cancel)
            .await
            .map(|w| w.write)
    }

    /// [`Self::shared_folder_update`] that stops when `cancel` fires, as
    /// [`Self::shared_folder_upload_cancellable`].
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_update`]; [`AppError::Cancelled`].
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub async fn shared_folder_update_cancellable(
        &self,
        id: &str,
        item: &str,
        src: &str,
        how: FolderSource,
        base_version: Option<&str>,
        progress: Option<FolderProgress>,
        cancel: &CancelToken,
    ) -> AppResult<CheckedFolderWrite> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let (store, state, _) = self.folder_pull(&space, &me, cancel).await?;
        ensure_edit(&state)?;
        let it = state.items().get(&item).ok_or(AppError::NotFound)?;
        if it.manifest.kind != FILE {
            return Err(AppError::InvalidInput("not a file".into()));
        }
        let writer = self.writer_name(cancel).await;
        // Announced by a call that ended early: the new version, or its conflict copy.
        let copy = conflict_name(it.manifest.name.as_deref().unwrap_or("file"), &writer);
        let accept = |found: &[u8; 16]| {
            *found == item
                || state.items().get(found).is_some_and(|f| {
                    f.manifest.name.as_deref() == Some(copy.as_str())
                        && (how.checked || !state.is_hidden(found))
                })
        };
        if let Some((found, fid, sha256)) =
            self.folder_announced(&space, &state, src, how, accept, cancel).await?
        {
            let write = SharedFolderWrite {
                item: hex(&found),
                version: hex(&fid),
                conflict: found != item,
            };
            return Ok(CheckedFolderWrite { write, sha256 });
        }
        let base = match base_version {
            Some(b) => b.to_owned(),
            None => original(it).map(|f| hex(&f.file_id)).unwrap_or_default(),
        };
        let up = self
            .folder_upload_content(&space, &state, src, how, progress, None, cancel)
            .await
            .map_err(map_ro)?;
        // Not cancelled from here on (see `folder_upload_with`).
        let announce = CancelToken::new();
        let outcome: std::sync::Mutex<Option<SharedFolderWrite>> = std::sync::Mutex::new(None);
        self.space_append(&store, &space, &me, &announce, |s| {
            let current = s.items().get(&item).filter(|_| !s.is_hidden(&item));
            let cur_version = current.and_then(original).map(|f| hex(&f.file_id));
            if cur_version.as_deref() == Some(base.as_str()) {
                let f = up.entry(s, &item)?;
                *outcome.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(SharedFolderWrite {
                        item: hex(&item),
                        version: hex(&up.file_id),
                        conflict: false,
                    });
                let e = EditBody {
                    item,
                    files: vec![f],
                    base: Some(base.clone()),
                    modified_ms: Some(up.modified_ms),
                    ..EditBody::default()
                };
                return s.encrypted(Kind::EditItem, &me.sk, me.device, &e, &mut OsRandom);
            }
            // Someone was first: a conflict copy in the same folder (the root if that is gone).
            let copy: [u8; 16] = random_array(&mut OsRandom)?;
            let name = s
                .items()
                .get(&item)
                .and_then(|i| i.manifest.name.clone())
                .unwrap_or_else(|| "file".into());
            let parent = s.parent_of(&item).filter(|p| {
                s.items().get(p).is_some_and(|d| d.manifest.kind == DIR) && !s.is_hidden(p)
            });
            let f = up.entry(s, &copy)?;
            *outcome.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(SharedFolderWrite {
                    item: hex(&copy),
                    version: hex(&up.file_id),
                    conflict: true,
                });
            let m = ItemManifest {
                item: copy,
                kind: FILE.into(),
                name: Some(conflict_name(&name, &writer)),
                parent: parent.map(|p| hex(&p)),
                files: vec![f],
                modified_ms: Some(up.modified_ms),
                ..ItemManifest::default()
            };
            s.encrypted(Kind::AddItem, &me.sk, me.device, &m, &mut OsRandom)
        })
        .await
        .map_err(map_ro)?;
        up.finished(self);
        outcome
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(|write| CheckedFolderWrite { write, sha256: up.sha256 })
            .ok_or_else(|| AppError::Internal("no outcome".into()))
    }

    /// This account's name in conflict copies: the local part of its e-mail address.
    async fn writer_name(&self, cancel: &CancelToken) -> String {
        let email = self.inner.api.account(cancel).await.map(|a| a.email).unwrap_or_default();
        let local: String = email
            .split('@')
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        if local.trim().is_empty() { "someone".into() } else { local.trim().to_owned() }
    }

    async fn folder_edit(&self, id: &str, body: EditBody) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (store, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        ensure_edit(&state)?;
        if !state.items().contains_key(&body.item) {
            return Err(AppError::NotFound);
        }
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(Kind::EditItem, &me.sk, me.device, &body, &mut OsRandom)
        })
        .await
        .map(drop)
        .map_err(map_ro)
    }

    /// Renames an item.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] `read_only`, [`AppError::InvalidInput`], network errors.
    pub async fn shared_folder_rename(&self, id: &str, item: &str, name: &str) -> AppResult<()> {
        let name = clean_name(name);
        if !valid_name(&name) {
            return Err(AppError::InvalidInput("name".into()));
        }
        let body = EditBody { item: unhex16(item)?, name: Some(name), ..EditBody::default() };
        self.folder_edit(id, body).await
    }

    /// Moves an item (`None` = to the root).
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_rename`]; a move into itself is refused.
    pub async fn shared_folder_move(
        &self,
        id: &str,
        item: &str,
        parent: Option<&str>,
    ) -> AppResult<()> {
        let to = parent_arg(parent)?;
        let body = EditBody {
            item: unhex16(item)?,
            parent: Some(to.map(|p| hex(&p)).unwrap_or_default()),
            ..EditBody::default()
        };
        self.folder_edit(id, body).await
    }

    async fn folder_item_op(&self, id: &str, item: &str, kind: Kind) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (store, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        if kind == Kind::TrashItem {
            ensure_edit(&state)?;
        } else if !state.is_owner() {
            return Err(AppError::Rejected("only the owner restores or deletes for good".into()));
        }
        if !state.items().contains_key(&item) {
            return Err(AppError::NotFound);
        }
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(kind, &me.sk, me.device, &ItemRefBody { item }, &mut OsRandom)
        })
        .await
        .map(drop)
        .map_err(map_ro)
    }

    /// Tests: sends a `TrashItem` straight to the server without this client's checks (a
    /// member with its own client): the server must refuse it from a read-only member.
    ///
    /// # Errors
    ///
    /// The server's refusal (`read_only` mapped as by the apps), network errors.
    #[cfg(feature = "test-util")]
    pub async fn shared_folder_forced_trash_for_tests(
        &self,
        id: &str,
        item: &str,
    ) -> AppResult<()> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (_, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        let e = state
            .encrypted(Kind::TrashItem, &me.sk, me.device, &ItemRefBody { item }, &mut OsRandom)
            .map_err(space_error)?;
        self.inner
            .api
            .append_space_entry(&space, &e.encode(), &cancel)
            .await
            .map(drop)
            .map_err(|e| map_ro(e.into()))
    }

    /// Moves an item to the folder trash.
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_rename`].
    pub async fn shared_folder_delete(&self, id: &str, item: &str) -> AppResult<()> {
        self.folder_item_op(id, item, Kind::TrashItem).await
    }

    /// Restores an item from the folder trash (owner).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] for a member, network errors.
    pub async fn shared_folder_restore(&self, id: &str, item: &str) -> AppResult<()> {
        self.folder_item_op(id, item, Kind::RestoreItem).await
    }

    /// Removes an item and everything below it for good (owner), and its objects on the box.
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_restore`].
    pub async fn shared_folder_purge(&self, id: &str, item: &str) -> AppResult<()> {
        let space = unhex16(id)?;
        let it = unhex16(item)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (_, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        let objects: BTreeSet<String> = state
            .subtree(&it)
            .iter()
            .filter_map(|i| state.items().get(i))
            .flat_map(|i| i.manifest.files.iter().chain(&i.history))
            .flat_map(|f| f.segments.iter().map(|s| s.name.clone()))
            .collect();
        self.folder_item_op(id, item, Kind::PurgeItem).await?;
        // Objects another item still names (a restored version) stay.
        let store = self.space_store()?;
        let (after, _) = self.space_state(&store, &space, &me)?;
        let named: BTreeSet<&str> = after
            .items()
            .values()
            .flat_map(|i| i.manifest.files.iter().chain(&i.history))
            .flat_map(|f| f.segments.iter().map(|s| s.name.as_str()))
            .collect();
        let api = self.inner.api.space_objects().ok();
        if let Ok(r) = self.inner.running() {
            for n in objects.iter().filter(|n| !named.contains(n.as_str())) {
                if let Some(seg) = n.strip_prefix("inbox/")
                    && let Some(o) = &api
                    && o.delete_inbox(&space, seg, &cancel).await.is_ok()
                {
                    continue;
                }
                if let Some(p) = names::physical(&space, n)
                    && let Ok(p) = tcore_store::BlobPath::new(p)
                {
                    let _ = r.store.delete(tcore_store::Lane::Bulk, &p).await;
                }
            }
        }
        self.space_sign_head(&store, &space, &me, &cancel).await
    }

    /// Makes an old version the current one (a new version with the same content).
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_update`].
    pub async fn shared_folder_restore_version(
        &self,
        id: &str,
        item: &str,
        version: &str,
    ) -> AppResult<SharedFolderWrite> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let item_id = unhex16(item)?;
        let me = self.space_me()?;
        let cancel = CancelToken::new();
        let (store, state, _) = self.folder_pull(&space, &me, &cancel).await?;
        ensure_edit(&state)?;
        let it = state.items().get(&item_id).ok_or(AppError::NotFound)?;
        let pos = it
            .history
            .iter()
            .position(|f| hex(&f.file_id) == version && f.role == FileRole::Original)
            .ok_or(AppError::NotFound)?;
        let old = it.history[pos].clone();
        let modified = it.history_by.get(pos).and_then(|(_, m)| *m);
        let current = original(it).map(|f| hex(&f.file_id)).unwrap_or_default();
        // The owner may name any object of the folder, a member only inbox objects: a member
        // restoring a version the owner wrote writes the content again.
        let reusable = state.is_owner() || old.segments.iter().all(|s| names::is_inbox(&s.name));
        if !reusable {
            let tmp = self.directory().join("spaces").join(format!("restore-{version}.tmp"));
            let tmp_s = tmp.to_string_lossy().into_owned();
            self.shared_folder_download(id, item, Some(version), &tmp_s, None).await?;
            let w = self.shared_folder_update(id, item, &tmp_s, Some(&current), None).await;
            let _ = std::fs::remove_file(&tmp);
            return w;
        }
        let key = state.file_key(&item_id, &old).map_err(space_error)?;
        self.space_append(&store, &space, &me, &cancel, |s| {
            let (kv, wrapped) = s.wrap_file_key(&item_id, &old.file_id, &key, &mut OsRandom)?;
            let f = FileEntry { kv, key: wrapped, ..old.clone() };
            let e = EditBody {
                item: item_id,
                files: vec![f],
                base: Some(current.clone()),
                modified_ms: modified,
                ..EditBody::default()
            };
            s.encrypted(Kind::EditItem, &me.sk, me.device, &e, &mut OsRandom)
        })
        .await
        .map_err(map_ro)?;
        Ok(SharedFolderWrite { item: hex(&item_id), version: version.to_owned(), conflict: false })
    }
}

fn folder_summary(
    state: &SpaceState,
    local: &LocalSpace,
    me: &Me,
    limit: u64,
    used: u64,
) -> SharedFolder {
    let a = super::summary(state, local, limit, used);
    let shown: Vec<&Item> = state
        .items()
        .iter()
        .filter(|(id, it)| it.manifest.kind == FILE && !state.is_hidden(id))
        .map(|(_, it)| it)
        .collect();
    SharedFolder {
        id: a.id,
        title: a.title,
        is_owner: a.is_owner,
        owner: a.owner,
        owner_email: local.emails.get(&hex(&state.owner())).cloned().unwrap_or_default(),
        my_permission: state.perm_of(&me.account).into(),
        status: a.status,
        member_count: a.member_count,
        file_count: shown.len() as u64,
        total_bytes: shown.iter().filter_map(|it| original(it)).map(|f| f.size).sum(),
        limit_bytes: a.contribution_limit,
        used_bytes: a.contributed_bytes,
        pending_joins: 0,
        head_seq: state.head_seq(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_names_and_read_only_errors() {
        assert_eq!(conflict_name("report.docx", "jana"), "report (conflict – jana).docx");
        assert_eq!(conflict_name("Makefile", "jo"), "Makefile (conflict – jo)");
        assert_eq!(conflict_name(".env", "a"), ".env (conflict – a)");
        let long = format!("{}.txt", "x".repeat(250));
        let c = conflict_name(&long, "jana");
        assert!(valid_name(&c) && c.ends_with(" (conflict – jana).txt"), "{c}");
        // Whatever the name and the writer, the copy's name is a name: a
        // long "extension", a 64-character writer of 4-byte characters, accents at the cut.
        let wide = "😀".repeat(80);
        let long_ext = format!("a.{}", "e".repeat(253));
        let dots = ".".repeat(255);
        let accents = format!("{}.pdf", "é".repeat(125));
        for name in [long_ext.as_str(), dots.as_str(), accents.as_str(), "x", ".x", "a.b"] {
            for writer in ["jana", wide.as_str(), "", "a/b\0c"] {
                let c = conflict_name(name, writer);
                assert!(valid_name(&c), "{} bytes from {name:?} by {writer:?}", c.len());
                assert!(c.contains("(conflict – "), "{c}");
            }
        }
        let e = map_ro(AppError::Internal("server error 403 (read_only)".into()));
        assert!(matches!(e, AppError::Rejected(m) if m.starts_with("read_only")));
        let e = map_ro(AppError::Rejected("shared album: not allowed: read only".into()));
        assert!(matches!(e, AppError::Rejected(m) if m.starts_with("read_only")));
    }
}
