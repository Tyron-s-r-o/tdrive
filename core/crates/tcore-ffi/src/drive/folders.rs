// SPDX-License-Identifier: Apache-2.0
//! Shared folders of tDrive (`tcore_app::Profile` shared-folder methods,
//! `docs/format/shared-folders.md`). Ids cross as 32 lower-case hex digits. Membership, invites
//! (listing, revoking), allowing a join, key changes, leave, remove, delete and storage set-up
//! use the `shared_album_*` methods, which work for any space id.
//!
//! Progress: [`super::shares::ShareFetchListener`] (`on_progress(done, total)` in bytes). A write
//! by a read-only member fails with `DriveError::Rejected` whose message starts with
//! `read_only`.

use std::sync::Arc;

use super::shares::{ShareFetchListener, bridged};
use super::spaces::{
    SharedAlbumStatusRecord, SharedInviteRecord, SharedJoinRequestRecord, SharedJoinedRecord,
};
use super::{DriveProfile, R, hex, node};
use crate::cancel::CancelToken;
use crate::runtime;

/// A member's permission in a shared folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SharedFolderPermissionRecord {
    /// May read only.
    Read,
    /// May create, change, move and delete.
    Edit,
}

impl From<tcore_app::SharedFolderPermission> for SharedFolderPermissionRecord {
    fn from(p: tcore_app::SharedFolderPermission) -> Self {
        match p {
            tcore_app::SharedFolderPermission::Read => Self::Read,
            tcore_app::SharedFolderPermission::Edit => Self::Edit,
        }
    }
}

impl From<SharedFolderPermissionRecord> for tcore_app::SharedFolderPermission {
    fn from(p: SharedFolderPermissionRecord) -> Self {
        match p {
            SharedFolderPermissionRecord::Read => Self::Read,
            SharedFolderPermissionRecord::Edit => Self::Edit,
        }
    }
}

/// One shared folder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderRecord {
    /// Id.
    pub id: String,
    /// Title.
    pub title: String,
    /// This account owns it.
    pub is_owner: bool,
    /// Owner account.
    pub owner: String,
    /// Owner's e-mail, `""` if unknown.
    pub owner_email: String,
    /// This account's permission.
    pub my_permission: SharedFolderPermissionRecord,
    /// Status.
    pub status: SharedAlbumStatusRecord,
    /// Active members, owner included.
    pub member_count: u64,
    /// Files shown.
    pub file_count: u64,
    /// Bytes of the files shown.
    pub total_bytes: u64,
    /// Members' limit (bytes; history and trash count).
    pub limit_bytes: u64,
    /// Members' bytes so far.
    pub used_bytes: u64,
    /// Owner: join requests waiting.
    pub pending_joins: u32,
    /// Head of the log (change-feed anchor).
    pub head_seq: u64,
}

/// One file or folder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderEntryRecord {
    /// Item id.
    pub id: String,
    /// Parent folder item, `None` = root.
    pub parent: Option<String>,
    /// Display name.
    pub name: String,
    /// A folder.
    pub is_dir: bool,
    /// Size of the current version.
    pub size: u64,
    /// Modification time (Unix ms).
    pub modified_ms: Option<i64>,
    /// File id of the current version, `""` for folders.
    pub version: String,
    /// Who added it.
    pub added_by: String,
    /// Who changed it last.
    pub edited_by: Option<String>,
    /// This account added it.
    pub mine: bool,
    /// In the folder trash.
    pub trashed: bool,
    /// Log position of its last change.
    pub changed_seq: u64,
}

/// Changes after an anchor.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderChangesRecord {
    /// New anchor.
    pub anchor: u64,
    /// Changed items shown.
    pub updated: Vec<SharedFolderEntryRecord>,
    /// Items no longer shown.
    pub deleted: Vec<String>,
}

/// One version of a file.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderVersionRecord {
    /// File id.
    pub version: String,
    /// Size.
    pub size: u64,
    /// Modification time.
    pub modified_ms: Option<i64>,
    /// Writer account.
    pub by: String,
    /// The current version.
    pub current: bool,
}

/// What a write did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderWriteRecord {
    /// The item written (the conflict copy's when `conflict`).
    pub item: String,
    /// The new version.
    pub version: String,
    /// Written as a conflict copy.
    pub conflict: bool,
}

/// What a cancellable write did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderCheckedWriteRecord {
    /// The write.
    pub write: SharedFolderWriteRecord,
    /// SHA-256 of the content read from the source and stored; `None` when an earlier call that
    /// did not record it had added the file.
    pub sha256: Option<Vec<u8>>,
}

impl From<tcore_app::CheckedFolderWrite> for SharedFolderCheckedWriteRecord {
    fn from(w: tcore_app::CheckedFolderWrite) -> Self {
        Self { write: w.write.into(), sha256: w.sha256.map(|d| d.to_vec()) }
    }
}

fn checked_source(no_symlinks: bool) -> tcore_app::FolderSource {
    tcore_app::FolderSource { rule: super::source_rule(no_symlinks), checked: true }
}

/// A member.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderMemberRecord {
    /// Account.
    pub account: String,
    /// E-mail.
    pub email: String,
    /// Owner.
    pub is_owner: bool,
    /// This account.
    pub is_me: bool,
    /// Permission.
    pub permission: SharedFolderPermissionRecord,
    /// 60-digit safety code (empty for oneself).
    pub safety_code: String,
    /// The code was compared.
    pub verified: bool,
}

/// A drive folder (owner) whose content is a shared folder.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DriveSharedLinkRecord {
    /// Drive node id.
    pub node: String,
    /// Shared folder id.
    pub space: String,
}

impl From<tcore_app::SharedFolder> for SharedFolderRecord {
    fn from(f: tcore_app::SharedFolder) -> Self {
        Self {
            id: f.id,
            title: f.title,
            is_owner: f.is_owner,
            owner: f.owner,
            owner_email: f.owner_email,
            my_permission: f.my_permission.into(),
            status: f.status.into(),
            member_count: f.member_count,
            file_count: f.file_count,
            total_bytes: f.total_bytes,
            limit_bytes: f.limit_bytes,
            used_bytes: f.used_bytes,
            pending_joins: f.pending_joins,
            head_seq: f.head_seq,
        }
    }
}

impl From<tcore_app::SharedFolderEntry> for SharedFolderEntryRecord {
    fn from(e: tcore_app::SharedFolderEntry) -> Self {
        Self {
            id: e.id,
            parent: e.parent,
            name: e.name,
            is_dir: e.is_dir,
            size: e.size,
            modified_ms: e.modified_ms,
            version: e.version,
            added_by: e.added_by,
            edited_by: e.edited_by,
            mine: e.mine,
            trashed: e.trashed,
            changed_seq: e.changed_seq,
        }
    }
}

impl From<tcore_app::SharedFolderWrite> for SharedFolderWriteRecord {
    fn from(w: tcore_app::SharedFolderWrite) -> Self {
        Self { item: w.item, version: w.version, conflict: w.conflict }
    }
}

/// A piece of a folder's log: after `after`, up to `until`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderLogRangeRecord {
    /// Start, not included.
    pub after: u64,
    /// End, included.
    pub until: u64,
}

/// A folder's log position the app keeps.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderPositionRecord {
    /// Folder.
    pub id: String,
    /// Position (an earlier answer's `anchor`).
    pub position: u64,
    /// Later pieces told already, while something before them was not.
    pub told: Vec<SharedFolderLogRangeRecord>,
}

/// A file somebody else added or changed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderNewsItemRecord {
    /// Item id.
    pub id: String,
    /// Parent folder item, `None` = root.
    pub parent: Option<String>,
    /// Display name.
    pub name: String,
    /// Added; else a new version.
    pub is_new: bool,
    /// Account that wrote it.
    pub author: String,
    /// Its e-mail address, `""` if unknown.
    pub author_email: String,
}

/// A folder whose log moved.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderNewsRecord {
    /// Folder.
    pub id: String,
    /// Title.
    pub title: String,
    /// The position from now on.
    pub anchor: u64,
    /// Seen for the first time: a position without news.
    pub first: bool,
    /// Newest first, at most the limit.
    pub items: Vec<SharedFolderNewsItemRecord>,
    /// All of them.
    pub total: u64,
}

/// What moved in the shared folders.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedFolderNewsListRecord {
    /// Folders whose position moves (also without news).
    pub folders: Vec<SharedFolderNewsRecord>,
    /// Folders this account is not in any more.
    pub gone: Vec<String>,
    /// A folder could not be read now; ask again later.
    pub incomplete: bool,
}

impl From<tcore_app::SharedFolderNewsList> for SharedFolderNewsListRecord {
    fn from(l: tcore_app::SharedFolderNewsList) -> Self {
        let item = |i: tcore_app::SharedFolderNewsItem| SharedFolderNewsItemRecord {
            id: i.id,
            parent: i.parent,
            name: i.name,
            is_new: i.is_new,
            author: i.author,
            author_email: i.author_email,
        };
        Self {
            folders: l
                .folders
                .into_iter()
                .map(|f| SharedFolderNewsRecord {
                    id: f.id,
                    title: f.title,
                    anchor: f.anchor,
                    first: f.first,
                    items: f.items.into_iter().map(item).collect(),
                    total: f.total,
                })
                .collect(),
            gone: l.gone,
            incomplete: l.incomplete,
        }
    }
}

fn progress_of(l: Option<Arc<dyn ShareFetchListener>>) -> Option<tcore_app::FolderProgress> {
    l.map(|l| Arc::new(move |d: u64, t: u64| l.on_progress(d, t)) as tcore_app::FolderProgress)
}

#[uniffi::export]
impl DriveProfile {
    /// Every shared folder of this account (owned, joined, pending), after syncing each.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folders(&self) -> R<Vec<SharedFolderRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folders().await?.into_iter().map(Into::into).collect())
        })
        .await
    }

    /// Shares a drive folder (owner); returns the shared folder's id. The folder stays in place
    /// and its content becomes the shared folder's tree (`drive_shared_folder_links`); nothing
    /// goes to the trash. Calling it again after an interruption continues.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn share_drive_folder(
        &self,
        folder: String,
        title: String,
        limit_bytes: u64,
    ) -> R<String> {
        let (p, folder) = (self.inner.clone(), node(&folder)?);
        runtime::spawn(async move { Ok(p.share_drive_folder(folder, &title, limit_bytes).await?) })
            .await
    }

    /// Asks to join with a shared folder's `/s/` link (the owner allows it).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn join_shared_folder(&self, link: String) -> R<SharedJoinedRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let a = p.join_shared_folder(&link).await?;
            Ok(SharedJoinedRecord { id: a.id, owner_fingerprint: a.owner_fingerprint })
        })
        .await
    }

    /// Join requests waiting for this account's Allow, shared folders only (albums:
    /// `shared_album_join_requests`). Allow / decline with `allow_shared_album_join` /
    /// `decline_shared_album_join`.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_join_requests(&self) -> R<Vec<SharedJoinRequestRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_join_requests()
                .await?
                .into_iter()
                .map(|j| SharedJoinRequestRecord {
                    album_id: j.album_id,
                    album_title: j.album_title,
                    account: j.account,
                    email: j.email,
                    safety_code: j.safety_code,
                    requested_at: j.requested_at,
                    key_changed: j.key_changed,
                })
                .collect())
        })
        .await
    }

    /// Creates an invite (owner); whoever the owner allows gets `permission`.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn create_shared_folder_invite(
        &self,
        id: String,
        days: u32,
        permission: SharedFolderPermissionRecord,
    ) -> R<SharedInviteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let i = p.create_shared_folder_invite(&id, days, permission.into()).await?;
            Ok(SharedInviteRecord { url: i.url, expires_at: i.expires_at })
        })
        .await
    }

    /// Members with permissions.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_members(&self, id: String) -> R<Vec<SharedFolderMemberRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_members(&id)
                .await?
                .into_iter()
                .map(|m| SharedFolderMemberRecord {
                    account: m.account,
                    email: m.email,
                    is_owner: m.is_owner,
                    is_me: m.is_me,
                    permission: m.permission.into(),
                    safety_code: m.safety_code,
                    verified: m.verified,
                })
                .collect())
        })
        .await
    }

    /// Sets a member's permission (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_shared_folder_permission(
        &self,
        id: String,
        account: String,
        permission: SharedFolderPermissionRecord,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.set_shared_folder_permission(&id, &account, permission.into()).await?)
        })
        .await
    }

    /// Title and members' limit (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_shared_folder_info(
        &self,
        id: String,
        title: String,
        limit_bytes: u64,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.set_shared_folder_info(&id, &title, limit_bytes).await?) })
            .await
    }

    /// Items shown in a folder (`None` = root).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_list(
        &self,
        id: String,
        parent: Option<String>,
    ) -> R<Vec<SharedFolderEntryRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_list(&id, parent.as_deref())
                .await?
                .into_iter()
                .map(Into::into)
                .collect())
        })
        .await
    }

    /// One item (also in the trash).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_entry(
        &self,
        id: String,
        item: String,
    ) -> R<Option<SharedFolderEntryRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_folder_entry(&id, &item).await?.map(Into::into)) })
            .await
    }

    /// Changes after `since` (0 = everything) and the new anchor.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_changes(
        &self,
        id: String,
        since: u64,
    ) -> R<SharedFolderChangesRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let c = p.shared_folder_changes(&id, since).await?;
            Ok(SharedFolderChangesRecord {
                anchor: c.anchor,
                updated: c.updated.into_iter().map(Into::into).collect(),
                deleted: c.deleted,
            })
        })
        .await
    }

    /// What other people added or changed after the positions in `known`, for notifications (one
    /// request when nothing moved). A folder not in `known` gets a position without news.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_news(
        &self,
        known: Vec<SharedFolderPositionRecord>,
        limit: u32,
    ) -> R<SharedFolderNewsListRecord> {
        let p = self.inner.clone();
        let known = known
            .into_iter()
            .map(|k| {
                let told = k.told.into_iter().map(|r| (r.after, r.until)).collect();
                (k.id, tcore_app::SharedFolderPosition { position: k.position, told })
            })
            .collect();
        runtime::spawn(
            async move { Ok(p.shared_folder_news(&known, limit as usize).await?.into()) },
        )
        .await
    }

    /// Items in the folder trash (trashed themselves).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_trash(&self, id: String) -> R<Vec<SharedFolderEntryRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_trash(&id).await?.into_iter().map(Into::into).collect())
        })
        .await
    }

    /// Versions of a file, newest first.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_versions(
        &self,
        id: String,
        item: String,
    ) -> R<Vec<SharedFolderVersionRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_versions(&id, &item)
                .await?
                .into_iter()
                .map(|v| SharedFolderVersionRecord {
                    version: v.version,
                    size: v.size,
                    modified_ms: v.modified_ms,
                    by: v.by,
                    current: v.current,
                })
                .collect())
        })
        .await
    }

    /// Downloads a file (resumable, hash-checked, atomic rename); returns its size.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_download(
        &self,
        id: String,
        item: String,
        version: Option<String>,
        dest: String,
        progress: Option<Arc<dyn ShareFetchListener>>,
    ) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_download(
                &id,
                &item,
                version.as_deref(),
                &dest,
                progress_of(progress),
            )
            .await?)
        })
        .await
    }

    /// Creates a folder; returns its item id.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_create_dir(
        &self,
        id: String,
        parent: Option<String>,
        name: String,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_create_dir(&id, parent.as_deref(), &name).await?)
        })
        .await
    }

    /// Uploads a new file (resumable).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_upload(
        &self,
        id: String,
        parent: Option<String>,
        name: String,
        src: String,
        progress: Option<Arc<dyn ShareFetchListener>>,
    ) -> R<SharedFolderWriteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_upload(&id, parent.as_deref(), &name, &src, progress_of(progress))
                .await?
                .into())
        })
        .await
    }

    /// Writes a new version (base = the version it was made from; a conflict copy when someone
    /// was first).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_update(
        &self,
        id: String,
        item: String,
        src: String,
        base_version: Option<String>,
        progress: Option<Arc<dyn ShareFetchListener>>,
    ) -> R<SharedFolderWriteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_update(
                &id,
                &item,
                &src,
                base_version.as_deref(),
                progress_of(progress),
            )
            .await?
            .into())
        })
        .await
    }

    /// [`Self::shared_folder_download`] that stops when `token` fires; what was stored stays for
    /// a later call (`<dest>.part*`).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`]; `Cancelled`.
    pub async fn shared_folder_download_cancellable(
        &self,
        id: String,
        item: String,
        version: Option<String>,
        dest: String,
        progress: Option<Arc<dyn ShareFetchListener>>,
        token: Arc<CancelToken>,
    ) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            bridged(&token, |cancel| async move {
                Ok(p.shared_folder_download_cancellable(
                    &id,
                    &item,
                    version.as_deref(),
                    &dest,
                    progress_of(progress),
                    &cancel,
                )
                .await?)
            })
            .await
        })
        .await
    }

    /// [`Self::shared_folder_upload`] that stops when `token` fires. `Cancelled` means nothing
    /// was added; the upload can be resumed, or forgotten with
    /// [`Self::shared_folder_discard_upload`]. `no_symlinks` (Apple platforms): `src` is a real
    /// path another program named; a symlink in any part of it is refused. Call
    /// [`Self::shared_folder_finish_upload`] once the result is stored; until then the same call
    /// returns the same result.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`]; `Cancelled`.
    #[allow(clippy::too_many_arguments)]
    pub async fn shared_folder_upload_cancellable(
        &self,
        id: String,
        parent: Option<String>,
        name: String,
        src: String,
        no_symlinks: bool,
        progress: Option<Arc<dyn ShareFetchListener>>,
        token: Arc<CancelToken>,
    ) -> R<SharedFolderCheckedWriteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            bridged(&token, |cancel| async move {
                Ok(p.shared_folder_upload_cancellable(
                    &id,
                    parent.as_deref(),
                    &name,
                    &src,
                    checked_source(no_symlinks),
                    progress_of(progress),
                    &cancel,
                )
                .await?
                .into())
            })
            .await
        })
        .await
    }

    /// [`Self::shared_folder_update`] that stops when `token` fires, as
    /// [`Self::shared_folder_upload_cancellable`].
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`]; `Cancelled`.
    #[allow(clippy::too_many_arguments)]
    pub async fn shared_folder_update_cancellable(
        &self,
        id: String,
        item: String,
        src: String,
        no_symlinks: bool,
        base_version: Option<String>,
        progress: Option<Arc<dyn ShareFetchListener>>,
        token: Arc<CancelToken>,
    ) -> R<SharedFolderCheckedWriteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            bridged(&token, |cancel| async move {
                Ok(p.shared_folder_update_cancellable(
                    &id,
                    &item,
                    &src,
                    checked_source(no_symlinks),
                    base_version.as_deref(),
                    progress_of(progress),
                    &cancel,
                )
                .await?
                .into())
            })
            .await
        })
        .await
    }

    /// Forgets the interrupted or cancelled upload of `src` (size and modification time as they
    /// were; the file may be gone) and frees what it stored. When the file was added after all,
    /// nothing changes and its item is returned.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`]; the call can then be repeated.
    pub async fn shared_folder_discard_upload(
        &self,
        id: String,
        src: String,
        size: u64,
        modified_ms: i64,
    ) -> R<Option<String>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_discard_upload(&id, &src, size, modified_ms).await?)
        })
        .await
    }

    /// The result of a cancellable upload or update is stored: forgets its journal. Local only.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn shared_folder_finish_upload(
        &self,
        id: String,
        src: String,
        size: u64,
        modified_ms: i64,
    ) -> R<()> {
        Ok(self.inner.shared_folder_finish_upload(&id, &src, size, modified_ms)?)
    }

    /// Whether this device still has changes of the drive item `node` its server has not
    /// confirmed (content not stored yet, or a change not in the op log yet).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn has_pending_changes(&self, node: String) -> R<bool> {
        Ok(self.inner.has_pending_changes(super::node(&node)?)?)
    }

    /// Renames an item.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_rename(&self, id: String, item: String, name: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_folder_rename(&id, &item, &name).await?) }).await
    }

    /// Moves an item (`None` = root).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_move(
        &self,
        id: String,
        item: String,
        parent: Option<String>,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(
            async move { Ok(p.shared_folder_move(&id, &item, parent.as_deref()).await?) },
        )
        .await
    }

    /// Moves an item to the folder trash.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_delete(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_folder_delete(&id, &item).await?) }).await
    }

    /// Restores an item from the folder trash (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_restore(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_folder_restore(&id, &item).await?) }).await
    }

    /// Deletes an item and what is below it for good (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_purge(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_folder_purge(&id, &item).await?) }).await
    }

    /// Makes an old version current again.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folder_restore_version(
        &self,
        id: String,
        item: String,
        version: String,
    ) -> R<SharedFolderWriteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_folder_restore_version(&id, &item, &version).await?.into())
        })
        .await
    }

    /// Every drive folder whose content is a shared folder (owner; cheap, indexed).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn drive_shared_folder_links(&self) -> R<Vec<DriveSharedLinkRecord>> {
        Ok(self
            .inner
            .drive_space_links()?
            .into_iter()
            .map(|(n, space)| DriveSharedLinkRecord { node: hex(n), space })
            .collect())
    }

    /// The shared folder whose content the drive folder `node` shows, if any.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn drive_folder_shared_space(&self, node: String) -> R<Option<String>> {
        Ok(self.inner.drive_folder_space(super::node(&node)?)?)
    }

    /// Stops sharing a folder (owner): the linked drive folder gets the shared folder's current
    /// tree back as normal drive items and the shared folder is deleted for everyone. Returns
    /// the drive folder's id. Calling it again after an interruption continues.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn unshare_shared_folder(
        &self,
        id: String,
        progress: Option<Arc<dyn ShareFetchListener>>,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(hex(p.unshare_shared_folder(&id, progress_of(progress)).await?))
        })
        .await
    }

    /// Waits until the shared-folder revision is greater than `after` and returns it (at once
    /// when it already is). It moves when the server pushes a shared-folder change or join
    /// request and after this profile's own shared-folder writes. Loop it to refresh lists and
    /// signal the File Provider / `DocumentsProvider`; cancel the task to stop.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_folders_changed(&self, after: u64) -> R<u64> {
        // Not spawned: a cancelled wait is dropped with its future (tokio's watch needs no
        // runtime).
        Ok(self.inner.shared_folders_changed(after).await?)
    }
}
