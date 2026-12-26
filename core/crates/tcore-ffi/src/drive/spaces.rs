// SPDX-License-Identifier: Apache-2.0
//! Shared albums between accounts (`tcore_app::Profile` shared-album methods,
//! `docs/format/shared-albums.md`). Ids cross as 32 lower-case hex digits.

use super::{DriveProfile, R, node};
use crate::runtime;

/// Where a shared album stands on this device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SharedAlbumStatusRecord {
    /// Waiting for the owner's device to add this account.
    Pending,
    /// Member or owner.
    Active,
    /// Removed by the owner, or left.
    Removed,
    /// Closed or deleted by the owner.
    Closed,
    /// Stopped for safety (a key changed, rollback, invalid entry).
    Blocked {
        /// Why (English, for the "i").
        reason: String,
    },
    /// This album could not be synced this time (network, server or local file error); the
    /// others are listed as usual and the next refresh tries again.
    Unavailable {
        /// Why (English, for the "i").
        reason: String,
    },
}

/// One shared album.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedAlbumRecord {
    /// Id.
    pub id: String,
    /// Title.
    pub title: String,
    /// This account owns it.
    pub is_owner: bool,
    /// Owner account.
    pub owner: String,
    /// Items outside the album trash.
    pub item_count: u64,
    /// Items in the album trash.
    pub trashed_count: u64,
    /// Active members, owner included.
    pub member_count: u64,
    /// Status.
    pub status: SharedAlbumStatusRecord,
    /// Members' contribution limit (bytes).
    pub contribution_limit: u64,
    /// Contributed so far (bytes).
    pub contributed_bytes: u64,
    /// The library album it publishes (owner's devices).
    pub library_album: Option<String>,
    /// Owner: join requests waiting for Allow or Decline.
    pub pending_joins: u32,
}

/// One item of a shared album.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedAlbumItemRecord {
    /// Id.
    pub id: String,
    /// `photo`, `video`, `live`.
    pub kind: String,
    /// Capture time (Unix ms).
    pub taken_ms: Option<i64>,
    /// Latitude.
    pub lat: Option<f64>,
    /// Longitude.
    pub lon: Option<f64>,
    /// Caption.
    pub caption: Option<String>,
    /// File name.
    pub name: Option<String>,
    /// Width.
    pub width: Option<u32>,
    /// Height.
    pub height: Option<u32>,
    /// Who added it.
    pub added_by: String,
    /// This account added it.
    pub mine: bool,
    /// In the album trash.
    pub trashed: bool,
    /// Original size (bytes).
    pub size: u64,
    /// Has a thumbnail.
    pub has_thumbnail: bool,
}

/// A member.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedMemberRecord {
    /// Account.
    pub account: String,
    /// E-mail.
    pub email: String,
    /// Owner.
    pub is_owner: bool,
    /// This account.
    pub is_me: bool,
    /// 60-digit safety code (empty for oneself).
    pub safety_code: String,
    /// A person compared the code and marked it verified (optional).
    pub verified: bool,
}

/// An invite: show `url` as a link and as a QR code.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedInviteRecord {
    /// The link (contains the secret).
    pub url: String,
    /// Expiry (Unix seconds).
    pub expires_at: i64,
}

/// A photo to add to a shared album.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedContributionRecord {
    /// File path.
    pub path: String,
    /// Media type.
    pub mime: String,
    /// A JPEG thumbnail.
    pub thumbnail: Option<Vec<u8>>,
    /// Capture time (Unix ms).
    pub taken_ms: Option<i64>,
    /// Latitude.
    pub lat: Option<f64>,
    /// Longitude.
    pub lon: Option<f64>,
    /// Width.
    pub width: Option<u32>,
    /// Height.
    pub height: Option<u32>,
    /// File name.
    pub name: Option<String>,
}

/// Where this drive's album storage stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SharedAlbumStorageRecord {
    /// Ready to share.
    Ready,
    /// Tyron storage: the server is setting it up by itself; ask again in a few seconds.
    Preparing,
    /// An own Storage Box: the account password once (`set_up_shared_album_storage`).
    NeedsPassword,
}

/// Someone asks to join an album this account owns: "Jana wants to join 'Holidays'".
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedJoinRequestRecord {
    /// Album id.
    pub album_id: String,
    /// Album title.
    pub album_title: String,
    /// Account asking.
    pub account: String,
    /// Its e-mail.
    pub email: String,
    /// 60-digit safety code (comparing it is optional, behind an "i").
    pub safety_code: String,
    /// When it asked (Unix seconds).
    pub requested_at: i64,
    /// Another key was seen for this account before: compare the code before Allow.
    pub key_changed: bool,
}

/// An open invite link (owner).
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedInviteInfoRecord {
    /// Invite id.
    pub id: String,
    /// Created (Unix seconds).
    pub created_at: i64,
    /// Expires (Unix seconds).
    pub expires_at: i64,
    /// Requests made with it waiting for the owner.
    pub pending: u32,
}

/// A key change that blocked an album: compare `new_safety_code`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedKeyChangeRecord {
    /// Account whose key changed.
    pub account: String,
    /// Its e-mail or label.
    pub email: String,
    /// Safety code computed from the new key.
    pub new_safety_code: String,
    /// Safety code of the key pinned before.
    pub old_safety_code: String,
}

/// What asking to join found.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedJoinedRecord {
    /// Album id.
    pub id: String,
    /// The owner's code as the link shows it (30 digits; the owner's app shows the same as
    /// "your code"); comparing it is optional.
    pub owner_fingerprint: String,
}

impl From<tcore_app::SharedAlbumStatus> for SharedAlbumStatusRecord {
    fn from(s: tcore_app::SharedAlbumStatus) -> Self {
        use tcore_app::SharedAlbumStatus as S;
        match s {
            S::Pending => Self::Pending,
            S::Active => Self::Active,
            S::Removed => Self::Removed,
            S::Closed => Self::Closed,
            S::Blocked { reason } => Self::Blocked { reason },
            S::Unavailable { reason } => Self::Unavailable { reason },
        }
    }
}

impl From<tcore_app::SharedAlbum> for SharedAlbumRecord {
    fn from(a: tcore_app::SharedAlbum) -> Self {
        Self {
            id: a.id,
            title: a.title,
            is_owner: a.is_owner,
            owner: a.owner,
            item_count: a.item_count,
            trashed_count: a.trashed_count,
            member_count: a.member_count,
            status: a.status.into(),
            contribution_limit: a.contribution_limit,
            contributed_bytes: a.contributed_bytes,
            library_album: a.library_album,
            pending_joins: a.pending_joins,
        }
    }
}

impl From<tcore_app::SharedAlbumItem> for SharedAlbumItemRecord {
    fn from(i: tcore_app::SharedAlbumItem) -> Self {
        Self {
            id: i.id,
            kind: i.kind,
            taken_ms: i.taken_ms,
            lat: i.lat,
            lon: i.lon,
            caption: i.caption,
            name: i.name,
            width: i.width,
            height: i.height,
            added_by: i.added_by,
            mine: i.mine,
            trashed: i.trashed,
            size: i.size,
            has_thumbnail: i.has_thumbnail,
        }
    }
}

#[uniffi::export]
impl DriveProfile {
    /// This account's half of the safety code (30 digits).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn shared_album_fingerprint(&self) -> R<String> {
        Ok(self.inner.shared_album_fingerprint()?)
    }

    /// Whether the server can use this drive's album folder (set up once before sharing).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_storage_ready(&self) -> R<bool> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_album_storage_ready().await?) }).await
    }

    /// Sets up the album folder for the server (password re-check).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_up_shared_album_storage(&self, password: Option<String>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.set_up_shared_album_storage(password).await?) }).await
    }

    /// Shares a library album; returns the shared album id.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn share_photo_album(
        &self,
        album: String,
        title: String,
        contribution_limit: u64,
    ) -> R<String> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        runtime::spawn(
            async move { Ok(p.share_photo_album(album, &title, contribution_limit).await?) },
        )
        .await
    }

    /// Title and contribution limit (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_shared_album_info(
        &self,
        id: String,
        title: String,
        contribution_limit: u64,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.set_shared_album_info(&id, &title, contribution_limit).await?)
        })
        .await
    }

    /// A new invite (owner), valid `days` days.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn create_shared_album_invite(&self, id: String, days: u32) -> R<SharedInviteRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let i = p.create_shared_album_invite(&id, days).await?;
            Ok(SharedInviteRecord { url: i.url, expires_at: i.expires_at })
        })
        .await
    }

    /// Accepts an invite link (or scanned QR text); returns the album id.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn accept_shared_album_invite(&self, link: String) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.accept_shared_album_invite(&link).await?.id) }).await
    }

    /// Every shared album (syncs each; the owner's devices add joins and publish changes).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_albums(&self) -> R<Vec<SharedAlbumRecord>> {
        let p = self.inner.clone();
        runtime::spawn(
            async move { Ok(p.shared_albums().await?.into_iter().map(Into::into).collect()) },
        )
        .await
    }

    /// Items of a shared album (album trash included, flagged).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_items(&self, id: String) -> R<Vec<SharedAlbumItemRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_album_items(&id).await?.into_iter().map(Into::into).collect())
        })
        .await
    }

    /// Members with safety codes.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_members(&self, id: String) -> R<Vec<SharedMemberRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_album_members(&id)
                .await?
                .into_iter()
                .map(|m| SharedMemberRecord {
                    account: m.account,
                    email: m.email,
                    is_owner: m.is_owner,
                    is_me: m.is_me,
                    safety_code: m.safety_code,
                    verified: m.verified,
                })
                .collect())
        })
        .await
    }

    /// A thumbnail (JPEG), `None` without one.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_thumbnail(&self, id: String, item: String) -> R<Option<Vec<u8>>> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_album_thumbnail(&id, &item).await?) }).await
    }

    /// Saves an item's original to `dest`; returns its size.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn save_shared_album_item(&self, id: String, item: String, dest: String) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.save_shared_album_item(&id, &item, &dest).await?) }).await
    }

    /// Adds photos (any member, within the owner's limit); returns how many were added.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn add_to_shared_album(
        &self,
        id: String,
        inputs: Vec<SharedContributionRecord>,
    ) -> R<u32> {
        let p = self.inner.clone();
        let inputs = inputs
            .into_iter()
            .map(|i| tcore_app::ContributionInput {
                path: i.path,
                mime: i.mime,
                thumbnail: i.thumbnail,
                taken_ms: i.taken_ms,
                lat: i.lat,
                lon: i.lon,
                width: i.width,
                height: i.height,
                name: i.name,
            })
            .collect();
        runtime::spawn(async move { Ok(p.add_to_shared_album(&id, inputs).await?) }).await
    }

    /// Moves an item to the album trash.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn trash_shared_album_item(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.trash_shared_album_item(&id, &item).await?) }).await
    }

    /// Restores an item from the album trash (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn restore_shared_album_item(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.restore_shared_album_item(&id, &item).await?) }).await
    }

    /// Removes an item for everyone (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn purge_shared_album_item(&self, id: String, item: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.purge_shared_album_item(&id, &item).await?) }).await
    }

    /// Edits a caption.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_shared_album_caption(
        &self,
        id: String,
        item: String,
        caption: String,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.set_shared_album_caption(&id, &item, &caption).await?) })
            .await
    }

    /// Removes a member (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn remove_shared_album_member(&self, id: String, account: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.remove_shared_album_member(&id, &account).await?) }).await
    }

    /// Leaves an album (member).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn leave_shared_album(&self, id: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.leave_shared_album(&id).await?) }).await
    }

    /// Deletes a shared album (owner); the library album stays.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn delete_shared_album(&self, id: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.delete_shared_album(&id).await?) }).await
    }

    /// Forgets a removed, closed or blocked album on this device.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn forget_shared_album(&self, id: String) -> R<()> {
        Ok(self.inner.forget_shared_album(&id)?)
    }

    /// Clears a block after the safety code was compared again (optionally accepting a new key
    /// of one account).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn unblock_shared_album(&self, id: String, accept_new_key_of: Option<String>) -> R<()> {
        Ok(self.inner.unblock_shared_album(&id, accept_new_key_of.as_deref())?)
    }

    /// Where this drive's album storage stands; on Tyron storage the server sets it up by
    /// itself (nothing asked of the person).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_storage(&self) -> R<SharedAlbumStorageRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(match p.shared_album_storage().await? {
                tcore_app::SharedAlbumStorage::Ready => SharedAlbumStorageRecord::Ready,
                tcore_app::SharedAlbumStorage::Preparing => SharedAlbumStorageRecord::Preparing,
                tcore_app::SharedAlbumStorage::NeedsPassword => {
                    SharedAlbumStorageRecord::NeedsPassword
                }
            })
        })
        .await
    }

    /// Asks to join with an invite link or scanned QR text. Returns the album id and the
    /// owner's code (optional to compare). The owner allows the request with one tap.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn join_shared_album(&self, link: String) -> R<SharedJoinedRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let a = p.accept_shared_album_invite(&link).await?;
            Ok(SharedJoinedRecord { id: a.id, owner_fingerprint: a.owner_fingerprint })
        })
        .await
    }

    /// Join requests waiting for this account's Allow (all albums it owns).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_join_requests(&self) -> R<Vec<SharedJoinRequestRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_album_join_requests()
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

    /// Allows a join request (owner). `accept_changed_key` only after comparing the code of a
    /// request with `key_changed`.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn allow_shared_album_join(
        &self,
        id: String,
        account: String,
        accept_changed_key: bool,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.allow_shared_album_join(&id, &account, accept_changed_key).await?)
        })
        .await
    }

    /// Declines a join request (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn decline_shared_album_join(&self, id: String, account: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.decline_shared_album_join(&id, &account).await?) }).await
    }

    /// Open invite links of an album (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_album_invites(&self, id: String) -> R<Vec<SharedInviteInfoRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(p.shared_album_invites(&id)
                .await?
                .into_iter()
                .map(|i| SharedInviteInfoRecord {
                    id: i.id,
                    created_at: i.created_at,
                    expires_at: i.expires_at,
                    pending: i.pending,
                })
                .collect())
        })
        .await
    }

    /// Revokes an invite link (owner).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn revoke_shared_album_invite(&self, id: String, invite: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.revoke_shared_album_invite(&id, &invite).await?) }).await
    }

    /// The key change that blocked an album (the code from the new key), if that is the block.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn shared_album_key_change(&self, id: String) -> R<Option<SharedKeyChangeRecord>> {
        Ok(self.inner.shared_album_key_change(&id)?.map(|k| SharedKeyChangeRecord {
            account: k.account,
            email: k.email,
            new_safety_code: k.new_safety_code,
            old_safety_code: k.old_safety_code,
        }))
    }

    /// Marks a member's safety code as compared (or not). Optional.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn set_shared_album_member_verified(&self, account: String, verified: bool) -> R<()> {
        Ok(self.inner.set_shared_album_member_verified(&account, verified)?)
    }

    /// The owner's upkeep of its shared albums now (also runs by itself in the background).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn shared_albums_upkeep(&self) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.shared_albums_upkeep().await?) }).await
    }
}
