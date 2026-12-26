// SPDX-License-Identifier: Apache-2.0
//! Share links for the apps (`docs/format/shares.md`; `tcore_app` share API).
//!
//! - Sender: [`DriveProfile`] methods — the reader state and set-up, creating a link with a
//!   progress listener and cancellation, listing, extending, revoking, cleaning up; saving a
//!   received item into the library or the drive.
//! - Recipient: [`ShareLinkReader`], opened from a link string without a profile or an account.
//!
//! Ids cross as 32 lower-case hex digits. Large content never crosses: renditions, thumbnails and
//! originals are passed as file paths, fetched objects are written to a path the app gives.
//! Links are full URLs with their key: never log them. Cancelling the token of `create_share`
//! stops the upload, deletes the folder on the storage and fails with `Cancelled`.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use tcore_app::{
    CallCancel, LocalOriginal, OriginalSource, PhotoItemType, PhotoShareInput, ReaderSettings,
    RenditionInput, ShareItemInput, ShareKind, ShareProgress, ShareProgressPhase, ShareReader,
    ShareReaderState, ShareRequest, ShareStatus, ShareSummary, SharedItemType, SharedObjectRole,
};

use super::{DriveError, DriveProfile, PlatformKind, R, hex, hex16, node};
use crate::cancel::CancelToken;
use crate::runtime;

/// Runs `make(cancel)` and, when `token` fires, cancels the core call's own token instead of
/// dropping the future, so the core can clean up (delete a half-written folder) before it
/// returns `Cancelled`.
pub(super) async fn bridged<T, F, Fut>(token: &CancelToken, make: F) -> R<T>
where
    F: FnOnce(CallCancel) -> Fut,
    Fut: Future<Output = R<T>>,
{
    let call = CallCancel::new();
    let fut = make(call.clone());
    tokio::pin!(fut);
    let mut fired = false;
    loop {
        tokio::select! {
            biased;
            () = token.cancelled(), if !fired => {
                call.cancel();
                fired = true;
            }
            r = &mut fut => return r,
        }
    }
}

fn digest(text: &str) -> R<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(DriveError::InvalidInput { reason: "sha256".into() });
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| DriveError::InvalidInput { reason: "sha256".into() })?;
    }
    Ok(out)
}

fn share_id(text: &str) -> R<[u8; 16]> {
    tcore_meta::sealed::parse_id_hex(&text.to_ascii_lowercase())
        .ok_or_else(|| DriveError::InvalidInput { reason: "share id".into() })
}

/// Photos (tPhotos, `/p`) or files (tDrive, `/f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ShareLinkKind {
    /// Photos, videos, Live Photos.
    Photos,
    /// Files and folders.
    Files,
}

impl From<ShareLinkKind> for ShareKind {
    fn from(k: ShareLinkKind) -> Self {
        match k {
            ShareLinkKind::Photos => Self::Photos,
            ShareLinkKind::Files => Self::Files,
        }
    }
}

impl From<ShareKind> for ShareLinkKind {
    fn from(k: ShareKind) -> Self {
        match k {
            ShareKind::Photos => Self::Photos,
            ShareKind::Files => Self::Files,
        }
    }
}

/// Whether links can be created now.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ShareReaderStateKind {
    /// Links can be created.
    Ready,
    /// The one-time set-up is needed (`set_up_share_reader`), with the account password when
    /// `requires_password`.
    NotSetUp { requires_password: bool },
    /// This server does not serve links.
    Unsupported,
}

impl From<ShareReaderState> for ShareReaderStateKind {
    fn from(s: ShareReaderState) -> Self {
        match s {
            ShareReaderState::Ready => Self::Ready,
            ShareReaderState::NotSetUp { requires_password } => {
                Self::NotSetUp { requires_password }
            }
            ShareReaderState::Unsupported => Self::Unsupported,
        }
    }
}

/// A finished local file: a rendition (JPEG, MP4), a thumbnail (JPEG ≤ 256 KiB).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareFileRecord {
    /// Path of the file (complete before the call).
    pub path: String,
    /// Media type (`image/jpeg`, `video/mp4`, …).
    pub mime: String,
    /// Its SHA-256 (64 hex) if the app recorded one when it finished the file; checked.
    #[uniffi(default = None)]
    pub sha256: Option<String>,
}

impl ShareFileRecord {
    fn rendition(&self) -> R<RenditionInput> {
        Ok(RenditionInput {
            path: PathBuf::from(&self.path),
            mime: self.mime.clone(),
            sha256: self.sha256.as_deref().map(digest).transpose()?,
        })
    }
}

/// Where a photo's original comes from.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ShareOriginalKind {
    /// The library's verified copy (hard links on the storage).
    Library,
    /// A local file, encrypted under a fresh key.
    Local { file: ShareFileRecord },
    /// The library's copy when it is uploaded and verified, else the local file.
    LibraryOrLocal { file: ShareFileRecord },
}

impl ShareOriginalKind {
    fn source(&self) -> OriginalSource {
        let local = |f: &ShareFileRecord| LocalOriginal {
            path: PathBuf::from(&f.path),
            mime: f.mime.clone(),
        };
        match self {
            Self::Library => OriginalSource::Library,
            Self::Local { file } => OriginalSource::Local(local(file)),
            Self::LibraryOrLocal { file } => OriginalSource::LibraryOrLocal(local(file)),
        }
    }
}

/// The type of a photo item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SharePhotoKind {
    /// A still.
    Photo,
    /// A video.
    Video,
    /// A Live Photo.
    Live,
}

/// One photo item of a `photos` link: renditions from the app, the original optional.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharePhotoRecord {
    /// Photo, video or Live Photo.
    pub kind: SharePhotoKind,
    /// The library asset (32 hex), if known.
    #[uniffi(default = None)]
    pub asset: Option<String>,
    /// The photo's source key (on iOS the photo-library identifier).
    #[uniffi(default = None)]
    pub source_key: Option<String>,
    /// The displayed rendition (JPEG still or H.264 MP4).
    pub web: ShareFileRecord,
    /// A Live Photo's motion (MP4).
    #[uniffi(default = None)]
    pub motion: Option<ShareFileRecord>,
    /// The thumbnail (JPEG).
    #[uniffi(default = None)]
    pub thumbnail: Option<ShareFileRecord>,
    /// Pixels of the displayed rendition.
    pub width: u32,
    /// Pixels of the displayed rendition.
    pub height: u32,
    /// Duration (video, motion), ms.
    pub duration_ms: u64,
    /// Capture time `YYYY-MM-DDTHH:MM:SS`, local, no zone.
    #[uniffi(default = None)]
    pub taken: Option<String>,
    /// The original ("Include originals").
    #[uniffi(default = None)]
    pub original: Option<ShareOriginalKind>,
    /// A Live Photo's original video (with originals).
    #[uniffi(default = None)]
    pub original_motion: Option<ShareOriginalKind>,
    /// The original's file name (with an original).
    #[uniffi(default = None)]
    pub name: Option<String>,
}

/// One input of a link.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[allow(clippy::large_enum_variant, reason = "a request holds at most 1 000 inputs, briefly")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ShareItemRecord {
    /// A photo item (`photos` links).
    Photo { photo: SharePhotoRecord },
    /// A drive file, or a folder with everything in it (`files` links).
    DriveNode { id: String },
    /// A drive folder's contents at the link's root: a folder link (`files` links).
    DriveFolderContents { id: String },
    /// A local file not in the drive (`files` links).
    LocalFile {
        path: String,
        name: String,
        mime: Option<String>,
        thumbnail: Option<ShareFileRecord>,
    },
}

/// What to share.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareRequestRecord {
    /// Photos or files.
    pub kind: ShareLinkKind,
    /// Title (≤ 200 bytes).
    #[uniffi(default = None)]
    pub title: Option<String>,
    /// Expiry, unix seconds.
    pub expires_at: u64,
    /// The items in display order (1 … 1 000 after folders are expanded).
    pub items: Vec<ShareItemRecord>,
}

impl ShareRequestRecord {
    fn request(&self) -> R<ShareRequest> {
        let items = self
            .items
            .iter()
            .map(|i| {
                Ok(match i {
                    ShareItemRecord::Photo { photo: p } => ShareItemInput::Photo(PhotoShareInput {
                        item_type: match p.kind {
                            SharePhotoKind::Photo => PhotoItemType::Photo,
                            SharePhotoKind::Video => PhotoItemType::Video,
                            SharePhotoKind::Live => PhotoItemType::Live,
                        },
                        asset: p.asset.as_deref().map(node).transpose()?,
                        source_key: p.source_key.clone(),
                        web: p.web.rendition()?,
                        motion: p.motion.as_ref().map(ShareFileRecord::rendition).transpose()?,
                        thumbnail: p
                            .thumbnail
                            .as_ref()
                            .map(ShareFileRecord::rendition)
                            .transpose()?,
                        width: p.width,
                        height: p.height,
                        duration_ms: p.duration_ms,
                        taken: p.taken.clone(),
                        original: p.original.as_ref().map(ShareOriginalKind::source),
                        original_motion: p.original_motion.as_ref().map(ShareOriginalKind::source),
                        name: p.name.clone(),
                    }),
                    ShareItemRecord::DriveNode { id } => {
                        ShareItemInput::DriveNode { node: node(id)? }
                    }
                    ShareItemRecord::DriveFolderContents { id } => {
                        ShareItemInput::DriveFolderContents { node: node(id)? }
                    }
                    ShareItemRecord::LocalFile { path, name, mime, thumbnail } => {
                        ShareItemInput::LocalFile {
                            path: PathBuf::from(path),
                            name: name.clone(),
                            mime: mime.clone(),
                            thumbnail: thumbnail
                                .as_ref()
                                .map(ShareFileRecord::rendition)
                                .transpose()?,
                        }
                    }
                })
            })
            .collect::<R<Vec<_>>>()?;
        Ok(ShareRequest {
            kind: self.kind.into(),
            title: self.title.clone(),
            expires_at: self.expires_at,
            items,
        })
    }
}

/// Where creating a link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ShareProgressPhaseKind {
    /// Checking inputs, hashing files.
    Preparing,
    /// Encrypting and uploading.
    Uploading,
    /// Registering with the server.
    Registering,
}

/// Progress of `create_share`: phases in order, bytes within the upload never going backwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ShareProgressRecord {
    /// The phase.
    pub phase: ShareProgressPhaseKind,
    /// Bytes done.
    pub completed_bytes: u64,
    /// Bytes in all.
    pub total_bytes: u64,
}

impl From<ShareProgress> for ShareProgressRecord {
    fn from(p: ShareProgress) -> Self {
        Self {
            phase: match p.phase {
                ShareProgressPhase::Preparing => ShareProgressPhaseKind::Preparing,
                ShareProgressPhase::Uploading => ShareProgressPhaseKind::Uploading,
                ShareProgressPhase::Registering => ShareProgressPhaseKind::Registering,
            },
            completed_bytes: p.completed_bytes,
            total_bytes: p.total_bytes,
        }
    }
}

/// Receives progress (called on a core thread; return quickly).
#[uniffi::export(foreign)]
pub trait ShareProgressListener: Send + Sync {
    /// The latest progress.
    fn on_progress(&self, progress: ShareProgressRecord);
}

/// Receives the progress of a fetch: bytes written of the total.
#[uniffi::export(foreign)]
pub trait ShareFetchListener: Send + Sync {
    /// Bytes done of `total`.
    fn on_progress(&self, done: u64, total: u64);
}

/// The state of a link.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ShareStatusKind {
    /// Served.
    Active,
    /// Past its expiry.
    Expired,
    /// Revoked.
    Revoked,
    /// Removed by the operator (`reason` as in [`DriveError::ShareRemoved`]).
    Removed { reason: String },
}

/// One of the account's links. `Debug` leaves the link out (it carries the key).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareLinkRecord {
    /// Share id (32 hex).
    pub id: String,
    /// The full link with its key (show and copy as a whole; never log).
    pub url: String,
    /// Photos or files.
    pub kind: ShareLinkKind,
    /// Title.
    pub title: Option<String>,
    /// Items.
    pub item_count: u32,
    /// Originals included.
    pub includes_originals: bool,
    /// Registration time (unix seconds).
    pub created_at: i64,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// State.
    pub status: ShareStatusKind,
    /// The drive file and folder node ids the link was made from (32 hex each, manifest
    /// order), for the sender's devices only: a folder link lists the folder's contents, not
    /// the folder. Empty for photos links.
    pub item_refs: Vec<String>,
}

impl std::fmt::Debug for ShareLinkRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareLinkRecord")
            .field("id", &self.id)
            .field("url", &"<redacted>")
            .field("kind", &self.kind)
            .field("item_count", &self.item_count)
            .field("status", &self.status)
            .field("item_refs", &self.item_refs.len())
            .finish_non_exhaustive()
    }
}

impl From<ShareSummary> for ShareLinkRecord {
    fn from(s: ShareSummary) -> Self {
        Self {
            id: hex16(&s.id),
            url: s.url.to_string(),
            kind: s.kind.into(),
            title: s.title,
            item_count: s.item_count,
            includes_originals: s.includes_originals,
            created_at: s.created_at,
            expires_at: s.expires_at,
            status: match s.status {
                ShareStatus::Active => ShareStatusKind::Active,
                ShareStatus::Expired => ShareStatusKind::Expired,
                ShareStatus::Revoked => ShareStatusKind::Revoked,
                ShareStatus::Removed { reason } => ShareStatusKind::Removed { reason },
            },
            item_refs: s.item_refs.into_iter().map(hex).collect(),
        }
    }
}

/// What a cleanup did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ShareCleanupRecord {
    /// Folders of expired or revoked links deleted.
    pub ended: u32,
    /// Orphan or pending folders deleted.
    pub orphans: u32,
    /// Folders of removed links kept.
    pub kept_removed: u32,
}

#[uniffi::export]
impl DriveProfile {
    /// Whether links can be created now.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`], [`DriveError::StorageNotConnected`], network errors.
    pub async fn share_reader_state(&self, token: Arc<CancelToken>) -> R<ShareReaderStateKind> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.share_reader_state().await?.into()) }).await
        })
        .await
    }

    /// The one-time set-up of links: the server re-checks `password` and gets a read-only key
    /// for this drive's storage, then proves it can read a probe.
    ///
    /// # Errors
    ///
    /// [`DriveError::PasswordRequired`], [`DriveError::InvalidCredentials`],
    /// [`DriveError::SharesUnsupported`], [`DriveError::StorageUnreachable`] (the server could
    /// not read the storage), [`DriveError::RateLimited`], [`DriveError::Offline`].
    pub async fn set_up_share_reader(
        &self,
        password: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.set_up_share_reader(password).await?) }).await
        })
        .await
    }

    /// Creates a link. `listener` gets the progress; cancelling `token` stops the upload,
    /// deletes the folder and fails with [`DriveError::Cancelled`]. Returns the link only after
    /// the server registered it.
    ///
    /// # Errors
    ///
    /// [`DriveError::ShareRefused`] (with the server's code), [`DriveError::SharesUnsupported`],
    /// [`DriveError::InvalidInput`], [`DriveError::Rejected`] (still uploading, original not in
    /// the library), [`DriveError::RateLimited`], [`DriveError::Offline`],
    /// [`DriveError::StorageUnreachable`], [`DriveError::LocalFile`], [`DriveError::Cancelled`].
    pub async fn create_share(
        &self,
        request: ShareRequestRecord,
        listener: Option<Arc<dyn ShareProgressListener>>,
        token: Arc<CancelToken>,
    ) -> R<ShareLinkRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let request = request.request()?;
            let progress: Option<tcore_app::ShareProgressFn> = listener.map(|l| {
                Arc::new(move |pr: ShareProgress| l.on_progress(pr.into()))
                    as tcore_app::ShareProgressFn
            });
            bridged(&token, |call| async move {
                Ok(p.create_share(request, progress, &call).await?.into())
            })
            .await
        })
        .await
    }

    /// The account's links (newest first, all kinds and states the server lists).
    ///
    /// # Errors
    ///
    /// [`DriveError::SharesUnsupported`], network and server errors.
    pub async fn list_shares(&self, token: Arc<CancelToken>) -> R<Vec<ShareLinkRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async {
                Ok(p.list_shares().await?.into_iter().map(Into::into).collect())
            })
            .await
        })
        .await
    }

    /// Changes a link's expiry (unix seconds); returns the stored expiry. Lengthening needs the
    /// account password.
    ///
    /// # Errors
    ///
    /// [`DriveError::PasswordRequired`], [`DriveError::InvalidCredentials`],
    /// [`DriveError::NotFound`], [`DriveError::ShareExpired`], [`DriveError::ShareRevoked`],
    /// [`DriveError::ShareRemoved`], [`DriveError::Changed`], network and server errors.
    pub async fn extend_share(
        &self,
        id: String,
        expires_at: u64,
        password: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<i64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let id = share_id(&id)?;
            super::cancellable(&token, async {
                Ok(p.extend_share(&id, expires_at, password).await?)
            })
            .await
        })
        .await
    }

    /// Revokes a link (idempotent) and deletes its folder on the storage.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotFound`], [`DriveError::SharesUnsupported`], network and server errors.
    pub async fn revoke_share(&self, id: String, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let id = share_id(&id)?;
            super::cancellable(&token, async { Ok(p.revoke_share(&id).await?) }).await
        })
        .await
    }

    /// Deletes the folders of expired and revoked links, orphan folders older than a day and
    /// pending ones the server does not know; removed links keep theirs.
    ///
    /// # Errors
    ///
    /// [`DriveError::SharesUnsupported`], network, server and storage errors.
    pub async fn clean_up_shares(&self, token: Arc<CancelToken>) -> R<ShareCleanupRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async {
                let c = p.clean_up_shares().await?;
                Ok(ShareCleanupRecord {
                    ended: c.ended,
                    orphans: c.orphans,
                    kept_removed: c.kept_removed,
                })
            })
            .await
        })
        .await
    }

    /// Turns links off for the account: the server's reader key is destroyed and every live
    /// link revoked. Returns how many were revoked.
    ///
    /// # Errors
    ///
    /// [`DriveError::SharesUnsupported`], network and server errors.
    pub async fn remove_share_reader(&self, token: Arc<CancelToken>) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.remove_share_reader().await?) }).await
        })
        .await
    }

    /// Saves a received photo item to this account's library (its original if the link has it,
    /// else its rendition); returns the asset id.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] (not a photo), as [`ShareLinkReader::fetch_to`].
    pub async fn import_shared_photo(
        &self,
        reader: Arc<ShareLinkReader>,
        index: u32,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            bridged(&token, |call| async move {
                Ok(hex(p
                    .import_shared_photo(&reader.inner, index, &call)
                    .await
                    .map_err(reader_error)?))
            })
            .await
        })
        .await
    }

    /// Saves a received file item into the drive folder `parent`; returns the new item's id.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] (not a file), as [`ShareLinkReader::fetch_to`].
    pub async fn import_shared_file(
        &self,
        reader: Arc<ShareLinkReader>,
        index: u32,
        parent: String,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let parent = node(&parent)?;
            bridged(&token, |call| async move {
                Ok(hex(p
                    .import_shared_file(&reader.inner, index, parent, &call)
                    .await
                    .map_err(reader_error)?))
            })
            .await
        })
        .await
    }
}

// ------------------------------------------------------------------------------------------
// Recipient

/// How a recipient identifies itself.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareReaderSettings {
    /// Platform.
    pub platform: PlatformKind,
    /// App version `MAJOR.MINOR.PATCH`.
    pub app_version: String,
    /// Accept `http://localhost…` links (development builds only).
    #[uniffi(default = false)]
    pub allow_http_localhost: bool,
}

/// The type of a received item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SharedItemKind {
    /// A still.
    Photo,
    /// A video.
    Video,
    /// A Live Photo.
    Live,
    /// A file.
    File,
    /// A folder.
    Folder,
    /// Needs a newer app.
    Unknown,
}

/// Which object of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SharedObjectKind {
    /// The displayed rendition.
    Web,
    /// A Live Photo's motion.
    Motion,
    /// The original (files: the file).
    Original,
    /// A Live Photo's original video.
    OriginalMotion,
}

impl From<SharedObjectKind> for SharedObjectRole {
    fn from(k: SharedObjectKind) -> Self {
        match k {
            SharedObjectKind::Web => Self::Web,
            SharedObjectKind::Motion => Self::Motion,
            SharedObjectKind::Original => Self::Original,
            SharedObjectKind::OriginalMotion => Self::OriginalMotion,
        }
    }
}

impl From<SharedObjectRole> for SharedObjectKind {
    fn from(r: SharedObjectRole) -> Self {
        match r {
            SharedObjectRole::Web => Self::Web,
            SharedObjectRole::Motion => Self::Motion,
            SharedObjectRole::Original => Self::Original,
            SharedObjectRole::OriginalMotion => Self::OriginalMotion,
        }
    }
}

/// One object of a received item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharedObjectRecord {
    /// Which one.
    pub kind: SharedObjectKind,
    /// Plaintext size.
    pub size: u64,
    /// Media type as the sender wrote it.
    pub mime: String,
    /// Whether it may be shown inline; otherwise offer it for download only.
    pub inline: bool,
}

/// One received item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharedItemRecord {
    /// Index in the link.
    pub index: u32,
    /// Type.
    pub kind: SharedItemKind,
    /// Name as the sender wrote it (display isolated).
    pub name: Option<String>,
    /// The name made safe as a file name.
    pub file_name: Option<String>,
    /// Containing folder item, `None` at the root.
    pub parent: Option<u32>,
    /// Pixels.
    pub width: u64,
    /// Pixels.
    pub height: u64,
    /// Duration, ms.
    pub duration_ms: u64,
    /// Capture time.
    pub taken: Option<String>,
    /// Has a thumbnail.
    pub has_thumbnail: bool,
    /// Objects.
    pub objects: Vec<SharedObjectRecord>,
}

impl From<tcore_app::SharedItem> for SharedItemRecord {
    fn from(i: tcore_app::SharedItem) -> Self {
        Self {
            index: i.index,
            kind: match i.item_type {
                SharedItemType::Photo => SharedItemKind::Photo,
                SharedItemType::Video => SharedItemKind::Video,
                SharedItemType::Live => SharedItemKind::Live,
                SharedItemType::File => SharedItemKind::File,
                SharedItemType::Folder => SharedItemKind::Folder,
                SharedItemType::Unknown => SharedItemKind::Unknown,
            },
            name: i.name,
            file_name: i.file_name,
            parent: i.parent,
            width: i.width,
            height: i.height,
            duration_ms: i.duration_ms,
            taken: i.taken,
            has_thumbnail: i.has_thumbnail,
            objects: i
                .objects
                .into_iter()
                .map(|o| SharedObjectRecord {
                    kind: o.role.into(),
                    size: o.size,
                    mime: o.mime,
                    inline: o.inline,
                })
                .collect(),
        }
    }
}

/// A reader error: an unknown link is [`DriveError::ShareNotFound`].
fn reader_error(e: tcore_app::AppError) -> DriveError {
    match e {
        tcore_app::AppError::NotFound => DriveError::ShareNotFound,
        other => other.into(),
    }
}

/// An open link (recipient): opened from the link string, no profile or account needed.
#[derive(Debug, uniffi::Object)]
pub struct ShareLinkReader {
    inner: Arc<ShareReader>,
}

#[uniffi::export]
impl ShareLinkReader {
    /// Opens `link`: status from the link's host, then the manifest, verified (share id,
    /// signature, every rule) before anything is shown.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] (not a link), [`DriveError::ShareNewerVersion`],
    /// [`DriveError::ShareNotFound`], [`DriveError::ShareExpired`], [`DriveError::ShareRevoked`],
    /// [`DriveError::ShareRemoved`], [`DriveError::RateLimited`], [`DriveError::Offline`],
    /// [`DriveError::Integrity`].
    #[uniffi::constructor]
    pub async fn open(
        link: String,
        settings: ShareReaderSettings,
        token: Arc<CancelToken>,
    ) -> R<Arc<Self>> {
        runtime::spawn(async move {
            let s = ReaderSettings {
                platform: tcore_app::Platform::from(settings.platform),
                app_version: settings.app_version,
                allow_http_localhost: settings.allow_http_localhost,
            };
            bridged(&token, |call| async move {
                let inner = ShareReader::open(&link, &s, &call).await.map_err(reader_error)?;
                Ok(Arc::new(Self { inner: Arc::new(inner) }))
            })
            .await
        })
        .await
    }

    /// The share id (32 hex).
    #[must_use]
    pub fn share_id(&self) -> String {
        hex16(&self.inner.share_id())
    }

    /// Photos or files.
    #[must_use]
    pub fn kind(&self) -> ShareLinkKind {
        self.inner.kind().into()
    }

    /// Title (sender text).
    #[must_use]
    pub fn title(&self) -> Option<String> {
        self.inner.title()
    }

    /// Expiry (unix seconds).
    #[must_use]
    pub fn expires_at(&self) -> i64 {
        self.inner.expires_at()
    }

    /// The items in display order.
    #[must_use]
    pub fn items(&self) -> Vec<SharedItemRecord> {
        self.inner.items().into_iter().map(Into::into).collect()
    }

    /// Writes item `index`'s thumbnail (JPEG) to `path`; `false` if it has none.
    ///
    /// # Errors
    ///
    /// [`DriveError::ShareNotFound`] (no such item), [`DriveError::Integrity`], network errors.
    pub async fn thumbnail_to(&self, index: u32, path: String, token: Arc<CancelToken>) -> R<bool> {
        let me = self.clone_handle();
        runtime::spawn(async move {
            bridged(&token, |call| async move {
                me.thumbnail_to(index, std::path::Path::new(&path), &call)
                    .await
                    .map_err(reader_error)
            })
            .await
        })
        .await
    }

    /// Streams object `kind` of item `index` to `path` (decrypted, every segment checked against
    /// the manifest; through a `.part` file renamed when complete; resumable). Returns its size.
    ///
    /// # Errors
    ///
    /// [`DriveError::ShareNotFound`] (no such object), [`DriveError::Integrity`],
    /// [`DriveError::ShareExpired`], [`DriveError::ShareRevoked`], [`DriveError::ShareRemoved`],
    /// [`DriveError::RateLimited`], [`DriveError::Offline`], [`DriveError::LocalFile`],
    /// [`DriveError::Cancelled`].
    pub async fn fetch_to(
        &self,
        index: u32,
        kind: SharedObjectKind,
        path: String,
        listener: Option<Arc<dyn ShareFetchListener>>,
        token: Arc<CancelToken>,
    ) -> R<u64> {
        let me = self.clone_handle();
        runtime::spawn(async move {
            let progress: Option<Arc<dyn Fn(u64, u64) + Send + Sync>> = listener.map(|l| {
                Arc::new(move |d: u64, t: u64| l.on_progress(d, t))
                    as Arc<dyn Fn(u64, u64) + Send + Sync>
            });
            bridged(&token, |call| async move {
                me.fetch(index, kind.into(), std::path::Path::new(&path), progress, &call)
                    .await
                    .map_err(reader_error)
            })
            .await
        })
        .await
    }

    /// Reports the link to the server's operator (`category`: `illegal_content`, `copyright`,
    /// `malware`, `abuse`, `other`; `text` ≤ 2 000 bytes, `contact` ≤ 254 bytes).
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`], [`DriveError::RateLimited`], [`DriveError::Offline`].
    pub async fn report(
        &self,
        category: String,
        text: Option<String>,
        contact: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let me = self.clone_handle();
        runtime::spawn(async move {
            bridged(&token, |call| async move {
                me.report(&category, text.as_deref(), contact.as_deref(), &call)
                    .await
                    .map_err(reader_error)
            })
            .await
        })
        .await
    }
}

impl ShareLinkReader {
    /// The exported methods take `&self`; spawned work needs an owned handle.
    fn clone_handle(&self) -> Arc<ShareReader> {
        Arc::clone(&self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::test_support::block_on_foreign;

    fn settings() -> ShareReaderSettings {
        ShareReaderSettings {
            platform: PlatformKind::Ios,
            app_version: "1.0.0".into(),
            allow_http_localhost: false,
        }
    }

    #[test]
    fn link_records_carry_drive_node_refs_and_hide_the_url() {
        let summary = ShareSummary {
            id: [0xab; 16],
            url: "https://share.example.org/f/AAAAAAAAAAAAAAAAAAAAAA#secret".to_owned().into(),
            kind: ShareKind::Files,
            title: Some("Docs".into()),
            item_count: 3,
            includes_originals: true,
            created_at: 1,
            expires_at: 2,
            status: ShareStatus::Active,
            record_version: 1,
            item_refs: vec![tcore_app::NodeId([1; 16]), tcore_app::NodeId([0xfe; 16])],
        };
        let record = ShareLinkRecord::from(summary);
        assert_eq!(record.item_refs, vec!["01".repeat(16), "fe".repeat(16)]);
        assert_eq!(record.id, "ab".repeat(16));
        let debug = format!("{record:?}");
        assert!(!debug.contains("secret") && !debug.contains("share.example"), "{debug}");
    }

    #[test]
    fn links_that_cannot_be_opened_fail_before_the_network() {
        let r = block_on_foreign(ShareLinkReader::open(
            "hello".into(),
            settings(),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::InvalidInput { .. })), "{r:?}");
        let newer =
            format!("https://share.example.org/p/AAAAAAAAAAAAAAAAAAAAAA#{}", "A".repeat(44));
        let r = block_on_foreign(ShareLinkReader::open(
            newer,
            settings(),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::ShareNewerVersion)), "{r:?}");
        let insecure = format!("http://localhost:9/p/AAAAAAAAAAAAAAAAAAAAAA#{}", "A".repeat(43));
        let r = block_on_foreign(ShareLinkReader::open(
            insecure,
            settings(),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::InvalidInput { .. })), "{r:?}");
    }

    #[test]
    fn a_cancelled_open_reports_cancelled() {
        let token = Arc::new(CancelToken::new());
        token.cancel();
        // A link to a closed local port: the call is cancelled before it could fail.
        let link = format!("http://localhost:9/p/AAAAAAAAAAAAAAAAAAAAAA#{}", "A".repeat(43));
        let s = ShareReaderSettings { allow_http_localhost: true, ..settings() };
        let r = block_on_foreign(ShareLinkReader::open(link, s, token));
        assert!(matches!(r, Err(DriveError::Cancelled | DriveError::Offline)), "{r:?}");
    }

    #[test]
    fn share_errors_map_to_their_variants() {
        use tcore_app::AppError;
        assert_eq!(
            DriveError::from(AppError::ShareGone { state: "expired".into() }),
            DriveError::ShareExpired
        );
        assert_eq!(
            DriveError::from(AppError::ShareGone { state: "revoked".into() }),
            DriveError::ShareRevoked
        );
        assert_eq!(
            DriveError::from(AppError::ShareRemoved { reason: "copyright".into() }),
            DriveError::ShareRemoved { reason: "copyright".into() }
        );
        assert_eq!(
            DriveError::from(AppError::ShareRefused { code: "too_many_shares".into() }),
            DriveError::ShareRefused { code: "too_many_shares".into() }
        );
        assert_eq!(DriveError::from(AppError::SharesUnsupported), DriveError::SharesUnsupported);
        assert_eq!(DriveError::from(AppError::PasswordRequired), DriveError::PasswordRequired);
        assert_eq!(DriveError::from(AppError::ShareNewerVersion), DriveError::ShareNewerVersion);
        assert_eq!(
            DriveError::from(AppError::RateLimited { retry_after_secs: 5 }),
            DriveError::RateLimited { retry_after_secs: 5 }
        );
        assert_eq!(DriveError::from(AppError::Offline), DriveError::Offline);
        assert_eq!(reader_error(AppError::NotFound), DriveError::ShareNotFound);
    }

    #[test]
    fn requests_convert_with_their_ids_and_hashes() {
        let id = "0123456789abcdef0123456789abcdef".to_owned();
        let file =
            |p: &str| ShareFileRecord { path: p.into(), mime: "image/jpeg".into(), sha256: None };
        let rec = ShareRequestRecord {
            kind: ShareLinkKind::Photos,
            title: Some("t".into()),
            expires_at: 100,
            items: vec![ShareItemRecord::Photo {
                photo: SharePhotoRecord {
                    kind: SharePhotoKind::Live,
                    asset: Some(id.clone()),
                    source_key: None,
                    web: ShareFileRecord { sha256: Some("ab".repeat(32)), ..file("/w.jpg") },
                    motion: Some(file("/m.mp4")),
                    thumbnail: None,
                    width: 1,
                    height: 2,
                    duration_ms: 3,
                    taken: None,
                    original: Some(ShareOriginalKind::LibraryOrLocal { file: file("/o.heic") }),
                    original_motion: None,
                    name: Some("IMG_1.HEIC".into()),
                },
            }],
        };
        let req = rec.request().unwrap();
        assert_eq!(req.kind, ShareKind::Photos);
        let ShareItemInput::Photo(p) = &req.items[0] else { panic!("photo") };
        assert_eq!(p.item_type, PhotoItemType::Live);
        assert_eq!(p.asset.map(hex), Some(id.clone()));
        assert_eq!(p.web.sha256, Some([0xab; 32]));
        assert!(matches!(p.original, Some(OriginalSource::LibraryOrLocal(_))));
        let bad = ShareRequestRecord {
            items: vec![ShareItemRecord::DriveNode { id: "zz".into() }],
            ..rec.clone()
        };
        assert!(matches!(bad.request(), Err(DriveError::InvalidInput { .. })));
        let mut bad_hash = rec;
        if let ShareItemRecord::Photo { photo } = &mut bad_hash.items[0] {
            photo.web.sha256 = Some("xy".repeat(32));
        }
        assert!(matches!(bad_hash.request(), Err(DriveError::InvalidInput { .. })));
        assert!(share_id("nope").is_err());
        assert_eq!(share_id(&id.to_uppercase()).unwrap()[0], 0x01);
    }

    #[test]
    fn a_listener_receives_progress_records() {
        use std::sync::Mutex;
        #[derive(Default)]
        struct Collect(Mutex<Vec<ShareProgressRecord>>);
        impl ShareProgressListener for Collect {
            fn on_progress(&self, progress: ShareProgressRecord) {
                self.0.lock().unwrap().push(progress);
            }
        }
        let c = Arc::new(Collect::default());
        let l: Arc<dyn ShareProgressListener> = c.clone();
        let f: tcore_app::ShareProgressFn = Arc::new(move |p| l.on_progress(p.into()));
        f(ShareProgress {
            phase: ShareProgressPhase::Uploading,
            completed_bytes: 5,
            total_bytes: 10,
        });
        assert_eq!(
            c.0.lock().unwrap()[0],
            ShareProgressRecord {
                phase: ShareProgressPhaseKind::Uploading,
                completed_bytes: 5,
                total_bytes: 10
            }
        );
    }
}
