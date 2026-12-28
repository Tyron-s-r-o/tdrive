// SPDX-License-Identifier: Apache-2.0
//! The photo library for the apps (`tcore_app::Profile` photo methods; `docs/format/photos.md`).
//!
//! Ids cross as 32 hex digits, digests as 64. Timeline rows are flat records so a grid can be
//! filled without further calls.

use std::sync::Arc;

use tcore_app::{
    AdoptionOutcome, AdoptionRequest, AssetDraft, CaptureTime, PhotoFilter, PhotoMedia, PhotoScale,
    ResourceRole, TimeSource,
};
use tokio::sync::Mutex;

use super::{
    DriveError, DriveProfile, GatewayUploadResultRecord, R, ThumbnailRecord, UploadModeKind,
    cancellable, hex, hex_bytes, hex16, node, parse_upload_id,
};
use crate::cancel::CancelToken;
use crate::runtime;

/// A 64-hex-digit SHA-256.
pub(super) fn digest_of(text: &str) -> R<[u8; 32]> {
    digest(text)
}

fn digest(text: &str) -> R<[u8; 32]> {
    if text.len() != 64 {
        return Err(DriveError::InvalidInput { reason: "digest".into() });
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| DriveError::InvalidInput { reason: "digest".into() })?;
    }
    Ok(out)
}

fn nodes(ids: &[String]) -> R<Vec<tcore_app::NodeId>> {
    ids.iter().map(|s| node(s)).collect()
}

/// What a resource is to its photo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhotoResourceRoleKind {
    /// Something else.
    Other,
    /// The original still or video.
    Original,
    /// The edited rendition.
    Edited,
    /// The paired video of a Live Photo.
    LiveVideo,
    /// The edited paired video.
    EditedLiveVideo,
    /// Edit instructions.
    Adjustments,
    /// An alternate original (RAW).
    Alternate,
}

impl From<PhotoResourceRoleKind> for ResourceRole {
    fn from(k: PhotoResourceRoleKind) -> Self {
        match k {
            PhotoResourceRoleKind::Other => Self::Other,
            PhotoResourceRoleKind::Original => Self::Original,
            PhotoResourceRoleKind::Edited => Self::Edited,
            PhotoResourceRoleKind::LiveVideo => Self::LiveVideo,
            PhotoResourceRoleKind::EditedLiveVideo => Self::EditedLiveVideo,
            PhotoResourceRoleKind::Adjustments => Self::Adjustments,
            PhotoResourceRoleKind::Alternate => Self::Alternate,
        }
    }
}

impl From<ResourceRole> for PhotoResourceRoleKind {
    fn from(r: ResourceRole) -> Self {
        match r {
            ResourceRole::Other => Self::Other,
            ResourceRole::Original => Self::Original,
            ResourceRole::Edited => Self::Edited,
            ResourceRole::LiveVideo => Self::LiveVideo,
            ResourceRole::EditedLiveVideo => Self::EditedLiveVideo,
            ResourceRole::Adjustments => Self::Adjustments,
            ResourceRole::Alternate => Self::Alternate,
        }
    }
}

/// Where a capture time came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhotoTimeSourceKind {
    /// When the upload arrived.
    Upload,
    /// File modification time.
    File,
    /// The device's photo library.
    Library,
    /// Embedded metadata.
    Embedded,
    /// Set by the person.
    User,
}

impl From<PhotoTimeSourceKind> for TimeSource {
    fn from(k: PhotoTimeSourceKind) -> Self {
        match k {
            PhotoTimeSourceKind::Upload => Self::Upload,
            PhotoTimeSourceKind::File => Self::File,
            PhotoTimeSourceKind::Library => Self::Library,
            PhotoTimeSourceKind::Embedded => Self::Embedded,
            PhotoTimeSourceKind::User => Self::User,
        }
    }
}

impl From<TimeSource> for PhotoTimeSourceKind {
    fn from(t: TimeSource) -> Self {
        match t {
            TimeSource::Upload => Self::Upload,
            TimeSource::File => Self::File,
            TimeSource::Library => Self::Library,
            TimeSource::Embedded => Self::Embedded,
            TimeSource::User => Self::User,
        }
    }
}

/// One recorded gateway upload with the facts of its photo
/// ([`DriveProfile::note_photo_adoptions`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAdoptionFactsRecord {
    /// The result headers the uploader recorded.
    pub result: GatewayUploadResultRecord,
    /// The photo's facts.
    pub asset: PhotoAssetDraftRecord,
}

/// What the uploading device knows about the photo a resource belongs to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAssetDraftRecord {
    /// Stable identifier of the photo on the uploading device (all its resources join one
    /// asset); `None`: one asset per upload.
    pub source_key: Option<String>,
    /// The resource's role.
    pub role: PhotoResourceRoleKind,
    /// Capture time (unix ms), if known.
    pub capture_utc_ms: Option<i64>,
    /// Time-zone offset at capture (minutes east of UTC), if known.
    pub capture_tz_offset_min: Option<i16>,
    /// Provenance of the capture time.
    pub capture_source: PhotoTimeSourceKind,
    /// Kind flags (photo 1, video 2, Live 4, screenshot 8, panorama 16, HDR 32, portrait 64,
    /// burst 128, slow motion 256, time-lapse 512, RAW 1024).
    pub kind: u32,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Video duration (ms).
    pub duration_ms: u64,
    /// Favourite at upload.
    pub favorite: bool,
    /// Uniform type identifier.
    pub uti: Option<String>,
    /// Hidden on the source: a new asset is created hidden (out of the timeline).
    pub hidden: bool,
}

impl From<PhotoAssetDraftRecord> for AssetDraft {
    fn from(d: PhotoAssetDraftRecord) -> Self {
        Self {
            source_key: d.source_key,
            role: Some(d.role.into()),
            capture: d.capture_utc_ms.map(|t| CaptureTime {
                utc_ms: t,
                tz_offset_min: d.capture_tz_offset_min,
                source: d.capture_source.into(),
            }),
            kind: d.kind,
            width: d.width,
            height: d.height,
            duration_ms: d.duration_ms,
            favorite: d.favorite,
            uti: d.uti,
            hidden: d.hidden,
        }
    }
}

/// The core's answer to an adoption.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PhotoAdoptionOutcome {
    /// Hashed on the box, matched, in the verified library, inbox cleaned, server told.
    Verified {
        /// Asset id.
        asset: String,
        /// Resource id.
        resource: String,
    },
    /// Not finished yet; call again later.
    Pending {
        /// Stage code.
        stage: String,
    },
    /// Refused (sanitised code: `digest`, `blob_count`, `plaintext_size`, `envelope`,
    /// `content`, `truncated`, `changed_while_reading`).
    Mismatch {
        /// Code.
        code: String,
    },
    /// This device cannot adopt it (`inbox_not_on_drive_storage`, `remote_hash_unavailable`).
    Unsupported {
        /// Reason.
        reason: String,
    },
}

impl From<AdoptionOutcome> for PhotoAdoptionOutcome {
    fn from(o: AdoptionOutcome) -> Self {
        match o {
            AdoptionOutcome::Verified { asset, resource } => {
                Self::Verified { asset: hex(asset), resource: hex(resource) }
            }
            AdoptionOutcome::Pending(stage) => Self::Pending { stage },
            AdoptionOutcome::Mismatch(code) => Self::Mismatch { code },
            AdoptionOutcome::Unsupported(reason) => Self::Unsupported { reason },
        }
    }
}

/// What this device knows about one upload's adoption.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAdoptionStatusRecord {
    /// Inbox name.
    pub name: String,
    /// Upload id (UUID), if known.
    pub upload_id: Option<String>,
    /// `pending`, `staged`, `submitted`, `accepted`, `verified` or `failed`.
    pub state: String,
    /// Asset id.
    pub asset: String,
    /// Resource id.
    pub resource: String,
    /// Failure code.
    pub error: Option<String>,
}

/// Timeline granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PhotoScaleKind {
    /// Years (key `yyyy`).
    Year,
    /// Months (key `yyyymm`).
    Month,
    /// Days (key `yyyymmdd`).
    Day,
}

impl From<PhotoScaleKind> for PhotoScale {
    fn from(k: PhotoScaleKind) -> Self {
        match k {
            PhotoScaleKind::Year => Self::Year,
            PhotoScaleKind::Month => Self::Month,
            PhotoScaleKind::Day => Self::Day,
        }
    }
}

/// Which assets a timeline shows. Every asset is a photo, a screenshot or a video (a video
/// flag wins; a Live Photo is a photo); the three switches choose which of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
#[allow(clippy::struct_excessive_bools, reason = "independent switches, one record over the FFI")]
pub struct PhotoFilterRecord {
    /// The trash instead of the library.
    pub trashed: bool,
    /// Hidden assets instead of visible ones.
    pub hidden: bool,
    /// Favourites only.
    pub favorites_only: bool,
    /// Photos (not screenshots, not videos).
    #[uniffi(default = true)]
    pub photos: bool,
    /// Screenshots (not videos).
    #[uniffi(default = true)]
    pub screenshots: bool,
    /// Videos.
    #[uniffi(default = true)]
    pub videos: bool,
}

impl From<PhotoFilterRecord> for PhotoFilter {
    fn from(f: PhotoFilterRecord) -> Self {
        Self {
            trashed: f.trashed,
            hidden: f.hidden,
            favorites_only: f.favorites_only,
            media: PhotoMedia::of(f.photos, f.screenshots, f.videos),
        }
    }
}

/// A timeline section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PhotoSectionRecord {
    /// `yyyy`, `yyyymm` or `yyyymmdd` (local capture date).
    pub key: i32,
    /// Assets in it.
    pub count: u64,
    /// Newest capture time (unix ms).
    pub newest_utc_ms: i64,
    /// Videos among them.
    pub videos: u64,
}

/// What changed in the library since a cursor (`photo_changed_days`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoDayChangesRecord {
    /// Pass it to the next call.
    pub cursor: u64,
    /// Days (`yyyymmdd`) whose assets changed; `None`: not known, read every section again.
    pub days: Option<Vec<i32>>,
}

/// Counts by kind and plaintext sizes of one part of the library (`photo_counts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PhotoCountsRecord {
    /// Every asset.
    pub total: u64,
    /// Every asset that is not a video (screenshots and Live Photos included).
    pub photos: u64,
    /// Videos.
    pub videos: u64,
    /// Live Photos (not videos).
    pub live_photos: u64,
    /// Screenshots (not videos).
    pub screenshots: u64,
    /// Favourites.
    pub favorites: u64,
    /// Plaintext bytes of the assets' resources.
    pub bytes: u64,
    /// Of which videos.
    pub video_bytes: u64,
}

impl From<tcore_app::PhotoCounts> for PhotoCountsRecord {
    fn from(c: tcore_app::PhotoCounts) -> Self {
        Self {
            total: c.total,
            photos: c.photos,
            videos: c.videos,
            live_photos: c.live_photos,
            screenshots: c.screenshots,
            favorites: c.favorites,
            bytes: c.bytes,
            video_bytes: c.video_bytes,
        }
    }
}

/// Position after which the next page starts (the previous page's last row).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoCursorRecord {
    /// Its capture time.
    pub capture_utc_ms: i64,
    /// Its id.
    pub id: String,
}

/// One asset in a timeline page.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoRowRecord {
    /// Asset id.
    pub id: String,
    /// Capture time (unix ms).
    pub capture_utc_ms: i64,
    /// Time-zone offset at capture, if known.
    pub tz_offset_min: Option<i16>,
    /// Local capture date `yyyymmdd`.
    pub ymd: i32,
    /// Kind flags.
    pub kind: u32,
    /// Favourite.
    pub favorite: bool,
    /// Hidden.
    pub hidden: bool,
    /// In the trash.
    pub trashed: bool,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Duration (ms).
    pub duration_ms: u64,
    /// Content digest of the original (64 hex digits).
    pub digest: Option<String>,
}

impl From<tcore_app::PhotoRow> for PhotoRowRecord {
    fn from(r: tcore_app::PhotoRow) -> Self {
        Self {
            id: hex(r.id),
            capture_utc_ms: r.t,
            tz_offset_min: r.tz,
            ymd: r.ymd,
            kind: r.kind,
            favorite: r.favorite,
            hidden: r.hidden,
            trashed: r.trashed,
            width: r.width,
            height: r.height,
            duration_ms: r.duration_ms,
            digest: r.digest.map(|d| hex_bytes(&d)),
        }
    }
}

/// A resource of an asset (open it with `open_file` for ranged reading).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoResourceRecord {
    /// File id.
    pub id: String,
    /// Role.
    pub role: PhotoResourceRoleKind,
    /// Plaintext size.
    pub size: Option<u64>,
    /// Plaintext SHA-256.
    pub digest: Option<String>,
    /// Uniform type identifier.
    pub uti: Option<String>,
    /// Uploaded (readable on other devices).
    pub uploaded: bool,
}

/// One asset with its details.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAssetRecord {
    /// Asset id.
    pub id: String,
    /// Kind flags.
    pub kind: u32,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Duration (ms).
    pub duration_ms: u64,
    /// Source identifier, if recorded.
    pub source_id: Option<String>,
    /// Content digest of the original.
    pub digest: Option<String>,
    /// Capture time (unix ms).
    pub capture_utc_ms: Option<i64>,
    /// Time-zone offset at capture.
    pub capture_tz_offset_min: Option<i16>,
    /// Provenance of the capture time.
    pub capture_source: Option<PhotoTimeSourceKind>,
    /// Favourite.
    pub favorite: bool,
    /// Hidden.
    pub hidden: bool,
    /// In the trash.
    pub trashed: bool,
    /// Caption.
    pub caption: Option<String>,
    /// Keywords.
    pub keywords: Vec<String>,
    /// Resources.
    pub resources: Vec<PhotoResourceRecord>,
    /// Albums it is in.
    pub albums: Vec<String>,
}

impl From<tcore_app::AssetDetail> for PhotoAssetRecord {
    fn from(d: tcore_app::AssetDetail) -> Self {
        Self {
            id: hex(d.id),
            kind: d.facts.kind,
            width: d.facts.width,
            height: d.facts.height,
            duration_ms: d.facts.duration_ms,
            source_id: d.facts.source_id,
            digest: d.facts.digest.map(|x| hex_bytes(&x)),
            capture_utc_ms: d.capture.map(|c| c.utc_ms),
            capture_tz_offset_min: d.capture.and_then(|c| c.tz_offset_min),
            capture_source: d.capture.map(|c| c.source.into()),
            favorite: d.favorite,
            hidden: d.hidden,
            trashed: d.trashed,
            caption: d.caption,
            keywords: d.keywords,
            resources: d.resources.into_iter().map(PhotoResourceRecord::from).collect(),
            albums: d.albums.into_iter().map(hex).collect(),
        }
    }
}

/// An album or album folder.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAlbumRecord {
    /// Id.
    pub id: String,
    /// Parent folder id (the albums root at the top).
    pub parent: String,
    /// Name.
    pub name: String,
    /// A folder of albums (else an album).
    pub folder: bool,
    /// Order key among its siblings.
    pub order: String,
    /// Members (albums only).
    pub count: u64,
    /// Cover asset id (albums with members): the chosen cover while it is a member, else the
    /// first member.
    #[uniffi(default = None)]
    pub cover: Option<String>,
    /// Albums directly inside this album; 0 for a folder.
    #[uniffi(default = 0)]
    pub albums: u64,
}

impl From<tcore_app::AlbumEntry> for PhotoAlbumRecord {
    fn from(a: tcore_app::AlbumEntry) -> Self {
        Self {
            id: hex(a.id),
            parent: hex(a.parent),
            name: a.name,
            folder: a.folder,
            order: a.order,
            count: a.count,
            cover: a.cover.map(hex),
            albums: a.albums,
        }
    }
}

/// Result of one background adoption pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAdoptionPassRecord {
    /// Uploads verified in this pass.
    pub verified: u64,
    /// Uploads still pending.
    pub pending: u64,
}

impl From<tcore_app::ResourceEntry> for PhotoResourceRecord {
    fn from(r: tcore_app::ResourceEntry) -> Self {
        Self {
            id: hex(r.id),
            role: r.role.into(),
            size: r.size,
            digest: r.digest.map(|x| hex_bytes(&x)),
            uti: r.uti,
            uploaded: r.uploaded,
        }
    }
}

/// What the library holds of one asset (`photo_asset_states`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoAssetStateRecord {
    /// Asset id.
    pub id: String,
    /// In the library's trash.
    pub trashed: bool,
    /// Changes of this device to it are not accepted by the server yet.
    pub pending: bool,
    /// Its resources.
    pub resources: Vec<PhotoResourceRecord>,
}

/// A resource sealed for the "encrypted on device" upload path.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SealedPhotoResourceRecord {
    /// Plaintext bytes.
    pub plaintext_bytes: u64,
    /// SHA-256 of the plaintext (64 hex digits).
    pub plaintext_sha256: String,
    /// SHA-256 of the sealed blob: the gateway's `TDrive-Upload-Sha256` must equal it.
    pub blob_sha256: String,
}

/// Seals a local file for the "encrypted on device" upload path into `dest_path` (one blob:
/// envelope + content segments; upload it with a `ciphertext` token). Needs only the account's
/// **public** key (`DriveProfile::photo_account_public_key`), so an app extension can call it
/// without any secret. Streams with bounded memory.
///
/// # Errors
///
/// [`DriveError::InvalidInput`] for a key that is not 32 bytes; local file failures.
#[uniffi::export]
pub fn seal_photo_resource(
    account_public_key: Vec<u8>,
    source_path: String,
    dest_path: String,
) -> R<SealedPhotoResourceRecord> {
    let key = tcore_crypto::IdentityPublicKey::from_slice(&account_public_key)
        .map_err(|_| DriveError::InvalidInput { reason: "public key".into() })?;
    let (n, plain, blob) = tcore_app::seal_resource(
        &key,
        tcore_format::content::ContentParams::V1,
        std::path::Path::new(&source_path),
        std::path::Path::new(&dest_path),
    )?;
    Ok(SealedPhotoResourceRecord {
        plaintext_bytes: n,
        plaintext_sha256: hex_bytes(&plain),
        blob_sha256: hex_bytes(&blob),
    })
}

/// Library changes: each value means "re-read what is shown".
#[derive(Debug, uniffi::Object)]
pub struct PhotoChangeStream {
    inner: Mutex<tcore_app::PhotoWatch>,
}

#[uniffi::export]
impl PhotoChangeStream {
    /// The next change generation; `None` when the profile closed.
    ///
    /// # Errors
    ///
    /// [`DriveError::Cancelled`].
    pub async fn next(self: Arc<Self>, token: Arc<CancelToken>) -> R<Option<u64>> {
        runtime::spawn(async move {
            cancellable(&token, async { Ok(self.inner.lock().await.next().await) }).await
        })
        .await
    }
}

#[uniffi::export]
impl DriveProfile {
    /// The account's public identity key (32 bytes): what `seal_photo_resource` seals to. Not
    /// secret; an extension may keep a copy.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`].
    pub fn photo_account_public_key(&self) -> R<Vec<u8>> {
        Ok(self.inner.account_public_key()?.as_bytes().to_vec())
    }

    /// Adopts a gateway upload from the result headers the uploader recorded (see
    /// `tcore_app::Profile::adopt_upload`). Idempotent; call again on `Pending` or an error.
    ///
    /// # Errors
    ///
    /// See [`DriveError`] (all retryable).
    pub async fn adopt_photo_upload(
        &self,
        result: GatewayUploadResultRecord,
        asset: PhotoAssetDraftRecord,
        wait_ms: u64,
        token: Arc<CancelToken>,
    ) -> R<PhotoAdoptionOutcome> {
        let p = self.inner.clone();
        let request = AdoptionRequest {
            name: tcore_app::parse_name(&result.name)?,
            upload_id: Some(parse_upload_id(&result.upload_id)?),
            mode: match result.mode {
                UploadModeKind::SealOnReceipt => tcore_app::UploadMode::SealOnReceipt,
                UploadModeKind::Ciphertext => tcore_app::UploadMode::Ciphertext,
            },
            expected_digest: Some(digest(&result.sha256)?),
            expected_blobs: u32::try_from(result.blobs).ok(),
            expected_plaintext: (result.mode == UploadModeKind::SealOnReceipt)
                .then_some(result.received),
            asset: asset.into(),
        };
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.adopt_upload(request, std::time::Duration::from_millis(wait_ms)).await?.into())
            })
            .await
        })
        .await
    }

    /// Gives the core what this device knows about gateway uploads it recorded (result headers
    /// and the photo's facts) without adopting them (see
    /// `tcore_app::Profile::note_photo_adoptions`): with `insert_missing` uploads without a
    /// record get one, so the background adoption uses the facts; records made without facts
    /// take them, and an asset already made from such a record gets its capture time, size and
    /// kind while its time is still the upload's. Returns how many records changed.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn note_photo_adoptions(
        &self,
        items: Vec<PhotoAdoptionFactsRecord>,
        insert_missing: bool,
        token: Arc<CancelToken>,
    ) -> R<u64> {
        let p = self.inner.clone();
        let mut requests = Vec::with_capacity(items.len());
        for item in items {
            requests.push(AdoptionRequest {
                name: tcore_app::parse_name(&item.result.name)?,
                upload_id: Some(parse_upload_id(&item.result.upload_id)?),
                mode: match item.result.mode {
                    UploadModeKind::SealOnReceipt => tcore_app::UploadMode::SealOnReceipt,
                    UploadModeKind::Ciphertext => tcore_app::UploadMode::Ciphertext,
                },
                expected_digest: Some(digest(&item.result.sha256)?),
                expected_blobs: u32::try_from(item.result.blobs).ok(),
                expected_plaintext: (item.result.mode == UploadModeKind::SealOnReceipt)
                    .then_some(item.result.received),
                asset: item.asset.into(),
            });
        }
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.note_photo_adoptions(requests, insert_missing).await? as u64)
            })
            .await
        })
        .await
    }

    /// Imports a local file directly as a resource of a photo (foreground backup, macOS
    /// import, a Takeout plan item with `source_key = "takeout:" + item id`). Idempotent.
    /// Returns `[asset, resource]`.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn import_photo_resource(
        &self,
        path: String,
        asset: PhotoAssetDraftRecord,
        token: Arc<CancelToken>,
    ) -> R<Vec<String>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let (a, r) =
                    p.import_photo_resource(std::path::Path::new(&path), asset.into()).await?;
                Ok(vec![hex(a), hex(r)])
            })
            .await
        })
        .await
    }

    /// One background adoption pass now (also runs on every stored-upload signal and every
    /// five minutes while the profile is open).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn adopt_pending_photo_uploads(
        &self,
        token: Arc<CancelToken>,
    ) -> R<PhotoAdoptionPassRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let (v, n) = p.adopt_pending().await?;
                Ok(PhotoAdoptionPassRecord { verified: v as u64, pending: n as u64 })
            })
            .await
        })
        .await
    }

    /// Adoption of uploads this device has no record of: on/off and the grace period left to
    /// their uploader (seconds).
    pub fn set_photo_auto_adopt(&self, enabled: bool, grace_secs: u64) {
        self.inner.set_photo_auto_adopt(enabled, std::time::Duration::from_secs(grace_secs));
    }

    /// What this device knows about an upload's adoption (by upload id or inbox name).
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for malformed ids.
    pub fn photo_adoption_status(
        &self,
        upload_id: Option<String>,
        name: Option<String>,
    ) -> R<Option<PhotoAdoptionStatusRecord>> {
        let upload = upload_id.as_deref().map(parse_upload_id).transpose()?;
        let name = name.as_deref().map(tcore_app::parse_name).transpose()?;
        Ok(self.inner.adoption_status(upload, name)?.map(|s| PhotoAdoptionStatusRecord {
            name: hex16(&s.name),
            upload_id: s.upload_id.map(|u| u.to_string()),
            state: s.state.to_owned(),
            asset: hex(s.asset),
            resource: hex(s.resource),
            error: s.error,
        }))
    }

    /// Forgets an unwanted upload (and deletes its inbox blobs when this device can).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn discard_photo_upload(
        &self,
        upload_id: String,
        name: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let (p, id) = (self.inner.clone(), parse_upload_id(&upload_id)?);
        let name = name.as_deref().map(tcore_app::parse_name).transpose()?;
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.discard_upload(id, name).await?) }).await
        })
        .await
    }

    /// Timeline sections, newest first.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_sections(
        &self,
        scale: PhotoScaleKind,
        filter: PhotoFilterRecord,
    ) -> R<Vec<PhotoSectionRecord>> {
        Ok(self
            .inner
            .photo_sections(scale.into(), filter.into())?
            .into_iter()
            .map(|s| PhotoSectionRecord {
                key: s.key,
                count: s.count,
                newest_utc_ms: s.newest,
                videos: s.videos,
            })
            .collect())
    }

    /// The days whose assets changed since `after` (0 at first), with the next cursor.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_changed_days(&self, after: u64) -> R<PhotoDayChangesRecord> {
        let (cursor, days) = self.inner.photo_changed_days(after)?;
        Ok(PhotoDayChangesRecord { cursor, days })
    }

    /// Day sections of `days` only, newest first (days without assets left out).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_day_sections(
        &self,
        filter: PhotoFilterRecord,
        days: Vec<i32>,
    ) -> R<Vec<PhotoSectionRecord>> {
        Ok(self
            .inner
            .photo_day_sections(filter.into(), &days)?
            .into_iter()
            .map(|s| PhotoSectionRecord {
                key: s.key,
                count: s.count,
                newest_utc_ms: s.newest,
                videos: s.videos,
            })
            .collect())
    }

    /// Counts by kind (photos, videos, Live Photos, screenshots, favourites) and plaintext sizes
    /// of the library (`trashed`: the trash; `hidden`: the hidden assets).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_counts(&self, trashed: bool, hidden: bool) -> R<PhotoCountsRecord> {
        Ok(self.inner.photo_counts(trashed, hidden)?.into())
    }

    /// A page of the timeline, newest first, after `after`, optionally within one section.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_page(
        &self,
        filter: PhotoFilterRecord,
        within_scale: Option<PhotoScaleKind>,
        within_key: Option<i32>,
        after: Option<PhotoCursorRecord>,
        limit: u32,
    ) -> R<Vec<PhotoRowRecord>> {
        let within = match (within_scale, within_key) {
            (Some(s), Some(k)) => Some((s.into(), k)),
            _ => None,
        };
        let after = after.map(|c| node(&c.id).map(|id| (c.capture_utc_ms, id))).transpose()?;
        Ok(self
            .inner
            .photo_page(filter.into(), within, after, limit as usize)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Assets (trash included) whose original has this content digest.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for a malformed digest.
    pub fn photo_duplicates(&self, sha256: String) -> R<Vec<String>> {
        Ok(self.inner.photo_duplicates(&digest(&sha256)?)?.into_iter().map(hex).collect())
    }

    /// Of `assets`, those with changes of this device the server has not accepted yet (the
    /// asset or one of its resources); the per-asset form of `Status.pending_changes`.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for a malformed id.
    pub fn photo_assets_with_pending_changes(&self, assets: Vec<String>) -> R<Vec<String>> {
        Ok(self
            .inner
            .photo_assets_with_pending_changes(&nodes(&assets)?)?
            .into_iter()
            .map(hex)
            .collect())
    }

    /// Of `assets`, those whose content cannot get onto the storage: an upload of the asset or
    /// one of its resources failed several times in a row (the core keeps trying). An importer
    /// reports these as failed instead of waiting for a confirmation.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for a malformed id.
    pub async fn photo_assets_with_upload_trouble(&self, assets: Vec<String>) -> R<Vec<String>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let ids = nodes(&assets)?;
            Ok(p.photo_assets_with_upload_trouble(&ids).await?.into_iter().map(hex).collect())
        })
        .await
    }

    /// Of `assets`, those the library has, with their resources (uploaded or not) and whether
    /// changes of this device to them are pending. Local only: an importer recognises photos
    /// already in the library a page at a time, without reading their originals.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for a malformed id.
    pub fn photo_asset_states(&self, assets: Vec<String>) -> R<Vec<PhotoAssetStateRecord>> {
        Ok(self
            .inner
            .photo_asset_states(&nodes(&assets)?)?
            .into_iter()
            .map(|a| PhotoAssetStateRecord {
                id: hex(a.id),
                trashed: a.trashed,
                pending: a.pending,
                resources: a.resources.into_iter().map(PhotoResourceRecord::from).collect(),
            })
            .collect())
    }

    /// Whether this device has caught up with the account's library since it opened; before
    /// that a photo missing from it may only not be fetched yet (a fresh sign-in).
    pub async fn photo_library_ready(&self) -> bool {
        let p = self.inner.clone();
        runtime::spawn(async move { p.photo_library_ready().await }).await
    }

    /// Pauses (`true`) or resumes the uploads of the photo library's content (an import's
    /// Pause): running uploads stop at once and keep what they wrote, waiting ones do not start;
    /// Resume continues where they stopped. Until changed or the process ends.
    pub async fn set_photo_uploads_paused(&self, paused: bool) {
        let p = self.inner.clone();
        runtime::spawn(async move { p.set_photo_uploads_paused(paused).await }).await;
    }

    /// Whether the photo library's uploads are paused.
    #[must_use]
    pub fn photo_uploads_paused(&self) -> bool {
        self.inner.photo_uploads_paused()
    }

    /// Bytes written to the storage since the profile opened (content, packs, thumbnails,
    /// metadata), counted as they are sent: its rate of change is the upload speed.
    #[must_use]
    pub fn bytes_uploaded(&self) -> u64 {
        self.inner.bytes_uploaded()
    }

    /// One asset with its resources and albums.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotFound`].
    pub fn photo_asset(&self, id: String) -> R<PhotoAssetRecord> {
        Ok(self.inner.photo_asset(node(&id)?)?.into())
    }

    /// A stream of library changes.
    #[must_use]
    pub fn watch_photos(&self) -> Arc<PhotoChangeStream> {
        Arc::new(PhotoChangeStream { inner: Mutex::new(self.inner.watch_photos()) })
    }

    /// Favourite on or off.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn set_photo_favorite(&self, id: String, favorite: bool) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.set_photo_favorite(id, favorite).await?) }).await
    }

    /// Hidden on or off.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn set_photo_hidden(&self, id: String, hidden: bool) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.set_photo_hidden(id, hidden).await?) }).await
    }

    /// Sets or clears the caption.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn set_photo_caption(&self, id: String, caption: Option<String>) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.set_photo_caption(id, caption.as_deref()).await?) }).await
    }

    /// Replaces the keywords.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn set_photo_keywords(&self, id: String, keywords: Vec<String>) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.set_photo_keywords(id, &keywords).await?) }).await
    }

    /// Sets the capture time.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn set_photo_capture_time(
        &self,
        id: String,
        utc_ms: i64,
        tz_offset_min: Option<i16>,
    ) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(
            async move { Ok(p.set_photo_capture_time(id, utc_ms, tz_offset_min).await?) },
        )
        .await
    }

    /// Moves assets to the trash.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn trash_photos(&self, ids: Vec<String>) -> R<()> {
        let (p, ids) = (self.inner.clone(), nodes(&ids)?);
        runtime::spawn(async move { Ok(p.trash_photos(&ids).await?) }).await
    }

    /// Takes assets out of the trash.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn restore_photos(&self, ids: Vec<String>) -> R<()> {
        let (p, ids) = (self.inner.clone(), nodes(&ids)?);
        runtime::spawn(async move { Ok(p.restore_photos(&ids).await?) }).await
    }

    /// Deletes assets in the trash permanently.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn delete_photos(&self, ids: Vec<String>) -> R<()> {
        let (p, ids) = (self.inner.clone(), nodes(&ids)?);
        runtime::spawn(async move { Ok(p.delete_photos(&ids).await?) }).await
    }

    /// Albums and folders inside `parent` (`None`: top level; an album: its sub-albums), in
    /// order.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_albums(&self, parent: Option<String>) -> R<Vec<PhotoAlbumRecord>> {
        let parent = parent.as_deref().map(node).transpose()?;
        Ok(self.inner.photo_albums(parent)?.into_iter().map(Into::into).collect())
    }

    /// Creates an album (or a folder of albums) after `after` (`None`: first); returns its id.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn create_photo_album(
        &self,
        parent: Option<String>,
        name: String,
        folder: bool,
        after: Option<String>,
    ) -> R<String> {
        let p = self.inner.clone();
        let parent = parent.as_deref().map(node).transpose()?;
        let after = after.as_deref().map(node).transpose()?;
        runtime::spawn(
            async move { Ok(hex(p.create_photo_album(parent, &name, folder, after).await?)) },
        )
        .await
    }

    /// Renames an album or folder.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn rename_photo_album(&self, album: String, name: String) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        runtime::spawn(async move { Ok(p.rename_photo_album(album, &name).await?) }).await
    }

    /// Moves an album or folder into `parent` (`None`: top level) after `after`.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn move_photo_album(
        &self,
        album: String,
        parent: Option<String>,
        after: Option<String>,
    ) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        let parent = parent.as_deref().map(node).transpose()?;
        let after = after.as_deref().map(node).transpose()?;
        runtime::spawn(async move { Ok(p.move_photo_album(album, parent, after).await?) }).await
    }

    /// Deletes an album or folder (photos stay in the library).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn delete_photo_album(&self, album: String) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        runtime::spawn(async move { Ok(p.delete_photo_album(album).await?) }).await
    }

    /// Deletes an album, its sub-albums moving up one level (`delete_sub_albums` false) or
    /// deleted with it (photos stay in the library).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn delete_photo_album_with(&self, album: String, delete_sub_albums: bool) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        runtime::spawn(
            async move { Ok(p.delete_photo_album_with(album, delete_sub_albums).await?) },
        )
        .await
    }

    /// Members of an album in order.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_album_members(&self, album: String) -> R<Vec<String>> {
        Ok(self.inner.photo_album_members(node(&album)?)?.into_iter().map(hex).collect())
    }

    /// Photos of an album that have not arrived: added on another device, their content
    /// not on the storage yet. Ask it when an album looks empty or incomplete.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn photo_album_waiting(&self, album: String) -> R<u64> {
        Ok(self.inner.photo_album_waiting(node(&album)?)?)
    }

    /// Adds (or moves) assets into an album after `after` (`None`: at the end).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn add_to_photo_album(
        &self,
        album: String,
        assets: Vec<String>,
        after: Option<String>,
    ) -> R<()> {
        let (p, album, assets) = (self.inner.clone(), node(&album)?, nodes(&assets)?);
        let after = after.as_deref().map(node).transpose()?;
        runtime::spawn(async move { Ok(p.add_to_photo_album(album, &assets, after).await?) }).await
    }

    /// The album's cover (the chosen one while it is a member, else the first member).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn photo_album_cover(&self, album: String) -> R<Option<String>> {
        Ok(self.inner.photo_album_cover(node(&album)?)?.map(hex))
    }

    /// Chooses a member as the album's cover (`None`: the automatic pick). Synced.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_photo_album_cover(&self, album: String, asset: Option<String>) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        let asset = asset.as_deref().map(node).transpose()?;
        runtime::spawn(async move { Ok(p.set_photo_album_cover(album, asset).await?) }).await
    }

    /// Removes assets from an album.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn remove_from_photo_album(&self, album: String, assets: Vec<String>) -> R<()> {
        let (p, album, assets) = (self.inner.clone(), node(&album)?, nodes(&assets)?);
        runtime::spawn(async move { Ok(p.remove_from_photo_album(album, &assets).await?) }).await
    }

    /// Stores the thumbnail or preview the app rendered for an asset.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn put_photo_thumbnail(
        &self,
        asset: String,
        image: Vec<u8>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let (p, asset) = (self.inner.clone(), node(&asset)?);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.put_photo_thumbnail(asset, &image).await?) }).await
        })
        .await
    }

    /// Deletes unreferenced thumbnails older than a week (photos deleted for good, replaced
    /// thumbnails) while this device is caught up and allowed to delete; returns how many.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn collect_thumbnail_garbage(&self, token: Arc<CancelToken>) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.collect_thumbnail_garbage().await?) }).await
        })
        .await
    }

    /// An asset's thumbnail, if stored.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn photo_thumbnail(
        &self,
        asset: String,
        token: Arc<CancelToken>,
    ) -> R<Option<ThumbnailRecord>> {
        let (p, asset) = (self.inner.clone(), node(&asset)?);
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.photo_thumbnail(asset).await?.map(|t| ThumbnailRecord {
                    version: hex16(t.version.as_bytes()),
                    bytes: t.bytes,
                }))
            })
            .await
        })
        .await
    }
}
