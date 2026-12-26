// SPDX-License-Identifier: Apache-2.0
//! Share links on the profile (`docs/format/shares.md`): the sender's side —
//! the share reader key, creating, listing, extending, revoking and cleaning up links — and a
//! profile-free [`ShareReader`] for recipients.
//!
//! # Creating a link
//!
//! [`Profile::create_share`](crate::Profile::create_share) draws the secret, the signing key and
//! the manifest object id; records the share id as *pending* in the profile (before the first
//! write on the box); writes the folder `<root>/shares/<share id hex>/` — thumbnail packs, every
//! object (renditions and local files encrypted under fresh keys, library originals hard-linked
//! segment by segment, small library files re-encrypted), the signed manifest **last** — then
//! seals the record and registers the share (`POST /v1/shares`, repeated when no answer came).
//! Only then is the link returned. A definite refusal or a cancellation deletes the folder; an
//! ambiguous failure keeps it and leaves the id pending, and the next reconciliation
//! (`list_shares`, the next create, the daily maintenance) deletes it when the server does not
//! list the share.
//!
//! Every object is encrypted from plaintext that is fully on disk; an interrupted upload resumes
//! (keeping the finished segments) only after the source still hashes to what was recorded,
//! otherwise it starts over with a new object id and file key (§5 "No resume across
//! regeneration"). Memory stays bounded: one block in the encryptor, one read buffer.
//!
//! # Cleaning up
//!
//! Expired and revoked shares' folders are deleted when the list shows them; removed ones are
//! kept until they leave the list; orphan folders are deleted when every file in them is older
//! than 24 hours (§9.2). Drive garbage collection and the root classifier never look at
//! `shares/` (tests in this module).

mod create;
mod manage;
mod pending;
mod reader;
mod recipient;
mod upload;

use std::path::PathBuf;
use std::sync::Arc;

use tcore_api::ApiError;
use tcore_meta::NodeId;
use tcore_share::ShareError;
use zeroize::Zeroizing;

use crate::error::AppError;

pub use recipient::{
    ReaderSettings, ShareReader, SharedItem, SharedItemType, SharedObject, SharedObjectRole,
};

/// Days a removed share's folder is kept at most when the server stops listing it is decided by
/// the server (`retention_days`); orphan folders must be older than this before deletion.
pub(crate) const ORPHAN_MIN_AGE: std::time::Duration = std::time::Duration::from_hours(24);
/// The maintenance (cleanup of ended shares' folders) runs at most this often.
pub(crate) const MAINTENANCE_INTERVAL: std::time::Duration = std::time::Duration::from_hours(24);

/// The kind of a link (`/p` photos for tPhotos, `/f` files for tDrive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShareKind {
    /// Photos, videos, Live Photos: the viewer shows a gallery.
    Photos,
    /// Files and folders: one file, several, or a folder tree.
    Files,
}

impl ShareKind {
    pub(crate) const fn format(self) -> tcore_share::Kind {
        match self {
            Self::Photos => tcore_share::Kind::Photos,
            Self::Files => tcore_share::Kind::Files,
        }
    }

    pub(crate) const fn api(self) -> tcore_api::ShareKind {
        match self {
            Self::Photos => tcore_api::ShareKind::Photos,
            Self::Files => tcore_api::ShareKind::Files,
        }
    }

    pub(crate) const fn from_format(kind: tcore_share::Kind) -> Self {
        match kind {
            tcore_share::Kind::Photos => Self::Photos,
            tcore_share::Kind::Files => Self::Files,
        }
    }
}

/// Whether this profile can create links now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareReaderState {
    /// The server serves links and can read this drive's storage: links can be created.
    Ready,
    /// The one-time set-up is needed ([`Profile::set_up_share_reader`](crate::Profile::set_up_share_reader)):
    /// the server gets a read-only key for the storage. `requires_password`: the account password
    /// must be given (the server re-authenticates before it installs a key, as for Automatic).
    NotSetUp {
        /// The set-up needs the account password.
        requires_password: bool,
    },
    /// This server does not serve links.
    Unsupported,
}

/// The type of a photo item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhotoItemType {
    /// A still.
    Photo,
    /// A video.
    Video,
    /// A Live Photo (still + motion).
    Live,
}

/// A rendition the app made (JPEG still, H.264 MP4, motion MP4) or a thumbnail: a local file,
/// complete before the call (`docs/format/shares.md` §5: never encrypted while it is written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenditionInput {
    /// The file.
    pub path: PathBuf,
    /// Its media type (`image/jpeg`, `video/mp4`).
    pub mime: String,
    /// Its SHA-256 if the app recorded one when it finished the file (checked; computed if
    /// absent).
    pub sha256: Option<[u8; 32]>,
}

/// A local file to share as an original (not in the library, or not uploaded yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOriginal {
    /// The file (complete before the call).
    pub path: PathBuf,
    /// Its media type.
    pub mime: String,
}

/// Where the original of a photo item comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalSource {
    /// The library's copy (hard links of its verified segments; a small one re-encrypted). Fails
    /// with [`AppError::Rejected`] when the asset has no uploaded, verified original.
    Library,
    /// A local file, encrypted under a fresh key.
    Local(LocalOriginal),
    /// The library's copy when it is uploaded and verified, else the local file.
    LibraryOrLocal(LocalOriginal),
}

/// One photo, video or Live Photo of a `photos` link. The renditions come from the app
/// (`TyronSystem` `RenditionMaker`): still JPEG or H.264 MP4 (`web`), a motion MP4 for a Live
/// Photo, a JPEG thumbnail. No location in renditions (§6.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoShareInput {
    /// Photo, video or Live Photo.
    pub item_type: PhotoItemType,
    /// The library asset, if the app knows it (record reference type 2).
    pub asset: Option<NodeId>,
    /// The photo's source key (on iOS the photo-library identifier): with no `asset`, the asset
    /// id is derived from it (`photos.md` §2), which is also the id it gets when backed up.
    pub source_key: Option<String>,
    /// The displayed rendition.
    pub web: RenditionInput,
    /// The motion of a Live Photo.
    pub motion: Option<RenditionInput>,
    /// The thumbnail (JPEG, ≤ 512 px, ≤ 256 KiB).
    pub thumbnail: Option<RenditionInput>,
    /// Pixels of the displayed rendition.
    pub width: u32,
    /// Pixels of the displayed rendition.
    pub height: u32,
    /// Duration (video, motion), milliseconds.
    pub duration_ms: u64,
    /// Capture time, `YYYY-MM-DDTHH:MM:SS` local, no zone.
    pub taken: Option<String>,
    /// The original (with "Include originals"); `None` without.
    pub original: Option<OriginalSource>,
    /// The paired original video of a Live Photo (with originals).
    pub original_motion: Option<OriginalSource>,
    /// The original's file name (shown to the recipient; required with an original, else a name
    /// is made from the media type).
    pub name: Option<String>,
}

/// One input of a link.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant, reason = "a request holds at most 1 000 inputs, briefly")]
pub enum ShareItemInput {
    /// A photo item (`photos` links).
    Photo(PhotoShareInput),
    /// A drive file, or a drive folder with everything in it (`files` links). Folder items come
    /// before their contents.
    DriveNode {
        /// The file or folder.
        node: NodeId,
    },
    /// The contents of a drive folder placed at the link's root: a folder link, whose title is
    /// the folder's name (`files` links).
    DriveFolderContents {
        /// The folder.
        node: NodeId,
    },
    /// A local file that is not in the drive (`files` links).
    LocalFile {
        /// The file (complete before the call).
        path: PathBuf,
        /// The name the recipient sees.
        name: String,
        /// Its media type (guessed from the name when absent).
        mime: Option<String>,
        /// A preview thumbnail (JPEG), optional.
        thumbnail: Option<RenditionInput>,
    },
}

/// What to share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRequest {
    /// Photos or files.
    pub kind: ShareKind,
    /// The title (≤ 200 bytes of UTF-8; a folder link defaults to the folder's name).
    pub title: Option<String>,
    /// Requested expiry (unix seconds), within the server's maximum lifetime.
    pub expires_at: u64,
    /// The items, in display order (1 … 1 000 items after folders are expanded).
    pub items: Vec<ShareItemInput>,
}

/// Where creating a link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ShareProgressPhase {
    /// Checking the inputs and hashing local files.
    Preparing,
    /// Encrypting and uploading (hard links count as done at once).
    Uploading,
    /// Registering the link with the server.
    Registering,
}

/// Progress of [`Profile::create_share`](crate::Profile::create_share): phases in order, bytes
/// within the upload never going backwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareProgress {
    /// The phase.
    pub phase: ShareProgressPhase,
    /// Bytes done (plaintext encrypted and acknowledged, plus hard-linked bytes).
    pub completed_bytes: u64,
    /// Bytes in all.
    pub total_bytes: u64,
}

/// Receives progress (called on the core's runtime; keep it quick).
pub type ShareProgressFn = Arc<dyn Fn(ShareProgress) + Send + Sync>;

/// The state of a link as the server reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareStatus {
    /// Served.
    Active,
    /// Past its expiry.
    Expired,
    /// Revoked (final).
    Revoked,
    /// Removed by the operator (`account_blocked` when the account is blocked).
    Removed {
        /// The reason code.
        reason: String,
    },
}

/// One of the account's links, its record opened.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareSummary {
    /// The share id (16 bytes).
    pub id: [u8; 16],
    /// The full link with its key. Show and copy it only as a whole; never log it.
    pub url: Zeroizing<String>,
    /// Photos or files.
    pub kind: ShareKind,
    /// The title, if any.
    pub title: Option<String>,
    /// Items in the link.
    pub item_count: u32,
    /// Whether originals are included.
    pub includes_originals: bool,
    /// Registration time (unix seconds).
    pub created_at: i64,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// State.
    pub status: ShareStatus,
    /// The record version (for an extension).
    pub record_version: u64,
    /// The drive file and folder node ids the record references (ref type 1, `shares.md` §8),
    /// in manifest order: for the sender's devices only (the "Shared" badge). Photo assets and
    /// local files are left out, so photos links have none. A folder link
    /// ([`ShareItemInput::DriveFolderContents`]) references the folder's contents, not the
    /// folder; a folder shared as an item ([`ShareItemInput::DriveNode`]) is referenced itself,
    /// followed by its contents.
    pub item_refs: Vec<NodeId>,
}

impl std::fmt::Debug for ShareSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareSummary")
            .field("kind", &self.kind)
            .field("item_count", &self.item_count)
            .field("status", &self.status)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What [`Profile::clean_up_shares`](crate::Profile::clean_up_shares) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShareCleanup {
    /// Folders of expired or revoked links deleted.
    pub ended: u32,
    /// Orphan folders deleted (not listed by the server, older than 24 h, or pending ids the
    /// server does not know).
    pub orphans: u32,
    /// Folders of removed links kept (until they leave the server's list).
    pub kept_removed: u32,
}

/// The box path of a share's folder (`shares/<id hex>`).
pub(crate) fn folder_path(id: &[u8; 16]) -> Result<tcore_store::BlobPath, AppError> {
    tcore_store::BlobPath::new(format!("shares/{}", tcore_meta::sealed::id_hex(id)))
        .map_err(|e| AppError::Internal(e.to_string()))
}

/// `shares_dir` for the server: the storage root relative to the login directory, plus
/// `/shares`. A Storage Box root is relative (`tdrive/<account>/v1`); an absolute root is
/// accepted only below `home` (tests give their sshd's directory).
pub(crate) fn shares_dir_for_root(root: &str, home: &str) -> Result<String, AppError> {
    let absolute = root.starts_with('/');
    let root = root.trim_end_matches('/');
    let relative = if absolute {
        let abs = root.strip_prefix('/').unwrap_or(root);
        let home = home.trim_end_matches('/');
        let home = home.strip_prefix('/').unwrap_or(home);
        if home.is_empty() {
            return Err(AppError::Rejected(
                "links need a storage folder relative to the account's home".into(),
            ));
        }
        match abs.strip_prefix(home) {
            Some("") => String::new(),
            Some(rest) if rest.starts_with('/') => rest[1..].to_owned(),
            _ => {
                return Err(AppError::Rejected(
                    "links need a storage folder relative to the account's home".into(),
                ));
            }
        }
    } else {
        root.trim_start_matches("./").to_owned()
    };
    Ok(if relative.is_empty() { "shares".to_owned() } else { format!("{relative}/shares") })
}

/// Maps an error of the share format crate.
pub(crate) fn format_error(e: ShareError) -> AppError {
    match e {
        ShareError::NewerVersion | ShareError::Link(tcore_share::LinkError::NewerVersion) => {
            AppError::ShareNewerVersion
        }
        ShareError::Link(l) => AppError::InvalidInput(format!("link: {l}")),
        ShareError::TooLarge { what } => AppError::InvalidInput(format!("too large: {what}")),
        other => AppError::Integrity(format!("share: {other}")),
    }
}

/// Maps an error of an owner call on shares: definite refusals keep their code.
pub(crate) fn owner_error(e: ApiError) -> AppError {
    match e {
        ApiError::NotFound => AppError::SharesUnsupported,
        other => refusal(other),
    }
}

/// [`AppError`] of a share call, with definite 4xx refusals as [`AppError::ShareRefused`].
pub(crate) fn refusal(e: ApiError) -> AppError {
    match e {
        ApiError::InvalidRequest => AppError::ShareRefused { code: "invalid_request".into() },
        ApiError::PayloadTooLarge => AppError::ShareRefused { code: "payload_too_large".into() },
        ApiError::Forbidden => AppError::ShareRefused { code: "forbidden".into() },
        ApiError::UnknownServerError { status, code }
            if (400..500).contains(&status) && status != 429 =>
        {
            AppError::ShareRefused { code: code.as_str().to_owned() }
        }
        other => AppError::from(other),
    }
}

/// Whether a registration error is a definite refusal (`4xx` other than `429`): the folder may
/// be deleted (§9.1).
pub(crate) fn definite_refusal(e: &ApiError) -> bool {
    matches!(
        e,
        ApiError::InvalidRequest
            | ApiError::PayloadTooLarge
            | ApiError::ShareExists
            | ApiError::ShareReaderNotVerified
            | ApiError::ManifestNotFound
            | ApiError::SharingBlocked
            | ApiError::Forbidden
            | ApiError::NotFound
            | ApiError::InvalidInput(_)
    ) || matches!(e, ApiError::UnknownServerError { status, .. } if (400..500).contains(status) && *status != 429)
}

/// A media type from a file name (for drive files and local files without one).
pub(crate) fn mime_for_name(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" | "heif" => "image/heic",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "wav" => "audio/wav",
        "txt" | "md" => "text/plain",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

/// A media type from a photo resource's uniform type identifier.
pub(crate) fn mime_for_uti(uti: Option<&str>) -> Option<&'static str> {
    Some(match uti? {
        "public.jpeg" => "image/jpeg",
        "public.heic" | "public.heif" => "image/heic",
        "public.png" => "image/png",
        "com.compuserve.gif" => "image/gif",
        "org.webmproject.webp" => "image/webp",
        "com.apple.quicktime-movie" => "video/quicktime",
        "public.mpeg-4" => "video/mp4",
        _ => return None,
    })
}

/// A media type the manifest accepts: `type/subtype`, lower case, no parameters, ≤ 100 bytes.
pub(crate) fn clean_mime(mime: &str) -> String {
    let m = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let ok = m.len() <= 100
        && m.split_once('/').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && m.bytes().filter(|c| *c == b'/').count() == 1
                && m.bytes().all(|c| c.is_ascii_alphanumeric() || b"/.+-_".contains(&c))
        });
    if ok { m } else { "application/octet-stream".to_owned() }
}

/// A file-name extension for a media type (names of photo originals without one).
pub(crate) fn ext_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "jpg",
        "image/heic" => "heic",
        "image/png" => "png",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "video/quicktime" => "mov",
        _ => "bin",
    }
}

/// The drive node ids among a record's references (ref type 1), in order.
pub(crate) fn drive_node_refs(refs: &[tcore_share::record::ItemRef]) -> Vec<NodeId> {
    refs.iter()
        .filter(|r| r.ref_type == tcore_share::record::REF_DRIVE_NODE)
        .map(|r| NodeId(r.id))
        .collect()
}

/// Unix seconds now.
pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_dirs() {
        assert_eq!(shares_dir_for_root("tdrive/acct/v1", "").unwrap(), "tdrive/acct/v1/shares");
        assert_eq!(shares_dir_for_root("tdrive/v1/", "").unwrap(), "tdrive/v1/shares");
        assert_eq!(shares_dir_for_root("", "").unwrap(), "shares");
        assert!(shares_dir_for_root("/", "/home/u").is_err());
        assert_eq!(
            shares_dir_for_root("/tmp/x/root/drive", "/tmp/x/root").unwrap(),
            "drive/shares"
        );
        assert_eq!(shares_dir_for_root("/tmp/x/root", "/tmp/x/root/").unwrap(), "shares");
        assert!(shares_dir_for_root("/tmp/x/rootless/drive", "/tmp/x/root").is_err());
        assert!(shares_dir_for_root("/abs", "").is_err());
    }

    #[test]
    fn drive_node_refs_keep_only_drive_nodes_in_order() {
        use tcore_share::record::{ItemRef, REF_DRIVE_NODE, REF_PHOTO_ASSET};
        let refs = [
            ItemRef { ref_type: REF_DRIVE_NODE, id: [1; 16] },
            ItemRef { ref_type: REF_PHOTO_ASSET, id: [2; 16] },
            ItemRef { ref_type: 3, id: [0; 16] },
            ItemRef { ref_type: 9, id: [4; 16] },
            ItemRef { ref_type: REF_DRIVE_NODE, id: [5; 16] },
        ];
        assert_eq!(drive_node_refs(&refs), vec![NodeId([1; 16]), NodeId([5; 16])]);
        assert!(drive_node_refs(&[]).is_empty());
    }

    #[test]
    fn media_types() {
        assert_eq!(mime_for_name("IMG_1.HEIC"), "image/heic");
        assert_eq!(mime_for_name("a.tar.gz"), "application/octet-stream");
        assert_eq!(mime_for_name("noext"), "application/octet-stream");
        assert_eq!(clean_mime("Image/JPEG; q=1"), "image/jpeg");
        assert_eq!(clean_mime("bad"), "application/octet-stream");
        assert_eq!(clean_mime("a/b/c"), "application/octet-stream");
        assert_eq!(mime_for_uti(Some("public.heic")), Some("image/heic"));
        assert_eq!(mime_for_uti(Some("x.y")), None);
    }

    #[test]
    fn refusals_are_definite_except_rate_limits_and_transport() {
        assert!(definite_refusal(&ApiError::ShareExists));
        assert!(definite_refusal(&ApiError::ManifestNotFound));
        assert!(!definite_refusal(&ApiError::RateLimited {
            retry_after: std::time::Duration::from_secs(1)
        }));
        assert!(!definite_refusal(&ApiError::TooManyShares {
            retry_after: std::time::Duration::from_secs(1)
        }));
        assert!(!definite_refusal(&ApiError::Timeout));
        assert!(!definite_refusal(&ApiError::ConnectionLost));
        assert!(!definite_refusal(&ApiError::StorageUnavailable { retry_after: None }));
    }
}
