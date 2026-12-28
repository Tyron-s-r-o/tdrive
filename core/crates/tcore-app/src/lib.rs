// SPDX-License-Identifier: Apache-2.0
//! The single entry point of the tDrive apps into the core.
//!
//! One [`Profile`] per account profile: account lifecycle (sign-up with e-mail verification,
//! sign-in on a new device, recovery with the 24 words, password change, sign-out, devices),
//! storage (device key, host-key trust on first use, key installation with the box password,
//! connection test), the tree (list, watch, create, rename, move, trash, restore, delete, search),
//! files (import, export, ranged reading), transfers (list, watch, pause, resume, cancel, retry),
//! thumbnails and status. A small diagnostics API ([`diagnostics`]) is separate.
//!
//! Everything is `async` (or quick and synchronous), cancellable by dropping the future, and
//! keeps its state in the profile directory the app passes in ([`config`] documents the layout)
//! and in the app's [`SecretStore`]. The FFI crate wraps this API; apps never see the crates
//! below it.

#![forbid(unsafe_code)]

mod adapter;
mod changes;
mod companion;
pub mod config;
mod counting;
pub mod diagnostics;
mod error;
mod profile;
mod reader;
mod secrets;
mod source;
mod staging;
pub mod status;
mod storage;
mod thumbs;
mod transfers;
pub mod tree;
mod viewer;

pub use changes::ChangeSet;
pub use companion::create_companion_profile;
pub use config::{ProfileConfig, ProfileRole};
pub use error::{AppError, AppResult, ManagedRefusal};
pub use profile::managed::{ManagedClaimInfo, ManagedStorageStatus};
pub use profile::pairing::{PAIRING_RENEWAL_BUDGET, PairingApproval, PairingOffer, PairingStep};
pub use profile::photos::location_backfill::{
    LocationControl, LocationRun, LocationStatus, MAX_BLOCKS as LOCATION_MAX_BLOCKS,
};
pub use profile::photos::understanding::{
    PhotoAnalyzer, UnderstandingRun, UnderstandingStatus, UnderstandingWork,
};
pub use profile::photos::{
    AdoptionOutcome, AdoptionRequest, AdoptionStatus, AlbumEntry, AssetDetail, AssetDraft,
    AssetState, PhotoWatch, ResourceEntry, parse_name, seal_resource,
};
pub use profile::same_photo::{PhotoShape, SamePhoto};
pub use profile::shares::{
    LocalOriginal, OriginalSource, PhotoItemType, PhotoShareInput, ReaderSettings, RenditionInput,
    ShareCleanup, ShareItemInput, ShareKind, ShareProgress, ShareProgressFn, ShareProgressPhase,
    ShareReader, ShareReaderState, ShareRequest, ShareStatus, ShareSummary, SharedItem,
    SharedItemType, SharedObject, SharedObjectRole,
};
pub use profile::spaces::{
    AcceptedInvite, CheckedFolderWrite, ContributionInput, FolderProgress, FolderSource,
    SharedAlbum, SharedAlbumItem, SharedAlbumStatus, SharedAlbumStorage, SharedFolder,
    SharedFolderChanges, SharedFolderEntry, SharedFolderMember, SharedFolderNews,
    SharedFolderNewsItem, SharedFolderNewsList, SharedFolderPermission, SharedFolderPosition,
    SharedFolderVersion, SharedFolderWrite, SharedInvite, SharedInviteInfo, SharedJoinRequest,
    SharedKeyChange, SharedMember, conflict_name,
};
pub use profile::takeout::{
    TakeoutAttention, TakeoutPhase, TakeoutProgress, TakeoutRunOptions, TakeoutSource,
};
pub use profile::web_reader::WebAccessState;
pub use profile::{
    DeviceSummary, ExportTicket, NameMatch, PhotoInbox, Profile, StatusWatch, TransferWatch,
    UNRECORDED_ADOPTION_GRACE,
};
pub use reader::FileReader;
pub use secrets::{MemorySecretStore, SecretError, SecretStore};
pub use source::SourceRule;
pub use status::{
    AccountState, Problem, Status, StorageRoom, StorageSpace, SyncState, VerificationFailure,
};
#[cfg(feature = "test-util")]
pub use storage::testing;
pub use storage::{
    ConnectionReport, ConnectionStep, DEFAULT_ROOT, HostKeyInfo, StepOutcome, StepResult,
    StorageContents, StorageLocation, account_root,
};
/// Cancels a long call of the share API ([`Profile::create_share`], [`ShareReader`]): cancel it
/// from any thread; the call stops at its next step.
pub use tcore_api::CancelToken as CallCancel;
/// What a phone shows about a TV it is asked to add ([`PairingApproval::info`]).
pub use tcore_api::pairing::{NetworkHint, PairingRequestInfo};
pub use tcore_api::{
    AccountId, DeviceId, DeviceRole, GatewayBlob, GatewaySettings, GatewayUpload,
    GatewayUploadResult, GatewayVerification, InstallSecret, Platform, UploadId, UploadMode,
    UploadState, UploadToken, UploadTokenRequest, VerifyDetail,
};
pub use tcore_meta::NodeId;
pub use tcore_meta::db::photo::{
    IndexRow as PhotoRow, KindCounts as PhotoCounts, MediaSet as PhotoMedia, Scale as PhotoScale,
    Section as PhotoSection, TimelineFilter as PhotoFilter,
};
pub use tcore_meta::photo::{AssetFacts, CaptureTime, GeoPoint, ResourceRole, TimeSource};
pub use tcore_store::sftp::KeyInstallMethod;
/// Photo understanding: records, search results, geocoder.
pub use tcore_understand as understand;
pub use thumbs::{Thumbnail, ThumbnailGarbage};
pub use transfers::{TransferInfo, TransferKind, TransferState, UploadOrigin, UploadPause};
pub use tree::{
    Entry, EntryKind, FolderChanges, FolderUsage, FolderWatch, ListOptions, Page, SortKey,
    TreeUsage,
};

/// Version of the core.
#[must_use]
pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
