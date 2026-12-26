// SPDX-License-Identifier: Apache-2.0
//! Google Takeout import (`tcore_app::Profile::takeout_*`, `profile/takeout.rs`).
//!
//! The app creates a job from the sources the person picked, runs it (a long call; Pause or
//! cancelling the token stops it after the current item, the job stays), polls its figures
//! while it runs, and after a restart lists the jobs and runs an unfinished one again with
//! the same source names (fresh paths: bookmarks on Apple, `/proc/self/fd/<n>` on Android).

use std::sync::Arc;

use tcore_app::{
    CaptureTime, PhotoShape, SamePhoto, TakeoutPhase, TakeoutProgress, TakeoutRunOptions,
    TakeoutSource,
};

use super::{DriveProfile, R, cancellable};
use crate::cancel::CancelToken;
use crate::runtime;

/// Kind flags (`tcore_meta::photo::kind`).
mod tcore_meta_kind {
    pub const PHOTO: u32 = 1;
    pub const VIDEO: u32 = 1 << 1;
}

/// A ZIP part or an extracted folder.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TakeoutSourceRecord {
    /// Stable display name ("takeout-20261202T140200Z-001.zip"); a resumed run must use the
    /// names the job was created with.
    pub name: String,
    /// Readable path (file, folder, or `/proc/self/fd/<n>` of an open document).
    pub path: String,
}

impl From<TakeoutSourceRecord> for TakeoutSource {
    fn from(r: TakeoutSourceRecord) -> Self {
        Self { name: r.name, path: r.path.into() }
    }
}

/// Where a job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TakeoutPhaseKind {
    /// Created, not started.
    Ready,
    /// Reading the archives.
    Scanning,
    /// Importing items.
    Importing,
    /// Waiting for queued uploads to make room.
    WaitingForSpace,
    /// Stopped; run it again to continue.
    Paused,
    /// Every item handled.
    Done,
    /// Stopped by an error (`error`).
    Failed,
}

impl From<TakeoutPhase> for TakeoutPhaseKind {
    fn from(p: TakeoutPhase) -> Self {
        match p {
            TakeoutPhase::Ready => Self::Ready,
            TakeoutPhase::Scanning => Self::Scanning,
            TakeoutPhase::Importing => Self::Importing,
            TakeoutPhase::WaitingForSpace => Self::WaitingForSpace,
            TakeoutPhase::Paused => Self::Paused,
            TakeoutPhase::Done => Self::Done,
            TakeoutPhase::Failed => Self::Failed,
        }
    }
}

/// One "needs attention" line.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TakeoutAttentionRecord {
    /// `no_metadata`, `failed`, `unreadable`, `missing_part`, `orphan_sidecar`, `unsupported`,
    /// `ambiguous_sidecar`, `unmatched_live_half`, `conflicting_dates`, `conflicting_metadata`.
    pub category: String,
    /// File or item name.
    pub name: String,
    /// English detail (diagnostics, not for the UI).
    pub detail: String,
}

/// The figures of a job.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TakeoutProgressRecord {
    /// Job id.
    pub job: String,
    /// Phase.
    pub phase: TakeoutPhaseKind,
    /// Source names.
    pub sources: Vec<String>,
    /// Scan: files read.
    pub files_read: u64,
    /// Scan: files to read.
    pub files_total: u64,
    /// Items in the export.
    pub items_found: u64,
    /// Imported as new photos.
    pub imported: u64,
    /// Already in the library (same bytes, or same moment and shape).
    pub already_in_library: u64,
    /// In Google Photos' trash: skipped.
    pub skipped_trashed: u64,
    /// Could not be imported.
    pub failed: u64,
    /// Imported without a date in the export (fallback date).
    pub no_metadata: u64,
    /// Imported hidden (archived in Google Photos).
    pub hidden_archived: u64,
    /// Live Photo pairs merged.
    pub live_pairs: u64,
    /// Albums in the export.
    pub albums: u64,
    /// Bytes of all items.
    pub bytes_total: u64,
    /// Bytes of the items handled.
    pub bytes_done: u64,
    /// Why it failed.
    pub error: Option<String>,
    /// Needs attention (at most 500).
    pub attention: Vec<TakeoutAttentionRecord>,
    /// Created (unix ms).
    pub created_ms: u64,
}

impl From<TakeoutProgress> for TakeoutProgressRecord {
    fn from(p: TakeoutProgress) -> Self {
        Self {
            job: p.job,
            phase: p.phase.into(),
            sources: p.sources,
            files_read: p.files_read,
            files_total: p.files_total,
            items_found: p.items_found,
            imported: p.imported,
            already_in_library: p.already_in_library,
            skipped_trashed: p.skipped_trashed,
            failed: p.failed,
            no_metadata: p.no_metadata,
            hidden_archived: p.hidden_archived,
            live_pairs: p.live_pairs,
            albums: p.albums,
            bytes_total: p.bytes_total,
            bytes_done: p.bytes_done,
            error: p.error,
            attention: p
                .attention
                .into_iter()
                .map(|a| TakeoutAttentionRecord {
                    category: a.category,
                    name: a.name,
                    detail: a.detail,
                })
                .collect(),
            created_ms: p.created_ms,
        }
    }
}

/// What the library already holds of a photo (`photo_same_photo`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SamePhotoRecord {
    /// Nothing: import it.
    None,
    /// The same bytes (asset id).
    SameContent {
        /// The asset.
        asset: String,
    },
    /// The same moment and shape under other bytes (asset id).
    SameMoment {
        /// The asset.
        asset: String,
    },
    /// Several could be it (a burst): import it.
    Ambiguous,
}

#[uniffi::export]
impl DriveProfile {
    /// The library's one duplicate rule (Takeout, backups, Finder drops): same SHA-256, or
    /// capture instants ≤ 2 s apart with the same media class and shape; never for bursts.
    /// `capture_*` as in `PhotoAssetDraftRecord` (an instant only for library/user times and
    /// embedded times with their zone).
    ///
    /// # Errors
    ///
    /// Bad digest, not signed in, database failures.
    #[allow(clippy::too_many_arguments, reason = "flat FFI call")]
    pub fn photo_same_photo(
        &self,
        sha256: Option<String>,
        capture_utc_ms: Option<i64>,
        capture_tz_offset_min: Option<i16>,
        capture_source: Option<super::photos::PhotoTimeSourceKind>,
        video: bool,
        width: u32,
        height: u32,
        duration_ms: u64,
    ) -> R<SamePhotoRecord> {
        let digest = match sha256 {
            Some(s) => Some(super::photos::digest_of(&s)?),
            None => None,
        };
        let capture = capture_utc_ms.map(|utc_ms| CaptureTime {
            utc_ms,
            tz_offset_min: capture_tz_offset_min,
            source: capture_source.map_or(tcore_app::TimeSource::Upload, Into::into),
        });
        let facts = tcore_app::AssetFacts {
            kind: if video { tcore_meta_kind::VIDEO } else { tcore_meta_kind::PHOTO },
            width,
            height,
            duration_ms,
            ..tcore_app::AssetFacts::default()
        };
        let shape = PhotoShape::of(&facts, capture);
        Ok(match self.inner.photo_same_photo(digest.as_ref(), &shape, false, None)? {
            SamePhoto::None => SamePhotoRecord::None,
            SamePhoto::SameContent(a) => SamePhotoRecord::SameContent { asset: super::hex(a) },
            SamePhoto::SameMoment(a) => SamePhotoRecord::SameMoment { asset: super::hex(a) },
            SamePhoto::Ambiguous => SamePhotoRecord::Ambiguous,
        })
    }

    /// Creates a Takeout import job (nothing is read yet).
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`](super::DriveError::InvalidInput) (no sources), local files.
    pub fn takeout_create(&self, sources: Vec<TakeoutSourceRecord>) -> R<TakeoutProgressRecord> {
        let s: Vec<TakeoutSource> = sources.into_iter().map(Into::into).collect();
        Ok(self.inner.takeout_create(&s)?.into())
    }

    /// Runs or continues a job until done, paused or failed (long). `staging_budget_bytes`:
    /// the next item waits while staged uploads exceed it (0 = 2 GiB). Cancelling the token
    /// pauses the job.
    ///
    /// # Errors
    ///
    /// Not found, already running, not signed in; failures while running are in the figures.
    pub async fn takeout_run(
        &self,
        job: String,
        sources: Vec<TakeoutSourceRecord>,
        staging_budget_bytes: u64,
        token: Arc<CancelToken>,
    ) -> R<TakeoutProgressRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let s = sources.into_iter().map(Into::into).collect();
                let o = TakeoutRunOptions { staging_budget_bytes, scan_only: false };
                Ok(p.takeout_run(&job, s, o).await?.into())
            })
            .await
        })
        .await
    }

    /// Reads the export and makes the plan without importing (review step): returns the
    /// figures with phase `Ready`; a later `takeout_run` imports. Cancelling pauses.
    ///
    /// # Errors
    ///
    /// As `takeout_run`.
    pub async fn takeout_scan(
        &self,
        job: String,
        sources: Vec<TakeoutSourceRecord>,
        token: Arc<CancelToken>,
    ) -> R<TakeoutProgressRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let s = sources.into_iter().map(Into::into).collect();
                Ok(p.takeout_scan(&job, s).await?.into())
            })
            .await
        })
        .await
    }

    /// The figures of a job (live while it runs; poll them).
    ///
    /// # Errors
    ///
    /// Not found.
    pub fn takeout_progress(&self, job: String) -> R<TakeoutProgressRecord> {
        Ok(self.inner.takeout_progress(&job)?.into())
    }

    /// Every job on this device, oldest first (finished ones until discarded).
    pub fn takeout_jobs(&self) -> Vec<TakeoutProgressRecord> {
        self.inner.takeout_jobs().into_iter().map(Into::into).collect()
    }

    /// Asks a running job to stop after the current item.
    ///
    /// # Errors
    ///
    /// Not found.
    pub fn takeout_pause(&self, job: String) -> R<()> {
        Ok(self.inner.takeout_pause(&job)?)
    }

    /// Stops and forgets a job (imported photos stay).
    ///
    /// # Errors
    ///
    /// Not found, local files.
    pub async fn takeout_discard(&self, job: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.takeout_discard(&job).await?) }).await
    }
}
