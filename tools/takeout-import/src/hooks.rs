// SPDX-License-Identifier: Apache-2.0
//! Extension points. The crate implements none of them beyond the no-op
//! defaults: parsing EXIF/QuickTime and decoding images is deliberately out of
//! scope.

use crate::names::FileClass;
use crate::plan::MediaKind;
use crate::sidecar::Geo;

/// Metadata read from inside a media file by an [`EmbeddedReader`].
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EmbeddedMetadata {
    /// Capture wall-clock time as seconds since the epoch *as if it were UTC*
    /// (that is, the local time printed by the camera).
    pub wall_secs: Option<i64>,
    /// Offset east of UTC in seconds, if the file records one (EXIF
    /// `OffsetTimeOriginal`, QuickTime `CreationDate` with offset).
    pub utc_offset_secs: Option<i32>,
    /// GPS position from the file.
    pub geo: Option<Geo>,
    /// The file really contains an embedded motion-photo video.
    pub has_embedded_motion: Option<bool>,
}

/// What an [`EmbeddedReader`] is told about the file.
#[derive(Debug, Clone, Copy)]
pub struct MediaContext<'a> {
    /// File name.
    pub name: &'a str,
    /// Lower-case extension.
    pub ext_lower: &'a str,
    /// Image or video.
    pub class: FileClass,
    /// Size in bytes.
    pub size: u64,
}

/// Reads capture time and location from inside a media file.
///
/// The scanner feeds the reader the first [`head_bytes`](Self::head_bytes)
/// bytes of the file while it is being hashed, so no file is read twice. A
/// reader that needs the end of a file (MP4 `moov` at the tail) must accept
/// that limit; see the summary.
pub trait EmbeddedReader {
    /// How many leading bytes the reader wants.
    fn head_bytes(&self) -> usize;
    /// Inspect the leading bytes. `None` means nothing found.
    fn read(&self, ctx: &MediaContext<'_>, head: &[u8]) -> Option<EmbeddedMetadata>;
}

/// Default: no embedded metadata.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoEmbedded;

impl EmbeddedReader for NoEmbedded {
    fn head_bytes(&self) -> usize {
        0
    }
    fn read(&self, _: &MediaContext<'_>, _: &[u8]) -> Option<EmbeddedMetadata> {
        None
    }
}

/// Streaming sink for a perceptual fingerprint. It receives every byte of the
/// file once, in order, while the cryptographic hash is computed.
pub trait FingerprintSink {
    /// Next chunk of the file.
    fn update(&mut self, chunk: &[u8]);
    /// End of file. `(algorithm, bytes)` or `None` if no fingerprint applies.
    fn finish(self: Box<Self>) -> Option<(String, Vec<u8>)>;
}

/// Factory for [`FingerprintSink`]s: the hook for a later perceptual-hash
/// stage. It must not read the file itself.
pub trait Fingerprinter {
    /// Start a sink for a file, or `None` to skip it (for example videos).
    fn start(&self, kind: MediaKind, ctx: &MediaContext<'_>) -> Option<Box<dyn FingerprintSink>>;
}

/// Progress events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Listing archive `n` of `total`.
    Listing {
        /// 1-based index.
        n: usize,
        /// Total sources.
        total: usize,
    },
    /// Reading (hashing / parsing) files.
    Reading {
        /// Files processed so far.
        done: u64,
        /// Files to process in total.
        total: u64,
    },
    /// Matching and merging.
    Resolving,
}

/// Callbacks of a running scan. All methods have no-op defaults.
pub trait ScanHooks {
    /// Progress notification.
    fn progress(&mut self, _p: Progress) {}
    /// Called regularly with the hashes computed since the previous call, so
    /// the caller can persist them and resume after a crash or cancellation.
    fn checkpoint(&mut self, _new_hashes: &[crate::state::HashRecord]) {}
    /// Return true to stop reading. The scan then fails with
    /// [`Error::Interrupted`](crate::Error::Interrupted) after a final checkpoint.
    fn should_stop(&self) -> bool {
        false
    }
}

/// No-op hooks.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHooks;

impl ScanHooks for NoHooks {}
