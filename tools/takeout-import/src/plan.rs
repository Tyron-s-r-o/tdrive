// SPDX-License-Identifier: Apache-2.0
//! The import plan: a deterministic, serialisable description of what a
//! Takeout export contains. Field order and list order are stable; two runs
//! over the same logical content produce byte-identical JSON.

use crate::names::SidecarRank;
use crate::sidecar::{Geo, GeoSource, Origin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Plan format version. Bumped on any incompatible change.
pub const PLAN_FORMAT_VERSION: u32 = 1;

/// A file inside an archive: enough for the importer to stream it later.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileRef {
    /// Archive id (see [`Archive::id`](crate::source::Archive::id)); shared, not copied, between references.
    pub archive: std::sync::Arc<str>,
    /// Entry path exactly as stored in the archive.
    pub path: String,
}

/// Still image or video.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// Photo (including Live Photos and motion photos).
    Photo,
    /// Video.
    Video,
}

/// Where a capture time came from, in precedence order (first wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeSource {
    /// Sidecar `photoTakenTime`: an absolute UTC instant.
    SidecarTaken,
    /// Embedded EXIF/QuickTime/XMP (needs an [`EmbeddedReader`](crate::hooks::EmbeddedReader)).
    Embedded,
    /// A date found in the file name; wall-clock, zone unknown.
    FilenamePattern,
    /// Sidecar `creationTime`: when the file was uploaded to Google.
    SidecarCreation,
    /// Year of the `Photos from YYYY` folder (1 January, UTC).
    FolderYear,
    /// Time stamp of the archive entry.
    ArchiveTimestamp,
}

/// How far a capture time can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Absolute instant from the capture device or Google's recorded value.
    High,
    /// Plausible but approximate (wall-clock without zone, or date-only).
    Medium,
    /// A guess (upload time, folder year, archive timestamp).
    Low,
}

/// A resolved capture time.
///
/// `utc` is seconds since 1970-01-01T00:00:00Z. When `floating` is true the
/// value is a wall-clock time whose zone is unknown, stored as if it were UTC;
/// display it without conversion. When `utc_offset_secs` is present it is the
/// capture location's offset taken from embedded metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// Seconds since the epoch (see type docs).
    pub utc: i64,
    /// Offset east of UTC in seconds, only if known from embedded metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc_offset_secs: Option<i32>,
    /// Wall-clock time of unknown zone.
    pub floating: bool,
    /// RFC 3339 rendering (no zone designator when floating).
    pub rfc3339: String,
    /// Source that won.
    pub source: TimeSource,
    /// Trust level.
    pub confidence: Confidence,
    /// Sources that were available but lost, with their values.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub alternatives: Vec<AlternativeTime>,
}

/// A losing candidate for a capture time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlternativeTime {
    /// Where it came from.
    pub source: TimeSource,
    /// Seconds (same convention as [`Capture::utc`]).
    pub utc: i64,
}

/// Location of an item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Latitude/longitude/altitude.
    #[serde(flatten)]
    pub geo: Geo,
    /// Which JSON field supplied it.
    pub source: LocationSource,
}

/// Source of a location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationSource {
    /// Sidecar `geoData`.
    SidecarGeoData,
    /// Sidecar `geoDataExif`.
    SidecarGeoDataExif,
    /// Embedded metadata (hook).
    Embedded,
}

impl From<GeoSource> for LocationSource {
    fn from(g: GeoSource) -> Self {
        match g {
            GeoSource::GeoData => LocationSource::SidecarGeoData,
            GeoSource::GeoDataExif => LocationSource::SidecarGeoDataExif,
        }
    }
}

/// Role of a file within an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The original upload.
    Original,
    /// An edited copy (`-edited` and localised variants).
    Edited,
    /// The video half of a Live Photo / separate motion file.
    MotionVideo,
}

/// What kind of folder a copy lives in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FolderKind {
    /// `Photos from YYYY`.
    Year {
        /// The year in the folder name.
        year: i32,
    },
    /// An album folder.
    Album {
        /// Album id.
        album: String,
    },
    /// Trash.
    Trash,
    /// Archive.
    Archive,
    /// Locked folder.
    Locked,
    /// Directly in the Photos root.
    Root,
}

/// Why a copy of a component is listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyDisposition {
    /// Same bytes in an album folder: it only contributes an album membership.
    AlbumCopy,
    /// Same bytes elsewhere with no album explanation: a duplicate, skipped.
    Duplicate,
}

/// Another file with identical bytes to a component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyRef {
    /// Where the copy is.
    pub file: FileRef,
    /// Folder it was found in.
    pub folder: FolderKind,
    /// Why it is not a component of its own.
    pub disposition: CopyDisposition,
}

/// One file that belongs to an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Role in the item.
    pub role: Role,
    /// File to stream.
    pub file: FileRef,
    /// File name (last path segment).
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 of the bytes, lower-case hex.
    pub sha256: String,
    /// Identical copies.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub copies: Vec<CopyRef>,
    /// Perceptual fingerprint from the [`Fingerprinter`](crate::hooks::Fingerprinter) hook.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub fingerprint: Option<Fingerprint>,
    /// Which JSON sidecar describes this component, if it has one of its own.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sidecar: Option<SidecarRef>,
}

/// A perceptual fingerprint (later stage; never filled by this crate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Algorithm identifier chosen by the hook, for example `dhash64-v1`.
    pub algorithm: String,
    /// Fingerprint bytes, lower-case hex.
    pub hex: String,
}

/// Reference to a sidecar and how it was matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarRef {
    /// The JSON file.
    pub file: FileRef,
    /// Name rule that matched.
    pub rank: SidecarRank,
    /// True if the sidecar was borrowed from the still/original of this file.
    pub borrowed: bool,
}

/// How an album membership was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipVia {
    /// A copy of the file sits in the album folder.
    Copy,
    /// Only the album folder's sidecar names the item (no media bytes there).
    SidecarReference,
}

/// Membership of an item in an album.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    /// Album id (see [`Album::id`]).
    pub album: String,
    /// How it was found.
    pub via: MembershipVia,
}

/// Attention codes attached to items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionCode {
    /// No sidecar: dates and flags come from fallbacks.
    NoMetadata,
    /// Dates from different sources disagree.
    ConflictingDates,
    /// Copies disagree on description or other metadata.
    ConflictingMetadata,
    /// A Live Photo half has no partner.
    UnmatchedLivePhotoHalf,
    /// A component of the item could not be read.
    UnreadableComponent,
    /// A sidecar for this item exists but is corrupt.
    SidecarUnreadable,
    /// More than one sidecar candidate fits.
    AmbiguousSidecar,
}

/// A resolved library item: one photo or video with all of its parts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Content-derived id: SHA-256 over a version tag and the primary file's
    /// SHA-256, hex. Stable across runs, archive order and export dates.
    pub id: String,
    /// Photo or video.
    pub kind: MediaKind,
    /// Original file name (sidecar `title`, else the primary file's name).
    pub original_name: String,
    /// Resolved capture time.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub capture: Option<Capture>,
    /// Location.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location: Option<Location>,
    /// Caption.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub description: Option<String>,
    /// Marked as favourite.
    pub favorite: bool,
    /// Archived in Google Photos.
    pub archived: bool,
    /// In Google Photos' trash.
    pub trashed: bool,
    /// Found in a locked-folder directory (folder-name hint only).
    pub locked: bool,
    /// Tagged people.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub people: Vec<String>,
    /// Where Google says it came from.
    pub origin: Origin,
    /// The name pattern says this still carries an embedded motion video.
    pub likely_motion_photo: bool,
    /// Album memberships, sorted by album id.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub albums: Vec<Membership>,
    /// Files: original first, then edits, then motion video.
    pub components: Vec<Component>,
    /// Attention codes, sorted.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub attention: Vec<AttentionCode>,
}

/// An album.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Album {
    /// Stable id: the album folder path inside the Photos folder (NFC).
    pub id: String,
    /// Title from the album metadata file, else the folder name.
    pub title: String,
    /// Description from the album metadata file.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub description: Option<String>,
    /// Album date (seconds since the epoch) from the metadata file.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub date: Option<i64>,
    /// `access` value from the metadata file (non-empty for shared albums).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub access: Option<String>,
    /// True if the title came from a metadata file (false: folder name).
    pub has_metadata: bool,
    /// Number of items in the album in this plan.
    pub item_count: u64,
}

/// Categories of "needs attention".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionCategory {
    /// Sidecar without media.
    OrphanSidecar,
    /// Media without sidecar.
    MediaWithoutMetadata,
    /// Live/motion photo half without partner.
    UnmatchedLivePhotoHalf,
    /// Dates disagree.
    ConflictingDates,
    /// Other metadata disagrees between copies.
    ConflictingMetadata,
    /// File type that is neither media nor a known ignorable file.
    UnsupportedFileType,
    /// Corrupt, truncated, encrypted, zero-length or unsafe entry.
    UnreadableEntry,
    /// Part of the export is missing or unreadable.
    MissingArchivePart,
    /// Several sidecars or media fit each other.
    AmbiguousSidecar,
}

/// One "needs attention" entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Attention {
    /// Category.
    pub category: AttentionCategory,
    /// Files involved.
    pub files: Vec<FileRef>,
    /// Item concerned, if any.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub item: Option<String>,
    /// Human-readable detail (English).
    pub detail: String,
}

/// A non-attention remark about how the export was interpreted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Warning {
    /// Machine code.
    pub code: String,
    /// Detail.
    pub detail: String,
}

/// Counters for the import screen and diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Archives and directories scanned.
    pub sources: u64,
    /// Files seen (all entries that are not directories).
    pub files_seen: u64,
    /// Media files seen.
    pub media_files: u64,
    /// Sidecars matched to media.
    pub sidecars_matched: u64,
    /// Files skipped as known junk or foreign Takeout products.
    pub ignored_files: u64,
    /// Items in the export ("items found").
    pub items_found: u64,
    /// Live Photo / motion pairs merged into one item.
    pub live_photo_pairs_merged: u64,
    /// Edited copies merged into their original.
    pub edited_copies_merged: u64,
    /// Extra files with identical bytes skipped ("duplicates skipped").
    pub duplicates_skipped: u64,
    /// Identical files in album folders folded into memberships.
    pub album_copies_merged: u64,
    /// Items that need attention ("needs attention").
    pub items_needing_attention: u64,
    /// Entries in the attention list (items plus loose files).
    pub attention_entries: u64,
    /// Albums found.
    pub albums: u64,
    /// Items in this plan that are new (equals `items_found` on a first run).
    pub items_new: u64,
    /// Items already in the previous state with unchanged content and metadata.
    pub items_unchanged: u64,
    /// Items already known whose albums or metadata changed.
    pub items_updated: u64,
    /// Total bytes of all components of all items.
    pub bytes: u64,
    /// Files whose hash was reused from the state.
    pub hashes_reused: u64,
    /// Files hashed in this run.
    pub hashes_computed: u64,
}

/// A change to an item that the previous run already knew.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemUpdate {
    /// Item id.
    pub id: String,
    /// Albums that are new for this item.
    pub albums_added: Vec<String>,
    /// Metadata (date, location, description, flags, people) changed.
    pub metadata_changed: bool,
    /// The full current item.
    pub item: Item,
}

/// Status of one input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReport {
    /// Archive id.
    pub id: String,
    /// Entries listed.
    pub entries: u64,
    /// False if the archive could not be read completely.
    pub complete: bool,
    /// Error text if incomplete.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<String>,
}

/// The result of a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// [`PLAN_FORMAT_VERSION`].
    pub format_version: u32,
    /// Crate version that produced the plan.
    pub generator: String,
    /// Inputs, sorted by id.
    pub sources: Vec<SourceReport>,
    /// Numbered ZIP part groups and their gaps.
    pub part_groups: Vec<crate::source::PartGroup>,
    /// Counters.
    pub stats: Stats,
    /// Albums, sorted by id.
    pub albums: Vec<Album>,
    /// New items (all items on a first run), in capture-time order.
    pub items: Vec<Item>,
    /// Known items that changed since the previous run.
    pub updates: Vec<ItemUpdate>,
    /// Needs-attention list.
    pub attention: Vec<Attention>,
    /// Interpretation remarks.
    pub warnings: Vec<Warning>,
    /// Count of ignored files by reason.
    pub ignored: BTreeMap<String, u64>,
}

impl Plan {
    /// Write the plan as JSON without building the whole text in memory.
    pub fn write_json<W: std::io::Write>(&self, w: W, pretty: bool) -> std::io::Result<()> {
        if pretty { serde_json::to_writer_pretty(w, self) } else { serde_json::to_writer(w, self) }
            .map_err(std::io::Error::other)
    }
}
