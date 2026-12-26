// SPDX-License-Identifier: Apache-2.0
//! The photo library: a profile of the tree operations (`docs/format/photos.md`).
//!
//! A photo library lives in the same verified op log as the drive, under its own reserved
//! root ([`LIBRARY_ROOT`], a child of the drive root that the drive views hide). Every photo
//! change is an ordinary [`crate::TreeOp`], so the deterministic rules of META-MODEL §4 (log
//! order, "never destroy what the author had not seen", duplicate creates are no-ops, cycles
//! rejected, edit wins over delete) and the blob reference counts that garbage collection relies
//! on apply unchanged. What this module adds is a schema on top of them:
//!
//! - an **asset** is a folder directly below [`LIBRARY_ROOT`] carrying the attribute
//!   [`K_ASSET`]; its **resources** (original, edited rendition, Live Photo video, …) are files
//!   inside it, each with [`K_RESOURCE`];
//! - asset facts and edits are attributes (`SetMeta`, last writer in log order wins per key);
//! - **albums** and album **folders** are folders below [`ALBUMS_ROOT`] (nesting = the tree,
//!   cycle-safe moves); an album's members are attributes `m.<asset id hex>` whose value is a
//!   fractional order key ([`order_between`]); the album's own position among its siblings is
//!   [`K_ORDER`].
//!
//! Ids that two devices must agree on without talking (the library roots, the asset and the
//! resource made from one gateway upload) are derived deterministically, so a race creates the
//! same ids and the later create is a duplicate no-op.

use std::fmt::Write as _;

use tcore_crypto::hash;
use tcore_crypto::rng::SecureRandom;

use crate::codec::{CodecError, CodecResult, Reader, Writer};
use crate::ids::NodeId;

/// Root of the photo library (a folder in the drive root; hidden by the drive views).
pub const LIBRARY_ROOT: NodeId = NodeId([
    0x7f, 0x0c, 0x3a, 0x52, 0x5e, 0x8b, 0x4c, 0x1d, 0x9a, 0x6e, 0x2b, 0x7d, 0x40, 0xf1, 0xc0, 0x01,
]);
/// Root of the albums and album folders (a folder in [`LIBRARY_ROOT`]).
pub const ALBUMS_ROOT: NodeId = NodeId([
    0x7f, 0x0c, 0x3a, 0x52, 0x5e, 0x8b, 0x4c, 0x1d, 0x9a, 0x6e, 0x2b, 0x7d, 0x40, 0xf1, 0xc0, 0x02,
]);
/// Name of [`LIBRARY_ROOT`] (cosmetic; ids are what count).
pub const LIBRARY_NAME: &str = ".tphotos";
/// Name of [`ALBUMS_ROOT`].
pub const ALBUMS_NAME: &str = "albums";

/// Attribute marking a folder as an asset; value [`AssetFacts`].
pub const K_ASSET: &str = "p.asset";
/// Capture time; value [`CaptureTime`].
pub const K_TIME: &str = "p.time";
/// Favourite; value `[1]` (absent = not a favourite).
pub const K_FAVORITE: &str = "p.fav";
/// Caption; value UTF-8 text.
pub const K_CAPTION: &str = "p.caption";
/// User keywords; value [`encode_keywords`].
pub const K_KEYWORDS: &str = "p.kw";
/// Hidden; value `[1]`.
pub const K_HIDDEN: &str = "p.hidden";
/// Where a photo was taken; value [`GeoPoint`] (an import's recorded location, for example a
/// Google Takeout sidecar's `geoData`; the file's own EXIF location is not copied here).
pub const K_LOCATION: &str = "p.loc";
/// The same photo as another asset that is kept in its place; value: the kept asset's id (16
/// bytes). Set by the core when a better copy of the same photo arrives (a phone original after a
/// re-encoded Google Takeout copy, or the reverse); the asset carrying it is hidden, never
/// deleted, and its albums, favourite, caption and location were copied to the kept one.
pub const K_SAME_AS: &str = "p.same";
/// Attribute of a resource file; value [`ResourceInfo`].
pub const K_RESOURCE: &str = "p.res";
/// On an album: its photos are hidden from the Library (the timeline) and shown only in their
/// albums; on [`ALBUMS_ROOT`]: the same for every album (the account-wide setting, which wins).
/// Value `[1]` (absent = off). Older readers ignore it.
pub const K_HIDE_FROM_LIBRARY: &str = "p.nolib";
/// On an album: the member chosen as its cover; value `01 ‖ asset id[16]`. Absent, unreadable,
/// or naming an asset that is no longer a live member: readers fall back to the first member
/// (the automatic pick). Older readers ignore it.
pub const K_COVER: &str = "p.cover";
/// Attribute of an album or album folder; value `[1]` album, `[2]` folder.
pub const K_ALBUM: &str = "p.album";
/// Position of an album or folder among its siblings; value an order key (ASCII).
pub const K_ORDER: &str = "p.order";
/// Display name of an album or folder (UTF-8; names may repeat, so the node's own name is
/// its id).
pub const K_NAME: &str = "p.name";
/// Deepest album level: folders nest four deep, so an album sits at most five levels below
/// the albums root.
pub const MAX_ALBUM_DEPTH: usize = 5;
/// Prefix of membership attributes on an album: `m.` + 32 hex digits of the asset id.
pub const MEMBER_PREFIX: &str = "m.";

pub mod nest;
pub use nest::{K_IN, MAX_NESTED_DEPTH};

/// Longest caption (bytes).
pub const MAX_CAPTION: usize = 2048;
/// Most keywords per asset.
pub const MAX_KEYWORDS: usize = 64;
/// Longest keyword (bytes).
pub const MAX_KEYWORD: usize = 100;

/// Whether `id` is one of the reserved library roots (never renamed, moved, trashed or deleted).
#[must_use]
pub fn is_reserved(id: NodeId) -> bool {
    id == LIBRARY_ROOT || id == ALBUMS_ROOT
}

/// A node id derived from `label` and `parts` (UUID version 4 layout, like conflict copies).
#[must_use]
pub fn derive_id(label: &str, parts: &[&[u8]]) -> NodeId {
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
    all.push(label.as_bytes());
    all.extend_from_slice(parts);
    let digest = hash::sha256(&all);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    NodeId(id)
}

/// The asset for a source key (the uploading app's stable identifier of the photo, for example
/// its photo-library identifier): every device adopting a resource of that photo agrees.
#[must_use]
pub fn asset_for_source(source: &str) -> NodeId {
    derive_id("tdrive/v1/photo/asset-source", &[source.as_bytes()])
}

/// The asset for an upload that came without a source key (one asset per upload).
#[must_use]
pub fn asset_for_upload(target_name: &[u8; 16]) -> NodeId {
    derive_id("tdrive/v1/photo/asset-upload", &[target_name])
}

/// The resource made from a gateway upload (keyed by its inbox name, which the uploader's
/// result headers, the server's list and the inbox itself all carry).
#[must_use]
pub fn resource_for_upload(target_name: &[u8; 16]) -> NodeId {
    derive_id("tdrive/v1/photo/resource-upload", &[target_name])
}

/// The resource made by a direct import (not through the gateway): keyed by the asset, the
/// role and the content, so importing the same file again is a duplicate no-op.
#[must_use]
pub fn resource_for_import(asset: NodeId, role: ResourceRole, digest: &[u8; 32]) -> NodeId {
    derive_id("tdrive/v1/photo/resource-import", &[asset.as_bytes(), &[role as u8], digest])
}

/// The asset of a direct import without a source key: one asset per content digest
/// (one item per content hash).
#[must_use]
pub fn asset_for_digest(digest: &[u8; 32]) -> NodeId {
    derive_id("tdrive/v1/photo/asset-digest", &[digest])
}

/// Membership attribute key of `asset` on an album.
#[must_use]
pub fn member_key(asset: NodeId) -> String {
    let mut s = String::with_capacity(34);
    s.push_str(MEMBER_PREFIX);
    for b in asset.0 {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The asset of a membership attribute key.
#[must_use]
pub fn member_of_key(key: &str) -> Option<NodeId> {
    let hex = key.strip_prefix(MEMBER_PREFIX)?;
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(NodeId(id))
}

/// Value of [`K_COVER`] naming `asset`: `01 ‖ asset id[16]`.
#[must_use]
pub fn cover_value(asset: NodeId) -> Vec<u8> {
    let mut v = Vec::with_capacity(17);
    v.push(1);
    v.extend_from_slice(&asset.0);
    v
}

/// The asset a [`K_COVER`] value names; `None` for an unknown version or length (readers then
/// use the automatic pick).
#[must_use]
pub fn cover_of_value(value: &[u8]) -> Option<NodeId> {
    match value {
        [1, rest @ ..] if rest.len() == 16 => {
            let mut id = [0u8; 16];
            id.copy_from_slice(rest);
            Some(NodeId(id))
        }
        _ => None,
    }
}

// ----------------------------------------------------------------------------------------
// Kinds and roles

/// Asset kind flags ([`AssetFacts::kind`]).
pub mod kind {
    /// A still image.
    pub const PHOTO: u32 = 1;
    /// A video.
    pub const VIDEO: u32 = 1 << 1;
    /// A Live Photo (still + paired video).
    pub const LIVE: u32 = 1 << 2;
    /// A screenshot.
    pub const SCREENSHOT: u32 = 1 << 3;
    /// A panorama.
    pub const PANORAMA: u32 = 1 << 4;
    /// HDR.
    pub const HDR: u32 = 1 << 5;
    /// Portrait (depth effect).
    pub const PORTRAIT: u32 = 1 << 6;
    /// Burst member.
    pub const BURST: u32 = 1 << 7;
    /// Slow motion / high frame rate video.
    pub const SLOW_MOTION: u32 = 1 << 8;
    /// Time-lapse video.
    pub const TIME_LAPSE: u32 = 1 << 9;
    /// RAW (or RAW + JPEG).
    pub const RAW: u32 = 1 << 10;
}

/// What a resource is to its asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ResourceRole {
    /// Something else.
    Other = 0,
    /// The original still or video.
    Original = 1,
    /// The edited rendition (full size).
    Edited = 2,
    /// The paired video of a Live Photo.
    LiveVideo = 3,
    /// The edited paired video.
    EditedLiveVideo = 4,
    /// Edit instructions (adjustment data).
    Adjustments = 5,
    /// An alternate original (RAW of a RAW + JPEG pair).
    Alternate = 6,
}

impl ResourceRole {
    /// From its code (unknown codes are [`ResourceRole::Other`], so newer roles stay readable).
    #[must_use]
    pub const fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Original,
            2 => Self::Edited,
            3 => Self::LiveVideo,
            4 => Self::EditedLiveVideo,
            5 => Self::Adjustments,
            6 => Self::Alternate,
            _ => Self::Other,
        }
    }

    /// Whether a newer resource in this role replaces the asset's earlier ones: an edit (the
    /// edited rendition, its paired video, the adjustment data) is superseded by a re-edit.
    /// Originals, paired videos, alternates and [`ResourceRole::Other`] are kept side by side
    /// (an original is never deleted by an import; distinct parts may share `Other`).
    #[must_use]
    pub const fn supersedes_older(self) -> bool {
        matches!(self, Self::Edited | Self::EditedLiveVideo | Self::Adjustments)
    }

    /// File name of a resource with this role and id (cosmetic, unique in its asset, the same
    /// on every device): `<role>-<32 hex digits of the id>`.
    #[must_use]
    pub fn resource_name(self, resource: NodeId) -> String {
        let mut s = String::with_capacity(self.file_name().len() + 33);
        s.push_str(self.file_name());
        s.push('-');
        for b in resource.0 {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// The role part of a resource file name (cosmetic).
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Other => "other",
            Self::Original => "original",
            Self::Edited => "edited",
            Self::LiveVideo => "live-video",
            Self::EditedLiveVideo => "edited-live-video",
            Self::Adjustments => "adjustments",
            Self::Alternate => "alternate",
        }
    }
}

// ----------------------------------------------------------------------------------------
// Values

/// Where a capture time came from (higher is more trustworthy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TimeSource {
    /// Unknown: the time the upload arrived.
    Upload = 0,
    /// The file's modification time.
    File = 1,
    /// The device's photo library (creation date).
    Library = 2,
    /// Embedded metadata (`EXIF` / `QuickTime`).
    Embedded = 3,
    /// Set by the person.
    User = 4,
}

impl TimeSource {
    /// From its code.
    #[must_use]
    pub const fn from_code(c: u8) -> Self {
        match c {
            1 => Self::File,
            2 => Self::Library,
            3 => Self::Embedded,
            4 => Self::User,
            _ => Self::Upload,
        }
    }
}

/// When a photo was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CaptureTime {
    /// Unix milliseconds (UTC).
    pub utc_ms: i64,
    /// Offset of the local time zone at capture, minutes east of UTC, if known.
    pub tz_offset_min: Option<i16>,
    /// Provenance.
    pub source: TimeSource,
}

impl CaptureTime {
    /// Encodes (version 1).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.u64(self.utc_ms.cast_unsigned());
        match self.tz_offset_min {
            Some(o) => {
                w.u8(1);
                w.u16(o.cast_unsigned());
            }
            None => w.u8(0),
        }
        w.u8(self.source as u8);
        w.finish()
    }

    /// Decodes.
    ///
    /// # Errors
    ///
    /// Malformed input.
    pub fn decode(b: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(CodecError::Invalid("capture time version"));
        }
        let utc_ms = r.u64()?.cast_signed();
        let tz_offset_min = if r.bool()? { Some(r.u16()?.cast_signed()) } else { None };
        let source = TimeSource::from_code(r.u8()?);
        r.finish()?;
        Ok(Self { utc_ms, tz_offset_min, source })
    }

    /// Local calendar date at capture as `yyyymmdd` (UTC when the zone is unknown).
    #[must_use]
    pub fn local_ymd(&self) -> i32 {
        let local_ms = self.utc_ms + i64::from(self.tz_offset_min.unwrap_or(0)) * 60_000;
        let days = local_ms.div_euclid(86_400_000);
        let (y, m, d) = civil_from_days(days);
        #[allow(
            clippy::cast_possible_truncation,
            reason = "years far outside ±200,000 are not photos"
        )]
        let y = y as i32;
        y * 10_000 + i32::from(m) * 100 + i32::from(d)
    }
}

/// Civil date of a day number (days since 1970-01-01), proleptic Gregorian (H. Hinnant).
#[must_use]
pub const fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "1..=31 and 1..=12")]
    (if m <= 2 { y + 1 } else { y }, m as u8, d as u8)
}

/// The facts of an asset, written when it is created ([`K_ASSET`]). Edits of these are rare
/// (a later, better-informed adoption may rewrite them); the whole value is last-writer-wins.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AssetFacts {
    /// Kind flags ([`kind`]).
    pub kind: u32,
    /// Pixel width (0 = unknown).
    pub width: u32,
    /// Pixel height (0 = unknown).
    pub height: u32,
    /// Duration of a video in milliseconds (0 for stills).
    pub duration_ms: u64,
    /// The device that uploaded it (16 bytes), if known.
    pub source_device: Option<[u8; 16]>,
    /// The source's own identifier (for de-duplication on that device), if known.
    pub source_id: Option<String>,
    /// SHA-256 of the original resource's plaintext (duplicate detection across devices and
    /// imports).
    pub digest: Option<[u8; 32]>,
}

impl AssetFacts {
    /// Encodes (version 1).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.u32(self.kind);
        w.u32(self.width);
        w.u32(self.height);
        w.u64(self.duration_ms);
        match &self.source_device {
            Some(d) => {
                w.u8(1);
                w.raw(d);
            }
            None => w.u8(0),
        }
        match &self.source_id {
            Some(s) => {
                w.u8(1);
                w.str(s);
            }
            None => w.u8(0),
        }
        match &self.digest {
            Some(d) => {
                w.u8(1);
                w.raw(d);
            }
            None => w.u8(0),
        }
        w.finish()
    }

    /// Decodes.
    ///
    /// # Errors
    ///
    /// Malformed input.
    pub fn decode(b: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(CodecError::Invalid("asset facts version"));
        }
        let kind = r.u32()?;
        let width = r.u32()?;
        let height = r.u32()?;
        let duration_ms = r.u64()?;
        let source_device = if r.bool()? { Some(r.array()?) } else { None };
        let source_id = if r.bool()? { Some(r.str(512)?) } else { None };
        let digest = if r.bool()? { Some(r.array()?) } else { None };
        r.finish()?;
        Ok(Self { kind, width, height, duration_ms, source_device, source_id, digest })
    }
}

/// What a resource file is ([`K_RESOURCE`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceInfo {
    /// Role.
    pub role: ResourceRole,
    /// SHA-256 of the plaintext.
    pub digest: [u8; 32],
    /// The gateway inbox name it was adopted from, if any.
    pub upload: Option<[u8; 16]>,
    /// Uniform type identifier or MIME type, if known (for example `public.heic`).
    pub uti: Option<String>,
}

impl ResourceInfo {
    /// Encodes (version 1).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.u8(self.role as u8);
        w.raw(&self.digest);
        match &self.upload {
            Some(u) => {
                w.u8(1);
                w.raw(u);
            }
            None => w.u8(0),
        }
        match &self.uti {
            Some(s) => {
                w.u8(1);
                w.str(s);
            }
            None => w.u8(0),
        }
        w.finish()
    }

    /// Decodes.
    ///
    /// # Errors
    ///
    /// Malformed input.
    pub fn decode(b: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(CodecError::Invalid("resource version"));
        }
        let role = ResourceRole::from_code(r.u8()?);
        let digest = r.array()?;
        let upload = if r.bool()? { Some(r.array()?) } else { None };
        let uti = if r.bool()? { Some(r.str(256)?) } else { None };
        r.finish()?;
        Ok(Self { role, digest, upload, uti })
    }
}

/// Encodes a keyword list (sorted, de-duplicated by the caller).
#[must_use]
pub fn encode_keywords(words: &[String]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(1);
    w.count(words.len());
    for k in words {
        w.str(k);
    }
    w.finish()
}

/// A capture location (WGS 84 degrees, altitude in metres above sea level if known).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoPoint {
    /// Latitude, −90…90.
    pub lat: f64,
    /// Longitude, −180…180.
    pub lon: f64,
    /// Altitude, if known.
    pub alt: Option<f64>,
}

impl GeoPoint {
    /// Encodes (version 1): `01 ‖ lat f64 bits u64 ‖ lon u64 ‖ has_alt u8 [‖ alt u64]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.u64(self.lat.to_bits());
        w.u64(self.lon.to_bits());
        match self.alt {
            Some(a) => {
                w.u8(1);
                w.u64(a.to_bits());
            }
            None => w.u8(0),
        }
        w.finish()
    }

    /// Decodes.
    ///
    /// # Errors
    ///
    /// Malformed input or coordinates out of range.
    pub fn decode(b: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(CodecError::Invalid("location version"));
        }
        let lat = f64::from_bits(r.u64()?);
        let lon = f64::from_bits(r.u64()?);
        let alt = if r.bool()? { Some(f64::from_bits(r.u64()?)) } else { None };
        r.finish()?;
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return Err(CodecError::Invalid("location range"));
        }
        Ok(Self { lat, lon, alt })
    }
}

/// Decodes a keyword list.
///
/// # Errors
///
/// Malformed input.
pub fn decode_keywords(b: &[u8]) -> CodecResult<Vec<String>> {
    let mut r = Reader::new(b);
    if r.u8()? != 1 {
        return Err(CodecError::Invalid("keywords version"));
    }
    let n = r.count(MAX_KEYWORDS)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.str(MAX_KEYWORD)?);
    }
    r.finish()?;
    Ok(out)
}

// ----------------------------------------------------------------------------------------
// Order keys (fractional indexing)

const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Random digits appended to every new key, so two devices inserting at the same place at the
/// same time get distinct keys (and a later insert between them has room).
pub const ORDER_JITTER: usize = 4;
/// Longest order key accepted.
pub const MAX_ORDER_KEY: usize = 96;

fn digit(c: u8) -> Option<usize> {
    DIGITS.iter().position(|d| *d == c)
}

/// Whether `k` is a valid order key (non-empty base-62, not ending in the zero digit).
#[must_use]
pub fn order_key_valid(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_ORDER_KEY
        && k.bytes().all(|c| digit(c).is_some())
        && !k.ends_with('0')
}

/// A key strictly between `before` and `after` (either may be absent: the ends), with
/// [`ORDER_JITTER`] random digits appended. Keys compare as byte strings; equal keys (which
/// jitter makes unlikely) are ordered by the item id.
///
/// This is fractional indexing over a dense alphabet (as used by Figma's multiplayer ordering;
/// D. Greenspan / E. Wallace): any two distinct keys have a key between them, so concurrent
/// inserts never reorder existing items and every device sorts identically.
///
/// # Errors
///
/// [`tcore_crypto::CryptoError`] from the random source; `before >= after` is refused with
/// `Ok(None)`.
pub fn order_between(
    before: Option<&str>,
    after: Option<&str>,
    rng: &mut impl SecureRandom,
) -> Result<Option<String>, tcore_crypto::CryptoError> {
    let a = before.unwrap_or("").as_bytes();
    let b = after.map(str::as_bytes);
    if let Some(b) = b
        && a >= b
    {
        return Ok(None);
    }
    // Walk digit by digit: `lo`/`hi` are the bounds at this position.
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut upper_open = b.is_none();
    loop {
        let lo = a.get(i).and_then(|c| digit(*c)).unwrap_or(0);
        let hi = if upper_open {
            DIGITS.len()
        } else {
            b.and_then(|b| b.get(i)).and_then(|c| digit(*c)).unwrap_or(0)
        };
        if hi > lo + 1 {
            // Appending after the last item: the next digit, not the midpoint, so a list that
            // only grows at its end (an album filled photo by photo) lasts thousands of appends
            // instead of ~450 before the key would pass MAX_ORDER_KEY.
            let step = if b.is_none() && !a.is_empty() { lo + 1 } else { usize::midpoint(lo, hi) };
            out.push(DIGITS[step]);
            break;
        }
        // No room at this position: copy the lower digit and go deeper. Once we copied a digit
        // smaller than the upper bound's, the upper bound no longer constrains deeper digits.
        out.push(DIGITS[lo]);
        if hi > lo {
            upper_open = true;
        }
        i += 1;
        if i > MAX_ORDER_KEY {
            return Ok(None);
        }
    }
    let mut jitter = [0u8; ORDER_JITTER];
    rng.fill(&mut jitter)?;
    for j in jitter {
        out.push(DIGITS[1 + usize::from(j) % (DIGITS.len() - 1)]);
    }
    let s = String::from_utf8(out).unwrap_or_default();
    if s.len() > MAX_ORDER_KEY {
        return Ok(None);
    }
    Ok(Some(s))
}

/// `n` keys in order strictly between `before` and `after` (either may be absent), for a run
/// of items inserted together. Made by bisection (the middle key first, then each half), so
/// the keys stay short however many there are: one [`order_between`] after another would
/// halve the same gap every time and run past [`MAX_ORDER_KEY`] after a few hundred.
///
/// # Errors
///
/// [`tcore_crypto::CryptoError`] from the random source; no room (`before >= after`) is
/// `Ok(None)`.
pub fn order_keys_between(
    before: Option<&str>,
    after: Option<&str>,
    n: usize,
    rng: &mut impl SecureRandom,
) -> Result<Option<Vec<String>>, tcore_crypto::CryptoError> {
    fn fill(
        before: Option<&str>,
        after: Option<&str>,
        n: usize,
        rng: &mut impl SecureRandom,
        out: &mut Vec<String>,
    ) -> Result<bool, tcore_crypto::CryptoError> {
        if n == 0 {
            return Ok(true);
        }
        let Some(mid) = order_between(before, after, rng)? else { return Ok(false) };
        let left = n / 2;
        if !fill(before, Some(&mid), left, rng, out)? {
            return Ok(false);
        }
        out.push(mid.clone());
        fill(Some(&mid), after, n - left - 1, rng, out)
    }
    let mut out = Vec::with_capacity(n);
    Ok(fill(before, after, n, rng, &mut out)?.then_some(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tcore_crypto::rng::testing::DeterministicRandom;

    #[test]
    fn many_keys_at_once_stay_short_and_ordered() {
        let mut rng = DeterministicRandom::new(b"bulk");
        // An album of 5,000 photos added in one call, then 3,000 more after it.
        let first = order_keys_between(None, None, 5_000, &mut rng).unwrap().unwrap();
        let more = order_keys_between(first.last().map(String::as_str), None, 3_000, &mut rng)
            .unwrap()
            .unwrap();
        let all: Vec<String> = first.into_iter().chain(more).collect();
        assert_eq!(all.len(), 8_000);
        assert!(all.iter().all(|k| order_key_valid(k)));
        assert!(all.windows(2).all(|w| w[0] < w[1]));
        assert!(all.iter().map(String::len).max().unwrap() < 24);
        // Between two neighbours, too.
        let mid =
            order_keys_between(Some(&all[10]), Some(&all[11]), 1_000, &mut rng).unwrap().unwrap();
        assert!(mid.windows(2).all(|w| w[0] < w[1]) && all[10] < mid[0] && mid[999] < all[11]);
        assert_eq!(order_keys_between(Some("b"), Some("a"), 3, &mut rng).unwrap(), None);
        assert_eq!(order_keys_between(None, None, 0, &mut rng).unwrap(), Some(vec![]));
    }

    #[test]
    fn appending_one_at_a_time_lasts_thousands() {
        let mut rng = DeterministicRandom::new(b"append");
        let mut last: Option<String> = None;
        for i in 0..2_000 {
            let k = order_between(last.as_deref(), None, &mut rng)
                .unwrap()
                .unwrap_or_else(|| panic!("no key at {i}"));
            assert!(order_key_valid(&k));
            if let Some(l) = &last {
                assert!(l.as_str() < k.as_str());
            }
            last = Some(k);
        }
    }

    #[test]
    fn cover_value_round_trips_and_rejects_unknown() {
        let a = NodeId([7; 16]);
        assert_eq!(cover_of_value(&cover_value(a)), Some(a));
        assert_eq!(cover_value(a).len(), 17);
        assert_eq!(cover_of_value(&[]), None);
        assert_eq!(cover_of_value(&[2; 17]), None, "unknown version");
        assert_eq!(cover_of_value(&[1; 16]), None, "short");
        assert_eq!(cover_of_value(&[1; 18]), None, "long");
    }

    #[test]
    fn reserved_ids_are_distinct_and_not_root() {
        assert!(!LIBRARY_ROOT.is_root() && !ALBUMS_ROOT.is_root() && LIBRARY_ROOT != ALBUMS_ROOT);
        assert!(is_reserved(LIBRARY_ROOT) && is_reserved(ALBUMS_ROOT));
        let a = asset_for_source("ABC/L0/001");
        assert_eq!(a, asset_for_source("ABC/L0/001"));
        assert_ne!(a, asset_for_upload(&[1; 16]));
        assert_ne!(resource_for_upload(&[1; 16]), asset_for_upload(&[1; 16]));
        assert_eq!(member_of_key(&member_key(a)), Some(a));
        assert_eq!(member_of_key("m.zz"), None);
    }

    #[test]
    fn values_round_trip() {
        let t = CaptureTime { utc_ms: -5, tz_offset_min: Some(-330), source: TimeSource::Embedded };
        assert_eq!(CaptureTime::decode(&t.encode()).unwrap(), t);
        let f = AssetFacts {
            kind: kind::PHOTO | kind::LIVE,
            width: 4032,
            height: 3024,
            duration_ms: 0,
            source_device: Some([3; 16]),
            source_id: Some("x".into()),
            digest: Some([9; 32]),
        };
        assert_eq!(AssetFacts::decode(&f.encode()).unwrap(), f);
        let r = ResourceInfo {
            role: ResourceRole::LiveVideo,
            digest: [1; 32],
            upload: Some([2; 16]),
            uti: Some("public.mov".into()),
        };
        assert_eq!(ResourceInfo::decode(&r.encode()).unwrap(), r);
        let k = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(decode_keywords(&encode_keywords(&k)).unwrap(), k);
        assert!(AssetFacts::decode(&[2]).is_err());
    }

    #[test]
    fn local_dates() {
        // 2024-12-31T23:30:00Z is 2025-01-01 in UTC+01:00.
        let t = CaptureTime {
            utc_ms: 1_735_687_800_000,
            tz_offset_min: Some(60),
            source: TimeSource::Embedded,
        };
        assert_eq!(t.local_ymd(), 20_250_101);
        let t = CaptureTime { tz_offset_min: None, ..t };
        assert_eq!(t.local_ymd(), 20_241_231);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn order_keys_are_dense_and_ordered() {
        let mut rng = DeterministicRandom::new(b"order");
        let first = order_between(None, None, &mut rng).unwrap().unwrap();
        assert!(order_key_valid(&first));
        let mut keys = vec![first];
        // Insert repeatedly at the front, at the back and in the middle.
        for i in 0..300 {
            let pos = (i * 7) % (keys.len() + 1);
            let before = if pos == 0 { None } else { Some(keys[pos - 1].as_str()) };
            let after = keys.get(pos).map(String::as_str);
            let k = order_between(before, after, &mut rng).unwrap().unwrap();
            assert!(order_key_valid(&k), "{k}");
            if let Some(b) = before {
                assert!(b < k.as_str());
            }
            if let Some(a) = after {
                assert!(k.as_str() < a);
            }
            keys.insert(pos, k);
        }
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(sorted, keys);
        assert_eq!(order_between(Some("b"), Some("a"), &mut rng).unwrap(), None);
        // Two devices inserting at the same place get distinct keys between the neighbours.
        let (left, right) = (keys[10].clone(), keys[11].clone());
        let first = order_between(Some(&left), Some(&right), &mut rng).unwrap().unwrap();
        let second = order_between(Some(&left), Some(&right), &mut rng).unwrap().unwrap();
        assert_ne!(first, second);
        let (low, high) = if first < second { (first, second) } else { (second, first) };
        let mid = order_between(Some(&low), Some(&high), &mut rng).unwrap().unwrap();
        assert!(low < mid && mid < high);
    }
}
