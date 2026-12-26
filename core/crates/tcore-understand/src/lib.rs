// SPDX-License-Identifier: Apache-2.0
//! Photo understanding for tPhotos: what is in every photo of the account library,
//! searchable the same way on every platform.
//!
//! | module | what |
//! |---|---|
//! | [`record`] | the per-photo record: caption, keywords, labels, text, faces, attributes, place, vector |
//! | [`bundle`] | monthly bundles and per-device deltas (plaintext; `tcore-app` encrypts them) |
//! | [`index`] | the merged index: join of all files, what needs analysis, compaction |
//! | [`query`], [`vocab`], [`textnorm`] | query understanding, English and Slovak |
//! | [`search`] | the offline search engine and similar photos |
//! | [`geo`] | offline reverse geocoder (`GeoNames`, built in) |
//! | [`lease`] | analysis leases through the op log |
//! | [`location`] | the capture location embedded in an original (EXIF GPS, `QuickTime`) |
//!
//! Only the *analyzer* differs per platform (Vision + Foundation Models on Apple, an ONNX model
//! on Windows later); it fills a [`record::PhotoRecord`] for a 512 px thumbnail and says what it
//! can ([`record::Capabilities`]). Everything else is here. Format: `docs/format/photo-index.md`.
//!
//! Records reveal what is in a photo: treat them exactly like the photos (encrypted at rest on
//! the user's storage, never sent anywhere else).

#![forbid(unsafe_code)]
// Scores are small floats from small integers; the kernels name their loop variables tersely.
#![allow(clippy::cast_precision_loss, clippy::many_single_char_names)]

pub mod bundle;
pub mod codec;
pub mod geo;
pub mod index;
pub mod lease;
pub mod location;
pub mod query;
pub mod record;
pub mod search;
pub mod textnorm;
pub mod vocab;
mod vocab_data;

/// A photo (asset) id: the library's 16-byte node id.
pub type PhotoId = [u8; 16];

/// Errors of decoding index data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Damaged or hostile input.
    Malformed(String),
    /// Written by a newer version of the format.
    Unsupported(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(s) => write!(f, "malformed photo index data: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported photo index data: {s}"),
        }
    }
}

impl std::error::Error for Error {}

/// The place resolver's analyzer id: records holding only a place, written by any device that
/// knows a photo's coordinates (the phone for its own photos, any device for imported ones).
pub const PLACE_ANALYZER: &str = "place";
/// Its version (bump when the geocoder table or rules change).
pub const PLACE_VERSION: u32 = 1;

/// The location backfill's analyzer id (a Mac reads the GPS of originals that have no `p.loc`):
/// its record holds nothing and only says "looked at with this parser version"; a found
/// location goes to the library (`p.loc`) and a [`PLACE_ANALYZER`] record.
pub const LOCATION_ANALYZER: &str = "loc";
/// Its version: the parser's ([`location::PARSER_VERSION`]); a bump looks at every photo
/// without a location again.
pub const LOCATION_VERSION: u32 = location::PARSER_VERSION;

/// Whether records of `analyzer_id` describe the picture (not only its place or a backfill
/// marker): such a photo is "searchable beyond dates".
#[must_use]
pub fn describes_picture(analyzer_id: &str) -> bool {
    analyzer_id != PLACE_ANALYZER && analyzer_id != LOCATION_ANALYZER
}

/// A place-only record for `photo` at `lat`, `lon` (`None` when nothing is near).
#[must_use]
pub fn place_record(
    photo: PhotoId,
    lat: f64,
    lon: f64,
    device: [u8; 16],
    now_ms: i64,
) -> Option<record::PhotoRecord> {
    let r = geo::Geocoder::shared().lookup(lat, lon)?;
    let mut rec =
        record::PhotoRecord::new(photo, record::AnalyzerTag::new(PLACE_ANALYZER, PLACE_VERSION));
    rec.caps = record::Capabilities::PLACE;
    rec.analyzed_ms = now_ms;
    rec.device = device;
    #[allow(clippy::cast_possible_truncation)]
    {
        rec.place = Some(record::Place {
            lat_e5: (lat * 1e5).round() as i32,
            lon_e5: (lon * 1e5).round() as i32,
            city: r.city,
            region: r.region,
            country: r.country,
        });
    }
    Some(rec)
}
