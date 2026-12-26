// SPDX-License-Identifier: Apache-2.0
//! Photo understanding (`tcore_app` understanding methods,
//! `docs/format/photo-index.md`). The analyzer interface is the same on every platform: the
//! app implements `PhotoAnalyzer` with its own recognition model (Vision + Foundation Models
//! on Apple; an ONNX model and Windows OCR later) and the core runs everything else.

use std::sync::Arc;

use tcore_app::understand::record::{
    AnalyzerTag, Capabilities, Label, PhotoRecord, Vector, attr as rattr,
};
use tcore_app::understand::search::{Hit, Results};

use super::{DriveError, DriveProfile, R, hex, node};
use crate::runtime;

/// An analyzer's identity: a new `version` re-analyzes every photo.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UnderstandingAnalyzer {
    /// Stable id, lower case (`apple`, `windows-onnx`).
    pub id: String,
    /// Bump whenever the output would change (model, prompt, thresholds).
    pub version: u32,
    /// What it can fill: bits of [`understanding_capabilities`].
    pub capabilities: u32,
}

/// Capability bits for [`UnderstandingAnalyzer::capabilities`] and [`PhotoAnalysis`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct UnderstandingCapabilityBits {
    /// A caption.
    pub caption: u32,
    /// Keywords.
    pub keywords: u32,
    /// Labels with confidence.
    pub labels: u32,
    /// Recognised text.
    pub text: u32,
    /// Face count.
    pub faces: u32,
    /// Attributes (utility, memory, aesthetics).
    pub attributes: u32,
    /// Similarity vector.
    pub vector: u32,
    /// Place.
    pub place: u32,
    /// Attribute bit: utility picture.
    pub attr_utility: u32,
    /// Attribute bit: memory.
    pub attr_memory: u32,
    /// Attribute bit: legible text.
    pub attr_has_text: u32,
    /// Attribute bit: document or receipt.
    pub attr_document: u32,
    /// Attribute bit: selfie.
    pub attr_selfie: u32,
    /// Attribute bit: dog.
    pub attr_dog: u32,
    /// Attribute bit: cat.
    pub attr_cat: u32,
    /// Attribute bit: blurry or badly exposed.
    pub attr_low_quality: u32,
}

/// The bit values (so no platform hard-codes them).
#[uniffi::export]
#[must_use]
pub fn understanding_capabilities() -> UnderstandingCapabilityBits {
    UnderstandingCapabilityBits {
        caption: Capabilities::CAPTION.0,
        keywords: Capabilities::KEYWORDS.0,
        labels: Capabilities::LABELS.0,
        text: Capabilities::TEXT.0,
        faces: Capabilities::FACES.0,
        attributes: Capabilities::ATTRIBUTES.0,
        vector: Capabilities::VECTOR.0,
        place: Capabilities::PLACE.0,
        attr_utility: rattr::UTILITY,
        attr_memory: rattr::MEMORY,
        attr_has_text: rattr::HAS_TEXT,
        attr_document: rattr::DOCUMENT,
        attr_selfie: rattr::SELFIE,
        attr_dog: rattr::DOG,
        attr_cat: rattr::CAT,
        attr_low_quality: rattr::LOW_QUALITY,
    }
}

/// A label with confidence 0…1.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoLabel {
    /// The model's identifier (English).
    pub name: String,
    /// 0…1.
    pub confidence: f32,
}

/// What an analyzer found in one photo.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoAnalysis {
    /// Asset id (hex).
    pub photo: String,
    /// What this result holds (an analyzer that ran OCR and found nothing still sets the bit).
    pub capabilities: u32,
    /// One sentence.
    pub caption: String,
    /// Keywords.
    pub keywords: Vec<String>,
    /// Labels.
    pub labels: Vec<PhotoLabel>,
    /// Recognised text.
    pub text: String,
    /// Faces found.
    pub faces: u16,
    /// Attribute bits.
    pub attributes: u32,
    /// Aesthetic score −1…1.
    pub aesthetic: Option<f32>,
    /// Embedding space of `vector` (model and version), e.g. `apple.featureprint/2`.
    pub vector_space: Option<String>,
    /// Similarity vector (normalised and quantised by the core).
    pub vector: Vec<f32>,
    /// Coordinates the platform knows for this photo (a phone's own photos).
    pub latitude: Option<f64>,
    /// See `latitude`.
    pub longitude: Option<f64>,
}

/// The platform's analyzer. Called on core worker threads (blocking is fine; never the main
/// thread).
#[uniffi::export(foreign)]
pub trait PhotoAnalyzer: Send + Sync {
    /// Identity and capabilities.
    fn info(&self) -> UnderstandingAnalyzer;
    /// Analyzes a 512 px thumbnail (a video's thumbnail is a frame). `None` = could not.
    fn analyze(&self, photo: String, thumbnail: Vec<u8>, video: bool) -> Option<PhotoAnalysis>;
    /// Between photos: `false` stops the run (power, idle, pause). `done` of `total`.
    fn keep_going(&self, done: u32, total: u32) -> bool;
}

/// A photo with coordinates (phones: their own photos' locations).
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoCoordinates {
    /// Asset id (hex).
    pub photo: String,
    /// Latitude.
    pub latitude: f64,
    /// Longitude.
    pub longitude: f64,
}

/// One search result.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoSearchHit {
    /// Asset id (hex).
    pub photo: String,
    /// 0…1.
    pub score: f32,
    /// Why: bits of [`PhotoSearchReasons`].
    pub reasons: u32,
}

/// Results.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoSearchResults {
    /// Best first.
    pub hits: Vec<PhotoSearchHit>,
    /// Matches before the limit.
    pub total: u64,
    /// Places the query was read as ("Thailand").
    pub places: Vec<String>,
}

/// Reason bits of [`PhotoSearchHit::reasons`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoSearchReasons {
    /// Caption.
    pub caption: u32,
    /// Keyword.
    pub keyword: u32,
    /// Label.
    pub label: u32,
    /// Text in the photo.
    pub text: u32,
    /// Place.
    pub place: u32,
    /// Date.
    pub date: u32,
    /// Kind or favourite.
    pub kind: u32,
    /// Faces / utility evidence.
    pub attribute: u32,
    /// Similar picture.
    pub similar: u32,
}

/// The reason bit values.
#[uniffi::export]
#[must_use]
pub fn photo_search_reasons() -> PhotoSearchReasons {
    use tcore_app::understand::search::reason as r;
    PhotoSearchReasons {
        caption: r::CAPTION,
        keyword: r::KEYWORD,
        label: r::LABEL,
        text: r::TEXT,
        place: r::PLACE,
        date: r::DATE,
        kind: r::KIND,
        attribute: r::ATTRIBUTE,
        similar: r::SIMILAR,
    }
}

/// What the index knows about one photo (detail view).
#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoUnderstanding {
    /// Caption (the newest analyzer's).
    pub caption: String,
    /// Keywords of every analyzer.
    pub keywords: Vec<String>,
    /// Labels.
    pub labels: Vec<PhotoLabel>,
    /// Recognised text.
    pub text: String,
    /// Faces.
    pub faces: u16,
    /// Attribute bits (union).
    pub attributes: u32,
    /// City or town.
    pub city: String,
    /// Region.
    pub region: String,
    /// Country code.
    pub country_code: String,
    /// `analyzer/version` of each record.
    pub analyzers: Vec<String>,
}

/// Progress of the account's index.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UnderstandingProgress {
    /// Library items.
    pub library: u64,
    /// Done by the given analyzer (current version).
    pub analyzed: u64,
    /// Searchable beyond dates (any analyzer).
    pub searchable: u64,
    /// With a place.
    pub with_place: u64,
    /// Months another device holds.
    pub leased_elsewhere: u64,
    /// Bytes per analyzed photo (before compression and encryption).
    pub bytes_per_photo: u64,
    /// Index files on the storage.
    pub files: u64,
}

/// What a run did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UnderstandingRunReport {
    /// Photos claimed.
    pub claimed: u32,
    /// Records stored.
    pub analyzed: u32,
    /// Skipped (no thumbnail, analyzer failed).
    pub skipped: u32,
    /// Stopped by `keep_going`.
    pub stopped: bool,
}

/// A place name.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PlaceName {
    /// City or town ("" when none within 25 km).
    pub city: String,
    /// Region.
    pub region: String,
    /// ISO country code.
    pub country_code: String,
    /// Country name in `language` (`en` or `sk`).
    pub country: String,
}

/// Offline reverse geocoding (built-in `GeoNames` table; nothing leaves the device).
#[uniffi::export]
#[must_use]
pub fn reverse_geocode(latitude: f64, longitude: f64, language: String) -> Option<PlaceName> {
    let g = tcore_app::understand::geo::Geocoder::shared();
    let r = g.lookup(latitude, longitude)?;
    let c = g.country(&r.country);
    let country = c
        .map(|c| if language.starts_with("sk") { c.name_sk.clone() } else { c.name_en.clone() })
        .unwrap_or_default();
    Some(PlaceName { city: r.city, region: r.region, country_code: r.country, country })
}

fn tag(a: &UnderstandingAnalyzer) -> AnalyzerTag {
    AnalyzerTag::new(a.id.clone(), a.version)
}

fn to_record(a: PhotoAnalysis, analyzer: &AnalyzerTag) -> R<PhotoRecord> {
    let photo = node(&a.photo)?;
    let mut r = PhotoRecord::new(photo.0, analyzer.clone());
    r.caps = Capabilities(a.capabilities);
    r.caption = a.caption;
    r.keywords = a.keywords;
    r.labels =
        a.labels.into_iter().map(|l| Label { name: l.name, confidence: l.confidence }).collect();
    r.text = a.text;
    r.faces = a.faces;
    r.attributes = a.attributes;
    r.aesthetic = a.aesthetic;
    if let Some(space) = a.vector_space {
        r.vector = Vector::quantise(space, &a.vector);
    }
    if let (Some(lat), Some(lon)) = (a.latitude, a.longitude)
        && let Some(p) = tcore_app::understand::place_record(photo.0, lat, lon, [0; 16], 0)
    {
        r.place = p.place;
        r.caps = r.caps.union(Capabilities::PLACE);
    }
    Ok(r)
}

fn hit(h: Hit) -> PhotoSearchHit {
    PhotoSearchHit { photo: hex(tcore_app::NodeId(h.photo)), score: h.score, reasons: h.reasons }
}

fn results(r: Results) -> PhotoSearchResults {
    PhotoSearchResults {
        hits: r.hits.into_iter().map(hit).collect(),
        total: r.total as u64,
        places: r.places,
    }
}

struct Adapter(Arc<dyn PhotoAnalyzer>, UnderstandingAnalyzer);

impl tcore_app::PhotoAnalyzer for Adapter {
    fn tag(&self) -> AnalyzerTag {
        tag(&self.1)
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities(self.1.capabilities)
    }
    fn analyze(
        &self,
        photo: tcore_app::NodeId,
        thumbnail: &[u8],
        video: bool,
    ) -> Option<PhotoRecord> {
        let a = self.0.analyze(hex(photo), thumbnail.to_vec(), video)?;
        to_record(a, &tag(&self.1)).ok()
    }
    fn keep_going(&self, done: u32, total: u32) -> bool {
        self.0.keep_going(done, total)
    }
}

#[uniffi::export]
impl DriveProfile {
    /// One analysis run with the platform's analyzer: claim up to `max` photos (a lease, so
    /// other devices take other months), analyze their thumbnails, store the records in
    /// batches of `batch` (encrypted on the storage), release. Returns what it did.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_run(
        &self,
        analyzer: Arc<dyn PhotoAnalyzer>,
        max: u32,
        batch: u32,
    ) -> R<UnderstandingRunReport> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let info = tokio::task::spawn_blocking({
                let a = Arc::clone(&analyzer);
                move || a.info()
            })
            .await
            .map_err(|e| DriveError::Internal { reason: e.to_string() })?;
            let run = p
                .understanding_run(Arc::new(Adapter(analyzer, info)), max as usize, batch as usize)
                .await?;
            Ok(UnderstandingRunReport {
                claimed: run.claimed,
                analyzed: run.analyzed,
                skipped: run.skipped,
                stopped: run.stopped,
            })
        })
        .await
    }

    /// Stores analyses the app made itself (for example the phone's existing on-device index,
    /// migrated once). Returns how many records were stored.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_submit(
        &self,
        analyzer: UnderstandingAnalyzer,
        analyses: Vec<PhotoAnalysis>,
    ) -> R<u32> {
        let t = tag(&analyzer);
        let records = analyses.into_iter().map(|a| to_record(a, &t)).collect::<R<Vec<_>>>()?;
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.understanding_submit(records).await?) }).await
    }

    /// Stores places of photos whose coordinates the app knows (resolved offline).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_submit_places(&self, places: Vec<PhotoCoordinates>) -> R<u32> {
        let items = places
            .into_iter()
            .map(|c| Ok((node(&c.photo)?, c.latitude, c.longitude)))
            .collect::<R<Vec<_>>>()?;
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.understanding_submit_places(items).await?) }).await
    }

    /// Folds deltas into monthly bundles once at least `min_deltas` wait (caught-up devices
    /// only). Returns bundles written.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_compact(&self, min_deltas: u32) -> R<u32> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.understanding_compact(min_deltas as usize).await?) }).await
    }

    /// Searches the account library offline: words (English and Slovak, synonyms), places,
    /// dates, kinds and combinations. `tz_offset_min` is the device's offset (for "yesterday").
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_search(
        &self,
        text: String,
        tz_offset_min: i32,
        limit: u32,
    ) -> R<PhotoSearchResults> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            Ok(results(p.understanding_search(&text, tz_offset_min, limit as usize).await?))
        })
        .await
    }

    /// Photos that look like `photo` (same analyzer model only).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_similar(&self, photo: String, limit: u32) -> R<Vec<PhotoSearchHit>> {
        let (p, id) = (self.inner.clone(), node(&photo)?);
        runtime::spawn(async move {
            Ok(p.understanding_similar(id, limit as usize).await?.into_iter().map(hit).collect())
        })
        .await
    }

    /// What the index knows about a photo, or `None`.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn understanding_details(&self, photo: String) -> R<Option<PhotoUnderstanding>> {
        let recs = self.inner.understanding_records(node(&photo)?)?;
        if recs.is_empty() {
            return Ok(None);
        }
        let mut out = PhotoUnderstanding {
            caption: String::new(),
            keywords: Vec::new(),
            labels: Vec::new(),
            text: String::new(),
            faces: 0,
            attributes: 0,
            city: String::new(),
            region: String::new(),
            country_code: String::new(),
            analyzers: Vec::new(),
        };
        let mut newest = i64::MIN;
        for r in recs {
            out.analyzers.push(format!("{}/{}", r.analyzer.id, r.analyzer.version));
            if !r.caption.is_empty() && r.analyzed_ms > newest {
                newest = r.analyzed_ms;
                out.caption.clone_from(&r.caption);
            }
            for k in r.keywords {
                if !out.keywords.contains(&k) {
                    out.keywords.push(k);
                }
            }
            out.labels.extend(
                r.labels.into_iter().map(|l| PhotoLabel { name: l.name, confidence: l.confidence }),
            );
            if out.text.is_empty() {
                out.text = r.text;
            }
            out.faces = out.faces.max(r.faces);
            out.attributes |= r.attributes;
            if let Some(p) = r.place {
                out.city = p.city;
                out.region = p.region;
                out.country_code = p.country;
            }
        }
        Ok(Some(out))
    }

    /// Progress for a settings row (`analyzer` = this device's, for "analyzed").
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn understanding_status(
        &self,
        analyzer: Option<UnderstandingAnalyzer>,
    ) -> R<UnderstandingProgress> {
        let t = analyzer.as_ref().map(tag);
        let s = self.inner.understanding_status(t.as_ref())?;
        Ok(UnderstandingProgress {
            library: s.library,
            analyzed: s.analyzed,
            searchable: s.searchable,
            with_place: s.with_place,
            leased_elsewhere: s.leased_elsewhere,
            bytes_per_photo: s.bytes_per_photo,
            files: s.files,
        })
    }

    /// Reads index files other devices wrote (search does this by itself). `force` lists the
    /// storage even without a new notice. Returns whether the index changed.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn understanding_refresh(&self, force: bool) -> R<bool> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.understanding_refresh(force).await?) }).await
    }
}

// --- Location backfill -------------------------------------------------

/// Asks the app between photos whether the location backfill may go on.
#[uniffi::export(foreign)]
pub trait LocationBackfillControl: Send + Sync {
    /// `false` stops the run (power, idle, pause). `done` of `total`.
    fn keep_going(&self, done: u32, total: u32) -> bool;
}

/// What a backfill run did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LocationBackfillReport {
    /// Photos claimed.
    pub claimed: u32,
    /// Locations found and written to the library.
    pub found: u32,
    /// Looked at, no location in the file (not tried again).
    pub not_found: u32,
    /// Not looked at this time.
    pub skipped: u32,
    /// Bytes read from the storage.
    pub bytes_read: u64,
    /// Stopped by `keep_going`.
    pub stopped: bool,
}

/// Progress of the backfill ("Locations: done of total").
#[derive(Debug, Clone, uniffi::Record)]
pub struct LocationBackfillProgress {
    /// Photos and videos that had no location.
    pub total: u64,
    /// Of those, looked at.
    pub done: u64,
    /// Of those, with a location found.
    pub found: u64,
    /// Months another device holds.
    pub leased_elsewhere: u64,
}

struct ControlAdapter(Arc<dyn LocationBackfillControl>);

impl tcore_app::LocationControl for ControlAdapter {
    fn keep_going(&self, done: u32, total: u32) -> bool {
        self.0.keep_going(done, total)
    }
}

#[uniffi::export]
impl DriveProfile {
    /// Reads the capture location of up to `max` photos and videos without one from their
    /// encrypted originals (the first content block, a video's `moov` block), at most
    /// `bytes_per_second` on average (0 = no limit), and writes it to the library. One device
    /// at a time (a lease); resumable. The Mac runs it; phones do not.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn location_backfill_run(
        &self,
        control: Arc<dyn LocationBackfillControl>,
        max: u32,
        bytes_per_second: u64,
    ) -> R<LocationBackfillReport> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let run = p
                .location_backfill_run(
                    Arc::new(ControlAdapter(control)),
                    max as usize,
                    bytes_per_second,
                )
                .await?;
            Ok(LocationBackfillReport {
                claimed: run.claimed,
                found: run.found,
                not_found: run.not_found,
                skipped: run.skipped,
                bytes_read: run.bytes_read,
                stopped: run.stopped,
            })
        })
        .await
    }

    /// Progress of the location backfill.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn location_backfill_status(&self) -> R<LocationBackfillProgress> {
        let s = self.inner.location_backfill_status()?;
        Ok(LocationBackfillProgress {
            total: s.total,
            done: s.done,
            found: s.found,
            leased_elsewhere: s.leased_elsewhere,
        })
    }
}
