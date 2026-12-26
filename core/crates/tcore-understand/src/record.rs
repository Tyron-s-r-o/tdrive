// SPDX-License-Identifier: Apache-2.0
//! The per-photo record (`docs/format/photo-index.md` §2).
//!
//! One record is what one analyzer found in one photo. A photo can have several records, one
//! per analyzer id (the Apple analyzer, the place resolver, later a Windows analyzer); the
//! search reads them all. An analyzer fills only what it can ([`Capabilities`]); what it cannot
//! stays empty for another device's analyzer to fill.

use crate::codec::{Reader, Writer};
use crate::{Error, PhotoId};

/// Limits a decoder enforces (a record is a few hundred bytes to a few KB).
pub mod limits {
    /// Analyzer id and embedding space id, bytes.
    pub const ID: usize = 64;
    /// Caption, bytes.
    pub const CAPTION: usize = 1024;
    /// One keyword or label, bytes.
    pub const WORD: usize = 96;
    /// Keywords per record.
    pub const KEYWORDS: usize = 32;
    /// Labels per record.
    pub const LABELS: usize = 48;
    /// Recognised text, bytes.
    pub const TEXT: usize = 4096;
    /// Place name parts, bytes.
    pub const PLACE: usize = 128;
    /// Vector dimensions.
    pub const DIM: usize = 4096;
}

/// Which analyzer produced a record. A new `version` means "analyze again": the old record
/// stays searchable until the new one replaces it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnalyzerTag {
    /// Stable id, lower case, for example `apple` or `windows-onnx`.
    pub id: String,
    /// Bumped whenever the output would change (new model, new prompt, new thresholds).
    pub version: u32,
}

impl AnalyzerTag {
    /// A tag.
    #[must_use]
    pub fn new(id: impl Into<String>, version: u32) -> Self {
        Self { id: id.into(), version }
    }
}

/// What an analyzer can produce (and what a record holds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Capabilities(pub u32);

impl Capabilities {
    /// A caption (one sentence).
    pub const CAPTION: Self = Self(1);
    /// Keywords.
    pub const KEYWORDS: Self = Self(1 << 1);
    /// Labels with confidence (classifier).
    pub const LABELS: Self = Self(1 << 2);
    /// Recognised text (OCR).
    pub const TEXT: Self = Self(1 << 3);
    /// Face count.
    pub const FACES: Self = Self(1 << 4);
    /// Attributes (utility vs memory, aesthetics).
    pub const ATTRIBUTES: Self = Self(1 << 5);
    /// A similarity vector.
    pub const VECTOR: Self = Self(1 << 6);
    /// A place (city, region, country).
    pub const PLACE: Self = Self(1 << 7);
    /// Every capability known to this version.
    pub const ALL: Self = Self(0xff);

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    /// Union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    /// Bits of `self` not in `other`.
    #[must_use]
    pub const fn minus(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
    /// No bit set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Picture attributes (bits of [`PhotoRecord::attributes`]).
pub mod attr {
    /// A "utility" picture: document, receipt, screenshot of something, whiteboard.
    pub const UTILITY: u32 = 1;
    /// A memory: people, places, events (the opposite of utility).
    pub const MEMORY: u32 = 1 << 1;
    /// Has legible text.
    pub const HAS_TEXT: u32 = 1 << 2;
    /// A document or receipt in particular.
    pub const DOCUMENT: u32 = 1 << 3;
    /// A selfie (front camera or one large face).
    pub const SELFIE: u32 = 1 << 4;
    /// Contains a dog.
    pub const DOG: u32 = 1 << 5;
    /// Contains a cat.
    pub const CAT: u32 = 1 << 6;
    /// The picture is blurry or badly exposed.
    pub const LOW_QUALITY: u32 = 1 << 7;
}

/// One label with its confidence (stored as 0…255).
#[derive(Debug, Clone, PartialEq)]
pub struct Label {
    /// The analyzer's own identifier, for example `sunset_sunrise` (English).
    pub name: String,
    /// 0…1.
    pub confidence: f32,
}

/// Where the photo was taken, resolved offline ([`crate::geo`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Latitude × 10⁵ (about 1 m).
    pub lat_e5: i32,
    /// Longitude × 10⁵.
    pub lon_e5: i32,
    /// City, town or village (empty when none is near).
    pub city: String,
    /// First-level region (state, kraj), may be empty.
    pub region: String,
    /// ISO 3166-1 alpha-2 country code, upper case (empty at sea).
    pub country: String,
}

/// A similarity vector, quantised to `i8` with one scale. Vectors are compared only within the
/// same `space` (an embedding model and version), never across.
#[derive(Debug, Clone, PartialEq)]
pub struct Vector {
    /// Embedding space id, for example `apple.featureprint/2`.
    pub space: String,
    /// `value[i] = data[i] * scale`. Normalised to unit length before quantisation.
    pub scale: f32,
    /// The components.
    pub data: Vec<i8>,
}

impl Vector {
    /// Normalises `values` to unit length and quantises them. `None` for an empty, zero or
    /// non-finite input.
    #[must_use]
    pub fn quantise(space: impl Into<String>, values: &[f32]) -> Option<Self> {
        if values.is_empty() || values.len() > limits::DIM || values.iter().any(|v| !v.is_finite())
        {
            return None;
        }
        let norm = values.iter().map(|v| v * v).sum::<f32>().sqrt();
        if norm <= f32::EPSILON {
            return None;
        }
        let max = values.iter().fold(0f32, |m, v| m.max(v.abs())) / norm;
        let scale = max / 127.0;
        #[allow(clippy::cast_possible_truncation)]
        let data = values
            .iter()
            .map(|v| ((v / norm) / scale).round().clamp(-127.0, 127.0) as i8)
            .collect();
        Some(Self { space: space.into(), scale, data })
    }

    /// Cosine similarity with a vector of the same space and length (both unit length, so the
    /// dot product), or `None`.
    #[must_use]
    pub fn similarity(&self, other: &Self) -> Option<f32> {
        if self.space != other.space || self.data.len() != other.data.len() {
            return None;
        }
        Some(dot_i8(&self.data, &other.data) as f32 * self.scale * other.scale)
    }
}

/// Integer dot product, written so LLVM vectorises it.
#[must_use]
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    let mut acc = [0i32; 16];
    let (ca, ra) = a.as_chunks::<16>();
    let (cb, rb) = b.as_chunks::<16>();
    for (x, y) in ca.iter().zip(cb) {
        for i in 0..16 {
            acc[i] += i32::from(x[i]) * i32::from(y[i]);
        }
    }
    let mut sum: i32 = acc.iter().sum();
    for (x, y) in ra.iter().zip(rb) {
        sum += i32::from(*x) * i32::from(*y);
    }
    sum
}

/// What one analyzer found in one photo.
#[derive(Debug, Clone, PartialEq)]
pub struct PhotoRecord {
    /// The asset id (16 bytes, the library's node id).
    pub photo: PhotoId,
    /// Who produced it.
    pub analyzer: AnalyzerTag,
    /// What this record holds (an analyzer that tried OCR and found nothing still sets TEXT).
    pub caps: Capabilities,
    /// When it was analyzed (Unix ms).
    pub analyzed_ms: i64,
    /// Which device analyzed it (its 16-byte id; ties between equal versions).
    pub device: [u8; 16],
    /// Fingerprint of the photo's content version that was analyzed (an edit changes it, and
    /// the photo is analyzed again). 0 = unknown.
    pub source: u64,
    /// One sentence, English for now.
    pub caption: String,
    /// Keywords, English for now.
    pub keywords: Vec<String>,
    /// Classifier labels.
    pub labels: Vec<Label>,
    /// Recognised text.
    pub text: String,
    /// Faces found.
    pub faces: u16,
    /// [`attr`] bits.
    pub attributes: u32,
    /// Aesthetic score −1…1 when the analyzer has one.
    pub aesthetic: Option<f32>,
    /// Where it was taken.
    pub place: Option<Place>,
    /// Similarity vector.
    pub vector: Option<Vector>,
}

impl PhotoRecord {
    /// An empty record for `photo` from `analyzer`.
    #[must_use]
    pub fn new(photo: PhotoId, analyzer: AnalyzerTag) -> Self {
        Self {
            photo,
            analyzer,
            caps: Capabilities::default(),
            analyzed_ms: 0,
            device: [0; 16],
            source: 0,
            caption: String::new(),
            keywords: Vec::new(),
            labels: Vec::new(),
            text: String::new(),
            faces: 0,
            attributes: 0,
            aesthetic: None,
            place: None,
            vector: None,
        }
    }

    /// Cuts strings and lists to the format limits (on a char boundary) so that whatever an
    /// analyzer returns can be encoded.
    pub fn clamp(&mut self) {
        fn cut(s: &mut String, max: usize) {
            if s.len() > max {
                let mut end = max;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                s.truncate(end);
            }
        }
        cut(&mut self.analyzer.id, limits::ID);
        cut(&mut self.caption, limits::CAPTION);
        cut(&mut self.text, limits::TEXT);
        self.keywords.retain(|k| !k.trim().is_empty());
        self.keywords.truncate(limits::KEYWORDS);
        for k in &mut self.keywords {
            cut(k, limits::WORD);
        }
        self.labels.retain(|l| !l.name.is_empty() && l.confidence.is_finite());
        self.labels.truncate(limits::LABELS);
        for l in &mut self.labels {
            cut(&mut l.name, limits::WORD);
            l.confidence = l.confidence.clamp(0.0, 1.0);
        }
        if let Some(p) = &mut self.place {
            cut(&mut p.city, limits::PLACE);
            cut(&mut p.region, limits::PLACE);
            cut(&mut p.country, 2);
        }
        if let Some(v) = &mut self.vector {
            cut(&mut v.space, limits::ID);
            v.data.truncate(limits::DIM);
        }
        self.aesthetic = self.aesthetic.filter(|a| a.is_finite()).map(|a| a.clamp(-1.0, 1.0));
    }

    /// Encodes (record version 1, `photo-index.md` §2.1). Call [`Self::clamp`] first for
    /// untrusted input; over-long fields are cut here too.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut r = self.clone();
        r.clamp();
        let mut w = Writer::new();
        w.u8(1);
        w.raw(&r.photo);
        w.str(&r.analyzer.id);
        w.var(u64::from(r.analyzer.version));
        w.var(u64::from(r.caps.0));
        w.i64(r.analyzed_ms);
        w.raw(&r.device);
        w.u64(r.source);
        let mut present = 0u8;
        if r.aesthetic.is_some() {
            present |= 1;
        }
        if r.place.is_some() {
            present |= 2;
        }
        if r.vector.is_some() {
            present |= 4;
        }
        w.u8(present);
        w.str(&r.caption);
        w.var(r.keywords.len() as u64);
        for k in &r.keywords {
            w.str(k);
        }
        w.var(r.labels.len() as u64);
        for l in &r.labels {
            w.str(&l.name);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            w.u8((l.confidence * 255.0).round() as u8);
        }
        w.str(&r.text);
        w.var(u64::from(r.faces));
        w.var(u64::from(r.attributes));
        if let Some(a) = r.aesthetic {
            #[allow(clippy::cast_possible_truncation)]
            w.u8(((a * 127.0).round() as i8).cast_unsigned());
        }
        if let Some(p) = &r.place {
            w.i32(p.lat_e5);
            w.i32(p.lon_e5);
            w.str(&p.city);
            w.str(&p.region);
            w.str(&p.country);
        }
        if let Some(v) = &r.vector {
            w.str(&v.space);
            w.f32(v.scale);
            w.var(v.data.len() as u64);
            #[allow(clippy::cast_sign_loss)]
            let bytes: Vec<u8> = v.data.iter().map(|x| *x as u8).collect();
            w.raw(&bytes);
        }
        w.finish()
    }

    /// Decodes one record.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`]; [`Error::Unsupported`] for a newer record version.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let v = r.u8()?;
        if v != 1 {
            return Err(Error::Unsupported(format!("record version {v}")));
        }
        let photo = r.array()?;
        let id = r.str(limits::ID)?;
        let version = u32::try_from(r.var()?).map_err(|_| Error::Malformed("version".into()))?;
        let caps = Capabilities(
            u32::try_from(r.var()?).map_err(|_| Error::Malformed("capabilities".into()))?,
        );
        let analyzed_ms = r.i64()?;
        let device = r.array()?;
        let source = r.u64()?;
        let present = r.u8()?;
        let caption = r.str(limits::CAPTION)?;
        let nk = r.len(limits::KEYWORDS)?;
        let mut keywords = Vec::with_capacity(nk);
        for _ in 0..nk {
            keywords.push(r.str(limits::WORD)?);
        }
        let nl = r.len(limits::LABELS)?;
        let mut labels = Vec::with_capacity(nl);
        for _ in 0..nl {
            let name = r.str(limits::WORD)?;
            let confidence = f32::from(r.u8()?) / 255.0;
            labels.push(Label { name, confidence });
        }
        let text = r.str(limits::TEXT)?;
        let faces = u16::try_from(r.var()?).map_err(|_| Error::Malformed("faces".into()))?;
        let attributes =
            u32::try_from(r.var()?).map_err(|_| Error::Malformed("attributes".into()))?;
        #[allow(clippy::cast_possible_wrap)]
        let aesthetic =
            if present & 1 != 0 { Some(f32::from(r.u8()? as i8) / 127.0) } else { None };
        let place = if present & 2 != 0 {
            Some(Place {
                lat_e5: r.i32()?,
                lon_e5: r.i32()?,
                city: r.str(limits::PLACE)?,
                region: r.str(limits::PLACE)?,
                country: r.str(2)?,
            })
        } else {
            None
        };
        let vector = if present & 4 != 0 {
            let space = r.str(limits::ID)?;
            let scale = r.f32()?;
            let n = r.len(limits::DIM)?;
            #[allow(clippy::cast_possible_wrap)]
            let data = r.take(n)?.iter().map(|x| *x as i8).collect();
            Some(Vector { space, scale, data })
        } else {
            None
        };
        if present & !7 != 0 {
            return Err(Error::Malformed("unknown optional fields".into()));
        }
        r.finish()?;
        Ok(Self {
            photo,
            analyzer: AnalyzerTag { id, version },
            caps,
            analyzed_ms,
            device,
            source,
            caption,
            keywords,
            labels,
            text,
            faces,
            attributes,
            aesthetic,
            place,
            vector,
        })
    }

    /// Whether `self` replaces `other` (same photo and analyzer id): the newer analyzer version
    /// wins, then the later analysis, then the smaller encoding — arbitrary but the same on
    /// every device, so merging bundles in any order gives the same index.
    #[must_use]
    pub fn supersedes(&self, other: &Self) -> bool {
        use std::cmp::Ordering;
        match self.analyzer.version.cmp(&other.analyzer.version) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
        match self.analyzed_ms.cmp(&other.analyzed_ms) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => self.encode() < other.encode(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(photo: u8) -> PhotoRecord {
        let mut r = PhotoRecord::new([photo; 16], AnalyzerTag::new("apple", 1));
        r.caps = Capabilities::ALL.minus(Capabilities::PLACE);
        r.analyzed_ms = 1_766_000_000_000;
        r.device = [9; 16];
        r.source = 42;
        r.caption = "A dog running on a sandy beach at sunset.".into();
        r.keywords = vec!["dog".into(), "beach".into(), "sunset".into()];
        r.labels = vec![
            Label { name: "dog".into(), confidence: 0.92 },
            Label { name: "sunset_sunrise".into(), confidence: 0.5 },
        ];
        r.text = "Café Ľubica".into();
        r.faces = 0;
        r.attributes = attr::MEMORY | attr::DOG;
        r.aesthetic = Some(0.5);
        r.place = Some(Place {
            lat_e5: 1_380_000,
            lon_e5: 10_050_000,
            city: "Phuket".into(),
            region: "Phuket".into(),
            country: "TH".into(),
        });
        let v: Vec<f32> = (0..768).map(|i| ((i * 37 % 101) as f32 - 50.0) / 50.0).collect();
        r.vector = Vector::quantise("apple.featureprint/2", &v);
        r
    }

    #[test]
    fn round_trip() {
        let r = sample(1);
        let b = r.encode();
        let d = PhotoRecord::decode(&b).unwrap();
        assert_eq!(d.photo, r.photo);
        assert_eq!(d.caption, r.caption);
        assert_eq!(d.keywords, r.keywords);
        assert_eq!(d.place, r.place);
        assert_eq!(d.vector, r.vector);
        assert!((d.labels[0].confidence - 0.92).abs() < 0.01);
        assert!((d.aesthetic.unwrap() - 0.5).abs() < 0.01);
        // Encoding is canonical: decode → encode gives the same bytes.
        assert_eq!(d.encode(), b);
    }

    #[test]
    fn truncated_and_trailing_input_fails() {
        let b = sample(1).encode();
        for n in [0, 1, 17, b.len() - 1] {
            assert!(PhotoRecord::decode(&b[..n]).is_err(), "{n}");
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(PhotoRecord::decode(&longer).is_err());
    }

    #[test]
    fn clamp_cuts_on_char_boundaries() {
        let mut r = sample(1);
        r.caption = "ž".repeat(2000);
        r.keywords = (0..100).map(|i| format!("k{i}")).collect();
        let d = PhotoRecord::decode(&r.encode()).unwrap();
        assert!(d.caption.len() <= limits::CAPTION);
        assert_eq!(d.keywords.len(), limits::KEYWORDS);
    }

    #[test]
    fn quantised_vectors_keep_cosine() {
        let a: Vec<f32> = (0..512).map(|i| (i as f32).sin()).collect();
        let b: Vec<f32> = (0..512).map(|i| (i as f32).sin() + 0.1 * (i as f32).cos()).collect();
        let exact = {
            let dot: f32 = a.iter().zip(&b).map(|(x, y)| x * y).sum();
            let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
            let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
            dot / na / nb
        };
        let qa = Vector::quantise("s", &a).unwrap();
        let qb = Vector::quantise("s", &b).unwrap();
        assert!((qa.similarity(&qb).unwrap() - exact).abs() < 0.02);
        let other = Vector::quantise("t", &b).unwrap();
        assert!(qa.similarity(&other).is_none(), "spaces never mix");
    }

    #[test]
    fn newer_version_supersedes_regardless_of_time() {
        let old = sample(1);
        let mut new = sample(1);
        new.analyzer.version = 2;
        new.analyzed_ms = old.analyzed_ms - 1000;
        assert!(new.supersedes(&old));
        assert!(!old.supersedes(&new));
    }
}
