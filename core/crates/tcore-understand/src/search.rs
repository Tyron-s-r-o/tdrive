// SPDX-License-Identifier: Apache-2.0
//! The offline search engine. Built once per index or library change from the merged index and
//! the library's catalog (dates, kinds, favourites come from the library, not the index), then
//! queried many times: an inverted index of folded terms, place phrases, and one flat `i8`
//! matrix per embedding space for similar photos.

use std::collections::{HashMap, HashSet};

use crate::PhotoId;
use crate::geo::Geocoder;
use crate::index::Index;
use crate::query::{Query, Term};
use crate::record::{Vector, attr};
use crate::textnorm;

/// One library item as the catalog knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogItem {
    /// Asset id.
    pub photo: PhotoId,
    /// Capture time, Unix ms (sorting); `None` = no date.
    pub taken_ms: Option<i64>,
    /// Local capture day (days since 1970 in the photo's own time zone), for date filters.
    pub local_day: Option<i64>,
    /// [`crate::query::kind`] bits.
    pub kinds: u32,
    /// A favourite.
    pub favourite: bool,
}

/// Why a photo matched (bits of [`Hit::reasons`]).
pub mod reason {
    /// The caption.
    pub const CAPTION: u32 = 1;
    /// A keyword.
    pub const KEYWORD: u32 = 1 << 1;
    /// A classifier label.
    pub const LABEL: u32 = 1 << 2;
    /// Text in the picture.
    pub const TEXT: u32 = 1 << 3;
    /// The place.
    pub const PLACE: u32 = 1 << 4;
    /// The date.
    pub const DATE: u32 = 1 << 5;
    /// The kind (video, screenshot…) or favourite.
    pub const KIND: u32 = 1 << 6;
    /// Faces, or a utility picture, counted as evidence.
    pub const ATTRIBUTE: u32 = 1 << 7;
    /// Similar picture (vector).
    pub const SIMILAR: u32 = 1 << 8;
}

/// One result.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// Asset id.
    pub photo: PhotoId,
    /// 0…1.
    pub score: f32,
    /// [`reason`] bits.
    pub reasons: u32,
}

/// Results of a search.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Results {
    /// Best first, at most the limit.
    pub hits: Vec<Hit>,
    /// Matches before the limit.
    pub total: usize,
    /// Place names the query was read as (display form), for an "in Thailand" chip.
    pub places: Vec<String>,
}

const F_CAPTION: u8 = 0;
const F_KEYWORD: u8 = 1;
const F_LABEL: u8 = 2;
const F_TEXT: u8 = 3;
const F_PLACE: u8 = 4;

fn field_reason(f: u8) -> u32 {
    match f {
        F_CAPTION => reason::CAPTION,
        F_KEYWORD => reason::KEYWORD,
        F_LABEL => reason::LABEL,
        F_TEXT => reason::TEXT,
        _ => reason::PLACE,
    }
}

#[derive(Debug, Clone)]
struct Doc {
    photo: PhotoId,
    taken_ms: Option<i64>,
    local_day: Option<i64>,
    kinds: u32,
    favourite: bool,
    faces: u16,
    attributes: u32,
}

#[derive(Debug, Default)]
struct Space {
    dim: usize,
    docs: Vec<u32>,
    scales: Vec<f32>,
    data: Vec<i8>,
}

/// A posting: doc, weight 0…1, field.
type Posting = (u32, f32, u8);

/// The engine.
#[derive(Debug, Default)]
pub struct Engine {
    docs: Vec<Doc>,
    by_photo: HashMap<PhotoId, u32>,
    terms: HashMap<String, Vec<Posting>>,
    sorted_terms: Vec<String>,
    /// Folded place phrase → (display name, docs).
    places: HashMap<String, (String, Vec<u32>)>,
    spaces: HashMap<String, Space>,
}

fn add(map: &mut HashMap<String, Vec<Posting>>, term: String, doc: u32, w: f32, f: u8) {
    let list = map.entry(term).or_default();
    if let Some(last) = list.last_mut()
        && last.0 == doc
    {
        if w > last.1 {
            *last = (doc, w, f);
        }
        return;
    }
    list.push((doc, w, f));
}

impl Engine {
    /// Builds the engine over `catalog` (photos the index has but the catalog lacks are left
    /// out: deleted, hidden or not synced yet).
    #[must_use]
    pub fn build(index: &Index, catalog: &[CatalogItem], geo: &Geocoder) -> Self {
        let mut e = Self::default();
        e.docs.reserve(catalog.len());
        for item in catalog {
            if e.by_photo.contains_key(&item.photo) {
                continue;
            }
            let doc = u32::try_from(e.docs.len()).unwrap_or(u32::MAX);
            e.by_photo.insert(item.photo, doc);
            let mut d = Doc {
                photo: item.photo,
                taken_ms: item.taken_ms,
                local_day: item.local_day,
                kinds: item.kinds,
                favourite: item.favourite,
                faces: 0,
                attributes: 0,
            };
            if let Some(entry) = index.entry(&item.photo) {
                for r in &entry.records {
                    d.faces = d.faces.max(r.faces);
                    d.attributes |= r.attributes;
                    e.index_record(doc, r, geo);
                }
            }
            e.docs.push(d);
        }
        e.sorted_terms = e.terms.keys().cloned().collect();
        e.sorted_terms.sort_unstable();
        e
    }

    fn index_record(&mut self, doc: u32, r: &crate::record::PhotoRecord, geo: &Geocoder) {
        for t in textnorm::tokenize(&r.caption) {
            add(&mut self.terms, t, doc, 0.9, F_CAPTION);
        }
        for k in &r.keywords {
            let toks = textnorm::tokenize(k);
            if toks.len() > 1 {
                add(&mut self.terms, toks.join(" "), doc, 1.0, F_KEYWORD);
            }
            for t in toks {
                add(&mut self.terms, t, doc, 1.0, F_KEYWORD);
            }
        }
        for l in &r.labels {
            if l.confidence < 0.1 {
                continue;
            }
            let w = (0.5 + l.confidence * 0.5) * 0.85;
            let id = textnorm::fold(&l.name);
            let parts = textnorm::tokenize(&id);
            add(&mut self.terms, id, doc, w, F_LABEL);
            if parts.len() > 1 {
                for p in parts {
                    add(&mut self.terms, p, doc, w * 0.8, F_LABEL);
                }
            }
        }
        for t in textnorm::tokenize(&r.text).into_iter().take(600) {
            add(&mut self.terms, t, doc, 0.7, F_TEXT);
        }
        if let Some(p) = &r.place {
            for name in geo.names_for(&p.city, &p.region, &p.country) {
                let toks = textnorm::tokenize(&name);
                if toks.is_empty() {
                    continue;
                }
                let slot =
                    self.places.entry(toks.join(" ")).or_insert_with(|| (name.clone(), Vec::new()));
                if slot.1.last() != Some(&doc) {
                    slot.1.push(doc);
                }
                for t in toks {
                    add(&mut self.terms, t, doc, 0.8, F_PLACE);
                }
            }
        }
        if let Some(v) = &r.vector {
            let s = self.spaces.entry(v.space.clone()).or_default();
            if s.dim == 0 {
                s.dim = v.data.len();
            }
            if s.dim == v.data.len() && s.docs.last() != Some(&doc) {
                s.docs.push(doc);
                s.scales.push(v.scale);
                s.data.extend_from_slice(&v.data);
            }
        }
    }

    /// Photos in the engine.
    #[must_use]
    pub fn len(&self) -> usize {
        self.docs.len()
    }

    /// No photos.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Distinct terms (status, tests).
    #[must_use]
    pub fn term_count(&self) -> usize {
        self.terms.len()
    }

    /// Reads place phrases out of the query tokens (longest first, up to three words, Slovak
    /// endings tolerated). Returns the places found and the token positions used.
    fn places_in(&self, q: &Query) -> (Vec<(String, Vec<u32>)>, HashSet<usize>) {
        let known: HashSet<&str> =
            q.terms.iter().filter(|t| t.known).map(|t| t.typed.as_str()).collect();
        let mut used = HashSet::new();
        let mut out = Vec::new();
        let toks = &q.tokens;
        let mut i = 0;
        while i < toks.len() {
            let mut matched = false;
            for n in (1..=3.min(toks.len() - i)).rev() {
                if n == 1 && known.contains(toks[i].as_str()) {
                    continue;
                }
                let phrase = toks[i..i + n].join(" ");
                let found =
                    self.places.get(&phrase).cloned().or_else(|| self.inflected_place(&phrase, n));
                if let Some(f) = found {
                    out.push(f);
                    used.extend(i..i + n);
                    i += n;
                    matched = true;
                    break;
                }
            }
            if !matched {
                i += 1;
            }
        }
        (out, used)
    }

    /// Slovak case endings: "Thajsku" → "Thajsko". Merges every place that matches.
    fn inflected_place(&self, phrase: &str, words: usize) -> Option<(String, Vec<u32>)> {
        if phrase.chars().count() < 5 {
            return None;
        }
        let mut docs: Vec<u32> = Vec::new();
        let mut name = None;
        for (k, (display, d)) in &self.places {
            if k.split(' ').count() == words && textnorm::inflection_match(k, phrase) {
                docs.extend(d);
                name.get_or_insert_with(|| display.clone());
            }
        }
        docs.sort_unstable();
        docs.dedup();
        name.map(|n| (n, docs))
    }

    /// Scores one term over every doc (dense: 0 = no match), with the reason per doc.
    fn score_term(&self, t: &Term) -> (Vec<f32>, Vec<u32>) {
        let n = self.docs.len();
        let mut score = vec![0f32; n];
        let mut why = vec![0u32; n];
        let mut apply = |list: &Vec<Posting>, w: f32| {
            for (d, pw, f) in list {
                let s = pw * w;
                let i = *d as usize;
                if s > score[i] {
                    score[i] = s;
                    why[i] = field_reason(*f);
                }
            }
        };
        for (term, w) in &t.expansion.terms {
            if let Some(list) = self.terms.get(term) {
                apply(list, *w);
            }
        }
        // Prefix: "sunse" → "sunset", "bratisl" → "bratislava" (the typed word only).
        let typed = t.typed.as_str();
        if typed.chars().count() >= 4 {
            let start = self.sorted_terms.partition_point(|k| k.as_str() < typed);
            for k in self.sorted_terms[start..].iter().take(200) {
                if !k.starts_with(typed) {
                    break;
                }
                if k != typed {
                    apply(&self.terms[k], 0.7);
                }
            }
        }
        if t.expansion.faces || t.expansion.utility {
            for (i, d) in self.docs.iter().enumerate() {
                let ev = (t.expansion.faces && d.faces > 0)
                    || (t.expansion.utility && d.attributes & attr::UTILITY != 0);
                if ev && score[i] < 0.5 {
                    score[i] = 0.5;
                    why[i] = reason::ATTRIBUTE;
                }
            }
        }
        (score, why)
    }

    /// Runs `q`.
    #[must_use]
    pub fn search(&self, q: &Query, limit: usize) -> Results {
        let n = self.docs.len();
        let (places, used) = self.places_in(q);
        let mut allowed: Option<Vec<bool>> = None;
        for (_, docs) in &places {
            let mut m = vec![false; n];
            for d in docs {
                m[*d as usize] = true;
            }
            allowed = Some(match allowed {
                None => m,
                Some(a) => a.iter().zip(&m).map(|(x, y)| *x && *y).collect(),
            });
        }
        let used_tokens: HashSet<&str> =
            used.iter().filter_map(|i| q.tokens.get(*i)).map(String::as_str).collect();
        // A word consumed by a place phrase is not matched again as a word.
        let terms: Vec<&Term> =
            q.terms.iter().filter(|t| !used_tokens.contains(t.typed.as_str())).collect();
        if terms.is_empty() && places.is_empty() && q.is_empty() {
            return Results::default();
        }
        let scored: Vec<(Vec<f32>, Vec<u32>)> = terms.iter().map(|t| self.score_term(t)).collect();
        let dated = !(q.years.is_empty() && q.months.is_empty() && q.days.is_none());
        let filter_reason = (if dated { reason::DATE } else { 0 })
            | (if q.kinds != 0 || q.favourite { reason::KIND } else { 0 })
            | (if places.is_empty() { 0 } else { reason::PLACE });
        let mut hits = Vec::new();
        for (i, d) in self.docs.iter().enumerate() {
            if allowed.as_ref().is_some_and(|a| !a[i]) {
                continue;
            }
            let mut sum = 0f32;
            let mut reasons = filter_reason;
            let mut all = true;
            for (s, w) in &scored {
                if s[i] <= 0.0 {
                    all = false;
                    break;
                }
                sum += s[i];
                reasons |= w[i];
            }
            if !all || !q.passes(d.local_day, d.kinds, d.favourite) {
                continue;
            }
            #[allow(clippy::cast_precision_loss)]
            let score = if scored.is_empty() { 1.0 } else { sum / scored.len() as f32 };
            hits.push((
                score,
                d.taken_ms.unwrap_or(i64::MIN),
                Hit { photo: d.photo, score, reasons },
            ));
        }
        let total = hits.len();
        let k = limit.min(total);
        if k > 0 && k < total {
            hits.select_nth_unstable_by(k - 1, |a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
            hits.truncate(k);
        }
        hits.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)));
        hits.truncate(limit);
        Results {
            hits: hits.into_iter().map(|(_, _, h)| h).collect(),
            total,
            places: places.into_iter().map(|(n, _)| n).collect(),
        }
    }

    /// Photos most like `photo` (same embedding space only), best first, without `photo`.
    #[must_use]
    pub fn similar(&self, index: &Index, photo: &PhotoId, limit: usize) -> Vec<Hit> {
        let Some(entry) = index.entry(photo) else { return Vec::new() };
        let Some(v) = entry
            .records
            .iter()
            .filter_map(|r| r.vector.as_ref())
            .find(|v| self.spaces.contains_key(&v.space))
        else {
            return Vec::new();
        };
        let skip = self.by_photo.get(photo).copied();
        self.nearest(v, limit, skip)
    }

    /// Photos nearest to a vector of its space (for example a text embedding of a CLIP model).
    #[must_use]
    pub fn similar_to(&self, v: &Vector, limit: usize) -> Vec<Hit> {
        self.nearest(v, limit, None)
    }

    fn nearest(&self, v: &Vector, limit: usize, skip: Option<u32>) -> Vec<Hit> {
        let Some(s) = self.spaces.get(&v.space) else { return Vec::new() };
        if s.dim != v.data.len() || s.dim == 0 {
            return Vec::new();
        }
        let mut best: Vec<(f32, u32)> = Vec::with_capacity(s.docs.len());
        for (k, row) in s.data.chunks_exact(s.dim).enumerate() {
            let doc = s.docs[k];
            if Some(doc) == skip {
                continue;
            }
            #[allow(clippy::cast_precision_loss)]
            let sim = crate::record::dot_i8(row, &v.data) as f32 * s.scales[k] * v.scale;
            best.push((sim, doc));
        }
        let k = limit.min(best.len());
        if k == 0 {
            return Vec::new();
        }
        best.select_nth_unstable_by(k - 1, |a, b| b.0.total_cmp(&a.0));
        best.truncate(k);
        best.sort_by(|a, b| b.0.total_cmp(&a.0));
        best.into_iter()
            .map(|(sim, doc)| Hit {
                photo: self.docs[doc as usize].photo,
                score: sim.clamp(0.0, 1.0),
                reasons: reason::SIMILAR,
            })
            .collect()
    }
}
