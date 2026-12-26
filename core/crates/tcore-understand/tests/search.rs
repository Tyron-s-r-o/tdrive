// SPDX-License-Identifier: Apache-2.0
//! Search relevance on a small fixture, model swaps, and the 100k benchmark.

#![allow(
    missing_docs,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "test"
)]

use tcore_understand::geo::Geocoder;
use tcore_understand::index::{Index, Need};
use tcore_understand::query::{self, days_from_civil, kind};
use tcore_understand::record::{AnalyzerTag, Capabilities, Label, PhotoRecord, Vector, attr};
use tcore_understand::search::{CatalogItem, Engine, reason};
use tcore_understand::{PhotoId, bundle, place_record};

const DAY_MS: i64 = 86_400_000;

fn id(n: u32) -> PhotoId {
    let mut p = [0u8; 16];
    p[..4].copy_from_slice(&n.to_be_bytes());
    p
}

struct Fx {
    index: Index,
    catalog: Vec<CatalogItem>,
}

impl Fx {
    fn new() -> Self {
        Self { index: Index::new(), catalog: Vec::new() }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        n: u32,
        (y, m, d): (i32, u32, u32),
        caption: &str,
        keywords: &[&str],
        labels: &[(&str, f32)],
        text: &str,
        at: Option<(f64, f64)>,
    ) {
        let day = days_from_civil(y, m, d);
        let mut r = PhotoRecord::new(id(n), AnalyzerTag::new("apple", 1));
        r.caps = Capabilities::ALL.minus(Capabilities::PLACE);
        r.analyzed_ms = 1;
        r.caption = caption.into();
        r.keywords = keywords.iter().map(|s| (*s).to_string()).collect();
        r.labels =
            labels.iter().map(|(n, c)| Label { name: (*n).into(), confidence: *c }).collect();
        r.text = text.into();
        if text.len() > 20 {
            r.attributes |= attr::UTILITY | attr::HAS_TEXT;
        }
        let month = bundle::month_of(Some(day * DAY_MS));
        self.index.apply(month, r);
        if let Some((lat, lon)) = at {
            let p = place_record(id(n), lat, lon, [1; 16], 1).expect("place");
            self.index.apply(month, p);
        }
        self.catalog.push(CatalogItem {
            photo: id(n),
            taken_ms: Some(day * DAY_MS + 12 * 3_600_000),
            local_day: Some(day),
            kinds: kind::PHOTO,
            favourite: n.is_multiple_of(5),
        });
    }

    fn engine(&self) -> Engine {
        Engine::build(&self.index, &self.catalog, Geocoder::shared())
    }
}

const PHUKET: (f64, f64) = (7.8804, 98.3923);
const BRATISLAVA: (f64, f64) = (48.1486, 17.1077);
const TATRY: (f64, f64) = (49.1390, 20.2200);

fn fixture() -> Fx {
    let mut f = Fx::new();
    f.add(
        1,
        (2025, 2, 10),
        "A sandy beach with palm trees and turquoise water.",
        &["beach", "palm", "sea"],
        &[("beach", 0.9), ("palm_tree", 0.7)],
        "",
        Some(PHUKET),
    );
    f.add(
        2,
        (2025, 2, 11),
        "A dog running on the beach at sunset.",
        &["dog", "beach", "sunset"],
        &[("dog", 0.95), ("sunset_sunrise", 0.8), ("beach", 0.6)],
        "",
        Some(PHUKET),
    );
    f.add(
        3,
        (2024, 7, 3),
        "Friends having lunch on a beach terrace.",
        &["friends", "lunch", "beach"],
        &[("people", 0.8), ("food", 0.6)],
        "",
        Some(BRATISLAVA),
    );
    f.add(
        4,
        (2025, 3, 1),
        "A receipt from a grocery store.",
        &["receipt", "document"],
        &[("receipt", 0.9), ("document", 0.7)],
        "TOTAL 23,40 EUR DPH 20% Ďakujeme za nákup",
        Some(BRATISLAVA),
    );
    f.add(
        5,
        (2025, 7, 20),
        "A golden retriever lying on grass in a park.",
        &["dog", "park", "grass"],
        &[("retriever", 0.9), ("grass", 0.6)],
        "",
        Some(BRATISLAVA),
    );
    f.add(
        6,
        (2025, 8, 2),
        "Snowy mountain peaks under a blue sky.",
        &["mountains", "snow", "sky"],
        &[("mountain", 0.9), ("snow", 0.8)],
        "",
        Some(TATRY),
    );
    f.add(
        7,
        (2026, 12, 22),
        "A lit Christmas tree in a living room.",
        &["christmas", "tree", "lights"],
        &[("christmas_tree", 0.95)],
        "",
        None,
    );
    f.add(
        8,
        (2025, 2, 12),
        "Thai street food stall at night.",
        &["street food", "market", "night"],
        &[("food", 0.8), ("night_sky", 0.2)],
        "",
        Some(PHUKET),
    );
    f.add(
        9,
        (2023, 5, 5),
        "A cat sleeping on a windowsill.",
        &["cat", "window"],
        &[("cat", 0.95)],
        "",
        None,
    );
    f.add(
        10,
        (2025, 2, 13),
        "Boats moored in a harbour.",
        &["boats", "harbour"],
        &[("boat", 0.9), ("harbour", 0.8)],
        "",
        Some(PHUKET),
    );
    f
}

fn sorted(v: &[u32]) -> Vec<u32> {
    let mut v = v.to_vec();
    v.sort_unstable();
    v
}

fn today() -> i64 {
    days_from_civil(2026, 12, 23)
}

fn top(e: &Engine, text: &str) -> Vec<u32> {
    let q = query::parse(text, today());
    e.search(&q, 20)
        .hits
        .iter()
        .map(|h| u32::from_be_bytes(h.photo[..4].try_into().unwrap()))
        .collect()
}

#[test]
fn words_synonyms_places_dates_and_combinations() {
    let e = fixture().engine();
    // A word, its synonym and its Slovak form.
    let beach = top(&e, "beach");
    assert_eq!(sorted(&beach[..2]), vec![1, 2], "{beach:?}");
    assert!(beach.contains(&3));
    assert_eq!(top(&e, "seaside")[..2], beach[..2]);
    assert_eq!(top(&e, "pláž")[..2], beach[..2]);
    // Dogs, incl. a breed label the caption calls retriever; Slovak plural.
    let dogs = top(&e, "dogs");
    assert!(dogs.contains(&2) && dogs.contains(&5), "{dogs:?}");
    assert_eq!(top(&e, "psy"), top(&e, "dog"));
    // Places in English and Slovak, with Slovak case endings.
    let th = top(&e, "Thailand");
    assert_eq!(
        {
            let mut t = th.clone();
            t.sort_unstable();
            t
        },
        vec![1, 2, 8, 10]
    );
    assert_eq!(top(&e, "Thajsko").len(), 4);
    assert_eq!(top(&e, "v Thajsku").len(), 4);
    assert_eq!(top(&e, "Phuket").len(), 4);
    // Combinations: word + place + year.
    assert_eq!(sorted(&top(&e, "beach Thailand 2025")), vec![1, 2]);
    assert_eq!(sorted(&top(&e, "pláž Thajsko 2025")), vec![1, 2]);
    assert_eq!(top(&e, "beach Thailand 2024"), Vec::<u32>::new());
    assert_eq!(top(&e, "beach 2024"), vec![3]);
    // Relative dates: "dog last summer" = summer 2025.
    assert_eq!(top(&e, "dog last summer"), vec![5]);
    assert_eq!(top(&e, "psy minulé leto"), vec![5]);
    assert_eq!(top(&e, "yesterday"), vec![7]);
    // Text in the photo, a utility concept.
    assert_eq!(top(&e, "receipt")[0], 4);
    assert_eq!(top(&e, "bloček")[0], 4);
    assert_eq!(top(&e, "dph"), vec![4]);
    assert_eq!(top(&e, "nakup"), vec![4], "diacritics-insensitive");
    // Multi-word keyword, prefix typing.
    assert_eq!(top(&e, "street food"), vec![8]);
    assert!(top(&e, "christm").contains(&7));
    assert_eq!(top(&e, "Vianoce"), vec![7]);
    assert_eq!(top(&e, "mountains Slovakia"), vec![6]);
    assert_eq!(top(&e, "hory Slovensko"), vec![6]);
    // Nothing for words nobody has.
    assert!(top(&e, "giraffe").is_empty());
    // Favourites filter (5 and 10).
    assert_eq!(
        {
            let mut t = top(&e, "favourites");
            t.sort_unstable();
            t
        },
        vec![5, 10]
    );
}

#[test]
fn reasons_say_why() {
    let e = fixture().engine();
    let r = e.search(&query::parse("beach Thailand 2025", today()), 10);
    assert_eq!(r.places, vec!["Thailand".to_string()]);
    let h = &r.hits[0];
    assert!(h.reasons & reason::PLACE != 0 && h.reasons & reason::DATE != 0);
    assert!(h.reasons & (reason::KEYWORD | reason::CAPTION | reason::LABEL) != 0);
}

#[test]
fn similar_photos_stay_in_their_vector_space() {
    let mut f = fixture();
    let base: Vec<f32> = (0..768).map(|i| (i as f32 * 0.1).sin()).collect();
    let near: Vec<f32> =
        base.iter().enumerate().map(|(i, v)| v + 0.05 * (i as f32).cos()).collect();
    let far: Vec<f32> = (0..768).map(|i| (i as f32 * 0.37).cos()).collect();
    for (n, v, space) in [
        (1, &base, "apple.featureprint/2"),
        (2, &near, "apple.featureprint/2"),
        (3, &far, "apple.featureprint/2"),
        (4, &near, "clip/1"),
    ] {
        let mut r = f.index.entry(&id(n)).unwrap().record("apple").unwrap().clone();
        r.vector = Vector::quantise(space, v);
        r.analyzed_ms += 1;
        f.index.apply(202_502, r);
    }
    let e = f.engine();
    let sim = e.similar(&f.index, &id(1), 5);
    let ids: Vec<PhotoId> = sim.iter().map(|h| h.photo).collect();
    assert_eq!(ids[0], id(2));
    assert!(!ids.contains(&id(1)), "not itself");
    assert!(!ids.contains(&id(4)), "another model's vector is never compared");
    assert!(sim[0].score > 0.9);
}

#[test]
fn model_swap_reanalyses_and_never_mixes_vectors() {
    let mut f = fixture();
    let v1 = AnalyzerTag::new("apple", 1);
    let v2 = AnalyzerTag::new("apple", 2);
    assert_eq!(f.index.need(&id(1), &v1, 0), Need::Done);
    assert_eq!(f.index.need(&id(1), &v2, 0), Need::Outdated, "a new model version re-analyzes");
    // Version 2 writes its vector in a new space; the old record (and space) is replaced.
    let mut r = PhotoRecord::new(id(1), v2.clone());
    r.caps = Capabilities::ALL.minus(Capabilities::PLACE);
    r.caption = "A tropical beach.".into();
    r.vector = Vector::quantise("apple.featureprint/3", &[0.1, 0.2, 0.3]);
    assert!(f.index.apply(202_502, r));
    let e = f.indexed_entry(1);
    assert_eq!(e.analyzer.version, 2);
    assert_eq!(e.vector.as_ref().unwrap().space, "apple.featureprint/3");
    // A late v1 record from another device does not undo it.
    let mut late = PhotoRecord::new(id(1), v1);
    late.analyzed_ms = i64::MAX;
    assert!(!f.index.apply(202_502, late));
    assert_eq!(f.index.need(&id(1), &v2, 0), Need::Done);
    // Photo 2 (still v1) and photo 1 (v2) are never compared.
    let mut r2 = f.indexed_entry(2);
    r2.vector = Vector::quantise("apple.featureprint/2", &[0.1, 0.2, 0.3]);
    r2.analyzed_ms += 1;
    f.index.apply(202_502, r2);
    let eng = f.engine();
    assert!(eng.similar(&f.index, &id(1), 5).is_empty());
}

impl Fx {
    fn indexed_entry(&self, n: u32) -> PhotoRecord {
        self.index.entry(&id(n)).unwrap().record("apple").unwrap().clone()
    }
}

/// 100 000 photos: build once, then each query must answer in under 200 ms (release build; a
/// debug build only reports). Run `cargo test -p tcore-understand --release --test search`.
#[test]
fn search_100k_under_target() {
    let words = [
        "beach",
        "dog",
        "cat",
        "mountain",
        "snow",
        "city",
        "street",
        "food",
        "pizza",
        "coffee",
        "car",
        "boat",
        "tree",
        "flower",
        "sunset",
        "people",
        "child",
        "party",
        "christmas",
        "lake",
        "river",
        "forest",
        "museum",
        "castle",
        "church",
        "bridge",
        "train",
        "airplane",
        "bicycle",
        "park",
    ];
    let places =
        [PHUKET, BRATISLAVA, TATRY, (40.758, -73.985), (48.8566, 2.3522), (41.9028, 12.4964)];
    let mut index = Index::new();
    let mut catalog = Vec::with_capacity(100_000);
    let mut seed = 0x9e37_79b9_u32;
    let mut rnd = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let t0 = std::time::Instant::now();
    let mut bytes = 0usize;
    for n in 0..100_000u32 {
        let w: Vec<&str> = (0..4).map(|_| words[rnd() as usize % words.len()]).collect();
        let day = days_from_civil(2015, 1, 1) + i64::from(rnd() % 4000);
        let mut r = PhotoRecord::new(id(n), AnalyzerTag::new("apple", 1));
        r.caps = Capabilities::ALL.minus(Capabilities::PLACE);
        r.caption = format!("A {} near a {} with a {} in the background.", w[0], w[1], w[2]);
        r.keywords = w.iter().map(|s| (*s).to_string()).collect();
        r.labels = w.iter().map(|s| Label { name: (*s).into(), confidence: 0.7 }).collect();
        if n % 10 == 0 {
            r.text = "TOTAL 12,30 EUR receipt cash".into();
        }
        let v: Vec<f32> = (0..768).map(|_| (rnd() % 2000) as f32 / 1000.0 - 1.0).collect();
        r.vector = Vector::quantise("apple.featureprint/2", &v);
        let (lat, lon) = places[rnd() as usize % places.len()];
        let mut p = place_record(id(n), lat, lon, [1; 16], 1).unwrap();
        p.place.as_mut().unwrap().lat_e5 += (rnd() % 100) as i32;
        bytes += r.encode().len() + p.encode().len();
        let month = bundle::month_of(Some(day * DAY_MS));
        index.apply(month, r);
        index.apply(month, p);
        catalog.push(CatalogItem {
            photo: id(n),
            taken_ms: Some(day * DAY_MS),
            local_day: Some(day),
            kinds: if n % 20 == 0 { kind::VIDEO } else { kind::PHOTO },
            favourite: n % 50 == 0,
        });
    }
    let fill = t0.elapsed();
    // Size on the storage: one month's bundle, compressed (encryption adds ~40 B per MiB part).
    let month = *index.dirty_months().iter().next().unwrap_or(&0);
    let b = index.compact(
        bundle::month_of(Some(days_from_civil(2018, 6, 15) * DAY_MS)).max(month),
        [1; 16],
        0,
    );
    let photos_in = b.records.len() / 2;
    let bundle_bytes = b.encode().len();
    println!(
        "bundle: {photos_in} photos, {bundle_bytes} B compressed = {} B/photo",
        bundle_bytes / photos_in.max(1)
    );
    let t1 = std::time::Instant::now();
    let engine = Engine::build(&index, &catalog, Geocoder::shared());
    let build = t1.elapsed();
    let mut worst = std::time::Duration::ZERO;
    for q in [
        "beach",
        "pláž Thajsko 2018",
        "dog last summer",
        "receipt",
        "castle Italy",
        "videos 2020",
        "psy v Bratislave",
        "christm",
        "Slovensko hory",
    ] {
        let parsed = query::parse(q, today());
        let t = std::time::Instant::now();
        let r = engine.search(&parsed, 200);
        let el = t.elapsed();
        worst = worst.max(el);
        println!("{q:>22}: {:>6} hits in {el:?}", r.total);
        assert!(r.total > 0, "{q}");
    }
    let t = std::time::Instant::now();
    let sim = engine.similar(&index, &id(42), 50);
    let sim_el = t.elapsed();
    assert_eq!(sim.len(), 50);
    println!(
        "100k: fill {fill:?}, build {build:?}, worst query {worst:?}, similar {sim_el:?}, {} B/photo encoded (vector 768 + place record)",
        bytes / 100_000
    );
    if !cfg!(debug_assertions) {
        assert!(worst.as_millis() < 200, "worst query {worst:?}");
        assert!(sim_el.as_millis() < 200, "similar {sim_el:?}");
    }
}
