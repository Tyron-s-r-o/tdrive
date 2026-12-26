// SPDX-License-Identifier: Apache-2.0
//! Property tests over randomly generated exports.

mod common;

use common::*;
use proptest::prelude::*;
use takeout_import::fixture::{Fixture, Parts, SidecarSpec};
use takeout_import::names::truncate_chars;

// Written out on purpose: the test must not move when the library constant does.
const LIMIT: usize = 46;
const SUPPLEMENTAL: &str = ".supplemental-metadata";
use takeout_import::plan::*;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Variant {
    None,
    Legacy,
    Supplemental,
}

#[derive(Debug, Clone)]
struct Spec {
    body: String,
    ext: &'static str,
    counter: Option<u8>,
    variant: Variant,
    edited: bool,
    live: bool,
    albums: u8,
    year: u16,
    dup_of: Option<usize>,
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        "[a-zA-Z0-9_é😀-]{0,62}",
        prop::sample::select(vec!["jpg", "JPG", "png", "heic", "HEIC", "mp4"]),
        prop::option::weighted(0.25, 1u8..4),
        prop::sample::select(vec![
            Variant::None,
            Variant::Legacy,
            Variant::Supplemental,
            Variant::Supplemental,
        ]),
        prop::bool::weighted(0.2),
        prop::bool::weighted(0.2),
        0u8..8,
        prop::sample::select(vec![2019u16, 2020, 2021]),
        prop::option::weighted(0.15, 0usize..16),
    )
        .prop_map(|(body, ext, counter, variant, edited, live, albums, year, dup_of)| Spec {
            body,
            ext,
            counter,
            variant,
            edited,
            live,
            albums,
            year,
            dup_of,
        })
}

const ALBUMS: [&str; 3] = ["Trip", "Family", "Zeta Album"];
const TAKEN: i64 = 1_560_000_000;

struct Built {
    fixture: Fixture,
    /// (spec index, name of original file, expected taken)
    expect: Vec<(usize, String, i64)>,
}

fn build(specs: &[Spec], unique_content: bool) -> Built {
    let mut f = Fixture::new();
    let mut expect = Vec::new();
    for (i, s) in specs.iter().enumerate() {
        let base = format!("{i:03}-{}", s.body);
        let ctr = s.counter.map(|c| format!("({c})")).unwrap_or_default();
        let media_name = format!("{base}{ctr}.{}", s.ext);
        let title = format!("{base}.{}", s.ext);
        let taken = TAKEN + i as i64 * 1000;
        let seed = match (s.dup_of, unique_content) {
            (Some(d), false) if d < specs.len() => format!("content-{d}"),
            _ => format!("content-{i}"),
        };
        let year_dir = format!("Photos from {}", s.year);
        let mut dirs = vec![year_dir];
        for (k, a) in ALBUMS.iter().enumerate() {
            if s.albums & (1 << k) != 0 {
                dirs.push((*a).to_string());
            }
        }
        for d in &dirs {
            f.media(d, &media_name, &seed);
            let sidecar_stem = match s.variant {
                Variant::None => None,
                Variant::Legacy => Some(truncate_chars(&title, LIMIT).to_string()),
                Variant::Supplemental => {
                    Some(truncate_chars(&format!("{title}{SUPPLEMENTAL}"), LIMIT).to_string())
                }
            };
            if let Some(stem) = sidecar_stem {
                f.sidecar(d, &format!("{stem}{ctr}.json"), &SidecarSpec::new(&title, taken));
            }
            if s.edited {
                f.media(d, &format!("{base}{ctr}-edited.{}", s.ext), &format!("{seed}-edit"));
            }
            if s.live && matches!(s.ext, "heic" | "HEIC") {
                f.media(d, &format!("{base}{ctr}.MOV"), &format!("{seed}-video"));
            }
        }
        if s.variant != Variant::None {
            expect.push((i, media_name, taken));
        }
    }
    Built { fixture: f, expect }
}

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(40),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    /// Every media file whose sidecar follows Google's naming rules finds it and
    /// gets its time; edits and Live Photo videos attach to their original.
    #[test]
    fn sidecars_are_found_for_arbitrary_names(specs in prop::collection::vec(spec(), 1..14)) {
        let b = build(&specs, true);
        let p = plan(&b.fixture, &Parts::Seeded { n: 3, seed: 5 });
        for (i, name, taken) in &b.expect {
            let it = p.items.iter().find(|it| it.components.iter().any(|c| c.role == Role::Original && c.file.path.contains("/Photos from") && c.name == *name && c.file.path.contains(&format!("{:03}-", i))));
            let it = it.unwrap_or_else(|| panic!("no item for {name}"));
            let c = it.capture.as_ref().unwrap();
            prop_assert_eq!(c.source, TimeSource::SidecarTaken, "{}", name);
            prop_assert_eq!(c.utc, *taken, "{}", name);
            prop_assert!(it.components[0].sidecar.is_some());
            let s = &specs[*i];
            if s.edited {
                prop_assert!(it.components.iter().any(|c| c.role == Role::Edited), "edit not attached for {}", name);
            }
            if s.live && matches!(s.ext, "heic" | "HEIC") {
                prop_assert!(it.components.iter().any(|c| c.role == Role::MotionVideo), "live video not attached for {}", name);
            }
        }
    }

    /// The plan does not depend on archive order, on how entries are split over
    /// archives, or on the order of entries inside archives.
    #[test]
    fn plan_is_independent_of_archive_and_entry_order(specs in prop::collection::vec(spec(), 1..14), seed in 0u64..1000) {
        let b = build(&specs, false);
        let reference = normalised(&plan(&b.fixture, &Parts::Single));
        let shuffled = b.fixture.shuffled(seed);
        let mut sources = shuffled.zip_sources(&Parts::Seeded { n: 4, seed }, "20240101T000000Z");
        sources.reverse();
        let other = normalised(&scan_sources(sources, None).plan);
        prop_assert_eq!(reference, other);
    }

    /// Two runs over the same input give byte-identical JSON; a re-run with the
    /// state of the first reports nothing new and an identical state.
    #[test]
    fn rerun_is_idempotent(specs in prop::collection::vec(spec(), 1..12)) {
        let b = build(&specs, false);
        let parts = Parts::RoundRobin(2);
        let first = scan(&b.fixture, &parts);
        let again = scan(&b.fixture, &parts);
        prop_assert_eq!(serde_json::to_string(&first.plan).unwrap(), serde_json::to_string(&again.plan).unwrap());
        let second = scan_sources(b.fixture.zip_sources(&parts, "20240101T000000Z"), Some(&first.state));
        prop_assert!(second.plan.items.is_empty());
        prop_assert!(second.plan.updates.is_empty());
        prop_assert_eq!(second.plan.stats.items_unchanged, first.plan.stats.items_found);
        prop_assert_eq!(second.plan.stats.hashes_computed, 0);
        prop_assert_eq!(&second.state, &first.state);
    }

    /// No input media file disappears: each is a component, a recorded copy, or listed under attention.
    #[test]
    fn no_media_file_is_silently_dropped(specs in prop::collection::vec(spec(), 1..14), damage in prop::collection::vec(any::<bool>(), 14)) {
        let mut b = build(&specs, false);
        // Damage some media and sidecars at random.
        for (f, d) in b.fixture.files.iter_mut().zip(damage.iter().cycle()) {
            if *d {
                if f.path.ends_with(".json") { f.data = b"{".to_vec(); } else if f.path.len() % 3 == 0 { f.corrupt = true; f.deflate = false; }
            }
        }
        let p = plan(&b.fixture, &Parts::RoundRobin(3));
        let want = media_paths(&b.fixture);
        let have = accounted_paths(&p);
        let missing: Vec<_> = want.difference(&have).collect();
        prop_assert!(missing.is_empty(), "dropped: {:?}", missing);
    }
}
