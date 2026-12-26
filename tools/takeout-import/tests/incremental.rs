// SPDX-License-Identifier: Apache-2.0
//! Incremental mode, hash cache and resumption.

mod common;

use common::*;
use takeout_import::fixture::{Parts, SidecarSpec, kitchen_sink};
use takeout_import::hooks::ScanHooks;
use takeout_import::state::{HashRecord, State};
use takeout_import::{Error, Scanner};

const STAMP: &str = "20240101T000000Z";

#[test]
fn rerun_over_the_same_export_plans_nothing() {
    let f = kitchen_sink();
    let first = scan(&f, &Parts::SplitSidecars);
    assert!(first.plan.stats.items_new > 0);
    let second = scan_sources(f.zip_sources(&Parts::SplitSidecars, STAMP), Some(&first.state));
    assert!(second.plan.items.is_empty() && second.plan.updates.is_empty());
    assert_eq!(second.plan.stats.items_found, first.plan.stats.items_found);
    assert_eq!(second.plan.stats.items_unchanged, first.plan.stats.items_found);
    assert_eq!(second.plan.stats.hashes_computed, 0);
    assert!(second.plan.stats.hashes_reused > 0);
    assert_eq!(second.state, first.state);
    // Loose-file attention is still reported: the app decides what to do with it.
    assert_eq!(
        second.plan.attention.iter().filter(|a| a.item.is_none()).count(),
        first.plan.attention.iter().filter(|a| a.item.is_none()).count()
    );
}

#[test]
fn state_can_be_rebuilt_from_a_previous_plan_alone() {
    let f = kitchen_sink();
    let first = scan(&f, &Parts::Single);
    let boot = State::from_plan(&first.plan);
    let second = scan_sources(f.zip_sources(&Parts::Single, STAMP), Some(&boot));
    assert!(second.plan.items.is_empty());
    assert_eq!(second.plan.stats.hashes_reused, 0, "no hash cache in a plan");
}

#[test]
fn state_survives_a_json_round_trip() {
    let first = scan(&kitchen_sink(), &Parts::Single);
    let json = first.state.to_json();
    assert_eq!(State::from_json(&json).unwrap(), first.state);
    assert!(State::from_json("{\"format_version\": 99}").is_err());
}

#[test]
fn newer_export_yields_only_new_and_changed_items() {
    let old = kitchen_sink();
    let first = scan(&old, &Parts::Single);
    let mut newer = kitchen_sink();
    // new photo
    newer.photo(
        "Photos from 2022",
        "NEW_1.jpg",
        "new1",
        &SidecarSpec::new("NEW_1.jpg", 1_650_000_000),
    );
    // existing photo added to a new album
    newer.photo(
        "Weekend",
        "IMG_0001.jpg",
        "p1",
        &SidecarSpec::new("IMG_0001.jpg", takeout_import::fixture::T_2019)
            .desc("Sunset")
            .geo(48.1486, 17.1077)
            .fav(),
    );
    // existing photo with a changed caption
    for f in newer
        .files
        .iter_mut()
        .filter(|f| f.path.ends_with("IMG_0002.jpg.supplemental-metadata.json"))
    {
        f.data = SidecarSpec::new("IMG_0002.jpg", takeout_import::fixture::T_2019 + 60)
            .desc("now with caption")
            .to_json()
            .into_bytes();
    }
    let second =
        scan_sources(newer.zip_sources(&Parts::Single, "20250101T000000Z"), Some(&first.state));
    let p = &second.plan;
    assert_eq!(
        p.items.iter().map(|i| i.original_name.as_str()).collect::<Vec<_>>(),
        vec!["NEW_1.jpg"]
    );
    let mut ups: Vec<_> = p
        .updates
        .iter()
        .map(|u| (u.item.original_name.clone(), u.albums_added.clone(), u.metadata_changed))
        .collect();
    ups.sort();
    assert_eq!(
        ups,
        vec![
            ("IMG_0001.jpg".to_string(), vec!["Weekend".to_string()], false),
            ("IMG_0002.jpg".to_string(), vec![], true)
        ]
    );
    assert_eq!((p.stats.items_new, p.stats.items_updated), (1, 2));
    assert_eq!(p.stats.items_unchanged + 3, p.stats.items_found);
    // Different archive names: everything is hashed again unless the caller opts in.
    assert_eq!(p.stats.hashes_reused, 0);
    // The new state knows the new item; a third run over the newer export is empty.
    let third =
        scan_sources(newer.zip_sources(&Parts::Single, "20250101T000000Z"), Some(&second.state));
    assert!(third.plan.items.is_empty() && third.plan.updates.is_empty());
}

#[test]
fn hash_reuse_across_archives_is_opt_in_and_checks_size_and_crc() {
    let f = kitchen_sink();
    let first = scan(&f, &Parts::Single);
    let mut changed = f.clone();
    for x in changed.files.iter_mut().filter(|x| x.path.ends_with("IMG_0002.jpg")) {
        x.data.extend_from_slice(b"changed");
    }
    let mut scanner = Scanner::default();
    scanner.options.reuse_hashes_across_archives = true;
    let second = scanner
        .scan_simple(changed.zip_sources(&Parts::Single, "20250101T000000Z"), Some(&first.state))
        .unwrap();
    assert!(second.plan.stats.hashes_reused > 30);
    assert_eq!(second.plan.stats.hashes_computed, 1, "only the changed file is read again");
    assert_eq!(second.plan.items.len(), 1);
}

#[test]
fn each_readable_media_file_is_hashed_exactly_once() {
    let f = kitchen_sink();
    let out = scan(&f, &Parts::RoundRobin(3));
    let readable = media_paths(&f).len() as u64 - 2; // corrupt.jpg and zero.jpg
    assert_eq!(out.plan.stats.hashes_computed, readable);
    assert_eq!(out.state.hashes.len() as u64, readable);
}

struct Stopper {
    after: usize,
    seen: usize,
    saved: Vec<HashRecord>,
}

impl ScanHooks for Stopper {
    fn checkpoint(&mut self, h: &[HashRecord]) {
        self.saved.extend_from_slice(h);
    }
    fn should_stop(&self) -> bool {
        self.seen >= self.after
    }
    fn progress(&mut self, _: takeout_import::Progress) {}
}

#[test]
fn interrupted_scan_resumes_without_rehashing() {
    let f = kitchen_sink();
    let full = scan(&f, &Parts::SplitSidecars);
    // Interrupt after 20 files: the hook is polled once per file.
    struct Counting(Stopper);
    impl ScanHooks for Counting {
        fn checkpoint(&mut self, h: &[HashRecord]) {
            self.0.checkpoint(h)
        }
        fn should_stop(&self) -> bool {
            self.0.saved.len() >= 12
        }
    }
    let mut scanner = Scanner::default();
    scanner.options.checkpoint_every = 4;
    let mut hooks = Counting(Stopper { after: 0, seen: 0, saved: Vec::new() });
    let err =
        scanner.scan(f.zip_sources(&Parts::SplitSidecars, STAMP), None, &mut hooks).unwrap_err();
    assert!(matches!(err, Error::Interrupted));
    let saved = hooks.0.saved.clone();
    assert!(saved.len() >= 12 && saved.len() < full.state.hashes.len());
    // Resume with the checkpointed hashes only.
    let state = State { hashes: saved.clone(), ..Default::default() };
    let resumed = scan_sources(f.zip_sources(&Parts::SplitSidecars, STAMP), Some(&state));
    assert_eq!(resumed.plan.stats.hashes_reused, saved.len() as u64);
    assert_eq!(
        resumed.plan.stats.hashes_computed,
        full.plan.stats.hashes_computed - saved.len() as u64
    );
    assert_eq!(
        serde_json::to_value(&resumed.plan.items).unwrap(),
        serde_json::to_value(&full.plan.items).unwrap()
    );
}

#[test]
fn forgotten_items_are_planned_again() {
    let f = kitchen_sink();
    let first = scan(&f, &Parts::Single);
    let mut state = first.state.clone();
    let id = first.plan.items[0].id.clone();
    state.forget_items([id.as_str()]);
    let second = scan_sources(f.zip_sources(&Parts::Single, STAMP), Some(&state));
    assert_eq!(second.plan.items.len(), 1);
    assert_eq!(second.plan.items[0].id, id);
}

#[test]
fn changed_file_content_invalidates_its_cached_hash() {
    let mut f = kitchen_sink();
    let first = scan(&f, &Parts::Single);
    let target = f.files.iter_mut().find(|x| x.path.ends_with("IMG_0010-edited.jpg")).unwrap();
    target.data.push(0);
    let second = scan_sources(f.zip_sources(&Parts::Single, STAMP), Some(&first.state));
    assert_eq!(second.plan.stats.hashes_computed, 1);
    // The edited copy changed, so IMG_0010's item has a changed component list.
    assert_eq!(second.plan.updates.len(), 1);
    assert!(second.plan.updates[0].metadata_changed);
}
