// SPDX-License-Identifier: Apache-2.0
//! The extension points: embedded-metadata reader and fingerprinter.

mod common;

use std::cell::RefCell;
use std::io::Read;
use std::rc::Rc;
use takeout_import::Scanner;
use takeout_import::error::ArchiveError;
use takeout_import::fixture::{Fixture, Parts, SidecarSpec, T_2020};
use takeout_import::hooks::{
    EmbeddedMetadata, EmbeddedReader, FingerprintSink, Fingerprinter, MediaContext,
};
use takeout_import::plan::*;
use takeout_import::source::{Archive, RawEntry};

struct FakeExif;

impl EmbeddedReader for FakeExif {
    fn head_bytes(&self) -> usize {
        32
    }
    fn read(&self, ctx: &MediaContext<'_>, head: &[u8]) -> Option<EmbeddedMetadata> {
        assert!(
            head.len() <= 32 && head.starts_with(&[0xFF, 0xD8]),
            "reader gets the first bytes of the file"
        );
        let d = |name: &str| ctx.name.starts_with(name);
        if d("emb_naive") {
            Some(EmbeddedMetadata { wall_secs: Some(T_2020 + 3600), ..Default::default() })
        } else if d("emb_off") || d("emb_agree") {
            Some(EmbeddedMetadata {
                wall_secs: Some(T_2020 + 7200),
                utc_offset_secs: Some(7200),
                ..Default::default()
            })
        } else if d("emb_far") {
            Some(EmbeddedMetadata { wall_secs: Some(T_2020 + 10 * 86_400), ..Default::default() })
        } else {
            None
        }
    }
}

struct SumSink(u64);

impl FingerprintSink for SumSink {
    fn update(&mut self, chunk: &[u8]) {
        self.0 += chunk.len() as u64;
    }
    fn finish(self: Box<Self>) -> Option<(String, Vec<u8>)> {
        Some(("len-v1".into(), self.0.to_be_bytes().to_vec()))
    }
}

struct SumPrinter;

impl Fingerprinter for SumPrinter {
    fn start(&self, kind: MediaKind, _: &MediaContext<'_>) -> Option<Box<dyn FingerprintSink>> {
        (kind == MediaKind::Photo).then(|| Box::new(SumSink(0)) as Box<dyn FingerprintSink>)
    }
}

/// Counts how often each media entry is opened.
struct Counting {
    inner: Box<dyn Archive>,
    opens: Rc<RefCell<Vec<String>>>,
}

impl Archive for Counting {
    fn id(&self) -> &str {
        self.inner.id()
    }
    fn list(&mut self, v: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
        self.inner.list(v)
    }
    fn open<'a>(&'a mut self, path: &str, h: u64) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        self.opens.borrow_mut().push(path.to_string());
        self.inner.open(path, h)
    }
    fn open_by_path<'a>(&'a mut self, path: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        self.inner.open_by_path(path)
    }
    fn release(&mut self) {
        self.inner.release()
    }
}

fn fixture() -> Fixture {
    let mut f = Fixture::new();
    let d = "Photos from 2020";
    f.media(d, "emb_naive.jpg", "1"); // no sidecar, embedded wall time without offset
    f.media(d, "emb_off.jpg", "2"); // no sidecar, embedded time with offset
    f.photo(d, "emb_agree.jpg", "3", &SidecarSpec::new("emb_agree.jpg", T_2020)); // sidecar agrees (offset +2h)
    f.photo(d, "emb_far.jpg", "4", &SidecarSpec::new("emb_far.jpg", T_2020)); // 10 days apart
    f.photo(d, "plain.jpg", "5", &SidecarSpec::new("plain.jpg", T_2020 + 5));
    f
}

#[test]
fn embedded_metadata_takes_part_in_precedence_and_conflicts() {
    let f = fixture();
    let scanner = Scanner { embedded: Some(&FakeExif), ..Default::default() };
    let p = scanner.scan_simple(f.zip_sources(&Parts::Single, "x"), None).unwrap().plan;
    let c = |n: &str| common::by_file(&p, n).capture.clone().unwrap();
    let naive = c("emb_naive.jpg");
    assert_eq!(
        (naive.source, naive.floating, naive.confidence, naive.utc),
        (TimeSource::Embedded, true, Confidence::Medium, T_2020 + 3600)
    );
    let off = c("emb_off.jpg");
    assert_eq!(
        (off.source, off.utc_offset_secs, off.utc, off.confidence),
        (TimeSource::Embedded, Some(7200), T_2020, Confidence::High)
    );
    assert_eq!(off.rfc3339, "2020-03-01T18:11:51+02:00");
    // The sidecar wins, but borrows the zone from the embedded value that agrees with it.
    let agree = c("emb_agree.jpg");
    assert_eq!(
        (agree.source, agree.utc, agree.utc_offset_secs),
        (TimeSource::SidecarTaken, T_2020, Some(7200))
    );
    // Ten days apart: sidecar still wins, confidence drops, the item needs attention.
    let far_item = common::by_file(&p, "emb_far.jpg");
    assert_eq!(far_item.capture.as_ref().unwrap().source, TimeSource::SidecarTaken);
    assert_eq!(far_item.capture.as_ref().unwrap().confidence, Confidence::Medium);
    assert!(far_item.attention.contains(&AttentionCode::ConflictingDates));
    assert!(
        far_item
            .capture
            .as_ref()
            .unwrap()
            .alternatives
            .iter()
            .any(|a| a.source == TimeSource::Embedded)
    );
    // Files the reader knows nothing about are unaffected.
    assert_eq!(c("plain.jpg").source, TimeSource::SidecarTaken);
}

#[test]
fn without_a_reader_precedence_still_works() {
    let p = common::plan(&fixture(), &Parts::Single);
    assert_eq!(
        common::by_file(&p, "emb_naive.jpg").capture.as_ref().unwrap().source,
        TimeSource::FolderYear
    );
}

#[test]
fn fingerprint_hook_sees_every_byte_once_and_files_are_opened_once() {
    let f = fixture();
    let opens = Rc::new(RefCell::new(Vec::new()));
    let wrap = |opens: &Rc<RefCell<Vec<String>>>| -> Vec<Box<dyn Archive>> {
        f.zip_sources(&Parts::Single, "x")
            .into_iter()
            .map(|a| Box::new(Counting { inner: a, opens: opens.clone() }) as Box<dyn Archive>)
            .collect()
    };
    let scanner = Scanner {
        embedded: Some(&FakeExif),
        fingerprinter: Some(&SumPrinter),
        ..Default::default()
    };
    let first = scanner.scan_simple(wrap(&opens), None).unwrap();
    let media_opens = |o: &Vec<String>| o.iter().filter(|p| p.ends_with(".jpg")).count();
    assert_eq!(media_opens(&opens.borrow()), 5, "one open per media file even with both hooks");
    let it = common::by_file(&first.plan, "plain.jpg");
    let fp = it.components[0].fingerprint.as_ref().unwrap();
    assert_eq!(fp.algorithm, "len-v1");
    assert_eq!(u64::from_str_radix(&fp.hex, 16).unwrap(), it.components[0].size);

    // Second run: hashes and hook results come from the state, media are not opened again.
    opens.borrow_mut().clear();
    let second = scanner.scan_simple(wrap(&opens), Some(&first.state)).unwrap();
    assert_eq!(media_opens(&opens.borrow()), 0);
    assert_eq!(second.plan.stats.hashes_reused, 5);
    assert!(second.plan.items.is_empty());

    // A state written without hooks cannot serve a run that wants them.
    let plain = Scanner::default().scan_simple(f.zip_sources(&Parts::Single, "x"), None).unwrap();
    let third = scanner.scan_simple(wrap(&opens), Some(&plain.state)).unwrap();
    assert_eq!(third.plan.stats.hashes_computed, 5);
}
