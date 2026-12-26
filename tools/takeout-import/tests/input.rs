// SPDX-License-Identifier: Apache-2.0
//! The input layer: ZIP parts, directories, damaged and missing parts, streaming.

mod common;

use common::*;
use sha2::{Digest, Sha256};
use std::io::Read;
use takeout_import::error::ArchiveError;
use takeout_import::fixture::{
    Fixture, Parts, SidecarSpec, T_2020, kitchen_sink, truncate_zip, zip_bytes,
};
use takeout_import::plan::*;
use takeout_import::source::{self, Archive, DirSource, RawEntry, ZipSource};
use takeout_import::state::hex;

fn two_photos() -> Fixture {
    let mut f = Fixture::new();
    for i in 0..6 {
        f.photo(
            "Photos from 2020",
            &format!("IMG_{i}.jpg"),
            &format!("s{i}"),
            &SidecarSpec::new(&format!("IMG_{i}.jpg"), T_2020 + i),
        );
    }
    f
}

#[test]
fn truncated_zip_part_is_reported_and_the_rest_is_still_scanned() {
    let f = two_photos();
    let good: Vec<_> =
        f.files.iter().filter(|x| x.path.contains("IMG_0.") || x.path.contains("IMG_1.")).collect();
    let rest: Vec<_> = f
        .files
        .iter()
        .filter(|x| !(x.path.contains("IMG_0.") || x.path.contains("IMG_1.")))
        .collect();
    let bad = truncate_zip(&zip_bytes(&rest));
    let sources: Vec<Box<dyn Archive>> = vec![
        Box::new(ZipSource::from_bytes("takeout-20240101T000000Z-001.zip", zip_bytes(&good))),
        Box::new(ZipSource::from_bytes("takeout-20240101T000000Z-002.zip", bad)),
    ];
    let p = scan_sources(sources, None).plan;
    assert_eq!(p.items.len(), 2);
    let s = p.sources.iter().find(|s| s.id.ends_with("002.zip")).unwrap();
    assert!(!s.complete && s.error.is_some());
    let a =
        p.attention.iter().find(|a| a.category == AttentionCategory::MissingArchivePart).unwrap();
    assert!(
        a.files[0].archive.ends_with("002.zip") && a.detail.contains("unreadable or incomplete")
    );
}

#[test]
fn missing_numbered_part_is_named() {
    let f = two_photos();
    let all = f.zip_sources(&Parts::RoundRobin(4), "20240101T000000Z");
    // Drop part 003: the export has parts 001, 002, 004.
    let kept: Vec<_> = all.into_iter().filter(|a| !a.id().ends_with("003.zip")).collect();
    let p = scan_sources(kept, None).plan;
    assert_eq!(p.part_groups.len(), 1);
    assert_eq!(p.part_groups[0].missing, vec![3]);
    let a =
        p.attention.iter().find(|a| a.category == AttentionCategory::MissingArchivePart).unwrap();
    assert!(
        a.detail.contains("003") && a.detail.contains("takeout-20240101t000000z"),
        "{}",
        a.detail
    );
    // Sidecars (or media) from the lost part show up as orphans / media without metadata.
    assert!(p.attention.iter().any(|a| matches!(
        a.category,
        AttentionCategory::OrphanSidecar | AttentionCategory::MediaWithoutMetadata
    )));
}

#[test]
fn directory_export_gives_the_same_plan_as_zip_export() {
    let f = kitchen_sink();
    let dir = tempfile::tempdir().unwrap();
    // Corrupt entries only exist in ZIPs; compare without them.
    let mut clean = f.clone();
    clean.files.retain(|x| !x.corrupt && !x.path.ends_with("zero.jpg"));
    clean.write_dir(dir.path()).unwrap();
    let from_dir = scan_sources(vec![Fixture::dir_source("Takeout", dir.path())], None).plan;
    let from_zip = plan(&clean, &Parts::SplitSidecars);
    let mut a = normalised(&from_dir);
    let mut b = normalised(&from_zip);
    // Directory entries carry real mtimes, ZIP entries DOS wall-clock: fallback dates differ.
    for v in [&mut a, &mut b] {
        v.as_object_mut().unwrap().remove("items");
        v.as_object_mut().unwrap().remove("warnings");
    }
    assert_eq!(a["stats"]["items_found"], b["stats"]["items_found"]);
    assert_eq!(a["albums"], b["albums"]);
    assert_eq!(a["attention"], b["attention"]);
}

#[test]
fn zip_parts_and_an_extracted_directory_form_one_tree() {
    let mut f = Fixture::new();
    f.media("Photos from 2020", "IMG_1.jpg", "a");
    f.sidecar("Photos from 2020", "IMG_1.jpg.json", &SidecarSpec::new("IMG_1.jpg", T_2020));
    let (media, json): (Vec<_>, Vec<_>) = f.files.iter().partition(|x| !x.path.ends_with(".json"));
    let dir = tempfile::tempdir().unwrap();
    let jf = Fixture { files: json.into_iter().cloned().collect(), root: f.root.clone() };
    jf.write_dir(dir.path()).unwrap();
    let sources: Vec<Box<dyn Archive>> = vec![
        Box::new(ZipSource::from_bytes("takeout-1-001.zip", zip_bytes(&media))),
        Fixture::dir_source("Takeout 2", dir.path()),
    ];
    let p = scan_sources(sources, None).plan;
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].capture.as_ref().unwrap().source, TimeSource::SidecarTaken);
}

#[test]
fn unsafe_entry_paths_are_reported_and_never_become_items() {
    let mut f = Fixture::new();
    f.media("Photos from 2020", "ok.jpg", "ok");
    f.push("Takeout/Google Photos/../../evil.jpg".into(), b"x".to_vec());
    f.push("/abs/evil2.jpg".into(), b"x".to_vec());
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.items.len(), 1);
    let bad: Vec<_> = p.attention.iter().filter(|a| a.detail.starts_with("unsafe path")).collect();
    assert_eq!(bad.len(), 2, "{:?}", p.attention);
}

#[cfg(unix)]
#[test]
fn symlinks_in_a_directory_are_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.jpg"), b"secret").unwrap();
    let d = dir.path().join("Takeout/Google Photos/Photos from 2020");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("real.jpg"), b"real").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.jpg"), d.join("link.jpg")).unwrap();
    std::os::unix::fs::symlink(outside.path(), d.join("linkdir")).unwrap();
    let p = scan_sources(vec![Fixture::dir_source("t", dir.path())], None).plan;
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.ignored["symlink"], 2);
}

#[test]
fn discover_finds_parts_in_a_folder_and_rejects_tgz() {
    let f = two_photos();
    let dir = tempfile::tempdir().unwrap();
    f.write_zips(dir.path(), &Parts::RoundRobin(2), "20240101T000000Z").unwrap();
    std::fs::write(dir.path().join("takeout-20240101T000000Z-003.tgz"), b"x").unwrap();
    let found = source::discover(&[dir.path().to_path_buf()]).unwrap();
    assert_eq!(found.archives.len(), 2);
    assert_eq!(found.archives[0].id(), "takeout-20240101T000000Z-001.zip");
    assert_eq!(found.unsupported.len(), 1);
    let p = scan_sources(found.archives, None).plan;
    assert_eq!(p.items.len(), 6);
}

#[test]
fn duplicate_source_ids_are_rejected() {
    let a: Box<dyn Archive> = Box::new(ZipSource::from_bytes("same", zip_bytes(&[])));
    let b: Box<dyn Archive> = Box::new(ZipSource::from_bytes("same", zip_bytes(&[])));
    assert!(takeout_import::Scanner::default().scan_simple(vec![a, b], None).is_err());
}

/// An archive with one huge entry that exists only as a stream of zeros.
struct Huge {
    size: u64,
}

struct Zeros(u64);

impl Read for Zeros {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.0) as usize;
        buf[..n].fill(0);
        self.0 -= n as u64;
        Ok(n)
    }
}

impl Archive for Huge {
    fn id(&self) -> &str {
        "huge"
    }
    fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
        visit(RawEntry {
            path: "Takeout/Google Photos/Photos from 2020/big.mp4".into(),
            size: self.size,
            mtime: None,
            mtime_is_instant: false,
            crc32: Some(0),
            handle: 0,
            is_dir: false,
            is_symlink: false,
            encrypted: false,
        });
        Ok(())
    }
    fn open<'a>(&'a mut self, _: &str, _: u64) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        Ok(Box::new(Zeros(self.size)))
    }
    fn open_by_path<'a>(&'a mut self, _: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        Ok(Box::new(Zeros(self.size)))
    }
}

#[test]
fn huge_entries_are_streamed_not_buffered() {
    // 256 MiB that never exists in memory: the reader fabricates it chunk by chunk.
    let size = 256u64 * 1024 * 1024;
    let out = scan_sources(vec![Box::new(Huge { size })], None);
    let c = &out.plan.items[0].components[0];
    assert_eq!(c.size, size);
    let mut h = Sha256::new();
    let chunk = vec![0u8; 1 << 20];
    for _ in 0..256 {
        h.update(&chunk);
    }
    assert_eq!(c.sha256, hex(&h.finalize()));
}

#[test]
fn entry_that_is_shorter_than_declared_is_unreadable() {
    struct Short;
    impl Archive for Short {
        fn id(&self) -> &str {
            "short"
        }
        fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
            visit(RawEntry {
                path: "a/b.jpg".into(),
                size: 100,
                mtime: None,
                mtime_is_instant: false,
                crc32: None,
                handle: 0,
                is_dir: false,
                is_symlink: false,
                encrypted: false,
            });
            Ok(())
        }
        fn open<'a>(&'a mut self, _: &str, _: u64) -> Result<Box<dyn Read + 'a>, ArchiveError> {
            Ok(Box::new(Zeros(10)))
        }
        fn open_by_path<'a>(&'a mut self, _: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
            Ok(Box::new(Zeros(10)))
        }
    }
    let p = scan_sources(vec![Box::new(Short)], None).plan;
    assert!(p.items.is_empty());
    assert!(p.attention[0].detail.contains("declares 100"));
}

#[test]
fn archive_that_fails_to_open_an_entry_reports_it() {
    struct Broken(DirSource);
    impl Archive for Broken {
        fn id(&self) -> &str {
            "broken"
        }
        fn list(&mut self, v: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
            self.0.list(v)
        }
        fn open<'a>(&'a mut self, _: &str, _: u64) -> Result<Box<dyn Read + 'a>, ArchiveError> {
            Err(ArchiveError("permission denied".into()))
        }
        fn open_by_path<'a>(&'a mut self, _: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
            Err(ArchiveError("permission denied".into()))
        }
    }
    let dir = tempfile::tempdir().unwrap();
    two_photos().write_dir(dir.path()).unwrap();
    let p = scan_sources(vec![Box::new(Broken(DirSource::new("x", dir.path())))], None).plan;
    assert!(p.items.is_empty());
    assert!(p.attention.iter().any(|a| a.detail.contains("permission denied")));
}

#[test]
fn every_file_in_a_plan_can_be_streamed_back_by_archive_and_path() {
    let f = kitchen_sink();
    let p = plan(&f, &Parts::Seeded { n: 3, seed: 1 });
    let mut sources: std::collections::HashMap<String, Box<dyn Archive>> = f
        .zip_sources(&Parts::Seeded { n: 3, seed: 1 }, "20240101T000000Z")
        .into_iter()
        .map(|a| (a.id().to_string(), a))
        .collect();
    let mut checked = 0;
    for it in &p.items {
        for c in &it.components {
            for (file, want) in std::iter::once((&c.file, &c.sha256))
                .chain(c.copies.iter().map(|x| (&x.file, &c.sha256)))
            {
                let mut r =
                    sources.get_mut(&*file.archive).unwrap().open_by_path(&file.path).unwrap();
                let mut h = Sha256::new();
                let mut buf = Vec::new();
                r.read_to_end(&mut buf).unwrap();
                h.update(&buf);
                assert_eq!(&hex(&h.finalize()), want, "{}", file.path);
                checked += 1;
            }
        }
    }
    assert!(checked > 30);
}
