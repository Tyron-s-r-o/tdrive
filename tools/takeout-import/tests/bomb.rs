// SPDX-License-Identifier: Apache-2.0
//! A crafted archive whose entry unpacks to far more than it declares: reading stops at the
//! declared size, the entry is reported as damaged and the rest of the archive is imported.

use std::io::{Cursor, Read, Write};

use takeout_import::Scanner;
use takeout_import::error::ArchiveError;
use takeout_import::plan::AttentionCategory;
use takeout_import::source::{Archive, RawEntry, ZipSource};

const DECLARED: u32 = 1000;
const BOMB: &str = "Takeout/Google Photos/Photos from 2020/bomb.jpg";
const GOOD: &str = "Takeout/Google Photos/Photos from 2020/good.jpg";

/// A ZIP with a 200 MB run of zeros that claims to be 1000 bytes long, and a good photo.
fn archive() -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let deflate = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    w.start_file(BOMB, deflate).unwrap();
    let block = vec![0u8; 1 << 20];
    for _ in 0..200 {
        w.write_all(&block).unwrap();
    }
    w.start_file(GOOD, deflate).unwrap();
    w.write_all(b"\xFF\xD8\xFF a photo").unwrap();
    let mut zip = w.finish().unwrap().into_inner();
    // The size field of the first local header and of the first central directory header.
    let patch = |zip: &mut Vec<u8>, signature: &[u8], field: usize| {
        let at = zip.windows(4).position(|w| w == signature).unwrap() + field;
        zip[at..at + 4].copy_from_slice(&DECLARED.to_le_bytes());
    };
    patch(&mut zip, b"PK\x03\x04", 22);
    patch(&mut zip, b"PK\x01\x02", 24);
    zip
}

#[test]
fn an_entry_never_unpacks_beyond_its_declared_size() {
    let mut zip = ZipSource::from_bytes("takeout-1-001.zip", archive());
    let mut out = Vec::new();
    let err = zip.open_by_path(BOMB).unwrap().read_to_end(&mut out).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    assert!(out.len() <= DECLARED as usize + 1, "{} bytes", out.len());
    // What the importer does with an entry.
    let mut out = Vec::new();
    std::io::copy(&mut zip.open_by_path(BOMB).unwrap(), &mut out).unwrap_err();
    assert!(out.len() <= DECLARED as usize + 1, "{} bytes", out.len());
    let mut out = Vec::new();
    zip.open_by_path(GOOD).unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(out, b"\xFF\xD8\xFF a photo");
}

#[test]
fn the_scan_reports_it_and_goes_on() {
    let zip: Box<dyn Archive> = Box::new(ZipSource::from_bytes("takeout-1-001.zip", archive()));
    let plan = Scanner::default().scan_simple(vec![zip], None).unwrap().plan;
    let damaged: Vec<_> = plan
        .attention
        .iter()
        .filter(|a| a.category == AttentionCategory::UnreadableEntry)
        .collect();
    assert_eq!(damaged.len(), 1, "{:?}", plan.attention);
    assert_eq!(damaged[0].files[0].path, BOMB);
    assert!(damaged[0].detail.contains("declare"), "{}", damaged[0].detail);
    assert_eq!(plan.items.len(), 1, "the good photo is still imported");
}

/// Another container than ZIP, whose reader does not stop by itself.
struct Endless;

impl Archive for Endless {
    fn id(&self) -> &str {
        "endless"
    }

    fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
        visit(RawEntry {
            path: BOMB.into(),
            size: u64::from(DECLARED),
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
        Ok(Box::new(std::io::repeat(0)))
    }

    fn open_by_path<'a>(&'a mut self, path: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        self.open(path, 0)
    }
}

#[test]
fn the_scan_stops_reading_at_the_declared_size() {
    let plan = Scanner::default().scan_simple(vec![Box::new(Endless)], None).unwrap().plan;
    assert_eq!(plan.attention.len(), 1, "{:?}", plan.attention);
    assert_eq!(plan.attention[0].category, AttentionCategory::UnreadableEntry);
}
