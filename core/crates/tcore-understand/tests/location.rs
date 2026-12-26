// SPDX-License-Identifier: Apache-2.0
//! The embedded-location parser against real files (written by `ImageIO`, `AVFoundation` and
//! ffmpeg: `tests/fixtures/location/make-fixtures.swift`), files whose metadata lies past the
//! first 1 MiB block, and damaged input.

#![allow(missing_docs, clippy::unwrap_used, reason = "test")]

use tcore_understand::location::{Coordinates, Outcome, Sparse, probe};

const MIB: u64 = 1 << 20;

fn fixture(name: &str) -> Vec<u8> {
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/location").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn whole(b: &[u8]) -> Sparse {
    let mut s = Sparse::new(b.len() as u64);
    s.insert(0, b.to_vec());
    s
}

fn close(c: Coordinates, lat: f64, lon: f64) -> bool {
    (c.lat - lat).abs() < 1e-4 && (c.lon - lon).abs() < 1e-4
}

/// What the backfill does: block 0, then the block holding each offset the parser asks for,
/// at most `cap` blocks. Returns the outcome and the blocks fetched.
fn locate(file: &[u8], block: u64, cap: usize) -> (Outcome, Vec<u64>) {
    let mut s = Sparse::new(file.len() as u64);
    let mut fetched = Vec::new();
    let fetch = |s: &mut Sparse, b: u64, fetched: &mut Vec<u64>| {
        let start = usize::try_from(b * block).unwrap();
        let end = (start + usize::try_from(block).unwrap()).min(file.len());
        s.insert(b * block, file[start..end].to_vec());
        fetched.push(b);
    };
    fetch(&mut s, 0, &mut fetched);
    loop {
        match probe(&s) {
            Outcome::NeedMore(at) => {
                assert!(at < file.len() as u64, "asks within the file");
                let b = at / block;
                assert!(!fetched.contains(&b), "never asks for a block it has ({b})");
                if fetched.len() >= cap {
                    return (Outcome::Absent, fetched);
                }
                fetch(&mut s, b, &mut fetched);
            }
            done => return (done, fetched),
        }
    }
}

#[test]
fn real_files_with_a_location() {
    let cases: [(&str, f64, f64, Option<f64>); 7] = [
        ("gps.jpg", 48.142, 17.1, Some(212.5)),
        ("gps.heic", 48.142, 17.1, Some(212.5)),
        ("gps-sw.heic", -22.9519, -43.2105, None),
        ("gps.png", -22.9519, -43.2105, None),
        ("gps.tiff", -22.9519, -43.2105, None),
        ("gps-mdta.mov", 48.1486, 17.1077, Some(140.0)),
        ("gps-xyz.mov", -33.8568, 151.2153, None),
    ];
    for (name, lat, lon, alt) in cases {
        let f = fixture(name);
        let Outcome::Found(c) = probe(&whole(&f)) else { panic!("{name}: no location") };
        assert!(close(c, lat, lon), "{name}: {c:?}");
        match (alt, c.alt) {
            (Some(a), Some(b)) => assert!((a - b).abs() < 0.01, "{name}: altitude {b}"),
            (None, None) => {}
            (a, b) => panic!("{name}: altitude {a:?} vs {b:?}"),
        }
        // A small file is one block: exactly one fetch.
        let (o, blocks) = locate(&f, MIB, 4);
        assert_eq!(o, Outcome::Found(c), "{name}");
        assert_eq!(blocks, vec![0], "{name}");
    }
}

#[test]
fn real_files_without_a_location() {
    for name in ["nogps.jpg", "nogps.heic", "nogps.mov", "nogps.mp4"] {
        assert_eq!(probe(&whole(&fixture(name))), Outcome::Absent, "{name}");
    }
}

/// A JPEG with 1.5 MiB of other APP segments (ICC profiles, maker data) before its Exif.
fn jpeg_with_padding(pad_segments: usize) -> Vec<u8> {
    let f = fixture("gps.jpg");
    let mut out = vec![0xFF, 0xD8];
    for i in 0..pad_segments {
        out.extend_from_slice(&[0xFF, 0xE2, 0xFF, 0xFF]);
        out.extend(std::iter::repeat_n(u8::try_from(i % 200).unwrap(), 0xFFFD));
    }
    out.extend_from_slice(&f[2..]);
    out
}

#[test]
fn jpeg_exif_past_the_first_block() {
    let f = jpeg_with_padding(24); // 24 × 64 KiB ≈ 1.5 MiB
    assert!(f.len() as u64 > MIB + MIB / 4);
    let (o, blocks) = locate(&f, MIB, 4);
    let Outcome::Found(c) = o else { panic!("{o:?}") };
    assert!(close(c, 48.142, 17.1));
    assert_eq!(blocks, vec![0, 1], "the first block, then the one with the Exif");
    // With a cap of one block it gives up (marked "not found" by the backfill).
    assert_eq!(locate(&f, MIB, 1).0, Outcome::Absent);
}

/// An MP4 (ISO brands, as Android writes it) with `udta/©xyz` and `size` bytes of `free`
/// before the movie box, so `moov` sits at the end of a long file.
fn mp4_with_xyz(size: u64, loc: &[u8]) -> Vec<u8> {
    let f = fixture("nogps.mp4");
    let moov_at = f.windows(4).position(|w| w == b"moov").unwrap() - 4;
    let mut out = f[..moov_at].to_vec();
    out.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
    out.extend_from_slice(b"free");
    out.extend(std::iter::repeat_n(0u8, usize::try_from(size - 8).unwrap()));
    let mut moov = f[moov_at..].to_vec();
    let mut xyz = Vec::new();
    xyz.extend_from_slice(&u32::try_from(8 + 4 + loc.len()).unwrap().to_be_bytes());
    xyz.extend_from_slice(&[0xA9, b'x', b'y', b'z']);
    xyz.extend_from_slice(&u16::try_from(loc.len()).unwrap().to_be_bytes());
    xyz.extend_from_slice(&[0x15, 0xC7]);
    xyz.extend_from_slice(loc);
    let mut udta = (u32::try_from(8 + xyz.len()).unwrap()).to_be_bytes().to_vec();
    udta.extend_from_slice(b"udta");
    udta.extend_from_slice(&xyz);
    moov.extend_from_slice(&udta);
    let n = u32::try_from(moov.len()).unwrap();
    moov[..4].copy_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&moov);
    out
}

#[test]
fn video_location_at_the_end_of_a_long_file() {
    let f = mp4_with_xyz(5 * MIB + 123, b"+40.7484-073.9857+010.000/");
    let (o, blocks) = locate(&f, MIB, 4);
    let Outcome::Found(c) = o else { panic!("{o:?}") };
    assert!(close(c, 40.7484, -73.9857));
    let last = (f.len() as u64 - 1) / MIB;
    assert_eq!(blocks, vec![0, last], "the first block and the last one (moov)");
    // The same file without a location: two blocks, then "absent".
    let f = mp4_with_xyz(5 * MIB, b"no location here");
    let (o, blocks) = locate(&f, MIB, 4);
    assert_eq!(o, Outcome::Absent);
    assert_eq!(blocks.len(), 2);
}

/// `gps.heic` with `pad` bytes of `free` between `meta` and `mdat` (every `iloc` extent moved
/// along): the Exif item lies past the first block.
fn heic_with_padding(pad: u32) -> Vec<u8> {
    let f = fixture("gps.heic");
    let meta_at = f.windows(4).position(|w| w == b"meta").unwrap() - 4;
    let meta_end = meta_at
        + usize::try_from(u32::from_be_bytes(f[meta_at..meta_at + 4].try_into().unwrap())).unwrap();
    let mut out = f[..meta_end].to_vec();
    // iloc version 0, 4-byte offsets and lengths, no base offset (what ImageIO writes).
    let iloc = out.windows(4).position(|w| w == b"iloc").unwrap() + 4;
    assert_eq!(&out[iloc..iloc + 6], &[0, 0, 0, 0, 0x44, 0x00]);
    let count = u16::from_be_bytes([out[iloc + 6], out[iloc + 7]]);
    let mut pos = iloc + 8;
    for _ in 0..count {
        pos += 4; // item id, data reference
        let extents = u16::from_be_bytes([out[pos], out[pos + 1]]);
        pos += 2;
        for _ in 0..extents {
            let off = u32::from_be_bytes(out[pos..pos + 4].try_into().unwrap()) + pad;
            out[pos..pos + 4].copy_from_slice(&off.to_be_bytes());
            pos += 8;
        }
    }
    out.extend_from_slice(&pad.to_be_bytes());
    out.extend_from_slice(b"free");
    out.extend(std::iter::repeat_n(0u8, usize::try_from(pad - 8).unwrap()));
    out.extend_from_slice(&f[meta_end..]);
    out
}

#[test]
fn heic_exif_item_past_the_first_block() {
    let f = heic_with_padding(u32::try_from(MIB + 4096).unwrap());
    let (o, blocks) = locate(&f, MIB, 4);
    let Outcome::Found(c) = o else { panic!("{o:?}") };
    assert!(close(c, 48.142, 17.1));
    assert_eq!(blocks, vec![0, 1]);
}

/// Every prefix and thousands of corrupted copies: no panic, no hang, offsets in the file.
#[test]
fn damaged_input_never_panics() {
    let mut files: Vec<Vec<u8>> = [
        "gps.jpg",
        "gps.heic",
        "gps-sw.heic",
        "gps.png",
        "gps-mdta.mov",
        "gps-xyz.mov",
        "nogps.mp4",
    ]
    .iter()
    .map(|n| fixture(n))
    .collect();
    files.push(fixture("gps.tiff")[..4096].to_vec());
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut cases = 0u32;
    for f in &files {
        let n = f.len();
        // Truncated files (as stored: the size is the prefix's) and missing tails (the size is
        // the file's, the bytes stop early: the parser asks for more within the file).
        for cut in 0..n {
            let _ = probe(&whole(&f[..cut]));
            let mut s = Sparse::new(n as u64);
            s.insert(0, f[..cut].to_vec());
            if let Outcome::NeedMore(at) = probe(&s) {
                assert!(at >= cut as u64 && at < n as u64);
            }
            cases += 2;
        }
        // Random bytes flipped, one to eight at a time.
        for _ in 0..3000 {
            let mut g = f.clone();
            for _ in 0..=(next() % 8) {
                let i = usize::try_from(next() % n as u64).unwrap();
                g[i] = u8::try_from(next() & 0xFF).unwrap();
            }
            if let Outcome::NeedMore(at) = probe(&whole(&g)) {
                panic!("a whole file never needs more ({at})");
            }
            cases += 1;
        }
    }
    assert!(cases > 20_000);
}

#[test]
fn hostile_structures_end_quickly() {
    // TIFF whose GPS IFD points at itself, and an IFD claiming 65 535 entries.
    let mut t = b"II*\0\x08\0\0\0".to_vec();
    t.extend_from_slice(&1u16.to_le_bytes());
    t.extend_from_slice(&0x8825u16.to_le_bytes());
    t.extend_from_slice(&4u16.to_le_bytes());
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(&8u32.to_le_bytes()); // GPS IFD = IFD0
    t.extend_from_slice(&[0; 4]);
    assert_eq!(probe(&whole(&t)), Outcome::Absent);
    let mut t = b"MM\0*\0\0\0\x08".to_vec();
    t.extend_from_slice(&0xFFFFu16.to_be_bytes());
    t.extend(std::iter::repeat_n(0u8, 64));
    assert_eq!(probe(&whole(&t)), Outcome::Absent);
    // A box of size 0 ("to the end") nested in a box that is shorter; a 64-bit size that
    // overflows; 4096 empty boxes.
    let mut b = Vec::new();
    b.extend_from_slice(&16u32.to_be_bytes());
    b.extend_from_slice(b"moov");
    b.extend_from_slice(&0u32.to_be_bytes());
    b.extend_from_slice(b"udta");
    b.extend_from_slice(&[0; 32]);
    assert_eq!(probe(&whole(&b)), Outcome::Absent);
    let mut b = Vec::new();
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(b"mdat");
    b.extend_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(probe(&whole(&b)), Outcome::Absent);
    let mut b = Vec::new();
    b.extend_from_slice(&8u32.to_be_bytes());
    b.extend_from_slice(b"ftyp");
    for _ in 0..10_000 {
        b.extend_from_slice(&8u32.to_be_bytes());
        b.extend_from_slice(b"free");
    }
    assert_eq!(probe(&whole(&b)), Outcome::Absent);
    // A JPEG made only of fill bytes.
    let mut j = vec![0xFF, 0xD8];
    j.extend(std::iter::repeat_n(0xFFu8, 100_000));
    assert_eq!(probe(&whole(&j)), Outcome::Absent);
}
