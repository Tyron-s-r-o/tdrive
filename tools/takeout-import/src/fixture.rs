// SPDX-License-Identifier: Apache-2.0
//! Synthetic Takeout exports for tests, demos and the scale test.
//!
//! Media bytes are fake (they only need to be distinct or identical on
//! purpose). Everything is deterministic: no clocks, no randomness except a
//! seeded generator the caller controls.
//!
//! Compiled only with the `fixture` feature.

use crate::source::{Archive, DirSource, ZipSource};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};

/// One file of a synthetic export.
#[derive(Debug, Clone)]
pub struct FixFile {
    /// Full path inside the archive.
    pub path: String,
    /// Content.
    pub data: Vec<u8>,
    /// Entry time stamp (y, mo, d, h, mi, s) as stored in the ZIP.
    pub mtime: (u16, u8, u8, u8, u8, u8),
    /// Flip a byte of the stored data after writing, so the CRC fails.
    pub corrupt: bool,
    /// Compress with deflate (otherwise stored).
    pub deflate: bool,
}

/// Fields of a sidecar. Anything not set is left out of the JSON, as Google does.
#[derive(Debug, Clone, Default)]
pub struct SidecarSpec {
    /// `title`.
    pub title: String,
    /// `photoTakenTime.timestamp`.
    pub taken: Option<i64>,
    /// `creationTime.timestamp`.
    pub created: Option<i64>,
    /// `description`.
    pub description: Option<String>,
    /// `geoData` latitude/longitude.
    pub geo: Option<(f64, f64)>,
    /// `geoDataExif` latitude/longitude.
    pub geo_exif: Option<(f64, f64)>,
    /// `favorited`.
    pub favorited: bool,
    /// `archived`.
    pub archived: bool,
    /// `trashed`.
    pub trashed: bool,
    /// `people`.
    pub people: Vec<String>,
    /// `googlePhotosOrigin.fromPartnerSharing`.
    pub partner: bool,
    /// `googlePhotosOrigin.fromSharedAlbum`.
    pub shared_album: bool,
}

impl SidecarSpec {
    /// New spec with title and taken time.
    pub fn new(title: &str, taken: i64) -> Self {
        SidecarSpec {
            title: title.into(),
            taken: Some(taken),
            created: Some(taken + 86_400),
            ..Default::default()
        }
    }
    /// Builder: description.
    pub fn desc(mut self, d: &str) -> Self {
        self.description = Some(d.into());
        self
    }
    /// Builder: location.
    pub fn geo(mut self, lat: f64, lon: f64) -> Self {
        self.geo = Some((lat, lon));
        self
    }
    /// Builder: favourite.
    pub fn fav(mut self) -> Self {
        self.favorited = true;
        self
    }
    /// Render as Takeout-style JSON.
    pub fn to_json(&self) -> String {
        let t = |s: i64| json!({"timestamp": s.to_string(), "formatted": "synthetic"});
        let g = |p: Option<(f64, f64)>| match p {
            Some((la, lo)) => {
                json!({"latitude": la, "longitude": lo, "altitude": 0.0, "latitudeSpan": 0.0, "longitudeSpan": 0.0})
            }
            None => {
                json!({"latitude": 0.0, "longitude": 0.0, "altitude": 0.0, "latitudeSpan": 0.0, "longitudeSpan": 0.0})
            }
        };
        let mut v = json!({
            "title": self.title,
            "description": self.description.clone().unwrap_or_default(),
            "imageViews": "1",
            "geoData": g(self.geo),
            "geoDataExif": g(self.geo_exif),
            "url": "https://photos.google.com/photo/synthetic",
        });
        let o = v.as_object_mut().unwrap();
        if let Some(x) = self.created {
            o.insert("creationTime".into(), t(x));
        }
        if let Some(x) = self.taken {
            o.insert("photoTakenTime".into(), t(x));
        }
        if self.favorited {
            o.insert("favorited".into(), json!(true));
        }
        if self.archived {
            o.insert("archived".into(), json!(true));
        }
        if self.trashed {
            o.insert("trashed".into(), json!(true));
        }
        if !self.people.is_empty() {
            o.insert(
                "people".into(),
                json!(self.people.iter().map(|n| json!({"name": n})).collect::<Vec<_>>()),
            );
        }
        let mut origin = serde_json::Map::new();
        origin.insert(
            "mobileUpload".into(),
            json!({"deviceFolder": {"localFolderName": ""}, "deviceType": "ANDROID_PHONE"}),
        );
        if self.partner {
            origin.insert("fromPartnerSharing".into(), json!({}));
        }
        if self.shared_album {
            origin.insert("fromSharedAlbum".into(), json!({}));
        }
        o.insert("googlePhotosOrigin".into(), json!(origin));
        serde_json::to_string_pretty(&v).unwrap()
    }
}

/// Fake media bytes derived from `seed`: equal seeds, equal bytes.
pub fn fake_media(seed: &str) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xE0];
    v.extend_from_slice(b"FAKE-MEDIA:");
    v.extend_from_slice(seed.as_bytes());
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

/// How files are spread over archive parts.
#[derive(Debug, Clone)]
pub enum Parts {
    /// Everything in one archive.
    Single,
    /// File `i` goes to part `i % n`.
    RoundRobin(usize),
    /// JSON files in part 2, everything else in part 1 (a sidecar split from its media).
    SplitSidecars,
    /// Pseudo-random assignment to `n` parts.
    Seeded {
        /// Number of parts.
        n: usize,
        /// Seed.
        seed: u64,
    },
}

/// A synthetic export: a list of files plus builders.
#[derive(Debug, Clone)]
pub struct Fixture {
    /// Files in insertion order.
    pub files: Vec<FixFile>,
    /// Name of the Photos folder below `Takeout/` (localised exports differ).
    pub root: String,
}

impl Default for Fixture {
    fn default() -> Self {
        Fixture { files: Vec::new(), root: "Google Photos".into() }
    }
}

/// 2019-05-09T15:47:33Z.
pub const T_2019: i64 = 1_557_416_853;
/// 2020-03-01T16:11:51Z.
pub const T_2020: i64 = 1_583_079_111;
/// 2021-01-15T10:10:10Z.
pub const T_2021: i64 = 1_610_705_410;

impl Fixture {
    /// Empty export.
    pub fn new() -> Self {
        Self::default()
    }

    fn full(&self, dir: &str, name: &str) -> String {
        if dir.is_empty() {
            format!("Takeout/{}/{}", self.root, name)
        } else {
            format!("Takeout/{}/{}/{}", self.root, dir, name)
        }
    }

    /// Add raw bytes at `dir/name` below the Photos folder.
    pub fn raw(&mut self, dir: &str, name: &str, data: Vec<u8>) -> &mut Self {
        let path = self.full(dir, name);
        self.push(path, data)
    }

    /// Add bytes at an arbitrary archive path.
    pub fn push(&mut self, path: String, data: Vec<u8>) -> &mut Self {
        let deflate = path.ends_with(".json");
        self.files.push(FixFile {
            path,
            data,
            mtime: (2024, 2, 3, 4, 5, 6),
            corrupt: false,
            deflate,
        });
        self
    }

    /// Add a media file whose bytes derive from `seed`.
    pub fn media(&mut self, dir: &str, name: &str, seed: &str) -> &mut Self {
        self.raw(dir, name, fake_media(seed))
    }

    /// Add a sidecar named `sidecar_name`.
    pub fn sidecar(&mut self, dir: &str, sidecar_name: &str, spec: &SidecarSpec) -> &mut Self {
        self.raw(dir, sidecar_name, spec.to_json().into_bytes())
    }

    /// Add a photo and its sidecar `<name>.json` (legacy naming).
    pub fn photo(&mut self, dir: &str, name: &str, seed: &str, spec: &SidecarSpec) -> &mut Self {
        self.media(dir, name, seed);
        self.sidecar(dir, &format!("{name}.json"), spec)
    }

    /// Add an album metadata file.
    pub fn album_meta(
        &mut self,
        dir: &str,
        file_name: &str,
        title: &str,
        description: &str,
        shared: bool,
    ) -> &mut Self {
        let v = json!({"title": title, "description": description, "access": if shared {"protected"} else {""},
            "date": {"timestamp": T_2020.to_string(), "formatted": "synthetic"}});
        self.raw(dir, file_name, v.to_string().into_bytes())
    }

    /// Mark the last added file as corrupt (CRC mismatch).
    pub fn corrupt_last(&mut self) -> &mut Self {
        if let Some(f) = self.files.last_mut() {
            f.corrupt = true;
            f.deflate = false;
        }
        self
    }

    /// Write ZIP parts into `dir` (named like real Takeout parts) and return their paths.
    pub fn write_zips(
        &self,
        dir: &Path,
        parts: &Parts,
        stamp: &str,
    ) -> std::io::Result<Vec<PathBuf>> {
        std::fs::create_dir_all(dir)?;
        let n = part_count(parts);
        let mut buckets: Vec<Vec<&FixFile>> = vec![Vec::new(); n];
        for (i, f) in self.files.iter().enumerate() {
            buckets[assign(parts, i, f)].push(f);
        }
        let mut out = Vec::new();
        for (k, b) in buckets.iter().enumerate() {
            let p = dir.join(format!("takeout-{stamp}-{:03}.zip", k + 1));
            std::fs::write(&p, zip_bytes(b))?;
            out.push(p);
        }
        Ok(out)
    }

    /// In-memory ZIP sources, one per part, ids like real part names.
    pub fn zip_sources(&self, parts: &Parts, stamp: &str) -> Vec<Box<dyn Archive>> {
        let n = part_count(parts);
        let mut buckets: Vec<Vec<&FixFile>> = vec![Vec::new(); n];
        for (i, f) in self.files.iter().enumerate() {
            buckets[assign(parts, i, f)].push(f);
        }
        buckets
            .iter()
            .enumerate()
            .map(|(k, b)| {
                Box::new(ZipSource::from_bytes(
                    format!("takeout-{stamp}-{:03}.zip", k + 1),
                    zip_bytes(b),
                )) as Box<dyn Archive>
            })
            .collect()
    }

    /// The same files with entries in a different order (for order-independence tests).
    pub fn shuffled(&self, seed: u64) -> Fixture {
        let mut f = self.clone();
        let mut r = Lcg(seed);
        for i in (1..f.files.len()).rev() {
            let j = (r.next() % (i as u64 + 1)) as usize;
            f.files.swap(i, j);
        }
        f
    }

    /// Extract into `dir` as plain files (a directory export). Corrupt flags are ignored.
    pub fn write_dir(&self, dir: &Path) -> std::io::Result<()> {
        for f in &self.files {
            let p = dir.join(&f.path);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(p, &f.data)?;
        }
        Ok(())
    }

    /// Directory source over a previously written tree.
    pub fn dir_source(id: &str, dir: &Path) -> Box<dyn Archive> {
        Box::new(DirSource::new(id, dir))
    }
}

fn part_count(p: &Parts) -> usize {
    match p {
        Parts::Single => 1,
        Parts::RoundRobin(n) => (*n).max(1),
        Parts::SplitSidecars => 2,
        Parts::Seeded { n, .. } => (*n).max(1),
    }
}

fn assign(p: &Parts, i: usize, f: &FixFile) -> usize {
    match p {
        Parts::Single => 0,
        Parts::RoundRobin(n) => i % (*n).max(1),
        Parts::SplitSidecars => usize::from(f.path.ends_with(".json")),
        Parts::Seeded { n, seed } => {
            // Depends on the path only, so shuffling entries does not move files.
            let mut h = *seed ^ 0x9E37_79B9_7F4A_7C15;
            for b in f.path.bytes() {
                h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
            }
            (h % (*n).max(1) as u64) as usize
        }
    }
}

/// Tiny deterministic generator.
pub struct Lcg(pub u64);

impl Lcg {
    /// Next value.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 =
            self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

/// Serialise files into one ZIP.
pub fn zip_bytes(files: &[&FixFile]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        for f in files {
            let (y, mo, d, h, mi, s) = f.mtime;
            let mut o = zip::write::SimpleFileOptions::default().compression_method(if f.deflate {
                zip::CompressionMethod::Deflated
            } else {
                zip::CompressionMethod::Stored
            });
            if let Ok(dt) = zip::DateTime::from_date_and_time(y, mo, d, h, mi, s) {
                o = o.last_modified_time(dt);
            }
            w.start_file(&f.path, o).expect("start_file");
            w.write_all(&f.data).expect("write");
        }
        w.finish().expect("finish");
    }
    let mut bytes = buf.into_inner();
    for f in files.iter().filter(|f| f.corrupt && f.data.len() > 16) {
        // Stored data appears verbatim; flip one byte in the middle.
        let needle = &f.data[4..16];
        if let Some(pos) = bytes.windows(needle.len()).position(|w| w == needle) {
            bytes[pos + 3] ^= 0xFF;
        }
    }
    bytes
}

/// Cut a ZIP so that its central directory is lost (an interrupted download).
pub fn truncate_zip(bytes: &[u8]) -> Vec<u8> {
    bytes[..bytes.len() / 2].to_vec()
}

/// Stream a large synthetic export into `dir` as ZIP parts without holding it in
/// memory. Produces about `entries` entries: 60% year-folder photos with sidecars,
/// the rest album copies with sidecars. Returns the part paths.
pub fn write_scale_export(
    dir: &Path,
    entries: usize,
    parts: usize,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let parts = parts.max(1);
    let mut writers = Vec::new();
    let mut paths = Vec::new();
    for k in 0..parts {
        let p = dir.join(format!("takeout-20240101T000000Z-{:03}.zip", k + 1));
        writers.push(zip::ZipWriter::new(std::io::BufWriter::new(std::fs::File::create(&p)?)));
        paths.push(p);
    }
    let photos = entries / 2; // each photo = media + sidecar
    let album_every = 5; // every 5th photo also appears in an album
    let mut r = Lcg(7);
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let defl = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let mut emitted = 0usize;
    let mut i = 0usize;
    while emitted < entries {
        let name = format!("IMG_{i:07}.jpg");
        let taken = 1_100_000_000 + (i as i64) * 700;
        let year = crate::datetime::civil_from_days(taken.div_euclid(86_400)).0;
        let media = fake_media(&format!("scale-{i}-{}", r.next() % 3));
        let json = SidecarSpec::new(&name, taken).to_json();
        let k = i % parts;
        let mut targets = vec![(format!("Takeout/Google Photos/Photos from {year}"), k)];
        if i % album_every == 0 && i / album_every < photos {
            targets.push((format!("Takeout/Google Photos/Album {}", i / 500), (i + 1) % parts));
        }
        for (dir_path, part) in targets {
            let w = &mut writers[part];
            w.start_file(format!("{dir_path}/{name}"), stored).map_err(std::io::Error::other)?;
            w.write_all(&media)?;
            w.start_file(format!("{dir_path}/{name}.supplemental-metadata.json"), defl)
                .map_err(std::io::Error::other)?;
            w.write_all(json.as_bytes())?;
            emitted += 2;
        }
        i += 1;
    }
    for w in writers {
        w.finish().map_err(std::io::Error::other)?.flush()?;
    }
    Ok(paths)
}

/// The kitchen-sink export used by the CLI demo and most integration tests.
///
/// Every known quirk of real exports appears at least once; the tests in
/// `tests/quirks.rs` state what each one must resolve to.
pub fn kitchen_sink() -> Fixture {
    let mut f = Fixture::new();
    let y19 = "Photos from 2019";
    let y20 = "Photos from 2020";
    let y21 = "Photos from 2021";
    let y23 = "Photos from 2023";

    // Sidecar naming variants.
    f.photo(
        y19,
        "IMG_0001.jpg",
        "p1",
        &SidecarSpec::new("IMG_0001.jpg", T_2019).desc("Sunset").geo(48.1486, 17.1077).fav(),
    );
    f.media(y19, "IMG_0002.jpg", "p2");
    f.sidecar(
        y19,
        "IMG_0002.jpg.supplemental-metadata.json",
        &SidecarSpec::new("IMG_0002.jpg", T_2019 + 60),
    );
    f.media(y20, "Screenshot_20200301-161151.png", "p3");
    f.sidecar(
        y20,
        "Screenshot_20200301-161151.png.supplemental-me.json",
        &SidecarSpec::new("Screenshot_20200301-161151.png", T_2020),
    );
    // Legacy truncation at the 46/47 character boundary.
    let n46 = format!("{}.jpg", "b".repeat(42));
    let n47 = format!("{}.jpg", "c".repeat(43));
    f.media(y20, &n46, "p4a");
    f.sidecar(y20, &format!("{n46}.json"), &SidecarSpec::new(&n46, T_2020 + 1));
    f.media(y20, &n47, "p4b");
    f.sidecar(y20, &format!("{}.json", &n47[..46]), &SidecarSpec::new(&n47, T_2020 + 2));
    // Counters: media `(1)` before the extension, sidecar after the extension.
    f.photo(y19, "IMG_3479.JPG", "p5a", &SidecarSpec::new("IMG_3479.JPG", T_2019 + 100));
    f.media(y19, "IMG_3479(1).JPG", "p5b");
    f.sidecar(y19, "IMG_3479.JPG(1).json", &SidecarSpec::new("IMG_3479.JPG", T_2019 + 200));
    f.media(y19, "Scan35(1).jpg", "p5c");
    f.sidecar(
        y19,
        "Scan35.jpg.supplemental-metadata(1).json",
        &SidecarSpec::new("Scan35.jpg", T_2019 + 300),
    );
    f.media(y19, "Scan35.jpg", "p5d");
    f.sidecar(
        y19,
        "Scan35.jpg.supplemental-metadata.json",
        &SidecarSpec::new("Scan35.jpg", T_2019 + 301),
    );

    // Edited copies share the original's sidecar.
    f.photo(y20, "IMG_0010.jpg", "p6", &SidecarSpec::new("IMG_0010.jpg", T_2020 + 10));
    f.media(y20, "IMG_0010-edited.jpg", "p6-edit");
    f.photo(y20, "IMG_0011.jpg", "p7", &SidecarSpec::new("IMG_0011.jpg", T_2020 + 11));
    f.media(y20, "IMG_0011-bearbeitet.jpg", "p7-edit");
    f.photo(y20, "IMG_0012.jpg", "p8", &SidecarSpec::new("IMG_0012.jpg", T_2020 + 12));
    f.media(y20, "IMG_0012-modifié.jpg", "p8-edit");

    // Live / motion photos.
    f.media(y20, "IMG_4488.HEIC", "live-still");
    f.media(y20, "IMG_4488.MP4", "live-video");
    f.sidecar(
        y20,
        "IMG_4488.HEIC.supplemental-metadata.json",
        &SidecarSpec::new("IMG_4488.HEIC", T_2020 + 400),
    );
    f.media(y23, "PXL_20231118_035751175.MP.jpg", "pxl-still");
    f.media(y23, "PXL_20231118_035751175.MP", "pxl-video");
    f.sidecar(
        y23,
        "PXL_20231118_035751175.MP.jpg.supplemental-metadata.json",
        &SidecarSpec::new("PXL_20231118_035751175.MP.jpg", 1_700_279_871),
    );
    f.photo(
        y19,
        "MVIMG_20191230_232926.jpg",
        "mvimg",
        &SidecarSpec::new("MVIMG_20191230_232926.jpg", 1_577_748_566),
    );

    // Same photo in the year folder and three albums.
    let s100 = SidecarSpec::new("IMG_0100.jpg", T_2020 + 100).desc("Family dinner");
    f.photo(y20, "IMG_0100.jpg", "p100", &s100);
    for album in ["Trip to Paris", "Family", "Best of"] {
        f.photo(album, "IMG_0100.jpg", "p100", &s100);
    }
    f.album_meta("Trip to Paris", "metadata.json", "Trip to Paris", "Spring 2020", false);
    f.album_meta("Family", "métadonnées.json", "Family", "", true);
    // "Best of" has no metadata file: title falls back to the folder name.
    // Album folder that only carries the sidecar of an item stored in a year folder.
    f.sidecar("Sidecar Only Album", "IMG_0001.jpg.json", &SidecarSpec::new("IMG_0001.jpg", T_2019));
    f.album_meta("Sidecar Only Album", "metadata.json", "Sidecar Only Album", "", false);

    // Identical bytes uploaded twice under different names.
    f.photo(y21, "dup_a.jpg", "dup", &SidecarSpec::new("dup_a.jpg", T_2021));
    f.photo(y21, "dup_b.jpg", "dup", &SidecarSpec::new("dup_b.jpg", T_2021 + 5));

    // No sidecar.
    f.media(y21, "IMG_20210115_101010.jpg", "nojson-pattern");
    f.media(y21, "random_name.jpg", "nojson-plain");
    // Orphan sidecar.
    f.sidecar(y21, "ghost.jpg.json", &SidecarSpec::new("ghost.jpg", T_2021));
    // Unsupported and ignored.
    f.raw(y21, "notes.txt", b"hello".to_vec());
    f.raw(y21, "weird.xyz", b"???".to_vec());
    f.raw(y21, ".DS_Store", b"x".to_vec());
    f.raw("", "Thumbs.db", b"x".to_vec());
    f.push("Takeout/archive_browser.html".into(), b"<html/>".to_vec());
    f.push("Takeout/YouTube and YouTube Music/video.mp4".into(), fake_media("yt"));
    f.raw("Album X", "print-subscriptions.json", b"[]".to_vec());

    // Flags.
    f.photo(
        "Trash",
        "deleted.jpg",
        "trash1",
        &SidecarSpec { trashed: true, ..SidecarSpec::new("deleted.jpg", T_2021) },
    );
    f.photo(
        y21,
        "archived.jpg",
        "arch1",
        &SidecarSpec { archived: true, ..SidecarSpec::new("archived.jpg", T_2021 + 20) },
    );
    f.photo(
        y21,
        "partner.jpg",
        "partner1",
        &SidecarSpec { partner: true, ..SidecarSpec::new("partner.jpg", T_2021 + 30) },
    );
    f.photo(
        y21,
        "shared.jpg",
        "shared1",
        &SidecarSpec {
            shared_album: true,
            people: vec!["Zoe".into(), "Adam".into()],
            ..SidecarSpec::new("shared.jpg", T_2021 + 40)
        },
    );

    // Damage.
    f.media(y21, "corrupt.jpg", "corrupt-bytes-corrupt-bytes-corrupt-bytes");
    f.corrupt_last();
    f.sidecar(y21, "corrupt.jpg.json", &SidecarSpec::new("corrupt.jpg", T_2021 + 50));
    f.media(y21, "zero.jpg", "x");
    f.files.last_mut().unwrap().data.clear();
    f.media(y21, "badjson.jpg", "badjson");
    f.raw(y21, "badjson.jpg.json", b"{ not json".to_vec());

    // Conflicting dates: taken year 2022 inside "Photos from 2019".
    f.photo(y19, "wrong_year.jpg", "wy", &SidecarSpec::new("wrong_year.jpg", 1_650_000_000));

    // Live halves without partner.
    f.media(y20, "IMG_5000.MP4", "half-video");
    f.sidecar(
        y20,
        "IMG_5000.HEIC.supplemental-metadata.json",
        &SidecarSpec::new("IMG_5000.HEIC", T_2020 + 500),
    );
    f.media(y23, "PXL_20231119_000000000.MP", "lonely-mp");

    // Ambiguous truncation: two media share their first 46 characters; one
    // sidecar without a title cannot tell them apart, the other carries the title.
    let long_a = format!("{}A.jpg", "d".repeat(50));
    let long_b = format!("{}B.jpg", "d".repeat(50));
    f.media(y21, &long_a, "amb-a");
    f.media(y21, &long_b, "amb-b");
    let mut untitled = SidecarSpec::new("", T_2021 + 60);
    untitled.title = String::new();
    f.sidecar(y21, &format!("{}.json", &long_a[..46]), &untitled);
    let long_c = format!("{}C.jpg", "e".repeat(50));
    let long_d = format!("{}D.jpg", "e".repeat(50));
    f.media(y21, &long_c, "tit-c");
    f.media(y21, &long_d, "tit-d");
    f.sidecar(y21, &format!("{}.json", &long_c[..46]), &SidecarSpec::new(&long_d, T_2021 + 70));
    f.sidecar(y21, &format!("{}(1).json", &long_c[..46]), &SidecarSpec::new(&long_c, T_2021 + 71));
    f
}
