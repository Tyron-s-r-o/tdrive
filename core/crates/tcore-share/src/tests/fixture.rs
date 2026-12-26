//! `generate_viewer_fixture` (ignored): complete share folders for the viewer's development
//! harness and the integration test, written natively by this crate.
//!
//! ```sh
//! SHARE_FIXTURE_INPUT=<folder> cargo test -p tcore-share generate_viewer_fixture -- --ignored
//! ```
//!
//! The input folder holds `*.jpg` photos (renditions as they are: at most 2560 px, no location),
//! `*.mp4` videos (H.264, moov at the front), any other files (for the files shares), and
//! `thumbs/<stem>.jpg` thumbnails (≤ 512 px, ≤ 256 KiB). Output, under
//! `share-viewer/dev/fixtures/<case>/` of the server: `shares/<share id hex>/…` exactly as on the box,
//! and `share.json` with the development link (`http://localhost:8723`), the manifest name, the
//! public key and the access hash the server would register. Secrets are fixed (deterministic
//! output); these links protect nothing.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use tcore_crypto::{FileId, FileKey, ObjectId};
use tcore_format::content::{ContentParams, StreamEncryptor};

use super::*;
use crate::manifest::{Manifest, ManifestName, ObjectEntry, ObjectRef, Role, seal_manifest};
use crate::names::{pack_name, share_dir};
use crate::object::SegmentPins;
use crate::thumbs::ThumbPacker;

/// Pixel size from a JPEG's SOF marker (0 × 0 if not found).
fn jpeg_size(b: &[u8]) -> (u64, u64) {
    let mut i = 2;
    while i + 9 < b.len() {
        if b[i] != 0xff {
            i += 1;
            continue;
        }
        let marker = b[i + 1];
        let len = usize::from(u16::from_be_bytes([b[i + 2], b[i + 3]]));
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            let h = u64::from(u16::from_be_bytes([b[i + 5], b[i + 6]]));
            let w = u64::from(u16::from_be_bytes([b[i + 7], b[i + 8]]));
            return (w, h);
        }
        i += 2 + len;
    }
    (0, 0)
}

fn mime_of(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("mp4") => "video/mp4",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
}

struct Writer {
    dir: PathBuf,
    packer: ThumbPacker,
    objects: BTreeMap<ObjectRef, ObjectEntry>,
    counter: u32,
    case: String,
}

impl Writer {
    fn object(&mut self, bytes: &[u8], role: Role, mime: &str) -> ObjectRef {
        self.counter += 1;
        let tag = format!("{} object {}", self.case, self.counter);
        let id = ObjectRef(arr(&input(&format!("{tag} id"), 16)));
        let key = FileKey::from_bytes(arr(&input(&format!("{tag} key"), 32)));
        let file_id = FileId(arr(&input(&format!("{tag} file id"), 16)));
        let mut enc = StreamEncryptor::new(key.clone(), file_id, ContentParams::V1);
        let mut r = rng(&format!("{tag} salts"));
        let mut chunks = enc.update(bytes, &mut r).unwrap();
        chunks.extend(enc.finish(&mut r).unwrap());
        let mut pins = SegmentPins::new();
        let mut files: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for c in &chunks {
            pins.observe(c).unwrap();
            files.entry(c.segment).or_default().extend_from_slice(&c.bytes);
        }
        for (k, data) in files {
            fs::write(self.dir.join(id.segment_name(k)), data).unwrap();
        }
        let entry = ObjectEntry {
            role,
            file_id,
            key,
            size: bytes.len() as u64,
            mime: mime.to_owned(),
            params: ContentParams::V1,
            segments: pins.finish().unwrap(),
        };
        self.objects.insert(id, entry);
        id
    }

    fn thumb(&mut self, item: u32, jpeg: Option<Vec<u8>>) -> Option<crate::manifest::ThumbRef> {
        let jpeg = jpeg?;
        let a =
            self.packer.add(item, &jpeg, &mut rng(&format!("{} thumb {item}", self.case))).unwrap();
        let path = self.dir.join(pack_name(a.pack));
        let mut pack = fs::read(&path).unwrap_or_default();
        pack.extend_from_slice(&a.bytes);
        fs::write(path, pack).unwrap();
        Some(a.thumb)
    }
}

fn thumb_for(dir: &Path, file: &Path, bytes: &[u8]) -> Option<Vec<u8>> {
    let stem = file.file_stem()?.to_str()?;
    fs::read(dir.join("thumbs").join(format!("{stem}.jpg"))).ok().or_else(|| {
        (mime_of(file) == "image/jpeg" && bytes.len() <= 256 * 1024).then(|| bytes.to_vec())
    })
}

/// One planned item: a photo/video from a file, a file at a parent, or a folder.
enum Plan {
    Media(PathBuf),
    File(PathBuf, Option<u32>),
    Folder(&'static str, Option<u32>),
}

fn write_case(
    out: &Path,
    input_dir: &Path,
    case: &str,
    kind: Kind,
    title: Option<&str>,
    plan: &[Plan],
) {
    let secret = ShareSecret::from_bytes(arr(&input_bytes(case, "secret")));
    let signing = ShareSigningKey::from_seed(arr(&input_bytes(case, "seed")));
    let object_id = ObjectId(arr(&input(&format!("{case} manifest object id"), 16)));
    let id = signing.share_id();
    let keys = ShareKeys::new(&secret, id);
    let root = out.join(case);
    let _ = fs::remove_dir_all(&root);
    let dir = root.join(share_dir(&id));
    fs::create_dir_all(&dir).unwrap();
    let mut w = Writer {
        dir: dir.clone(),
        packer: ThumbPacker::new(&keys, object_id),
        objects: BTreeMap::new(),
        counter: 0,
        case: case.to_owned(),
    };
    let mut items = Vec::new();
    for (index, p) in plan.iter().enumerate() {
        let index = index as u32;
        let item = match p {
            Plan::Media(path) => {
                let bytes = fs::read(path).unwrap();
                let mime = mime_of(path);
                let mut item =
                    Item::new(if mime == "video/mp4" { ItemType::Video } else { ItemType::Photo });
                if mime == "image/jpeg" {
                    (item.w, item.h) = jpeg_size(&bytes);
                }
                item.thumb = w.thumb(index, thumb_for(input_dir, path, &bytes));
                item.web = Some(w.object(&bytes, Role::Rendition, mime));
                item
            }
            Plan::File(path, parent) => {
                let bytes = fs::read(path).unwrap();
                let name = path.file_name().unwrap().to_str().unwrap();
                let mut item = file_item(name, *parent, ObjectRef([0; 16]));
                item.thumb = w.thumb(index, thumb_for(input_dir, path, &bytes));
                item.original = Some(w.object(&bytes, Role::Original, mime_of(path)));
                item
            }
            Plan::Folder(name, parent) => folder_item(name, *parent),
        };
        items.push(item);
    }
    let manifest = Manifest {
        share_id: id,
        rev: 1,
        kind,
        title: title.map(str::to_owned),
        created: 1_765_500_000,
        items,
        objects: w.objects,
    };
    let name = ManifestName::first(object_id);
    let sealed = seal_manifest(
        &signing,
        &secret,
        &name,
        &manifest,
        &mut rng(&format!("{case} manifest salt")),
    )
    .unwrap();
    fs::write(dir.join(name.to_name()), &sealed.bytes).unwrap();
    // Read the folder back as a recipient would.
    let opened =
        crate::manifest::open_manifest(&keys, name, &fs::read(dir.join(name.to_name())).unwrap())
            .unwrap();
    for (oid, entry) in &opened.manifest.objects {
        for k in 0..entry.segments.len() as u32 {
            entry.decrypt_segment(k, &fs::read(dir.join(oid.segment_name(k))).unwrap()).unwrap();
        }
    }
    let link = crate::Link::new(kind, "localhost:8723", id, &secret);
    let mut dev_link = link.to_url().replacen("https://", "http://", 1);
    dev_link.push('\n');
    let info = json!({
        "note": "Development fixture written by tcore-share (src/tests/fixture.rs). The secret is fixed: this link protects nothing.",
        "kind": kind.as_str(),
        "link": dev_link.trim_end(),
        "share_id": id.to_base64(),
        "share_id_hex": id.to_hex(),
        "public_key": hex::encode(signing.public_key()),
        "access_hash": hex::encode(keys.access_token().hash()),
        "manifest_name": name.to_name(),
        "items": manifest.items.len(),
        "objects": manifest.objects.len(),
    });
    fs::write(root.join("share.json"), serde_json::to_string_pretty(&info).unwrap() + "\n")
        .unwrap();
}

fn input_bytes(case: &str, what: &str) -> Vec<u8> {
    input(&format!("fixture {case} {what}"), 32)
}

#[test]
#[ignore = "writes server/share-viewer/dev/fixtures from SHARE_FIXTURE_INPUT"]
fn generate_viewer_fixture() {
    let Some(input_dir) = std::env::var_os("SHARE_FIXTURE_INPUT").map(PathBuf::from) else {
        panic!("set SHARE_FIXTURE_INPUT to a folder of sample files");
    };
    let out =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../server/share-viewer/dev/fixtures");
    let mut files: Vec<PathBuf> = fs::read_dir(&input_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && !p.file_name().unwrap().to_str().unwrap().starts_with('.'))
        .collect();
    files.sort();
    let media: Vec<PathBuf> = files
        .iter()
        .filter(|p| matches!(mime_of(p), "image/jpeg" | "video/mp4"))
        .cloned()
        .collect();
    let others: Vec<PathBuf> = files
        .iter()
        .filter(|p| !matches!(mime_of(p), "image/jpeg" | "video/mp4"))
        .cloned()
        .collect();
    assert!(
        !media.is_empty() && !others.is_empty(),
        "need photos/videos and at least one other file"
    );

    // Photos: every photo and video as a gallery.
    let plan: Vec<Plan> = media.iter().cloned().map(Plan::Media).collect();
    write_case(&out, &input_dir, "photos", Kind::Photos, Some("Fixture album"), &plan);

    // Folder: root files, a folder of the media with a subfolder for videos, an empty folder.
    let mut plan = vec![Plan::Folder("Media", None)];
    plan.push(Plan::Folder("Videos", Some(0)));
    plan.push(Plan::Folder("Empty", None));
    for p in &others {
        plan.push(Plan::File(p.clone(), None));
    }
    for p in &media {
        let parent = u32::from(mime_of(p) == "video/mp4");
        plan.push(Plan::File(p.clone(), Some(parent)));
    }
    write_case(&out, &input_dir, "folder", Kind::Files, Some("Fixture folder"), &plan);

    // Single file: the first non-media file.
    write_case(
        &out,
        &input_dir,
        "single-file",
        Kind::Files,
        None,
        &[Plan::File(others[0].clone(), None)],
    );
}
// SPDX-License-Identifier: Apache-2.0
