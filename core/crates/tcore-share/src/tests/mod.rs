//! Unit tests, shared fixtures and the test-vector generator (`vectors`).

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::format_collect,
    clippy::needless_pass_by_value
)]

mod fixture;
mod folders;
mod properties;
mod security;
mod vectors;

use std::collections::BTreeMap;

use tcore_crypto::hash::sha256;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{FileId, FileKey, ObjectId};
use tcore_format::content::{ContentParams, StreamEncryptor};

use crate::link::Kind;
use crate::manifest::{
    Item, ItemType, Manifest, ManifestName, ObjectEntry, ObjectRef, Role, SegmentPin,
    encrypt_manifest_plaintext, manifest_plaintext,
};
use crate::object::SegmentPins;
use crate::thumbs::{ThumbAppend, ThumbPacker};
use crate::{ShareKeys, ShareSecret, ShareSigningKey};

/// Deterministic bytes named so a vector documents them.
pub(crate) fn input(name: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&sha256(&[
            b"tdrive share vector ",
            name.as_bytes(),
            &i.to_be_bytes(),
        ]));
        i += 1;
    }
    out.truncate(n);
    out
}

pub(crate) fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

pub(crate) fn rng(name: &str) -> DeterministicRandom {
    DeterministicRandom::new(name.as_bytes())
}

/// The fixed share of the vectors.
pub(crate) struct Fixture {
    pub secret: ShareSecret,
    pub signing: ShareSigningKey,
    pub object_id: ObjectId,
    pub keys: ShareKeys,
}

impl Fixture {
    pub fn new() -> Self {
        let secret = ShareSecret::from_bytes(arr(&input("secret", 32)));
        let signing = ShareSigningKey::from_seed(arr(&input("signing seed", 32)));
        let object_id = ObjectId(arr(&input("manifest object id", 16)));
        let keys = ShareKeys::new(&secret, signing.share_id());
        Self { secret, signing, object_id, keys }
    }

    pub fn name(&self) -> ManifestName {
        ManifestName::first(self.object_id)
    }

    /// Signs, pads and encrypts raw JSON (also invalid JSON, for refusal vectors).
    pub fn seal_raw(&self, json: &[u8], salt_seed: &str) -> Vec<u8> {
        let plaintext = manifest_plaintext(&self.signing, &self.object_id, json).unwrap();
        encrypt_manifest_plaintext(&self.keys, &self.object_id, &plaintext, &mut rng(salt_seed))
            .unwrap()
    }
}

/// A small content object (B = 16, N = 4, 100 bytes → two segments) and its segment blobs.
pub(crate) struct SmallObject {
    pub id: ObjectRef,
    pub entry: ObjectEntry,
    pub plaintext: Vec<u8>,
    pub segments: Vec<Vec<u8>>,
}

pub(crate) fn encrypt_object(
    name: &str,
    plaintext: &[u8],
    params: ContentParams,
    role: Role,
    mime: &str,
) -> SmallObject {
    let key = FileKey::from_bytes(arr(&input(&format!("{name} file key"), 32)));
    let file_id = FileId(arr(&input(&format!("{name} file id"), 16)));
    let mut enc = StreamEncryptor::new(key.clone(), file_id, params);
    let mut r = rng(&format!("{name} salts"));
    let mut chunks = enc.update(plaintext, &mut r).unwrap();
    chunks.extend(enc.finish(&mut r).unwrap());
    let mut pins = SegmentPins::new();
    let mut segments: Vec<Vec<u8>> = Vec::new();
    for c in &chunks {
        pins.observe(c).unwrap();
        if c.offset == 0 {
            segments.push(Vec::new());
        }
        segments.last_mut().unwrap().extend_from_slice(&c.bytes);
    }
    let entry = ObjectEntry {
        role,
        file_id,
        key,
        size: plaintext.len() as u64,
        mime: mime.to_owned(),
        params,
        segments: pins.finish().unwrap(),
    };
    SmallObject {
        id: ObjectRef(arr(&input(&format!("{name} object id"), 16))),
        entry,
        plaintext: plaintext.to_vec(),
        segments,
    }
}

pub(crate) fn small_object() -> SmallObject {
    encrypt_object(
        "small",
        &input("small plaintext", 100),
        ContentParams::new(16, 4).unwrap(),
        Role::Rendition,
        "image/jpeg",
    )
}

/// An object entry with well-formed but unverifiable pins (manifest-only tests).
pub(crate) fn fake_entry(
    name: &str,
    role: Role,
    size: u64,
    mime: &str,
) -> (ObjectRef, ObjectEntry) {
    let params = ContentParams::V1;
    let n = size.div_ceil(params.segment_size()).max(1) as usize;
    let segments = (0..n)
        .map(|k| SegmentPin {
            sha256: arr(&input(&format!("{name} sha {k}"), 32)),
            salt: arr(&input(&format!("{name} salt {k}"), 32)),
        })
        .collect();
    (
        ObjectRef(arr(&input(&format!("{name} object id"), 16))),
        ObjectEntry {
            role,
            file_id: FileId(arr(&input(&format!("{name} file id"), 16))),
            key: FileKey::from_bytes(arr(&input(&format!("{name} file key"), 32))),
            size,
            mime: mime.to_owned(),
            params,
            segments,
        },
    )
}

/// The two-entry thumbnail pack of the vectors (items 0 and 1).
pub(crate) fn thumb_pack(f: &Fixture) -> (Vec<u8>, Vec<ThumbAppend>, Vec<Vec<u8>>) {
    let mut packer = ThumbPacker::new(&f.keys, f.object_id);
    let jpegs = vec![input("thumb 0", 300), input("thumb 1", 200)];
    let mut pack = Vec::new();
    let mut appends = Vec::new();
    for (i, j) in jpegs.iter().enumerate() {
        let a = packer.add(i as u32, j, &mut rng(&format!("thumb salt {i}"))).unwrap();
        pack.extend_from_slice(&a.bytes);
        appends.push(a);
    }
    (pack, appends, jpegs)
}

/// The photos manifest of the vectors: a photo (the small object as rendition), a Live Photo
/// and a video; thumbnails of items 0 and 1 from [`thumb_pack`].
pub(crate) fn photos_manifest(f: &Fixture) -> Manifest {
    let small = small_object();
    let (_, thumbs, _) = thumb_pack(f);
    let (live_web, live_web_e) = fake_entry("live web", Role::Rendition, 900_000, "image/jpeg");
    let (live_mov, live_mov_e) = fake_entry("live motion", Role::Rendition, 2_000_000, "video/mp4");
    let (video, video_e) = fake_entry("video", Role::Rendition, 300_000_000, "video/mp4");
    let mut photo = Item::new(ItemType::Photo);
    photo.w = 4032;
    photo.h = 3024;
    photo.taken = Some("2026-07-14T18:03:22".into());
    photo.thumb = Some(thumbs[0].thumb);
    photo.web = Some(small.id);
    let mut live = Item::new(ItemType::Live);
    live.w = 1920;
    live.h = 1440;
    live.duration_ms = 2500;
    live.thumb = Some(thumbs[1].thumb);
    live.web = Some(live_web);
    live.motion = Some(live_mov);
    let mut vid = Item::new(ItemType::Video);
    vid.w = 1920;
    vid.h = 1080;
    vid.duration_ms = 61_000;
    vid.web = Some(video);
    let mut objects = BTreeMap::new();
    objects.insert(small.id, small.entry);
    objects.insert(live_web, live_web_e);
    objects.insert(live_mov, live_mov_e);
    objects.insert(video, video_e);
    Manifest {
        share_id: f.signing.share_id(),
        rev: 1,
        kind: Kind::Photos,
        title: Some("Summer 2026".into()),
        created: 1_765_500_000,
        items: vec![photo, live, vid],
        objects,
    }
}

pub(crate) fn file_item(name: &str, parent: Option<u32>, original: ObjectRef) -> Item {
    let mut item = Item::new(ItemType::File);
    item.name = Some(name.into());
    item.parent = parent;
    item.original = Some(original);
    item
}

pub(crate) fn folder_item(name: &str, parent: Option<u32>) -> Item {
    let mut item = Item::new(ItemType::Folder);
    item.name = Some(name.into());
    item.parent = parent;
    item
}

/// The folder share of the vectors:
///
/// ```text
/// (root "Project")
/// ├── Docs/            0
/// │   ├── a.txt        1
/// │   └── Sub/         2
/// │       └── b.pdf    3
/// ├── readme.txt       4
/// └── Empty/           5
/// ```
pub(crate) fn folder_manifest(f: &Fixture) -> Manifest {
    let (a, ae) = fake_entry("a.txt", Role::Original, 12, "text/plain");
    let (b, be) = fake_entry("b.pdf", Role::Original, 70_000, "application/pdf");
    let (r, re) = fake_entry("readme.txt", Role::Original, 0, "text/plain");
    let items = vec![
        folder_item("Docs", None),
        file_item("a.txt", Some(0), a),
        folder_item("Sub", Some(0)),
        file_item("b.pdf", Some(2), b),
        file_item("readme.txt", None, r),
        folder_item("Empty", None),
    ];
    Manifest {
        share_id: f.signing.share_id(),
        rev: 1,
        kind: Kind::Files,
        title: Some("Project".into()),
        created: 1_765_500_000,
        items,
        objects: [(a, ae), (b, be), (r, re)].into_iter().collect(),
    }
}

/// The single-file share of the vectors: one `file` item, no folder.
pub(crate) fn single_file_manifest(f: &Fixture) -> Manifest {
    let (o, e) = fake_entry("report.pdf", Role::Original, 1_500_000, "application/pdf");
    Manifest {
        share_id: f.signing.share_id(),
        rev: 1,
        kind: Kind::Files,
        title: None,
        created: 1_765_500_000,
        items: vec![file_item("Report 2026.pdf", None, o)],
        objects: [(o, e)].into_iter().collect(),
    }
}
// SPDX-License-Identifier: Apache-2.0
