//! Round trips and refusals: links, derivations, manifest, objects, thumbnails, record.

use tcore_crypto::hash::sha256;
use tcore_crypto::{AccountId, FileId, MasterKey, ObjectId};
use tcore_format::content::{ContentParams, SegmentHeader};

use super::vectors::{link_invalid, link_valid, manifest_refusals};
use super::*;
use crate::keys::{label, verify_manifest_signature};
use crate::link::{LinkError, LinkOptions};
use crate::manifest::{
    MAX_CIPHERTEXT, ManifestReader, OpenedManifest, open_manifest, open_plaintext, seal_manifest,
    unpad,
};
use crate::object::range_plan;
use crate::record::{ItemRef, REF_PHOTO_ASSET, ShareRecord};
use crate::thumbs::open_thumb;
use crate::{Link, ShareError, ShareId};

fn open(f: &Fixture, bytes: &[u8]) -> Result<OpenedManifest, ShareError> {
    open_manifest(&f.keys, f.name(), bytes)
}

// --- Links ----------------------------------------------------------------------------------

#[test]
fn valid_links_parse_and_format() {
    for (text, kind, host) in link_valid() {
        let link = Link::parse(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(link.kind, kind);
        assert_eq!(link.host, host);
        let again = Link::parse(&link.to_url()).unwrap();
        assert_eq!(again, link);
    }
}

#[test]
fn invalid_links_are_refused() {
    for (text, error, detail) in link_invalid() {
        let got = Link::parse(&text).unwrap_err();
        assert_eq!(ShareError::Link(got).name(), error, "{detail}: {text:?} gave {got:?}");
    }
}

#[test]
fn newer_version_is_not_interpreted() {
    // A 44-character fragment with an otherwise broken link is still "newer version".
    let text = format!("https://h/x/y#{}", "A".repeat(44));
    assert_eq!(Link::parse(&text), Err(LinkError::NewerVersion));
}

#[test]
fn localhost_only_when_allowed() {
    let f = Fixture::new();
    let id = f.signing.share_id().to_base64();
    let frag = f.secret.to_fragment();
    let local = format!("http://localhost:8723/p/{id}#{}", frag.as_str());
    assert_eq!(Link::parse(&local), Err(LinkError::Scheme));
    let dev = LinkOptions { allow_http_localhost: true };
    let link = Link::parse_with(&local, dev).unwrap();
    assert!(link.insecure);
    assert_eq!(link.api_base(), "http://localhost:8723");
    let other = format!("http://example.com/p/{id}#{}", frag.as_str());
    assert_eq!(Link::parse_with(&other, dev), Err(LinkError::Scheme));
}

#[test]
fn link_debug_redacts_secret() {
    let f = Fixture::new();
    let link = Link::new(Kind::Photos, "Share.Example", f.signing.share_id(), &f.secret);
    let debug = format!("{link:?} {:?} {:?} {:?}", f.secret, f.keys, f.keys.access_token());
    assert!(!debug.contains(f.secret.to_fragment().as_str()));
    assert!(debug.contains("redacted"));
    assert_eq!(link.host, "share.example");
}

// --- Keys -----------------------------------------------------------------------------------

/// Every label of the code base (tcore-crypto's table, the sealed-object labels, the op and
/// chain labels and the other literals in the repository) against the share labels.
const OTHER_LABELS: &[&[u8]] = &[
    b"tdrive-op-v1",
    b"tdrive-chain-v1",
    b"tdrive-snapshot\0",
    b"tdrive.install-tag.v1\0",
    b"tdrive/manifest",
    b"tdrive/v1/conflict-node",
    b"tdrive/v1/file-key",
    b"tdrive/v1/gateway-ssh-key",
    b"tdrive/v1/mk",
    b"tdrive/v1/obj/checkpoint",
    b"tdrive/v1/obj/device-name",
    b"tdrive/v1/obj/snapshot-locator",
    b"tdrive/v1/obj/storage-connection",
    b"tdrive/v1/recovery/mk",
    b"tdrive/v1/relay-token",
    b"tdrive/v1/seal/file-key",
    b"tdrive/v1/secret-fingerprint/",
    b"tdrive/v1/subkey/",
];

#[test]
fn labels_are_prefix_free() {
    let mut all: Vec<&[u8]> = label::ALL.to_vec();
    all.extend_from_slice(tcore_crypto::kdf::label::ALL);
    all.extend_from_slice(OTHER_LABELS);
    for a in label::ALL {
        for b in &all {
            if a != b {
                assert!(
                    !b.starts_with(a),
                    "{:?} is a prefix of {:?}",
                    String::from_utf8_lossy(a),
                    String::from_utf8_lossy(b)
                );
                assert!(
                    !a.starts_with(b),
                    "{:?} is a prefix of {:?}",
                    String::from_utf8_lossy(b),
                    String::from_utf8_lossy(a)
                );
            }
        }
    }
}

#[test]
fn derivations_are_independent() {
    let f = Fixture::new();
    let other = ObjectId([9; 16]);
    let outputs = [
        *f.keys.access_token().expose_secret(),
        *f.keys.manifest_key(&f.object_id).expose_secret(),
        *f.keys.manifest_key(&other).expose_secret(),
        *f.keys.thumb_key(&f.object_id, 0).expose_secret(),
        *f.keys.thumb_key(&f.object_id, 1).expose_secret(),
        *f.keys.thumb_key(&other, 0).expose_secret(),
        *ShareKeys::new(&f.secret, ShareId([1; 16])).access_token().expose_secret(),
    ];
    for (i, a) in outputs.iter().enumerate() {
        for b in &outputs[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert_eq!(f.keys.access_token().hash(), sha256(&[f.keys.access_token().expose_secret()]));
    assert_eq!(f.signing.share_id(), ShareId::for_public_key(&f.signing.public_key()));
}

#[test]
fn signature_is_strict() {
    let f = Fixture::new();
    let json = b"{}";
    let id = f.signing.share_id();
    let pk = f.signing.public_key();
    let sig = f.signing.sign_manifest(&f.object_id, json);
    verify_manifest_signature(&id, &f.object_id, &pk, &sig, json).unwrap();
    // Another object id, another JSON, another share id: refused.
    assert_eq!(
        verify_manifest_signature(&id, &ObjectId([0; 16]), &pk, &sig, json),
        Err(ShareError::BadSignature)
    );
    assert_eq!(
        verify_manifest_signature(&id, &f.object_id, &pk, &sig, b"[]"),
        Err(ShareError::BadSignature)
    );
    assert_eq!(
        verify_manifest_signature(&ShareId([0; 16]), &f.object_id, &pk, &sig, json),
        Err(ShareError::ShareIdMismatch)
    );
    // Non-canonical S (S + L).
    let mut s_plus_l = sig;
    super::vectors::add_l(&mut s_plus_l[32..]);
    assert_eq!(
        verify_manifest_signature(&id, &f.object_id, &pk, &s_plus_l, json),
        Err(ShareError::BadSignature)
    );
    // Small-order and non-canonical public keys, with a share id that matches them.
    for weak in super::vectors::weak_public_keys() {
        let id = ShareId::for_public_key(&weak);
        assert_eq!(
            verify_manifest_signature(&id, &f.object_id, &weak, &sig, json),
            Err(ShareError::WeakPublicKey)
        );
    }
}

// --- Manifest -------------------------------------------------------------------------------

#[test]
fn manifest_round_trip() {
    let f = Fixture::new();
    for m in [photos_manifest(&f), folder_manifest(&f), single_file_manifest(&f)] {
        let sealed = seal_manifest(&f.signing, &f.secret, &f.name(), &m, &mut rng("salt")).unwrap();
        assert_eq!(sealed.bytes.len() % 4096, 4164 % 4096);
        let opened = open(&f, &sealed.bytes).unwrap();
        assert_eq!(opened.json.as_slice(), sealed.json.as_bytes());
        assert_eq!(opened.public_key, f.signing.public_key());
        assert_eq!(opened.manifest.items, m.items);
        assert_eq!(opened.manifest.to_json().unwrap(), *sealed.json);
        // Streaming in small pieces gives the same result.
        let mut reader = ManifestReader::new(&f.keys, f.name());
        for piece in sealed.bytes.chunks(1000) {
            reader.push(piece).unwrap();
        }
        assert_eq!(reader.finish().unwrap().json, opened.json);
    }
}

#[test]
fn every_manifest_refusal_vector_is_refused() {
    let f = Fixture::new();
    for case in manifest_refusals(&f) {
        let link = Link::parse(&case.link).unwrap();
        let mut bytes = case.ciphertext.clone();
        if let Some(n) = case.extend_to {
            bytes.resize(usize::try_from(n).unwrap(), 0);
        }
        let got = open_manifest(&link.keys(), case.name, &bytes).map(|_| ()).expect_err(case.case);
        assert_eq!(got.name(), case.error, "{}: {got:?}", case.case);
    }
}

#[test]
fn every_ciphertext_byte_is_authenticated() {
    let f = Fixture::new();
    let sealed =
        seal_manifest(&f.signing, &f.secret, &f.name(), &photos_manifest(&f), &mut rng("s"))
            .unwrap();
    for i in 0..sealed.bytes.len() {
        let mut bad = sealed.bytes.clone();
        bad[i] ^= 0x01;
        assert!(open(&f, &bad).is_err(), "byte {i}");
    }
    assert!(open(&f, &sealed.bytes[..sealed.bytes.len() - 1]).is_err());
    let mut longer = sealed.bytes.clone();
    longer.push(0);
    assert!(matches!(open(&f, &longer), Err(ShareError::Format(_))));
    assert!(open(&f, &[]).is_err());
}

#[test]
fn a_link_holder_cannot_forge_any_signed_byte() {
    // Someone with the link knows the manifest key and can re-encrypt any plaintext; every
    // change to signature, public key or JSON must still be refused.
    let f = Fixture::new();
    let json = photos_manifest(&f).to_json().unwrap();
    let plaintext = manifest_plaintext(&f.signing, &f.object_id, json.as_bytes()).unwrap();
    let signed_len = 96 + json.len();
    for i in (0..signed_len).step_by(7).chain([0, 63, 64, 95, 96, signed_len - 1]) {
        let mut bad = plaintext.clone();
        bad[i] ^= 0x20;
        let got = open_plaintext(&f.keys.share_id().clone(), &f.name(), &bad).unwrap_err();
        assert!(
            matches!(
                got,
                ShareError::BadSignature | ShareError::ShareIdMismatch | ShareError::WeakPublicKey
            ),
            "byte {i}: {got:?}"
        );
    }
}

#[test]
fn wrong_secret_or_id_cannot_open() {
    let f = Fixture::new();
    let sealed =
        seal_manifest(&f.signing, &f.secret, &f.name(), &photos_manifest(&f), &mut rng("s"))
            .unwrap();
    let wrong_secret = ShareKeys::new(&ShareSecret::from_bytes([7; 32]), f.signing.share_id());
    assert!(matches!(
        open_manifest(&wrong_secret, f.name(), &sealed.bytes),
        Err(ShareError::Format(_))
    ));
    let wrong_id = ShareKeys::new(&f.secret, ShareId([7; 16]));
    assert!(open_manifest(&wrong_id, f.name(), &sealed.bytes).is_err());
    let wrong_name = ManifestName::first(ObjectId([7; 16]));
    assert!(open_manifest(&f.keys, wrong_name, &sealed.bytes).is_err());
    // Label confusion: the thumbnail key of item 0 as the manifest key.
    let confused = crate::manifest::encrypt_manifest_plaintext(
        &f.keys,
        &f.object_id,
        &manifest_plaintext(&f.signing, &f.object_id, b"{}").unwrap(),
        &mut rng("s"),
    )
    .unwrap();
    let thumb_key = f.keys.thumb_key(&f.object_id, 0);
    let mut dec = tcore_format::content::StreamDecryptor::new(thumb_key, FileId(f.object_id.0));
    assert!(dec.update(&confused).is_err() || dec.finish().is_err());
}

#[test]
fn padding_is_minimal_and_checked() {
    let f = Fixture::new();
    for json_len in [1usize, 2, 4096 - 98, 4096 - 97, 4096 - 96, 8192 - 97, 100_000] {
        let json = vec![b' '; json_len];
        let p = manifest_plaintext(&f.signing, &f.object_id, &json).unwrap();
        assert_eq!(p.len() % 4096, 0);
        assert!(p.len() - (97 + json_len) < 4096, "len {json_len}");
        assert_eq!(unpad(&p).unwrap().len(), 96 + json_len);
    }
    let too_big = vec![b' '; 4 * 1024 * 1024];
    assert!(matches!(
        manifest_plaintext(&f.signing, &f.object_id, &too_big),
        Err(ShareError::TooLarge { .. })
    ));
    assert!(unpad(&[0u8; 4096]).is_err());
    let mut no_marker = vec![1u8; 4096];
    no_marker[4095] = 0;
    assert!(unpad(&no_marker).is_err());
    let mut short = vec![0u8; 4096];
    short[96] = 0x80;
    assert!(unpad(&short).is_err());
    let mut ok = vec![1u8; 4096];
    ok[97] = 0x80;
    ok[98..].fill(0);
    assert_eq!(unpad(&ok).unwrap().len(), 97);
}

#[test]
fn reader_stops_at_the_limit() {
    let f = Fixture::new();
    let sealed =
        seal_manifest(&f.signing, &f.secret, &f.name(), &photos_manifest(&f), &mut rng("s"))
            .unwrap();
    let mut reader = ManifestReader::new(&f.keys, f.name());
    reader.push(&sealed.bytes).unwrap();
    let rest = vec![0u8; usize::try_from(MAX_CIPHERTEXT).unwrap() - sealed.bytes.len() + 1];
    assert!(matches!(reader.push(&rest), Err(ShareError::TooLarge { .. })));
    // A failed reader refuses everything afterwards.
    assert!(reader.push(&[]).is_err());
    assert!(reader.finish().is_err());
    // Other content parameters for the manifest object.
    // A manifest header with a block size that is not a power of two.
    let mut header = sealed.bytes.clone();
    header[11] = 0x10;
    assert!(open(&f, &header).is_err());
}

#[test]
fn manifest_writer_refuses_mismatches() {
    let f = Fixture::new();
    let mut m = photos_manifest(&f);
    m.rev = 2;
    assert!(seal_manifest(&f.signing, &f.secret, &f.name(), &m, &mut rng("s")).is_err());
    let mut m = photos_manifest(&f);
    m.share_id = ShareId([0; 16]);
    assert!(seal_manifest(&f.signing, &f.secret, &f.name(), &m, &mut rng("s")).is_err());
    let mut m = photos_manifest(&f);
    m.items.push(Item::new(ItemType::Unknown("panorama".into())));
    assert!(m.to_json().is_err());
}

#[test]
fn manifest_limits() {
    let f = Fixture::new();
    let (o, e) = fake_entry("x", Role::Rendition, 10, "image/jpeg");
    let mut item = Item::new(ItemType::Photo);
    item.web = Some(o);
    let mut m = Manifest {
        share_id: f.signing.share_id(),
        rev: 1,
        kind: Kind::Photos,
        title: Some("t".repeat(200)),
        created: 0,
        items: vec![item.clone(); 1000],
        objects: [(o, e)].into_iter().collect(),
    };
    m.validate().unwrap();
    m.title = Some("t".repeat(201));
    assert!(m.validate().is_err());
    m.title = None;
    m.items.push(item.clone());
    assert!(m.validate().is_err());
    m.items.truncate(1);
    m.items[0].taken = Some("2026-13-01T00:00:00".into());
    assert!(m.validate().is_err());
    m.items[0].taken = Some("2026-12-01 00:00:00".into());
    assert!(m.validate().is_err());
    m.items[0].taken = None;
    m.items[0].name = Some("IMG_0001.HEIC".into());
    assert!(m.validate().is_err(), "a photo name needs an original");
    m.items[0].name = None;
    m.objects.values_mut().next().unwrap().mime = "image/JPEG".into();
    assert!(m.validate().is_err());
    m.objects.values_mut().next().unwrap().mime = "image/jpeg; q=1".into();
    assert!(m.validate().is_err());
    m.objects.values_mut().next().unwrap().mime = "image/jpeg".into();
    m.objects
        .values_mut()
        .next()
        .unwrap()
        .segments
        .push(SegmentPin { sha256: [0; 32], salt: [0; 32] });
    assert!(m.validate().is_err(), "segment count must follow the size");
}

// --- Objects --------------------------------------------------------------------------------

#[test]
fn object_segments_verify_and_decrypt() {
    let o = small_object();
    assert_eq!(o.segments.len(), 2);
    let mut plain = Vec::new();
    for (k, seg) in o.segments.iter().enumerate() {
        plain.extend_from_slice(&o.entry.decrypt_segment(k as u32, seg).unwrap());
    }
    assert_eq!(plain, o.plaintext);
    // Truncated, extended, swapped, flipped.
    let s0 = &o.segments[0];
    assert!(matches!(
        o.entry.verify_segment(0, &s0[..s0.len() - 1]),
        Err(ShareError::HashMismatch { .. })
    ));
    let mut longer = s0.clone();
    longer.push(0);
    assert!(matches!(o.entry.verify_segment(0, &longer), Err(ShareError::HashMismatch { .. })));
    assert!(o.entry.verify_segment(1, s0).is_err());
    let mut flipped = s0.clone();
    flipped[60] ^= 1;
    assert_eq!(
        o.entry.verify_segment(0, &flipped).unwrap_err(),
        ShareError::HashMismatch { what: "segment" }
    );
    assert!(o.entry.verify_segment(2, s0).is_err());
}

#[test]
fn segment_with_another_salt_is_refused() {
    let o = small_object();
    // Same key, file id and plaintext, but encrypted again with a fresh salt: authentic under
    // the file key, yet not the pinned segment.
    let other =
        encrypt_object("small", &o.plaintext, o.entry.params, Role::Rendition, "image/jpeg");
    let reencrypted = {
        let mut enc = tcore_format::content::StreamEncryptor::new(
            o.entry.key.clone(),
            o.entry.file_id,
            o.entry.params,
        );
        let mut r = rng("another salt");
        let mut chunks = enc.update(&o.plaintext, &mut r).unwrap();
        chunks.extend(enc.finish(&mut r).unwrap());
        chunks.into_iter().filter(|c| c.segment == 1).flat_map(|c| c.bytes).collect::<Vec<u8>>()
    };
    assert_eq!(other.segments, o.segments, "deterministic fixture");
    assert_eq!(
        o.entry.check_segment_header(1, &reencrypted).unwrap_err(),
        ShareError::SegmentMismatch { what: "salt" }
    );
    let block = &reencrypted[52..52 + 16 + 16];
    assert!(o.entry.decrypt_block(1, &reencrypted[..52], 0, block).is_err());
    // The header of segment 0 offered for segment 1.
    assert_eq!(
        o.entry.check_segment_header(1, &o.segments[0]).unwrap_err(),
        ShareError::SegmentMismatch { what: "segment index" }
    );
    let mut wrong_params = o.segments[0][..52].to_vec();
    wrong_params[15] = 8; // segment_blocks 8
    assert!(matches!(
        o.entry.check_segment_header(0, &wrong_params),
        Err(ShareError::SegmentMismatch { .. })
    ));
    let _ = SegmentHeader::decode(&o.segments[0]).unwrap();
}

#[test]
fn range_plan_decrypts_exact_ranges() {
    let o = small_object();
    for (start, end) in [(0u64, 100u64), (0, 1), (15, 17), (63, 65), (64, 64), (99, 100), (37, 90)]
    {
        let plan = o.entry.range_plan(start, end).unwrap();
        let mut got = Vec::new();
        for r in &plan {
            let seg = &o.segments[r.segment as usize];
            let ct = &seg[r.ciphertext.start as usize..r.ciphertext.end as usize];
            let block = o.entry.decrypt_block(r.segment, &seg[..52], r.block, ct).unwrap();
            got.extend_from_slice(&block[r.skip as usize..(r.skip + r.take) as usize]);
        }
        assert_eq!(got, o.plaintext[start as usize..end as usize], "{start}..{end}");
    }
    assert!(o.entry.range_plan(0, 101).is_err());
    assert!(o.entry.range_plan(5, 4).is_err());
    let layout = ContentParams::V1.layout(0).unwrap();
    assert!(range_plan(&layout, 0, 0).unwrap().is_empty());
}

#[test]
fn object_entry_json_round_trip() {
    let o = small_object();
    let m = photos_manifest(&Fixture::new());
    let json = m.to_json().unwrap();
    let root = crate::json::parse(json.as_bytes(), 8).unwrap();
    let entry_json = root.get("objects").unwrap().get(&o.id.to_hex()).unwrap();
    let entry = crate::manifest::parse_entry(entry_json).unwrap();
    assert_eq!(entry.segments, o.entry.segments);
    assert!(entry.key.ct_eq(&o.entry.key));
}

// --- Thumbnails -----------------------------------------------------------------------------

#[test]
fn thumbnails_open_only_for_their_item() {
    let f = Fixture::new();
    let (pack, appends, jpegs) = thumb_pack(&f);
    assert_eq!(&pack[..8], &tcore_format::pack::pack_header());
    for (i, a) in appends.iter().enumerate() {
        let entry =
            &pack[a.thumb.offset as usize..a.thumb.offset as usize + a.thumb.length as usize];
        let plain = open_thumb(&f.keys, &f.object_id, i as u32, &a.thumb, entry).unwrap();
        assert_eq!(*plain, jpegs[i]);
    }
    let t0 = appends[0].thumb;
    let e0 = &pack[t0.offset as usize..(t0.offset + u64::from(t0.length)) as usize];
    // Entry 0 opened as item 1 (hash matches, key does not).
    assert!(matches!(open_thumb(&f.keys, &f.object_id, 1, &t0, e0), Err(ShareError::Format(_))));
    // Another manifest object id.
    assert!(open_thumb(&f.keys, &ObjectId([1; 16]), 0, &t0, e0).is_err());
    // Hash differs.
    let mut t = t0;
    t.sha256[0] ^= 1;
    assert_eq!(
        open_thumb(&f.keys, &f.object_id, 0, &t, e0).unwrap_err(),
        ShareError::HashMismatch { what: "thumbnail entry" }
    );
    assert!(open_thumb(&f.keys, &f.object_id, 0, &t0, &e0[1..]).is_err());
    let mut packer = ThumbPacker::new(&f.keys, f.object_id);
    assert!(packer.add(0, &[], &mut rng("x")).is_err());
    assert!(packer.add(0, &vec![0; 256 * 1024 + 1], &mut rng("x")).is_err());
    assert!(packer.add(0, &vec![0; 256 * 1024], &mut rng("x")).is_ok());
}

#[test]
fn packs_close_at_32_mib() {
    let f = Fixture::new();
    let mut packer = ThumbPacker::new(&f.keys, f.object_id);
    let jpeg = vec![0u8; 256 * 1024];
    let mut last = 0;
    for i in 0..140u32 {
        let a = packer.add(i, &jpeg, &mut rng("x")).unwrap();
        if a.pack != last {
            assert_eq!(a.thumb.offset, 8);
            assert_eq!(&a.bytes[..8], &tcore_format::pack::pack_header());
            last = a.pack;
        }
    }
    assert_eq!(last, 1);
}

// --- Record ---------------------------------------------------------------------------------

pub(crate) fn sample_record(f: &Fixture) -> ShareRecord {
    ShareRecord {
        secret: f.secret.clone(),
        signing: ShareSigningKey::from_seed(*f.signing.expose_seed()),
        kind: Kind::Photos,
        originals: true,
        created: 1_765_500_000,
        requested_expiry: 1_768_092_000,
        manifest_object_id: f.object_id,
        title: "Summer 2026".into(),
        refs: (0..3u8).map(|i| ItemRef { ref_type: REF_PHOTO_ASSET, id: [i; 16] }).collect(),
    }
}

#[test]
fn record_round_trip_and_refusals() {
    let f = Fixture::new();
    let r = sample_record(&f);
    let id = f.signing.share_id();
    let plain = r.encode().unwrap();
    let back = ShareRecord::decode(&plain, &id).unwrap();
    assert_eq!(back.encode().unwrap(), plain);
    let bad = |mutate: &dyn Fn(&mut Vec<u8>)| {
        let mut p = plain.to_vec();
        mutate(&mut p);
        ShareRecord::decode(&p, &id).unwrap_err()
    };
    assert_eq!(bad(&|p| p[0] = 2), ShareError::NewerVersion);
    assert!(matches!(bad(&|p| p[65] = 3), ShareError::Invalid { .. }));
    assert!(matches!(bad(&|p| p[66] = 0x02), ShareError::Invalid { .. }));
    assert!(matches!(bad(&|p| p.push(0)), ShareError::Invalid { .. }));
    assert!(matches!(
        bad(&|p| {
            p.pop();
        }),
        ShareError::Invalid { .. }
    ));
    assert!(matches!(bad(&|p| p[101] = 0xff), ShareError::Invalid { .. }), "title UTF-8");
    assert!(matches!(
        bad(&|p| {
            p[99] = 0;
            p[100] = 201;
        }),
        ShareError::Invalid { .. }
    ));
    assert_eq!(bad(&|p| p[33] ^= 1), ShareError::ShareIdMismatch);
    assert!(ShareRecord::decode(&plain, &ShareId([0; 16])).is_err());
    let mut big = sample_record(&f);
    big.refs = vec![ItemRef { ref_type: 1, id: [0; 16] }; 1001];
    assert!(big.encode().is_err());
    big.refs.truncate(1000);
    big.title = "t".repeat(200);
    let mk = MasterKey::from_bytes([3; 32]).metadata_key();
    let account = AccountId([4; 16]);
    let sealed = big.seal(&mk, &account, 1, &mut rng("n")).unwrap();
    assert!(sealed.len() <= 32 * 1024);
    let opened = ShareRecord::open(&mk, &account, &id, 1, &sealed).unwrap();
    assert_eq!(opened.refs.len(), 1000);
    assert!(ShareRecord::open(&mk, &account, &id, 2, &sealed).is_err());
    assert!(ShareRecord::open(&mk, &account, &ShareId([0; 16]), 1, &sealed).is_err());
    assert!(ShareRecord::open(&mk, &AccountId([5; 16]), &id, 1, &sealed).is_err());
    assert!(format!("{opened:?}").find(f.secret.to_fragment().as_str()).is_none());
}
// SPDX-License-Identifier: Apache-2.0
