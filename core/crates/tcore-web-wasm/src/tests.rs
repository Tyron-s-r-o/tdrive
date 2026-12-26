// SPDX-License-Identifier: Apache-2.0
//! Native tests of the module's operations over a library written by the native crates.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    reason = "test fixtures with small, known sizes"
)]

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_format::content::{ContentParams, HEADER_LEN};
use tcore_meta::NodeId;
use tcore_meta::photo::kind;
use tcore_meta::sealed::id_hex;

use crate::api::{self, State, variant};
use crate::passkey;
use crate::testkit::Builder;

const PRF: [u8; 32] = [0x42; 32];
const CRED: &[u8] = b"credential-id-1";

fn text(s: &State) -> String {
    String::from_utf8(s.result().to_vec()).unwrap()
}

fn unlocked(b: &Builder) -> State {
    let mut rng = DeterministicRandom::new(b"wrap");
    let blob = passkey::wrap(&b.mk, &PRF, CRED, &b.account, &mut rng).unwrap();
    let mut s = State::new();
    let pk = b.mk.identity().public_key();
    assert_eq!(s.passkey_unwrap(&blob, &PRF, CRED, b.account.as_bytes(), pk.as_bytes()), 0);
    s
}

fn plain(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn passkey_wrap_round_trip_and_refusals() {
    let b = Builder::new(b"pk");
    let mut rng = DeterministicRandom::new(b"r");
    let blob = passkey::wrap(&b.mk, &PRF, CRED, &b.account, &mut rng).unwrap();
    assert_eq!(blob.len(), passkey::BLOB_LEN);
    let pk = b.mk.identity().public_key();
    let mk = passkey::unwrap(&blob, &PRF, CRED, &b.account, &pk).unwrap();
    assert!(mk.ct_eq(&b.mk));
    // Wrong PRF, credential, account, tampered byte, foreign identity.
    assert_eq!(
        passkey::unwrap(&blob, &[1; 32], CRED, &b.account, &pk).unwrap_err(),
        passkey::PasskeyError::Authentication
    );
    assert_eq!(
        passkey::unwrap(&blob, &PRF, b"other", &b.account, &pk).unwrap_err(),
        passkey::PasskeyError::Authentication
    );
    let other = Builder::new(b"other");
    assert_eq!(
        passkey::unwrap(&blob, &PRF, CRED, &other.account, &pk).unwrap_err(),
        passkey::PasskeyError::Authentication
    );
    let mut t = blob.clone();
    t[40] ^= 1;
    assert_eq!(
        passkey::unwrap(&t, &PRF, CRED, &b.account, &pk).unwrap_err(),
        passkey::PasskeyError::Authentication
    );
    let foreign = other.mk.identity().public_key();
    assert_eq!(
        passkey::unwrap(&blob, &PRF, CRED, &b.account, &foreign).unwrap_err(),
        passkey::PasskeyError::IdentityMismatch
    );
    // Through the API: wrap needs entropy and an unlocked state.
    let mut s = unlocked(&b);
    assert_eq!(s.passkey_wrap(&PRF, CRED), api::RANDOM);
    let mut e = [0u8; 64];
    rng.fill(&mut e).unwrap();
    assert_eq!(s.entropy_add(&e), 0);
    assert_eq!(s.passkey_wrap(&PRF, CRED), passkey::BLOB_LEN as i32);
    s.lock();
    assert_eq!(s.passkey_wrap(&PRF, CRED), api::LOCKED);
}

#[test]
fn snapshot_plus_ops_list_and_decrypt() {
    let mut b = Builder::new(b"lib");
    let docs = b.folder(NodeId::ROOT, "Docs");
    let small = plain(1000, 1);
    let packed = b.file(docs, "note.txt", &small, ContentParams::V1, true);
    let big = plain(5000, 2);
    // 64-byte blocks, 16 blocks per segment: 5 segments, many blocks.
    let params = ContentParams::new(64, 16).unwrap();
    let seg = b.file(docs, "movie.mp4", &big, params, false);
    let (snap_name, snap) = b.snapshot();
    let snap_seq = b.seq();
    // After the snapshot: a rename, a new file, a thumbnail, a trashed file.
    b.push(tcore_meta::TreeOp::Rename { node: docs, name: "Documents".into() }, 5);
    let later = b.file(NodeId::ROOT, "later.bin", &plain(10, 3), ContentParams::V1, true);
    let head = b.tree.nodes[&later].head.unwrap();
    b.thumb(later, head, b"JPEGDATA");
    let gone = b.file(NodeId::ROOT, "gone.txt", b"x", ContentParams::V1, true);
    b.push(tcore_meta::TreeOp::Trash { node: gone }, 6);

    let mut s = unlocked(&b);
    assert!(s.snapshot_load(snap_name.as_bytes(), &snap) > 0, "{}", {
        s.last_error();
        text(&s)
    });
    assert!(text(&s).contains(&format!("\"seq\":{snap_seq}")));
    assert!(s.ops_apply(&b.frame(snap_seq)) > 0);
    assert!(text(&s).contains(&format!("\"seq\":{}", b.seq())));
    // The tree equals the one the native engine computed.
    assert_eq!(s_tree_nodes(&mut s), b.tree.nodes.len());

    assert!(s.list_folder(b"") > 0);
    let root = text(&s);
    assert!(root.starts_with(r#"[{"id":""#), "{root}");
    assert!(
        root.contains("\"name\":\"Documents\"") && root.contains("\"name\":\"later.bin\""),
        "{root}"
    );
    assert!(!root.contains("gone.txt"), "trashed files are hidden");
    assert!(root.contains("\"hasThumb\":true"));

    // Packed file.
    let h = s.plan_open(id_hex(&packed.0).as_bytes(), variant::ORIGINAL);
    assert!(h > 0);
    let plan = text(&s);
    assert!(
        plan.contains("\"kind\":\"packed\"") && plan.contains("\"mime\":\"text/plain\""),
        "{plan}"
    );
    let (pack_name, entry) = packed_entry(&b, &plan);
    let _ = pack_name;
    assert!(s.entry_open(h, &entry) > 0);
    assert_eq!(s.result(), &small[..]);

    // Segmented file: whole segments and random access.
    let h = s.plan_open(id_hex(&seg.0).as_bytes(), variant::ORIGINAL);
    assert!(h > 0);
    let plan = text(&s);
    let seg_names = names(&plan);
    assert_eq!(seg_names.len(), 5, "{plan}");
    let mut whole = Vec::new();
    for (k, n) in seg_names.iter().enumerate() {
        let blob = &b.objects[&("blobs".to_string(), n.clone())];
        assert!(s.segment_open(h, k as i32, blob) >= 0);
        whole.extend_from_slice(s.result());
        let mut bad = blob.clone();
        bad[HEADER_LEN + 3] ^= 1;
        assert_eq!(s.segment_open(h, k as i32, &bad), api::HASH);
    }
    assert_eq!(whole, big);
    // Range 1000..1300 block by block.
    assert!(s.range_plan(h, 1000.0, 1300.0) > 0);
    let reads = text(&s);
    let mut got = Vec::new();
    for r in reads.trim_matches(['[', ']']).split("},{") {
        let num = |k: &str| -> u64 {
            let i = r.find(&format!("\"{k}\":")).unwrap() + k.len() + 3;
            r[i..].split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap()
        };
        let (k, blk) = (num("segment") as usize, num("block") as i32);
        let blob = &b.objects[&("blobs".to_string(), seg_names[k].clone())];
        let ct = &blob[num("ciphertext_start") as usize..num("ciphertext_end") as usize];
        assert!(s.block_decrypt(h, k as i32, &blob[..HEADER_LEN], blk, ct) >= 0);
        let p = s.result().to_vec();
        got.extend_from_slice(&p[num("skip") as usize..(num("skip") + num("take")) as usize]);
        // A header of another segment is refused.
        let other =
            &b.objects[&("blobs".to_string(), seg_names[(k + 1) % seg_names.len()].clone())];
        assert_eq!(s.block_decrypt(h, k as i32, &other[..HEADER_LEN], blk, ct), api::FORMAT);
    }
    assert_eq!(got, big[1000..1300]);

    // Export to another instance (the Service Worker's) without the master key.
    assert!(s.source_export(h) > 0);
    let entry = s.result().to_vec();
    let mut sw = State::new();
    let h2 = sw.source_import(&entry);
    assert!(h2 > 0);
    let blob0 = &b.objects[&("blobs".to_string(), seg_names[0].clone())];
    assert!(sw.segment_open(h2, 0, blob0) > 0);
    assert_eq!(sw.result(), &big[..sw.result().len()]);

    // Thumbnail.
    let h = s.plan_open(id_hex(&later.0).as_bytes(), variant::THUMB);
    assert!(h > 0);
    let plan = text(&s);
    let tn = names(&plan);
    let blob = &b.objects[&("thumbs".to_string(), tn[0].clone())];
    assert!(s.entry_open(h, blob) > 0);
    assert_eq!(s.result(), b"JPEGDATA");

    // Lock wipes everything.
    s.lock();
    assert_eq!(s.list_folder(b""), api::NO_LIBRARY);
    assert_eq!(s.snapshot_load(b"", b""), api::LOCKED);
}

#[test]
fn tampered_or_reordered_ops_fail_closed() {
    let mut b = Builder::new(b"tamper");
    let f = b.folder(NodeId::ROOT, "A");
    b.folder(f, "B");
    b.folder(f, "C");
    let mut s = unlocked(&b);
    assert!(s.snapshot_load(b"", b"") > 0);
    // Tamper op 2's payload.
    let mut ops = b.ops.clone();
    let n = ops[1].payload.len();
    ops[1].payload[n - 1] ^= 1;
    let mut frame = Vec::new();
    for o in &ops {
        frame.extend_from_slice(&o.seq.to_be_bytes());
        frame.extend_from_slice(o.device.as_bytes());
        frame.extend_from_slice(o.op_id.as_bytes());
        frame.extend_from_slice(&(o.payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&o.payload);
    }
    assert_eq!(s.ops_apply(&frame), api::VERIFY);
    assert!(s.library_status() > 0);
    assert!(text(&s).contains("\"seq\":1"), "stops after the last verified op");
    // A gap is refused too.
    let mut s2 = unlocked(&b);
    s2.snapshot_load(b"", b"");
    let tail = b.frame(1);
    assert_eq!(s2.ops_apply(&tail), api::VERIFY);
    // The honest log applies; applying it again changes nothing.
    assert!(s2.ops_apply(&b.frame(0)) > 0);
    assert!(s2.ops_apply(&b.frame(0)) > 0);
    assert!(text(&s2).contains("\"seq\":3") && text(&s2).contains("\"applied\":0"));
    // A snapshot of another account does not open.
    let mut other = Builder::new(b"x");
    other.folder(NodeId::ROOT, "Z");
    let (name, bytes) = other.snapshot();
    assert_eq!(s2.snapshot_load(name.as_bytes(), &bytes), api::VERIFY);
}

#[test]
fn photo_timeline_and_variants() {
    let mut b = Builder::new(b"photos");
    let (a1, r1, v1) = b.photo(1_000, kind::PHOTO, &plain(2000, 9), true);
    let (a2, _, _) = b.photo(3_000, kind::VIDEO, &plain(300, 8), true);
    let (a3, _, _) = b.photo(2_000, kind::PHOTO | kind::LIVE, &plain(100, 7), true);
    b.thumb(r1, v1, b"T1");
    b.push(
        tcore_meta::TreeOp::SetMeta { node: a3, key: "p.hidden".into(), value: Some(vec![1]) },
        1,
    );
    let mut s = unlocked(&b);
    s.snapshot_load(b"", b"");
    assert!(s.ops_apply(&b.frame(0)) > 0);
    assert!(s.photos(0.0, 10) > 0);
    let page = text(&s);
    let p2 = page.find(&id_hex(&a2.0)).unwrap();
    let p1 = page.find(&id_hex(&a1.0)).unwrap();
    assert!(p2 < p1, "newest first: {page}");
    assert!(!page.contains(&id_hex(&a3.0)), "hidden assets are not in the timeline");
    assert!(
        page.contains("\"kind\":\"video\"")
            && page.contains("\"total\":2")
            && page.contains("\"next\":null")
    );
    assert!(s.photos(0.0, 1) > 0);
    assert!(text(&s).contains("\"next\":1"));
    // The drive root hides the library.
    s.list_folder(b"");
    assert_eq!(text(&s), "[]");
    // Variants of an asset.
    assert!(s.plan_open(id_hex(&a1.0).as_bytes(), variant::THUMB) > 0);
    assert!(s.plan_open(id_hex(&a1.0).as_bytes(), variant::PREVIEW) > 0);
    assert!(text(&s).contains("\"mime\":\"image/jpeg\""));
    assert_eq!(s.plan_open(id_hex(&a1.0).as_bytes(), variant::LIVE), api::NOT_FOUND);
    assert!(s.item_info(id_hex(&a1.0).as_bytes()) > 0);
    assert!(text(&s).contains("\"kind\":\"asset\"") && text(&s).contains("\"role\":1"));
}

#[test]
fn pairing_keys_and_qr() {
    let mut s = State::new();
    assert_eq!(s.pairing_keys(), api::RANDOM);
    s.entropy_add(&[7; 64]);
    assert_eq!(s.pairing_keys(), 32);
    assert_eq!(
        s.pairing_qr(&[1; 16], b"https://drive.example.com", b"Chrome on Mac"),
        s.result().len() as i32
    );
    let qr = text(&s);
    assert!(qr.starts_with("TDPAIR1.AQEBAQEBAQEBAQEBAQEBAQ."), "{qr}");
    assert_eq!(qr.split('.').count(), 6);
    assert_eq!(s.pairing_qr(&[1; 16], b"https://Drive.example.com", b""), api::BAD_ARGUMENT);
    // The QR the phone parses (tcore-api's strict reader) carries this key and origin.
    let parsed = tcore_api::pairing::PairingPayload::parse(&qr, false).unwrap();
    assert_eq!(parsed.server_origin, "https://drive.example.com");
    assert_eq!(parsed.tv_name, "Chrome on Mac");
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The pairing section of `docs/format/test-vectors/v1.json`: the browser derives the
/// phone's code and opens the phone's grant to the vector's master key.
#[test]
fn pairing_with_the_16_04_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../docs/format/test-vectors/v1.json")).unwrap();
    let p = &v["pairing"];
    let h = |k: &str| unhex(p[k].as_str().unwrap());
    let origin = p["server_origin"].as_str().unwrap();
    let account = unhex(p["grant_plaintext"]["account_id"].as_str().unwrap());
    let mut s = State::new();
    // The pool hands out its last bytes first: the TV key is drawn before the pairing secret.
    let mut e = h("pairing_secret");
    e.extend(h("tv_secret"));
    s.entropy_add(&e);
    assert_eq!(s.pairing_keys(), 32);
    assert_eq!(s.result(), &h("tv_public")[..]);
    assert_eq!(s.pairing_code(&h("hello_nonce"), b""), api::BAD_ARGUMENT, "QR first");
    assert!(s.pairing_qr(&h("link_id"), origin.as_bytes(), b"Web") > 0);
    assert_eq!(s.pairing_code(&h("hello_nonce"), b""), 6);
    assert_eq!(text(&s), p["code"].as_str().unwrap());
    assert_eq!(s.pairing_code(&h("hello_nonce"), origin.as_bytes()), 6);
    assert_eq!(s.pairing_code(&h("hello_nonce"), b"https://other.example.com"), api::BAD_ARGUMENT);
    // Grant: tampered, foreign account, foreign identity, then the real one.
    let grant = h("grant");
    let mut bad = grant.clone();
    bad[100] ^= 1;
    assert_eq!(s.pairing_finish(&bad, &account, &h("identity_public")), api::AUTHENTICATION);
    assert_eq!(s.pairing_finish(&grant, &[9; 16], &h("identity_public")), api::AUTHENTICATION);
    assert_eq!(s.pairing_finish(&grant, &account, &[9; 32]), api::IDENTITY);
    assert_eq!(s.unlocked(), 0);
    assert!(s.pairing_finish(&grant, &account, &h("identity_public")) > 0);
    let json = text(&s);
    assert!(
        json.contains("\"opHead\":1234567") && json.contains("\"email\":\"owner@example.com\""),
        "{json}"
    );
    assert_eq!(s.unlocked(), 1);
    // The pairing secrets are gone; the master key works (a passkey can be wrapped).
    assert_eq!(s.pairing_code(&h("hello_nonce"), b""), api::BAD_ARGUMENT);
    s.entropy_add(&[3; 64]);
    assert_eq!(s.passkey_wrap(&PRF, CRED), passkey::BLOB_LEN as i32);
}

fn s_tree_nodes(s: &mut State) -> usize {
    assert!(s.library_status() > 0);
    let json = text(s);
    json.split("\"nodes\":")
        .nth(1)
        .unwrap()
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn names(plan: &str) -> Vec<String> {
    plan.split("\"name\":\"")
        .skip(1)
        .filter_map(|p| p.split('"').next())
        .filter(|n| n.len() == 32)
        .map(str::to_owned)
        .collect()
}

fn packed_entry(b: &Builder, plan: &str) -> (String, Vec<u8>) {
    let name = names(plan)[0].clone();
    let num = |k: &str| -> usize {
        let i = plan.find(&format!("\"{k}\":")).unwrap() + k.len() + 3;
        plan[i..].split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap()
    };
    let blob = &b.objects[&("packs".to_string(), name.clone())];
    (name, blob[num("offset")..num("offset") + num("length")].to_vec())
}

#[test]
fn albums_hidden_from_the_library_leave_the_timeline() {
    use tcore_meta::TreeOp;
    use tcore_meta::photo::{ALBUMS_NAME, ALBUMS_ROOT, LIBRARY_ROOT, member_key};
    let mut b = Builder::new(b"albumhide");
    let (a1, _, _) = b.photo(1_000, kind::PHOTO, &plain(200, 1), true);
    let (a2, _, _) = b.photo(2_000, kind::PHOTO, &plain(200, 2), true);
    b.push(
        TreeOp::CreateFolder { node: ALBUMS_ROOT, parent: LIBRARY_ROOT, name: ALBUMS_NAME.into() },
        1,
    );
    let album = NodeId(b.id());
    b.push(TreeOp::CreateFolder { node: album, parent: ALBUMS_ROOT, name: id_hex(&album.0) }, 1);
    let set =
        |node: NodeId, key: String, v: Option<Vec<u8>>| TreeOp::SetMeta { node, key, value: v };
    b.push(set(album, "p.album".into(), Some(vec![1])), 1);
    b.push(set(album, member_key(a1), Some(b"a1".to_vec())), 1);
    b.push(set(album, "p.nolib".into(), Some(vec![1])), 1);
    let mut s = unlocked(&b);
    s.snapshot_load(b"", b"");
    assert!(s.ops_apply(&b.frame(0)) > 0);
    assert!(s.photos(0.0, 10) > 0);
    let page = text(&s);
    assert!(!page.contains(&id_hex(&a1.0)) && page.contains(&id_hex(&a2.0)), "{page}");
    // The album's own flag off, the account-wide setting on: a member of any album leaves.
    let seen = b.seq();
    b.push(set(album, "p.nolib".into(), None), 1);
    b.push(set(ALBUMS_ROOT, "p.nolib".into(), Some(vec![1])), 1);
    assert!(s.ops_apply(&b.frame(seen)) > 0);
    assert!(s.photos(0.0, 10) > 0);
    assert!(!text(&s).contains(&id_hex(&a1.0)));
    let seen = b.seq();
    b.push(set(ALBUMS_ROOT, "p.nolib".into(), None), 1);
    assert!(s.ops_apply(&b.frame(seen)) > 0);
    assert!(s.photos(0.0, 10) > 0);
    assert!(text(&s).contains(&id_hex(&a1.0)) && text(&s).contains("\"total\":2"));
}
