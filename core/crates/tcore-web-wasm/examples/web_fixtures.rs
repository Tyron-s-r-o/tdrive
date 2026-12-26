// SPDX-License-Identifier: Apache-2.0
//! Writes test inputs for the web core with the native crates (feature `testkit`).
//!
//! ```sh
//! cargo run -p tcore-web-wasm --features testkit --example web_fixtures -- fixtures target/web-fixtures.json
//! cargo run -p tcore-web-wasm --features testkit --release --example web_fixtures -- timing 100000 <dir>
//! ```
//!
//! `fixtures`: a small library (snapshot, ops after it, a packed file, a segmented file, a
//! thumbnail, photos) and the expected plaintexts, for tests of the module.
//! `timing`: a synthetic library of `n` files, written as one snapshot and as an op log, plus a
//! native replay timing to compare the wasm module with.

use std::time::Instant;

use base64ct::{Base64, Encoding};
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_format::content::ContentParams;
use tcore_meta::NodeId;
use tcore_meta::photo::kind;
use tcore_meta::sealed::id_hex;
use tcore_web_wasm::json::Json;
use tcore_web_wasm::library::{Library, parse_frame};
use tcore_web_wasm::passkey;
use tcore_web_wasm::testkit::Builder;

const PRF: [u8; 32] = [0x42; 32];
const CRED: &[u8] = b"fixture-credential";

fn b64(b: &[u8]) -> String {
    Base64::encode_string(b)
}

fn keys(j: &mut Json, b: &Builder) {
    let mut rng = DeterministicRandom::new(b"fixture-wrap");
    let wrapped = passkey::wrap(&b.mk, &PRF, CRED, &b.account, &mut rng).expect("wrap");
    j.key_str("account", &b64(b.account.as_bytes()));
    j.key_str("bundlePk", &b64(b.mk.identity().public_key().as_bytes()));
    j.key_str("prf", &b64(&PRF));
    j.key_str("credentialId", &b64(CRED));
    j.key_str("wrappedMk", &b64(&wrapped));
}

fn plain(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap_or(0).wrapping_mul(7).wrapping_add(seed)).collect()
}

fn fixtures(out: &str) {
    let mut b = Builder::new(b"web-fixtures-v1");
    let docs = b.folder(NodeId::ROOT, "Docs");
    let note = plain(1500, 1);
    let packed = b.file(docs, "note.txt", &note, ContentParams::V1, true);
    let movie = plain(9000, 2);
    let seg = b.file(docs, "clip.mp4", &movie, ContentParams::new(256, 8).expect("params"), false);
    let (asset, res, v) = b.photo(1_734_000_000_000, kind::PHOTO, &plain(3000, 3), true);
    b.thumb(res, v, b"\xff\xd8\xff\xe0FAKEJPEG");
    let (snap_name, snap) = b.snapshot();
    let snap_seq = b.seq();
    b.push(
        tcore_meta::TreeOp::Rename { node: docs, name: "Documents \u{202e}x".into() },
        1_734_000_100_000,
    );
    let late = b.file(NodeId::ROOT, "later.txt", b"hello web", ContentParams::V1, true);

    let mut j = Json::new();
    j.obj_start();
    j.key_str(
        "about",
        "written by core/crates/tcore-web-wasm/examples/web_fixtures.rs; do not edit",
    );
    keys(&mut j, &b);
    j.key("snapshot");
    j.obj_start();
    j.key_str("name", &snap_name);
    j.key_u64("seq", snap_seq);
    j.key_str("bytes", &b64(&snap));
    j.obj_end();
    j.key("ops");
    j.arr_start();
    for o in b.ops.iter().filter(|o| o.seq > snap_seq) {
        j.obj_start();
        j.key_u64("seq", o.seq);
        j.key_str("device_id", &uuid(o.device.as_bytes()));
        j.key_str("client_op_id", &uuid(o.op_id.as_bytes()));
        j.key_str("payload", &base64ct::Base64UrlUnpadded::encode_string(&o.payload));
        j.key_u64("received_at", 1);
        j.obj_end();
    }
    j.arr_end();
    j.key_u64("head", b.seq());
    j.key("objects");
    j.obj_start();
    for ((class, name), bytes) in &b.objects {
        j.key_str(&format!("{class}/{name}"), &b64(bytes));
    }
    j.obj_end();
    j.key("expect");
    j.obj_start();
    j.key_str("docs", &id_hex(&docs.0));
    j.key_str("packed", &id_hex(&packed.0));
    j.key_str("packedPlain", &b64(&note));
    j.key_str("segmented", &id_hex(&seg.0));
    j.key_str("segmentedPlain", &b64(&movie));
    j.key_str("asset", &id_hex(&asset.0));
    j.key_str("thumbPlain", &b64(b"\xff\xd8\xff\xe0FAKEJPEG"));
    j.key_str("later", &id_hex(&late.0));
    j.key_str("renamed", "Documents \u{202e}x");
    j.obj_end();
    j.obj_end();
    if let Some(dir) = std::path::Path::new(out).parent() {
        std::fs::create_dir_all(dir).expect("dir");
    }
    std::fs::write(out, j.finish()).expect("write");
    println!("wrote {out}");
}

fn uuid(b: &[u8; 16]) -> String {
    let h = id_hex(b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

fn timing(n: usize, dir: &str) {
    let t = Instant::now();
    let mut b = Builder::new(b"timing");
    let mut folder = NodeId::ROOT;
    for i in 0..n {
        if i % 100 == 0 {
            folder = b.folder(NodeId::ROOT, &format!("folder {i:07}"));
        }
        b.file(folder, &format!("file {i:07}.jpg"), &[1u8; 64], ContentParams::V1, true);
    }
    let build = t.elapsed();
    let (name, snap) = b.snapshot();
    let frame = b.frame(0);
    std::fs::create_dir_all(dir).expect("dir");
    std::fs::write(format!("{dir}/snapshot.bin"), &snap).expect("w");
    std::fs::write(format!("{dir}/frame.bin"), &frame).expect("w");
    let mut j = Json::new();
    j.obj_start();
    keys(&mut j, &b);
    j.key_str("snapshotName", &name);
    j.key_u64("seq", b.seq());
    j.key_u64("nodes", b.tree.nodes.len() as u64);
    j.obj_end();
    std::fs::write(format!("{dir}/timing.json"), j.finish()).expect("w");

    let t = Instant::now();
    let lib = Library::from_snapshot(&b.mk, b.account, &name, &snap).expect("snapshot");
    let snap_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(lib.node_count(), b.tree.nodes.len());
    let t = Instant::now();
    let mut lib = Library::empty(&b.mk, b.account);
    let ops = parse_frame(&frame).expect("frame");
    let rep = lib.apply_ops(&ops).expect("replay");
    let replay_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rep.seq, b.seq());
    let t = Instant::now();
    let listing = lib.list_folder(NodeId::ROOT).expect("list");
    let list_ms = t.elapsed().as_secs_f64() * 1000.0;
    println!(
        "n={n} ops={} nodes={} snapshot={} B frame={} B | native: snapshot load {snap_ms:.0} ms, op replay {replay_ms:.0} ms, root listing {list_ms:.1} ms ({} B JSON); fixture build {:.1} s",
        b.seq(),
        b.tree.nodes.len(),
        snap.len(),
        frame.len(),
        listing.len(),
        build.as_secs_f64()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("fixtures") => {
            fixtures(args.get(2).map_or("target/web-fixtures.json", String::as_str))
        }
        Some("timing") => timing(
            args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10_000),
            args.get(3).map_or("target/web-timing", String::as_str),
        ),
        _ => eprintln!("usage: web_fixtures fixtures <out.json> | timing <n> <dir>"),
    }
}
