// SPDX-License-Identifier: Apache-2.0
//! The local view's name lookup (`StateRead::local_children_named`): which items of a
//! folder hold given names, as the engine's name check sees them, without listing the folder.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation, reason = "tests")]

use std::time::Instant;

use tcore_crypto::{BlobId, CollectionId, DeviceId, FileId, OpId};
use tcore_meta::apply::{ApplyCtx, apply};
use tcore_meta::db::{CONTENT_DIGEST_ATTR, Db, LocalEntry, StateRead};
use tcore_meta::{Content, NodeId, NodeKind, Stamp, TreeOp, Version, WrappedFileKey, name};

const A: DeviceId = DeviceId([0xa; 16]);

fn nid(i: u64) -> NodeId {
    let mut b = [0x31u8; 16];
    b[8..].copy_from_slice(&i.to_be_bytes());
    NodeId(b)
}

fn version(i: u64) -> Version {
    let mut id = [0x77u8; 16];
    id[8..].copy_from_slice(&i.to_be_bytes());
    Version {
        id: FileId(id),
        size: 10,
        modified_ms: 1,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Packed { pack: BlobId([1; 16]), offset: 8, length: 58 },
    }
}

/// Applies `ops` as confirmed log entries starting after `seq`; returns the new position.
fn log(db: &mut Db, mut seq: u64, ops: Vec<TreeOp>) -> u64 {
    let tx = db.transaction().unwrap();
    for op in ops {
        seq += 1;
        let mut opid = [0u8; 16];
        opid[..8].copy_from_slice(&seq.to_be_bytes());
        let ctx = ApplyCtx {
            stamp: Stamp { seq, device: A, counter: seq },
            base_seq: seq - 1,
            authored_ms: seq,
            op_id: OpId(opid),
        };
        apply(&mut tx.tree_at(seq), &ctx, &op).unwrap();
    }
    tx.commit().unwrap();
    seq
}

fn file(i: u64, parent: NodeId, name: &str) -> TreeOp {
    TreeOp::CreateFile { node: nid(i), parent, name: name.into(), version: version(i) }
}

fn overlay(id: NodeId, parent: NodeId, name: &str, trashed: bool) -> LocalEntry {
    LocalEntry {
        id,
        present: true,
        kind: NodeKind::File,
        parent,
        name: name.into(),
        head: None,
        trashed,
        size: Some(1),
        modified_ms: Some(1),
        conflict_of: None,
        content_digest: None,
        uploading: false,
    }
}

fn keys(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| name::key(&name::sanitize(n))).collect()
}

fn held(db: &Db, parent: NodeId, names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = db
        .conn()
        .local_children_named(parent, &keys(names))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

#[test]
fn names_are_matched_by_key_in_the_remote_tree_and_the_overlay() {
    let mut db = Db::open_in_memory().unwrap();
    let docs = nid(1);
    let seq = log(
        &mut db,
        0,
        vec![
            TreeOp::CreateFolder { node: docs, parent: NodeId::ROOT, name: "Docs".into() },
            file(2, docs, "Report.pdf"),
            file(3, docs, "Caf\u{e9}.txt"),
            file(4, docs, "old.txt"),
            file(5, docs, "moved away.txt"),
            file(6, NodeId::ROOT, "Report.pdf"),
            TreeOp::SetMeta {
                node: nid(2),
                key: CONTENT_DIGEST_ATTR.into(),
                value: Some(vec![1; 49]),
            },
        ],
    );
    let _ = log(&mut db, seq, vec![TreeOp::Trash { node: nid(4) }]);
    // Pending changes: a new file, and the move of nid(5) out of the folder.
    let tx = db.transaction().unwrap();
    tx.local_replace(&[
        overlay(nid(10), docs, "Pending.bin", false),
        overlay(nid(5), NodeId::ROOT, "moved away.txt", false),
        overlay(nid(11), docs, "pending-trashed.bin", true),
    ])
    .unwrap();
    tx.commit().unwrap();

    // Case-insensitive, NFD = NFC, the folder only.
    assert_eq!(
        held(&db, docs, &["report.PDF", "Cafe\u{301}.TXT"]),
        ["Caf\u{e9}.txt", "Report.pdf"]
    );
    // Trashed items (own mark, remote or pending) hold no name.
    assert!(held(&db, docs, &["old.txt", "pending-trashed.bin"]).is_empty());
    // Pending: created here, moved away.
    assert_eq!(held(&db, docs, &["pending.bin", "moved away.txt"]), ["Pending.bin"]);
    assert_eq!(held(&db, NodeId::ROOT, &["moved away.txt"]), ["moved away.txt"]);
    // The digest comes along; nothing for names nobody holds.
    let e = db.conn().local_children_named(docs, &keys(&["Report.pdf"])).unwrap();
    assert_eq!(e[0].content_digest.as_deref(), Some(&[1u8; 49][..]));
    assert!(held(&db, docs, &["nothing"]).is_empty());
    assert!(db.conn().local_children_named(docs, &[]).unwrap().is_empty());
}

/// Timing: 1,000 names against a folder of 20,000 files, and the
/// listing of that folder with the digest column. Asserted generously (debug builds, busy
/// machines); the numbers are printed (`--nocapture`).
#[test]
fn a_thousand_names_in_a_folder_of_twenty_thousand() {
    const N: u64 = 20_000;
    let mut db = Db::open_in_memory().unwrap();
    let folder = nid(0);
    let mut ops =
        vec![TreeOp::CreateFolder { node: folder, parent: NodeId::ROOT, name: "Big".into() }];
    for i in 1..=N {
        ops.push(file(i, folder, &format!("IMG_{i:05}.HEIC")));
        if i % 2 == 0 {
            ops.push(TreeOp::SetMeta {
                node: nid(i),
                key: CONTENT_DIGEST_ATTR.into(),
                value: Some(vec![1; 49]),
            });
        }
    }
    let _ = log(&mut db, 0, ops);
    // Half the names exist, in another case.
    let names: Vec<String> = (0..1000u64).map(|i| format!("img_{:05}.heic", i * 40 + 1)).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let wanted = keys(&refs);
    let t = Instant::now();
    let found = db.conn().local_children_named(folder, &wanted).unwrap();
    let by_name = t.elapsed();
    assert_eq!(found.len(), 500);
    let t = Instant::now();
    let all = db.conn().local_children(folder).unwrap();
    let listed = t.elapsed();
    assert_eq!(all.len() as u64, N);
    eprintln!("local_children_named: 1000 names in {N}: {by_name:?}; local_children: {listed:?}");
    assert!(by_name.as_millis() < 500, "{by_name:?}");
}
