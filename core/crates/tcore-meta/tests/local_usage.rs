// SPDX-License-Identifier: Apache-2.0
//! "Get Info" totals of the local view (`StateRead::local_usage`): files, folders and bytes
//! below a folder, pending changes included, trashed items left out, and what still uploads.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation, reason = "tests")]

use std::time::Instant;

use tcore_crypto::{BlobId, CollectionId, DeviceId, FileId, OpId};
use tcore_meta::apply::{ApplyCtx, apply};
use tcore_meta::db::{Db, LocalEntry, LocalUsage, StateRead};
use tcore_meta::{Content, NodeId, NodeKind, Stamp, TreeOp, Version, WrappedFileKey};

const A: DeviceId = DeviceId([0xa; 16]);

fn nid(i: u64) -> NodeId {
    let mut b = [0x41u8; 16];
    b[8..].copy_from_slice(&i.to_be_bytes());
    NodeId(b)
}

fn version(i: u64, size: u64) -> Version {
    let mut id = [0x78u8; 16];
    id[8..].copy_from_slice(&i.to_be_bytes());
    Version {
        id: FileId(id),
        size,
        modified_ms: 1,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        // A pack entry is the plaintext plus 48 bytes.
        content: Content::Packed { pack: BlobId([1; 16]), offset: 8, length: size as u32 + 48 },
    }
}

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

fn folder(i: u64, parent: NodeId) -> TreeOp {
    TreeOp::CreateFolder { node: nid(i), parent, name: format!("f{i}") }
}

fn file(i: u64, parent: NodeId, size: u64) -> TreeOp {
    TreeOp::CreateFile { node: nid(i), parent, name: format!("n{i}"), version: version(i, size) }
}

fn overlay(id: NodeId, kind: NodeKind, parent: NodeId, size: Option<u64>) -> LocalEntry {
    LocalEntry {
        id,
        present: true,
        kind,
        parent,
        name: format!("o{}", id.0[15]),
        head: None,
        trashed: false,
        size,
        modified_ms: Some(1),
        conflict_of: None,
        content_digest: None,
        uploading: false,
    }
}

/// A pending op of this device waiting for its content (tag 2 = create file), as the engine
/// records it; only the first byte of the op is read by the listing.
fn waiting(db: &Db, target: NodeId, n: u8) {
    db.conn()
        .execute(
            "INSERT INTO outbox (op_id, target, op, base_seq, authored_ms, state) \
             VALUES (?1, ?2, x'02', 0, 0, 0)",
            ([n; 16].to_vec(), target.as_bytes().to_vec()),
        )
        .unwrap();
}

fn usage(db: &Db, id: NodeId) -> LocalUsage {
    db.conn().local_usage(id).unwrap().unwrap()
}

#[test]
fn nested_folders_pending_changes_and_the_trash() {
    let mut db = Db::open_in_memory().unwrap();
    let (top, sub, deep, old, moved) = (nid(1), nid(2), nid(3), nid(4), nid(5));
    let seq = log(
        &mut db,
        0,
        vec![
            folder(1, NodeId::ROOT),
            folder(2, top),
            folder(3, sub),
            file(10, top, 1_000),
            file(11, sub, 2_000),
            file(12, deep, 30_000),
            // Trashed folder with content: left out with everything in it.
            folder(4, top),
            file(13, old, 999_999),
            // A trashed file.
            file(14, top, 77),
            // Moved out of `top` by a pending change below.
            file(15, sub, 5),
            // Moved into `top` by a pending change below.
            folder(5, NodeId::ROOT),
            file(16, moved, 600),
            // Outside `top`.
            file(17, NodeId::ROOT, 123_456),
        ],
    );
    let _ = log(&mut db, seq, vec![TreeOp::Trash { node: old }, TreeOp::Trash { node: nid(14) }]);
    let tx = db.transaction().unwrap();
    let mut away = overlay(nid(15), NodeKind::File, NodeId::ROOT, Some(5));
    away.name = "n15".into();
    let mut into = overlay(moved, NodeKind::Folder, sub, None);
    into.name = "f5".into();
    let mut trashed = overlay(nid(21), NodeKind::File, deep, Some(4));
    trashed.trashed = true;
    tx.local_replace(&[
        away,
        into,
        // New pending files: one still uploading, one whose content is stored.
        overlay(nid(20), NodeKind::File, deep, Some(50_000)),
        overlay(nid(22), NodeKind::File, top, Some(8)),
        trashed,
        overlay(nid(23), NodeKind::Folder, deep, None),
    ])
    .unwrap();
    tx.commit().unwrap();
    waiting(&db, nid(20), 1);

    assert_eq!(
        usage(&db, top),
        LocalUsage {
            files: 6,
            folders: 4,
            bytes: 1_000 + 2_000 + 30_000 + 600 + 50_000 + 8,
            uploading_files: 1,
            uploading_bytes: 50_000,
        }
    );
    assert_eq!(
        usage(&db, deep),
        LocalUsage {
            files: 2,
            folders: 1,
            bytes: 80_000,
            uploading_files: 1,
            uploading_bytes: 50_000
        }
    );
    // A file counts itself; an empty folder holds nothing.
    assert_eq!(
        usage(&db, nid(20)),
        LocalUsage {
            files: 1,
            folders: 0,
            bytes: 50_000,
            uploading_files: 1,
            uploading_bytes: 50_000
        }
    );
    assert_eq!(usage(&db, nid(23)), LocalUsage::default());
    // A trashed folder itself (asked from the trash) counts what it holds.
    assert_eq!(usage(&db, old).bytes, 999_999);
    // The root: everything outside the trash.
    let root = usage(&db, NodeId::ROOT);
    assert_eq!((root.files, root.folders), (8, 5));
    assert_eq!(root.bytes, 1_000 + 2_000 + 30_000 + 600 + 50_000 + 8 + 5 + 123_456);
    // Unknown items.
    assert!(db.conn().local_usage(nid(999)).unwrap().is_none());
}

/// Timing: 100,000 files in 1,000 folders, totals from the root. Asserted generously (debug
/// builds, busy machines); printed with `--nocapture`.
#[test]
fn a_hundred_thousand_files() {
    let mut db = Db::open_in_memory().unwrap();
    let mut ops = Vec::new();
    for f in 0..1_000u64 {
        ops.push(folder(1_000_000 + f, NodeId::ROOT));
        for i in 0..100u64 {
            ops.push(file(f * 100 + i, nid(1_000_000 + f), 10));
        }
    }
    let _ = log(&mut db, 0, ops);
    let t = Instant::now();
    let u = usage(&db, NodeId::ROOT);
    let took = t.elapsed();
    assert_eq!((u.files, u.folders, u.bytes), (100_000, 1_000, 1_000_000));
    eprintln!("local_usage: 100,000 files in 1,000 folders: {took:?}");
    assert!(took.as_secs() < 10, "{took:?}");
}
