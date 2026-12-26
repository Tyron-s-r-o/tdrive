// SPDX-License-Identifier: Apache-2.0
//! Folder display times on existing profiles: schema migration 6 fills them from what the tree
//! records, and a snapshot import (snapshots do not carry them) keeps known ones and fills the
//! rest the same way.

use tcore_crypto::{AccountId, BlobId, CollectionId, DeviceId, FileId};
use tcore_meta::db::{Connection, Db, MIGRATIONS, SqlTree, StateRead, configure, migrate};
use tcore_meta::sealed::SnapshotData;
use tcore_meta::tree::TrashMark;
use tcore_meta::{
    Content, Node, NodeId, NodeKind, Stamp, TreeWrite, Version, VersionRec, WrappedFileKey,
};

const ACCOUNT: AccountId = AccountId([1; 16]);
const ME: DeviceId = DeviceId([0xaa; 16]);

fn nid(n: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = n;
    b[15] = 1;
    NodeId(b)
}

fn node(id: NodeId, kind: NodeKind, parent: NodeId, name: &str) -> Node {
    Node {
        id,
        kind,
        parent,
        name: name.into(),
        created: Stamp::GENESIS,
        placed: Stamp::GENESIS,
        content: None,
        head: None,
        trash: None,
    }
}

/// A file whose head version was modified at `ms`.
fn file(s: &mut SqlTree<'_>, id: NodeId, parent: NodeId, name: &str, ms: u64) {
    let mut v = [0u8; 16];
    v[..2].copy_from_slice(&[id.as_bytes()[0], 0xf]);
    let version = Version {
        id: FileId(v),
        size: 10,
        modified_ms: ms,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Packed { pack: BlobId(v), offset: 8, length: 58 },
    };
    let mut n = node(id, NodeKind::File, parent, name);
    n.content = Some(Stamp::GENESIS);
    n.head = Some(version.id);
    s.put_node(&n).unwrap();
    s.add_version(&VersionRec { node: id, version, stamp: Stamp::GENESIS }).unwrap();
}

/// The tree an older build left: no display times anywhere.
///
/// ```text
/// Docs/        x (5 000), y (7 000)
/// Parent/      Child/ z (9 000)
/// Empty/
/// Binned/      w (1 000, trashed at 20 000)
/// top.txt      (3 000)
/// ```
fn build(conn: &Connection) {
    let mut s = SqlTree::new(conn, None);
    let folder = |s: &mut SqlTree<'_>, id, parent, name| {
        s.put_node(&node(id, NodeKind::Folder, parent, name)).unwrap();
    };
    folder(&mut s, nid(1), NodeId::ROOT, "Docs");
    file(&mut s, nid(2), nid(1), "x", 5_000);
    file(&mut s, nid(3), nid(1), "y", 7_000);
    folder(&mut s, nid(4), NodeId::ROOT, "Parent");
    folder(&mut s, nid(5), nid(4), "Child");
    file(&mut s, nid(6), nid(5), "z", 9_000);
    folder(&mut s, nid(7), NodeId::ROOT, "Empty");
    folder(&mut s, nid(8), NodeId::ROOT, "Binned");
    file(&mut s, nid(9), nid(8), "w", 1_000);
    let mut w = node(nid(9), NodeKind::File, nid(8), "w");
    w.content = Some(Stamp::GENESIS);
    w.head = Some({
        let mut v = [0u8; 16];
        v[..2].copy_from_slice(&[9, 0xf]);
        FileId(v)
    });
    w.trash = Some(TrashMark { stamp: Stamp::GENESIS, at_ms: 20_000 });
    s.put_node(&w).unwrap();
    file(&mut s, nid(10), NodeId::ROOT, "top.txt", 3_000);
}

/// Display time of `id` as the listing shows it.
fn shown(db: &Db, parent: NodeId, id: NodeId) -> Option<u64> {
    let entries = db.conn().local_children(parent).unwrap();
    entries.into_iter().find(|e| e.id == id).expect("listed").modified_ms
}

fn assert_backfilled(db: &Db) {
    assert_eq!(shown(db, NodeId::ROOT, nid(1)), Some(7_000), "newest file inside");
    assert_eq!(shown(db, nid(4), nid(5)), Some(9_000));
    assert_eq!(shown(db, NodeId::ROOT, nid(4)), Some(9_000), "from its subfolder");
    assert_eq!(shown(db, NodeId::ROOT, nid(7)), None, "nothing to go by");
    assert_eq!(shown(db, NodeId::ROOT, nid(8)), Some(20_000), "an entry went to the trash");
    assert_eq!(shown(db, NodeId::ROOT, nid(10)), Some(3_000), "files keep their content's time");
}

#[test]
fn migration_6_fills_folder_times_from_the_tree() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure(&conn, false).unwrap();
    migrate(&mut conn, &MIGRATIONS[..5]).unwrap();
    build(&conn);
    let nodes: i64 = conn.query_row("SELECT count(*) FROM r_node", [], |r| r.get(0)).unwrap();
    let db = Db::from_connection(conn).unwrap();
    assert_eq!(db.schema_version().unwrap(), tcore_meta::db::SCHEMA_VERSION);
    let after: i64 = db.conn().query_row("SELECT count(*) FROM r_node", [], |r| r.get(0)).unwrap();
    assert_eq!(nodes, after, "nothing added or removed");
    assert_backfilled(&db);
    // Only folders were filled; files show their versions' times.
    let filled: i64 = db
        .conn()
        .query_row("SELECT count(*) FROM r_node WHERE modified IS NOT NULL", [], |r| r.get(0))
        .unwrap();
    assert_eq!(filled, 4);
}

#[test]
fn a_snapshot_import_keeps_known_times_and_fills_the_rest() {
    let mut src = Db::open_in_memory().unwrap();
    {
        let tx = src.transaction().unwrap();
        build(tx.conn());
        tx.commit().unwrap();
    }
    let mut tree = tcore_meta::db::export_tree(src.conn()).unwrap();
    // A decoded snapshot has no display times.
    tree.modified.clear();
    let snapshot = SnapshotData {
        account: ACCOUNT,
        seq: 10,
        chain: [7; 32],
        writer: DeviceId([0xbb; 16]),
        written_ms: 1,
        tree,
        devices: Vec::new(),
        recent_chain: Vec::new(),
    };
    let mut db = Db::open_in_memory().unwrap();
    let tx = db.transaction().unwrap();
    tx.init_identity(ACCOUNT, ME).unwrap();
    tx.import_snapshot(&snapshot).unwrap();
    tx.commit().unwrap();
    assert_backfilled(&db);
    // A time this device knows survives the next import.
    db.conn()
        .execute("UPDATE r_node SET modified = 42000 WHERE id = ?1", [nid(7).as_bytes()])
        .unwrap();
    let tx = db.transaction().unwrap();
    tx.import_snapshot(&snapshot).unwrap();
    tx.commit().unwrap();
    assert_eq!(shown(&db, NodeId::ROOT, nid(7)), Some(42_000));
    assert_eq!(shown(&db, NodeId::ROOT, nid(1)), Some(7_000));
}

#[test]
fn migration_6_is_quick_on_a_large_library() {
    // About the size of a real account: 20 000 photo folders with a resource each, 1 200 files.
    let mut conn = Connection::open_in_memory().unwrap();
    configure(&conn, false).unwrap();
    migrate(&mut conn, &MIGRATIONS[..5]).unwrap();
    conn.execute_batch("BEGIN").unwrap();
    {
        let mut s = SqlTree::new(&conn, None);
        let lib = nid(200);
        s.put_node(&node(lib, NodeKind::Folder, NodeId::ROOT, "Library")).unwrap();
        for i in 0..21_200u32 {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&i.to_be_bytes());
            a[15] = 2;
            let mut f = a;
            f[15] = 3;
            if i < 20_000 {
                s.put_node(&node(NodeId(a), NodeKind::Folder, lib, &format!("a{i}"))).unwrap();
                file(&mut s, NodeId(f), NodeId(a), "r", u64::from(i) * 10);
            } else {
                file(&mut s, NodeId(f), NodeId::ROOT, &format!("f{i}"), u64::from(i));
            }
        }
    }
    conn.execute_batch("COMMIT").unwrap();
    let started = std::time::Instant::now();
    let db = Db::from_connection(conn).unwrap();
    let took = started.elapsed();
    assert!(took.as_millis() < 3_000, "migration took {took:?}");
    assert_eq!(shown(&db, NodeId::ROOT, nid(200)), Some(199_990));
}
