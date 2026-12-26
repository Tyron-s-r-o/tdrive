// SPDX-License-Identifier: Apache-2.0
//! The local change journal (schema version 7): every change of the listed tree — applied from
//! the log, predicted by the local overlay, imported from a snapshot — is reported once per
//! page, anchors expire when the journal is pruned, and the migration works on an existing
//! database.

#![allow(clippy::cast_possible_truncation, clippy::needless_pass_by_value, reason = "test")]

use tcore_crypto::{AccountId, BlobId, CollectionId, DeviceId, FileId, OpId};
use tcore_meta::db::changes::{changes_since, current_anchor, floor, prune};
use tcore_meta::db::{
    Connection, Db, LocalEntry, MIGRATIONS, SqlTree, StateRead, configure, migrate,
};
use tcore_meta::sealed::SnapshotData;
use tcore_meta::{
    ApplyCtx, Content, Node, NodeId, NodeKind, Stamp, TreeOp, TreeWrite, Version, WrappedFileKey,
    apply,
};

const ACCOUNT: AccountId = AccountId([1; 16]);
const ME: DeviceId = DeviceId([0xaa; 16]);

fn nid(n: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = n;
    b[15] = 1;
    NodeId(b)
}

fn version(n: u8) -> Version {
    let mut b = [0u8; 16];
    b[1] = n;
    Version {
        id: FileId(b),
        size: 10,
        modified_ms: u64::from(n) * 1000,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Packed { pack: BlobId(b), offset: 8, length: 58 },
    }
}

struct Log {
    db: Db,
    seq: u64,
}

impl Log {
    fn new() -> Self {
        let mut db = Db::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        tx.init_identity(ACCOUNT, ME).unwrap();
        tx.commit().unwrap();
        Self { db, seq: 0 }
    }

    /// Applies one op from the log in its own transaction (one batch).
    fn op(&mut self, op: TreeOp) {
        self.seq += 1;
        let mut opid = [0u8; 16];
        opid[..8].copy_from_slice(&self.seq.to_be_bytes());
        let ctx = ApplyCtx {
            stamp: Stamp { seq: self.seq, device: ME, counter: self.seq },
            base_seq: self.seq - 1,
            authored_ms: self.seq * 1000,
            op_id: OpId(opid),
        };
        let tx = self.db.transaction().unwrap();
        apply(&mut tx.tree_at(self.seq), &ctx, &op).unwrap();
        tx.commit().unwrap();
    }

    fn anchor(&self) -> u64 {
        current_anchor(self.db.conn()).unwrap()
    }

    /// Everything after `anchor` (all pages).
    fn since(&self, anchor: u64) -> Vec<NodeId> {
        let page = changes_since(self.db.conn(), anchor, 10_000).unwrap();
        assert!(!page.expired && !page.more, "{page:?}");
        assert_eq!(page.next, self.anchor());
        page.ids
    }
}

/// `ids` holds `id` exactly once.
fn once(ids: &[NodeId], id: NodeId, what: &str) {
    assert_eq!(ids.iter().filter(|x| **x == id).count(), 1, "{what}: {ids:?}");
}

#[test]
fn every_tree_mutation_is_reported_once_per_batch() {
    let mut log = Log::new();
    let start = log.anchor();
    assert!(log.since(start).is_empty(), "a new database has no changes");

    let step = |log: &mut Log, op: TreeOp, id: NodeId, what: &str| {
        let before = log.anchor();
        log.op(op);
        let ids = log.since(before);
        once(&ids, id, what);
        assert!(!ids.contains(&NodeId::ROOT) || ids.len() > 1, "{what}: only the root");
        ids
    };
    step(
        &mut log,
        TreeOp::CreateFolder { node: nid(1), parent: NodeId::ROOT, name: "Docs".into() },
        nid(1),
        "create folder",
    );
    let ids = step(
        &mut log,
        TreeOp::CreateFile {
            node: nid(2),
            parent: nid(1),
            name: "a.txt".into(),
            version: version(1),
        },
        nid(2),
        "create file",
    );
    once(&ids, nid(1), "the parent folder's display time changed");
    step(&mut log, TreeOp::Rename { node: nid(2), name: "b.txt".into() }, nid(2), "rename");
    step(
        &mut log,
        TreeOp::CreateFolder { node: nid(3), parent: NodeId::ROOT, name: "Other".into() },
        nid(3),
        "create second folder",
    );
    step(&mut log, TreeOp::Move { node: nid(2), parent: nid(3), name: None }, nid(2), "move");
    step(
        &mut log,
        TreeOp::NewVersion { node: nid(2), base: Some(version(1).id), version: version(2) },
        nid(2),
        "new version",
    );
    step(
        &mut log,
        TreeOp::SetMeta {
            node: nid(2),
            key: tcore_meta::db::CONTENT_DIGEST_ATTR.into(),
            value: Some(vec![1; 48]),
        },
        nid(2),
        "content digest",
    );
    step(&mut log, TreeOp::Trash { node: nid(2) }, nid(2), "trash");
    step(&mut log, TreeOp::Restore { node: nid(2) }, nid(2), "restore");
    step(&mut log, TreeOp::Trash { node: nid(2) }, nid(2), "trash again");
    step(&mut log, TreeOp::Delete { node: nid(2) }, nid(2), "purge");

    // An unrelated attribute does not touch the listing.
    let before = log.anchor();
    log.op(TreeOp::SetMeta { node: nid(3), key: "colour".into(), value: Some(vec![2]) });
    assert!(!log.since(before).contains(&nid(3)), "attributes other than the digest are silent");

    // Several changes of one node in one batch: once.
    let before = log.anchor();
    {
        let tx = log.db.transaction().unwrap();
        let mut t = tx.tree();
        for name in ["x", "y", "z"] {
            let mut n = Node {
                id: nid(9),
                kind: NodeKind::Folder,
                parent: NodeId::ROOT,
                name: name.into(),
                created: Stamp::GENESIS,
                placed: Stamp::GENESIS,
                content: None,
                head: None,
                trash: None,
            };
            n.name = name.into();
            t.put_node(&n).unwrap();
        }
        tx.commit().unwrap();
    }
    let ids = log.since(before);
    assert_eq!(ids, vec![nid(9)]);

    // Since the start: each node once, in the order of its newest change.
    let all = log.since(start);
    for id in [nid(1), nid(2), nid(3), nid(9)] {
        once(&all, id, "since the start");
    }
    assert_eq!(all.last(), Some(&nid(9)));
}

#[test]
fn a_snapshot_import_reports_the_replaced_tree() {
    let mut src = Log::new();
    src.op(TreeOp::CreateFolder { node: nid(1), parent: NodeId::ROOT, name: "Docs".into() });
    src.op(TreeOp::CreateFile {
        node: nid(2),
        parent: nid(1),
        name: "a".into(),
        version: version(1),
    });
    let snapshot = SnapshotData {
        account: ACCOUNT,
        seq: src.seq,
        chain: [7; 32],
        writer: DeviceId([0xbb; 16]),
        written_ms: 1,
        tree: tcore_meta::db::export_tree(src.db.conn()).unwrap(),
        devices: Vec::new(),
        recent_chain: Vec::new(),
    };
    let mut dst = Log::new();
    dst.op(TreeOp::CreateFolder { node: nid(5), parent: NodeId::ROOT, name: "Gone".into() });
    let before = dst.anchor();
    let tx = dst.db.transaction().unwrap();
    tx.import_snapshot(&snapshot).unwrap();
    tx.commit().unwrap();
    let ids = dst.since(before);
    for id in [nid(1), nid(2), nid(5)] {
        once(&ids, id, "snapshot import: new nodes and the one it removed");
    }
}

fn local(id: NodeId, present: bool, name: &str) -> LocalEntry {
    LocalEntry {
        id,
        present,
        kind: NodeKind::Folder,
        parent: NodeId::ROOT,
        name: name.into(),
        head: None,
        trashed: false,
        size: None,
        modified_ms: None,
        conflict_of: None,
        content_digest: None,
        uploading: false,
    }
}

#[test]
fn an_overlay_change_and_its_confirmation_both_appear() {
    let mut log = Log::new();
    // A pending create: the overlay predicts the folder.
    let a0 = log.anchor();
    let tx = log.db.transaction().unwrap();
    tx.local_replace(&[local(nid(1), true, "New")]).unwrap();
    tx.commit().unwrap();
    assert_eq!(log.since(a0), vec![nid(1)]);

    // The overlay is recomputed whole after every local change; an unchanged row is silent.
    let a1 = log.anchor();
    let tx = log.db.transaction().unwrap();
    tx.local_replace(&[local(nid(1), true, "New"), local(nid(2), true, "Second")]).unwrap();
    tx.commit().unwrap();
    assert_eq!(log.since(a1), vec![nid(2)], "only the new row");

    // A pending rename changes the predicted row.
    let a2 = log.anchor();
    let tx = log.db.transaction().unwrap();
    tx.local_replace(&[local(nid(1), true, "Renamed"), local(nid(2), true, "Second")]).unwrap();
    tx.commit().unwrap();
    assert_eq!(log.since(a2), vec![nid(1)]);

    // The log confirms the create: the remote tree gets the node, the overlay drops it.
    let a3 = log.anchor();
    log.op(TreeOp::CreateFolder { node: nid(1), parent: NodeId::ROOT, name: "Renamed".into() });
    let tx = log.db.transaction().unwrap();
    tx.local_replace(&[local(nid(2), true, "Second")]).unwrap();
    tx.commit().unwrap();
    let ids = log.since(a3);
    once(&ids, nid(1), "confirmation");
    assert!(!ids.contains(&nid(2)), "{ids:?}");
    // The overlay listed as the remote tree shows it.
    assert_eq!(
        log.db.conn().local_children(NodeId::ROOT).unwrap().len(),
        2,
        "the confirmed folder and the pending one"
    );
}

#[test]
fn pruning_expires_old_anchors_and_pages_stay_in_order() {
    let mut log = Log::new();
    let start = log.anchor();
    assert!(changes_since(log.db.conn(), 0, 10).unwrap().expired, "0 = nothing seen");
    // 5 000 folders in one batch (a large import).
    {
        let tx = log.db.transaction().unwrap();
        let mut t = tx.tree();
        for i in 0..5_000u32 {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&i.to_be_bytes());
            b[15] = 7;
            t.put_node(&Node {
                id: NodeId(b),
                kind: NodeKind::Folder,
                parent: NodeId::ROOT,
                name: format!("f{i}"),
                created: Stamp::GENESIS,
                placed: Stamp::GENESIS,
                content: None,
                head: None,
                trash: None,
            })
            .unwrap();
        }
        tx.commit().unwrap();
    }
    // Pages of 500: every folder once, in creation order.
    let mut seen = Vec::new();
    let mut anchor = start;
    let mut pages = 0;
    loop {
        let page = changes_since(log.db.conn(), anchor, 500).unwrap();
        assert!(!page.expired);
        assert!(page.ids.len() <= 500);
        seen.extend(page.ids);
        anchor = page.next;
        pages += 1;
        if !page.more {
            break;
        }
    }
    assert_eq!(pages, 10);
    assert_eq!(seen.len(), 5_000);
    for (i, id) in seen.iter().enumerate() {
        assert_eq!(id.0[..4], (i as u32).to_be_bytes());
    }
    assert_eq!(anchor, log.anchor());

    // Keep the newest 1 000: the start has expired, an anchor inside the kept part has not.
    let mid = {
        let page = changes_since(log.db.conn(), start, 4_500).unwrap();
        page.next
    };
    let removed = prune(log.db.conn(), 1_000).unwrap();
    assert_eq!(removed, 4_000);
    assert!(floor(log.db.conn()).unwrap() > start);
    let expired = changes_since(log.db.conn(), start, 10).unwrap();
    assert!(expired.expired && expired.ids.is_empty() && !expired.more);
    assert_eq!(expired.next, log.anchor(), "start over from the current anchor");
    assert_eq!(changes_since(log.db.conn(), mid, 10_000).unwrap().ids.len(), 500);
    // An anchor from another (newer) database has expired too.
    assert!(changes_since(log.db.conn(), log.anchor() + 10, 10).unwrap().expired);
    // Pruning to more rows than there are changes nothing.
    assert_eq!(prune(log.db.conn(), 10_000).unwrap(), 0);
}

#[test]
fn migration_7_runs_on_a_database_with_data() {
    let mut conn = Connection::open_in_memory().unwrap();
    configure(&conn, false).unwrap();
    migrate(&mut conn, &MIGRATIONS[..6]).unwrap();
    {
        let mut s = SqlTree::new(&conn, None);
        for (i, name) in [(1u8, "Docs"), (2, "Photos")] {
            s.put_node(&Node {
                id: nid(i),
                kind: NodeKind::Folder,
                parent: NodeId::ROOT,
                name: name.into(),
                created: Stamp::GENESIS,
                placed: Stamp::GENESIS,
                content: None,
                head: None,
                trash: None,
            })
            .unwrap();
        }
    }
    let mut db = Db::from_connection(conn).unwrap();
    assert_eq!(
        db.schema_version().unwrap(),
        tcore_meta::db::SCHEMA_VERSION,
        "migrated past 7 to the latest"
    );
    let anchor = current_anchor(db.conn()).unwrap();
    assert_eq!(anchor, 1, "the journal starts empty, at the floor");
    assert!(changes_since(db.conn(), 0, 10).unwrap().expired, "existing readers re-enumerate");
    let page = changes_since(db.conn(), anchor, 10).unwrap();
    assert!(page.ids.is_empty() && !page.expired);
    let tx = db.transaction().unwrap();
    tx.init_identity(ACCOUNT, ME).unwrap();
    let mut t = tx.tree();
    t.put_node(&Node {
        id: nid(1),
        kind: NodeKind::Folder,
        parent: NodeId::ROOT,
        name: "Documents".into(),
        created: Stamp::GENESIS,
        placed: Stamp::GENESIS,
        content: None,
        head: None,
        trash: None,
    })
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(changes_since(db.conn(), anchor, 10).unwrap().ids, vec![nid(1)]);
    assert_eq!(db.conn().local_children(NodeId::ROOT).unwrap().len(), 2, "data kept");
}

#[test]
fn a_finished_upload_is_reported() {
    let log = Log::new();
    let c = log.db.conn();
    let insert = |local: u8, target: NodeId, tag: u8| {
        c.execute(
            "INSERT INTO outbox (local_id, op_id, target, op, base_seq, authored_ms, state) \
             VALUES (?1, ?2, ?3, ?4, 0, 0, 0)",
            rusqlite::params![local, vec![local; 16], target.as_bytes().to_vec(), vec![tag, 0]],
        )
        .unwrap();
    };
    insert(1, nid(1), 2); // a new file waiting for its content
    insert(2, nid(2), 4); // a rename
    let before = log.anchor();
    c.execute("UPDATE outbox SET state = 1", []).unwrap();
    assert_eq!(log.since(before), vec![nid(1)], "only the upload changes the entry");
}
