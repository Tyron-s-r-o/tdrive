// SPDX-License-Identifier: Apache-2.0
//! Hand-written scenarios, one or more per resolution rule of META-MODEL.md §4. Every scenario
//! runs against the in-memory tree and the SQLite tree and checks they agree.

#![allow(
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::default_trait_access,
    clippy::too_many_lines
)]

use tcore_crypto::{BlobId, CollectionId, DeviceId, FileId, OpId};
use tcore_meta::apply::{ApplyCtx, NoOpReason, Outcome, apply, conflict_node_id};
use tcore_meta::db::Db;
use tcore_meta::sealed::tree_hash;
use tcore_meta::{
    Content, MemTree, NodeId, NodeKind, Stamp, TreeOp, TreeRead, Version, WrappedFileKey,
};

const A: DeviceId = DeviceId([0xa; 16]);
const B: DeviceId = DeviceId([0xb; 16]);
const C: DeviceId = DeviceId([0xc; 16]);

fn nid(n: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = n;
    b[15] = 1;
    NodeId(b)
}

fn fid(n: u8) -> FileId {
    let mut b = [0u8; 16];
    b[1] = n;
    FileId(b)
}

fn version(n: u8) -> Version {
    let mut blob = [0u8; 16];
    blob[2] = n;
    Version {
        id: fid(n),
        size: 10,
        modified_ms: 0,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Packed { pack: BlobId(blob), offset: 8, length: 58 },
    }
}

/// A log being built: applies each op to a memory tree and a SQLite tree.
struct Log {
    mem: MemTree,
    db: Db,
    seq: u64,
    counters: std::collections::HashMap<DeviceId, u64>,
}

impl Log {
    fn new() -> Self {
        let mut db = Db::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        tx.init_identity(tcore_crypto::AccountId([1; 16]), A).unwrap();
        tx.commit().unwrap();
        Self { mem: MemTree::new(), db, seq: 0, counters: Default::default() }
    }

    /// Applies `op` authored by `device` having seen the log up to `base`.
    fn op(&mut self, device: DeviceId, base: u64, op: TreeOp) -> Outcome {
        let ms = (self.seq + 1) * 1000;
        self.op_at(device, base, op, ms)
    }

    /// [`Log::op`] with the author's clock at `ms`.
    fn op_at(&mut self, device: DeviceId, base: u64, op: TreeOp, ms: u64) -> Outcome {
        self.seq += 1;
        let counter = self.counters.entry(device).or_insert(0);
        *counter += 1;
        let mut opid = [0u8; 16];
        opid[..8].copy_from_slice(&self.seq.to_be_bytes());
        let ctx = ApplyCtx {
            stamp: Stamp { seq: self.seq, device, counter: *counter },
            base_seq: base,
            authored_ms: ms,
            op_id: OpId(opid),
        };
        let r1 = apply(&mut self.mem, &ctx, &op).unwrap();
        let tx = self.db.transaction().unwrap();
        let r2 = apply(&mut tx.tree(), &ctx, &op).unwrap();
        let sql = tx.export_tree().unwrap();
        tx.commit().unwrap();
        assert_eq!(r1, r2, "memory and SQLite disagree on the outcome");
        assert_eq!(tree_hash(&self.mem), tree_hash(&sql), "memory and SQLite trees differ");
        assert_eq!(self.mem.modified, sql.modified, "memory and SQLite display times differ");
        r1.outcome
    }

    /// Current position (a "fully informed" base).
    fn now(&self) -> u64 {
        self.seq
    }

    fn node(&self, id: NodeId) -> Option<tcore_meta::Node> {
        self.mem.node(id).unwrap()
    }

    fn name(&self, id: NodeId) -> String {
        self.node(id).unwrap().name
    }

    fn parent(&self, id: NodeId) -> NodeId {
        self.node(id).unwrap().parent
    }

    fn in_trash(&self, id: NodeId) -> bool {
        !tcore_meta::apply::trash_marks(&self.mem, id).unwrap().is_empty()
    }

    fn folder(&mut self, id: NodeId, parent: NodeId, name: &str) {
        let b = self.now();
        assert_eq!(
            self.op(A, b, TreeOp::CreateFolder { node: id, parent, name: name.into() }),
            Outcome::Applied
        );
    }

    fn file(&mut self, id: NodeId, parent: NodeId, name: &str, v: u8) {
        let b = self.now();
        let op = TreeOp::CreateFile { node: id, parent, name: name.into(), version: version(v) };
        assert_eq!(self.op(A, b, op), Outcome::Applied);
    }
}

const ROOT: NodeId = NodeId::ROOT;

#[test]
fn concurrent_renames_last_in_log_wins() {
    let mut l = Log::new();
    l.file(nid(1), ROOT, "a.txt", 1);
    let base = l.now();
    l.op(B, base, TreeOp::Rename { node: nid(1), name: "b.txt".into() });
    l.op(C, base, TreeOp::Rename { node: nid(1), name: "c.txt".into() });
    assert_eq!(l.name(nid(1)), "c.txt");
}

#[test]
fn concurrent_moves_cannot_create_a_cycle() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "x");
    l.folder(nid(2), ROOT, "y");
    let base = l.now();
    // B moves x into y, C moves y into x, both from the same view.
    assert_eq!(
        l.op(B, base, TreeOp::Move { node: nid(1), parent: nid(2), name: None }),
        Outcome::Applied
    );
    assert_eq!(
        l.op(C, base, TreeOp::Move { node: nid(2), parent: nid(1), name: None }),
        Outcome::NoOp(NoOpReason::Cycle)
    );
    assert_eq!(l.parent(nid(1)), nid(2));
    assert_eq!(l.parent(nid(2)), ROOT);
    // Moving a folder into its own descendant is refused too.
    l.folder(nid(3), nid(1), "z");
    let b = l.now();
    assert_eq!(
        l.op(B, b, TreeOp::Move { node: nid(2), parent: nid(3), name: None }),
        Outcome::NoOp(NoOpReason::Cycle)
    );
}

#[test]
fn rename_and_move_compose() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "dst");
    l.file(nid(2), ROOT, "f", 1);
    let base = l.now();
    l.op(B, base, TreeOp::Rename { node: nid(2), name: "g".into() });
    l.op(C, base, TreeOp::Move { node: nid(2), parent: nid(1), name: None });
    let n = l.node(nid(2)).unwrap();
    assert_eq!((n.parent, n.name.as_str()), (nid(1), "g"));
}

#[test]
fn same_name_creation_gets_conflict_suffixes() {
    let mut l = Log::new();
    let base = l.now();
    for (i, d) in [A, B, C].into_iter().enumerate() {
        let op = TreeOp::CreateFile {
            node: nid(10 + i as u8),
            parent: ROOT,
            name: "Report.pdf".into(),
            version: version(i as u8),
        };
        assert_eq!(l.op(d, base, op), Outcome::Applied);
    }
    assert_eq!(l.name(nid(10)), "Report.pdf");
    assert_eq!(l.name(nid(11)), "Report (conflict).pdf");
    assert_eq!(l.name(nid(12)), "Report (conflict 2).pdf");
    // Case and normalisation differences collide too.
    let b = l.now();
    l.op(A, b, TreeOp::CreateFolder { node: nid(13), parent: ROOT, name: "report.PDF".into() });
    assert_eq!(l.name(nid(13)), "report (conflict 3).PDF");
    // A rename onto a taken name gets a suffix; renaming to its own name in other case is fine.
    let b = l.now();
    l.op(A, b, TreeOp::Rename { node: nid(13), name: "REPORT.pdf".into() });
    assert_eq!(l.name(nid(13)), "REPORT (conflict 3).pdf");
    let b = l.now();
    l.op(A, b, TreeOp::Rename { node: nid(10), name: "report.pdf".into() });
    assert_eq!(l.name(nid(10)), "report.pdf");
}

#[test]
fn concurrent_edits_keep_both_versions_as_a_conflict_copy() {
    let mut l = Log::new();
    l.file(nid(1), ROOT, "doc.txt", 1);
    let base = l.now();
    let first =
        l.op(B, base, TreeOp::NewVersion { node: nid(1), base: Some(fid(1)), version: version(2) });
    assert_eq!(first, Outcome::Applied);
    let second =
        l.op(C, base, TreeOp::NewVersion { node: nid(1), base: Some(fid(1)), version: version(3) });
    let copy = conflict_node_id(&OpId({
        let mut o = [0u8; 16];
        o[..8].copy_from_slice(&l.now().to_be_bytes());
        o
    }));
    assert_eq!(second, Outcome::ConflictCopy(copy));
    assert_eq!(l.node(nid(1)).unwrap().head, Some(fid(2)));
    let c = l.node(copy).unwrap();
    assert_eq!((c.head, c.name.as_str(), c.parent), (Some(fid(3)), "doc (conflict).txt", ROOT));
    // History keeps both of the original's versions.
    assert_eq!(l.mem.versions(nid(1)).unwrap().len(), 2);
    // A sequential edit (author saw the latest head) is not a conflict.
    let b = l.now();
    assert_eq!(
        l.op(B, b, TreeOp::NewVersion { node: nid(1), base: Some(fid(2)), version: version(4) }),
        Outcome::Applied
    );
}

#[test]
fn a_devices_own_earlier_ops_count_as_seen() {
    let mut l = Log::new();
    l.file(nid(1), ROOT, "f", 1);
    let base = l.now();
    // B edits twice from the same stale base: its second edit saw its first.
    l.op(B, base, TreeOp::NewVersion { node: nid(1), base: Some(fid(1)), version: version(2) });
    assert_eq!(
        l.op(B, base, TreeOp::NewVersion { node: nid(1), base: Some(fid(2)), version: version(3) }),
        Outcome::Applied
    );
}

#[test]
fn edit_wins_over_unseen_trash() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "dir");
    l.file(nid(2), nid(1), "f", 1);
    let base = l.now();
    l.op(B, base, TreeOp::Trash { node: nid(1) });
    assert!(l.in_trash(nid(2)));
    // C edits the file without having seen the trash: the file leaves the trash.
    assert_eq!(
        l.op(C, base, TreeOp::NewVersion { node: nid(2), base: Some(fid(1)), version: version(2) }),
        Outcome::Applied
    );
    assert!(!l.in_trash(nid(2)));
    assert_eq!(l.parent(nid(2)), ROOT);
    assert!(l.in_trash(nid(1)));
}

#[test]
fn trash_rescues_members_its_author_had_not_seen() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "dir");
    l.file(nid(2), nid(1), "old", 1);
    let base = l.now();
    // C adds a file and edits the old one; B, not having seen that, trashes the folder.
    l.op(
        C,
        base,
        TreeOp::CreateFile {
            node: nid(3),
            parent: nid(1),
            name: "new".into(),
            version: version(3),
        },
    );
    l.op(C, base, TreeOp::NewVersion { node: nid(2), base: Some(fid(1)), version: version(2) });
    l.op(B, base, TreeOp::Trash { node: nid(1) });
    assert!(l.in_trash(nid(1)));
    assert!(!l.in_trash(nid(3)) && l.parent(nid(3)) == ROOT, "unseen new file rescued");
    assert!(!l.in_trash(nid(2)) && l.parent(nid(2)) == ROOT, "unseen edit rescued");
    // Trashing a file whose new content the author had not seen does nothing.
    l.file(nid(4), ROOT, "g", 4);
    let base = l.now();
    l.op(C, base, TreeOp::NewVersion { node: nid(4), base: Some(fid(4)), version: version(5) });
    assert_eq!(
        l.op(B, base, TreeOp::Trash { node: nid(4) }),
        Outcome::NoOp(NoOpReason::EditUnseen)
    );
}

#[test]
fn create_into_unseen_trash_is_rescued_and_into_seen_trash_stays() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "outer");
    l.folder(nid(2), nid(1), "inner");
    let base = l.now();
    l.op(B, base, TreeOp::Trash { node: nid(1) });
    l.op(
        C,
        base,
        TreeOp::CreateFile { node: nid(3), parent: nid(2), name: "f".into(), version: version(1) },
    );
    assert_eq!(l.parent(nid(3)), ROOT);
    assert!(!l.in_trash(nid(3)));
    // B itself, having trashed it, creates into the trashed folder: it lands in the trash.
    let b2 = l.now();
    l.op(B, b2, TreeOp::CreateFolder { node: nid(4), parent: nid(2), name: "g".into() });
    assert_eq!(l.parent(nid(4)), nid(2));
    assert!(l.in_trash(nid(4)));
}

#[test]
fn delete_versus_move_into() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "doomed");
    l.folder(nid(5), ROOT, "keep");
    l.file(nid(2), nid(5), "f", 1);
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(1) });
    let base = l.now();
    // Order 1: C moves f into the trashed folder (unseen) — refused; f stays visible.
    assert_eq!(
        l.op(C, base - 1, TreeOp::Move { node: nid(2), parent: nid(1), name: None }),
        Outcome::NoOp(NoOpReason::TargetTrashedUnseen)
    );
    // A member placed into the trash after the deleter's view (here: created there by someone
    // who knew the folder was trashed) is rescued by the permanent delete, not destroyed.
    l.folder(nid(6), ROOT, "doomed2");
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(6) });
    let seen_trash = l.now();
    l.op(
        C,
        seen_trash,
        TreeOp::CreateFile { node: nid(7), parent: nid(6), name: "g".into(), version: version(2) },
    );
    assert!(l.in_trash(nid(7)));
    assert_eq!(l.op(B, seen_trash, TreeOp::Delete { node: nid(6) }), Outcome::Applied);
    assert!(l.node(nid(6)).is_none() && l.mem.tomb(nid(6)).unwrap().is_some());
    let g = l.node(nid(7)).expect("g survives the delete it was not seen by");
    assert_eq!(g.parent, ROOT);
    assert!(!l.in_trash(nid(7)));
    // Moving into a permanently deleted folder is refused.
    let b = l.now();
    assert_eq!(
        l.op(C, b - 3, TreeOp::Move { node: nid(2), parent: nid(6), name: None }),
        Outcome::NoOp(NoOpReason::TargetGone)
    );
}

#[test]
fn delete_needs_a_seen_trash_and_restore_wins() {
    let mut l = Log::new();
    l.file(nid(1), ROOT, "f", 1);
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(1) });
    let seen = l.now();
    // C restores; B, who saw only the trash, deletes: restore wins.
    l.op(C, seen, TreeOp::Restore { node: nid(1) });
    assert_eq!(
        l.op(B, seen, TreeOp::Delete { node: nid(1) }),
        Outcome::NoOp(NoOpReason::NotInTrash)
    );
    // Trashed again by C; B's delete from the old view does not apply to the new trash.
    let b = l.now();
    l.op(C, b, TreeOp::Trash { node: nid(1) });
    assert_eq!(
        l.op(B, seen, TreeOp::Delete { node: nid(1) }),
        Outcome::NoOp(NoOpReason::TrashUnseen)
    );
    let b = l.now();
    assert_eq!(l.op(B, b, TreeOp::Delete { node: nid(1) }), Outcome::Applied);
    assert_eq!(l.mem.blob_refs.len(), 0, "the deleted file's blobs are unreferenced");
}

#[test]
fn edit_wins_over_unseen_permanent_delete() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "dir");
    l.file(nid(2), nid(1), "f", 1);
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(1) });
    let base = l.now();
    l.op(B, base, TreeOp::Delete { node: nid(1) });
    assert!(l.node(nid(2)).is_none());
    // C, offline since before the trash, edits the file: it comes back next to where its
    // folder was, with only the new version.
    assert_eq!(
        l.op(
            C,
            base - 1,
            TreeOp::NewVersion { node: nid(2), base: Some(fid(1)), version: version(2) }
        ),
        Outcome::Resurrected
    );
    let f = l.node(nid(2)).unwrap();
    assert_eq!((f.parent, f.head), (ROOT, Some(fid(2))));
    // A create into the deleted folder from the same stale view is rescued as well.
    l.op(C, base - 1, TreeOp::CreateFolder { node: nid(3), parent: nid(1), name: "sub".into() });
    assert_eq!(l.parent(nid(3)), ROOT);
    // But a create into a deletion the author had seen is dropped.
    let b = l.now();
    assert_eq!(
        l.op(B, b, TreeOp::CreateFolder { node: nid(4), parent: nid(1), name: "x".into() }),
        Outcome::NoOp(NoOpReason::DroppedIntoDeleted)
    );
    assert!(l.node(nid(4)).is_none());
}

#[test]
fn restore_returns_to_the_original_place_or_the_nearest_visible() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "a");
    l.folder(nid(2), nid(1), "b");
    l.file(nid(3), nid(2), "f", 1);
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(3) });
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(1) });
    // Restoring the file while its folder is in the trash puts it at the nearest visible place.
    let b = l.now();
    l.op(A, b, TreeOp::Restore { node: nid(3) });
    assert_eq!(l.parent(nid(3)), ROOT);
    assert!(!l.in_trash(nid(3)));
    // Restoring a member of a trashed folder lifts it out as well.
    let b = l.now();
    l.op(A, b, TreeOp::Restore { node: nid(2) });
    assert_eq!(l.parent(nid(2)), ROOT);
    // Restoring next to a same-named sibling renames it.
    l.folder(nid(4), ROOT, "a");
    let b = l.now();
    l.op(A, b, TreeOp::Restore { node: nid(1) });
    assert_eq!(l.name(nid(1)), "a (conflict)");
}

#[test]
fn moving_a_concurrently_trashed_node_takes_it_out() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "dst");
    l.file(nid(2), ROOT, "f", 1);
    let base = l.now();
    l.op(B, base, TreeOp::Trash { node: nid(2) });
    l.op(C, base, TreeOp::Move { node: nid(2), parent: nid(1), name: None });
    assert!(!l.in_trash(nid(2)));
    assert_eq!(l.parent(nid(2)), nid(1));
}

#[test]
fn trashed_names_leave_the_namespace_until_restored() {
    let mut l = Log::new();
    l.file(nid(1), ROOT, "x", 1);
    let b = l.now();
    l.op(A, b, TreeOp::Trash { node: nid(1) });
    l.file(nid(2), ROOT, "x", 2);
    assert_eq!(l.name(nid(2)), "x");
    let b = l.now();
    l.op(A, b, TreeOp::Restore { node: nid(1) });
    assert_eq!(l.name(nid(1)), "x (conflict)");
}

#[test]
fn ops_on_unknown_or_deleted_nodes_change_nothing() {
    let mut l = Log::new();
    let b = l.now();
    assert_eq!(
        l.op(A, b, TreeOp::Rename { node: nid(9), name: "x".into() }),
        Outcome::NoOp(NoOpReason::Unknown)
    );
    assert_eq!(l.op(A, b, TreeOp::Trash { node: ROOT }), Outcome::NoOp(NoOpReason::Root));
    assert_eq!(
        l.op(A, b, TreeOp::Move { node: ROOT, parent: ROOT, name: None }),
        Outcome::NoOp(NoOpReason::Root)
    );
    l.folder(nid(1), ROOT, "d");
    let b = l.now();
    assert_eq!(
        l.op(A, b, TreeOp::NewVersion { node: nid(1), base: None, version: version(1) }),
        Outcome::NoOp(NoOpReason::NotAFile)
    );
    assert_eq!(
        l.op(A, b, TreeOp::CreateFolder { node: nid(1), parent: ROOT, name: "again".into() }),
        Outcome::NoOp(NoOpReason::Duplicate)
    );
}

#[test]
fn names_are_sanitised_identically_everywhere() {
    let mut l = Log::new();
    let b = l.now();
    l.op(A, b, TreeOp::CreateFolder { node: nid(1), parent: ROOT, name: "a/b\u{0}".into() });
    assert_eq!(l.name(nid(1)), "a_b_");
    l.op(A, b, TreeOp::SetMeta { node: nid(1), key: "favourite".into(), value: Some(vec![1]) });
    assert_eq!(l.mem.meta(nid(1)).unwrap().get("favourite"), Some(&vec![1]));
    let n = l.node(nid(1)).unwrap();
    assert_eq!(n.kind, NodeKind::Folder);
}

fn time(l: &Log, id: NodeId) -> Option<u64> {
    l.mem.modified(id).unwrap()
}

#[test]
fn folder_times_follow_their_own_changes_and_their_entries() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "a"); // 1
    l.folder(nid(2), ROOT, "b"); // 2
    assert_eq!(time(&l, nid(1)), Some(1000), "created");
    assert_eq!(time(&l, nid(2)), Some(2000));
    l.file(nid(3), nid(1), "f", 1); // 3
    assert_eq!(time(&l, nid(1)), Some(3000), "an entry was added");
    assert_eq!(time(&l, nid(2)), Some(2000));
    l.op(A, l.now(), TreeOp::Rename { node: nid(1), name: "a2".into() }); // 4
    assert_eq!(time(&l, nid(1)), Some(4000), "renamed");
    l.op(A, l.now(), TreeOp::Rename { node: nid(3), name: "g".into() }); // 5
    assert_eq!(time(&l, nid(1)), Some(5000), "an entry was renamed");
    let op = TreeOp::NewVersion { node: nid(3), base: Some(fid(1)), version: version(2) };
    assert_eq!(l.op(A, l.now(), op), Outcome::Applied); // 6
    assert_eq!(time(&l, nid(1)), Some(5000), "new content of an entry is not a folder change");
    let op = TreeOp::SetMeta { node: nid(1), key: "fav".into(), value: Some(vec![1]) };
    l.op(A, l.now(), op); // 7
    assert_eq!(time(&l, nid(1)), Some(5000), "attributes are not a folder change");
    l.op(A, l.now(), TreeOp::Move { node: nid(3), parent: nid(2), name: None }); // 8
    assert_eq!(time(&l, nid(1)), Some(8000), "an entry was moved out");
    assert_eq!(time(&l, nid(2)), Some(8000), "an entry was moved in");
    l.op(A, l.now(), TreeOp::Trash { node: nid(3) }); // 9
    assert_eq!(time(&l, nid(2)), Some(9000), "an entry went to the trash");
    l.op(A, l.now(), TreeOp::Restore { node: nid(3) }); // 10
    assert_eq!(time(&l, nid(2)), Some(10_000), "an entry came back");
    l.op(A, l.now(), TreeOp::Trash { node: nid(3) }); // 11
    assert_eq!(l.op(A, l.now(), TreeOp::Delete { node: nid(3) }), Outcome::Applied); // 12
    assert_eq!(time(&l, nid(2)), Some(11_000), "deleting from the trash changes no folder");
    assert_eq!(time(&l, nid(3)), None, "a deleted node has no time");
    l.op(A, l.now(), TreeOp::Move { node: nid(2), parent: nid(1), name: None }); // 13
    assert_eq!(time(&l, nid(2)), Some(13_000), "moved");
    assert_eq!(time(&l, nid(1)), Some(13_000), "a folder was moved in");
}

#[test]
fn a_folder_time_never_goes_back() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "a"); // 1000
    l.op_at(B, l.now(), TreeOp::Rename { node: nid(1), name: "b".into() }, 500);
    assert_eq!(l.name(nid(1)), "b");
    assert_eq!(time(&l, nid(1)), Some(1000), "an author with a slow clock");
    l.op_at(B, l.now(), TreeOp::Rename { node: nid(1), name: "c".into() }, 70_000);
    assert_eq!(time(&l, nid(1)), Some(70_000));
}

#[test]
fn the_local_view_shows_pending_folder_changes() {
    let mut l = Log::new();
    l.folder(nid(1), ROOT, "a"); // 1000
    let mut ov = tcore_meta::overlay::Overlay::new(&l.mem);
    let ctx = |counter: u64, ms: u64| ApplyCtx {
        stamp: Stamp { seq: u64::MAX, device: A, counter },
        base_seq: 1,
        authored_ms: ms,
        op_id: OpId([counter as u8; 16]),
    };
    let op = TreeOp::CreateFolder { node: nid(2), parent: nid(1), name: "b".into() };
    apply(&mut ov, &ctx(2, 50_000), &op).unwrap();
    assert_eq!(ov.modified(nid(2)).unwrap(), Some(50_000), "a pending folder has its time");
    assert_eq!(ov.modified(nid(1)).unwrap(), Some(50_000), "its parent gained an entry");
    let op = TreeOp::Rename { node: nid(1), name: "a2".into() };
    apply(&mut ov, &ctx(3, 60_000), &op).unwrap();
    assert_eq!(ov.modified(nid(1)).unwrap(), Some(60_000));
    assert_eq!(time(&l, nid(1)), Some(1000), "the base is not touched");
}
