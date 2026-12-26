// SPDX-License-Identifier: Apache-2.0
//! Albums hidden from the Library (schema version 8, `p.nolib`): the timeline, its sections and
//! counts leave out the members of a flagged album (or of every album while the albums root is
//! flagged), the albums keep them, and every way the flag or the membership changes is followed.

#![allow(clippy::cast_possible_wrap, clippy::too_many_lines)]

use tcore_crypto::{DeviceId, OpId};
use tcore_meta::apply::{ApplyCtx, apply};
use tcore_meta::db::photo::{self as pdb, Scale, TimelineFilter};
use tcore_meta::db::{Connection, Db, SqlTree};
use tcore_meta::photo::{
    self, ALBUMS_ROOT, AssetFacts, CaptureTime, K_ALBUM, K_ASSET, K_HIDDEN, K_HIDE_FROM_LIBRARY,
    K_TIME, LIBRARY_ROOT, TimeSource, kind,
};
use tcore_meta::{NodeId, Stamp, TreeOp};

const A: DeviceId = DeviceId([0xa; 16]);
const DAY: i64 = 86_400_000;
const T0: i64 = 1_796_083_200_000;

struct Log<'c> {
    conn: &'c Connection,
    seq: u64,
}

impl Log<'_> {
    fn ops(&mut self, ops: Vec<TreeOp>) {
        self.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        for op in ops {
            self.seq += 1;
            let mut opid = [0u8; 16];
            opid[..8].copy_from_slice(&self.seq.to_be_bytes());
            let ctx = ApplyCtx {
                stamp: Stamp { seq: self.seq, device: A, counter: self.seq },
                base_seq: self.seq - 1,
                authored_ms: self.seq,
                op_id: OpId(opid),
            };
            apply(&mut SqlTree::new(self.conn, None).at(self.seq), &ctx, &op).unwrap();
        }
        self.conn.execute_batch("COMMIT").unwrap();
    }
}

fn nid(i: u64) -> NodeId {
    let mut b = [0x22u8; 16];
    b[8..].copy_from_slice(&i.to_be_bytes());
    b[6] = 0x40;
    NodeId(b)
}

fn album_id(i: u64) -> NodeId {
    let mut b = nid(i).0;
    b[0] = 0x44;
    NodeId(b)
}

fn set(node: NodeId, key: &str, value: Option<Vec<u8>>) -> TreeOp {
    TreeOp::SetMeta { node, key: key.into(), value }
}

fn asset(i: u64) -> Vec<TreeOp> {
    let id = nid(i);
    let facts =
        AssetFacts { kind: kind::PHOTO, width: 4000, height: 3000, ..AssetFacts::default() };
    let time = CaptureTime {
        utc_ms: T0 + (i as i64) * DAY,
        tz_offset_min: Some(0),
        source: TimeSource::Embedded,
    };
    vec![
        TreeOp::CreateFolder {
            node: id,
            parent: LIBRARY_ROOT,
            name: tcore_meta::sealed::id_hex(id.as_bytes()),
        },
        set(id, K_ASSET, Some(facts.encode())),
        set(id, K_TIME, Some(time.encode())),
    ]
}

fn album(i: u64, members: &[u64]) -> Vec<TreeOp> {
    let id = album_id(i);
    let mut ops = vec![
        TreeOp::CreateFolder {
            node: id,
            parent: ALBUMS_ROOT,
            name: tcore_meta::sealed::id_hex(id.as_bytes()),
        },
        set(id, K_ALBUM, Some(vec![1])),
    ];
    for m in members {
        ops.push(member(i, *m, true));
    }
    ops
}

fn member(album: u64, asset: u64, add: bool) -> TreeOp {
    set(album_id(album), &photo::member_key(nid(asset)), add.then(|| b"a1".to_vec()))
}

fn flag(node: NodeId, on: bool) -> TreeOp {
    set(node, K_HIDE_FROM_LIBRARY, on.then(|| vec![1]))
}

fn timeline(conn: &Connection) -> Vec<u64> {
    timeline_of(conn, TimelineFilter::default())
}

fn timeline_of(conn: &Connection, f: TimelineFilter) -> Vec<u64> {
    pdb::refresh_index(conn).unwrap();
    let mut v: Vec<u64> = pdb::page(conn, f, None, None, 1000)
        .unwrap()
        .iter()
        .map(|r| u64::from_be_bytes(r.id.0[8..].try_into().unwrap()))
        .collect();
    v.sort_unstable();
    v
}

fn hidden_set(conn: &Connection) -> Vec<u64> {
    pdb::refresh_index(conn).unwrap();
    let mut v: Vec<u64> = pdb::library_hidden_ids(conn)
        .unwrap()
        .iter()
        .map(|id| u64::from_be_bytes(id.0[8..].try_into().unwrap()))
        .collect();
    v.sort_unstable();
    v
}

fn library(log: &mut Log<'_>) {
    log.ops(vec![
        TreeOp::CreateFolder {
            node: LIBRARY_ROOT,
            parent: NodeId::ROOT,
            name: photo::LIBRARY_NAME.into(),
        },
        TreeOp::CreateFolder {
            node: ALBUMS_ROOT,
            parent: LIBRARY_ROOT,
            name: photo::ALBUMS_NAME.into(),
        },
    ]);
    for i in 1..=6 {
        log.ops(asset(i));
    }
    // Album 1: photos 1, 2, 3. Album 2: photos 3, 4. Photo 5 in no album, 6 hidden per photo
    // and in album 1 too.
    log.ops(album(1, &[1, 2, 3, 6]));
    log.ops(album(2, &[3, 4]));
    log.ops(vec![set(nid(6), K_HIDDEN, Some(vec![1]))]);
}

#[test]
fn a_flagged_album_leaves_the_timeline_and_keeps_its_photos() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    library(&mut log);
    // Albums without the key (as every older album): nothing changes.
    assert_eq!(timeline(conn), vec![1, 2, 3, 4, 5]);
    assert!(hidden_set(conn).is_empty());

    log.ops(vec![flag(album_id(1), true)]);
    // 3 is also in album 2 (not flagged): one flagged album is enough.
    assert_eq!(timeline(conn), vec![4, 5]);
    assert_eq!(hidden_set(conn), vec![1, 2, 3], "6 stays hidden per photo, not by the album");
    // Sections and counts follow.
    let total: u64 = pdb::sections(conn, Scale::Day, TimelineFilter::default())
        .unwrap()
        .iter()
        .map(|s| s.count)
        .sum();
    assert_eq!(total, 2);
    assert_eq!(pdb::count(conn, TimelineFilter::default()).unwrap(), 2);
    assert_eq!(pdb::counts(conn, false, false).unwrap().total, 2);
    // The Hidden album is unchanged: only the photo hidden per photo.
    assert_eq!(
        timeline_of(conn, TimelineFilter { hidden: true, ..TimelineFilter::default() }),
        vec![6]
    );
    // The rows themselves tell the two kinds apart.
    let r1 = pdb::row(conn, nid(1)).unwrap().unwrap();
    assert!(r1.library_hidden && !r1.hidden);
    let r6 = pdb::row(conn, nid(6)).unwrap().unwrap();
    assert!(r6.hidden && !r6.library_hidden);

    // A photo added to the flagged album leaves; a photo removed comes back.
    log.ops(vec![member(1, 5, true)]);
    assert_eq!(timeline(conn), vec![4]);
    log.ops(vec![member(1, 2, false)]);
    assert_eq!(timeline(conn), vec![2, 4]);

    // A trashed photo of the album is in the trash, not hidden from it.
    log.ops(vec![TreeOp::Trash { node: nid(1) }]);
    assert_eq!(
        timeline_of(conn, TimelineFilter { trashed: true, ..TimelineFilter::default() }),
        vec![1]
    );
    log.ops(vec![TreeOp::Restore { node: nid(1) }]);
    assert_eq!(timeline(conn), vec![2, 4]);

    // Flag off: everything back.
    log.ops(vec![flag(album_id(1), false)]);
    assert_eq!(timeline(conn), vec![1, 2, 3, 4, 5]);
    assert!(hidden_set(conn).is_empty());
}

#[test]
fn trashing_or_deleting_a_flagged_album_returns_its_photos() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    library(&mut log);
    log.ops(vec![flag(album_id(1), true)]);
    assert_eq!(timeline(conn), vec![4, 5]);
    log.ops(vec![TreeOp::Trash { node: album_id(1) }]);
    assert_eq!(timeline(conn), vec![1, 2, 3, 4, 5]);
    log.ops(vec![TreeOp::Restore { node: album_id(1) }]);
    assert_eq!(timeline(conn), vec![4, 5]);
    log.ops(vec![TreeOp::Trash { node: album_id(1) }, TreeOp::Delete { node: album_id(1) }]);
    assert_eq!(timeline(conn), vec![1, 2, 3, 4, 5]);
}

#[test]
fn the_account_wide_setting_overrides_every_album() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    library(&mut log);
    log.ops(vec![flag(album_id(2), true)]);
    assert_eq!(timeline(conn), vec![1, 2, 5]);

    // On: the members of every album leave, whatever their album says.
    log.ops(vec![flag(ALBUMS_ROOT, true)]);
    assert_eq!(timeline(conn), vec![5]);
    assert_eq!(hidden_set(conn), vec![1, 2, 3, 4]);
    // A new album's photos and a new member follow at once.
    log.ops(album(3, &[5]));
    assert_eq!(timeline(conn), Vec::<u64>::new());
    log.ops(vec![member(3, 5, false)]);
    assert_eq!(timeline(conn), vec![5]);

    // Off: the per-album flag decides again (album 2 still hides 3 and 4).
    log.ops(vec![flag(ALBUMS_ROOT, false)]);
    assert_eq!(timeline(conn), vec![1, 2, 5]);
    log.ops(vec![flag(album_id(2), false)]);
    assert_eq!(timeline(conn), vec![1, 2, 3, 4, 5]);
}

#[test]
fn the_index_survives_a_rebuild() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    library(&mut log);
    log.ops(vec![flag(album_id(1), true)]);
    assert_eq!(timeline(conn), vec![4, 5]);
    pdb::rebuild_index(conn).unwrap();
    assert_eq!(timeline(conn), vec![4, 5]);
    // The same-photo search still sees every asset (hidden from the Library included).
    let all = pdb::in_time_window(conn, T0, T0 + 10 * DAY).unwrap();
    assert_eq!(all.len(), 6);
}
