// SPDX-License-Identifier: Apache-2.0
//! The photo library profile (`docs/format/photos.md`) on the tree rules: races, concurrent
//! edits, albums, and the timeline index at scale.
//!
//! Benchmark: `TDRIVE_PHOTO_BENCH=200000 cargo test --release -p tcore-meta --test photo
//! timeline_index_scales -- --nocapture` (the default run uses 20,000 assets).

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

use std::time::Instant;

use tcore_crypto::{DeviceId, OpId};
use tcore_meta::apply::{ApplyCtx, NoOpReason, Outcome, apply};
use tcore_meta::db::Db;
use tcore_meta::db::photo::{self as pdb, Scale, TimelineFilter};
use tcore_meta::photo::{
    self, ALBUMS_ROOT, AssetFacts, CaptureTime, K_ALBUM, K_ASSET, K_CAPTION, K_FAVORITE, K_TIME,
    LIBRARY_ROOT, TimeSource,
};
use tcore_meta::{NodeId, Stamp, TreeOp, TreeRead};

const A: DeviceId = DeviceId([0xa; 16]);
const B: DeviceId = DeviceId([0xb; 16]);

struct Log {
    db: Db,
    seq: u64,
    counters: std::collections::HashMap<DeviceId, u64>,
}

impl Log {
    fn new(db: Db) -> Self {
        let mut db = db;
        let tx = db.transaction().unwrap();
        tx.init_identity(tcore_crypto::AccountId([1; 16]), A).unwrap();
        tx.commit().unwrap();
        Self { db, seq: 0, counters: std::collections::HashMap::default() }
    }

    /// Applies a batch of `(device, base, op)` in one transaction.
    fn ops(&mut self, ops: Vec<(DeviceId, u64, TreeOp)>) -> Vec<Outcome> {
        let tx = self.db.transaction().unwrap();
        let mut out = Vec::with_capacity(ops.len());
        for (device, base, op) in ops {
            self.seq += 1;
            let counter = self.counters.entry(device).or_insert(0);
            *counter += 1;
            let mut opid = [0u8; 16];
            opid[..8].copy_from_slice(&self.seq.to_be_bytes());
            let ctx = ApplyCtx {
                stamp: Stamp { seq: self.seq, device, counter: *counter },
                base_seq: base,
                authored_ms: self.seq,
                op_id: OpId(opid),
            };
            out.push(apply(&mut tx.tree_at(self.seq), &ctx, &op).unwrap().outcome);
        }
        tx.commit().unwrap();
        out
    }

    fn op(&mut self, device: DeviceId, base: u64, op: TreeOp) -> Outcome {
        self.ops(vec![(device, base, op)]).pop().unwrap()
    }

    fn roots(&mut self) {
        let b = self.seq;
        self.ops(vec![
            (
                A,
                b,
                TreeOp::CreateFolder {
                    node: LIBRARY_ROOT,
                    parent: NodeId::ROOT,
                    name: photo::LIBRARY_NAME.into(),
                },
            ),
            (
                A,
                b,
                TreeOp::CreateFolder {
                    node: ALBUMS_ROOT,
                    parent: LIBRARY_ROOT,
                    name: photo::ALBUMS_NAME.into(),
                },
            ),
        ]);
    }
}

fn set(node: NodeId, key: &str, value: Option<Vec<u8>>) -> TreeOp {
    TreeOp::SetMeta { node, key: key.into(), value }
}

fn asset_ops(id: NodeId, t: i64, digest: [u8; 32]) -> Vec<TreeOp> {
    let facts = AssetFacts {
        kind: photo::kind::PHOTO,
        width: 4000,
        height: 3000,
        digest: Some(digest),
        ..AssetFacts::default()
    };
    let time = CaptureTime { utc_ms: t, tz_offset_min: Some(60), source: TimeSource::Embedded };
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

fn db_file(tag: &str) -> Db {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("photo-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!(
        "{tag}-{}-{}.sqlite3",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    Db::open(&path).unwrap()
}

#[test]
fn races_and_concurrent_edits_converge_on_the_tree_rules() {
    let mut log = Log::new(Db::open_in_memory().unwrap());
    log.roots();
    // A second device creating the roots concurrently: duplicate no-ops.
    assert_eq!(
        log.op(
            B,
            0,
            TreeOp::CreateFolder {
                node: LIBRARY_ROOT,
                parent: NodeId::ROOT,
                name: photo::LIBRARY_NAME.into()
            }
        ),
        Outcome::NoOp(NoOpReason::Duplicate)
    );
    // Two devices adopt the same upload: same derived ids; the later creates are no-ops.
    let name = [5u8; 16];
    let asset = photo::asset_for_source("phone/asset-1");
    let res = photo::resource_for_upload(&name);
    let base = log.seq;
    let first: Vec<_> =
        asset_ops(asset, 1_700_000_000_000, [1; 32]).into_iter().map(|op| (A, base, op)).collect();
    assert!(log.ops(first).iter().all(|o| *o == Outcome::Applied));
    let second = log.op(
        B,
        base,
        TreeOp::CreateFolder { node: asset, parent: LIBRARY_ROOT, name: "x".into() },
    );
    assert_eq!(second, Outcome::NoOp(NoOpReason::Duplicate));
    assert_eq!(photo::resource_for_upload(&name), res);

    // Concurrent caption edits: the later in log order wins on every device.
    let b0 = log.seq;
    log.op(A, b0, set(asset, K_CAPTION, Some(b"from A".to_vec())));
    log.op(B, b0, set(asset, K_CAPTION, Some(b"from B".to_vec())));
    assert_eq!(
        tcore_meta::db::SqlTree::new(log.db.conn(), None)
            .meta(asset)
            .unwrap()
            .get(K_CAPTION)
            .unwrap(),
        b"from B"
    );
    // A favourite set by B while A trashes: both apply; the index shows a trashed favourite.
    let b1 = log.seq;
    log.op(A, b1, TreeOp::Trash { node: asset });
    log.op(B, b1, set(asset, K_FAVORITE, Some(vec![1])));
    pdb::refresh_index(log.db.conn()).unwrap();
    let row = pdb::row(log.db.conn(), asset).unwrap().unwrap();
    assert!(row.trashed && row.favorite);
    assert_eq!(pdb::count(log.db.conn(), TimelineFilter::default()).unwrap(), 0);
    // Restore: back in the timeline.
    let b2 = log.seq;
    log.op(A, b2, TreeOp::Restore { node: asset });
    pdb::refresh_index(log.db.conn()).unwrap();
    assert_eq!(pdb::count(log.db.conn(), TimelineFilter::default()).unwrap(), 1);
    // A permanent delete that did not see a concurrent attribute edit still applies: attributes
    // do not protect against deletion (META-MODEL §4 protects creation, placement and content).
    // A concurrent new *resource* is rescued instead (the asset's content changed).
    let doomed = photo::asset_for_source("phone/asset-2");
    let b3 = log.seq;
    let mk: Vec<_> =
        asset_ops(doomed, 1_600_000_000_000, [2; 32]).into_iter().map(|op| (A, b3, op)).collect();
    log.ops(mk);
    let b4 = log.seq;
    log.op(A, b4, TreeOp::Trash { node: doomed });
    let b5 = log.seq;
    log.op(B, b5, set(doomed, K_CAPTION, Some(b"late edit".to_vec())));
    assert_eq!(log.op(A, b5, TreeOp::Delete { node: doomed }), Outcome::Applied);
    pdb::refresh_index(log.db.conn()).unwrap();
    assert_eq!(pdb::row(log.db.conn(), doomed).unwrap(), None);

    // Albums: concurrent membership adds on two devices both survive; a concurrent cycle of
    // two folders is resolved by the tree's move rule (one move is a no-op).
    let album = NodeId([0x31; 16]);
    let f1 = NodeId([0x41; 16]);
    let f2 = NodeId([0x42; 16]);
    let b6 = log.seq;
    log.ops(vec![
        (A, b6, TreeOp::CreateFolder { node: album, parent: ALBUMS_ROOT, name: "Album".into() }),
        (A, b6, set(album, K_ALBUM, Some(vec![1]))),
        (A, b6, TreeOp::CreateFolder { node: f1, parent: ALBUMS_ROOT, name: "F1".into() }),
        (A, b6, TreeOp::CreateFolder { node: f2, parent: ALBUMS_ROOT, name: "F2".into() }),
    ]);
    let other = NodeId([0x55; 16]);
    let b7 = log.seq;
    log.op(A, b7, set(album, &photo::member_key(asset), Some(b"V".to_vec())));
    log.op(B, b7, set(album, &photo::member_key(other), Some(b"V".to_vec())));
    let members: Vec<_> = tcore_meta::db::SqlTree::new(log.db.conn(), None)
        .meta(album)
        .unwrap()
        .into_keys()
        .filter_map(|k| photo::member_of_key(&k))
        .collect();
    assert_eq!(members.len(), 2);
    let b8 = log.seq;
    let m1 = log.op(A, b8, TreeOp::Move { node: f1, parent: f2, name: None });
    let m2 = log.op(B, b8, TreeOp::Move { node: f2, parent: f1, name: None });
    assert_eq!(m1, Outcome::Applied);
    assert!(matches!(m2, Outcome::NoOp(_)), "{m2:?}");
}

#[test]
fn timeline_index_scales() {
    let n: usize =
        std::env::var("TDRIVE_PHOTO_BENCH").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let mut log = Log::new(db_file("bench"));
    log.roots();
    // Ten years of photos, newest around 2025, a few per day with bursts.
    let start = Instant::now();
    let base_t: i64 = 1_420_070_400_000; // 2015-01-01
    let span: i64 = 10 * 365 * 86_400_000;
    let mut batch = Vec::with_capacity(15_000);
    let mut ids = Vec::with_capacity(n);
    for i in 0..n {
        let mut id = [0x11u8; 16];
        id[8..].copy_from_slice(&(i as u64).to_be_bytes());
        id[6] = 0x40;
        let id = NodeId(id);
        ids.push(id);
        let t = base_t + ((i as i64).wrapping_mul(2_654_435_761) % span).abs();
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let b = log.seq;
        for op in asset_ops(id, t, digest) {
            batch.push((A, b, op));
        }
        if batch.len() >= 15_000 {
            log.ops(std::mem::take(&mut batch));
        }
    }
    log.ops(batch);
    let applied = start.elapsed();
    let conn = log.db.conn();
    let t0 = Instant::now();
    assert_eq!(pdb::refresh_index(conn).unwrap(), n + 1, "every asset and the albums root");
    let refresh = t0.elapsed();
    assert_eq!(pdb::count(conn, TimelineFilter::default()).unwrap(), n as u64);
    let f = TimelineFilter::default();
    let time = |label: &str, f: &mut dyn FnMut()| {
        let t = Instant::now();
        let runs = 5;
        for _ in 0..runs {
            f();
        }
        let per = t.elapsed() / runs;
        println!("  {label:<34} {:>9.3} ms", per.as_secs_f64() * 1000.0);
        per
    };
    println!("timeline index, {n} assets (file database, WAL):");
    println!("  {:<34} {:>9.1} s", "apply 3 ops per asset (batched)", applied.as_secs_f64());
    println!("  {:<34} {:>9.1} ms", "initial index refresh", refresh.as_secs_f64() * 1000.0);
    let mut years = Vec::new();
    let y = time("sections: years", &mut || years = pdb::sections(conn, Scale::Year, f).unwrap());
    let mut months = Vec::new();
    let m =
        time("sections: months", &mut || months = pdb::sections(conn, Scale::Month, f).unwrap());
    let mut days = Vec::new();
    let d = time("sections: days", &mut || days = pdb::sections(conn, Scale::Day, f).unwrap());
    assert_eq!(years.iter().map(|s| s.count).sum::<u64>(), n as u64);
    assert_eq!(months.iter().map(|s| s.count).sum::<u64>(), n as u64);
    assert_eq!(days.iter().map(|s| s.count).sum::<u64>(), n as u64);
    assert!(years.windows(2).all(|w| w[0].key > w[1].key));
    let mut first = Vec::new();
    let p1 = time("first page (200)", &mut || first = pdb::page(conn, f, None, None, 200).unwrap());
    assert_eq!(first.len(), 200.min(n));
    assert!(first.windows(2).all(|w| (w[0].t, w[0].id) > (w[1].t, w[1].id)));
    // Walk to the middle, then time a deep page.
    let mut cursor = None;
    let mut seen = 0usize;
    while seen < n / 2 {
        let p = pdb::page(conn, f, None, cursor, 2000).unwrap();
        if p.is_empty() {
            break;
        }
        seen += p.len();
        let last = p.last().unwrap();
        cursor = Some((last.t, last.id));
    }
    let mut deep = Vec::new();
    let p2 = time("page at the middle (200)", &mut || {
        deep = pdb::page(conn, f, None, cursor, 200).unwrap();
    });
    assert!(!deep.is_empty());
    let mid_month = months[months.len() / 2].key;
    let mut within = Vec::new();
    let p3 = time("first page of one month (200)", &mut || {
        within = pdb::page(conn, f, Some((Scale::Month, mid_month)), None, 200).unwrap();
    });
    assert!(within.iter().all(|r| r.ymd / 100 == mid_month));
    let mut digest = [0u8; 32];
    digest[..8].copy_from_slice(&((n / 3) as u64).to_le_bytes());
    let dg = time("duplicate lookup by digest", &mut || {
        assert_eq!(pdb::by_digest(conn, &digest).unwrap(), vec![ids[n / 3]]);
    });
    // The change log: a first look knows nothing (read everything), later looks name the days.
    let (cursor, unknown) = pdb::changed_days(conn, 0).unwrap();
    assert_eq!(unknown, None);
    let day_of = |id: NodeId| {
        days.iter()
            .find(|s| {
                pdb::page(conn, f, Some((Scale::Day, s.key)), None, 2000)
                    .unwrap()
                    .iter()
                    .any(|r| r.id == id)
            })
            .map(|s| s.key)
    };
    let (d7, d8) = (day_of(ids[7]).unwrap(), day_of(ids[8]).unwrap());
    // An edit (favourite) and a trash, then the incremental refresh.
    let b = log.seq;
    log.ops(vec![
        (A, b, set(ids[7], K_FAVORITE, Some(vec![1]))),
        (A, b, TreeOp::Trash { node: ids[8] }),
    ]);
    let conn = log.db.conn();
    let t1 = Instant::now();
    assert_eq!(pdb::refresh_index(conn).unwrap(), 2);
    let inc = t1.elapsed();
    println!("  {:<34} {:>9.3} ms", "refresh after 2 changes", inc.as_secs_f64() * 1000.0);
    let (next, changed) = pdb::changed_days(conn, cursor).unwrap();
    let mut changed = changed.expect("the days are known");
    changed.sort_unstable();
    let mut expected = vec![d7, d8];
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(changed, expected);
    assert_eq!(pdb::changed_days(conn, next).unwrap().1, Some(Vec::new()), "nothing since");
    // A change re-read the incremental way: the changed days' sections, not every section.
    let mut patched = Vec::new();
    let dd = time("sections of the changed days only", &mut || {
        patched = pdb::day_sections(conn, f, &changed).unwrap();
    });
    let full_days = pdb::sections(conn, Scale::Day, f).unwrap();
    for s in &patched {
        assert_eq!(full_days.iter().find(|x| x.key == s.key), Some(s));
    }
    println!(
        "  per change: all day sections {:.3} ms, changed days only {:.3} ms",
        d.as_secs_f64() * 1000.0,
        dd.as_secs_f64() * 1000.0
    );
    assert_eq!(pdb::count(conn, f).unwrap(), n as u64 - 1);
    assert_eq!(pdb::count(conn, TimelineFilter { favorites_only: true, ..f }).unwrap(), 1);
    // Rebuild from scratch agrees.
    let t2 = Instant::now();
    pdb::rebuild_index(conn).unwrap();
    println!("  {:<34} {:>9.1} ms", "full rebuild", t2.elapsed().as_secs_f64() * 1000.0);
    assert_eq!(pdb::count(conn, f).unwrap(), n as u64 - 1);
    // Generous bounds (debug builds, shared CI machines): interactive queries stay interactive.
    if n <= 200_000 {
        for (label, dur) in [
            ("years", y),
            ("months", m),
            ("days", d),
            ("page", p1),
            ("deep page", p2),
            ("month page", p3),
            ("digest", dg),
        ] {
            assert!(dur.as_millis() < 2_000, "{label}: {dur:?}");
        }
    }
}
