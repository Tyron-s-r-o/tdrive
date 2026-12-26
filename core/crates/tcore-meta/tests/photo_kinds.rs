// SPDX-License-Identifier: Apache-2.0
//! The timeline index by media class (schema version 4): kind filters on sections, keyset
//! pages and counts, library sizes, the indexes that keep a page `O(page)`, and the migration
//! of a version 3 database that already holds a library.
//!
//! Benchmark of a rare class at scale: `TDRIVE_PHOTO_BENCH=200000 cargo test --release -p
//! tcore-meta --test photo_kinds rare_class_pages_scale -- --nocapture` (default 20,000 assets).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cast_precision_loss
)]

use std::time::Instant;

use tcore_crypto::{BlobId, CollectionId, DeviceId, FileId, OpId};
use tcore_meta::apply::{ApplyCtx, apply};
use tcore_meta::db::photo::{self as pdb, KindCounts, MediaSet, Scale, TimelineFilter, media};
use tcore_meta::db::{Connection, Db, MIGRATIONS, SqlTree, configure, migrate};
use tcore_meta::photo::{
    self, ALBUMS_ROOT, AssetFacts, CaptureTime, K_ASSET, K_FAVORITE, K_TIME, LIBRARY_ROOT,
    TimeSource, kind,
};
use tcore_meta::{Content, NodeId, Stamp, TreeOp, Version, WrappedFileKey};

const A: DeviceId = DeviceId([0xa; 16]);
const DAY: i64 = 86_400_000;
/// 2026-12-01 00:00 UTC.
const T0: i64 = 1_796_083_200_000;

/// Applies ops to a connection (any schema version that has the tree tables).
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

    fn roots(&mut self) {
        self.ops(vec![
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
    }
}

fn nid(i: u64) -> NodeId {
    let mut b = [0x22u8; 16];
    b[8..].copy_from_slice(&i.to_be_bytes());
    b[6] = 0x40;
    NodeId(b)
}

fn res_id(i: u64, n: u8) -> NodeId {
    let mut b = nid(i).0;
    b[0] = 0x33;
    b[1] = n;
    NodeId(b)
}

fn version(i: u64, n: u8, size: u64) -> Version {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&i.to_be_bytes());
    id[8] = n;
    id[9] = 0x55;
    Version {
        id: FileId(id),
        size,
        modified_ms: 0,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Packed {
            pack: BlobId([n; 16]),
            offset: 8,
            length: u32::try_from(size + 48).unwrap(),
        },
    }
}

fn set(node: NodeId, key: &str, value: Option<Vec<u8>>) -> TreeOp {
    TreeOp::SetMeta { node, key: key.into(), value }
}

/// An asset of `kind` taken at `t`, with one resource of `size` bytes per entry of `sizes`.
fn asset(i: u64, flags: u32, t: i64, sizes: &[u64]) -> Vec<TreeOp> {
    let id = nid(i);
    let facts = AssetFacts { kind: flags, width: 4000, height: 3000, ..AssetFacts::default() };
    let time = CaptureTime { utc_ms: t, tz_offset_min: Some(0), source: TimeSource::Embedded };
    let mut ops = vec![
        TreeOp::CreateFolder {
            node: id,
            parent: LIBRARY_ROOT,
            name: tcore_meta::sealed::id_hex(id.as_bytes()),
        },
        set(id, K_ASSET, Some(facts.encode())),
        set(id, K_TIME, Some(time.encode())),
    ];
    for (n, size) in sizes.iter().enumerate() {
        let n = n as u8;
        ops.push(TreeOp::CreateFile {
            node: res_id(i, n),
            parent: id,
            name: format!("r{n}"),
            version: version(i, n, *size),
        });
    }
    ops
}

fn file_db(tag: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("photo-kind-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!(
        "{tag}-{}-{}.sqlite3",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn filter(media: MediaSet) -> TimelineFilter {
    TimelineFilter { media, ..TimelineFilter::default() }
}

/// Every row of a filter, walking the whole timeline in pages of `limit`.
fn walk(conn: &Connection, f: TimelineFilter, limit: usize) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = pdb::page(conn, f, None, cursor, limit).unwrap();
        assert!(page.len() <= limit);
        assert!(page.windows(2).all(|w| (w[0].t, w[0].id) > (w[1].t, w[1].id)), "newest first");
        let Some(last) = page.last() else { return out };
        cursor = Some((last.t, last.id));
        out.extend(page.iter().map(|r| r.id));
    }
}

/// The library of the kind tests: (index, kind flags, day, resource sizes).
const LIBRARY: &[(u64, u32, i64, &[u64])] = &[
    (1, kind::PHOTO, 0, &[3_000_000]),
    (2, kind::PHOTO | kind::LIVE, 0, &[2_000_000, 1_500_000]),
    (3, kind::VIDEO, 1, &[50_000_000]),
    (4, kind::PHOTO | kind::SCREENSHOT, 1, &[400_000]),
    (5, kind::VIDEO | kind::SLOW_MOTION, 2, &[80_000_000]),
    (6, kind::VIDEO | kind::SCREENSHOT, 2, &[9_000_000]),
    (7, kind::PHOTO | kind::BURST, 3, &[]),
    (8, 0, 3, &[100]),
];

fn build(log: &mut Log<'_>) {
    log.roots();
    for (i, flags, day, sizes) in LIBRARY {
        log.ops(asset(*i, *flags, T0 + day * DAY + (*i as i64) * 1000, sizes));
    }
}

fn ids(list: &[u64]) -> Vec<NodeId> {
    list.iter().map(|i| nid(*i)).collect()
}

#[test]
fn kind_filters_sections_pages_counts_and_sizes() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    build(&mut log);
    pdb::refresh_index(conn).unwrap();

    // Classes: a video flag wins; a Live Photo, a burst and an asset without flags are photos.
    let class = |i: u64| pdb::row(conn, nid(i)).unwrap().unwrap().media();
    assert_eq!(
        (1..=8).map(class).collect::<Vec<_>>(),
        [
            media::PHOTO,
            media::PHOTO,
            media::VIDEO,
            media::SCREENSHOT,
            media::VIDEO,
            media::VIDEO,
            media::PHOTO,
            media::PHOTO
        ]
    );

    // Pages, newest first, in every page size: each filter lists exactly its classes.
    let expect = |set: MediaSet| -> Vec<NodeId> {
        let mut rows: Vec<(i64, NodeId)> = LIBRARY
            .iter()
            .filter(|(_, flags, _, _)| set.contains(media::of(*flags)))
            .map(|(i, _, day, _)| (T0 + day * DAY + (*i as i64) * 1000, nid(*i)))
            .collect();
        rows.sort_by(|a, b| b.cmp(a));
        rows.into_iter().map(|r| r.1).collect()
    };
    for set in [
        MediaSet::ALL,
        MediaSet::VIDEOS,
        MediaSet::PHOTOS,
        MediaSet::SCREENSHOTS,
        MediaSet::of(true, false, true),
        MediaSet::of(true, true, false),
        MediaSet::of(false, true, true),
    ] {
        for limit in [1, 2, 3, 100] {
            assert_eq!(walk(conn, filter(set), limit), expect(set), "{set:?} by {limit}");
        }
        assert_eq!(pdb::count(conn, filter(set)).unwrap(), expect(set).len() as u64, "{set:?}");
    }
    assert_eq!(walk(conn, filter(MediaSet::VIDEOS), 2), ids(&[6, 5, 3]));
    assert!(walk(conn, filter(MediaSet::NONE), 10).is_empty());
    assert_eq!(pdb::count(conn, filter(MediaSet::NONE)).unwrap(), 0);

    // Sections of a class, with their video counts.
    let days = pdb::sections(conn, Scale::Day, filter(MediaSet::ALL)).unwrap();
    assert_eq!(
        days.iter().map(|s| (s.count, s.videos)).collect::<Vec<_>>(),
        [(2, 0), (2, 2), (2, 1), (2, 0)]
    );
    let video_days = pdb::sections(conn, Scale::Day, filter(MediaSet::VIDEOS)).unwrap();
    assert_eq!(
        video_days.iter().map(|s| (s.key, s.count, s.videos)).collect::<Vec<_>>(),
        [(20_261_203, 2, 2), (20_261_202, 1, 1)]
    );
    let month = pdb::sections(conn, Scale::Month, filter(MediaSet::of(true, false, true))).unwrap();
    assert_eq!(
        month.iter().map(|s| (s.key, s.count, s.videos)).collect::<Vec<_>>(),
        [(202_612, 7, 3)]
    );
    // A page within a section keeps the class.
    let within =
        pdb::page(conn, filter(MediaSet::VIDEOS), Some((Scale::Day, 20_261_203)), None, 10)
            .unwrap();
    assert_eq!(within.iter().map(|r| r.id).collect::<Vec<_>>(), ids(&[6, 5]));
    let within =
        pdb::page(conn, filter(MediaSet::PHOTOS), Some((Scale::Day, 20_261_202)), None, 10)
            .unwrap();
    assert!(within.is_empty(), "day 2 holds a video and a screenshot");

    // Counts and sizes.
    let all = pdb::counts(conn, false, false).unwrap();
    assert_eq!(
        all,
        KindCounts {
            total: 8,
            photos: 5,
            videos: 3,
            live_photos: 1,
            screenshots: 1,
            favorites: 0,
            bytes: 3_000_000 + 3_500_000 + 50_000_000 + 400_000 + 80_000_000 + 9_000_000 + 100,
            video_bytes: 139_000_000,
        }
    );

    // Edits: a favourite, a trashed video, a new version of a resource, a resource added later.
    log.ops(vec![
        set(nid(2), K_FAVORITE, Some(vec![1])),
        TreeOp::Trash { node: nid(3) },
        TreeOp::NewVersion {
            node: res_id(1, 0),
            base: Some(version(1, 0, 0).id),
            version: version(1, 9, 3_100_000),
        },
        TreeOp::CreateFile {
            node: res_id(7, 0),
            parent: nid(7),
            name: "late".into(),
            version: version(7, 0, 700),
        },
    ]);
    pdb::refresh_index(conn).unwrap();
    let after = pdb::counts(conn, false, false).unwrap();
    assert_eq!((after.total, after.videos, after.favorites), (7, 2, 1));
    assert_eq!(
        after.bytes,
        all.bytes - 50_000_000 + 100_000 + 700,
        "the trashed video leaves, a new version and a late resource count"
    );
    assert_eq!(pdb::row(conn, nid(7)).unwrap().unwrap().bytes, 700);
    let trash = pdb::counts(conn, true, false).unwrap();
    assert_eq!(
        (trash.total, trash.videos, trash.bytes, trash.video_bytes),
        (1, 1, 50_000_000, 50_000_000)
    );
    assert_eq!(
        walk(conn, TimelineFilter { favorites_only: true, ..filter(MediaSet::PHOTOS) }, 1),
        ids(&[2])
    );
    assert!(
        walk(conn, TimelineFilter { favorites_only: true, ..filter(MediaSet::VIDEOS) }, 1)
            .is_empty()
    );
    // A resource deleted for good shrinks its asset.
    log.ops(vec![TreeOp::Trash { node: res_id(2, 1) }, TreeOp::Delete { node: res_id(2, 1) }]);
    pdb::refresh_index(conn).unwrap();
    assert_eq!(pdb::row(conn, nid(2)).unwrap().unwrap().bytes, 2_000_000);
    // The full rebuild agrees with the incremental index.
    let before: Vec<_> = walk(conn, filter(MediaSet::ALL), 3)
        .iter()
        .map(|id| pdb::row(conn, *id).unwrap())
        .collect();
    pdb::rebuild_index(conn).unwrap();
    let rebuilt: Vec<_> = walk(conn, filter(MediaSet::ALL), 3)
        .iter()
        .map(|id| pdb::row(conn, *id).unwrap())
        .collect();
    assert_eq!(before, rebuilt);
}

fn plan(conn: &Connection, sql_of: impl FnOnce() -> String) -> String {
    let sql = sql_of();
    let mut st = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let rows = st
        .query_map(
            rusqlite::params![0, 0, i32::MIN, i32::MAX, i64::MAX, vec![0xffu8; 16], 100],
            |r| r.get::<_, String>(3),
        )
        .unwrap();
    rows.map(Result::unwrap).collect::<Vec<_>>().join(" | ")
}

#[test]
fn a_class_pages_on_its_own_index_without_sorting_the_library() {
    let db = Db::open_in_memory().unwrap();
    let conn = db.conn();
    for set in [MediaSet::VIDEOS, MediaSet::PHOTOS, MediaSet::SCREENSHOTS] {
        let p = plan(conn, || pdb::page_sql(filter(set), false));
        assert!(p.contains("p_asset_media"), "{set:?}: {p}");
        assert!(!p.contains("TEMP B-TREE"), "{set:?} sorts: {p}");
    }
    // Two classes: one ordered scan each; only their (at most 2 × limit) rows are sorted.
    let p = plan(conn, || pdb::page_sql(filter(MediaSet::of(true, false, true)), false));
    assert_eq!(p.matches("p_asset_media").count(), 2, "{p}");
    let p = plan(conn, || pdb::page_sql(filter(MediaSet::ALL), false));
    assert!(p.contains("p_asset_time") && !p.contains("TEMP B-TREE"), "{p}");
}

#[test]
fn rare_class_pages_scale() {
    let n: u64 =
        std::env::var("TDRIVE_PHOTO_BENCH").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000);
    let path = file_db("rare");
    let db = Db::open(&path).unwrap();
    let conn = db.conn();
    let mut log = Log { conn, seq: 0 };
    log.roots();
    // One asset in a hundred is a video, one in fifty a screenshot.
    let span: i64 = 10 * 365 * DAY;
    let mut batch = Vec::new();
    let mut videos = 0u64;
    for i in 0..n {
        let flags = if i % 100 == 7 {
            videos += 1;
            kind::VIDEO
        } else if i % 50 == 3 {
            kind::PHOTO | kind::SCREENSHOT
        } else {
            kind::PHOTO
        };
        let t = T0 - ((i as i64).wrapping_mul(2_654_435_761) % span).abs();
        batch.extend(asset(i, flags, t, &[1000]));
        if batch.len() >= 20_000 {
            log.ops(std::mem::take(&mut batch));
        }
    }
    log.ops(batch);
    let t = Instant::now();
    pdb::refresh_index(conn).unwrap();
    println!("{n} assets: index refresh {:.1} ms", t.elapsed().as_secs_f64() * 1000.0);
    let f = filter(MediaSet::VIDEOS);
    let time = |label: &str, run: &mut dyn FnMut()| {
        let t = Instant::now();
        for _ in 0..5 {
            run();
        }
        let per = t.elapsed() / 5;
        println!("  {label:<36} {:>9.3} ms", per.as_secs_f64() * 1000.0);
        per
    };
    let c = time("counts by kind", &mut || {
        assert_eq!(pdb::counts(conn, false, false).unwrap().videos, videos);
    });
    let s = time("video day sections", &mut || {
        assert_eq!(
            pdb::sections(conn, Scale::Day, f).unwrap().iter().map(|s| s.count).sum::<u64>(),
            videos
        );
    });
    // Walk to the oldest video page, then time it and the default timeline's.
    let mut cursor = None;
    let mut seen = 0;
    loop {
        let p = pdb::page(conn, f, None, cursor, 100).unwrap();
        if p.len() < 100 {
            break;
        }
        seen += p.len();
        cursor = p.last().map(|r| (r.t, r.id));
    }
    assert!(seen as u64 >= videos.saturating_sub(100));
    let deep = time("deepest video page (100)", &mut || {
        let _ = pdb::page(conn, f, None, cursor, 100).unwrap();
    });
    let first = time("first video page (100)", &mut || {
        assert_eq!(pdb::page(conn, f, None, None, 100).unwrap().len(), 100.min(videos as usize));
    });
    let mixed = time("first photos + videos page (200)", &mut || {
        let _ = pdb::page(conn, filter(MediaSet::of(true, false, true)), None, None, 200).unwrap();
    });
    drop(db);
    let _ = std::fs::remove_file(&path);
    if n <= 200_000 {
        for (label, d) in [
            ("counts", c),
            ("sections", s),
            ("deep page", deep),
            ("first page", first),
            ("mixed page", mixed),
        ] {
            assert!(d.as_millis() < 2_000, "{label}: {d:?}");
        }
    }
}

#[test]
fn a_version_3_profile_migrates_in_place() {
    let path = file_db("v3");
    {
        // A version 3 database (as the previous build left it) with a refreshed index.
        let mut conn = Connection::open(&path).unwrap();
        configure(&conn, true).unwrap();
        migrate(&mut conn, &MIGRATIONS[..3]).unwrap();
        // This build's apply rules keep folder times (schema 6): the column exists only while
        // the tree is built, so the file is a version 3 file again before it is reopened.
        conn.execute_batch("ALTER TABLE r_node ADD COLUMN modified INTEGER").unwrap();
        let mut log = Log { conn: &conn, seq: 0 };
        build(&mut log);
        conn.execute_batch("ALTER TABLE r_node DROP COLUMN modified").unwrap();
        let assets: Vec<Vec<u8>> = conn
            .prepare("SELECT id FROM p_dirty")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        conn.execute_batch("BEGIN").unwrap();
        for raw in assets {
            let id = NodeId(raw.as_slice().try_into().unwrap());
            if let Some(r) = pdb::compute_row(&conn, id).unwrap() {
                conn.execute(
                    "INSERT INTO p_asset (id, t, tz, ymd, kind, fav, hidden, trashed, width, height, duration, digest) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)",
                    rusqlite::params![
                        r.id.as_bytes().as_slice(),
                        r.t,
                        r.tz.map(i64::from),
                        r.ymd,
                        i64::from(r.kind),
                        i64::from(r.favorite),
                        i64::from(r.hidden),
                        i64::from(r.trashed),
                        i64::from(r.width),
                        i64::from(r.height),
                        r.duration_ms as i64
                    ],
                )
                .unwrap();
            }
            conn.execute("DELETE FROM p_dirty WHERE id = ?1", [id.as_bytes().as_slice()]).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        let v: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, 3);
    }
    // The new build opens it: migrated in place, nothing re-imported.
    let db = Db::open(&path).unwrap();
    assert_eq!(db.schema_version().unwrap(), tcore_meta::db::SCHEMA_VERSION);
    let conn = db.conn();
    let dirty: i64 = conn.query_row("SELECT count(*) FROM p_dirty", [], |r| r.get(0)).unwrap();
    assert_eq!(dirty, LIBRARY.len() as i64, "every asset waits for its sizes");
    // Classes are there before any refresh.
    let classes: Vec<(Vec<u8>, i64)> = conn
        .prepare("SELECT id, media FROM p_asset ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(classes.iter().filter(|c| c.1 == i64::from(media::VIDEO)).count(), 3);
    assert_eq!(pdb::refresh_index(conn).unwrap(), LIBRARY.len());
    let counts = pdb::counts(conn, false, false).unwrap();
    assert_eq!((counts.total, counts.videos, counts.live_photos, counts.screenshots), (8, 3, 1, 1));
    assert_eq!(counts.video_bytes, 139_000_000);
    assert_eq!(walk(conn, filter(MediaSet::VIDEOS), 2), ids(&[6, 5, 3]));
    // The new triggers work on the migrated file.
    let mut log = Log { conn, seq: 100 };
    log.ops(vec![TreeOp::CreateFile {
        node: res_id(7, 0),
        parent: nid(7),
        name: "late".into(),
        version: version(7, 0, 700),
    }]);
    pdb::refresh_index(conn).unwrap();
    assert_eq!(pdb::row(conn, nid(7)).unwrap().unwrap().bytes, 700);
    drop(db);
    let _ = std::fs::remove_file(&path);
}
