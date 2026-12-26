// SPDX-License-Identifier: Apache-2.0
//! Removing a device must not stop syncing (it once halted a Mac with
//! "history mismatch" an hour after five old devices were removed in its settings).
//!
//! The device that removes another one writes that device's retired checkpoint at a revision
//! far above anything seen (`RETIRE_REVISION_JUMP`). Its confirmation used to be recorded as
//! the remover's OWN newest confirmed revision (`cp_written`), so the remover's next garbage
//! collection took every one of its own checkpoints for superseded and deleted them. At the
//! next checkpoint read the remover (and every other device) saw a known device's checkpoint
//! disappear: `checkpoint_rollback`, a halt nothing lifted.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect,
    reason = "test"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, MasterKey};
use tcore_format::content::ContentParams;
use tcore_meta::NodeId;
use tcore_meta::db::{Db, StateRead};
use tcore_meta::verify::VerifyError;
use tcore_store::{BlobStore, CancelToken, LocalDirStore};
use tcore_sync::driver::{Executor, SyncDriver, list_folder};
use tcore_sync::{Engine, EngineConfig, EngineKeys, FileContent, Intent, MemoryTransport, Status};

const MK: [u8; 32] = [42; 32];
const ACCOUNT: AccountId = AccountId([9; 16]);
const IDA: DeviceId = DeviceId([0xa; 16]);
const IDB: DeviceId = DeviceId([0xb; 16]);
const IDC: DeviceId = DeviceId([0xc; 16]);

fn config() -> EngineConfig {
    EngineConfig {
        page_limit: 50,
        batch_limit: 20,
        poll_interval_ms: 200,
        checkpoint_interval_ms: 100,
        checkpoint_read_interval_ms: 300,
        snapshot_every_ops: 1,
        trash_retention_ms: 30 * 86_400_000,
        purge_interval_ms: 60_000,
        gc_interval_ms: 300,
        gc_quiet_ms: 0,
        gc_min_age_ms: 0,
        gc_list_units: 2,
        gc_pass_max_age_ms: 7 * 86_400_000,
        part_max_age_ms: 7 * 86_400_000,
        snapshots_kept: 2,
        max_uploads: 3,
        content_params: ContentParams::new(1024, 4).expect("params"),
        pack_threshold: 2048,
        max_pack_size: 64 * 1024,
        min_backoff_ms: 20,
        max_backoff_ms: 200,
        write_checkpoints: true,
        write_snapshots: true,
        purge_trash: true,
        seal_ops: true,
    }
}

struct Device {
    driver: Arc<SyncDriver<DeterministicRandom>>,
    transport: Arc<MemoryTransport>,
}

fn device(dir: &Path, id: DeviceId, server: &MemoryTransport, store: Arc<dyn BlobStore>) -> Device {
    let db = Db::open(db_path(dir, id)).expect("db");
    let keys = EngineKeys::from_master(ACCOUNT, id, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine = Engine::open(db, keys, config(), DeterministicRandom::new(&id.as_bytes()[..1]))
        .expect("engine");
    let t = Arc::new(server.for_device(id));
    let exec = Executor::new(t.clone(), store, collection);
    Device { driver: SyncDriver::new(engine, exec, None, Duration::from_millis(10)), transport: t }
}

fn db_path(dir: &Path, id: DeviceId) -> PathBuf {
    dir.join(format!("{}.sqlite3", id.as_bytes()[0]))
}

async fn run(d: &Device) -> Status {
    d.driver
        .run_until_idle(&*d.transport, Duration::from_secs(30), &CancelToken::new())
        .await
        .expect("run")
}

async fn settle(d: &Device, who: &str) {
    let st = run(d).await;
    assert!(st.halt.is_none(), "{who} halted: {:?}", st.halt);
}

/// Keeps `d` running (periodic reads) until it halts; returns the halt code.
async fn run_until_halt(d: &Device) -> String {
    for _ in 0..100 {
        if let Some(h) = run(d).await.halt {
            return h.code;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no halt");
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tcore-sync-rm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("box")).expect("dir");
    d
}

/// Checkpoint files of `device` on the box.
fn heads_of(box_dir: &Path, device: DeviceId) -> Vec<PathBuf> {
    let prefix = tcore_meta::sealed::id_hex(device.as_bytes());
    std::fs::read_dir(box_dir.join("meta/heads"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.starts_with(&prefix) && std::path::Path::new(n).extension().is_none()
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn last_gc(d: &Device) -> u64 {
    d.driver.with_engine(|e| tcore_meta::db::kv_u64(e.db().conn(), "last_gc_ms").expect("kv")).await
}

/// Runs `d` until one more garbage collection has finished.
async fn collect_once(d: &Device) {
    let before = last_gc(d).await;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = run(d).await;
        if last_gc(d).await > before {
            return;
        }
    }
    panic!("no garbage collection ran");
}

async fn names(d: &Device) -> Vec<String> {
    d.driver
        .with_engine(|e| list_folder(e, NodeId::ROOT).expect("list"))
        .await
        .into_iter()
        .filter(|e| !e.trashed)
        .map(|e| e.name)
        .collect()
}

fn source(dir: &Path, name: &str, n: usize) -> FileContent {
    let data: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).expect("byte")).collect();
    let p = dir.join(name);
    std::fs::write(&p, &data).expect("write");
    let size = data.len() as u64;
    let (block_digests, digest) =
        tcore_sync::spec::pin_source(&p, size, config().content_params).expect("pin");
    FileContent::Large { path: p.to_string_lossy().into(), size, block_digests, digest }
}

/// Two uploads, as the owner did.
async fn upload_two(d: &Device, dir: &Path, tag: &str) {
    let r = d
        .driver
        .submit(
            vec![
                Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: format!("{tag}-1.bin"),
                    content: source(dir, &format!("{tag}-1.bin"), 6000),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: format!("{tag}-2.bin"),
                    content: source(dir, &format!("{tag}-2.bin"), 9000),
                    modified_ms: 1,
                    digest: None,
                },
            ],
            &CancelToken::new(),
        )
        .await
        .expect("submit");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
}

async fn start(dir: &Path) -> (MemoryTransport, Arc<dyn BlobStore>, Device, Device, Device) {
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(dir.join("box")));
    let server = MemoryTransport::new(IDA);
    let a = device(dir, IDA, &server, store.clone());
    let b = device(dir, IDB, &server, store.clone());
    let c = device(dir, IDC, &server, store.clone());
    a.driver
        .submit(
            vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }],
            &CancelToken::new(),
        )
        .await
        .expect("submit");
    for _ in 0..2 {
        settle(&a, "A").await;
        settle(&b, "B").await;
        settle(&c, "C").await;
    }
    (server, store, a, b, c)
}

/// The production path: A removes C, A's next garbage collection runs, then A and B keep
/// syncing and A uploads two files. Nobody halts and A's checkpoint stays on the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_device_does_not_halt_the_remover_or_others() {
    let dir = temp_dir("remove");
    let box_dir = dir.join("box");
    let (_server, _store, a, b, c) = start(&dir).await;
    assert!(!heads_of(&box_dir, IDA).is_empty());

    a.driver.retire_device(IDC, &CancelToken::new()).await.expect("retire");
    collect_once(&a).await;

    // The next checkpoint reads (A's own hourly read; B's): no `checkpoint_rollback`.
    a.driver.with_engine(Engine::force_checkpoint_round).await;
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    let sa = run(&a).await;
    let sb = run(&b).await;
    assert!(
        sa.halt.is_none() && sb.halt.is_none(),
        "after A removed C: A halt {:?}, B halt {:?}",
        sa.halt.map(|h| h.code),
        sb.halt.map(|h| h.code)
    );
    assert!(!heads_of(&box_dir, IDA).is_empty(), "A's own checkpoint was deleted from the box");

    // And it keeps working: two uploads on A, another collection, B sees them.
    upload_two(&a, &dir, "after").await;
    settle(&a, "A").await;
    collect_once(&a).await;
    settle(&a, "A").await;
    settle(&b, "B").await;
    a.driver.with_engine(Engine::force_checkpoint_round).await;
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    settle(&a, "A").await;
    settle(&b, "B").await;
    let nb = names(&b).await;
    assert!(nb.contains(&"after-1.bin".to_owned()) && nb.contains(&"after-2.bin".to_owned()));
    assert!(!heads_of(&box_dir, IDA).is_empty());

    // C stays retired: its own later write cannot undo the retirement, and it stops itself.
    c.driver.with_engine(Engine::force_checkpoint_round).await;
    let sc = run(&c).await;
    assert_eq!(sc.halt.map(|h| h.code), Some("local_state_rolled_back".to_owned()));
    let seen = a.driver.with_engine(|e| e.db().conn().cp_seen(IDC).expect("seen")).await;
    assert!(seen.is_some_and(|s| s.retired));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the earlier build left on a remover: its own checkpoints deleted from the box, both
/// devices halted with `checkpoint_rollback`, two uploads queued while halted, and its
/// database recording a removed device's retired revision as its own newest confirmed one.
/// Started with the fixed build, both recover by themselves and nothing queued is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profiles_halted_by_the_earlier_build_recover_on_start() {
    let dir = temp_dir("recover");
    let box_dir = dir.join("box");
    let (server, store, a, b, c) = start(&dir).await;
    drop(c);
    // The revision of a retired checkpoint of C written by A (see `retire_checkpoint`).
    let retired_rev = a
        .driver
        .with_engine(|e| e.db().conn().cp_seen(IDC).expect("seen").map_or(0, |s| s.revision))
        .await
        + (1 << 32);

    // A has read its own checkpoint back (a device that ran for a while has).
    for d in [&a, &b] {
        let mut seen = false;
        for _ in 0..100 {
            let _ = run(d).await;
            if d.driver.with_engine(|e| e.db().conn().cp_seen(IDA).expect("seen")).await.is_some() {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(seen, "A's checkpoint was read");
    }
    // Two uploads wait locally (offline here; on the Mac: halted), nothing reaches the server.
    let head = server.head_now();
    a.driver.set_online(false);
    upload_two(&a, &dir, "queued").await;
    let pending = a.driver.with_engine(|e| e.status(0).expect("status").pending_ops).await;
    assert_eq!(pending, 2);
    // (Let what the submission dispatched finish before the box is changed under it.)
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(a);
    // The earlier build's collection deleted every own checkpoint of A; B halts at its next
    // read; A's database holds what the earlier build persisted: C's retired revision as its
    // own newest confirmed one, and the halt.
    for p in heads_of(&box_dir, IDA) {
        std::fs::remove_file(p).expect("rm");
    }
    // (The earlier build halted B here; the persisted halt is put in below.)
    drop(b);
    tokio::time::sleep(Duration::from_millis(200)).await;
    {
        let mut db = Db::open(db_path(&dir, IDB)).expect("db");
        let tx = db.transaction().expect("tx");
        tx.set_halt(&VerifyError::CheckpointRollback { device: IDA }).expect("halt");
        tx.commit().expect("commit");
    }
    {
        let mut db = Db::open(db_path(&dir, IDA)).expect("db");
        let tx = db.transaction().expect("tx");
        tx.kv_set_u64("cp_written", retired_rev).expect("kv");
        tx.set_halt(&VerifyError::CheckpointRollback { device: IDA }).expect("halt");
        tx.commit().expect("commit");
    }
    assert_eq!(server.head_now(), head);

    // Started with the fixed build: A re-verifies, puts its checkpoint back and uploads.
    let a = device(&dir, IDA, &server, store.clone());
    settle(&a, "A after start").await;
    assert!(!heads_of(&box_dir, IDA).is_empty(), "A wrote its checkpoint again");
    assert!(server.head_now() > head, "the queued uploads reached the server");
    // B: its halt is re-verified at start and A's checkpoint is back.
    let b = device(&dir, IDB, &server, store.clone());
    settle(&b, "B after start").await;
    let nb = names(&b).await;
    assert!(nb.contains(&"queued-1.bin".to_owned()) && nb.contains(&"queued-2.bin".to_owned()));
    // And it stays fine through collections on A.
    collect_once(&a).await;
    a.driver.with_engine(Engine::force_checkpoint_round).await;
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    settle(&a, "A").await;
    settle(&b, "B").await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// What stays detected: a known device's checkpoint going BACK (an older revision than one
/// already seen) still halts every reader, also after a restart or Retry; a removed device's
/// later checkpoint never undoes its retirement. A checkpoint that is missing altogether
/// (what builds up to 45 did to their own) does not halt: the last one seen stays in force and
/// nothing is deleted until it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_that_goes_back_still_halts_and_a_missing_one_pauses_deletion() {
    let dir = temp_dir("vanish");
    let box_dir = dir.join("box");
    let (server, store, a, b, c) = start(&dir).await;

    // C is removed; C runs again and writes a checkpoint of its own after the removal.
    a.driver.retire_device(IDC, &CancelToken::new()).await.expect("retire");
    tokio::time::sleep(Duration::from_millis(400)).await;
    settle(&a, "A").await;
    c.driver.with_engine(Engine::force_checkpoint_round).await;
    assert_eq!(run(&c).await.halt.map(|h| h.code), Some("local_state_rolled_back".to_owned()));
    a.driver.with_engine(Engine::force_checkpoint_round).await;
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    settle(&a, "A").await;
    settle(&b, "B").await;
    for d in [&a, &b] {
        let seen = d.driver.with_engine(|e| e.db().conn().cp_seen(IDC).expect("seen")).await;
        assert!(seen.is_some_and(|s| s.retired), "C stays retired");
    }
    drop(c);

    // Keep one of A's checkpoints, then A writes newer ones and B reads them.
    let old = heads_of(&box_dir, IDA).into_iter().max().expect("a head");
    let old_bytes = std::fs::read(&old).expect("read");
    for i in 0..3 {
        a.driver
            .submit(
                vec![Intent::CreateFolder { parent: NodeId::ROOT, name: format!("n{i}") }],
                &CancelToken::new(),
            )
            .await
            .expect("submit");
        tokio::time::sleep(Duration::from_millis(150)).await;
        settle(&a, "A").await;
    }
    let newest = heads_of(&box_dir, IDA).into_iter().max().expect("a head");
    assert!(newest > old, "A wrote a newer checkpoint");
    for _ in 0..100 {
        let _ = run(&b).await;
        let seen = b.driver.with_engine(|e| e.db().conn().cp_seen(IDA).expect("s")).await;
        let name = newest.file_name().and_then(|n| n.to_str()).expect("name").to_owned();
        if seen.is_some_and(|s| name.ends_with(&format!("{:020}", s.revision))) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Missing altogether: B keeps syncing but deletes nothing.
    for p in heads_of(&box_dir, IDA) {
        std::fs::remove_file(p).expect("rm");
    }
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    for _ in 0..10 {
        settle(&b, "B with A's checkpoint missing").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!b.driver.with_engine(|e| e.deletion_safe().expect("safe")).await, "deletion paused");

    // An older revision of A appears instead: that is a rollback, on every read.
    std::fs::write(&old, &old_bytes).expect("restore");
    assert_eq!(run_until_halt(&b).await, "checkpoint_rollback");
    assert!(b.driver.with_engine(Engine::retry_checkpoint_halt).await.expect("retry"));
    assert_eq!(run_until_halt(&b).await, "checkpoint_rollback");
    drop(b);
    let b = device(&dir, IDB, &server, store.clone());
    assert_eq!(run_until_halt(&b).await, "checkpoint_rollback");

    // The old object is taken away again; A (missing its own checkpoint) writes a new one
    // above everything seen, and B passes again.
    std::fs::remove_file(&old).expect("rm");
    let a = device(&dir, IDA, &server, store.clone());
    settle(&a, "A").await;
    assert!(b.driver.with_engine(Engine::retry_checkpoint_halt).await.expect("retry"));
    b.driver.with_engine(Engine::force_checkpoint_round).await;
    settle(&b, "B").await;
    assert!(b.driver.with_engine(|e| e.deletion_safe().expect("safe")).await);
    let _ = std::fs::remove_dir_all(&dir);
}

const IDD: DeviceId = DeviceId([0xd; 16]);

/// Puts the earlier build's record into a running engine: a removed device's retired revision
/// as this device's own newest confirmed one (what `CheckpointWritten` stored before the fix).
/// While it runs, its collections then delete its own checkpoints, as on the earlier build.
async fn emulate_earlier_build(d: &Device, retired_rev: u64) {
    let hex: String = retired_rev.to_be_bytes().iter().map(|b| format!("{b:02x}")).collect();
    d.driver
        .with_engine(|e| {
            e.db()
                .conn()
                .execute(
                    &format!(
                        "INSERT INTO kv (key, value) VALUES ('cp_written', x'{hex}') \
                         ON CONFLICT (key) DO UPDATE SET value = x'{hex}'"
                    ),
                    [],
                )
                .expect("kv");
        })
        .await;
}

/// The production timeline on the earlier build, then the update in `order`: A (the Mac)
/// removes C; A's collections keep deleting its own checkpoints while A keeps working; the
/// observers B and D (the phone's tDrive and tPhotos) halt. Then everyone runs the fixed build.
async fn observers_after_update(tag: &str, order: &[DeviceId], observers_removed_too: bool) {
    let dir = temp_dir(tag);
    let box_dir = dir.join("box");
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(dir.join("box")));
    let server = MemoryTransport::new(IDA);
    let a = device(&dir, IDA, &server, store.clone());
    let b = device(&dir, IDB, &server, store.clone());
    let c = device(&dir, IDC, &server, store.clone());
    let d = device(&dir, IDD, &server, store.clone());
    a.driver
        .submit(
            vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }],
            &CancelToken::new(),
        )
        .await
        .expect("submit");
    // Everyone runs a while and has seen everyone's checkpoints.
    for _ in 0..8 {
        for x in [&a, &b, &c, &d] {
            let _ = run(x).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(c);
    let seen_c = a
        .driver
        .with_engine(|e| e.db().conn().cp_seen(IDC).expect("seen").map_or(0, |s| s.revision))
        .await;
    a.driver.retire_device(IDC, &CancelToken::new()).await.expect("retire");
    emulate_earlier_build(&a, seen_c + (1 << 32)).await;
    if observers_removed_too {
        // The phone's apps removed devices as well: their collections delete their own too.
        emulate_earlier_build(&b, seen_c + (1 << 32)).await;
        emulate_earlier_build(&d, seen_c + (1 << 32)).await;
    }

    // The earlier build keeps running: A works and collects, B and D read, until B and D stop.
    let (mut hb, mut hd) = (None, None);
    // (On the fixed build nobody halts here any more; the observers just pause deletion.)
    for i in 0..60 {
        if i % 3 == 0 {
            let _ = a
                .driver
                .submit(
                    vec![Intent::CreateFolder { parent: NodeId::ROOT, name: format!("w{i}") }],
                    &CancelToken::new(),
                )
                .await;
        }
        let _ = run(&a).await;
        hb = hb.or(run(&b).await.halt.map(|h| h.code));
        hd = hd.or(run(&d).await.halt.map(|h| h.code));
        if hb.is_some() && hd.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = (hb, hd);
    // Pending work on the observers, as on the phone (backups waiting).
    let head = server.head_now();
    for x in [&b, &d] {
        let _ = x
            .driver
            .submit(
                vec![Intent::CreateFolder {
                    parent: NodeId::ROOT,
                    name: format!(
                        "pending-{}",
                        x.driver.with_engine(|e| e.keys().device.as_bytes()[0]).await
                    ),
                }],
                &CancelToken::new(),
            )
            .await;
    }
    drop((a, b, d));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // What the earlier build left: the removers' own checkpoints gone from the box, and every
    // device halted with `checkpoint_rollback` (persisted).
    let removers: &[DeviceId] = if observers_removed_too { &[IDA, IDB, IDD] } else { &[IDA] };
    for id in removers {
        for p in heads_of(&box_dir, *id) {
            std::fs::remove_file(p).expect("rm");
        }
    }
    for id in [IDA, IDB, IDD] {
        let mut db = Db::open(db_path(&dir, id)).expect("db");
        let tx = db.transaction().expect("tx");
        tx.set_halt(&VerifyError::CheckpointRollback { device: IDA }).expect("halt");
        tx.commit().expect("commit");
    }

    // The update, in `order`: every device syncs again as soon as it runs the fixed build,
    // whether or not the others already do (no Retry needed: the halt is re-checked at start).
    let mut running = Vec::new();
    for id in order {
        let x = device(&dir, *id, &server, store.clone());
        for _ in 0..6 {
            let st = run(&x).await;
            assert!(
                st.halt.is_none(),
                "{tag}: {:x} halted after the update: {:?}",
                id.as_bytes()[0],
                st.halt
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        running.push((*id, x));
    }
    for _ in 0..20 {
        for (id, x) in &running {
            let st = run(x).await;
            assert!(st.halt.is_none(), "{tag}: {:x} halted: {:?}", id.as_bytes()[0], st.halt);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for (id, x) in &running {
        x.driver.with_engine(Engine::force_checkpoint_round).await;
        let st = run(x).await;
        assert!(st.halt.is_none(), "{tag}: device {:x} halted: {:?}", id.as_bytes()[0], st.halt);
        assert_eq!(st.pending_ops, 0, "{tag}: device {:x} pending", id.as_bytes()[0]);
    }
    assert!(server.head_now() >= head + 2, "the observers' pending changes reached the server");
    // Once everyone's checkpoint is back, deletion is allowed again everywhere.
    for (_, x) in &running {
        x.driver.with_engine(Engine::force_checkpoint_round).await;
        let _ = run(x).await;
    }
    for (id, x) in &running {
        x.driver.with_engine(Engine::force_checkpoint_round).await;
        let _ = run(x).await;
        assert!(
            x.driver.with_engine(|e| e.deletion_safe().expect("safe")).await,
            "{tag}: {:x} still pauses deletion",
            id.as_bytes()[0]
        );
    }
    for id in [IDA, IDB, IDD] {
        assert!(
            !heads_of(&box_dir, id).is_empty(),
            "{tag}: {:x} has a checkpoint again",
            id.as_bytes()[0]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observers_recover_when_the_remover_updates_first() {
    observers_after_update("obs-afirst", &[IDA, IDB, IDD], false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observers_recover_when_they_update_first() {
    observers_after_update("obs-alast", &[IDB, IDD, IDA], false).await;
}

/// The phone's two apps both removed devices on the earlier build: each misses the other's
/// checkpoint. They must not wait for each other for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn devices_that_all_lost_their_checkpoints_recover_in_any_order() {
    observers_after_update("obs-all", &[IDB, IDD, IDA], true).await;
}
