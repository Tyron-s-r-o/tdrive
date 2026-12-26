// SPDX-License-Identifier: Apache-2.0
//! Engine gates found by the security follow-up and the app integration:
//!
//! - garbage collection never deletes while verification is halted or unsettled: the engine
//!   reports when deletions are safe, and the executor checks that before every batch, so a
//!   collection planned earlier deletes nothing after a halt, a compaction claim or a snapshot
//!   import;
//! - a head signal that arrives while a fetch is in flight is not lost;
//! - an answer is judged by what the server had vouched for when it was asked (answers to
//!   concurrent requests arrive in any order).

use std::sync::Arc;

use bytes::Bytes;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, MasterKey};
use tcore_meta::db::Db;
use tcore_store::{BlobPath, BlobStore, CancelToken, Lane, MemoryStore, WriteMode};
use tcore_sync::driver::Executor;
use tcore_sync::{
    Action, DELETION_PAUSED, Engine, EngineConfig, EngineKeys, FetchResult, Input, MemoryTransport,
    StorageFailure, TransportError,
};

fn engine(name: &str) -> Engine<DeterministicRandom> {
    let keys = EngineKeys::from_master(
        AccountId([7; 16]),
        DeviceId([1; 16]),
        &MasterKey::from_bytes([9; 32]),
    );
    let db = Db::open_in_memory().expect("db");
    Engine::open(db, keys, EngineConfig::default(), DeterministicRandom::new(name.as_bytes()))
        .expect("engine")
}

async fn put(store: &MemoryStore, path: &str) {
    let p = BlobPath::new(path).expect("path");
    if let Some(parent) = p.parent() {
        store.create_dir_all(Lane::Bulk, &parent).await.expect("dir");
    }
    let mut w = store.open_writer(Lane::Bulk, &p, WriteMode::CreateNew).await.expect("writer");
    w.write(Bytes::from_static(b"x")).await.expect("write");
    w.finish(false).await.expect("finish");
}

#[tokio::test]
async fn the_executor_deletes_nothing_while_deletions_are_closed() {
    let store = Arc::new(MemoryStore::new());
    put(&store, "blobs/ab/cd/abcd0000000000000000000000000000").await;
    let account = AccountId([7; 16]);
    let keys = EngineKeys::from_master(account, DeviceId([1; 16]), &MasterKey::from_bytes([9; 32]));
    let transport = Arc::new(MemoryTransport::new(DeviceId([1; 16])));
    let exec = Executor::new(transport, store.clone(), keys.collection().clone());
    let paths = vec!["blobs/ab/cd/abcd0000000000000000000000000000".to_owned()];
    let cancel = CancelToken::new();
    // Closed until a driver opens it.
    let r = exec.execute(Action::DeleteBlobs { paths: paths.clone() }, &cancel).await;
    assert_eq!(r, Some(Input::BlobsDeleted(Err(StorageFailure(DELETION_PAUSED.into())))));
    let p = BlobPath::new(&paths[0]).expect("path");
    assert!(store.stat(Lane::Bulk, &p).await.is_ok(), "nothing deleted");
    exec.allow_deletions(true);
    let r = exec.execute(Action::DeleteBlobs { paths: paths.clone() }, &cancel).await;
    assert_eq!(r, Some(Input::BlobsDeleted(Ok(()))));
    assert!(store.stat(Lane::Bulk, &p).await.is_err(), "deleted once open");
}

#[test]
fn a_compaction_claim_or_a_halt_makes_deletion_unsafe() {
    let mut e = engine("claim");
    let _ = e.step(Input::Online(true), 1_000).expect("step");
    assert!(e.deletion_safe().expect("safe"), "a fresh engine with nothing pending may collect");
    // The server claims the log is compacted past this device: unsettled until a snapshot is
    // imported and a checkpoint read after it completed.
    let claim = FetchResult::Compacted { compacted_through: 5, latest_snapshot: None };
    let _ = e.step(Input::Fetched(Ok(claim)), 2_000).expect("step");
    assert!(!e.deletion_safe().expect("safe"), "a compaction claim is not settled");
    // A storage failure on the snapshot read changes nothing.
    let _ = e.step(Input::SnapshotRead(Err(StorageFailure("down".into()))), 3_000).expect("step");
    assert!(!e.deletion_safe().expect("safe"));

    let mut h = engine("halt");
    let _ = h.step(Input::Online(true), 1_000).expect("step");
    let _ =
        h.step(Input::Fetched(Err(TransportError::Violation("bad".into()))), 2_000).expect("step");
    assert!(h.status(2_000).expect("status").halt.is_some());
    assert!(!h.deletion_safe().expect("safe"), "a halted engine never collects");
}

/// A head signal that arrives while a fetch is in flight (a change made while the feed was
/// connecting, or just after the fetch left) is not discarded when that fetch returns the older
/// page: the engine fetches again at once instead of waiting for the next poll.
#[test]
fn a_head_signal_during_a_fetch_is_not_lost() {
    use tcore_sync::{OpsPage, Phase};
    let mut e = engine("signal");
    let actions = e.step(Input::Online(true), 1_000).expect("step");
    assert!(actions.iter().any(|a| matches!(a, Action::Fetch { .. })), "first fetch: {actions:?}");
    // The change lands on the server (head 1) while the fetch is in flight.
    let _ = e.step(Input::HeadHint(1), 1_001).expect("hint");
    // The fetch answers with the page it saw before the change.
    let stale = FetchResult::Page(OpsPage {
        ops: Vec::new(),
        head: 0,
        compacted_through: 0,
        has_more: false,
    });
    let actions = e.step(Input::Fetched(Ok(stale)), 1_002).expect("page");
    assert!(
        actions.iter().any(|a| matches!(a, Action::Fetch { .. })),
        "the newer signal makes the engine fetch again: {actions:?}"
    );
    assert_ne!(e.status(1_002).expect("status").phase, Phase::Idle);
}

/// Answers to concurrent requests arrive in any order: a page whose request was sent before
/// the server vouched for a higher head (in another answer) is not a rollback; a request sent
/// after it may not answer lower.
#[test]
fn a_late_answer_is_judged_by_what_was_known_when_it_was_asked() {
    use tcore_sync::{HeadInfo, OpsPage};
    let mut e = engine("late");
    let actions = e.step(Input::Online(true), 1_000).expect("step");
    assert!(actions.iter().any(|a| matches!(a, Action::Fetch { .. })));
    // Another answer (a head request) reports head 5 while the fetch is in flight.
    let head = HeadInfo { head: 5, compacted_through: 0, latest_snapshot: None };
    let _ = e.step(Input::HeadFetched(Ok(head)), 1_001).expect("head");
    // The fetch was answered before those ops existed.
    let early = FetchResult::Page(OpsPage {
        ops: Vec::new(),
        head: 0,
        compacted_through: 0,
        has_more: false,
    });
    let actions = e.step(Input::Fetched(Ok(early)), 1_002).expect("page");
    assert!(e.status(1_002).expect("status").halt.is_none(), "not a rollback");
    assert!(
        actions.iter().any(|a| matches!(a, Action::Fetch { .. })),
        "fetches again for head 5: {actions:?}"
    );
    // That fetch was sent knowing head 5: answering head 0 now is a rollback.
    let rolled = FetchResult::Page(OpsPage {
        ops: Vec::new(),
        head: 0,
        compacted_through: 0,
        has_more: false,
    });
    let _ = e.step(Input::Fetched(Ok(rolled)), 1_003).expect("page");
    let halt = e.status(1_003).expect("status").halt.expect("halted");
    assert_eq!(halt.code, "head_rollback");
}

/// The same for a submission: its answer (head 1, computed when the op was stored) may arrive
/// after a head answer that already reported another device's op (head 2).
#[test]
fn a_late_submit_answer_is_not_a_rollback() {
    use tcore_meta::NodeId;
    use tcore_sync::{HeadInfo, Intent, OpsPage, SubmitAck, SubmitResponse};
    let mut e = engine("late-submit");
    let _ = e.step(Input::Online(true), 1_000).expect("step");
    let _ = e.step(Input::CheckpointsRead(Ok(Vec::new())), 1_001).expect("checkpoints");
    let page = FetchResult::Page(OpsPage {
        ops: Vec::new(),
        head: 0,
        compacted_through: 0,
        has_more: false,
    });
    let _ = e.step(Input::Fetched(Ok(page)), 1_002).expect("page");
    let _ = e.step(
        Input::HeadFetched(Ok(HeadInfo { head: 0, compacted_through: 0, latest_snapshot: None })),
        1_003,
    );
    let (_, actions) = e
        .submit_intents(
            vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "a".into() }],
            1_004,
        )
        .expect("intent");
    let (batch, op_id) = actions
        .iter()
        .find_map(|a| match a {
            Action::Submit { batch, ops } => Some((*batch, ops[0].op_id)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("a submission: {actions:?}"));
    // A head answer overtakes the submission's answer.
    let _ = e.step(
        Input::HeadFetched(Ok(HeadInfo { head: 2, compacted_through: 0, latest_snapshot: None })),
        1_005,
    );
    let answer =
        SubmitResponse { results: vec![SubmitAck { op_id, seq: 1, duplicate: false }], head: 1 };
    let _ = e.step(Input::Submitted { batch, result: Ok(answer) }, 1_006).expect("answer");
    assert!(e.status(1_006).expect("status").halt.is_none(), "not a rollback");
}

fn gc_engine(db: Db) -> Engine<DeterministicRandom> {
    let keys = EngineKeys::from_master(
        AccountId([7; 16]),
        DeviceId([1; 16]),
        &MasterKey::from_bytes([9; 32]),
    );
    let cfg = EngineConfig { gc_quiet_ms: 0, gc_list_units: 2, ..EngineConfig::default() };
    Engine::open(db, keys, cfg, DeterministicRandom::new(b"gc")).expect("engine")
}

/// Brings an engine to a ready session (caught up, checkpoints read); the actions it asked for.
fn ready(e: &mut Engine<DeterministicRandom>, now: u64) -> Vec<Action> {
    use tcore_sync::OpsPage;
    let mut actions = e.step(Input::Online(true), now).expect("online");
    let page = FetchResult::Page(OpsPage {
        ops: Vec::new(),
        head: 0,
        compacted_through: 0,
        has_more: false,
    });
    actions.extend(e.step(Input::Fetched(Ok(page)), now + 1).expect("page"));
    actions.extend(e.step(Input::CheckpointsRead(Ok(Vec::new())), now + 2).expect("checkpoints"));
    actions
}

#[allow(clippy::option_option, reason = "no listing / a listing from the start / after a unit")]
fn listing(actions: &[Action]) -> Option<Option<String>> {
    actions.iter().find_map(|a| match a {
        Action::ListBlobs { after, .. } => Some(after.clone()),
        _ => None,
    })
}

fn blob(path: &str) -> tcore_sync::ListedBlob {
    tcore_sync::ListedBlob { path: path.into(), modified_ms: Some(1) }
}

/// A garbage collection lists the storage a bounded step at a time and keeps what each step
/// listed: after uploads interrupt it, a storage failure or a restart of the engine (the app
/// quit), the listing continues after the last unit it listed instead of starting over.
#[test]
fn the_gc_listing_continues_where_it_stopped() {
    use tcore_sync::ListedPage;
    let mut e = gc_engine(Db::open_in_memory().expect("db"));
    let actions = ready(&mut e, 1_000);
    assert_eq!(listing(&actions), Some(None), "a fresh pass lists from the start: {actions:?}");
    let first = ListedPage {
        blobs: vec![
            blob("blobs/00/aa/0000aa00000000000000000000000000"),
            blob("blobs/01/bb/0001bb00000000000000000000000000"),
        ],
        last_unit: Some("blobs/01".into()),
        ..ListedPage::default()
    };
    let actions = e.step(Input::BlobsListed(Ok(first)), 2_000).expect("page");
    assert_eq!(
        listing(&actions),
        Some(Some("blobs/01".into())),
        "the next step follows at once: {actions:?}"
    );
    // Uploads started: the step stops with what it listed completely.
    let yielded =
        ListedPage { last_unit: Some("blobs/02".into()), yielded: true, ..ListedPage::default() };
    let actions = e.step(Input::BlobsListed(Ok(yielded)), 3_000).expect("yield");
    assert_eq!(
        listing(&actions),
        Some(Some("blobs/02".into())),
        "quiet again: continues after the last unit: {actions:?}"
    );
    // A storage failure: backed off, the listing kept.
    let actions =
        e.step(Input::BlobsListed(Err(StorageFailure("down".into()))), 4_000).expect("failure");
    assert_eq!(listing(&actions), None);
    // The app quits; the next launch (an hour later) continues the same pass.
    let db = e.into_db();
    let mut e = gc_engine(db);
    let actions = ready(&mut e, 4_000 + 3_600_000);
    assert_eq!(listing(&actions), Some(Some("blobs/02".into())), "{actions:?}");
    // The last step: every unit listed, the metadata as it is now. The collection goes on
    // (it reads the checkpoints again before it decides anything).
    let last = ListedPage {
        blobs: vec![blob("packs/ff/ff00000000000000000000000000ffff")],
        last_unit: Some("packs/ff".into()),
        done: true,
        metadata: vec![blob("meta/heads/x")],
        yielded: false,
    };
    let actions = e.step(Input::BlobsListed(Ok(last)), 4_000 + 3_600_100).expect("done");
    assert!(actions.iter().any(|a| matches!(a, Action::ReadCheckpoints)), "{actions:?}");
    assert_eq!(listing(&actions), None);

    // A pass whose listing began too long ago starts over.
    let db = e.into_db();
    let mut e = gc_engine(db);
    let actions = ready(&mut e, 4_000 + 8 * 86_400_000);
    assert_eq!(listing(&actions), Some(None), "a stale pass starts over: {actions:?}");
}

/// The executor's listing step: units in byte order after the cursor, at most so many, then the
/// snapshots and checkpoints once all are listed.
#[tokio::test]
async fn the_executor_lists_a_bounded_step_after_the_cursor() {
    use tcore_sync::ListedPage;
    let store = Arc::new(MemoryStore::new());
    for p in [
        "blobs/00/aa/0000aa00000000000000000000000000",
        "blobs/00/ab/0000ab00000000000000000000000000",
        "blobs/01/bb/0001bb00000000000000000000000000",
        "blobs/02/cc/0002cc00000000000000000000000000",
        "packs/ff/ff00000000000000000000000000ffff",
        "meta/heads/x",
    ] {
        put(&store, p).await;
    }
    let keys = EngineKeys::from_master(
        AccountId([7; 16]),
        DeviceId([1; 16]),
        &MasterKey::from_bytes([9; 32]),
    );
    let transport = Arc::new(MemoryTransport::new(DeviceId([1; 16])));
    let exec = Executor::new(transport, store.clone(), keys.collection().clone());
    let cancel = CancelToken::new();
    let Some(Input::BlobsListed(Ok(first))) =
        exec.execute(Action::ListBlobs { after: None, max_units: 2 }, &cancel).await
    else {
        panic!("listing failed");
    };
    let paths: Vec<&str> = first.blobs.iter().map(|b| b.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "blobs/00/aa/0000aa00000000000000000000000000",
            "blobs/00/ab/0000ab00000000000000000000000000",
            "blobs/01/bb/0001bb00000000000000000000000000"
        ]
    );
    assert_eq!((first.last_unit.as_deref(), first.done), (Some("blobs/01"), false));
    let Some(Input::BlobsListed(Ok(rest))) = exec
        .execute(Action::ListBlobs { after: first.last_unit.clone(), max_units: 2 }, &cancel)
        .await
    else {
        panic!("listing failed");
    };
    let expected = ListedPage {
        blobs: rest.blobs.clone(),
        last_unit: Some("packs/ff".into()),
        done: true,
        metadata: rest.metadata.clone(),
        yielded: false,
    };
    assert_eq!(rest, expected);
    assert_eq!(rest.blobs.len(), 2);
    assert!(rest.metadata.iter().any(|b| b.path == "meta/heads/x"));
    // Uploads running: the step stops at once, listing nothing.
    exec.set_uploading(true);
    let Some(Input::BlobsListed(Ok(stopped))) =
        exec.execute(Action::ListBlobs { after: None, max_units: 2 }, &cancel).await
    else {
        panic!("listing failed");
    };
    assert!(stopped.yielded && stopped.last_unit.is_none() && stopped.blobs.is_empty());
}

/// Pause and resume in quick succession: an upload that stopped for the pause may answer only
/// after the resume. It is asked for again; it used to count as held from then on and was never
/// uploaded (until the next resume or a relaunch).
#[test]
fn an_upload_that_reports_the_pause_after_the_resume_is_asked_for_again() {
    use tcore_meta::NodeId;
    use tcore_sync::{FileContent, Intent, UPLOAD_HELD};
    let uploads = |actions: &[Action]| -> Vec<tcore_crypto::BlobId> {
        let blob = |a: &Action| match a {
            Action::Upload { blob, .. } => Some(*blob),
            _ => None,
        };
        actions.iter().filter_map(blob).collect()
    };
    let held = |blob| Input::Uploaded { blob, result: Err(StorageFailure(UPLOAD_HELD.into())) };

    let mut e = engine("pause");
    let mut now = 1_000;
    let mut actions = ready(&mut e, now);
    let file = Intent::CreateFile {
        parent: NodeId::ROOT,
        name: "a.txt".into(),
        content: FileContent::Small(vec![1; 500]),
        modified_ms: 1,
        digest: None,
    };
    let _ = e.submit_intents(vec![file], now).expect("intent");
    // The upload starts once the checkpoint that lists its blob is written.
    for _ in 0..20 {
        if !uploads(&actions).is_empty() {
            break;
        }
        now += 10_000;
        let written = actions.iter().find_map(|a| match a {
            Action::WriteCheckpoint { device, revision, leases, .. } => {
                Some(Input::CheckpointWritten {
                    device: *device,
                    revision: *revision,
                    leases: leases.clone(),
                    result: Ok(()),
                })
            }
            _ => None,
        });
        actions = e.step(written.unwrap_or(Input::Tick), now).expect("step");
    }
    let [blob] = uploads(&actions)[..] else { panic!("one upload: {actions:?}") };

    // Resumed while the upload runs; then its answer to the pause arrives.
    e.release_held_uploads();
    let actions = e.step(held(blob), now + 1).expect("late");
    assert_eq!(uploads(&actions), [blob], "asked for again: {actions:?}");
    // Paused (again): it is held, and only the next release frees it.
    let actions = e.step(held(blob), now + 2).expect("held");
    assert!(uploads(&actions).is_empty(), "{actions:?}");
    assert!(uploads(&e.step(Input::Tick, now + 60_000).expect("tick")).is_empty());
    e.release_held_uploads();
    assert_eq!(uploads(&e.step(Input::Tick, now + 60_001).expect("tick")), [blob]);
}
