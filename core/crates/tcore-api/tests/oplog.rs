// SPDX-License-Identifier: Apache-2.0
//! Op log over HTTP against the real server: submit, idempotency, CAS, paging, snapshots,
//! compaction.

mod common;

use std::time::Duration;

use common::*;
use tcore_api::{ApiError, NewOp, OpId, Platform};
use tcore_crypto::{OsRandom, SecureRandom};
use tcore_format::envelope::{self, ObjectContext};

fn random_op(len: usize) -> NewOp {
    let mut payload = vec![0u8; len];
    OsRandom.fill(&mut payload).unwrap();
    NewOp { client_op_id: OpId::random(&mut OsRandom).unwrap(), payload }
}

#[tokio::test(flavor = "multi_thread")]
async fn sealed_ops_pass_through_and_open_on_another_device() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    let p = phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();

    let id = OpId::random(&mut OsRandom).unwrap();
    let context = ObjectContext::Op { account: up.account_id, device: up.device_id, op: id };
    let sealed =
        envelope::seal(&up.master_key.metadata_key(), &context, b"mkdir Photos", &mut OsRandom)
            .unwrap();
    let outcome = mac
        .submit_ops(&[NewOp { client_op_id: id, payload: sealed.clone() }], None, &tok())
        .await
        .unwrap();
    assert_eq!((outcome.head, outcome.acks[0].seq, outcome.acks[0].duplicate), (1, 1, false));

    let page = phone.fetch_ops(0, 10, &tok()).await.unwrap();
    assert_eq!(page.ops.len(), 1);
    let op = &page.ops[0];
    assert_eq!((op.seq, op.device_id, op.client_op_id), (1, up.device_id, id));
    assert_eq!(op.payload, sealed, "bytes untouched");
    assert_eq!(op.payload_hash(), tcore_format::oplog::payload_hash(&sealed));
    let ctx =
        ObjectContext::Op { account: p.account_id, device: op.device_id, op: op.client_op_id };
    assert_eq!(
        envelope::open(&p.master_key.metadata_key(), &ctx, &op.payload).unwrap(),
        b"mkdir Photos"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn retries_are_idempotent_and_conflicts_typed() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let batch: Vec<NewOp> = (0..4).map(|_| random_op(100)).collect();
    let first = c.submit_ops(&batch, None, &tok()).await.unwrap();
    let again = c.submit_ops(&batch, Some(0), &tok()).await.unwrap();
    assert!(again.acks.iter().all(|a| a.duplicate), "a pure retry skips the head check");
    assert_eq!(
        first.acks.iter().map(|a| a.seq).collect::<Vec<_>>(),
        again.acks.iter().map(|a| a.seq).collect::<Vec<_>>()
    );

    let mut reused = batch[1].clone();
    reused.payload[0] ^= 1;
    assert_eq!(
        c.submit_ops(&[reused], None, &tok()).await.unwrap_err(),
        ApiError::IdempotencyConflict
    );
    assert_eq!(
        c.submit_ops(&[random_op(10)], Some(2), &tok()).await.unwrap_err(),
        ApiError::HeadMismatch { head: 4 }
    );
    let cas = c.submit_ops(&[random_op(10)], Some(4), &tok()).await.unwrap();
    assert_eq!(cas.head, 5);

    // Local checks: nothing is sent.
    assert!(matches!(c.submit_ops(&[], None, &tok()).await, Err(ApiError::InvalidInput(_))));
    let dup = random_op(5);
    assert!(matches!(
        c.submit_ops(&[dup.clone(), dup], None, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    assert!(matches!(
        c.submit_ops(&[random_op(64 * 1024 + 1)], None, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    let too_many: Vec<NewOp> = (0..501).map(|_| random_op(1)).collect();
    assert!(matches!(c.submit_ops(&too_many, None, &tok()).await, Err(ApiError::InvalidInput(_))));
    assert!(matches!(c.fetch_ops(0, 0, &tok()).await, Err(ApiError::InvalidInput(_))));
    assert!(matches!(c.fetch_ops(u64::MAX, 10, &tok()).await, Err(ApiError::InvalidInput(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn paging_across_many_batches_is_contiguous() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    // 40 batches of varying size from two devices, interleaved.
    let mut expected = Vec::new();
    for i in 0..40usize {
        let writer = if i % 3 == 0 { &phone } else { &mac };
        let batch: Vec<NewOp> =
            (0..(i % 7 + 20)).map(|j| random_op(32 + (i * 31 + j) % 900)).collect();
        writer.submit_ops(&batch, None, &tok()).await.unwrap();
        expected.extend(batch.into_iter().map(|op| (op.client_op_id, op.payload)));
    }
    let total = expected.len() as u64;
    let mut pager = phone.ops_pager(0, 97);
    let mut got = Vec::new();
    let mut page_count = 0;
    while let Some(page) = pager.next_page(&tok()).await.unwrap() {
        page_count += 1;
        assert!(page.ops.len() <= 97);
        assert_eq!(page.head, total);
        got.extend(page.ops);
    }
    assert_eq!(page_count, total.div_ceil(97));
    assert_eq!(pager.cursor(), total);
    assert_eq!(got.len() as u64, total);
    for (i, (op, (id, payload))) in got.iter().zip(&expected).enumerate() {
        assert_eq!(op.seq, i as u64 + 1);
        assert_eq!((&op.client_op_id, &op.payload), (id, payload));
    }
    // From the middle, and at the head.
    let mid = phone.fetch_ops(500, 1000, &tok()).await.unwrap();
    assert_eq!(mid.ops.first().unwrap().seq, 501);
    let end = phone.fetch_ops(total, 10, &tok()).await.unwrap();
    assert!(end.ops.is_empty() && !end.has_more);
    // A cursor beyond the head is a rollback signal, not an empty page.
    assert!(matches!(
        phone.fetch_ops(total + 5, 10, &tok()).await,
        Err(ApiError::ProtocolViolation(tcore_api::Violation::HeadRegressed { .. }))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn snapshots_and_position() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    let up = signup(&server, &c, &email(), "pw").await;
    assert_eq!(c.latest_snapshot(&tok()).await.unwrap(), None);
    c.submit_ops(&(0..10).map(|_| random_op(20)).collect::<Vec<_>>(), None, &tok()).await.unwrap();
    let locator = envelope::seal(
        &up.master_key.metadata_key(),
        &ObjectContext::SnapshotLocator { account: up.account_id, seq: 6 },
        b"meta/snapshot-6",
        &mut OsRandom,
    )
    .unwrap();
    assert_eq!(
        c.register_snapshot(11, &locator, &tok()).await.unwrap_err(),
        ApiError::SnapshotOutOfOrder
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    c.register_snapshot(6, &locator, &tok()).await.unwrap();
    let latest = c.latest_snapshot(&tok()).await.unwrap().unwrap();
    assert_eq!((latest.seq, latest.device_id, &latest.locator), (6, up.device_id, &locator));
    let position = c.op_log_position(&tok()).await.unwrap();
    assert_eq!((position.head, position.compacted_through), (10, 0));
    assert_eq!(position.latest_snapshot.unwrap().seq, 6);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        c.register_snapshot(5, &locator, &tok()).await.unwrap_err(),
        ApiError::SnapshotOutOfOrder
    );
}

/// The server compacts at most once a minute; this test waits for one pass.
#[tokio::test(flavor = "multi_thread")]
async fn compacted_cursor_points_to_the_snapshot() {
    let server = TestServer::start_with(&[
        ("TDRIVE_LIMITS__SNAPSHOT_MIN_AGE_HOURS", "0"),
        ("TDRIVE_LIMITS__OP_RETENTION_DAYS", "0"),
        ("TDRIVE_LIMITS__COMPACTION_INTERVAL_SECS", "60"),
    ])
    .await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    c.submit_ops(&(0..8).map(|_| random_op(20)).collect::<Vec<_>>(), None, &tok()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    c.register_snapshot(5, b"locator", &tok()).await.unwrap();
    let mut compacted = 0;
    for _ in 0..90 {
        compacted = c.op_log_position(&tok()).await.unwrap().compacted_through;
        if compacted > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(compacted, 5);
    match c.fetch_ops(2, 10, &tok()).await.unwrap_err() {
        ApiError::CursorCompacted { compacted_through, latest_snapshot } => {
            assert_eq!(compacted_through, 5);
            assert_eq!(latest_snapshot.unwrap().seq, 5);
        }
        other => panic!("{other:?}"),
    }
    let rest = c.fetch_ops(5, 10, &tok()).await.unwrap();
    assert_eq!(rest.ops.iter().map(|o| o.seq).collect::<Vec<_>>(), vec![6, 7, 8]);
    let feed = c.subscribe(1, tcore_api::FeedOptions::default(), None).unwrap();
    let mut feed = feed;
    match feed.next().await.unwrap() {
        tcore_api::FeedEvent::Ended(tcore_api::FeedEnd::CursorCompacted {
            compacted_through,
            ..
        }) => {
            assert_eq!(compacted_through, Some(5));
        }
        other => panic!("{other:?}"),
    }
}
