// SPDX-License-Identifier: Apache-2.0
//! Upload and download engines against the in-memory store, with injected
//! faults: cut connections, short writes, wrong hashes, silent corruption,
//! cancellation. Each must end in the right state with nothing corrupt under
//! the final name.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test arithmetic on small, known values"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tcore_store::testing::{FaultyStore, pattern};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, Bytes, CancelToken, ErrorClass, Lane, MemoryStore,
    PutManyOptions, Sha256Digest, StoreError, StoreResult,
};
use tcore_transfer::{
    BlockVerifier, BytesSource, DownloadRequest, EngineObserver, MemorySink, NoObserver,
    UploadRequest, VerifiedBy, VerifyPolicy, download, put_small_batch, upload,
};

/// Ciphertext-like stride: 1 MiB payload + 16-byte tag + 4-byte frame.
const STRIDE: u64 = (1 << 20) + 20;

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

fn rig() -> (Arc<MemoryStore>, FaultyStore) {
    let mem = Arc::new(MemoryStore::new());
    let faulty = FaultyStore::new(Arc::clone(&mem) as Arc<dyn BlobStore>);
    (mem, faulty)
}

fn request(dest: &str) -> UploadRequest {
    UploadRequest { block_size: STRIDE, ..UploadRequest::new(p(dest)) }
}

fn source(seed: u64, len: usize) -> BytesSource {
    BytesSource(Bytes::from(pattern(seed, 0, len)))
}

#[tokio::test]
async fn upload_verifies_by_remote_hash_and_leaves_no_temp() {
    let (mem, store) = rig();
    let src = source(1, 5_000_000);
    let out = upload(&store, &src, &request("blobs/ab/x"), &NoObserver, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(out.verified_by, VerifiedBy::RemoteHash);
    assert_eq!((out.bytes_total, out.bytes_sent, out.resumed_from), (5_000_000, 5_000_000, 0));
    assert_eq!(out.sha256, Sha256Digest::of(&src.0));
    assert!(mem.contents(&p("blobs/ab/x")).unwrap() == src.0, "content differs");
    assert_eq!(mem.blob_paths(), ["blobs/ab/x"]);
}

#[tokio::test]
async fn a_cut_upload_resumes_from_a_block_boundary() {
    let (mem, store) = rig();
    let src = source(2, 5_500_000);
    store.faults().cut_writes_after(3_000_000);
    let e =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient);
    assert!(mem.contents(&p("b/x")).is_none(), "nothing under the final name");
    assert_eq!(mem.contents(&p("b/x.part")).unwrap().len(), 3_000_000);
    let out =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    assert_eq!(out.resumed_from, 2 * STRIDE, "cut back to the last whole block");
    assert_eq!(out.bytes_sent, 5_500_000 - 2 * STRIDE);
    assert!(mem.contents(&p("b/x")).unwrap() == src.0, "content differs");
    assert!(mem.contents(&p("b/x.part")).is_none());
}

#[tokio::test]
async fn a_short_write_never_reaches_the_final_name() {
    let (mem, store) = rig();
    let src = source(3, 2_000_000);
    store.faults().drop_tail_on_finish.store(1000, Ordering::SeqCst);
    let e =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap_err();
    assert!(matches!(e, StoreError::IntegrityMismatch(_)), "{e:?}");
    assert!(mem.blob_paths().is_empty(), "temp deleted, final absent: {:?}", mem.blob_paths());
    upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    assert!(mem.contents(&p("b/x")).unwrap() == src.0, "content differs");
}

#[tokio::test]
async fn a_wrong_remote_hash_never_reaches_the_final_name() {
    let (mem, store) = rig();
    let src = source(4, 1_500_000);
    store.faults().corrupt_hash.store(1, Ordering::SeqCst);
    let e =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Integrity);
    assert!(mem.blob_paths().is_empty(), "{:?}", mem.blob_paths());
}

#[tokio::test]
async fn silent_corruption_is_caught_by_hash_and_by_sampling() {
    for policy in [VerifyPolicy::Auto { samples: 4 }, VerifyPolicy::FullReadBack] {
        let (mem, store) = rig();
        store.faults().flip_byte_at.store(100, Ordering::SeqCst);
        let req = UploadRequest { verify: policy, ..request("b/x") };
        let e = upload(&store, &source(5, 3_000_000), &req, &NoObserver, &CancelToken::new())
            .await
            .unwrap_err();
        assert_eq!(e.class(), ErrorClass::Integrity, "{policy:?}");
        assert!(mem.blob_paths().is_empty());
    }
    // Without remote hashing, Auto falls back to sampled read-back; the first
    // window always covers offset 100.
    let (mem, store) = rig();
    store.faults().hash_unsupported.store(true, Ordering::SeqCst);
    store.faults().flip_byte_at.store(100, Ordering::SeqCst);
    let e =
        upload(&store, &source(5, 3_000_000), &request("b/x"), &NoObserver, &CancelToken::new())
            .await
            .unwrap_err();
    assert_eq!(e.class(), ErrorClass::Integrity);
    assert!(mem.blob_paths().is_empty());
    let out =
        upload(&store, &source(5, 3_000_000), &request("b/x"), &NoObserver, &CancelToken::new())
            .await
            .unwrap();
    assert_eq!(out.verified_by, VerifiedBy::Sampled { windows: 10 });
}

#[tokio::test]
async fn existing_blobs_are_detected_not_overwritten() {
    let (mem, store) = rig();
    let src = source(6, 700_000);
    upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    let again =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    assert!(again.already_present && again.bytes_sent == 0);
    let other = source(7, 700_000);
    let e = upload(&store, &other, &request("b/x"), &NoObserver, &CancelToken::new()).await;
    assert_eq!(e.unwrap_err(), StoreError::AlreadyExists);
    assert!(mem.contents(&p("b/x")).unwrap() == src.0, "the original stays");
    // Metadata files are replaced atomically on purpose.
    let replace = UploadRequest { replace: true, ..request("b/x") };
    upload(&store, &other, &replace, &NoObserver, &CancelToken::new()).await.unwrap();
    assert!(mem.contents(&p("b/x")).unwrap() == other.0, "content differs");
}

#[tokio::test]
async fn a_changed_source_is_refused() {
    let (_, store) = rig();
    let req = UploadRequest { expected_sha256: Some(Sha256Digest::of(b"other")), ..request("b/x") };
    let e = upload(&store, &source(8, 1000), &req, &NoObserver, &CancelToken::new()).await;
    assert!(matches!(e, Err(StoreError::InvalidArgument(_))));
}

struct CancelAfter {
    token: CancelToken,
    after: u64,
    seen: AtomicU64,
}

impl EngineObserver for CancelAfter {
    fn on_bytes(&self, done: u64, _total: u64) {
        self.seen.store(done, Ordering::SeqCst);
        if done >= self.after {
            self.token.cancel();
        }
    }
}

#[tokio::test]
async fn cancelled_uploads_stop_and_can_resume() {
    let (mem, store) = rig();
    let src = source(9, 4_000_000);
    let obs = CancelAfter { token: CancelToken::new(), after: 2_000_000, seen: AtomicU64::new(0) };
    let e = upload(&store, &src, &request("b/x"), &obs, &obs.token).await.unwrap_err();
    assert_eq!(e, StoreError::Cancelled);
    assert!(mem.contents(&p("b/x")).is_none());
    let out =
        upload(&store, &src, &request("b/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    assert!(out.resumed_from >= STRIDE, "{out:?}");
    assert!(mem.contents(&p("b/x")).unwrap() == src.0, "content differs");
}

async fn put_blob(store: &dyn BlobStore, path: &str, data: &[u8]) {
    let src = BytesSource(Bytes::copy_from_slice(data));
    upload(store, &src, &UploadRequest::new(p(path)), &NoObserver, &CancelToken::new())
        .await
        .unwrap();
}

#[derive(Debug)]
struct RejectBlock(u64);

impl BlockVerifier for RejectBlock {
    fn verify(&self, index: u64, _offset: u64, _data: &[u8]) -> StoreResult<()> {
        if index == self.0 {
            Err(StoreError::IntegrityMismatch(format!("bad tag in block {index}")))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn downloads_whole_ranged_resumed_and_parallel() {
    let (_, store) = rig();
    let data = pattern(10, 0, 9_000_000);
    put_blob(&store, "b/x", &data).await;
    let cancel = CancelToken::new();
    let base = DownloadRequest { block_size: STRIDE, ..DownloadRequest::new(p("b/x")) };

    let mut sink = MemorySink::default();
    let out = download(&store, &base, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert!(sink.data == data, "content differs");
    assert_eq!(out.sha256, Some(Sha256Digest::of(&data)));

    let ranged =
        DownloadRequest { range: Some(ByteRange::new(1_234_567, 3_000_000)), ..base.clone() };
    let mut sink = MemorySink::default();
    download(&store, &ranged, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert!(sink.data == data[1_234_567..4_234_567], "content differs");

    // Resume: the sink holds 3.5 blocks; the engine re-fetches from block 3.
    let mut sink = MemorySink { data: data[..(3 * STRIDE + STRIDE / 2) as usize].to_vec() };
    let resumed = DownloadRequest { resume_from: sink.data.len() as u64, ..base.clone() };
    let out = download(&store, &resumed, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert_eq!(out.resumed_from, 3 * STRIDE);
    assert!(sink.data == data, "content differs");

    let par = DownloadRequest { parallel: 3, stripe_blocks: 1, ..base.clone() };
    let mut sink = MemorySink::default();
    let out = download(&store, &par, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert_eq!(out.readers, 3);
    assert!(sink.data == data, "content differs");
}

#[tokio::test]
async fn download_faults_end_in_the_right_state() {
    let (_, store) = rig();
    let data = pattern(11, 0, 6_000_000);
    put_blob(&store, "b/x", &data).await;
    let cancel = CancelToken::new();
    let base = DownloadRequest { block_size: STRIDE, ..DownloadRequest::new(p("b/x")) };

    // A rejected block stops delivery before it reaches the sink.
    let mut sink = MemorySink::default();
    let e = download(&store, &base, &mut sink, Some(&RejectBlock(2)), &NoObserver, &cancel)
        .await
        .unwrap_err();
    assert_eq!(e.class(), ErrorClass::Integrity);
    assert_eq!(sink.data.len() as u64, 2 * STRIDE);
    // Also with parallel readers.
    let par = DownloadRequest { parallel: 2, stripe_blocks: 1, ..base.clone() };
    let mut sink = MemorySink::default();
    let e = download(&store, &par, &mut sink, Some(&RejectBlock(3)), &NoObserver, &cancel).await;
    assert_eq!(e.unwrap_err().class(), ErrorClass::Integrity);
    assert!(sink.data.len() as u64 <= 3 * STRIDE);

    // A cut connection: resume from what the sink persisted.
    store.faults().cut_reads_after(2_500_000);
    let mut sink = MemorySink::default();
    let e = download(&store, &base, &mut sink, None, &NoObserver, &cancel).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient);
    assert_eq!(sink.data.len() as u64, 2 * STRIDE);
    let resumed = DownloadRequest { resume_from: sink.data.len() as u64, ..base.clone() };
    download(&store, &resumed, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert!(sink.data == data, "content differs");

    // Wrong size and missing blobs.
    let wrong = DownloadRequest { expected_size: Some(1), ..base.clone() };
    let e = download(&store, &wrong, &mut MemorySink::default(), None, &NoObserver, &cancel).await;
    assert_eq!(e.unwrap_err().class(), ErrorClass::Integrity);
    let beyond = DownloadRequest { range: Some(ByteRange::new(5_999_000, 5_000)), ..base.clone() };
    let e = download(&store, &beyond, &mut MemorySink::default(), None, &NoObserver, &cancel).await;
    assert_eq!(e.unwrap_err().class(), ErrorClass::Integrity);
    let missing = DownloadRequest::new(p("b/none"));
    let e =
        download(&store, &missing, &mut MemorySink::default(), None, &NoObserver, &cancel).await;
    assert_eq!(e.unwrap_err(), StoreError::NotFound);

    // Cancellation.
    let obs = CancelAfter { token: CancelToken::new(), after: 1, seen: AtomicU64::new(0) };
    let e = download(&store, &base, &mut MemorySink::default(), None, &obs, &obs.token).await;
    assert_eq!(e.unwrap_err(), StoreError::Cancelled);
}

#[tokio::test]
async fn small_batches_report_throughput() {
    let (mem, store) = rig();
    let items: Vec<_> = (0..200u64)
        .map(|i| (p(&format!("t/{:02x}/{i}", i % 4)), Bytes::from(pattern(i, 0, 4096))))
        .collect();
    let (results, stats) =
        put_small_batch(&store, Lane::Bulk, items, PutManyOptions::default(), &CancelToken::new())
            .await
            .unwrap();
    assert!(results.iter().all(Result::is_ok));
    assert_eq!((stats.objects, stats.bytes), (200, 200 * 4096));
    assert!(stats.objects_per_sec() > 0.0 && stats.mb_per_sec() > 0.0);
    assert_eq!(mem.blob_paths().len(), 200);
}

#[tokio::test]
async fn a_file_sink_resumes_where_it_stopped() {
    let (_, store) = rig();
    let data = pattern(12, 0, 4_000_000);
    put_blob(&store, "b/x", &data).await;
    let file = std::env::temp_dir().join(format!("tcore-filesink-{}", std::process::id()));
    let base = DownloadRequest { block_size: STRIDE, ..DownloadRequest::new(p("b/x")) };
    store.faults().cut_reads_after(2_200_000);
    let mut sink = tcore_transfer::FileSink::open(&file, false).await.unwrap();
    let cancel = CancelToken::new();
    assert!(download(&store, &base, &mut sink, None, &NoObserver, &cancel).await.is_err());
    drop(sink);
    let mut sink = tcore_transfer::FileSink::open(&file, true).await.unwrap();
    let have = tcore_transfer::DownloadSink::persisted_len(&sink);
    assert_eq!(have, 2 * STRIDE);
    let resumed = DownloadRequest { resume_from: have, ..base };
    download(&store, &resumed, &mut sink, None, &NoObserver, &cancel).await.unwrap();
    assert!(std::fs::read(&file).unwrap() == data, "resumed file differs");
    std::fs::remove_file(&file).unwrap();
}
