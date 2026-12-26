// SPDX-License-Identifier: Apache-2.0
//! An upload whose transfer gave up (here: the storage keeps answering with a wrong hash, an
//! integrity failure the transfer retries twice) is not stuck for good: the core reports the photo
//! as having upload trouble meanwhile (an importer shows it instead of waiting silently), and
//! tries it again with its back-off until it gets through. Its own binary: the storage wrapper is
//! process-wide.

#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use common::{TestServer, connect, content, device, email, sign_up, sshd};
use tcore_app::{AssetDraft, CaptureTime, ResourceRole, TimeSource};
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Bytes, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreResult,
    WriteMode,
};

const WAIT: Duration = Duration::from_secs(90);

/// Reports a wrong hash for content blobs (`blobs/…`) while `broken`: every content upload
/// fails its verification; metadata (checkpoints, thumbnails) still goes through.
#[derive(Debug)]
struct BrokenContent {
    inner: Arc<dyn BlobStore>,
    broken: Arc<AtomicBool>,
}

#[async_trait]
impl BlobStore for BrokenContent {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        self.inner.stat(lane, path).await
    }
    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        self.inner.list(lane, dir, cursor, limit).await
    }
    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.inner.create_dir_all(lane, dir).await
    }
    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.inner.remove_dir(lane, dir).await
    }
    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()> {
        self.inner.delete(lane, path).await
    }
    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        self.inner.delete_many(lane, paths).await
    }
    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        self.inner.rename(lane, from, to, mode).await
    }
    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        self.inner.space(lane).await
    }
    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        if self.broken.load(Ordering::SeqCst) && path.as_str().starts_with("blobs/") {
            return Ok(Sha256Digest::of(b"not the content"));
        }
        self.inner.remote_sha256(lane, path).await
    }
    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        self.inner.open_reader(lane, path).await
    }
    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        self.inner.open_writer(lane, path, mode).await
    }
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        self.inner.read_range(lane, path, range).await
    }
    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        self.inner.put_many(lane, items, options).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_upload_is_reported_and_tried_again() {
    let Some(sshd) = sshd() else { return };
    let broken = Arc::new(AtomicBool::new(false));
    {
        let broken = Arc::clone(&broken);
        tcore_app::testing::set_store_wrapper(Some(Arc::new(
            move |inner: Arc<dyn BlobStore>| -> Arc<dyn BlobStore> {
                Arc::new(BrokenContent { inner, broken: Arc::clone(&broken) })
            },
        )));
    }
    let server = TestServer::start().await;
    let a = device(&server.url(), "retry", false).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    // Every content hash the storage reports from now on is wrong: each transfer fails its
    // verification (an integrity failure, retried twice, then the transfer gives up).
    broken.store(true, Ordering::SeqCst);
    let path = a.dir.join("stuck.heic");
    std::fs::write(&path, content(20_000, 7, b"RETRY-MARKER")).unwrap();
    let draft = AssetDraft {
        source_key: Some("retry:1".into()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: 1_600_000_000_000,
            tz_offset_min: None,
            source: TimeSource::Embedded,
        }),
        ..AssetDraft::default()
    };
    let (asset, resource) = a.profile.import_photo_resource(&path, draft.clone()).await.unwrap();
    let mut reported = false;
    for _ in 0..600 {
        if a.profile.photo_assets_with_upload_trouble(&[asset]).await.unwrap().contains(&asset) {
            reported = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reported, "the photo is reported with upload trouble");
    assert!(a.profile.photo_assets_with_pending_changes(&[asset]).unwrap().contains(&asset));

    // The storage is fine again: importing the photo again (an importer's retry) tries at once,
    // and the core gets it through by itself in any case.
    broken.store(false, Ordering::SeqCst);
    assert_eq!(a.profile.import_photo_resource(&path, draft).await.unwrap(), (asset, resource));
    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "{idle:?}");
    assert!(
        a.profile
            .photo_asset(asset)
            .unwrap()
            .resources
            .iter()
            .any(|r| r.id == resource && r.uploaded)
    );
    assert!(a.profile.photo_assets_with_upload_trouble(&[asset]).await.unwrap().is_empty());
    tcore_app::testing::set_store_wrapper(None);
    a.profile.shutdown().await;
}
