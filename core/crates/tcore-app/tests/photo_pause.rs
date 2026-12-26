// SPDX-License-Identifier: Apache-2.0
//! Pausing the photo library's uploads stops what the core already has queued and running: no
//! content reaches the storage while paused, and Resume continues the interrupted upload from
//! where it stopped (not from the start). Its own binary: the storage wrapper is process-wide.

#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "tests"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use common::{TestServer, connect, content, device, email, sign_up, sshd};
use tcore_app::{
    AssetDraft, CaptureTime, Profile, ResourceRole, TimeSource, UploadOrigin, UploadPause,
};
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Bytes, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreResult,
    WriteMode,
};

const WAIT: Duration = Duration::from_secs(120);
const SIZE: usize = 24 << 20;
const DOC: usize = 3 << 20;

/// Counts the content bytes written (`blobs/…`) and slows those writes down, so an upload is
/// still running when the test pauses it.
#[derive(Debug)]
struct SlowContent {
    inner: Arc<dyn BlobStore>,
    written: Arc<AtomicU64>,
}

#[derive(Debug)]
struct SlowWriter {
    inner: Box<dyn BlobWriter>,
    written: Arc<AtomicU64>,
}

#[async_trait]
impl BlobWriter for SlowWriter {
    fn path(&self) -> &BlobPath {
        self.inner.path()
    }
    fn initial_size(&self) -> u64 {
        self.inner.initial_size()
    }
    fn position(&self) -> u64 {
        self.inner.position()
    }
    async fn write(&mut self, data: Bytes) -> StoreResult<()> {
        tokio::time::sleep(Duration::from_millis(40 * (data.len() as u64 / 65_536).max(1))).await;
        let n = data.len() as u64;
        self.inner.write(data).await?;
        self.written.fetch_add(n, Ordering::SeqCst);
        Ok(())
    }
    async fn flush(&mut self) -> StoreResult<()> {
        self.inner.flush().await
    }
    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        self.inner.truncate(len).await
    }
    async fn finish(self: Box<Self>, sync: bool) -> StoreResult<u64> {
        self.inner.finish(sync).await
    }
}

#[async_trait]
impl BlobStore for SlowContent {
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
        let inner = self.inner.open_writer(lane, path, mode).await?;
        if path.as_str().starts_with("blobs/") {
            return Ok(Box::new(SlowWriter { inner, written: Arc::clone(&self.written) }));
        }
        Ok(inner)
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
async fn paused_photo_uploads_stop_and_resume_where_they_stopped() {
    let Some(sshd) = sshd() else { return };
    let written = Arc::new(AtomicU64::new(0));
    {
        let written = Arc::clone(&written);
        tcore_app::testing::set_store_wrapper(Some(Arc::new(
            move |inner: Arc<dyn BlobStore>| -> Arc<dyn BlobStore> {
                Arc::new(SlowContent { inner, written: Arc::clone(&written) })
            },
        )));
    }
    let server = TestServer::start().await;
    let a = device(&server.url(), "pause", true).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // The usage tells what is on the storage from what is still uploading: a drive file first.
    let doc = a.dir.join("doc.bin");
    std::fs::write(&doc, content(DOC, 3, b"USAGE-MARKER")).unwrap();
    a.profile.import_file(tcore_app::NodeId::ROOT, &doc, None).await.unwrap();
    let u = a.profile.usage().unwrap();
    assert_eq!(
        (u.file_bytes, u.file_pending_bytes, u.file_pending_count),
        (DOC as u64, DOC as u64, 1),
        "{u:?}"
    );
    common::eventually(WAIT, || (a.profile.usage().unwrap().file_pending_bytes == 0).then_some(()))
        .await
        .expect("doc uploaded");
    assert_eq!(a.profile.usage().unwrap().file_bytes, DOC as u64);

    let path = a.dir.join("big.mov");
    std::fs::write(&path, content(SIZE, 9, b"PAUSE-MARKER")).unwrap();
    let draft = AssetDraft {
        source_key: Some("pause:1".into()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: 1_600_000_000_000,
            tz_offset_min: None,
            source: TimeSource::Embedded,
        }),
        ..AssetDraft::default()
    };
    let (asset, _) = a.profile.import_photo_resource(&path, draft).await.unwrap();
    let u = a.profile.usage().unwrap();
    assert_eq!(
        (u.library_bytes, u.library_pending_bytes, u.library_pending_count),
        (SIZE as u64, SIZE as u64, 1),
        "{u:?}"
    );
    let before_photo = written.load(Ordering::SeqCst);
    // Paused while the upload runs.
    for _ in 0..1200 {
        if written.load(Ordering::SeqCst) >= before_photo + (4 << 20) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(written.load(Ordering::SeqCst) >= before_photo + (4 << 20), "the upload started");
    a.profile.set_photo_uploads_paused(true).await;
    assert!(a.profile.photo_uploads_paused());
    // Within a few seconds nothing more is written, for as long as the pause lasts.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let at_pause = written.load(Ordering::SeqCst);
    assert!(at_pause < before_photo + SIZE as u64, "paused before the upload finished");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(written.load(Ordering::SeqCst), at_pause, "no upload traffic while paused");
    assert!(a.profile.photo_assets_with_pending_changes(&[asset]).unwrap().contains(&asset));
    assert!(
        a.profile.photo_assets_with_upload_trouble(&[asset]).await.unwrap().is_empty(),
        "a pause is no failure"
    );
    assert_eq!(
        a.profile.usage().unwrap().library_pending_bytes,
        SIZE as u64,
        "paused: still pending"
    );

    // Resumed: done, and the interrupted upload continued (a restart would write it all again).
    a.profile.set_photo_uploads_paused(false).await;
    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "{idle:?}");
    let total = written.load(Ordering::SeqCst);
    let ciphertext = (SIZE + DOC) as u64 + (SIZE + DOC) as u64 / 100 + (1 << 20);
    assert!(total <= ciphertext, "resumed, not restarted: {total} bytes written for {SIZE}");
    assert!(a.profile.photo_asset(asset).unwrap().resources.iter().all(|r| r.uploaded));
    let u = a.profile.usage().unwrap();
    assert_eq!(
        (u.library_bytes, u.library_pending_bytes, u.file_bytes, u.file_pending_bytes),
        (SIZE as u64, 0, DOC as u64, 0),
        "{u:?}"
    );

    // --- The drive's uploads: paused (kept across a relaunch), then every queued one cancelled.
    a.profile.set_uploads_paused(Some(UploadOrigin::Drive), true).await.unwrap();
    assert_eq!(a.profile.upload_pause(), UploadPause { drive: true, photos: false });
    let mut queued = Vec::new();
    for i in 0..3u8 {
        let f = a.dir.join(format!("q{i}.bin"));
        std::fs::write(&f, content(2 << 20, 20 + i, b"QUEUED-MARKER")).unwrap();
        queued.push(a.profile.import_file(tcore_app::NodeId::ROOT, &f, None).await.unwrap());
    }
    let mark = written.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(written.load(Ordering::SeqCst), mark, "a paused drive uploads nothing");
    let u = a.profile.usage().unwrap();
    assert_eq!((u.file_pending_count, u.file_pending_bytes), (3, 3 * (2 << 20)), "{u:?}");
    let common::Device { profile, dir, secrets } = a;
    profile.shutdown().await;
    drop(profile);
    let mut reopened = None;
    for _ in 0..100 {
        if let Ok(p) =
            Profile::open(&dir, common::config(&server.url(), true), Arc::clone(&secrets)).await
        {
            reopened = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let a = common::Device { profile: reopened.expect("the profile opens again"), dir, secrets };
    common::eventually(WAIT, || (a.profile.usage().is_ok()).then_some(()))
        .await
        .expect("running again");
    assert_eq!(
        a.profile.upload_pause(),
        UploadPause { drive: true, photos: false },
        "kept across a relaunch"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(written.load(Ordering::SeqCst), mark, "still nothing after the relaunch");
    assert_eq!(
        a.profile.cancel_queued_uploads(Some(UploadOrigin::Photos)).await.unwrap(),
        0,
        "nothing of the library waits"
    );
    assert_eq!(a.profile.cancel_queued_uploads(Some(UploadOrigin::Drive)).await.unwrap(), 3);
    let u = a.profile.usage().unwrap();
    assert_eq!(
        (u.file_pending_count, u.file_bytes, u.items),
        (0, DOC as u64, 1),
        "only the uploaded file stays: {u:?}"
    );
    for q in queued {
        assert!(a.profile.item(q).is_err(), "a cancelled file leaves the tree");
    }
    a.profile.set_uploads_paused(None, false).await.unwrap();
    assert_eq!(a.profile.upload_pause(), UploadPause::default());
    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "{idle:?}");
    a.profile.shutdown().await;
    tcore_app::testing::set_store_wrapper(None);
}
