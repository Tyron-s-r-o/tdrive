// SPDX-License-Identifier: Apache-2.0
//! What keeps a viewer profile (`ProfileRole::Viewer`, META-MODEL §11) read-only and bounds
//! its storage access in time.
//!
//! - [`ServerContact`]: when an authenticated request to the server last succeeded. A viewer
//!   that has not reached the server for [`CONTACT_LIMIT`] stops every storage access until a
//!   request succeeds again ("block the server, keep reading the box" fails for an unmodified
//!   app; a modified one is not stopped, threat A12).
//! - [`ViewerStore`]: the storage as a viewer sees it. Every writing call is refused with
//!   [`StoreError::PermissionDenied`] (defence in depth below the facade's own refusal and the
//!   engine's), and while the contact is lost every call fails as an unreachable connection, so
//!   the engine backs off and resumes by itself once the server answers.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreError,
    StoreResult, WriteMode,
};

/// How long a viewer keeps reading the storage without a successful authenticated server
/// request.
pub(crate) const CONTACT_LIMIT: Duration = Duration::from_hours(24);

/// The reason a locked viewer's storage calls fail with.
pub(crate) const CONTACT_LOST: &str = "the server has not been reached for 24 hours";

/// The last successful authenticated request to the server (unix ms; 0 = none known).
#[derive(Debug)]
pub(crate) struct ServerContact {
    last_ok_ms: AtomicU64,
    /// Only viewers are locked.
    enforced: bool,
}

pub(crate) fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

impl ServerContact {
    pub fn new(enforced: bool, last_ok_ms: u64) -> Self {
        Self { last_ok_ms: AtomicU64::new(last_ok_ms), enforced }
    }

    /// An authenticated request succeeded now.
    pub fn note_ok(&self) {
        self.last_ok_ms.fetch_max(now_ms(), Ordering::SeqCst);
    }

    /// When the last one succeeded (unix ms).
    pub fn last_ok_ms(&self) -> u64 {
        self.last_ok_ms.load(Ordering::SeqCst)
    }

    /// Tests: as if the last success was `age` ago.
    #[cfg(feature = "test-util")]
    pub fn set_age(&self, age: Duration) {
        let age = u64::try_from(age.as_millis()).unwrap_or(u64::MAX);
        self.last_ok_ms.store(now_ms().saturating_sub(age), Ordering::SeqCst);
    }

    /// Whether storage access is stopped (a viewer without contact for [`CONTACT_LIMIT`]).
    pub fn lost(&self) -> bool {
        let limit = u64::try_from(CONTACT_LIMIT.as_millis()).unwrap_or(u64::MAX);
        self.enforced && now_ms().saturating_sub(self.last_ok_ms()) >= limit
    }
}

/// The storage of a viewer: no writes; nothing at all while the server contact is lost.
#[derive(Debug)]
pub(crate) struct ViewerStore {
    pub inner: Arc<dyn BlobStore>,
    pub contact: Arc<ServerContact>,
}

impl ViewerStore {
    fn gate(&self) -> StoreResult<()> {
        if self.contact.lost() {
            return Err(StoreError::ConnectionLost(CONTACT_LOST.into()));
        }
        Ok(())
    }

    fn refuse(&self) -> StoreResult<()> {
        self.gate()?;
        Err(StoreError::PermissionDenied)
    }
}

#[async_trait]
impl BlobStore for ViewerStore {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        self.gate()?;
        self.inner.stat(lane, path).await
    }
    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        self.gate()?;
        self.inner.list(lane, dir, cursor, limit).await
    }
    async fn create_dir_all(&self, _lane: Lane, _dir: &BlobPath) -> StoreResult<()> {
        self.refuse()
    }
    async fn remove_dir(&self, _lane: Lane, _dir: &BlobPath) -> StoreResult<()> {
        self.refuse()
    }
    async fn delete(&self, _lane: Lane, _path: &BlobPath) -> StoreResult<()> {
        self.refuse()
    }
    async fn delete_many(&self, _lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        paths.iter().map(|_| self.refuse()).collect()
    }
    async fn rename(
        &self,
        _lane: Lane,
        _from: &BlobPath,
        _to: &BlobPath,
        _mode: RenameMode,
    ) -> StoreResult<()> {
        self.refuse()
    }
    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        self.gate()?;
        self.inner.space(lane).await
    }
    async fn hard_link(&self, _lane: Lane, _from: &BlobPath, _to: &BlobPath) -> StoreResult<()> {
        self.refuse()
    }
    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        self.gate()?;
        self.inner.remote_sha256(lane, path).await
    }
    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        self.gate()?;
        self.inner.open_reader(lane, path).await
    }
    async fn open_writer(
        &self,
        _lane: Lane,
        _path: &BlobPath,
        _mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        self.refuse()?;
        Err(StoreError::PermissionDenied)
    }
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        self.gate()?;
        self.inner.read_range(lane, path, range).await
    }
    async fn put_many(
        &self,
        _lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        _options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        items.iter().map(|_| self.refuse()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tcore_store::MemoryStore;

    fn path(p: &str) -> BlobPath {
        BlobPath::new(p.to_owned()).unwrap_or_else(|_| unreachable!())
    }

    #[tokio::test]
    async fn viewer_store_refuses_writes_and_locks_without_contact() {
        let inner: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
        inner.create_dir_all(Lane::Bulk, &path("a")).await.unwrap_or_else(|_| unreachable!());
        let put = inner
            .put_many(
                Lane::Bulk,
                vec![(path("a/b"), Bytes::from_static(b"x"))],
                PutManyOptions::default(),
            )
            .await;
        assert_eq!(put, vec![Ok(())]);
        let contact = Arc::new(ServerContact::new(true, now_ms()));
        let store = ViewerStore { inner: Arc::clone(&inner), contact: Arc::clone(&contact) };
        assert!(store.stat(Lane::Bulk, &path("a/b")).await.is_ok());
        assert_eq!(store.delete(Lane::Bulk, &path("a/b")).await, Err(StoreError::PermissionDenied));
        assert_eq!(
            store.create_dir_all(Lane::Bulk, &path("c")).await,
            Err(StoreError::PermissionDenied)
        );
        assert!(matches!(
            store.open_writer(Lane::Bulk, &path("c/d"), WriteMode::CreateNew).await,
            Err(StoreError::PermissionDenied)
        ));
        let r = store
            .put_many(
                Lane::Bulk,
                vec![(path("c/e"), Bytes::from_static(b"y"))],
                PutManyOptions::default(),
            )
            .await;
        assert_eq!(r, vec![Err(StoreError::PermissionDenied)]);
        assert!(inner.stat(Lane::Bulk, &path("a/b")).await.is_ok(), "nothing deleted");
        // Without contact for 24 h: no access at all.
        let limit = u64::try_from(CONTACT_LIMIT.as_millis()).unwrap_or(u64::MAX);
        let stale = Arc::new(ServerContact::new(true, now_ms() - limit - 1));
        let locked = ViewerStore { inner: Arc::clone(&inner), contact: Arc::clone(&stale) };
        assert!(stale.lost());
        assert!(matches!(
            locked.stat(Lane::Bulk, &path("a/b")).await,
            Err(StoreError::ConnectionLost(_))
        ));
        stale.note_ok();
        assert!(!stale.lost());
        assert!(locked.stat(Lane::Bulk, &path("a/b")).await.is_ok());
        // Full devices are never locked.
        assert!(!ServerContact::new(false, 0).lost());
    }
}
