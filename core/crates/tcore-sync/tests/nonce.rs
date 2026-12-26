// SPDX-License-Identifier: Apache-2.0
//! A (file key, segment salt) pair must never encrypt two different
//! plaintexts, whatever happens between upload attempts (cut connections, a corrupted `.part`
//! that forces a restart, a source file that changes).
//!
//! A recording store keeps every byte an upload ever wrote; afterwards every complete
//! ciphertext block of every attempt is decrypted under the salt that attempt used and must be
//! exactly the plaintext pinned when the change was made.

#![allow(clippy::cast_possible_truncation, reason = "test")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::wrap::wrap_file_key;
use tcore_crypto::{CollectionId, CollectionKeyId, FileId, FileKey, MasterKey};
use tcore_format::content::{ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader};
use tcore_meta::WrappedFileKey;
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, CancelToken, Capabilities, Lane,
    ListCursor, ListPage, MemoryStore, RenameMode, Sha256Digest, SpaceInfo, StoreError,
    StoreResult, WriteMode,
};
use tcore_sync::driver::SegmentSource;
use tcore_sync::{SegmentSpec, pin_source};
use tcore_transfer::{NoObserver, UploadRequest, upload};

type Log = Arc<Mutex<Vec<(usize, u64, Vec<u8>)>>>;

/// Records every write; cuts the connection once `budget` bytes were written in an attempt.
#[derive(Debug)]
struct Recording {
    inner: MemoryStore,
    log: Log,
    attempt: Arc<Mutex<usize>>,
    budget: Arc<Mutex<u64>>,
}

#[derive(Debug)]
struct RecWriter {
    inner: Box<dyn BlobWriter>,
    log: Log,
    attempt: usize,
    budget: Arc<Mutex<u64>>,
}

#[async_trait]
impl BlobWriter for RecWriter {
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
        let take = {
            let mut b = self.budget.lock().unwrap();
            let take = (*b).min(data.len() as u64) as usize;
            *b -= take as u64;
            take
        };
        if take > 0 {
            self.log.lock().unwrap().push((
                self.attempt,
                self.inner.position(),
                data[..take].to_vec(),
            ));
            self.inner.write(data.slice(..take)).await?;
        }
        if take < data.len() {
            return Err(StoreError::ConnectionLost("cut by the test".into()));
        }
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
impl BlobStore for Recording {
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
        let attempt = *self.attempt.lock().unwrap();
        Ok(Box::new(RecWriter {
            inner,
            log: Arc::clone(&self.log),
            attempt,
            budget: Arc::clone(&self.budget),
        }))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one scenario")]
async fn a_changed_source_never_reuses_a_key_and_nonce() {
    let dir = std::env::temp_dir().join(format!("tcore-sync-nonce-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let params = ContentParams::new(1024, 4).unwrap();
    let original: Vec<u8> = (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
    let source = dir.join("source.bin");
    std::fs::write(&source, &original).unwrap();
    let size = original.len() as u64;
    let (digests, _) = pin_source(&source, size, params).unwrap();
    assert_eq!(digests.len(), 4);

    let mut rng = DeterministicRandom::new(b"nonce");
    let collection = MasterKey::from_bytes([3; 32])
        .collection_key(CollectionKeyId { collection: CollectionId([0; 16]), epoch: 0 });
    let file_id = FileId::random(&mut rng).unwrap();
    let file_key = FileKey::generate(&mut rng).unwrap();
    let wrapped = wrap_file_key(&collection, &file_id, &file_key, &mut rng).unwrap();
    let layout = params.layout(size).unwrap();
    let spec = SegmentSpec {
        path: source.to_string_lossy().into(),
        offset: 0,
        len: size,
        index: 0,
        file_id,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped },
        block_digests: digests.clone(),
        block_size: 1024,
        segment_blocks: 4,
        file_size: size,
        ciphertext_len: layout.segment_ciphertext_len(0).unwrap(),
    };
    let store = Recording {
        inner: MemoryStore::new(),
        log: Arc::default(),
        attempt: Arc::new(Mutex::new(0)),
        budget: Arc::new(Mutex::new(u64::MAX)),
    };
    let dest = BlobPath::new("blobs/aa/bb/aabb0000000000000000000000000000").unwrap();
    store.create_dir_all(Lane::Bulk, &dest.parent().unwrap()).await.unwrap();
    let req = UploadRequest::new(dest.clone());
    let cancel = CancelToken::new();
    let mut salts: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
    let attempt = |n: usize, budget: u64| {
        *store.attempt.lock().unwrap() = n;
        *store.budget.lock().unwrap() = budget;
    };

    // 1. Cut after about two blocks.
    attempt(1, 2000);
    let src = SegmentSource::open(spec.clone(), &collection, &store, &dest).await.unwrap();
    salts.insert(1, src.salt());
    assert!(upload(&store, &src, &req, &NoObserver, &cancel).await.is_err());

    // 2. The source changes (block 3); resuming refuses to encrypt the changed block.
    let mut changed = original.clone();
    changed[3000] ^= 0xff;
    std::fs::write(&source, &changed).unwrap();
    attempt(2, u64::MAX);
    let src = SegmentSource::open(spec.clone(), &collection, &store, &dest).await.unwrap();
    assert_eq!(src.salt(), salts[&1], "a resume continues under the stored salt");
    salts.insert(2, src.salt());
    let err = upload(&store, &src, &req, &NoObserver, &cancel).await.unwrap_err();
    assert!(err.to_string().contains("source changed"), "{err}");

    // 3. The provider destroys the .part (forcing a restart from zero): a fresh salt, and the
    //    changed block is still refused.
    let part = dest.with_suffix(".part").unwrap();
    let _ = store.delete(Lane::Bulk, &part).await;
    attempt(3, u64::MAX);
    let src = SegmentSource::open(spec.clone(), &collection, &store, &dest).await.unwrap();
    assert_ne!(src.salt(), salts[&1], "a segment written from its beginning gets a fresh salt");
    salts.insert(3, src.salt());
    assert!(upload(&store, &src, &req, &NoObserver, &cancel).await.is_err());

    // 4. A .part whose header is incomplete is not resumed: fresh salt again.
    let _ = store.delete(Lane::Bulk, &part).await;
    let mut w = store.inner.open_writer(Lane::Bulk, &part, WriteMode::Truncate).await.unwrap();
    w.write(Bytes::from_static(b"stub")).await.unwrap();
    w.finish(false).await.unwrap();
    std::fs::write(&source, &original).unwrap();
    attempt(4, u64::MAX);
    let src = SegmentSource::open(spec.clone(), &collection, &store, &dest).await.unwrap();
    assert!(salts.values().all(|s| *s != src.salt()));
    salts.insert(4, src.salt());
    let done = upload(&store, &src, &req, &NoObserver, &cancel)
        .await
        .expect("the original content uploads");

    // 5. After a lost answer the final blob's salt is reused (the retry is recognised as done).
    attempt(5, u64::MAX);
    let src = SegmentSource::open(spec.clone(), &collection, &store, &dest).await.unwrap();
    assert_eq!(src.salt(), salts[&4]);
    let again = upload(&store, &src, &req, &NoObserver, &cancel).await.expect("idempotent");
    assert!(again.already_present);
    assert_eq!(again.sha256, done.sha256);

    // Every complete ciphertext block ever written decrypts, under its attempt's salt, to the
    // pinned plaintext: no (key, salt, block) ever carried two plaintexts.
    let log = store.log.lock().unwrap().clone();
    let mut checked = 0;
    for (n, salt) in &salts {
        let mut image: BTreeMap<u64, u8> = BTreeMap::new();
        for (a, offset, bytes) in &log {
            if a == n {
                for (i, b) in bytes.iter().enumerate() {
                    image.insert(offset + i as u64, *b);
                }
            }
        }
        let mut raw = Vec::new();
        raw.extend_from_slice(
            &tcore_format::ObjectHeader::current(tcore_format::ObjectKind::ContentSegment).encode(),
        );
        raw.extend_from_slice(&1024u32.to_be_bytes());
        raw.extend_from_slice(&4u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        raw.extend_from_slice(salt);
        let header = SegmentHeader::decode(&raw).unwrap();
        // A header written in this attempt carries this attempt's salt.
        if (0..HEADER_LEN as u64).all(|o| image.contains_key(&o)) {
            let written: Vec<u8> = (0..HEADER_LEN as u64).map(|o| image[&o]).collect();
            assert_eq!(written, raw, "attempt {n} wrote its own header");
        }
        let cipher = SegmentCipher::new(&file_key, &file_id, &header).unwrap();
        for b in 0..4u32 {
            let r = layout.block_ciphertext_range(0, b).unwrap();
            if !r.clone().all(|o| image.contains_key(&o)) {
                continue;
            }
            let ct: Vec<u8> = r.map(|o| image[&o]).collect();
            let plain = cipher.open_block_in_layout(&layout, b, &ct).expect("authentic");
            assert_eq!(
                tcore_crypto::hash::sha256(&[&plain]),
                digests[b as usize],
                "attempt {n} block {b}"
            );
            checked += 1;
        }
    }
    assert!(checked >= 5, "the test saw enough blocks ({checked})");
    let _ = std::fs::remove_dir_all(&dir);
}
