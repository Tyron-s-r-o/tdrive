// SPDX-License-Identifier: Apache-2.0
//! Encrypted thumbnails. The app renders thumbnails (image decoding stays in the app); the core
//! encrypts each one as a pack entry under its own key, stores it as a small blob
//! `thumbs/<ab>/<id>` (pack header + one entry, so later compaction into real packs needs no
//! re-encryption), and records it on the file with the attribute `tdrive.thumb` (a `SetMeta` op:
//! version id, thumbnail id, wrapped key, entry length) — so every device finds it without
//! downloading the original. Locally a bounded cache keeps the **ciphertext** blobs, least
//! recently used out; plaintext thumbnails are never written to disk.
//!
//! Thumbnail blobs are written before the op that references them (blob first). A thumbnail
//! belongs to the file whose attribute names it: once no file (confirmed or pending) names it
//! — the file was deleted for good, or a newer thumbnail replaced it — it is garbage.
//! [`garbage`] finds such thumbnails (mark only); nothing deletes them yet, because a
//! thumbnail upload holds no lease: another device's thumbnail whose op has not reached the log
//! looks exactly like garbage (the age limit makes that unlikely, not impossible).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use tcore_crypto::wrap::{unwrap_file_key, wrap_file_key};
use tcore_crypto::{CollectionKey, FileId, FileKey, ObjectId, OsRandom};
use tcore_format::pack;
use tcore_meta::codec::{Reader, Writer};
use tcore_store::{BlobPath, BlobStore, ByteRange, Lane};
use tcore_transfer::{BytesSource, NoObserver, UploadRequest, upload};

use crate::error::{AppError, AppResult};

/// Attribute key of a file's thumbnail.
pub const THUMB_ATTR: &str = "tdrive.thumb";

/// A decrypted thumbnail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thumbnail {
    /// The version it was rendered from (compare with the file's head to know if it is stale).
    pub version: FileId,
    /// The image bytes as the app stored them.
    pub bytes: Vec<u8>,
}

/// Reference stored in the attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ThumbRef {
    pub version: FileId,
    pub id: [u8; 16],
    pub wrapped: Vec<u8>,
    pub length: u32,
}

impl ThumbRef {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.raw(self.version.as_bytes());
        w.raw(&self.id);
        w.bytes(&self.wrapped);
        w.u32(self.length);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.u8().ok()? != 1 {
            return None;
        }
        let t = Self {
            version: FileId(r.array().ok()?),
            id: r.array().ok()?,
            wrapped: r.bytes(256).ok()?,
            length: r.u32().ok()?,
        };
        r.finish().ok()?;
        Some(t)
    }

    pub fn path(&self) -> String {
        let hex = tcore_meta::sealed::id_hex(&self.id);
        format!("thumbs/{}/{hex}", &hex[..2])
    }
}

/// A thumbnail encrypted for one version, not yet on the storage.
pub(crate) struct Sealed {
    pub r: ThumbRef,
    /// Pack header and the one entry: what goes to `thumbs/<ab>/<id>` and into the cache.
    pub blob: Vec<u8>,
}

/// Encrypts `image` as the thumbnail of `version` under a key of its own (no I/O).
pub(crate) fn seal(collection: &CollectionKey, version: FileId, image: &[u8]) -> AppResult<Sealed> {
    if image.is_empty() || image.len() > pack::MAX_ENTRY_PLAINTEXT {
        return Err(AppError::InvalidInput("a thumbnail is 1 byte to 1 MiB".into()));
    }
    let mut rng = OsRandom;
    let id: [u8; 16] =
        tcore_crypto::rng::random_array(&mut rng).map_err(|e| AppError::Internal(e.to_string()))?;
    let key = FileKey::generate(&mut rng).map_err(|e| AppError::Internal(e.to_string()))?;
    let wrapped = wrap_file_key(collection, &FileId(id), &key, &mut rng)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let entry = pack::seal_entry(&key, &ObjectId(id), image, &mut rng)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let length = u32::try_from(entry.len())
        .map_err(|_| AppError::InvalidInput("thumbnail too large".into()))?;
    let mut blob = pack::pack_header().to_vec();
    blob.extend_from_slice(&entry);
    Ok(Sealed { r: ThumbRef { version, id, wrapped, length }, blob })
}

/// Writes a sealed thumbnail to the storage. A write of the interactive lane: the pool keeps
/// streams of that lane for reads, so thumbnails stored during an import never hold up the
/// thumbnails being shown.
pub(crate) async fn upload_sealed(store: &dyn BlobStore, sealed: &Sealed) -> AppResult<()> {
    let path = BlobPath::new(sealed.r.path())?;
    if let Some(parent) = path.parent() {
        store.create_dir_all(Lane::Interactive, &parent).await?;
    }
    let mut req = UploadRequest::new(path);
    req.lane = Lane::Interactive;
    upload(
        store,
        &BytesSource(Bytes::from(sealed.blob.clone())),
        &req,
        &NoObserver,
        &tcore_store::CancelToken::new(),
    )
    .await?;
    Ok(())
}

/// Encrypts and uploads `image` as the thumbnail of `version` (cached first, so it is readable
/// here before the upload ends); returns the attribute value.
#[cfg(test)]
pub(crate) async fn put(
    store: &dyn BlobStore,
    collection: &CollectionKey,
    version: FileId,
    image: &[u8],
    cache: &ThumbCache,
) -> AppResult<Vec<u8>> {
    let sealed = seal(collection, version, image)?;
    cache.store(&sealed.r, &sealed.blob);
    upload_sealed(store, &sealed).await?;
    Ok(sealed.r.encode())
}

/// Thumbnails being stored by this device whose attribute is not in the outbox yet (their
/// upload runs): readable from the cache meanwhile, by node.
#[derive(Debug, Default)]
pub(crate) struct PendingThumbs {
    next: std::sync::atomic::AtomicU64,
    map: std::sync::Mutex<std::collections::HashMap<tcore_meta::NodeId, (u64, Vec<u8>)>>,
}

impl PendingThumbs {
    /// Records `value` (an attribute value) for `node` until the guard drops.
    pub fn hold(self: &Arc<Self>, node: tcore_meta::NodeId, value: Vec<u8>) -> PendingGuard {
        let token = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(node, (token, value));
        PendingGuard { owner: Arc::clone(self), node, token }
    }

    /// The pending attribute value of `node`, if a thumbnail is being stored.
    pub fn get(&self, node: tcore_meta::NodeId) -> Option<Vec<u8>> {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&node)
            .map(|(_, v)| v.clone())
    }
}

/// Forgets a pending thumbnail (stored, failed or cancelled) unless a newer one replaced it.
pub(crate) struct PendingGuard {
    owner: Arc<PendingThumbs>,
    node: tcore_meta::NodeId,
    token: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut map = self.owner.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.get(&self.node).is_some_and(|(t, _)| *t == self.token) {
            map.remove(&self.node);
        }
    }
}

/// Fetches (cache first) and decrypts the thumbnail an attribute points to.
pub(crate) async fn get(
    store: &dyn BlobStore,
    collection: &CollectionKey,
    value: &[u8],
    cache: &ThumbCache,
) -> AppResult<Thumbnail> {
    let r =
        ThumbRef::decode(value).ok_or_else(|| AppError::Integrity("thumbnail reference".into()))?;
    let blob = if let Some(b) = cache.load(&r) {
        b
    } else {
        let len = pack::PACK_HEADER_LEN as u64 + u64::from(r.length);
        let b = store
            .read_range(Lane::Interactive, &BlobPath::new(r.path())?, ByteRange::new(0, len))
            .await?
            .to_vec();
        cache.store(&r, &b);
        b
    };
    pack::check_pack_header(&blob).map_err(|e| AppError::Integrity(e.to_string()))?;
    let key = unwrap_file_key(collection, &FileId(r.id), &r.wrapped)
        .map_err(|e| AppError::Integrity(e.to_string()))?;
    let bytes = pack::open_entry(&key, &ObjectId(r.id), &blob[pack::PACK_HEADER_LEN..])
        .map_err(|e| AppError::Integrity(e.to_string()))?;
    Ok(Thumbnail { version: r.version, bytes })
}

/// Bounded on-disk cache of thumbnail ciphertext.
#[derive(Debug)]
pub(crate) struct ThumbCache {
    dir: PathBuf,
    limit: u64,
    /// Bytes in the cache as far as this process knows (`None` until the first store counts
    /// the directory once): storing a thumbnail adds to it, and only going over the limit lists
    /// the directory to evict — not every store (an import stores one per photo).
    used: std::sync::Mutex<Option<u64>>,
}

impl ThumbCache {
    pub fn new(dir: &Path, limit: u64) -> Arc<Self> {
        Arc::new(Self { dir: dir.to_path_buf(), limit, used: std::sync::Mutex::new(None) })
    }

    fn file(&self, r: &ThumbRef) -> PathBuf {
        self.dir.join(tcore_meta::sealed::id_hex(&r.id))
    }

    fn load(&self, r: &ThumbRef) -> Option<Vec<u8>> {
        let path = self.file(r);
        let bytes = std::fs::read(&path).ok()?;
        // Recently used: keep the access time in the modification time.
        if let Ok(f) = std::fs::File::options().write(true).open(&path) {
            let _ = f.set_modified(SystemTime::now());
        }
        Some(bytes)
    }

    pub(crate) fn store(&self, r: &ThumbRef, blob: &[u8]) {
        let _ = std::fs::create_dir_all(&self.dir);
        let path = self.file(r);
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, blob).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
        let mut used = self.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Replacing an entry counts it twice: an early eviction pass recounts exactly.
        let total =
            used.map_or_else(|| self.evict(u64::MAX), |u| u.saturating_add(blob.len() as u64));
        // Over the limit: evict down to 90 % of it, so the next passes are far apart.
        *used = Some(if total > self.limit { self.evict(self.limit / 10 * 9) } else { total });
    }

    /// Deletes least recently used entries until the cache holds at most `target` bytes;
    /// returns what it holds then.
    pub fn evict(&self, target: u64) -> u64 {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return 0 };
        let mut files: Vec<(SystemTime, u64, PathBuf)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                m.is_file()
                    .then(|| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len(), e.path()))
            })
            .collect();
        let mut total: u64 = files.iter().map(|f| f.1).sum();
        files.sort_by_key(|f| f.0);
        for (_, len, path) in files {
            if total <= target {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
        total
    }

    /// Bytes on disk.
    #[cfg(test)]
    pub fn size(&self) -> u64 {
        std::fs::read_dir(&self.dir).map_or(0, |rd| {
            rd.filter_map(Result::ok).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()
        })
    }
}

/// Thumbnails on the box that no file names any more (see the module notes; mark only).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThumbnailGarbage {
    /// How many.
    pub count: u64,
    /// Their size in bytes (as listed).
    pub bytes: u64,
    /// Their paths (`thumbs/<ab>/<id>`).
    pub paths: Vec<String>,
}

/// Lists `thumbs/` and returns the thumbnails not in `referenced` and older than `min_age`
/// (by the listed modification time; one without a time is left alone).
pub(crate) async fn garbage(
    store: &dyn BlobStore,
    referenced: &std::collections::BTreeSet<[u8; 16]>,
    now: SystemTime,
    min_age: std::time::Duration,
) -> AppResult<ThumbnailGarbage> {
    let root = BlobPath::new("thumbs").map_err(|e| AppError::Internal(e.to_string()))?;
    let mut out = ThumbnailGarbage::default();
    let shards = match tcore_store::list_all(store, Lane::Bulk, &root).await {
        Ok(s) => s,
        Err(tcore_store::StoreError::NotFound) => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for shard in shards.into_iter().filter(|e| e.kind == tcore_store::EntryKind::Dir) {
        let dir = root.join(&shard.name).map_err(|e| AppError::Internal(e.to_string()))?;
        for f in tcore_store::list_all(store, Lane::Bulk, &dir).await? {
            if f.kind != tcore_store::EntryKind::File {
                continue;
            }
            let Some(id) = tcore_meta::sealed::parse_id_hex(&f.name) else { continue };
            let old =
                f.modified.is_some_and(|m| now.duration_since(m).is_ok_and(|age| age >= min_age));
            if referenced.contains(&id) || !old {
                continue;
            }
            out.count += 1;
            out.bytes += f.size.unwrap_or(0);
            out.paths.push(format!("thumbs/{}/{}", shard.name, f.name));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::time::Duration;
    use tcore_crypto::{CollectionId, CollectionKeyId, MasterKey};
    use tcore_store::MemoryStore;

    #[tokio::test]
    async fn thumbnails_round_trip_and_the_cache_is_bounded_ciphertext() {
        let dir = std::env::temp_dir().join(format!("tcore-app-thumbs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = ThumbCache::new(&dir, 3000);
        let store = MemoryStore::new();
        let collection = MasterKey::from_bytes([1; 32])
            .collection_key(CollectionKeyId { collection: CollectionId([0; 16]), epoch: 0 });
        let image = b"PLAINTEXT-THUMB-MARKER".repeat(40);
        let v = FileId([5; 16]);
        let attr = put(&store, &collection, v, &image, &cache).await.unwrap();
        let got = get(&store, &collection, &attr, &cache).await.unwrap();
        assert_eq!(got, Thumbnail { version: v, bytes: image.clone() });
        // The cache holds ciphertext only.
        for e in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(e.unwrap().path()).unwrap();
            assert!(!bytes.windows(22).any(|w| w == b"PLAINTEXT-THUMB-MARKER"));
        }
        // Several more: the cache stays under its limit.
        for i in 0..5u8 {
            put(&store, &collection, FileId([i; 16]), &image, &cache).await.unwrap();
        }
        assert!(cache.size() <= 3000, "{}", cache.size());
        assert!(
            cache.used.lock().unwrap().is_some_and(|u| u >= cache.size()),
            "the running total covers the directory"
        );
        // A thumbnail evicted from the cache is fetched again from storage.
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(get(&store, &collection, &attr, &cache).await.unwrap().bytes, image);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn thumbnails_no_file_names_are_reported_once_old_enough() {
        let dir = std::env::temp_dir().join(format!("tcore-app-thumbgc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = ThumbCache::new(&dir, 1 << 20);
        let store = MemoryStore::new();
        let collection = MasterKey::from_bytes([1; 32])
            .collection_key(CollectionKeyId { collection: CollectionId([0; 16]), epoch: 0 });
        // Nothing on the box yet.
        let none =
            garbage(&store, &BTreeSet::new(), SystemTime::now(), Duration::ZERO).await.unwrap();
        assert_eq!(none, ThumbnailGarbage::default());
        let kept = ThumbRef::decode(
            &put(&store, &collection, FileId([1; 16]), b"keep", &cache).await.unwrap(),
        )
        .unwrap();
        let replaced = ThumbRef::decode(
            &put(&store, &collection, FileId([2; 16]), b"old", &cache).await.unwrap(),
        )
        .unwrap();
        let referenced: BTreeSet<[u8; 16]> = [kept.id].into_iter().collect();
        // Young thumbnails are left alone whatever names them.
        let young =
            garbage(&store, &referenced, SystemTime::now(), Duration::from_hours(1)).await.unwrap();
        assert_eq!(young.count, 0);
        // Old enough: only the one no file names.
        let later = SystemTime::now() + Duration::from_hours(8 * 24);
        let g = garbage(&store, &referenced, later, Duration::from_hours(7 * 24)).await.unwrap();
        assert_eq!(g.paths, vec![replaced.path()]);
        assert_eq!(g.count, 1);
        assert!(g.bytes > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
