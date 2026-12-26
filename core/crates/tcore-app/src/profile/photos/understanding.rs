// SPDX-License-Identifier: Apache-2.0
//! Photo understanding on the account (`docs/format/photo-index.md`): the encrypted
//! index on the user's storage, analysis leases and the notice in the op log, and search.
//!
//! - **Storage.** `photo-index/` holds monthly bundles and per-device deltas
//!   ([`tcore_understand::bundle`]), each sealed like a thumbnail: pack entries (≤ 1 MiB) under
//!   fresh file keys wrapped by the library's collection key. The storage and the server see
//!   only ciphertext and file names (month, generation, device).
//! - **Op log.** Two library attributes (sealed ops, opaque to the server): `p.ix` (the newest
//!   index write: other devices refresh when it changes) and `p.ixl.<device>` (an analysis
//!   lease, [`tcore_understand::lease`]). Older apps ignore both.
//! - **Local.** The ciphertext files are cached in the profile (`photo-index/`); the merged
//!   index and the search engine live in memory, rebuilt when the index or the library changes.
//!
//! The analyzer is the app's (Vision + Foundation Models on Apple, later ONNX on Windows): it
//! asks for work ([`Profile::understanding_claim`]), analyzes 512 px thumbnails and hands the
//! records back ([`Profile::understanding_submit`]). Readers (Android, TV, web) only search.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tcore_crypto::wrap::{unwrap_file_key, wrap_file_key};
use tcore_crypto::{CollectionKey, FileId, FileKey, ObjectId, OsRandom};
use tcore_format::pack;
use tcore_meta::NodeId;
use tcore_meta::db::StateRead;
use tcore_meta::db::photo::{self as pdb, IndexRow, TimelineFilter};
use tcore_meta::photo::{GeoPoint, K_LOCATION, LIBRARY_ROOT};
use tcore_store::{BlobPath, BlobStore, ByteRange, Lane, StoreError};
use tcore_sync::Intent;
use tcore_transfer::{BytesSource, NoObserver, UploadRequest, upload};
use tcore_understand::bundle::{self, FileName, IndexFile, Month};
use tcore_understand::index::{Index, Need};
use tcore_understand::lease::{self, Lease, Purpose};
use tcore_understand::record::{AnalyzerTag, Capabilities, PhotoRecord};
use tcore_understand::search::{CatalogItem, Engine, Hit, Results};
use tcore_understand::{geo::Geocoder, query};

use super::super::{Profile, Running};
use crate::error::{AppError, AppResult};

/// Directory on the storage.
pub const INDEX_DIR: &str = "photo-index";
/// Library attribute naming the newest index write.
pub const NOTICE_KEY: &str = "p.ix";
const SEALED_MAGIC: &[u8; 4] = b"TPIC";
const MAX_PARTS: usize = 64;
/// The engine is rebuilt for library changes at most this often (index changes rebuild at once).
const REBUILD_AFTER: Duration = Duration::from_secs(20);
/// Records of photos gone from the library are dropped by compaction once older than this (a
/// photo this device does not know yet may be another device's new photo).
const ORPHAN_AGE_MS: i64 = 7 * 24 * 3600 * 1000;

/// A photo an analyzer should look at.
#[derive(Debug, Clone, PartialEq)]
pub struct UnderstandingWork {
    /// The asset.
    pub photo: NodeId,
    /// Its capture month (`YYYYMM`, 0 = no date).
    pub month: u32,
    /// Content fingerprint to put in the record.
    pub source: u64,
    /// Whether it is new or a re-analysis.
    pub outdated: bool,
    /// A video (the analyzer gets a frame).
    pub video: bool,
}

/// Progress of the account's index.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnderstandingStatus {
    /// Photos and videos in the library.
    pub library: u64,
    /// Of those, analyzed by the given analyzer (current version).
    pub analyzed: u64,
    /// Analyzed by any analyzer (any version): searchable beyond dates.
    pub searchable: u64,
    /// With a place.
    pub with_place: u64,
    /// Months another device holds a lease on (for the given analyzer).
    pub leased_elsewhere: u64,
    /// Encoded bytes per analyzed photo (average; before compression and encryption).
    pub bytes_per_photo: u64,
    /// Index files on the storage.
    pub files: u64,
}

/// The platform's analyzer, as the core's run loop drives it (`tcore-ffi` adapts the foreign
/// trait of the apps to this). Calls block; the run loop makes them on a blocking thread.
pub trait PhotoAnalyzer: Send + Sync {
    /// Who it is (id and version).
    fn tag(&self) -> AnalyzerTag;
    /// What it can fill (a record lacking one of these is analyzed again).
    fn capabilities(&self) -> Capabilities;
    /// Analyzes one photo from its stored thumbnail (512 px; a video's thumbnail is a frame).
    /// `None` = could not (the photo is tried again in a later run).
    fn analyze(&self, photo: NodeId, thumbnail: &[u8], video: bool) -> Option<PhotoRecord>;
    /// Called between photos: `false` stops the run (charger unplugged, user active, paused).
    fn keep_going(&self, done: u32, total: u32) -> bool;
}

/// What a run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnderstandingRun {
    /// Photos claimed for this run.
    pub claimed: u32,
    /// Records stored.
    pub analyzed: u32,
    /// Photos without a thumbnail or that the analyzer could not do.
    pub skipped: u32,
    /// Stopped early by `keep_going`.
    pub stopped: bool,
}

/// The per-profile state (in `Inner`).
#[derive(Debug, Default)]
pub(crate) struct State {
    pub(super) inner: Mutex<Shared>,
    /// Serialises writes of this device (seq numbers, compaction).
    writer: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
pub(super) struct Shared {
    pub(super) index: Index,
    /// Files merged into `index` (storage names).
    read: HashSet<String>,
    /// Files listed on the storage at the last refresh.
    listed: BTreeSet<String>,
    engine: Option<Built>,
    /// `p.ix` value at the last refresh.
    notice: Option<Vec<u8>>,
    last_refresh: Option<Instant>,
    last_seq: u64,
}

#[derive(Debug)]
struct Built {
    index_revision: u64,
    generation: u64,
    at: Instant,
    engine: Arc<Engine>,
}

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

/// Seals a plaintext index file: parts of ≤ 1 MiB, each a pack entry under its own file key
/// wrapped by the collection key (`photo-index.md` §4).
pub(crate) fn seal(collection: &CollectionKey, plain: &[u8]) -> AppResult<Vec<u8>> {
    let chunks: Vec<&[u8]> = if plain.is_empty() {
        vec![&[][..]]
    } else {
        plain.chunks(pack::MAX_ENTRY_PLAINTEXT).collect()
    };
    if chunks.len() > MAX_PARTS {
        return Err(AppError::InvalidInput("photo index file too large".into()));
    }
    let mut rng = OsRandom;
    let mut head = Vec::new();
    let mut body = pack::pack_header().to_vec();
    head.extend_from_slice(SEALED_MAGIC);
    head.push(1);
    head.push(u8::try_from(chunks.len()).map_err(internal)?);
    for c in chunks {
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut rng).map_err(internal)?;
        let key = FileKey::generate(&mut rng).map_err(internal)?;
        let wrapped = wrap_file_key(collection, &FileId(id), &key, &mut rng).map_err(internal)?;
        let entry = pack::seal_entry(&key, &ObjectId(id), c, &mut rng).map_err(internal)?;
        head.extend_from_slice(&id);
        head.extend_from_slice(&u16::try_from(wrapped.len()).map_err(internal)?.to_le_bytes());
        head.extend_from_slice(&wrapped);
        head.extend_from_slice(&u32::try_from(entry.len()).map_err(internal)?.to_le_bytes());
        body.extend_from_slice(&entry);
    }
    head.extend_from_slice(&body);
    Ok(head)
}

/// Opens [`seal`]'s output.
pub(crate) fn open(collection: &CollectionKey, sealed: &[u8]) -> AppResult<Vec<u8>> {
    let bad = || AppError::Integrity("photo index file".into());
    if sealed.len() < 6 || &sealed[..4] != SEALED_MAGIC || sealed[4] != 1 {
        return Err(bad());
    }
    let n = usize::from(sealed[5]);
    if n == 0 || n > MAX_PARTS {
        return Err(bad());
    }
    let mut at = 6;
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let id: [u8; 16] =
            sealed.get(at..at + 16).ok_or_else(bad)?.try_into().map_err(|_| bad())?;
        at += 16;
        let wl = usize::from(u16::from_le_bytes(
            sealed.get(at..at + 2).ok_or_else(bad)?.try_into().map_err(|_| bad())?,
        ));
        at += 2;
        let wrapped = sealed.get(at..at + wl).ok_or_else(bad)?;
        at += wl;
        let el = u32::from_le_bytes(
            sealed.get(at..at + 4).ok_or_else(bad)?.try_into().map_err(|_| bad())?,
        ) as usize;
        at += 4;
        parts.push((id, wrapped, el));
    }
    pack::check_pack_header(sealed.get(at..).ok_or_else(bad)?).map_err(|_| bad())?;
    at += pack::PACK_HEADER_LEN;
    let mut out = Vec::new();
    for (id, wrapped, el) in parts {
        let entry = sealed.get(at..at + el).ok_or_else(bad)?;
        at += el;
        let key = unwrap_file_key(collection, &FileId(id), wrapped).map_err(|_| bad())?;
        out.extend_from_slice(&pack::open_entry(&key, &ObjectId(id), entry).map_err(|_| bad())?);
    }
    if at != sealed.len() {
        return Err(bad());
    }
    Ok(out)
}

fn dir() -> AppResult<BlobPath> {
    Ok(BlobPath::new(INDEX_DIR)?)
}

fn path(name: &str) -> AppResult<BlobPath> {
    Ok(BlobPath::new(format!("{INDEX_DIR}/{name}"))?)
}

fn local_day(ymd: i32) -> Option<i64> {
    if ymd <= 0 {
        return None;
    }
    let (y, m, d) = (ymd / 10_000, (ymd / 100 % 100).unsigned_abs(), (ymd % 100).unsigned_abs());
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(query::days_from_civil(y, m, d))
}

pub(super) fn source_of(row: &IndexRow) -> u64 {
    row.digest.map_or(0, |d| u64::from_le_bytes(d[..8].try_into().unwrap_or([0; 8])).max(1))
}

pub(super) fn month_of_row(row: &IndexRow) -> Month {
    bundle::month_of((row.t != 0).then_some(row.t))
}

impl Profile {
    pub(super) fn ix(&self) -> &State {
        &self.inner.understanding
    }

    fn ix_cache(&self) -> PathBuf {
        self.inner.layout.root.join(INDEX_DIR)
    }

    pub(super) fn device_bytes(r: &Running) -> [u8; 16] {
        *r.device.as_bytes()
    }

    /// Every library item (not trashed, not hidden), newest first.
    pub(super) fn library_rows(r: &Running, trashed: bool) -> AppResult<Vec<IndexRow>> {
        r.read(|c| -> AppResult<Vec<IndexRow>> {
            pdb::refresh_index(c)?;
            let filter = TimelineFilter { trashed, ..TimelineFilter::default() };
            let mut out = Vec::new();
            let mut after = None;
            loop {
                let page = pdb::page(c, filter, None, after, 2000)?;
                let Some(last) = page.last() else { break };
                after = Some((last.t, last.id));
                let n = page.len();
                out.extend(page);
                if n < 2000 {
                    break;
                }
            }
            Ok(out)
        })
    }

    pub(super) fn leases(r: &Running) -> AppResult<Vec<Lease>> {
        if r.read(|c| c.local_node(LIBRARY_ROOT))?.is_none() {
            return Ok(Vec::new());
        }
        Ok(Self::meta_view(r, LIBRARY_ROOT)?
            .into_iter()
            .filter(|(k, _)| k.starts_with(lease::KEY_PREFIX))
            .filter_map(|(_, v)| Lease::decode(&v).ok())
            .collect())
    }

    async fn read_index_file(
        &self,
        store: &dyn BlobStore,
        r: &Running,
        name: &str,
    ) -> AppResult<IndexFile> {
        let cache = self.ix_cache().join(name);
        let sealed = if let Ok(b) = std::fs::read(&cache) {
            b
        } else {
            let p = path(name)?;
            let stat = store.stat(Lane::Bulk, &p).await?;
            let b = store.read_range(Lane::Bulk, &p, ByteRange::new(0, stat.size)).await?.to_vec();
            let _ = std::fs::create_dir_all(self.ix_cache());
            let _ = std::fs::write(&cache, &b);
            b
        };
        let plain = open(&r.collection, &sealed)?;
        IndexFile::decode(&plain).map_err(|e| AppError::Integrity(e.to_string()))
    }

    /// Reads index files written since the last refresh (by any device). Cheap when nothing
    /// changed: the `p.ix` notice is compared first unless `force`.
    ///
    /// # Errors
    ///
    /// Not signed in, storage failures. A damaged file is skipped (reported once in the log).
    pub async fn understanding_refresh(&self, force: bool) -> AppResult<bool> {
        let r = self.inner.running()?;
        let notice = if r.read(|c| c.local_node(LIBRARY_ROOT))?.is_some() {
            Self::meta_view(&r, LIBRARY_ROOT)?.remove(NOTICE_KEY)
        } else {
            None
        };
        {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            if !force && s.last_refresh.is_some() && s.notice == notice {
                return Ok(false);
            }
        }
        let store = Arc::clone(&r.store);
        let mut names = BTreeSet::new();
        let mut cursor = None;
        loop {
            let page = match store.list(Lane::Bulk, &dir()?, cursor.as_ref(), 1000).await {
                Ok(p) => p,
                Err(StoreError::NotFound) => break,
                Err(e) => return Err(e.into()),
            };
            for e in page.entries {
                if FileName::parse(&e.name).is_some() {
                    names.insert(e.name);
                }
            }
            match page.next {
                Some(n) => cursor = Some(n),
                None => break,
            }
        }
        let todo: Vec<String> = {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            names.iter().filter(|n| !s.read.contains(*n)).cloned().collect()
        };
        let mut files = Vec::new();
        for name in &todo {
            // Compacted away meanwhile, or damaged: skipped (a damaged file is never merged).
            if let Ok(f) = self.read_index_file(store.as_ref(), &r, name).await {
                files.push((name.clone(), f));
            }
        }
        // Forget local copies of files no longer on the storage.
        if let Ok(rd) = std::fs::read_dir(self.ix_cache()) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if FileName::parse(&n).is_some() && !names.contains(&n) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let me = Self::device_bytes(&r);
        let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut changed = false;
        for (name, f) in files {
            if let IndexFile::Delta(d) = &f
                && d.id.device == me
            {
                s.last_seq = s.last_seq.max(d.id.seq);
            }
            if let IndexFile::Bundle(b) = &f {
                for a in b.absorbed.iter().filter(|a| a.device == me) {
                    s.last_seq = s.last_seq.max(a.seq);
                }
            }
            changed |= s.index.apply_file(f);
            s.read.insert(name);
        }
        s.listed = names;
        s.notice = notice;
        s.last_refresh = Some(Instant::now());
        Ok(changed)
    }

    /// Reserves photos for `analyzer` (a lease in the op log, so another device takes other
    /// months) and returns up to `max` of them, newest month first. Empty = nothing to do (or
    /// everything left is leased by another device).
    ///
    /// # Errors
    ///
    /// [`AppError::ReadOnlyProfile`], storage, database and op-log failures.
    pub async fn understanding_claim(
        &self,
        analyzer: &AnalyzerTag,
        caps: Capabilities,
        max: usize,
        lease_ms: i64,
    ) -> AppResult<Vec<UnderstandingWork>> {
        self.ensure_writable()?;
        self.understanding_refresh(false).await?;
        let r = self.inner.running()?;
        let rows = Self::library_rows(&r, false)?;
        let me = Self::device_bytes(&r);
        let now = now_ms();
        let held =
            lease::held_by_others(&Self::leases(&r)?, &me, Purpose::Analyze, &analyzer.id, now);
        let mut by_month: BTreeMap<Month, Vec<UnderstandingWork>> = BTreeMap::new();
        {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            for row in &rows {
                let source = source_of(row);
                let need = s.index.need_with(&row.id.0, analyzer, caps, source);
                if need == Need::Done {
                    continue;
                }
                by_month.entry(month_of_row(row)).or_default().push(UnderstandingWork {
                    photo: row.id,
                    month: month_of_row(row),
                    source,
                    outdated: need == Need::Outdated,
                    video: row.kind & tcore_meta::photo::kind::VIDEO != 0,
                });
            }
        }
        let pending: Vec<(Month, usize)> = by_month.iter().map(|(m, v)| (*m, v.len())).collect();
        let (months, _) = lease::plan(&pending, &held, max.max(1));
        if months.is_empty() {
            return Ok(Vec::new());
        }
        let l = Lease {
            device: me,
            purpose: Purpose::Analyze,
            months: months.clone(),
            expires_ms: now + lease_ms.clamp(60_000, 6 * 3600 * 1000),
            analyzer: analyzer.id.clone(),
        };
        let mut intents = self.library_roots(&r)?;
        intents.push(Intent::SetMeta {
            node: LIBRARY_ROOT,
            key: Lease::key(&me),
            value: Some(l.encode()),
        });
        self.submit_photo(&r, intents).await?;
        let mut out = Vec::new();
        for m in months.iter().rev() {
            if let Some(v) = by_month.remove(m) {
                out.extend(v);
            }
        }
        out.truncate(max);
        Ok(out)
    }

    /// Ends this device's lease (the analyzer stopped: charger unplugged, user paused).
    ///
    /// # Errors
    ///
    /// Op-log failures.
    pub async fn understanding_release(&self) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let me = Self::device_bytes(&r);
        if !Self::leases(&r)?.iter().any(|l| l.device == me) {
            return Ok(());
        }
        self.submit_photo(
            &r,
            vec![Intent::SetMeta { node: LIBRARY_ROOT, key: Lease::key(&me), value: None }],
        )
        .await
    }

    /// Stores records an analyzer produced (one delta file, then the `p.ix` notice). The core
    /// fills in this device, the time, the photo's month and content fingerprint, and adds a
    /// place record for photos with a recorded location. Records for photos not in the
    /// library are dropped. Returns how many were stored.
    ///
    /// # Errors
    ///
    /// [`AppError::ReadOnlyProfile`], storage and op-log failures.
    pub async fn understanding_submit(&self, records: Vec<PhotoRecord>) -> AppResult<u32> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let me = Self::device_bytes(&r);
        let now = now_ms();
        let rows: HashMap<[u8; 16], IndexRow> =
            Self::library_rows(&r, false)?.into_iter().map(|row| (row.id.0, row)).collect();
        let mut out: Vec<(Month, PhotoRecord)> = Vec::new();
        for mut rec in records {
            let Some(row) = rows.get(&rec.photo) else { continue };
            rec.device = me;
            if rec.analyzed_ms == 0 {
                rec.analyzed_ms = now;
            }
            if rec.source == 0 {
                rec.source = source_of(row);
            }
            rec.clamp();
            let month = month_of_row(row);
            // Recorded location (imports, `p.loc`) → place record, unless one is there already.
            let has_place = {
                let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
                s.index
                    .entry(&rec.photo)
                    .and_then(|e| e.record(tcore_understand::PLACE_ANALYZER))
                    .is_some()
            };
            if !has_place
                && rec.place.is_none()
                && let Some(g) = Self::meta_view(&r, row.id)?
                    .get(K_LOCATION)
                    .and_then(|v| GeoPoint::decode(v).ok())
                && let Some(p) = tcore_understand::place_record(rec.photo, g.lat, g.lon, me, now)
            {
                out.push((month, p));
            }
            out.push((month, rec));
        }
        self.write_delta(&r, out).await
    }

    /// Stores places for photos whose coordinates the app knows (a phone for its own photos:
    /// `PHAsset.location`, Android `MediaStore`), resolved offline. Returns how many were stored.
    ///
    /// # Errors
    ///
    /// As [`Profile::understanding_submit`].
    pub async fn understanding_submit_places(
        &self,
        places: Vec<(NodeId, f64, f64)>,
    ) -> AppResult<u32> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let me = Self::device_bytes(&r);
        let now = now_ms();
        let rows: HashMap<[u8; 16], IndexRow> =
            Self::library_rows(&r, false)?.into_iter().map(|row| (row.id.0, row)).collect();
        let mut out = Vec::new();
        {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            let tag =
                AnalyzerTag::new(tcore_understand::PLACE_ANALYZER, tcore_understand::PLACE_VERSION);
            for (id, lat, lon) in places {
                let Some(row) = rows.get(&id.0) else { continue };
                if s.index.need(&id.0, &tag, 0) == Need::Done {
                    continue;
                }
                if let Some(p) = tcore_understand::place_record(id.0, lat, lon, me, now) {
                    out.push((month_of_row(row), p));
                }
            }
        }
        self.write_delta(&r, out).await
    }

    pub(super) async fn write_delta(
        &self,
        r: &Running,
        records: Vec<(Month, PhotoRecord)>,
    ) -> AppResult<u32> {
        if records.is_empty() {
            return Ok(0);
        }
        let _w = self.ix().writer.lock().await;
        let me = Self::device_bytes(r);
        let now = now_ms();
        let seq = {
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            // Time-based and increasing: unique per device even after a reinstall.
            s.last_seq = s.last_seq.saturating_add(1).max(u64::try_from(now).unwrap_or(0));
            s.last_seq
        };
        let n = u32::try_from(records.len()).unwrap_or(u32::MAX);
        let delta = Index::delta(me, seq, now, records);
        let name = delta.name();
        let sealed = seal(&r.collection, &delta.encode())?;
        self.put_index_file(r, &name, sealed).await?;
        {
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            s.index.apply_file(IndexFile::Delta(delta));
            s.read.insert(name.clone());
            s.listed.insert(name);
        }
        self.publish_notice(r, seq).await?;
        Ok(n)
    }

    async fn put_index_file(&self, r: &Running, name: &str, sealed: Vec<u8>) -> AppResult<()> {
        let store = Arc::clone(&r.store);
        store.create_dir_all(Lane::Bulk, &dir()?).await?;
        let _ = std::fs::create_dir_all(self.ix_cache());
        let _ = std::fs::write(self.ix_cache().join(name), &sealed);
        let req = UploadRequest::new(path(name)?);
        upload(store.as_ref(), &BytesSource(Bytes::from(sealed)), &req, &NoObserver, &r.cancel)
            .await?;
        Ok(())
    }

    async fn publish_notice(&self, r: &Running, seq: u64) -> AppResult<()> {
        let mut v = Vec::with_capacity(25);
        v.push(1);
        v.extend_from_slice(&Self::device_bytes(r));
        v.extend_from_slice(&seq.to_le_bytes());
        let mut intents = self.library_roots(r)?;
        intents.push(Intent::SetMeta {
            node: LIBRARY_ROOT,
            key: NOTICE_KEY.into(),
            value: Some(v.clone()),
        });
        // The notice is not recorded as seen: another device may have written since this
        // device last listed, so the next search lists once (own files are not read again).
        self.submit_photo(r, intents).await
    }

    /// Folds deltas into monthly bundles and deletes what the new bundles replace. Runs only
    /// while this device is caught up with the log (so it knows every photo), under a compact
    /// lease. Returns how many bundles were written.
    ///
    /// # Errors
    ///
    /// Storage and op-log failures.
    pub async fn understanding_compact(&self, min_deltas: usize) -> AppResult<u32> {
        self.ensure_writable()?;
        self.understanding_refresh(true).await?;
        let st = self.status();
        if st.applied_seq < st.server_head {
            return Ok(0);
        }
        let r = self.inner.running()?;
        let me = Self::device_bytes(&r);
        let now = now_ms();
        let dirty = {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            let deltas = s.listed.iter().filter(|n| n.starts_with("d-")).count();
            if deltas < min_deltas.max(1) {
                return Ok(0);
            }
            s.index.dirty_months()
        };
        let held = lease::held_by_others(&Self::leases(&r)?, &me, Purpose::Compact, "", now);
        let months: BTreeSet<Month> =
            dirty.difference(&held).copied().take(lease::MAX_MONTHS).collect();
        if months.is_empty() {
            return Ok(0);
        }
        let l = Lease {
            device: me,
            purpose: Purpose::Compact,
            months: months.clone(),
            expires_ms: now + 600_000,
            analyzer: String::new(),
        };
        let mut intents = self.library_roots(&r)?;
        intents.push(Intent::SetMeta {
            node: LIBRARY_ROOT,
            key: Lease::key(&me),
            value: Some(l.encode()),
        });
        self.submit_photo(&r, intents).await?;

        let _w = self.ix().writer.lock().await;
        // Drop records of photos gone from the library (permanently deleted), old enough.
        let mut present: HashSet<[u8; 16]> =
            Self::library_rows(&r, false)?.into_iter().map(|x| x.id.0).collect();
        present.extend(Self::library_rows(&r, true)?.into_iter().map(|x| x.id.0));
        let bundles: Vec<bundle::Bundle> = {
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            let gone: Vec<[u8; 16]> = s
                .index
                .entries()
                .filter(|(id, e)| {
                    !present.contains(*id)
                        && e.records.iter().all(|x| now - x.analyzed_ms > ORPHAN_AGE_MS)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in &gone {
                s.index.remove(id);
            }
            months.iter().map(|m| s.index.compact(*m, me, now)).collect()
        };
        let mut written = 0u32;
        for b in &bundles {
            let sealed = seal(&r.collection, &b.encode())?;
            let name = b.name();
            self.put_index_file(&r, &name, sealed).await?;
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            s.index.note_bundle(b);
            s.read.insert(name.clone());
            s.listed.insert(name);
            written += 1;
        }
        self.delete_replaced(&r).await?;
        self.submit_photo(
            &r,
            vec![Intent::SetMeta { node: LIBRARY_ROOT, key: Lease::key(&me), value: None }],
        )
        .await?;
        if written > 0 {
            self.publish_notice(&r, now.try_into().unwrap_or(0)).await?;
        }
        Ok(written)
    }

    /// Deletes what new bundles replace: superseded generations and absorbed deltas.
    async fn delete_replaced(&self, r: &Running) -> AppResult<()> {
        let (old_bundles, old_deltas) = {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            (s.index.superseded_bundles(), s.index.deletable_deltas())
        };
        let store = Arc::clone(&r.store);
        for (m, g, w) in old_bundles {
            let name = FileName::Bundle { month: m, generation: g, writer: w }.render();
            match store.delete(Lane::Bulk, &path(&name)?).await {
                Ok(()) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            s.index.forget_bundle(m, g, w);
            s.listed.remove(&name);
        }
        for d in old_deltas {
            let name = FileName::Delta(d).render();
            match store.delete(Lane::Bulk, &path(&name)?).await {
                Ok(()) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
            let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            s.index.forget_delta(&d);
            s.listed.remove(&name);
        }
        Ok(())
    }

    /// One analysis run, the same on every platform: claim up to `max` photos (lease), fetch
    /// each thumbnail, hand it to the analyzer, store the records in batches of `batch`, release
    /// the lease. The app's scheduler decides when to call it (Mac on power and idle, a phone
    /// for its own new photos).
    ///
    /// # Errors
    ///
    /// As [`Profile::understanding_claim`] and [`Profile::understanding_submit`].
    pub async fn understanding_run(
        &self,
        analyzer: Arc<dyn PhotoAnalyzer>,
        max: usize,
        batch: usize,
    ) -> AppResult<UnderstandingRun> {
        let tag = analyzer.tag();
        // Long enough for a slow device (about 2 s a photo), renewed by a new claim.
        let lease_ms = i64::try_from(max).unwrap_or(i64::MAX).saturating_mul(3_000).max(600_000);
        let work = self.understanding_claim(&tag, analyzer.capabilities(), max, lease_ms).await?;
        let mut run = UnderstandingRun {
            claimed: u32::try_from(work.len()).unwrap_or(u32::MAX),
            ..UnderstandingRun::default()
        };
        let mut pending = Vec::new();
        let total = run.claimed;
        for (i, w) in work.into_iter().enumerate() {
            let done = u32::try_from(i).unwrap_or(u32::MAX);
            let a = Arc::clone(&analyzer);
            if !tokio::task::spawn_blocking(move || a.keep_going(done, total))
                .await
                .unwrap_or(false)
            {
                run.stopped = true;
                break;
            }
            let thumb = match self.photo_thumbnail(w.photo).await {
                Ok(Some(t)) => t.bytes,
                _ => {
                    run.skipped += 1;
                    continue;
                }
            };
            let a = Arc::clone(&analyzer);
            let (photo, video) = (w.photo, w.video);
            let rec = tokio::task::spawn_blocking(move || a.analyze(photo, &thumb, video))
                .await
                .ok()
                .flatten();
            match rec {
                Some(mut r) if r.photo == w.photo.0 && r.analyzer.id == tag.id => {
                    r.source = w.source;
                    pending.push(r);
                }
                _ => run.skipped += 1,
            }
            if pending.len() >= batch.max(1) {
                run.analyzed += self.understanding_submit(std::mem::take(&mut pending)).await?;
            }
        }
        if !pending.is_empty() {
            run.analyzed += self.understanding_submit(pending).await?;
        }
        self.understanding_release().await?;
        Ok(run)
    }

    fn engine(&self, r: &Running) -> AppResult<Arc<Engine>> {
        let generation = *self.inner.generations.borrow();
        {
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(b) = &s.engine
                && b.index_revision == s.index.revision()
                && (b.generation == generation || b.at.elapsed() < REBUILD_AFTER)
            {
                return Ok(Arc::clone(&b.engine));
            }
        }
        let rows = Self::library_rows(r, false)?;
        let catalog: Vec<CatalogItem> = rows
            .iter()
            .map(|row| CatalogItem {
                photo: row.id.0,
                taken_ms: (row.t != 0).then_some(row.t),
                local_day: local_day(row.ymd),
                kinds: row.kind,
                favourite: row.favorite,
            })
            .collect();
        let mut s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        let engine = Arc::new(Engine::build(&s.index, &catalog, Geocoder::shared()));
        s.engine = Some(Built {
            index_revision: s.index.revision(),
            generation,
            at: Instant::now(),
            engine: Arc::clone(&engine),
        });
        Ok(engine)
    }

    /// Searches the library: words (English and Slovak, synonyms), places, dates, kinds and
    /// combinations ("beach Thailand 2025"). Offline; refreshes the index first when another
    /// device wrote to it (a failed refresh searches what is here).
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub async fn understanding_search(
        &self,
        text: &str,
        tz_offset_min: i32,
        limit: usize,
    ) -> AppResult<Results> {
        let _ = self.understanding_refresh(false).await;
        let r = self.inner.running()?;
        let engine = self.engine(&r)?;
        let today = (now_ms() + i64::from(tz_offset_min) * 60_000).div_euclid(86_400_000);
        let q = query::parse(text, today);
        Ok(engine.search(&q, limit.clamp(1, 100_000)))
    }

    /// Photos that look like `photo` (same analyzer model only).
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub async fn understanding_similar(&self, photo: NodeId, limit: usize) -> AppResult<Vec<Hit>> {
        let _ = self.understanding_refresh(false).await;
        let r = self.inner.running()?;
        let engine = self.engine(&r)?;
        let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(engine.similar(&s.index, &photo.0, limit.clamp(1, 1000)))
    }

    /// What the index knows about one photo (every analyzer's record).
    ///
    /// # Errors
    ///
    /// Not signed in.
    pub fn understanding_records(&self, photo: NodeId) -> AppResult<Vec<PhotoRecord>> {
        let _ = self.inner.running()?;
        let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(s.index.entry(&photo.0).map(|e| e.records.clone()).unwrap_or_default())
    }

    /// Progress for a settings row.
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub fn understanding_status(
        &self,
        analyzer: Option<&AnalyzerTag>,
    ) -> AppResult<UnderstandingStatus> {
        let r = self.inner.running()?;
        let rows = Self::library_rows(&r, false)?;
        let me = Self::device_bytes(&r);
        let leases = Self::leases(&r)?;
        let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut st = UnderstandingStatus {
            library: rows.len() as u64,
            files: s.listed.len() as u64,
            ..UnderstandingStatus::default()
        };
        let mut bytes = 0usize;
        for row in &rows {
            let Some(e) = s.index.entry(&row.id.0) else { continue };
            if e.records.iter().any(|x| tcore_understand::describes_picture(&x.analyzer.id)) {
                st.searchable += 1;
            }
            if e.records.iter().any(|x| x.place.is_some()) {
                st.with_place += 1;
            }
            if let Some(a) = analyzer
                && s.index.need(&row.id.0, a, source_of(row)) == Need::Done
            {
                st.analyzed += 1;
            }
            bytes += e.records.iter().map(|x| x.encode().len()).sum::<usize>();
        }
        st.bytes_per_photo = (bytes as u64).checked_div(st.searchable).unwrap_or(0);
        if let Some(a) = analyzer {
            st.leased_elsewhere =
                lease::held_by_others(&leases, &me, Purpose::Analyze, &a.id, now_ms()).len() as u64;
        }
        Ok(st)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_files_round_trip_and_fail_closed() {
        let id = |c| tcore_crypto::CollectionKeyId {
            collection: tcore_crypto::CollectionId([c; 16]),
            epoch: 0,
        };
        let key = CollectionKey::from_bytes([7; 32], id(1));
        for size in [0usize, 10, pack::MAX_ENTRY_PLAINTEXT, pack::MAX_ENTRY_PLAINTEXT * 2 + 5] {
            let plain: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let sealed = seal(&key, &plain).unwrap();
            assert_eq!(open(&key, &sealed).unwrap(), plain, "{size}");
            let mut bad = sealed.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(open(&key, &bad).is_err());
            assert!(open(&key, &sealed[..sealed.len() - 1]).is_err());
        }
        let other = CollectionKey::from_bytes([8; 32], id(1));
        assert!(open(&other, &seal(&key, b"x").unwrap()).is_err());
    }

    #[test]
    fn local_days_and_kinds_match_the_library() {
        use tcore_meta::photo::kind as k;
        use tcore_understand::query::kind as q;
        assert_eq!(local_day(20_251_224), Some(query::days_from_civil(2025, 12, 24)));
        assert_eq!(local_day(0), None);
        assert_eq!(
            (k::VIDEO, k::LIVE, k::SCREENSHOT, k::PANORAMA),
            (q::VIDEO, q::LIVE, q::SCREENSHOT, q::PANORAMA)
        );
        assert_eq!(
            (k::PORTRAIT, k::SLOW_MOTION, k::TIME_LAPSE, k::RAW),
            (q::PORTRAIT, q::SLOW_MOTION, q::TIME_LAPSE, q::RAW)
        );
    }
}
