// SPDX-License-Identifier: Apache-2.0
//! Location backfill: photos backed up before the phones sent locations
//! have no `p.loc`, so place search and the geocoder miss them. A Mac reads the location from
//! each such original once: only the first 1 MiB content block (and the block holding a
//! video's `moov`, or an Exif item further in, up to [`MAX_BLOCKS`]), decrypted in memory and
//! dropped after parsing ([`tcore_understand::location`]). Photos whose place the index already
//! has (a phone's place record) are not read. A found location is written as
//! `p.loc` (a library attribute, the normal path) plus a place record in the photo index; every
//! photo looked at gets a marker record of the `loc` analyzer, so "no location found" is not
//! tried again until [`tcore_understand::LOCATION_VERSION`] changes.
//!
//! One device does the work: the run leases months in the op log (`p.ixl.<device>.loc`, the
//! analysis lease format with the analyzer id `loc`), like analysis runs. Runs are short and
//! resumable: what was not marked is pending in the next run. An existing location is never
//! overwritten. Nothing leaves the device but what the library and the index hold anyway
//! (encrypted).

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use tcore_meta::Content;
use tcore_meta::NodeId;
use tcore_meta::db::StateRead;
use tcore_meta::db::photo as pdb;
use tcore_meta::photo::{
    GeoPoint, K_LOCATION, K_RESOURCE, LIBRARY_ROOT, ResourceInfo, ResourceRole,
};
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreResult,
    WriteMode,
};
use tcore_sync::Intent;
use tcore_understand::bundle::Month;
use tcore_understand::index::{Index, Need};
use tcore_understand::lease::{self, Lease, Purpose};
use tcore_understand::location::{Coordinates, Outcome, Sparse, probe};
use tcore_understand::record::{AnalyzerTag, PhotoRecord};
use tcore_understand::{LOCATION_ANALYZER, LOCATION_VERSION};

use super::super::{Profile, Running};
use super::understanding::{month_of_row, now_ms, source_of};
use crate::error::{AppError, AppResult};
use crate::reader::FileReader;

/// Content blocks read per original at most (the first included). A photo's metadata is in
/// the first block; a video's `moov` usually in the last; a fourth covers rare layouts.
pub const MAX_BLOCKS: usize = 4;
/// Photos whose results are stored together (one `SetMeta` batch, one index delta).
const BATCH: usize = 20;

/// Asks the app between photos whether to go on (power, idle, the person's pause).
pub trait LocationControl: Send + Sync {
    /// `false` stops the run. `done` of `total`.
    fn keep_going(&self, done: u32, total: u32) -> bool;
}

/// What a backfill run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocationRun {
    /// Photos claimed for this run.
    pub claimed: u32,
    /// Locations found and written.
    pub found: u32,
    /// Looked at, no location (marked; not tried again).
    pub not_found: u32,
    /// Not looked at this time (still uploading, a location arrived meanwhile, unreadable).
    pub skipped: u32,
    /// Ciphertext bytes read from the storage.
    pub bytes_read: u64,
    /// Stopped early by [`LocationControl::keep_going`].
    pub stopped: bool,
}

/// Progress for the settings row ("Locations: done of total").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocationStatus {
    /// Photos and videos that had no location: looked at or still to look at.
    pub total: u64,
    /// Of those, looked at with the current parser.
    pub done: u64,
    /// Of those, with a location found in the file.
    pub found: u64,
    /// Months another device holds a backfill lease on.
    pub leased_elsewhere: u64,
}

/// Whether the account knows where `photo` was taken: `p.loc`, or a place record (a phone sends
/// its own photos' places to the index without `p.loc`; reading the original adds nothing).
fn known(index: &Index, located: &HashSet<[u8; 16]>, photo: &[u8; 16]) -> bool {
    located.contains(photo)
        || index.entry(photo).and_then(|e| e.record(tcore_understand::PLACE_ANALYZER)).is_some()
}

fn tag() -> AnalyzerTag {
    AnalyzerTag::new(LOCATION_ANALYZER, LOCATION_VERSION)
}

fn lease_key(device: &[u8; 16]) -> String {
    format!("{}.loc", Lease::key(device))
}

/// Reads the location of a file of `size` bytes in `block`-byte blocks: block 0, then the block
/// holding each offset the parser asks for, at most `cap` blocks. `fetch(offset, len)` returns
/// the plaintext there. Returns the outcome ([`Outcome::Absent`] when the cap was reached) and
/// the blocks read.
pub(crate) async fn locate<F, Fut>(
    size: u64,
    block: u64,
    cap: usize,
    mut fetch: F,
) -> AppResult<(Outcome, Vec<u64>)>
where
    F: FnMut(u64, u64) -> Fut,
    Fut: Future<Output = AppResult<Vec<u8>>>,
{
    let block = block.max(1);
    let mut file = Sparse::new(size);
    let mut read = Vec::new();
    let mut next = 0u64;
    loop {
        if read.len() >= cap.max(1) || read.contains(&next) || next.saturating_mul(block) >= size {
            return Ok((Outcome::Absent, read));
        }
        let at = next * block;
        let bytes = fetch(at, block.min(size - at)).await?;
        file.insert(at, bytes);
        read.push(next);
        match probe(&file) {
            Outcome::NeedMore(off) => next = off / block,
            done => return Ok((done, read)),
        }
    }
}

/// Counts the bytes read through it (the run's report and its bandwidth limit).
#[derive(Debug)]
struct ReadCounter {
    inner: Arc<dyn BlobStore>,
    read: Arc<AtomicU64>,
}

#[async_trait]
impl BlobStore for ReadCounter {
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
    async fn hard_link(&self, lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        self.inner.hard_link(lane, from, to).await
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
        self.inner.open_writer(lane, path, mode).await
    }
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        let b = self.inner.read_range(lane, path, range).await?;
        self.read.fetch_add(b.len() as u64, Ordering::Relaxed);
        Ok(b)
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

/// Results waiting to be stored.
#[derive(Default)]
struct Pending {
    found: Vec<(NodeId, Month, u64, Coordinates)>,
    absent: Vec<(NodeId, Month, u64)>,
}

impl Pending {
    fn len(&self) -> usize {
        self.found.len() + self.absent.len()
    }
}

impl Profile {
    /// Assets of the verified tree that have a recorded location.
    fn located(r: &Running) -> AppResult<HashSet<[u8; 16]>> {
        Ok(r.read(|c| pdb::nodes_with_attr(c, K_LOCATION))?.into_iter().map(|n| n.0).collect())
    }

    /// The asset's original (the lowest id when several), else its first resource.
    fn original_resource(r: &Running, asset: NodeId) -> AppResult<Option<NodeId>> {
        let mut resources: Vec<(bool, NodeId)> = Vec::new();
        for child in r.read(|c| c.local_children(asset))?.into_iter().filter(|e| e.present) {
            let role = Self::meta_view(r, child.id)?
                .get(K_RESOURCE)
                .and_then(|v| ResourceInfo::decode(v).ok())
                .map_or(ResourceRole::Other, |i| i.role);
            resources.push((role != ResourceRole::Original, child.id));
        }
        resources.sort();
        Ok(resources.first().map(|(_, id)| *id))
    }

    /// Reads the locations of up to `max` photos and videos that have none (a lease, so one
    /// device does it), newest month first, at most `bytes_per_sec` from the storage on average
    /// (0 = no limit). Writes what it finds as `p.loc`, marks what it looked at. Stops early when
    /// `control` says so; the rest is pending in the next run.
    ///
    /// # Errors
    ///
    /// [`AppError::ReadOnlyProfile`], storage, database and op-log failures (results stored so
    /// far are kept).
    pub async fn location_backfill_run(
        &self,
        control: Arc<dyn LocationControl>,
        max: usize,
        bytes_per_sec: u64,
    ) -> AppResult<LocationRun> {
        self.ensure_writable()?;
        self.understanding_refresh(false).await?;
        let r = self.inner.running()?;
        let me = Self::device_bytes(&r);
        let now = now_ms();
        let rows = Self::library_rows(&r, false)?;
        let located = Self::located(&r)?;
        let held = lease::held_by_others(
            &Self::leases(&r)?,
            &me,
            Purpose::Analyze,
            LOCATION_ANALYZER,
            now,
        );
        let mut by_month: BTreeMap<Month, Vec<(NodeId, u64)>> = BTreeMap::new();
        {
            let t = tag();
            let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
            for row in &rows {
                if known(&s.index, &located, &row.id.0) {
                    continue;
                }
                let source = source_of(row);
                if s.index.need(&row.id.0, &t, source) == Need::Done {
                    continue;
                }
                by_month.entry(month_of_row(row)).or_default().push((row.id, source));
            }
        }
        let pending: Vec<(Month, usize)> = by_month.iter().map(|(m, v)| (*m, v.len())).collect();
        let (months, _) = lease::plan(&pending, &held, max.max(1));
        if months.is_empty() {
            return Ok(LocationRun::default());
        }
        let l = Lease {
            device: me,
            purpose: Purpose::Analyze,
            months: months.clone(),
            // Long enough for slow storage (about 10 s a photo), renewed by the next run.
            expires_ms: now
                + i64::try_from(max)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(10_000)
                    .clamp(600_000, 6 * 3_600_000),
            analyzer: LOCATION_ANALYZER.into(),
        };
        let mut intents = self.library_roots(&r)?;
        intents.push(Intent::SetMeta {
            node: LIBRARY_ROOT,
            key: lease_key(&me),
            value: Some(l.encode()),
        });
        self.submit_photo(&r, intents).await?;
        let mut work: Vec<(NodeId, Month, u64)> = Vec::new();
        for m in months.iter().rev() {
            if let Some(v) = by_month.remove(m) {
                work.extend(v.into_iter().map(|(id, src)| (id, *m, src)));
            }
        }
        work.truncate(max);

        let result = self.location_work(&r, &control, work, bytes_per_sec).await;
        let released = self
            .submit_photo(
                &r,
                vec![Intent::SetMeta { node: LIBRARY_ROOT, key: lease_key(&me), value: None }],
            )
            .await;
        let run = result?;
        released?;
        Ok(run)
    }

    async fn location_work(
        &self,
        r: &Running,
        control: &Arc<dyn LocationControl>,
        work: Vec<(NodeId, Month, u64)>,
        bytes_per_sec: u64,
    ) -> AppResult<LocationRun> {
        let counter = Arc::new(AtomicU64::new(0));
        let store: Arc<dyn BlobStore> =
            Arc::new(ReadCounter { inner: Arc::clone(&r.store), read: Arc::clone(&counter) });
        let mut run = LocationRun {
            claimed: u32::try_from(work.len()).unwrap_or(u32::MAX),
            ..LocationRun::default()
        };
        let total = run.claimed;
        let started = Instant::now();
        let mut pending = Pending::default();
        for (i, (photo, month, source)) in work.into_iter().enumerate() {
            let done = u32::try_from(i).unwrap_or(u32::MAX);
            let c = Arc::clone(control);
            if !tokio::task::spawn_blocking(move || c.keep_going(done, total))
                .await
                .unwrap_or(false)
            {
                run.stopped = true;
                break;
            }
            // Never overwrite a location (one may have arrived since the claim).
            if Self::meta_view(r, photo)?.contains_key(K_LOCATION) {
                run.skipped += 1;
                continue;
            }
            let version = match Self::original_resource(r, photo)? {
                Some(res) => match Self::head_version(r, res) {
                    Ok(v) if super::super::version_uploaded(&v) => v,
                    _ => {
                        run.skipped += 1;
                        continue;
                    }
                },
                None => {
                    run.skipped += 1;
                    continue;
                }
            };
            let block = match &version.content {
                Content::Segments { block_size, .. } => u64::from(*block_size),
                Content::Packed { .. } => version.size.max(1),
            };
            let size = version.size;
            let reader = FileReader::new(version, Arc::clone(&store), &r.collection, MAX_BLOCKS)?
                .on_lane(Lane::Bulk);
            match locate(size, block, MAX_BLOCKS, |at, len| reader.read(at, len)).await {
                Ok((Outcome::Found(c), _)) => pending.found.push((photo, month, source, c)),
                Ok(_) => pending.absent.push((photo, month, source)),
                // A block that does not authenticate: not marked (the storage needs a look,
                // not this photo a "no location").
                Err(AppError::Integrity(_)) => run.skipped += 1,
                Err(e) => {
                    self.location_store(r, &mut pending, &mut run).await?;
                    return Err(e);
                }
            }
            if pending.len() >= BATCH {
                self.location_store(r, &mut pending, &mut run).await?;
            }
            run.bytes_read = counter.load(Ordering::Relaxed);
            if bytes_per_sec > 0 {
                #[allow(clippy::cast_precision_loss)]
                let due = Duration::from_secs_f64(run.bytes_read as f64 / bytes_per_sec as f64);
                if let Some(wait) = due.checked_sub(started.elapsed()) {
                    tokio::time::sleep(wait).await;
                }
            }
        }
        self.location_store(r, &mut pending, &mut run).await?;
        run.bytes_read = counter.load(Ordering::Relaxed);
        Ok(run)
    }

    /// Writes `p.loc` of the found ones (where still absent), then one index delta: their place
    /// records and every photo's marker.
    async fn location_store(
        &self,
        r: &Running,
        pending: &mut Pending,
        run: &mut LocationRun,
    ) -> AppResult<()> {
        if pending.len() == 0 {
            return Ok(());
        }
        let p = std::mem::take(pending);
        let mut intents = Vec::new();
        for (photo, _, _, c) in &p.found {
            if !Self::meta_view(r, *photo)?.contains_key(K_LOCATION) {
                let g = GeoPoint { lat: c.lat, lon: c.lon, alt: c.alt };
                intents.push(Intent::SetMeta {
                    node: *photo,
                    key: K_LOCATION.into(),
                    value: Some(g.encode()),
                });
            }
        }
        if !intents.is_empty() {
            // A photo deleted meanwhile rejects its own intent only.
            match self.submit_photo(r, intents).await {
                Ok(()) | Err(AppError::Rejected(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let me = Self::device_bytes(r);
        let now = now_ms();
        let marker = |photo: NodeId, source: u64| {
            let mut rec = PhotoRecord::new(photo.0, tag());
            rec.analyzed_ms = now;
            rec.device = me;
            rec.source = source;
            rec
        };
        let mut records = Vec::new();
        for (photo, month, source, c) in &p.found {
            if let Some(place) = tcore_understand::place_record(photo.0, c.lat, c.lon, me, now) {
                records.push((*month, place));
            }
            records.push((*month, marker(*photo, *source)));
        }
        for (photo, month, source) in &p.absent {
            records.push((*month, marker(*photo, *source)));
        }
        self.write_delta(r, records).await?;
        run.found += u32::try_from(p.found.len()).unwrap_or(u32::MAX);
        run.not_found += u32::try_from(p.absent.len()).unwrap_or(u32::MAX);
        Ok(())
    }

    /// Progress of the backfill.
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub fn location_backfill_status(&self) -> AppResult<LocationStatus> {
        let r = self.inner.running()?;
        let rows = Self::library_rows(&r, false)?;
        let located = Self::located(&r)?;
        let me = Self::device_bytes(&r);
        let leases = Self::leases(&r)?;
        let t = tag();
        let s = self.ix().inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut st = LocationStatus::default();
        for row in &rows {
            let has_loc = known(&s.index, &located, &row.id.0);
            let marked =
                s.index.entry(&row.id.0).and_then(|e| e.record(LOCATION_ANALYZER)).is_some();
            if !marked && has_loc {
                continue; // a location from elsewhere: not the backfill's
            }
            st.total += 1;
            if s.index.need(&row.id.0, &t, source_of(row)) == Need::Done {
                st.done += 1;
                if has_loc {
                    st.found += 1;
                }
            }
        }
        st.leased_elsewhere = lease::held_by_others(
            &leases,
            &me,
            Purpose::Analyze,
            LOCATION_ANALYZER,
            now_ms(),
        )
        .len() as u64;
        Ok(st)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A plaintext "file" served by blocks, every read counted.
    struct Served {
        data: Vec<u8>,
        reads: Mutex<Vec<(u64, u64)>>,
    }

    impl Served {
        fn read(&self, at: u64, len: u64) -> std::future::Ready<AppResult<Vec<u8>>> {
            self.reads.lock().unwrap().push((at, len));
            let a = usize::try_from(at).unwrap();
            let b = usize::try_from(at + len).unwrap().min(self.data.len());
            std::future::ready(Ok(self.data[a..b].to_vec()))
        }
        fn bytes(&self) -> u64 {
            self.reads.lock().unwrap().iter().map(|r| r.1).sum()
        }
    }

    fn jpeg_with_gps_at(offset: usize, total: usize) -> Vec<u8> {
        // SOI, filler APP2 segments up to `offset`, then APP1 Exif with a GPS IFD, then SOS.
        let mut f = vec![0xFF, 0xD8];
        while f.len() + 4 < offset {
            let n = (offset - f.len() - 4).min(0xFFFD);
            if n < 2 {
                break;
            }
            f.extend_from_slice(&[0xFF, 0xE2]);
            f.extend_from_slice(&u16::try_from(n + 2).unwrap().to_be_bytes());
            f.extend(std::iter::repeat_n(0u8, n));
        }
        let mut t = b"MM\0*\0\0\0\x08".to_vec();
        let ifd = |t: &mut Vec<u8>, entries: &[(u16, u16, u32, u32)], next: u32| {
            t.extend_from_slice(&u16::try_from(entries.len()).unwrap().to_be_bytes());
            for (tag, typ, count, value) in entries {
                t.extend_from_slice(&tag.to_be_bytes());
                t.extend_from_slice(&typ.to_be_bytes());
                t.extend_from_slice(&count.to_be_bytes());
                t.extend_from_slice(&value.to_be_bytes());
            }
            t.extend_from_slice(&next.to_be_bytes());
        };
        // IFD0 at 8 (1 entry: 18 bytes) → GPS IFD at 26 (4 entries: 54 bytes) → rationals at 80.
        ifd(&mut t, &[(0x8825, 4, 1, 26)], 0);
        ifd(
            &mut t,
            &[
                (1, 2, 2, u32::from_be_bytes(*b"N\0\0\0")),
                (2, 5, 3, 80),
                (3, 2, 2, u32::from_be_bytes(*b"W\0\0\0")),
                (4, 5, 3, 104),
            ],
            0,
        );
        for (n, d) in [(48, 1), (30, 1), (0, 1), (2, 1), (15, 1), (3600, 100)] {
            t.extend_from_slice(&u32::to_be_bytes(n));
            t.extend_from_slice(&u32::to_be_bytes(d));
        }
        f.extend_from_slice(&[0xFF, 0xE1]);
        f.extend_from_slice(&u16::try_from(t.len() + 8).unwrap().to_be_bytes());
        f.extend_from_slice(b"Exif\0\0");
        f.extend_from_slice(&t);
        f.extend_from_slice(&[0xFF, 0xDA]);
        f.resize(total, 0x55);
        f
    }

    #[tokio::test]
    async fn reads_only_the_blocks_it_needs() {
        const B: u64 = 1 << 20;
        let want =
            |c: Coordinates| (c.lat - 48.5).abs() < 1e-9 && (c.lon + (2.25 + 0.01)).abs() < 1e-9;
        // Metadata in the first block of a 9 MiB photo: one block read.
        let s = Served { data: jpeg_with_gps_at(100, 9 << 20), reads: Mutex::default() };
        let (o, blocks) =
            locate(s.data.len() as u64, B, MAX_BLOCKS, |a, l| s.read(a, l)).await.unwrap();
        assert!(matches!(o, Outcome::Found(c) if want(c)), "{o:?}");
        assert_eq!(blocks, vec![0]);
        assert_eq!(*s.reads.lock().unwrap(), vec![(0, B)]);
        // Metadata after 1.5 MiB: blocks 0 and 1, 2 MiB in all.
        let s = Served { data: jpeg_with_gps_at(3 << 19, 9 << 20), reads: Mutex::default() };
        let (o, blocks) =
            locate(s.data.len() as u64, B, MAX_BLOCKS, |a, l| s.read(a, l)).await.unwrap();
        assert!(matches!(o, Outcome::Found(c) if want(c)), "{o:?}");
        assert_eq!(blocks, vec![0, 1]);
        assert_eq!(s.bytes(), 2 * B);
        // A small file (< one block) is read once, whole.
        let s = Served { data: jpeg_with_gps_at(100, 5000), reads: Mutex::default() };
        let (_, blocks) = locate(5000, B, MAX_BLOCKS, |a, l| s.read(a, l)).await.unwrap();
        assert_eq!((blocks, s.bytes()), (vec![0], 5000));
        // Nothing found within the cap: gives up after `cap` blocks.
        let s = Served { data: jpeg_with_gps_at(5 << 20, 9 << 20), reads: Mutex::default() };
        let (o, blocks) = locate(s.data.len() as u64, B, 2, |a, l| s.read(a, l)).await.unwrap();
        assert_eq!(o, Outcome::Absent);
        assert_eq!(blocks.len(), 2);
        assert_eq!(s.bytes(), 2 * B);
    }
}
