// SPDX-License-Identifier: Apache-2.0
//! In-memory [`BlobStore`] for tests and for the layers above.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, BoxStream, StreamExt};

use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::registry::{WriterClaim, WriterRegistry};
use crate::store::{BlobReader, BlobStore, BlobWriter};
use crate::types::{
    BlobStat, ByteRange, Capabilities, EntryKind, Lane, ListCursor, ListEntry, ListPage,
    RenameMode, Sha256Digest, SpaceInfo, WriteMode,
};

/// Settings of a [`MemoryStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryConfig {
    /// Total capacity in bytes; writes beyond it fail with [`StoreError::QuotaExceeded`].
    pub capacity: u64,
    /// Bytes per chunk yielded by readers.
    pub read_chunk: usize,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self { capacity: u64::MAX, read_chunk: 64 * 1024 }
    }
}

#[derive(Debug, Default)]
struct State {
    files: BTreeMap<String, (Vec<u8>, SystemTime)>,
    dirs: BTreeSet<String>,
    used: u64,
}

impl State {
    fn dir_exists(&self, dir: &BlobPath) -> bool {
        dir.is_root() || self.dirs.contains(dir.as_str())
    }

    fn parent_exists(&self, path: &BlobPath) -> bool {
        path.parent().is_some_and(|p| self.dir_exists(&p))
    }
}

/// A [`BlobStore`] that keeps everything in memory, with SFTP-like semantics:
/// explicit directories, `NotFound` for missing parents, append-only writers,
/// one writer per blob and an optional capacity. Clones share the same data.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
    writers: WriterRegistry,
    config: MemoryConfig,
}

impl MemoryStore {
    /// An empty store with default settings (unlimited capacity).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty store with `config`.
    #[must_use]
    pub fn with_config(config: MemoryConfig) -> Self {
        Self { config, ..Self::default() }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy of a blob's bytes, for test assertions.
    #[must_use]
    pub fn contents(&self, path: &BlobPath) -> Option<Vec<u8>> {
        self.lock().files.get(path.as_str()).map(|(d, _)| d.clone())
    }

    /// Bytes stored in all blobs.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.lock().used
    }

    /// Paths of all blobs, sorted.
    #[must_use]
    pub fn blob_paths(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }
}

fn need_file(path: &BlobPath) -> StoreResult<()> {
    if path.is_root() {
        Err(StoreError::InvalidArgument("the root is not a blob".into()))
    } else {
        Ok(())
    }
}

#[async_trait]
impl BlobStore for MemoryStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            remote_sha256: true,
            offset_writes: true,
            truncate: true,
            atomic_replace: true,
            free_space: true,
            pipelined_small_writes: false,
            interactive_streams: 4,
            bulk_streams: 2,
            hard_link: true,
        }
    }

    async fn stat(&self, _lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        let state = self.lock();
        if let Some((data, modified)) = state.files.get(path.as_str()) {
            return Ok(BlobStat {
                size: data.len() as u64,
                is_dir: false,
                modified: Some(*modified),
            });
        }
        if state.dir_exists(path) {
            return Ok(BlobStat { size: 0, is_dir: true, modified: None });
        }
        Err(StoreError::NotFound)
    }

    async fn list(
        &self,
        _lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        let state = self.lock();
        if !state.dir_exists(dir) {
            return Err(if state.files.contains_key(dir.as_str()) {
                StoreError::Conflict(format!("{dir} is not a directory"))
            } else {
                StoreError::NotFound
            });
        }
        let is_child = |p: &str| {
            BlobPath::new(p).ok().and_then(|p| p.parent()).is_some_and(|parent| &parent == dir)
        };
        let name_of = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
        let mut entries: Vec<ListEntry> = state
            .files
            .iter()
            .filter(|(p, _)| is_child(p))
            .map(|(p, (d, modified))| ListEntry {
                name: name_of(p),
                kind: EntryKind::File,
                size: Some(d.len() as u64),
                modified: Some(*modified),
            })
            .collect();
        entries.extend(state.dirs.iter().filter(|p| is_child(p)).map(|p| ListEntry {
            name: name_of(p),
            kind: EntryKind::Dir,
            size: None,
            modified: None,
        }));
        Ok(ListPage::paginate(entries, cursor, limit))
    }

    async fn create_dir_all(&self, _lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        let mut state = self.lock();
        for d in dir.ancestors_and_self() {
            if state.files.contains_key(d.as_str()) {
                return Err(StoreError::Conflict(format!("{d} is a blob, not a directory")));
            }
            state.dirs.insert(d.as_str().to_owned());
        }
        Ok(())
    }

    async fn remove_dir(&self, _lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        if dir.is_root() {
            return Err(StoreError::InvalidArgument("cannot remove the root".into()));
        }
        let mut state = self.lock();
        if !state.dirs.contains(dir.as_str()) {
            return Err(StoreError::NotFound);
        }
        let prefix = format!("{}/", dir.as_str());
        let busy = state.files.keys().any(|k| k.starts_with(&prefix))
            || state.dirs.iter().any(|k| k.starts_with(&prefix));
        if busy {
            return Err(StoreError::Conflict(format!("directory {dir} is not empty")));
        }
        state.dirs.remove(dir.as_str());
        Ok(())
    }

    async fn delete(&self, _lane: Lane, path: &BlobPath) -> StoreResult<()> {
        let mut state = self.lock();
        let (data, _) = state.files.remove(path.as_str()).ok_or(StoreError::NotFound)?;
        state.used -= data.len() as u64;
        Ok(())
    }

    async fn rename(
        &self,
        _lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        need_file(to)?;
        let mut state = self.lock();
        if !state.files.contains_key(from.as_str()) {
            return Err(StoreError::NotFound);
        }
        if !state.parent_exists(to) {
            return Err(StoreError::NotFound);
        }
        if state.dirs.contains(to.as_str()) {
            return Err(StoreError::Conflict(format!("{to} is a directory")));
        }
        if from == to {
            return Ok(());
        }
        if let Some((old, _)) = state.files.get(to.as_str()) {
            if mode == RenameMode::NoReplace {
                return Err(StoreError::AlreadyExists);
            }
            let old_len = old.len() as u64;
            state.used -= old_len;
            state.files.remove(to.as_str());
        }
        let entry = state.files.remove(from.as_str()).ok_or(StoreError::NotFound)?;
        state.files.insert(to.as_str().to_owned(), entry);
        Ok(())
    }

    /// The second name holds a copy of the bytes (independent names, as a hard link; the
    /// capacity counts both, unlike a real file system).
    async fn hard_link(&self, _lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        need_file(from)?;
        need_file(to)?;
        let mut state = self.lock();
        let Some((data, _)) = state.files.get(from.as_str()) else {
            return Err(StoreError::NotFound);
        };
        let data = data.clone();
        if !state.parent_exists(to) {
            return Err(StoreError::NotFound);
        }
        if state.files.contains_key(to.as_str()) || state.dirs.contains(to.as_str()) {
            return Err(StoreError::AlreadyExists);
        }
        let len = data.len() as u64;
        if state.used.saturating_add(len) > self.config.capacity {
            return Err(StoreError::QuotaExceeded);
        }
        state.used += len;
        state.files.insert(to.as_str().to_owned(), (data, SystemTime::now()));
        Ok(())
    }

    async fn space(&self, _lane: Lane) -> StoreResult<SpaceInfo> {
        let used = self.lock().used;
        Ok(SpaceInfo {
            total: self.config.capacity,
            free: self.config.capacity.saturating_sub(used),
        })
    }

    async fn remote_sha256(&self, _lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        let state = self.lock();
        let (data, _) = state.files.get(path.as_str()).ok_or(StoreError::NotFound)?;
        Ok(Sha256Digest::of(data))
    }

    async fn open_reader(&self, _lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        let size = {
            let state = self.lock();
            if state.dirs.contains(path.as_str()) {
                return Err(StoreError::Conflict(format!("{path} is a directory")));
            }
            state.files.get(path.as_str()).ok_or(StoreError::NotFound)?.0.len() as u64
        };
        Ok(Box::new(MemoryReader {
            state: Arc::clone(&self.state),
            path: path.clone(),
            size,
            chunk: self.config.read_chunk.max(1),
        }))
    }

    async fn open_writer(
        &self,
        _lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        need_file(path)?;
        let claim = self.writers.claim(path)?;
        let mut state = self.lock();
        if !state.parent_exists(path) {
            return Err(StoreError::NotFound);
        }
        if state.dirs.contains(path.as_str()) {
            return Err(StoreError::Conflict(format!("{path} is a directory")));
        }
        let existing = state.files.get(path.as_str()).map(|(d, _)| d.len() as u64);
        let initial = match (mode, existing) {
            (WriteMode::CreateNew, Some(_)) => return Err(StoreError::AlreadyExists),
            (WriteMode::Resume, Some(len)) => len,
            (WriteMode::Truncate, Some(len)) => {
                state.used -= len;
                state.files.insert(path.as_str().to_owned(), (Vec::new(), SystemTime::now()));
                0
            }
            (_, None) => {
                state.files.insert(path.as_str().to_owned(), (Vec::new(), SystemTime::now()));
                0
            }
        };
        drop(state);
        Ok(Box::new(MemoryWriter {
            state: Arc::clone(&self.state),
            path: path.clone(),
            initial,
            position: initial,
            capacity: self.config.capacity,
            _claim: claim,
        }))
    }
}

#[derive(Debug)]
struct MemoryReader {
    state: Arc<Mutex<State>>,
    path: BlobPath,
    size: u64,
    chunk: usize,
}

impl MemoryReader {
    fn slice(&self, offset: u64, len: usize) -> StoreResult<Bytes> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (data, _) = state.files.get(self.path.as_str()).ok_or(StoreError::NotFound)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(len).min(data.len());
        Ok(Bytes::copy_from_slice(&data[start..end]))
    }
}

#[async_trait]
impl BlobReader for MemoryReader {
    fn path(&self) -> &BlobPath {
        &self.path
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn chunks(&mut self, range: ByteRange) -> BoxStream<'_, StoreResult<Bytes>> {
        let chunk = self.chunk as u64;
        let this = &*self;
        stream::unfold((range.offset, false), move |(offset, done)| async move {
            if done || offset >= range.end() {
                return None;
            }
            let len = (range.end() - offset).min(chunk);
            #[allow(clippy::cast_possible_truncation, reason = "len <= chunk, a usize")]
            match this.slice(offset, len as usize) {
                Ok(b) if b.is_empty() => None,
                Ok(b) => {
                    let short = (b.len() as u64) < len;
                    let next = offset + b.len() as u64;
                    Some((Ok(b), (next, short)))
                }
                Err(e) => Some((Err(e), (offset, true))),
            }
        })
        .boxed()
    }

    async fn close(self: Box<Self>) {}
}

#[derive(Debug)]
struct MemoryWriter {
    state: Arc<Mutex<State>>,
    path: BlobPath,
    initial: u64,
    position: u64,
    capacity: u64,
    _claim: WriterClaim,
}

impl MemoryWriter {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl BlobWriter for MemoryWriter {
    fn path(&self) -> &BlobPath {
        &self.path
    }

    fn initial_size(&self) -> u64 {
        self.initial
    }

    fn position(&self) -> u64 {
        self.position
    }

    async fn write(&mut self, data: Bytes) -> StoreResult<()> {
        let position = self.position;
        let capacity = self.capacity;
        let path = self.path.clone();
        let mut guard = self.lock();
        let state = &mut *guard;
        let (blob, modified) = state.files.get_mut(path.as_str()).ok_or(StoreError::NotFound)?;
        let start = usize::try_from(position)
            .map_err(|_| StoreError::InvalidArgument("offset too large".into()))?;
        let end = start + data.len();
        let growth = (end as u64).saturating_sub(blob.len() as u64);
        if state.used.saturating_add(growth) > capacity {
            return Err(StoreError::QuotaExceeded);
        }
        if blob.len() < end {
            blob.resize(end, 0);
        }
        blob[start..end].copy_from_slice(&data);
        *modified = SystemTime::now();
        state.used += growth;
        drop(guard);
        self.position += data.len() as u64;
        Ok(())
    }

    async fn flush(&mut self) -> StoreResult<()> {
        Ok(())
    }

    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        let path = self.path.clone();
        let capacity = self.capacity;
        let mut guard = self.lock();
        let state = &mut *guard;
        let (blob, _) = state.files.get_mut(path.as_str()).ok_or(StoreError::NotFound)?;
        let new_len = usize::try_from(len)
            .map_err(|_| StoreError::InvalidArgument("length too large".into()))?;
        let old = blob.len() as u64;
        if len > old && state.used.saturating_add(len - old) > capacity {
            return Err(StoreError::QuotaExceeded);
        }
        blob.resize(new_len, 0);
        state.used = state.used - old + len;
        drop(guard);
        self.position = len;
        Ok(())
    }

    async fn finish(self: Box<Self>, _sync: bool) -> StoreResult<u64> {
        Ok(self.position)
    }
}
