// SPDX-License-Identifier: Apache-2.0
//! [`BlobStore`] on a local directory, for tests and for the layers above.

use std::io::{ErrorKind, Read, SeekFrom};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, BoxStream, StreamExt};
use sha2::{Digest, Sha256};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::registry::{WriterClaim, WriterRegistry};
use crate::store::{BlobReader, BlobStore, BlobWriter};
use crate::types::{
    BlobStat, ByteRange, Capabilities, EntryKind, Lane, ListCursor, ListEntry, ListPage,
    RenameMode, Sha256Digest, SpaceInfo, WriteMode,
};

/// Read chunk of local readers.
const READ_CHUNK: usize = 256 * 1024;

/// A [`BlobStore`] whose blobs are files below a local directory.
///
/// Same semantics as the SFTP provider: explicit directories, one writer per
/// blob, `Replace` renames are atomic (`rename(2)`), `NoReplace` renames use
/// `link(2)` + `unlink(2)` so an existing target is never overwritten. Free
/// space is not available (no `statvfs` without `libc`).
#[derive(Debug, Clone)]
pub struct LocalDirStore {
    root: PathBuf,
    writers: WriterRegistry,
}

impl LocalDirStore {
    /// A store rooted at `root`, which must exist.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), writers: WriterRegistry::default() }
    }

    /// The local directory backing the store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Local path of a blob path.
    #[must_use]
    pub fn local_path(&self, path: &BlobPath) -> PathBuf {
        if path.is_root() { self.root.clone() } else { self.root.join(path.as_str()) }
    }
}

pub(crate) fn map_io(e: &std::io::Error) -> StoreError {
    match e.kind() {
        ErrorKind::NotFound => StoreError::NotFound,
        ErrorKind::PermissionDenied => StoreError::PermissionDenied,
        ErrorKind::AlreadyExists => StoreError::AlreadyExists,
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded | ErrorKind::FileTooLarge => {
            StoreError::QuotaExceeded
        }
        ErrorKind::DirectoryNotEmpty | ErrorKind::NotADirectory | ErrorKind::IsADirectory => {
            StoreError::Conflict(e.to_string())
        }
        ErrorKind::TimedOut => StoreError::Timeout,
        _ => StoreError::Backend(e.to_string()),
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
impl BlobStore for LocalDirStore {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            remote_sha256: true,
            offset_writes: true,
            truncate: true,
            atomic_replace: true,
            free_space: false,
            pipelined_small_writes: false,
            interactive_streams: 4,
            bulk_streams: 2,
            hard_link: true,
        }
    }

    async fn stat(&self, _lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        let meta = fs::metadata(self.local_path(path)).await.map_err(|e| map_io(&e))?;
        Ok(BlobStat {
            size: if meta.is_dir() { 0 } else { meta.len() },
            is_dir: meta.is_dir(),
            modified: meta.modified().ok(),
        })
    }

    async fn list(
        &self,
        _lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        let mut rd = fs::read_dir(self.local_path(dir)).await.map_err(|e| map_io(&e))?;
        let mut entries = Vec::new();
        while let Some(entry) = rd.next_entry().await.map_err(|e| map_io(&e))? {
            let Ok(name) = entry.file_name().into_string() else { continue };
            let ft = entry.file_type().await.map_err(|e| map_io(&e))?;
            let meta = entry.metadata().await.ok();
            let modified = meta.as_ref().and_then(|m| m.modified().ok());
            let (kind, size) = if ft.is_dir() {
                (EntryKind::Dir, None)
            } else if ft.is_file() {
                (EntryKind::File, meta.as_ref().map(std::fs::Metadata::len))
            } else {
                (EntryKind::Other, None)
            };
            entries.push(ListEntry { name, kind, size, modified });
        }
        Ok(ListPage::paginate(entries, cursor, limit))
    }

    async fn create_dir_all(&self, _lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        fs::create_dir_all(self.local_path(dir)).await.map_err(|e| match map_io(&e) {
            StoreError::AlreadyExists => StoreError::Conflict(format!("{dir}: {e}")),
            other => other,
        })
    }

    async fn remove_dir(&self, _lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        if dir.is_root() {
            return Err(StoreError::InvalidArgument("cannot remove the root".into()));
        }
        fs::remove_dir(self.local_path(dir)).await.map_err(|e| map_io(&e))
    }

    async fn delete(&self, _lane: Lane, path: &BlobPath) -> StoreResult<()> {
        need_file(path)?;
        fs::remove_file(self.local_path(path)).await.map_err(|e| map_io(&e))
    }

    async fn rename(
        &self,
        _lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        need_file(from)?;
        need_file(to)?;
        let (src, dst) = (self.local_path(from), self.local_path(to));
        match mode {
            RenameMode::Replace => fs::rename(&src, &dst).await.map_err(|e| map_io(&e)),
            RenameMode::NoReplace => {
                fs::hard_link(&src, &dst).await.map_err(|e| map_io(&e))?;
                fs::remove_file(&src).await.map_err(|e| map_io(&e))
            }
        }
    }

    async fn space(&self, _lane: Lane) -> StoreResult<SpaceInfo> {
        Err(StoreError::Unsupported("free space of a local directory"))
    }

    async fn hard_link(&self, _lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        need_file(from)?;
        need_file(to)?;
        // `link(2)` never replaces an existing name (EEXIST → AlreadyExists).
        fs::hard_link(self.local_path(from), self.local_path(to)).await.map_err(|e| map_io(&e))
    }

    async fn remote_sha256(&self, _lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        need_file(path)?;
        let local = self.local_path(path);
        tokio::task::spawn_blocking(move || -> StoreResult<Sha256Digest> {
            let mut file = std::fs::File::open(local).map_err(|e| map_io(&e))?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = file.read(&mut buf).map_err(|e| map_io(&e))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Sha256Digest::from_hasher(hasher))
        })
        .await
        .map_err(|e| StoreError::Backend(format!("hash task failed: {e}")))?
    }

    async fn open_reader(&self, _lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        need_file(path)?;
        let file = fs::File::open(self.local_path(path)).await.map_err(|e| map_io(&e))?;
        let meta = file.metadata().await.map_err(|e| map_io(&e))?;
        if meta.is_dir() {
            return Err(StoreError::Conflict(format!("{path} is a directory")));
        }
        Ok(Box::new(LocalReader { path: path.clone(), file, size: meta.len() }))
    }

    async fn open_writer(
        &self,
        _lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        need_file(path)?;
        let claim = self.writers.claim(path)?;
        let mut options = fs::OpenOptions::new();
        options.write(true);
        match mode {
            WriteMode::CreateNew => options.create_new(true),
            WriteMode::Truncate => options.create(true).truncate(true),
            WriteMode::Resume => options.create(true),
        };
        let mut file = options.open(self.local_path(path)).await.map_err(|e| map_io(&e))?;
        let initial = if mode == WriteMode::Resume {
            file.seek(SeekFrom::End(0)).await.map_err(|e| map_io(&e))?
        } else {
            0
        };
        Ok(Box::new(LocalWriter {
            path: path.clone(),
            file,
            initial,
            position: initial,
            _claim: claim,
        }))
    }
}

#[derive(Debug)]
struct LocalReader {
    path: BlobPath,
    file: fs::File,
    size: u64,
}

#[async_trait]
impl BlobReader for LocalReader {
    fn path(&self) -> &BlobPath {
        &self.path
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn chunks(&mut self, range: ByteRange) -> BoxStream<'_, StoreResult<Bytes>> {
        stream::unfold(
            (&mut self.file, range.offset, false),
            move |(file, offset, done)| async move {
                if done || offset >= range.end() {
                    return None;
                }
                #[allow(clippy::cast_possible_truncation, reason = "bounded by READ_CHUNK")]
                let want = (range.end() - offset).min(READ_CHUNK as u64) as usize;
                let result = async {
                    file.seek(SeekFrom::Start(offset)).await?;
                    let mut buf = vec![0u8; want];
                    let mut filled = 0;
                    while filled < want {
                        let n = file.read(&mut buf[filled..]).await?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    buf.truncate(filled);
                    Ok::<_, std::io::Error>(buf)
                }
                .await;
                match result {
                    Ok(buf) if buf.is_empty() => None,
                    Ok(buf) => {
                        let short = buf.len() < want;
                        let next = offset + buf.len() as u64;
                        Some((Ok(Bytes::from(buf)), (file, next, short)))
                    }
                    Err(e) => Some((Err(map_io(&e)), (file, offset, true))),
                }
            },
        )
        .boxed()
    }

    async fn close(self: Box<Self>) {}
}

#[derive(Debug)]
struct LocalWriter {
    path: BlobPath,
    file: fs::File,
    initial: u64,
    position: u64,
    _claim: WriterClaim,
}

#[async_trait]
impl BlobWriter for LocalWriter {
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
        self.file.write_all(&data).await.map_err(|e| map_io(&e))?;
        self.position += data.len() as u64;
        Ok(())
    }

    async fn flush(&mut self) -> StoreResult<()> {
        self.file.flush().await.map_err(|e| map_io(&e))
    }

    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        self.flush().await?;
        self.file.set_len(len).await.map_err(|e| map_io(&e))?;
        self.file.seek(SeekFrom::Start(len)).await.map_err(|e| map_io(&e))?;
        self.position = len;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sync: bool) -> StoreResult<u64> {
        self.flush().await?;
        if sync {
            self.file.sync_all().await.map_err(|e| map_io(&e))?;
        }
        Ok(self.position)
    }
}
