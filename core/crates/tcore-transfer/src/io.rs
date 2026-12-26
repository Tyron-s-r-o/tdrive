// SPDX-License-Identifier: Apache-2.0
//! Local ends of a transfer: upload sources, download sinks, block verifiers.

use std::fmt;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use bytes::Bytes;
use tcore_store::{StoreError, StoreResult};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// Random-access bytes to upload (ciphertext; the crypto layer can produce
/// any block on demand, so resume never needs the bytes kept around).
#[async_trait]
pub trait UploadSource: Send + Sync + fmt::Debug {
    /// Total length in bytes.
    fn len(&self) -> u64;

    /// Whether the source is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exactly `len` bytes at `offset` (fewer only past the end).
    async fn read_at(&self, offset: u64, len: usize) -> StoreResult<Bytes>;
}

/// An in-memory source.
#[derive(Debug, Clone)]
pub struct BytesSource(pub Bytes);

#[async_trait]
impl UploadSource for BytesSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    async fn read_at(&self, offset: u64, len: usize) -> StoreResult<Bytes> {
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(self.0.len());
        let end = start.saturating_add(len).min(self.0.len());
        Ok(self.0.slice(start..end))
    }
}

/// A local file as upload source (opened once, read at offsets).
#[derive(Debug)]
pub struct FileSource {
    path: PathBuf,
    len: u64,
    file: Mutex<fs::File>,
}

impl FileSource {
    /// Opens `path` for reading.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the file cannot be opened.
    pub async fn open(path: impl Into<PathBuf>) -> StoreResult<Self> {
        let path = path.into();
        let file = fs::File::open(&path).await.map_err(|e| local_error(&path, &e))?;
        let len = file.metadata().await.map_err(|e| local_error(&path, &e))?.len();
        Ok(Self { path, len, file: Mutex::new(file) })
    }

    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[async_trait]
impl UploadSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    async fn read_at(&self, offset: u64, len: usize) -> StoreResult<Bytes> {
        let mut file = self.file.lock().await;
        file.seek(SeekFrom::Start(offset)).await.map_err(|e| local_error(&self.path, &e))?;
        let mut buf = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let n = file.read(&mut buf[filled..]).await.map_err(|e| local_error(&self.path, &e))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(Bytes::from(buf))
    }
}

/// Where downloaded bytes go. Offsets are relative to the start of the
/// downloaded range; blocks arrive in order.
#[async_trait]
pub trait DownloadSink: Send + fmt::Debug {
    /// Bytes already persisted by an earlier attempt (the resume point).
    fn persisted_len(&self) -> u64;

    /// Stores `data` at `offset`; offsets only grow, except that a restart
    /// writes again from the resume point.
    async fn write_at(&mut self, offset: u64, data: Bytes) -> StoreResult<()>;

    /// Makes everything written durable; called once at the end.
    async fn finish(&mut self) -> StoreResult<()>;
}

/// Collects a download in memory.
#[derive(Debug, Default)]
pub struct MemorySink {
    /// The bytes received so far.
    pub data: Vec<u8>,
}

#[async_trait]
impl DownloadSink for MemorySink {
    fn persisted_len(&self) -> u64 {
        self.data.len() as u64
    }

    async fn write_at(&mut self, offset: u64, data: Bytes) -> StoreResult<()> {
        let start = usize::try_from(offset)
            .map_err(|_| StoreError::InvalidArgument("offset too large".into()))?;
        self.data.truncate(start);
        self.data.resize(start, 0);
        self.data.extend_from_slice(&data);
        Ok(())
    }

    async fn finish(&mut self) -> StoreResult<()> {
        Ok(())
    }
}

/// Downloads into a local file; an existing file is the resume point.
#[derive(Debug)]
pub struct FileSink {
    path: PathBuf,
    file: fs::File,
    persisted: u64,
    position: u64,
}

impl FileSink {
    /// Opens (or creates) `path`. With `resume`, existing content is kept and
    /// reported by [`DownloadSink::persisted_len`]; otherwise the file is truncated.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the file cannot be opened.
    pub async fn open(path: impl Into<PathBuf>, resume: bool) -> StoreResult<Self> {
        let path = path.into();
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(!resume)
            .open(&path)
            .await
            .map_err(|e| local_error(&path, &e))?;
        let mut file = file;
        let persisted = file.seek(SeekFrom::End(0)).await.map_err(|e| local_error(&path, &e))?;
        Ok(Self { path, file, persisted, position: persisted })
    }
}

#[async_trait]
impl DownloadSink for FileSink {
    fn persisted_len(&self) -> u64 {
        self.persisted
    }

    async fn write_at(&mut self, offset: u64, data: Bytes) -> StoreResult<()> {
        if offset != self.position {
            self.file.flush().await.map_err(|e| local_error(&self.path, &e))?;
            self.file.set_len(offset).await.map_err(|e| local_error(&self.path, &e))?;
            self.file
                .seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| local_error(&self.path, &e))?;
        }
        self.file.write_all(&data).await.map_err(|e| local_error(&self.path, &e))?;
        // tokio's File writes in the background; flushing waits for it, so the
        // file never changes after the sink is dropped (a resume reopens it).
        self.file.flush().await.map_err(|e| local_error(&self.path, &e))?;
        self.position = offset + data.len() as u64;
        Ok(())
    }

    async fn finish(&mut self) -> StoreResult<()> {
        self.file.flush().await.map_err(|e| local_error(&self.path, &e))?;
        self.file.set_len(self.position).await.map_err(|e| local_error(&self.path, &e))?;
        self.file.sync_all().await.map_err(|e| local_error(&self.path, &e))?;
        self.persisted = self.position;
        Ok(())
    }
}

/// Checks each downloaded block before it reaches the sink. The crypto layer
/// implements this (AEAD tag of block `index`); this layer only calls it.
pub trait BlockVerifier: Send + Sync + fmt::Debug {
    /// `Ok` if `data` (block `index`, starting at `offset` of the range) is authentic.
    ///
    /// # Errors
    ///
    /// [`StoreError::IntegrityMismatch`] for a block that fails verification.
    fn verify(&self, index: u64, offset: u64, data: &[u8]) -> StoreResult<()>;
}

fn local_error(path: &Path, e: &std::io::Error) -> StoreError {
    // Local problems (missing file, local disk full) are fatal for the job and
    // must not be confused with the remote store's errors.
    StoreError::InvalidArgument(format!("local file {}: {e}", path.display()))
}
