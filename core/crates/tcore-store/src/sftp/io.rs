// SPDX-License-Identifier: Apache-2.0
//! Pipelined SFTP writer and reader.

use std::collections::VecDeque;
use std::future::ready;

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, BoxStream, StreamExt};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::rawsession::PendingWrite;
use russh_sftp::protocol::{FileAttributes, SftpHandle};

use super::errors::{is_eof, is_failure, map_sftp};
use super::pool::Lease;
use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::registry::WriterClaim;
use crate::store::{BlobReader, BlobWriter};
use crate::types::ByteRange;

/// Free space below which a generic write failure is reported as a full store.
const QUOTA_SLACK: u64 = 16 << 20;

/// Refines a failed write: OpenSSH reports `ENOSPC`/`EDQUOT` as a plain
/// `Failure`, so ask `statvfs` whether the store is (nearly) full.
pub(crate) async fn refine_write_error(
    raw: &RawSftpSession,
    statvfs_path: Option<&str>,
    e: SftpError,
) -> StoreError {
    if is_failure(&e)
        && let Some(path) = statvfs_path
        && let Ok(s) = raw.statvfs(path).await
        && s.blocks_avail.saturating_mul(s.fragment_size) < QUOTA_SLACK
    {
        return StoreError::QuotaExceeded;
    }
    map_sftp(e)
}

/// The single in-order writer of one remote file.
pub(crate) struct SftpWriter {
    pub(crate) lease: Lease,
    pub(crate) path: BlobPath,
    pub(crate) handle: Option<SftpHandle>,
    pub(crate) initial: u64,
    pub(crate) position: u64,
    pub(crate) inflight: VecDeque<PendingWrite>,
    pub(crate) chunk: usize,
    pub(crate) depth: usize,
    pub(crate) failed: Option<StoreError>,
    pub(crate) fsync: bool,
    /// Path for `statvfs` when refining write failures (`None` without the extension).
    pub(crate) statvfs_path: Option<String>,
    pub(crate) _claim: WriterClaim,
}

impl std::fmt::Debug for SftpWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpWriter")
            .field("path", &self.path)
            .field("position", &self.position)
            .field("in_flight", &self.inflight.len())
            .finish_non_exhaustive()
    }
}

impl SftpWriter {
    fn check(&self) -> StoreResult<SftpHandle> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.handle.clone().ok_or_else(|| StoreError::Backend("writer already closed".into()))
    }

    fn fail(&mut self, e: StoreError) -> StoreError {
        self.inflight.clear();
        self.lease.note(&e);
        // A failed writer's channel may still carry unacknowledged writes.
        self.lease.poison();
        self.failed = Some(e.clone());
        e
    }

    async fn ack_one(&mut self) -> StoreResult<()> {
        let Some(pending) = self.inflight.pop_front() else { return Ok(()) };
        match pending.await {
            Ok(_) => Ok(()),
            Err(e) => {
                let e = refine_write_error(self.lease.raw(), self.statvfs_path.as_deref(), e).await;
                Err(self.fail(e))
            }
        }
    }

    async fn drain(&mut self) -> StoreResult<()> {
        while !self.inflight.is_empty() {
            self.ack_one().await?;
        }
        Ok(())
    }
}

#[async_trait]
impl BlobWriter for SftpWriter {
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
        let handle = self.check()?;
        for piece in data.chunks(self.chunk.max(1)) {
            let sent = self.lease.raw().write_nowait(&handle, self.position, piece);
            match sent {
                Ok(pending) => self.inflight.push_back(pending),
                Err(e) => return Err(self.fail(map_sftp(e))),
            }
            self.position += piece.len() as u64;
            while self.inflight.len() >= self.depth.max(1) {
                self.ack_one().await?;
            }
        }
        Ok(())
    }

    async fn flush(&mut self) -> StoreResult<()> {
        self.check()?;
        self.drain().await
    }

    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        let handle = self.check()?;
        self.drain().await?;
        let attrs = FileAttributes { size: Some(len), ..FileAttributes::empty() };
        if let Err(e) = self.lease.raw().fsetstat(&handle, attrs).await {
            return Err(self.fail(map_sftp(e)));
        }
        self.position = len;
        Ok(())
    }

    async fn finish(mut self: Box<Self>, sync: bool) -> StoreResult<u64> {
        let handle = self.check()?;
        self.drain().await?;
        if sync && self.fsync {
            match self.lease.raw().fsync(&handle).await {
                Ok(_) | Err(SftpError::Status(_)) => {}
                Err(e) => return Err(self.fail(map_sftp(e))),
            }
        }
        self.handle = None;
        if let Err(e) = self.lease.raw().close(handle).await {
            let e = map_sftp(e);
            self.lease.note(&e);
            return Err(e);
        }
        Ok(self.position)
    }
}

impl Drop for SftpWriter {
    fn drop(&mut self) {
        if self.handle.is_some() {
            // Abandoned mid-write: retire the channel so the server closes the handle.
            self.lease.poison();
        }
    }
}

/// Reads `len` bytes at `offset`, completing short replies; shorter only at end of file.
pub(crate) async fn read_full(
    raw: &RawSftpSession,
    handle: &SftpHandle,
    offset: u64,
    len: u32,
) -> StoreResult<Bytes> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        #[allow(clippy::cast_possible_truncation, reason = "buf.len() <= len, a u32")]
        let got = buf.len() as u32;
        if got >= len {
            break;
        }
        match raw.read(handle, offset + u64::from(got), len - got).await {
            Ok(d) if d.data.is_empty() => break,
            Ok(d) => {
                if buf.is_empty() && d.data.len() == len as usize {
                    return Ok(Bytes::from(d.data));
                }
                buf.extend_from_slice(&d.data);
            }
            Err(e) if is_eof(&e) => break,
            Err(e) => return Err(map_sftp(e)),
        }
    }
    Ok(Bytes::from(buf))
}

/// Ranged, pipelined reader of one remote file.
pub(crate) struct SftpReader {
    pub(crate) lease: Lease,
    pub(crate) path: BlobPath,
    pub(crate) handle: Option<SftpHandle>,
    pub(crate) size: u64,
    pub(crate) chunk: u32,
    pub(crate) depth: usize,
}

impl std::fmt::Debug for SftpReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpReader")
            .field("path", &self.path)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl BlobReader for SftpReader {
    fn path(&self) -> &BlobPath {
        &self.path
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn chunks(&mut self, range: ByteRange) -> BoxStream<'_, StoreResult<Bytes>> {
        let Some(handle) = self.handle.as_ref() else {
            return stream::once(ready(Err(StoreError::Backend("reader closed".into())))).boxed();
        };
        let range = range.clamp_to(self.size);
        let chunk = u64::from(self.chunk.max(1));
        let raw = self.lease.raw();
        let lease = &self.lease;
        let count = range.len.div_ceil(chunk);
        stream::iter(0..count)
            .map(move |i| {
                let offset = range.offset + i * chunk;
                #[allow(clippy::cast_possible_truncation, reason = "<= chunk, a u32")]
                let len = chunk.min(range.end() - offset) as u32;
                read_full(raw, handle, offset, len)
            })
            .buffered(self.depth.max(1))
            .map(move |r| {
                if let Err(e) = &r {
                    lease.note(e);
                }
                r
            })
            .take_while(|r| ready(!matches!(r, Ok(b) if b.is_empty())))
            .boxed()
    }

    async fn close(mut self: Box<Self>) {
        if let Some(handle) = self.handle.take()
            && let Err(e) = self.lease.raw().close(handle).await
        {
            self.lease.note(&map_sftp(e));
        }
    }
}

impl Drop for SftpReader {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.lease.poison();
        }
    }
}
