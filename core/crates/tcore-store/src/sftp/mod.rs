// SPDX-License-Identifier: Apache-2.0
//! SFTP provider: Hetzner Storage Box (port 23) via `russh` + `russh-sftp`.
//!
//! Built on `RawSftpSession` with the
//! engine controlling write order and pipelining, `posix-rename@openssh.com`
//! for atomic replacement, `statvfs@openssh.com` (fallback `df`) for free
//! space, and `sha256sum` over an `exec` channel for remote hashing (exit
//! status checked: the box accepts unknown commands and exits with 8).
//!
//! Connections come from a per-store [pool](PoolStats) with an interactive and
//! a bulk lane (default 1 + 2 connections). Host keys are pinned or trusted on
//! first use and then required; a changed key is always refused.

mod config;
mod conn;
mod errors;
mod io;
mod pool;
mod setup;

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};

pub use self::config::{DEFAULT_PORT, HostKeyPolicy, IoTuning, PoolConfig, SftpConfig, SftpKey};
pub use self::conn::ServerInfo;
pub use self::pool::PoolStats;
pub use self::setup::{
    HostProbe, KeyInstallAuth, KeyInstallMethod, ProbeStage, install_public_key, probe_host_key,
    remove_public_key,
};

use self::errors::{is_failure, map_sftp};
use self::io::{SftpReader, SftpWriter, refine_write_error};
use self::pool::{Lease, Pool};
use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::registry::WriterRegistry;
use crate::store::{BlobReader, BlobStore, BlobWriter};
use crate::types::{
    BlobStat, Capabilities, EntryKind, Lane, ListCursor, ListEntry, ListPage, PutManyOptions,
    RenameMode, Sha256Digest, SpaceInfo, WriteMode,
};

const POSIX_RENAME: &str = "posix-rename@openssh.com";
const STATVFS: &str = "statvfs@openssh.com";
const FSYNC: &str = "fsync@openssh.com";
const HARDLINK: &str = "hardlink@openssh.com";

/// Directories known to exist, so uploads do not re-create them every time.
const DIR_CACHE_CAP: usize = 4096;

const HASH_UNKNOWN: u8 = 0;
const HASH_YES: u8 = 1;
const HASH_NO: u8 = 2;

/// [`BlobStore`] backed by SFTP, with a pooled connection budget.
///
/// Cheap to clone; clones share the pool. Creating a store does no I/O; the
/// first call connects. Call [`shutdown`](Self::shutdown) to close connections
/// deterministically (dropping the last clone also ends them).
#[derive(Debug, Clone)]
pub struct SftpStore {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: SftpConfig,
    root: String,
    pool: Arc<Pool>,
    writers: WriterRegistry,
    dirs: Mutex<HashSet<String>>,
    hash: AtomicU8,
}

impl SftpStore {
    /// Creates a store. Does not connect.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] for an invalid root, hash command or pool.
    pub fn new(config: SftpConfig, key: SftpKey) -> StoreResult<Self> {
        config.validate()?;
        let root = config.normalized_root();
        let pool = Arc::new(Pool::new(config.clone(), key));
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                root,
                pool,
                writers: WriterRegistry::default(),
                dirs: Mutex::new(HashSet::new()),
                hash: AtomicU8::new(HASH_UNKNOWN),
            }),
        })
    }

    /// The configuration this store was created with.
    #[must_use]
    pub fn config(&self) -> &SftpConfig {
        &self.inner.config
    }

    /// Connects the interactive lane, checks host key and credentials, creates the
    /// root directory if missing and returns what the server supports.
    ///
    /// # Errors
    ///
    /// Connection, authentication and host-key errors.
    pub async fn connect(&self) -> StoreResult<ServerInfo> {
        self.create_dir_all(Lane::Interactive, &BlobPath::root()).await?;
        self.stat(Lane::Interactive, &BlobPath::root()).await?;
        self.server_info().ok_or_else(|| StoreError::Backend("no SFTP session information".into()))
    }

    /// SHA-256 fingerprint of the server's host key (`SHA256:…`) once a
    /// connection has been made. With [`HostKeyPolicy::TrustOnFirstUse`] the
    /// caller records this value and pins it from then on.
    #[must_use]
    pub fn observed_host_key(&self) -> Option<String> {
        self.inner.pool.host_keys.observed()
    }

    /// Extensions and limits of the server, once a channel has been opened.
    #[must_use]
    pub fn server_info(&self) -> Option<ServerInfo> {
        self.inner.pool.server_info.get().cloned()
    }

    /// Connection and stream counters of the pool.
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        self.inner.pool.stats()
    }

    /// Closes every connection. Pending and later calls fail with
    /// [`StoreError::Cancelled`].
    pub async fn shutdown(&self) {
        self.inner.pool.shutdown().await;
    }

    /// Drops every pooled connection without closing the store, as after a
    /// network change; the next call reconnects.
    pub async fn reset_connections(&self) {
        self.inner.pool.reset_connections().await;
    }

    fn remote(&self, path: &BlobPath) -> String {
        let root = &self.inner.root;
        match (root.is_empty(), path.is_root()) {
            (true, true) => ".".into(),
            (true, false) => path.as_str().into(),
            (false, true) => root.clone(),
            (false, false) if root == "/" => format!("/{}", path.as_str()),
            (false, false) => format!("{root}/{}", path.as_str()),
        }
    }

    fn has_ext(&self, name: &str, default: bool) -> bool {
        self.server_info().map_or(default, |i| i.has(name))
    }

    async fn lease(&self, lane: Lane) -> StoreResult<Lease> {
        self.inner.pool.acquire(lane).await
    }

    /// A stream for a write (create, write, rename, delete): never one of the interactive
    /// lane's streams kept for reads.
    async fn lease_write(&self, lane: Lane) -> StoreResult<Lease> {
        self.inner.pool.acquire_write(lane).await
    }

    /// Remote directories that must exist for `dir`, outermost first.
    fn dirs_for(&self, dir: &BlobPath) -> Vec<String> {
        let mut out = Vec::new();
        let root = &self.inner.root;
        if !root.is_empty() && root != "/" {
            if root.starts_with('/') {
                out.push(root.clone());
            } else {
                let mut acc = String::new();
                for seg in root.split('/') {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(seg);
                    out.push(acc.clone());
                }
            }
        }
        out.extend(dir.ancestors_and_self().iter().map(|d| self.remote(d)));
        out
    }

    fn dir_known(&self, remote: &str) -> bool {
        self.inner.dirs.lock().unwrap_or_else(PoisonError::into_inner).contains(remote)
    }

    fn remember_dir(&self, remote: String) {
        let mut dirs = self.inner.dirs.lock().unwrap_or_else(PoisonError::into_inner);
        if dirs.len() >= DIR_CACHE_CAP {
            dirs.clear();
        }
        dirs.insert(remote);
    }

    fn forget_dirs_below(&self, remote: &str) {
        let prefix = format!("{remote}/");
        self.inner
            .dirs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|d| d != remote && !d.starts_with(&prefix));
    }

    async fn rename_raw(
        &self,
        raw: &RawSftpSession,
        from: &str,
        to: &str,
        mode: RenameMode,
    ) -> StoreResult<()> {
        match mode {
            RenameMode::Replace if self.has_ext(POSIX_RENAME, true) => {
                raw.posix_rename(from, to).await.map(drop).map_err(map_sftp)
            }
            RenameMode::Replace => match raw.rename(from, to).await {
                Ok(_) => Ok(()),
                Err(e) if is_failure(&e) => {
                    // No atomic replace on this server: remove, then rename.
                    let _ = raw.remove(to).await;
                    raw.rename(from, to).await.map(drop).map_err(map_sftp)
                }
                Err(e) => Err(map_sftp(e)),
            },
            RenameMode::NoReplace => match raw.rename(from, to).await {
                Ok(_) => Ok(()),
                // OpenSSH renames with link(2) + unlink(2): an existing target fails.
                Err(e) if is_failure(&e) => match raw.stat(to).await {
                    Ok(_) => Err(StoreError::AlreadyExists),
                    Err(_) => Err(map_sftp(e)),
                },
                Err(e) => Err(map_sftp(e)),
            },
        }
    }

    async fn put_small(
        &self,
        raw: &RawSftpSession,
        path: BlobPath,
        data: Bytes,
        options: PutManyOptions,
    ) -> StoreResult<()> {
        if path.is_root() {
            return Err(StoreError::InvalidArgument("the root is not a blob".into()));
        }
        let target_path = if options.atomic { path.with_suffix(".part")? } else { path.clone() };
        let _claim = self.inner.writers.claim(&target_path)?;
        let target = self.remote(&target_path);
        let exclusive = !options.atomic && options.no_replace;
        let flags = if exclusive {
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        };
        let handle = match raw.open(target.as_str(), flags, FileAttributes::empty()).await {
            Ok(h) => h.handle,
            Err(e) if exclusive && is_failure(&e) => return Err(StoreError::AlreadyExists),
            Err(e) => return Err(map_sftp(e)),
        };
        // Pipelined like a writer, with the same bounded window per object.
        let io = self.inner.config.io;
        let mut pending = std::collections::VecDeque::new();
        let mut offset = 0u64;
        let mut failure = None;
        let mut pieces = data.chunks(io.write_chunk.max(1));
        loop {
            let next = if failure.is_none() { pieces.next() } else { None };
            if next.is_none() || pending.len() >= io.write_depth.max(1) {
                let Some(p) = pending.pop_front() else { break };
                if let Err(e) = p.await
                    && failure.is_none()
                {
                    let statvfs =
                        self.has_ext(STATVFS, false).then(|| self.remote(&BlobPath::root()));
                    failure = Some(refine_write_error(raw, statvfs.as_deref(), e).await);
                }
            }
            let Some(piece) = next else { continue };
            match raw.write_nowait(&handle, offset, piece) {
                Ok(p) => pending.push_back(p),
                Err(e) => failure = Some(map_sftp(e)),
            }
            offset += piece.len() as u64;
        }
        let closed = raw.close(handle).await.map(drop).map_err(map_sftp);
        if let Some(e) = failure {
            return Err(e);
        }
        closed?;
        if options.atomic {
            let mode = if options.no_replace { RenameMode::NoReplace } else { RenameMode::Replace };
            if let Err(e) = self.rename_raw(raw, &target, &self.remote(&path), mode).await {
                let _ = raw.remove(target.as_str()).await;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn remove_one(&self, raw: &RawSftpSession, path: BlobPath) -> StoreResult<()> {
        need_file(&path)?;
        raw.remove(self.remote(&path)).await.map(drop).map_err(map_sftp)
    }

    async fn space_from_df(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        let out = self.inner.pool.exec(lane, "df", Duration::from_secs(30)).await?;
        if out.exit_status != Some(0) {
            return Err(StoreError::Unsupported("free space (no statvfs, df failed)"));
        }
        parse_df(&out.stdout).ok_or(StoreError::Unsupported("free space (unparsable df output)"))
    }
}

/// Parses `df` output: the first line with three numbers after the header is
/// size, used and available, in 1 KiB blocks (or 512-byte blocks if the header says so).
fn parse_df(stdout: &str) -> Option<SpaceInfo> {
    let header = stdout.lines().next()?.to_ascii_lowercase();
    let unit: u64 = if header.contains("512-blocks") { 512 } else { 1024 };
    stdout.lines().skip(1).find_map(|line| {
        let nums: Vec<u64> = line.split_whitespace().filter_map(|t| t.parse().ok()).collect();
        (nums.len() >= 3).then(|| SpaceInfo {
            total: nums[0].saturating_mul(unit),
            free: nums[2].saturating_mul(unit),
        })
    })
}

/// First token of `sha256sum` output, if it is a digest.
fn parse_sha256sum(stdout: &str) -> Option<Sha256Digest> {
    let token = stdout.split_whitespace().next()?;
    Sha256Digest::from_hex(token.trim_start_matches('\\')).ok()
}

fn stat_of(attrs: &FileAttributes) -> BlobStat {
    BlobStat {
        size: if attrs.is_dir() { 0 } else { attrs.size.unwrap_or(0) },
        is_dir: attrs.is_dir(),
        modified: attrs.mtime.map(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t))),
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
impl BlobStore for SftpStore {
    fn capabilities(&self) -> Capabilities {
        let pool = &self.inner.config.pool;
        Capabilities {
            remote_sha256: self.inner.hash.load(Ordering::Relaxed) != HASH_NO,
            offset_writes: true,
            truncate: true,
            atomic_replace: self.has_ext(POSIX_RENAME, true),
            free_space: true,
            pipelined_small_writes: true,
            interactive_streams: pool.interactive_connections
                * pool.interactive_streams_per_connection,
            // Without bulk connections, bulk work shares the interactive lane one stream at a
            // time, so reads the person waits for keep the rest.
            bulk_streams: if pool.bulk_connections == 0 {
                1
            } else {
                pool.bulk_connections * pool.bulk_streams_per_connection
            },
            // Known only once connected; a Storage Box and OpenSSH advertise it.
            hard_link: self.has_ext(HARDLINK, true),
        }
    }

    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        let lease = self.lease(lane).await?;
        let r = lease.raw().stat(self.remote(path)).await.map_err(map_sftp);
        if let Err(e) = &r {
            lease.note(e);
        }
        Ok(stat_of(&r?.attrs))
    }

    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        let lease = self.lease(lane).await?;
        let raw = lease.raw();
        let handle = match raw.opendir(self.remote(dir)).await {
            Ok(h) => h.handle,
            Err(e) => {
                let e = map_sftp(e);
                lease.note(&e);
                return Err(e);
            }
        };
        let mut entries = Vec::new();
        let outcome = loop {
            match raw.readdir(&handle).await {
                Ok(name) => {
                    for f in name.files {
                        let n = f.filename;
                        if n == "." || n == ".." {
                            continue;
                        }
                        let kind = if f.attrs.is_dir() {
                            EntryKind::Dir
                        } else if f.attrs.is_regular() {
                            EntryKind::File
                        } else {
                            EntryKind::Other
                        };
                        let size = (kind == EntryKind::File).then_some(f.attrs.size).flatten();
                        let modified =
                            f.attrs.mtime.map(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t)));
                        entries.push(ListEntry { name: n, kind, size, modified });
                    }
                }
                Err(e) if errors::is_eof(&e) => break Ok(()),
                Err(e) => break Err(map_sftp(e)),
            }
        };
        let _ = raw.close(handle).await;
        if let Err(e) = outcome {
            lease.note(&e);
            return Err(e);
        }
        Ok(ListPage::paginate(entries, cursor, limit))
    }

    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        let wanted: Vec<String> =
            self.dirs_for(dir).into_iter().filter(|d| !self.dir_known(d)).collect();
        if wanted.is_empty() {
            return Ok(());
        }
        let lease = self.lease_write(lane).await?;
        let raw = lease.raw();
        for d in wanted {
            match raw.mkdir(d.as_str(), FileAttributes::empty()).await {
                Ok(_) => {}
                Err(e) if is_failure(&e) => match raw.stat(d.as_str()).await {
                    Ok(a) if a.attrs.is_dir() => {}
                    Ok(_) => return Err(StoreError::Conflict(format!("{d} is not a directory"))),
                    Err(e2) => return Err(map_sftp(e2)),
                },
                Err(e) => {
                    let e = map_sftp(e);
                    lease.note(&e);
                    return Err(e);
                }
            }
            self.remember_dir(d);
        }
        Ok(())
    }

    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        if dir.is_root() {
            return Err(StoreError::InvalidArgument("cannot remove the root".into()));
        }
        let remote = self.remote(dir);
        let lease = self.lease_write(lane).await?;
        let r = match lease.raw().rmdir(remote.as_str()).await {
            Ok(_) => Ok(()),
            Err(e) if is_failure(&e) => {
                Err(StoreError::Conflict(format!("cannot remove {dir} (not empty?)")))
            }
            Err(e) => Err(map_sftp(e)),
        };
        if r.is_ok() {
            self.forget_dirs_below(&remote);
        } else if let Err(e) = &r {
            lease.note(e);
        }
        r
    }

    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()> {
        need_file(path)?;
        let lease = self.lease_write(lane).await?;
        let r = lease.raw().remove(self.remote(path)).await.map(drop).map_err(map_sftp);
        if let Err(e) = &r {
            lease.note(e);
        }
        r
    }

    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        if paths.is_empty() {
            return Vec::new();
        }
        let lease = match self.lease_write(lane).await {
            Ok(l) => l,
            Err(e) => return paths.iter().map(|_| Err(e.clone())).collect(),
        };
        let raw = lease.raw();
        let results: Vec<StoreResult<()>> = stream::iter(paths.iter().cloned())
            .map(|p| self.remove_one(raw, p))
            .buffered(32)
            .collect()
            .await;
        for e in results.iter().filter_map(|r| r.as_ref().err()) {
            lease.note(e);
        }
        results
    }

    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        need_file(from)?;
        need_file(to)?;
        let lease = self.lease_write(lane).await?;
        let r = self.rename_raw(lease.raw(), &self.remote(from), &self.remote(to), mode).await;
        if let Err(e) = &r {
            lease.note(e);
        }
        r
    }

    /// `hardlink@openssh.com` (works on a Storage Box, the link survives renaming
    /// and deleting the original, ~30–50 ms). [`StoreError::Unsupported`] when the server does
    /// not advertise it; an existing target is [`StoreError::AlreadyExists`] (never replaced).
    async fn hard_link(&self, lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        need_file(from)?;
        need_file(to)?;
        let lease = self.lease_write(lane).await?;
        if !self.has_ext(HARDLINK, false) {
            return Err(StoreError::Unsupported("hard links (no hardlink@openssh.com)"));
        }
        let raw = lease.raw();
        let (src, dst) = (self.remote(from), self.remote(to));
        let r = match raw.hardlink(src.as_str(), dst.as_str()).await {
            Ok(_) => Ok(()),
            // link(2) fails on an existing target with a generic failure: tell it apart.
            Err(e) if is_failure(&e) => match raw.lstat(dst.as_str()).await {
                Ok(_) => Err(StoreError::AlreadyExists),
                Err(_) => match raw.lstat(src.as_str()).await {
                    Ok(_) => Err(map_sftp(e)),
                    Err(e2) => Err(map_sftp(e2)),
                },
            },
            Err(e) => Err(map_sftp(e)),
        };
        if let Err(e) = &r {
            lease.note(e);
        }
        r
    }

    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        let lease = self.lease(lane).await?;
        if self.has_ext(STATVFS, true) {
            match lease.raw().statvfs(self.remote(&BlobPath::root())).await {
                Ok(s) => {
                    return Ok(SpaceInfo {
                        total: s.blocks.saturating_mul(s.fragment_size),
                        free: s.blocks_avail.saturating_mul(s.fragment_size),
                    });
                }
                Err(e) => {
                    let e = map_sftp(e);
                    if e.class() == crate::ErrorClass::Transient {
                        lease.note(&e);
                        return Err(e);
                    }
                }
            }
        }
        drop(lease);
        self.space_from_df(lane).await
    }

    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        need_file(path)?;
        if self.inner.hash.load(Ordering::Relaxed) == HASH_NO {
            return Err(StoreError::Unsupported("remote sha256"));
        }
        let size = self.stat(lane, path).await?.size;
        // Measured 4.3 s/GiB on the box; allow 10 s/GiB plus a fixed margin.
        let timeout = Duration::from_secs(30 + size.div_ceil(1 << 30) * 10);
        let command = format!("{} {}", self.inner.config.hash_command, self.remote(path));
        let out = self.inner.pool.exec(lane, &command, timeout).await?;
        if out.exit_status == Some(0) {
            let digest = parse_sha256sum(&out.stdout).ok_or_else(|| {
                StoreError::Backend("unexpected output of the hash command".into())
            })?;
            self.inner.hash.store(HASH_YES, Ordering::Relaxed);
            return Ok(digest);
        }
        let text = format!("{}\n{}", out.stderr, out.stdout).to_ascii_lowercase();
        if text.contains("no such file") {
            return Err(StoreError::NotFound);
        }
        if text.contains("not found") || matches!(out.exit_status, Some(8 | 127)) {
            self.inner.hash.store(HASH_NO, Ordering::Relaxed);
            return Err(StoreError::Unsupported("remote sha256"));
        }
        Err(StoreError::Backend(format!(
            "hash command failed (exit {:?}): {}",
            out.exit_status,
            text.lines().next().unwrap_or_default()
        )))
    }

    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        need_file(path)?;
        let lease = self.lease(lane).await?;
        let raw = lease.raw();
        let handle =
            match raw.open(self.remote(path), OpenFlags::READ, FileAttributes::empty()).await {
                Ok(h) => h.handle,
                Err(e) => {
                    let e = map_sftp(e);
                    lease.note(&e);
                    return Err(e);
                }
            };
        let attrs = match raw.fstat(&handle).await {
            Ok(a) => a.attrs,
            Err(e) => {
                let e = map_sftp(e);
                let _ = raw.close(handle).await;
                lease.note(&e);
                return Err(e);
            }
        };
        if attrs.is_dir() {
            let _ = raw.close(handle).await;
            return Err(StoreError::Conflict(format!("{path} is a directory")));
        }
        let io = self.inner.config.io;
        let max_read = lease
            .server_info()
            .and_then(|i| i.max_read_len)
            .and_then(|l| u32::try_from(l).ok())
            .unwrap_or(u32::MAX);
        Ok(Box::new(SftpReader {
            path: path.clone(),
            handle: Some(handle),
            size: attrs.size.unwrap_or(0),
            chunk: io.read_chunk.min(max_read).max(1),
            depth: io.read_depth,
            lease,
        }))
    }

    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        need_file(path)?;
        let claim = self.inner.writers.claim(path)?;
        let lease = self.lease_write(lane).await?;
        let raw = lease.raw();
        let flags = match mode {
            WriteMode::CreateNew => OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            WriteMode::Truncate => OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            WriteMode::Resume => OpenFlags::CREATE | OpenFlags::WRITE,
        };
        let handle = match raw.open(self.remote(path), flags, FileAttributes::empty()).await {
            Ok(h) => h.handle,
            Err(e) if mode == WriteMode::CreateNew && is_failure(&e) => {
                return Err(StoreError::AlreadyExists);
            }
            Err(e) => {
                let e = map_sftp(e);
                lease.note(&e);
                return Err(e);
            }
        };
        let initial = if mode == WriteMode::Resume {
            match raw.fstat(&handle).await {
                Ok(a) => a.attrs.size.unwrap_or(0),
                Err(e) => {
                    let e = map_sftp(e);
                    let _ = raw.close(handle).await;
                    lease.note(&e);
                    return Err(e);
                }
            }
        } else {
            0
        };
        let io = self.inner.config.io;
        let max_write = lease
            .server_info()
            .and_then(|i| i.max_write_len)
            .and_then(|l| usize::try_from(l).ok())
            .unwrap_or(usize::MAX);
        let statvfs_path = self.has_ext(STATVFS, false).then(|| self.remote(&BlobPath::root()));
        Ok(Box::new(SftpWriter {
            path: path.clone(),
            handle: Some(handle),
            initial,
            position: initial,
            inflight: std::collections::VecDeque::with_capacity(io.write_depth),
            chunk: io.write_chunk.min(max_write).max(1),
            depth: io.write_depth,
            failed: None,
            fsync: self.has_ext(FSYNC, false),
            statvfs_path,
            lease,
            _claim: claim,
        }))
    }

    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        if items.is_empty() {
            return Vec::new();
        }
        let lease = match self.lease_write(lane).await {
            Ok(l) => l,
            Err(e) => return items.iter().map(|_| Err(e.clone())).collect(),
        };
        let raw = lease.raw();
        let results: Vec<StoreResult<()>> = stream::iter(items)
            .map(|(path, data)| self.put_small(raw, path, data, options))
            .buffered(options.in_flight.max(1))
            .collect()
            .await;
        for e in results.iter().filter_map(|r| r.as_ref().err()) {
            lease.note(e);
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df_and_sha256sum_parsing() {
        let df = "Filesystem     1K-blocks      Used  Available Use% Mounted on\n\
                  u1            5368709120  218745 5368490375   1% /home\n";
        let s = parse_df(df).unwrap();
        assert_eq!(s.total, 5_368_709_120 * 1024);
        assert_eq!(s.free, 5_368_490_375 * 1024);
        assert!(parse_df("garbage").is_none());
        let d = Sha256Digest::of(b"x");
        assert_eq!(parse_sha256sum(&format!("{}  some/path\n", d.to_hex())), Some(d));
        assert_eq!(parse_sha256sum("Command not found"), None);
    }

    /// A throwaway key made with `ssh-keygen` (no key material in the repository).
    fn throwaway_key() -> Option<SftpKey> {
        let dir = std::env::temp_dir().join(format!("tcore-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).ok()?;
        let file = dir.join("k");
        let _ = std::fs::remove_file(&file);
        let ok = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "t", "-f"])
            .arg(&file)
            .status()
            .ok()?
            .success();
        let text = ok.then(|| std::fs::read_to_string(&file).ok()).flatten();
        let _ = std::fs::remove_dir_all(&dir);
        SftpKey::from_openssh(&text?, None).ok()
    }

    #[test]
    fn remote_paths_respect_the_root() {
        let Some(key) = throwaway_key() else {
            eprintln!("SKIPPED: ssh-keygen not available");
            return;
        };
        let mk = |root: &str| {
            let mut c = SftpConfig::new("h", "u");
            c.root = root.into();
            SftpStore::new(c, key.clone()).unwrap()
        };
        let p = BlobPath::new("blobs/ab/x").unwrap();
        assert_eq!(mk("").remote(&p), "blobs/ab/x");
        assert_eq!(mk("").remote(&BlobPath::root()), ".");
        assert_eq!(mk("t/v1").remote(&p), "t/v1/blobs/ab/x");
        assert_eq!(mk("/abs/").remote(&p), "/abs/blobs/ab/x");
        assert_eq!(mk("/").remote(&p), "/blobs/ab/x");
        assert_eq!(
            mk("t/v1").dirs_for(&BlobPath::new("blobs/ab").unwrap()),
            ["t", "t/v1", "t/v1/blobs", "t/v1/blobs/ab"]
        );
        assert_eq!(mk("/abs").dirs_for(&BlobPath::new("b").unwrap()), ["/abs", "/abs/b"]);
        let fp = key.fingerprint();
        assert!(fp.starts_with("SHA256:"), "{fp}");
        assert!(key.public_key_openssh().unwrap().starts_with("ssh-ed25519 "));
    }
}
