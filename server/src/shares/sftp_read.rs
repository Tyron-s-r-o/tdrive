// SPDX-License-Identifier: AGPL-3.0-or-later
//! The share reader's SFTP client: **read only**.
//!
//! A separate module from the gateway's write client ([`crate::gateway::sftp`]). It opens only the
//! `sftp` subsystem (no `exec`, no shell, no forwarding) and contains exactly four file
//! operations: `lstat`, `open` with the read flag only, `read` at an offset, `close`. There is no
//! write, create, remove, rename, mkdir, setstat, symlink, readdir or extension call in this file
//! (a test reads this file and asserts that). The host key is pinned; destinations are checked on
//! the resolved address at every connect (the gateway's [`DestinationPolicy`]).
//!
//! Paths are built here from validated parts only: `<shares_dir>/<share id, 32 hex>/<name>` with a
//! servable `name` (`docs/format/shares.md` §5), or `<shares_dir>/<probe name>`.
//!
//! [`Pool`] keeps at most `shares.sftp_connections_per_account` connections per account, shared
//! by all of that account's streams (SFTP multiplexes requests), at most
//! `sftp_connections_per_destination` to one resolved address and `sftp_connections_global` in
//! total; idle connections close after a minute.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::Disconnect;
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::gateway::sftp::DestinationPolicy;

/// Largest single read request (SFTP servers answer up to 32 KiB … 256 KiB per read; 32 KiB is
/// what every server honours, so reads are never cut short in steady state).
pub const READ_CHUNK: u32 = 32 * 1024;
/// Read requests in flight per stream: `READ_DEPTH × READ_CHUNK` = 1 MiB, the one read buffer a
/// stream may hold. A stream moves at most this much per round trip to the
/// box: 256 KiB in flight gave ~10 MB/s at a 20 ms round trip (24-xx, measured); 1 MiB keeps a
/// stream ahead of a client's link up to a few tens of milliseconds.
pub const READ_DEPTH: usize = 32;
/// A connection takes another stream before the pool opens the account's next connection.
const STREAMS_PER_CONN: usize = 4;

/// Where and as whom to connect.
#[derive(Clone)]
pub struct Target {
    /// Host name of the box (or sub-account).
    pub host: String,
    /// Port (23 on a Storage Box).
    pub port: u16,
    /// SSH user.
    pub user: String,
    /// `shares_dir`: relative to the login directory, `""` for the login directory itself.
    pub shares_dir: String,
    /// Pinned host key fingerprint (`SHA256:…`).
    pub host_key: String,
    /// The share reader's private key for this account.
    pub key: Arc<PrivateKey>,
    /// Resolve + TCP + handshake + auth + SFTP init.
    pub connect_timeout: Duration,
    /// A request that makes no progress for this long fails.
    pub read_timeout: Duration,
    /// Which resolved addresses and ports may be connected to.
    pub policy: DestinationPolicy,
}

impl std::fmt::Debug for Target {
    /// Host, user and directory identify the user's storage: redacted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("port", &self.port).finish_non_exhaustive()
    }
}

/// A failed step, classified. Messages never contain paths, hosts or names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Network trouble or a timeout.
    Transient(&'static str),
    /// The box refused a connection or channel, or a connection slot did not free up in time.
    Busy,
    /// The host key is not the pinned one.
    HostKey,
    /// The reader key was rejected (never installed or removed).
    Auth,
    /// The file does not exist.
    NotFound,
    /// Anything else the server reported.
    Remote(&'static str),
    /// The destination's address or port is not allowed (`shares.storage_*`).
    Forbidden,
}

impl Error {
    /// Stable class for metrics and the `verify` answer.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Transient(_) => "connection_lost",
            Self::Busy => "busy",
            Self::HostKey => "host_key_mismatch",
            Self::Auth => "auth_failed",
            Self::NotFound => "not_found",
            Self::Remote(_) => "remote_error",
            Self::Forbidden => "destination_not_allowed",
        }
    }
}

fn map_sftp(e: &SftpError) -> Error {
    match e {
        SftpError::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => Error::NotFound,
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                Error::Transient("sftp connection lost")
            }
            StatusCode::PermissionDenied => Error::Remote("permission denied"),
            _ => Error::Remote("sftp failure"),
        },
        SftpError::Timeout => Error::Transient("sftp timeout"),
        SftpError::IO(_) | SftpError::UnexpectedBehavior(_) => {
            Error::Transient("sftp channel lost")
        }
        _ => Error::Remote("sftp protocol"),
    }
}

fn map_ssh(e: &russh::Error) -> Error {
    match e {
        russh::Error::ChannelOpenFailure(_) => Error::Busy,
        russh::Error::NotAuthenticated => Error::Auth,
        _ => Error::Transient("ssh connection lost"),
    }
}

/// What `lstat` says about a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A regular file: the only kind that is ever read.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link (never followed, never served).
    Symlink,
    /// Anything else, or no type reported.
    Other,
}

/// The result of `lstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// What the path is (the link itself for a symlink).
    pub kind: FileKind,
    /// Its size in bytes.
    pub size: u64,
}

fn meta(attrs: &FileAttributes) -> Meta {
    const S_IFMT: u32 = 0o170_000;
    let kind = match attrs.permissions.map(|p| p & S_IFMT) {
        Some(0o100_000) => FileKind::Regular,
        Some(0o040_000) => FileKind::Directory,
        Some(0o120_000) => FileKind::Symlink,
        _ => FileKind::Other,
    };
    Meta { kind, size: attrs.size.unwrap_or(0) }
}

/// Whether `dir` is an acceptable `shares_dir`: empty (the login directory) or
/// a relative path of 1–16 components, each `[A-Za-z0-9._-]{1,64}` and neither `.` nor `..`, at
/// most 255 bytes; no leading `/`, no `~`.
#[must_use]
pub fn valid_shares_dir(dir: &str) -> bool {
    if dir.is_empty() {
        return true;
    }
    let parts: Vec<&str> = dir.split('/').collect();
    dir.len() <= 255
        && parts.len() <= 16
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 64
                && *p != "."
                && *p != ".."
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// Whether `name` is a verify probe name: `probe-<32 lower-case hex>`.
#[must_use]
pub fn valid_probe_name(name: &str) -> bool {
    name.strip_prefix("probe-").is_some_and(|h| {
        h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn join(dir: &str, rest: &str) -> String {
    if dir.is_empty() { rest.to_owned() } else { format!("{dir}/{rest}") }
}

/// `<shares_dir>/<share id hex>/<name>`, or `None` unless every part is valid (the servable
/// grammar of `shares.md` §5 for `name`).
#[must_use]
pub fn object_path(shares_dir: &str, share_id: &[u8; 16], name: &str) -> Option<String> {
    (valid_shares_dir(shares_dir) && tcore_share::names::is_servable_name(name))
        .then(|| join(shares_dir, &format!("{}/{name}", crate::crypto::hex(share_id))))
}

/// `<shares_dir>/<probe name>`, or `None` unless both parts are valid.
#[must_use]
pub fn probe_path(shares_dir: &str, probe: &str) -> Option<String> {
    (valid_shares_dir(shares_dir) && valid_probe_name(probe)).then(|| join(shares_dir, probe))
}

struct Handler {
    pinned: String,
    mismatch: Arc<std::sync::atomic::AtomicBool>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ok = fingerprint == self.pinned;
        if !ok {
            self.mismatch.store(true, Ordering::Relaxed);
        }
        std::future::ready(Ok(ok))
    }
}

async fn timed<T, E>(
    d: Duration,
    f: impl Future<Output = Result<T, E>>,
    map: impl FnOnce(&E) -> Error,
) -> Result<T, Error> {
    match tokio::time::timeout(d, f).await {
        Err(_) => Err(Error::Transient("timeout")),
        Ok(Err(e)) => Err(map(&e)),
        Ok(Ok(v)) => Ok(v),
    }
}

/// One authenticated connection with one SFTP channel, shared by several streams.
pub struct Conn {
    handle: Handle<Handler>,
    sftp: RawSftpSession,
    read_timeout: Duration,
    active: AtomicUsize,
    last_used: Mutex<tokio::time::Instant>,
    permits: Vec<OwnedSemaphorePermit>,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn").finish_non_exhaustive()
    }
}

/// An open file (an SFTP handle).
#[derive(Debug, Clone)]
pub struct FileHandle(Vec<u8>);

/// Connects, authenticates with the reader key and opens the SFTP subsystem. The address is
/// resolved and checked first; a connection slot for the chosen address is taken from `pool`
/// (waiting at most `sftp_wait_secs`).
async fn connect(target: &Target, pool: &Pool) -> Result<Conn, Error> {
    let mut config = client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        nodelay: true,
        // Room for the reads of the streams sharing this connection (each READ_DEPTH ×
        // READ_CHUNK in flight); a smaller window caps them all below one round trip's worth.
        window_size: 8 * 1024 * 1024,
        ..Default::default()
    };
    // Ciphertext: compression only burns CPU.
    config.preferred.compression = Cow::Borrowed(&[russh::compression::NONE]);
    let t = target.connect_timeout;
    let addrs =
        match tokio::time::timeout(t, target.policy.resolve(&target.host, target.port)).await {
            Ok(Err(crate::gateway::sftp::Error::Forbidden)) => return Err(Error::Forbidden),
            Err(_) | Ok(Err(_)) => return Err(Error::Transient("name resolution")),
            Ok(Ok(a)) => a,
        };
    let mut tcp = Err(Error::Transient("tcp connect"));
    let mut permit = None;
    for addr in addrs {
        let p = tokio::time::timeout(pool.wait, pool.destination(addr.ip()).acquire_owned())
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        tcp = timed(t, tokio::net::TcpStream::connect(addr), |_| Error::Transient("tcp connect"))
            .await;
        if tcp.is_ok() {
            permit = Some(p);
            break;
        }
    }
    let tcp = tcp?;
    let _ = tcp.set_nodelay(true);
    let mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler = Handler { pinned: target.host_key.clone(), mismatch: mismatch.clone() };
    let handshake =
        tokio::time::timeout(t, client::connect_stream(Arc::new(config), tcp, handler)).await;
    let mut handle = match handshake {
        Err(_) => return Err(Error::Transient("handshake timeout")),
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            if mismatch.load(Ordering::Relaxed) {
                return Err(Error::HostKey);
            }
            return Err(match e {
                russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_) => Error::Busy,
                other => map_ssh(&other),
            });
        }
    };
    let auth = timed(
        t,
        handle.authenticate_publickey(
            target.user.clone(),
            PrivateKeyWithHashAlg::new(target.key.clone(), None),
        ),
        map_ssh,
    )
    .await?;
    if !auth.success() {
        let lost = handle.is_closed();
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(if lost {
            Error::Transient("closed during authentication")
        } else {
            Error::Auth
        });
    }
    // The only channel request this module makes: the `sftp` subsystem.
    let channel = timed(t, handle.channel_open_session(), map_ssh).await?;
    timed(t, channel.request_subsystem(true, "sftp"), map_ssh).await?;
    let sftp_config = russh_sftp::client::Config {
        max_packet_len: 1 << 20,
        request_timeout_secs: target.read_timeout.as_secs().max(1),
        ..Default::default()
    };
    let sftp = RawSftpSession::new_with_config(channel.into_stream(), sftp_config);
    timed(t, sftp.init(), map_sftp).await?;
    Ok(Conn {
        handle,
        sftp,
        read_timeout: target.read_timeout,
        active: AtomicUsize::new(0),
        last_used: Mutex::new(tokio::time::Instant::now()),
        permits: permit.into_iter().collect(),
    })
}

impl Conn {
    /// Whether the connection is still usable.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }

    /// Streams currently using the connection.
    #[must_use]
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Marks one user of the connection until the guard is dropped.
    #[must_use]
    pub fn use_guard(self: &Arc<Self>) -> ConnUse {
        self.active.fetch_add(1, Ordering::Relaxed);
        ConnUse(self.clone())
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner) =
            tokio::time::Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_used.lock().unwrap_or_else(PoisonError::into_inner).elapsed()
    }

    /// `lstat` of a path built by [`object_path`] or [`probe_path`]: `None` if it does not exist.
    /// A symbolic link is reported as such, never followed.
    ///
    /// # Errors
    ///
    /// Classified failures other than "no such file".
    pub async fn lstat(&self, path: &str) -> Result<Option<Meta>, Error> {
        self.touch();
        match timed(self.read_timeout, self.sftp.lstat(path), map_sftp).await {
            Ok(attrs) => Ok(Some(meta(&attrs.attrs))),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Opens a path for reading (the read flag only: nothing is created or truncated).
    ///
    /// # Errors
    ///
    /// Classified failures.
    pub async fn open_read(&self, path: &str) -> Result<FileHandle, Error> {
        self.touch();
        let handle = timed(
            self.read_timeout,
            self.sftp.open(path, OpenFlags::READ, FileAttributes::empty()),
            map_sftp,
        )
        .await?;
        Ok(FileHandle(handle.handle.as_ref().to_vec()))
    }

    /// Reads up to `len` bytes at `offset`. An empty result is the end of the file.
    ///
    /// # Errors
    ///
    /// Classified failures.
    pub async fn read(&self, file: &FileHandle, offset: u64, len: u32) -> Result<Vec<u8>, Error> {
        self.touch();
        match tokio::time::timeout(
            self.read_timeout,
            self.sftp.read(&file.0, offset, len.min(READ_CHUNK)),
        )
        .await
        {
            Err(_) => Err(Error::Transient("read timeout")),
            Ok(Ok(data)) => Ok(data.data),
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::Eof => Ok(Vec::new()),
            Ok(Err(e)) => Err(map_sftp(&e)),
        }
    }

    /// Closes an open file.
    pub async fn close(&self, file: FileHandle) {
        let _ = tokio::time::timeout(self.read_timeout, self.sftp.close(file.0)).await;
    }

    /// Reads a whole small regular file (at most `max` bytes): `lstat` refuses anything that is
    /// not a regular file, then `open`, `read`, `close`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if it is missing, not a regular file or larger than `max`.
    pub async fn read_small(&self, path: &str, max: u64) -> Result<Vec<u8>, Error> {
        let meta = self.lstat(path).await?.ok_or(Error::NotFound)?;
        if meta.kind != FileKind::Regular || meta.size > max {
            return Err(Error::NotFound);
        }
        let file = self.open_read(path).await?;
        let mut out = Vec::new();
        let result = async {
            loop {
                let offset = out.len() as u64;
                let piece = self.read(&file, offset, READ_CHUNK).await?;
                if piece.is_empty() {
                    return Ok(());
                }
                out.extend_from_slice(&piece);
                if out.len() as u64 > max {
                    return Err(Error::NotFound);
                }
            }
        }
        .await;
        self.close(file).await;
        result.map(|()| out)
    }

    async fn disconnect(&self) {
        let _ = self.sftp.close_session();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.handle.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
    }
}

/// One stream's use of a shared connection.
#[derive(Debug)]
pub struct ConnUse(Arc<Conn>);

impl std::ops::Deref for ConnUse {
    type Target = Arc<Conn>;
    fn deref(&self) -> &Arc<Conn> {
        &self.0
    }
}

impl Drop for ConnUse {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
        self.0.touch();
    }
}

type AccountConns = Arc<tokio::sync::Mutex<Vec<Arc<Conn>>>>;

/// `HashMap::remove` (named so that the source scan of the test below stays simple).
fn take_entry(map: &mut HashMap<[u8; 16], AccountConns>, key: &[u8; 16]) -> Option<AccountConns> {
    map.remove_entry(key).map(|(_, v)| v)
}

/// Connections per account, destination and in total.
#[derive(Debug)]
pub struct Pool {
    per_account: usize,
    per_destination: usize,
    wait: Duration,
    global: Arc<Semaphore>,
    destinations: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    accounts: Mutex<HashMap<[u8; 16], AccountConns>>,
}

impl Pool {
    /// Budgets from `[shares]`.
    #[must_use]
    pub fn new(c: &crate::config::SharesConfig) -> Self {
        Self {
            per_account: c.sftp_connections_per_account,
            per_destination: c.sftp_connections_per_destination,
            wait: Duration::from_secs(c.sftp_wait_secs),
            global: Arc::new(Semaphore::new(c.sftp_connections_global)),
            destinations: Mutex::new(HashMap::new()),
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// Explicit budgets (the web box reader uses this module with its own
    /// `[web_app]` limits): connections per account, per resolved destination, in total, and
    /// how long to wait for a slot.
    #[must_use]
    pub fn with_budgets(
        per_account: usize,
        per_destination: usize,
        global: usize,
        wait: Duration,
    ) -> Self {
        Self {
            per_account,
            per_destination,
            wait,
            global: Arc::new(Semaphore::new(global)),
            destinations: Mutex::new(HashMap::new()),
            accounts: Mutex::new(HashMap::new()),
        }
    }

    fn account(&self, account: &[u8; 16]) -> AccountConns {
        self.accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(*account)
            .or_default()
            .clone()
    }

    fn destination(&self, ip: IpAddr) -> Arc<Semaphore> {
        self.destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(crate::config::canonical_ip(ip))
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_destination)))
            .clone()
    }

    /// A connection for `account`: an existing one with spare capacity, a new one while the
    /// account has fewer than `per_account`, else the least busy one. Waits at most
    /// `sftp_wait_secs` for a global connection slot.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] when no slot frees up in time; connect failures.
    pub async fn get(&self, account: &[u8; 16], target: &Target) -> Result<ConnUse, Error> {
        let slot = self.account(account);
        let mut conns = slot.lock().await;
        conns.retain(|c| c.is_alive());
        let least = conns.iter().min_by_key(|c| c.active()).cloned();
        if let Some(c) = &least
            && (c.active() < STREAMS_PER_CONN || conns.len() >= self.per_account)
        {
            return Ok(c.use_guard());
        }
        let opened = async {
            let global = tokio::time::timeout(self.wait, self.global.clone().acquire_owned())
                .await
                .map_err(|_| Error::Busy)?
                .map_err(|_| Error::Busy)?;
            let mut conn = connect(target, self).await?;
            conn.permits.push(global);
            Ok::<_, Error>(Arc::new(conn))
        }
        .await;
        match opened {
            Ok(conn) => {
                conns.push(conn.clone());
                crate::metrics::share_sftp_connections(1);
                Ok(conn.use_guard())
            }
            Err(Error::Busy) if least.is_some() => {
                Ok(least.unwrap_or_else(|| unreachable!()).use_guard())
            }
            Err(e) => {
                crate::metrics::share_sftp_failure(e.code());
                Err(e)
            }
        }
    }

    /// A fresh connection that is not shared or cached (`verify`), within the same budgets.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub async fn fresh(&self, target: &Target) -> Result<Arc<Conn>, Error> {
        let global = tokio::time::timeout(self.wait, self.global.clone().acquire_owned())
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        let mut conn = connect(target, self).await?;
        conn.permits.push(global);
        Ok(Arc::new(conn))
    }

    /// Closes a connection made by [`Self::fresh`].
    pub async fn close_fresh(conn: Arc<Conn>) {
        conn.disconnect().await;
    }

    /// Closes every connection of `account` (reader key replaced or removed, account deleted).
    /// Streams that still hold one keep it until they end.
    pub async fn drop_account(&self, account: &[u8; 16]) {
        let slot =
            take_entry(&mut self.accounts.lock().unwrap_or_else(PoisonError::into_inner), account);
        if let Some(slot) = slot {
            let conns = std::mem::take(&mut *slot.lock().await);
            for c in conns {
                if c.active() == 0 {
                    c.disconnect().await;
                }
                crate::metrics::share_sftp_connections(-1);
            }
        }
    }

    /// Closes connections without users for longer than `after`.
    pub async fn close_idle(&self, after: Duration) {
        let slots: Vec<([u8; 16], AccountConns)> = self
            .accounts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (account, slot) in slots {
            let stale: Vec<Arc<Conn>> = {
                let mut conns = slot.lock().await;
                let (old, keep): (Vec<_>, Vec<_>) = conns
                    .drain(..)
                    .partition(|c| !c.is_alive() || (c.active() == 0 && c.idle_for() >= after));
                *conns = keep;
                old
            };
            for c in stale {
                c.disconnect().await;
                crate::metrics::share_sftp_connections(-1);
            }
            let mut map = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
            if map.get(&account).is_some_and(|s| Arc::strong_count(s) == 1)
                && let Some(s) = map.get(&account)
                && s.try_lock().is_ok_and(|c| c.is_empty())
            {
                take_entry(&mut map, &account);
            }
        }
        self.destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, s| s.available_permits() < self.per_destination);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This module can only read: the SFTP session is used for `init`, `lstat`, `open` (read
    /// flag), `read` and `close` only; the SSH connection opens one session channel and requests
    /// only the `sftp` subsystem ("a test asserts the request types it can
    /// emit").
    #[test]
    fn the_module_contains_no_write_list_or_exec_operation() {
        let source = include_str!("sftp_read.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        let calls = |receiver: &str| -> Vec<String> {
            code.match_indices(receiver)
                .filter(|(i, _)| {
                    !code[..*i].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
                .map(|(i, _)| {
                    let rest = &code[i + receiver.len()..];
                    rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
                })
                .collect()
        };
        let sftp = calls("sftp.");
        assert!(sftp.len() >= 6, "{sftp:?}");
        for call in &sftp {
            assert!(
                ["init", "lstat", "open", "read", "close", "close_session"]
                    .contains(&call.as_str()),
                "unexpected SFTP request {call}"
            );
        }
        for call in calls("channel.") {
            assert!(["request_subsystem", "into_stream"].contains(&call.as_str()), "{call}");
        }
        for call in calls("handle.") {
            assert!(
                [
                    "authenticate_publickey",
                    "channel_open_session",
                    "disconnect",
                    "is_closed",
                    "handle",
                    "as_ref"
                ]
                .contains(&call.as_str()),
                "unexpected SSH call {call}"
            );
        }
        assert_eq!(code.matches("request_subsystem(true, \"sftp\")").count(), 1);
        assert_eq!(code.matches("OpenFlags::").count(), 1, "only OpenFlags::READ");
        assert!(code.contains("OpenFlags::READ, FileAttributes::empty()"));
        for forbidden in [
            "write",
            "remove(",
            "rename",
            "hardlink",
            "mkdir",
            "rmdir",
            "setstat",
            "symlink(",
            "opendir",
            "readdir",
            "readlink",
            "realpath",
            "extended",
            "fsync",
            "statvfs",
            "exec",
            "channel_open_direct",
            "request_pty",
            "request_shell",
            "tcpip_forward",
        ] {
            let hits: Vec<&str> = code
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter(|l| l.contains(forbidden))
                .collect();
            assert!(hits.is_empty(), "sftp_read.rs must not contain {forbidden:?}: {hits:?}");
        }
    }

    #[test]
    fn shares_dir_grammar() {
        for ok in ["", "shares", "tdrive/acc/v1/shares", "a.b-c_d", &["x"; 16].join("/")] {
            assert!(valid_shares_dir(ok), "{ok:?}");
        }
        let long_part = "a".repeat(65);
        let too_many = ["x"; 17].join("/");
        let too_long = ["abcdefghijklmnop"; 16].join("/");
        for bad in [
            "/shares",
            "shares/",
            "a//b",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "~/shares",
            "~user",
            "sha res",
            "shares\\x",
            "shares\n",
            "šares",
            long_part.as_str(),
            too_many.as_str(),
            too_long.as_str(),
        ] {
            assert!(!valid_shares_dir(bad), "{bad:?}");
        }
    }

    /// 30+ crafted names are refused, and the path is built only from valid parts.
    #[test]
    fn object_paths_refuse_crafted_names() {
        let id = [0xabu8; 16];
        let good = [
            "m-00000000000000000001-0123456789abcdef0123456789abcdef",
            "t-0",
            "t-9999",
            "c-0123456789abcdef0123456789abcdef.s0",
            "c-0123456789abcdef0123456789abcdef.s65535",
        ];
        for name in good {
            assert_eq!(
                object_path("tdrive/x/v1/shares", &id, name).as_deref(),
                Some(format!("tdrive/x/v1/shares/{}/{name}", "ab".repeat(16)).as_str())
            );
        }
        assert_eq!(object_path("", &id, "t-1").unwrap(), format!("{}/t-1", "ab".repeat(16)));
        let crafted = [
            "",
            ".",
            "..",
            "../t-0",
            "t-0/../../etc/passwd",
            "/etc/passwd",
            "t-00",
            "t-01",
            "t-10000",
            "t--1",
            "t-1 ",
            " t-1",
            "t-1\n",
            "t-1\0",
            "T-1",
            "t-1.part",
            "t-0.part",
            "c-0123456789ABCDEF0123456789abcdef.s0",
            "c-0123456789abcdef0123456789abcde.s0",
            "c-0123456789abcdef0123456789abcdef0.s0",
            "c-0123456789abcdef0123456789abcdef.s",
            "c-0123456789abcdef0123456789abcdef.s01",
            "c-0123456789abcdef0123456789abcdef.s65536",
            "c-0123456789abcdef0123456789abcdef.s0.part",
            "c-0123456789abcdef0123456789abcdef",
            "c-0123456789abcdef0123456789abcdef/s0",
            "m-1-0123456789abcdef0123456789abcdef",
            "m-0000000000000000000a-0123456789abcdef0123456789abcdef",
            "m-00000000000000000001-0123456789abcdef0123456789abcdeg",
            "m-00000000000000000001_0123456789abcdef0123456789abcdef",
            "m-00000000000000000001-0123456789abcdef0123456789abcdef.part",
            "probe-0123456789abcdef0123456789abcdef",
            ".probe-0123456789abcdef0123456789abcdef",
            "share.json",
            "t-٣",
            "t-1%2f",
            "t-1\\..",
        ];
        assert!(crafted.len() >= 30);
        for name in crafted {
            assert_eq!(object_path("shares", &id, name), None, "{name:?}");
        }
        assert_eq!(object_path("/abs", &id, "t-0"), None, "absolute shares_dir");
        assert_eq!(object_path("a/../b", &id, "t-0"), None);
    }

    #[test]
    fn probe_names() {
        assert!(valid_probe_name("probe-0123456789abcdef0123456789abcdef"));
        for bad in [
            "probe-0123456789ABCDEF0123456789abcdef",
            "probe-0123456789abcdef0123456789abcde",
            ".probe-0123456789abcdef0123456789abcdef",
            "probe-../0123456789abcdef0123456789ab",
            "t-0",
        ] {
            assert!(!valid_probe_name(bad), "{bad}");
        }
        assert_eq!(
            probe_path("shares", "probe-0123456789abcdef0123456789abcdef").as_deref(),
            Some("shares/probe-0123456789abcdef0123456789abcdef")
        );
        assert_eq!(probe_path("../x", "probe-0123456789abcdef0123456789abcdef"), None);
    }

    #[test]
    fn file_kinds_come_from_the_mode_bits() {
        let attrs =
            |p: u32| FileAttributes { permissions: Some(p), size: Some(7), ..Default::default() };
        assert_eq!(meta(&attrs(0o100_644)).kind, FileKind::Regular);
        assert_eq!(meta(&attrs(0o040_755)).kind, FileKind::Directory);
        assert_eq!(meta(&attrs(0o120_777)).kind, FileKind::Symlink);
        assert_eq!(meta(&attrs(0o010_644)).kind, FileKind::Other, "fifo");
        assert_eq!(meta(&FileAttributes::default()).kind, FileKind::Other, "no mode");
        assert_eq!(meta(&attrs(0o100_600)).size, 7);
    }
}
