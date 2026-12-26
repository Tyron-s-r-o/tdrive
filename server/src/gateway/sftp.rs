// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gateway's SFTP client: the few operations delivery to the inbox needs, on `russh` +
//! `russh-sftp` (the generation `tcore-store` uses, at the same `RawSftpSession` level).
//!
//! Why not `tcore-store`: the gateway's access to a user's Storage Box is the most sensitive capability
//! of the server. A small client that can only create, write, fsync, rename, stat, hash and
//! delete files under one directory is easier to audit than the general `BlobStore` (which also
//! reads, lists and deletes trees). The behaviour mirrors `tcore-store` where it matters:
//! pinned host key, keepalive, in-order pipelined writes from one writer per blob,
//! `fsync@openssh.com`, `.part` + rename, `sha256sum` over an `exec` channel with exit status 0
//! required, and errors classified for retries.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::AsyncReadExt;

/// Bytes per write request.
const WRITE_CHUNK: usize = 32 * 1024;
/// Write requests in flight.
const WRITE_DEPTH: usize = 64;
/// Largest `exec` output kept.
const EXEC_CAP: usize = 4096;

/// Where and as whom to connect.
#[derive(Clone)]
pub struct Target {
    /// Host name of the box (or sub-account).
    pub host: String,
    /// Port (23 on a Storage Box).
    pub port: u16,
    /// SSH user.
    pub user: String,
    /// Inbox directory (relative to the login directory, or absolute).
    pub inbox: String,
    /// Pinned host key fingerprint (`SHA256:…`).
    pub host_key: String,
    /// The gateway's private key for this account.
    pub key: Arc<PrivateKey>,
    /// Remote hash command (`sha256sum`).
    pub hash_command: String,
    /// Bound on every network step.
    pub timeout: Duration,
    /// Which resolved addresses and ports may be connected to.
    pub policy: DestinationPolicy,
}

/// Where the gateway may connect. Checked on the *resolved* address
/// right before connecting, so a name that resolves elsewhere later (DNS rebinding) is caught.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationPolicy {
    /// Allowed ports (`gateway.storage_ports`).
    pub ports: Vec<u16>,
    /// Private ranges (RFC 1918, CGNAT, IPv6 ULA) allowed (`gateway.storage_allow_private`).
    pub allow_private: bool,
    /// Loopback allowed, on any port (`gateway.storage_allow_loopback`; development, tests).
    pub allow_loopback: bool,
}

/// What kind of address a destination is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Globally routable unicast.
    Public,
    /// RFC 1918, CGNAT (`100.64/10`), IPv6 unique-local (`fc00::/7`).
    Private,
    /// 127/8, `::1`.
    Loopback,
    /// Link-local (incl. cloud metadata at 169.254.169.254), multicast, broadcast,
    /// unspecified, documentation, benchmarking and reserved ranges: never allowed.
    Forbidden,
}

/// Classifies `ip` (IPv4-mapped, NAT64 and 6to4 addresses by their embedded IPv4 address).
#[must_use]
pub fn classify(ip: std::net::IpAddr) -> AddressClass {
    use std::net::{IpAddr, Ipv4Addr};
    fn v4(a: Ipv4Addr) -> AddressClass {
        let o = a.octets();
        if a.is_loopback() {
            AddressClass::Loopback
        } else if a.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64) {
            AddressClass::Private
        } else if a.is_unspecified()
            || a.is_link_local()
            || a.is_multicast()
            || a.is_broadcast()
            || a.is_documentation()
            || o[0] == 0
            || o[0] >= 240
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && (o[1] & 0xfe) == 18)
            || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        {
            AddressClass::Forbidden
        } else {
            AddressClass::Public
        }
    }
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            if let Some(m) = a.to_ipv4_mapped() {
                return v4(m);
            }
            let s = a.segments();
            if a.is_loopback() {
                AddressClass::Loopback
            } else if s[0] == 0x0064 && s[1] == 0xff9b {
                // NAT64 (64:ff9b::/96): the embedded IPv4 address decides.
                let o = a.octets();
                v4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else if s[0] == 0x2002 {
                // 6to4: the embedded IPv4 address decides.
                let o = a.octets();
                v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
            } else if (s[0] & 0xfe00) == 0xfc00 {
                AddressClass::Private
            } else if a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] < 0x0200)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] & 0xe000) != 0x2000
            {
                // Only 2000::/3 is global unicast; everything else is refused.
                AddressClass::Forbidden
            } else {
                AddressClass::Public
            }
        }
    }
}

impl DestinationPolicy {
    /// From `[gateway]`.
    #[must_use]
    pub fn from_config(c: &crate::config::GatewayConfig) -> Self {
        Self {
            ports: c.storage_ports.clone(),
            allow_private: c.storage_allow_private,
            allow_loopback: c.storage_allow_loopback,
        }
    }

    /// Whether the gateway may connect to `addr`.
    #[must_use]
    pub fn allows(&self, addr: std::net::SocketAddr) -> bool {
        match classify(addr.ip()) {
            AddressClass::Loopback => self.allow_loopback,
            AddressClass::Forbidden => false,
            AddressClass::Private => self.allow_private && self.ports.contains(&addr.port()),
            AddressClass::Public => self.ports.contains(&addr.port()),
        }
    }

    /// Resolves `host` and returns the addresses the gateway may connect to; `Err` if the name
    /// does not resolve or *any* of its addresses is not allowed (a name with one public and
    /// one private address is refused as a whole).
    ///
    /// # Errors
    ///
    /// [`Error::Forbidden`] for a disallowed destination, [`Error::Transient`] if resolution
    /// fails.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, Error> {
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| Error::Transient("name resolution"))?
            .collect();
        if addrs.is_empty() {
            return Err(Error::Transient("name resolution"));
        }
        if addrs.iter().all(|a| self.allows(*a)) { Ok(addrs) } else { Err(Error::Forbidden) }
    }
}

impl std::fmt::Debug for Target {
    /// Host and user identify the user's storage: redacted.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target").field("port", &self.port).finish_non_exhaustive()
    }
}

/// A failed SFTP step, classified for the retry policy. Messages never contain user data
/// (paths are random names, hosts are not included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Network trouble; retry with back-off.
    Transient(&'static str),
    /// The box refused a connection or channel (connection limit); back off, not a failure.
    Busy,
    /// The host key is not the pinned one. Never retried automatically.
    HostKey,
    /// The gateway key was rejected (revoked or never installed).
    Auth,
    /// The written blob does not hash to what was sent.
    Integrity,
    /// The box is full.
    Quota,
    /// The box has no usable hash command.
    NoHash,
    /// Anything else the server reported.
    Remote(&'static str),
    /// The destination's address or port is not allowed (`gateway.storage_*`).
    Forbidden,
}

impl Error {
    /// Stable class for metrics and `last_error`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Transient(_) => "connection_lost",
            Self::Forbidden => "destination_not_allowed",
            Self::Busy => "busy",
            Self::HostKey => "host_key_mismatch",
            Self::Auth => "auth_failed",
            Self::Integrity => "integrity_mismatch",
            Self::Quota => "quota_exceeded",
            Self::NoHash => "hash_unavailable",
            Self::Remote(_) => "remote_error",
        }
    }

    /// Whether the attempt counts against the retry budget (`Busy` and a shutdown
    /// interruption do not).
    #[must_use]
    pub fn counts_as_attempt(&self) -> bool {
        !matches!(self, Self::Busy | Self::Transient("interrupted"))
    }
}

fn map_sftp(e: &SftpError) -> Error {
    match e {
        SftpError::Status(s) => match s.status_code {
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                Error::Transient("sftp connection lost")
            }
            StatusCode::PermissionDenied => Error::Remote("permission denied"),
            StatusCode::NoSuchFile => Error::Remote("no such file"),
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
            self.mismatch.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        std::future::ready(Ok(ok))
    }
}

/// One authenticated connection with one SFTP channel.
pub struct Conn {
    handle: Handle<Handler>,
    sftp: RawSftpSession,
    inbox: String,
    hash_command: String,
    timeout: Duration,
    fsync: bool,
    /// Last use, for the idle-connection cache.
    pub last_used: tokio::time::Instant,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn").finish_non_exhaustive()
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

/// What a path is, by `lstat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// A symbolic link.
    Symlink,
    /// Anything else.
    Other,
}

/// Connects, authenticates with the gateway key and opens an SFTP channel.
///
/// # Errors
///
/// [`Error`], classified.
pub async fn connect(target: &Target) -> Result<Conn, Error> {
    let mut config = client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        nodelay: true,
        window_size: 8 * 1024 * 1024,
        ..Default::default()
    };
    // Blobs are ciphertext: compression only burns CPU.
    config.preferred.compression = Cow::Borrowed(&[russh::compression::NONE]);
    // Resolve and check every time (DNS rebinding), then connect to a checked address only.
    let addrs = target.policy.resolve(&target.host, target.port).await?;
    let mut tcp = Err(Error::Transient("tcp connect"));
    for addr in addrs {
        tcp = timed(target.timeout, tokio::net::TcpStream::connect(addr), |_| {
            Error::Transient("tcp connect")
        })
        .await;
        if tcp.is_ok() {
            break;
        }
    }
    let tcp = tcp?;
    let _ = tcp.set_nodelay(true);
    let mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler = Handler { pinned: target.host_key.clone(), mismatch: mismatch.clone() };
    let handshake = tokio::time::timeout(
        target.timeout,
        client::connect_stream(Arc::new(config), tcp, handler),
    )
    .await;
    let mut handle = match handshake {
        Err(_) => return Err(Error::Transient("handshake timeout")),
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            if mismatch.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(Error::HostKey);
            }
            return Err(match e {
                russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_) => Error::Busy,
                other => map_ssh(&other),
            });
        }
    };
    let auth = timed(
        target.timeout,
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
    let channel = timed(target.timeout, handle.channel_open_session(), map_ssh).await?;
    timed(target.timeout, channel.request_subsystem(true, "sftp"), map_ssh).await?;
    let sftp_config = russh_sftp::client::Config {
        max_packet_len: 1 << 20,
        request_timeout_secs: target.timeout.as_secs().max(1),
        ..Default::default()
    };
    let sftp = RawSftpSession::new_with_config(channel.into_stream(), sftp_config);
    let version = timed(target.timeout, sftp.init(), map_sftp).await?;
    let fsync = version.extensions.contains_key("fsync@openssh.com");
    Ok(Conn {
        handle,
        sftp,
        inbox: target.inbox.trim_end_matches('/').to_owned(),
        hash_command: target.hash_command.clone(),
        timeout: target.timeout,
        fsync,
        last_used: tokio::time::Instant::now(),
    })
}

impl Conn {
    fn path(&self, name: &str) -> String {
        if self.inbox.is_empty() { name.to_owned() } else { format!("{}/{name}", self.inbox) }
    }

    /// Whether the connection is still usable.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }

    /// Size of `name` in the inbox, `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// Classified failures other than "no such file".
    pub async fn stat(&self, name: &str) -> Result<Option<u64>, Error> {
        match tokio::time::timeout(self.timeout, self.sftp.stat(self.path(name))).await {
            Err(_) => Err(Error::Transient("timeout")),
            Ok(Ok(attrs)) => Ok(Some(attrs.attrs.size.unwrap_or(0))),
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::NoSuchFile => Ok(None),
            Ok(Err(e)) => Err(map_sftp(&e)),
        }
    }

    /// Creates the inbox directory (and its parents) if missing.
    ///
    /// # Errors
    ///
    /// Classified failures.
    pub async fn ensure_inbox(&self) -> Result<(), Error> {
        if self.inbox.is_empty() {
            return Ok(());
        }
        let absolute = self.inbox.starts_with('/');
        let mut current = String::new();
        for segment in self.inbox.split('/').filter(|s| !s.is_empty()) {
            if absolute || !current.is_empty() {
                current.push('/');
            }
            current.push_str(segment);
            match tokio::time::timeout(self.timeout, self.sftp.stat(current.as_str())).await {
                Err(_) => return Err(Error::Transient("timeout")),
                Ok(Ok(a)) if a.attrs.is_dir() => continue,
                Ok(Ok(_)) => return Err(Error::Remote("inbox path is not a directory")),
                Ok(Err(_)) => {}
            }
            timed(
                self.timeout,
                self.sftp.mkdir(current.as_str(), FileAttributes::empty()),
                map_sftp,
            )
            .await?;
        }
        Ok(())
    }

    /// Writes the local file `local` to `name` (created or truncated), in order, pipelined,
    /// then `fsync`s and closes it. Returns the bytes written.
    ///
    /// # Errors
    ///
    /// Classified failures; local read errors are `Remote("local temp file")`.
    pub async fn put_file(&self, name: &str, local: &Path) -> Result<u64, Error> {
        self.put_with(name, local, OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE).await
    }

    /// As [`Conn::put_file`], but the file must not exist yet (`O_CREAT|O_EXCL`): an existing
    /// file (or a symlink) is never opened, so its inode is never written (shared albums).
    ///
    /// # Errors
    ///
    /// Classified failures (an existing name is `Remote`).
    pub async fn put_file_exclusive(&self, name: &str, local: &Path) -> Result<u64, Error> {
        self.put_with(name, local, OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE).await
    }

    /// What `lstat` says about `name` (a symlink is reported as such, never followed); `None`
    /// if it does not exist.
    ///
    /// # Errors
    ///
    /// Classified failures other than "no such file".
    pub async fn lstat_kind(&self, name: &str) -> Result<Option<Kind>, Error> {
        const S_IFMT: u32 = 0o170_000;
        match tokio::time::timeout(self.timeout, self.sftp.lstat(self.path(name))).await {
            Err(_) => Err(Error::Transient("timeout")),
            Ok(Ok(a)) => Ok(Some(match a.attrs.permissions.map(|p| p & S_IFMT) {
                Some(0o040_000) => Kind::Directory,
                Some(0o100_000) => Kind::File,
                Some(0o120_000) => Kind::Symlink,
                _ => Kind::Other,
            })),
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::NoSuchFile => Ok(None),
            Ok(Err(e)) => Err(map_sftp(&e)),
        }
    }

    /// Creates the directory `name` (its parent must exist).
    ///
    /// # Errors
    ///
    /// Classified failures (an existing name too).
    pub async fn mkdir(&self, name: &str) -> Result<(), Error> {
        timed(self.timeout, self.sftp.mkdir(self.path(name), FileAttributes::empty()), map_sftp)
            .await
            .map(drop)
    }

    async fn put_with(&self, name: &str, local: &Path, flags: OpenFlags) -> Result<u64, Error> {
        let mut file =
            tokio::fs::File::open(local).await.map_err(|_| Error::Remote("local temp file"))?;
        let handle = timed(
            self.timeout,
            self.sftp.open(self.path(name), flags, FileAttributes::empty()),
            |e| match map_sftp(e) {
                Error::Remote(_) => Error::Remote("cannot create file in the inbox"),
                other => other,
            },
        )
        .await?
        .handle;
        let mut inflight = VecDeque::new();
        let mut offset = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        let result: Result<(), Error> = async {
            loop {
                let n = file.read(&mut buf).await.map_err(|_| Error::Remote("local temp file"))?;
                if n == 0 {
                    break;
                }
                for piece in buf[..n].chunks(WRITE_CHUNK) {
                    let pending = self
                        .sftp
                        .write_nowait(handle.as_bytes(), offset, piece)
                        .map_err(|e| map_sftp(&e))?;
                    inflight.push_back(pending);
                    offset += piece.len() as u64;
                    while inflight.len() >= WRITE_DEPTH {
                        if let Some(p) = inflight.pop_front() {
                            write_ack(self.timeout, p).await?;
                        }
                    }
                }
            }
            while let Some(p) = inflight.pop_front() {
                write_ack(self.timeout, p).await?;
            }
            if self.fsync {
                match tokio::time::timeout(self.timeout, self.sftp.fsync(&handle)).await {
                    Err(_) => return Err(Error::Transient("timeout")),
                    Ok(Ok(_) | Err(SftpError::Status(_))) => {}
                    Ok(Err(e)) => return Err(map_sftp(&e)),
                }
            }
            Ok(())
        }
        .await;
        let closed = tokio::time::timeout(self.timeout, self.sftp.close(&handle)).await;
        result?;
        match closed {
            Err(_) => Err(Error::Transient("timeout")),
            Ok(Err(e)) => Err(map_sftp(&e)),
            Ok(Ok(_)) => Ok(offset),
        }
    }

    /// Renames `from` to `to` (a new name; an existing target fails).
    ///
    /// # Errors
    ///
    /// Classified failures.
    pub async fn rename(&self, from: &str, to: &str) -> Result<(), Error> {
        timed(self.timeout, self.sftp.rename(self.path(from), self.path(to)), map_sftp)
            .await
            .map(drop)
    }

    /// Deletes `name` (missing is fine).
    ///
    /// # Errors
    ///
    /// Classified failures.
    pub async fn remove(&self, name: &str) -> Result<(), Error> {
        match tokio::time::timeout(self.timeout, self.sftp.remove(self.path(name))).await {
            Err(_) => Err(Error::Transient("timeout")),
            Ok(Ok(_)) => Ok(()),
            Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::NoSuchFile => Ok(()),
            Ok(Err(e)) => Err(map_sftp(&e)),
        }
    }

    /// SHA-256 of `name` computed by the box (`sha256sum` over an exec channel). The exec
    /// request is accepted even for an unknown command, so exit status 0 is required.
    ///
    /// # Errors
    ///
    /// [`Error::NoHash`] if the command is missing or its output does not parse.
    pub async fn sha256(&self, name: &str) -> Result<[u8; 32], Error> {
        let mut channel = timed(self.timeout, self.handle.channel_open_session(), map_ssh).await?;
        let command = format!("{} {}", self.hash_command, self.path(name));
        timed(self.timeout, channel.exec(true, command), map_ssh).await?;
        let mut stdout = Vec::new();
        let mut status = None;
        let collect = async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } if stdout.len() < EXEC_CAP => {
                        stdout.extend_from_slice(&data);
                    }
                    ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                    ChannelMsg::Close | ChannelMsg::Failure => break,
                    _ => {}
                }
            }
        };
        let finished = tokio::time::timeout(self.timeout, collect).await.is_ok();
        let _ = channel.close().await;
        if !finished {
            return Err(Error::Transient("timeout"));
        }
        if status != Some(0) {
            return Err(Error::NoHash);
        }
        let text = String::from_utf8_lossy(&stdout);
        let hex = text.split_whitespace().next().unwrap_or_default();
        parse_hex32(hex).ok_or(Error::NoHash)
    }

    /// Polite disconnect.
    pub async fn close(self) {
        let _ = self.sftp.close_session();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.handle.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
    }
}

async fn write_ack(
    timeout: Duration,
    pending: russh_sftp::client::rawsession::PendingWrite,
) -> Result<(), Error> {
    match tokio::time::timeout(timeout, pending).await {
        Err(_) => Err(Error::Transient("timeout")),
        Ok(Ok(_)) => Ok(()),
        Ok(Err(SftpError::Status(s))) if s.status_code == StatusCode::Failure => Err(Error::Quota),
        Ok(Err(e)) => Err(map_sftp(&e)),
    }
}

/// 64 hex digits → 32 bytes.
#[must_use]
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Whether `path` is an acceptable inbox directory: `/`-separated segments of
/// `[A-Za-z0-9._-]`, no `.`/`..`, optionally absolute, at most 512 bytes.
#[must_use]
pub fn valid_inbox(path: &str) -> bool {
    let rest = path.strip_prefix('/').unwrap_or(path);
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    path.len() <= 512
        && (rest.is_empty()
            || rest.split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(s: &str) -> AddressClass {
        classify(s.parse().unwrap())
    }

    #[test]
    fn destinations_are_classified() {
        for s in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(class(s), AddressClass::Loopback, "{s}");
        }
        for s in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "fd12::1",
            "fc00::1",
        ] {
            assert_eq!(class(s), AddressClass::Private, "{s}");
        }
        for s in [
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "224.0.0.1",
            "239.1.1.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.9",
            "198.18.0.1",
            "192.0.0.8",
            "192.88.99.1",
            "::",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "100::1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "::2",
        ] {
            assert_eq!(class(s), AddressClass::Forbidden, "{s}");
        }
        for s in [
            "88.99.1.2",
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "2a01:4f8::1",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert_eq!(class(s), AddressClass::Public, "{s}");
        }
        assert_eq!(class("64:ff9b::7f00:1"), AddressClass::Loopback, "NAT64 of loopback");
        assert_eq!(class("2002:0a00:0001::1"), AddressClass::Private, "6to4 of 10.0.0.1");
    }

    #[test]
    fn policy_checks_class_and_port() {
        let p =
            DestinationPolicy { ports: vec![22, 23], allow_private: false, allow_loopback: false };
        let ok = |s: &str| p.allows(s.parse().unwrap());
        assert!(ok("88.99.1.2:23") && ok("[2a01:4f8::1]:22"));
        assert!(!ok("88.99.1.2:80"), "port not on the list");
        assert!(!ok("10.0.0.1:23") && !ok("127.0.0.1:23") && !ok("169.254.169.254:22"));
        let p = DestinationPolicy { ports: vec![23], allow_private: true, allow_loopback: true };
        let ok = |s: &str| p.allows(s.parse().unwrap());
        assert!(ok("10.0.0.1:23") && !ok("10.0.0.1:2222"), "private hosts keep the port list");
        assert!(ok("127.0.0.1:41234"), "loopback (development) on any port");
        assert!(!ok("169.254.169.254:23"), "link-local never");
    }
}
