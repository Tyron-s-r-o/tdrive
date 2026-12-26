// SPDX-License-Identifier: AGPL-3.0-or-later
//! SSH to managed slots: install the slot's key with the sub-account password (once, at
//! provisioning) and measure the slot's usage with `du` over an `exec` channel.
//!
//! Separate from the gateway's SFTP client on purpose: that one can only authenticate with a key
//! and only touches an inbox; this one needs password authentication for one step and two shell
//! commands. Host keys: trust on first use at provisioning (the fingerprint comes from Hetzner's
//! own host right after Hetzner's API created the sub-account), pinned afterwards.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use zeroize::Zeroizing;

/// Largest `exec` output kept.
const EXEC_CAP: usize = 4096;

/// Where to connect.
#[derive(Clone)]
pub struct Endpoint {
    /// SSH host of the sub-account.
    pub host: String,
    /// SSH port (23 on a Storage Box).
    pub port: u16,
    /// Sub-account user name.
    pub user: String,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("port", &self.port).finish_non_exhaustive()
    }
}

/// How to authenticate.
#[derive(Clone)]
pub enum Auth {
    /// The sub-account password (provisioning only).
    Password(Zeroizing<String>),
    /// A private key (the slot's own key; tests: a bootstrap key).
    Key(Arc<PrivateKey>),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Password(_) => "Auth::Password(<redacted>)",
            Self::Key(_) => "Auth::Key(<redacted>)",
        })
    }
}

/// A failed SSH step. Messages never contain hosts, users or secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Network trouble.
    #[error("connection failed ({0})")]
    Connect(&'static str),
    /// A step took too long.
    #[error("timeout")]
    Timeout,
    /// The host key is not the pinned one.
    #[error("host key mismatch")]
    HostKey,
    /// Authentication refused.
    #[error("authentication refused")]
    Auth,
    /// A remote command or SFTP request failed.
    #[error("remote error ({0})")]
    Remote(&'static str),
    /// `du` printed something unexpected.
    #[error("unexpected du output")]
    Parse,
}

impl Error {
    /// Stable class for metrics and `last_error`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Connect(_) => "ssh_connect",
            Self::Timeout => "ssh_timeout",
            Self::HostKey => "host_key_mismatch",
            Self::Auth => "ssh_auth",
            Self::Remote(_) => "ssh_remote",
            Self::Parse => "du_output",
        }
    }
}

struct Handler {
    pinned: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ok = self.pinned.as_ref().is_none_or(|p| *p == fingerprint);
        *self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fingerprint);
        std::future::ready(Ok(ok))
    }
}

async fn timed<T, E>(
    d: Duration,
    f: impl Future<Output = Result<T, E>>,
    map: impl FnOnce(E) -> Error,
) -> Result<T, Error> {
    match tokio::time::timeout(d, f).await {
        Err(_) => Err(Error::Timeout),
        Ok(Err(e)) => Err(map(e)),
        Ok(Ok(v)) => Ok(v),
    }
}

/// An authenticated connection and the host key fingerprint it saw.
struct Session {
    handle: Handle<Handler>,
    fingerprint: String,
    timeout: Duration,
}

async fn open(
    ep: &Endpoint,
    pinned: Option<&str>,
    auth: &Auth,
    timeout: Duration,
) -> Result<Session, Error> {
    let config = client::Config {
        inactivity_timeout: Some(timeout * 2),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    };
    let host = ep.host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(&ep.host);
    let tcp = timed(timeout, tokio::net::TcpStream::connect((host, ep.port)), |_| {
        Error::Connect("tcp connect")
    })
    .await?;
    let _ = tcp.set_nodelay(true);
    let seen = Arc::new(Mutex::new(None));
    let handler = Handler { pinned: pinned.map(str::to_owned), seen: seen.clone() };
    let handshake =
        tokio::time::timeout(timeout, client::connect_stream(Arc::new(config), tcp, handler)).await;
    let fingerprint = || seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let mut handle = match handshake {
        Err(_) => return Err(Error::Timeout),
        Ok(Ok(h)) => h,
        Ok(Err(_)) => {
            return Err(match (pinned, fingerprint()) {
                (Some(p), Some(seen)) if p != seen => Error::HostKey,
                _ => Error::Connect("handshake"),
            });
        }
    };
    let fingerprint = fingerprint().ok_or(Error::Connect("no host key"))?;
    let user = ep.user.clone();
    let result = match auth {
        Auth::Password(pw) => {
            timed(timeout, handle.authenticate_password(user, pw.as_str()), |_| {
                Error::Connect("authentication")
            })
            .await?
        }
        Auth::Key(key) => {
            timed(
                timeout,
                handle.authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.clone(), None)),
                |_| Error::Connect("authentication"),
            )
            .await?
        }
    };
    if !result.success() {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(Error::Auth);
    }
    Ok(Session { handle, fingerprint, timeout })
}

impl Session {
    /// Runs `command`, optionally feeding `stdin` and closing it. Returns the exit status (if
    /// the server sent one) and the first [`EXEC_CAP`] bytes of standard output and error.
    async fn exec(
        &self,
        command: &str,
        stdin: Option<&[u8]>,
    ) -> Result<(Option<u32>, String), Error> {
        let mut channel =
            timed(self.timeout, self.handle.channel_open_session(), |_| Error::Connect("channel"))
                .await?;
        timed(self.timeout, channel.exec(true, command), |_| Error::Remote("exec")).await?;
        if let Some(input) = stdin {
            timed(self.timeout, channel.data(input), |_| Error::Remote("stdin")).await?;
        }
        let _ = channel.eof().await;
        let mut out = Vec::new();
        let mut status = None;
        let collect = async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }
                        if out.len() < EXEC_CAP =>
                    {
                        out.extend_from_slice(&data);
                    }
                    ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        };
        let finished = tokio::time::timeout(self.timeout, collect).await.is_ok();
        let _ = channel.close().await;
        if !finished {
            return Err(Error::Timeout);
        }
        out.truncate(EXEC_CAP);
        Ok((status, String::from_utf8_lossy(&out).into_owned()))
    }

    /// Appends `line` to `<dir>/.ssh/authorized_keys` over SFTP (directory 0700, file 0600):
    /// the fallback for hosts without `install-ssh-key` (plain sshd in tests).
    async fn append_authorized_key(&self, dir: &str, line: &str) -> Result<(), Error> {
        let sftp = self.open_sftp().await?;
        let base = dir.trim_end_matches('/');
        let ssh_dir =
            if base.is_empty() || base == "." { ".ssh".to_owned() } else { format!("{base}/.ssh") };
        let file = format!("{ssh_dir}/authorized_keys");
        let dir_attrs = FileAttributes { permissions: Some(0o700), ..FileAttributes::empty() };
        match tokio::time::timeout(self.timeout, sftp.stat(ssh_dir.as_str())).await {
            Err(_) => return Err(Error::Timeout),
            Ok(Ok(a)) if a.attrs.is_dir() => {}
            Ok(Ok(_)) => return Err(Error::Remote(".ssh is not a directory")),
            Ok(Err(_)) => {
                timed(self.timeout, sftp.mkdir(ssh_dir.as_str(), dir_attrs), |_| {
                    Error::Remote("mkdir .ssh")
                })
                .await?;
            }
        }
        let size = match tokio::time::timeout(self.timeout, sftp.stat(file.as_str())).await {
            Err(_) => return Err(Error::Timeout),
            Ok(Ok(a)) => a.attrs.size.unwrap_or(0),
            Ok(Err(russh_sftp::client::error::Error::Status(s)))
                if s.status_code == StatusCode::NoSuchFile =>
            {
                0
            }
            Ok(Err(_)) => return Err(Error::Remote("stat authorized_keys")),
        };
        let file_attrs = FileAttributes { permissions: Some(0o600), ..FileAttributes::empty() };
        let handle = timed(
            self.timeout,
            sftp.open(file.as_str(), OpenFlags::CREATE | OpenFlags::WRITE, file_attrs),
            |_| Error::Remote("open authorized_keys"),
        )
        .await?
        .handle;
        let text = format!("{}\n", line.trim());
        let written =
            timed(self.timeout, sftp.write(handle.clone(), size, text.into_bytes()), |_| {
                Error::Remote("write authorized_keys")
            })
            .await;
        let _ = tokio::time::timeout(self.timeout, sftp.close(handle)).await;
        let _ = sftp.close_session();
        written.map(drop)
    }

    /// An initialised SFTP session on a new channel.
    async fn open_sftp(&self) -> Result<RawSftpSession, Error> {
        let channel =
            timed(self.timeout, self.handle.channel_open_session(), |_| Error::Connect("channel"))
                .await?;
        timed(self.timeout, channel.request_subsystem(true, "sftp"), |_| Error::Remote("sftp"))
            .await?;
        let sftp = RawSftpSession::new_with_config(
            channel.into_stream(),
            russh_sftp::client::Config {
                request_timeout_secs: self.timeout.as_secs().max(1),
                ..Default::default()
            },
        );
        timed(self.timeout, sftp.init(), |_| Error::Remote("sftp init")).await?;
        Ok(sftp)
    }

    /// For each of `paths` (relative to `dir`): whether it exists and is a directory.
    async fn dirs_exist(&self, dir: &str, paths: &[&str]) -> Result<Vec<bool>, Error> {
        let sftp = self.open_sftp().await?;
        let mut found = Vec::with_capacity(paths.len());
        for path in paths {
            let full = join(dir, path);
            let exists = match tokio::time::timeout(self.timeout, sftp.stat(full.as_str())).await {
                Err(_) => {
                    let _ = sftp.close_session();
                    return Err(Error::Timeout);
                }
                Ok(Ok(a)) => a.attrs.is_dir(),
                Ok(Err(russh_sftp::client::error::Error::Status(s)))
                    if s.status_code == StatusCode::NoSuchFile =>
                {
                    false
                }
                Ok(Err(_)) => {
                    let _ = sftp.close_session();
                    return Err(Error::Remote("stat"));
                }
            };
            found.push(exists);
        }
        let _ = sftp.close_session();
        Ok(found)
    }

    /// `install-ssh-key` with `public_line` on stdin, or the SFTP append where that command
    /// does not exist.
    async fn install(&self, login_dir: &str, public_line: &str) -> Result<(), Error> {
        let line = format!("{}\n", public_line.trim());
        match self.exec("install-ssh-key", Some(line.as_bytes())).await {
            Ok((Some(0), _)) => Ok(()),
            Ok((status, output)) if command_missing(status, &output) => {
                self.append_authorized_key(login_dir, public_line).await
            }
            Ok(_) => Err(Error::Remote("install-ssh-key failed")),
            Err(e) => Err(e),
        }
    }

    async fn close(self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.handle.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
    }
}

/// `dir/path`, or `path` alone when `dir` is the login directory (`""` or `.`).
fn join(dir: &str, path: &str) -> String {
    let base = dir.trim_end_matches('/');
    if base.is_empty() || base == "." { path.to_owned() } else { format!("{base}/{path}") }
}

/// Whether the output of `install-ssh-key` says the command does not exist.
fn command_missing(status: Option<u32>, output: &str) -> bool {
    matches!(status, Some(8 | 127)) || output.to_ascii_lowercase().contains("command not found")
}

/// Installs `public_line` for the sub-account: `install-ssh-key` with the key on stdin (Storage
/// Box), or, where that command does not exist, an append to `<login_dir>/.ssh/authorized_keys`
/// over SFTP. Accepts the host key on first use and returns its fingerprint; the caller pins it.
/// Finally checks that the key itself now logs in.
///
/// # Errors
///
/// [`Error`], classified.
pub async fn install_key(
    ep: &Endpoint,
    auth: &Auth,
    public_line: &str,
    key: Arc<PrivateKey>,
    login_dir: &str,
    timeout: Duration,
) -> Result<String, Error> {
    let session = open(ep, None, auth, timeout).await?;
    let fingerprint = session.fingerprint.clone();
    let result = session.install(login_dir, public_line).await;
    session.close().await;
    result?;
    // The key must work on its own before the slot counts as ready.
    open(ep, Some(&fingerprint), &Auth::Key(key), timeout).await?.close().await;
    Ok(fingerprint)
}

/// What [`adopt_install`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adoption {
    /// The key is installed and logs in; the host key fingerprint to pin and, per checked path,
    /// whether that directory exists.
    Installed {
        /// `SHA256:…` of the host key.
        fingerprint: String,
        /// One entry per checked path.
        found: Vec<bool>,
    },
    /// `proceed` said no after the check: nothing was installed.
    Refused {
        /// One entry per checked path.
        found: Vec<bool>,
    },
}

/// Adopting an existing sub-account: logs in with `auth` (host key on first use), checks which
/// of `paths` (relative to `login_dir`) exist as directories, asks `proceed` with that, and only
/// then installs `public_line` like [`install_key`] and checks that `key` logs in. A refusal
/// leaves the sub-account untouched (apart from the password the caller already reset).
///
/// # Errors
///
/// [`Error`], classified.
#[allow(clippy::too_many_arguments)]
pub async fn adopt_install(
    ep: &Endpoint,
    auth: &Auth,
    public_line: &str,
    key: Arc<PrivateKey>,
    login_dir: &str,
    paths: &[&str],
    proceed: impl FnOnce(&[bool]) -> bool,
    timeout: Duration,
) -> Result<Adoption, Error> {
    let session = open(ep, None, auth, timeout).await?;
    let fingerprint = session.fingerprint.clone();
    let found = match session.dirs_exist(login_dir, paths).await {
        Ok(f) => f,
        Err(e) => {
            session.close().await;
            return Err(e);
        }
    };
    if !proceed(&found) {
        session.close().await;
        return Ok(Adoption::Refused { found });
    }
    let result = session.install(login_dir, public_line).await;
    session.close().await;
    result?;
    open(ep, Some(&fingerprint), &Auth::Key(key), timeout).await?.close().await;
    Ok(Adoption::Installed { fingerprint, found })
}

/// Measures the slot: `<du_command> <path>` with the slot key against the pinned host key.
/// Returns bytes (`du` prints KiB).
///
/// # Errors
///
/// [`Error`], classified; a non-zero exit status or unparsable output is an error.
pub async fn measure(
    ep: &Endpoint,
    pinned: &str,
    key: Arc<PrivateKey>,
    du_command: &str,
    path: &str,
    timeout: Duration,
) -> Result<u64, Error> {
    let session = open(ep, Some(pinned), &Auth::Key(key), timeout).await?;
    let result = session.exec(&format!("{} {path}", du_command.trim()), None).await;
    session.close().await;
    let (status, output) = result?;
    if status != Some(0) {
        return Err(Error::Remote("du failed"));
    }
    parse_du(&output).ok_or(Error::Parse)
}

/// How many SFTP removes of one directory run at once.
const REMOVE_PARALLEL: usize = 16;

/// What [`remove_data`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    /// Files, symlinks and other non-directories.
    pub files: u64,
    /// Directories.
    pub dirs: u64,
}

/// Whether an SFTP error says the path does not exist.
fn no_such_file(e: &russh_sftp::client::error::Error) -> bool {
    matches!(e, russh_sftp::client::error::Error::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

/// A remote failure, classified without paths.
fn sftp_failure(e: &russh_sftp::client::error::Error, step: &'static str) -> Error {
    match e {
        russh_sftp::client::error::Error::Status(s)
            if s.status_code == StatusCode::PermissionDenied =>
        {
            Error::Remote("permission denied")
        }
        russh_sftp::client::error::Error::Timeout => Error::Timeout,
        _ => Error::Remote(step),
    }
}

/// The entries of `dir` as `(name, is_dir)` (symlinks and other types count as files, so they
/// are removed, never followed), or `None` when `dir` does not exist.
async fn list_dir(
    sftp: &RawSftpSession,
    dir: &str,
    timeout: Duration,
) -> Result<Option<Vec<(String, bool)>>, Error> {
    let handle = match tokio::time::timeout(timeout, sftp.opendir(dir)).await {
        Err(_) => return Err(Error::Timeout),
        Ok(Err(e)) if no_such_file(&e) => return Ok(None),
        Ok(Err(e)) => return Err(sftp_failure(&e, "opendir")),
        Ok(Ok(h)) => h.handle,
    };
    // (name, is_dir if the listing says)
    let mut listed: Vec<(String, Option<bool>)> = Vec::new();
    let result = loop {
        match tokio::time::timeout(timeout, sftp.readdir(handle.clone())).await {
            Err(_) => break Err(Error::Timeout),
            Ok(Ok(name)) => {
                listed.extend(
                    name.files.into_iter().filter(|f| f.filename != "." && f.filename != "..").map(
                        |f| {
                            let kind = f
                                .attrs
                                .permissions
                                .is_some()
                                .then(|| f.attrs.is_dir() && !f.attrs.is_symlink());
                            (f.filename, kind)
                        },
                    ),
                );
            }
            Ok(Err(russh_sftp::client::error::Error::Status(s)))
                if s.status_code == StatusCode::Eof =>
            {
                break Ok(());
            }
            Ok(Err(e)) => break Err(sftp_failure(&e, "readdir")),
        }
    };
    let _ = tokio::time::timeout(timeout, sftp.close(handle)).await;
    result?;
    let mut out = Vec::with_capacity(listed.len());
    for (name, kind) in listed {
        let is_dir = match kind {
            Some(k) => k,
            // No type in the listing: ask (lstat never follows a symlink).
            None => match tokio::time::timeout(timeout, sftp.lstat(join(dir, &name))).await {
                Err(_) => return Err(Error::Timeout),
                Ok(Ok(a)) => a.attrs.is_dir() && !a.attrs.is_symlink(),
                Ok(Err(e)) if no_such_file(&e) => continue,
                Ok(Err(e)) => return Err(sftp_failure(&e, "lstat")),
            },
        };
        out.push((name, is_dir));
    }
    Ok(Some(out))
}

/// Deletes the tree at `root` (post-order, files of one directory in parallel). With
/// `remove_root` false only its entries go, except the top-level names in `keep`. A missing
/// `root` (or an entry that vanished meanwhile) is not an error.
async fn remove_tree(
    sftp: &RawSftpSession,
    root: &str,
    remove_root: bool,
    keep: &[&str],
    timeout: Duration,
) -> Result<Removed, Error> {
    use futures_util::stream::{self, StreamExt, TryStreamExt};
    let mut removed = Removed::default();
    // A path that is not a directory: just remove it.
    if remove_root {
        match tokio::time::timeout(timeout, sftp.lstat(root)).await {
            Err(_) => return Err(Error::Timeout),
            Ok(Err(e)) if no_such_file(&e) => return Ok(removed),
            Ok(Err(e)) => return Err(sftp_failure(&e, "lstat")),
            Ok(Ok(a)) if !a.attrs.is_dir() || a.attrs.is_symlink() => {
                return match tokio::time::timeout(timeout, sftp.remove(root)).await {
                    Err(_) => Err(Error::Timeout),
                    Ok(Err(e)) if no_such_file(&e) => Ok(removed),
                    Ok(Err(e)) => Err(sftp_failure(&e, "remove")),
                    Ok(Ok(_)) => {
                        removed.files += 1;
                        Ok(removed)
                    }
                };
            }
            Ok(Ok(_)) => {}
        }
    }
    // (directory, its entries are gone already)
    let mut stack: Vec<(String, bool)> = vec![(root.to_owned(), false)];
    while let Some((dir, emptied)) = stack.pop() {
        let top = dir == root;
        if emptied {
            if top && !remove_root {
                continue;
            }
            match tokio::time::timeout(timeout, sftp.rmdir(dir.as_str())).await {
                Err(_) => return Err(Error::Timeout),
                Ok(Err(e)) if no_such_file(&e) => {}
                Ok(Err(e)) => return Err(sftp_failure(&e, "rmdir")),
                Ok(Ok(_)) => removed.dirs += 1,
            }
            continue;
        }
        let Some(entries) = list_dir(sftp, &dir, timeout).await? else { continue };
        stack.push((dir.clone(), true));
        let mut files = Vec::new();
        for (name, is_dir) in entries {
            if top && keep.contains(&name.as_str()) {
                continue;
            }
            let path = join(&dir, &name);
            if is_dir {
                stack.push((path, false));
            } else {
                files.push(path);
            }
        }
        let n = stream::iter(files)
            .map(|path| async move {
                match tokio::time::timeout(timeout, sftp.remove(path)).await {
                    Err(_) => Err(Error::Timeout),
                    Ok(Err(e)) if no_such_file(&e) => Ok(0u64),
                    Ok(Err(e)) => Err(sftp_failure(&e, "remove")),
                    Ok(Ok(_)) => Ok(1),
                }
            })
            .buffer_unordered(REMOVE_PARALLEL)
            .try_fold(0u64, |acc, n| async move { Ok(acc + n) })
            .await?;
        removed.files += n;
    }
    Ok(removed)
}

/// Deletes a slot's data over SFTP with the slot key against the pinned host key: `path` `.`
/// deletes every entry of `dir` (the slot's login directory) except the top-level names in
/// `keep`; any other `path` (relative to `dir`) deletes that file or directory tree. Missing
/// paths are not an error, so a retry after an interruption just continues.
///
/// # Errors
///
/// [`Error`], classified (a read-only sub-account answers "permission denied").
pub async fn remove_data(
    ep: &Endpoint,
    pinned: &str,
    key: Arc<PrivateKey>,
    dir: &str,
    path: &str,
    keep: &[&str],
    timeout: Duration,
) -> Result<Removed, Error> {
    let session = open(ep, Some(pinned), &Auth::Key(key), timeout).await?;
    let sftp = match session.open_sftp().await {
        Ok(s) => s,
        Err(e) => {
            session.close().await;
            return Err(e);
        }
    };
    let result = if path == "." {
        let base = if dir.trim_end_matches('/').is_empty() { "." } else { dir };
        remove_tree(&sftp, base, false, keep, timeout).await
    } else {
        remove_tree(&sftp, &join(dir, path), true, &[], timeout).await
    };
    let _ = sftp.close_session();
    session.close().await;
    result
}

/// `<KiB>\t<path>` (first line) → bytes.
#[must_use]
pub fn parse_du(output: &str) -> Option<u64> {
    let first = output.lines().find(|l| !l.trim().is_empty())?;
    let number = first.split_whitespace().next()?;
    number.parse::<u64>().ok()?.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn du_output_is_kib() {
        assert_eq!(parse_du("12\t.\n"), Some(12 * 1024));
        assert_eq!(parse_du("\n0\t/home/x\n"), Some(0));
        assert_eq!(parse_du("4096 ."), Some(4 << 20));
        assert_eq!(parse_du("du: cannot access"), None);
        assert_eq!(parse_du(""), None);
    }

    #[test]
    fn missing_install_command_is_recognised() {
        assert!(command_missing(Some(127), ""));
        assert!(command_missing(Some(8), ""));
        assert!(command_missing(Some(1), "Command not found\n"));
        assert!(!command_missing(Some(1), "Permission denied"));
        assert!(!command_missing(Some(0), ""));
    }
}
