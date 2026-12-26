// SPDX-License-Identifier: Apache-2.0
//! Account set-up: learning the server's host key before trusting it, and installing the
//! device's public key with the account password once.
//!
//! # Key installation on a Hetzner Storage Box
//!
//! Hetzner documents three ways (docs.hetzner.com, "Storage Box: SSH keys"): the box's own
//! `install-ssh-key` command over SSH (ports 22 and 23; it appends the key in both the OpenSSH
//! and the RFC 4716 format and keeps existing keys), `ssh-copy-id -s` (port 23, OpenSSH format,
//! over SFTP) and a manual upload of `.ssh/authorized_keys` (which overwrites existing keys).
//! [`install_public_key`] runs `install-ssh-key` with the key on standard input and, if the
//! server does not know that command (any other SSH server, or a box whose shell lacks it),
//! appends the key to `.ssh/authorized_keys` over SFTP itself — keeping existing lines, never
//! overwriting them, replacing the file atomically when the server supports
//! `posix-rename@openssh.com`.
//!
//! The password is used for this one connection and dropped when the call returns; it is never
//! stored and never logged.

use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::client::{self, Handle};
use russh::keys::PrivateKeyWithHashAlg;
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use zeroize::Zeroizing;

use super::config::{HostKeyPolicy, SftpConfig, SftpKey};
use super::conn::{ClientHandler, HostKeys, ssh_config};
use super::errors::{is_eof, map_sftp, map_ssh};
use crate::error::{StoreError, StoreResult};

/// How long the `install-ssh-key` command may take.
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);
/// `authorized_keys` files larger than this are not edited.
const AUTHORIZED_KEYS_MAX: usize = 256 * 1024;

/// Which step of [`probe_host_key`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeStage {
    /// Name resolution or TCP connection ("host found").
    Connect,
    /// SSH handshake ("SSH").
    Handshake,
}

/// What [`probe_host_key`] learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProbe {
    /// SHA-256 fingerprint of the host key (`SHA256:…`), for the user to confirm.
    pub fingerprint: String,
    /// Time to the TCP connection.
    pub connect_time: Duration,
    /// Time of the SSH handshake after it.
    pub handshake_time: Duration,
}

/// How the account is authenticated for the key installation.
#[derive(Clone)]
pub enum KeyInstallAuth {
    /// The account password (Storage Box), used once.
    Password(Zeroizing<String>),
    /// A key that already works (tests, re-installation).
    Key(SftpKey),
}

impl std::fmt::Debug for KeyInstallAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::Key(k) => write!(f, "Key({k:?})"),
        }
    }
}

/// How the key ended up installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyInstallMethod {
    /// The server's `install-ssh-key` command (Storage Box).
    InstallCommand,
    /// Appended to `.ssh/authorized_keys` over SFTP.
    SftpAppend,
    /// The key was already in `.ssh/authorized_keys`.
    AlreadyPresent,
}

async fn tcp(cfg: &SftpConfig) -> StoreResult<tokio::net::TcpStream> {
    let stream = tokio::time::timeout(
        cfg.connect_timeout,
        tokio::net::TcpStream::connect((cfg.host.as_str(), cfg.port)),
    )
    .await
    .map_err(|_| StoreError::Timeout)?
    .map_err(|e| StoreError::ConnectionLost(format!("tcp connect: {e}")))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn handshake(
    cfg: &SftpConfig,
    stream: tokio::net::TcpStream,
    host_keys: &Arc<HostKeys>,
) -> StoreResult<Handle<ClientHandler>> {
    let handler = ClientHandler { host_keys: Arc::clone(host_keys) };
    match tokio::time::timeout(
        cfg.connect_timeout,
        client::connect_stream(ssh_config(cfg), stream, handler),
    )
    .await
    {
        Err(_) => Err(StoreError::Timeout),
        Ok(Ok(h)) => Ok(h),
        Ok(Err(e)) => Err(host_keys.take_mismatch().unwrap_or_else(|| map_ssh(&e))),
    }
}

/// Connects to `cfg.host:cfg.port`, completes the SSH handshake without authenticating and
/// returns the server's host-key fingerprint (trust on first use: show it to the user, then
/// pin it with [`HostKeyPolicy::Pinned`]). With a pinned policy a different key is
/// [`StoreError::HostKeyMismatch`].
///
/// # Errors
///
/// The failing [`ProbeStage`] and its error.
pub async fn probe_host_key(cfg: &SftpConfig) -> Result<HostProbe, (ProbeStage, StoreError)> {
    let started = Instant::now();
    let stream = tcp(cfg).await.map_err(|e| (ProbeStage::Connect, e))?;
    let connect_time = started.elapsed();
    let host_keys = Arc::new(HostKeys::new(cfg.host_key.clone()));
    let handle =
        handshake(cfg, stream, &host_keys).await.map_err(|e| (ProbeStage::Handshake, e))?;
    let handshake_time = started.elapsed().saturating_sub(connect_time);
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    let fingerprint = host_keys
        .observed()
        .ok_or((ProbeStage::Handshake, StoreError::Backend("no host key observed".into())))?;
    Ok(HostProbe { fingerprint, connect_time, handshake_time })
}

/// Installs `public_key` (one `authorized_keys` line, e.g. from
/// [`SftpKey::public_key_openssh`]) for `cfg.user`, authenticating with `auth`. `home` is the
/// directory holding `.ssh/` — `""` for the login directory (Storage Box), an absolute path
/// for test servers. The host key must be pinned (probe it first).
///
/// # Errors
///
/// [`StoreError::InvalidArgument`] for an unpinned host key or a malformed key line,
/// [`StoreError::AuthFailed`] for a wrong password, connection and host-key errors, and
/// [`StoreError::Backend`] when the server refused the key.
pub async fn install_public_key(
    cfg: &SftpConfig,
    auth: KeyInstallAuth,
    public_key: &str,
    home: &str,
) -> StoreResult<KeyInstallMethod> {
    if !matches!(cfg.host_key, HostKeyPolicy::Pinned(_)) {
        return Err(StoreError::InvalidArgument(
            "pin the host key before sending a password".into(),
        ));
    }
    let line = public_key.trim();
    let mut fields = line.split_whitespace();
    let (Some(kind), Some(body)) = (fields.next(), fields.next()) else {
        return Err(StoreError::InvalidArgument("not an authorized_keys line".into()));
    };
    if !kind.starts_with("ssh-") || line.contains('\n') || line.len() > 8192 {
        return Err(StoreError::InvalidArgument("not an authorized_keys line".into()));
    }
    let host_keys = Arc::new(HostKeys::new(cfg.host_key.clone()));
    let stream = tcp(cfg).await?;
    let mut handle = handshake(cfg, stream, &host_keys).await?;
    let result = async {
        authenticate(cfg, &mut handle, auth).await?;
        match run_install_command(&handle, line).await? {
            Some(method) => Ok(method),
            None => append_over_sftp(cfg, &handle, home, kind, body, line).await,
        }
    }
    .await;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    result
}

/// Removes the key of `public_key` (one `authorized_keys` line; only its type and key body are
/// compared) from `.ssh/authorized_keys` of `cfg.user` over SFTP, authenticating with `auth`:
/// every OpenSSH line with that key and every RFC 4716 block with it (a Storage Box's
/// `install-ssh-key` writes both). Other lines are kept byte for byte; the file is replaced
/// atomically when the server supports `posix-rename@openssh.com`. `home` as
/// [`install_public_key`]. Returns whether anything was removed (a missing file or key: `false`,
/// nothing written).
///
/// `comment` is the first word of the comment the key was installed with. A key that is there
/// under another comment belongs to somebody else and stays, whoever named it here.
///
/// # Errors
///
/// [`StoreError::InvalidArgument`] for an unpinned host key, a malformed key line, a file larger
/// than 256 KiB or a key with another comment, [`StoreError::AuthFailed`], connection, host-key and SFTP errors.
pub async fn remove_public_key(
    cfg: &SftpConfig,
    auth: KeyInstallAuth,
    public_key: &str,
    comment: &str,
    home: &str,
) -> StoreResult<bool> {
    if !matches!(cfg.host_key, HostKeyPolicy::Pinned(_)) {
        return Err(StoreError::InvalidArgument("pin the host key before signing in".into()));
    }
    let mut fields = public_key.split_whitespace();
    let (Some(kind), Some(body)) = (fields.next(), fields.next()) else {
        return Err(StoreError::InvalidArgument("not an authorized_keys line".into()));
    };
    if !kind.starts_with("ssh-") || public_key.contains('\n') || public_key.len() > 8192 {
        return Err(StoreError::InvalidArgument("not an authorized_keys line".into()));
    }
    let host_keys = Arc::new(HostKeys::new(cfg.host_key.clone()));
    let stream = tcp(cfg).await?;
    let mut handle = handshake(cfg, stream, &host_keys).await?;
    let result = async {
        authenticate(cfg, &mut handle, auth).await?;
        let to = cfg.request_timeout;
        let channel = handle.channel_open_session().await.map_err(|e| map_ssh(&e))?;
        channel.request_subsystem(true, "sftp").await.map_err(|e| map_ssh(&e))?;
        let raw = RawSftpSession::new(channel.into_stream());
        let version = tokio::time::timeout(to, raw.init())
            .await
            .map_err(|_| StoreError::Timeout)?
            .map_err(map_sftp)?;
        let posix_rename = version.extensions.contains_key("posix-rename@openssh.com");
        let file = join(home, ".ssh/authorized_keys");
        let temp = join(home, ".ssh/authorized_keys.tdrive-tmp");
        let existing = read_all(&raw, &file).await?;
        let out = match without_key(&existing, kind, body, comment) {
            Removal::Absent => return Ok(false),
            Removal::Foreign => {
                return Err(StoreError::InvalidArgument(
                    "the key in authorized_keys has another comment; it stays".into(),
                ));
            }
            Removal::Without(out) => out,
        };
        replace_file(&raw, &temp, &file, &out, posix_rename).await?;
        Ok(true)
    }
    .await;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    result
}

/// What [`without_key`] found.
#[derive(Debug, PartialEq, Eq)]
enum Removal {
    /// The key is not there.
    Absent,
    /// The key is there, but not as the one with the given comment.
    Foreign,
    /// The content without the key.
    Without(Vec<u8>),
}

/// `authorized_keys` content without the key `kind` + `body`: OpenSSH lines that carry it (after
/// any options) and RFC 4716 blocks whose key is it. A line or block must name `comment`, and no
/// line may name another one. (Converting a key to RFC 4716 can lose the comment, so a block alone
/// decides nothing when a line is there.)
fn without_key(existing: &[u8], kind: &str, body: &str, comment: &str) -> Removal {
    const BEGIN: &str = "---- BEGIN SSH2 PUBLIC KEY ----";
    const END: &str = "---- END SSH2 PUBLIC KEY ----";
    let lines: Vec<&[u8]> = existing.split_inclusive(|b| *b == b'\n').collect();
    let text = |l: &[u8]| String::from_utf8_lossy(l).trim().to_owned();
    let mut out = Vec::with_capacity(existing.len());
    let (mut removed, mut ours, mut foreign) = (false, false, false);
    let mut i = 0;
    while i < lines.len() {
        let line = text(lines[i]);
        if line == BEGIN {
            // An RFC 4716 block: headers ("Tag: value", continued with a trailing "\"), then
            // the key's base64 over several lines.
            let Some(end) = (i + 1..lines.len()).find(|j| text(lines[*j]) == END) else {
                out.extend(lines[i..].iter().flat_map(|l| l.iter().copied()));
                break;
            };
            let mut key = String::new();
            let mut headers = String::new();
            let mut continued = false;
            for l in &lines[i + 1..end] {
                let l = text(l);
                if continued || l.contains(':') {
                    continued = l.ends_with('\\');
                    headers.push_str(&l);
                } else {
                    key.push_str(&l);
                }
            }
            if key == body {
                removed = true;
                ours |= headers.contains(comment);
            } else {
                out.extend(lines[i..=end].iter().flat_map(|l| l.iter().copied()));
            }
            i = end + 1;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let at = fields.windows(2).position(|w| w[0] == kind && w[1] == body);
        if let Some(at) = at.filter(|_| !line.starts_with('#')) {
            removed = true;
            let named = fields.get(at + 2) == Some(&comment);
            ours |= named;
            foreign |= !named;
        } else {
            out.extend_from_slice(lines[i]);
        }
        i += 1;
    }
    match (removed, ours && !foreign) {
        (false, _) => Removal::Absent,
        (true, false) => Removal::Foreign,
        (true, true) => Removal::Without(out),
    }
}

async fn authenticate(
    cfg: &SftpConfig,
    handle: &mut Handle<ClientHandler>,
    auth: KeyInstallAuth,
) -> StoreResult<()> {
    let to = cfg.connect_timeout;
    let result = match auth {
        KeyInstallAuth::Password(password) => {
            // russh takes the password by value; the copy lives only for this call.
            tokio::time::timeout(
                to,
                handle.authenticate_password(cfg.user.clone(), password.as_str()),
            )
            .await
        }
        KeyInstallAuth::Key(key) => {
            tokio::time::timeout(
                to,
                handle.authenticate_publickey(
                    cfg.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::clone(&key.0), None),
                ),
            )
            .await
        }
    };
    let auth = result.map_err(|_| StoreError::Timeout)?.map_err(|e| map_ssh(&e))?;
    if auth.success() { Ok(()) } else { Err(StoreError::AuthFailed) }
}

/// Runs `install-ssh-key`; `None` if the server does not have the command.
async fn run_install_command(
    handle: &Handle<ClientHandler>,
    line: &str,
) -> StoreResult<Option<KeyInstallMethod>> {
    let mut channel = tokio::time::timeout(EXEC_TIMEOUT, handle.channel_open_session())
        .await
        .map_err(|_| StoreError::Timeout)?
        .map_err(|e| map_ssh(&e))?;
    channel.exec(true, "install-ssh-key").await.map_err(|e| map_ssh(&e))?;
    let input = format!("{line}\n");
    let _ = channel.data(input.as_bytes()).await;
    let _ = channel.eof().await;
    let mut status = None;
    let mut output = Vec::new();
    let collect = async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }
                    if output.len() < 4096 =>
                {
                    output.extend_from_slice(&data);
                }
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Failure | ChannelMsg::Close => break,
                _ => {}
            }
        }
    };
    if tokio::time::timeout(EXEC_TIMEOUT, collect).await.is_err() {
        return Err(StoreError::Timeout);
    }
    let _ = channel.close().await;
    let text = String::from_utf8_lossy(&output).to_ascii_lowercase();
    match status {
        Some(0) => Ok(Some(KeyInstallMethod::InstallCommand)),
        // 127: shell "command not found"; 8: the Storage Box's restricted shell for an unknown
        // command; no status at all: exec refused.
        Some(127 | 8) | None => Ok(None),
        Some(_) if text.contains("not found") || text.contains("unknown command") => Ok(None),
        Some(code) => {
            Err(StoreError::Backend(format!("install-ssh-key exited with status {code}")))
        }
    }
}

fn join(home: &str, rest: &str) -> String {
    let home = home.trim_end_matches('/');
    if home.is_empty() { rest.to_owned() } else { format!("{home}/{rest}") }
}

async fn append_over_sftp(
    cfg: &SftpConfig,
    handle: &Handle<ClientHandler>,
    home: &str,
    kind: &str,
    body: &str,
    line: &str,
) -> StoreResult<KeyInstallMethod> {
    let to = cfg.request_timeout;
    let channel = handle.channel_open_session().await.map_err(|e| map_ssh(&e))?;
    channel.request_subsystem(true, "sftp").await.map_err(|e| map_ssh(&e))?;
    let raw = RawSftpSession::new(channel.into_stream());
    let version = tokio::time::timeout(to, raw.init())
        .await
        .map_err(|_| StoreError::Timeout)?
        .map_err(map_sftp)?;
    let posix_rename = version.extensions.contains_key("posix-rename@openssh.com");
    let dir = join(home, ".ssh");
    let file = join(home, ".ssh/authorized_keys");
    let temp = join(home, ".ssh/authorized_keys.tdrive-tmp");
    if raw.stat(dir.as_str()).await.is_err() {
        let attrs = FileAttributes { permissions: Some(0o700), ..FileAttributes::empty() };
        raw.mkdir(dir.as_str(), attrs).await.map_err(map_sftp)?;
    }
    let existing = read_all(&raw, &file).await?;
    let text = String::from_utf8_lossy(&existing).into_owned();
    if text.lines().any(|l| {
        let mut f = l.split_whitespace();
        f.next() == Some(kind) && f.next() == Some(body)
    }) {
        return Ok(KeyInstallMethod::AlreadyPresent);
    }
    let mut out = existing;
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(line.as_bytes());
    out.push(b'\n');
    replace_file(&raw, &temp, &file, &out, posix_rename).await?;
    Ok(KeyInstallMethod::SftpAppend)
}

/// Writes `out` to `temp` (mode 0600) and moves it over `file`.
async fn replace_file(
    raw: &RawSftpSession,
    temp: &str,
    file: &str,
    out: &[u8],
    posix_rename: bool,
) -> StoreResult<()> {
    let attrs = FileAttributes { permissions: Some(0o600), ..FileAttributes::empty() };
    let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
    let h = raw.open(temp, flags, attrs).await.map_err(map_sftp)?;
    for (i, chunk) in out.chunks(32 * 1024).enumerate() {
        if let Err(e) = raw.write(&h.handle, (i * 32 * 1024) as u64, chunk.to_vec()).await {
            let _ = raw.close(&h.handle).await;
            let _ = raw.remove(temp).await;
            return Err(map_sftp(e));
        }
    }
    raw.close(&h.handle).await.map_err(map_sftp)?;
    let perms = FileAttributes { permissions: Some(0o600), ..FileAttributes::empty() };
    let _ = raw.setstat(temp, perms).await;
    let renamed = if posix_rename {
        raw.posix_rename(temp, file).await.map(drop)
    } else {
        let _ = raw.remove(file).await;
        raw.rename(temp, file).await.map(drop)
    };
    if let Err(e) = renamed {
        let _ = raw.remove(temp).await;
        return Err(map_sftp(e));
    }
    Ok(())
}

async fn read_all(raw: &RawSftpSession, path: &str) -> StoreResult<Vec<u8>> {
    let Ok(h) = raw.open(path, OpenFlags::READ, FileAttributes::empty()).await else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let result = loop {
        match raw.read(&h.handle, out.len() as u64, 32 * 1024).await {
            Ok(d) if d.data.is_empty() => break Ok(()),
            Ok(d) => {
                out.extend_from_slice(&d.data);
                if out.len() > AUTHORIZED_KEYS_MAX {
                    break Err(StoreError::InvalidArgument("authorized_keys is too large".into()));
                }
            }
            Err(e) if is_eof(&e) => break Ok(()),
            Err(e) => break Err(map_sftp(e)),
        }
    };
    let _ = raw.close(&h.handle).await;
    result.map(|()| out)
}

#[cfg(test)]
mod tests {
    use super::{Removal, without_key as without};

    const NAME: &str = "tdrive-web-reader";

    fn without_key(existing: &[u8], kind: &str, body: &str) -> Option<Vec<u8>> {
        match without(existing, kind, body, NAME) {
            Removal::Absent => None,
            Removal::Without(out) => Some(out),
            Removal::Foreign => panic!("foreign"),
        }
    }

    const KIND: &str = "ssh-ed25519";
    const BODY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGd1aWRlLXRlc3Qta2V5LWJvZHktZm9yLXJlbW92YWw";

    #[test]
    fn removes_only_the_key_and_keeps_every_other_byte() {
        let file = format!(
            "ssh-ed25519 AAAAOTHER device-key\r\n\
             # a comment with {KIND} {BODY}\n\
             {KIND} {BODY} tdrive-web-reader app.example day-1\n\
             restrict,from=\"10.0.0.1\" {KIND} {BODY} tdrive-web-reader again\n\
             ---- BEGIN SSH2 PUBLIC KEY ----\n\
             Comment: \"tdrive-web-reader \\\n\
             app.example\"\n\
             {}\n\
             {}\n\
             ---- END SSH2 PUBLIC KEY ----\n\
             ---- BEGIN SSH2 PUBLIC KEY ----\n\
             Comment: \"device\"\n\
             AAAAOTHER\n\
             ---- END SSH2 PUBLIC KEY ----\n\
             ssh-rsa AAAARSA last-line-without-newline",
            &BODY[..30],
            &BODY[30..],
        );
        let out = String::from_utf8(without_key(file.as_bytes(), KIND, BODY).unwrap()).unwrap();
        assert_eq!(
            out,
            format!(
                "ssh-ed25519 AAAAOTHER device-key\r\n\
                 # a comment with {KIND} {BODY}\n\
                 ---- BEGIN SSH2 PUBLIC KEY ----\n\
                 Comment: \"device\"\n\
                 AAAAOTHER\n\
                 ---- END SSH2 PUBLIC KEY ----\n\
                 ssh-rsa AAAARSA last-line-without-newline"
            )
        );
    }

    #[test]
    fn a_key_with_another_comment_stays() {
        let ours = format!("{KIND} {BODY} {NAME} app.example day-1\n");
        for file in [
            format!("{KIND} {BODY} me@laptop\n"),
            format!("{KIND} {BODY}\n"),
            format!("{ours}{KIND} {BODY} me@laptop\n"),
            format!(
                "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"laptop\"\n{BODY}\n\
                 ---- END SSH2 PUBLIC KEY ----\n"
            ),
            // The key of another feature, whoever asks for it to be removed.
            format!("{KIND} {BODY} tdrive-gateway upload.example day-1\n"),
        ] {
            assert_eq!(without(file.as_bytes(), KIND, BODY, NAME), Removal::Foreign, "{file}");
        }
        // A converted block without the comment goes with its line.
        let block = format!(
            "{ours}---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"256-bit ED25519\"\n{BODY}\n\
             ---- END SSH2 PUBLIC KEY ----\n"
        );
        assert_eq!(without(block.as_bytes(), KIND, BODY, NAME), Removal::Without(Vec::new()));
    }

    #[test]
    fn nothing_to_remove_is_none() {
        assert!(without_key(b"", KIND, BODY).is_none());
        assert!(without_key(b"ssh-ed25519 AAAAOTHER x\n", KIND, BODY).is_none());
        // Another key type with the same body, a prefix of the body: kept.
        let similar = format!("ssh-rsa {BODY}\n{KIND} {}\n", &BODY[..40]);
        assert!(without_key(similar.as_bytes(), KIND, BODY).is_none());
        // An unterminated block is kept as it is.
        let open = format!("---- BEGIN SSH2 PUBLIC KEY ----\n{BODY}\n");
        assert!(without_key(open.as_bytes(), KIND, BODY).is_none());
    }
}
