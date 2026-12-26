// SPDX-License-Identifier: Apache-2.0
//! Throwaway local OpenSSH server for integration tests.
//!
//! The system
//! `sshd` runs in the foreground as the current, unprivileged user on
//! `127.0.0.1:<random port>` with a temporary host key, client key and config.
//! Nothing outside the temporary directory is created or changed; Remote
//! Login is not touched; no `sudo`.

use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::keys::{HashAlg, PublicKey};

use crate::sftp::{HostKeyPolicy, SftpConfig, SftpKey};

const SSHD: &str = "/usr/sbin/sshd";
const SFTP_SERVER_CANDIDATES: &[&str] = &[
    "/usr/libexec/sftp-server",
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
];

/// A running local `sshd`; stopped and deleted on drop.
#[derive(Debug)]
pub struct LocalSshd {
    dir: PathBuf,
    root: PathBuf,
    port: u16,
    user: String,
    child: Child,
    client_key: String,
    host_fingerprint: String,
}

impl LocalSshd {
    /// Starts a server. `Err` carries the reason it cannot run here; callers skip.
    ///
    /// # Errors
    ///
    /// A human-readable reason (no `sshd`, key generation failed, server did not come up).
    pub fn start() -> Result<Self, String> {
        Self::start_with(&[])
    }

    /// Like [`start`](Self::start), but the SFTP subsystem starts in [`root`](Self::root)
    /// (`sftp-server -d <root>`), so relative paths resolve below it as they do below a
    /// Storage Box account's login directory (the share-link reader's `shares_dir` is relative).
    ///
    /// # Errors
    ///
    /// As [`start`](Self::start).
    pub fn start_sftp_in_root() -> Result<Self, String> {
        Self::start_inner(&[], true)
    }

    /// Like [`start`](Self::start) with extra `sshd_config` lines (e.g. `MaxSessions 2`).
    ///
    /// # Errors
    ///
    /// See [`start`](Self::start).
    pub fn start_with(extra_config: &[&str]) -> Result<Self, String> {
        Self::start_inner(extra_config, false)
    }

    fn start_inner(extra_config: &[&str], sftp_in_root: bool) -> Result<Self, String> {
        if !Path::new(SSHD).exists() {
            return Err(format!("{SSHD} not found"));
        }
        let sftp_server = SFTP_SERVER_CANDIDATES
            .iter()
            .find(|p| Path::new(p).exists())
            .ok_or("no sftp-server binary found")?;
        let user = current_user().ok_or("cannot determine the current user")?;
        let dir = unique_temp_dir()?;
        let result = (|| {
            let root = dir.join("root");
            std::fs::create_dir_all(&root).map_err(|e| format!("mkdir: {e}"))?;
            keygen(&dir.join("host_ed25519"))?;
            keygen(&dir.join("client_ed25519"))?;
            std::fs::copy(dir.join("client_ed25519.pub"), dir.join("authorized_keys"))
                .map_err(|e| format!("authorized_keys: {e}"))?;
            let host_pub = std::fs::read_to_string(dir.join("host_ed25519.pub"))
                .map_err(|e| format!("host key: {e}"))?;
            let host_fingerprint = PublicKey::from_openssh(host_pub.trim())
                .map_err(|e| format!("host key: {e}"))?
                .fingerprint(HashAlg::Sha256)
                .to_string();
            let client_key = std::fs::read_to_string(dir.join("client_ed25519"))
                .map_err(|e| format!("client key: {e}"))?;
            let mut last = String::new();
            for _ in 0..5 {
                let port = free_port()?;
                let sftp = if sftp_in_root {
                    format!("{sftp_server} -d {}", root.display())
                } else {
                    (*sftp_server).to_owned()
                };
                write_config(&dir, port, &user, &sftp, extra_config)?;
                match spawn(&dir, port) {
                    Ok(child) => {
                        return Ok(Self {
                            dir: dir.clone(),
                            root: root.clone(),
                            port,
                            user: user.clone(),
                            child,
                            client_key,
                            host_fingerprint,
                        });
                    }
                    Err(e) => last = e,
                }
            }
            Err(format!("sshd did not start: {last}"))
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    /// Port on `127.0.0.1`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Socket address of the server.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// Local directory that tests use as the remote root (absolute path).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The client's private key (in memory).
    ///
    /// # Panics
    ///
    /// If the generated key cannot be parsed (never for keys from `ssh-keygen`).
    #[must_use]
    pub fn key(&self) -> SftpKey {
        SftpKey::from_openssh(&self.client_key, None).expect("generated key parses")
    }

    /// Fingerprint of the server's host key.
    #[must_use]
    pub fn host_fingerprint(&self) -> &str {
        &self.host_fingerprint
    }

    /// A configuration for this server, host key pinned, rooted at [`root`](Self::root)
    /// (or at a subdirectory `sub` of it).
    #[must_use]
    pub fn config(&self, sub: &str) -> SftpConfig {
        self.config_on_port(self.port, sub)
    }

    /// Same as [`config`](Self::config) but connecting to `port` (e.g. a [`FaultProxy`](super::FaultProxy)).
    #[must_use]
    pub fn config_on_port(&self, port: u16, sub: &str) -> SftpConfig {
        let mut c = SftpConfig::new("127.0.0.1", self.user.clone());
        c.port = port;
        let root = std::fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let mut root = root.to_string_lossy().into_owned();
        if !sub.is_empty() {
            root = format!("{root}/{sub}");
        }
        c.root = root;
        c.host_key = HostKeyPolicy::Pinned(vec![self.host_fingerprint.clone()]);
        c.connect_timeout = Duration::from_secs(10);
        c.request_timeout = Duration::from_secs(20);
        c.pool.acquire_timeout = Duration::from_secs(10);
        c.pool.reconnect =
            crate::Backoff::new(Duration::from_millis(50), Duration::from_millis(500));
        c
    }

    /// The server's log so far (for diagnostics in failing tests).
    #[must_use]
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("sshd.log")).unwrap_or_default()
    }
}

impl Drop for LocalSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn current_user() -> Option<String> {
    if let Ok(u) = std::env::var("USER")
        && !u.is_empty()
    {
        return Some(u);
    }
    let out = Command::new("id").arg("-un").output().ok()?;
    let u = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!u.is_empty()).then_some(u)
}

fn unique_temp_dir() -> Result<PathBuf, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let name = format!(
        "tcore-sshd-{}-{}-{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let dir = std::env::temp_dir().join(name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("temp dir: {e}"))?;
    std::fs::canonicalize(&dir).map_err(|e| format!("temp dir: {e}"))
}

fn keygen(path: &Path) -> Result<(), String> {
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "tcore-test", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    if status.success() { Ok(()) } else { Err("ssh-keygen failed".into()) }
}

fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    l.local_addr().map(|a| a.port()).map_err(|e| format!("bind: {e}"))
}

fn write_config(
    dir: &Path,
    port: u16,
    user: &str,
    sftp_server: &str,
    extra: &[&str],
) -> Result<(), String> {
    let d = dir.display();
    let mut cfg = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nPidFile {d}/sshd.pid\n\
         AuthorizedKeysFile {d}/authorized_keys {d}/root/.ssh/authorized_keys\nAllowUsers {user}\nPubkeyAuthentication yes\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n\
         PermitTTY no\nX11Forwarding no\nAllowTcpForwarding no\nAllowAgentForwarding no\n\
         MaxStartups 100\nSubsystem sftp {sftp_server}\nLogLevel INFO\n"
    );
    // OpenSSH 9.8+ drops every connection from an address after a few failed sign-ins
    // (`PerSourcePenalties`); tests fail sign-ins on purpose and all come from 127.0.0.1.
    if supports_penalties() {
        cfg.push_str("PerSourcePenalties no\n");
    }
    for line in extra {
        cfg.push_str(line);
        cfg.push('\n');
    }
    std::fs::write(dir.join("sshd_config"), cfg).map_err(|e| format!("config: {e}"))
}

/// Whether the system `sshd` knows `PerSourcePenalties` (OpenSSH 9.8 and later).
fn supports_penalties() -> bool {
    let Ok(out) = Command::new(SSHD).arg("-V").stdin(Stdio::null()).output() else {
        return false;
    };
    let text =
        format!("{}{}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    let Some(version) = text.split("OpenSSH_").nth(1) else { return false };
    let mut parts = version.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor) >= (9, 8)
}

fn spawn(dir: &Path, port: u16) -> Result<Child, String> {
    let log = std::fs::File::create(dir.join("sshd.log")).map_err(|e| format!("log: {e}"))?;
    let mut child = Command::new(SSHD)
        .args(["-D", "-e", "-f"])
        .arg(dir.join("sshd_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .map_err(|e| format!("spawn sshd: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            let log = std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default();
            return Err(format!("sshd exited ({status}): {}", log.lines().last().unwrap_or("")));
        }
        if banner_ok(port) {
            return Ok(child);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err("sshd did not answer within 5 s".into())
}

fn banner_ok(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(200),
    ) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).is_ok() && &buf == b"SSH-"
}
