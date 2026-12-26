// SPDX-License-Identifier: AGPL-3.0-or-later
//! Throwaway local OpenSSH server for the gateway tests (as `tcore-store`'s `LocalSshd`): the system
//! `sshd` runs in the foreground as the current, unprivileged user on `127.0.0.1:<random port>`
//! with a temporary host key and config. Nothing outside the temporary directory is touched;
//! Remote Login is not needed; no `sudo`. Tests skip with a message when it cannot start.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use russh::keys::{HashAlg, PublicKey};

const SSHD: &str = "/usr/sbin/sshd";
const SFTP_SERVER: &[&str] = &[
    "/usr/libexec/sftp-server",
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
];

/// A running local `sshd`; stopped and deleted on drop.
pub struct LocalSshd {
    dir: tempfile::TempDir,
    pub root: PathBuf,
    pub port: u16,
    pub user: String,
    pub host_fingerprint: String,
    child: Child,
}

/// Options of [`LocalSshd::start_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SshdOptions {
    /// SFTP sessions start in [`LocalSshd::root`] (`sftp-server -d`), so relative paths resolve
    /// there, as in a Storage Box account's home (the share reader uses relative paths).
    pub sftp_in_root: bool,
    /// `sftp-server -R`: every write request is refused (a read-only sub-account).
    pub read_only: bool,
    /// Also accept keys from `<root>/.ssh/authorized_keys`, as if [`LocalSshd::root`] were the
    /// account's home (managed-storage provisioning appends the slot key there).
    pub keys_in_root: bool,
}

impl LocalSshd {
    /// Starts a server. `Err` explains why it cannot run here.
    pub fn start() -> Result<Self, String> {
        Self::start_with(SshdOptions::default())
    }

    /// Starts a server with `options`.
    pub fn start_with(options: SshdOptions) -> Result<Self, String> {
        if !Path::new(SSHD).exists() {
            return Err(format!("{SSHD} not found"));
        }
        let sftp =
            SFTP_SERVER.iter().find(|p| Path::new(p).exists()).ok_or("no sftp-server binary")?;
        let user = std::env::var("USER").ok().filter(|u| !u.is_empty()).ok_or("USER is not set")?;
        let dir = tempfile::Builder::new()
            .prefix("tdrive-gw-sshd-")
            .tempdir()
            .map_err(|e| e.to_string())?;
        let d = std::fs::canonicalize(dir.path()).map_err(|e| e.to_string())?;
        let root = d.join("root");
        std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "gw-test-host", "-f"])
            .arg(d.join("host_ed25519"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("ssh-keygen: {e}"))?;
        if !status.success() {
            return Err("ssh-keygen failed".into());
        }
        std::fs::write(d.join("authorized_keys"), "").map_err(|e| e.to_string())?;
        let host_pub =
            std::fs::read_to_string(d.join("host_ed25519.pub")).map_err(|e| e.to_string())?;
        let host_fingerprint = PublicKey::from_openssh(host_pub.trim())
            .map_err(|e| e.to_string())?
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let mut subsystem = (*sftp).to_owned();
        if options.read_only {
            subsystem.push_str(" -R");
        }
        if options.sftp_in_root {
            subsystem.push(' ');
            subsystem.push_str("-d ");
            subsystem.push_str(&root.display().to_string());
        }
        let authorized_keys = if options.keys_in_root {
            format!(
                "{d}/authorized_keys {r}/.ssh/authorized_keys",
                d = d.display(),
                r = root.display()
            )
        } else {
            format!("{}/authorized_keys", d.display())
        };
        let mut last = String::new();
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map_err(|e| e.to_string())?
                .port();
            let cfg = format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nPidFile {d}/sshd.pid\n\
                 AuthorizedKeysFile {authorized_keys}\nAllowUsers {user}\nPubkeyAuthentication yes\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n\
                 PermitTTY no\nX11Forwarding no\nAllowTcpForwarding no\nAllowAgentForwarding no\n\
                 MaxStartups 100\nSubsystem sftp {subsystem}\nLogLevel INFO\n",
                d = d.display()
            );
            std::fs::write(d.join("sshd_config"), cfg).map_err(|e| e.to_string())?;
            let log = std::fs::File::create(d.join("sshd.log")).map_err(|e| e.to_string())?;
            let mut child = Command::new(SSHD)
                .args(["-D", "-e", "-f"])
                .arg(d.join("sshd_config"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .map_err(|e| format!("spawn sshd: {e}"))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut up = false;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                if banner_ok(port) {
                    up = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if up {
                return Ok(Self { dir, root, port, user, host_fingerprint, child });
            }
            let _ = child.kill();
            let _ = child.wait();
            last = std::fs::read_to_string(d.join("sshd.log")).unwrap_or_default();
        }
        Err(format!("sshd did not start: {}", last.lines().last().unwrap_or("")))
    }

    /// Allows a public key (one `authorized_keys` line).
    pub fn authorize(&self, public_key_line: &str) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(self.dir.path().join("authorized_keys"))
            .unwrap();
        writeln!(f, "{}", public_key_line.trim()).unwrap();
    }

    /// Revokes every key.
    pub fn revoke_all(&self) {
        std::fs::write(self.dir.path().join("authorized_keys"), "").unwrap();
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// The inbox directory as the gateway should be configured (absolute).
    pub fn inbox(&self) -> PathBuf {
        self.root.join("inbox")
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("sshd.log")).unwrap_or_default()
    }
}

impl Drop for LocalSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
