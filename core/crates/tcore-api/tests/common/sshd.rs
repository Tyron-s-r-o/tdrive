// SPDX-License-Identifier: Apache-2.0
//! A throwaway OpenSSH server for the gateway tests: the system `sshd` in the foreground as the
//! current, unprivileged user on `127.0.0.1:<random port>`, with a temporary host key and
//! config (as in
//! `server/tests/common/sshd.rs` and `tcore_store::testing::LocalSshd`). Nothing outside its
//! temporary directory is touched. [`Sshd::start`] returns `Err(reason)` where it cannot run;
//! the tests then print `SKIPPED` and run only the parts that need no box.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SSHD: &str = "/usr/sbin/sshd";
const SFTP_SERVERS: &[&str] = &[
    "/usr/libexec/sftp-server",
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
];

/// A running local `sshd`; stopped and deleted on drop.
pub struct Sshd {
    dir: PathBuf,
    root: PathBuf,
    pub port: u16,
    pub user: String,
    /// `SHA256:<base64>` of the host key, as `ssh-keygen -l` prints it.
    pub host_fingerprint: String,
    child: Child,
}

impl Sshd {
    /// Starts a server, or says why it cannot.
    pub fn start() -> Result<Self, String> {
        if !Path::new(SSHD).exists() {
            return Err(format!("{SSHD} not found"));
        }
        let sftp = SFTP_SERVERS.iter().find(|p| Path::new(p).exists()).ok_or("no sftp-server")?;
        let user = std::env::var("USER").ok().filter(|u| !u.is_empty()).ok_or("USER not set")?;
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("sshd")
            .join(super::email().replace(['@', '.'], "-"));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dir = std::fs::canonicalize(&dir).map_err(|e| e.to_string())?;
        let result = Self::launch(&dir, sftp, &user);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    fn launch(dir: &Path, sftp: &str, user: &str) -> Result<Self, String> {
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(".ssh")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(root.join("inbox")).map_err(|e| e.to_string())?;
        std::fs::write(root.join(".ssh/authorized_keys"), "").map_err(|e| e.to_string())?;
        let key = dir.join("host_ed25519");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "tcore-api-test-host", "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("ssh-keygen: {e}"))?
            .success();
        if !ok {
            return Err("ssh-keygen failed".into());
        }
        let listing = Command::new("ssh-keygen")
            .args(["-l", "-E", "sha256", "-f"])
            .arg(dir.join("host_ed25519.pub"))
            .output()
            .map_err(|e| format!("ssh-keygen -l: {e}"))?;
        let host_fingerprint = String::from_utf8_lossy(&listing.stdout)
            .split_whitespace()
            .nth(1)
            .filter(|f| f.starts_with("SHA256:"))
            .ok_or("no host key fingerprint")?
            .to_owned();
        let mut last = String::new();
        for _ in 0..5 {
            let port = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map_err(|e| e.to_string())?
                .port();
            let d = dir.display();
            let r = root.display();
            let config = format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host_ed25519\nPidFile {d}/sshd.pid\n\
                 AuthorizedKeysFile {r}/.ssh/authorized_keys\nAllowUsers {user}\nPubkeyAuthentication yes\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\n\
                 PermitTTY no\nX11Forwarding no\nAllowTcpForwarding no\nAllowAgentForwarding no\n\
                 MaxStartups 100\nSubsystem sftp {sftp} -d {r}\nLogLevel INFO\n"
            );
            std::fs::write(dir.join("sshd_config"), config).map_err(|e| e.to_string())?;
            let log = std::fs::File::create(dir.join("sshd.log")).map_err(|e| e.to_string())?;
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
                if let Ok(Some(_)) = child.try_wait() {
                    break;
                }
                if banner(port) {
                    return Ok(Self {
                        dir: dir.to_owned(),
                        root,
                        port,
                        user: user.to_owned(),
                        host_fingerprint,
                        child,
                    });
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
            last = std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default();
        }
        Err(format!("sshd did not start: {}", last.lines().last().unwrap_or("")))
    }

    /// The account's login directory as SFTP sees it (`sftp-server -d`): relative paths such
    /// as the share reader's `shares_dir` resolve below it, as on a Storage Box.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The inbox directory (absolute).
    pub fn inbox(&self) -> PathBuf {
        self.root.join("inbox")
    }

    /// Appends a line to the box account's `.ssh/authorized_keys` (what the app does over SFTP).
    pub fn authorize(&self, public_key_line: &str) {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(self.root.join(".ssh/authorized_keys"))
            .unwrap();
        writeln!(f, "{}", public_key_line.trim()).unwrap();
    }

    /// The server's log (diagnostics).
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("sshd.log")).unwrap_or_default()
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn banner(port: u16) -> bool {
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
