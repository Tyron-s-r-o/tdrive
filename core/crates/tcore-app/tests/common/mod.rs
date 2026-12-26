// SPDX-License-Identifier: Apache-2.0
//! Harness for end-to-end tests: the real `tdrive-server` binary (random localhost port, scratch
//! database and secrets, development mailer) and a throwaway local `sshd` (unprivileged, random
//! high port, temporary keys). Devices are driven only through `tcore_app::Profile`.

#![allow(dead_code, clippy::missing_panics_doc, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tcore_app::{
    MemorySecretStore, Platform, Profile, ProfileConfig, SecretError, SecretStore, StorageLocation,
};
use tcore_store::sftp::{KeyInstallAuth, SftpKey, install_public_key};
use tcore_store::testing::LocalSshd;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

/// The server binary: `TDRIVE_SERVER_BIN`, or built from `server/` once.
pub fn server_binary() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(path) = std::env::var_os("TDRIVE_SERVER_BIN") {
            return PathBuf::from(path);
        }
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/Cargo.toml");
        // The server's own target dir: no second copy of its dependencies (was `tmp/server-target`).
        let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/target");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        // The current server from `server/` (offline first; the registry cache has its crates).
        let build = |offline: bool| {
            let mut cmd = std::process::Command::new(&cargo);
            cmd.args(["build", "--locked", "--quiet", "--bin", "tdrive-server", "--manifest-path"])
                .arg(&manifest)
                .env("CARGO_TARGET_DIR", &target);
            if offline {
                cmd.arg("--offline");
            }
            cmd.status().expect("cargo runs").success()
        };
        assert!(build(true) || build(false), "building tdrive-server failed");
        target.join("debug").join("tdrive-server")
    })
    .clone()
}

pub fn unique() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("{}-{}-{n}", std::process::id(), t % 1_000_000_000)
}

pub fn email() -> String {
    format!("e2e-{}@example.org", unique())
}

pub fn scratch(tag: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("tcore-app-e2e")
        .join(format!("{tag}-{}", unique()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A free localhost port for a server that is started a moment later. Taken below the ranges
/// the systems use for outgoing connections (Linux from 32768, macOS from 49152) and never given
/// twice in one process: a port from `bind(":0")` can be taken by any connection made before the
/// server binds it.
pub async fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    const FIRST: u32 = 20_000;
    const COUNT: u32 = 12_000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Test programs that run side by side start at different places.
    let start = std::process::id().wrapping_mul(97) % COUNT;
    for _ in 0..COUNT {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = u16::try_from(FIRST + (start + n) % COUNT).unwrap();
        if TcpListener::bind(("127.0.0.1", port)).await.is_ok() {
            return port;
        }
    }
    panic!("no free port");
}

/// A running `tdrive-server`.
pub struct TestServer {
    pub port: u16,
    /// The upload gateway's port (plain HTTP on localhost; delivery to loopback storage allowed).
    pub gateway_port: u16,
    /// The share listener's port (share links: `http://localhost:<port>`, reads from loopback
    /// storage allowed).
    pub share_port: u16,
    pub dir: PathBuf,
    /// Extra environment for the server (set after the harness's own; see [`Self::start_with`]).
    extra_env: Vec<(String, String)>,
    output: Arc<Mutex<String>>,
    child: Option<Child>,
    readers: Vec<JoinHandle<()>>,
}

impl TestServer {
    pub async fn start() -> Self {
        Self::start_with(&[]).await
    }

    /// Starts the server with extra environment variables (e.g. `TDRIVE_SHARES__VIEWER_DIR`),
    /// applied after the harness's own so they override them.
    pub async fn start_with(env: &[(&str, &str)]) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("servers").join(unique());
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port().await;
        let gateway_port = free_port().await;
        let share_port = free_port().await;
        let mut s = Self {
            port,
            gateway_port,
            share_port,
            dir,
            extra_env: env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
            output: Arc::default(),
            child: None,
            readers: Vec::new(),
        };
        s.spawn().await;
        s
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Sets (or replaces) an extra environment variable; takes effect at the next
    /// [`Self::restart`].
    pub fn set_env(&mut self, key: &str, value: &str) {
        self.extra_env.retain(|(k, _)| k != key);
        self.extra_env.push((key.to_owned(), value.to_owned()));
    }

    pub fn database(&self) -> PathBuf {
        self.dir.join("tdrive.sqlite3")
    }

    /// The share host's origin (`/v1/meta` `shares.public_url`).
    pub fn share_url(&self) -> String {
        format!("http://localhost:{}", self.share_port)
    }

    /// Runs the server binary's CLI (`tdrive-server <args>`) against this server's database
    /// and settings; returns its standard output.
    pub async fn cli(&self, args: &[&str]) -> String {
        let mut cmd = self.command();
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = cmd.output().await.expect("CLI runs");
        assert!(
            out.status.success(),
            "tdrive-server {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The server binary with this server's environment (no subcommand yet).
    fn command(&self) -> Command {
        // Relaxed limits, with the setting names of `server/config.example.toml`: the
        // mail resend interval is 0 so a second code request sends a new code; the recovery
        // reserve stays below the global mail budget.
        let relaxed = [
            ("TDRIVE_LIMITS__MAIL_START_PER_IP_PER_HOUR", "100000.0"),
            ("TDRIVE_LIMITS__MAIL_RESEND_INTERVAL_SECS", "0"),
            ("TDRIVE_LIMITS__MAIL_GLOBAL_PER_HOUR", "100000.0"),
            ("TDRIVE_LIMITS__MAIL_RECOVERY_RESERVED_PER_HOUR", "10000.0"),
            ("TDRIVE_LIMITS__VERIFY_PER_IP_PER_HOUR", "100000.0"),
            ("TDRIVE_LIMITS__LOGIN_PER_IP_PER_MIN", "100000.0"),
            ("TDRIVE_LIMITS__LOGIN_PER_IP_PER_HOUR", "100000.0"),
            ("TDRIVE_LIMITS__LOGIN_PER_EMAIL_AND_SOURCE_PER_15MIN", "10000.0"),
            ("TDRIVE_LIMITS__LOGIN_UNFAMILIAR_PER_EMAIL_PER_HOUR", "10000.0"),
            ("TDRIVE_LIMITS__REAUTH_PER_SESSION_PER_15MIN", "10000.0"),
            ("TDRIVE_LIMITS__AUTH_OTHER_PER_IP_PER_MIN", "100000.0"),
            ("TDRIVE_LIMITS__RECOVERY_VERIFY_PER_EMAIL_AND_SOURCE_PER_DAY", "1000.0"),
            ("TDRIVE_LIMITS__SESSION_REQUESTS_PER_MIN", "100000.0"),
            ("TDRIVE_LIMITS__SNAPSHOT_MIN_INTERVAL_SECS", "1"),
            ("TDRIVE_LIMITS__EXPORT_PER_ACCOUNT_PER_HOUR", "1000.0"),
        ];
        // The upload gateway on its own localhost port (development switches: plain HTTP,
        // delivery to the loopback sshd), short timeouts.
        let gateway = [
            ("TDRIVE_GATEWAY__ENABLED", "true".to_owned()),
            ("TDRIVE_GATEWAY__LISTEN", format!("127.0.0.1:{}", self.gateway_port)),
            ("TDRIVE_GATEWAY__PUBLIC_URL", format!("http://127.0.0.1:{}", self.gateway_port)),
            ("TDRIVE_GATEWAY__ALLOW_PLAIN_HTTP", "true".to_owned()),
            ("TDRIVE_GATEWAY__TEMP_DIR", format!("{}/uploads", self.dir.display())),
            ("TDRIVE_GATEWAY__GLOBAL_TEMP_BYTES", "1073741824".to_owned()),
            ("TDRIVE_GATEWAY__STORAGE_ALLOW_LOOPBACK", "true".to_owned()),
            ("TDRIVE_GATEWAY__SFTP_CONNECT_TIMEOUT_SECS", "5".to_owned()),
            ("TDRIVE_GATEWAY__SFTP_TIMEOUT_SECS", "10".to_owned()),
            ("TDRIVE_GATEWAY__RETRY_INITIAL_SECS", "1".to_owned()),
            ("TDRIVE_GATEWAY__RETRY_MAX_SECS", "2".to_owned()),
            ("TDRIVE_GATEWAY__BREAKER_INITIAL_SECS", "1".to_owned()),
        ];
        let mut cmd = Command::new(server_binary());
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TDRIVE_SERVER__LISTEN", format!("127.0.0.1:{}", self.port))
            .env("TDRIVE_SERVER__PUBLIC_URL", format!("http://localhost:{}", self.port))
            .env("TDRIVE_SERVER__SHUTDOWN_GRACE_SECS", "2")
            .env("TDRIVE_DATABASE__PATH", self.database())
            .env(
                "TDRIVE_SECRETS__OPAQUE_SERVER_SETUP",
                self.dir.join("secrets/opaque-server-setup.bin"),
            )
            .env("TDRIVE_SECRETS__SERVER_HMAC_KEY", self.dir.join("secrets/server-hmac.key"))
            .env(
                "TDRIVE_SECRETS__GATEWAY_KEY_ENCRYPTION_KEY",
                self.dir.join("secrets/gateway-kek.key"),
            )
            .env("TDRIVE_METRICS__ENABLED", "false")
            .env("TDRIVE_LOG__FORMAT", "json")
            .env("TDRIVE_LOG__FILTER", "warn")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in relaxed {
            cmd.env(k, v);
        }
        for (k, v) in gateway {
            cmd.env(k, v);
        }
        // Share links on their own localhost listener (reads from the loopback sshd allowed).
        let shares = [
            ("TDRIVE_SHARES__ENABLED", "true".to_owned()),
            ("TDRIVE_SHARES__LISTEN", format!("127.0.0.1:{}", self.share_port)),
            ("TDRIVE_SHARES__PUBLIC_URL", self.share_url()),
            ("TDRIVE_SHARES__STORAGE_ALLOW_LOOPBACK", "true".to_owned()),
            ("TDRIVE_SHARES__SFTP_CONNECT_TIMEOUT_SECS", "5".to_owned()),
            ("TDRIVE_SHARES__CREATIONS_PER_ACCOUNT_PER_HOUR", "1000.0".to_owned()),
        ];
        for (k, v) in shares {
            cmd.env(k, v);
        }
        for (k, v) in &self.extra_env {
            cmd.env(k, v);
        }
        cmd
    }

    async fn spawn(&mut self) {
        let mut cmd = self.command();
        cmd.arg("serve");
        let mut child = cmd.spawn().expect("server starts");
        let out = child.stdout.take().unwrap();
        let err = child.stderr.take().unwrap();
        for stream in [Box::new(out) as Box<dyn tokio::io::AsyncRead + Unpin + Send>, Box::new(err)]
        {
            let output = self.output.clone();
            self.readers.push(tokio::spawn(async move {
                let mut lines = BufReader::new(stream).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut o = output.lock().unwrap();
                    o.push_str(&line);
                    o.push('\n');
                }
            }));
        }
        self.child = Some(child);
        for _ in 0..300 {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("server exited early ({status}):\n{}", self.output());
            }
            if TcpStream::connect(("127.0.0.1", self.port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("server did not start:\n{}", self.output());
    }

    pub fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    fn mails(&self, email: &str) -> Vec<String> {
        self.output()
            .split("----- tdrive-server development mail -----")
            .skip(1)
            .filter(|b| b.contains(&format!("To: {email}\n")))
            .map(str::to_owned)
            .collect()
    }

    pub fn codes_sent(&self, email: &str) -> usize {
        self.mails(email).iter().filter(|m| extract_code(m).is_some()).count()
    }

    pub async fn code(&self, email: &str, skip: usize) -> String {
        for _ in 0..400 {
            if let Some(c) = self.mails(email).iter().filter_map(|m| extract_code(m)).nth(skip) {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no code for {email}");
    }

    pub async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else { return };
        if let Some(pid) = child.id() {
            let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status().await;
        }
        if tokio::time::timeout(Duration::from_secs(15), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }

    pub async fn restart(&mut self) {
        self.stop().await;
        self.spawn().await;
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.start_kill();
        }
    }
}

fn extract_code(mail: &str) -> Option<String> {
    mail.split_whitespace()
        .find(|w| w.len() == 9 && w.ends_with('.') && w[..8].bytes().all(|b| b.is_ascii_digit()))
        .map(|w| w[..8].to_owned())
}

/// A local `sshd` whose SFTP starts in its root directory (relative paths resolve below it, as
/// below a Storage Box account's home: the share reader's `shares_dir` is relative), or `None`.
pub fn sshd_in_root() -> Option<LocalSshd> {
    match LocalSshd::start_sftp_in_root() {
        Ok(s) => Some(s),
        Err(reason) => {
            eprintln!("SKIPPED: local sshd unavailable: {reason}");
            None
        }
    }
}

/// The local `sshd`, or `None` (with a SKIPPED message) where it cannot run.
pub fn sshd() -> Option<LocalSshd> {
    match LocalSshd::start() {
        Ok(s) => Some(s),
        Err(reason) => {
            eprintln!("SKIPPED: local sshd unavailable: {reason}");
            None
        }
    }
}

/// Where the drive lives on the local sshd (absolute root below its directory).
pub fn location(sshd: &LocalSshd, port: Option<u16>) -> StorageLocation {
    let c = sshd.config("drive");
    StorageLocation {
        host: "127.0.0.1".into(),
        port: port.unwrap_or(c.port),
        user: c.user.clone(),
        root: c.root,
    }
}

/// A test profile configuration: reduced sizes unless `real_sizes`.
pub fn config(server: &str, real_sizes: bool) -> ProfileConfig {
    let mut c = ProfileConfig::new(server, Platform::Macos, "1.0.0");
    if real_sizes {
        c.engine.checkpoint_interval_ms = 200;
        c.engine.min_backoff_ms = 50;
        c.engine.max_backoff_ms = 1_000;
        c.engine.gc_interval_ms = 0;
        c.tick = Duration::from_millis(25);
    } else {
        c = c.reduced_sizes_for_tests();
    }
    c.insecure_ksf_for_tests = true;
    c
}

/// A secret store in files: the test harness playing the app's keychain across processes
/// (the facade itself never writes secrets to disk).
#[derive(Debug)]
pub struct FileSecretStore(pub PathBuf);

impl SecretStore for FileSecretStore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SecretError> {
        match std::fs::read(self.0.join(key)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SecretError(e.to_string())),
        }
    }
    fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        std::fs::create_dir_all(&self.0).map_err(|e| SecretError(e.to_string()))?;
        std::fs::write(self.0.join(key), value).map_err(|e| SecretError(e.to_string()))
    }
    fn delete(&self, key: &str) -> Result<(), SecretError> {
        match std::fs::remove_file(self.0.join(key)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SecretError(e.to_string())),
        }
    }
}

/// One device: its profile, directory and secrets.
pub struct Device {
    pub profile: Profile,
    pub dir: PathBuf,
    pub secrets: Arc<dyn SecretStore>,
}

pub async fn device(server: &str, tag: &str, real_sizes: bool) -> Device {
    let dir = scratch(tag);
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let profile =
        Profile::open(&dir, config(server, real_sizes), Arc::clone(&secrets)).await.unwrap();
    Device { profile, dir, secrets }
}

/// Signs a new account up; returns the recovery phrase.
pub async fn sign_up(server: &TestServer, d: &Device, email: &str, password: &str) -> String {
    let skip = server.codes_sent(email);
    d.profile.sign_up_start(email).await.unwrap();
    let code = server.code(email, skip).await;
    d.profile.sign_up_finish(email, &code, password.to_owned(), "Mac A").await.unwrap().to_string()
}

/// Connects the local sshd as the account's storage. The local sshd has no password
/// authentication, so the device key the facade generated is installed with the sshd's own
/// test key (the step a Storage Box does with `install-ssh-key` and the box password).
pub async fn connect(
    d: &Device,
    sshd: &LocalSshd,
    port: Option<u16>,
) -> tcore_app::ConnectionReport {
    let loc = location(sshd, port);
    let host = d.profile.probe_storage(&loc).await.unwrap();
    assert_eq!(
        host.fingerprint,
        sshd.host_fingerprint(),
        "trust on first use shows the real host key"
    );
    // First attempt: the new key is not installed yet.
    let err = d.profile.connect_storage(loc.clone(), &host.fingerprint, None).await.unwrap_err();
    assert_eq!(err, tcore_app::AppError::StorageAuthFailed, "{err}");
    let pending = d
        .secrets
        .get("storage-key-pending")
        .unwrap()
        .expect("pending key kept for the next attempt");
    let key = SftpKey::from_openssh(&String::from_utf8(pending).unwrap(), None).unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    install_public_key(
        &sshd.config(""),
        KeyInstallAuth::Key(sshd.key()),
        &key.public_key_openssh().unwrap(),
        &home,
    )
    .await
    .unwrap();
    let report = d.profile.connect_storage(loc, &host.fingerprint, None).await.unwrap();
    assert!(report.passed(), "{report:?}");
    report
}

/// Every file below `dir`.
pub fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Whether any file below `dir` (or the file itself) contains `needle`.
pub fn contains(paths: &[PathBuf], needle: &[u8]) -> Option<PathBuf> {
    paths
        .iter()
        .find(|p| std::fs::read(p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle)))
        .cloned()
}

/// Deterministic test content with a marker every 512 bytes.
#[allow(clippy::cast_possible_truncation, reason = "the byte pattern wraps on purpose")]
pub fn content(n: usize, seed: u8, marker: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect();
    let mut at = 0;
    while at + marker.len() <= n {
        v[at..at + marker.len()].copy_from_slice(marker);
        at += 512;
    }
    v
}

/// Polls `f` until it is `Some` or `timeout` passes.
pub async fn eventually<T>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if tokio::time::Instant::now() > deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
