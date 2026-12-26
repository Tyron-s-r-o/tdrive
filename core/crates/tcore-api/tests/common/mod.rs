// SPDX-License-Identifier: Apache-2.0
//! Harness for tests against the real `tdrive-server` binary.
//!
//! The binary is built once with cargo from the current sources in `server/` into
//! `$CARGO_TARGET_TMPDIR/server-target` (or taken from `TDRIVE_SERVER_BIN`). Each [`TestServer`]
//! runs it on a random 127.0.0.1 port with its own scratch database and secret files under
//! `$CARGO_TARGET_TMPDIR/servers/`, the development mailer (codes are read from the server's
//! stdout), no resend interval for codes and relaxed rate limits (setting names as in
//! `server/config.example.toml`; an unknown name makes the server refuse to start).
//! [`TestServer::start_with_gateway`] also runs the upload gateway on a second plain-HTTP port,
//! allowed to deliver to a loopback `sshd` ([`sshd::Sshd`]). Nothing leaves localhost.

#![allow(dead_code, clippy::missing_panics_doc)]

pub mod sshd;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tcore_api::{
    ApiClient, CancelToken, ClientConfig, ClientIdentity, DeviceInfo, KsfPolicy,
    MemorySessionStore, Password, Platform, ServerUrl, SignedUp,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

/// The server binary, built on first use.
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
        // Offline first (the dependencies are normally cached); online only if that fails.
        assert!(build(true) || build(false), "building tdrive-server failed");
        target.join("debug").join("tdrive-server")
    })
    .clone()
}

fn unique() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("{}-{}-{n}", std::process::id(), t % 1_000_000_000)
}

/// A fresh e-mail address.
pub fn email() -> String {
    format!("t-{}@example.org", unique())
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

/// A running `tdrive-server` process.
pub struct TestServer {
    pub port: u16,
    /// The upload gateway's port, if it runs ([`TestServer::start_with_gateway`]).
    pub gateway_port: Option<u16>,
    pub dir: PathBuf,
    output: Arc<Mutex<String>>,
    child: Option<Child>,
    readers: Vec<JoinHandle<()>>,
    extra_env: Vec<(String, String)>,
}

impl TestServer {
    /// A server with relaxed limits.
    pub async fn start() -> Self {
        Self::start_with(&[]).await
    }

    /// A server with extra `TDRIVE_*` settings (override the relaxed defaults).
    pub async fn start_with(extra: &[(&str, &str)]) -> Self {
        Self::launch(extra, false).await
    }

    /// A server whose upload gateway runs too (plain HTTP on another localhost port, delivery to
    /// loopback storage allowed, short retry and connect timeouts).
    pub async fn start_with_gateway(extra: &[(&str, &str)]) -> Self {
        Self::launch(extra, true).await
    }

    async fn launch(extra: &[(&str, &str)], gateway: bool) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("servers").join(unique());
        std::fs::create_dir_all(&dir).unwrap();
        let mut server = Self {
            port: free_port().await,
            gateway_port: if gateway { Some(free_port().await) } else { None },
            dir,
            output: Arc::new(Mutex::new(String::new())),
            child: None,
            readers: Vec::new(),
            extra_env: extra.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect(),
        };
        server.spawn().await;
        server
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// `http://127.0.0.1:<gateway port>`.
    pub fn gateway_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.gateway_port.expect("server started with the gateway"))
    }

    async fn spawn(&mut self) {
        // Relaxed limits (the names of server/config.example.toml). The mail resend interval
        // is 0 so a second code request sends a new code at once; the recovery reserve must stay
        // below the global mail budget.
        let mut relaxed = vec![
            ("TDRIVE_LIMITS__MAIL_START_PER_IP_PER_HOUR".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__MAIL_RESEND_INTERVAL_SECS".to_owned(), "0".to_owned()),
            ("TDRIVE_LIMITS__MAIL_GLOBAL_PER_HOUR".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__MAIL_RECOVERY_RESERVED_PER_HOUR".to_owned(), "10000.0".to_owned()),
            ("TDRIVE_LIMITS__VERIFY_PER_IP_PER_HOUR".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__LOGIN_PER_IP_PER_MIN".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__LOGIN_PER_IP_PER_HOUR".to_owned(), "100000.0".to_owned()),
            (
                "TDRIVE_LIMITS__LOGIN_PER_EMAIL_AND_SOURCE_PER_15MIN".to_owned(),
                "10000.0".to_owned(),
            ),
            ("TDRIVE_LIMITS__LOGIN_UNFAMILIAR_PER_EMAIL_PER_HOUR".to_owned(), "10000.0".to_owned()),
            ("TDRIVE_LIMITS__REAUTH_PER_SESSION_PER_15MIN".to_owned(), "10000.0".to_owned()),
            ("TDRIVE_LIMITS__AUTH_OTHER_PER_IP_PER_MIN".to_owned(), "100000.0".to_owned()),
            (
                "TDRIVE_LIMITS__RECOVERY_VERIFY_PER_EMAIL_AND_SOURCE_PER_DAY".to_owned(),
                "1000.0".to_owned(),
            ),
            ("TDRIVE_LIMITS__SESSION_REQUESTS_PER_MIN".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__SNAPSHOT_MIN_INTERVAL_SECS".to_owned(), "1".to_owned()),
            ("TDRIVE_LIMITS__EXPORT_PER_ACCOUNT_PER_HOUR".to_owned(), "1000.0".to_owned()),
            // Pairing (`[limits.pairing]`): tests poll without the 2-second pacing and
            // run several pairings per account from 127.0.0.1.
            ("TDRIVE_LIMITS__PAIRING__POLL_PER_SEC".to_owned(), "1000.0".to_owned()),
            ("TDRIVE_LIMITS__PAIRING__POLL_BURST".to_owned(), "1000.0".to_owned()),
            ("TDRIVE_LIMITS__PAIRING__CREATE_PER_MINUTE".to_owned(), "10000.0".to_owned()),
            ("TDRIVE_LIMITS__PAIRING__CREATE_PER_HOUR".to_owned(), "100000.0".to_owned()),
            ("TDRIVE_LIMITS__PAIRING__HELLO_PER_HOUR".to_owned(), "10000.0".to_owned()),
            ("TDRIVE_LIMITS__PAIRING__APPROVE_PER_HOUR".to_owned(), "10000.0".to_owned()),
        ];
        if let Some(gw) = self.gateway_port {
            let dir = self.dir.display();
            relaxed.extend(
                [
                    ("TDRIVE_GATEWAY__ENABLED", "true".to_owned()),
                    ("TDRIVE_GATEWAY__LISTEN", format!("127.0.0.1:{gw}")),
                    ("TDRIVE_GATEWAY__PUBLIC_URL", format!("http://127.0.0.1:{gw}")),
                    ("TDRIVE_GATEWAY__ALLOW_PLAIN_HTTP", "true".to_owned()),
                    ("TDRIVE_GATEWAY__TEMP_DIR", format!("{dir}/uploads")),
                    ("TDRIVE_GATEWAY__GLOBAL_TEMP_BYTES", "1073741824".to_owned()),
                    ("TDRIVE_GATEWAY__STORAGE_ALLOW_LOOPBACK", "true".to_owned()),
                    ("TDRIVE_GATEWAY__SFTP_CONNECT_TIMEOUT_SECS", "5".to_owned()),
                    ("TDRIVE_GATEWAY__SFTP_TIMEOUT_SECS", "10".to_owned()),
                    ("TDRIVE_GATEWAY__RETRY_INITIAL_SECS", "1".to_owned()),
                    ("TDRIVE_GATEWAY__RETRY_MAX_SECS", "2".to_owned()),
                    ("TDRIVE_GATEWAY__BREAKER_INITIAL_SECS", "1".to_owned()),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v)),
            );
        }
        let mut cmd = Command::new(server_binary());
        cmd.arg("serve")
            .env_clear()
            .env("TDRIVE_SERVER__LISTEN", format!("127.0.0.1:{}", self.port))
            .env("TDRIVE_SERVER__PUBLIC_URL", format!("http://localhost:{}", self.port))
            .env("TDRIVE_SERVER__SHUTDOWN_GRACE_SECS", "5")
            .env("TDRIVE_DATABASE__PATH", self.dir.join("tdrive.sqlite3"))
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
        for (k, v) in &relaxed {
            if !self.extra_env.iter().any(|(key, _)| key == k) {
                cmd.env(k, v);
            }
        }
        for (k, v) in &self.extra_env {
            cmd.env(k, v);
        }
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
        self.wait_ready().await;
    }

    async fn wait_ready(&mut self) {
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

    /// Everything the server printed.
    pub fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    /// Number of verification/recovery codes mailed to `email` so far.
    pub fn codes_sent(&self, email: &str) -> usize {
        mails(&self.output(), email).into_iter().filter(|m| extract_code(m).is_some()).count()
    }

    /// Waits for the `skip`-th code mailed to `email` (development mailer on stdout).
    pub async fn code(&self, email: &str, skip: usize) -> String {
        for _ in 0..200 {
            let output = self.output();
            if let Some(code) =
                mails(&output, email).into_iter().filter_map(|m| extract_code(&m)).nth(skip)
            {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no code for {email}");
    }

    /// Graceful stop with `SIGTERM`; open sockets are closed with `1001`.
    pub async fn stop(&mut self) {
        let Some(mut child) = self.child.take() else { return };
        if let Some(pid) = child.id() {
            let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status().await;
        }
        if tokio::time::timeout(Duration::from_secs(15), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }

    /// Starts the stopped server again on the same port, database and secrets.
    pub async fn restart(&mut self) {
        self.stop().await;
        self.spawn().await;
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }
}

fn mails(output: &str, email: &str) -> Vec<String> {
    output
        .split("----- tdrive-server development mail -----")
        .skip(1)
        .filter(|block| block.contains(&format!("To: {email}\n")))
        .map(str::to_owned)
        .collect()
}

fn extract_code(mail: &str) -> Option<String> {
    mail.split_whitespace()
        .find(|w| w.len() == 9 && w.ends_with('.') && w[..8].bytes().all(|b| b.is_ascii_digit()))
        .map(|w| w[..8].to_owned())
}

/// A client for `url` with its own in-memory session store and cheap KSF parameters.
pub fn client(url: &str) -> ApiClient {
    ApiClient::new(config(url), Arc::new(MemorySessionStore::new())).unwrap()
}

/// [`client`] plus its session store (to read the token for raw requests).
pub fn client_with_store(url: &str) -> (ApiClient, Arc<MemorySessionStore>) {
    let store = Arc::new(MemorySessionStore::new());
    (ApiClient::new(config(url), store.clone()).unwrap(), store)
}

/// A raw HTTP/1.1 answer.
#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Interim (1xx) statuses that came before.
    pub interim: Vec<u16>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&self.body)))
    }

    /// The error this crate maps the answer to.
    pub fn error(&self) -> tcore_api::ApiError {
        tcore_api::ApiError::from_problem_response(
            self.status,
            self.header("content-type"),
            &self.body,
            self.header("retry-after"),
        )
    }
}

/// One raw request on a fresh connection (no `TDrive-Client` unless given in `headers`): what a
/// foreign HTTP stack would send. Skips interim responses; reads the final one by its
/// `Content-Length` (or to the end of the connection).
pub async fn raw_request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    use std::fmt::Write as _;
    use tokio::io::AsyncWriteExt;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    if !body.is_empty() || method == "POST" || method == "PATCH" || method == "PUT" {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    let mut interim = Vec::new();
    loop {
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            assert!(
                read_more(&mut stream, &mut buf).await > 0,
                "connection closed before a response"
            );
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| {
                l.split_once(':').map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            })
            .collect();
        if (100..200).contains(&status) {
            interim.push(status);
            continue;
        }
        let mut response = RawResponse { status, headers, body: Vec::new(), interim };
        match response.header("content-length").map(|v| v.parse::<usize>().unwrap()) {
            Some(len) => {
                while buf.len() < len {
                    assert!(
                        read_more(&mut stream, &mut buf).await > 0,
                        "connection closed in the body"
                    );
                }
                buf.truncate(len);
            }
            None => while read_more(&mut stream, &mut buf).await > 0 {},
        }
        response.body = buf;
        return response;
    }
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> usize {
    use tokio::io::AsyncReadExt;
    let mut chunk = vec![0u8; 16 * 1024];
    let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut chunk))
        .await
        .expect("raw read timed out")
        .unwrap();
    buf.extend_from_slice(&chunk[..n]);
    n
}

pub fn config(url: &str) -> ClientConfig {
    let mut config = ClientConfig::new(
        ServerUrl::parse(url).unwrap(),
        ClientIdentity::new(Platform::Macos, "1.0.0").unwrap(),
    );
    config.ksf = KsfPolicy::insecure_for_tests();
    config.request_timeout = Duration::from_secs(15);
    config
}

pub fn password(text: &str) -> Password {
    Password::new(text.to_owned()).unwrap()
}

pub fn device(platform: Platform) -> DeviceInfo {
    DeviceInfo::new(platform, "1.0.0")
}

pub fn tok() -> CancelToken {
    CancelToken::new()
}

/// Full signup through the real endpoints.
pub async fn signup(server: &TestServer, client: &ApiClient, email: &str, pw: &str) -> SignedUp {
    signup_as(server, client, email, pw, &device(Platform::Macos)).await
}

/// Full signup with a given device descriptor.
pub async fn signup_as(
    server: &TestServer,
    client: &ApiClient,
    email: &str,
    pw: &str,
    device: &DeviceInfo,
) -> SignedUp {
    let skip = server.codes_sent(email);
    client.signup_start(email, &tok()).await.unwrap();
    let code = server.code(email, skip).await;
    let ticket = client.signup_verify(email, &code, &tok()).await.unwrap();
    client.signup_complete(ticket, &password(pw), device, &tok()).await.unwrap()
}

/// A TCP proxy in front of the server whose connections can be severed on demand.
pub struct Proxy {
    pub port: u16,
    conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept: JoinHandle<()>,
}

impl Proxy {
    pub async fn start(upstream: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let registry = conns.clone();
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let task = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", upstream)).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                registry.lock().unwrap().push(task);
            }
        });
        Self { port, conns, accept }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Drops every open connection (both directions).
    pub fn sever(&self) {
        for task in self.conns.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.sever();
    }
}
