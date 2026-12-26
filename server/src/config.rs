// SPDX-License-Identifier: AGPL-3.0-or-later
//! Configuration: defaults, then an optional TOML file, then `TDRIVE_*` environment variables.
//!
//! Nested keys use a double underscore in the environment, e.g.
//! `TDRIVE_SERVER__LISTEN=0.0.0.0:8080` or `TDRIVE_DATABASE__PATH=/data/tdrive.sqlite3`.
//! Secret *values* are never configured inline: the configuration only names files.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

/// Environment variable that points at the configuration file (alternative to `--config`).
pub const CONFIG_PATH_ENV: &str = "TDRIVE_CONFIG";
const ENV_PREFIX: &str = "TDRIVE_";

/// Complete server configuration. Unknown keys are rejected so typos fail loudly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// HTTP listener settings (`[server]`).
    pub server: ServerConfig,
    /// `SQLite` settings (`[database]`).
    pub database: DatabaseConfig,
    /// Logging settings (`[log]`).
    pub log: LogConfig,
    /// Paths of secret files (`[secrets]`).
    pub secrets: SecretsConfig,
    /// Account policy (`[accounts]`).
    pub accounts: AccountsConfig,
    /// Outgoing mail (`[email]`).
    pub email: EmailConfig,
    /// Push notifications (`[push]`).
    pub push: PushConfig,
    /// Rate, size and abuse limits (`[limits]`).
    pub limits: LimitsConfig,
    /// Prometheus metrics listener (`[metrics]`).
    pub metrics: MetricsConfig,
    /// The upload gateway's own HTTP/1.1 listener (`[gateway]`).
    pub gateway: GatewayConfig,
    /// The push-relay role (`[relay]`), run by the operator of the App Store app.
    pub relay: RelayConfig,
    /// Share links (`[shares]`): the share reader, the owner API and the public
    /// share listener. Off by default.
    pub shares: SharesConfig,
    /// Managed storage (`[managed_storage]`): sub-accounts of the operator's Storage
    /// Box handed to users with an invite code. Off by default.
    pub managed_storage: ManagedStorageConfig,
    /// The admin API (`[admin]`): its own loopback listener for the web panel. Off by
    /// default.
    pub admin: AdminConfig,
    /// The web client (`[web_app]`): the web box reader, the box proxy, WebSocket
    /// tickets, passkeys and the static app listener. Off by default.
    pub web_app: WebAppConfig,
}

/// `[web_app]` section. Every key is documented in
/// `config.example.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct WebAppConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub app_dir: PathBuf,
    pub app_host: Option<String>,
    pub origin: Option<String>,
    pub rp_id: Option<String>,
    pub rp_name: String,
    pub session_absolute_secs: i64,
    pub session_idle_secs: i64,
    pub ws_ticket_ttl_secs: i64,
    pub streams_per_account: usize,
    pub egress_per_account_per_day: u64,
    pub egress_global_per_day: u64,
    pub min_send_rate: u64,
    pub min_send_rate_grace_secs: u64,
    pub sftp_connections_per_account: usize,
    pub sftp_connections_per_destination: usize,
    pub sftp_connections_global: usize,
    pub sftp_connect_timeout_secs: u64,
    pub sftp_read_timeout_secs: u64,
    pub sftp_wait_secs: u64,
    pub storage_ports: Vec<u16>,
    pub storage_allow_private: bool,
    pub storage_allow_loopback: bool,
    pub storage_host_suffixes: Vec<String>,
}

impl Default for WebAppConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 8094)),
            app_dir: PathBuf::from("web-app"),
            app_host: None,
            origin: None,
            rp_id: None,
            rp_name: "tDrive".to_owned(),
            session_absolute_secs: 12 * 3600,
            session_idle_secs: 30 * 60,
            ws_ticket_ttl_secs: 30,
            streams_per_account: 16,
            egress_per_account_per_day: 50 << 30,
            egress_global_per_day: 0,
            min_send_rate: 16 * 1024,
            min_send_rate_grace_secs: 60,
            sftp_connections_per_account: 2,
            sftp_connections_per_destination: 16,
            sftp_connections_global: 128,
            sftp_connect_timeout_secs: 15,
            sftp_read_timeout_secs: 30,
            sftp_wait_secs: 10,
            storage_ports: vec![22, 23],
            storage_allow_private: false,
            storage_allow_loopback: false,
            storage_host_suffixes: Vec::new(),
        }
    }
}

impl WebAppConfig {
    /// The app's origin: `origin`, else `https://<app_host>` (`None` without either).
    #[must_use]
    pub fn effective_origin(&self) -> Option<String> {
        self.origin
            .clone()
            .or_else(|| self.app_host.as_ref().map(|h| format!("https://{h}")))
            .map(|o| o.trim_end_matches('/').to_owned())
    }

    /// The `WebAuthn` relying-party id: `rp_id`, else the host of the origin.
    #[must_use]
    pub fn effective_rp_id(&self) -> Option<String> {
        self.rp_id.clone().or_else(|| {
            let origin = self.effective_origin()?;
            let host = origin.split("://").nth(1)?;
            let host = if host.starts_with('[') {
                host.split(']').next().map(|h| format!("{h}]"))?
            } else {
                host.split(':').next()?.to_owned()
            };
            Some(host)
        })
    }

    /// The host (with port, if any) the browser connects to, for `connect-src wss://…`.
    #[must_use]
    pub fn effective_host(&self) -> Option<String> {
        self.app_host.clone().or_else(|| {
            let origin = self.effective_origin()?;
            origin.split("://").nth(1).map(str::to_owned)
        })
    }
}

/// `[managed_storage]` section. Every key is documented in `config.example.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct ManagedStorageConfig {
    pub enabled: bool,
    pub hetzner_api_base: String,
    pub hetzner_token_file: PathBuf,
    pub storage_box_id: u64,
    pub home_prefix: String,
    pub ssh_port: u16,
    pub measure_interval_secs: u64,
    pub hard_limit_percent: u32,
    pub du_command: String,
    pub invite_ttl_days: i64,
    pub password_retention_hours: i64,
    pub max_subaccounts: u32,
    pub album_subaccount_reserve: u32,
}

impl Default for ManagedStorageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hetzner_api_base: "https://api.hetzner.com/v1".to_owned(),
            hetzner_token_file: PathBuf::from("secrets/hetzner-api.token"),
            storage_box_id: 0,
            home_prefix: "tdrive-users".to_owned(),
            ssh_port: 23,
            measure_interval_secs: 900,
            hard_limit_percent: 110,
            du_command: "du -s".to_owned(),
            invite_ttl_days: 14,
            password_retention_hours: 24,
            max_subaccounts: 100,
            album_subaccount_reserve: 10,
        }
    }
}

/// `[admin]` section: the admin API listener. Every key is documented in
/// `config.example.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct AdminConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub token_file: PathBuf,
    pub allow_non_loopback: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 8093)),
            token_file: PathBuf::from("secrets/admin-api.token"),
            allow_non_loopback: false,
        }
    }
}

/// `[shares]` section. Every key is documented in
/// `config.example.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct SharesConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub public_url: Option<String>,
    pub viewer_dir: PathBuf,
    pub aasa_file: Option<PathBuf>,
    pub assetlinks_file: Option<PathBuf>,
    pub report_email: Option<String>,
    pub max_lifetime_days: i64,
    pub max_live_per_account: i64,
    pub creations_per_account_per_hour: f64,
    pub max_rows_per_account: i64,
    pub retention_days: i64,
    pub requests_per_share_per_min: f64,
    pub requests_per_ip_per_min: f64,
    pub streams_per_share: usize,
    pub streams_per_account: usize,
    pub streams_per_ip: usize,
    pub egress_per_share_per_day: u64,
    pub egress_per_account_per_day: u64,
    pub egress_global_per_day: u64,
    pub min_send_rate: u64,
    pub min_send_rate_grace_secs: u64,
    pub recheck_bytes: u64,
    pub recheck_secs: u64,
    pub sftp_connections_per_account: usize,
    pub sftp_connections_per_destination: usize,
    pub sftp_connections_global: usize,
    pub sftp_connect_timeout_secs: u64,
    pub sftp_read_timeout_secs: u64,
    pub sftp_wait_secs: u64,
    pub reports_per_ip_per_hour: f64,
    pub reports_global_per_hour: f64,
    pub report_mails_per_hour: f64,
    pub report_retention_days: i64,
    pub connections_max: usize,
    pub connections_per_ip: usize,
    pub storage_ports: Vec<u16>,
    pub storage_allow_private: bool,
    pub storage_allow_loopback: bool,
    pub storage_host_suffixes: Vec<String>,
}

impl Default for SharesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 8092)),
            public_url: None,
            viewer_dir: PathBuf::from("share-viewer"),
            aasa_file: None,
            assetlinks_file: None,
            report_email: None,
            max_lifetime_days: 365,
            max_live_per_account: 100,
            creations_per_account_per_hour: 60.0,
            max_rows_per_account: 1000,
            retention_days: 30,
            requests_per_share_per_min: 600.0,
            requests_per_ip_per_min: 1200.0,
            streams_per_share: 8,
            streams_per_account: 32,
            streams_per_ip: 16,
            egress_per_share_per_day: 10 << 30,
            egress_per_account_per_day: 20 << 30,
            egress_global_per_day: 0,
            min_send_rate: 16 * 1024,
            min_send_rate_grace_secs: 60,
            recheck_bytes: 64 << 20,
            recheck_secs: 30,
            sftp_connections_per_account: 2,
            sftp_connections_per_destination: 16,
            sftp_connections_global: 256,
            sftp_connect_timeout_secs: 15,
            sftp_read_timeout_secs: 30,
            sftp_wait_secs: 10,
            reports_per_ip_per_hour: 5.0,
            reports_global_per_hour: 200.0,
            report_mails_per_hour: 20.0,
            report_retention_days: 180,
            connections_max: 1024,
            connections_per_ip: 64,
            storage_ports: vec![22, 23],
            storage_allow_private: false,
            storage_allow_loopback: false,
            storage_host_suffixes: Vec::new(),
        }
    }
}

/// `[server]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the HTTP listener binds to. TLS is terminated by a reverse proxy in front.
    pub listen: SocketAddr,
    /// Public base URL clients use (e.g. `https://drive.example.com`).
    pub public_url: Option<String>,
    /// How long in-flight requests may take to finish after a shutdown signal.
    pub shutdown_grace_secs: u64,
    /// Default maximum request body for JSON endpoints, in bytes.
    pub max_body_bytes: usize,
    /// Reverse proxies (IP addresses or CIDR ranges) whose `X-Forwarded-For` is trusted for the
    /// client IP used by rate limiting. Empty: the socket peer address is always used.
    pub trusted_proxies: Vec<String>,
    /// The listener speaks plain HTTP. Binding it to anything but a loopback address is refused
    /// unless this is set, to state that a TLS-terminating proxy is the only way in.
    pub allow_plain_http_on_public_interface: bool,
    /// Open connections at most; further connections are closed at accept time.
    pub connections_max: usize,
    /// A request head (and the wait for the next request on a kept-alive connection) must
    /// arrive within this time.
    pub header_read_timeout_secs: u64,
    /// The longest pause allowed while a request body is being read.
    pub body_read_timeout_secs: u64,
    /// Handlers must produce a response head within this time (`408`/`503` otherwise). Streamed
    /// response bodies (export) and `WebSocket`s are not limited by it.
    pub request_timeout_secs: u64,
    /// Open connections per client address (IPv4, IPv6 /64); behind a trusted proxy: requests in
    /// progress. Loopback addresses are not counted.
    pub connections_per_ip: usize,
    /// A client that does not read its response is disconnected after this long ...
    pub send_grace_secs: u64,
    /// ... which every byte it does read extends at this rate (bytes per second).
    pub send_min_rate: u64,
    /// Memory for large responses in progress, all clients together; one account may use a
    /// quarter. Requests wait for it and get `503` when it does not become free.
    pub response_memory_bytes: usize,
    /// Where users of this server get its source code (AGPL-3.0, section 13): reported in
    /// `/v1/meta` and linked from the pages of the share host. Forks must set it: whoever runs a
    /// modified version points it at the modified source.
    pub source_url: String,
}

/// [`ServerConfig::source_url`] of an unmodified server: a page that says where the source is.
pub const SOURCE_URL: &str = "https://github.com/Tyron-s-r-o/tdrive";

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            public_url: None,
            shutdown_grace_secs: 30,
            max_body_bytes: 1024 * 1024,
            trusted_proxies: Vec::new(),
            allow_plain_http_on_public_interface: false,
            connections_max: 4096,
            header_read_timeout_secs: 20,
            body_read_timeout_secs: 30,
            request_timeout_secs: 120,
            connections_per_ip: 256,
            send_grace_secs: 60,
            send_min_rate: 2048,
            response_memory_bytes: 256 << 20,
            source_url: SOURCE_URL.to_owned(),
        }
    }
}

impl ServerConfig {
    /// [`Self::shutdown_grace_secs`] as a [`Duration`].
    #[must_use]
    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }
}

/// `[database]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Path of the `SQLite` database file. Created if missing.
    pub path: PathBuf,
    /// Size of the connection pool. `SQLite` has one writer; readers run concurrently (WAL).
    pub max_connections: u32,
    /// How long a connection waits for a lock before failing with `SQLITE_BUSY`.
    pub busy_timeout_ms: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("data/tdrive.sqlite3"),
            max_connections: 8,
            busy_timeout_ms: 5_000,
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line; for production.
    #[default]
    Json,
    /// Human-readable; for development.
    Pretty,
}

/// `[log]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// `json` (default) or `pretty`.
    pub format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive, e.g. `info` or `info,tdrive_server=debug`.
    pub filter: String,
    /// Add the client IP to request spans. Off by default.
    pub log_client_ip: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { format: LogFormat::Json, filter: "info".to_owned(), log_client_ip: false }
    }
}

/// `[secrets]` section: paths of secret files (mode 0600), never inline values.
///
/// Keep them outside the database directory and back them up separately from database
/// backups: a database backup alone must not allow offline password guessing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// OPAQUE server setup (`oprf_seed` and server key pair), generated once.
    pub opaque_server_setup: PathBuf,
    /// 32-byte server HMAC key (e-mail codes, fake OPAQUE identities, rate-limit keys).
    pub server_hmac_key: PathBuf,
    /// 32-byte key that encrypts the gateway's SSH private keys at rest (only used with
    /// `gateway.enabled`; generated while no gateway credentials exist).
    pub gateway_key_encryption_key: PathBuf,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            opaque_server_setup: PathBuf::from("secrets/opaque-server-setup.bin"),
            server_hmac_key: PathBuf::from("secrets/server-hmac.key"),
            gateway_key_encryption_key: PathBuf::from("secrets/gateway-kek.key"),
        }
    }
}

/// Who may create accounts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignupMode {
    /// Anyone with a verified e-mail address.
    #[default]
    Open,
    /// Reserved: invitations are not specified yet, so this currently behaves like `closed`.
    Invite,
    /// Nobody; `signup/start` answers `403 signup_closed`.
    Closed,
}

impl SignupMode {
    /// The value reported in `/v1/meta`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Invite => "invite",
            Self::Closed => "closed",
        }
    }
}

/// `[accounts]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AccountsConfig {
    /// `open` (default), `invite` or `closed`.
    pub signup: SignupMode,
    /// Minimum client version per platform, e.g. `{ ios = "1.0.0" }`. Older clients get
    /// `426 client_too_old`.
    pub min_client_versions: BTreeMap<String, String>,
    /// Every `/v1` request must carry `TDrive-Client: <platform>/<semver>`
    /// (`400 client_header_required` otherwise).
    pub require_client_header: bool,
}

impl Default for AccountsConfig {
    fn default() -> Self {
        Self {
            signup: SignupMode::Open,
            min_client_versions: BTreeMap::new(),
            require_client_header: true,
        }
    }
}

/// How mail leaves the server.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum EmailMode {
    /// Development only: prints messages (including codes) to standard output. Refused unless
    /// `server.public_url` is an `http://localhost…` URL.
    #[default]
    Log,
    /// SMTP submission.
    Smtp,
}

/// `[email]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct EmailConfig {
    /// `log` (default, development only) or `smtp`.
    pub mode: EmailMode,
    /// `smtp://user@host:587?tls=required` or `smtps://user@host:465`. No password in the URL.
    pub smtp_url: Option<String>,
    /// File holding the SMTP password.
    pub smtp_password_file: Option<PathBuf>,
    /// `From:` header, e.g. `tDrive <no-reply@example.com>`.
    pub from: String,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            mode: EmailMode::Log,
            smtp_url: None,
            smtp_password_file: None,
            from: "tDrive <no-reply@localhost>".to_owned(),
        }
    }
}

/// Push mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PushMode {
    /// No push; clients sync on launch, foreground and background refresh.
    #[default]
    Off,
    /// Direct APNs with the operator's provider key (the instance that owns the app's team).
    Apns,
    /// Through a push relay (self-hosted instances): one sealed token per wake-up request.
    Relay,
}

impl PushMode {
    /// The value reported in `/v1/meta`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Apns => "apns",
            Self::Relay => "relay",
        }
    }
}

/// `[push]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PushConfig {
    /// `off` (default), `apns` or `relay`.
    pub mode: PushMode,
    /// APNs topics (bundle ids) that devices may register push tokens for. Empty: every
    /// registration is refused with `400 invalid_topic`.
    pub apns_topics: Vec<String>,
    /// 10-character Apple Developer Team ID (`iss` of the provider token). `apns` mode and the
    /// relay role.
    pub apns_team_id: Option<String>,
    /// 10-character Key ID of the `.p8` APNs auth key (`kid`).
    pub apns_key_id: Option<String>,
    /// The `.p8` APNs auth key (PKCS#8 PEM, P-256), mode 0600.
    pub apns_key_file: Option<PathBuf>,
    /// APNs production endpoint.
    pub apns_url: String,
    /// APNs sandbox (development) endpoint.
    pub apns_sandbox_url: String,
    /// Minimum time between two background pushes to one device (Apple: two or three per hour).
    pub min_interval_secs: u64,
    /// Minimum time between two File Provider pushes to one device.
    pub fileprovider_min_interval_secs: u64,
    /// Ops arriving within this window after the first one share one push.
    pub debounce_millis: u64,
    /// Bundle ids (a subset of `apns_topics`) of the apps that adopt gateway uploads (tPhotos).
    /// Their background tokens are woken when a gateway upload is stored — and only then, not
    /// for op-log activity. Empty: a stored upload wakes every token of the account, at the
    /// ordinary intervals.
    pub upload_topics: Vec<String>,
    /// Minimum time between two upload pushes to one device of `upload_topics` (a burst of
    /// uploads is one push per this interval, plus a trailing one).
    pub upload_min_interval_secs: u64,
    /// One reminder push this long after the last stored upload if stored uploads of the account
    /// still wait for adoption. 0: no reminder.
    pub upload_reminder_secs: u64,
    /// `apns-expiration`: how long APNs keeps an undelivered push.
    pub expiration_secs: i64,
    /// `relay` mode: base URL of the push relay (e.g. `https://push.example.com`).
    pub relay_url: Option<String>,
    /// `relay` mode: this installation's id at the relay (UUID).
    pub relay_installation_id: Option<String>,
    /// `relay` mode: file holding this installation's relay secret (`tdr1_…`), mode 0600.
    pub relay_secret_file: Option<PathBuf>,
    /// `relay` mode: random delay (0..this) before each forwarded wake-up, so the relay cannot
    /// group one account's devices by arrival time.
    pub relay_jitter_millis: u64,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            mode: PushMode::Off,
            apns_topics: Vec::new(),
            apns_team_id: None,
            apns_key_id: None,
            apns_key_file: None,
            apns_url: "https://api.push.apple.com".to_owned(),
            apns_sandbox_url: "https://api.sandbox.push.apple.com".to_owned(),
            min_interval_secs: 1200,
            fileprovider_min_interval_secs: 60,
            debounce_millis: 2000,
            upload_topics: Vec::new(),
            upload_min_interval_secs: 45,
            upload_reminder_secs: 900,
            expiration_secs: 86_400,
            relay_url: None,
            relay_installation_id: None,
            relay_secret_file: None,
            relay_jitter_millis: 5000,
        }
    }
}

/// `[relay]` section: the push-relay role. Needs the APNs credentials of
/// `[push]`; independent of `push.mode`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    /// Serve `POST /v1/relay/push` for registered installations.
    pub enabled: bool,
    /// X25519 secret key that opens relay-sealed device tokens (`tdrive-server relay keygen`).
    /// Its public key is built into the app; never regenerate it casually.
    pub secret_key_file: PathBuf,
    /// Bundle ids the relay pushes for (a sealed token naming another topic is refused).
    pub topics: Vec<String>,
    /// Wake-up requests per installation and minute.
    pub per_installation_per_min: f64,
    /// Wake-ups per device token and hour (coalescing at the relay).
    pub per_token_per_hour: f64,
    /// Wake-ups per second over all installations.
    pub global_per_sec: f64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            secret_key_file: PathBuf::from("secrets/relay-x25519.key"),
            topics: Vec::new(),
            per_installation_per_min: 600.0,
            per_token_per_hour: 12.0,
            global_per_sec: 500.0,
        }
    }
}

/// When the gateway sends `104` to a request without `Upload-Draft-Interop-Version`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum InteropPolicy {
    /// As Apple's `PhotoKit` article shows: `104` for any request with a completeness field,
    /// unless it names an unsupported interop version.
    #[default]
    Apple,
    /// Draft Appendix B: `104` only with a supported interop version.
    Strict,
}

/// `[gateway]` section: the upload gateway.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs, clippy::struct_excessive_bools)] // each field is documented in config.example.toml
pub struct GatewayConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub public_url: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub allow_plain_http: bool,
    pub temp_dir: PathBuf,
    pub max_upload_bytes: u64,
    pub max_age_secs: i64,
    pub account_temp_bytes: u64,
    pub global_temp_bytes: u64,
    pub account_receiving_uploads: usize,
    pub uploads_per_account_per_hour: f64,
    pub upload_token_lifetime_days: i64,
    pub upload_tokens_per_account: i64,
    pub interop_versions: Vec<u32>,
    pub interop_policy: InteropPolicy,
    pub client_meta_max_bytes: usize,
    pub sftp_connections_per_account: usize,
    pub sftp_connections_global: usize,
    pub sftp_hash_command: String,
    pub sftp_timeout_secs: u64,
    pub retry_initial_secs: u64,
    pub retry_max_secs: u64,
    pub retry_max_attempts: i64,
    pub connections_max: usize,
    pub connections_per_ip: usize,
    pub connections_ipv6_prefix: u8,
    pub handshake_timeout_secs: u64,
    pub first_byte_timeout_secs: u64,
    pub head_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub body_timeout_secs: u64,
    pub min_body_rate_bytes_per_sec: u64,
    pub min_body_rate_grace_secs: u64,
    pub account_pending_uploads: i64,
    pub delivery_max_age_secs: i64,
    pub sftp_connect_timeout_secs: u64,
    pub sftp_attempt_base_secs: u64,
    pub sftp_attempt_min_bytes_per_sec: u64,
    pub sftp_connections_failing: usize,
    pub breaker_initial_secs: u64,
    pub storage_ports: Vec<u16>,
    pub storage_allow_private: bool,
    pub storage_allow_loopback: bool,
    pub verify_per_account_per_hour: f64,
    pub account_bytes_per_day: u64,
    pub storage_host_suffixes: Vec<String>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 8443)),
            public_url: None,
            tls_cert: None,
            tls_key: None,
            allow_plain_http: false,
            temp_dir: PathBuf::from("data/uploads"),
            max_upload_bytes: 32 << 30,
            max_age_secs: 72 * 3600,
            account_temp_bytes: 10 << 30,
            global_temp_bytes: 0,
            account_receiving_uploads: 4,
            uploads_per_account_per_hour: 3600.0,
            upload_token_lifetime_days: 30,
            upload_tokens_per_account: 1000,
            interop_versions: (3..=11).collect(),
            interop_policy: InteropPolicy::Apple,
            client_meta_max_bytes: 4096,
            sftp_connections_per_account: 2,
            sftp_connections_global: 32,
            sftp_hash_command: "sha256sum".to_owned(),
            sftp_timeout_secs: 60,
            retry_initial_secs: 60,
            retry_max_secs: 6 * 3600,
            retry_max_attempts: 20,
            connections_max: 1024,
            connections_per_ip: 64,
            connections_ipv6_prefix: 64,
            handshake_timeout_secs: 10,
            first_byte_timeout_secs: 10,
            head_timeout_secs: 10,
            idle_timeout_secs: 30,
            body_timeout_secs: 60,
            min_body_rate_bytes_per_sec: 2048,
            min_body_rate_grace_secs: 60,
            account_pending_uploads: 1000,
            delivery_max_age_secs: 14 * 86_400,
            sftp_connect_timeout_secs: 20,
            sftp_attempt_base_secs: 300,
            sftp_attempt_min_bytes_per_sec: 64 * 1024,
            sftp_connections_failing: 8,
            breaker_initial_secs: 30,
            storage_ports: vec![22, 23],
            storage_allow_private: false,
            storage_allow_loopback: false,
            verify_per_account_per_hour: 10.0,
            account_bytes_per_day: 0,
            storage_host_suffixes: Vec::new(),
        }
    }
}

/// `[limits]` section: everything in the rate limits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct LimitsConfig {
    // --- op log (3.6, 3.7)
    pub op_payload_max_bytes: usize,
    pub op_batch_max_ops: usize,
    pub op_request_max_bytes: usize,
    pub op_page_max_ops: u32,
    pub op_page_max_bytes: usize,
    pub op_log_max_bytes_per_account: i64,
    pub op_rate_per_sec: f64,
    pub op_rate_burst: f64,
    pub op_retention_days: i64,
    pub snapshot_min_age_hours: i64,
    pub snapshots_kept: i64,
    pub snapshot_min_interval_secs: u64,
    pub snapshot_locator_max_bytes: usize,
    pub compaction_interval_secs: u64,
    // --- accounts and devices
    pub devices_per_account: i64,
    pub session_lifetime_days: i64,
    pub storage_connection_max_bytes: usize,
    pub key_material_max_bytes: usize,
    pub session_requests_per_min: f64,
    // --- authentication (1.9)
    pub auth_ipv6_prefix: u8,
    pub mail_start_per_ip_per_hour: f64,
    pub mail_resend_interval_secs: i64,
    pub mail_global_per_hour: f64,
    pub mail_recovery_reserved_per_hour: f64,
    pub verify_per_ip_per_hour: f64,
    pub code_max_attempts: i64,
    pub recovery_verify_per_email_and_source_per_day: f64,
    pub login_per_ip_per_min: f64,
    pub login_per_ip_per_hour: f64,
    pub login_per_email_and_source_per_15min: f64,
    pub login_unfamiliar_per_email_per_hour: f64,
    pub reauth_per_session_per_15min: f64,
    pub login_backoff_max_secs: u64,
    pub auth_other_per_ip_per_min: f64,
    pub pending_logins_max: usize,
    pub login_state_ttl_secs: i64,
    // --- WebSocket (5.1, 3.7)
    pub ws_per_device: usize,
    pub ws_per_account: usize,
    pub ws_heartbeat_secs: u64,
    pub ws_idle_timeout_secs: u64,
    pub ws_hello_timeout_secs: u64,
    pub ws_outbound_buffer_bytes: usize,
    pub ws_slow_consumer_secs: u64,
    pub ws_inline_max_bytes: usize,
    // --- account export
    pub export_per_account_per_hour: f64,
    // --- device pairing by QR code (`[limits.pairing]`)
    pub pairing: PairingLimits,
}

/// `[limits.pairing]`: lifetimes and limits of pairing links. The
/// defaults are the specified values; each key is documented in `config.example.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
#[allow(missing_docs)] // each field is documented in config.example.toml
pub struct PairingLimits {
    pub link_ttl_secs: i64,
    pub hello_extension_secs: i64,
    pub claim_window_secs: i64,
    pub max_links: usize,
    pub create_per_minute: f64,
    pub create_per_hour: f64,
    pub create_per_56_per_hour: f64,
    pub create_per_48_per_hour: f64,
    pub poll_per_sec: f64,
    pub poll_burst: f64,
    pub bad_tokens: u32,
    pub hello_per_hour: f64,
    pub approve_per_hour: f64,
    pub active_per_account: usize,
}

impl Default for PairingLimits {
    fn default() -> Self {
        Self {
            link_ttl_secs: 600,
            hello_extension_secs: 180,
            claim_window_secs: 60,
            max_links: 100_000,
            create_per_minute: 10.0,
            create_per_hour: 60.0,
            create_per_56_per_hour: 120.0,
            create_per_48_per_hour: 300.0,
            poll_per_sec: 1.0,
            poll_burst: 2.0,
            bad_tokens: 5,
            hello_per_hour: 20.0,
            approve_per_hour: 20.0,
            active_per_account: 3,
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            op_payload_max_bytes: 64 * 1024,
            op_batch_max_ops: 500,
            op_request_max_bytes: 4 * 1024 * 1024,
            op_page_max_ops: 1000,
            op_page_max_bytes: 8 * 1024 * 1024,
            op_log_max_bytes_per_account: 512 * 1024 * 1024,
            op_rate_per_sec: 50.0,
            op_rate_burst: 20_000.0,
            op_retention_days: 30,
            snapshot_min_age_hours: 168,
            snapshots_kept: 10,
            snapshot_min_interval_secs: 60,
            snapshot_locator_max_bytes: 4096,
            compaction_interval_secs: 3600,
            devices_per_account: 50,
            session_lifetime_days: 180,
            storage_connection_max_bytes: 16 * 1024,
            key_material_max_bytes: 4096,
            session_requests_per_min: 600.0,
            auth_ipv6_prefix: 64,
            mail_start_per_ip_per_hour: 5.0,
            mail_resend_interval_secs: 300,
            mail_global_per_hour: 1000.0,
            mail_recovery_reserved_per_hour: 200.0,
            verify_per_ip_per_hour: 30.0,
            code_max_attempts: 5,
            recovery_verify_per_email_and_source_per_day: 10.0,
            login_per_ip_per_min: 20.0,
            login_per_ip_per_hour: 200.0,
            login_per_email_and_source_per_15min: 10.0,
            login_unfamiliar_per_email_per_hour: 30.0,
            reauth_per_session_per_15min: 10.0,
            login_backoff_max_secs: 3600,
            auth_other_per_ip_per_min: 60.0,
            pending_logins_max: 100_000,
            login_state_ttl_secs: 120,
            ws_per_device: 3,
            ws_per_account: 20,
            ws_heartbeat_secs: 25,
            ws_idle_timeout_secs: 60,
            ws_hello_timeout_secs: 10,
            ws_outbound_buffer_bytes: 256 * 1024,
            ws_slow_consumer_secs: 30,
            ws_inline_max_bytes: 64 * 1024,
            export_per_account_per_hour: 4.0,
            pairing: PairingLimits::default(),
        }
    }
}

/// `[metrics]` section.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Serve Prometheus metrics on a separate listener.
    pub enabled: bool,
    /// Address of the metrics listener; keep it private.
    pub listen: SocketAddr,
    /// Allow a `listen` address that is not loopback (the metrics have no authentication).
    pub allow_non_loopback: bool,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 9091)),
            allow_non_loopback: false,
        }
    }
}

/// Why the configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file passed with `--config` / `TDRIVE_CONFIG` does not exist.
    #[error("configuration file {0} does not exist")]
    Missing(PathBuf),
    /// A value has the wrong type, a key is unknown, or the TOML does not parse.
    #[error("invalid configuration: {0}")]
    Invalid(#[from] Box<figment::Error>),
    /// The values parse but are inconsistent or unsafe.
    #[error("invalid configuration: {0}")]
    Rejected(String),
}

/// A parsed `trusted_proxies` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange {
    addr: IpAddr,
    prefix: u8,
}

impl IpRange {
    /// Parses `1.2.3.4`, `10.0.0.0/8` or `fd00::/8`.
    ///
    /// # Errors
    ///
    /// Returns a message for malformed input.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr =
            addr.trim().parse().map_err(|_| format!("bad IP address in {text:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().map_err(|_| format!("bad prefix in {text:?}"))?,
            None => max,
        };
        if prefix > max {
            return Err(format!("prefix too long in {text:?}"));
        }
        Ok(Self { addr, prefix })
    }

    /// Whether `ip` lies in this range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// Maps IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to IPv4.
#[must_use]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

impl Config {
    /// Loads defaults, then `file` (if given; it must exist), then `TDRIVE_*` environment
    /// variables.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn load(file: Option<&Path>) -> Result<Self, ConfigError> {
        let mut figment = Figment::from(Serialized::defaults(Config::default()));
        if let Some(path) = file {
            if !path.exists() {
                return Err(ConfigError::Missing(path.to_path_buf()));
            }
            figment = figment.merge(Toml::file_exact(path));
        }
        figment = figment.merge(
            Env::prefixed(ENV_PREFIX)
                // TDRIVE_CONFIG names the file; it is not a setting.
                .filter(|key| !key.as_str().eq_ignore_ascii_case("config"))
                .split("__"),
        );
        figment.extract().map_err(|e| ConfigError::Invalid(Box::new(e)))
    }

    /// Checks consistency and safety rules that the types cannot express. Run before serving.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Rejected`] with a human-readable reason.
    #[allow(clippy::too_many_lines)] // one rule after another
    pub fn validate(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        if let Some(url) = &self.server.public_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return reject(format!("server.public_url must be an http(s) URL, got {url:?}"));
        }
        for entry in &self.server.trusted_proxies {
            IpRange::parse(entry)
                .map_err(|e| ConfigError::Rejected(format!("server.trusted_proxies: {e}")))?;
        }
        let s = &self.server;
        let source_ok = (s.source_url.starts_with("https://")
            || s.source_url.starts_with("http://"))
            && s.source_url.bytes().all(|b| b.is_ascii_graphic() && !b"\"<>".contains(&b));
        if !source_ok {
            return reject(format!(
                "server.source_url must be an http(s) URL of this server's source code (the \
                 AGPL requires offering it), got {:?}",
                s.source_url
            ));
        }
        if !s.listen.ip().is_loopback() && !s.allow_plain_http_on_public_interface {
            return reject(format!(
                "server.listen = {} is not a loopback address, but this listener speaks plain HTTP. Put a \
                 TLS-terminating reverse proxy in front, make sure only the proxy can reach this port, and \
                 set server.allow_plain_http_on_public_interface = true to confirm (see README, \"Listening\")",
                s.listen
            ));
        }
        if s.connections_max == 0
            || s.header_read_timeout_secs == 0
            || s.body_read_timeout_secs == 0
            || s.request_timeout_secs == 0
            || s.connections_per_ip == 0
            || s.send_grace_secs == 0
            || s.send_min_rate == 0
        {
            return reject(
                "server: connections_max, connections_per_ip, send_min_rate and the timeouts must be \
                 positive"
                    .to_owned(),
            );
        }
        if s.response_memory_bytes < 16 << 20 {
            return reject("server.response_memory_bytes must be at least 16777216".to_owned());
        }
        let m = &self.metrics;
        if m.enabled && !m.listen.ip().is_loopback() && !m.allow_non_loopback {
            return reject(format!(
                "metrics.listen = {} is not a loopback address, but the metrics have no \
                 authentication. Set metrics.allow_non_loopback = true only if a private network you \
                 control is the only way in",
                m.listen
            ));
        }
        match self.email.mode {
            EmailMode::Log => {
                let local = self.server.public_url.as_deref().is_some_and(is_localhost_url);
                if !local {
                    return reject(
                        "email.mode = \"log\" prints verification codes and is only allowed when \
                         server.public_url is an http://localhost URL; configure email.mode = \"smtp\""
                            .to_owned(),
                    );
                }
            }
            EmailMode::Smtp => {
                let Some(url) = &self.email.smtp_url else {
                    return reject("email.mode = \"smtp\" needs email.smtp_url".to_owned());
                };
                if !(url.starts_with("smtp://") || url.starts_with("smtps://")) {
                    return reject("email.smtp_url must start with smtp:// or smtps://".to_owned());
                }
                if url.split_once("://").is_some_and(|(_, rest)| {
                    rest.split('/').next().is_some_and(|authority| {
                        authority
                            .rsplit_once('@')
                            .is_some_and(|(userinfo, _)| userinfo.contains(':'))
                    })
                }) {
                    return reject(
                        "email.smtp_url must not contain a password; use email.smtp_password_file"
                            .to_owned(),
                    );
                }
                if self.email.from.parse::<lettre::message::Mailbox>().is_err() {
                    return reject(format!(
                        "email.from is not a valid mailbox: {:?}",
                        self.email.from
                    ));
                }
            }
        }
        self.validate_push()?;
        self.validate_gateway()?;
        self.validate_shares()?;
        self.validate_managed()?;
        self.validate_web_app()?;
        for (platform, version) in &self.accounts.min_client_versions {
            if !crate::api::PLATFORMS.contains(&platform.as_str()) {
                return reject(format!(
                    "accounts.min_client_versions: unknown platform {platform:?}"
                ));
            }
            if crate::api::parse_version(version).is_none() {
                return reject(format!(
                    "accounts.min_client_versions.{platform}: bad version {version:?}"
                ));
            }
        }
        let l = &self.limits;
        if l.op_payload_max_bytes == 0
            || l.op_batch_max_ops == 0
            || l.op_page_max_ops == 0
            || l.op_rate_per_sec <= 0.0
            || l.op_rate_burst < 1.0
            || l.devices_per_account < 1
            || l.session_lifetime_days < 1
            || l.ws_per_device == 0
            || l.ws_per_account == 0
            || l.ws_heartbeat_secs == 0
            || l.ws_idle_timeout_secs <= l.ws_heartbeat_secs
            || l.code_max_attempts < 1
            || l.login_state_ttl_secs < 1
            || l.pending_logins_max == 0
            || !(32..=128).contains(&l.auth_ipv6_prefix)
            || l.mail_resend_interval_secs < 0
            || l.mail_recovery_reserved_per_hour < 0.0
            || l.mail_recovery_reserved_per_hour >= l.mail_global_per_hour
            || l.login_per_email_and_source_per_15min < 1.0
            || l.login_unfamiliar_per_email_per_hour < 1.0
            || l.reauth_per_session_per_15min < 1.0
        {
            return reject(
                "limits: a limit is zero or inconsistent (see config.example.toml)".to_owned(),
            );
        }
        if l.op_request_max_bytes < l.op_payload_max_bytes {
            return reject(
                "limits.op_request_max_bytes must be at least op_payload_max_bytes".to_owned(),
            );
        }
        let p = &l.pairing;
        if p.link_ttl_secs < 1
            || p.hello_extension_secs < 1
            || p.claim_window_secs < 1
            || p.max_links == 0
            || p.create_per_minute < 1.0
            || p.create_per_hour < 1.0
            || p.create_per_56_per_hour < 1.0
            || p.create_per_48_per_hour < 1.0
            || p.poll_per_sec <= 0.0
            || p.poll_burst < 1.0
            || p.bad_tokens == 0
            || p.hello_per_hour < 1.0
            || p.approve_per_hour < 1.0
            || p.active_per_account == 0
        {
            return reject(
                "limits.pairing: a limit is zero or inconsistent (see config.example.toml)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    fn validate_push(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        let p = &self.push;
        for (key, url) in
            [("push.apns_url", &p.apns_url), ("push.apns_sandbox_url", &p.apns_sandbox_url)]
        {
            if !is_https_or_loopback(url) {
                return reject(format!(
                    "{key} must be an https:// URL (http:// only for localhost)"
                ));
            }
        }
        let needs_apns = p.mode == PushMode::Apns || self.relay.enabled;
        if needs_apns {
            let id_ok = |v: &Option<String>| {
                v.as_deref()
                    .is_some_and(|s| s.len() == 10 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            };
            if !id_ok(&p.apns_team_id) || !id_ok(&p.apns_key_id) {
                return reject(
                    "push.apns_team_id and push.apns_key_id must be the 10-character Apple ids"
                        .to_owned(),
                );
            }
            if p.apns_key_file.is_none() {
                return reject(
                    "push.apns_key_file (the .p8 APNs auth key) is required for APNs".to_owned(),
                );
            }
            if p.apns_topics.is_empty() && p.mode == PushMode::Apns {
                return reject("push.apns_topics must list the app's bundle ids".to_owned());
            }
        }
        if p.mode == PushMode::Relay {
            match &p.relay_url {
                Some(url) if is_https_or_loopback(url) => {}
                _ => {
                    return reject(
                        "push.mode = \"relay\" needs push.relay_url (https://)".to_owned(),
                    );
                }
            }
            if p.relay_installation_id.as_deref().and_then(crate::crypto::parse_uuid).is_none() {
                return reject(
                    "push.relay_installation_id must be the UUID the relay operator issued"
                        .to_owned(),
                );
            }
            if p.relay_secret_file.is_none() {
                return reject("push.relay_secret_file is required in relay mode".to_owned());
            }
        }
        if p.min_interval_secs == 0 || p.expiration_secs < 0 {
            return reject("push.min_interval_secs must be positive".to_owned());
        }
        if p.upload_topics.iter().any(|t| !p.apns_topics.contains(t)) {
            return reject("push.upload_topics must be a subset of push.apns_topics".to_owned());
        }
        if !p.upload_topics.is_empty() && p.upload_min_interval_secs == 0 {
            return reject("push.upload_min_interval_secs must be positive".to_owned());
        }
        if self.relay.enabled && self.relay.topics.is_empty() {
            return reject("relay.topics must list the app's bundle ids".to_owned());
        }
        Ok(())
    }

    fn validate_gateway(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        let g = &self.gateway;
        if !g.enabled {
            return Ok(());
        }
        let tls = g.tls_cert.is_some() && g.tls_key.is_some();
        if g.tls_cert.is_some() != g.tls_key.is_some() {
            return reject("gateway.tls_cert and gateway.tls_key go together".to_owned());
        }
        if !tls && !g.allow_plain_http {
            return reject(
                "gateway.enabled needs gateway.tls_cert and gateway.tls_key; plain HTTP only with \
                 gateway.allow_plain_http = true (development)"
                    .to_owned(),
            );
        }
        if let Some(url) = &g.public_url {
            let ok =
                url.starts_with("https://") || (g.allow_plain_http && url.starts_with("http://"));
            if !ok || url.trim_end_matches('/').matches('/').count() != 2 {
                return reject(
                    "gateway.public_url must be a bare https:// origin (no path)".to_owned(),
                );
            }
        }
        if g.interop_versions.is_empty() || g.interop_versions.iter().any(|v| !(2..=99).contains(v))
        {
            return reject("gateway.interop_versions must list draft interop versions".to_owned());
        }
        if g.max_upload_bytes == 0
            || g.max_age_secs < 60
            || g.account_receiving_uploads == 0
            || g.sftp_connections_per_account == 0
            || g.sftp_connections_global == 0
            || g.connections_max == 0
            || g.connections_per_ip == 0
            || g.retry_max_attempts < 1
            || g.retry_initial_secs == 0
            || g.upload_token_lifetime_days < 1
            || g.head_timeout_secs == 0
            || g.idle_timeout_secs == 0
            || g.handshake_timeout_secs == 0
            || g.first_byte_timeout_secs == 0
            || g.body_timeout_secs == 0
            || !(32..=128).contains(&g.connections_ipv6_prefix)
            || g.account_pending_uploads < 1
            || g.delivery_max_age_secs < 3600
            || g.sftp_connect_timeout_secs == 0
            || g.sftp_attempt_base_secs == 0
            || g.sftp_attempt_min_bytes_per_sec == 0
            || g.sftp_connections_failing == 0
            || g.sftp_connections_failing > g.sftp_connections_global
            || g.breaker_initial_secs == 0
            || g.verify_per_account_per_hour < 1.0
            || g.storage_ports.is_empty()
            || g.storage_ports.contains(&0)
        {
            return reject(
                "gateway: a limit is zero or inconsistent (see config.example.toml)".to_owned(),
            );
        }
        if !g.sftp_hash_command.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-/".contains(&b))
        {
            return reject(
                "gateway.sftp_hash_command may only contain [A-Za-z0-9 ._/-]".to_owned(),
            );
        }
        for suffix in &g.storage_host_suffixes {
            if !valid_host_suffix(suffix) {
                return reject(format!(
                    "gateway.storage_host_suffixes: {suffix:?} is not a host suffix; write it with \
                     the leading dot, e.g. \".your-storagebox.de\""
                ));
            }
        }
        Ok(())
    }

    fn validate_shares(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        let s = &self.shares;
        if !s.enabled {
            return Ok(());
        }
        match &s.public_url {
            Some(url)
                if (url.starts_with("https://") || is_localhost_url(url))
                    && url.trim_end_matches('/').matches('/').count() == 2
                    && !url.contains(['?', '#', '@']) => {}
            _ => {
                return reject(
                    "shares.enabled needs shares.public_url, a bare https:// origin such as \
                     https://share.example.com (http:// only for localhost)"
                        .to_owned(),
                );
            }
        }
        if !s.listen.ip().is_loopback() && !self.server.allow_plain_http_on_public_interface {
            return reject(format!(
                "shares.listen = {} is not a loopback address, but the share listener speaks plain HTTP \
                 behind the share host's TLS proxy; set server.allow_plain_http_on_public_interface = true \
                 to confirm that only the proxy can reach it",
                s.listen
            ));
        }
        if s.listen == self.server.listen
            || (self.metrics.enabled && s.listen == self.metrics.listen)
            || (self.gateway.enabled && s.listen == self.gateway.listen)
        {
            return reject("shares.listen must differ from the other listeners".to_owned());
        }
        if let Some(email) = &s.report_email
            && email.parse::<lettre::Address>().is_err()
        {
            return reject("shares.report_email is not an e-mail address".to_owned());
        }
        if s.max_lifetime_days < 1
            || s.max_live_per_account < 1
            || s.creations_per_account_per_hour < 1.0
            || s.max_rows_per_account < s.max_live_per_account
            || s.retention_days < 1
            || s.requests_per_share_per_min < 1.0
            || s.requests_per_ip_per_min < 1.0
            || s.streams_per_share == 0
            || s.streams_per_account < s.streams_per_share
            || s.streams_per_ip == 0
            || s.egress_per_account_per_day == 0
            || s.recheck_bytes == 0
            || s.recheck_secs == 0
            || s.sftp_connections_per_account == 0
            || s.sftp_connections_per_destination == 0
            || s.sftp_connections_global == 0
            || s.sftp_connect_timeout_secs == 0
            || s.sftp_read_timeout_secs == 0
            || s.sftp_wait_secs == 0
            || s.reports_per_ip_per_hour < 1.0
            || s.reports_global_per_hour < 1.0
            || s.report_mails_per_hour < 1.0
            || s.report_retention_days < 1
            || s.connections_max == 0
            || s.connections_per_ip == 0
            || s.storage_ports.is_empty()
            || s.storage_ports.contains(&0)
        {
            return reject(
                "shares: a limit is zero or inconsistent (see config.example.toml)".to_owned(),
            );
        }
        for suffix in &s.storage_host_suffixes {
            if !valid_host_suffix(suffix) {
                return reject(format!(
                    "shares.storage_host_suffixes: {suffix:?} is not a host suffix; write it with the \
                     leading dot, e.g. \".your-storagebox.de\""
                ));
            }
        }
        Ok(())
    }

    fn validate_managed(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        let a = &self.admin;
        if a.enabled {
            if a.token_file.as_os_str().is_empty() {
                return reject("admin.enabled needs admin.token_file".to_owned());
            }
            if !a.listen.ip().is_loopback() && !a.allow_non_loopback {
                return reject(format!(
                    "admin.listen = {} is not a loopback address; the admin API must only be reachable \
                     from this machine (the web panel on the same host). Set admin.allow_non_loopback = true \
                     only if a private network you control is the only way in",
                    a.listen
                ));
            }
            let others = [
                Some(self.server.listen),
                self.metrics.enabled.then_some(self.metrics.listen),
                self.gateway.enabled.then_some(self.gateway.listen),
                self.shares.enabled.then_some(self.shares.listen),
            ];
            if others.contains(&Some(a.listen)) {
                return reject("admin.listen must differ from the other listeners".to_owned());
            }
        }
        let m = &self.managed_storage;
        if !m.enabled {
            return Ok(());
        }
        if m.storage_box_id == 0 {
            return reject(
                "managed_storage.enabled needs managed_storage.storage_box_id".to_owned(),
            );
        }
        if m.hetzner_token_file.as_os_str().is_empty() {
            return reject(
                "managed_storage.enabled needs managed_storage.hetzner_token_file".to_owned(),
            );
        }
        if !is_https_or_loopback(&m.hetzner_api_base)
            || m.hetzner_api_base.contains(['?', '#', '@'])
        {
            return reject(
                "managed_storage.hetzner_api_base must be an https:// URL (http:// only for localhost)"
                    .to_owned(),
            );
        }
        let prefix_ok = !m.home_prefix.is_empty()
            && m.home_prefix.len() <= 128
            && m.home_prefix.split('/').all(|s| {
                !s.is_empty()
                    && s != "."
                    && s != ".."
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            });
        if !prefix_ok {
            return reject(
                "managed_storage.home_prefix must be a relative path of [A-Za-z0-9._-] segments"
                    .to_owned(),
            );
        }
        if m.du_command.trim().is_empty()
            || !m.du_command.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-/".contains(&b))
        {
            return reject(
                "managed_storage.du_command may only contain [A-Za-z0-9 ._/-]".to_owned(),
            );
        }
        if m.ssh_port == 0
            || m.measure_interval_secs < 60
            || (m.hard_limit_percent != 0 && m.hard_limit_percent < 100)
            || m.hard_limit_percent > 1000
            || m.invite_ttl_days < 1
            || m.password_retention_hours < 1
        {
            return reject(
                "managed_storage: a limit is zero or inconsistent (see config.example.toml)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Parsed `server.trusted_proxies` (call [`Self::validate`] first).
    #[must_use]
    pub fn trusted_proxies(&self) -> Vec<IpRange> {
        self.server.trusted_proxies.iter().filter_map(|e| IpRange::parse(e).ok()).collect()
    }
}

/// A `gateway.storage_host_suffixes` entry: `.` followed by at least one host label
/// (`.your-storagebox.de`). Without the leading dot `evilyour-storagebox.de` would match.
fn valid_host_suffix(suffix: &str) -> bool {
    suffix.strip_prefix('.').is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 253
            && rest.split('.').all(|label| {
                !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    })
}

/// `https://…`, or `http://` to a loopback host (tests, local relays).
impl Config {
    /// `[web_app]`. The session limits apply to every `web` device, so they are
    /// checked also with the app listener off.
    fn validate_web_app(&self) -> Result<(), ConfigError> {
        let reject = |msg: String| Err(ConfigError::Rejected(msg));
        let w = &self.web_app;
        if w.session_absolute_secs < 60
            || w.session_idle_secs < 60
            || w.session_idle_secs > w.session_absolute_secs
        {
            return reject(
                "web_app: session_absolute_secs and session_idle_secs must be at least 60, and idle \
                 at most absolute"
                    .to_owned(),
            );
        }
        if !w.enabled {
            return Ok(());
        }
        let host_ok = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        };
        if w.app_host.as_deref().is_some_and(|h| !host_ok(h)) {
            return reject(
                "web_app.app_host must be a bare host name, e.g. app.example.com".into(),
            );
        }
        match w.effective_origin() {
            Some(o)
                if (o.starts_with("https://") || is_localhost_url(&o))
                    && o.matches('/').count() == 2
                    && !o.contains(['?', '#', '@'])
                    && o.split("://").nth(1).is_some_and(host_ok) => {}
            _ => {
                return reject(
                    "web_app.enabled needs web_app.app_host (or web_app.origin, a bare https:// origin \
                     such as https://app.example.com; http:// only for localhost)"
                        .to_owned(),
                );
            }
        }
        let origin_host = w.effective_rp_id().unwrap_or_default();
        if let Some(rp) = &w.rp_id {
            let host = w
                .effective_origin()
                .and_then(|o| o.split("://").nth(1).map(str::to_owned))
                .unwrap_or_default();
            let host = host.split(':').next().unwrap_or_default();
            if !(host == rp || host.ends_with(&format!(".{rp}"))) {
                return reject(format!(
                    "web_app.rp_id {rp:?} must be the origin's host or a registrable suffix of it"
                ));
            }
        } else if origin_host.is_empty() {
            return reject("web_app: cannot derive the WebAuthn rp_id".to_owned());
        }
        if !w.listen.ip().is_loopback() && !self.server.allow_plain_http_on_public_interface {
            return reject(format!(
                "web_app.listen = {} is not a loopback address, but the app listener speaks plain HTTP \
                 behind the app host's TLS proxy; set server.allow_plain_http_on_public_interface = true \
                 to confirm that only the proxy can reach it",
                w.listen
            ));
        }
        if w.listen == self.server.listen
            || (self.metrics.enabled && w.listen == self.metrics.listen)
            || (self.gateway.enabled && w.listen == self.gateway.listen)
            || (self.shares.enabled && w.listen == self.shares.listen)
            || (self.admin.enabled && w.listen == self.admin.listen)
        {
            return reject("web_app.listen must differ from the other listeners".to_owned());
        }
        if w.rp_name.is_empty()
            || w.rp_name.len() > 64
            || !(5..=60).contains(&w.ws_ticket_ttl_secs)
            || w.streams_per_account == 0
            || w.egress_per_account_per_day == 0
            || w.sftp_connections_per_account == 0
            || w.sftp_connections_per_destination == 0
            || w.sftp_connections_global == 0
            || w.sftp_connect_timeout_secs == 0
            || w.sftp_read_timeout_secs == 0
            || w.sftp_wait_secs == 0
            || w.storage_ports.is_empty()
        {
            return reject(
                "web_app: a limit is zero or inconsistent (see config.example.toml)".to_owned(),
            );
        }
        Ok(())
    }
}

fn is_https_or_loopback(url: &str) -> bool {
    url.starts_with("https://") || is_localhost_url(url)
}

fn is_localhost_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default()
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
#[allow(clippy::result_large_err)] // figment::Jail closures return figment::Error
mod tests {
    use super::*;
    use figment::Jail;

    #[test]
    fn defaults_apply_without_file_or_env() {
        Jail::expect_with(|_| {
            assert_eq!(Config::load(None).unwrap(), Config::default());
            Ok(())
        });
    }

    #[test]
    fn env_overrides_file_and_config_path_variable_is_ignored() {
        Jail::expect_with(|jail| {
            jail.create_file(
                "server.toml",
                r#"
                [server]
                listen = "0.0.0.0:9000"
                [database]
                path = "/var/lib/tdrive/db.sqlite3"
                "#,
            )?;
            jail.set_env("TDRIVE_SERVER__LISTEN", "127.0.0.1:7000");
            jail.set_env("TDRIVE_LOG__FORMAT", "pretty");
            jail.set_env("TDRIVE_LIMITS__WS_PER_DEVICE", "5");
            jail.set_env(CONFIG_PATH_ENV, "server.toml");
            let config = Config::load(Some(Path::new("server.toml"))).unwrap();
            assert_eq!(config.server.listen, "127.0.0.1:7000".parse().unwrap());
            assert_eq!(config.database.path, PathBuf::from("/var/lib/tdrive/db.sqlite3"));
            assert_eq!(config.log.format, LogFormat::Pretty);
            assert_eq!(config.limits.ws_per_device, 5);
            Ok(())
        });
    }

    #[test]
    fn example_file_parses_and_documents_the_defaults() {
        Jail::expect_with(|_| {
            let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
            assert_eq!(Config::load(Some(&example)).unwrap(), Config::default());
            Ok(())
        });
    }

    /// The examples in `deploy/` that people copy: each must parse and pass validation when it is
    /// appended to a minimal configuration.
    #[test]
    fn deploy_examples_are_valid() {
        let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy");
        let load = |name: &str| {
            let mut config = None;
            Jail::expect_with(|_| {
                config = Some(Config::load(Some(&deploy.join(name))).unwrap());
                Ok(())
            });
            config.unwrap()
        };
        let config = load("config.example.toml");
        config.validate().unwrap();
        assert_eq!(config.server.public_url.as_deref(), Some("https://drive.example.com"));
        assert!(
            config.server.listen.ip().is_loopback() && !config.server.trusted_proxies.is_empty()
        );
        assert_eq!(config.email.mode, EmailMode::Smtp);
        assert_eq!(config.accounts.signup, SignupMode::Open, "closed after the first sign-up");

        let mut shares = load("shares.example.toml");
        shares.server = config.server.clone();
        shares.email = config.email.clone();
        shares.validate().unwrap();
        assert!(shares.shares.enabled);
        assert_eq!(shares.shares.public_url.as_deref(), Some("https://share.example.com"));
        assert_eq!(shares.shares.aasa_file, None, "the apps' own links are for their own host");
    }

    #[test]
    fn metrics_stay_on_loopback_unless_allowed() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.validate().unwrap();
        for addr in ["0.0.0.0:9091", "[::]:9091", "10.0.0.5:9091"] {
            config.metrics.listen = addr.parse().unwrap();
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("metrics.allow_non_loopback"), "{addr}: {err}");
        }
        config.metrics.allow_non_loopback = true;
        config.validate().unwrap();
        config.metrics = MetricsConfig { enabled: false, ..MetricsConfig::default() };
        config.metrics.listen = "0.0.0.0:9091".parse().unwrap();
        config.validate().unwrap();
    }

    #[test]
    fn the_source_url_must_be_a_plain_url() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        assert_eq!(config.server.source_url, SOURCE_URL);
        for bad in [
            "",
            "github.com/x",
            "javascript:alert(1)",
            "https://x/\r\nSet-Cookie: a",
            "https://x/\"><b>",
        ] {
            config.server.source_url = bad.into();
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("source_url"), "{bad:?}: {err}");
        }
        config.server.source_url = "https://git.example.com/me/tdrive?ref=v2".into();
        config.validate().unwrap();
    }

    #[test]
    fn managed_storage_and_admin_are_validated() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.managed_storage.enabled = true;
        assert!(config.validate().is_err(), "no storage box id");
        config.managed_storage.storage_box_id = 7;
        config.validate().unwrap();
        config.managed_storage.du_command = "du -s; rm -rf /".into();
        assert!(config.validate().is_err(), "shell metacharacters");
        config.managed_storage.du_command = "du -sk".into();
        config.managed_storage.home_prefix = "../escape".into();
        assert!(config.validate().is_err(), "home prefix escapes");
        config.managed_storage.home_prefix = "tdrive-users".into();
        config.managed_storage.hard_limit_percent = 50;
        assert!(config.validate().is_err(), "hard limit below the quota");
        config.managed_storage.hard_limit_percent = 0;
        config.validate().unwrap();
        config.managed_storage.hetzner_api_base = "http://api.hetzner.com/v1".into();
        assert!(config.validate().is_err(), "plain http to a public host");
        config.managed_storage.hetzner_api_base = "http://127.0.0.1:9/v1".into();
        config.validate().unwrap();

        config.admin.enabled = true;
        config.validate().unwrap();
        for addr in ["0.0.0.0:8093", "[::]:8093", "10.0.0.5:8093"] {
            config.admin.listen = addr.parse().unwrap();
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("admin.allow_non_loopback"), "{addr}: {err}");
        }
        config.admin.allow_non_loopback = true;
        config.validate().unwrap();
        config.admin.listen = config.server.listen;
        assert!(config.validate().is_err(), "same address as the API");
    }

    #[test]
    fn unknown_keys_and_missing_files_are_errors() {
        Jail::expect_with(|jail| {
            jail.create_file("typo.toml", "[server]\nlisten_addr = \"0.0.0.0:1\"\n")?;
            assert!(matches!(
                Config::load(Some(Path::new("typo.toml"))),
                Err(ConfigError::Invalid(_))
            ));
            assert!(matches!(
                Config::load(Some(Path::new("absent.toml"))),
                Err(ConfigError::Missing(_))
            ));
            Ok(())
        });
    }

    #[test]
    fn log_mailer_requires_a_localhost_public_url() {
        let mut config = Config::default();
        assert!(matches!(config.validate(), Err(ConfigError::Rejected(_))), "no public_url");
        config.server.public_url = Some("https://drive.example.com".into());
        assert!(config.validate().is_err(), "public host");
        config.server.public_url = Some("http://localhost.example.com".into());
        assert!(config.validate().is_err(), "lookalike host");
        for ok in ["http://localhost:8080", "http://127.0.0.1", "http://[::1]:8080/x"] {
            config.server.public_url = Some(ok.into());
            config.validate().unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    #[test]
    fn smtp_requires_url_without_password_and_valid_from() {
        let mut config = Config::default();
        config.server.public_url = Some("https://drive.example.com".into());
        config.email.mode = EmailMode::Smtp;
        assert!(config.validate().is_err(), "missing url");
        config.email.smtp_url = Some("smtps://user:secret@smtp.example.com:465".into());
        assert!(config.validate().is_err(), "password in url");
        config.email.smtp_url = Some("smtps://user@smtp.example.com:465".into());
        config.email.from = "tDrive <no-reply@example.com>".into();
        config.validate().unwrap();
        config.email.from = "not a mailbox".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn incomplete_push_modes_and_bad_values_are_rejected() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.validate().unwrap();
        config.push.mode = PushMode::Apns;
        assert!(config.validate().is_err(), "apns without credentials");
        config.push.apns_team_id = Some("ABCDE12345".into());
        config.push.apns_key_id = Some("KEY1234567".into());
        config.push.apns_key_file = Some("k.p8".into());
        config.push.apns_topics = vec!["dev.tdrive.app".into()];
        config.validate().unwrap();
        config.push.upload_topics = vec!["dev.tdrive.photos".into()];
        assert!(config.validate().is_err(), "an upload topic devices cannot register for");
        config.push.apns_topics.push("dev.tdrive.photos".into());
        config.validate().unwrap();
        config.push.upload_min_interval_secs = 0;
        assert!(config.validate().is_err(), "no interval between upload pushes");
        config.push.upload_min_interval_secs = 45;
        config.push.apns_url = "http://api.push.apple.com".into();
        assert!(config.validate().is_err(), "plain http to a public host");
        config.push.apns_url = PushConfig::default().apns_url;
        config.push.mode = PushMode::Relay;
        assert!(config.validate().is_err(), "relay without url");
        config.push.relay_url = Some("https://push.example.com".into());
        config.push.relay_installation_id = Some("3f1c6a52-6f0e-4c8e-9a51-0b8e4f1d2c3a".into());
        config.push.relay_secret_file = Some("relay.secret".into());
        config.validate().unwrap();
        config.push.mode = PushMode::Off;
        config.server.trusted_proxies = vec!["10.0.0.0/33".into()];
        assert!(config.validate().is_err());
        config.server.trusted_proxies = vec!["10.0.0.0/8".into(), "::1".into()];
        config.validate().unwrap();
        config.accounts.min_client_versions.insert("ios".into(), "1.x".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn gateway_needs_tls_or_an_explicit_plain_http_switch() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.gateway.enabled = true;
        assert!(config.validate().is_err(), "no TLS, no switch");
        config.gateway.allow_plain_http = true;
        config.validate().unwrap();
        config.gateway.public_url = Some("https://upload.example.com/path".into());
        assert!(config.validate().is_err(), "public_url with a path");
        config.gateway.public_url = Some("https://upload.example.com".into());
        config.validate().unwrap();
        config.gateway.allow_plain_http = false;
        config.gateway.tls_cert = Some("c.pem".into());
        assert!(config.validate().is_err(), "cert without key");
        config.gateway.tls_key = Some("k.pem".into());
        config.validate().unwrap();
        config.gateway.sftp_hash_command = "sha256sum; rm -rf /".into();
        assert!(config.validate().is_err());
    }

    /// Plain HTTP on a non-loopback address needs the named override.
    #[test]
    fn plain_http_on_a_public_interface_needs_the_explicit_override() {
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.validate().unwrap();
        for addr in ["0.0.0.0:8080", "[::]:8080", "203.0.113.5:8080", "10.0.0.5:8080"] {
            config.server.listen = addr.parse().unwrap();
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("allow_plain_http_on_public_interface"), "{addr}: {err}");
        }
        config.server.allow_plain_http_on_public_interface = true;
        config.validate().unwrap();
        config.server.listen = "[::1]:8080".parse().unwrap();
        config.server.allow_plain_http_on_public_interface = false;
        config.validate().unwrap();
    }

    /// The Docker instructions pass `trusted_proxies` as an environment array.
    #[test]
    fn trusted_proxies_can_be_set_from_the_environment() {
        Jail::expect_with(|jail| {
            jail.set_env("TDRIVE_SERVER__TRUSTED_PROXIES", "[\"172.30.0.2\", \"fd00::/8\"]");
            jail.set_env("TDRIVE_SERVER__ALLOW_PLAIN_HTTP_ON_PUBLIC_INTERFACE", "true");
            let config = Config::load(None).unwrap();
            assert_eq!(
                config.server.trusted_proxies,
                vec!["172.30.0.2".to_owned(), "fd00::/8".to_owned()]
            );
            assert!(config.server.allow_plain_http_on_public_interface);
            assert_eq!(config.trusted_proxies().len(), 2);
            Ok(())
        });
    }

    #[test]
    fn ip_ranges_match_v4_v6_and_mapped_addresses() {
        let net = IpRange::parse("10.1.0.0/16").unwrap();
        assert!(net.contains("10.1.2.3".parse().unwrap()));
        assert!(net.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!net.contains("10.2.0.1".parse().unwrap()));
        let v6 = IpRange::parse("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("fe80::1".parse().unwrap()));
        let all = IpRange::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
    }
}
