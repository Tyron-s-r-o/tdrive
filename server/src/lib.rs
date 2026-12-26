// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tdrive-server`: coordination server for tDrive / tPhotos.
//!
//! The server never sees plaintext or keys. It stores accounts, wrapped key material,
//! device sessions and an ordered log of client-encrypted operations, and fans out
//! change signals.

#![forbid(unsafe_code)]

pub mod api;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod gateway;
pub mod healthcheck;
pub mod http;
pub mod jobs;
pub mod mail;
pub mod managed;
pub mod metrics;
pub mod opaque;
pub mod oplog;
pub mod pairing;
pub mod push;
pub mod ratelimit;
pub mod realtime;
pub mod secrets;
pub mod sending;
pub mod shares;
pub mod spaces;
pub mod telemetry;
pub mod web;

use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use sqlx::SqlitePool;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::clock::{Clock, SystemClock};
use crate::config::{EmailMode, IpRange, PushMode};
use crate::mail::{MailQueue, Mailer, SmtpMailer, StdoutMailer};
use crate::push::apns::ApnsClient;
use crate::push::relay::{RelayForwarder, RelayServer};
use crate::push::{NoopPush, PushNotifier};
use crate::ratelimit::{BackoffBuckets, TokenBuckets};
use crate::secrets::ServerSecrets;

pub use config::Config;

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);

/// Every rate limiter of the server.
#[derive(Debug)]
#[allow(missing_docs)]
pub struct Limiters {
    /// Mail-triggering requests per source (IPv4 address / IPv6 prefix).
    pub mail_ip: TokenBuckets,
    /// Mails other than recovery codes (signup codes, notices), all sources together.
    pub mail_other: TokenBuckets,
    /// Recovery-code mails, a reserve no signup flood can use up.
    pub mail_recovery: TokenBuckets,
    pub verify_ip: TokenBuckets,
    /// `recovery/verify` per (address, source).
    pub recovery_source: TokenBuckets,
    pub login_ip_minute: TokenBuckets,
    pub login_ip_hour: TokenBuckets,
    /// `login/start` per (address, source), progressive back-off.
    pub login_source: BackoffBuckets,
    /// `login/start` per address from sources the account has not used recently.
    pub login_unfamiliar: BackoffBuckets,
    /// `reauth/start` per session (never charged to the anonymous buckets).
    pub reauth_session: BackoffBuckets,
    /// Sources an account recently used successfully.
    pub familiar: ratelimit::FamiliarSources,
    pub auth_other_ip: TokenBuckets,
    pub session: TokenBuckets,
    pub ops: TokenBuckets,
    pub snapshots: TokenBuckets,
    pub export: TokenBuckets,
    /// `managed-storage/claim` per source IP.
    pub managed_claim_ip: TokenBuckets,
    /// `managed-storage/claim` per account.
    pub managed_claim_account: TokenBuckets,
    /// `POST /v1/pairing/links` per IPv4 address or IPv6 /64, per minute and per hour.
    pub pairing_create_minute: TokenBuckets,
    pub pairing_create_hour: TokenBuckets,
    /// `POST /v1/pairing/links` per IPv6 /56 and per /48.
    pub pairing_create_56: TokenBuckets,
    pub pairing_create_48: TokenBuckets,
    /// `hello` and `approve` per session.
    pub pairing_hello: TokenBuckets,
    pub pairing_approve: TokenBuckets,
}

impl Limiters {
    fn new(l: &config::LimitsConfig) -> Self {
        let backoff_max = Duration::from_secs(l.login_backoff_max_secs.max(60));
        Self {
            mail_ip: TokenBuckets::per("mail_start_ip", l.mail_start_per_ip_per_hour, HOUR),
            mail_other: TokenBuckets::per(
                "mail_other",
                (l.mail_global_per_hour - l.mail_recovery_reserved_per_hour).max(1.0),
                HOUR,
            ),
            mail_recovery: TokenBuckets::per(
                "mail_recovery",
                l.mail_recovery_reserved_per_hour.max(1.0),
                HOUR,
            ),
            verify_ip: TokenBuckets::per("verify_ip", l.verify_per_ip_per_hour, HOUR),
            recovery_source: TokenBuckets::per(
                "recovery_verify_source",
                l.recovery_verify_per_email_and_source_per_day,
                DAY,
            ),
            login_ip_minute: TokenBuckets::per("login_ip_minute", l.login_per_ip_per_min, MINUTE),
            login_ip_hour: TokenBuckets::per("login_ip_hour", l.login_per_ip_per_hour, HOUR),
            login_source: BackoffBuckets::new(
                "login_source",
                l.login_per_email_and_source_per_15min,
                Duration::from_mins(15),
                backoff_max,
            ),
            login_unfamiliar: BackoffBuckets::new(
                "login_unfamiliar",
                l.login_unfamiliar_per_email_per_hour,
                HOUR,
                backoff_max,
            ),
            reauth_session: BackoffBuckets::new(
                "reauth_session",
                l.reauth_per_session_per_15min,
                Duration::from_mins(15),
                backoff_max,
            ),
            familiar: ratelimit::FamiliarSources::new(Duration::from_hours(24 * 30)),
            auth_other_ip: TokenBuckets::per("auth_other_ip", l.auth_other_per_ip_per_min, MINUTE),
            session: TokenBuckets::per("session", l.session_requests_per_min, MINUTE),
            ops: TokenBuckets::new(
                "ops",
                l.op_rate_burst,
                l.op_rate_per_sec,
                Duration::from_secs(1),
            ),
            snapshots: TokenBuckets::new(
                "snapshots",
                1.0,
                1.0,
                Duration::from_secs(l.snapshot_min_interval_secs.max(1)),
            ),
            export: TokenBuckets::per("export", l.export_per_account_per_hour.max(1.0), HOUR),
            // Invite codes have 60 bits; these only keep guessing and log noise down.
            managed_claim_ip: TokenBuckets::per(
                "managed_claim_ip",
                l.verify_per_ip_per_hour.max(1.0),
                HOUR,
            ),
            managed_claim_account: TokenBuckets::per("managed_claim_account", 20.0, HOUR),
            pairing_create_minute: TokenBuckets::per(
                "pairing_create_minute",
                l.pairing.create_per_minute,
                MINUTE,
            ),
            pairing_create_hour: TokenBuckets::per(
                "pairing_create_hour",
                l.pairing.create_per_hour,
                HOUR,
            ),
            pairing_create_56: TokenBuckets::per(
                "pairing_create_56",
                l.pairing.create_per_56_per_hour,
                HOUR,
            ),
            pairing_create_48: TokenBuckets::per(
                "pairing_create_48",
                l.pairing.create_per_48_per_hour,
                HOUR,
            ),
            pairing_hello: TokenBuckets::per("pairing_hello", l.pairing.hello_per_hour, HOUR),
            pairing_approve: TokenBuckets::per("pairing_approve", l.pairing.approve_per_hour, HOUR),
        }
    }

    fn prune(&self) {
        for b in [
            &self.mail_ip,
            &self.mail_other,
            &self.mail_recovery,
            &self.verify_ip,
            &self.recovery_source,
            &self.login_ip_minute,
            &self.login_ip_hour,
            &self.auth_other_ip,
            &self.session,
            &self.ops,
            &self.snapshots,
            &self.export,
            &self.managed_claim_ip,
            &self.managed_claim_account,
            &self.pairing_create_minute,
            &self.pairing_create_hour,
            &self.pairing_create_56,
            &self.pairing_create_48,
            &self.pairing_hello,
            &self.pairing_approve,
        ] {
            b.prune();
        }
        self.login_source.prune();
        self.login_unfamiliar.prune();
        self.reauth_session.prune();
        self.familiar.prune();
    }
}

/// Replaceable collaborators (tests swap the mailer and the clock).
#[derive(Debug, Clone)]
pub struct Deps {
    /// Mail transport.
    pub mailer: Arc<dyn Mailer>,
    /// Push notifier used with `push.mode = "off"` (with `apns`/`relay` the scheduler is built
    /// from the configuration).
    pub push: Arc<dyn PushNotifier>,
    /// Time source.
    pub clock: Arc<dyn Clock>,
    /// Gateway hooks (content parameters).
    pub gateway: gateway::GatewayOptions,
    /// Managed-storage hooks (tests).
    pub managed: managed::ManagedHooks,
}

impl Deps {
    /// The production collaborators for `config`.
    ///
    /// # Errors
    ///
    /// Fails if the SMTP transport cannot be configured.
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let mailer: Arc<dyn Mailer> = match config.email.mode {
            EmailMode::Log => Arc::new(StdoutMailer),
            EmailMode::Smtp => Arc::new(SmtpMailer::from_config(&config.email)?),
        };
        Ok(Self {
            mailer,
            push: Arc::new(NoopPush),
            clock: Arc::new(SystemClock),
            gateway: gateway::GatewayOptions::default(),
            managed: managed::ManagedHooks::default(),
        })
    }
}

/// Shared state behind [`AppState`].
#[derive(Debug)]
pub struct Inner {
    /// Immutable configuration loaded at start-up.
    pub config: Config,
    /// `SQLite` connection pool.
    pub db: SqlitePool,
    /// Server secrets (OPAQUE setup, HMAC sub-keys).
    pub secrets: ServerSecrets,
    /// Time source.
    pub clock: Arc<dyn Clock>,
    /// Rate limiters.
    pub limiters: Limiters,
    /// Pending OPAQUE logins (in memory, TTL).
    pub logins: opaque::PendingLogins,
    /// Pairing links (in memory only).
    pub pairing: pairing::PairingStore,
    /// Real-time fan-out and connection registry.
    pub hub: realtime::Hub,
    /// Background queue for e-mail-dependent auth work.
    pub jobs: jobs::JobQueue,
    /// Outgoing mail queue.
    pub mail: MailQueue,
    /// Push notifier (the scheduler with `push.mode = "apns"`/`"relay"`).
    pub push: Arc<dyn PushNotifier>,
    /// The upload gateway, when `gateway.enabled`.
    pub gateway: Option<Arc<gateway::Gateway>>,
    /// The push-relay role, when `relay.enabled`.
    pub relay: Option<Arc<RelayServer>>,
    /// Share links, when `shares.enabled`.
    pub shares: Option<Arc<shares::Shares>>,
    /// Shared albums, with `shares.enabled`.
    pub spaces: Option<Arc<spaces::Spaces>>,
    /// Managed storage, when `managed_storage.enabled`.
    pub managed: Option<Arc<managed::Managed>>,
    /// The admin API's token, when `admin.enabled`.
    pub admin: Option<Arc<managed::admin::Admin>>,
    /// The web client, when `web_app.enabled`.
    pub web: Option<Arc<web::WebApp>>,
    /// Instance id and restore epoch.
    pub instance: db::InstanceInfo,
    /// Parsed `server.trusted_proxies`.
    pub trusted_proxies: Vec<IpRange>,
    /// Serialises op-log appends in-process (SQLite has one writer anyway; this avoids
    /// busy-waiting in the SQLite busy handler under contention).
    pub op_write_lock: tokio::sync::Mutex<()>,
    /// Memory for large responses in progress.
    pub responses: sending::Budget,
    /// Requests in progress per client address.
    pub sources: sending::Sources,
    /// Cancelled when the server shuts down.
    pub shutdown: CancellationToken,
    /// Background tasks and WebSocket connections, awaited on shutdown.
    pub tasks: TaskTracker,
}

/// Shared, cheaply clonable application state.
#[derive(Debug, Clone)]
pub struct AppState(Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    /// Assembles the state and starts the background workers (mail, auth jobs, cleanup,
    /// compaction) on its task tracker. They stop when `shutdown` is cancelled.
    ///
    /// # Errors
    ///
    /// Database errors while reading instance facts.
    pub async fn build(
        config: Config,
        db: SqlitePool,
        secrets: ServerSecrets,
        deps: Deps,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Self> {
        let instance = db::instance_info(&db).await?;
        let apns = if config.push.mode == PushMode::Apns || config.relay.enabled {
            Some(Arc::new(ApnsClient::from_config(&config.push).context("loading the APNs key")?))
        } else {
            None
        };
        let relay = match (&apns, config.relay.enabled) {
            (Some(apns), true) => Some(Arc::new(
                RelayServer::from_config(&config.relay, apns.clone())
                    .context("loading the relay key")?,
            )),
            _ => None,
        };
        let (push, push_worker): (Arc<dyn PushNotifier>, _) = match (config.push.mode, &apns) {
            (PushMode::Apns, Some(apns)) => {
                let (scheduler, queue) = push::Scheduler::new();
                (Arc::new(scheduler), Some((queue, push::Transport::Apns(apns.clone()))))
            }
            (PushMode::Relay, _) => {
                let forwarder = RelayForwarder::from_config(&config.push)
                    .context("configuring the push relay client")?;
                let (scheduler, queue) = push::Scheduler::new();
                (Arc::new(scheduler), Some((queue, push::Transport::Relay(forwarder))))
            }
            _ => (deps.push.clone(), None),
        };
        let gateway = if config.gateway.enabled {
            let kek =
                gateway::GatewayKek::load_or_init(&config.secrets.gateway_key_encryption_key, &db)
                    .await
                    .context("loading the gateway key-encryption key")?;
            Some(Arc::new(gateway::Gateway::new(config.gateway.clone(), kek, deps.gateway)))
        } else {
            None
        };
        let shares = if config.shares.enabled {
            let kek =
                gateway::GatewayKek::load_or_init(&config.secrets.gateway_key_encryption_key, &db)
                    .await
                    .context("loading the key-encryption key for share reader keys")?;
            Some(Arc::new(shares::Shares::new(config.shares.clone(), kek, &shutdown)))
        } else {
            None
        };
        let (managed, admin) = build_managed(&config, &db, deps.managed).await?;
        let web = build_web(&config, &db, &shutdown).await?;
        let tasks = TaskTracker::new();
        let mail = MailQueue::start(deps.mailer.clone(), shutdown.clone(), &tasks);
        let (jobs, job_rx) = jobs::JobQueue::new();
        let state = Self(Arc::new(Inner {
            limiters: Limiters::new(&config.limits),
            logins: opaque::PendingLogins::new(
                config.limits.pending_logins_max,
                config.limits.login_state_ttl_secs,
            ),
            pairing: pairing::PairingStore::new(config.limits.pairing.clone()),
            hub: realtime::Hub::default(),
            trusted_proxies: config.trusted_proxies(),
            responses: sending::Budget::new(config.server.response_memory_bytes),
            sources: sending::Sources::new(config.server.connections_per_ip),
            config,
            db,
            secrets,
            clock: deps.clock,
            jobs,
            mail,
            push,
            gateway,
            relay,
            spaces: shares.as_ref().map(|s| Arc::new(spaces::Spaces::new(s))),
            shares,
            managed,
            admin,
            web,
            instance,
            op_write_lock: tokio::sync::Mutex::new(()),
            shutdown,
            tasks,
        }));
        jobs::spawn_workers(&state, job_rx);
        if let Some((queue, transport)) = push_worker {
            push::spawn_worker(&state, queue, transport);
        }
        if let Some(gw) = &state.gateway {
            gateway::reconcile(&state, gw)
                .await
                .context("reconciling the gateway temp directory")?;
            gateway::spawn_background(&state, gw);
        }
        if let Some(sh) = &state.shares {
            shares::spawn_background(&state, sh);
        }
        if let Some(m) = &state.managed {
            managed::spawn_background(&state, m);
            spaces::managed::spawn_background(&state, m);
        }
        // Web sessions are pruned also with the web client off (paired `web` devices).
        web::spawn_background(&state);
        Ok(state)
    }

    /// Current unix time from the state's clock.
    #[must_use]
    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    /// The log tag of an account: 8 hex digits of an HMAC under a key that rotates daily.
    #[must_use]
    pub fn acct_tag(&self, account_id: &[u8]) -> String {
        let mac = self.secrets.log_tag_key(self.clock.today()).mac(&[account_id]);
        crypto::hex(&mac[..4])
    }

    /// The log tag of a gateway upload. Never the id itself: the id is the capability URL of the
    /// upload resource.
    #[must_use]
    pub fn upload_tag(&self, upload_id: &[u8]) -> String {
        let mac = self.secrets.log_tag_key(self.clock.today()).mac(&[b"upload", upload_id]);
        crypto::hex(&mac[..6])
    }

    fn prune_memory(&self) {
        self.limiters.prune();
        self.logins.prune(self.now());
        self.pairing.prune(self.now());
    }
}

/// The web client, when enabled.
async fn build_web(
    config: &Config,
    db: &SqlitePool,
    shutdown: &CancellationToken,
) -> anyhow::Result<Option<Arc<web::WebApp>>> {
    if !config.web_app.enabled {
        return Ok(None);
    }
    let kek = gateway::GatewayKek::load_or_init(&config.secrets.gateway_key_encryption_key, db)
        .await
        .context("loading the key-encryption key for web reader keys")?;
    Ok(Some(Arc::new(
        web::WebApp::new(config.web_app.clone(), kek, shutdown)
            .context("setting up the web client")?,
    )))
}

/// Managed storage and the admin token, when enabled.
async fn build_managed(
    config: &Config,
    db: &SqlitePool,
    hooks: managed::ManagedHooks,
) -> anyhow::Result<(Option<Arc<managed::Managed>>, Option<Arc<managed::admin::Admin>>)> {
    let managed = if config.managed_storage.enabled {
        let kek = gateway::GatewayKek::load_or_init(&config.secrets.gateway_key_encryption_key, db)
            .await
            .context("loading the key-encryption key for managed-storage slots")?;
        Some(Arc::new(
            managed::Managed::new(config.managed_storage.clone(), kek, hooks)
                .context("setting up managed storage")?,
        ))
    } else {
        None
    };
    let admin = if config.admin.enabled {
        Some(Arc::new(
            managed::admin::Admin::load(&config.admin.token_file)
                .context("loading the admin API token")?,
        ))
    } else {
        None
    };
    Ok((managed, admin))
}

/// Opens the database, applies migrations, loads (or on a fresh instance creates) the secrets
/// and serves until SIGINT/SIGTERM.
///
/// # Errors
///
/// Fails if the configuration is invalid, the database cannot be opened or migrated, the
/// secrets are missing or do not match, a listener cannot bind, or the HTTP server fails.
#[allow(clippy::too_many_lines)] // one listener after another
pub async fn run(config: Config) -> anyhow::Result<()> {
    config.validate()?;
    let pool = open_and_migrate(&config).await?;
    let secrets = match secrets::load_or_init(&config.secrets, &pool).await {
        Ok(s) => s,
        Err(err) => {
            pool.close().await;
            return Err(err.context("loading server secrets"));
        }
    };
    let deps = Deps::from_config(&config)?;
    let listener = TcpListener::bind(config.server.listen)
        .await
        .with_context(|| format!("binding {}", config.server.listen))?;
    let gateway_listener =
        if config.gateway.enabled {
            Some(TcpListener::bind(config.gateway.listen).await.with_context(|| {
                format!("binding the upload listener {}", config.gateway.listen)
            })?)
        } else {
            None
        };
    let gateway_tls = match (&config.gateway.tls_cert, &config.gateway.tls_key) {
        (Some(cert), Some(key)) if config.gateway.enabled => {
            Some(gateway::listener::GatewayTls::load(cert, key)?)
        }
        _ => None,
    };
    #[cfg(unix)]
    reload_tls_on_sighup(gateway_tls.clone());
    let share_listener = if config.shares.enabled {
        Some(
            TcpListener::bind(config.shares.listen)
                .await
                .with_context(|| format!("binding the share listener {}", config.shares.listen))?,
        )
    } else {
        None
    };
    let admin_listener = if config.admin.enabled {
        Some(
            TcpListener::bind(config.admin.listen)
                .await
                .with_context(|| format!("binding the admin listener {}", config.admin.listen))?,
        )
    } else {
        None
    };
    let web_listener =
        if config.web_app.enabled {
            Some(TcpListener::bind(config.web_app.listen).await.with_context(|| {
                format!("binding the web app listener {}", config.web_app.listen)
            })?)
        } else {
            None
        };
    let metrics_listener = if config.metrics.enabled {
        Some(
            TcpListener::bind(config.metrics.listen)
                .await
                .with_context(|| format!("binding metrics listener {}", config.metrics.listen))?,
        )
    } else {
        None
    };
    tracing::info!(
        addr = %listener.local_addr()?,
        version = env!("CARGO_PKG_VERSION"),
        "tdrive-server listening"
    );

    let shutdown = CancellationToken::new();
    let trigger = shutdown.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        trigger.cancel();
    });

    let grace = config.server.shutdown_grace();
    let state = AppState::build(config, pool.clone(), secrets, deps, shutdown).await?;
    if let Some(listener) = metrics_listener {
        http::spawn_metrics(listener, state.clone());
    }
    if let Some(gw) = &state.gateway {
        gateway::ops::warn_at_start(gw);
    }
    if let Some(listener) = gateway_listener {
        if gateway_tls.is_none() {
            tracing::warn!(
                "the upload listener serves plain HTTP (gateway.allow_plain_http): development only"
            );
        }
        tracing::info!(addr = %listener.local_addr()?, tls = gateway_tls.is_some(), "upload gateway listening");
        start_gateway_listener(&state, listener, gateway_tls)?;
    }
    if let Some(listener) = share_listener {
        tracing::info!(addr = %listener.local_addr()?, "share listener");
        start_share_listener(&state, listener)?;
    }
    if let Some(listener) = admin_listener {
        tracing::info!(addr = %listener.local_addr()?, "admin listener");
        start_admin_listener(&state, listener)?;
    }
    if let Some(listener) = web_listener {
        tracing::info!(addr = %listener.local_addr()?, "web app listener");
        start_web_app_listener(&state, listener)?;
    }
    let result = serve(listener, state, grace).await;
    // Closing the pool checkpoints the WAL and releases the file cleanly.
    pool.close().await;
    tracing::info!("tdrive-server stopped");
    result.context("HTTP server failed")
}

/// Serves the upload gateway on `listener` (TLS when `tls` is given) until shutdown. The TLS
/// configuration can be replaced while it runs ([`gateway::listener::GatewayTls::reload`]).
///
/// # Errors
///
/// If the gateway is not enabled in the state's configuration.
pub fn start_gateway_listener(
    state: &AppState,
    listener: TcpListener,
    tls: Option<Arc<gateway::listener::GatewayTls>>,
) -> anyhow::Result<()> {
    let gw = state.gateway.clone().context("gateway.enabled is false")?;
    let state2 = state.clone();
    state.tasks.spawn(gateway::listener::serve(listener, tls, state2, gw));
    Ok(())
}

/// Serves the share listener (public share API and the static viewer) on
/// `listener` until shutdown.
///
/// # Errors
///
/// If shares are not enabled in the state's configuration.
pub fn start_share_listener(state: &AppState, listener: TcpListener) -> anyhow::Result<()> {
    anyhow::ensure!(state.shares.is_some(), "shares.enabled is false");
    state.tasks.spawn(shares::public::serve(listener, state.clone()));
    Ok(())
}

/// Serves the web app listener (the web client's protocol: the static app and the `/v1` API on
/// one origin) on `listener` until shutdown, with the main API's connection limits and timeouts.
///
/// # Errors
///
/// If the web client is not enabled in the state's configuration.
pub fn start_web_app_listener(state: &AppState, listener: TcpListener) -> anyhow::Result<()> {
    anyhow::ensure!(state.web.is_some(), "web_app.enabled is false");
    let app = web::static_files::router(state.clone());
    let config = state.config.server.clone();
    let shutdown = state.shutdown.clone();
    state.tasks.spawn(async move {
        if let Err(err) = accept_loop(listener, app, config, shutdown).await {
            tracing::error!(error = %err, "web app listener failed");
        }
    });
    Ok(())
}

/// Serves the admin API on `listener` until shutdown.
///
/// # Errors
///
/// If the admin API is not enabled in the state's configuration.
pub fn start_admin_listener(state: &AppState, listener: TcpListener) -> anyhow::Result<()> {
    anyhow::ensure!(state.admin.is_some(), "admin.enabled is false");
    managed::admin::spawn(listener, state.clone());
    Ok(())
}

/// `tdrive-server admin init-token`: writes `admin.token_file` and returns the token (print it
/// once).
///
/// # Errors
///
/// The file exists or cannot be written.
pub fn admin_init_token(config: &Config) -> anyhow::Result<zeroize::Zeroizing<String>> {
    managed::admin::init_token(&config.admin.token_file)
}

/// Runs `tdrive-server shares …` against the database; returns what to print.
///
/// # Errors
///
/// Database errors and refusals of the command.
pub async fn shares_command(
    config: &Config,
    command: shares::cli::Command,
) -> anyhow::Result<String> {
    let pool = open_and_migrate(config).await?;
    let result = shares::cli::run(&pool, command).await;
    pool.close().await;
    result
}

/// Reads the upload listener's certificate and key again (a certificate renewal) and logs the
/// result. A failure keeps the certificate in use. Returns whether new files are in use.
pub fn reload_gateway_tls(tls: Option<&gateway::listener::GatewayTls>) -> bool {
    let Some(tls) = tls else {
        tracing::info!("SIGHUP: nothing to reload (the upload gateway has no TLS files)");
        return false;
    };
    match tls.reload() {
        Ok(not_after) => {
            let not_after = not_after.unwrap_or_else(|| "unknown".to_owned());
            tracing::info!(not_after = %not_after, "gateway TLS reloaded");
            true
        }
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "gateway TLS reload failed; keeping the certificate in use");
            false
        }
    }
}

/// Handles SIGHUP for the life of the process: reloads the upload listener's certificate
/// (`systemctl --user reload <unit>` with `ExecReload=/bin/kill -HUP $MAINPID`). Installed even
/// without gateway TLS, so that SIGHUP never stops the server.
#[cfg(unix)]
fn reload_tls_on_sighup(tls: Option<Arc<gateway::listener::GatewayTls>>) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "cannot listen for SIGHUP; certificate reload needs a restart");
            return;
        }
    };
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            reload_gateway_tls(tls.as_deref());
        }
    });
}

/// Registers a push-relay installation (`tdrive-server relay add-installation`); returns its id
/// and secret (only the secret's hash is stored).
///
/// # Errors
///
/// Database errors.
pub async fn relay_add_installation(config: &Config) -> anyhow::Result<(String, String)> {
    let pool = open_and_migrate(config).await?;
    let (id, secret) = RelayServer::new_installation();
    sqlx::query("INSERT INTO relay_installations (id, secret_hash, created_at) VALUES (?, ?, ?)")
        .bind(&id[..])
        .bind(&secret.hash[..])
        .bind(SystemClock.now())
        .execute(&pool)
        .await?;
    pool.close().await;
    Ok((crypto::uuid_string(&id), secret.value.clone()))
}

/// Disables a push-relay installation (`tdrive-server relay disable-installation <id>`).
///
/// # Errors
///
/// Unknown id or database errors.
pub async fn relay_disable_installation(config: &Config, id: &str) -> anyhow::Result<()> {
    let id = crypto::parse_uuid(id).context("not an installation id")?;
    let pool = open_and_migrate(config).await?;
    let n = sqlx::query(
        "UPDATE relay_installations SET disabled_at = ? WHERE id = ? AND disabled_at IS NULL",
    )
    .bind(SystemClock.now())
    .bind(&id[..])
    .execute(&pool)
    .await?
    .rows_affected();
    pool.close().await;
    anyhow::ensure!(n == 1, "no active installation with that id");
    Ok(())
}

/// Applies migrations and exits (`tdrive-server migrate`).
///
/// # Errors
///
/// Fails if the database cannot be opened or a migration fails.
pub async fn migrate_only(config: &Config) -> anyhow::Result<()> {
    let pool = open_and_migrate(config).await?;
    pool.close().await;
    Ok(())
}

async fn open_and_migrate(config: &Config) -> anyhow::Result<SqlitePool> {
    let pool = db::connect(&config.database)
        .await
        .with_context(|| format!("opening database {}", config.database.path.display()))?;
    db::migrate(&pool).await.context("applying database migrations")?;
    tracing::info!(path = %config.database.path.display(), "database ready");
    Ok(pool)
}

/// Serves `state` on `listener` until `state.shutdown` is cancelled, then:
///
/// 1. stops accepting connections and answers `503` to new requests on open connections;
/// 2. closes every WebSocket with `1001`;
/// 3. gives in-flight requests, sockets and background tasks up to `grace` to finish.
///
/// # Errors
///
/// Returns the I/O error that stopped the server, if any.
pub async fn serve(listener: TcpListener, state: AppState, grace: Duration) -> std::io::Result<()> {
    let shutdown = state.shutdown.clone();
    let tasks = state.tasks.clone();
    let app = http::router(state.clone());
    let server = accept_loop(listener, app, state.config.server.clone(), shutdown.clone());
    tokio::pin!(server);

    // Periodic in-memory housekeeping.
    let housekeeping = {
        let state = state.clone();
        let shutdown = shutdown.clone();
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(MINUTE);
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = tick.tick() => state.prune_memory(),
                }
            }
        })
    };
    drop(housekeeping);

    tokio::select! {
        // Shutdown first: the HTTP server also completes on shutdown, and the drain below (with
        // the parking of uploads) must run then.
        biased;
        () = shutdown.cancelled() => {}
        result = &mut server => {
            shutdown.cancel();
            tasks.close();
            let _ = tokio::time::timeout(grace, tasks.wait()).await;
            return result;
        }
    }

    tracing::info!(grace_secs = grace.as_secs(), "shutdown requested, draining");
    tasks.close();
    let drain = async {
        let http = async { (&mut server).await };
        let (http_result, ()) = tokio::join!(http, tasks.wait());
        http_result
    };
    tokio::pin!(drain);
    // In-flight uploads may finish within the grace period; shortly before it ends they are
    // parked (synced at the current piece; ciphertext uploads resume after the restart).
    let park_after = grace.saturating_sub(Duration::from_secs(3));
    if let Ok(result) = tokio::time::timeout(park_after, &mut drain).await {
        return result;
    }
    if let Some(gw) = &state.gateway {
        tracing::info!("parking in-flight uploads");
        gw.park.cancel();
    }
    if let Ok(result) = tokio::time::timeout(grace.saturating_sub(park_after), drain).await {
        result
    } else {
        tracing::warn!("grace period elapsed, dropping remaining connections");
        Ok(())
    }
}

/// The main API's HTTP/1.1 server, instead of `axum::serve`, which sets
/// no timer and so no timeouts at all:
///
/// - at most `server.connections_max` connections; more are closed at accept time;
/// - a request head (and the wait for the next request on a kept-alive connection) must arrive
///   within `server.header_read_timeout_secs`;
/// - a request body may pause at most `server.body_read_timeout_secs` (reset by every piece, so
///   large bodies at any reasonable rate are fine);
/// - handlers have `server.request_timeout_secs` (see [`http::router`]);
/// - one address has at most `server.connections_per_ip` connections, and a client that stops
///   reading is disconnected ([`sending`]).
///
/// On shutdown it stops accepting, lets every connection finish its request in progress and
/// closes idle ones (hyper's graceful shutdown), and returns once all connections are closed.
async fn accept_loop(
    listener: TcpListener,
    app: axum::Router,
    config: config::ServerConfig,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    let connections = Arc::new(tokio::sync::Semaphore::new(config.connections_max));
    let open = TaskTracker::new();
    let header_timeout = Duration::from_secs(config.header_read_timeout_secs);
    let body_timeout = Duration::from_secs(config.body_read_timeout_secs);
    let send_grace = Duration::from_secs(config.send_grace_secs);
    let sources = sending::Sources::new(config.connections_per_ip);
    let proxies: Vec<IpRange> =
        config.trusted_proxies.iter().filter_map(|p| IpRange::parse(p).ok()).collect();
    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => break,
            a = listener.accept() => a,
        };
        let Ok((sock, peer)) = accepted else {
            // Out of descriptors or similar: do not spin.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            metrics::connection_refused();
            drop(sock);
            continue;
        };
        // A trusted proxy's connections carry many clients: their requests are counted instead
        // (`http::router`).
        let source = if proxies.iter().any(|p| p.contains(peer.ip())) {
            None
        } else if let Some(source) = sources.enter(peer.ip()) {
            Some(source)
        } else {
            metrics::source_refused();
            drop(sock);
            continue;
        };
        let _ = sock.set_nodelay(true);
        let sock = sending::SendGuard::new(sock, send_grace, config.send_min_rate);
        // Lets a streamed response close its own connection (the box proxy's minimum send rate,
        // A reader that stopped reading no longer polls the body).
        let kill = CancellationToken::new();
        let k = kill.clone();
        let service =
            app.clone().map_request(move |req: axum::http::Request<hyper::body::Incoming>| {
                let mut req = req.map(|body| {
                    axum::body::Body::new(tower_http::timeout::TimeoutBody::new(body_timeout, body))
                });
                req.extensions_mut().insert(axum::extract::ConnectInfo(peer));
                req.extensions_mut().insert(shares::public::ConnKill(k.clone()));
                req
            });
        let service = hyper_util::service::TowerToHyperService::new(service);
        let shutdown = shutdown.clone();
        open.spawn(async move {
            let _permit = (permit, source);
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).keep_alive(true);
            let conn = builder.serve_connection(TokioIo::new(sock), service).with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => return,
                () = kill.cancelled() => return,
                () = shutdown.cancelled() => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        });
    }
    drop(listener);
    open.close();
    open.wait().await;
    Ok(())
}

async fn wait_for_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT"),
        () = terminate => tracing::info!("received SIGTERM"),
    }
}
