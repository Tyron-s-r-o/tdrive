// SPDX-License-Identifier: AGPL-3.0-or-later
//! The web client: a read-only browser app served on its own origin
//! (`app.<domain>`) together with the `/v1` API, so no CORS is needed.
//!
//! - [`reader`]: the per-account **web box reader** key (`/v1/web/reader`): enabled with re-auth
//!   from a full device, verified with a probe file, removed with `DELETE`; installed by the app on
//!   a read-only Storage Box sub-account whose directory is the storage root (or the main account);
//! - [`box_proxy`]: `GET /v1/box/o/{class}/{name}`: ciphertext of `blobs|packs|thumbs|meta`
//!   through the read-only SFTP client of the share reader ([`crate::shares::sftp_read`]), single
//!   `Range`, streamed with back-pressure, per-account stream and daily egress limits;
//! - [`ws_ticket`]: `POST /v1/ws/ticket` and `/v1/ws?ticket=…` (browsers cannot set headers on a
//!   WebSocket);
//! - [`sessions`]: web sessions (sessions of `web` devices) expire after 30 min without a request
//!   and 12 h absolute; expired sessions and orphaned web devices are pruned every minute;
//! - [`static_files`]: the app listener: the static app with its security
//!   headers and the API on the same origin;
//! - [`webauthn`]: passkeys (`WebAuthn`) for the web client: registration from a signed-in web
//!   device, sign-in with a discoverable credential that reuses one web device per passkey.
//!
//! The server never gets a key that decrypts anything: the reader reads ciphertext, passkeys are
//! public keys, and the wrapped MK stored per passkey is opaque to it.

pub mod box_proxy;
pub mod reader;
pub mod sessions;
pub mod static_files;
pub mod webauthn;
pub mod ws_ticket;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::AppState;
use crate::config::WebAppConfig;
use crate::gateway::GatewayKek;
use crate::ratelimit::TokenBuckets;
use crate::shares::limits::StreamRegistry;
use crate::shares::sftp_read;

/// AAD label of the web reader key's seed under the gateway key-encryption key.
pub const READER_AAD_LABEL: &[u8] = b"tdrive-server/web-reader/v1";

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Rate limiters of the web client.
#[derive(Debug)]
#[allow(missing_docs)]
pub struct Rates {
    /// `POST /v1/web/reader` per account.
    pub reader_enable: TokenBuckets,
    /// `POST /v1/web/reader/verify` per account.
    pub reader_verify: TokenBuckets,
    /// `POST /v1/webauthn/login/begin` per IP (unauthenticated).
    pub login_begin_ip: TokenBuckets,
    /// `POST /v1/webauthn/login/finish` per IP (unauthenticated).
    pub login_finish_ip: TokenBuckets,
    /// `POST /v1/webauthn/register/begin` per session.
    pub register_session: TokenBuckets,
}

impl Rates {
    fn new() -> Self {
        Self {
            reader_enable: TokenBuckets::per("web_reader_enable", 10.0, HOUR),
            reader_verify: TokenBuckets::per("web_reader_verify", 10.0, HOUR),
            login_begin_ip: TokenBuckets::per("webauthn_login_begin_ip", 30.0, MINUTE),
            login_finish_ip: TokenBuckets::per("webauthn_login_finish_ip", 30.0, MINUTE),
            register_session: TokenBuckets::per("webauthn_register_session", 20.0, HOUR),
        }
    }

    fn prune(&self) {
        for b in [
            &self.reader_enable,
            &self.reader_verify,
            &self.login_begin_ip,
            &self.login_finish_ip,
            &self.register_session,
        ] {
            b.prune();
        }
    }
}

/// Concurrent box responses per account.
#[derive(Debug)]
pub struct StreamSlots {
    cap: usize,
    inner: Arc<Mutex<HashMap<[u8; 16], usize>>>,
}

/// One box response's slot, released on drop.
#[derive(Debug)]
pub struct StreamSlot {
    inner: Arc<Mutex<HashMap<[u8; 16], usize>>>,
    account: [u8; 16],
}

impl StreamSlots {
    /// At most `cap` per account.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self { cap, inner: Arc::default() }
    }

    /// A slot for `account`, `None` when its streams are all in use.
    #[must_use]
    pub fn acquire(&self, account: [u8; 16]) -> Option<StreamSlot> {
        let mut m = lock(&self.inner);
        let n = m.entry(account).or_default();
        if *n >= self.cap {
            if *n == 0 {
                m.remove(&account);
            }
            return None;
        }
        *n += 1;
        Some(StreamSlot { inner: self.inner.clone(), account })
    }

    /// Streams of `account` right now.
    #[must_use]
    pub fn of_account(&self, account: &[u8; 16]) -> usize {
        lock(&self.inner).get(account).copied().unwrap_or(0)
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut m = lock(&self.inner);
        if let Some(n) = m.get_mut(&self.account) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.account);
            }
        }
    }
}

/// Ciphertext bytes the box proxy served per UTC day, per account and in total. In memory only:
/// a restart starts the day's count again.
#[derive(Debug)]
pub struct Egress {
    account_cap: u64,
    global_cap: u64,
    account: Mutex<HashMap<[u8; 16], (i64, u64)>>,
    global: Mutex<(i64, u64)>,
}

impl Egress {
    /// Caps per account and in total (`0` = no total cap).
    #[must_use]
    pub fn new(account_cap: u64, global_cap: u64) -> Self {
        Self { account_cap, global_cap, account: Mutex::default(), global: Mutex::default() }
    }

    /// Whether `account` (or the server) reached today's limit.
    #[must_use]
    pub fn exceeded(&self, account: &[u8; 16], day: i64) -> bool {
        let used = lock(&self.account).get(account).filter(|(d, _)| *d == day).map_or(0, |e| e.1);
        if self.account_cap > 0 && used >= self.account_cap {
            return true;
        }
        let g = *lock(&self.global);
        self.global_cap > 0 && g.0 == day && g.1 >= self.global_cap
    }

    /// Counts `n` bytes sent for `account`.
    pub fn add(&self, account: &[u8; 16], day: i64, n: u64) {
        let mut m = lock(&self.account);
        match m.get_mut(account) {
            Some((d, b)) if *d == day => *b = b.saturating_add(n),
            _ => {
                m.insert(*account, (day, n));
            }
        }
        drop(m);
        let mut g = lock(&self.global);
        if g.0 == day {
            g.1 = g.1.saturating_add(n);
        } else {
            *g = (day, n);
        }
    }

    /// Bytes of `account` today.
    #[must_use]
    pub fn of_account(&self, account: &[u8; 16], day: i64) -> u64 {
        lock(&self.account).get(account).filter(|(d, _)| *d == day).map_or(0, |e| e.1)
    }

    /// Forgets earlier days.
    pub fn prune(&self, today: i64) {
        lock(&self.account).retain(|_, (d, _)| *d >= today);
    }

    /// Forgets an account (deleted).
    pub fn forget_account(&self, account: &[u8; 16]) {
        lock(&self.account).remove(account);
    }
}

/// Web client state, when `web_app.enabled`.
#[derive(Debug)]
pub struct WebApp {
    /// `[web_app]`.
    pub config: WebAppConfig,
    /// Encrypts the reader keys' seeds (the gateway's key-encryption key, its own AAD label).
    pub kek: GatewayKek,
    /// Read-only SFTP connections of the web readers.
    pub pool: sftp_read::Pool,
    /// Rate limiters.
    pub rates: Rates,
    /// Concurrent box responses per account.
    pub streams: StreamSlots,
    /// Daily egress of the box proxy.
    pub egress: Egress,
    /// Box responses in progress (reader removal and account deletion stop them).
    pub registry: Arc<StreamRegistry>,
    /// Single-use WebSocket tickets.
    pub tickets: ws_ticket::Tickets,
    /// `WebAuthn` relying party and pending ceremonies.
    pub passkeys: webauthn::Passkeys,
    /// The app's origin (`https://app.example.com`).
    pub origin: String,
    /// The Content-Security-Policy of the static app.
    pub csp: String,
}

impl WebApp {
    /// Builds the state; streams stop when `shutdown` is cancelled.
    ///
    /// # Errors
    ///
    /// The origin or the relying-party id is unusable (validated configurations have both).
    pub fn new(
        config: WebAppConfig,
        kek: GatewayKek,
        shutdown: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let origin = config
            .effective_origin()
            .ok_or_else(|| anyhow::anyhow!("web_app needs app_host or origin"))?;
        let host = config.effective_host().unwrap_or_default();
        let ws = if origin.starts_with("https://") { "wss" } else { "ws" };
        let csp = format!(
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' {ws}://{host}; \
             img-src 'self' blob:; media-src 'self' blob:; style-src 'self'; worker-src 'self'; \
             frame-src 'none'; manifest-src 'none'; object-src 'none'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; \
             trusted-types tdrive-app tdrive-core"
        );
        let passkeys = webauthn::Passkeys::new(&config, &origin)?;
        Ok(Self {
            pool: sftp_read::Pool::with_budgets(
                config.sftp_connections_per_account,
                config.sftp_connections_per_destination,
                config.sftp_connections_global,
                Duration::from_secs(config.sftp_wait_secs),
            ),
            rates: Rates::new(),
            streams: StreamSlots::new(config.streams_per_account),
            egress: Egress::new(config.egress_per_account_per_day, config.egress_global_per_day),
            registry: Arc::new(StreamRegistry::new(shutdown.child_token())),
            tickets: ws_ticket::Tickets::new(config.ws_ticket_ttl_secs),
            passkeys,
            origin,
            csp,
            kek,
            config,
        })
    }
}

/// The web state, or `404` when `web_app.enabled = false` (every web route then answers `404`).
///
/// # Errors
///
/// `404 not_found`.
pub fn enabled(state: &AppState) -> crate::error::ApiResult<Arc<WebApp>> {
    state.web.clone().ok_or_else(crate::error::ApiError::not_found)
}

/// The origin of a configured URL in the pairing QR's form: `scheme "://"
/// host [":" port]`, host lower-case without a trailing dot, default port omitted, port without
/// leading zeros, no user info, path, query or fragment. `None` unless `http(s)`.
#[must_use]
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => "443",
        "http" => "80",
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']')?;
        (format!("[{}]", h.to_ascii_lowercase()), tail.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    let host = host.trim_end_matches('.').to_owned();
    if host.is_empty() || host == "[]" {
        return None;
    }
    let port = match port {
        Some(p) if !p.is_empty() => {
            let n: u16 = p.parse().ok()?;
            let n = n.to_string();
            (n != default).then_some(n)
        }
        Some(_) => return None,
        None => None,
    };
    Some(match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// `GET /v1/web/config` (no session): what the web app needs before sign-in.
/// `api_origin` is the origin of `server.public_url` (the server the phone knows, which the
/// pairing QR and its code/grant bindings must name; `null` when not configured), `app_origin`
/// the app's own origin, `rp_id` the passkeys' relying-party id. `Cache-Control: no-store`.
pub async fn client_config(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(web) = state.web.clone() else {
        return crate::error::ApiError::not_found().into_response();
    };
    let api_origin = state.config.server.public_url.as_deref().and_then(origin_of);
    let mut r = axum::Json(serde_json::json!({
        "api_origin": api_origin,
        "app_origin": web.origin,
        "rp_id": web.passkeys.rp_id(),
    }))
    .into_response();
    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    r
}

/// After devices were removed: their passkeys go too. The foreign key (`ON DELETE CASCADE`,
/// migration 0011) already removed them in the deleting transaction; this explicit delete is a
/// second line in case a row ever survived. Runs on the task tracker.
pub fn forget_device_passkeys(state: &AppState, devices: &[[u8; 16]]) {
    let s = state.clone();
    let ids = devices.to_vec();
    state.tasks.spawn(async move {
        for d in ids {
            let result = sqlx::query("DELETE FROM web_credentials WHERE device_id = ?")
                .bind(&d[..])
                .execute(&s.db)
                .await;
            if let Err(err) = result {
                tracing::warn!(error = %err, "removing the passkeys of a removed device failed");
            }
        }
    });
}

/// Deletes every passkey of `account` inside `tx` ("sign out everywhere", a password change with
/// revocation, a recovery). Returns how many.
///
/// # Errors
///
/// Database errors.
pub async fn delete_account_passkeys(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    account: &[u8; 16],
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM web_credentials WHERE account_id = ?")
        .bind(&account[..])
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

/// After an account was deleted: box streams are aborted and the reader's connections closed.
pub async fn after_account_deleted(state: &AppState, account: &[u8; 16]) {
    if let Some(web) = &state.web {
        web.registry.cancel_account(account);
        web.pool.drop_account(account).await;
        web.egress.forget_account(account);
        web.tickets.forget_account(account);
    }
}

/// Starts the background work: every minute the web-session pruning (also with the app listener
/// off: paired `web` devices exist without it); with the web client on, idle SFTP connections
/// close and in-memory state is pruned.
pub fn spawn_background(state: &AppState) {
    let s = state.clone();
    state.tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let mut n: u64 = 0;
        loop {
            tokio::select! {
                () = s.shutdown.cancelled() => break,
                _ = tick.tick() => {}
            }
            n += 1;
            if let Some(web) = &s.web {
                web.pool.close_idle(MINUTE).await;
                if n.is_multiple_of(12) {
                    let now = s.now();
                    web.rates.prune();
                    web.egress.prune(s.clock.today());
                    web.tickets.prune(now);
                    web.passkeys.prune(now);
                }
            }
            if n.is_multiple_of(12) {
                match sessions::prune(&s).await {
                    Ok((0, 0)) => {}
                    Ok((sessions, devices)) => {
                        tracing::info!(sessions, devices, "expired web sessions pruned");
                    }
                    Err(err) => tracing::warn!(error = %err, "pruning web sessions failed"),
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_slots_per_account() {
        let s = StreamSlots::new(2);
        let a = [1; 16];
        let p1 = s.acquire(a).unwrap();
        let p2 = s.acquire(a).unwrap();
        assert!(s.acquire(a).is_none());
        assert!(s.acquire([2; 16]).is_some(), "other accounts keep their slots");
        drop(p1);
        assert_eq!(s.of_account(&a), 1);
        let _p3 = s.acquire(a).unwrap();
        drop(p2);
        assert_eq!(s.of_account(&a), 1);
    }

    #[test]
    fn origins_in_the_pairing_form() {
        for (url, want) in [
            ("https://api.tydrive.eu", Some("https://api.tydrive.eu")),
            ("https://API.Tydrive.EU/", Some("https://api.tydrive.eu")),
            ("https://api.tydrive.eu:443/v1?x#y", Some("https://api.tydrive.eu")),
            ("https://api.tydrive.eu.:8443", Some("https://api.tydrive.eu:8443")),
            ("https://h:08443", Some("https://h:8443")),
            ("http://localhost:8080", Some("http://localhost:8080")),
            ("http://localhost:80", Some("http://localhost")),
            ("https://[::1]:443", Some("https://[::1]")),
            ("https://[FE80::1]:8443/", Some("https://[fe80::1]:8443")),
            ("ftp://x", None),
            ("https://", None),
            ("https://user@host", None),
            ("https://host:", None),
            ("https://host:99999", None),
            ("host", None),
        ] {
            assert_eq!(origin_of(url).as_deref(), want, "{url}");
        }
    }

    #[test]
    fn egress_per_account_and_day() {
        let e = Egress::new(100, 150);
        let (a, b) = ([1; 16], [2; 16]);
        e.add(&a, 5, 99);
        assert!(!e.exceeded(&a, 5));
        e.add(&a, 5, 1);
        assert!(e.exceeded(&a, 5));
        assert!(!e.exceeded(&a, 6), "a new UTC day");
        assert!(!e.exceeded(&b, 5));
        e.add(&b, 5, 50);
        assert!(e.exceeded(&b, 5), "server total reached");
        e.prune(6);
        assert_eq!(e.of_account(&a, 5), 0);
    }
}
