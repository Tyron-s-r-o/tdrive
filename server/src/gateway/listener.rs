// SPDX-License-Identifier: AGPL-3.0-or-later
//! The upload listener: accepts connections (TLS with rustls, or plain HTTP when explicitly
//! allowed), enforces connection limits, and serves the resumable-upload endpoints
//! on its own port:
//!
//! | Request | Behaviour |
//! |---|---|
//! | `OPTIONS` (any path, `*`) | `200` + `Upload-Limit` (Dictionary with an interop header, bare integer without) |
//! | `POST`/`PUT /v1/uploads` | upload token required; limits checked before any `104`; `104` with absolute `Location`, `Upload-Limit`, interop echo; `100` for `Expect`; body sealed or stored; `201` with result headers |
//! | `HEAD`/`GET /v1/uploads/{id}` | `204` + `Upload-Offset`, completeness, `Upload-Length`, `Cache-Control: no-store`; supersedes an in-flight transfer |
//! | `PATCH /v1/uploads/{id}` | append at `Upload-Offset` (`409` + problem on mismatch, `415` on `Content-Encoding`); final `200` with result headers |
//! | `DELETE /v1/uploads/{id}` | `204`; temp files and the sealed file key are dropped |
//!
//! Resumption requests are authorised by the unguessable resource URL; a token sent with them
//! must belong to the same account (`404` otherwise). Nothing here logs request headers, bodies,
//! tokens or file names.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tcore_crypto::IdentityPublicKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use super::http1::{Body, BodyKind, Conn, RequestHead, Response, Timeouts};
use super::protocol::{
    Dialect, Family, problem, problem_inconsistent_length, problem_mismatching_offset,
};
use super::upload::{
    BlobInfo, CipherSink, Completed, Entry, Inner, Mode, SealedSink, Sink, SinkError, result_digest,
};
use super::{Full, Gateway, create_private_dir};
use crate::AppState;
use crate::crypto::{TokenKind, hex, new_id, parse_uuid, random_bytes, token_hash, uuid_string};
use crate::ratelimit::rate_key;

/// Bodies of rejected requests up to this size are read so the connection can be reused.
const DRAIN_LIMIT: u64 = 64 * 1024;
/// Creation path.
const UPLOADS: &str = "/v1/uploads";

/// Builds the rustls server configuration from PEM files: ALPN `http/1.1` only (a 104 over
/// HTTP/2 would need a different mechanism), aws-lc-rs provider, TLS 1.2 and 1.3. Also returns
/// the leaf certificate's not-after time as text, when it can be read.
fn tls_config(cert: &Path, key: &Path) -> anyhow::Result<(rustls::ServerConfig, Option<String>)> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| anyhow::anyhow!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| anyhow::anyhow!("{}: {e}", cert.display()))?;
    anyhow::ensure!(!certs.is_empty(), "{}: no certificate", cert.display());
    let not_after = certs.first().and_then(|c| cert_not_after(c.as_ref()));
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((config, not_after))
}

/// Builds a fixed TLS acceptor from PEM files (see [`GatewayTls`] for one that can be reloaded).
///
/// # Errors
///
/// Unreadable or unusable certificate or key files.
pub fn tls_acceptor(cert: &Path, key: &Path) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(tls_config(cert, key)?.0)))
}

/// One DER element at the start of `data`: its tag, its content and what follows it.
fn der_element(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The not-after time of an X.509 certificate (DER) as `YYYY-MM-DDTHH:MM:SSZ`. Only for the log
/// line of a reload; `None` if the certificate does not have the usual shape.
#[must_use]
pub fn cert_not_after(der: &[u8]) -> Option<String> {
    const SEQUENCE: u8 = 0x30;
    let (tag, certificate, _) = der_element(der)?;
    let (tbs_tag, mut tbs, _) = der_element(certificate)?;
    if tag != SEQUENCE || tbs_tag != SEQUENCE {
        return None;
    }
    // TBSCertificate: [0] version (optional), serial, signature, issuer, validity, …
    let (first_tag, _, after) = der_element(tbs)?;
    if first_tag == 0xa0 {
        tbs = after;
    }
    for _ in 0..3 {
        tbs = der_element(tbs)?.2;
    }
    let (validity_tag, validity, _) = der_element(tbs)?;
    if validity_tag != SEQUENCE {
        return None;
    }
    let (_, _, after_not_before) = der_element(validity)?;
    let (time_tag, time, _) = der_element(after_not_before)?;
    let text = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let full = match (time_tag, text.len()) {
        // UTCTime: two-digit year, 50–99 = 19xx (RFC 5280 4.1.2.5.1).
        (0x17, 12) => format!("{}{text}", if &text[..2] >= "50" { "19" } else { "20" }),
        // GeneralizedTime.
        (0x18, 14) => text.to_owned(),
        _ => return None,
    };
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[..4],
        &full[4..6],
        &full[6..8],
        &full[8..10],
        &full[10..12],
        &full[12..14]
    ))
}

/// The upload listener's TLS configuration, replaceable while the listener runs: every new
/// connection takes the configuration current at accept time, connections already open keep
/// theirs. [`Self::reload`] reads the certificate and key files again (the server calls it on
/// SIGHUP, after a certificate renewal).
pub struct GatewayTls {
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    current: std::sync::RwLock<Arc<rustls::ServerConfig>>,
}

impl std::fmt::Debug for GatewayTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayTls").field("cert", &self.cert).finish_non_exhaustive()
    }
}

impl GatewayTls {
    /// Loads the certificate chain and key (PEM) for the first time.
    ///
    /// # Errors
    ///
    /// Unreadable or unusable certificate or key files.
    pub fn load(cert: &Path, key: &Path) -> anyhow::Result<Arc<Self>> {
        let (config, _) = tls_config(cert, key)?;
        Ok(Arc::new(Self {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            current: std::sync::RwLock::new(Arc::new(config)),
        }))
    }

    /// Reads the files again and, if they are usable, serves them to every connection accepted
    /// from now on. Returns the new certificate's not-after time, when it can be read.
    ///
    /// # Errors
    ///
    /// Unreadable or unusable files; the configuration in use stays as it was.
    pub fn reload(&self) -> anyhow::Result<Option<String>> {
        let (config, not_after) = tls_config(&self.cert, &self.key)?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
        Ok(not_after)
    }

    /// An acceptor with the configuration current now.
    #[must_use]
    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        let config = self.current.read().unwrap_or_else(PoisonError::into_inner).clone();
        tokio_rustls::TlsAcceptor::from(config)
    }
}

/// Whether a connection is between requests (`Waiting`: new, in the TLS handshake, waiting for
/// or reading a request head, or kept alive) or serving one (`Busy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Busy,
}

#[derive(Debug)]
struct SlotInfo {
    source: Vec<u8>,
    phase: Phase,
    since: tokio::time::Instant,
    shed: CancellationToken,
}

#[derive(Debug, Default)]
struct TableInner {
    next: u64,
    slots: HashMap<u64, SlotInfo>,
    per_source: HashMap<Vec<u8>, usize>,
}

impl TableInner {
    fn remove(&mut self, id: u64) -> Option<SlotInfo> {
        let info = self.slots.remove(&id)?;
        if let Some(n) = self.per_source.get_mut(&info.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_source.remove(&info.source);
            }
        }
        crate::metrics::gateway_connections(-1);
        Some(info)
    }

    /// Closes the connection that has been waiting longest among those `matching`; `false` if
    /// none is waiting (busy connections are never shed).
    fn shed_oldest(&mut self, matching: impl Fn(&SlotInfo) -> bool) -> bool {
        let victim = self
            .slots
            .iter()
            .filter(|(_, s)| s.phase == Phase::Waiting && matching(s))
            .min_by_key(|(_, s)| s.since)
            .map(|(id, _)| *id);
        let Some(id) = victim else { return false };
        if let Some(info) = self.remove(id) {
            info.shed.cancel();
            crate::metrics::gateway_connection_error("shed");
        }
        true
    }
}

/// The upload listener's connection table: at most `connections_max`
/// connections and `connections_per_ip` per source, where a source is an IPv4 address or an
/// IPv6 prefix of `connections_ipv6_prefix` bits. When a limit is reached, the connection that
/// has waited longest without a request in progress is closed to make room (of the same
/// source for the per-source limit); only if every connection is busy with a request is the
/// new one refused. Holding slots therefore needs requests in progress — which need an upload
/// token and count against the account's streaming limit.
#[derive(Debug, Default)]
struct ConnTable(Mutex<TableInner>);

/// One admitted connection.
struct ConnSlot {
    table: Arc<ConnTable>,
    id: u64,
    shed: CancellationToken,
}

impl ConnTable {
    fn admit(
        self: &Arc<Self>,
        source: Vec<u8>,
        max_total: usize,
        max_per_source: usize,
    ) -> Option<ConnSlot> {
        let mut t = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if t.per_source.get(&source).copied().unwrap_or(0) >= max_per_source
            && !t.shed_oldest(|s| s.source == source)
        {
            return None;
        }
        if t.slots.len() >= max_total && !t.shed_oldest(|_| true) {
            return None;
        }
        t.next += 1;
        let id = t.next;
        let shed = CancellationToken::new();
        *t.per_source.entry(source.clone()).or_default() += 1;
        t.slots.insert(
            id,
            SlotInfo {
                source,
                phase: Phase::Waiting,
                since: tokio::time::Instant::now(),
                shed: shed.clone(),
            },
        );
        crate::metrics::gateway_connections(1);
        Some(ConnSlot { table: self.clone(), id, shed })
    }
}

impl ConnSlot {
    /// Marks the connection busy with a request; `false` if it was shed meanwhile.
    fn busy(&self) -> bool {
        let mut t = self.table.0.lock().unwrap_or_else(PoisonError::into_inner);
        match t.slots.get_mut(&self.id) {
            Some(info) => {
                info.phase = Phase::Busy;
                true
            }
            None => false,
        }
    }

    /// Marks the connection waiting for its next request.
    fn waiting(&self) {
        let mut t = self.table.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(info) = t.slots.get_mut(&self.id) {
            info.phase = Phase::Waiting;
            info.since = tokio::time::Instant::now();
        }
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut t = self.table.0.lock().unwrap_or_else(PoisonError::into_inner);
        t.remove(self.id);
    }
}

/// Accepts connections until shutdown.
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<GatewayTls>>,
    state: AppState,
    gateway: Arc<Gateway>,
) {
    let table = Arc::new(ConnTable::default());
    let shutdown = state.shutdown.clone();
    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => break,
            a = listener.accept() => a,
        };
        let Ok((sock, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let cfg = &gateway.config;
        let source = crate::ratelimit::source_material(peer.ip(), cfg.connections_ipv6_prefix);
        let Some(slot) = table.admit(source, cfg.connections_max, cfg.connections_per_ip) else {
            crate::metrics::gateway_connection_error("limit");
            drop(sock);
            continue;
        };
        let _ = sock.set_nodelay(true);
        let state2 = state.clone();
        let gw = gateway.clone();
        // The configuration current now: a reload affects later connections only.
        let tls = tls.as_ref().map(|t| t.acceptor());
        state.tasks.spawn(async move {
            let handshake = Duration::from_secs(gw.config.handshake_timeout_secs);
            match tls {
                Some(acceptor) => {
                    let accepted = tokio::select! {
                        () = slot.shed.cancelled() => return,
                        a = tokio::time::timeout(handshake, acceptor.accept(sock)) => a,
                    };
                    match accepted {
                        Ok(Ok(stream)) => handle_connection(state2, gw, stream, &slot, true).await,
                        _ => crate::metrics::gateway_connection_error("tls"),
                    }
                }
                None => handle_connection(state2, gw, sock, &slot, false).await,
            }
        });
    }
}

/// What the connection loop does after a request.
enum After {
    Respond(Response, bool),
    /// Drop the connection without a final response (client gone, superseded, parked).
    Abort,
}

/// Per-request facts.
#[derive(Default)]
struct Ctx {
    account: Option<[u8; 16]>,
    sent_104: bool,
    /// The connection is TLS (for the scheme of absolute `Location`s without `public_url`).
    tls: bool,
}

fn timeouts(cfg: &crate::config::GatewayConfig) -> Timeouts {
    Timeouts {
        first_byte: Duration::from_secs(cfg.first_byte_timeout_secs),
        head: Duration::from_secs(cfg.head_timeout_secs),
        idle: Duration::from_secs(cfg.idle_timeout_secs),
        body: Duration::from_secs(cfg.body_timeout_secs),
        min_rate: cfg.min_body_rate_bytes_per_sec,
        rate_grace: Duration::from_secs(cfg.min_body_rate_grace_secs),
    }
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    state: AppState,
    gateway: Arc<Gateway>,
    io: S,
    slot: &ConnSlot,
    tls: bool,
) {
    let mut conn = Conn::new(io, timeouts(&gateway.config));
    let shutdown = state.shutdown.clone();
    for request in 0..10_000 {
        let head = tokio::select! {
            () = shutdown.cancelled() => break,
            () = slot.shed.cancelled() => break,
            h = conn.read_head(request == 0) => h,
        };
        let head = match head {
            Ok(Some(h)) => {
                if !slot.busy() {
                    break;
                }
                h
            }
            Ok(None) => break,
            Err(Ok(frame)) => {
                crate::metrics::gateway_connection_error("parse");
                let resp = Response::new(frame.status());
                let _ = conn.write_response(&resp, false, true).await;
                conn.linger().await;
                break;
            }
            Err(Err(e)) => {
                if e.kind() == io::ErrorKind::TimedOut {
                    crate::metrics::gateway_connection_error("timeout");
                }
                break;
            }
        };
        let started = Instant::now();
        let mut ctx = Ctx { tls, ..Ctx::default() };
        let after = dispatch(&state, &gateway, &mut conn, &head, &mut ctx).await;
        let (status, close) = match &after {
            After::Respond(r, close) => (r.status, *close || head.wants_close()),
            After::Abort => (0, true),
        };
        log_request(&state, &head, status, &ctx, started);
        match after {
            After::Respond(resp, _) => {
                if conn.write_response(&resp, head.method == "HEAD", close).await.is_err() {
                    break;
                }
                if close {
                    // Lingering close: the client may still be sending a body we did not read.
                    conn.linger().await;
                    break;
                }
                slot.waiting();
            }
            After::Abort => {
                conn.shutdown().await;
                break;
            }
        }
    }
}

fn route_of(path: &str) -> &'static str {
    if path == UPLOADS || path == "/v1/uploads/" {
        "/v1/uploads"
    } else if path.starts_with("/v1/uploads/") {
        "/v1/uploads/{upload_id}"
    } else if path == "/healthz" {
        "/healthz"
    } else {
        "<other>"
    }
}

fn method_label(m: &str) -> &'static str {
    match m {
        "OPTIONS" => "OPTIONS",
        "POST" => "POST",
        "PUT" => "PUT",
        "HEAD" => "HEAD",
        "GET" => "GET",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        _ => "other",
    }
}

fn status_class(status: u16) -> &'static str {
    match status {
        0 => "aborted",
        200..=299 => "2xx",
        400 => "400",
        401 => "401",
        404 => "404",
        409 => "409",
        413 => "413",
        415 => "415",
        429 => "429",
        402..=499 => "4xx",
        503 => "503",
        _ => "5xx",
    }
}

fn log_request(state: &AppState, head: &RequestHead, status: u16, ctx: &Ctx, started: Instant) {
    crate::metrics::gateway_response(method_label(&head.method), status_class(status));
    if ctx.sent_104 {
        crate::metrics::gateway_interim_104();
    }
    let dialect = Dialect::from_headers(head, &state.config.gateway.interop_versions).label();
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Some(a) = ctx.account {
        tracing::info!(
            target: "tdrive_server::gateway", method = method_label(&head.method), route = route_of(head.path()),
            status, interim_104 = ctx.sent_104, dialect, ms, acct = %state.acct_tag(&a), "upload request"
        );
    } else {
        tracing::info!(
            target: "tdrive_server::gateway", method = method_label(&head.method), route = route_of(head.path()),
            status, interim_104 = ctx.sent_104, dialect, ms, "upload request"
        );
    }
}

async fn dispatch<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    gw: &Arc<Gateway>,
    conn: &mut Conn<S>,
    head: &RequestHead,
    ctx: &mut Ctx,
) -> After {
    let dialect = Dialect::from_headers(head, &gw.config.interop_versions);
    let kind = match head.body_kind() {
        Ok(k) => k,
        Err(e) => return After::Respond(Response::new(e.status()), true),
    };
    let path = head.path();
    if head.method == "OPTIONS" {
        return finish_without_body(conn, kind, options(gw, &dialect)).await;
    }
    if path == "/healthz" && head.method == "GET" {
        return finish_without_body(
            conn,
            kind,
            Response::new(200).with_body("application/json", b"{\"status\":\"ok\"}".to_vec()),
        )
        .await;
    }
    if path == UPLOADS || path == "/v1/uploads/" {
        return match head.method.as_str() {
            "POST" | "PUT" => create(state, gw, conn, head, &dialect, kind, ctx).await,
            _ => {
                finish_without_body(
                    conn,
                    kind,
                    Response::new(405).header("Allow", "OPTIONS, POST, PUT"),
                )
                .await
            }
        };
    }
    if let Some(id) = path.strip_prefix("/v1/uploads/").and_then(parse_uuid) {
        if let Some(account) = presented_account(state, head).await {
            ctx.account = Some(account);
        }
        return match head.method.as_str() {
            "HEAD" | "GET" => {
                let r = offset_retrieval(state, gw, &id, &dialect, ctx).await;
                finish_without_body(conn, kind, r).await
            }
            "PATCH" => append(state, gw, conn, head, &id, &dialect, kind, ctx).await,
            "DELETE" => {
                let r = cancel(state, gw, &id, &dialect, ctx).await;
                finish_without_body(conn, kind, r).await
            }
            _ => {
                finish_without_body(
                    conn,
                    kind,
                    Response::new(405).header("Allow", "OPTIONS, HEAD, GET, PATCH, DELETE"),
                )
                .await
            }
        };
    }
    finish_without_body(conn, kind, Response::new(404)).await
}

/// For requests whose body is not used: a small, already buffered body is consumed so the
/// connection survives; otherwise answer and close (lingering), because waiting for a body we
/// discard can stall a client that waits for our answer first.
async fn finish_without_body<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    kind: BodyKind,
    resp: Response,
) -> After {
    match kind {
        BodyKind::Length(0) => After::Respond(resp, false),
        BodyKind::Length(n) if n <= DRAIN_LIMIT && conn.buffered_len() as u64 >= n => {
            let ok = conn.body(kind).drain(DRAIN_LIMIT).await.unwrap_or(false);
            After::Respond(resp, !ok)
        }
        _ => After::Respond(resp, true),
    }
}

fn with_dialect(mut r: Response, dialect: &Dialect) -> Response {
    if let Some((n, v)) = dialect.interop_header() {
        r.push_header(n, v);
    }
    r
}

fn limit_header(gw: &Gateway, dialect: &Dialect, max: u64) -> (String, String) {
    ("Upload-Limit".to_owned(), dialect.limit_value(max, gw.config.max_age_secs))
}

fn options(gw: &Gateway, dialect: &Dialect) -> Response {
    let (n, v) = limit_header(gw, dialect, gw.config.max_upload_bytes);
    let r = Response::new(200)
        .header(&n, v)
        .header("Allow", "OPTIONS, POST, PUT, HEAD, GET, PATCH, DELETE")
        .header("Accept-Patch", "application/partial-upload")
        .header("Cache-Control", "no-store");
    with_dialect(r, dialect)
}

fn problem_response(status: u16, code: &str) -> Response {
    Response::new(status).with_body("application/problem+json", problem(status, code))
}

fn retry_response(status: u16, code: &str, secs: u64) -> Response {
    problem_response(status, code).header("Retry-After", secs.to_string())
}

/// A verified upload token.
#[derive(Debug, Clone)]
struct TokenInfo {
    hash: [u8; 32],
    account: [u8; 16],
    device: [u8; 16],
    mode: Mode,
    max_bytes: u64,
    single_use: bool,
}

type TokenRow = (Vec<u8>, Vec<u8>, String, i64, i64, i64, i64);

fn bearer(head: &RequestHead) -> Option<&str> {
    head.header("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
}

async fn lookup_token(state: &AppState, presented: &str) -> Option<(TokenInfo, i64, i64)> {
    let hash = token_hash(TokenKind::Upload, presented)?;
    let row: Option<TokenRow> = sqlx::query_as(
        "SELECT account_id, device_id, mode, max_bytes, single_use, uses, expires_at FROM upload_tokens WHERE token_hash = ?",
    )
    .bind(&hash[..])
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let (account, device, mode, max_bytes, single_use, uses, expires_at) = row?;
    Some((
        TokenInfo {
            hash,
            account: account.as_slice().try_into().ok()?,
            device: device.as_slice().try_into().ok()?,
            mode: Mode::parse(&mode)?,
            max_bytes: u64::try_from(max_bytes).ok()?,
            single_use: single_use != 0,
        },
        uses,
        expires_at,
    ))
}

/// The account of a token sent with a resumption request (expiry is not checked there: a queued
/// job cannot refresh its request, and the resource URL is the capability).
async fn presented_account(state: &AppState, head: &RequestHead) -> Option<[u8; 16]> {
    let presented = bearer(head)?;
    lookup_token(state, presented).await.map(|(t, _, _)| t.account)
}

fn unauthorized(detail: &str) -> Response {
    problem_response(401, "unauthorized").header(
        "WWW-Authenticate",
        format!("Bearer error=\"invalid_token\", error_description=\"{detail}\""),
    )
}

/// The upload token of a creation request: present, known, unexpired, unused if single-use.
async fn creation_token(state: &AppState, head: &RequestHead) -> Result<TokenInfo, Response> {
    let presented = bearer(head).ok_or_else(|| unauthorized("missing upload token"))?;
    let (token, uses, expires_at) =
        lookup_token(state, presented).await.ok_or_else(|| unauthorized("unknown upload token"))?;
    if expires_at <= state.now() {
        return Err(unauthorized("expired upload token"));
    }
    if token.single_use && uses > 0 {
        return Err(unauthorized("upload token already used"));
    }
    Ok(token)
}

type AccountGate = (String, Option<i64>, Vec<u8>);

/// The account may receive uploads: active, gateway enabled and verified. Returns its identity
/// public key.
async fn account_ready(
    state: &AppState,
    account: &[u8; 16],
) -> Result<IdentityPublicKey, Response> {
    let row: Option<AccountGate> = sqlx::query_as(
        "SELECT a.status, g.verified_at, k.public_key FROM accounts a \
         JOIN key_bundles k ON k.account_id = a.id LEFT JOIN gateway_credentials g ON g.account_id = a.id WHERE a.id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((status, verified, public_key)) = row else {
        return Err(unauthorized("unknown upload token"));
    };
    if status != "active" {
        return Err(problem_response(403, "account_disabled"));
    }
    if verified.is_none() {
        return Err(problem_response(403, "gateway_not_enabled"));
    }
    IdentityPublicKey::from_slice(&public_key).map_err(|_| problem_response(409, "no_identity_key"))
}

fn location(gw: &Gateway, head: &RequestHead, tls: bool, id: &[u8; 16]) -> String {
    let base = if let Some(url) = &gw.config.public_url {
        url.trim_end_matches('/').to_owned()
    } else {
        let host = head
            .header("host")
            .filter(|h| {
                !h.is_empty()
                    && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            })
            .unwrap_or("localhost");
        format!("{}://{host}", if tls { "https" } else { "http" })
    };
    format!("{base}{UPLOADS}/{}", uuid_string(id))
}

fn result_headers(r: &mut Response, id: &[u8; 16], mode: Mode, target: &str, done: &Completed) {
    let stored: u64 = done.blobs.iter().map(|b| b.size).sum();
    r.push_header("TDrive-Upload-Id", uuid_string(id));
    r.push_header("TDrive-Upload-Mode", mode.as_str());
    r.push_header("TDrive-Upload-Name", target);
    r.push_header("TDrive-Upload-Received", done.received.to_string());
    r.push_header("TDrive-Upload-Blobs", done.blobs.len().to_string());
    r.push_header("TDrive-Upload-Stored-Bytes", stored.to_string());
    r.push_header("TDrive-Upload-Sha256", hex(&result_digest(mode, &done.blobs)));
}

/// How a body transfer ended.
enum Received {
    Complete,
    ClientGone,
    Superseded,
    Parked,
    TooLarge,
    Full(Full),
    Sink(SinkError),
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn create<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    gw: &Arc<Gateway>,
    conn: &mut Conn<S>,
    head: &RequestHead,
    dialect: &Dialect,
    kind: BodyKind,
    ctx: &mut Ctx,
) -> After {
    let token = match creation_token(state, head).await {
        Ok(t) => t,
        Err(r) => return finish_without_body(conn, kind, with_dialect(r, dialect)).await,
    };
    ctx.account = Some(token.account);
    let (cn, cv) = dialect.completeness(false);
    if head.has_header("content-encoding") {
        return finish_without_body(
            conn,
            kind,
            with_dialect(problem_response(415, "unsupported_media_type").header(cn, cv), dialect),
        )
        .await;
    }
    let complete = dialect.complete.unwrap_or(true);
    let upload_length = match head.header("upload-length").map(super::protocol::parse_sf_integer) {
        None => None,
        Some(Some(v)) if v >= 0 => u64::try_from(v).ok(),
        Some(_) => {
            let r = Response::new(400)
                .header(cn, cv)
                .with_body("application/problem+json", problem_inconsistent_length());
            return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
        }
    };
    let content_length = match kind {
        BodyKind::Length(n) => Some(n),
        BodyKind::Chunked => None,
    };
    let implied = if complete { content_length } else { None };
    if let (Some(a), Some(b)) = (upload_length, implied)
        && a != b
    {
        let r = Response::new(400)
            .header(cn, cv)
            .with_body("application/problem+json", problem_inconsistent_length());
        return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
    }
    let length = upload_length.or(implied);
    let max = gw.config.max_upload_bytes.min(token.max_bytes);
    if length.is_some_and(|l| l > max) || content_length.is_some_and(|c| c > max) {
        let (ln, lv) = limit_header(gw, dialect, max);
        let r = problem_response(413, "payload_too_large").header(&ln, lv).header(cn, cv);
        // Never read an oversized body: answer and close.
        return After::Respond(with_dialect(r, dialect), true);
    }
    let client_meta = match head.header("tdrive-upload-meta") {
        None => None,
        Some(v) => match crate::crypto::unb64(v)
            .filter(|m| !m.is_empty() && m.len() <= gw.config.client_meta_max_bytes)
        {
            Some(m) => Some(m),
            None => {
                return finish_without_body(
                    conn,
                    kind,
                    with_dialect(problem_response(400, "invalid_request"), dialect),
                )
                .await;
            }
        },
    };
    let public_key = match account_ready(state, &token.account).await {
        Ok(pk) => pk,
        Err(r) => return finish_without_body(conn, kind, with_dialect(r, dialect)).await,
    };
    // The daily byte quota, before any 104: a known length must fit into what is left of the
    // day; without one (or with an empty first request) something must be left.
    if gw.daily.enabled() {
        let used = gw.daily.used(&state.db, &token.account, state.clock.today()).await;
        let wanted = length.or(content_length).unwrap_or(0).max(1);
        if used.saturating_add(wanted) > gw.daily.cap() {
            return finish_without_body(
                conn,
                kind,
                with_dialect(daily_quota_response(state), dialect),
            )
            .await;
        }
    }
    if let Err(r) = gw.creations.check(&rate_key("gateway-create", &token.account), 1.0) {
        return finish_without_body(
            conn,
            kind,
            with_dialect(retry_response(429, "rate_limited", r.0), dialect),
        )
        .await;
    }
    let Some(active) = gw.begin_active(&token.account) else {
        return finish_without_body(
            conn,
            kind,
            with_dialect(retry_response(429, "too_many_uploads", 30), dialect),
        )
        .await;
    };
    // Reserve temp space for a known length; unknown lengths are charged as they grow.
    let reserve = match (token.mode, length) {
        (Mode::Sealed, Some(l)) => {
            gw.params.ciphertext_len(l).unwrap_or(l) + tcore_format::upload::ENVELOPE_LEN as u64
        }
        (Mode::Sealed, None) => tcore_format::upload::ENVELOPE_LEN as u64,
        (Mode::Ciphertext, Some(l)) => l,
        (Mode::Ciphertext, None) => 0,
    };
    if let Err(full) = gw.ledger.try_charge(&token.account, reserve) {
        return finish_without_body(conn, kind, with_dialect(full_response(full), dialect)).await;
    }
    let id = new_id();
    let target = hex(&random_bytes::<16>());
    let dir = gw.upload_dir(&id);
    let sink = match prepare_sink(&dir, token.mode, &public_key, gw).await {
        Ok(s) => s,
        Err(e) => {
            gw.ledger.release(&token.account, reserve);
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return After::Respond(sink_error_response(&e), true);
        }
    };
    let now = state.now();
    let expires_at = now + gw.config.max_age_secs;
    if let Err(r) = insert_upload(
        state,
        gw,
        &token,
        &id,
        &target,
        client_meta.as_deref(),
        length,
        max,
        now,
        expires_at,
    )
    .await
    {
        gw.ledger.release(&token.account, reserve);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
    }
    let entry = Arc::new(Entry {
        id,
        account: token.account,
        device: token.device,
        mode: token.mode,
        target: target.clone(),
        dir,
        expires_at,
        max_bytes: max,
        generation: tokio::sync::watch::channel(0).0,
        inner: tokio::sync::Mutex::new(Inner {
            offset: 0,
            length,
            dead: None,
            sink: Some(sink),
            completed: None,
            charged: reserve,
            appends: 0,
        }),
    });
    gw.insert(entry.clone());
    crate::metrics::gateway_upload(if token.mode == Mode::Sealed {
        "created_sealed"
    } else {
        "created_ciphertext"
    });

    let location = location(gw, head, ctx.tls, &id);
    if dialect.wants_104(head, gw.config.interop_policy) {
        let mut h = vec![("Location".to_owned(), location.clone()), limit_header(gw, dialect, max)];
        if let Some((n, v)) = dialect.interop_header() {
            h.push((n.to_owned(), v));
        }
        if conn.write_interim(104, &h).await.is_err() {
            return After::Abort;
        }
        ctx.sent_104 = true;
    }
    if head.expects_continue()
        && head.minor_version >= 1
        && conn.write_interim(100, &[]).await.is_err()
    {
        return After::Abort;
    }
    let my_gen = entry.bump();
    let mut inner = entry.inner.lock().await;
    let max_end = length.unwrap_or(max).min(max);
    let outcome = receive(state, gw, &entry, &mut inner, conn.body(kind), my_gen, max_end).await;
    drop(active);
    match outcome {
        Received::Complete if complete => match finalize(state, gw, &entry, &mut inner).await {
            Ok(done) => {
                let (n, v) = dialect.completeness(true);
                let mut r = Response::new(201)
                    .header("Location", location)
                    .header(n, v)
                    .header("Upload-Offset", inner.offset.to_string());
                result_headers(&mut r, &id, entry.mode, &entry.target, &done);
                After::Respond(with_dialect(r, dialect), false)
            }
            Err(r) => After::Respond(with_dialect(r, dialect), true),
        },
        Received::Complete => {
            let (ln, lv) = limit_header(gw, dialect, max);
            let r = Response::new(201)
                .header("Location", location)
                .header(cn, cv)
                .header("Upload-Offset", inner.offset.to_string())
                .header(&ln, lv);
            After::Respond(with_dialect(r, dialect), false)
        }
        other => after_failure(state, gw, &entry, &mut inner, other, dialect, max).await,
    }
}

fn full_response(full: Full) -> Response {
    match full {
        Full::Account => retry_response(429, "temp_quota_exceeded", 60),
        Full::Global => retry_response(503, "unavailable", 60),
    }
}

/// `429` for an account that used up `gateway.account_bytes_per_day`: `Retry-After` is the time
/// to the next UTC day.
fn daily_quota_response(state: &AppState) -> Response {
    crate::metrics::gateway_quota_refusal("daily_bytes");
    retry_response(429, "daily_quota_exceeded", super::secs_to_next_utc_day(state.now()))
}

/// The share of one request's body in the account's daily byte count that is not stored yet.
struct DayMeter {
    day: i64,
    pending: u64,
    flushed_at: Instant,
}

impl DayMeter {
    fn new(day: i64) -> Self {
        Self { day, pending: 0, flushed_at: Instant::now() }
    }

    /// Counts `n` received bytes; writes the pending share at most every
    /// [`DAILY_FLUSH_BYTES`](super::DAILY_FLUSH_BYTES) or
    /// [`DAILY_FLUSH_INTERVAL`](super::DAILY_FLUSH_INTERVAL), and when the day changes.
    async fn add(&mut self, state: &AppState, gw: &Gateway, account: &[u8; 16], n: u64) {
        let today = state.clock.today();
        if today != self.day {
            self.flush(state, account).await;
            self.day = today;
        }
        gw.daily.add(account, today, n);
        self.pending += n;
        if self.pending >= super::DAILY_FLUSH_BYTES
            || self.flushed_at.elapsed() >= super::DAILY_FLUSH_INTERVAL
        {
            self.flush(state, account).await;
        }
    }

    async fn flush(&mut self, state: &AppState, account: &[u8; 16]) {
        super::DailyBytes::flush(&state.db, account, self.day, self.pending).await;
        self.pending = 0;
        self.flushed_at = Instant::now();
    }
}

fn sink_error_response(e: &SinkError) -> Response {
    match e {
        SinkError::NotTdrive => problem_response(415, "not_a_tdrive_object"),
        SinkError::Io(_) => problem_response(507, "quota_exceeded"),
        SinkError::Crypto => problem_response(500, "internal"),
    }
}

async fn prepare_sink(
    dir: &Path,
    mode: Mode,
    key: &IdentityPublicKey,
    gw: &Gateway,
) -> Result<Sink, SinkError> {
    create_private_dir(dir)?;
    match mode {
        Mode::Sealed => Ok(Sink::Sealed(Box::new(SealedSink::create(dir, key, gw.params).await?))),
        Mode::Ciphertext => Ok(Sink::Cipher(CipherSink::create(dir).await?)),
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_upload(
    state: &AppState,
    gw: &Gateway,
    token: &TokenInfo,
    id: &[u8; 16],
    target: &str,
    client_meta: Option<&[u8]>,
    length: Option<u64>,
    max_bytes: u64,
    now: i64,
    expires_at: i64,
) -> Result<(), Response> {
    enum Outcome {
        Created,
        TokenUsed,
        TooManyPending,
    }
    let result: Result<Outcome, sqlx::Error> = async {
        let mut tx = crate::db::begin_immediate(&state.db).await?;
        // Uploads not yet stored, per account: a backlog that cannot be
        // delivered stops growing. Checked before the token is used.
        let pending: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM gateway_uploads WHERE account_id = ? AND state IN ('receiving', 'received', 'transferring')",
        )
        .bind(&token.account[..])
        .fetch_one(&mut *tx)
        .await?;
        if pending >= gw.config.account_pending_uploads {
            return Ok(Outcome::TooManyPending);
        }
        let used = sqlx::query(
            "UPDATE upload_tokens SET uses = uses + 1 WHERE token_hash = ? AND expires_at > ? AND (single_use = 0 OR uses = 0)",
        )
        .bind(&token.hash[..])
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if used != 1 {
            return Ok(Outcome::TokenUsed);
        }
        sqlx::query(
            "INSERT INTO gateway_uploads (id, account_id, device_id, mode, state, target_name, client_meta_ct, declared_length, \
             durable_offset, attempts, created_at, updated_at, expires_at, max_bytes) VALUES (?, ?, ?, ?, 'receiving', ?, ?, ?, 0, 0, ?, ?, ?, ?)",
        )
        .bind(&id[..])
        .bind(&token.account[..])
        .bind(&token.device[..])
        .bind(token.mode.as_str())
        .bind(target)
        .bind(client_meta)
        .bind(length.and_then(|l| i64::try_from(l).ok()))
        .bind(now)
        .bind(now)
        .bind(expires_at)
        .bind(i64::try_from(max_bytes).unwrap_or(i64::MAX))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Outcome::Created)
    }
    .await;
    match result {
        Ok(Outcome::Created) => Ok(()),
        Ok(Outcome::TokenUsed) => Err(unauthorized("upload token already used")),
        Ok(Outcome::TooManyPending) => Err(retry_response(429, "too_many_pending_uploads", 300)),
        Err(err) => {
            tracing::error!(error = %err, "gateway: recording an upload failed");
            Err(problem_response(500, "internal"))
        }
    }
}

async fn persist_offset(state: &AppState, id: &[u8; 16], offset: u64) {
    let _ =
        sqlx::query("UPDATE gateway_uploads SET durable_offset = ?, updated_at = ? WHERE id = ?")
            .bind(i64::try_from(offset).unwrap_or(i64::MAX))
            .bind(state.now())
            .bind(&id[..])
            .execute(&state.db)
            .await;
}

/// Streams the body into the sink until it ends, the client leaves, a newer request takes over
/// or the server parks uploads for shutdown. Leaves the sink synced and `inner.offset` at the
/// offset to report.
async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    gw: &Gateway,
    entry: &Entry,
    inner: &mut Inner,
    mut body: Body<'_, S>,
    my_gen: u64,
    max_end: u64,
) -> Received {
    let mut rx = entry.generation.subscribe();
    let mut meter = gw.daily.enabled().then(|| DayMeter::new(state.clock.today()));
    let outcome = loop {
        let next = tokio::select! {
            biased;
            _ = rx.wait_for(|g| *g != my_gen) => break Received::Superseded,
            () = gw.park.cancelled() => break Received::Parked,
            r = body.next_chunk() => r,
        };
        let mut piece = match next {
            Ok(Some(p)) => p,
            Ok(None) => break Received::Complete,
            Err(_) => break Received::ClientGone,
        };
        let accepted = match inner.sink.as_ref() {
            Some(Sink::Sealed(s)) => s.accepted(),
            Some(Sink::Cipher(c)) => c.written(),
            None => break Received::Sink(SinkError::Crypto),
        };
        if accepted + piece.len() as u64 > max_end {
            piece.zeroize();
            break Received::TooLarge;
        }
        crate::metrics::gateway_bytes_received(piece.len() as u64);
        if let Some(meter) = meter.as_mut() {
            meter.add(state, gw, &entry.account, piece.len() as u64).await;
        }
        let result = match inner.sink.as_mut() {
            Some(Sink::Sealed(s)) => s.append(&piece).await.map(|()| false),
            Some(Sink::Cipher(c)) => c.append(&piece).await,
            None => Err(SinkError::Crypto),
        };
        // The network buffer held plaintext in sealed mode: wipe it now.
        piece.zeroize();
        match result {
            Ok(true) => {
                if let Some(Sink::Cipher(c)) = inner.sink.as_ref() {
                    persist_offset(state, &entry.id, c.durable()).await;
                }
            }
            Ok(false) => {}
            Err(e) => break Received::Sink(e),
        }
        let disk = inner.sink.as_ref().map_or(0, Sink::disk_bytes);
        if disk > inner.charged {
            match gw.ledger.try_charge(&entry.account, disk - inner.charged) {
                Ok(()) => inner.charged = disk,
                Err(full) => break Received::Full(full),
            }
        }
    };
    if let Some(meter) = meter.as_mut() {
        meter.flush(state, &entry.account).await;
    }
    // Epilogue: make what was received durable and set the offset clients will see.
    match inner.sink.as_mut() {
        Some(Sink::Sealed(s)) => {
            let _ = s.sync().await;
            inner.offset = s.accepted();
        }
        Some(Sink::Cipher(c)) => {
            if c.sync().await.is_ok() {
                inner.offset = c.durable();
                persist_offset(state, &entry.id, c.durable()).await;
            }
        }
        None => {}
    }
    outcome
}

/// Responses for transfers that ended without completing.
async fn after_failure(
    state: &AppState,
    gw: &Gateway,
    entry: &Entry,
    inner: &mut Inner,
    outcome: Received,
    dialect: &Dialect,
    max: u64,
) -> After {
    let (cn, cv) = dialect.completeness(false);
    match outcome {
        Received::Complete | Received::ClientGone | Received::Superseded | Received::Parked => {
            After::Abort
        }
        Received::TooLarge => {
            // Draft §8.2: an offset past the length deactivates the resource.
            deactivate(state, gw, entry, inner, "length_exceeded").await;
            let (ln, lv) = limit_header(gw, dialect, max);
            After::Respond(
                with_dialect(
                    problem_response(413, "payload_too_large").header(&ln, lv).header(cn, cv),
                    dialect,
                ),
                true,
            )
        }
        Received::Full(full) => {
            After::Respond(with_dialect(full_response(full).header(cn, cv), dialect), true)
        }
        Received::Sink(e) => {
            deactivate(state, gw, entry, inner, "temp_storage_error").await;
            After::Respond(with_dialect(sink_error_response(&e).header(cn, cv), dialect), true)
        }
    }
}

/// Deactivates a receiving upload: no further requests, temp files and keys dropped.
async fn deactivate(
    state: &AppState,
    gw: &Gateway,
    entry: &Entry,
    inner: &mut Inner,
    reason: &'static str,
) {
    inner.dead = Some(reason);
    inner.sink = None;
    gw.ledger.release(&entry.account, inner.charged);
    inner.charged = 0;
    gw.remove(&entry.id);
    let _ = tokio::fs::remove_dir_all(&entry.dir).await;
    let state_value = if reason == "cancelled" { "cancelled" } else { "failed" };
    let _ = sqlx::query("UPDATE gateway_uploads SET state = ?, last_error = ?, updated_at = ? WHERE id = ? AND state = 'receiving'")
        .bind(state_value)
        .bind(reason)
        .bind(state.now())
        .bind(&entry.id[..])
        .execute(&state.db)
        .await;
}

/// Completes an upload: finishes the sink, records the blobs, hands it to delivery.
async fn finalize(
    state: &AppState,
    gw: &Gateway,
    entry: &Entry,
    inner: &mut Inner,
) -> Result<Completed, Response> {
    let received = inner.offset;
    if inner.length.is_some_and(|l| l != received) {
        deactivate(state, gw, entry, inner, "inconsistent_length").await;
        return Err(
            Response::new(400).with_body("application/problem+json", problem_inconsistent_length())
        );
    }
    let Some(sink) = inner.sink.take() else { return Err(problem_response(500, "internal")) };
    let blobs = match sink {
        Sink::Sealed(s) => s.finish().await,
        Sink::Cipher(c) => c.finish().await,
    };
    let blobs = match blobs {
        Ok(b) => b,
        Err(e) => {
            deactivate(state, gw, entry, inner, "finish_failed").await;
            return Err(sink_error_response(&e));
        }
    };
    let stored: u64 = blobs.iter().map(|b| b.size).sum();
    let digest = result_digest(entry.mode, &blobs);
    if let Err(err) = record_completion(state, entry, &blobs, &digest, received, stored).await {
        tracing::error!(error = %err, "gateway: recording a completed upload failed");
        deactivate(state, gw, entry, inner, "internal").await;
        return Err(problem_response(500, "internal"));
    }
    // Charge exactly what is on disk now.
    if stored > inner.charged {
        gw.ledger.force_charge(&entry.account, stored - inner.charged);
    } else {
        gw.ledger.release(&entry.account, inner.charged - stored);
    }
    inner.charged = stored;
    inner.length = Some(received);
    let done = Completed { blobs, received };
    inner.completed = Some(done.clone());
    gw.remove(&entry.id);
    gw.wake.notify_one();
    crate::metrics::gateway_upload("completed");
    Ok(done)
}

async fn record_completion(
    state: &AppState,
    entry: &Entry,
    blobs: &[BlobInfo],
    digest: &[u8; 32],
    received: u64,
    stored: u64,
) -> Result<(), sqlx::Error> {
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    for b in blobs {
        sqlx::query("INSERT INTO gateway_upload_blobs (upload_id, ord, name, size, sha256) VALUES (?, ?, ?, ?, ?)")
            .bind(&entry.id[..])
            .bind(i64::from(b.ord))
            .bind(&b.suffix)
            .bind(i64::try_from(b.size).unwrap_or(i64::MAX))
            .bind(&b.sha256[..])
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "UPDATE gateway_uploads SET state = 'received', sha256 = ?, stored_bytes = ?, durable_offset = ?, declared_length = ?, \
         completed_at = ?, updated_at = ?, next_attempt_at = NULL WHERE id = ?",
    )
    .bind(&digest[..])
    .bind(i64::try_from(stored).unwrap_or(i64::MAX))
    .bind(i64::try_from(received).unwrap_or(i64::MAX))
    .bind(i64::try_from(received).unwrap_or(i64::MAX))
    .bind(now)
    .bind(now)
    .bind(&entry.id[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// What the database knows about an upload without an in-memory entry.
struct Stored {
    account: [u8; 16],
    device: [u8; 16],
    mode: Mode,
    state: String,
    target: String,
    offset: u64,
    length: Option<u64>,
    expires_at: i64,
    max_bytes: Option<u64>,
    blobs: Vec<BlobInfo>,
}

type UploadRow = (Vec<u8>, Vec<u8>, String, String, String, i64, Option<i64>, i64, Option<i64>);

async fn load(state: &AppState, id: &[u8; 16]) -> Option<Stored> {
    let row: UploadRow = sqlx::query_as(
        "SELECT account_id, device_id, mode, state, target_name, durable_offset, declared_length, expires_at, max_bytes \
         FROM gateway_uploads WHERE id = ?",
    )
    .bind(&id[..])
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;
    let blobs: Vec<(i64, String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT ord, name, size, sha256 FROM gateway_upload_blobs WHERE upload_id = ? ORDER BY ord",
    )
    .bind(&id[..])
    .fetch_all(&state.db)
    .await
    .ok()?;
    Some(Stored {
        account: row.0.as_slice().try_into().ok()?,
        device: row.1.as_slice().try_into().ok()?,
        mode: Mode::parse(&row.2)?,
        state: row.3,
        target: row.4,
        offset: u64::try_from(row.5).ok()?,
        length: row.6.and_then(|l| u64::try_from(l).ok()),
        expires_at: row.7,
        max_bytes: row.8.and_then(|m| u64::try_from(m).ok()),
        blobs: blobs
            .into_iter()
            .filter_map(|(ord, name, size, sha)| {
                Some(BlobInfo {
                    ord: u32::try_from(ord).ok()?,
                    suffix: name,
                    size: u64::try_from(size).ok()?,
                    sha256: sha.as_slice().try_into().ok()?,
                })
            })
            .collect(),
    })
}

/// The live entry, or — after a restart — a ciphertext upload rebuilt from its durable offset.
/// `Err(stored)` for an upload that is no longer receiving.
async fn live_entry(
    state: &AppState,
    gw: &Gateway,
    id: &[u8; 16],
) -> Result<Arc<Entry>, Option<Box<Stored>>> {
    if let Some(e) = gw.entry(id) {
        return Ok(e);
    }
    let stored = Box::new(load(state, id).await.ok_or(None)?);
    if stored.state != "receiving"
        || stored.mode != Mode::Ciphertext
        || gw.is_purged(&stored.account)
    {
        return Err(Some(stored));
    }
    let dir = gw.upload_dir(id);
    // `reconcile` charged what was on disk at start-up; the rebuilt entry takes that charge
    // over.
    let on_disk = super::dir_size(&dir).await;
    let Ok(sink) = CipherSink::reopen(&dir, stored.offset).await else {
        return Err(None);
    };
    let entry = Arc::new(Entry {
        id: *id,
        account: stored.account,
        device: stored.device,
        mode: Mode::Ciphertext,
        target: stored.target.clone(),
        dir,
        expires_at: stored.expires_at,
        max_bytes: stored
            .max_bytes
            .unwrap_or(gw.config.max_upload_bytes)
            .min(gw.config.max_upload_bytes),
        generation: tokio::sync::watch::channel(0).0,
        inner: tokio::sync::Mutex::new(Inner {
            offset: sink.durable(),
            length: stored.length,
            dead: None,
            charged: on_disk,
            sink: Some(Sink::Cipher(sink)),
            completed: None,
            appends: 0,
        }),
    });
    // Another request may have rebuilt it at the same time; keep the first.
    let mut map = gw.uploads.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(map.entry(*id).or_insert(entry).clone())
}

fn foreign(ctx: &Ctx, owner: &[u8; 16]) -> bool {
    ctx.account.is_some_and(|a| &a != owner)
}

async fn offset_retrieval(
    state: &AppState,
    gw: &Gateway,
    id: &[u8; 16],
    dialect: &Dialect,
    ctx: &Ctx,
) -> Response {
    let entry = match live_entry(state, gw, id).await {
        Ok(e) => e,
        Err(Some(stored))
            if matches!(stored.state.as_str(), "received" | "transferring" | "stored")
                && !foreign(ctx, &stored.account) =>
        {
            let (n, v) = dialect.completeness(true);
            let (ln, lv) = limit_header(gw, dialect, gw.config.max_upload_bytes);
            let r = Response::new(204)
                .header("Upload-Offset", stored.offset.to_string())
                .header(n, v)
                .header("Upload-Length", stored.offset.to_string())
                .header(&ln, lv)
                .header("Cache-Control", "no-store");
            return with_dialect(r, dialect);
        }
        Err(_) => return Response::new(404),
    };
    if foreign(ctx, &entry.account) {
        return Response::new(404);
    }
    entry.bump();
    let inner = entry.inner.lock().await;
    if inner.dead.is_some() {
        return Response::new(404);
    }
    let (n, v) = dialect.completeness(inner.completed.is_some());
    let (ln, lv) = limit_header(gw, dialect, entry.max_bytes);
    let mut r = Response::new(204)
        .header("Upload-Offset", inner.offset.to_string())
        .header(n, v)
        .header(&ln, lv)
        .header("Cache-Control", "no-store");
    if let Some(l) = inner.length {
        r.push_header("Upload-Length", l.to_string());
    }
    with_dialect(r, dialect)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn append<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    gw: &Arc<Gateway>,
    conn: &mut Conn<S>,
    head: &RequestHead,
    id: &[u8; 16],
    dialect: &Dialect,
    kind: BodyKind,
    ctx: &Ctx,
) -> After {
    let (cn, cv) = dialect.completeness(false);
    let bad = |status: u16, code: &str| {
        with_dialect(problem_response(status, code).header(cn, cv), dialect)
    };
    if head.has_header("content-encoding") {
        return finish_without_body(conn, kind, bad(415, "unsupported_media_type")).await;
    }
    let offset = head
        .header("upload-offset")
        .and_then(super::protocol::parse_sf_integer)
        .and_then(|o| u64::try_from(o).ok());
    // Interop ≤ 3: a missing Upload-Incomplete means "complete" (draft-01; NIO does the same).
    let complete = dialect.complete.or(match dialect.family {
        Family::Incomplete => Some(true),
        Family::Complete => None,
    });
    let (Some(offset), Some(complete)) = (offset, complete) else {
        return finish_without_body(conn, kind, bad(400, "invalid_request")).await;
    };
    let entry = match live_entry(state, gw, id).await {
        Ok(e) => e,
        Err(Some(stored))
            if matches!(stored.state.as_str(), "received" | "transferring" | "stored")
                && !foreign(ctx, &stored.account) =>
        {
            // Lost final response: replay it for an empty completing append at the final offset.
            if offset == stored.offset && kind == BodyKind::Length(0) && complete {
                let (n, v) = dialect.completeness(true);
                let mut r = Response::new(200)
                    .header(n, v)
                    .header("Upload-Offset", stored.offset.to_string());
                let done = Completed { blobs: stored.blobs, received: stored.offset };
                result_headers(&mut r, id, stored.mode, &stored.target, &done);
                return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
            }
            let r = bad(409, "upload_complete").header("Upload-Offset", stored.offset.to_string());
            return finish_without_body(conn, kind, r).await;
        }
        Err(_) => return finish_without_body(conn, kind, Response::new(404)).await,
    };
    if foreign(ctx, &entry.account) {
        return finish_without_body(conn, kind, Response::new(404)).await;
    }
    let ct = head.header("content-type").unwrap_or("");
    if !ct.eq_ignore_ascii_case("application/partial-upload") && dialect.interop.unwrap_or(0) >= 6 {
        // Required from interop 6 on; a missing one is tolerated.
        tracing::debug!(target: "tdrive_server::gateway", "PATCH without application/partial-upload");
    }
    let my_gen = entry.bump();
    let mut inner = entry.inner.lock().await;
    if inner.dead.is_some() {
        return finish_without_body(conn, kind, Response::new(404)).await;
    }
    if offset != inner.offset {
        let r = Response::new(409)
            .header(cn, cv)
            .header("Upload-Offset", inner.offset.to_string())
            .with_body(
                "application/problem+json",
                problem_mismatching_offset(inner.offset, offset),
            );
        return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
    }
    // Length bookkeeping (draft §4.3, §8.2).
    let req_len = head
        .header("upload-length")
        .and_then(super::protocol::parse_sf_integer)
        .and_then(|v| u64::try_from(v).ok());
    let implied = match (complete, kind) {
        (true, BodyKind::Length(n)) => Some(offset + n),
        _ => None,
    };
    let mut known: Option<u64> = None;
    for c in [inner.length, req_len, implied].into_iter().flatten() {
        if known.is_some_and(|k| k != c) {
            let r = Response::new(400)
                .header(cn, cv)
                .with_body("application/problem+json", problem_inconsistent_length());
            return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
        }
        known = Some(c);
    }
    let max = entry.max_bytes.min(gw.config.max_upload_bytes);
    if known.is_some_and(|k| k > max) {
        deactivate(state, gw, &entry, &mut inner, "length_exceeded").await;
        let (ln, lv) = limit_header(gw, dialect, max);
        return After::Respond(bad(413, "payload_too_large").header(&ln, lv), true);
    }
    inner.length = known;
    // The daily byte quota: no more body bytes once it is used up (the upload stays and
    // continues the next day). A request without a body, which only completes the upload, passes.
    if gw.daily.enabled()
        && kind != BodyKind::Length(0)
        && gw.daily.used(&state.db, &entry.account, state.clock.today()).await >= gw.daily.cap()
    {
        let r = daily_quota_response(state).header(cn, cv);
        return finish_without_body(conn, kind, with_dialect(r, dialect)).await;
    }
    let Some(active) = gw.begin_active(&entry.account) else {
        return finish_without_body(
            conn,
            kind,
            with_dialect(retry_response(429, "too_many_uploads", 30), dialect),
        )
        .await;
    };
    if head.expects_continue()
        && head.minor_version >= 1
        && conn.write_interim(100, &[]).await.is_err()
    {
        return After::Abort;
    }
    inner.appends += 1;
    let max_end = known.unwrap_or(max).min(max);
    let outcome = receive(state, gw, &entry, &mut inner, conn.body(kind), my_gen, max_end).await;
    drop(active);
    match outcome {
        Received::Complete if complete => match finalize(state, gw, &entry, &mut inner).await {
            Ok(done) => {
                let (n, v) = dialect.completeness(true);
                let mut r = Response::new(200)
                    .header(n, v)
                    .header("Upload-Offset", inner.offset.to_string());
                result_headers(&mut r, id, entry.mode, &entry.target, &done);
                After::Respond(with_dialect(r, dialect), false)
            }
            Err(r) => After::Respond(with_dialect(r, dialect), true),
        },
        Received::Complete => {
            let r =
                Response::new(204).header(cn, cv).header("Upload-Offset", inner.offset.to_string());
            After::Respond(with_dialect(r, dialect), false)
        }
        other => after_failure(state, gw, &entry, &mut inner, other, dialect, max).await,
    }
}

async fn cancel(
    state: &AppState,
    gw: &Gateway,
    id: &[u8; 16],
    dialect: &Dialect,
    ctx: &Ctx,
) -> Response {
    match live_entry(state, gw, id).await {
        Ok(entry) => {
            if foreign(ctx, &entry.account) {
                return Response::new(404);
            }
            entry.bump();
            let mut inner = entry.inner.lock().await;
            if inner.dead.is_some() {
                return Response::new(404);
            }
            deactivate(state, gw, &entry, &mut inner, "cancelled").await;
            crate::metrics::gateway_upload("cancelled");
            with_dialect(Response::new(204), dialect)
        }
        Err(Some(stored)) if !foreign(ctx, &stored.account) => {
            if matches!(stored.state.as_str(), "received" | "transferring" | "receiving") {
                cancel_stored(state, gw, id, &stored.account).await;
                crate::metrics::gateway_upload("cancelled");
            } else if stored.state != "stored" {
                return Response::new(404);
            }
            with_dialect(Response::new(204), dialect)
        }
        Err(_) => Response::new(404),
    }
}

/// Cancels an upload that has no in-memory entry (complete, or orphaned by a restart).
pub(crate) async fn cancel_stored(
    state: &AppState,
    gw: &Gateway,
    id: &[u8; 16],
    account: &[u8; 16],
) {
    let _ = sqlx::query(
        "UPDATE gateway_uploads SET state = 'cancelled', last_error = 'cancelled', updated_at = ? \
         WHERE id = ? AND state IN ('receiving', 'received', 'transferring', 'failed')",
    )
    .bind(state.now())
    .bind(&id[..])
    .execute(&state.db)
    .await;
    let dir = gw.upload_dir(id);
    let mut size = 0;
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            size += e.metadata().await.map_or(0, |m| m.len());
        }
    }
    gw.ledger.release(account, size);
    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// SHA-256 helper for tests of the result digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The not-after time read for the reload log line, against rcgen's own value.
    #[test]
    fn tls_reload_not_after_is_read_from_the_certificate() {
        let mut params =
            rcgen::CertificateParams::new(vec!["upload.example.org".to_owned()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2031, 2, 3);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        assert_eq!(cert_not_after(cert.der()).as_deref(), Some("2031-02-03T00:00:00Z"));
        // GeneralizedTime (years from 2050 on)
        params.not_after = rcgen::date_time_ymd(2051, 12, 31);
        let cert = params.self_signed(&key).unwrap();
        assert_eq!(cert_not_after(cert.der()).as_deref(), Some("2051-12-31T00:00:00Z"));
        // anything else: no time, no panic
        assert_eq!(cert_not_after(b""), None);
        assert_eq!(cert_not_after(b"not a certificate"), None);
        let der = cert.der().to_vec();
        for cut in [1, 5, 40, der.len() / 2] {
            let _ = cert_not_after(&der[..cut]);
        }
    }

    fn source(ip: &str, prefix: u8) -> Vec<u8> {
        crate::ratelimit::source_material(ip.parse().unwrap(), prefix)
    }

    /// IPv6 clients are counted by prefix, the longest-waiting connection
    /// of the source makes room, busy connections are never shed.
    #[test]
    #[allow(clippy::many_single_char_names)] // a, b, c, …: connections in admission order
    fn per_source_limit_aggregates_ipv6_prefixes_and_sheds_only_waiting_connections() {
        let table = Arc::new(ConnTable::default());
        let a = table.admit(source("2001:db8:1:2::1", 64), 100, 2).unwrap();
        let b = table.admit(source("2001:db8:1:2::ffff", 64), 100, 2).unwrap();
        // a third address of the same /64 is the same source: the oldest waiting one goes
        let c = table.admit(source("2001:db8:1:2:abcd::3", 64), 100, 2).unwrap();
        assert!(a.shed.is_cancelled() && !b.shed.is_cancelled());
        assert!(!a.busy(), "a shed connection cannot start a request");
        // another /64 is another source
        let other = table.admit(source("2001:db8:1:3::1", 64), 100, 2).unwrap();
        assert!(!b.shed.is_cancelled() && !c.shed.is_cancelled() && !other.shed.is_cancelled());
        // with every connection of the source busy, a new one is refused
        assert!(b.busy() && c.busy());
        assert!(table.admit(source("2001:db8:1:2::9", 64), 100, 2).is_none());
        c.waiting();
        let d = table.admit(source("2001:db8:1:2::9", 64), 100, 2).unwrap();
        assert!(c.shed.is_cancelled() && !b.shed.is_cancelled(), "only the waiting one is shed");
        // the global limit sheds the longest-waiting connection of any source
        drop((b, d));
        let x = table.admit(source("198.51.100.1", 64), 2, 10).unwrap();
        let y = table.admit(source("198.51.100.2", 64), 2, 10).unwrap();
        let z = table.admit(source("198.51.100.3", 64), 2, 10).unwrap();
        assert!(other.shed.is_cancelled() || x.shed.is_cancelled());
        assert!(!z.shed.is_cancelled() && !y.shed.is_cancelled());
    }
}
