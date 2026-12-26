// SPDX-License-Identifier: Apache-2.0
//! [`ApiClient`]: request plumbing shared by every endpoint — session lookup, the bounded body
//! reader, status / content-type / problem+json mapping, retries, timeouts, cancellation and the
//! monotonic [`Floors`].

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tcore_crypto::AccountId;
use zeroize::Zeroizing;

use crate::error::{DEFAULT_RATE_LIMIT_WAIT, parse_retry_after};
use crate::session::{SessionInfo, SessionStore, SessionToken, StoredSession};
use crate::transport::{HttpRequest, HttpResponse, HttpTransport, Method, ReqwestTransport};
use crate::wire::ProblemOut;
use crate::ws::{TungsteniteConnector, WsConnector};
use crate::{ApiError, CancelToken, ClientConfig, ServerCode, Violation};

/// Highest values this client has seen from the server for one account. The server may never
/// serve lower ones; a lower value is
/// [`Violation::HeadRegressed`] or [`Violation::VersionRegressed`]. The client keeps them in
/// memory; persist them with [`ApiClient::floors`] and restore with [`ApiClient::raise_floors`]
/// to detect rollbacks across launches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Floors {
    /// The account the floors belong to (`None` until known).
    pub account: Option<AccountId>,
    /// Highest op-log head.
    pub op_head: u64,
    /// Highest compaction point.
    pub compacted_through: u64,
    /// Highest key-bundle version.
    pub key_bundle_version: u64,
    /// Highest storage-connection version (0 = none seen).
    pub storage_connection_version: u64,
}

/// The client of one server profile. Cheap to clone; all clones share configuration, transports,
/// session store and floors.
#[derive(Debug, Clone)]
pub struct ApiClient {
    pub(crate) inner: Arc<Inner>,
}

#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) config: ClientConfig,
    pub(crate) http: Arc<dyn HttpTransport>,
    pub(crate) ws: Arc<dyn WsConnector>,
    pub(crate) sessions: Arc<dyn SessionStore>,
    floors: Mutex<Floors>,
    /// Latest `TDrive-Session-Expires` seen (unix seconds; 0 = none yet).
    session_expiry: AtomicI64,
}

/// How an endpoint authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Auth {
    None,
    /// The stored session.
    Session,
    /// A session that is not (yet) stored: a pairing claim's new session before every check
    /// has passed.
    Token(SessionToken),
    /// `TDrive-Pairing-Token` (the TV's routes of a pairing link).
    Pairing(crate::pairing::PairingToken),
}

/// One endpoint call.
pub(crate) struct Call {
    pub method: Method,
    /// Path below `/v1`, with query.
    pub path: String,
    pub auth: Auth,
    pub body: Option<Zeroizing<Vec<u8>>>,
    /// Safe to repeat: idempotent, or carries idempotency keys.
    pub retry: bool,
    /// Response size limit.
    pub limit: usize,
    /// Longer bound for the exchange than the configured request timeout (slow endpoints).
    pub timeout: Option<Duration>,
}

impl Call {
    pub(crate) fn get(path: impl Into<String>, limit: usize) -> Self {
        Self {
            method: Method::Get,
            path: path.into(),
            auth: Auth::Session,
            body: None,
            retry: true,
            limit,
            timeout: None,
        }
    }

    pub(crate) fn send<T: Serialize>(
        method: Method,
        path: impl Into<String>,
        auth: Auth,
        body: &T,
        limit: usize,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            method,
            path: path.into(),
            auth,
            body: Some(json_body(body)?),
            retry: false,
            limit,
            timeout: None,
        })
    }

    pub(crate) fn empty(method: Method, path: impl Into<String>, limit: usize) -> Self {
        Self {
            method,
            path: path.into(),
            auth: Auth::Session,
            body: None,
            retry: false,
            limit,
            timeout: None,
        }
    }

    pub(crate) fn retrying(mut self) -> Self {
        self.retry = true;
        self
    }
}

/// Serialises a request into a zeroising buffer sized up front, so secrets in it are not left
/// behind in reallocated memory.
pub(crate) fn json_body<T: Serialize>(body: &T) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(4096));
    serde_json::to_writer(&mut *buf, body).map_err(|_| ApiError::Internal("request encoding"))?;
    Ok(buf)
}

/// A successful (2xx) response.
pub(crate) struct Reply {
    pub body: Zeroizing<Vec<u8>>,
}

impl Reply {
    /// Decodes the JSON body.
    pub(crate) fn json<T: DeserializeOwned>(&self) -> Result<T, ApiError> {
        serde_json::from_slice(&self.body)
            .map_err(|_| ApiError::violation(Violation::MalformedBody))
    }
}

/// Problem bodies are small; never buffer more than this for an error response.
const PROBLEM_LIMIT: usize = 64 << 10;

impl ApiClient {
    /// A client with the production transports (reqwest and tokio-tungstenite over rustls with
    /// the platform certificate verifier).
    ///
    /// # Errors
    ///
    /// [`ApiError::Tls`] or [`ApiError::Internal`] if the transports cannot be built.
    pub fn new(config: ClientConfig, sessions: Arc<dyn SessionStore>) -> Result<Self, ApiError> {
        let tls = crate::tls::client_config()?;
        let http = Arc::new(ReqwestTransport::with_tls(&config, &tls)?);
        let ws = Arc::new(TungsteniteConnector::with_tls(tls));
        Ok(Self::with_transports(config, sessions, http, ws))
    }

    /// A client with the given transports (tests, alternative platform stacks).
    #[must_use]
    pub fn with_transports(
        config: ClientConfig,
        sessions: Arc<dyn SessionStore>,
        http: Arc<dyn HttpTransport>,
        ws: Arc<dyn WsConnector>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                http,
                ws,
                sessions,
                floors: Mutex::new(Floors::default()),
                session_expiry: AtomicI64::new(0),
            }),
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &ClientConfig {
        &self.inner.config
    }

    /// The stored session without its token, if any.
    ///
    /// # Errors
    ///
    /// [`ApiError::SessionStore`].
    pub fn session(&self) -> Result<Option<SessionInfo>, ApiError> {
        Ok(self.inner.sessions.load()?.map(|s| s.info()))
    }

    /// The latest session expiry (unix seconds) the server reported in a `TDrive-Session-Expires`
    /// header (every authenticated response carries one, after the server's sliding refresh) or
    /// in [`server_session`](Self::server_session), during the lifetime of this client. `None`
    /// before the first authenticated answer. The value is also written to the stored session
    /// ([`SessionInfo::expires_at`]) when it changes.
    #[must_use]
    pub fn session_expires_at(&self) -> Option<i64> {
        let v = self.inner.session_expiry.load(Ordering::Relaxed);
        (v > 0).then_some(v)
    }

    /// Records a session expiry the server reported for the session `token` and persists it in
    /// the stored session if that is still the same session. Best effort: a failing store only
    /// loses the update (the next answer brings it again). The store has no compare-and-swap, so
    /// a sign-out racing with the (at most daily) change could see the revoked session saved
    /// again; its next request then fails with [`ApiError::SessionExpired`], as for any revoked
    /// session.
    pub(crate) fn observe_session_expiry(&self, token: &SessionToken, expires_at: i64) {
        if expires_at <= 0 {
            return;
        }
        self.inner.session_expiry.store(expires_at, Ordering::Relaxed);
        if let Ok(Some(mut stored)) = self.inner.sessions.load()
            && stored.token == *token
            && stored.expires_at != expires_at
        {
            stored.expires_at = expires_at;
            let _ = self.inner.sessions.save(&stored);
        }
    }

    /// Forgets the stored session locally, without telling the server (for a session the server
    /// already rejected). Use [`logout`](Self::logout) to sign out properly.
    ///
    /// # Errors
    ///
    /// [`ApiError::SessionStore`].
    pub fn forget_session(&self) -> Result<(), ApiError> {
        Ok(self.inner.sessions.clear()?)
    }

    /// The current floors.
    #[must_use]
    pub fn floors(&self) -> Floors {
        *self.lock_floors()
    }

    /// Raises the floors to at least `floors` (restoring persisted values). Lower values are
    /// ignored; floors of another account replace the current ones.
    pub fn raise_floors(&self, floors: Floors) {
        let mut f = self.lock_floors();
        if f.account != floors.account {
            *f = floors;
            return;
        }
        f.op_head = f.op_head.max(floors.op_head);
        f.compacted_through = f.compacted_through.max(floors.compacted_through);
        f.key_bundle_version = f.key_bundle_version.max(floors.key_bundle_version);
        f.storage_connection_version =
            f.storage_connection_version.max(floors.storage_connection_version);
    }

    fn lock_floors(&self) -> std::sync::MutexGuard<'_, Floors> {
        self.inner.floors.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Applies `check` to the floors of `account` (reset if they belong to another account).
    pub(crate) fn with_floors<T>(
        &self,
        account: AccountId,
        check: impl FnOnce(&mut Floors) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut f = self.lock_floors();
        if f.account != Some(account) {
            *f = Floors { account: Some(account), ..Floors::default() };
        }
        check(&mut f)
    }

    /// The op-log floors before a request is sent: a response may only be checked against
    /// values known *before* it was requested. Responses to concurrent requests arrive in any
    /// order, so a page computed before another request's commit can arrive after that
    /// request's answer reported the higher head; that is not a regression.
    pub(crate) fn head_floor(&self, account: AccountId) -> (u64, u64) {
        let f = self.lock_floors();
        if f.account == Some(account) { (f.op_head, f.compacted_through) } else { (0, 0) }
    }

    /// Checks a reported head and compaction point against `before` (from
    /// [`head_floor`](Self::head_floor) when the request was sent) and raises the floors.
    pub(crate) fn observe_head_since(
        &self,
        account: AccountId,
        before: (u64, u64),
        head: u64,
        compacted: u64,
    ) -> Result<(), ApiError> {
        check_head(before, head, compacted)?;
        self.with_floors(account, |f| {
            f.op_head = f.op_head.max(head);
            f.compacted_through = f.compacted_through.max(compacted);
            Ok(())
        })
    }

    /// Raises the op-log head from a WebSocket `head` frame. Frames are checked for order
    /// within their connection by the feed; across the connection and concurrent HTTP answers
    /// there is no order, so the global floor is only raised here.
    pub(crate) fn observe_op_head(&self, account: AccountId, head: u64) {
        let _ = self.with_floors(account, |f| {
            f.op_head = f.op_head.max(head);
            Ok(())
        });
    }

    /// The stored session, or [`ApiError::NotSignedIn`].
    pub(crate) fn stored_session(&self) -> Result<StoredSession, ApiError> {
        self.inner.sessions.load()?.ok_or(ApiError::NotSignedIn)
    }

    /// Runs one endpoint call: retries (if allowed), timeout, cancellation.
    pub(crate) async fn call(&self, call: &Call, cancel: &CancelToken) -> Result<Reply, ApiError> {
        cancel.check()?;
        let (bearer, pairing_token) = self.credentials(&call.auth)?;
        let config = &self.inner.config;
        let policy = config.retry;
        let timeout = call.timeout.unwrap_or(config.request_timeout);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let request = HttpRequest {
                method: call.method,
                url: config.server.endpoint(&call.path),
                bearer: bearer.clone(),
                pairing_token: pairing_token.clone(),
                client_header: config.client.header(),
                json_body: call.body.clone(),
                timeout,
            };
            let exchange = tokio::time::timeout(timeout, self.exchange(request, call.limit));
            let outcome = match cancel.run(exchange).await {
                None => return Err(ApiError::Cancelled),
                Some(Err(_elapsed)) => Err(ApiError::Timeout),
                Some(Ok(result)) => result,
            };
            let err = match outcome {
                Ok(reply) => return Ok(reply),
                Err(err) => err,
            };
            let retryable = matches!(
                err,
                ApiError::Timeout
                    | ApiError::ConnectionLost
                    | ApiError::ServerUnavailable { .. }
                    | ApiError::ServerInternal
            );
            if !call.retry || !retryable || attempt >= policy.max_attempts.max(1) {
                return Err(err);
            }
            let delay = match err.retry_after() {
                Some(d) if d > policy.max_retry_after => return Err(err),
                Some(d) => d,
                None => policy.backoff.delay(attempt - 1),
            };
            if cancel.run(tokio::time::sleep(delay)).await.is_none() {
                return Err(ApiError::Cancelled);
            }
        }
    }

    /// The `Authorization` and `TDrive-Pairing-Token` values of `auth`.
    fn credentials(
        &self,
        auth: &Auth,
    ) -> Result<(Option<SessionToken>, Option<crate::pairing::PairingToken>), ApiError> {
        Ok(match auth {
            Auth::None => (None, None),
            Auth::Session => (Some(self.stored_session()?.token), None),
            Auth::Token(token) => (Some(token.clone()), None),
            Auth::Pairing(token) => (None, Some(token.clone())),
        })
    }

    /// One HTTP exchange with a bounded body and full status mapping.
    async fn exchange(&self, request: HttpRequest, limit: usize) -> Result<Reply, ApiError> {
        let response = self.send_observed(request).await?;
        let status = response.status;
        if (200..300).contains(&status) {
            let content_type = response.content_type.clone();
            let body = read_body(response, limit).await?;
            if !body.is_empty() && !is_media(content_type.as_deref(), "application/json") {
                return Err(ApiError::violation(Violation::ContentType));
            }
            return Ok(Reply { body });
        }
        if (300..400).contains(&status) || status < 200 {
            return Err(ApiError::violation(Violation::UnexpectedStatus(status)));
        }
        let retry_after = parse_retry_after(response.retry_after.as_deref());
        let json = is_media(response.content_type.as_deref(), "application/problem+json")
            || is_media(response.content_type.as_deref(), "application/json");
        let problem = if json {
            // A malformed or oversized problem body still has a usable status.
            match read_body(response, PROBLEM_LIMIT).await {
                Ok(body) => serde_json::from_slice::<ProblemOut>(&body).ok(),
                Err(e) if !matches!(e, ApiError::ProtocolViolation(_)) => return Err(e),
                Err(_) => None,
            }
        } else {
            None
        };
        Err(map_problem(status, problem.as_ref(), retry_after))
    }

    /// Sends `request` and records the session expiry the response reports for its session.
    async fn send_observed(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let bearer = request.bearer.clone();
        let response = self.inner.http.send(request).await?;
        if let Some(token) = &bearer
            && let Some(expires) =
                response.session_expires.as_deref().and_then(parse_session_expires)
        {
            self.observe_session_expiry(token, expires);
        }
        Ok(response)
    }

    /// One attempt of `call` whose successful body is handed back unread (large, streamed
    /// responses). Errors are mapped like [`call`](Self::call); a 2xx answer must be JSON. The
    /// whole exchange may take up to `total` (the caller bounds the pauses between chunks).
    pub(crate) async fn open_stream(
        &self,
        call: &Call,
        total: Duration,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, ApiError> {
        cancel.check()?;
        let (bearer, pairing_token) = self.credentials(&call.auth)?;
        let config = &self.inner.config;
        let request = HttpRequest {
            method: call.method,
            url: config.server.endpoint(&call.path),
            bearer,
            pairing_token,
            client_header: config.client.header(),
            json_body: call.body.clone(),
            timeout: total,
        };
        let head = async {
            let response = self.send_observed(request).await?;
            let status = response.status;
            if (200..300).contains(&status) {
                if !is_media(response.content_type.as_deref(), "application/json") {
                    return Err(ApiError::violation(Violation::ContentType));
                }
                return Ok(response);
            }
            if (300..400).contains(&status) || status < 200 {
                return Err(ApiError::violation(Violation::UnexpectedStatus(status)));
            }
            let retry_after = parse_retry_after(response.retry_after.as_deref());
            let json = is_media(response.content_type.as_deref(), "application/problem+json")
                || is_media(response.content_type.as_deref(), "application/json");
            let problem = if json {
                match read_body(response, PROBLEM_LIMIT).await {
                    Ok(body) => serde_json::from_slice::<ProblemOut>(&body).ok(),
                    Err(e) if !matches!(e, ApiError::ProtocolViolation(_)) => return Err(e),
                    Err(_) => None,
                }
            } else {
                None
            };
            Err(map_problem(status, problem.as_ref(), retry_after))
        };
        match cancel.run(tokio::time::timeout(config.request_timeout, head)).await {
            None => Err(ApiError::Cancelled),
            Some(Err(_elapsed)) => Err(ApiError::Timeout),
            Some(Ok(result)) => result,
        }
    }
}

/// A reported head and compaction point against the floors `before` (`(head, compacted)`):
/// compaction never above the head, neither below its floor.
pub(crate) fn check_head(before: (u64, u64), head: u64, compacted: u64) -> Result<(), ApiError> {
    if compacted > head {
        return Err(ApiError::violation(Violation::InconsistentPage(
            "compacted_through above head",
        )));
    }
    if head < before.0 {
        return Err(ApiError::violation(Violation::HeadRegressed {
            known: before.0,
            served: head,
        }));
    }
    if compacted < before.1 {
        return Err(ApiError::violation(Violation::HeadRegressed {
            known: before.1,
            served: compacted,
        }));
    }
    Ok(())
}

/// `TDrive-Session-Expires: <unix seconds>`; anything else counts as absent.
fn parse_session_expires(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.is_empty() || value.len() > 19 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|v: &i64| *v > 0)
}

/// Reads at most `limit` bytes of `response`'s body; more is a violation and the rest is never
/// read (dropping the response closes the connection).
pub(crate) async fn read_body(
    mut response: HttpResponse,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    if response.content_length.is_some_and(|len| len > limit as u64) {
        return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
    }
    let initial =
        response.content_length.map_or(0, |len| usize::try_from(len).unwrap_or(0)).min(limit);
    let mut body = Zeroizing::new(Vec::with_capacity(initial));
    while let Some(chunk) = response.body.next_chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
        }
        if body.len() + chunk.len() > body.capacity() {
            // Grow into a fresh zeroising buffer so no copy of the old bytes is left behind.
            let mut bigger = Zeroizing::new(Vec::with_capacity(
                (body.len() + chunk.len()).max(body.capacity() * 2).min(limit),
            ));
            bigger.extend_from_slice(&body);
            body = bigger;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Whether `content_type` is `expected` (parameters such as `charset` ignored).
pub(crate) fn is_media(content_type: Option<&str>, expected: &str) -> bool {
    content_type
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(expected))
}

/// Maps a non-2xx response to an error: by the problem `code` when there is one, otherwise by
/// status (proxies answer without problem bodies).
pub(crate) fn map_problem(
    status: u16,
    problem: Option<&ProblemOut>,
    retry_after: Option<Duration>,
) -> ApiError {
    let Some((problem, code)) = problem.and_then(|p| p.code.as_deref().map(|c| (p, c))) else {
        return map_status(status, retry_after);
    };
    match code {
        "invalid_request" => ApiError::InvalidRequest,
        "invalid_code" => ApiError::InvalidCode,
        "invalid_ticket" => ApiError::InvalidTicket,
        "invalid_recovery" => ApiError::InvalidRecovery,
        "opaque_error" => ApiError::OpaqueRejected,
        "invalid_topic" => ApiError::InvalidTopic,
        "client_header_required" => ApiError::ClientHeaderRequired,
        "storage_host_not_allowed" => ApiError::StorageHostNotAllowed,
        "unauthorized" => ApiError::SessionExpired,
        "invalid_credentials" => ApiError::InvalidCredentials,
        "login_expired" => ApiError::LoginExpired,
        "password_changed" => ApiError::PasswordChanged,
        "forbidden" => ApiError::Forbidden,
        "signup_closed" => ApiError::SignupClosed,
        "account_disabled" => ApiError::AccountDisabled,
        "device_limit" => ApiError::DeviceLimit,
        "not_found" => ApiError::NotFound,
        "head_mismatch" => match problem.head.map(u64::try_from) {
            Some(Ok(head)) => ApiError::HeadMismatch { head },
            _ => ApiError::violation(Violation::InvalidField("head")),
        },
        "idempotency_conflict" => ApiError::IdempotencyConflict,
        "version_conflict" => match problem.version.or(problem.record_version).map(u64::try_from) {
            None => ApiError::VersionConflict { current: None },
            Some(Ok(v)) => ApiError::VersionConflict { current: Some(v) },
            Some(Err(_)) => ApiError::violation(Violation::InvalidField("version")),
        },
        "snapshot_out_of_order" => ApiError::SnapshotOutOfOrder,
        "email_taken" => ApiError::EmailTaken,
        "gateway_not_enabled" => ApiError::GatewayNotEnabled,
        "no_identity_key" => ApiError::NoIdentityKey,
        "upload_complete" => ApiError::UploadComplete,
        "cursor_compacted" => {
            let Some(Ok(compacted_through)) = problem.compacted_through.map(u64::try_from) else {
                return ApiError::violation(Violation::InvalidField("compacted_through"));
            };
            let latest_snapshot =
                match problem.latest_snapshot.as_ref().map(crate::oplog::snapshot_from_wire) {
                    None => None,
                    Some(Ok(s)) => Some(s),
                    Some(Err(e)) => return e,
                };
            ApiError::CursorCompacted { compacted_through, latest_snapshot }
        }
        "payload_too_large" => ApiError::PayloadTooLarge,
        "unsupported_media_type" => ApiError::UnsupportedMediaType,
        "not_a_tdrive_object" => ApiError::NotATdriveObject,
        "misdirected" => ApiError::Misdirected,
        "client_too_old" => ApiError::ClientTooOld,
        "rate_limited" => {
            ApiError::RateLimited { retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT) }
        }
        "too_many_pending_uploads" => ApiError::TooManyPendingUploads {
            retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT),
        },
        "temp_quota_exceeded" => ApiError::TempQuotaExceeded {
            retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT),
        },
        "too_many_uploads" => {
            ApiError::TooManyUploads { retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT) }
        }
        "internal" => ApiError::ServerInternal,
        "not_implemented" => ApiError::NotImplemented,
        "gateway_disabled" => ApiError::GatewayDisabled,
        "unavailable" => ApiError::ServerUnavailable { retry_after },
        "quota_exceeded" => ApiError::QuotaExceeded,
        "share_exists" => ApiError::ShareExists,
        "share_reader_not_verified" => ApiError::ShareReaderNotVerified,
        "manifest_not_found" => ApiError::ManifestNotFound,
        "sharing_blocked" => ApiError::SharingBlocked,
        "too_many_shares" => {
            ApiError::TooManyShares { retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT) }
        }
        "share_egress_exceeded" => ApiError::ShareEgressExceeded {
            retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT),
        },
        "share_gone" => ApiError::ShareGone {
            state: ServerCode::sanitize(problem.state.as_deref().unwrap_or("invalid")),
        },
        "share_removed" => ApiError::ShareRemoved {
            reason: ServerCode::sanitize(problem.reason.as_deref().unwrap_or("other")),
        },
        "storage_unavailable" => ApiError::StorageUnavailable { retry_after },
        "share_unavailable" => ApiError::ShareUnavailable,
        "object_not_found" => ApiError::ObjectNotFound,
        "invite_invalid" => ApiError::InviteInvalid,
        "already_managed" => ApiError::AlreadyManaged,
        "password_gone" => ApiError::PasswordGone,
        "managed_storage_disabled" => ApiError::ManagedStorageDisabled,
        "not_managed" => ApiError::NotManaged,
        other => map_role_and_pairing(other, retry_after).unwrap_or_else(|| {
            ApiError::UnknownServerError { status, code: ServerCode::sanitize(other) }
        }),
    }
}

/// The codes of the device role and pairing.
fn map_role_and_pairing(code: &str, retry_after: Option<Duration>) -> Option<ApiError> {
    Some(match code {
        "view_only_device" => ApiError::ViewOnlyDevice,
        "pairing_not_found" => ApiError::PairingExpired,
        "pairing_in_use" => ApiError::PairingInUse,
        "pairing_state" => ApiError::PairingState,
        "pairing_proof_invalid" => ApiError::PairingProofInvalid,
        "pairing_busy" => ApiError::PairingBusy { retry_after },
        _ => return None,
    })
}

/// Status-only mapping for bodies without a problem code.
fn map_status(status: u16, retry_after: Option<Duration>) -> ApiError {
    match status {
        408 => ApiError::Timeout,
        413 => ApiError::PayloadTooLarge,
        429 => {
            ApiError::RateLimited { retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT) }
        }
        500 => ApiError::ServerInternal,
        501 => ApiError::NotImplemented,
        502..=504 => ApiError::ServerUnavailable { retry_after },
        507 => ApiError::QuotaExceeded,
        other => ApiError::violation(Violation::UnexpectedStatus(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(code: &str) -> ProblemOut {
        ProblemOut { code: Some(code.to_owned()), ..ProblemOut::default() }
    }

    #[test]
    fn every_server_code_maps() {
        let cases: &[(u16, &str, ApiError)] = &[
            (400, "invalid_request", ApiError::InvalidRequest),
            (400, "invalid_code", ApiError::InvalidCode),
            (400, "invalid_ticket", ApiError::InvalidTicket),
            (400, "invalid_recovery", ApiError::InvalidRecovery),
            (400, "opaque_error", ApiError::OpaqueRejected),
            (400, "invalid_topic", ApiError::InvalidTopic),
            (400, "client_header_required", ApiError::ClientHeaderRequired),
            (400, "storage_host_not_allowed", ApiError::StorageHostNotAllowed),
            (401, "unauthorized", ApiError::SessionExpired),
            (401, "invalid_credentials", ApiError::InvalidCredentials),
            (401, "login_expired", ApiError::LoginExpired),
            (401, "password_changed", ApiError::PasswordChanged),
            (403, "forbidden", ApiError::Forbidden),
            (403, "signup_closed", ApiError::SignupClosed),
            (403, "account_disabled", ApiError::AccountDisabled),
            (403, "device_limit", ApiError::DeviceLimit),
            (404, "not_found", ApiError::NotFound),
            (409, "idempotency_conflict", ApiError::IdempotencyConflict),
            (409, "version_conflict", ApiError::VersionConflict { current: None }),
            (409, "snapshot_out_of_order", ApiError::SnapshotOutOfOrder),
            (409, "email_taken", ApiError::EmailTaken),
            (409, "gateway_not_enabled", ApiError::GatewayNotEnabled),
            (403, "gateway_not_enabled", ApiError::GatewayNotEnabled),
            (409, "no_identity_key", ApiError::NoIdentityKey),
            (409, "upload_complete", ApiError::UploadComplete),
            (413, "payload_too_large", ApiError::PayloadTooLarge),
            (415, "unsupported_media_type", ApiError::UnsupportedMediaType),
            (415, "not_a_tdrive_object", ApiError::NotATdriveObject),
            (421, "misdirected", ApiError::Misdirected),
            (426, "client_too_old", ApiError::ClientTooOld),
            (500, "internal", ApiError::ServerInternal),
            (501, "not_implemented", ApiError::NotImplemented),
            (501, "gateway_disabled", ApiError::GatewayDisabled),
            (503, "unavailable", ApiError::ServerUnavailable { retry_after: None }),
            (507, "quota_exceeded", ApiError::QuotaExceeded),
            (404, "invite_invalid", ApiError::InviteInvalid),
            (409, "already_managed", ApiError::AlreadyManaged),
            (409, "password_gone", ApiError::PasswordGone),
            (503, "managed_storage_disabled", ApiError::ManagedStorageDisabled),
            (404, "not_managed", ApiError::NotManaged),
            (403, "view_only_device", ApiError::ViewOnlyDevice),
            (404, "pairing_not_found", ApiError::PairingExpired),
            (409, "pairing_in_use", ApiError::PairingInUse),
            (409, "pairing_state", ApiError::PairingState),
            (403, "pairing_proof_invalid", ApiError::PairingProofInvalid),
            (503, "pairing_busy", ApiError::PairingBusy { retry_after: None }),
        ];
        for (status, code, expected) in cases {
            assert_eq!(&map_problem(*status, Some(&problem(code)), None), expected, "{code}");
        }
        let rl = map_problem(429, Some(&problem("rate_limited")), Some(Duration::from_secs(9)));
        assert_eq!(rl, ApiError::RateLimited { retry_after: Duration::from_secs(9) });
        let rl = map_problem(429, Some(&problem("rate_limited")), None);
        assert_eq!(rl, ApiError::RateLimited { retry_after: DEFAULT_RATE_LIMIT_WAIT });
        let secs = Some(Duration::from_secs(300));
        assert_eq!(
            map_problem(429, Some(&problem("too_many_pending_uploads")), secs),
            ApiError::TooManyPendingUploads { retry_after: Duration::from_secs(300) }
        );
        assert_eq!(
            map_problem(429, Some(&problem("temp_quota_exceeded")), secs),
            ApiError::TempQuotaExceeded { retry_after: Duration::from_secs(300) }
        );
        assert_eq!(
            map_problem(429, Some(&problem("too_many_uploads")), None),
            ApiError::TooManyUploads { retry_after: DEFAULT_RATE_LIMIT_WAIT }
        );
    }

    #[test]
    fn session_expiry_header_values() {
        assert_eq!(parse_session_expires("1765000000"), Some(1_765_000_000));
        assert_eq!(parse_session_expires(" 42 "), Some(42));
        for bad in ["", "0", "-5", "1.5", "12abc", "99999999999999999999", "+7"] {
            assert_eq!(parse_session_expires(bad), None, "{bad}");
        }
    }

    #[test]
    fn extension_members_are_required_and_checked() {
        let mut p = problem("head_mismatch");
        assert_eq!(
            map_problem(409, Some(&p), None),
            ApiError::violation(Violation::InvalidField("head"))
        );
        p.head = Some(-4);
        assert_eq!(
            map_problem(409, Some(&p), None),
            ApiError::violation(Violation::InvalidField("head"))
        );
        p.head = Some(12);
        assert_eq!(map_problem(409, Some(&p), None), ApiError::HeadMismatch { head: 12 });
        let mut v = problem("version_conflict");
        v.version = Some(3);
        assert_eq!(
            map_problem(409, Some(&v), None),
            ApiError::VersionConflict { current: Some(3) }
        );
        let mut c = problem("cursor_compacted");
        assert_eq!(
            map_problem(410, Some(&c), None),
            ApiError::violation(Violation::InvalidField("compacted_through"))
        );
        c.compacted_through = Some(40);
        assert_eq!(
            map_problem(410, Some(&c), None),
            ApiError::CursorCompacted { compacted_through: 40, latest_snapshot: None }
        );
    }

    #[test]
    fn unknown_codes_and_bare_statuses() {
        assert_eq!(
            map_problem(418, Some(&problem("teapot")), None),
            ApiError::UnknownServerError { status: 418, code: ServerCode::sanitize("teapot") }
        );
        assert_eq!(map_problem(502, None, None), ApiError::ServerUnavailable { retry_after: None });
        assert_eq!(
            map_problem(504, None, Some(Duration::from_secs(2))),
            ApiError::ServerUnavailable { retry_after: Some(Duration::from_secs(2)) }
        );
        assert_eq!(map_problem(408, None, None), ApiError::Timeout);
        assert_eq!(map_problem(413, None, None), ApiError::PayloadTooLarge);
        assert_eq!(map_problem(500, None, None), ApiError::ServerInternal);
        assert_eq!(
            map_problem(401, None, None),
            ApiError::violation(Violation::UnexpectedStatus(401))
        );
        assert_eq!(
            map_problem(404, None, None),
            ApiError::violation(Violation::UnexpectedStatus(404))
        );
    }

    #[test]
    fn media_types() {
        assert!(is_media(Some("application/json"), "application/json"));
        assert!(is_media(Some("Application/JSON; charset=utf-8"), "application/json"));
        assert!(!is_media(Some("text/html"), "application/json"));
        assert!(!is_media(Some("application/jsonp"), "application/json"));
        assert!(!is_media(None, "application/json"));
    }
}
