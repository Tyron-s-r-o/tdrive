// SPDX-License-Identifier: AGPL-3.0-or-later
//! Signup, login, re-authentication, logout and recovery.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::{Sqlite, Transaction};

use super::{
    ApiJson, AuthSession, ClientIp, DeviceIn, after_devices_removed, b64_field,
    create_device_session, delete_devices, devices_counted_for_limit, normalize_email, signed_in,
    to16,
};
use crate::AppState;
use crate::crypto::{
    NewToken, TokenKind, b64, ct_eq, new_id, parse_uuid, sha256, token_hash, uuid_string,
};
use crate::error::{ApiError, ApiResult};
use crate::jobs::{AuthJob, code_hash};
use crate::opaque::{self, NewLogin, Purpose, SUITE_ID};
use crate::ratelimit::{RateKey, rate_key};
use crate::realtime::{Event, close};

/// Ticket lifetimes.
pub const SIGNUP_TICKET_SECS: i64 = 30 * 60;
/// Re-auth ticket lifetime.
pub const REAUTH_TICKET_SECS: i64 = 5 * 60;
/// Recovery ticket lifetime.
pub const RECOVERY_TICKET_SECS: i64 = 15 * 60;

const OPAQUE_MESSAGE_MAX: usize = 1024;

fn rl(result: Result<(), crate::ratelimit::RetryAfter>) -> ApiResult<()> {
    result.map_err(|r| ApiError::rate_limited(r.0))
}

/// Rate-limit key derived from an e-mail address via the server HMAC key, so limits behave the
/// same whether or not the address has an account.
pub(crate) fn email_key(state: &AppState, email: &str) -> RateKey {
    rate_key("email", &state.secrets.ratelimit_key.mac(&[email.as_bytes()]))
}

/// Key of an (address, source) pair: limits keyed on it only ever hold back that source, so
/// nobody can lock an address's owner out from elsewhere.
fn email_source_key(state: &AppState, namespace: &str, email: &str, ip: &ClientIp) -> RateKey {
    rate_key(namespace, &state.secrets.ratelimit_key.mac(&[email.as_bytes(), &ip.source(state)]))
}

/// Key of an (account, source) pair in [`crate::ratelimit::FamiliarSources`].
pub(crate) fn familiar_key(account: &[u8; 16], source: &[u8]) -> RateKey {
    rate_key("familiar", &[&account[..], source].concat())
}

/// Failed code checks answer no sooner than this after the request started, so the time does
/// not reveal whether a challenge (and therefore an account) exists.
const FAILED_CHECK_MIN: std::time::Duration = std::time::Duration::from_millis(150);

async fn pad_failure(started: tokio::time::Instant) {
    tokio::time::sleep_until(started + FAILED_CHECK_MIN).await;
}

fn invalid_ticket() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_ticket")
}

fn opaque_error() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "opaque_error")
}

fn invalid_credentials() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials")
}

fn login_expired() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "login_expired")
}

/// The password changed between `*/start` and `*/finish`. Only sent after OPAQUE succeeded
/// (the caller proved the password of the record `start` used), so it reveals nothing to
/// someone who does not know that password. The client starts over with the
/// current password.
fn password_changed() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "password_changed")
}

/// SHA-256 of the account's current OPAQUE record, read inside `conn`'s transaction.
async fn current_record_hash(
    conn: &mut sqlx::SqliteConnection,
    account: &[u8; 16],
) -> Result<Option<[u8; 32]>, sqlx::Error> {
    let record: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT opaque_record FROM accounts WHERE id = ?")
            .bind(&account[..])
            .fetch_optional(conn)
            .await?;
    Ok(record.map(|r| sha256(&r)))
}

// ---------------------------------------------------------------------------------------------
// tickets

/// A valid (unconsumed, unexpired) ticket.
#[derive(Debug)]
pub(crate) struct Ticket {
    hash: [u8; 32],
    pub account_id: [u8; 16],
    pub email: Option<String>,
    pub session_id: Option<[u8; 16]>,
}

pub(crate) async fn issue_ticket(
    tx: &mut Transaction<'static, Sqlite>,
    state: &AppState,
    purpose: &str,
    account_id: &[u8; 16],
    email: Option<&str>,
    session_id: Option<&[u8; 16]>,
    ttl: i64,
) -> Result<(String, i64), sqlx::Error> {
    let now = state.now();
    let token = NewToken::mint(TokenKind::Ticket);
    sqlx::query(
        "INSERT INTO auth_tickets (token_hash, purpose, account_id, email, session_id, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&token.hash[..])
    .bind(purpose)
    .bind(&account_id[..])
    .bind(email)
    .bind(session_id.map(|s| s.to_vec()))
    .bind(now)
    .bind(now + ttl)
    .execute(&mut **tx)
    .await?;
    Ok((token.value.clone(), now + ttl))
}

type TicketRow = (Vec<u8>, Option<String>, Option<Vec<u8>>);

/// Looks a ticket up without consuming it.
pub(crate) async fn find_ticket<'e, E>(
    executor: E,
    state: &AppState,
    purpose: &str,
    presented: &str,
) -> ApiResult<Ticket>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let hash = token_hash(TokenKind::Ticket, presented).ok_or_else(invalid_ticket)?;
    let row: Option<TicketRow> = sqlx::query_as(
        "SELECT account_id, email, session_id FROM auth_tickets \
         WHERE token_hash = ? AND purpose = ? AND consumed_at IS NULL AND expires_at > ?",
    )
    .bind(&hash[..])
    .bind(purpose)
    .bind(state.now())
    .fetch_optional(executor)
    .await?;
    let (account_id, email, session_id) = row.ok_or_else(invalid_ticket)?;
    Ok(Ticket {
        hash,
        account_id: to16(&account_id)?,
        email,
        session_id: session_id.as_deref().map(to16).transpose()?,
    })
}

/// Consumes a ticket inside `tx` (single use).
pub(crate) async fn consume_ticket(
    tx: &mut Transaction<'static, Sqlite>,
    state: &AppState,
    purpose: &str,
    presented: &str,
) -> ApiResult<Ticket> {
    let ticket = find_ticket(&mut **tx, state, purpose, presented).await?;
    let done = sqlx::query(
        "UPDATE auth_tickets SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL",
    )
    .bind(state.now())
    .bind(&ticket.hash[..])
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if done != 1 {
        return Err(invalid_ticket());
    }
    Ok(ticket)
}

/// A re-auth ticket must belong to the calling session.
pub(crate) fn check_reauth_binding(ticket: &Ticket, auth: &AuthSession) -> ApiResult<()> {
    if ticket.account_id == auth.account_id && ticket.session_id == Some(auth.session_id) {
        Ok(())
    } else {
        Err(invalid_ticket())
    }
}

// ---------------------------------------------------------------------------------------------
// e-mail challenges

enum ChallengeCheck {
    /// Code matched; the challenge is still open (the caller consumes it).
    Matched { id: Vec<u8>, account_id: Option<Vec<u8>> },
    /// No usable challenge or wrong code (an attempt was counted if a challenge existed).
    Failed,
}

type ChallengeRow = (Vec<u8>, Vec<u8>, i64, i64, Option<Vec<u8>>);

async fn check_code(
    tx: &mut Transaction<'static, Sqlite>,
    state: &AppState,
    purpose: &str,
    email: &str,
    code: &str,
) -> Result<ChallengeCheck, sqlx::Error> {
    let now = state.now();
    let row: Option<ChallengeRow> = sqlx::query_as(
        "SELECT id, code_hash, attempts, expires_at, account_id FROM email_challenges \
         WHERE email = ? AND purpose = ? AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .bind(email)
    .bind(purpose)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((id, stored, attempts, expires_at, account_id)) = row else {
        return Ok(ChallengeCheck::Failed);
    };
    if expires_at <= now || attempts >= state.config.limits.code_max_attempts {
        return Ok(ChallengeCheck::Failed);
    }
    let well_formed = code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit());
    let expected = code_hash(state, &id, if well_formed { code } else { "--------" });
    if well_formed && ct_eq(&expected, &stored) {
        return Ok(ChallengeCheck::Matched { id, account_id });
    }
    count_attempt(tx, &id).await?;
    Ok(ChallengeCheck::Failed)
}

async fn count_attempt(
    tx: &mut Transaction<'static, Sqlite>,
    id: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE email_challenges SET attempts = attempts + 1 WHERE id = ?")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn consume_challenge(
    tx: &mut Transaction<'static, Sqlite>,
    state: &AppState,
    id: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE email_challenges SET consumed_at = ? WHERE id = ?")
        .bind(state.now())
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// signup

/// `{email}` body of `signup/start` and `recovery/start`.
#[derive(Debug, Deserialize)]
pub struct EmailBody {
    email: String,
}

/// Per-source limit of mail-triggering requests. The per-address resend interval and the global
/// budgets (with a reserve for recovery codes) are applied by the background job when it
/// decides to send, so the response stays `202` for every address.
fn mail_start_limits(state: &AppState, ip: &ClientIp) -> ApiResult<()> {
    rl(state.limiters.mail_ip.check(&rate_key("mail", &ip.source(state)), 1.0))
}

/// `202 {resend_after_secs}` of `signup/start` and `recovery/start`. The value is the configured
/// resend interval, a constant of the server: the same for every address, existing or not, and
/// whether or not a mail was sent, so it reveals nothing. It lets the client
/// show a countdown instead of letting people press "send again" in vain.
fn accepted(state: &AppState) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(json!({"resend_after_secs": state.config.limits.mail_resend_interval_secs})),
    )
        .into_response()
}

/// `POST /v1/auth/signup/start`: always `202` (mail and all account-dependent work queued).
pub async fn signup_start(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<EmailBody>,
) -> ApiResult<Response> {
    if state.config.accounts.signup != crate::config::SignupMode::Open {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "signup_closed"));
    }
    let email = normalize_email(&body.email)?;
    mail_start_limits(&state, &ip)?;
    state.jobs.enqueue(AuthJob::SignupStart { email });
    Ok(accepted(&state))
}

/// `signup/verify` body.
#[derive(Debug, Deserialize)]
pub struct VerifyBody {
    email: String,
    code: String,
}

/// `POST /v1/auth/signup/verify`.
pub async fn signup_verify(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<VerifyBody>,
) -> ApiResult<Response> {
    let started = tokio::time::Instant::now();
    rl(state.limiters.verify_ip.check(&ip.key("verify"), 1.0))?;
    let email = normalize_email(&body.email)?;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    match check_code(&mut tx, &state, "signup", &email, body.code.trim()).await? {
        ChallengeCheck::Matched { id, .. } => {
            consume_challenge(&mut tx, &state, &id).await?;
            let account_id = new_id();
            let (ticket, expires_at) = issue_ticket(
                &mut tx,
                &state,
                "signup",
                &account_id,
                Some(&email),
                None,
                SIGNUP_TICKET_SECS,
            )
            .await?;
            tx.commit().await?;
            // `account_id` is additive to the spec: the client needs it before `complete` to
            // derive the KEK and to bind the wrapped master key.
            Ok(Json(json!({"signup_ticket": ticket, "expires_at": expires_at, "account_id": uuid_string(&account_id)}))
                .into_response())
        }
        ChallengeCheck::Failed => {
            tx.commit().await?;
            pad_failure(started).await;
            Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_code"))
        }
    }
}

/// `signup/register` body.
#[derive(Debug, Deserialize)]
pub struct SignupRegisterBody {
    signup_ticket: String,
    registration_request: String,
}

/// `POST /v1/auth/signup/register`.
pub async fn signup_register(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<SignupRegisterBody>,
) -> ApiResult<Response> {
    rl(state.limiters.auth_other_ip.check(&ip.key("auth-other"), 1.0))?;
    let ticket = find_ticket(&state.db, &state, "signup", &body.signup_ticket).await?;
    let request =
        b64_field("registration_request", &body.registration_request, OPAQUE_MESSAGE_MAX)?;
    let response =
        opaque::registration_response(&state.secrets.opaque, &request, &ticket.account_id)
            .map_err(|_| opaque_error())?;
    Ok(Json(json!({
        "registration_response": b64(&response),
        "opaque_suite": SUITE_ID,
        "account_id": uuid_string(&ticket.account_id),
    }))
    .into_response())
}

/// Key bundle in `signup/complete`.
#[derive(Debug, Deserialize)]
pub struct KeyBundleIn {
    format: i64,
    wrapped_master_key: String,
    recovery_wrapped_master_key: String,
    recovery_auth_hash: String,
    public_key: String,
    /// Unused since format 1: absent, empty or the `AA` placeholder.
    #[serde(default)]
    wrapped_private_key: Option<String>,
}

/// `signup/complete` body.
#[derive(Debug, Deserialize)]
pub struct SignupCompleteBody {
    signup_ticket: String,
    registration_record: String,
    key_bundle: KeyBundleIn,
    device: DeviceIn,
}

/// `POST /v1/auth/signup/complete`: one transaction creates account, key bundle, device and
/// session.
pub async fn signup_complete(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<SignupCompleteBody>,
) -> ApiResult<Response> {
    rl(state.limiters.auth_other_ip.check(&ip.key("auth-other"), 1.0))?;
    let max = state.config.limits.key_material_max_bytes;
    let kb = &body.key_bundle;
    if !(1..=65_535).contains(&kb.format) {
        return Err(ApiError::invalid_request("key_bundle.format out of range"));
    }
    let mk = b64_field("wrapped_master_key", &kb.wrapped_master_key, max)?;
    let rmk = b64_field("recovery_wrapped_master_key", &kb.recovery_wrapped_master_key, max)?;
    let rah = b64_field("recovery_auth_hash", &kb.recovery_auth_hash, 32)?;
    if rah.len() != 32 {
        return Err(ApiError::invalid_request("recovery_auth_hash must be 32 bytes"));
    }
    let pk = b64_field("public_key", &kb.public_key, max)?;
    // An absent or empty value, and the one-byte placeholder `AA` old clients send, are stored
    // as "no key" (an empty blob): the placeholder is never kept as if it were key material.
    let sk = match kb.wrapped_private_key.as_deref() {
        None | Some("") => Vec::new(),
        Some(v) => super::normalize_wrapped_private_key(b64_field("wrapped_private_key", v, max)?),
    };
    let device = body.device.validate(max)?;
    // Signup creates a full device; asking for less is refused before the ticket is used.
    let role = device.full_role_only()?;
    let upload = b64_field("registration_record", &body.registration_record, OPAQUE_MESSAGE_MAX)?;
    let record = opaque::registration_record(&upload).map_err(|_| opaque_error())?;

    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "signup", &body.signup_ticket).await?;
    let email = ticket.email.clone().ok_or_else(invalid_ticket)?;
    let taken: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE email = ?")
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    if taken.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "email_taken"));
    }
    let account = ticket.account_id;
    sqlx::query(
        "INSERT INTO accounts (id, email, email_verified_at, status, opaque_suite, opaque_record, created_at, updated_at) \
         VALUES (?, ?, ?, 'active', ?, ?, ?, ?)",
    )
    .bind(&account[..])
    .bind(&email)
    .bind(now)
    .bind(SUITE_ID)
    .bind(&record)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO key_bundles (account_id, version, format, wrapped_master_key_ct, recovery_wrapped_master_ct, \
         recovery_auth_hash, public_key, wrapped_private_key_ct, updated_at) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&account[..])
    .bind(kb.format)
    .bind(&mk)
    .bind(&rmk)
    .bind(&rah)
    .bind(&pk)
    .bind(&sk)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    // A new account has no devices: nothing to replace.
    let created = create_device_session(&mut tx, &state, &account, &device, role).await?;
    tx.commit().await?;
    state.limiters.familiar.note(familiar_key(&account, &ip.source(&state)));
    tracing::info!(acct = %state.acct_tag(&account), "account created");
    Ok((
        StatusCode::CREATED,
        Json(json!({"account_id": uuid_string(&account), "device_id": uuid_string(&created.device_id), "session": created.session})),
    )
        .into_response())
}

// ---------------------------------------------------------------------------------------------
// login

/// `login/start` body.
#[derive(Debug, Deserialize)]
pub struct LoginStartBody {
    email: String,
    ke1: String,
}

/// Limits of `login/start` — the online guessing oracle (the client learns from KE2 whether the
/// password was right), so every guess passes here:
///
/// - per source (IP / IPv6 prefix) for all addresses: `login_per_ip_per_min`/`_per_hour`;
/// - per (address, source): `login_per_email_and_source_per_15min` with progressive back-off
///   (1 min doubling to `login_backoff_max_secs`, never permanent);
/// - per address from sources the account has not used in the last 30 days:
///   `login_unfamiliar_per_email_per_hour`, also with back-off. Sources where the owner signed
///   in or used a session recently are exempt, so an attacker elsewhere cannot lock them out.
///
/// Unknown addresses have no familiar sources and are limited exactly like known ones.
fn login_limits(
    state: &AppState,
    ip: &ClientIp,
    email: &str,
    account: Option<&[u8; 16]>,
) -> ApiResult<()> {
    let l = &state.limiters;
    rl(l.login_ip_minute.check(&ip.key("login"), 1.0))?;
    rl(l.login_ip_hour.check(&ip.key("login"), 1.0))?;
    rl(l.login_source.check(&email_source_key(state, "login-source", email, ip)))?;
    let familiar =
        account.is_some_and(|a| l.familiar.contains(&familiar_key(a, &ip.source(state))));
    if familiar { Ok(()) } else { rl(l.login_unfamiliar.check(&email_key(state, email))) }
}

type LoginTarget = (Option<[u8; 16]>, Option<Vec<u8>>, i64, Vec<u8>);

/// `POST /v1/auth/login/start`: the same status, shape and work for unknown e-mails (fake KE2
/// from `HMAC(key, "fake" ‖ email)`).
pub async fn login_start(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<LoginStartBody>,
) -> ApiResult<Response> {
    let email = normalize_email(&body.email)?;
    let row: Option<(Vec<u8>, Vec<u8>, i64)> =
        sqlx::query_as("SELECT id, opaque_record, opaque_suite FROM accounts WHERE email = ?")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;
    let known = row.as_ref().and_then(|(id, _, _)| <[u8; 16]>::try_from(id.as_slice()).ok());
    login_limits(&state, &ip, &email, known.as_ref())?;
    let ke1 = b64_field("ke1", &body.ke1, OPAQUE_MESSAGE_MAX)?;
    let fake_id = state.secrets.fake_identity_key.mac(&[b"fake", email.as_bytes()]);
    // Hashed on both paths (a 32-byte input for unknown addresses) to keep the work alike.
    let record_hash = row.as_ref().map_or_else(|| sha256(&fake_id), |(_, r, _)| sha256(r));
    let (account_id, record, suite, credential_id): LoginTarget = match row {
        Some((id, record, suite)) => {
            let id = to16(&id)?;
            (Some(id), Some(record), suite, id.to_vec())
        }
        // 16 bytes, like a real account id, so both paths feed identical-length inputs
        None => (None, None, SUITE_ID, fake_id[..16].to_vec()),
    };
    let (ke2, server_state) =
        opaque::login_start(&state.secrets.opaque, record.as_deref(), &ke1, &credential_id)
            .map_err(|_| opaque_error())?;
    let login = NewLogin {
        state: server_state,
        account_id,
        purpose: Purpose::Login,
        record_hash: Some(record_hash),
    };
    let login_id = state
        .logins
        .insert(rate_key("login-source", &ip.source(&state)), login, state.now())
        .map_err(|opaque::Full| ApiError::unavailable(30))?;
    Ok(Json(json!({"login_id": uuid_string(&login_id), "ke2": b64(&ke2), "opaque_suite": suite}))
        .into_response())
}

/// `login/finish` body.
#[derive(Debug, Deserialize)]
pub struct LoginFinishBody {
    login_id: String,
    ke3: String,
    device: DeviceIn,
}

/// `POST /v1/auth/login/finish`: verifies KE3, then creates the device and session.
pub async fn login_finish(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<LoginFinishBody>,
) -> ApiResult<Response> {
    rl(state.limiters.auth_other_ip.check(&ip.key("auth-other"), 1.0))?;
    let device = body.device.validate(state.config.limits.key_material_max_bytes)?;
    // A client may ask for less: `viewer` (the TV's e-mail fallback).
    let role = device.requested_role.unwrap_or_default();
    let login_id = parse_uuid(&body.login_id).ok_or_else(login_expired)?;
    let Ok(pending) = state.logins.take(&login_id, state.now()) else {
        crate::metrics::login("expired");
        return Err(login_expired());
    };
    if pending.purpose != Purpose::Login {
        return Err(login_expired());
    }
    let ke3 = b64_field("ke3", &body.ke3, OPAQUE_MESSAGE_MAX).map_err(|_| invalid_credentials())?;
    let verified = opaque::login_finish(pending.state, &ke3).is_ok();
    let Some(account) = pending.account_id.filter(|_| verified) else {
        crate::metrics::login("failed");
        return Err(invalid_credentials());
    };
    // Only now, after a successful OPAQUE login, may answers differ.
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_optional(&mut *tx)
        .await?;
    match status.as_deref() {
        Some("active") => {}
        Some(_) => return Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled")),
        None => return Err(invalid_credentials()),
    }
    if current_record_hash(&mut tx, &account).await? != pending.record_hash {
        crate::metrics::login("password_changed");
        return Err(password_changed());
    }
    // The devices this sign-in replaces (same install tag) do not count: a re-install signing
    // in again must not be refused because of its own old row.
    let devices = devices_counted_for_limit(&mut tx, &account, &device).await?;
    if devices >= state.config.limits.devices_per_account {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "device_limit"));
    }
    let created = create_device_session(&mut tx, &state, &account, &device, role).await?;
    let mut out = signed_in(&mut tx, &account, &created.device_id, created.session).await?;
    out.replaced_devices = created.replaced.len();
    tx.commit().await?;
    after_devices_removed(&state, &account, &created.replaced, close::DEVICE_REMOVED);
    state.limiters.familiar.note(familiar_key(&account, &ip.source(&state)));
    crate::metrics::login("ok");
    tracing::info!(
        acct = %state.acct_tag(&account),
        replaced = created.replaced.len(),
        "device signed in"
    );
    state.hub.publish_event(&account, Event::DeviceAdded(created.device_id));
    Ok(Json(out).into_response())
}

// ---------------------------------------------------------------------------------------------
// re-authentication and logout

/// `reauth/start` body.
#[derive(Debug, Deserialize)]
pub struct ReauthStartBody {
    ke1: String,
}

/// `POST /v1/auth/reauth/start`: a fresh OPAQUE login bound to the calling session. Limited per
/// session with progressive back-off; never charged to (or blocked by) the anonymous login
/// buckets, so nobody without the session can lock its owner out of re-authentication.
pub async fn reauth_start(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<ReauthStartBody>,
) -> ApiResult<Response> {
    rl(state.limiters.reauth_session.check(&rate_key("reauth", &auth.session_id)))?;
    let (record, suite): (Vec<u8>, i64) =
        sqlx::query_as("SELECT opaque_record, opaque_suite FROM accounts WHERE id = ?")
            .bind(&auth.account_id[..])
            .fetch_one(&state.db)
            .await?;
    let ke1 = b64_field("ke1", &body.ke1, OPAQUE_MESSAGE_MAX)?;
    let (ke2, server_state) =
        opaque::login_start(&state.secrets.opaque, Some(&record), &ke1, &auth.account_id)
            .map_err(|_| opaque_error())?;
    let login = NewLogin {
        state: server_state,
        account_id: Some(auth.account_id),
        purpose: Purpose::Reauth { session_id: auth.session_id },
        record_hash: Some(sha256(&record)),
    };
    let login_id = state
        .logins
        .insert(rate_key("login-session", &auth.session_id), login, state.now())
        .map_err(|opaque::Full| ApiError::unavailable(30))?;
    // `opaque_suite` as in login/start.
    Ok(Json(json!({"login_id": uuid_string(&login_id), "ke2": b64(&ke2), "opaque_suite": suite}))
        .into_response())
}

/// `reauth/finish` body.
#[derive(Debug, Deserialize)]
pub struct ReauthFinishBody {
    login_id: String,
    ke3: String,
}

/// `POST /v1/auth/reauth/finish`: returns a single-use 5-minute ticket bound to the session.
pub async fn reauth_finish(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<ReauthFinishBody>,
) -> ApiResult<Response> {
    let login_id = parse_uuid(&body.login_id).ok_or_else(login_expired)?;
    let pending = state.logins.take(&login_id, state.now()).map_err(|_| login_expired())?;
    if pending.purpose != (Purpose::Reauth { session_id: auth.session_id })
        || pending.account_id != Some(auth.account_id)
    {
        return Err(login_expired());
    }
    let ke3 = b64_field("ke3", &body.ke3, OPAQUE_MESSAGE_MAX).map_err(|_| invalid_credentials())?;
    if opaque::login_finish(pending.state, &ke3).is_err() {
        crate::metrics::login("failed");
        return Err(invalid_credentials());
    }
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    if current_record_hash(&mut tx, &auth.account_id).await? != pending.record_hash {
        crate::metrics::login("password_changed");
        return Err(password_changed());
    }
    let (ticket, expires_at) = issue_ticket(
        &mut tx,
        &state,
        "reauth",
        &auth.account_id,
        None,
        Some(&auth.session_id),
        REAUTH_TICKET_SECS,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"reauth_ticket": ticket, "expires_at": expires_at})).into_response())
}

/// `POST /v1/auth/logout`: signs this device out. The device row goes too (with its push and
/// upload tokens), so a signed-out device stops receiving pushes
/// ((a), provisional). Its sockets close with `4401`.
pub async fn logout(State(state): State<AppState>, auth: AuthSession) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM devices WHERE id = ? AND account_id = ?")
        .bind(&auth.device_id[..])
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?;
    state.hub.close_sessions(&auth.account_id, &[auth.session_id], close::SESSION_REVOKED);
    after_devices_removed(&state, &auth.account_id, &[auth.device_id], close::SESSION_REVOKED);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/logout/others`: signs out every other device of the account.
/// No re-auth, like `DELETE /v1/devices/{id}`. Their sockets close with `4401`.
pub async fn logout_others(
    State(state): State<AppState>,
    auth: AuthSession,
) -> ApiResult<Response> {
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let removed = delete_devices(&mut tx, &auth.account_id, Some(&auth.device_id)).await?;
    tx.commit().await?;
    after_devices_removed(&state, &auth.account_id, &removed, close::SESSION_REVOKED);
    state.pairing.revoke_account(&auth.account_id); // pending pairing links
    tracing::info!(acct = %state.acct_tag(&auth.account_id), removed = removed.len(), "signed out other devices");
    Ok(Json(json!({"devices_removed": removed.len()})).into_response())
}

/// `POST /v1/auth/logout/all`: signs out every device of the account, this one included
/// ("sign out everywhere"). Sockets close with `4401`.
pub async fn logout_all(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let removed = delete_devices(&mut tx, &auth.account_id, None).await?;
    crate::web::delete_account_passkeys(&mut tx, &auth.account_id).await?;
    tx.commit().await?;
    after_devices_removed(&state, &auth.account_id, &removed, close::SESSION_REVOKED);
    state.pairing.revoke_account(&auth.account_id); // pending pairing links
    tracing::info!(acct = %state.acct_tag(&auth.account_id), removed = removed.len(), "signed out everywhere");
    Ok(Json(json!({"devices_removed": removed.len()})).into_response())
}

// ---------------------------------------------------------------------------------------------
// recovery

/// `POST /v1/auth/recovery/start`: always `202`; a code is mailed only if the account exists.
pub async fn recovery_start(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<EmailBody>,
) -> ApiResult<Response> {
    let email = normalize_email(&body.email)?;
    mail_start_limits(&state, &ip)?;
    state.jobs.enqueue(AuthJob::RecoveryStart { email });
    Ok(accepted(&state))
}

/// `recovery/verify` body.
#[derive(Debug, Deserialize)]
pub struct RecoveryVerifyBody {
    email: String,
    code: String,
    recovery_auth_key: String,
}

/// Account id, recovery-key hash, recovery-wrapped master key, account status.
type RecoveryRow = (Vec<u8>, Vec<u8>, Vec<u8>, String);

fn invalid_recovery() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_recovery")
}

/// `POST /v1/auth/recovery/verify`: needs the mailbox (code) and the phrase (RAK); only then is
/// the recovery-wrapped master key released.
///
/// The phrase is checked first: a request without it never reaches the code, so nobody without
/// the phrase can use up the attempts of the owner's code. Guessing
/// the 256-bit RAK is hopeless, so the limits only bound load: per source, and per (address,
/// source) — never per address alone.
pub async fn recovery_verify(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<RecoveryVerifyBody>,
) -> ApiResult<Response> {
    let started = tokio::time::Instant::now();
    rl(state.limiters.verify_ip.check(&ip.key("verify"), 1.0))?;
    let email = normalize_email(&body.email)?;
    rl(state
        .limiters
        .recovery_source
        .check(&email_source_key(&state, "recovery-source", &email, &ip), 1.0))?;
    let rak = crate::crypto::unb64(&body.recovery_auth_key).unwrap_or_default();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let row: Option<RecoveryRow> = sqlx::query_as(
        "SELECT a.id, k.recovery_auth_hash, k.recovery_wrapped_master_ct, a.status FROM accounts a \
         JOIN key_bundles k ON k.account_id = a.id WHERE a.email = ?",
    )
    .bind(&email)
    .fetch_optional(&mut *tx)
    .await?;
    let presented = sha256(&rak);
    let phrase_ok = row.as_ref().is_some_and(|(_, auth_hash, _, status)| {
        rak.len() == 32 && ct_eq(&presented, auth_hash) && status == "active"
    });
    let matched = if phrase_ok {
        check_code(&mut tx, &state, "recovery", &email, body.code.trim()).await?
    } else {
        ChallengeCheck::Failed
    };
    let (
        ChallengeCheck::Matched { id, account_id: Some(challenge_account) },
        Some((account_id, _, wrapped, _)),
    ) = (matched, row)
    else {
        tx.commit().await?;
        pad_failure(started).await;
        return Err(invalid_recovery());
    };
    if challenge_account != account_id {
        tx.commit().await?;
        pad_failure(started).await;
        return Err(invalid_recovery());
    }
    consume_challenge(&mut tx, &state, &id).await?;
    let account = to16(&account_id)?;
    let (ticket, expires_at) =
        issue_ticket(&mut tx, &state, "recovery", &account, None, None, RECOVERY_TICKET_SECS)
            .await?;
    tx.commit().await?;
    state.jobs.enqueue(AuthJob::RecoveryVerifiedNotice { email });
    tracing::info!(acct = %state.acct_tag(&account), "recovery verified");
    Ok(Json(json!({
        "recovery_ticket": ticket,
        "expires_at": expires_at,
        "account_id": uuid_string(&account),
        "recovery_wrapped_master_key": b64(&wrapped),
        "opaque_suite": SUITE_ID,
    }))
    .into_response())
}

/// `recovery/register` body.
#[derive(Debug, Deserialize)]
pub struct RecoveryRegisterBody {
    recovery_ticket: String,
    registration_request: String,
}

/// `POST /v1/auth/recovery/register`.
pub async fn recovery_register(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<RecoveryRegisterBody>,
) -> ApiResult<Response> {
    rl(state.limiters.auth_other_ip.check(&ip.key("auth-other"), 1.0))?;
    let ticket = find_ticket(&state.db, &state, "recovery", &body.recovery_ticket).await?;
    let request =
        b64_field("registration_request", &body.registration_request, OPAQUE_MESSAGE_MAX)?;
    let response =
        opaque::registration_response(&state.secrets.opaque, &request, &ticket.account_id)
            .map_err(|_| opaque_error())?;
    Ok(Json(json!({"registration_response": b64(&response)})).into_response())
}

/// `recovery/complete` body.
#[derive(Debug, Deserialize)]
pub struct RecoveryCompleteBody {
    recovery_ticket: String,
    registration_record: String,
    wrapped_master_key: String,
    device: DeviceIn,
}

/// `POST /v1/auth/recovery/complete`: new OPAQUE record and wrapped MK, every other device
/// signed out, key-bundle version bumped, new device and session.
pub async fn recovery_complete(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<RecoveryCompleteBody>,
) -> ApiResult<Response> {
    rl(state.limiters.auth_other_ip.check(&ip.key("auth-other"), 1.0))?;
    let max = state.config.limits.key_material_max_bytes;
    let device = body.device.validate(max)?;
    // Recovery creates a full device; asking for less is refused before the ticket is used.
    let role = device.full_role_only()?;
    let mk = b64_field("wrapped_master_key", &body.wrapped_master_key, max)?;
    let upload = b64_field("registration_record", &body.registration_record, OPAQUE_MESSAGE_MAX)?;
    let record = opaque::registration_record(&upload).map_err(|_| opaque_error())?;

    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "recovery", &body.recovery_ticket).await?;
    let account = ticket.account_id;
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_optional(&mut *tx)
        .await?;
    if status.as_deref() != Some("active") {
        return Err(invalid_ticket());
    }
    let old = delete_devices(&mut tx, &account, None).await?;
    crate::web::delete_account_passkeys(&mut tx, &account).await?;
    sqlx::query(
        "UPDATE accounts SET opaque_record = ?, opaque_suite = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&record)
    .bind(SUITE_ID)
    .bind(now)
    .bind(&account[..])
    .execute(&mut *tx)
    .await?;
    let version: i64 = sqlx::query_scalar(
        "UPDATE key_bundles SET wrapped_master_key_ct = ?, version = version + 1, updated_at = ? \
         WHERE account_id = ? RETURNING version",
    )
    .bind(&mk)
    .bind(now)
    .bind(&account[..])
    .fetch_one(&mut *tx)
    .await?;
    // Every other device is already gone (`old`), so an install tag replaces nothing here.
    let created = create_device_session(&mut tx, &state, &account, &device, role).await?;
    let out = signed_in(&mut tx, &account, &created.device_id, created.session).await?;
    tx.commit().await?;
    after_devices_removed(&state, &account, &old, close::DEVICE_REMOVED);
    state.pairing.revoke_account(&account); // pending pairing links
    state.hub.publish_event(&account, Event::KeyBundleChanged(version));
    state.limiters.familiar.note(familiar_key(&account, &ip.source(&state)));
    tracing::info!(acct = %state.acct_tag(&account), "account recovered");
    Ok(Json(out).into_response())
}
