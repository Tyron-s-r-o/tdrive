// SPDX-License-Identifier: AGPL-3.0-or-later
//! The share reader key: `GET|POST|DELETE /v1/shares/reader` and
//! `POST /v1/shares/reader/verify` on the main API.
//!
//! Enabling (re-auth required, like the gateway) generates an Ed25519 key, stores its seed under
//! the gateway key-encryption key (AAD label `tdrive-server/share-reader/v1` ‖ account id) and
//! returns the OpenSSH public key, which the app appends to the box's `authorized_keys`. The app
//! then writes `<shares dir>/probe-<32 hex>` and calls `verify` with its SHA-256; the server reads
//! that file through the read-only client and compares. Serving needs `verified_at`.
#![allow(clippy::missing_errors_doc)] // handler errors are the responses listed in the share link protocol

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as _;

use super::sftp_read::{self, Target};
use super::{READER_AAD_LABEL, Shares, enabled};
use crate::AppState;
use crate::api::auth::{check_reauth_binding, consume_ticket};
use crate::api::{ApiJson, AuthSession};
use crate::error::{ApiError, ApiResult};
use crate::gateway::{keys, sftp::DestinationPolicy};

type ReaderRow = (String, i64, String, String, String, String, Vec<u8>, i64, Option<i64>);

/// The reader settings of an account.
#[derive(Debug, Clone)]
pub struct Reader {
    /// Where and how to connect (with the decrypted key).
    pub target: Target,
    /// When `verify` last succeeded for the current key.
    pub verified_at: Option<i64>,
}

/// The destination rules of `[shares]` (as the gateway's, own keys).
#[must_use]
pub fn policy(shares: &Shares) -> DestinationPolicy {
    DestinationPolicy {
        ports: shares.config.storage_ports.clone(),
        allow_private: shares.config.storage_allow_private,
        allow_loopback: shares.config.storage_allow_loopback,
    }
}

/// Loads the account's reader (`None` without one).
///
/// # Errors
///
/// Database errors; a seed that does not decrypt is `500`.
pub async fn load(
    state: &AppState,
    shares: &Shares,
    account: &[u8; 16],
) -> ApiResult<Option<Reader>> {
    let row: Option<ReaderRow> = sqlx::query_as(
        "SELECT host, port, username, shares_dir, host_key_fingerprint, ssh_public_key, ssh_private_key_ct, \
         created_at, verified_at FROM share_readers WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((host, port, user, shares_dir, host_key, _public, sealed, _created, verified_at)) =
        row
    else {
        return Ok(None);
    };
    if !crate::gateway::host_allowed(&host, &shares.config.storage_host_suffixes) {
        return Ok(None);
    }
    let seed = shares.kek.open_labeled(READER_AAD_LABEL, account, &sealed).map_err(|_| {
        tracing::error!(acct = %state.acct_tag(account), "share reader key does not decrypt");
        ApiError::internal()
    })?;
    let key = Arc::new(keys::private_key(&seed, "tdrive-share-reader"));
    Ok(Some(Reader {
        target: Target {
            host,
            port: u16::try_from(port).unwrap_or(23),
            user,
            shares_dir,
            host_key,
            key,
            connect_timeout: Duration::from_secs(shares.config.sftp_connect_timeout_secs),
            read_timeout: Duration::from_secs(shares.config.sftp_read_timeout_secs),
            policy: policy(shares),
        },
        verified_at,
    }))
}

/// `GET /v1/shares/reader`.
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let row: Option<(String, i64, String, String, String, Option<i64>)> = sqlx::query_as(
        "SELECT host, port, username, shares_dir, ssh_public_key, verified_at FROM share_readers WHERE account_id = ?",
    )
    .bind(&auth.account_id[..])
    .fetch_optional(&state.db)
    .await?;
    let (host, port, username, shares_dir, public_key, verified_at) =
        row.ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "enabled": true, "host": host, "port": port, "username": username, "shares_dir": shares_dir,
        "ssh_public_key": public_key, "verified_at": verified_at,
    }))
    .into_response())
}

/// `POST /v1/shares/reader` body.
#[derive(Debug, Deserialize)]
pub struct EnableBody {
    reauth_ticket: String,
    host: String,
    #[serde(default = "default_port")]
    port: i64,
    username: String,
    shares_dir: String,
    host_key_fingerprint: String,
}

const fn default_port() -> i64 {
    23
}

pub(crate) fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
}

pub(crate) fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn valid_fingerprint(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        (40..=48).contains(&b.len())
            && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// `POST /v1/shares/reader` (re-auth required): stores where the box is and generates a new
/// Ed25519 key (replacing any previous one, `verified_at` reset). The client installs the public
/// key in the box's `authorized_keys`, writes a probe file and calls `verify`.
pub async fn enable(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<EnableBody>,
) -> ApiResult<Response> {
    let shares = enabled(&state)?;
    if !valid_host(&body.host)
        || !(1..=65_535).contains(&body.port)
        || !valid_user(&body.username)
        || !sftp_read::valid_shares_dir(&body.shares_dir)
        || !valid_fingerprint(&body.host_key_fingerprint)
    {
        return Err(ApiError::invalid_request(
            "host, port, username, shares_dir or host_key_fingerprint is invalid",
        ));
    }
    shares
        .rates
        .reader_enable
        .check(&crate::ratelimit::rate_key("share-reader-enable", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    if !crate::gateway::host_allowed(&body.host, &shares.config.storage_host_suffixes) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed")
            .with_detail("this server reads only from the storage hosts its operator allows"));
    }
    let port = u16::try_from(body.port).unwrap_or(0);
    if tokio::time::timeout(Duration::from_secs(10), policy(&shares).resolve(&body.host, port))
        .await
        .map_or(true, |r| r.is_err())
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed").with_detail(
            "the host must resolve to public addresses only, and the port must be one of the server's storage ports",
        ));
    }
    let host = shares
        .public_host()
        .filter(|h| h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)))
        .unwrap_or_else(|| "server".to_owned());
    let comment = format!("tdrive-share-reader {host} day-{}", state.now().div_euclid(86_400));
    let (seed, public_key, fingerprint) =
        keys::generate(&comment).map_err(|_| ApiError::internal())?;
    let sealed = shares
        .kek
        .seal_labeled(READER_AAD_LABEL, &auth.account_id, &seed)
        .map_err(|_| ApiError::internal())?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    sqlx::query(
        "INSERT INTO share_readers (account_id, host, port, username, shares_dir, host_key_fingerprint, ssh_public_key, \
         ssh_private_key_ct, created_at, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT (account_id) DO UPDATE SET host = excluded.host, port = excluded.port, username = excluded.username, \
         shares_dir = excluded.shares_dir, host_key_fingerprint = excluded.host_key_fingerprint, \
         ssh_public_key = excluded.ssh_public_key, ssh_private_key_ct = excluded.ssh_private_key_ct, \
         created_at = excluded.created_at, verified_at = NULL",
    )
    .bind(&auth.account_id[..])
    .bind(&body.host)
    .bind(body.port)
    .bind(&body.username)
    .bind(&body.shares_dir)
    .bind(&body.host_key_fingerprint)
    .bind(&public_key)
    .bind(&sealed)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    shares.pool.drop_account(&auth.account_id).await;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "share reader key generated");
    Ok(Json(json!({"ssh_public_key": public_key, "ssh_key_fingerprint": fingerprint}))
        .into_response())
}

/// `POST /v1/shares/reader/verify` body.
#[derive(Debug, Deserialize)]
pub struct VerifyBody {
    probe_name: String,
    /// base64url of the 32-byte SHA-256 of the probe file.
    probe_sha256: String,
}

/// What `verify` may say about a failure: before the box proved the pinned host key every failure
/// is `unreachable` and answered only after the full connect timeout (closed ports, other
/// services and foreign SSH servers look alike; as the gateway).
fn verify_detail(e: &sftp_read::Error) -> &'static str {
    match e {
        sftp_read::Error::Transient(_)
        | sftp_read::Error::Busy
        | sftp_read::Error::HostKey
        | sftp_read::Error::Forbidden => "unreachable",
        sftp_read::Error::Auth => "auth_failed",
        sftp_read::Error::NotFound => "not_found",
        sftp_read::Error::Remote(_) => "remote_error",
    }
}

/// `POST /v1/shares/reader/verify`: reads `<shares_dir>/<probe_name>` read-only and compares its
/// SHA-256; on success sets `verified_at`.
pub async fn verify(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<VerifyBody>,
) -> ApiResult<Response> {
    let shares = enabled(&state)?;
    let started = tokio::time::Instant::now();
    let expected = crate::crypto::unb64(&body.probe_sha256)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request("probe_sha256 must be 32 bytes, base64url"))?;
    let reader = load(&state, &shares, &auth.account_id).await?.ok_or_else(ApiError::not_found)?;
    let path = sftp_read::probe_path(&reader.target.shares_dir, &body.probe_name)
        .ok_or_else(|| ApiError::invalid_request("probe_name must be probe-<32 hex>"))?;
    shares
        .rates
        .reader_verify
        .check(&crate::ratelimit::rate_key("share-reader-verify", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    shares.pool.drop_account(&auth.account_id).await;
    let result = async {
        let conn = shares.pool.fresh(&reader.target).await?;
        let read = conn.read_small(&path, 64 * 1024).await;
        super::sftp_read::Pool::close_fresh(conn).await;
        read
    }
    .await;
    let (ok, detail) = match result {
        Ok(bytes) => {
            let actual: [u8; 32] = sha2::Sha256::digest(&bytes).into();
            let ok = crate::crypto::ct_eq(&actual, &expected);
            (ok, if ok { "ok" } else { "integrity_mismatch" })
        }
        Err(e) => (false, verify_detail(&e)),
    };
    if detail == "unreachable" {
        tokio::time::sleep_until(
            started + Duration::from_secs(shares.config.sftp_connect_timeout_secs),
        )
        .await;
    }
    if ok {
        sqlx::query("UPDATE share_readers SET verified_at = ? WHERE account_id = ?")
            .bind(state.now())
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
    }
    tracing::info!(acct = %state.acct_tag(&auth.account_id), result = detail, "share reader verification");
    Ok(Json(json!({"ok": ok, "detail": detail})).into_response())
}

/// `DELETE /v1/shares/reader`: destroys the seed and revokes every live share of the account
/// (they could not be served). The app must also remove the `authorized_keys` line; only that is
/// final (old database backups still hold the encrypted seed).
pub async fn disable(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let shares = enabled(&state)?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    sqlx::query("DELETE FROM share_readers WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .execute(&mut *tx)
        .await?;
    let revoked =
        sqlx::query("UPDATE shares SET revoked_at = ? WHERE account_id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(&auth.account_id[..])
            .execute(&mut *tx)
            .await?
            .rows_affected();
    tx.commit().await?;
    shares.registry.cancel_account(&auth.account_id);
    shares.pool.drop_account(&auth.account_id).await;
    for _ in 0..revoked {
        crate::metrics::share_event("revoked");
    }
    tracing::info!(acct = %state.acct_tag(&auth.account_id), revoked, "share reader removed");
    Ok(Json(json!({"revoked": revoked})).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_hides_everything_before_the_host_key() {
        for e in [
            sftp_read::Error::Transient("x"),
            sftp_read::Error::Busy,
            sftp_read::Error::HostKey,
            sftp_read::Error::Forbidden,
        ] {
            assert_eq!(verify_detail(&e), "unreachable");
        }
        assert_eq!(verify_detail(&sftp_read::Error::Auth), "auth_failed");
        assert_eq!(verify_detail(&sftp_read::Error::NotFound), "not_found");
    }

    #[test]
    fn reader_seeds_do_not_open_as_gateway_keys_or_for_another_account() {
        let kek = crate::gateway::GatewayKek::ephemeral();
        let seed = [7u8; 32];
        let sealed = kek.seal_labeled(READER_AAD_LABEL, &[1; 16], &seed).unwrap();
        assert_eq!(*kek.open_labeled(READER_AAD_LABEL, &[1; 16], &sealed).unwrap(), seed);
        assert!(kek.open_labeled(READER_AAD_LABEL, &[2; 16], &sealed).is_err(), "other account");
        assert!(kek.open(&[1; 16], &sealed).is_err(), "not a gateway key");
        let gw = kek.seal(&[1; 16], &seed).unwrap();
        assert!(
            kek.open_labeled(READER_AAD_LABEL, &[1; 16], &gw).is_err(),
            "gateway key is no reader key"
        );
        assert!(kek.open_labeled(READER_AAD_LABEL, &[1; 16], &sealed[..40]).is_err());
    }
}
