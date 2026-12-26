// SPDX-License-Identifier: AGPL-3.0-or-later
//! The web box reader key: `GET|POST|DELETE /v1/web/reader` and
//! `POST /v1/web/reader/verify` on the main API.
//!
//! As the share reader (11.4), with the account's **storage root** as its directory: enabling
//! (re-auth from a full device) generates an Ed25519 key, stores its seed under the gateway
//! key-encryption key (AAD label `tdrive-server/web-reader/v1` ‖ account id) and returns the
//! OpenSSH public key. The native app installs it — preferably on a read-only Storage Box
//! sub-account whose directory is the storage root (`root_dir = ""`), else on the main account
//! with `root_dir` = the storage root — writes `<root_dir>/probe-<32 hex>` with its main
//! credentials and calls `verify` with the file's SHA-256. Serving needs `verified_at`.
#![allow(clippy::missing_errors_doc)] // handler errors are the responses listed in the web client's protocol

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as _;

use super::{READER_AAD_LABEL, WebApp, enabled};
use crate::AppState;
use crate::api::auth::{check_reauth_binding, consume_ticket};
use crate::api::{ApiJson, AuthSession};
use crate::error::{ApiError, ApiResult};
use crate::gateway::{keys, sftp::DestinationPolicy};
use crate::shares::reader::{valid_fingerprint, valid_host, valid_user};
use crate::shares::sftp_read::{self, Target};

type ReaderRow = (String, i64, String, String, String, Vec<u8>, Option<i64>);
type ReaderInfo = (String, i64, String, String, String, i64, Option<i64>);

/// The web reader of an account.
#[derive(Debug, Clone)]
pub struct Reader {
    /// Where and how to connect (with the decrypted key). `shares_dir` holds `root_dir`.
    pub target: Target,
    /// When `verify` last succeeded for the current key.
    pub verified_at: Option<i64>,
}

/// The destination rules of `[web_app]`.
#[must_use]
pub fn policy(web: &WebApp) -> DestinationPolicy {
    DestinationPolicy {
        ports: web.config.storage_ports.clone(),
        allow_private: web.config.storage_allow_private,
        allow_loopback: web.config.storage_allow_loopback,
    }
}

/// Loads the account's web reader (`None` without one, or when its host is no longer allowed).
///
/// # Errors
///
/// Database errors; a seed that does not decrypt is `500`.
pub async fn load(state: &AppState, web: &WebApp, account: &[u8; 16]) -> ApiResult<Option<Reader>> {
    let row: Option<ReaderRow> = sqlx::query_as(
        "SELECT host, port, username, root_dir, host_key_fingerprint, ssh_private_key_ct, verified_at \
         FROM web_readers WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((host, port, user, root_dir, host_key, sealed, verified_at)) = row else {
        return Ok(None);
    };
    if !crate::gateway::host_allowed(&host, &web.config.storage_host_suffixes) {
        return Ok(None);
    }
    let seed = web.kek.open_labeled(READER_AAD_LABEL, account, &sealed).map_err(|_| {
        tracing::error!(acct = %state.acct_tag(account), "web reader key does not decrypt");
        ApiError::internal()
    })?;
    let key = Arc::new(keys::private_key(&seed, "tdrive-web-reader"));
    Ok(Some(Reader {
        target: Target {
            host,
            port: u16::try_from(port).unwrap_or(23),
            user,
            shares_dir: root_dir,
            host_key,
            key,
            connect_timeout: Duration::from_secs(web.config.sftp_connect_timeout_secs),
            read_timeout: Duration::from_secs(web.config.sftp_read_timeout_secs),
            policy: policy(web),
        },
        verified_at,
    }))
}

/// `GET /v1/web/reader` (viewer and full): whether web access to the box is set up.
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let row: Option<ReaderInfo> = sqlx::query_as(
        "SELECT host, port, username, root_dir, ssh_public_key, created_at, verified_at \
         FROM web_readers WHERE account_id = ?",
    )
    .bind(&auth.account_id[..])
    .fetch_optional(&state.db)
    .await?;
    let (host, port, username, root_dir, public_key, created_at, verified_at) =
        row.ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "enabled": true, "host": host, "port": port, "username": username, "root_dir": root_dir,
        "ssh_public_key": public_key, "created_at": created_at, "verified_at": verified_at,
    }))
    .into_response())
}

/// `POST /v1/web/reader` body.
#[derive(Debug, Deserialize)]
pub struct EnableBody {
    reauth_ticket: String,
    host: String,
    #[serde(default = "default_port")]
    port: i64,
    username: String,
    root_dir: String,
    host_key_fingerprint: String,
}

const fn default_port() -> i64 {
    23
}

/// `POST /v1/web/reader` (full device, re-auth required): stores where the storage root is and
/// generates a new Ed25519 key (replacing any previous one; `verified_at` reset, streams of the
/// old key stopped).
pub async fn enable(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<EnableBody>,
) -> ApiResult<Response> {
    let web = enabled(&state)?;
    auth.require_full()?;
    if !valid_host(&body.host)
        || !(1..=65_535).contains(&body.port)
        || !valid_user(&body.username)
        || !sftp_read::valid_shares_dir(&body.root_dir)
        || !valid_fingerprint(&body.host_key_fingerprint)
    {
        return Err(ApiError::invalid_request(
            "host, port, username, root_dir or host_key_fingerprint is invalid",
        ));
    }
    web.rates
        .reader_enable
        .check(&crate::ratelimit::rate_key("web-reader-enable", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    if !crate::gateway::host_allowed(&body.host, &web.config.storage_host_suffixes) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed")
            .with_detail("this server reads only from the storage hosts its operator allows"));
    }
    let port = u16::try_from(body.port).unwrap_or(0);
    if tokio::time::timeout(Duration::from_secs(10), policy(&web).resolve(&body.host, port))
        .await
        .map_or(true, |r| r.is_err())
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed").with_detail(
            "the host must resolve to public addresses only, and the port must be one of the server's storage ports",
        ));
    }
    let host = web
        .config
        .effective_host()
        .filter(|h| h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)))
        .unwrap_or_else(|| "server".to_owned());
    let comment = format!("tdrive-web-reader {host} day-{}", state.now().div_euclid(86_400));
    let (seed, public_key, fingerprint) =
        keys::generate(&comment).map_err(|_| ApiError::internal())?;
    let sealed = web
        .kek
        .seal_labeled(READER_AAD_LABEL, &auth.account_id, &seed)
        .map_err(|_| ApiError::internal())?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    sqlx::query(
        "INSERT INTO web_readers (account_id, host, port, username, root_dir, host_key_fingerprint, ssh_public_key, \
         ssh_private_key_ct, created_at, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT (account_id) DO UPDATE SET host = excluded.host, port = excluded.port, username = excluded.username, \
         root_dir = excluded.root_dir, host_key_fingerprint = excluded.host_key_fingerprint, \
         ssh_public_key = excluded.ssh_public_key, ssh_private_key_ct = excluded.ssh_private_key_ct, \
         created_at = excluded.created_at, verified_at = NULL",
    )
    .bind(&auth.account_id[..])
    .bind(&body.host)
    .bind(body.port)
    .bind(&body.username)
    .bind(&body.root_dir)
    .bind(&body.host_key_fingerprint)
    .bind(&public_key)
    .bind(&sealed)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    web.registry.cancel_account(&auth.account_id);
    web.pool.drop_account(&auth.account_id).await;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "web reader key generated");
    Ok(Json(json!({"ssh_public_key": public_key, "ssh_key_fingerprint": fingerprint}))
        .into_response())
}

/// `POST /v1/web/reader/verify` body.
#[derive(Debug, Deserialize)]
pub struct VerifyBody {
    probe_name: String,
    /// base64url of the 32-byte SHA-256 of the probe file.
    probe_sha256: String,
}

/// As the share reader: before the box proved the pinned host key every failure is `unreachable`
/// and answered only after the full connect timeout.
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

/// `POST /v1/web/reader/verify` (full device): reads `<root_dir>/<probe_name>` read-only and
/// compares its SHA-256; on success sets `verified_at`.
pub async fn verify(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<VerifyBody>,
) -> ApiResult<Response> {
    let web = enabled(&state)?;
    auth.require_full()?;
    let started = tokio::time::Instant::now();
    let expected = crate::crypto::unb64(&body.probe_sha256)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request("probe_sha256 must be 32 bytes, base64url"))?;
    let reader = load(&state, &web, &auth.account_id).await?.ok_or_else(ApiError::not_found)?;
    let path = sftp_read::probe_path(&reader.target.shares_dir, &body.probe_name)
        .ok_or_else(|| ApiError::invalid_request("probe_name must be probe-<32 hex>"))?;
    web.rates
        .reader_verify
        .check(&crate::ratelimit::rate_key("web-reader-verify", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    web.pool.drop_account(&auth.account_id).await;
    let result = async {
        let conn = web.pool.fresh(&reader.target).await?;
        let read = conn.read_small(&path, 64 * 1024).await;
        sftp_read::Pool::close_fresh(conn).await;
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
            started + Duration::from_secs(web.config.sftp_connect_timeout_secs),
        )
        .await;
    }
    if ok {
        sqlx::query("UPDATE web_readers SET verified_at = ? WHERE account_id = ?")
            .bind(state.now())
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
    }
    tracing::info!(acct = %state.acct_tag(&auth.account_id), result = detail, "web reader verification");
    Ok(Json(json!({"ok": ok, "detail": detail})).into_response())
}

/// `DELETE /v1/web/reader` (full device): destroys the seed and stops the account's box streams.
/// The app must also remove the `authorized_keys` line (or the sub-account); only that is final
/// (old database backups still hold the encrypted seed).
pub async fn disable(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let web = enabled(&state)?;
    auth.require_full()?;
    let removed = sqlx::query("DELETE FROM web_readers WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?
        .rows_affected();
    web.registry.cancel_account(&auth.account_id);
    web.pool.drop_account(&auth.account_id).await;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), removed, "web reader removed");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_reader_seeds_are_bound_to_their_label_and_account() {
        let kek = crate::gateway::GatewayKek::ephemeral();
        let seed = [7u8; 32];
        let sealed = kek.seal_labeled(READER_AAD_LABEL, &[1; 16], &seed).unwrap();
        assert_eq!(*kek.open_labeled(READER_AAD_LABEL, &[1; 16], &sealed).unwrap(), seed);
        assert!(kek.open_labeled(READER_AAD_LABEL, &[2; 16], &sealed).is_err(), "other account");
        assert!(
            kek.open_labeled(crate::shares::READER_AAD_LABEL, &[1; 16], &sealed).is_err(),
            "not a share reader key"
        );
        let share = kek.seal_labeled(crate::shares::READER_AAD_LABEL, &[1; 16], &seed).unwrap();
        assert!(kek.open_labeled(READER_AAD_LABEL, &[1; 16], &share).is_err());
        assert!(kek.open(&[1; 16], &sealed).is_err(), "not a gateway key");
    }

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
    }
}
