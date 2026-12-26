// SPDX-License-Identifier: AGPL-3.0-or-later
//! The owner's album box key: `GET|POST|DELETE /v1/spaces/box-key` and
//! `POST /v1/spaces/box-key/verify`. On an own Storage Box: the same flow as the share reader key
//! (generated here, seed sealed under the gateway key-encryption key with its own AAD label,
//! installed in the box's `authorized_keys` by the owner's app, proved by a probe file); a key of
//! a Storage Box main account cannot be restricted by the box, so the restriction is the software
//! one of [`super::paths`]. On Tyron storage the server sets up restricted sub-accounts itself
//! ([`super::managed`], `POST /v1/spaces/box-key/managed`).
#![allow(clippy::missing_errors_doc)]

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as _;

use super::{BOX_AAD_LABEL, enabled};
use crate::AppState;
use crate::api::auth::{check_reauth_binding, consume_ticket};
use crate::api::{ApiJson, AuthSession};
use crate::error::{ApiError, ApiResult};
use crate::gateway::keys;
use crate::shares::reader::{policy, valid_fingerprint, valid_host, valid_user};
use crate::shares::{Shares, sftp_read};

type Row = (
    String,
    i64,
    String,
    String,
    String,
    Vec<u8>,
    Option<i64>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The owner's box access for albums.
#[derive(Clone)]
pub struct BoxKey {
    /// Read target; `shares_dir` is the `spaces` folder as the read login sees it.
    pub read: sftp_read::Target,
    /// Seed of the key (for the write connection).
    pub key: Arc<russh::keys::PrivateKey>,
    /// Verified.
    pub verified_at: Option<i64>,
    /// Write login: host, user, pinned host key.
    pub write_host: String,
    /// Write login user (the inbox sub-account on Tyron storage, else the read user).
    pub write_user: String,
    /// Pinned host key of the write login.
    pub write_host_key: String,
    /// `spaces/inbox` as the write login sees it (empty: its home).
    pub inbox_dir: String,
    /// `own`, `managed` or `managed_slot`.
    pub mode: String,
}

impl std::fmt::Debug for BoxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxKey").field("mode", &self.mode).finish_non_exhaustive()
    }
}

/// Whether `dir` is a valid spaces folder: a valid share-style directory whose last component is
/// `spaces`.
#[must_use]
pub fn valid_spaces_dir(dir: &str) -> bool {
    sftp_read::valid_shares_dir(dir) && (dir == "spaces" || dir.ends_with("/spaces"))
}

/// Loads the owner's box key.
pub async fn load(
    state: &AppState,
    shares: &Shares,
    owner: &[u8; 16],
) -> ApiResult<Option<BoxKey>> {
    let row: Option<Row> = sqlx::query_as(
        "SELECT host, port, username, spaces_dir, host_key_fingerprint, ssh_private_key_ct, verified_at, \
         mode, write_username, inbox_dir, write_host, write_host_key FROM space_box_keys WHERE account_id = ?",
    )
    .bind(&owner[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((
        host,
        port,
        user,
        dir,
        host_key,
        sealed,
        verified_at,
        mode,
        w_user,
        inbox,
        w_host,
        w_key,
    )) = row
    else {
        return Ok(None);
    };
    if !crate::gateway::host_allowed(&host, &shares.config.storage_host_suffixes)
        || !super::paths::valid_root(&dir)
    {
        return Ok(None);
    }
    let inbox_dir = inbox.unwrap_or_else(|| {
        if dir.is_empty() { "inbox".to_owned() } else { format!("{dir}/inbox") }
    });
    let write_host = w_host.unwrap_or_else(|| host.clone());
    if !super::paths::valid_root(&inbox_dir)
        || !crate::gateway::host_allowed(&write_host, &shares.config.storage_host_suffixes)
    {
        return Ok(None);
    }
    let seed = shares.kek.open_labeled(BOX_AAD_LABEL, owner, &sealed).map_err(|_| {
        tracing::error!(acct = %state.acct_tag(owner), "album box key does not decrypt");
        ApiError::internal()
    })?;
    let key = Arc::new(keys::private_key(&seed, "tdrive-album-box"));
    Ok(Some(BoxKey {
        write_user: w_user.unwrap_or_else(|| user.clone()),
        write_host_key: w_key.unwrap_or_else(|| host_key.clone()),
        write_host,
        inbox_dir,
        mode,
        read: sftp_read::Target {
            host,
            port: u16::try_from(port).unwrap_or(23),
            user,
            shares_dir: dir,
            host_key,
            key: key.clone(),
            connect_timeout: Duration::from_secs(shares.config.sftp_connect_timeout_secs),
            read_timeout: Duration::from_secs(shares.config.sftp_read_timeout_secs),
            policy: policy(shares),
        },
        key,
        verified_at,
    }))
}

/// `GET /v1/spaces/box-key`: the key's state. On Tyron storage also `managed` (the set-up state
/// of [`super::managed`]); `404` when nothing is set up.
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let managed = super::managed::status(&state, &auth.account_id).await?;
    let row: Option<(String, i64, String, String, String, Option<i64>, String)> = sqlx::query_as(
        "SELECT host, port, username, spaces_dir, ssh_public_key, verified_at, mode FROM space_box_keys WHERE account_id = ?",
    )
    .bind(&auth.account_id[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((host, port, username, dir, public_key, verified_at, mode)) = row else {
        return match managed {
            Some(m) => {
                Ok(Json(json!({"mode": "managed", "managed": m, "verified_at": null}))
                    .into_response())
            }
            None => Err(ApiError::not_found()),
        };
    };
    Ok(Json(json!({
        "host": host, "port": port, "username": username, "spaces_dir": dir,
        "ssh_public_key": public_key, "verified_at": verified_at, "mode": mode, "managed": managed,
    }))
    .into_response())
}

/// `POST /v1/spaces/box-key` body.
#[derive(Debug, Deserialize)]
pub struct EnableBody {
    reauth_ticket: String,
    host: String,
    #[serde(default = "default_port")]
    port: i64,
    username: String,
    spaces_dir: String,
    host_key_fingerprint: String,
}

const fn default_port() -> i64 {
    23
}

/// `POST /v1/spaces/box-key` (re-auth required): generates a new key for the account's album
/// folder and returns its OpenSSH public key.
pub async fn enable(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<EnableBody>,
) -> ApiResult<Response> {
    let (shares, spaces) = enabled(&state)?;
    if !valid_host(&body.host)
        || !(1..=65_535).contains(&body.port)
        || !valid_user(&body.username)
        || !valid_spaces_dir(&body.spaces_dir)
        || !valid_fingerprint(&body.host_key_fingerprint)
    {
        return Err(ApiError::invalid_request(
            "host, port, username, spaces_dir or host_key_fingerprint is invalid",
        ));
    }
    spaces
        .box_key
        .check(&crate::ratelimit::rate_key("space-box-key", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    // Tyron storage: the server's restricted access is in place; an own-box key must not
    // replace it.
    if matches!(
        super::managed::status(&state, &auth.account_id).await?.as_deref(),
        Some("provisioning" | "ready" | "error")
    ) {
        return Err(ApiError::new(StatusCode::CONFLICT, "managed_storage"));
    }
    if !crate::gateway::host_allowed(&body.host, &shares.config.storage_host_suffixes) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed"));
    }
    let port = u16::try_from(body.port).unwrap_or(0);
    if tokio::time::timeout(Duration::from_secs(10), policy(&shares).resolve(&body.host, port))
        .await
        .map_or(true, |r| r.is_err())
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed"));
    }
    let host = shares
        .public_host()
        .filter(|h| h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)))
        .unwrap_or_else(|| "server".to_owned());
    let comment = format!("tdrive-album-box {host} day-{}", state.now().div_euclid(86_400));
    let (seed, public_key, fingerprint) =
        keys::generate(&comment).map_err(|_| ApiError::internal())?;
    let sealed = shares
        .kek
        .seal_labeled(BOX_AAD_LABEL, &auth.account_id, &seed)
        .map_err(|_| ApiError::internal())?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    sqlx::query(
        "INSERT INTO space_box_keys (account_id, host, port, username, spaces_dir, host_key_fingerprint, ssh_public_key, \
         ssh_private_key_ct, created_at, verified_at, mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'own') \
         ON CONFLICT (account_id) DO UPDATE SET host = excluded.host, port = excluded.port, username = excluded.username, \
         spaces_dir = excluded.spaces_dir, host_key_fingerprint = excluded.host_key_fingerprint, \
         ssh_public_key = excluded.ssh_public_key, ssh_private_key_ct = excluded.ssh_private_key_ct, \
         created_at = excluded.created_at, verified_at = NULL, mode = 'own', write_username = NULL, \
         inbox_dir = NULL, write_host = NULL, write_host_key = NULL",
    )
    .bind(&auth.account_id[..])
    .bind(&body.host)
    .bind(body.port)
    .bind(&body.username)
    .bind(&body.spaces_dir)
    .bind(&body.host_key_fingerprint)
    .bind(&public_key)
    .bind(&sealed)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    spaces.pool.drop_account(&auth.account_id).await;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "album box key generated");
    Ok(Json(json!({"ssh_public_key": public_key, "ssh_key_fingerprint": fingerprint}))
        .into_response())
}

/// `POST /v1/spaces/box-key/verify` body.
#[derive(Debug, Deserialize)]
pub struct VerifyBody {
    probe_name: String,
    probe_sha256: String,
}

/// `POST /v1/spaces/box-key/verify`: reads `<spaces_dir>/<probe_name>` and compares its SHA-256.
pub async fn verify(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<VerifyBody>,
) -> ApiResult<Response> {
    let (shares, spaces) = enabled(&state)?;
    let expected = crate::crypto::unb64(&body.probe_sha256)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request("probe_sha256 must be 32 bytes, base64url"))?;
    let key = load(&state, &shares, &auth.account_id).await?.ok_or_else(ApiError::not_found)?;
    let path = sftp_read::probe_path(&key.read.shares_dir, &body.probe_name)
        .ok_or_else(|| ApiError::invalid_request("probe_name must be probe-<32 hex>"))?;
    spaces
        .box_key
        .check(&crate::ratelimit::rate_key("space-box-verify", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    spaces.pool.drop_account(&auth.account_id).await;
    let result = async {
        let conn = spaces.pool.fresh(&key.read).await?;
        let read = conn.read_small(&path, 64 * 1024).await;
        sftp_read::Pool::close_fresh(conn).await;
        read
    }
    .await;
    let ok = result.as_ref().is_ok_and(|bytes| {
        let actual: [u8; 32] = sha2::Sha256::digest(bytes).into();
        crate::crypto::ct_eq(&actual, &expected)
    });
    if ok {
        sqlx::query("UPDATE space_box_keys SET verified_at = ? WHERE account_id = ?")
            .bind(state.now())
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
    }
    let detail = match &result {
        Ok(_) if ok => "ok",
        Ok(_) => "integrity_mismatch",
        Err(sftp_read::Error::Auth) => "auth_failed",
        Err(sftp_read::Error::NotFound) => "not_found",
        Err(_) => "unreachable",
    };
    Ok(Json(json!({"ok": ok, "detail": detail})).into_response())
}

/// `DELETE /v1/spaces/box-key`: destroys the seed; members can no longer read or contribute until
/// a new key is verified. The app also removes the `authorized_keys` line.
pub async fn disable(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    sqlx::query("DELETE FROM space_box_keys WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?;
    spaces.pool.drop_account(&auth.account_id).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaces_dir() {
        assert!(valid_spaces_dir("spaces"));
        assert!(valid_spaces_dir("tdrive/spaces"));
        assert!(!valid_spaces_dir(""));
        assert!(!valid_spaces_dir("shares"));
        assert!(!valid_spaces_dir("../spaces"));
        assert!(!valid_spaces_dir("x/myspaces"));
    }
}
