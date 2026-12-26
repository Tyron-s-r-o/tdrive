// SPDX-License-Identifier: AGPL-3.0-or-later
//! Account, key bundle, password change, recovery-key update and the storage connection.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::auth::{check_reauth_binding, consume_ticket, find_ticket};
use super::{
    ApiJson, AuthSession, after_devices_removed, b64_field, delete_devices, load_key_bundle,
    load_storage_connection,
};
use crate::AppState;
use crate::crypto::{b64, uuid_string};
use crate::error::{ApiError, ApiResult};
use crate::opaque::{self, SUITE_ID};
use crate::realtime::{Event, close};

fn version_conflict(current: i64) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "version_conflict").with("version", current)
}

/// `GET /v1/account`.
pub async fn get_account(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let (email, created_at, op_bytes): (String, i64, i64) =
        sqlx::query_as("SELECT email, created_at, op_bytes FROM accounts WHERE id = ?")
            .bind(&auth.account_id[..])
            .fetch_one(&state.db)
            .await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM key_bundles WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&state.db)
        .await?;
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&state.db)
        .await?;
    let l = &state.config.limits;
    Ok(Json(json!({
        "account_id": uuid_string(&auth.account_id),
        "email": email,
        "created_at": created_at,
        "key_bundle_version": version,
        "usage": {"op_bytes": op_bytes, "devices": devices},
        "limits": {
            "op_log_max_bytes": l.op_log_max_bytes_per_account,
            "devices": l.devices_per_account,
            "op_payload_max_bytes": l.op_payload_max_bytes,
            "op_batch_max_ops": l.op_batch_max_ops,
        },
    }))
    .into_response())
}

/// `GET /v1/account/key-bundle`.
pub async fn get_key_bundle(
    State(state): State<AppState>,
    auth: AuthSession,
) -> ApiResult<Response> {
    Ok(Json(load_key_bundle(&state.db, &auth.account_id).await?).into_response())
}

/// `password/register` body.
#[derive(Debug, Deserialize)]
pub struct PasswordRegisterBody {
    reauth_ticket: String,
    registration_request: String,
}

/// `POST /v1/account/password/register`.
pub async fn password_register(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<PasswordRegisterBody>,
) -> ApiResult<Response> {
    let ticket = find_ticket(&state.db, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    let request = b64_field("registration_request", &body.registration_request, 1024)?;
    let response = opaque::registration_response(&state.secrets.opaque, &request, &auth.account_id)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "opaque_error"))?;
    Ok(Json(json!({"registration_response": b64(&response)})).into_response())
}

/// `password/complete` body.
#[derive(Debug, Deserialize)]
pub struct PasswordCompleteBody {
    reauth_ticket: String,
    registration_record: String,
    wrapped_master_key: String,
    expected_key_bundle_version: i64,
    #[serde(default)]
    revoke_other_sessions: bool,
}

/// `POST /v1/account/password/complete`: replaces the OPAQUE record and the wrapped master key
/// in one transaction and bumps the key-bundle version. The calling session stays valid; with
/// `revoke_other_sessions` every other device is signed out.
pub async fn password_complete(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<PasswordCompleteBody>,
) -> ApiResult<Response> {
    let max = state.config.limits.key_material_max_bytes;
    let mk = b64_field("wrapped_master_key", &body.wrapped_master_key, max)?;
    let upload = b64_field("registration_record", &body.registration_record, 1024)?;
    let record = opaque::registration_record(&upload)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "opaque_error"))?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    let current: i64 = sqlx::query_scalar("SELECT version FROM key_bundles WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&mut *tx)
        .await?;
    if current != body.expected_key_bundle_version {
        return Err(version_conflict(current));
    }
    sqlx::query(
        "UPDATE accounts SET opaque_record = ?, opaque_suite = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&record)
    .bind(SUITE_ID)
    .bind(now)
    .bind(&auth.account_id[..])
    .execute(&mut *tx)
    .await?;
    let version = current + 1;
    sqlx::query("UPDATE key_bundles SET wrapped_master_key_ct = ?, version = ?, updated_at = ? WHERE account_id = ?")
        .bind(&mk)
        .bind(version)
        .bind(now)
        .bind(&auth.account_id[..])
        .execute(&mut *tx)
        .await?;
    let mut revoked = Vec::new();
    if body.revoke_other_sessions {
        revoked = delete_devices(&mut tx, &auth.account_id, Some(&auth.device_id)).await?;
        crate::web::delete_account_passkeys(&mut tx, &auth.account_id).await?;
    }
    tx.commit().await?;
    after_devices_removed(&state, &auth.account_id, &revoked, close::SESSION_REVOKED);
    if body.revoke_other_sessions {
        state.pairing.revoke_account(&auth.account_id); // pending pairing links
    }
    state.hub.publish_event(&auth.account_id, Event::KeyBundleChanged(version));
    tracing::info!(acct = %state.acct_tag(&auth.account_id), revoked = revoked.len(), "password changed");
    Ok(Json(json!({"key_bundle_version": version})).into_response())
}

/// `PUT /v1/account/recovery` body.
#[derive(Debug, Deserialize)]
pub struct RecoveryUpdateBody {
    reauth_ticket: String,
    recovery_wrapped_master_key: String,
    recovery_auth_hash: String,
    expected_key_bundle_version: i64,
}

/// `PUT /v1/account/recovery`: a new recovery phrase.
pub async fn put_recovery(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<RecoveryUpdateBody>,
) -> ApiResult<Response> {
    let max = state.config.limits.key_material_max_bytes;
    let rmk = b64_field("recovery_wrapped_master_key", &body.recovery_wrapped_master_key, max)?;
    let rah = b64_field("recovery_auth_hash", &body.recovery_auth_hash, 32)?;
    if rah.len() != 32 {
        return Err(ApiError::invalid_request("recovery_auth_hash must be 32 bytes"));
    }
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    let current: i64 = sqlx::query_scalar("SELECT version FROM key_bundles WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&mut *tx)
        .await?;
    if current != body.expected_key_bundle_version {
        return Err(version_conflict(current));
    }
    let version = current + 1;
    sqlx::query(
        "UPDATE key_bundles SET recovery_wrapped_master_ct = ?, recovery_auth_hash = ?, version = ?, updated_at = ? \
         WHERE account_id = ?",
    )
    .bind(&rmk)
    .bind(&rah)
    .bind(version)
    .bind(state.now())
    .bind(&auth.account_id[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state.hub.publish_event(&auth.account_id, Event::KeyBundleChanged(version));
    Ok(Json(json!({"key_bundle_version": version})).into_response())
}

/// `GET /v1/storage-connection`.
pub async fn get_storage(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    match load_storage_connection(&state.db, &auth.account_id).await? {
        Some(sc) => Ok(Json(sc).into_response()),
        None => Err(ApiError::not_found()),
    }
}

/// `PUT /v1/storage-connection` body.
#[derive(Debug, Deserialize)]
pub struct StoragePutBody {
    expected_version: i64,
    blob: String,
}

/// `PUT /v1/storage-connection`: optimistic concurrency, `expected_version = 0` creates.
pub async fn put_storage(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<StoragePutBody>,
) -> ApiResult<Response> {
    let blob = b64_field("blob", &body.blob, state.config.limits.storage_connection_max_bytes)?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let current: i64 =
        sqlx::query_scalar("SELECT version FROM storage_connections WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(0);
    if current != body.expected_version {
        return Err(version_conflict(current));
    }
    let version = current + 1;
    sqlx::query(
        "INSERT INTO storage_connections (account_id, version, blob_ct, updated_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT (account_id) DO UPDATE SET version = excluded.version, blob_ct = excluded.blob_ct, \
         updated_at = excluded.updated_at",
    )
    .bind(&auth.account_id[..])
    .bind(version)
    .bind(&blob)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state.hub.publish_event(&auth.account_id, Event::StorageConnectionChanged(version));
    Ok(Json(json!({"version": version})).into_response())
}

/// `GET /v1/session`: the calling session (its sliding expiry included) and its device's
/// `role`.
pub async fn get_session(auth: AuthSession) -> ApiResult<Response> {
    Ok(Json(json!({
        "account_id": uuid_string(&auth.account_id),
        "device_id": uuid_string(&auth.device_id),
        "expires_at": auth.expires_at,
        "role": auth.role.as_str(),
    }))
    .into_response())
}

/// `DELETE /v1/account` body.
#[derive(Debug, Deserialize)]
pub struct DeleteAccountBody {
    reauth_ticket: String,
}

/// `DELETE /v1/account`: immediate, irreversible hard delete after a
/// fresh re-authentication bound to this session.
///
/// One `BEGIN IMMEDIATE` transaction removes the account row — every table that holds account
/// data references it with `ON DELETE CASCADE` (key bundle, storage connection, devices,
/// sessions, push tokens, upload tokens, op log, snapshots, gateway credentials, uploads and
/// their blobs) — plus the rows without a foreign key: tickets (by account id) and e-mail
/// challenges (by account id or address). After the commit the in-memory state goes: sockets
/// (closed with `4403`), push schedule, gateway uploads in RAM (sealed file keys dropped),
/// their temp files and SFTP connections. The user's own Storage Box is not touched; Tyron
/// storage (a managed slot) is marked for removal in the same transaction, and the managed-storage
/// job then deletes its data and sub-account in the background (`managed::remove_slot`).
pub async fn delete_account(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<DeleteAccountBody>,
) -> ApiResult<StatusCode> {
    let account = auth.account_id;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    let email: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_one(&mut *tx)
        .await?;
    let devices: Vec<Vec<u8>> = sqlx::query_scalar("SELECT id FROM devices WHERE account_id = ?")
        .bind(&account[..])
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM auth_tickets WHERE account_id = ?")
        .bind(&account[..])
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM email_challenges WHERE account_id = ? OR email = ?")
        .bind(&account[..])
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    // Share links: ids become tombstones, reports about them go.
    crate::shares::on_account_delete(&mut tx, &account).await?;
    crate::spaces::on_account_delete(&mut tx, &account).await?;
    // Tyron storage: queued for removal before the account row goes (the slot then no longer
    // names the account, but remembers which folder to delete).
    let slot = crate::managed::mark_account_slot(&mut tx, &account, state.now()).await?;
    let deleted = sqlx::query("DELETE FROM accounts WHERE id = ?")
        .bind(&account[..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted != 1 {
        return Err(ApiError::internal());
    }
    tx.commit().await?;
    state.pairing.revoke_account(&account); // pending pairing links
    if let Some(slot) = slot {
        tracing::info!(slot = %crate::crypto::uuid_string(&slot), "account deleted: Tyron storage queued for removal");
        if let Some(m) = &state.managed {
            m.kick_removals();
        }
    }

    let devices: Vec<[u8; 16]> =
        devices.iter().filter_map(|d| <[u8; 16]>::try_from(d.as_slice()).ok()).collect();
    state.hub.close_account(&account, close::DEVICE_REMOVED);
    for d in &devices {
        state.hub.forget_device(d);
    }
    state.push.account_deleted(account);
    if let Some(gateway) = &state.gateway {
        gateway.purge_account(&state.db, account).await;
    }
    crate::shares::after_account_deleted(&state, &account).await;
    crate::spaces::after_account_deleted(&state, &account).await;
    crate::web::after_account_deleted(&state, &account).await;
    crate::db::scrub_after_delete(&state.db).await;
    state.mail.enqueue(crate::mail::OutgoingMail {
        subject: "Your tDrive account was deleted".to_owned(),
        // Backups the operator took earlier still hold the old rows until they are rotated
        // ("everything was deleted" was not true of backups).
        body: if slot.is_some() {
            "Your tDrive account and everything this server stored for it were deleted from its database \
             at your request. Your Tyron storage (its encrypted files and the sub-account) is being deleted \
             as well, usually within minutes. Copies in the operator's earlier backups disappear when those \
             backups expire. If this was not you, your password was compromised: the deleted data was \
             encrypted."
        } else {
            "Your tDrive account and everything this server stored for it were deleted from its database \
             at your request. Copies in the operator's earlier backups disappear when those backups expire. \
             Files on your own storage were not touched; the app can remove them separately. If this was \
             not you, your password was compromised: the data on your storage is still encrypted."
        }
        .to_owned(),
        to: email,
        kind: crate::mail::MailKind::AccountDeleted,
    });
    crate::metrics::account_deleted();
    tracing::info!(acct = %state.acct_tag(&account), "account deleted");
    Ok(StatusCode::NO_CONTENT)
}
