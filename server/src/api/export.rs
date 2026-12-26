// SPDX-License-Identifier: AGPL-3.0-or-later
//! `GET /v1/account/export`: everything the server holds for the account, as one streamed JSON
//! document (data portability).
//!
//! Ciphertext stays ciphertext: the server cannot decrypt the op log, the key bundle, the
//! storage connection or device names, and the export does not try. Left out on purpose are
//! verifiers and server-side secrets that are useless to the user and only widen what a lost
//! export file exposes: the OPAQUE record, the recovery-key hash, token and ticket hashes,
//! e-mail code hashes and the gateway's SSH private key (encrypted under a server key). Push
//! tokens are included (they are the devices' own data). The op log can be large (up to
//! the per-account quota), so it is streamed page by page with bounded memory.

use std::fmt::Write as _;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::AuthSession;
use crate::AppState;
use crate::crypto::{b64, uuid_string};
use crate::error::{ApiError, ApiResult};
use crate::ratelimit::rate_key;

/// Version of the export document.
pub const EXPORT_VERSION: i64 = 1;

type AccountRow = (String, i64, String, i64, i64, i64, i64, i64, i64, i64);
type BundleRow = (i64, i64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, i64);
type DeviceRow = (Vec<u8>, String, String, Option<Vec<u8>>, i64, i64);
type SessionRow = (Vec<u8>, String, i64, i64, i64);
type PushRow = (Vec<u8>, String, Vec<u8>, String, String, String, i64, Option<i64>);
type UploadTokenRow = (Vec<u8>, String, i64, i64, i64, i64, i64);
type SnapshotRow = (i64, Vec<u8>, Vec<u8>, i64);
type GatewayRow = (String, i64, String, String, String, String, i64, Option<i64>);
type UploadRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    String,
    Option<Vec<u8>>,
    Option<i64>,
    i64,
    i64,
    Option<Vec<u8>>,
    i64,
    i64,
    i64,
);
type BlobRow = (Vec<u8>, i64, String, i64, Vec<u8>, Option<i64>);
type MemberRow = (Vec<u8>, String, i64, Option<i64>, i64, Vec<u8>, String);
type OwnedRow = (Vec<u8>, i64, i64, i64, i64, Option<i64>, i64, String);

/// Everything except the op log, read in one transaction.
#[allow(clippy::too_many_lines)] // one query per table, kept together on purpose
async fn header_document(
    state: &AppState,
    account: &[u8; 16],
) -> Result<(Value, i64, i64), sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let a: AccountRow = sqlx::query_as(
        "SELECT email, email_verified_at, status, opaque_suite, op_head_seq, op_compacted_through, op_bytes, \
         created_at, updated_at, 0 FROM accounts WHERE id = ?",
    )
    .bind(&account[..])
    .fetch_one(&mut *tx)
    .await?;
    let kb: BundleRow = sqlx::query_as(
        "SELECT version, format, wrapped_master_key_ct, recovery_wrapped_master_ct, public_key, \
         wrapped_private_key_ct, updated_at FROM key_bundles WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_one(&mut *tx)
    .await?;
    let storage: Option<(i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT version, blob_ct, updated_at FROM storage_connections WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&mut *tx)
    .await?;
    let devices: Vec<DeviceRow> = sqlx::query_as(
        "SELECT id, platform, client_version, display_name_ct, created_at, last_seen_day FROM devices \
         WHERE account_id = ? ORDER BY created_at, id",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let sessions: Vec<SessionRow> = sqlx::query_as(
        "SELECT device_id, kind, created_at, last_used_day, expires_at FROM sessions WHERE account_id = ? \
         ORDER BY created_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let push: Vec<PushRow> = sqlx::query_as(
        "SELECT device_id, kind, token, environment, topic, routing_hint, registered_at, last_push_at FROM push_tokens \
         WHERE account_id = ? ORDER BY registered_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let upload_tokens: Vec<UploadTokenRow> = sqlx::query_as(
        "SELECT device_id, mode, max_bytes, single_use, uses, created_at, expires_at FROM upload_tokens \
         WHERE account_id = ? ORDER BY created_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let snapshots: Vec<SnapshotRow> = sqlx::query_as(
        "SELECT seq, device_id, locator_ct, created_at FROM snapshots WHERE account_id = ? ORDER BY seq",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let gateway: Option<GatewayRow> = sqlx::query_as(
        "SELECT host, port, username, inbox_path, host_key_fingerprint, ssh_public_key, created_at, verified_at \
         FROM gateway_credentials WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&mut *tx)
    .await?;
    let uploads: Vec<UploadRow> = sqlx::query_as(
        "SELECT id, device_id, mode, state, target_name, client_meta_ct, declared_length, durable_offset, stored_bytes, \
         sha256, created_at, updated_at, expires_at FROM gateway_uploads WHERE account_id = ? ORDER BY created_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let blobs: Vec<BlobRow> = sqlx::query_as(
        "SELECT b.upload_id, b.ord, b.name, b.size, b.sha256, b.stored_at FROM gateway_upload_blobs b \
         JOIN gateway_uploads u ON u.id = b.upload_id WHERE u.account_id = ? ORDER BY b.upload_id, b.ord",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    // Share links: the reader settings without the seed, the share rows
    // without the access hash.
    let share_links = crate::shares::api::export_rows(state, account).await?;
    let shared_albums = shared_album_rows(state, account).await?;

    let head = a.4;
    let doc = json!({
        "share_links": share_links,
        "shared_albums": shared_albums,
        "format": "tdrive-server-export",
        "version": EXPORT_VERSION,
        "exported_at": state.now(),
        "server": {"instance_id": state.instance.instance_id, "server_version": env!("CARGO_PKG_VERSION")},
        "account": {
            "account_id": uuid_string(account), "email": a.0, "email_verified_at": a.1, "status": a.2,
            "opaque_suite": a.3, "created_at": a.7, "updated_at": a.8,
            "usage": {"op_bytes": a.6},
        },
        "key_bundle": {
            "version": kb.0, "format": kb.1, "wrapped_master_key": b64(&kb.2),
            "recovery_wrapped_master_key": b64(&kb.3), "public_key": b64(&kb.4),
            "wrapped_private_key": (!crate::api::normalize_wrapped_private_key(kb.5.clone()).is_empty()).then(|| b64(&kb.5)),
            "updated_at": kb.6,
        },
        "storage_connection": storage.map(|(v, blob, at)| json!({"version": v, "blob": b64(&blob), "updated_at": at})),
        "devices": devices.iter().map(|(id, p, v, name, at, day)| json!({
            "device_id": uuid_string(id), "platform": p, "client_version": v,
            "display_name_ct": name.as_deref().map(b64), "created_at": at, "last_seen_day": day,
        })).collect::<Vec<_>>(),
        "sessions": sessions.iter().map(|(d, kind, at, day, exp)| json!({
            "device_id": uuid_string(d), "kind": kind, "created_at": at, "last_used_day": day, "expires_at": exp,
        })).collect::<Vec<_>>(),
        "push_tokens": push.iter().map(|(d, kind, token, env, topic, hint, at, last)| json!({
            "device_id": uuid_string(d), "kind": kind, "token": String::from_utf8_lossy(token),
            "environment": env, "topic": topic, "routing_hint": hint, "registered_at": at, "last_push_at": last,
        })).collect::<Vec<_>>(),
        "upload_tokens": upload_tokens.iter().map(|(d, mode, max, single, uses, at, exp)| json!({
            "device_id": uuid_string(d), "mode": mode, "max_bytes": max, "single_use": *single != 0,
            "uses": uses, "created_at": at, "expires_at": exp,
        })).collect::<Vec<_>>(),
        "snapshots": snapshots.iter().map(|(seq, d, loc, at)| json!({
            "seq": seq, "device_id": uuid_string(d), "locator": b64(loc), "created_at": at,
        })).collect::<Vec<_>>(),
        "gateway": gateway.map(|g| json!({
            "host": g.0, "port": g.1, "username": g.2, "inbox_path": g.3, "host_key_fingerprint": g.4,
            "ssh_public_key": g.5, "created_at": g.6, "verified_at": g.7,
        })),
        "gateway_uploads": uploads.iter().map(|u| json!({
            "upload_id": uuid_string(&u.0), "device_id": uuid_string(&u.1), "mode": u.2, "state": u.3,
            "target_name": u.4, "client_meta_ct": u.5.as_deref().map(b64), "declared_length": u.6,
            "received_bytes": u.7, "stored_bytes": u.8, "sha256": u.9.as_deref().map(crate::crypto::hex),
            "created_at": u.10, "updated_at": u.11, "expires_at": u.12,
            "blobs": blobs.iter().filter(|b| b.0 == u.0).map(|b| json!({
                "name": format!("{}{}", u.4, b.2), "size": b.3, "sha256": crate::crypto::hex(&b.4), "stored_at": b.5,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    });
    Ok((doc, head, a.5))
}

/// Shared albums as they concern the account: its memberships (former ones
/// with the time they ended), the albums it owns with their open invites (no token hash) and
/// the number of requests waiting, its own join requests, a summary of the log entries it
/// signed per album (count, bytes, first and last time: the entries themselves are album data,
/// read through the album's log while a member), and the contributions it uploaded.
async fn shared_album_rows(state: &AppState, account: &[u8; 16]) -> Result<Value, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let memberships: Vec<MemberRow> = sqlx::query_as(
        "SELECT space_id, role, joined_at, removed_at, log_bytes, card, permission FROM space_members \
         WHERE account_id = ? ORDER BY joined_at, space_id",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let owned: Vec<OwnedRow> = sqlx::query_as(
        "SELECT id, head_seq, contribution_limit, contributed_bytes, log_bytes, closed_at, created_at, \
         kind FROM spaces WHERE owner_id = ? ORDER BY created_at, id",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let invites: Vec<(Vec<u8>, Vec<u8>, i64, i64)> = sqlx::query_as(
        "SELECT i.space_id, i.id, i.created_at, i.expires_at FROM space_invites i \
         JOIN spaces s ON s.id = i.space_id WHERE s.owner_id = ? ORDER BY i.created_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let waiting: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT j.space_id, count(*) FROM space_joins j JOIN spaces s ON s.id = j.space_id \
         WHERE s.owner_id = ? GROUP BY j.space_id",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let joins: Vec<(Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT space_id, invite_id, created_at FROM space_joins WHERE account_id = ? ORDER BY created_at",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let entries: Vec<(Vec<u8>, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT space_id, count(*), coalesce(sum(length(entry)), 0), min(created_at), max(created_at) \
         FROM space_log WHERE author_id = ? GROUP BY space_id ORDER BY space_id",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    let inbox: Vec<(Vec<u8>, String, i64, i64)> = sqlx::query_as(
        "SELECT space_id, name, size, created_at FROM space_inbox WHERE uploader_id = ? \
         ORDER BY created_at, space_id, name",
    )
    .bind(&account[..])
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({
        "memberships": memberships.iter().map(|(s, role, joined, removed, bytes, card, perm)| json!({
            "space_id": b64(s), "role": role, "joined_at": joined, "removed_at": removed,
            "log_bytes": bytes, "card": b64(card), "permission": perm,
        })).collect::<Vec<_>>(),
        "owned": owned.iter().map(|(s, head, limit, used, bytes, closed, at, kind)| json!({
            "space_id": b64(s), "kind": kind, "head_seq": head, "contribution_limit": limit,
            "contributed_bytes": used, "log_bytes": bytes, "closed_at": closed, "created_at": at,
            "invites": invites.iter().filter(|i| i.0 == *s).map(|i| json!({
                "invite_id": b64(&i.1), "created_at": i.2, "expires_at": i.3,
            })).collect::<Vec<_>>(),
            "join_requests_waiting": waiting.iter().find(|w| w.0 == *s).map_or(0, |w| w.1),
        })).collect::<Vec<_>>(),
        "join_requests": joins.iter().map(|(s, invite, at)| json!({
            "space_id": b64(s), "invite_id": b64(invite), "created_at": at,
        })).collect::<Vec<_>>(),
        "log_entries": entries.iter().map(|(s, n, bytes, first, last)| json!({
            "space_id": b64(s), "count": n, "bytes": bytes, "first_at": first, "last_at": last,
        })).collect::<Vec<_>>(),
        "contributions": inbox.iter().map(|(s, name, size, at)| json!({
            "space_id": b64(s), "name": name, "size": size, "created_at": at,
        })).collect::<Vec<_>>(),
    }))
}

/// `GET /v1/account/export`: a streamed `application/json` document. Rate-limited per account
/// (`limits.export_per_account_per_hour`).
pub async fn export(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    state
        .limiters
        .export
        .check(&rate_key("export", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let account = auth.account_id;
    let (doc, head, compacted) = header_document(&state, &account).await?;
    // The document is an object; the op log goes in as its last member, streamed.
    let mut text = doc.to_string();
    if !text.ends_with('}') {
        return Err(ApiError::internal());
    }
    text.pop();
    let _ =
        write!(text, ",\"op_log\":{{\"head\":{head},\"compacted_through\":{compacted},\"ops\":[");

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let page_bytes = state.config.limits.op_page_max_bytes;
    let task_state = state.clone();
    state.tasks.spawn(async move {
        if tx.send(Ok(Bytes::from(text))).await.is_err() {
            return;
        }
        let mut after = 0i64;
        let mut first = true;
        loop {
            let page =
                match crate::oplog::fetch_page(&task_state.db, &account, after, 1000, page_bytes)
                    .await
                {
                    Ok(p) => p,
                    Err(err) => {
                        tracing::error!(error = %err, "export: reading the op log failed");
                        let _ = tx.send(Err(std::io::Error::other("export aborted"))).await;
                        return;
                    }
                };
            let mut chunk = String::new();
            let mut done = page.ops.is_empty();
            for op in &page.ops {
                if op.seq > head {
                    done = true;
                    break;
                }
                if !first {
                    chunk.push(',');
                }
                first = false;
                chunk.push_str(&serde_json::to_string(op).unwrap_or_default());
                after = op.seq;
            }
            if after >= head {
                done = true;
            }
            if !chunk.is_empty() && tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                return;
            }
            if done {
                break;
            }
        }
        let _ = tx.send(Ok(Bytes::from_static(b"]}}"))).await;
    });
    let stream =
        futures_util::stream::unfold(
            rx,
            |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
        );
    let mut response = Body::from_stream(stream).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"tdrive-server-export.json\""),
    );
    tracing::info!(acct = %state.acct_tag(&account), "account export started");
    Ok(response)
}
