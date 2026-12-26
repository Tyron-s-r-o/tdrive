// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared albums between accounts (`docs/format/shared-albums.md`).
//!
//! The server keeps, per album: the signed hash-chained log, the membership the log implies,
//! invites (SHA-256 of the invite token only), pending join requests and the owner's album box
//! key. It checks every appended entry's clear header (chain position, author, owner-only kinds)
//! and its signature with the author's card, applies membership effects at once (a removed member
//! is refused on its next request), streams ciphertext from `spaces/<id>/` on the owner's box to
//! members and writes contributions to `spaces/<id>/inbox/` within the owner's limit. It never
//! sees an album key: bodies, item keys and contents stay opaque.
//!
//! Routed with `shares.enabled` (it uses the share configuration: allowed storage hosts and
//! ports, SFTP timeouts). Full devices only: paired TVs and web browsers do not see shared albums
//! in this phase (not in `VIEWER_ROUTES`).
#![allow(clippy::missing_errors_doc)] // handler errors are the responses listed in the shared album protocol
#![allow(clippy::type_complexity)] // sqlx row tuples

pub mod api;
pub mod boxkey;
pub mod managed;
pub mod objects;
pub mod paths;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::{get, post, put};
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::error::{ApiError, ApiResult};
use crate::ratelimit::TokenBuckets;
use crate::sending::Keyed;
use crate::shares::{Shares, sftp_read};

/// AAD label of the album box key's sealed seed.
pub const BOX_AAD_LABEL: &[u8] = b"tdrive-server/space-box/v1";
/// Albums one account may own.
pub const MAX_OWNED: i64 = 200;
/// Albums one account may be a member of (owned included).
pub const MAX_MEMBERSHIPS: i64 = 500;
/// Log entries per album.
pub const MAX_ENTRIES: i64 = 1_000_000;
/// Largest object a member may read or write in one request (a content segment). Large files of
/// shared folders are many such segments (≤ 8 MiB + overhead each), uploaded and resumed one by
/// one.
pub const MAX_OBJECT: u64 = 16 * 1024 * 1024;
/// Open invites per album.
pub const MAX_INVITES: i64 = 50;
/// Pending join requests per album.
pub const MAX_JOINS: i64 = 50;
/// Longest invite validity (7 days).
pub const MAX_INVITE_SECS: i64 = 7 * 86_400;
/// How far a client's clock may run ahead of the server's when it sets an invite's expiry: the
/// client asks for "now + 7 days" by its own clock, so a clock a few seconds fast must not fail.
pub const INVITE_CLOCK_SKEW_SECS: i64 = 5 * 60;
/// Largest log entry a member other than the owner may append (manifests and captions are a few
/// KiB; a 4 GiB video of 8 MiB segments needs ~80 KiB).
pub const MAX_MEMBER_ENTRY: usize = 128 * 1024;
/// Log bytes one album may hold.
pub const MAX_ALBUM_LOG_BYTES: i64 = 512 * 1024 * 1024;
/// Log bytes one member (not the owner) may write to one album.
pub const MAX_MEMBER_LOG_BYTES: i64 = 64 * 1024 * 1024;

/// In-memory state of the feature.
#[derive(Debug)]
pub struct Spaces {
    /// SFTP connections to owners' boxes (album box keys), keyed by owner.
    pub pool: sftp_read::Pool,
    /// Log appends per account.
    pub appends: TokenBuckets,
    /// Object reads per member.
    pub reads: TokenBuckets,
    /// Inbox writes per member.
    pub writes: TokenBuckets,
    /// Join attempts per account.
    pub joins: TokenBuckets,
    /// Box key enable / verify per account.
    pub box_key: TokenBuckets,
    /// Concurrent object requests per member.
    pub slots: Keyed,
    /// Concurrent log pages per member.
    pub log_slots: Keyed,
}

impl Spaces {
    /// Builds the state from the share configuration.
    #[must_use]
    pub fn new(shares: &Shares) -> Self {
        Self {
            pool: sftp_read::Pool::new(&shares.config),
            appends: TokenBuckets::per("space_appends", 600.0, Duration::from_secs(60)),
            reads: TokenBuckets::per("space_reads", 1200.0, Duration::from_secs(60)),
            writes: TokenBuckets::per("space_writes", 600.0, Duration::from_secs(60)),
            joins: TokenBuckets::per("space_joins", 10.0, Duration::from_secs(3600)),
            box_key: TokenBuckets::per("space_box_key", 10.0, Duration::from_secs(3600)),
            slots: Keyed::new(OBJECT_SLOTS),
            log_slots: Keyed::new(LOG_SLOTS),
        }
    }
}

/// Object requests in progress per account, until the body has been sent.
pub const OBJECT_SLOTS: usize = 12;
/// Log pages in progress per account, until the body has been sent.
pub const LOG_SLOTS: usize = 12;

/// The feature, or `404` when shares are off.
pub fn enabled(state: &AppState) -> ApiResult<(Arc<Shares>, Arc<Spaces>)> {
    match (&state.shares, &state.spaces) {
        (Some(sh), Some(sp)) => Ok((sh.clone(), sp.clone())),
        _ => Err(ApiError::not_found()),
    }
}

/// Routes under `/v1` (merged only when the feature is on).
pub fn routes(state: &AppState) -> Router<AppState> {
    if state.spaces.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/spaces/box-key", get(boxkey::get).post(boxkey::enable).delete(boxkey::disable))
        .route("/spaces/box-key/verify", post(boxkey::verify))
        .route("/spaces/box-key/managed", post(managed::start))
        .route("/spaces", get(api::list).post(api::create))
        .route("/spaces/join", post(api::join))
        .route("/spaces/joins", get(api::all_joins))
        .route("/spaces/{space}", axum::routing::patch(api::patch).delete(api::delete))
        .route("/spaces/{space}/log", get(api::log).post(api::append))
        .route("/spaces/{space}/head", put(api::put_head))
        .route("/spaces/{space}/members", get(api::members))
        .route("/spaces/{space}/invites", get(api::invites).post(api::create_invite))
        .route("/spaces/{space}/invites/{invite}", axum::routing::delete(api::delete_invite))
        .route("/spaces/{space}/joins", get(api::joins))
        .route("/spaces/{space}/joins/{account}", axum::routing::delete(api::reject_join))
        .route("/spaces/{space}/o/{*name}", get(objects::read))
        .route("/spaces/{space}/inbox", get(objects::list))
        .route("/spaces/{space}/inbox/{name}", put(objects::write).delete(objects::remove))
}

/// Parses a 16-byte id from base64url.
pub(crate) fn id16(text: &str, what: &'static str) -> ApiResult<[u8; 16]> {
    crate::crypto::unb64(text)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request(what))
}

/// The caller's membership: `(owner_id, role, active)`; `404` for anything else, so a non-member
/// learns nothing about the album.
pub(crate) async fn membership(
    state: &AppState,
    space: &[u8; 16],
    account: &[u8; 16],
) -> ApiResult<Membership> {
    let row: Option<(Vec<u8>, String, Option<i64>, Option<i64>, String, String)> = sqlx::query_as(
        "SELECT s.owner_id, m.role, m.removed_at, s.closed_at, s.kind, m.permission FROM spaces s \
         JOIN space_members m ON m.space_id = s.id AND m.account_id = ? WHERE s.id = ?",
    )
    .bind(&account[..])
    .bind(&space[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((owner, role, removed, closed, kind, permission)) = row else {
        return Err(ApiError::not_found());
    };
    if removed.is_some() {
        return Err(ApiError::not_found());
    }
    let owner: [u8; 16] = owner.try_into().map_err(|_| ApiError::internal())?;
    let is_owner = role == "owner";
    let folder = kind == "folder";
    Ok(Membership {
        owner,
        is_owner,
        closed: closed.is_some(),
        folder,
        read_only: folder && !is_owner && permission == "read",
    })
}

/// An active membership.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one row
pub(crate) struct Membership {
    pub owner: [u8; 16],
    pub is_owner: bool,
    pub closed: bool,
    /// The space is a shared folder, not an album.
    pub folder: bool,
    /// A folder member with permission `read` (never the owner, never in an album).
    pub read_only: bool,
}

/// `403 read_only`: a read-only member of a shared folder tried to write.
pub(crate) fn read_only() -> ApiError {
    ApiError::new(axum::http::StatusCode::FORBIDDEN, "read_only")
        .with_detail("the folder's owner gave you read-only access")
}

/// Inside the account-deletion transaction: nothing beyond the cascade (an owner's albums go with
/// it; a member's rows go with it). Kept as the hook for later cleanup.
#[allow(clippy::unused_async)]
pub async fn on_account_delete(
    _tx: &mut Transaction<'static, Sqlite>,
    _account: &[u8; 16],
) -> Result<(), sqlx::Error> {
    Ok(())
}

/// After an account was deleted: close its box connections.
pub async fn after_account_deleted(state: &AppState, account: &[u8; 16]) {
    if let Some(spaces) = &state.spaces {
        spaces.pool.drop_account(account).await;
    }
}
