// SPDX-License-Identifier: AGPL-3.0-or-later
//! Album, log, membership and invite endpoints.

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest as _;
use tcore_space::body::{MemberBody, Perm, PermBody, SpaceKind};
use tcore_space::entry::{Entry, Kind, SignedHead};
use tcore_space::identity::IdentityCard;

use super::{
    INVITE_CLOCK_SKEW_SECS, MAX_ALBUM_LOG_BYTES, MAX_ENTRIES, MAX_INVITE_SECS, MAX_INVITES,
    MAX_JOINS, MAX_MEMBER_ENTRY, MAX_MEMBER_LOG_BYTES, MAX_MEMBERSHIPS, MAX_OWNED, enabled, id16,
    membership, read_only,
};
use crate::AppState;
use crate::api::{ApiJson, AuthSession};
use crate::crypto::{b64, unb64};
use crate::error::{ApiError, ApiResult};
use crate::ratelimit::rate_key;
use crate::sending::hold;

fn entry_from(text: &str) -> ApiResult<(Entry, Vec<u8>)> {
    let bytes = unb64(text).ok_or_else(|| ApiError::invalid_request("entry must be base64url"))?;
    let entry = Entry::decode(&bytes)
        .map_err(|_| ApiError::invalid_request("entry is not a shared-album log entry"))?;
    Ok((entry, bytes))
}

/// Raw entry bytes in one log page (base64 in JSON adds a third).
const LOG_PAGE_BYTES: usize = 24 * 1024 * 1024;

fn bad_entry(what: &'static str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_entry").with_detail(what)
}

/// `POST /v1/spaces` body.
#[derive(Debug, Deserialize)]
pub struct CreateBody {
    entry: String,
}

/// `POST /v1/spaces`: registers a new album with its genesis entry (signed by the caller, whose
/// card it carries).
pub async fn create(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    spaces
        .appends
        .check(&rate_key("space-append", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let (entry, bytes) = entry_from(&body.entry)?;
    let h = entry.header;
    if h.kind != Kind::Genesis
        || h.seq != 0
        || h.prev_hash != [0; 32]
        || h.key_version != 0
        || h.author != auth.account_id
        || h.subject != auth.account_id
        || h.device != auth.device_id
    {
        return Err(bad_entry("genesis header"));
    }
    let member: MemberBody =
        serde_json::from_slice(&entry.body).map_err(|_| bad_entry("genesis body"))?;
    let card = IdentityCard::decode(&member.card).map_err(|_| bad_entry("card"))?;
    if card.account != auth.account_id {
        return Err(bad_entry("card of another account"));
    }
    entry.verify(&card.ed25519).map_err(|_| bad_entry("signature"))?;
    // The kind is fixed by the genesis body (absent = an album). A genesis carries no
    // member permission (the owner always edits).
    if member.perm.is_some() {
        return Err(bad_entry("genesis body"));
    }
    let kind = kind_text(member.space_kind.unwrap_or_default());
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let (owned,): (i64,) = sqlx::query_as("SELECT count(*) FROM spaces WHERE owner_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&mut *tx)
        .await?;
    if owned >= MAX_OWNED {
        return Err(ApiError::new(StatusCode::CONFLICT, "too_many_spaces"));
    }
    let hash = entry.hash();
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO spaces (id, owner_id, head_seq, head_hash, created_at, kind) VALUES (?, ?, 0, ?, ?, ?)",
    )
    .bind(&h.space[..])
    .bind(&auth.account_id[..])
    .bind(&hash[..])
    .bind(now)
    .bind(kind)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "space_exists"));
    }
    sqlx::query(
        "INSERT INTO space_members (space_id, account_id, card, role, joined_at) VALUES (?, ?, ?, 'owner', ?)",
    )
    .bind(&h.space[..])
    .bind(&auth.account_id[..])
    .bind(&card.encode()[..])
    .bind(now)
    .execute(&mut *tx)
    .await?;
    insert_entry(&mut tx, &entry, &bytes, now).await?;
    tx.commit().await?;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), kind, "shared space created");
    Ok((
        StatusCode::CREATED,
        Json(json!({"space_id": b64(&h.space), "seq": 0, "hash": b64(&hash), "kind": kind})),
    )
        .into_response())
}

const fn kind_text(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Album => "album",
        SpaceKind::Folder => "folder",
    }
}

const fn perm_text(perm: Perm) -> &'static str {
    match perm {
        Perm::Read => "read",
        Perm::Edit => "edit",
    }
}

async fn insert_entry(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    entry: &Entry,
    bytes: &[u8],
    now: i64,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO space_log (space_id, seq, author_id, kind, entry, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&entry.header.space[..])
    .bind(i64::try_from(entry.header.seq).map_err(|_| bad_entry("seq"))?)
    .bind(&entry.header.author[..])
    .bind(i64::from(entry.header.kind as u8))
    .bind(bytes)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    let len = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    sqlx::query("UPDATE spaces SET log_bytes = log_bytes + ? WHERE id = ?")
        .bind(len)
        .bind(&entry.header.space[..])
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE space_members SET log_bytes = log_bytes + ? WHERE space_id = ? AND account_id = ?",
    )
    .bind(len)
    .bind(&entry.header.space[..])
    .bind(&entry.header.author[..])
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// `GET /v1/spaces`: the caller's albums (owned and joined) and its pending join requests.
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let rows: Vec<(Vec<u8>, Vec<u8>, String, i64, Option<i64>, i64, i64, String, String)> = sqlx::query_as(
        "SELECT s.id, s.owner_id, m.role, s.head_seq, s.closed_at, s.contribution_limit, s.contributed_bytes, \
         s.kind, m.permission FROM space_members m JOIN spaces s ON s.id = m.space_id \
         WHERE m.account_id = ? AND m.removed_at IS NULL ORDER BY s.created_at",
    )
    .bind(&auth.account_id[..])
    .fetch_all(&state.db)
    .await?;
    let spaces: Vec<Value> = rows
        .into_iter()
        .map(|(id, owner, role, head, closed, limit, used, kind, permission)| {
            json!({"space_id": b64(&id), "owner_id": b64(&owner), "role": role, "head_seq": head,
                   "closed": closed.is_some(), "contribution_limit": limit, "contributed_bytes": used,
                   "kind": kind, "permission": permission})
        })
        .collect();
    let pending: Vec<(Vec<u8>,)> =
        sqlx::query_as("SELECT space_id FROM space_joins WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_all(&state.db)
            .await?;
    let pending: Vec<String> = pending.into_iter().map(|(id,)| b64(&id)).collect();
    Ok(Json(json!({"spaces": spaces, "pending": pending})).into_response())
}

/// `GET /v1/spaces/{space}/log` query.
#[derive(Debug, Deserialize)]
pub struct LogQuery {
    /// Entries with `seq > after` (none: from genesis).
    after: Option<i64>,
}

/// `GET /v1/spaces/{space}/log?after=N`: up to 500 entries, the head and the owner's signed head.
/// Active members only; a removed member gets `404` from the moment of removal.
pub async fn log(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    let space = id16(&space, "space id")?;
    membership(&state, &space, &auth.account_id).await?;
    let after = q.after.unwrap_or(-1);
    let slot = spaces
        .log_slots
        .acquire(auth.account_id, 1, crate::sending::WAIT)
        .await
        .ok_or_else(|| ApiError::rate_limited(1))?;
    // One read transaction: the entries, the head and the signed head come from the same
    // snapshot, so an append between the queries cannot show a signed head ahead of the entries
    // (members treat that as withheld entries and stop the album). Only the entries' sizes are
    // read here: entries never change, so their bytes are read in batches while the page is sent.
    let mut tx = state.db.begin().await?;
    // The running size stops the page at LOG_PAGE_BYTES (the first entry always comes).
    let entries: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT seq, size FROM (SELECT seq, length(entry) AS size, sum(length(entry)) OVER (ORDER BY seq) AS run, \
         row_number() OVER (ORDER BY seq) AS n FROM space_log WHERE space_id = ? AND seq > ? \
         ORDER BY seq LIMIT 500) WHERE n = 1 OR run <= ? ORDER BY seq",
    )
    .bind(&space[..])
    .bind(after)
    .bind(i64::try_from(LOG_PAGE_BYTES).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await?;
    let (head_seq, head_hash, signed): (i64, Vec<u8>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT head_seq, head_hash, signed_head FROM spaces WHERE id = ?")
            .bind(&space[..])
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let size = |n: i64| usize::try_from(n).unwrap_or(0);
    // Two batches at a time: one being sent, the next one being encoded.
    let largest = entries.iter().map(|(_, n)| size(*n)).max().unwrap_or(0);
    let total: usize = entries.iter().map(|(_, n)| size(*n)).sum();
    let memory = (largest.max(LOG_BATCH_BYTES) * 4).min(total * 2) + 64 * 1024;
    let reserved = state
        .responses
        .reserve(auth.account_id, memory)
        .await
        .ok_or_else(|| ApiError::unavailable(5))?;
    let head = json!({
        "head_seq": head_seq, "head_hash": b64(&head_hash), "signed_head": signed.map(|s| b64(&s)),
    })
    .to_string();
    // {"entries":["…","…"],"head_seq":…}
    let tail = format!("],{}", &head[1..]);
    let encoded: usize = entries.iter().map(|(_, n)| (size(*n) * 4).div_ceil(3) + 2).sum();
    let length = LOG_PAGE_START.len() + encoded + entries.len().saturating_sub(1) + tail.len();
    let page = LogPage { db: state.db.clone(), space, entries: entries.into(), first: true };
    let start = futures_util::stream::iter([Ok(Bytes::from_static(LOG_PAGE_START.as_bytes()))]);
    let middle = futures_util::stream::unfold(page, |mut p| async move {
        let item = p.next_batch().await?;
        Some((item, p))
    });
    let end = futures_util::stream::iter([Ok(Bytes::from(tail))]);
    let body = Body::from_stream(start.chain(middle).chain(end));
    let mut response = Response::new(hold(body, (slot, reserved)));
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(length));
    Ok(response)
}

/// Raw entry bytes read with one query while a log page is sent (at least one entry).
const LOG_BATCH_BYTES: usize = 256 * 1024;

const LOG_PAGE_START: &str = "{\"entries\":[";

/// The entries of one log page, read as they are sent.
struct LogPage {
    db: sqlx::SqlitePool,
    space: [u8; 16],
    /// `seq` and size of the entries still to be sent.
    entries: std::collections::VecDeque<(i64, i64)>,
    first: bool,
}

impl LogPage {
    /// The next entries as JSON strings, with a comma before each but the page's first. The page
    /// breaks off when the space was deleted meanwhile.
    async fn next_batch(&mut self) -> Option<std::io::Result<Bytes>> {
        let (from, mut bytes) = self.entries.pop_front()?;
        let (mut to, mut count) = (from, 1);
        let most = i64::try_from(LOG_BATCH_BYTES).unwrap_or(i64::MAX);
        while let Some((seq, size)) = self.entries.pop_front_if(|(_, size)| bytes + *size <= most) {
            (to, bytes, count) = (seq, bytes + size, count + 1);
        }
        let batch: Result<Vec<Vec<u8>>, _> = sqlx::query_scalar(
            "SELECT entry FROM space_log WHERE space_id = ? AND seq BETWEEN ? AND ? ORDER BY seq",
        )
        .bind(&self.space[..])
        .bind(from)
        .bind(to)
        .fetch_all(&self.db)
        .await;
        let Some(batch) = batch.ok().filter(|b| b.len() == count) else {
            self.entries.clear();
            return Some(Err(std::io::Error::other("the entries are gone")));
        };
        let mut out =
            String::with_capacity(usize::try_from(bytes).unwrap_or(0) * 4 / 3 + 8 * count);
        for entry in batch {
            if !std::mem::take(&mut self.first) {
                out.push(',');
            }
            out.push('"');
            out.push_str(&b64(&entry));
            out.push('"');
        }
        Some(Ok(Bytes::from(out)))
    }
}

/// `POST /v1/spaces/{space}/log` body.
#[derive(Debug, Deserialize)]
pub struct AppendBody {
    entry: String,
}

/// `POST /v1/spaces/{space}/log`: appends one entry if it continues the head (compare-and-swap on
/// `seq` and `prev_hash`, else `409 log_conflict`), its author is the caller and an active member,
/// owner-only kinds come from the owner and the signature verifies with the author's card.
/// Membership kinds take effect in the same transaction.
#[allow(clippy::too_many_lines)] // one check after another
pub async fn append(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    ApiJson(body): ApiJson<AppendBody>,
) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    let space = id16(&space, "space id")?;
    spaces
        .appends
        .check(&rate_key("space-append", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let (entry, bytes) = entry_from(&body.entry)?;
    let h = entry.header;
    if h.space != space || h.author != auth.account_id || h.device != auth.device_id {
        return Err(bad_entry("header names another album, author or device"));
    }
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let row: Option<(Vec<u8>, i64, Vec<u8>, Option<i64>, String)> = sqlx::query_as(
        "SELECT owner_id, head_seq, head_hash, closed_at, kind FROM spaces WHERE id = ?",
    )
    .bind(&space[..])
    .fetch_optional(&mut *tx)
    .await?;
    let Some((owner, head_seq, head_hash, closed, kind)) = row else {
        return Err(ApiError::not_found());
    };
    let folder = kind == "folder";
    let card: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT card, permission FROM space_members WHERE space_id = ? AND account_id = ? AND removed_at IS NULL",
    )
    .bind(&space[..])
    .bind(&auth.account_id[..])
    .fetch_optional(&mut *tx)
    .await?;
    let Some((card, permission)) = card else { return Err(ApiError::not_found()) };
    let is_owner = owner[..] == auth.account_id[..];
    if closed.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "space_closed"));
    }
    if h.seq != u64::try_from(head_seq + 1).unwrap_or(0) || h.prev_hash[..] != head_hash[..] {
        return Err(ApiError::new(StatusCode::CONFLICT, "log_conflict")
            .with("head_seq", json!(head_seq))
            .with("head_hash", json!(b64(&head_hash))));
    }
    if head_seq + 1 >= MAX_ENTRIES {
        return Err(ApiError::new(StatusCode::CONFLICT, "space_full"));
    }
    if h.kind == Kind::Genesis || (h.kind.owner_only() && !is_owner) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
    }
    // A read-only folder member may not add, edit or trash items. The verifier
    // ignores such entries anyway; the server refuses them so they never reach the log.
    if folder
        && !is_owner
        && permission == "read"
        && matches!(h.kind, Kind::AddItem | Kind::EditItem | Kind::TrashItem)
    {
        return Err(read_only());
    }
    if !h.kind.membership() && h.subject != [0; 16] {
        return Err(bad_entry("subject"));
    }
    // Byte budgets: members' entries are small (manifests, captions), the album and
    // each member have a ceiling of stored log bytes.
    let (album_bytes,): (i64,) = sqlx::query_as("SELECT log_bytes FROM spaces WHERE id = ?")
        .bind(&space[..])
        .fetch_one(&mut *tx)
        .await?;
    let (member_bytes,): (i64,) =
        sqlx::query_as("SELECT log_bytes FROM space_members WHERE space_id = ? AND account_id = ?")
            .bind(&space[..])
            .bind(&auth.account_id[..])
            .fetch_one(&mut *tx)
            .await?;
    let len = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    if !is_owner && bytes.len() > MAX_MEMBER_ENTRY {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "entry_too_large"));
    }
    if album_bytes.saturating_add(len) > MAX_ALBUM_LOG_BYTES
        || (!is_owner && member_bytes.saturating_add(len) > MAX_MEMBER_LOG_BYTES)
    {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "log_quota_reached"));
    }
    let card = IdentityCard::decode(&card).map_err(|_| ApiError::internal())?;
    entry.verify(&card.ed25519).map_err(|_| bad_entry("signature"))?;
    let mut removed: Option<[u8; 16]> = None;
    match h.kind {
        Kind::AddMember => {
            let member: MemberBody =
                serde_json::from_slice(&entry.body).map_err(|_| bad_entry("member body"))?;
            // The kind is the genesis's alone; a permission only in folders (albums: everyone
            // edits, and a verifier would refuse anything else).
            if member.space_kind.is_some() || (!folder && member.perm.is_some()) {
                return Err(bad_entry("member body"));
            }
            let perm = perm_text(member.perm.unwrap_or_default());
            // Only a join request made with an invite that is still valid (not revoked or
            // expired): the owner's Allow comes after the request, never before.
            let join: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT j.card FROM space_joins j JOIN space_invites i ON i.id = j.invite_id \
                 AND i.space_id = j.space_id WHERE j.space_id = ? AND j.account_id = ? AND i.expires_at > ?",
            )
            .bind(&space[..])
            .bind(&h.subject[..])
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
            // Only an account that asked to join, with exactly the card it sent.
            match join {
                Some((c,)) if c == member.card => {}
                _ => return Err(bad_entry("no join request with this card")),
            }
            // Every device refuses an add of an active member ("already a member"); in the chain
            // it would stop the album.
            let (active,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM space_members WHERE space_id = ? AND account_id = ? AND removed_at IS NULL",
            )
            .bind(&space[..])
            .bind(&h.subject[..])
            .fetch_one(&mut *tx)
            .await?;
            if active > 0 {
                return Err(bad_entry("already a member"));
            }
            let (members,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM space_members WHERE space_id = ? AND removed_at IS NULL",
            )
            .bind(&space[..])
            .fetch_one(&mut *tx)
            .await?;
            let (theirs,): (i64,) = sqlx::query_as(
                "SELECT count(*) FROM space_members WHERE account_id = ? AND removed_at IS NULL",
            )
            .bind(&h.subject[..])
            .fetch_one(&mut *tx)
            .await?;
            if members >= i64::try_from(tcore_space::state::MAX_MEMBERS).unwrap_or(i64::MAX)
                || theirs >= MAX_MEMBERSHIPS
            {
                return Err(ApiError::new(StatusCode::CONFLICT, "too_many_members"));
            }
            sqlx::query(
                "INSERT INTO space_members (space_id, account_id, card, role, joined_at, permission) VALUES (?, ?, ?, 'member', ?, ?) \
                 ON CONFLICT (space_id, account_id) DO UPDATE SET card = excluded.card, joined_at = excluded.joined_at, \
                 removed_at = NULL, permission = excluded.permission",
            )
            .bind(&space[..])
            .bind(&h.subject[..])
            .bind(&member.card)
            .bind(now)
            .bind(perm)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM space_joins WHERE space_id = ? AND account_id = ?")
                .bind(&space[..])
                .bind(&h.subject[..])
                .execute(&mut *tx)
                .await?;
        }
        Kind::RemoveMember | Kind::Leave => {
            if h.kind == Kind::Leave && (h.subject != auth.account_id || is_owner) {
                return Err(bad_entry("leave"));
            }
            if h.subject[..] == owner[..] {
                return Err(bad_entry("the owner cannot be removed"));
            }
            let n = sqlx::query(
                "UPDATE space_members SET removed_at = ? WHERE space_id = ? AND account_id = ? AND removed_at IS NULL",
            )
            .bind(now)
            .bind(&space[..])
            .bind(&h.subject[..])
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                // A member whose account was deleted has no row any more (the cascade), but the
                // log still lists it: the owner must be able to remove it.
                let (rows,): (i64,) = sqlx::query_as(
                    "SELECT count(*) FROM space_members WHERE space_id = ? AND account_id = ?",
                )
                .bind(&space[..])
                .bind(&h.subject[..])
                .fetch_one(&mut *tx)
                .await?;
                let (account,): (i64,) =
                    sqlx::query_as("SELECT count(*) FROM accounts WHERE id = ?")
                        .bind(&h.subject[..])
                        .fetch_one(&mut *tx)
                        .await?;
                if h.kind == Kind::Leave || rows > 0 || account > 0 {
                    return Err(bad_entry("subject is not a member"));
                }
            }
            removed = Some(h.subject);
        }
        Kind::SetPermission => {
            // Owner only (checked above), folders only, about an active member
            // other than the owner. Takes effect at once: the member's next write is checked
            // against the new permission.
            if !folder {
                return Err(bad_entry("permissions exist only in shared folders"));
            }
            let body: PermBody =
                serde_json::from_slice(&entry.body).map_err(|_| bad_entry("permission body"))?;
            if h.subject[..] == owner[..] {
                return Err(bad_entry("the owner's permission cannot change"));
            }
            let n = sqlx::query(
                "UPDATE space_members SET permission = ? WHERE space_id = ? AND account_id = ? \
                 AND removed_at IS NULL AND role = 'member'",
            )
            .bind(perm_text(body.perm))
            .bind(&space[..])
            .bind(&h.subject[..])
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                return Err(bad_entry("subject is not a member"));
            }
        }
        Kind::Close => {
            sqlx::query("UPDATE spaces SET closed_at = ? WHERE id = ?")
                .bind(now)
                .bind(&space[..])
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM space_invites WHERE space_id = ?")
                .bind(&space[..])
                .execute(&mut *tx)
                .await?;
        }
        _ => {}
    }
    insert_entry(&mut tx, &entry, &bytes, now).await?;
    let hash = entry.hash();
    sqlx::query("UPDATE spaces SET head_seq = ?, head_hash = ? WHERE id = ?")
        .bind(head_seq + 1)
        .bind(&hash[..])
        .bind(&space[..])
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    notify_members(&state, &space, &auth.account_id).await;
    if let Some(account) = removed {
        tracing::info!(acct = %state.acct_tag(&auth.account_id), member = %state.acct_tag(&account),
            "shared album member removed");
    }
    Ok(Json(json!({"seq": head_seq + 1, "hash": b64(&hash)})).into_response())
}

/// `PUT /v1/spaces/{space}/head` body.
#[derive(Debug, Deserialize)]
pub struct HeadBody {
    head: String,
}

/// `PUT /v1/spaces/{space}/head`: the owner's signed head; it must name an entry of the log by its
/// chain hash and be newer than the stored one.
pub async fn put_head(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    ApiJson(body): ApiJson<HeadBody>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    if !m.is_owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
    }
    let bytes = unb64(&body.head).ok_or_else(|| ApiError::invalid_request("head"))?;
    let head = SignedHead::decode(&bytes).map_err(|_| ApiError::invalid_request("head"))?;
    let (card,): (Vec<u8>,) =
        sqlx::query_as("SELECT card FROM space_members WHERE space_id = ? AND account_id = ?")
            .bind(&space[..])
            .bind(&auth.account_id[..])
            .fetch_one(&state.db)
            .await?;
    let card = IdentityCard::decode(&card).map_err(|_| ApiError::internal())?;
    if head.space != space || head.verify(&card.ed25519).is_err() {
        return Err(bad_entry("head signature"));
    }
    let entry: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT entry FROM space_log WHERE space_id = ? AND seq = ?")
            .bind(&space[..])
            .bind(i64::try_from(head.seq).unwrap_or(-1))
            .fetch_optional(&state.db)
            .await?;
    let named = entry.and_then(|(e,)| Entry::decode(&e).ok()).map(|e| e.hash());
    if named != Some(head.hash) {
        return Err(bad_entry("head does not name a log entry"));
    }
    let older: Option<(Option<Vec<u8>>,)> =
        sqlx::query_as("SELECT signed_head FROM spaces WHERE id = ?")
            .bind(&space[..])
            .fetch_optional(&state.db)
            .await?;
    if let Some((Some(old),)) = older
        && let Ok(old) = SignedHead::decode(&old)
        && old.issued_ms > head.issued_ms
    {
        return Err(ApiError::new(StatusCode::CONFLICT, "stale_head"));
    }
    sqlx::query("UPDATE spaces SET signed_head = ? WHERE id = ?")
        .bind(&bytes)
        .bind(&space[..])
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /v1/spaces/{space}/members`: active members with their cards and e-mail addresses (shown
/// to the other members).
pub async fn members(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    let rows: Vec<(Vec<u8>, String, Vec<u8>, String, i64, String)> = sqlx::query_as(
        "SELECT m.account_id, a.email, m.card, m.role, m.joined_at, m.permission FROM space_members m \
         JOIN accounts a ON a.id = m.account_id WHERE m.space_id = ? AND m.removed_at IS NULL ORDER BY m.joined_at",
    )
    .bind(&space[..])
    .fetch_all(&state.db)
    .await?;
    let members: Vec<Value> = rows
        .into_iter()
        .map(|(id, email, card, role, joined, permission)| {
            json!({"account_id": b64(&id), "email": email, "card": b64(&card), "role": role,
                   "joined_at": joined, "permission": permission})
        })
        .collect();
    Ok(Json(json!({"members": members, "kind": if m.folder { "folder" } else { "album" }}))
        .into_response())
}

/// `POST /v1/spaces/{space}/invites` body.
#[derive(Debug, Deserialize)]
pub struct InviteBody {
    invite_id: String,
    token_hash: String,
    expires_at: i64,
    /// The invite secret sealed by the owner's device under a key derived from the account's
    /// master key (opaque here): any of the owner's devices can then check joins.
    #[serde(default)]
    sealed_secret: Option<String>,
}

async fn owner_of(state: &AppState, space: &str, auth: &AuthSession) -> ApiResult<[u8; 16]> {
    let space = id16(space, "space id")?;
    let m = membership(state, &space, &auth.account_id).await?;
    if !m.is_owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
    }
    if m.closed {
        return Err(ApiError::new(StatusCode::CONFLICT, "space_closed"));
    }
    Ok(space)
}

/// `POST /v1/spaces/{space}/invites` (owner): registers an invite by the hash of its token.
pub async fn create_invite(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    ApiJson(body): ApiJson<InviteBody>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    let invite = id16(&body.invite_id, "invite_id")?;
    let hash = unb64(&body.token_hash)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request("token_hash must be 32 bytes"))?;
    let now = state.now();
    if body.expires_at <= now || body.expires_at > now + MAX_INVITE_SECS + INVITE_CLOCK_SKEW_SECS {
        return Err(ApiError::invalid_request("expires_at must be within 7 days"));
    }
    let sealed = match &body.sealed_secret {
        Some(t) => Some(
            unb64(t)
                .filter(|b| (40..=128).contains(&b.len()))
                .ok_or_else(|| ApiError::invalid_request("sealed_secret"))?,
        ),
        None => None,
    };
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    sqlx::query("DELETE FROM space_invites WHERE space_id = ? AND expires_at <= ?")
        .bind(&space[..])
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM space_invites WHERE space_id = ?")
        .bind(&space[..])
        .fetch_one(&mut *tx)
        .await?;
    if n >= MAX_INVITES {
        return Err(ApiError::new(StatusCode::CONFLICT, "too_many_invites"));
    }
    sqlx::query(
        "INSERT INTO space_invites (id, space_id, token_hash, expires_at, created_at, sealed_secret) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&invite[..])
    .bind(&space[..])
    .bind(&hash[..])
    .bind(body.expires_at)
    .bind(now)
    .bind(sealed)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::new(StatusCode::CONFLICT, "invite_exists"))?;
    tx.commit().await?;
    Ok(StatusCode::CREATED.into_response())
}

/// `DELETE /v1/spaces/{space}/invites/{invite}` (owner).
pub async fn delete_invite(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((space, invite)): Path<(String, String)>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    let invite = id16(&invite, "invite id")?;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    sqlx::query("DELETE FROM space_invites WHERE id = ? AND space_id = ?")
        .bind(&invite[..])
        .bind(&space[..])
        .execute(&mut *tx)
        .await?;
    // Requests made with a revoked link are gone with it.
    sqlx::query("DELETE FROM space_joins WHERE invite_id = ? AND space_id = ?")
        .bind(&invite[..])
        .bind(&space[..])
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /v1/spaces/{space}/invites` (owner): open invites (no secret, no token), each with its
/// pending requests.
pub async fn invites(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    let rows: Vec<(Vec<u8>, i64, i64, i64)> = sqlx::query_as(
        "SELECT i.id, i.expires_at, i.created_at, \
         (SELECT count(*) FROM space_joins j WHERE j.invite_id = i.id AND j.space_id = i.space_id) \
         FROM space_invites i WHERE i.space_id = ? AND i.expires_at > ? ORDER BY i.created_at",
    )
    .bind(&space[..])
    .bind(state.now())
    .fetch_all(&state.db)
    .await?;
    let invites: Vec<Value> = rows
        .into_iter()
        .map(|(id, exp, at, pending)| {
            json!({"invite_id": b64(&id), "expires_at": exp, "created_at": at, "pending": pending})
        })
        .collect();
    Ok(Json(json!({"invites": invites})).into_response())
}

/// `POST /v1/spaces/join` body.
#[derive(Debug, Deserialize)]
pub struct JoinBody {
    space_id: String,
    token: String,
    card: String,
    mac: String,
}

/// `POST /v1/spaces/join`: a join request with an invite token. The server checks only the token's
/// hash and that the card is the caller's own (self-signed); the owner's device checks the MAC with
/// the invite secret before it adds anyone. Every failure is the same `404`.
pub async fn join(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<JoinBody>,
) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    spaces
        .joins
        .check(&rate_key("space-join", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let space = id16(&body.space_id, "space_id")?;
    let token = unb64(&body.token).filter(|t| t.len() == 32).ok_or_else(ApiError::not_found)?;
    let card = unb64(&body.card).ok_or_else(|| ApiError::invalid_request("card"))?;
    let mac = unb64(&body.mac)
        .filter(|m| m.len() == 32)
        .ok_or_else(|| ApiError::invalid_request("mac"))?;
    let parsed = IdentityCard::decode(&card).map_err(|_| ApiError::invalid_request("card"))?;
    if parsed.account != auth.account_id {
        return Err(ApiError::invalid_request("card of another account"));
    }
    let hash: [u8; 32] = sha2::Sha256::digest(&token).into();
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let invite: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT i.id, s.owner_id FROM space_invites i JOIN spaces s ON s.id = i.space_id \
         WHERE i.token_hash = ? AND i.space_id = ? AND i.expires_at > ? AND s.closed_at IS NULL",
    )
    .bind(&hash[..])
    .bind(&space[..])
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((invite, owner)) = invite else { return Err(ApiError::not_found()) };
    if owner[..] == auth.account_id[..] {
        return Err(ApiError::new(StatusCode::CONFLICT, "own_space"));
    }
    let (pending,): (i64,) = sqlx::query_as("SELECT count(*) FROM space_joins WHERE space_id = ?")
        .bind(&space[..])
        .fetch_one(&mut *tx)
        .await?;
    if pending >= MAX_JOINS {
        return Err(ApiError::new(StatusCode::CONFLICT, "too_many_join_requests"));
    }
    sqlx::query(
        "INSERT INTO space_joins (space_id, account_id, invite_id, card, mac, created_at) VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT (space_id, account_id) DO UPDATE SET invite_id = excluded.invite_id, card = excluded.card, \
         mac = excluded.mac, created_at = excluded.created_at",
    )
    .bind(&space[..])
    .bind(&auth.account_id[..])
    .bind(&invite)
    .bind(&card)
    .bind(&mac)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    // Every device of the owner learns of it (WebSocket, silent push): one tap on any of them
    // allows or declines. Nothing is granted before that.
    if let Ok(owner) = <[u8; 16]>::try_from(owner.as_slice()) {
        state.hub.publish_event(&owner, crate::realtime::Event::SpaceJoinRequested(space));
        state.push.account_event(owner, "space_join_requested");
    }
    Ok(Json(json!({"owner_id": b64(&owner), "invite_id": b64(&invite)})).into_response())
}

macro_rules! join_rows {
    ($tail:literal) => {
        concat!(
            "SELECT j.space_id, j.account_id, a.email, j.invite_id, j.card, j.mac, j.created_at, \
             i.sealed_secret, i.expires_at FROM space_joins j JOIN accounts a ON a.id = j.account_id \
             JOIN space_invites i ON i.id = j.invite_id AND i.space_id = j.space_id ",
            $tail
        )
    };
}

type JoinRow = (Vec<u8>, Vec<u8>, String, Vec<u8>, Vec<u8>, Vec<u8>, i64, Option<Vec<u8>>, i64);

fn join_json(rows: Vec<JoinRow>) -> Vec<Value> {
    rows.into_iter()
        .map(|(space, id, email, invite, card, mac, at, sealed, expires)| {
            json!({"space_id": b64(&space), "account_id": b64(&id), "email": email,
                   "invite_id": b64(&invite), "card": b64(&card), "mac": b64(&mac),
                   "created_at": at, "sealed_secret": sealed.map(|s| b64(&s)),
                   "invite_expires_at": expires})
        })
        .collect()
}

/// `GET /v1/spaces/{space}/joins` (owner): pending join requests of valid invites, each with the
/// invite's sealed secret (only the owner's devices can open it).
pub async fn joins(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    let rows: Vec<JoinRow> = sqlx::query_as(join_rows!(
        "WHERE j.space_id = ? AND i.expires_at > ? ORDER BY j.created_at"
    ))
    .bind(&space[..])
    .bind(state.now())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({"joins": join_json(rows)})).into_response())
}

/// `GET /v1/spaces/joins`: pending join requests of every album the caller owns (the apps'
/// "wants to join" banner and notification).
pub async fn all_joins(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let rows: Vec<JoinRow> = sqlx::query_as(join_rows!(
        "JOIN spaces s ON s.id = j.space_id WHERE s.owner_id = ? AND s.closed_at IS NULL \
         AND i.expires_at > ? ORDER BY j.created_at LIMIT 200"
    ))
    .bind(&auth.account_id[..])
    .bind(state.now())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({"joins": join_json(rows)})).into_response())
}

/// Tells the album's active members (other than `author`) that the log changed.
async fn notify_members(state: &AppState, space: &[u8; 16], author: &[u8; 16]) {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT account_id FROM space_members WHERE space_id = ? AND removed_at IS NULL",
    )
    .bind(&space[..])
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for (a,) in rows {
        if let Ok(a) = <[u8; 16]>::try_from(a.as_slice())
            && a != *author
        {
            state.hub.publish_event(&a, crate::realtime::Event::SpaceChanged(*space));
        }
    }
    // The author's other devices too (an owner's purge from the phone reaches the Mac).
    state.hub.publish_event(author, crate::realtime::Event::SpaceChanged(*space));
}

/// `DELETE /v1/spaces/{space}/joins/{account}` (owner): refuses a join request.
pub async fn reject_join(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((space, account)): Path<(String, String)>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    let account = id16(&account, "account id")?;
    sqlx::query("DELETE FROM space_joins WHERE space_id = ? AND account_id = ?")
        .bind(&space[..])
        .bind(&account[..])
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `PATCH /v1/spaces/{space}` body.
#[derive(Debug, Deserialize)]
pub struct PatchBody {
    contribution_limit: i64,
}

/// `PATCH /v1/spaces/{space}` (owner): the members' contribution limit in bytes.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = owner_of(&state, &space, &auth).await?;
    if !(0..=(1_i64 << 50)).contains(&body.contribution_limit) {
        return Err(ApiError::invalid_request("contribution_limit"));
    }
    sqlx::query("UPDATE spaces SET contribution_limit = ? WHERE id = ?")
        .bind(body.contribution_limit)
        .bind(&space[..])
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `DELETE /v1/spaces/{space}` (owner): deletes the album and its log for everyone at once.
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    if !m.is_owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
    }
    sqlx::query("DELETE FROM spaces WHERE id = ?").bind(&space[..]).execute(&state.db).await?;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "shared album deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}
