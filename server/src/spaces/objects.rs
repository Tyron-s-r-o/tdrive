// SPDX-License-Identifier: AGPL-3.0-or-later
//! Album objects: members read ciphertext from `spaces/<id>/` (and
//! contributions from `spaces/inbox/<id>/`) on the owner's box, and write contributions to
//! `spaces/inbox/<id>/`. Every box path comes from [`super::paths`].
//!
//! Every request checks the caller's membership (a removed member is refused on its next request,
//! and a read that finished after a removal is not sent), the album object-name grammar
//! (`tcore_space::names`), per-member concurrency and rate limits, and for writes the owner's
//! contribution limit (reserved in the database before the bytes go to the box, so parallel
//! uploads cannot overrun it) and that the name is new (members never overwrite anything). One
//! response is at most [`MAX_OBJECT`] bytes (larger segments are read in ranges); it is streamed
//! from the box as fast as the member takes it, with at most 1 MiB in memory.

use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt as _;
use futures_util::stream::FuturesOrdered;
use tcore_space::names;
use tokio::sync::OwnedSemaphorePermit;

use super::{MAX_OBJECT, Spaces, boxkey, enabled, id16, membership, paths, read_only};
use crate::AppState;
use crate::api::AuthSession;
use crate::error::{ApiError, ApiResult};
use crate::gateway::sftp as gw;
use crate::ratelimit::rate_key;
use crate::sending::hold;
use crate::shares::public::{RangeReq, parse_range};
use crate::shares::sftp_read::{self, ConnUse, FileHandle, READ_CHUNK, READ_DEPTH};

fn unavailable() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable").with_retry_after(30)
}

fn not_enabled() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "album_storage_not_enabled")
        .with_detail("the album owner's app has not connected the album folder yet")
}

/// `GET /v1/spaces/{space}/o/{*name}` (with an optional single `Range`).
pub async fn read(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((space, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (shares, spaces) = enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    if m.closed && !m.is_owner {
        return Err(ApiError::not_found());
    }
    if !names::is_readable(&name) {
        return Err(ApiError::not_found());
    }
    spaces
        .reads
        .check(&rate_key("space-read", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let slot = slot(&spaces, &auth).await?;
    let key = match boxkey::load(&state, &shares, &m.owner).await? {
        Some(k) if k.verified_at.is_some() => k,
        _ => return Err(not_enabled()),
    };
    let path =
        paths::read_path(&key.read.shares_dir, &space, &name).ok_or_else(ApiError::not_found)?;
    let conn = spaces.pool.get(&m.owner, &key.read).await.map_err(|_| unavailable())?;
    let size = match paths::checked_read(&conn, &path).await {
        Ok(size) => size,
        Err(paths::ReadError::NotFound) => return Err(ApiError::not_found()),
        Err(paths::ReadError::Box(_)) => return Err(unavailable()),
    };
    let path = path.file;
    let ranges: Vec<&str> = headers.get_all(RANGE).iter().filter_map(|v| v.to_str().ok()).collect();
    let (status, start, end) = match parse_range(&ranges, size) {
        RangeReq::Full => (StatusCode::OK, 0, size),
        RangeReq::Part(a, b) => (StatusCode::PARTIAL_CONTENT, a, b + 1),
        RangeReq::Unsatisfiable => {
            return Err(ApiError::new(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable"));
        }
    };
    // Library segments are up to 256 MiB: larger objects are read in ranges.
    if end - start > MAX_OBJECT {
        return Err(ApiError::new(StatusCode::RANGE_NOT_SATISFIABLE, "range_too_large")
            .with("size", serde_json::json!(size)));
    }
    let file = match conn.open_read(&path).await {
        Ok(f) => f,
        Err(sftp_read::Error::NotFound) => return Err(ApiError::not_found()),
        Err(_) => return Err(unavailable()),
    };
    let mut object = ObjectStream {
        conn,
        file: Some(file),
        next: start,
        end,
        reads: FuturesOrdered::new(),
        gap: None,
        state: state.clone(),
        space,
        account: auth.account_id,
        checked: Instant::now(),
    };
    let memory = usize::try_from(end - start).unwrap_or(usize::MAX).min(IN_FLIGHT) + SENDING;
    let reserved =
        state.responses.reserve(auth.account_id, memory).await.ok_or_else(unavailable)?;
    // The first MiB (a thumbnail or a small photo: everything) before the answer: a box that
    // fails is a 503, not a broken response.
    let mut first = Vec::new();
    while first.len() < IN_FLIGHT {
        match object.chunk().await {
            Some(Ok(data)) => first.extend_from_slice(&data),
            Some(Err(_)) => return Err(unavailable()),
            None => break,
        }
    }
    // Revocation is immediate: nothing read for a member removed meanwhile is sent.
    membership(&state, &space, &auth.account_id).await?;
    object.checked = Instant::now();
    let first = futures_util::stream::iter([Ok(Bytes::from(first))]);
    let rest = futures_util::stream::unfold(object, |mut o| async move {
        let item = o.checked_chunk().await?;
        Some((item, o))
    });
    let body = hold(Body::from_stream(first.chain(rest)), (slot, reserved));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(end - start));
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{}", end - 1, size))
    {
        h.insert(CONTENT_RANGE, v);
    }
    Ok(response)
}

/// A slot for one object request of the account, held until its body has been sent.
async fn slot(spaces: &Spaces, auth: &AuthSession) -> ApiResult<OwnedSemaphorePermit> {
    spaces
        .slots
        .acquire(auth.account_id, 1, crate::sending::WAIT)
        .await
        .ok_or_else(|| ApiError::rate_limited(1))
}

/// Bytes requested from the box ahead of the client.
const IN_FLIGHT: usize = READ_CHUNK as usize * READ_DEPTH;
/// About what the HTTP connection buffers of a response.
const SENDING: usize = 256 * 1024;
/// A response in progress re-checks the membership at most this often.
const MEMBER_RECHECK: Duration = Duration::from_secs(1);

type Read =
    std::pin::Pin<Box<dyn Future<Output = (u64, u32, Result<Vec<u8>, sftp_read::Error>)> + Send>>;

/// The requested range of one object, read from the box as it is consumed.
struct ObjectStream {
    conn: ConnUse,
    file: Option<FileHandle>,
    next: u64,
    end: u64,
    reads: FuturesOrdered<Read>,
    /// The rest of a read the box answered short: read next.
    gap: Option<(u64, u32)>,
    state: AppState,
    space: [u8; 16],
    account: [u8; 16],
    checked: Instant,
}

impl ObjectStream {
    fn read(&self, file: &FileHandle, at: u64, len: u32) -> Read {
        let (conn, file) = ((*self.conn).clone(), file.clone());
        Box::pin(async move { (at, len, conn.read(&file, at, len).await) })
    }

    /// The next bytes, `None` at the end of the range.
    async fn chunk(&mut self) -> Option<std::io::Result<Bytes>> {
        let file = self.file.clone()?;
        let (at, len, result) = if let Some((at, len)) = self.gap.take() {
            self.read(&file, at, len).await
        } else {
            while self.reads.len() < READ_DEPTH && self.next < self.end {
                let len = u32::try_from((self.end - self.next).min(u64::from(READ_CHUNK)))
                    .unwrap_or(READ_CHUNK);
                let read = self.read(&file, self.next, len);
                self.reads.push_back(read);
                self.next += u64::from(len);
            }
            self.reads.next().await?
        };
        match result {
            Ok(data) if !data.is_empty() => {
                let n = u32::try_from(data.len()).unwrap_or(len);
                if n < len {
                    self.gap = Some((at + u64::from(n), len - n));
                }
                Some(Ok(Bytes::from(data)))
            }
            Ok(_) => Some(Err(self.stop("the object ended early"))),
            Err(e) => {
                crate::metrics::share_sftp_failure(e.code());
                Some(Err(self.stop("storage error")))
            }
        }
    }

    /// As [`Self::chunk`], ending the response when the caller is no longer a member.
    async fn checked_chunk(&mut self) -> Option<std::io::Result<Bytes>> {
        if self.checked.elapsed() >= MEMBER_RECHECK {
            if membership(&self.state, &self.space, &self.account).await.is_err() {
                return self.file.is_some().then(|| Err(self.stop("no longer a member")));
            }
            self.checked = Instant::now();
        }
        self.chunk().await
    }

    /// Closes the file; nothing more is read.
    fn stop(&mut self, why: &'static str) -> std::io::Error {
        self.reads = FuturesOrdered::new();
        if let (Some(file), Ok(rt)) = (self.file.take(), tokio::runtime::Handle::try_current()) {
            let conn = (*self.conn).clone();
            rt.spawn(async move { conn.close(file).await });
        }
        std::io::Error::other(why)
    }
}

impl Drop for ObjectStream {
    fn drop(&mut self) {
        let _ = self.stop("done");
    }
}

async fn release(state: &AppState, space: &[u8; 16], name: &str, size: i64, counted: bool) {
    let _ = sqlx::query("DELETE FROM space_inbox WHERE space_id = ? AND name = ?")
        .bind(&space[..])
        .bind(name)
        .execute(&state.db)
        .await;
    if counted {
        let _ = sqlx::query(
            "UPDATE spaces SET contributed_bytes = max(0, contributed_bytes - ?) WHERE id = ?",
        )
        .bind(size)
        .bind(&space[..])
        .execute(&state.db)
        .await;
    }
}

/// A local temporary file, removed when dropped (on every path out of the handler).
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Streams the request body into `temp`, at most [`MAX_OBJECT`] bytes (never more
/// than one 64 KiB frame of a segment in memory). Returns the size.
async fn spool(body: Body, temp: &TempFile) -> ApiResult<u64> {
    use tokio::io::AsyncWriteExt as _;
    let too_large = || ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "object_too_large");
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp.0)
        .await
        .map_err(|_| ApiError::internal())?;
    let mut stream = body.into_data_stream();
    let mut size: u64 = 0;
    while let Some(chunk) = stream.next().await {
        // A body over the route's limit ends the stream with an error; so does a client that
        // goes away.
        let chunk = chunk.map_err(|_| too_large())?;
        size += chunk.len() as u64;
        if size > MAX_OBJECT {
            return Err(too_large());
        }
        file.write_all(&chunk).await.map_err(|_| ApiError::internal())?;
    }
    file.flush().await.map_err(|_| ApiError::internal())?;
    file.sync_all().await.map_err(|_| ApiError::internal())?;
    if size == 0 {
        return Err(too_large());
    }
    Ok(size)
}

/// On Tyron storage (managed slot) the owner's quota holds for members'
/// contributions too. The slot's usage is measured now and then (`du`); contributions written
/// since the last measurement are added to it. `None` when the owner has no managed slot.
async fn managed_quota_left(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    owner: &[u8; 16],
) -> ApiResult<Option<i64>> {
    let slot: Option<(i64, Option<i64>, Option<i64>, i64)> = sqlx::query_as(
        "SELECT quota_bytes, used_bytes, measured_at, readonly FROM managed_slots \
         WHERE account_id = ? AND state = 'claimed'",
    )
    .bind(&owner[..])
    .fetch_optional(&mut **tx)
    .await?;
    let Some((quota, used, measured, readonly)) = slot else { return Ok(None) };
    if readonly != 0 {
        return Ok(Some(0));
    }
    let (since,): (i64,) = sqlx::query_as(
        "SELECT coalesce(sum(i.size), 0) FROM space_inbox i JOIN spaces s ON s.id = i.space_id \
         WHERE s.owner_id = ? AND i.created_at >= ?",
    )
    .bind(&owner[..])
    .bind(measured.unwrap_or(0))
    .fetch_one(&mut **tx)
    .await?;
    Ok(Some(quota.saturating_sub(used.unwrap_or(0)).saturating_sub(since)))
}

async fn name_taken<'e, E>(db: E, space: &[u8; 16], rel: &str) -> ApiResult<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM space_inbox WHERE space_id = ? AND name = ?")
            .bind(&space[..])
            .bind(rel)
            .fetch_one(db)
            .await?;
    Ok(n > 0)
}

/// `PUT /v1/spaces/{space}/inbox/{name}`: one contributed segment, streamed to a temporary
/// file (at most [`MAX_OBJECT`]), then reserved (name + bytes) and written to the box. Every
/// failure after the reservation releases it. An existing name is `409 object_exists`: a client
/// resuming a large file skips the segments it already uploaded (`GET …/inbox`).
#[allow(clippy::too_many_lines)] // one check after another
pub async fn write(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((space, name)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Response> {
    let (shares, spaces) = enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    if m.closed {
        return Err(ApiError::new(StatusCode::CONFLICT, "space_closed"));
    }
    if m.read_only {
        return Err(read_only());
    }
    let rel = format!("inbox/{name}");
    if !names::is_inbox(&rel) {
        return Err(ApiError::invalid_request("name must be c-<32 hex>.s<k>"));
    }
    spaces
        .writes
        .check(&rate_key("space-write", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let _slot = slot(&spaces, &auth).await?;
    let key = match boxkey::load(&state, &shares, &m.owner).await? {
        Some(k) if k.verified_at.is_some() => k,
        _ => return Err(not_enabled()),
    };
    // A resumed upload of a segment that is already there: 409 before the body is read.
    if name_taken(&state.db, &space, &rel).await? {
        return Err(ApiError::new(StatusCode::CONFLICT, "object_exists"));
    }
    let temp = TempFile(std::env::temp_dir().join(format!(
        "tdrive-space-{}",
        crate::crypto::hex(&crate::crypto::random_bytes::<16>())
    )));
    let size = spool(body, &temp).await?;
    let size = i64::try_from(size).unwrap_or(i64::MAX);
    let counted = !m.is_owner;
    // Reserve the name and the bytes first.
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    // Removal and permission changes take effect at once, also for an upload that was in
    // flight while they happened.
    let now_member: Option<(String,)> = sqlx::query_as(
        "SELECT permission FROM space_members WHERE space_id = ? AND account_id = ? AND removed_at IS NULL",
    )
    .bind(&space[..])
    .bind(&auth.account_id[..])
    .fetch_optional(&mut *tx)
    .await?;
    match now_member {
        None => return Err(ApiError::not_found()),
        Some((p,)) if m.folder && !m.is_owner && p == "read" => return Err(read_only()),
        Some(_) => {}
    }
    // An existing name first (a resuming client learns it before any limit).
    if name_taken(&mut *tx, &space, &rel).await? {
        return Err(ApiError::new(StatusCode::CONFLICT, "object_exists"));
    }
    let (limit, used): (i64, i64) =
        sqlx::query_as("SELECT contribution_limit, contributed_bytes FROM spaces WHERE id = ?")
            .bind(&space[..])
            .fetch_one(&mut *tx)
            .await?;
    if counted
        && key.mode != "own"
        && let Some(left) = managed_quota_left(&mut tx, &m.owner).await?
        && left < size
    {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "owner_storage_full"));
    }
    if counted && used.saturating_add(size) > limit {
        return Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "contribution_limit_reached")
            .with("limit", serde_json::json!(limit))
            .with("used", serde_json::json!(used)));
    }
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO space_inbox (space_id, name, uploader_id, size, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&space[..])
    .bind(&rel)
    .bind(&auth.account_id[..])
    .bind(size)
    .bind(state.now())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "object_exists"));
    }
    if counted {
        sqlx::query("UPDATE spaces SET contributed_bytes = contributed_bytes + ? WHERE id = ?")
            .bind(size)
            .bind(&space[..])
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    let target = write_target(&key);
    let inbox_dir = key.inbox_dir.clone();
    let result = async {
        let conn = gw::connect(&target).await?;
        let r = paths::write_new(&conn, &inbox_dir, &space, &name, &temp.0).await;
        conn.close().await;
        r
    }
    .await;
    drop(temp);
    if let Err(e) = result {
        release(&state, &space, &rel, size, counted).await;
        tracing::info!(acct = %state.acct_tag(&auth.account_id), error = ?e, "album inbox write failed");
        return Err(match e {
            paths::WriteError::Exists => ApiError::new(StatusCode::CONFLICT, "object_exists"),
            _ => unavailable(),
        });
    }
    Ok((StatusCode::CREATED, axum::Json(serde_json::json!({"name": rel, "size": size})))
        .into_response())
}

fn write_target(key: &boxkey::BoxKey) -> gw::Target {
    gw::Target {
        host: key.write_host.clone(),
        port: key.read.port,
        user: key.write_user.clone(),
        inbox: String::new(),
        host_key: key.write_host_key.clone(),
        key: key.key.clone(),
        hash_command: "sha256sum".to_owned(),
        timeout: key.read.read_timeout,
        policy: key.read.policy.clone(),
    }
}

/// Most rows one inbox listing returns (a page; the owner's app deletes and asks again).
const INBOX_PAGE: i64 = 1000;

/// `GET /v1/spaces/{space}/inbox` query.
#[derive(Debug, serde::Deserialize)]
pub struct ListQuery {
    /// Members: names after this one (without the `inbox/` prefix).
    after: Option<String>,
}

/// `GET /v1/spaces/{space}/inbox`: the contributions held in the album's inbox and counted
/// against the members' limit — name, size, uploader, age.
///
/// - The owner gets every contribution. The server cannot tell which of them a log item names
///   (item manifests are encrypted); the owner's device can, and deletes the ones no item names
///   once they are old enough (an upload whose announcement failed, or a member that uploaded
///   without announcing), which releases them from the limit.
/// - A member of a shared folder gets only its own uploads, so it can resume a large
///   file by skipping the segments already there. Never another member's names. Album members:
///   `403 owner_only` as before.
///
/// `?after=<name>` pages by name for members (names after it), `LIMIT` `INBOX_PAGE`. The owner
/// may page the same way through every contribution (`?after=` empty for the first page);
/// without `after` the owner gets the oldest `INBOX_PAGE` as before.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(space): Path<String>,
    axum::extract::Query(q): axum::extract::Query<ListQuery>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    let now = state.now();
    let rows: Vec<(String, Vec<u8>, i64, i64)> = if m.is_owner && q.after.is_some() {
        // The owner pages through everything by name (`?after=` empty for the first page). In
        // a shared folder the members' files stay in the inbox for good, so the oldest
        // thousand alone would hide every later upload from the owner's clean-up.
        let after = match q.after.as_deref() {
            None | Some("") => String::new(),
            Some(a) if names::is_inbox(&format!("inbox/{a}")) => format!("inbox/{a}"),
            Some(_) => return Err(ApiError::invalid_request("after must be c-<32 hex>.s<k>")),
        };
        sqlx::query_as(
            "SELECT name, uploader_id, size, created_at FROM space_inbox \
             WHERE space_id = ? AND name > ? ORDER BY name LIMIT ?",
        )
        .bind(&space[..])
        .bind(after)
        .bind(INBOX_PAGE)
        .fetch_all(&state.db)
        .await?
    } else if m.is_owner {
        sqlx::query_as(
            "SELECT name, uploader_id, size, created_at FROM space_inbox WHERE space_id = ? \
             ORDER BY created_at, name LIMIT ?",
        )
        .bind(&space[..])
        .bind(INBOX_PAGE)
        .fetch_all(&state.db)
        .await?
    } else {
        // Albums: owner only.
        if !m.folder {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
        }
        if m.closed {
            return Err(ApiError::not_found());
        }
        let after = match q.after.as_deref() {
            None => String::new(),
            Some(a) if names::is_inbox(&format!("inbox/{a}")) => format!("inbox/{a}"),
            Some(_) => return Err(ApiError::invalid_request("after must be c-<32 hex>.s<k>")),
        };
        sqlx::query_as(
            "SELECT name, uploader_id, size, created_at FROM space_inbox \
             WHERE space_id = ? AND uploader_id = ? AND name > ? ORDER BY name LIMIT ?",
        )
        .bind(&space[..])
        .bind(&auth.account_id[..])
        .bind(after)
        .bind(INBOX_PAGE)
        .fetch_all(&state.db)
        .await?
    };
    let objects: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(name, uploader, size, created)| {
            serde_json::json!({
                "name": name,
                "uploader_id": crate::crypto::b64(&uploader),
                "size": size,
                "age_secs": now.saturating_sub(created).max(0),
            })
        })
        .collect();
    Ok(axum::Json(serde_json::json!({"objects": objects})).into_response())
}

/// `DELETE /v1/spaces/{space}/inbox/{name}` (owner): removes a contribution (purged or adopted
/// into the owner's library) and releases it from the members' limit.
pub async fn remove(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((space, name)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (shares, _) = enabled(&state)?;
    let space = id16(&space, "space id")?;
    let m = membership(&state, &space, &auth.account_id).await?;
    if !m.is_owner {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "owner_only"));
    }
    let rel = format!("inbox/{name}");
    if !names::is_inbox(&rel) {
        return Err(ApiError::invalid_request("name must be c-<32 hex>.s<k>"));
    }
    let key = match boxkey::load(&state, &shares, &m.owner).await? {
        Some(k) if k.verified_at.is_some() => k,
        _ => return Err(not_enabled()),
    };
    let conn = gw::connect(&write_target(&key)).await.map_err(|_| unavailable())?;
    let r = paths::remove(&conn, &key.inbox_dir, &space, &name).await;
    conn.close().await;
    r.map_err(|_| unavailable())?;
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT size, uploader_id FROM space_inbox WHERE space_id = ? AND name = ?")
            .bind(&space[..])
            .bind(&rel)
            .fetch_optional(&state.db)
            .await?;
    if let Some((size, uploader)) = row {
        release(&state, &space, &rel, size, uploader != auth.account_id).await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}
