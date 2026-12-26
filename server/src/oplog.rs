// SPDX-License-Identifier: AGPL-3.0-or-later
//! The op log: append with gapless per-account sequence numbers,
//! paging from a cursor, snapshots and compaction. Payloads are opaque ciphertext; the server
//! stores them byte-for-byte with their SHA-256 and returns them unchanged.

use serde::Serialize;
use sqlx::SqlitePool;

use crate::AppState;
use crate::crypto::{b64, sha256, uuid_string};

/// One op as submitted.
#[derive(Debug, Clone)]
pub struct NewOp {
    /// Client-chosen idempotency key.
    pub client_op_id: [u8; 16],
    /// Opaque ciphertext.
    pub payload: Vec<u8>,
}

/// Per-op outcome of a submission.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct OpOutcome {
    /// The op's idempotency key.
    #[serde(serialize_with = "ser_uuid")]
    pub client_op_id: [u8; 16],
    /// The assigned (or, for a retry, previously assigned) sequence number.
    pub seq: i64,
    /// Whether this op was already stored (a retry).
    pub duplicate: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's serialize_with signature
fn ser_uuid<S: serde::Serializer>(id: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&uuid_string(id))
}

/// Why a submission was rejected (nothing was stored).
#[derive(Debug)]
pub enum SubmitError {
    /// A `client_op_id` was reused with a different payload.
    IdempotencyConflict,
    /// `expected_head` did not match; carries the current head.
    HeadMismatch(i64),
    /// The account's retained op-log bytes would exceed the quota.
    QuotaExceeded,
    /// The account does not exist.
    NoAccount,
    /// Database failure.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for SubmitError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

/// Appends a batch, all-or-nothing:
///
/// 1. `BEGIN IMMEDIATE` (single writer);
/// 2. per op, look up `(account, client_op_id)`: same hash → retry (reuse seq), different hash →
///    abort with `idempotency_conflict`;
/// 3. if every op is a retry, return the stored seqs (nothing changes, so `expected_head` is not
///    checked: a retried CAS batch must stay idempotent);
/// 4. otherwise check `expected_head` against the head before assignment, then the quota;
/// 5. assign `head+1, head+2, …` in request order, insert, update head and bytes;
/// 6. commit (`synchronous=FULL`), then publish the new head.
///
/// # Errors
///
/// See [`SubmitError`].
pub async fn submit(
    state: &AppState,
    account: &[u8; 16],
    device: &[u8; 16],
    ops: &[NewOp],
    expected_head: Option<i64>,
) -> Result<(Vec<OpOutcome>, i64), SubmitError> {
    let hashes: Vec<[u8; 32]> = ops.iter().map(|op| sha256(&op.payload)).collect();
    let now = state.now();
    let write_guard = state.op_write_lock.lock().await;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let (head, bytes): (i64, i64) =
        sqlx::query_as("SELECT op_head_seq, op_bytes FROM accounts WHERE id = ?")
            .bind(&account[..])
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(SubmitError::NoAccount)?;

    let mut outcomes = Vec::with_capacity(ops.len());
    let mut fresh = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        let stored: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, payload_hash FROM op_log WHERE account_id = ? AND client_op_id = ?",
        )
        .bind(&account[..])
        .bind(&op.client_op_id[..])
        .fetch_optional(&mut *tx)
        .await?;
        match stored {
            Some((seq, hash)) if hash.as_slice() == hashes[i].as_slice() => {
                outcomes.push(OpOutcome { client_op_id: op.client_op_id, seq, duplicate: true });
            }
            Some(_) => return Err(SubmitError::IdempotencyConflict),
            None => {
                outcomes.push(OpOutcome {
                    client_op_id: op.client_op_id,
                    seq: 0,
                    duplicate: false,
                });
                fresh.push(i);
            }
        }
    }
    if fresh.is_empty() {
        crate::metrics::ops_appended(0, 0, ops.len() as u64);
        return Ok((outcomes, head));
    }
    if let Some(expected) = expected_head
        && expected != head
    {
        return Err(SubmitError::HeadMismatch(head));
    }
    let new_bytes: i64 =
        fresh.iter().map(|&i| i64::try_from(ops[i].payload.len()).unwrap_or(i64::MAX)).sum();
    if bytes.saturating_add(new_bytes) > state.config.limits.op_log_max_bytes_per_account {
        return Err(SubmitError::QuotaExceeded);
    }
    let mut seq = head;
    for &i in &fresh {
        seq += 1;
        sqlx::query(
            "INSERT INTO op_log (account_id, seq, device_id, client_op_id, payload_hash, payload_ct, received_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&account[..])
        .bind(seq)
        .bind(&device[..])
        .bind(&ops[i].client_op_id[..])
        .bind(&hashes[i][..])
        .bind(&ops[i].payload[..])
        .bind(now)
        .execute(&mut *tx)
        .await?;
        outcomes[i].seq = seq;
    }
    sqlx::query(
        "UPDATE accounts SET op_head_seq = ?, op_bytes = op_bytes + ?, updated_at = ? WHERE id = ?",
    )
    .bind(seq)
    .bind(new_bytes)
    .bind(now)
    .bind(&account[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    drop(write_guard);
    crate::metrics::ops_appended(
        fresh.len() as u64,
        u64::try_from(new_bytes).unwrap_or(0),
        (ops.len() - fresh.len()) as u64,
    );
    state.hub.publish_head(account, seq);
    state.push.head_advanced(*account, *device, seq);
    Ok((outcomes, seq))
}

/// One op as returned to clients.
#[derive(Debug, Clone, Serialize)]
pub struct OpOut {
    /// Sequence number.
    pub seq: i64,
    /// Device that submitted it (lower-case UUID).
    pub device_id: String,
    /// Idempotency key (lower-case UUID).
    pub client_op_id: String,
    /// Ciphertext, base64url.
    pub payload: String,
    /// Unix seconds.
    pub received_at: i64,
}

/// A page of ops in ascending order.
#[derive(Debug, Default)]
pub struct Page {
    /// The ops.
    pub ops: Vec<OpOut>,
}

impl Page {
    /// Seq of the last op on the page.
    #[must_use]
    pub fn last_seq(&self) -> Option<i64> {
        self.ops.last().map(|o| o.seq)
    }
}

type OpRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>, i64);

/// Ops with `seq > after`, at most `limit`, stopping before `max_bytes` of payload (always at
/// least one op).
///
/// # Errors
///
/// Database errors.
pub async fn fetch_page<'e, E>(
    executor: E,
    account: &[u8; 16],
    after: i64,
    limit: u32,
    max_bytes: usize,
) -> Result<Page, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    use futures_util::TryStreamExt;
    let mut rows = sqlx::query_as::<_, OpRow>(
        "SELECT seq, device_id, client_op_id, payload_ct, received_at FROM op_log \
         WHERE account_id = ? AND seq > ? ORDER BY seq LIMIT ?",
    )
    .bind(&account[..])
    .bind(after)
    .bind(i64::from(limit))
    .fetch(executor);
    let mut page = Page::default();
    let mut bytes = 0usize;
    while let Some((seq, device_id, client_op_id, payload, received_at)) = rows.try_next().await? {
        // base64 grows by 4/3; count what goes on the wire
        let size = payload.len().div_ceil(3) * 4 + 160;
        if !page.ops.is_empty() && bytes + size > max_bytes {
            break;
        }
        bytes += size;
        page.ops.push(OpOut {
            seq,
            device_id: uuid_string(&device_id),
            client_op_id: uuid_string(&client_op_id),
            payload: b64(&payload),
            received_at,
        });
    }
    Ok(page)
}

/// A registered snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotOut {
    /// Seq the snapshot covers.
    pub seq: i64,
    /// Opaque locator ciphertext, base64url.
    pub locator: String,
    /// Registering device.
    pub device_id: String,
    /// Unix seconds.
    pub created_at: i64,
}

/// The `op_log` object.
#[derive(Debug, Clone, Serialize)]
pub struct Position {
    /// Highest assigned seq.
    pub head: i64,
    /// Ops up to here were compacted away.
    pub compacted_through: i64,
    /// Newest registered snapshot.
    pub latest_snapshot: Option<SnapshotOut>,
}

/// Reads the account's op-log position.
///
/// # Errors
///
/// Database errors; `Ok(None)` if the account does not exist.
pub async fn position(
    conn: &mut sqlx::SqliteConnection,
    account: &[u8; 16],
) -> Result<Option<Position>, sqlx::Error> {
    let Some((head, compacted_through)): Option<(i64, i64)> =
        sqlx::query_as("SELECT op_head_seq, op_compacted_through FROM accounts WHERE id = ?")
            .bind(&account[..])
            .fetch_optional(&mut *conn)
            .await?
    else {
        return Ok(None);
    };
    let latest_snapshot = latest_snapshot(&mut *conn, account).await?;
    Ok(Some(Position { head, compacted_through, latest_snapshot }))
}

/// The newest registered snapshot.
///
/// # Errors
///
/// Database errors.
pub async fn latest_snapshot<'e, E>(
    executor: E,
    account: &[u8; 16],
) -> Result<Option<SnapshotOut>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row: Option<(i64, Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT seq, locator_ct, device_id, created_at FROM snapshots WHERE account_id = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(&account[..])
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|(seq, locator, device_id, created_at)| SnapshotOut {
        seq,
        locator: b64(&locator),
        device_id: uuid_string(&device_id),
        created_at,
    }))
}

/// Why a snapshot registration was refused.
#[derive(Debug)]
pub enum SnapshotError {
    /// `seq` is above the head or not above the previous snapshot.
    OutOfOrder,
    /// Database failure.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for SnapshotError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

/// Registers a snapshot: `seq ≤ head` and greater than the previous one.
///
/// # Errors
///
/// See [`SnapshotError`].
pub async fn register_snapshot(
    state: &AppState,
    account: &[u8; 16],
    device: &[u8; 16],
    seq: i64,
    locator: &[u8],
) -> Result<(), SnapshotError> {
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let head: i64 = sqlx::query_scalar("SELECT op_head_seq FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_one(&mut *tx)
        .await?;
    let previous: Option<i64> =
        sqlx::query_scalar("SELECT max(seq) FROM snapshots WHERE account_id = ?")
            .bind(&account[..])
            .fetch_one(&mut *tx)
            .await?;
    if seq < 1 || seq > head || previous.is_some_and(|p| seq <= p) {
        return Err(SnapshotError::OutOfOrder);
    }
    sqlx::query("INSERT INTO snapshots (account_id, seq, device_id, locator_ct, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(&account[..])
        .bind(seq)
        .bind(&device[..])
        .bind(locator)
        .bind(state.now())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// One compaction pass over every account with snapshots. Deletes ops at or
/// below the newest snapshot registered at least `snapshot_min_age_hours` ago **and** older than
/// the retention window, keeping the deleted range contiguous from the bottom, then raises
/// `op_compacted_through`. A snapshot counts only while the device that registered it belongs to
/// the account. Keeps the newest `snapshots_kept` snapshot rows.
///
/// # Errors
///
/// Database errors.
pub async fn compact_all(state: &AppState) -> Result<u64, sqlx::Error> {
    let limits = &state.config.limits;
    let now = state.now();
    let snapshot_cutoff = now - limits.snapshot_min_age_hours * 3600;
    let retention_cutoff = now - limits.op_retention_days * 86_400;
    let accounts: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT s.account_id, max(s.seq) FROM snapshots s \
         JOIN devices d ON d.id = s.device_id AND d.account_id = s.account_id \
         WHERE s.created_at <= ? GROUP BY s.account_id",
    )
    .bind(snapshot_cutoff)
    .fetch_all(&state.db)
    .await?;
    let mut deleted_total = 0u64;
    for (account, snapshot_seq) in accounts {
        let _write = state.op_write_lock.lock().await;
        let mut tx = crate::db::begin_immediate(&state.db).await?;
        let (head, compacted): (i64, i64) =
            sqlx::query_as("SELECT op_head_seq, op_compacted_through FROM accounts WHERE id = ?")
                .bind(&account)
                .fetch_one(&mut *tx)
                .await?;
        let first_recent: Option<i64> = sqlx::query_scalar(
            "SELECT min(seq) FROM op_log WHERE account_id = ? AND received_at >= ?",
        )
        .bind(&account)
        .bind(retention_cutoff)
        .fetch_one(&mut *tx)
        .await?;
        let through = snapshot_seq.min(first_recent.map_or(head, |s| s - 1)).min(head);
        if through > compacted {
            let bytes: i64 = sqlx::query_scalar(
                "SELECT coalesce(sum(length(payload_ct)), 0) FROM op_log WHERE account_id = ? AND seq <= ?",
            )
            .bind(&account)
            .bind(through)
            .fetch_one(&mut *tx)
            .await?;
            let deleted = sqlx::query("DELETE FROM op_log WHERE account_id = ? AND seq <= ?")
                .bind(&account)
                .bind(through)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            sqlx::query(
                "UPDATE accounts SET op_compacted_through = ?, op_bytes = max(op_bytes - ?, 0) WHERE id = ?",
            )
            .bind(through)
            .bind(bytes)
            .bind(&account)
            .execute(&mut *tx)
            .await?;
            deleted_total += deleted;
        }
        sqlx::query(
            "DELETE FROM snapshots WHERE account_id = ?1 AND seq NOT IN \
             (SELECT seq FROM snapshots WHERE account_id = ?1 ORDER BY seq DESC LIMIT ?2)",
        )
        .bind(&account)
        .bind(limits.snapshots_kept.max(1))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    crate::metrics::compaction(deleted_total);
    Ok(deleted_total)
}

/// Convenience for tests and tooling: the head of an account.
///
/// # Errors
///
/// Database errors.
pub async fn head(pool: &SqlitePool, account: &[u8; 16]) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT op_head_seq FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_one(pool)
        .await
}
