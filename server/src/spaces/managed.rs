// SPDX-License-Identifier: AGPL-3.0-or-later
//! Album access on Tyron storage (managed slots): the server sets it up by itself,
//! without anything asked of the owner, and the Storage Box enforces the limits.
//!
//! Per owner (not per album, to spare the box's sub-account cap shared with customer slots),
//! two Hetzner sub-accounts:
//!
//! - **read** — read-only, home `<slot home>/<drive root>/spaces`: the album folders (hard links
//!   of the shared photos, re-encrypted thumbnails) and the inboxes. Every member read uses it.
//! - **write** — read-write, home `<slot home>/<drive root>/spaces/inbox`: contributions only. No
//!   library file is reachable from it (the hard links live in the album folders, outside it).
//!
//! The server's own album key (seed sealed like the own-box key) is installed in both with the
//! sub-account password once, then the read sub-account is switched to read-only; the passwords
//! are not kept. When the box is near its cap (`max_subaccounts − album_subaccount_reserve`), the
//! server installs the album key in the slot itself instead (`managed_slot`): the restriction is
//! then the software one of [`super::paths`], as on an own Storage Box.
//!
//! Rows of `space_subaccounts` outlive the account and the slot: the background job deletes both
//! sub-accounts at Hetzner and only then the row (accounts deleted, slots removed or reassigned).

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{BOX_AAD_LABEL, enabled};
use crate::AppState;
use crate::api::{ApiJson, AuthSession};
use crate::error::{ApiError, ApiResult};
use crate::gateway::keys;
use crate::managed::{self, Managed, hetzner, ssh};

/// Bound on every SSH step.
const SSH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a new sub-account's first login is retried.
const SSH_BUDGET: Duration = Duration::from_secs(75);
/// Longest pause between retries of a failed set-up.
const MAX_BACKOFF: i64 = 6 * 3600;
/// A set-up whose row did not move for this long has no task any more (the server was restarted in
/// the middle): the minute job takes it over. A running one touches its row as it goes.
pub const STALE_AFTER: i64 = 600;

/// Sub-accounts one owner's album access takes.
pub const PER_OWNER: u32 = 2;

/// Whether the box has room for another owner's album sub-accounts, keeping `reserve` free for
/// customer slots.
#[must_use]
pub const fn has_room(existing: u32, max: u32, reserve: u32) -> bool {
    existing.saturating_add(PER_OWNER).saturating_add(reserve) <= max
}

/// Home directories (relative to the box root) of the read and the write sub-account.
#[must_use]
pub fn homes(slot_home: &str, spaces_dir: &str) -> Option<(String, String)> {
    let slot = slot_home.trim_matches('/');
    if !super::paths::valid_root(slot) || !super::boxkey::valid_spaces_dir(spaces_dir) {
        return None;
    }
    let read = if slot.is_empty() { spaces_dir.to_owned() } else { format!("{slot}/{spaces_dir}") };
    let write = format!("{read}/inbox");
    Some((read, write))
}

/// Retry delay after `attempts` failures: 1 min, doubling, at most `MAX_BACKOFF`.
#[must_use]
pub fn backoff(attempts: i64) -> i64 {
    (60_i64 << attempts.clamp(0, 20)).min(MAX_BACKOFF)
}

/// `POST /v1/spaces/box-key/managed` body.
#[derive(Debug, Deserialize)]
pub struct StartBody {
    spaces_dir: String,
}

/// `POST /v1/spaces/box-key/managed`: on Tyron storage, sets up album access in the background
/// (`202`); `404 not_managed` for an account without a claimed managed slot (the app then uses
/// the own-box flow). Nothing is asked of the user: the server already administers the slot.
pub async fn start(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<StartBody>,
) -> ApiResult<Response> {
    let (_, spaces) = enabled(&state)?;
    let m = state.managed.clone().ok_or_else(not_managed)?;
    let slot = managed::slot_of_account(&state.db, &auth.account_id)
        .await?
        .filter(|s| s.state == "claimed")
        .ok_or_else(not_managed)?;
    if homes(&slot.home_directory, &body.spaces_dir).is_none() {
        return Err(ApiError::invalid_request("spaces_dir"));
    }
    spaces
        .box_key
        .check(&crate::ratelimit::rate_key("space-box-managed", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let now = state.now();
    let existing: Option<(String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT state, slot_id, spaces_dir FROM space_subaccounts WHERE account_id = ?",
    )
    .bind(&auth.account_id[..])
    .fetch_optional(&state.db)
    .await?;
    match existing {
        Some((st, slot_id, dir))
            if st != "deleting" && slot_id == slot.id && dir == body.spaces_dir =>
        {
            if st == "ready" {
                return Ok((StatusCode::OK, Json(json!({"state": "ready"}))).into_response());
            }
            sqlx::query(
                "UPDATE space_subaccounts SET state = 'provisioning', next_at = NULL, updated_at = ? \
                 WHERE account_id = ?",
            )
            .bind(now)
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
        }
        Some(_) => {
            // Another slot or folder: the old sub-accounts go first (background job).
            sqlx::query(
                "UPDATE space_subaccounts SET state = 'deleting', next_at = NULL, updated_at = ? \
                 WHERE account_id = ?",
            )
            .bind(now)
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
            return Ok(
                (StatusCode::ACCEPTED, Json(json!({"state": "provisioning"}))).into_response()
            );
        }
        None => {
            sqlx::query(
                "INSERT INTO space_subaccounts (account_id, slot_id, spaces_dir, state, created_at, updated_at) \
                 VALUES (?, ?, ?, 'provisioning', ?, ?)",
            )
            .bind(&auth.account_id[..])
            .bind(&slot.id)
            .bind(&body.spaces_dir)
            .bind(now)
            .bind(now)
            .execute(&state.db)
            .await?;
        }
    }
    let (st, account) = (state.clone(), auth.account_id);
    state.tasks.spawn(async move { run(&st, &m, &account).await });
    Ok((StatusCode::ACCEPTED, Json(json!({"state": "provisioning"}))).into_response())
}

fn not_managed() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_managed")
}

/// Set-up state for `GET /v1/spaces/box-key`: `(state, mode)` when the account has a row.
///
/// # Errors
///
/// Database errors.
pub async fn status(state: &AppState, account: &[u8; 16]) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT state FROM space_subaccounts WHERE account_id = ?")
        .bind(&account[..])
        .fetch_optional(&state.db)
        .await
}

/// One set-up attempt after waiting for its turn.
async fn run(state: &AppState, m: &Arc<Managed>, account: &[u8; 16]) {
    let _work = m.work.lock().await;
    // The wait may have been long: from here on the row is young again.
    let _ = sqlx::query(
        "UPDATE space_subaccounts SET updated_at = ? WHERE account_id = ? AND state = 'provisioning'",
    )
    .bind(state.now())
    .bind(&account[..])
    .execute(&state.db)
    .await;
    attempt(state, m, account).await;
}

/// One set-up attempt; failures are recorded for the background retry. The caller holds the work
/// lock: two attempts never run at once.
async fn attempt(state: &AppState, m: &Arc<Managed>, account: &[u8; 16]) {
    match provision(state, m, account).await {
        Ok(mode) => {
            tracing::info!(acct = %state.acct_tag(account), mode, "album access on managed storage ready");
        }
        Err(e) => {
            let attempts: i64 =
                sqlx::query_scalar("SELECT attempts FROM space_subaccounts WHERE account_id = ?")
                    .bind(&account[..])
                    .fetch_optional(&state.db)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or(0);
            tracing::warn!(acct = %state.acct_tag(account), error = %e, "album access on managed storage failed");
            let _ = sqlx::query(
                "UPDATE space_subaccounts SET state = 'error', attempts = attempts + 1, next_at = ?, \
                 last_error = ?, updated_at = ? WHERE account_id = ? AND state = 'provisioning'",
            )
            .bind(state.now() + backoff(attempts))
            .bind(e.to_string().chars().take(500).collect::<String>())
            .bind(state.now())
            .bind(&account[..])
            .execute(&state.db)
            .await;
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("hetzner: {0}")]
    Hetzner(String),
    #[error("ssh: {0}")]
    Ssh(String),
    #[error("{0}")]
    Other(&'static str),
}

impl From<hetzner::Error> for Failure {
    fn from(e: hetzner::Error) -> Self {
        Self::Hetzner(e.summary())
    }
}

impl From<ssh::Error> for Failure {
    fn from(e: ssh::Error) -> Self {
        Self::Ssh(e.to_string())
    }
}

/// The album key of the account (generated on first use, sealed in `space_box_keys`).
async fn album_key(
    state: &AppState,
    account: &[u8; 16],
    host: &str,
    port: u16,
) -> Result<(Arc<russh::keys::PrivateKey>, String), Failure> {
    let row: Option<(String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT mode, ssh_private_key_ct, ssh_public_key FROM space_box_keys WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    let shares = state.shares.as_ref().ok_or(Failure::Other("shares are off"))?;
    if let Some((mode, sealed, public)) = row
        && mode != "own"
        && let Ok(seed) = shares.kek.open_labeled(BOX_AAD_LABEL, account, &sealed)
    {
        return Ok((Arc::new(keys::private_key(&seed, "tdrive-album-box")), public));
    }
    let comment = format!("tdrive-album-box managed day-{}", state.now().div_euclid(86_400));
    let (seed, public, _) = keys::generate(&comment).map_err(|_| Failure::Other("key"))?;
    let sealed = shares
        .kek
        .seal_labeled(BOX_AAD_LABEL, account, &seed)
        .map_err(|_| Failure::Other("seal"))?;
    sqlx::query(
        "INSERT INTO space_box_keys (account_id, host, port, username, spaces_dir, host_key_fingerprint, \
         ssh_public_key, ssh_private_key_ct, created_at, verified_at, mode) \
         VALUES (?, ?, ?, '', '', '', ?, ?, ?, NULL, 'managed') \
         ON CONFLICT (account_id) DO UPDATE SET host = excluded.host, port = excluded.port, username = '', \
         spaces_dir = '', host_key_fingerprint = '', ssh_public_key = excluded.ssh_public_key, \
         ssh_private_key_ct = excluded.ssh_private_key_ct, created_at = excluded.created_at, \
         verified_at = NULL, mode = 'managed', write_username = NULL, inbox_dir = NULL, \
         write_host = NULL, write_host_key = NULL",
    )
    .bind(&account[..])
    .bind(host)
    .bind(i64::from(port))
    .bind(&public)
    .bind(&sealed)
    .bind(state.now())
    .execute(&state.db)
    .await?;
    Ok((Arc::new(keys::private_key(&seed, "tdrive-album-box")), public))
}

#[allow(clippy::too_many_arguments)]
/// Creates (or, on a retry, finds) one sub-account with a fresh password, installs the album key
/// and returns `(id, username, server, host key fingerprint)`.
async fn sub_account(
    state: &AppState,
    m: &Managed,
    account: &[u8; 16],
    write: bool,
    home: &str,
    description: &str,
    public: &str,
    key: &Arc<russh::keys::PrivateKey>,
) -> Result<(u64, String, String, String), Failure> {
    let box_id = m.config.storage_box_id;
    let password = managed::new_password();
    let (select, update) = if write {
        (
            "SELECT write_subaccount FROM space_subaccounts WHERE account_id = ?",
            "UPDATE space_subaccounts SET write_subaccount = ?, updated_at = ? WHERE account_id = ?",
        )
    } else {
        (
            "SELECT read_subaccount FROM space_subaccounts WHERE account_id = ?",
            "UPDATE space_subaccounts SET read_subaccount = ?, updated_at = ? WHERE account_id = ?",
        )
    };
    let existing: Option<i64> =
        sqlx::query_scalar(select).bind(&account[..]).fetch_one(&state.db).await?;
    let mut sub = existing.and_then(|s| u64::try_from(s).ok());
    if let Some(s) = sub {
        match m.hetzner.reset_password(box_id, s, &password).await {
            Ok(action) => m.hetzner.wait(action, m.action_timeout()).await?,
            Err(e) if e.is_not_found() => sub = None,
            Err(e) => return Err(e.into()),
        }
        if sub.is_some() {
            // A retry after the read sub-account was switched to read-only: writable again for
            // the key installation (switched back below).
            let action = m.hetzner.set_readonly(box_id, s, false).await?;
            m.hetzner.wait(action, m.action_timeout()).await?;
        }
    }
    let sub = if let Some(s) = sub {
        s
    } else {
        let (s, action) = m.hetzner.create_subaccount(box_id, &password, home, description).await?;
        // Recorded before waiting, so a retry never creates a second one.
        sqlx::query(update)
            .bind(i64::try_from(s).unwrap_or(i64::MAX))
            .bind(state.now())
            .bind(&account[..])
            .execute(&state.db)
            .await?;
        m.forget_subaccounts();
        m.hetzner.wait(action, m.action_timeout()).await?;
        s
    };
    let info = m.hetzner.subaccount(box_id, sub).await?;
    let ep = ssh::Endpoint {
        host: info.server.clone(),
        port: m.config.ssh_port,
        user: info.username.clone(),
    };
    let auth = match &m.hooks.bootstrap_key {
        Some(k) => ssh::Auth::Key(k.clone()),
        None => ssh::Auth::Password(password),
    };
    let deadline = tokio::time::Instant::now() + SSH_BUDGET;
    let mut pause = Duration::from_secs(3);
    let fingerprint = loop {
        match ssh::install_key(&ep, &auth, public, key.clone(), m.login_dir(), SSH_TIMEOUT).await {
            Ok(fp) => break fp,
            Err(ssh::Error::Auth | ssh::Error::Connect(_))
                if tokio::time::Instant::now() + pause < deadline =>
            {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(e.into()),
        }
    };
    Ok((sub, info.username, info.server, fingerprint))
}

/// The set-up. Returns the mode it ended in.
async fn provision(
    state: &AppState,
    m: &Arc<Managed>,
    account: &[u8; 16],
) -> Result<&'static str, Failure> {
    let row: Option<(Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT slot_id, spaces_dir, state FROM space_subaccounts WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    let Some((slot_id, spaces_dir, st)) = row else { return Err(Failure::Other("no row")) };
    if st != "provisioning" {
        return Err(Failure::Other("not provisioning"));
    }
    let slot_id: [u8; 16] = slot_id.try_into().map_err(|_| Failure::Other("slot id"))?;
    let slot = managed::load_slot(&state.db, &slot_id)
        .await?
        .filter(|s| s.state == "claimed" && s.account_id.as_deref() == Some(&account[..]))
        .ok_or(Failure::Other("the slot is no longer this account's"))?;
    let (read_home, write_home) =
        homes(&slot.home_directory, &spaces_dir).ok_or(Failure::Other("spaces_dir"))?;
    let server = slot.server.clone().ok_or(Failure::Other("slot without server"))?;
    let (key, public) = album_key(state, account, &server, m.config.ssh_port).await?;
    let existing = u32::try_from(m.subaccounts().await?.len()).unwrap_or(u32::MAX);
    let have_ours: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT read_subaccount, write_subaccount FROM space_subaccounts WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    let ours = have_ours.is_some_and(|(r, w)| r.is_some() || w.is_some());
    if !ours && !has_room(existing, m.config.max_subaccounts, m.config.album_subaccount_reserve) {
        return slot_fallback(state, m, account, &slot, &spaces_dir, &key, &public).await;
    }
    let tag = state.acct_tag(account);
    let (read_id, read_user, read_server, read_fp) = sub_account(
        state,
        m,
        account,
        false,
        &read_home,
        &format!("tdrive albums read {tag}"),
        &public,
        &key,
    )
    .await?;
    let action = m.hetzner.set_readonly(m.config.storage_box_id, read_id, true).await?;
    m.hetzner.wait(action, m.action_timeout()).await?;
    let (_, write_user, write_server, write_fp) = sub_account(
        state,
        m,
        account,
        true,
        &write_home,
        &format!("tdrive albums inbox {tag}"),
        &public,
        &key,
    )
    .await?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    sqlx::query(
        "UPDATE space_box_keys SET host = ?, port = ?, username = ?, spaces_dir = '', \
         host_key_fingerprint = ?, write_username = ?, inbox_dir = '', write_host = ?, \
         write_host_key = ?, mode = 'managed', verified_at = ? WHERE account_id = ?",
    )
    .bind(&read_server)
    .bind(i64::from(m.config.ssh_port))
    .bind(&read_user)
    .bind(&read_fp)
    .bind(&write_user)
    .bind(&write_server)
    .bind(&write_fp)
    .bind(now)
    .bind(&account[..])
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE space_subaccounts SET state = 'ready', read_username = ?, write_username = ?, \
         server = ?, attempts = 0, next_at = NULL, last_error = NULL, updated_at = ? WHERE account_id = ?",
    )
    .bind(&read_user)
    .bind(&write_user)
    .bind(&read_server)
    .bind(now)
    .bind(&account[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if let Some(sp) = &state.spaces {
        sp.pool.drop_account(account).await;
    }
    Ok("managed")
}

/// The box is near its sub-account cap: the album key goes into the slot itself (installed with
/// the slot's own key), restricted in software like an own box.
#[allow(clippy::too_many_arguments)]
async fn slot_fallback(
    state: &AppState,
    m: &Managed,
    account: &[u8; 16],
    slot: &managed::SlotRow,
    spaces_dir: &str,
    key: &Arc<russh::keys::PrivateKey>,
    public: &str,
) -> Result<&'static str, Failure> {
    let (Some(server), Some(user), Some(pinned)) =
        (slot.server.clone(), slot.username.clone(), slot.host_key_fingerprint.clone())
    else {
        return Err(Failure::Other("slot not provisioned"));
    };
    let slot_key = m.open_key(slot).map_err(|_| Failure::Other("slot key"))?;
    let ep = ssh::Endpoint { host: server.clone(), port: m.config.ssh_port, user: user.clone() };
    let fp = ssh::install_key(
        &ep,
        &ssh::Auth::Key(slot_key),
        public,
        key.clone(),
        m.login_dir(),
        SSH_TIMEOUT,
    )
    .await?;
    if fp != pinned {
        return Err(Failure::Other("host key of the slot changed"));
    }
    let now = state.now();
    sqlx::query(
        "UPDATE space_box_keys SET host = ?, port = ?, username = ?, spaces_dir = ?, \
         host_key_fingerprint = ?, write_username = NULL, inbox_dir = ?, write_host = NULL, \
         write_host_key = NULL, mode = 'managed_slot', verified_at = ? WHERE account_id = ?",
    )
    .bind(&server)
    .bind(i64::from(m.config.ssh_port))
    .bind(&user)
    .bind(spaces_dir)
    .bind(&pinned)
    .bind(format!("{spaces_dir}/inbox"))
    .bind(now)
    .bind(&account[..])
    .execute(&state.db)
    .await?;
    sqlx::query(
        "UPDATE space_subaccounts SET state = 'ready', attempts = 0, next_at = NULL, \
         last_error = 'sub-account cap: album key in the slot', updated_at = ? WHERE account_id = ?",
    )
    .bind(now)
    .bind(&account[..])
    .execute(&state.db)
    .await?;
    tracing::warn!(acct = %state.acct_tag(account),
        "album access: the box is near its sub-account cap, album key installed in the slot");
    if let Some(sp) = &state.spaces {
        sp.pool.drop_account(account).await;
    }
    Ok("managed_slot")
}

/// Deletes the sub-accounts of rows whose account or slot is gone (or that were replaced), then
/// the rows. Returns how many rows were finished.
async fn clean_up(state: &AppState, m: &Managed) -> usize {
    let rows: Vec<(Vec<u8>, Option<i64>, Option<i64>)> = match sqlx::query_as(
        "SELECT r.account_id, r.read_subaccount, r.write_subaccount FROM space_subaccounts r \
         WHERE r.state = 'deleting' \
            OR NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id = r.account_id) \
            OR NOT EXISTS (SELECT 1 FROM managed_slots s WHERE s.id = r.slot_id \
                           AND s.account_id = r.account_id AND s.state = 'claimed') \
         ORDER BY r.updated_at LIMIT 10",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(_) => return 0,
    };
    let box_id = m.config.storage_box_id;
    let mut done = 0;
    for (account, read, write) in rows {
        let mut ok = true;
        for sub in [read, write].into_iter().flatten() {
            let Ok(sub) = u64::try_from(sub) else { continue };
            match m.hetzner.delete_subaccount(box_id, sub).await {
                Ok(action) => {
                    if m.hetzner.wait(action, m.action_timeout()).await.is_err() {
                        ok = false;
                    }
                }
                Err(e) if e.is_not_found() => {}
                Err(_) => ok = false,
            }
        }
        m.forget_subaccounts();
        if !ok {
            // To the end of the line: rows that keep failing must not hold up the others.
            let _ = sqlx::query("UPDATE space_subaccounts SET updated_at = ? WHERE account_id = ?")
                .bind(state.now())
                .bind(&account)
                .execute(&state.db)
                .await;
            continue;
        }
        let _ = sqlx::query(
            "DELETE FROM space_box_keys WHERE account_id = ? AND mode IN ('managed', 'managed_slot')",
        )
        .bind(&account)
        .execute(&state.db)
        .await;
        let _ = sqlx::query("DELETE FROM space_subaccounts WHERE account_id = ?")
            .bind(&account)
            .execute(&state.db)
            .await;
        if let (Some(sp), Ok(a)) = (&state.spaces, <[u8; 16]>::try_from(account.as_slice())) {
            sp.pool.drop_account(&a).await;
        }
        done += 1;
    }
    done
}

/// One round of the minute job: cleans up, retries failed set-ups whose time has come and takes
/// over those nobody works on any more ([`STALE_AFTER`]). Returns how many it attempted.
pub async fn run_due(state: &AppState, m: &Arc<Managed>) -> usize {
    {
        let _work = m.work.lock().await;
        clean_up(state, m).await;
    }
    let due: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT account_id FROM space_subaccounts WHERE (state = 'error' AND next_at <= ?) \
         OR (state = 'provisioning' AND updated_at <= ?) ORDER BY updated_at LIMIT 5",
    )
    .bind(state.now())
    .bind(state.now() - STALE_AFTER)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let mut attempts = 0;
    for (account,) in due {
        let Ok(account) = <[u8; 16]>::try_from(account.as_slice()) else { continue };
        let _work = m.work.lock().await;
        // Looked at again under the lock: another task may have worked on it meanwhile.
        let taken = sqlx::query(
            "UPDATE space_subaccounts SET state = 'provisioning', updated_at = ? WHERE account_id = ? \
             AND ((state = 'error' AND next_at <= ?) OR (state = 'provisioning' AND updated_at <= ?))",
        )
        .bind(state.now())
        .bind(&account[..])
        .bind(state.now())
        .bind(state.now() - STALE_AFTER)
        .execute(&state.db)
        .await;
        if taken.is_ok_and(|r| r.rows_affected() == 1) {
            attempt(state, m, &account).await;
            attempts += 1;
        }
    }
    attempts
}

/// Runs [`run_due`] once a minute.
pub fn spawn_background(state: &AppState, m: &Arc<Managed>) {
    if state.spaces.is_none() {
        return;
    }
    let state = state.clone();
    let m = m.clone();
    let tasks = state.tasks.clone();
    tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_mins(1));
        loop {
            tokio::select! {
                () = state.shutdown.cancelled() => break,
                _ = tick.tick() => {}
            }
            run_due(&state, &m).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_keeps_the_reserve() {
        assert!(has_room(0, 100, 10));
        assert!(has_room(88, 100, 10));
        assert!(!has_room(89, 100, 10));
        assert!(!has_room(100, 100, 0));
        assert!(!has_room(u32::MAX, 100, 10));
    }

    #[test]
    fn home_directories() {
        assert_eq!(
            homes("tdrive-users/abc/", "tdrive/acct/v1/spaces").unwrap(),
            (
                "tdrive-users/abc/tdrive/acct/v1/spaces".to_owned(),
                "tdrive-users/abc/tdrive/acct/v1/spaces/inbox".to_owned()
            )
        );
        assert!(homes("tdrive-users/abc", "../spaces").is_none());
        assert!(homes("tdrive-users/abc", "shares").is_none());
        assert!(homes("../x", "spaces").is_none());
    }

    #[test]
    fn backoff_grows_and_stops() {
        assert_eq!(backoff(0), 60);
        assert_eq!(backoff(1), 120);
        assert_eq!(backoff(30), MAX_BACKOFF);
    }
}
