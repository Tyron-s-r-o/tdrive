// SPDX-License-Identifier: AGPL-3.0-or-later
//! Managed storage.
//!
//! A *slot* is a sub-account of the operator's Hetzner Storage Box with a quota. The admin API
//! creates it (Hetzner API + one SSH login with the sub-account password to install the slot's
//! own Ed25519 key), hands out an invite code, and the user's app claims it with that code and
//! connects with the returned credentials like any other box. The server measures every slot
//! with `du` over SSH and, above `hard_limit_percent` of the quota, switches the sub-account to
//! read-only through the Hetzner API.
//!
//! Removal: deleting an account (or the admin deleting a slot) marks the slot `deleting` in the
//! same transaction; a background job ([`remove_slot`]) empties the slot's folder over SFTP with
//! the slot key, deletes the Hetzner sub-account and then the row, retrying with backoff for
//! [`REMOVAL_GIVE_UP_SECS`] before the slot goes to `delete_failed` (shown in `/admin`).
//!
//! Secrets: the slot key seed and (until claimed + `password_retention_hours`, or until the app
//! confirms) the sub-account password are sealed with the gateway key-encryption key. The
//! invite code is stored only as an HMAC under the server key. Data on the box stays end-to-end
//! encrypted by the apps.

pub mod admin;
pub mod api;
pub mod hetzner;
pub mod ssh;

use std::sync::Arc;
use std::time::Duration;

use russh::keys::PrivateKey;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::AppState;
use crate::config::ManagedStorageConfig;
use crate::crypto::{HmacKey, new_id, random_bytes, uuid_string};
use crate::error::ApiError;
use crate::gateway::{GatewayKek, keys};

/// AAD label of a slot's sealed SSH key seed (`label ‖ slot id`).
pub const KEY_LABEL: &[u8] = b"tdrive-server/managed-slot-key/v1";
/// AAD label of a slot's sealed sub-account password (`label ‖ slot id`).
pub const PASSWORD_LABEL: &[u8] = b"tdrive-server/managed-slot-password/v1";
/// Smallest quota the admin may set.
pub const MIN_QUOTA: i64 = 1 << 30;
/// Longest `du` run.
const MEASURE_TIMEOUT: Duration = Duration::from_secs(120);
/// Bound on every SSH step.
const SSH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long provisioning keeps retrying the first SSH login of a new sub-account.
const PROVISION_SSH_BUDGET: Duration = Duration::from_secs(75);
/// How long the box figures of the overview are cached.
const BOX_CACHE: Duration = Duration::from_mins(5);
/// How long the Hetzner sub-account list is cached.
const SUBACCOUNT_CACHE: Duration = Duration::from_mins(1);

/// Test hooks (production: all default).
#[derive(Clone, Default)]
pub struct ManagedHooks {
    /// Provisioning logs in with this key instead of the sub-account password (the local test
    /// sshd has no password login).
    pub bootstrap_key: Option<Arc<PrivateKey>>,
    /// The directory a slot login lands in, for `du` and the `authorized_keys` fallback
    /// (production: `.`, the sub-account's home; tests: the local sshd's root).
    pub login_dir: Option<String>,
    /// First pause between Hetzner action polls (production: 1 s).
    pub action_poll_initial: Option<Duration>,
    /// Longest wait for a Hetzner action (production: 90 s).
    pub action_timeout: Option<Duration>,
    /// Removal works in `<login_dir>/<home_directory>` instead of the login directory (tests:
    /// every fake sub-account logs in as the same sshd user, so each slot's folder is a
    /// subdirectory of the sshd root; production: the login directory is the slot's home).
    pub removal_in_home: bool,
}

impl std::fmt::Debug for ManagedHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedHooks")
            .field("bootstrap_key", &self.bootstrap_key.is_some())
            .field("login_dir", &self.login_dir)
            .finish_non_exhaustive()
    }
}

/// The managed-storage service, when `managed_storage.enabled`.
pub struct Managed {
    /// `[managed_storage]`.
    pub config: ManagedStorageConfig,
    kek: GatewayKek,
    /// The Hetzner API client.
    pub hetzner: hetzner::Client,
    pub(crate) hooks: ManagedHooks,
    box_cache: std::sync::Mutex<Option<(tokio::time::Instant, Option<hetzner::BoxInfo>)>>,
    subaccount_cache:
        std::sync::Mutex<Option<(tokio::time::Instant, Vec<hetzner::SubaccountInfo>)>>,
    /// Serialises Hetzner and SSH work on slots (provisioning, invites, measuring, deletion).
    pub(crate) work: tokio::sync::Mutex<()>,
    /// One slot removal at a time (the background job and the admin's Delete).
    removal: tokio::sync::Mutex<()>,
    /// Wakes the removal job (account deleted, admin Delete).
    removal_kick: tokio::sync::Notify,
}

impl std::fmt::Debug for Managed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Managed").field("box", &self.config.storage_box_id).finish_non_exhaustive()
    }
}

impl Managed {
    /// Builds the service: reads the Hetzner token file.
    ///
    /// # Errors
    ///
    /// Unreadable token file.
    pub fn new(
        config: ManagedStorageConfig,
        kek: GatewayKek,
        hooks: ManagedHooks,
    ) -> anyhow::Result<Self> {
        let hetzner = hetzner::Client::new(
            &config.hetzner_api_base,
            &config.hetzner_token_file,
            hooks.action_poll_initial.unwrap_or(Duration::from_secs(1)),
        )?;
        Ok(Self {
            config,
            kek,
            hetzner,
            hooks,
            box_cache: std::sync::Mutex::new(None),
            subaccount_cache: std::sync::Mutex::new(None),
            work: tokio::sync::Mutex::new(()),
            removal: tokio::sync::Mutex::new(()),
            removal_kick: tokio::sync::Notify::new(),
        })
    }

    /// Wakes the removal job: a slot was marked `deleting`.
    pub fn kick_removals(&self) {
        self.removal_kick.notify_one();
    }

    /// The directory removal works in for a slot with `home`.
    fn removal_dir(&self, home: &str) -> String {
        if self.hooks.removal_in_home {
            let home = norm_path(home);
            let base = self.login_dir().trim_end_matches('/');
            if home.is_empty() { base.to_owned() } else { format!("{base}/{home}") }
        } else {
            self.login_dir().to_owned()
        }
    }

    pub(crate) fn login_dir(&self) -> &str {
        self.hooks.login_dir.as_deref().unwrap_or(".")
    }

    pub(crate) fn action_timeout(&self) -> Duration {
        self.hooks.action_timeout.unwrap_or(Duration::from_secs(90))
    }

    /// The box figures for the overview, cached for five minutes (a failure for one minute);
    /// `None` when the API cannot be reached.
    pub async fn box_info(&self) -> Option<hetzner::BoxInfo> {
        let now = tokio::time::Instant::now();
        if let Some((at, info)) =
            self.box_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()
        {
            let ttl = if info.is_some() { BOX_CACHE } else { Duration::from_mins(1) };
            if now.duration_since(*at) < ttl {
                return info.clone();
            }
        }
        let info = match self.hetzner.storage_box(self.config.storage_box_id).await {
            Ok(i) => Some(i),
            Err(e) => {
                tracing::warn!(error = %e.code(), "managed storage: reading the storage box failed");
                None
            }
        };
        *self.box_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((now, info.clone()));
        info
    }

    /// The box's sub-accounts at Hetzner, cached for a minute (failures are not cached).
    ///
    /// # Errors
    ///
    /// [`hetzner::Error`].
    pub async fn subaccounts(&self) -> Result<Vec<hetzner::SubaccountInfo>, hetzner::Error> {
        let now = tokio::time::Instant::now();
        if let Some((at, list)) =
            self.subaccount_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()
            && now.duration_since(*at) < SUBACCOUNT_CACHE
        {
            return Ok(list.clone());
        }
        let list = self.hetzner.list_subaccounts(self.config.storage_box_id).await?;
        *self.subaccount_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((now, list.clone()));
        Ok(list)
    }

    /// Forgets the cached sub-account list (after creating, adopting or deleting one).
    pub(crate) fn forget_subaccounts(&self) {
        *self.subaccount_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn open_password(&self, row: &SlotRow) -> anyhow::Result<Option<Zeroizing<String>>> {
        let Some(ct) = &row.password_ct else { return Ok(None) };
        let plain = self.kek.open_bytes(PASSWORD_LABEL, &row.id16()?, ct)?;
        Ok(Some(Zeroizing::new(String::from_utf8(plain.to_vec())?)))
    }

    pub(crate) fn open_key(&self, row: &SlotRow) -> anyhow::Result<Arc<PrivateKey>> {
        let ct =
            row.ssh_private_key_ct.as_ref().ok_or_else(|| anyhow::anyhow!("slot has no key"))?;
        let seed = self.kek.open_labeled(KEY_LABEL, &row.id16()?, ct)?;
        Ok(Arc::new(keys::private_key(&seed, "tdrive-managed")))
    }
}

// ---------------------------------------------------------------------------------------------
// times

/// `YYYY-MM-DD` of a unix day number.
#[must_use]
pub fn day_string(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

/// RFC 3339 UTC (`2026-12-18T10:00:00Z`) of unix seconds.
#[must_use]
pub fn rfc3339(t: i64) -> String {
    let secs = t.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        day_string(t.div_euclid(86_400)),
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Days since 1970-01-01 → (year, month, day) (H. Hinnant's `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ---------------------------------------------------------------------------------------------
// invite codes

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A new invite code: `(display form TDM-XXXX-XXXX-XXXX, canonical 12-character body)`.
#[must_use]
pub fn new_invite_code() -> (String, String) {
    let bits = u64::from_le_bytes(random_bytes()) >> 4; // 60 bits
    let body: String = (0..12)
        .map(|i| char::from(CROCKFORD[usize::try_from((bits >> (55 - 5 * i)) & 31).unwrap_or(0)]))
        .collect();
    (format!("TDM-{}-{}-{}", &body[..4], &body[4..8], &body[8..]), body)
}

/// The canonical body of a typed code: case-insensitive, `-` and spaces ignored, the `TDM`
/// prefix optional, Crockford's `I`/`L` → `1` and `O` → `0`. `None` if it cannot be a code.
#[must_use]
pub fn canonical_invite(input: &str) -> Option<String> {
    if input.len() > 64 {
        return None;
    }
    let mut s: String = input
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if s.len() == 15 && s.starts_with("TDM") {
        s.drain(..3);
    }
    let s: String = s
        .chars()
        .map(|c| match c {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect();
    (s.len() == 12 && s.bytes().all(|b| CROCKFORD.contains(&b))).then_some(s)
}

/// What the database keeps of an invite code.
#[must_use]
pub fn invite_hash(key: &HmacKey, canonical: &str) -> [u8; 32] {
    key.mac(&[b"tdrive/v1/managed-invite\0", canonical.as_bytes()])
}

/// A random sub-account password: 32 characters with upper- and lower-case letters, digits and
/// a `-` (Hetzner requires a mix).
#[must_use]
pub fn new_password() -> Zeroizing<String> {
    const ALNUM: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let raw: [u8; 28] = random_bytes();
    let mut s = Zeroizing::new(String::with_capacity(32));
    for b in raw {
        s.push(char::from(ALNUM[usize::from(b) % ALNUM.len()]));
    }
    let tail: [u8; 3] = random_bytes();
    s.push(char::from(b'A' + tail[0] % 26));
    s.push(char::from(b'a' + tail[1] % 26));
    s.push(char::from(b'0' + tail[2] % 10));
    s.push('-');
    s
}

// ---------------------------------------------------------------------------------------------
// slot rows

/// One `managed_slots` row with the bound account's e-mail.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(missing_docs)]
pub struct SlotRow {
    pub id: Vec<u8>,
    pub label: String,
    pub state: String,
    pub quota_bytes: i64,
    pub storage_box_id: i64,
    pub subaccount_id: Option<i64>,
    pub username: Option<String>,
    pub server: Option<String>,
    pub home_directory: String,
    pub host_key_fingerprint: Option<String>,
    pub ssh_private_key_ct: Option<Vec<u8>>,
    pub password_ct: Option<Vec<u8>>,
    pub invite_hash: Option<Vec<u8>>,
    pub invite_expires_at: Option<i64>,
    pub account_id: Option<Vec<u8>>,
    pub claimed_at: Option<i64>,
    pub used_bytes: Option<i64>,
    pub measured_at: Option<i64>,
    pub readonly: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub delete_requested_at: Option<i64>,
    pub delete_path: Option<String>,
    pub delete_attempts: i64,
    pub delete_next_at: Option<i64>,
    pub data_deleted_at: Option<i64>,
    pub account_email: Option<String>,
}

macro_rules! slot_query {
    ($tail:literal) => {
        concat!(
            "SELECT s.id, s.label, s.state, s.quota_bytes, s.storage_box_id, s.subaccount_id, \
             s.username, s.server, s.home_directory, s.host_key_fingerprint, s.ssh_private_key_ct, \
             s.password_ct, s.invite_hash, s.invite_expires_at, s.account_id, s.claimed_at, \
             s.used_bytes, s.measured_at, s.readonly, s.last_error, s.created_at, \
             s.delete_requested_at, s.delete_path, s.delete_attempts, s.delete_next_at, \
             s.data_deleted_at, a.email AS account_email \
             FROM managed_slots s LEFT JOIN accounts a ON a.id = s.account_id ",
            $tail
        )
    };
}
pub(crate) use slot_query;

impl SlotRow {
    fn id16(&self) -> anyhow::Result<[u8; 16]> {
        <[u8; 16]>::try_from(self.id.as_slice()).map_err(|_| anyhow::anyhow!("bad slot id"))
    }

    /// Used at least the quota (the soft limit the app reports as "storage full").
    #[must_use]
    pub fn over_quota(&self) -> bool {
        self.used_bytes.is_some_and(|u| u >= self.quota_bytes)
    }

    /// The admin API's `Slot` object.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": uuid_string(&self.id),
            "label": self.label,
            "state": self.state,
            "username": self.username,
            "server": self.server,
            "home_directory": self.home_directory,
            "quota_bytes": self.quota_bytes,
            "used_bytes": self.used_bytes,
            "measured_at": self.measured_at.map(rfc3339),
            "readonly": self.readonly != 0,
            "over_quota": self.over_quota(),
            "account_id": self.account_id.as_deref().map(uuid_string),
            "account_email": self.account_email,
            "claimed_at": self.claimed_at.map(rfc3339),
            "invite_expires_at": if self.account_id.is_none() && self.invite_hash.is_some() {
                self.invite_expires_at.map(rfc3339)
            } else {
                None
            },
            "last_error": self.last_error,
            "created_at": rfc3339(self.created_at),
            // Removal (state `deleting` / `delete_failed`): when it was asked for, failed
            // attempts, the next attempt, and whether the folder is emptied already.
            "delete_requested_at": self.delete_requested_at.map(rfc3339),
            "delete_attempts": self.delete_attempts,
            "delete_next_at": if self.state == "deleting" { self.delete_next_at.map(rfc3339) } else { None },
            "data_deleted_at": self.data_deleted_at.map(rfc3339),
        })
    }
}

/// Loads a slot.
///
/// # Errors
///
/// Database errors.
pub async fn load_slot(db: &SqlitePool, id: &[u8; 16]) -> Result<Option<SlotRow>, sqlx::Error> {
    sqlx::query_as(slot_query!("WHERE s.id = ?")).bind(&id[..]).fetch_optional(db).await
}

/// Loads the slot of an account.
///
/// # Errors
///
/// Database errors.
pub async fn slot_of_account(
    db: &SqlitePool,
    account: &[u8; 16],
) -> Result<Option<SlotRow>, sqlx::Error> {
    sqlx::query_as(slot_query!("WHERE s.account_id = ?"))
        .bind(&account[..])
        .fetch_optional(db)
        .await
}

async fn set_error(state: &AppState, id: &[u8; 16], step: &str, message: &str) {
    let text: String = format!("{step}: {message}").chars().take(500).collect();
    let r = sqlx::query("UPDATE managed_slots SET last_error = ?, updated_at = ? WHERE id = ?")
        .bind(text)
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await;
    if let Err(e) = r {
        tracing::error!(error = %e, "managed storage: recording an error failed");
    }
}

// ---------------------------------------------------------------------------------------------
// provisioning

/// Why provisioning (or another slot operation) failed.
#[derive(Debug, thiserror::Error)]
pub enum SlotError {
    /// A Hetzner call failed.
    #[error("{0}")]
    Hetzner(#[from] hetzner::Error),
    /// An SSH step failed.
    #[error("{0}")]
    Ssh(#[from] ssh::Error),
    /// Database or sealing failure.
    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

impl From<sqlx::Error> for SlotError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(e.into())
    }
}

impl SlotError {
    /// The problem response for the admin API.
    #[must_use]
    pub fn api_error(&self) -> ApiError {
        use axum::http::StatusCode;
        match self {
            Self::Hetzner(e) => ApiError::new(StatusCode::BAD_GATEWAY, "hetzner_failed")
                .with_detail(e.summary())
                .with("hetzner_code", e.code()),
            Self::Ssh(e) => {
                ApiError::new(StatusCode::BAD_GATEWAY, "ssh_failed").with_detail(e.to_string())
            }
            Self::Internal(e) => {
                tracing::error!(error = %format!("{e:#}"), "managed storage: internal error");
                ApiError::internal()
            }
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::Hetzner(e) => e.summary(),
            Self::Ssh(e) => format!("ssh: {e}"),
            Self::Internal(_) => "internal error".to_owned(),
        }
    }
}

/// A new slot row in state `provisioning` (key and password generated and sealed). Returns its
/// id.
///
/// # Errors
///
/// Database errors.
pub async fn insert_slot(
    state: &AppState,
    m: &Managed,
    label: &str,
    quota: i64,
) -> Result<[u8; 16], SlotError> {
    let id = new_id();
    let uuid = uuid_string(&id);
    let home = format!("{}/{uuid}", m.config.home_prefix.trim_end_matches('/'));
    let (seed, public, _) = keys::generate(&format!("tdrive-managed {uuid}"))?;
    let key_ct = m.kek.seal_labeled(KEY_LABEL, &id, &seed)?;
    let password = new_password();
    let password_ct = m.kek.seal_bytes(PASSWORD_LABEL, &id, password.as_bytes())?;
    let now = state.now();
    sqlx::query(
        "INSERT INTO managed_slots (id, label, state, quota_bytes, storage_box_id, home_directory, \
         ssh_public_key, ssh_private_key_ct, password_ct, created_at, updated_at) \
         VALUES (?, ?, 'provisioning', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id[..])
    .bind(label)
    .bind(quota)
    .bind(i64::try_from(m.config.storage_box_id).unwrap_or(i64::MAX))
    .bind(&home)
    .bind(&public)
    .bind(&key_ct)
    .bind(&password_ct)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await?;
    Ok(id)
}

/// Provisions slot `id` (state `provisioning`): creates the sub-account unless it exists, reads
/// its user and host, installs the slot key, then marks the slot `ready` with a new invite code,
/// which it returns. On failure the slot goes to `error` with `last_error`.
///
/// # Errors
///
/// [`SlotError`].
pub async fn provision(state: &AppState, m: &Managed, id: &[u8; 16]) -> Result<String, SlotError> {
    let _work = m.work.lock().await;
    match provision_steps(state, m, id).await {
        Ok(()) => {
            let code = issue_invite(state, m, id, "ready").await?;
            crate::metrics::managed_slot("provisioned");
            tracing::info!(slot = %uuid_string(id), "managed storage: slot ready");
            Ok(code)
        }
        Err(e) => {
            crate::metrics::managed_slot("failed");
            tracing::warn!(slot = %uuid_string(id), error = %e.summary(), "managed storage: provisioning failed");
            let _ = sqlx::query(
                "UPDATE managed_slots SET state = 'error', last_error = ?, updated_at = ? \
                 WHERE id = ? AND state NOT IN ('deleting', 'delete_failed')",
            )
            .bind(format!("provisioning: {}", e.summary()).chars().take(500).collect::<String>())
            .bind(state.now())
            .bind(&id[..])
            .execute(&state.db)
            .await;
            Err(e)
        }
    }
}

async fn provision_steps(state: &AppState, m: &Managed, id: &[u8; 16]) -> Result<(), SlotError> {
    let box_id = m.config.storage_box_id;
    let row = load_slot(&state.db, id).await?.ok_or_else(|| anyhow::anyhow!("slot vanished"))?;
    let password = m.open_password(&row)?.ok_or_else(|| anyhow::anyhow!("no password"))?;
    let mut sub = row.subaccount_id.and_then(|s| u64::try_from(s).ok());
    if let Some(existing) = sub {
        // A retry: the sub-account may or may not exist; make its password ours again.
        match m.hetzner.reset_password(box_id, existing, &password).await {
            Ok(action) => m.hetzner.wait(action, m.action_timeout()).await?,
            Err(e) if e.is_not_found() => sub = None,
            Err(e) => return Err(e.into()),
        }
    }
    let sub = if let Some(s) = sub {
        s
    } else {
        {
            let description = format!("tdrive slot {}", row.label);
            let (sub, action) = m
                .hetzner
                .create_subaccount(box_id, &password, &row.home_directory, &description)
                .await?;
            // Recorded before waiting, so a retry never creates a second sub-account.
            sqlx::query(
                "UPDATE managed_slots SET subaccount_id = ?, username = NULL, server = NULL, \
                 updated_at = ? WHERE id = ?",
            )
            .bind(i64::try_from(sub).unwrap_or(i64::MAX))
            .bind(state.now())
            .bind(&id[..])
            .execute(&state.db)
            .await?;
            m.forget_subaccounts();
            m.hetzner.wait(action, m.action_timeout()).await?;
            sub
        }
    };
    let info = m.hetzner.subaccount(box_id, sub).await?;
    sqlx::query("UPDATE managed_slots SET username = ?, server = ?, updated_at = ? WHERE id = ?")
        .bind(&info.username)
        .bind(&info.server)
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await?;
    let ep = ssh::Endpoint { host: info.server, port: m.config.ssh_port, user: info.username };
    let auth = match &m.hooks.bootstrap_key {
        Some(k) => ssh::Auth::Key(k.clone()),
        None => ssh::Auth::Password(password),
    };
    let key = m.open_key(&row)?;
    let public: Option<String> =
        sqlx::query_scalar("SELECT ssh_public_key FROM managed_slots WHERE id = ?")
            .bind(&id[..])
            .fetch_one(&state.db)
            .await?;
    let public = public.ok_or_else(|| anyhow::anyhow!("slot has no public key"))?;
    // A new sub-account needs a while before its host name resolves and its login works
    // (seen: still "tcp connect" ~25 s after the provider's action succeeded).
    // Keep trying until PROVISION_SSH_BUDGET is spent; Retry in the panel starts over.
    let deadline = tokio::time::Instant::now() + PROVISION_SSH_BUDGET;
    let mut pause = Duration::from_secs(3);
    let fingerprint = loop {
        match ssh::install_key(&ep, &auth, &public, key.clone(), m.login_dir(), SSH_TIMEOUT).await {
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
    sqlx::query("UPDATE managed_slots SET host_key_fingerprint = ?, updated_at = ? WHERE id = ?")
        .bind(&fingerprint)
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Gives slot `id` a new invite code (expiring after `invite_ttl_days`) and sets `new_state`.
async fn issue_invite(
    state: &AppState,
    m: &Managed,
    id: &[u8; 16],
    new_state: &str,
) -> Result<String, SlotError> {
    let (display, canonical) = new_invite_code();
    let hash = invite_hash(&state.secrets.managed_invite_key, &canonical);
    let now = state.now();
    sqlx::query(
        "UPDATE managed_slots SET state = ?, last_error = NULL, invite_hash = ?, \
         invite_expires_at = ?, updated_at = ? \
         WHERE id = ? AND state NOT IN ('deleting', 'delete_failed')",
    )
    .bind(new_state)
    .bind(&hash[..])
    .bind(now + m.config.invite_ttl_days * 86_400)
    .bind(now)
    .bind(&id[..])
    .execute(&state.db)
    .await?;
    Ok(display)
}

/// Regenerates the invite of an unclaimed `ready` slot: a new sub-account password at Hetzner
/// (the old code's holder learns nothing usable) and a new code.
///
/// # Errors
///
/// [`SlotError`].
pub async fn regenerate_invite(
    state: &AppState,
    m: &Managed,
    id: &[u8; 16],
) -> Result<String, SlotError> {
    let _work = m.work.lock().await;
    let row = load_slot(&state.db, id).await?.ok_or_else(|| anyhow::anyhow!("slot vanished"))?;
    let sub = row
        .subaccount_id
        .and_then(|s| u64::try_from(s).ok())
        .ok_or_else(|| anyhow::anyhow!("slot has no sub-account"))?;
    let password = new_password();
    let action = m.hetzner.reset_password(m.config.storage_box_id, sub, &password).await?;
    m.hetzner.wait(action, m.action_timeout()).await?;
    let ct = m.kek.seal_bytes(PASSWORD_LABEL, id, password.as_bytes())?;
    sqlx::query("UPDATE managed_slots SET password_ct = ?, updated_at = ? WHERE id = ?")
        .bind(&ct)
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await?;
    issue_invite(state, m, id, "ready").await
}

// ---------------------------------------------------------------------------------------------
// removal (account deleted, or the admin deleted the slot)

/// How long a failing removal keeps retrying before the slot goes to `delete_failed`.
pub const REMOVAL_GIVE_UP_SECS: i64 = 7 * 86_400;
/// Longest pause between two removal attempts.
const REMOVAL_MAX_BACKOFF_SECS: i64 = 6 * 3600;

/// Pause before attempt `failed + 1`: 1 min, doubling, at most 6 h.
#[must_use]
pub fn removal_backoff(failed: i64) -> i64 {
    let doublings = u32::try_from(failed.saturating_sub(1).clamp(0, 16)).unwrap_or(16);
    (60i64 << doublings).min(REMOVAL_MAX_BACKOFF_SECS)
}

/// A path relative to the box root without leading or trailing `/` (Hetzner may answer either).
fn norm_path(p: &str) -> &str {
    p.trim_matches('/')
}

/// Whether `other` is `target` or lies inside it (both normalised).
fn inside_or_equal(other: &str, target: &str) -> bool {
    other == target || (!target.is_empty() && other.starts_with(&format!("{target}/")))
}

/// What a slot's removal deletes, relative to its login directory: everything (`.`) for a slot
/// the server created (its home ends in the slot's own id), otherwise only the account's folder
/// `tdrive/<hex>` (an adopted sub-account's home may hold other data), or nothing when the
/// account is unknown.
fn removal_path(slot_id: &[u8; 16], home: &str, account: Option<&[u8]>) -> Option<String> {
    let own = uuid_string(slot_id);
    if norm_path(home).rsplit('/').next() == Some(own.as_str()) {
        return Some(".".to_owned());
    }
    account.and_then(|a| <[u8; 16]>::try_from(a).ok()).map(|a| account_dir(&a))
}

/// Whether `path` is a valid removal path (`.` or `tdrive/<32 lower-case hex>`).
fn valid_removal_path(path: &str) -> bool {
    path == "."
        || path.strip_prefix("tdrive/").is_some_and(|h| {
            h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// `(state, home_directory, account_id, delete_path)` of a slot about to be marked.
type RemovalMarkRow = (String, String, Option<Vec<u8>>, Option<String>);

/// Marks slot `slot_id` for removal inside the caller's transaction: state `deleting`, unbound
/// from its account, invite and password dropped, first attempt due now. What to delete is
/// decided here, while the account is still known (a slot already being removed keeps its
/// choice). Returns false when there is no such slot.
///
/// # Errors
///
/// Database errors.
pub async fn mark_for_removal(
    conn: &mut sqlx::SqliteConnection,
    slot_id: &[u8; 16],
    now: i64,
) -> Result<bool, sqlx::Error> {
    let row: Option<RemovalMarkRow> = sqlx::query_as(
        "SELECT state, home_directory, account_id, delete_path FROM managed_slots WHERE id = ?",
    )
    .bind(&slot_id[..])
    .fetch_optional(&mut *conn)
    .await?;
    let Some((slot_state, home, account, current)) = row else { return Ok(false) };
    let path = if matches!(slot_state.as_str(), "deleting" | "delete_failed") {
        current
    } else {
        removal_path(slot_id, &home, account.as_deref())
    };
    sqlx::query(
        "UPDATE managed_slots SET state = 'deleting', account_id = NULL, invite_hash = NULL, \
         invite_expires_at = NULL, password_ct = NULL, delete_requested_at = ?, delete_path = ?, \
         delete_attempts = 0, delete_next_at = ?, last_error = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(path)
    .bind(now)
    .bind(now)
    .bind(&slot_id[..])
    .execute(&mut *conn)
    .await?;
    crate::metrics::managed_slot("removal_queued");
    Ok(true)
}

/// Marks the slot of `account` for removal (account deletion, inside its transaction). Returns
/// the slot id, if the account had one.
///
/// # Errors
///
/// Database errors.
pub async fn mark_account_slot(
    conn: &mut sqlx::SqliteConnection,
    account: &[u8; 16],
    now: i64,
) -> Result<Option<[u8; 16]>, sqlx::Error> {
    let id: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM managed_slots WHERE account_id = ?")
            .bind(&account[..])
            .fetch_optional(&mut *conn)
            .await?;
    let Some(id) = id.and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok()) else {
        return Ok(None);
    };
    mark_for_removal(conn, &id, now).await?;
    Ok(Some(id))
}

/// The admin's Delete: marks slot `id` for removal (waiting for any running provisioning or
/// invite work on slots first) and wakes the job. Returns false when there is no such slot.
///
/// # Errors
///
/// Database errors.
pub async fn request_removal(
    state: &AppState,
    m: &Managed,
    id: &[u8; 16],
) -> Result<bool, sqlx::Error> {
    let work = m.work.lock().await;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let marked = mark_for_removal(&mut tx, id, state.now()).await?;
    tx.commit().await?;
    drop(work);
    if marked {
        m.kick_removals();
    }
    Ok(marked)
}

/// What one removal attempt ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalOutcome {
    /// Data and sub-account deleted, row gone.
    Removed,
    /// Failed; another attempt is scheduled.
    Retrying,
    /// Failed for good (`delete_failed`); the admin decides.
    Failed,
    /// Nothing to do (no such slot, or not `deleting`).
    Skipped,
}

/// Why an attempt failed.
enum RemovalError {
    /// Worth another attempt (network, Hetzner 5xx, SSH).
    Retry(String),
    /// Retrying cannot help; `drop_data` also forgets what data was to be deleted (it cannot be
    /// reached any more), so the admin's next Delete only removes the row.
    Permanent { message: String, drop_data: bool },
}

impl From<SlotError> for RemovalError {
    fn from(e: SlotError) -> Self {
        if let SlotError::Internal(inner) = &e {
            tracing::error!(error = %format!("{inner:#}"), "managed storage: removal internal error");
        }
        Self::Retry(e.summary())
    }
}

impl From<sqlx::Error> for RemovalError {
    fn from(e: sqlx::Error) -> Self {
        SlotError::from(e).into()
    }
}

impl From<hetzner::Error> for RemovalError {
    fn from(e: hetzner::Error) -> Self {
        Self::Retry(e.summary())
    }
}

/// One removal attempt for slot `id` (state `deleting`): checks that the Hetzner sub-account is
/// still the slot's (same user and folder) and that no other sub-account or slot lives in the
/// folder to be emptied, switches read-only off, deletes the data over SFTP with the slot key
/// (the slot's `.ssh` last), deletes the sub-account at Hetzner and then the row. Every step is
/// idempotent; a failure schedules the next attempt with backoff, or after
/// [`REMOVAL_GIVE_UP_SECS`] (or when retrying cannot help) moves the slot to `delete_failed`.
///
/// # Errors
///
/// Database errors while recording the outcome.
pub async fn remove_slot(
    state: &AppState,
    m: &Managed,
    id: &[u8; 16],
) -> Result<RemovalOutcome, sqlx::Error> {
    let _one = m.removal.lock().await;
    let Some(row) = load_slot(&state.db, id).await? else { return Ok(RemovalOutcome::Skipped) };
    let now = state.now();
    // Not due (another run just failed and scheduled the next attempt): leave it.
    if row.state != "deleting" || row.delete_next_at.is_some_and(|t| t > now) {
        return Ok(RemovalOutcome::Skipped);
    }
    let slot = uuid_string(id);
    match removal_steps(state, m, &row).await {
        Ok(()) => {
            sqlx::query("DELETE FROM managed_slots WHERE id = ? AND state = 'deleting'")
                .bind(&id[..])
                .execute(&state.db)
                .await?;
            m.forget_subaccounts();
            crate::metrics::managed_slot("deleted");
            tracing::info!(slot = %slot, attempts = row.delete_attempts + 1, "managed storage: slot removed (data and sub-account)");
            Ok(RemovalOutcome::Removed)
        }
        Err(RemovalError::Permanent { message, drop_data }) => {
            let text: String = format!("delete: {message}").chars().take(500).collect();
            sqlx::query(
                "UPDATE managed_slots SET state = 'delete_failed', last_error = ?, \
                 delete_attempts = delete_attempts + 1, delete_next_at = NULL, \
                 delete_path = CASE WHEN ? THEN NULL ELSE delete_path END, updated_at = ? \
                 WHERE id = ? AND state = 'deleting'",
            )
            .bind(text)
            .bind(drop_data)
            .bind(now)
            .bind(&id[..])
            .execute(&state.db)
            .await?;
            crate::metrics::managed_slot("removal_failed");
            tracing::warn!(slot = %slot, "managed storage: slot removal stopped, needs the admin");
            Ok(RemovalOutcome::Failed)
        }
        Err(RemovalError::Retry(message)) => {
            let failed = row.delete_attempts + 1;
            let give_up = now - row.delete_requested_at.unwrap_or(now) >= REMOVAL_GIVE_UP_SECS;
            let text: String = format!(
                "delete (attempt {failed}{}): {message}",
                if give_up { ", giving up" } else { "" }
            )
            .chars()
            .take(500)
            .collect();
            sqlx::query(
                "UPDATE managed_slots SET state = ?, last_error = ?, delete_attempts = ?, \
                 delete_next_at = ?, updated_at = ? WHERE id = ? AND state = 'deleting'",
            )
            .bind(if give_up { "delete_failed" } else { "deleting" })
            .bind(text)
            .bind(failed)
            .bind((!give_up).then(|| now + removal_backoff(failed)))
            .bind(now)
            .bind(&id[..])
            .execute(&state.db)
            .await?;
            if give_up {
                crate::metrics::managed_slot("removal_failed");
                tracing::warn!(slot = %slot, attempts = failed, "managed storage: slot removal gave up");
                Ok(RemovalOutcome::Failed)
            } else {
                crate::metrics::managed_slot("removal_retry");
                tracing::warn!(slot = %slot, attempts = failed, error = %message, "managed storage: slot removal failed, will retry");
                Ok(RemovalOutcome::Retrying)
            }
        }
    }
}

async fn removal_steps(state: &AppState, m: &Managed, row: &SlotRow) -> Result<(), RemovalError> {
    let box_id = m.config.storage_box_id;
    if u64::try_from(row.storage_box_id).ok() != Some(box_id) {
        return Err(RemovalError::Permanent {
            message: format!(
                "the slot is on storage box {}, not the configured {box_id}; nothing was deleted",
                row.storage_box_id
            ),
            drop_data: false,
        });
    }
    // Never created at Hetzner (provisioning failed before): no sub-account, no data.
    let Some(sub) = row.subaccount_id.and_then(|s| u64::try_from(s).ok()) else { return Ok(()) };
    // Data only where the slot key was ever installed (otherwise nobody could have written any).
    let wants_data = row.delete_path.is_some()
        && row.data_deleted_at.is_none()
        && row.host_key_fingerprint.is_some();
    let info = match m.hetzner.subaccount_info(box_id, sub).await {
        Ok(i) => i,
        Err(e) if e.is_not_found() => {
            if wants_data {
                return Err(RemovalError::Permanent {
                    message: format!(
                        "the sub-account no longer exists at Hetzner, so its folder {} could not be \
                         emptied; remove it by hand, then delete the slot again",
                        row.home_directory
                    ),
                    drop_data: true,
                });
            }
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    // The sub-account must still be this slot's: same user (when known) and same folder.
    if row.username.as_deref().is_some_and(|u| u != info.username)
        || norm_path(&info.home_directory) != norm_path(&row.home_directory)
    {
        return Err(RemovalError::Permanent {
            message: format!(
                "sub-account {sub} at Hetzner has another user or folder than this slot; nothing was deleted"
            ),
            drop_data: false,
        });
    }
    if wants_data {
        remove_slot_data(state, m, row, sub, &info).await?;
    }
    let _work = m.work.lock().await;
    match m.hetzner.delete_subaccount(box_id, sub).await {
        Ok(action) => m.hetzner.wait(action, m.action_timeout()).await?,
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e.into()),
    }
    m.forget_subaccounts();
    Ok(())
}

async fn remove_slot_data(
    state: &AppState,
    m: &Managed,
    row: &SlotRow,
    sub: u64,
    info: &hetzner::SubaccountInfo,
) -> Result<(), RemovalError> {
    let id = row.id16().map_err(SlotError::from)?;
    let path = row.delete_path.as_deref().unwrap_or(".");
    let home = norm_path(&row.home_directory);
    if !valid_removal_path(path) || (path == "." && home.is_empty()) {
        return Err(RemovalError::Permanent {
            message: "the folder to delete is not a slot folder; nothing was deleted".to_owned(),
            drop_data: false,
        });
    }
    let target = match (path, home.is_empty()) {
        (".", _) => home.to_owned(),
        (p, true) => p.to_owned(),
        (p, false) => format!("{home}/{p}"),
    };
    // Nothing that belongs to another sub-account or slot may lie in the folder: their homes must
    // not be the target or inside it (a fresh list, not the admin's cache).
    let others = m.hetzner.list_subaccounts(m.config.storage_box_id).await?;
    if let Some(o) = others
        .iter()
        .find(|o| o.id != sub && inside_or_equal(norm_path(&o.home_directory), &target))
    {
        return Err(RemovalError::Permanent {
            message: format!(
                "sub-account {} has its folder inside the one to delete; nothing was deleted",
                o.id
            ),
            drop_data: false,
        });
    }
    let slots: Vec<(Vec<u8>, String)> =
        sqlx::query_as("SELECT id, home_directory FROM managed_slots WHERE id != ?")
            .bind(&id[..])
            .fetch_all(&state.db)
            .await?;
    if let Some((other, _)) = slots.iter().find(|(_, h)| inside_or_equal(norm_path(h), &target)) {
        return Err(RemovalError::Permanent {
            message: format!(
                "slot {} has its folder inside the one to delete; nothing was deleted",
                uuid_string(other)
            ),
            drop_data: false,
        });
    }
    // A read-only sub-account cannot delete.
    if row.readonly != 0 || info.readonly {
        let _work = m.work.lock().await;
        let action = m.hetzner.set_readonly(m.config.storage_box_id, sub, false).await?;
        m.hetzner.wait(action, m.action_timeout()).await?;
        sqlx::query("UPDATE managed_slots SET readonly = 0, updated_at = ? WHERE id = ?")
            .bind(state.now())
            .bind(&id[..])
            .execute(&state.db)
            .await?;
    }
    let Some(pinned) = row.host_key_fingerprint.as_deref() else { return Ok(()) };
    let key = m.open_key(row).map_err(SlotError::from)?;
    let ep = ssh::Endpoint {
        host: info.server.clone(),
        port: m.config.ssh_port,
        user: info.username.clone(),
    };
    let dir = m.removal_dir(&row.home_directory);
    // `.ssh` holds the slot key: it goes last, after the rest is recorded as deleted, so an
    // interrupted run can still log in for the retry.
    let keep: &[&str] = if path == "." { &[".ssh"] } else { &[] };
    let removed = ssh::remove_data(&ep, pinned, key.clone(), &dir, path, keep, SSH_TIMEOUT)
        .await
        .map_err(|e| RemovalError::Retry(format!("ssh: {e}")))?;
    sqlx::query("UPDATE managed_slots SET data_deleted_at = ?, updated_at = ? WHERE id = ?")
        .bind(state.now())
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await?;
    tracing::info!(slot = %uuid_string(&id), files = removed.files, dirs = removed.dirs, whole_home = path == ".", "managed storage: slot data deleted");
    if path == "." {
        // Best effort: deleting the sub-account next ends every access anyway.
        if let Err(e) = ssh::remove_data(&ep, pinned, key, &dir, ".ssh", &[], SSH_TIMEOUT).await {
            tracing::warn!(slot = %uuid_string(&id), error = %e, "managed storage: removing the slot's .ssh failed");
        }
    }
    Ok(())
}

/// Runs every due removal (`deleting`, next attempt reached), oldest first. Returns how many
/// slots were removed.
pub async fn run_due_removals(state: &AppState, m: &Managed) -> usize {
    let ids: Vec<Vec<u8>> = match sqlx::query_scalar(
        "SELECT id FROM managed_slots WHERE state = 'deleting' AND coalesce(delete_next_at, 0) <= ? \
         ORDER BY delete_next_at",
    )
    .bind(state.now())
    .fetch_all(&state.db)
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "managed storage: listing removals failed");
            return 0;
        }
    };
    let mut removed = 0;
    for id in ids {
        if state.shutdown.is_cancelled() {
            break;
        }
        let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) else { continue };
        match remove_slot(state, m, &id).await {
            Ok(RemovalOutcome::Removed) => removed += 1,
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "managed storage: recording a removal failed"),
        }
    }
    removed
}

// ---------------------------------------------------------------------------------------------
// adopting an existing sub-account

/// `POST /admin/v1/slots/adopt`: a sub-account of the box that an account connected to before
/// managed storage (password typed in the app) becomes that account's slot.
#[derive(Debug, Clone)]
pub struct AdoptRequest {
    /// Hetzner's sub-account id.
    pub subaccount_id: u64,
    /// The account it belongs to.
    pub account: [u8; 16],
    /// Slot label (validated).
    pub label: String,
    /// Quota in bytes (validated).
    pub quota: i64,
    /// Bind even if `tdrive/<account hex>` is not on the sub-account.
    pub force: bool,
}

/// Why adoption did not bind (besides [`SlotError`]).
#[derive(Debug, thiserror::Error)]
pub enum AdoptError {
    /// The sub-account already belongs to a slot.
    #[error("the sub-account already has a slot")]
    SubaccountManaged,
    /// The account already has a slot.
    #[error("the account already has a slot")]
    AccountManaged,
    /// No such account.
    #[error("no such account")]
    AccountUnknown,
    /// Hetzner does not know the sub-account.
    #[error("no such sub-account")]
    SubaccountUnknown,
    /// `tdrive/<account hex>` is not on the sub-account and `force` was not set.
    #[error("the account's folder is not on the sub-account")]
    FolderMissing {
        /// `tdrive/<account hex>`.
        account_dir: String,
        /// Whether it exists (always false here).
        account_found: bool,
        /// Whether the legacy `tdrive/v1` exists.
        legacy_found: bool,
    },
    /// A Hetzner, SSH or internal failure.
    #[error(transparent)]
    Slot(#[from] SlotError),
}

impl From<sqlx::Error> for AdoptError {
    fn from(e: sqlx::Error) -> Self {
        Self::Slot(e.into())
    }
}

/// The account's folder on a storage, as the apps name it (`tdrive/<32 lower-case hex>`;
/// `tcore-app` `storage::account_root` without `/v1`).
#[must_use]
pub fn account_dir(account: &[u8; 16]) -> String {
    format!("tdrive/{}", crate::crypto::hex(account))
}

/// Adopts sub-account `req.subaccount_id` for `req.account`: a slot row (`provisioning`), a new
/// sub-account password at Hetzner (only held in memory, never stored), one SSH login with it
/// that checks for the account's folder and only then installs the slot key, pins the host key
/// and binds the slot (`claimed`). Then measures once (a failed measurement does not fail the
/// adoption). On any failure or refusal the slot row is removed again. Returns the slot id.
///
/// # Errors
///
/// [`AdoptError`].
pub async fn adopt(
    state: &AppState,
    m: &Managed,
    req: &AdoptRequest,
) -> Result<[u8; 16], AdoptError> {
    let work = m.work.lock().await;
    let sub_i64 = i64::try_from(req.subaccount_id).map_err(|_| AdoptError::SubaccountUnknown)?;
    let taken: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT id FROM managed_slots WHERE subaccount_id = ? AND storage_box_id = ?",
    )
    .bind(sub_i64)
    .bind(i64::try_from(m.config.storage_box_id).unwrap_or(i64::MAX))
    .fetch_optional(&state.db)
    .await?;
    if taken.is_some() {
        return Err(AdoptError::SubaccountManaged);
    }
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE id = ?")
        .bind(&req.account[..])
        .fetch_optional(&state.db)
        .await?;
    if known.is_none() {
        return Err(AdoptError::AccountUnknown);
    }
    if slot_of_account(&state.db, &req.account).await?.is_some() {
        return Err(AdoptError::AccountManaged);
    }
    let info = match m.hetzner.subaccount_info(m.config.storage_box_id, req.subaccount_id).await {
        Ok(i) => i,
        Err(e) if e.is_not_found() => return Err(AdoptError::SubaccountUnknown),
        Err(e) => return Err(SlotError::from(e).into()),
    };

    let id = new_id();
    let uuid = uuid_string(&id);
    let (seed, public, _) =
        keys::generate(&format!("tdrive-managed {uuid}")).map_err(SlotError::from)?;
    let key_ct = m.kek.seal_labeled(KEY_LABEL, &id, &seed).map_err(SlotError::from)?;
    let now = state.now();
    sqlx::query(
        "INSERT INTO managed_slots (id, label, state, quota_bytes, storage_box_id, subaccount_id, \
         username, server, home_directory, ssh_public_key, ssh_private_key_ct, readonly, \
         created_at, updated_at) VALUES (?, ?, 'provisioning', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id[..])
    .bind(&req.label)
    .bind(req.quota)
    .bind(i64::try_from(m.config.storage_box_id).unwrap_or(i64::MAX))
    .bind(sub_i64)
    .bind(&info.username)
    .bind(&info.server)
    .bind(&info.home_directory)
    .bind(&public)
    .bind(&key_ct)
    .bind(i64::from(info.readonly))
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await?;
    tracing::info!(slot = %uuid, acct = %state.acct_tag(&req.account), force = req.force, "managed storage: adopting a sub-account");

    let result = adopt_steps(state, m, &id, &info, &public, req).await;
    let outcome = match result {
        Ok(fingerprint) => bind_adopted(state, &id, req, &fingerprint).await,
        Err(e) => Err(e),
    };
    if let Err(e) = &outcome {
        let _ = sqlx::query("DELETE FROM managed_slots WHERE id = ?")
            .bind(&id[..])
            .execute(&state.db)
            .await;
        tracing::warn!(slot = %uuid, error = %e, "managed storage: adoption failed, slot removed");
        if matches!(e, AdoptError::Slot(_)) {
            crate::metrics::managed_slot("failed");
        }
    }
    m.forget_subaccounts();
    drop(work);
    outcome?;
    crate::metrics::managed_slot("adopted");
    tracing::info!(slot = %uuid, "managed storage: sub-account adopted");
    // The first measurement right away; its failure only lands in last_error.
    let _ = measure_slot(state, m, &id).await;
    Ok(id)
}

async fn adopt_steps(
    state: &AppState,
    m: &Managed,
    id: &[u8; 16],
    info: &hetzner::SubaccountInfo,
    public: &str,
    req: &AdoptRequest,
) -> Result<String, AdoptError> {
    let password = new_password();
    let action = m
        .hetzner
        .reset_password(m.config.storage_box_id, info.id, &password)
        .await
        .map_err(SlotError::from)?;
    m.hetzner.wait(action, m.action_timeout()).await.map_err(SlotError::from)?;
    let row = load_slot(&state.db, id)
        .await?
        .ok_or_else(|| SlotError::from(anyhow::anyhow!("slot vanished")))?;
    let key = m.open_key(&row).map_err(SlotError::from)?;
    let ep = ssh::Endpoint {
        host: info.server.clone(),
        port: m.config.ssh_port,
        user: info.username.clone(),
    };
    let auth = match &m.hooks.bootstrap_key {
        Some(k) => ssh::Auth::Key(k.clone()),
        None => ssh::Auth::Password(password),
    };
    let account_dir = account_dir(&req.account);
    let paths = [account_dir.as_str(), "tdrive/v1"];
    // A reset password can take a moment before the box accepts it: same budget as provisioning.
    let deadline = tokio::time::Instant::now() + PROVISION_SSH_BUDGET;
    let mut pause = Duration::from_secs(3);
    let adoption = loop {
        let proceed = |found: &[bool]| req.force || found.first().copied().unwrap_or(false);
        match ssh::adopt_install(
            &ep,
            &auth,
            public,
            key.clone(),
            m.login_dir(),
            &paths,
            proceed,
            SSH_TIMEOUT,
        )
        .await
        {
            Ok(a) => break a,
            Err(ssh::Error::Auth | ssh::Error::Connect(_))
                if tokio::time::Instant::now() + pause < deadline =>
            {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(10));
            }
            Err(e) => return Err(SlotError::from(e).into()),
        }
    };
    match adoption {
        ssh::Adoption::Installed { fingerprint, found } => {
            if !found.first().copied().unwrap_or(false) {
                tracing::warn!(slot = %uuid_string(id), legacy = found.get(1).copied().unwrap_or(false), "managed storage: adopting without the account's folder (force)");
            }
            Ok(fingerprint)
        }
        ssh::Adoption::Refused { found } => Err(AdoptError::FolderMissing {
            account_dir,
            account_found: found.first().copied().unwrap_or(false),
            legacy_found: found.get(1).copied().unwrap_or(false),
        }),
    }
}

async fn bind_adopted(
    state: &AppState,
    id: &[u8; 16],
    req: &AdoptRequest,
    fingerprint: &str,
) -> Result<(), AdoptError> {
    let now = state.now();
    let n = sqlx::query(
        "UPDATE managed_slots SET state = 'claimed', account_id = ?, claimed_at = ?, \
         host_key_fingerprint = ?, last_error = NULL, updated_at = ? \
         WHERE id = ? AND state = 'provisioning' AND EXISTS (SELECT 1 FROM accounts WHERE id = ?) \
         AND NOT EXISTS (SELECT 1 FROM managed_slots WHERE account_id = ?)",
    )
    .bind(&req.account[..])
    .bind(now)
    .bind(fingerprint)
    .bind(now)
    .bind(&id[..])
    .bind(&req.account[..])
    .bind(&req.account[..])
    .execute(&state.db)
    .await?
    .rows_affected();
    if n == 1 {
        return Ok(());
    }
    // Lost a race: the account claimed an invite meanwhile, or was deleted.
    let known: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE id = ?")
        .bind(&req.account[..])
        .fetch_optional(&state.db)
        .await?;
    Err(if known.is_some() { AdoptError::AccountManaged } else { AdoptError::AccountUnknown })
}

// ---------------------------------------------------------------------------------------------
// measuring and enforcement

/// Measures slot `id` (`ready` or `claimed`) with `du`, stores the result and applies the hard
/// limit. A failure is recorded in `last_error`.
///
/// # Errors
///
/// [`SlotError`] for the measurement; a failed read-only switch is only recorded.
pub async fn measure_slot(state: &AppState, m: &Managed, id: &[u8; 16]) -> Result<(), SlotError> {
    let _work = m.work.lock().await;
    let row = load_slot(&state.db, id).await?.ok_or_else(|| anyhow::anyhow!("slot vanished"))?;
    if !matches!(row.state.as_str(), "ready" | "claimed") {
        // Being removed meanwhile (or not provisioned): nothing to measure.
        return Ok(());
    }
    let result = measure_row(m, &row).await;
    let bytes = match result {
        Ok(b) => b,
        Err(e) => {
            crate::metrics::managed_measure("failed");
            tracing::warn!(slot = %uuid_string(id), error = %e.summary(), "managed storage: measuring failed");
            set_error(state, id, "measure", &e.summary()).await;
            return Err(e);
        }
    };
    crate::metrics::managed_measure("ok");
    sqlx::query(
        "UPDATE managed_slots SET used_bytes = ?, measured_at = ?, last_error = NULL, updated_at = ? \
         WHERE id = ?",
    )
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .bind(state.now())
    .bind(state.now())
    .bind(&id[..])
    .execute(&state.db)
    .await?;
    enforce_locked(state, m, id).await;
    Ok(())
}

async fn measure_row(m: &Managed, row: &SlotRow) -> Result<u64, SlotError> {
    let (Some(user), Some(host), Some(pinned)) =
        (&row.username, &row.server, &row.host_key_fingerprint)
    else {
        return Err(anyhow::anyhow!("slot is not provisioned").into());
    };
    let key = m.open_key(row)?;
    let ep = ssh::Endpoint { host: host.clone(), port: m.config.ssh_port, user: user.clone() };
    match tokio::time::timeout(
        MEASURE_TIMEOUT,
        ssh::measure(&ep, pinned, key, &m.config.du_command, m.login_dir(), SSH_TIMEOUT),
    )
    .await
    {
        Err(_) => Err(ssh::Error::Timeout.into()),
        Ok(r) => Ok(r?),
    }
}

/// Re-evaluates the read-only switch of slot `id` (after a quota change). A failure is
/// recorded in `last_error`.
pub async fn enforce(state: &AppState, m: &Managed, id: &[u8; 16]) {
    let _work = m.work.lock().await;
    enforce_locked(state, m, id).await;
}

async fn enforce_locked(state: &AppState, m: &Managed, id: &[u8; 16]) {
    if let Err(e) = enforce_steps(state, m, id).await {
        tracing::warn!(slot = %uuid_string(id), error = %e.summary(), "managed storage: read-only switch failed");
        set_error(state, id, "readonly", &e.summary()).await;
    }
}

/// Whether a slot with `used` of `quota` must be read-only.
#[must_use]
pub fn over_hard_limit(used: i64, quota: i64, hard_limit_percent: u32) -> bool {
    hard_limit_percent > 0
        && i128::from(used) * 100 >= i128::from(quota) * i128::from(hard_limit_percent)
}

async fn enforce_steps(state: &AppState, m: &Managed, id: &[u8; 16]) -> Result<(), SlotError> {
    let Some(row) = load_slot(&state.db, id).await? else { return Ok(()) };
    if !matches!(row.state.as_str(), "ready" | "claimed") {
        return Ok(());
    }
    let (Some(used), Some(sub)) = (row.used_bytes, row.subaccount_id) else { return Ok(()) };
    let want = over_hard_limit(used, row.quota_bytes, m.config.hard_limit_percent);
    if want == (row.readonly != 0) {
        return Ok(());
    }
    let sub = u64::try_from(sub).map_err(|_| anyhow::anyhow!("bad sub-account id"))?;
    let action = m.hetzner.set_readonly(m.config.storage_box_id, sub, want).await?;
    m.hetzner.wait(action, m.action_timeout()).await?;
    // A successful switch also clears an earlier "readonly: …" error (other errors stay).
    sqlx::query(
        "UPDATE managed_slots SET readonly = ?, updated_at = ?, \
         last_error = CASE WHEN last_error LIKE 'readonly:%' THEN NULL ELSE last_error END \
         WHERE id = ?",
    )
    .bind(i64::from(want))
    .bind(state.now())
    .bind(&id[..])
    .execute(&state.db)
    .await?;
    crate::metrics::managed_readonly(if want { "on" } else { "off" });
    tracing::info!(slot = %uuid_string(id), readonly = want, "managed storage: read-only switched");
    Ok(())
}

/// Deletes sub-account passwords that are no longer needed: `password_retention_hours` after a
/// claim. Returns how many were wiped.
///
/// # Errors
///
/// Database errors.
pub async fn housekeeping(state: &AppState, m: &Managed) -> Result<u64, sqlx::Error> {
    let now = state.now();
    let n = sqlx::query(
        "UPDATE managed_slots SET password_ct = NULL, updated_at = ? \
         WHERE password_ct IS NOT NULL AND claimed_at IS NOT NULL AND claimed_at <= ?",
    )
    .bind(now)
    .bind(now - m.config.password_retention_hours * 3600)
    .execute(&state.db)
    .await?
    .rows_affected();
    if n > 0 {
        tracing::info!(wiped = n, "managed storage: sub-account passwords deleted after retention");
    }
    Ok(n)
}

/// Measures every `ready` and `claimed` slot, one after another, least recently measured first.
pub async fn measure_all(state: &AppState, m: &Managed) {
    let ids: Vec<Vec<u8>> = match sqlx::query_scalar(
        "SELECT id FROM managed_slots WHERE state IN ('ready', 'claimed') \
         ORDER BY measured_at IS NOT NULL, measured_at",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "managed storage: listing slots failed");
            return;
        }
    };
    for id in ids {
        if state.shutdown.is_cancelled() {
            break;
        }
        if let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) {
            // Errors are recorded per slot.
            let _ = measure_slot(state, m, &id).await;
        }
    }
}

/// Starts the measuring loop, the password housekeeping and the removal job on the state's
/// tasks. The removal job runs at start (removals survive restarts), when woken and every minute.
pub fn spawn_background(state: &AppState, m: &Arc<Managed>) {
    {
        let state = state.clone();
        let m = m.clone();
        state.tasks.clone().spawn(async move {
            loop {
                tokio::select! {
                    () = state.shutdown.cancelled() => break,
                    _ = run_due_removals(&state, &m) => {}
                }
                tokio::select! {
                    () = state.shutdown.cancelled() => break,
                    () = m.removal_kick.notified() => {}
                    () = tokio::time::sleep(Duration::from_mins(1)) => {}
                }
            }
        });
    }
    let state = state.clone();
    let m = m.clone();
    let tasks = state.tasks.clone();
    tasks.spawn(async move {
        let interval = Duration::from_secs(m.config.measure_interval_secs.max(60));
        let mut tick = tokio::time::interval(Duration::from_mins(1));
        let mut last_measure: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                () = state.shutdown.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(e) = housekeeping(&state, &m).await {
                        tracing::error!(error = %e, "managed storage housekeeping failed");
                    }
                    let due = last_measure.is_none_or(|t| t.elapsed() >= interval);
                    if due {
                        last_measure = Some(tokio::time::Instant::now());
                        tokio::select! {
                            () = state.shutdown.cancelled() => break,
                            () = measure_all(&state, &m) => {}
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_and_days() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_766_052_000), "2025-12-18T10:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(day_string(20_440), "2025-12-18");
    }

    #[test]
    fn invite_codes_round_trip_loosely() {
        for _ in 0..200 {
            let (display, body) = new_invite_code();
            assert_eq!(display.len(), 18);
            assert!(display.starts_with("TDM-"));
            assert_eq!(canonical_invite(&display).as_deref(), Some(body.as_str()));
            assert_eq!(canonical_invite(&display.to_lowercase()).as_deref(), Some(body.as_str()));
            let spaced = display.replace('-', " ");
            assert_eq!(canonical_invite(&spaced).as_deref(), Some(body.as_str()));
            assert_eq!(canonical_invite(&body).as_deref(), Some(body.as_str()));
        }
        assert_eq!(canonical_invite("tdm-0ilo-0000-0000").as_deref(), Some("011000000000"));
        assert_eq!(canonical_invite("TDM-UUUU-0000-0000"), None, "U is not Crockford");
        assert_eq!(canonical_invite("TDM-0000-0000"), None);
        assert_eq!(canonical_invite(""), None);
    }

    #[test]
    fn passwords_mix_character_classes() {
        let p = new_password();
        assert_eq!(p.len(), 32);
        assert!(p.bytes().any(|b| b.is_ascii_uppercase()));
        assert!(p.bytes().any(|b| b.is_ascii_lowercase()));
        assert!(p.bytes().any(|b| b.is_ascii_digit()));
        assert_ne!(*new_password(), *p);
    }

    #[test]
    fn removal_scope_and_guards() {
        let id = [7u8; 16];
        let own = format!("tdrive-users/{}", uuid_string(&id));
        let acct = [0xabu8; 16];
        assert_eq!(removal_path(&id, &own, Some(&acct)).as_deref(), Some("."));
        assert_eq!(removal_path(&id, &format!("/{own}/"), None).as_deref(), Some("."));
        let adopted = removal_path(&id, "riso", Some(&acct)).unwrap();
        assert_eq!(adopted, format!("tdrive/{}", "ab".repeat(16)));
        assert!(valid_removal_path(&adopted) && valid_removal_path("."));
        assert_eq!(removal_path(&id, "riso", None), None, "unknown account: no data");
        assert_eq!(removal_path(&id, "", Some(&acct)).as_deref(), Some(adopted.as_str()));
        for bad in
            ["", "..", "tdrive", "tdrive/../x", "tdrive/ABABABABABABABABABABABABABABABAB", "/"]
        {
            assert!(!valid_removal_path(bad), "{bad}");
        }
        assert!(inside_or_equal("a/b", "a/b"));
        assert!(inside_or_equal("a/b/c", "a/b"));
        assert!(!inside_or_equal("a/bc", "a/b"));
        assert!(!inside_or_equal("a", "a/b"), "a parent may see the folder but owns nothing in it");
        assert!(!inside_or_equal("", "a/b"));
        assert_eq!(removal_backoff(1), 60);
        assert_eq!(removal_backoff(2), 120);
        assert_eq!(removal_backoff(9), 60 << 8);
        assert_eq!(removal_backoff(40), 6 * 3600);
    }

    #[test]
    fn hard_limit() {
        let gib = 1i64 << 30;
        assert!(!over_hard_limit(gib, gib, 110));
        assert!(over_hard_limit(gib * 11 / 10 + 1, gib, 110));
        assert!(!over_hard_limit(gib * 100, gib, 0), "0 disables");
    }
}
