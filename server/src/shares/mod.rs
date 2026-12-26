// SPDX-License-Identifier: AGPL-3.0-or-later
//! Share links (byte formats in `docs/format/shares.md`).
//!
//! The sender's device writes an encrypted share folder on its own box
//! (`<root>/shares/<share id hex>/`) and registers the share here. The server keeps a **share
//! reader** SSH key per account that it uses only to read files of registered, live shares, and
//! serves that ciphertext on a **separate public listener** to whoever presents the access token
//! derived from the link's secret. It never receives the secret or any key that decrypts.
//!
//! - [`reader`]: the reader key (enable with re-auth, verify with a probe file, remove);
//! - [`sftp_read`]: the read-only SFTP client and its connection pool;
//! - [`api`]: the owner API on the main listener (`/v1/shares…`);
//! - [`public`]: the share listener (public API, static viewer, `robots.txt`, AASA);
//! - [`limits`]: request rates, stream slots, daily egress, stream registry;
//! - [`static_files`]: the viewer's files and response headers;
//! - [`cli`]: takedown, reports, account blocks (`tdrive-server shares …`).
//!
//! What the server can and cannot do with this capability is in `server/README.md` ("Share links:
//! what the server sees and can do").

pub mod api;
pub mod cli;
pub mod limits;
pub mod public;
pub mod reader;
pub mod sftp_read;
pub mod static_files;

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::config::SharesConfig;
use crate::gateway::GatewayKek;

/// AAD label of the reader key's seed under the gateway key-encryption key.
pub const READER_AAD_LABEL: &[u8] = b"tdrive-server/share-reader/v1";
/// Largest sealed share record (`shares.md` §8).
pub const MAX_RECORD: usize = 32_768;
/// Reports stored per share at most; further ones are dropped (still `202`).
pub const REPORTS_PER_SHARE: i64 = 100;
/// Takedown reason codes.
pub const TAKEDOWN_REASONS: &[&str] =
    &["illegal_content", "copyright", "malware", "abuse", "terms", "legal_order", "other"];
/// Report categories.
pub const REPORT_CATEGORIES: &[&str] =
    &["illegal_content", "copyright", "malware", "abuse", "other"];
/// The `reason` of a share whose account the operator blocked.
pub const ACCOUNT_BLOCKED: &str = "account_blocked";

/// Share-link state shared by the owner API, the share listener and the background tasks.
#[derive(Debug)]
pub struct Shares {
    /// `[shares]`.
    pub config: SharesConfig,
    /// Encrypts the reader keys' seeds (the gateway's key-encryption key, another AAD label).
    pub kek: GatewayKek,
    /// Read-only SFTP connections.
    pub pool: sftp_read::Pool,
    /// Rate limiters.
    pub rates: limits::Rates,
    /// Concurrent stream slots.
    pub streams: limits::StreamCounts,
    /// Daily egress.
    pub egress: limits::Egress,
    /// Streams in progress.
    pub registry: Arc<limits::StreamRegistry>,
    /// Reports received beyond the mail budget, for the hourly digest.
    pub reports_waiting: std::sync::atomic::AtomicU64,
}

impl Shares {
    /// Builds the state; streams stop when `shutdown` is cancelled.
    #[must_use]
    pub fn new(
        config: SharesConfig,
        kek: GatewayKek,
        shutdown: &tokio_util::sync::CancellationToken,
    ) -> Self {
        Self {
            pool: sftp_read::Pool::new(&config),
            rates: limits::Rates::new(&config),
            streams: limits::StreamCounts::new(&config),
            egress: limits::Egress::new(&config),
            registry: Arc::new(limits::StreamRegistry::new(shutdown.child_token())),
            reports_waiting: std::sync::atomic::AtomicU64::new(0),
            kek,
            config,
        }
    }

    /// The host part of `public_url` (for the reader key comment).
    #[must_use]
    pub fn public_host(&self) -> Option<String> {
        self.config
            .public_url
            .as_deref()
            .and_then(|u| u.split("://").nth(1))
            .map(|h| h.trim_end_matches('/').to_owned())
    }
}

/// The share-link state, or `404` when `shares.enabled = false` (every share route then answers
/// `404`: the feature is off by default).
///
/// # Errors
///
/// `404 not_found`.
pub fn enabled(state: &AppState) -> crate::error::ApiResult<Arc<Shares>> {
    state.shares.clone().ok_or_else(crate::error::ApiError::not_found)
}

/// Share kinds (`/p` photos, `/f` files).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 1, `photos`.
    Photos,
    /// 2, `files`.
    Files,
}

impl Kind {
    /// From the API name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "photos" => Some(Self::Photos),
            "files" => Some(Self::Files),
            _ => None,
        }
    }

    /// From the stored number.
    #[must_use]
    pub fn from_db(n: i64) -> Self {
        if n == 2 { Self::Files } else { Self::Photos }
    }

    /// The stored number.
    #[must_use]
    pub const fn to_db(self) -> i64 {
        match self {
            Self::Photos => 1,
            Self::Files => 2,
        }
    }

    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Photos => "photos",
            Self::Files => "files",
        }
    }
}

/// The state of a share at a moment (11.3.1 step 4: removed before revoked
/// before expired).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareState {
    /// Served.
    Active,
    /// `now ≥ expires_at`.
    Expired,
    /// Revoked by the owner (final).
    Revoked,
    /// Taken down by the operator, or the account is blocked; the reason code.
    Removed(String),
}

impl ShareState {
    /// The API name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Removed(_) => "removed",
        }
    }
}

/// A row of `shares` with the account's block.
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub struct ShareRow {
    pub id: [u8; 16],
    pub account_id: [u8; 16],
    pub kind: Kind,
    pub access_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub taken_down_at: Option<i64>,
    pub takedown_reason: Option<String>,
    pub manifest_name: String,
    pub record_version: i64,
    pub blocked: bool,
}

type RawRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    Vec<u8>,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
    Option<String>,
    String,
    i64,
    i64,
);

impl ShareRow {
    fn from_raw(r: RawRow) -> Option<Self> {
        Some(Self {
            id: r.0.as_slice().try_into().ok()?,
            account_id: r.1.as_slice().try_into().ok()?,
            kind: Kind::from_db(r.2),
            access_hash: r.3,
            created_at: r.4,
            expires_at: r.5,
            revoked_at: r.6,
            taken_down_at: r.7,
            takedown_reason: r.8,
            manifest_name: r.9,
            record_version: r.10,
            blocked: r.11 != 0,
        })
    }

    /// Loads one share.
    ///
    /// # Errors
    ///
    /// Database errors.
    pub async fn load<'e, E>(db: E, id: &[u8; 16]) -> Result<Option<Self>, sqlx::Error>
    where
        E: sqlx::Executor<'e, Database = Sqlite>,
    {
        let row: Option<RawRow> =
            sqlx::query_as(
                "SELECT s.id, s.account_id, s.kind, s.access_hash, s.created_at, s.expires_at, s.revoked_at, \
                 s.taken_down_at, s.takedown_reason, s.manifest_name, s.record_version, \
                 EXISTS (SELECT 1 FROM share_account_blocks b WHERE b.account_id = s.account_id) \
                 FROM shares s WHERE s.id = ?",
            )
                .bind(&id[..])
                .fetch_optional(db)
                .await?;
        Ok(row.and_then(Self::from_raw))
    }

    /// The state at `now`.
    #[must_use]
    pub fn state(&self, now: i64) -> ShareState {
        if self.taken_down_at.is_some() {
            ShareState::Removed(self.takedown_reason.clone().unwrap_or_else(|| "other".to_owned()))
        } else if self.blocked {
            ShareState::Removed(ACCOUNT_BLOCKED.to_owned())
        } else if self.revoked_at.is_some() {
            ShareState::Revoked
        } else if now >= self.expires_at {
            ShareState::Expired
        } else {
            ShareState::Active
        }
    }
}

/// The share id as in the link: 22 canonical base64url characters.
#[must_use]
pub fn parse_share_id(text: &str) -> Option<[u8; 16]> {
    tcore_share::ShareId::from_base64(text).ok().map(|id| id.0)
}

/// The share id in the API and the link.
#[must_use]
pub fn share_id_text(id: &[u8; 16]) -> String {
    tcore_share::ShareId(*id).to_base64()
}

/// The log tag of a share: 8 hex digits of an HMAC of the id under the daily-rotating log key
/// (never the id itself).
#[must_use]
pub fn share_tag(state: &AppState, id: &[u8]) -> String {
    let mac = state.secrets.log_tag_key(state.clock.today()).mac(&[b"share", id]);
    crate::crypto::hex(&mac[..4])
}

/// Replaces every `#` followed by 43 base64url characters (a link's key) by
/// `#[link key removed]`, so the database never keeps a key a reporter pasted.
#[must_use]
pub fn redact_link_keys(text: &str) -> String {
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut copied = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && i + 43 < bytes.len() + 1 && bytes[i + 1..].len() >= 43 {
            let candidate = &bytes[i + 1..i + 44];
            let followed_by_b64 = bytes.get(i + 44).is_some_and(|b| is_b64(*b));
            if candidate.iter().all(|b| is_b64(*b)) && !followed_by_b64 {
                out.push_str(&text[copied..i]);
                out.push_str("#[link key removed]");
                i += 44;
                copied = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    out
}

/// Inside the account-deletion transaction: the account's shares become tombstones (their ids
/// can never be registered again) and the reports about them are deleted. The cascade removes the
/// rest (reader, shares, egress, block).
///
/// # Errors
///
/// Database errors.
pub async fn on_account_delete(
    tx: &mut Transaction<'static, Sqlite>,
    account: &[u8; 16],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM share_reports WHERE share_id IN (SELECT id FROM shares WHERE account_id = ?)",
    )
    .bind(&account[..])
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT OR IGNORE INTO share_tombstones (id) SELECT id FROM shares WHERE account_id = ?",
    )
    .bind(&account[..])
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// After an account was deleted: open public streams are aborted and the reader's connections
/// closed.
pub async fn after_account_deleted(state: &AppState, account: &[u8; 16]) {
    if let Some(shares) = &state.shares {
        shares.registry.cancel_account(account);
        shares.pool.drop_account(account).await;
        shares.egress.forget_account(account);
    }
}

/// Hourly: ended shares older than `retention_days` become tombstones, egress rows older than 8
/// days and reports older than `report_retention_days` are deleted. Runs also with shares
/// disabled (rows of an earlier configuration still age out).
///
/// # Errors
///
/// Database errors.
pub async fn cleanup(state: &AppState) -> Result<(), sqlx::Error> {
    let now = state.now();
    let c = state.shares.as_ref().map_or_else(SharesConfig::default, |s| s.config.clone());
    let cutoff = now - c.retention_days * 86_400;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    // Ended = revoked, taken down, or expired (a taken-down share stays listed for retention_days
    // after its takedown, so a mistaken takedown can still be undone).
    sqlx::query(
        "INSERT OR IGNORE INTO share_tombstones (id) SELECT id FROM shares WHERE \
         (revoked_at IS NOT NULL AND revoked_at < ?1) OR (taken_down_at IS NOT NULL AND taken_down_at < ?1) \
         OR (expires_at < ?1 AND taken_down_at IS NULL)",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM shares WHERE (revoked_at IS NOT NULL AND revoked_at < ?1) \
         OR (taken_down_at IS NOT NULL AND taken_down_at < ?1) OR (expires_at < ?1 AND taken_down_at IS NULL)",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    sqlx::query("DELETE FROM share_egress_daily WHERE day < ?")
        .bind(state.clock.today() - 7)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM share_reports WHERE created_at < ?")
        .bind(now - c.report_retention_days * 86_400)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Starts the background work: egress flushes, idle connection closing, memory pruning and the
/// hourly report digest.
pub fn spawn_background(state: &AppState, shares: &Arc<Shares>) {
    let s = state.clone();
    let sh = shares.clone();
    state.tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        let mut n: u64 = 0;
        loop {
            tokio::select! {
                () = s.shutdown.cancelled() => {
                    sh.egress.flush(&s.db).await;
                    break;
                }
                _ = tick.tick() => {}
            }
            n += 1;
            sh.egress.flush(&s.db).await;
            sh.pool.close_idle(Duration::from_mins(1)).await;
            if n.is_multiple_of(12) {
                sh.rates.prune();
                sh.egress.prune(s.clock.today());
            }
            if n.is_multiple_of(720) {
                public::send_report_digest(&s, &sh);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_keys_are_removed_from_report_text() {
        let key = "uMcUol55rGeC7Rw4LLkKheLr_QK3NL6CGrk1RaTglTo";
        assert_eq!(key.len(), 43);
        let text = format!("see https://share.example/p/PlwpqHamaT3csS6VKi80Vw#{key} please");
        let out = redact_link_keys(&text);
        assert_eq!(
            out,
            "see https://share.example/p/PlwpqHamaT3csS6VKi80Vw#[link key removed] please"
        );
        assert!(!out.contains(key));
        let two = format!("#{key}#{key}");
        assert_eq!(redact_link_keys(&two), "#[link key removed]#[link key removed]");
        assert_eq!(redact_link_keys(&format!("#{key}")), "#[link key removed]");
        // Not a 43-character key: kept as written.
        assert_eq!(redact_link_keys("#short"), "#short");
        let longer = format!("#{key}A");
        assert_eq!(redact_link_keys(&longer), longer, "44 characters is not a v1 key");
        assert_eq!(redact_link_keys("čšž #ü"), "čšž #ü", "UTF-8 untouched");
        let unicode_before = format!("ľ#{key}ľ");
        assert_eq!(redact_link_keys(&unicode_before), "ľ#[link key removed]ľ");
    }

    #[test]
    fn states_in_order() {
        let mut r = ShareRow {
            id: [1; 16],
            account_id: [2; 16],
            kind: Kind::Photos,
            access_hash: vec![0; 32],
            created_at: 0,
            expires_at: 100,
            revoked_at: None,
            taken_down_at: None,
            takedown_reason: None,
            manifest_name: String::new(),
            record_version: 1,
            blocked: false,
        };
        assert_eq!(r.state(99), ShareState::Active);
        assert_eq!(r.state(100), ShareState::Expired);
        r.revoked_at = Some(50);
        assert_eq!(r.state(60), ShareState::Revoked);
        r.blocked = true;
        assert_eq!(r.state(60), ShareState::Removed(ACCOUNT_BLOCKED.into()));
        r.taken_down_at = Some(70);
        r.takedown_reason = Some("copyright".into());
        assert_eq!(r.state(200), ShareState::Removed("copyright".into()));
    }

    #[test]
    fn share_ids_are_canonical() {
        let id = [
            0x3e, 0x5c, 0x29, 0xa8, 0x76, 0xa6, 0x69, 0x3d, 0xdc, 0xb1, 0x2e, 0x95, 0x2a, 0x2f,
            0x34, 0x57,
        ];
        assert_eq!(share_id_text(&id), "PlwpqHamaT3csS6VKi80Vw");
        assert_eq!(parse_share_id("PlwpqHamaT3csS6VKi80Vw"), Some(id));
        for bad in [
            "PlwpqHamaT3csS6VKi80Vx",
            "PlwpqHamaT3csS6VKi80V",
            "PlwpqHamaT3csS6VKi80Vw=",
            "PlwpqHamaT3csS6VKi80V+",
            "",
        ] {
            assert_eq!(parse_share_id(bad), None, "{bad}");
        }
    }
}
