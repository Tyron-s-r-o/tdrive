// SPDX-License-Identifier: AGPL-3.0-or-later
//! Background work: e-mail-dependent auth steps, hourly cleanup and op-log compaction.
//!
//! `signup/start` and `recovery/start` only validate, rate-limit and enqueue. Whether the
//! address has an account, the database writes and the mail all happen here, so the HTTP
//! response is identical in status, body and timing for every address.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc;

use crate::AppState;
use crate::crypto::new_id;
use crate::mail::{MailKind, OutgoingMail};
use crate::ratelimit::rate_key;

/// Lifetime of e-mail verification codes.
pub const CODE_TTL_SECS: i64 = 15 * 60;

/// Work items for the auth worker.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthJob {
    /// `signup/start` for a normalised address.
    SignupStart {
        /// Normalised e-mail.
        email: String,
    },
    /// `recovery/start` for a normalised address.
    RecoveryStart {
        /// Normalised e-mail.
        email: String,
    },
    /// Tell the owner that a recovery was verified for their account.
    RecoveryVerifiedNotice {
        /// Normalised e-mail.
        email: String,
    },
}

impl std::fmt::Debug for AuthJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SignupStart { .. } => "SignupStart",
            Self::RecoveryStart { .. } => "RecoveryStart",
            Self::RecoveryVerifiedNotice { .. } => "RecoveryVerifiedNotice",
        })
    }
}

/// Sender side of the auth job queue.
#[derive(Debug, Clone)]
pub struct JobQueue {
    tx: mpsc::Sender<AuthJob>,
}

impl JobQueue {
    pub(crate) fn new() -> (Self, mpsc::Receiver<AuthJob>) {
        let (tx, rx) = mpsc::channel(4096);
        (Self { tx }, rx)
    }

    /// Enqueues a job; never blocks. A full queue drops it (the client simply gets no mail and
    /// can retry), which keeps the response timing independent of the queue.
    pub fn enqueue(&self, job: AuthJob) {
        if self.tx.try_send(job).is_err() {
            tracing::warn!("auth job queue full; job dropped");
        }
    }
}

pub(crate) fn spawn_workers(state: &AppState, mut rx: mpsc::Receiver<AuthJob>) {
    let s = state.clone();
    state.tasks.spawn(async move {
        let mut notices = RecentNotices::default();
        loop {
            let job = tokio::select! {
                () = s.shutdown.cancelled() => break,
                job = rx.recv() => match job { Some(j) => j, None => break },
            };
            if let Err(err) = run_job(&s, job, &mut notices).await {
                tracing::error!(error = %err, "auth job failed");
            }
        }
    });

    let s = state.clone();
    state.tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                () = s.shutdown.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(err) = cleanup(&s).await {
                        tracing::error!(error = %err, "cleanup failed");
                    }
                }
            }
        }
    });

    let s = state.clone();
    let interval = Duration::from_secs(state.config.limits.compaction_interval_secs.max(60));
    state.tasks.spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.tick().await; // not at start-up
        loop {
            tokio::select! {
                () = s.shutdown.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(err) = crate::oplog::compact_all(&s).await {
                        tracing::error!(error = %err, "compaction failed");
                    }
                }
            }
        }
    });
}

/// A uniformly random 8-digit code.
#[must_use]
pub fn new_code() -> String {
    // rejection sampling: 4_294_967_296 / 10^8 = 42.9…, reject the biased tail
    const LIMIT: u32 = 4_200_000_000;
    loop {
        let v = OsRng.next_u32();
        if v < LIMIT {
            return format!("{:08}", v % 100_000_000);
        }
    }
}

/// HMAC of a code bound to its challenge.
#[must_use]
pub fn code_hash(state: &AppState, challenge_id: &[u8], code: &str) -> [u8; 32] {
    state.secrets.code_key.mac(&[challenge_id, code.as_bytes()])
}

/// Which global mail budget a mail draws from. Recovery codes have a reserve of their own, so a
/// flood of signups (to arbitrary addresses) cannot keep owners from recovering.
#[derive(Debug, Clone, Copy)]
enum Budget {
    Other,
    Recovery,
}

/// Takes one mail from the global budget; logs (at most once a minute) when it is exhausted.
fn take_budget(state: &AppState, budget: Budget) -> bool {
    static LAST_WARN: AtomicI64 = AtomicI64::new(0);
    let (bucket, name) = match budget {
        Budget::Other => (&state.limiters.mail_other, "other"),
        Budget::Recovery => (&state.limiters.mail_recovery, "recovery"),
    };
    if bucket.check(&rate_key("mail-budget", name.as_bytes()), 1.0).is_ok() {
        return true;
    }
    let now = state.now();
    if now - LAST_WARN.swap(now, Ordering::Relaxed) >= 60 {
        tracing::warn!(
            budget = name,
            "global mail budget exhausted; mail not sent (see limits.mail_global_per_hour)"
        );
    }
    false
}

/// Addresses that got an "account already exists" notice recently (per worker, in memory).
#[derive(Debug, Default)]
struct RecentNotices(HashMap<crate::ratelimit::RateKey, i64>);

impl RecentNotices {
    /// Whether a notice may go to `key` now (and records it if so).
    fn allow(&mut self, key: crate::ratelimit::RateKey, now: i64, interval: i64) -> bool {
        if self.0.len() >= 100_000 {
            self.0.retain(|_, t| now - *t < interval);
        }
        match self.0.get(&key) {
            Some(t) if now - *t < interval => false,
            _ => {
                self.0.insert(key, now);
                true
            }
        }
    }
}

/// Creates a new code unless one for the same address and purpose was created less than
/// `limits.mail_resend_interval_secs` ago and is still usable (then `None`: the owner already
/// has a valid code in their mailbox, whoever asked for it, so there is no new mail and no way
/// to make the server supersede the code they are about to type).
async fn create_challenge(
    state: &AppState,
    purpose: &str,
    email: &str,
    account_id: Option<&[u8]>,
    budget: Budget,
) -> Result<Option<String>, sqlx::Error> {
    let now = state.now();
    let id = new_id();
    let code = new_code();
    let hash = code_hash(state, &id, &code);
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let newest: Option<i64> = sqlx::query_scalar(
        "SELECT max(created_at) FROM email_challenges WHERE email = ? AND purpose = ? AND consumed_at IS NULL \
         AND expires_at > ? AND attempts < ?",
    )
    .bind(email)
    .bind(purpose)
    .bind(now)
    .bind(state.config.limits.code_max_attempts)
    .fetch_one(&mut *tx)
    .await?;
    if newest.is_some_and(|t| now - t < state.config.limits.mail_resend_interval_secs)
        || !take_budget(state, budget)
    {
        tx.commit().await?;
        return Ok(None);
    }
    // A new code supersedes older ones for the same address and purpose.
    sqlx::query("UPDATE email_challenges SET consumed_at = ? WHERE email = ? AND purpose = ? AND consumed_at IS NULL")
        .bind(now)
        .bind(email)
        .bind(purpose)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO email_challenges (id, purpose, email, account_id, code_hash, attempts, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&id[..])
    .bind(purpose)
    .bind(email)
    .bind(account_id)
    .bind(&hash[..])
    .bind(now)
    .bind(now + CODE_TTL_SECS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(code))
}

async fn run_job(
    state: &AppState,
    job: AuthJob,
    notices: &mut RecentNotices,
) -> Result<(), sqlx::Error> {
    match job {
        AuthJob::SignupStart { email } => {
            let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE email = ?")
                .bind(&email)
                .fetch_optional(&state.db)
                .await?;
            if exists.is_some() {
                let key = crate::api::auth::email_key(state, &email);
                if !notices.allow(key, state.now(), state.config.limits.mail_resend_interval_secs)
                    || !take_budget(state, Budget::Other)
                {
                    return Ok(());
                }
                state.mail.enqueue(OutgoingMail {
                    subject: "Your tDrive account".to_owned(),
                    body: "Someone (hopefully you) tried to create a tDrive account with this address, \
                           but an account already exists. Sign in instead, or use \"Forgot password\" with \
                           your recovery phrase. If this was not you, you can ignore this message."
                        .to_owned(),
                    to: email,
                    kind: MailKind::AlreadyRegistered,
                });
            } else {
                let Some(code) =
                    create_challenge(state, "signup", &email, None, Budget::Other).await?
                else {
                    return Ok(());
                };
                state.mail.enqueue(OutgoingMail {
                    subject: "Your tDrive verification code".to_owned(),
                    body: format!(
                        "Your tDrive verification code is {code}.\n\nIt expires in 15 minutes. If you did \
                         not try to create an account, you can ignore this message."
                    ),
                    to: email,
                    kind: MailKind::SignupCode,
                });
            }
        }
        AuthJob::RecoveryStart { email } => {
            let account: Option<(Vec<u8>, String)> =
                sqlx::query_as("SELECT id, status FROM accounts WHERE email = ?")
                    .bind(&email)
                    .fetch_optional(&state.db)
                    .await?;
            if let Some((account_id, status)) = account
                && status == "active"
            {
                let Some(code) = create_challenge(
                    state,
                    "recovery",
                    &email,
                    Some(&account_id),
                    Budget::Recovery,
                )
                .await?
                else {
                    return Ok(());
                };
                state.mail.enqueue(OutgoingMail {
                    subject: "Your tDrive recovery code".to_owned(),
                    body: format!(
                        "Your tDrive recovery code is {code}.\n\nIt expires in 15 minutes. You will also \
                         need your 24-word recovery phrase. If you did not ask to recover your account, \
                         ignore this message; nobody can recover it without the phrase."
                    ),
                    to: email,
                    kind: MailKind::RecoveryCode,
                });
            }
        }
        AuthJob::RecoveryVerifiedNotice { email } => {
            state.mail.enqueue(OutgoingMail {
                subject: "tDrive account recovery in progress".to_owned(),
                body: "Your recovery phrase and an e-mail code were just used to recover your tDrive \
                       account. When the recovery completes, every other device is signed out. If this \
                       was not you, your recovery phrase is compromised."
                    .to_owned(),
                to: email,
                kind: MailKind::RecoveryVerified,
            });
        }
    }
    Ok(())
}

/// Deletes expired challenges, tickets and sessions, and daily upload byte counts older than
/// two days (hourly).
///
/// # Errors
///
/// Database errors.
pub async fn cleanup(state: &AppState) -> Result<(), sqlx::Error> {
    let now = state.now();
    sqlx::query("DELETE FROM email_challenges WHERE expires_at < ?")
        .bind(now)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM auth_tickets WHERE expires_at < ?")
        .bind(now)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?").bind(now).execute(&state.db).await?;
    // The gateway's daily byte counts (`gateway.account_bytes_per_day`): today and the two days
    // before are kept.
    sqlx::query("DELETE FROM gateway_daily_bytes WHERE day < ?")
        .bind(state.clock.today() - 2)
        .execute(&state.db)
        .await?;
    // Share links: ended shares to tombstones after retention, old egress rows and reports.
    crate::shares::cleanup(state).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn codes_are_eight_digits() {
        for _ in 0..1000 {
            let c = super::new_code();
            assert_eq!(c.len(), 8);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
        }
    }
}
