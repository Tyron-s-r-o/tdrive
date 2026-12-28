// SPDX-License-Identifier: Apache-2.0
//! Managed storage: storage on
//! the server operator's Storage Box (a sub-account with a quota), handed out with an invite
//! code instead of the user's own box.
//!
//! - [`Profile::claim_managed_storage`]: the server returns the sub-account (host, user, the
//!   one-time password, the host key it pinned when it made the slot); the profile runs the same
//!   connection as [`Profile::connect_storage`] with it — without a trust-on-first-use prompt,
//!   the host key comes from the server — and then tells the server it is done, which deletes the
//!   password. Safe to call again after a failure: the server answers the same until then, and a
//!   key installed by an earlier attempt is used without the password.
//! - [`Profile::managed_storage_status`]: quota and usage, cached for a minute; over the quota the
//!   status carries [`Problem::StorageFull`].
//! - [`Profile::storage_space`] reports the quota for a managed account, and write failures on a
//!   full managed account are reported as a full storage.
//! - A full storage (over the quota, or the box itself has no room) stops the uploads instead of
//!   retrying them for ever, refuses new content ([`AppError::StorageFull`]) and is looked at
//!   again every [`ProfileConfig::storage_check`](crate::ProfileConfig::storage_check); with
//!   room again everything that waited goes on by itself.

use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use super::Profile;
use crate::error::{AppError, AppResult, ManagedRefusal};
use crate::status::{Problem, StorageRoom, StorageSpace};
use crate::storage::{self, ConnectionReport, StepOutcome, StorageLocation};
use crate::transfers::TransferState;
use tcore_crypto::AccountId;

/// How long an answer about managed storage is reused (the apps' own cache is as long).
const STATUS_TTL: Duration = Duration::from_secs(60);

/// Free space from which an own box that was full takes uploads again.
const OWN_STORAGE_ROOM: u64 = 64 << 20;

/// The status of an account's managed storage (`GET /v1/managed-storage`).
pub use tcore_api::ManagedStatus as ManagedStorageStatus;

/// What [`Profile::claim_managed_storage`] connected (never the password).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedClaimInfo {
    /// SSH host of the sub-account.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user name.
    pub username: String,
    /// The sub-account's home relative to its login directory (`.` on a Storage Box).
    pub home: String,
    /// The host key the server pinned (`SHA256:…`), now this account's trusted key.
    pub host_key_fingerprint: String,
    /// The quota in bytes.
    pub quota_bytes: u64,
    /// The connection test that passed.
    pub report: ConnectionReport,
}

/// The last answer about managed storage, per account.
#[derive(Debug, Clone)]
pub(crate) struct ManagedCache {
    account: AccountId,
    at: Instant,
    status: Option<ManagedStorageStatus>,
}

/// How [`Profile::connect_storage_with`] installs the account key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectOptions<'a> {
    /// The directory holding `.ssh/` on the storage (`""`: the login directory).
    pub key_home: &'a str,
    /// Try the key of an earlier attempt first and skip the password if it signs in.
    pub pending_key_first: bool,
}

/// Whether `home` (as the server sends it) is the login directory itself.
fn is_login_dir(home: &str) -> bool {
    matches!(home.trim(), "" | "." | "./")
}

impl Profile {
    /// Whether this server hands out managed storage (`/v1/meta` `managed_storage`): the app then
    /// offers an invite code on "Connect your storage". Needs no session. `false` for servers
    /// that predate it.
    ///
    /// # Errors
    ///
    /// [`AppError::Offline`], [`AppError::UpdateRequired`], [`AppError::ServerMisbehaved`].
    pub async fn server_offers_managed_storage(&self) -> AppResult<bool> {
        Ok(self.inner.api.server_meta(&tcore_api::CancelToken::new()).await?.managed_storage)
    }

    /// Connects the storage an invite `code` hands out: claims the slot, installs this
    /// account's key with the slot's one-time password, runs the connection test, checks the
    /// folder, saves the connection (keychain and server, like
    /// [`connect_storage`](Self::connect_storage)), starts the drive, then tells the server the
    /// password is no longer needed. The host key is the one the server pinned; the password is
    /// only held in memory and dropped.
    ///
    /// Safe to call again after any failure with the same code: until the last step the server
    /// answers the same, and a key an earlier attempt installed is used without the password.
    ///
    /// # Errors
    ///
    /// [`AppError::ManagedStorage`] ([`ManagedRefusal::InviteInvalid`] also for a malformed
    /// code, [`ManagedRefusal::AlreadyManaged`], [`ManagedRefusal::PasswordGone`],
    /// [`ManagedRefusal::Unavailable`]), [`AppError::RateLimited`], [`AppError::NotSignedIn`],
    /// [`AppError::InvalidInput`] for an empty code, and every error of
    /// [`connect_storage`](Self::connect_storage) ([`AppError::StorageAuthFailed`],
    /// [`AppError::HostKeyChanged`], [`AppError::StorageInUse`], …).
    pub async fn claim_managed_storage(&self, code: &str) -> AppResult<ManagedClaimInfo> {
        self.ensure_writable()?;
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let call = tcore_api::CancelToken::new();
        let claim = match self.inner.api.claim_managed_storage(code, &call).await {
            Ok(c) => c,
            // Not an invite code at all: to the user, a wrong code.
            Err(tcore_api::ApiError::InvalidRequest) => {
                return Err(AppError::ManagedStorage(ManagedRefusal::InviteInvalid));
            }
            Err(e) => return Err(e.into()),
        };
        let tcore_api::ManagedClaim {
            host,
            port,
            username,
            password,
            host_key_fingerprint,
            home,
            quota_bytes,
            ..
        } = claim;
        // The drive's folder: this account's own below the slot's home (empty: the default,
        // which also keeps the folder of an earlier connection to the same sub-account).
        let (root, key_home) = if is_login_dir(&home) {
            (String::new(), String::new())
        } else {
            let h = home.trim_end_matches('/');
            (format!("{h}/{}", storage::account_root(session.account_id)), h.to_owned())
        };
        let location = StorageLocation { host, port, user: username, root };
        let options = ConnectOptions { key_home: &key_home, pending_key_first: true };
        let report = self
            .connect_storage_with(location.clone(), &host_key_fingerprint, Some(password), options)
            .await?;
        // Connected. The server deletes the password now (else after its retention time).
        let _ = self.inner.api.complete_managed_claim(&call).await;
        let _ = self.managed_storage_status(true).await;
        Ok(ManagedClaimInfo {
            host: location.host,
            port: location.port,
            username: location.user,
            home,
            host_key_fingerprint,
            quota_bytes,
            report,
        })
    }

    /// The account's managed storage, or `None` when it has none (its own box, or a server
    /// without managed storage). Answers are reused for a minute unless `refresh` (the app
    /// refreshes when it comes to the foreground). Over the quota (or read-only) the status
    /// carries [`Problem::StorageFull`] until an answer says otherwise.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::Offline`], [`AppError::SessionExpired`],
    /// [`AppError::ServerMisbehaved`].
    pub async fn managed_storage_status(
        &self,
        refresh: bool,
    ) -> AppResult<Option<ManagedStorageStatus>> {
        let account = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?.account_id;
        if !refresh && let Some(cached) = self.cached_managed(account, true) {
            return Ok(cached.status);
        }
        let status = match self.inner.api.managed_storage(&tcore_api::CancelToken::new()).await {
            Ok(s) => s,
            Err(tcore_api::ApiError::ManagedStorageDisabled) => None,
            Err(e) => return Err(e.into()),
        };
        *self.inner.managed.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(ManagedCache { account, at: Instant::now(), status: status.clone() });
        // Without managed storage the box itself says whether it is full (`look_for_full_storage`).
        if let Some(s) = &status {
            self.set_storage_full(s.over_quota || s.readonly).await;
        }
        Ok(status)
    }

    /// Records whether the storage is full: the uploads stop and the status carries
    /// [`Problem::StorageFull`], or everything that waited goes on.
    async fn set_storage_full(&self, full: bool) {
        let running = self.inner.running().ok();
        let changed = self.inner.upload_hold.set_full(full, running.as_ref().map(|r| &r.manager));
        if full {
            self.inner.add_problem(Problem::StorageFull);
            return;
        }
        self.inner.clear_problem(&Problem::StorageFull);
        if changed && let Some(r) = running {
            r.driver
                .with_engine(|e| {
                    e.release_held_uploads();
                    e.retry_uploads_now();
                })
                .await;
            r.driver.nudge();
        }
    }

    /// New content is refused while the storage is full: it could only wait on this device.
    pub(crate) fn ensure_room(&self) -> AppResult<()> {
        if self.inner.upload_hold.is_full() { Err(AppError::StorageFull) } else { Ok(()) }
    }

    /// Asks whether the storage is full: the server for managed storage, else the box itself
    /// (`refused_full`: an upload just failed because it is). Offline nothing changes.
    async fn look_for_full_storage(&self, refused_full: bool) {
        if !matches!(self.managed_storage_status(true).await, Ok(None)) {
            return;
        }
        if !refused_full && !self.inner.upload_hold.is_full() {
            return;
        }
        let Ok(r) = self.inner.running() else { return };
        let full = match r.store.space(tcore_store::Lane::Bulk).await {
            Ok(s) => s.free < OWN_STORAGE_ROOM,
            // It cannot say: believe the failure once, then try the uploads again.
            Err(tcore_store::StoreError::Unsupported(_)) => refused_full,
            Err(_) => return,
        };
        self.set_storage_full(full).await;
    }

    /// Watches for a full storage while the profile runs: when an upload is refused, regularly
    /// while it is full, and now and then while a managed account has uploads waiting.
    pub(super) async fn watch_full_storage(
        inner: std::sync::Weak<super::Inner>,
        cancel: tcore_store::CancelToken,
    ) {
        let Some((hold, every)) =
            inner.upgrade().map(|i| (Arc::clone(&i.upload_hold), i.config.storage_check))
        else {
            return;
        };
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut idle = 4u32;
        loop {
            let refused = tokio::select! {
                () = cancel.cancelled() => return,
                () = hold.refused.notified() => true,
                _ = tick.tick() => false,
            };
            let Some(inner) = inner.upgrade() else { return };
            let p = Profile { inner };
            if !refused && !hold.is_full() {
                idle += 1;
                if idle < 5 || p.status().pending_uploads == 0 {
                    continue;
                }
            }
            idle = 0;
            let full = hold.refused_full.swap(false, std::sync::atomic::Ordering::SeqCst);
            p.look_for_full_storage(full).await;
            drop(p);
            if refused {
                // Many uploads fail together: one look answers for all of them.
                tokio::select! {
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(every / 4) => {}
                }
            }
        }
    }

    /// What fits: the capacity, what is stored, what still waits on this device for its upload
    /// and what is left after that. Managed storage: of the quota, counting what this account
    /// stored since the server last measured; an own box: of the whole box. Apps compare an
    /// import with `free` before they start it.
    ///
    /// # Errors
    ///
    /// Storage and database errors.
    pub async fn storage_room(&self) -> AppResult<StorageRoom> {
        let space = self.storage_space().await?;
        let usage = self.usage()?;
        let waiting = usage.file_pending_bytes.saturating_add(usage.library_pending_bytes);
        let managed = self
            .inner
            .api
            .session()?
            .and_then(|s| self.cached_managed(s.account_id, false))
            .is_some_and(|c| c.status.is_some());
        let used = if managed {
            space.used.max(usage.total_bytes().saturating_sub(waiting))
        } else {
            space.used
        };
        Ok(StorageRoom {
            total: space.total,
            used,
            waiting,
            free: space.total.saturating_sub(used).saturating_sub(waiting),
            full: self.inner.upload_hold.is_full(),
        })
    }

    /// The cached answer for `account` (`fresh`: only if younger than [`STATUS_TTL`]).
    fn cached_managed(&self, account: AccountId, fresh: bool) -> Option<ManagedCache> {
        let cache = self.inner.managed.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .as_ref()
            .filter(|c| c.account == account && (!fresh || c.at.elapsed() < STATUS_TTL))
            .cloned()
    }

    /// Whether the last answer said this account's managed storage is full (no network).
    fn managed_full(&self) -> bool {
        let Some(account) = self.inner.api.session().ok().flatten().map(|s| s.account_id) else {
            return false;
        };
        self.cached_managed(account, false)
            .and_then(|c| c.status)
            .is_some_and(|s| s.over_quota || s.readonly)
    }

    /// [`storage_space`](Self::storage_space) of a managed account: the quota, the server's
    /// measurement (else this account's own tree) and what is left. `None` when the account is
    /// not managed or the server cannot say.
    pub(crate) async fn managed_space(&self) -> Option<StorageSpace> {
        let status = self.managed_storage_status(false).await.ok()??;
        let used =
            status.used_bytes.or_else(|| self.usage().ok().map(|u| u.total_bytes())).unwrap_or(0);
        Some(StorageSpace {
            total: status.quota_bytes,
            free: status.quota_bytes.saturating_sub(used),
            used,
        })
    }

    /// A write failure on a full managed account is a full storage (a read-only sub-account
    /// refuses writes with "permission denied" or a generic failure).
    pub(crate) fn refine_storage_error(&self, e: AppError) -> AppError {
        match &e {
            AppError::Storage { code, .. }
                if matches!(code.as_str(), "permission_denied" | "backend")
                    && self.managed_full() =>
            {
                AppError::StorageFull
            }
            _ => e,
        }
    }

    /// [`refine_storage_error`](Self::refine_storage_error) for every failed step of `report`.
    pub(crate) fn refine_report(&self, report: &mut ConnectionReport) {
        for s in &mut report.steps {
            if let StepOutcome::Failed(e) = &mut s.outcome {
                *e = self.refine_storage_error(e.clone());
            }
        }
    }

    /// [`refine_storage_error`](Self::refine_storage_error) for a failed transfer.
    pub(crate) fn refine_transfer_state(&self, state: TransferState) -> TransferState {
        match state {
            TransferState::Failed { code, .. }
                if matches!(code.as_str(), "permission_denied" | "backend")
                    && self.managed_full() =>
            {
                TransferState::Failed {
                    code: "quota_exceeded".to_owned(),
                    message: AppError::StorageFull.to_string(),
                }
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_login_dir;

    #[test]
    fn the_login_directory_is_recognised() {
        for home in ["", ".", "./", " . "] {
            assert!(is_login_dir(home), "{home:?}");
        }
        for home in ["/srv/box/slot", "tdrive-users/x", ".."] {
            assert!(!is_login_dir(home), "{home:?}");
        }
    }
}
