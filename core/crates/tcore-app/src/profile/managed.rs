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

use std::sync::PoisonError;
use std::time::{Duration, Instant};

use super::Profile;
use crate::error::{AppError, AppResult, ManagedRefusal};
use crate::status::{Problem, StorageSpace};
use crate::storage::{self, ConnectionReport, StepOutcome, StorageLocation};
use crate::transfers::TransferState;
use tcore_crypto::AccountId;

/// How long an answer about managed storage is reused (the apps' own cache is as long).
const STATUS_TTL: Duration = Duration::from_secs(60);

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
        if status.as_ref().is_some_and(|s| s.over_quota || s.readonly) {
            self.inner.add_problem(Problem::StorageFull);
        } else {
            self.inner.clear_problem(&Problem::StorageFull);
        }
        Ok(status)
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
