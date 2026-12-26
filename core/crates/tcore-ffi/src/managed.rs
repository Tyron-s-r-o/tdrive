// SPDX-License-Identifier: Apache-2.0
//! Managed storage for the apps (`tcore_app::Profile::claim_managed_storage`): storage
//! on the server operator's box, handed out with an invite code. A child of `drive` (declared
//! there next to `shares`) so it can reach the profile; everything here is additive.

use std::sync::Arc;

use tcore_app::{AppError, ManagedRefusal};

use super::{ConnectionReportRecord, DriveError, DriveProfile, R, cancellable};
use crate::cancel::CancelToken;
use crate::runtime;

/// Why claiming managed storage failed: the server's refusals of the invite, or any error of
/// the connection (the same as `DriveProfile::connect_storage`) in `Drive`.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum ManagedStorageError {
    /// The invite code is wrong, expired or used by another account (one answer for all).
    InviteInvalid,
    /// The account already has managed storage.
    AlreadyManaged,
    /// The account claimed this storage before but the one-time password is gone: ask the
    /// administrator for a new invite.
    PasswordGone,
    /// The server offers no managed storage.
    Unavailable,
    /// Every other failure, exactly as `connect_storage` reports it (`StorageAuthFailed`,
    /// `HostKeyChanged`, `StorageInUse`, `Offline`, `RateLimited`, `Cancelled`, …).
    Drive { error: DriveError },
}

impl std::fmt::Display for ManagedStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ManagedStorageError {}

impl From<AppError> for ManagedStorageError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::ManagedStorage(ManagedRefusal::InviteInvalid) => Self::InviteInvalid,
            AppError::ManagedStorage(ManagedRefusal::AlreadyManaged) => Self::AlreadyManaged,
            AppError::ManagedStorage(ManagedRefusal::PasswordGone) => Self::PasswordGone,
            AppError::ManagedStorage(ManagedRefusal::Unavailable) => Self::Unavailable,
            other => Self::Drive { error: DriveError::from(other) },
        }
    }
}

impl From<DriveError> for ManagedStorageError {
    fn from(error: DriveError) -> Self {
        Self::Drive { error }
    }
}

/// What `claim_managed_storage` connected (never the password).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ManagedClaimRecord {
    /// SSH host of the sub-account.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user name.
    pub username: String,
    /// The sub-account's home relative to its login directory (`.` on a Storage Box).
    pub home: String,
    /// The host key the server pinned (`SHA256:…`), now the account's trusted key.
    pub host_key_fingerprint: String,
    /// The quota in bytes.
    pub quota_bytes: u64,
    /// The connection test that passed (same steps as `connect_storage`).
    pub report: ConnectionReportRecord,
}

/// The account's managed storage.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ManagedStatusRecord {
    /// The quota in bytes.
    pub quota_bytes: u64,
    /// The last measured usage of the whole slot, if it was measured yet.
    pub used_bytes: Option<u64>,
    /// When it was measured (RFC 3339, UTC).
    pub measured_at: Option<String>,
    /// Usage reached the quota: say the storage is full (the status also carries the
    /// `StorageFull` problem).
    pub over_quota: bool,
    /// Usage passed the hard limit: the storage is read-only, uploads fail.
    pub readonly: bool,
}

#[uniffi::export]
impl DriveProfile {
    /// Whether the server hands out managed storage ("Tyron storage" with an invite code on
    /// "Connect your storage"). Works before sign-in. `false` on older servers.
    ///
    /// # Errors
    ///
    /// `Offline`, `UpdateRequired`, `ServerMisbehaved`, `Cancelled`.
    pub async fn server_offers_managed_storage(&self, token: Arc<CancelToken>) -> R<bool> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.server_offers_managed_storage().await?) }).await
        })
        .await
    }

    /// Connects the storage an invite `code` hands out: claims it, installs this account's key,
    /// tests the connection, checks the folder, saves the connection and starts the drive (no
    /// host-key prompt: the key comes from the server). Safe to call again with the same code
    /// after any failure.
    ///
    /// # Errors
    ///
    /// [`ManagedStorageError`]: the invite's refusals, or `Drive` with the connection's error.
    pub async fn claim_managed_storage(
        &self,
        code: String,
        token: Arc<CancelToken>,
    ) -> Result<ManagedClaimRecord, ManagedStorageError> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            match token.run(p.claim_managed_storage(&code)).await {
                None => Err(ManagedStorageError::Drive { error: DriveError::Cancelled }),
                Some(Err(e)) => Err(ManagedStorageError::from(e)),
                Some(Ok(c)) => Ok(ManagedClaimRecord {
                    host: c.host,
                    port: c.port,
                    username: c.username,
                    home: c.home,
                    host_key_fingerprint: c.host_key_fingerprint,
                    quota_bytes: c.quota_bytes,
                    report: c.report.into(),
                }),
            }
        })
        .await
    }

    /// The account's managed storage, or `None` (its own box, or no managed storage on the
    /// server). Reused for a minute unless `refresh` (pass `true` when the app comes to the
    /// foreground). Over the quota the status carries the `StorageFull` problem.
    ///
    /// # Errors
    ///
    /// `NotSignedIn`, `Offline`, `SessionExpired`, `ServerMisbehaved`, `Cancelled`.
    pub async fn managed_storage_status(
        &self,
        refresh: bool,
        token: Arc<CancelToken>,
    ) -> R<Option<ManagedStatusRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.managed_storage_status(refresh).await?.map(|s| ManagedStatusRecord {
                    quota_bytes: s.quota_bytes,
                    used_bytes: s.used_bytes,
                    measured_at: s.measured_at,
                    over_quota: s.over_quota,
                    readonly: s.readonly,
                }))
            })
            .await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_have_their_own_variants_and_the_rest_is_a_drive_error() {
        let cases = [
            (ManagedRefusal::InviteInvalid, ManagedStorageError::InviteInvalid),
            (ManagedRefusal::AlreadyManaged, ManagedStorageError::AlreadyManaged),
            (ManagedRefusal::PasswordGone, ManagedStorageError::PasswordGone),
            (ManagedRefusal::Unavailable, ManagedStorageError::Unavailable),
        ];
        for (refusal, expected) in cases {
            assert_eq!(ManagedStorageError::from(AppError::ManagedStorage(refusal)), expected);
        }
        assert_eq!(
            ManagedStorageError::from(AppError::StorageInUse { suggested_root: "x".into() }),
            ManagedStorageError::Drive {
                error: DriveError::StorageInUse { suggested_root: "x".into() }
            }
        );
        assert_eq!(
            ManagedStorageError::from(AppError::StorageAuthFailed),
            ManagedStorageError::Drive { error: DriveError::StorageAuthFailed }
        );
    }
}
