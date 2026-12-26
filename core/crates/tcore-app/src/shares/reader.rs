// SPDX-License-Identifier: Apache-2.0
//! The share reader: the server's read-only key for this drive's storage.
//!
//! Set-up, once per account: `POST /v1/shares/reader` (re-authentication with the password) →
//! the key line appended to the storage account's `authorized_keys` (with this drive's own
//! storage key) → a probe file `<root>/shares/probe-<32 hex>` → `verify` → the probe deleted.
//! Turning links off, or setting the reader up again, takes the old key line off the box.

use tcore_api::{Password, ShareReaderDetail, ShareReaderTarget};
use tcore_crypto::OsRandom;
use tcore_store::sftp::KeyInstallAuth;
use tcore_store::{BlobPath, Lane, PutManyOptions};

use super::{ShareReaderState, owner_error, pending, shares_dir_for_root};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

impl Profile {
    /// Whether links can be created now: [`ShareReaderState::Ready`] when the server serves
    /// links and has a verified reader for this drive's storage account.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], network and server errors.
    pub async fn share_reader_state(&self) -> AppResult<ShareReaderState> {
        let cancel = tcore_api::CancelToken::new();
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let meta = self.inner.api.server_meta(&cancel).await?;
        if meta.shares.is_none() {
            return Ok(ShareReaderState::Unsupported);
        }
        let reader = match self.inner.api.share_reader(&cancel).await {
            Ok(r) => r,
            Err(tcore_api::ApiError::NotFound) => return Ok(ShareReaderState::Unsupported),
            Err(e) => return Err(e.into()),
        };
        // The reader must read this drive's folder (an absolute root, as in tests, is not
        // compared: its relative form needs the account's home).
        let same_dir = |dir: &str| match shares_dir_for_root(&record.location.root, "") {
            Ok(d) => d == dir,
            Err(_) => true,
        };
        Ok(match reader {
            Some(r)
                if r.verified_at.is_some()
                    && r.host == record.location.host
                    && r.port == record.location.port
                    && r.username == record.location.user
                    && same_dir(&r.shares_dir) =>
            {
                ShareReaderState::Ready
            }
            _ => ShareReaderState::NotSetUp { requires_password: true },
        })
    }

    /// Sets the share reader up (or again, after the storage changed): the server re-checks the
    /// account `password`, returns a read-only key that is installed on this drive's storage
    /// account, and proves it can read a probe file in `<root>/shares/`. The server can then
    /// read the encrypted files of links — never their contents.
    ///
    /// # Errors
    ///
    /// [`AppError::PasswordRequired`] (no password), [`AppError::InvalidCredentials`],
    /// [`AppError::SharesUnsupported`], [`AppError::StorageUnreachable`] (the server could not
    /// read the probe), [`AppError::Rejected`] (the storage folder is not below the account's
    /// home, or the server may not reach this storage host), [`AppError::RateLimited`],
    /// storage, network and server errors.
    pub async fn set_up_share_reader(&self, password: Option<String>) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_up_share_reader_in(password, "").await
    }

    /// Tests: [`Self::set_up_share_reader`] against a test sshd whose `authorized_keys` and
    /// login directory are `home` (the drive root is absolute below it there).
    ///
    /// # Errors
    ///
    /// As [`Self::set_up_share_reader`].
    #[cfg(feature = "test-util")]
    pub async fn set_up_share_reader_for_tests(
        &self,
        password: Option<String>,
        home: &str,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_up_share_reader_in(password, home).await
    }

    async fn set_up_share_reader_in(&self, password: Option<String>, home: &str) -> AppResult<()> {
        let password = Password::new(password.ok_or(AppError::PasswordRequired)?)?;
        let r = self.inner.running()?;
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let cancel = tcore_api::CancelToken::new();
        let target = ShareReaderTarget {
            host: record.location.host.clone(),
            port: record.location.port,
            username: record.location.user.clone(),
            shares_dir: shares_dir_for_root(&record.location.root, home)?,
            host_key_fingerprint: record.host_key.clone(),
        };
        // A new key replaces the old one on the server; its line must not stay on the box.
        let old = match self.inner.api.share_reader(&cancel).await {
            Ok(old) => old,
            Err(tcore_api::ApiError::NotFound) => None,
            Err(e) => return Err(owner_error(e)),
        };
        let key = match self.inner.api.enable_share_reader(&password, &target, &cancel).await {
            Ok(k) => k,
            Err(tcore_api::ApiError::StorageHostNotAllowed) => {
                return Err(AppError::Rejected(
                    "the server may not read from this storage host".into(),
                ));
            }
            Err(e) => return Err(owner_error(e)),
        };
        self.remember_server_key(old.map(Into::into), &key.ssh_public_key);
        crate::storage::install_line(
            &record.location,
            &record.host_key,
            KeyInstallAuth::Key(record.key()?),
            &key.ssh_public_key,
            home,
        )
        .await?;
        // The old line goes last, and never fails the set-up: it is remembered until it is gone.
        let _ = self.retire_server_keys(None, home).await;
        pending::mark_used(self.directory());
        // The probe the server reads with its new key.
        let shares = BlobPath::new("shares").map_err(|e| AppError::Internal(e.to_string()))?;
        r.store.create_dir_all(Lane::Interactive, &shares).await?;
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let bytes: [u8; 32] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let name = format!("probe-{}", tcore_meta::sealed::id_hex(&id));
        let probe = shares.join(&name).map_err(|e| AppError::Internal(e.to_string()))?;
        let put = r
            .store
            .put_many(
                Lane::Interactive,
                vec![(probe.clone(), bytes::Bytes::copy_from_slice(&bytes))],
                PutManyOptions::default(),
            )
            .await;
        put.into_iter().next().unwrap_or(Ok(()))?;
        let verified = self
            .inner
            .api
            .verify_share_reader(&name, &tcore_crypto::hash::sha256(&[&bytes]), &cancel)
            .await;
        let _ = r.store.delete(Lane::Interactive, &probe).await;
        let v = verified.map_err(owner_error)?;
        if v.ok {
            return Ok(());
        }
        Err(match v.detail {
            ShareReaderDetail::NotFound => {
                AppError::Rejected("the server does not find the storage folder".into())
            }
            ShareReaderDetail::AuthFailed => {
                AppError::StorageUnreachable("the storage refused the server's key".into())
            }
            ShareReaderDetail::IntegrityMismatch => {
                AppError::Integrity("the server read another probe".into())
            }
            _ => AppError::StorageUnreachable("the server cannot reach the storage".into()),
        })
    }

    /// Turns links off for the account: the server destroys its reader key and revokes every
    /// live link (their folders are deleted by the next cleanup), then the key line is removed
    /// from this drive's storage account. Returns how many links were revoked.
    ///
    /// # Errors
    ///
    /// [`AppError::SharesUnsupported`], network and server errors.
    /// [`AppError::StorageUnreachable`] and other storage errors: links are off, but the line is
    /// still on the storage; it is removed later by itself, or by calling this again.
    pub async fn remove_share_reader(&self) -> AppResult<u64> {
        self.remove_share_reader_in("").await
    }

    /// Tests: [`Self::remove_share_reader`] against a test sshd whose `authorized_keys` is below
    /// `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::remove_share_reader`].
    #[cfg(feature = "test-util")]
    pub async fn remove_share_reader_for_tests(&self, home: &str) -> AppResult<u64> {
        self.remove_share_reader_in(home).await
    }

    async fn remove_share_reader_in(&self, home: &str) -> AppResult<u64> {
        self.ensure_writable()?;
        let cancel = tcore_api::CancelToken::new();
        let old = self.inner.api.share_reader(&cancel).await.map_err(owner_error)?;
        let revoked = self.inner.api.disable_share_reader(&cancel).await.map_err(owner_error)?;
        self.retire_server_keys(old.map(Into::into), home).await?;
        Ok(revoked)
    }
}
