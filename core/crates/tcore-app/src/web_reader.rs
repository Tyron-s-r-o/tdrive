// SPDX-License-Identifier: Apache-2.0
//! Web access: the server's read-only key for this drive's
//! storage root, so the browser client can read the encrypted files through the server's box
//! proxy. The browser decrypts them; the server never gets a key that decrypts.
//!
//! Set-up from a signed-in full device: `POST /v1/web/reader` (re-authentication with the
//! password) → the key line appended to the storage account's `authorized_keys` (signing in with
//! this drive's own storage key) → a probe file `<root>/probe-<32 hex>` → `verify` → the probe
//! deleted. Turning it off: `DELETE /v1/web/reader` and the key line removed from the box.
//!
//! The key goes to the account this drive is connected with, as the share reader's: the main
//! box account for a box of one's own, the slot's sub-account for managed storage.
//! The read-only sub-account of §12.2 ("preferred") is not built yet.
//!
//! A child module of `profile` (declared there) so it can use the running state.

use tcore_api::{Password, ShareReaderDetail, WebReaderSettings, WebReaderTarget};
use tcore_crypto::OsRandom;
use tcore_store::sftp::KeyInstallAuth;
use tcore_store::{BlobPath, Lane, PutManyOptions};

use crate::error::{AppError, AppResult};
use crate::profile::server_keys::{WEB_READER, remove_line};
use crate::profile::{Profile, Running};
use crate::storage::{ConnectionRecord, StorageLocation};

/// Whether the web client can read this drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebAccessState {
    /// The server has a verified web reader for this drive's storage: the web app can read it.
    On {
        /// When the server last verified that it can read the storage (unix seconds).
        verified_at: i64,
    },
    /// Off: no web reader, one that was never verified, or one for other storage (turning it on
    /// replaces it). Turning it on needs the account password.
    Off,
    /// This server has no web app.
    Unsupported,
}

/// The storage root relative to the box account's login directory, for `root_dir`. `root` is the
/// connection's folder: relative (a Storage Box) or absolute below `home` (test servers).
pub(crate) fn root_dir_for_root(root: &str, home: &str) -> AppResult<String> {
    let root = root.trim_end_matches('/');
    let relative = if let Some(abs) = root.strip_prefix('/') {
        let home = home.trim_end_matches('/');
        let home = home.strip_prefix('/').unwrap_or(home);
        match abs.strip_prefix(home) {
            Some(rest) if !home.is_empty() && rest.is_empty() => String::new(),
            Some(rest) if !home.is_empty() && rest.starts_with('/') => rest[1..].to_owned(),
            _ => {
                return Err(AppError::Rejected(
                    "web access needs a storage folder relative to the account's home".into(),
                ));
            }
        }
    } else {
        root.trim_start_matches("./").to_owned()
    };
    if !tcore_api::valid_root_dir(&relative) {
        return Err(AppError::Rejected(
            "web access needs a storage folder named with letters, digits, '.', '-' and '_'".into(),
        ));
    }
    Ok(relative)
}

/// Whether `reader` reads the storage of `record` (an absolute root, as in tests, is compared
/// only when `home` is known).
fn reads(reader: &WebReaderSettings, location: &StorageLocation, home: &str) -> bool {
    reader.host == location.host
        && reader.port == location.port
        && reader.username == location.user
        && match root_dir_for_root(&location.root, home) {
            Ok(dir) => dir == reader.root_dir,
            Err(_) => true,
        }
}

/// Maps an owner call's error: `404` means the server has no web app.
fn owner_error(e: tcore_api::ApiError) -> AppError {
    match e {
        tcore_api::ApiError::NotFound => AppError::Rejected("this server has no web app".into()),
        tcore_api::ApiError::StorageHostNotAllowed => {
            AppError::Rejected("the server may not read from this storage host".into())
        }
        other => other.into(),
    }
}

impl Profile {
    /// Whether the web client can read this drive now.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], network and server errors.
    pub async fn web_access_state(&self) -> AppResult<WebAccessState> {
        self.web_access_state_in("").await
    }

    /// Tests: [`Self::web_access_state`] against a test sshd whose login directory is `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::web_access_state`].
    #[cfg(feature = "test-util")]
    pub async fn web_access_state_for_tests(&self, home: &str) -> AppResult<WebAccessState> {
        self.web_access_state_in(home).await
    }

    async fn web_access_state_in(&self, home: &str) -> AppResult<WebAccessState> {
        let cancel = tcore_api::CancelToken::new();
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        match self.inner.api.web_reader(&cancel).await? {
            Some(r) => Ok(match r.verified_at {
                Some(at) if reads(&r, &record.location, home) => {
                    WebAccessState::On { verified_at: at }
                }
                _ => WebAccessState::Off,
            }),
            None if self.inner.api.web_app_available(&cancel).await? => Ok(WebAccessState::Off),
            None => Ok(WebAccessState::Unsupported),
        }
    }

    /// Turns web access on (or sets it up again, after the storage changed): the server
    /// re-checks the account `password` and returns a read-only key, which is installed on this
    /// drive's storage account, and proves it can read a probe file in the storage root. A key
    /// of an earlier set-up on the same storage account is removed from the box first. When the
    /// proof fails, the new key is removed again (server and box).
    ///
    /// # Errors
    ///
    /// [`AppError::PasswordRequired`] (no password), [`AppError::InvalidCredentials`],
    /// [`AppError::Rejected`] (no web app on this server, a storage host the server may not
    /// read, a storage folder the server cannot address), [`AppError::StorageUnreachable`] (the
    /// server could not read the probe), [`AppError::RateLimited`], [`AppError::ReadOnlyProfile`],
    /// storage, network and server errors.
    pub async fn enable_web_access(&self, password: Option<String>) -> AppResult<()> {
        self.ensure_writable()?;
        self.enable_web_access_in(password, "").await
    }

    /// Tests: [`Self::enable_web_access`] against a test sshd whose `authorized_keys` and login
    /// directory are `home` (the drive root is absolute below it there).
    ///
    /// # Errors
    ///
    /// As [`Self::enable_web_access`].
    #[cfg(feature = "test-util")]
    pub async fn enable_web_access_for_tests(
        &self,
        password: Option<String>,
        home: &str,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        self.enable_web_access_in(password, home).await
    }

    async fn enable_web_access_in(&self, password: Option<String>, home: &str) -> AppResult<()> {
        let password = Password::new(password.ok_or(AppError::PasswordRequired)?)?;
        let r = self.inner.running()?;
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let cancel = tcore_api::CancelToken::new();
        let target = WebReaderTarget {
            host: record.location.host.clone(),
            port: record.location.port,
            username: record.location.user.clone(),
            root_dir: root_dir_for_root(&record.location.root, home)?,
            host_key_fingerprint: record.host_key.clone(),
        };
        // A new key replaces the old one on the server; its line would stay on the box.
        let old = self.inner.api.web_reader(&cancel).await.ok().flatten();
        let key = self
            .inner
            .api
            .enable_web_reader(&password, &target, &cancel)
            .await
            .map_err(owner_error)?;
        self.remember_server_key(old.map(Into::into), &key.ssh_public_key);
        let result = self.install_and_verify(&r, &record, &key.ssh_public_key, home, &cancel).await;
        if result.is_err() {
            // Leave no key that is not in use: off on the server, its line off the box.
            let _ = self.inner.api.disable_web_reader(&cancel).await;
            let _ = remove_line(&record, &key.ssh_public_key, WEB_READER, home).await;
        }
        // The old line goes last, and never fails the set-up: it is remembered until it is gone.
        let _ = self.retire_server_keys(None, home).await;
        result
    }

    /// Installs the key `line` on the drive's storage account and has the server read a probe at
    /// the storage root with it.
    async fn install_and_verify(
        &self,
        r: &Running,
        record: &ConnectionRecord,
        line: &str,
        home: &str,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<()> {
        crate::storage::install_line(
            &record.location,
            &record.host_key,
            KeyInstallAuth::Key(record.key()?),
            line,
            home,
        )
        .await?;
        // The probe the server reads with its new key, at the storage root.
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let bytes: [u8; 32] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let name = format!("probe-{}", tcore_meta::sealed::id_hex(&id));
        let probe = BlobPath::new(&name).map_err(|e| AppError::Internal(e.to_string()))?;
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
            .verify_web_reader(&name, &tcore_crypto::hash::sha256(&[&bytes]), cancel)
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

    /// Turns web access off: the server destroys its key and stops the web app's reads, then the
    /// key line is removed from this drive's storage account (when the key was installed there).
    /// Nothing to do when web access is not set up.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageUnreachable`] and other storage errors: web access is off, but the line
    /// is still on the storage; it is removed later by itself, or by calling this again.
    /// [`AppError::ReadOnlyProfile`], network and server errors.
    pub async fn disable_web_access(&self) -> AppResult<()> {
        self.ensure_writable()?;
        self.disable_web_access_in("").await
    }

    /// Tests: [`Self::disable_web_access`] against a test sshd whose `authorized_keys` is below
    /// `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::disable_web_access`].
    #[cfg(feature = "test-util")]
    pub async fn disable_web_access_for_tests(&self, home: &str) -> AppResult<()> {
        self.ensure_writable()?;
        self.disable_web_access_in(home).await
    }

    async fn disable_web_access_in(&self, home: &str) -> AppResult<()> {
        let cancel = tcore_api::CancelToken::new();
        let Some(reader) = self.inner.api.web_reader(&cancel).await? else {
            return self.retire_server_keys(None, home).await;
        };
        self.inner.api.disable_web_reader(&cancel).await.map_err(owner_error)?;
        self.retire_server_keys(Some(reader.into()), home).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_dirs_are_relative_to_the_home() {
        assert_eq!(root_dir_for_root("tdrive/ab12/v1", "").unwrap(), "tdrive/ab12/v1");
        assert_eq!(root_dir_for_root("./tdrive/v1/", "").unwrap(), "tdrive/v1");
        assert_eq!(root_dir_for_root("", "").unwrap(), "");
        assert_eq!(root_dir_for_root("/srv/home/drive", "/srv/home").unwrap(), "drive");
        assert_eq!(root_dir_for_root("/srv/home", "/srv/home/").unwrap(), "");
        for (root, home) in [
            ("/srv/home/drive", ""),
            ("/srv/homer/drive", "/srv/home"),
            ("/other/drive", "/srv/home"),
            ("my drive", ""),
            ("a/../b", ""),
        ] {
            assert!(
                matches!(root_dir_for_root(root, home), Err(AppError::Rejected(_))),
                "{root} in {home}"
            );
        }
    }

    #[test]
    fn a_reader_reads_only_its_own_storage() {
        let location = StorageLocation {
            host: "u1.your-storagebox.de".into(),
            port: 23,
            user: "u1".into(),
            root: "tdrive/ab/v1".into(),
        };
        let reader = WebReaderSettings {
            host: location.host.clone(),
            port: 23,
            username: "u1".into(),
            root_dir: "tdrive/ab/v1".into(),
            ssh_public_key: "ssh-ed25519 AAAA".into(),
            created_at: 1,
            verified_at: Some(2),
        };
        assert!(reads(&reader, &location, ""));
        assert!(!reads(
            &WebReaderSettings { root_dir: "tdrive/cd/v1".into(), ..reader.clone() },
            &location,
            ""
        ));
        assert!(!reads(
            &WebReaderSettings { username: "u2".into(), ..reader.clone() },
            &location,
            ""
        ));
        assert!(!reads(&WebReaderSettings { port: 22, ..reader }, &location, ""));
    }
}
