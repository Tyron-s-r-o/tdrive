// SPDX-License-Identifier: Apache-2.0
//! Key bundle and storage connection with optimistic versions.
//!
//! Both carry a server-assigned version that only grows; a lower version than this client has
//! seen is a [`Violation::VersionRegressed`]. The storage connection is a sealed object
//! (`docs/format/objects.md` §2, purpose 0x03) bound to the account and to the version the
//! server will assign, so the server cannot serve an old blob under a new version.
//! [`ApiClient::update_storage_connection`] is the safe read-modify-write: it retries on
//! `409 version_conflict` and resolves lost responses by re-reading.

use tcore_crypto::{AccountId, IdentityPublicKey, MetadataKey, OsRandom};
use tcore_format::envelope::{self, ObjectContext};
use zeroize::Zeroizing;

use crate::client::{Auth, Call};
use crate::codec::{b64, field_b64, field_u64, request_i64};
use crate::transport::Method;
use crate::wire::{KeyBundleOut, StoragePutBody, VersionOut, VersionedBlobOut};
use crate::{ApiClient, ApiError, Backoff, CancelToken, KeyBundleInfo, VersionedBlob, Violation};

/// Attempts of [`ApiClient::update_storage_connection`] before giving up on conflicts.
const UPDATE_ATTEMPTS: u32 = 6;

/// The server's placeholder for "no wrapped private key" (base64url of one zero byte).
const NO_WRAPPED_PRIVATE_KEY: &str = "AA";

pub(crate) fn key_bundle_from_wire(
    kb: &KeyBundleOut,
    max: usize,
) -> Result<KeyBundleInfo, ApiError> {
    let version = field_u64("key_bundle.version", kb.version)?;
    if version == 0 {
        return Err(ApiError::violation(Violation::InvalidField("key_bundle.version")));
    }
    if kb.format != 1 {
        return Err(ApiError::UnsupportedServer("key bundle format"));
    }
    let public_key = field_b64("key_bundle.public_key", &kb.public_key, 32)?;
    let public_key = IdentityPublicKey::from_slice(&public_key)
        .map_err(|_| ApiError::violation(Violation::InvalidField("key_bundle.public_key")))?;
    // Unused in format 1 (the identity key is derived from the master key). The server marks
    // "none" with `has_wrapped_private_key: false` and serves the placeholder `"AA"` (one zero
    // byte) for older clients; neither is ever decoded. A real value (another client's) is only
    // checked for its shape.
    match (kb.has_wrapped_private_key, kb.wrapped_private_key.as_deref()) {
        (Some(false), _) | (_, None | Some("" | NO_WRAPPED_PRIVATE_KEY)) => {}
        (_, Some(value)) => {
            field_b64("key_bundle.wrapped_private_key", value, max)?;
        }
    }
    Ok(KeyBundleInfo {
        version,
        format: 1,
        wrapped_master_key: field_b64(
            "key_bundle.wrapped_master_key",
            &kb.wrapped_master_key,
            max,
        )?,
        recovery_wrapped_master_key: field_b64(
            "key_bundle.recovery_wrapped_master_key",
            &kb.recovery_wrapped_master_key,
            max,
        )?,
        public_key,
    })
}

pub(crate) fn versioned_from_wire(
    b: &VersionedBlobOut,
    max: usize,
) -> Result<VersionedBlob, ApiError> {
    let version = field_u64("storage_connection.version", b.version)?;
    if version == 0 {
        return Err(ApiError::violation(Violation::InvalidField("storage_connection.version")));
    }
    Ok(VersionedBlob { version, blob: field_b64("storage_connection.blob", &b.blob, max)? })
}

/// The decrypted storage connection.
pub struct StorageConnection {
    /// Server version of the blob it came from.
    pub version: u64,
    /// Plaintext (provider, host, user, SSH key — encoding owned by the storage layer).
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for StorageConnection {
    /// Redacted: the plaintext holds the storage credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageConnection")
            .field("version", &self.version)
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

fn context(account: AccountId, version: u64) -> ObjectContext {
    ObjectContext::StorageConnection { account, version }
}

impl ApiClient {
    /// `GET /v1/account/key-bundle`.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProtocolViolation`] (malformed, or a version below one already seen), session
    /// and transport errors.
    pub async fn key_bundle(&self, cancel: &CancelToken) -> Result<KeyBundleInfo, ApiError> {
        let session = self.stored_session()?;
        let limits = self.inner.config.limits;
        let reply = self.call(&Call::get("/account/key-bundle", limits.json_bytes), cancel).await?;
        let bundle = key_bundle_from_wire(&reply.json()?, limits.key_material_bytes)?;
        self.with_floors(session.account_id, |f| {
            if bundle.version < f.key_bundle_version {
                return Err(ApiError::violation(Violation::VersionRegressed {
                    known: f.key_bundle_version,
                    served: bundle.version,
                }));
            }
            f.key_bundle_version = bundle.version;
            Ok(())
        })?;
        Ok(bundle)
    }

    /// `GET /v1/storage-connection`: the sealed blob, or `None` if none was uploaded yet.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProtocolViolation`] if the version went backwards (also when a blob this
    /// client saw disappears), session and transport errors.
    pub async fn storage_connection(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<VersionedBlob>, ApiError> {
        let session = self.stored_session()?;
        let limits = self.inner.config.limits;
        let blob =
            match self.call(&Call::get("/storage-connection", limits.json_bytes), cancel).await {
                Ok(reply) => {
                    Some(versioned_from_wire(&reply.json()?, limits.storage_connection_bytes)?)
                }
                Err(ApiError::NotFound) => None,
                Err(e) => return Err(e),
            };
        let served = blob.as_ref().map_or(0, |b| b.version);
        self.with_floors(session.account_id, |f| {
            if served < f.storage_connection_version {
                return Err(ApiError::violation(Violation::VersionRegressed {
                    known: f.storage_connection_version,
                    served,
                }));
            }
            f.storage_connection_version = served;
            Ok(())
        })?;
        Ok(blob)
    }

    /// `PUT /v1/storage-connection` with optimistic concurrency: `expected_version` 0 creates.
    /// Returns the new version. Not retried by itself (a repeated PUT would conflict with its own
    /// first attempt); [`update_storage_connection`](Self::update_storage_connection) handles
    /// that.
    ///
    /// # Errors
    ///
    /// [`ApiError::VersionConflict`] with the current version, [`ApiError::PayloadTooLarge`],
    /// [`ApiError::InvalidInput`] for an empty or oversized blob (nothing sent).
    pub async fn put_storage_connection(
        &self,
        expected_version: u64,
        blob: &[u8],
        cancel: &CancelToken,
    ) -> Result<u64, ApiError> {
        let session = self.stored_session()?;
        let limits = self.inner.config.limits;
        if blob.is_empty() || blob.len() > limits.storage_connection_bytes {
            return Err(ApiError::InvalidInput("storage connection size"));
        }
        let encoded = b64(blob);
        let body = StoragePutBody {
            expected_version: request_i64("expected_version", expected_version)?,
            blob: &encoded,
        };
        let call = Call::send(
            Method::Put,
            "/storage-connection",
            Auth::Session,
            &body,
            limits.json_bytes,
        )?;
        let out: VersionOut = self.call(&call, cancel).await?.json()?;
        let version = field_u64("version", out.version)?;
        if Some(version) != expected_version.checked_add(1) {
            return Err(ApiError::violation(Violation::InvalidField("version")));
        }
        self.with_floors(session.account_id, |f| {
            f.storage_connection_version = f.storage_connection_version.max(version);
            Ok(version)
        })
    }

    /// Reads and opens the storage connection with the metadata key.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProtocolViolation`] if the blob does not open for its version and this
    /// account, plus the errors of [`storage_connection`](Self::storage_connection).
    pub async fn open_storage_connection(
        &self,
        metadata_key: &MetadataKey,
        cancel: &CancelToken,
    ) -> Result<Option<StorageConnection>, ApiError> {
        let account = self.stored_session()?.account_id;
        let Some(blob) = self.storage_connection(cancel).await? else {
            return Ok(None);
        };
        Ok(Some(open(metadata_key, account, &blob)?))
    }

    /// Read-modify-write of the storage connection.
    ///
    /// `modify` gets the current plaintext (`None` if there is none) and returns the new
    /// plaintext, or `None` to leave it unchanged. The result is sealed for `version + 1` and
    /// written with `expected_version = version`. On `409 version_conflict` (another device wrote
    /// first) the whole cycle repeats on the fresh state, with a short jittered pause, up to six
    /// times; `modify` may therefore run more than once and must be a pure function of its input.
    /// If the write's answer is lost (timeout, broken connection) the blob is re-read: when it is
    /// exactly what this call wrote, the write counts as done.
    ///
    /// Returns the version now on the server.
    ///
    /// # Errors
    ///
    /// [`ApiError::VersionConflict`] after the last attempt, [`ApiError::ProtocolViolation`] if
    /// the stored blob does not open, transport and session errors.
    pub async fn update_storage_connection<F>(
        &self,
        metadata_key: &MetadataKey,
        mut modify: F,
        cancel: &CancelToken,
    ) -> Result<u64, ApiError>
    where
        F: FnMut(Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>>,
    {
        let account = self.stored_session()?.account_id;
        let pause = Backoff::default();
        let mut last = ApiError::VersionConflict { current: None };
        for attempt in 0..UPDATE_ATTEMPTS {
            if attempt > 0
                && cancel.run(tokio::time::sleep(pause.delay(attempt - 1))).await.is_none()
            {
                return Err(ApiError::Cancelled);
            }
            let current = self.storage_connection(cancel).await?;
            let plaintext = current.as_ref().map(|b| open(metadata_key, account, b)).transpose()?;
            let expected = current.as_ref().map_or(0, |b| b.version);
            let Some(new) = modify(plaintext.as_ref().map(|p| p.plaintext.as_slice())) else {
                return Ok(expected);
            };
            let version = expected
                .checked_add(1)
                .ok_or(ApiError::violation(Violation::InvalidField("version")))?;
            let sealed =
                envelope::seal(metadata_key, &context(account, version), &new, &mut OsRandom)
                    .map_err(|_| ApiError::InvalidInput("storage connection too large"))?;
            match self.put_storage_connection(expected, &sealed, cancel).await {
                Ok(v) => return Ok(v),
                Err(e @ ApiError::VersionConflict { .. }) => last = e,
                Err(e) if e.is_ambiguous() && e != ApiError::Cancelled => {
                    // The write may have landed; if the server now holds exactly our blob, it did.
                    if let Some(now) = self.storage_connection(cancel).await?
                        && now.version == version
                        && now.blob == sealed
                    {
                        return Ok(version);
                    }
                    last = e;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}

pub(crate) fn open(
    metadata_key: &MetadataKey,
    account: AccountId,
    blob: &VersionedBlob,
) -> Result<StorageConnection, ApiError> {
    let plaintext = envelope::open(metadata_key, &context(account, blob.version), &blob.blob)
        .map_err(|_| {
            ApiError::violation(Violation::InvalidField("storage_connection does not open"))
        })?;
    Ok(StorageConnection { version: blob.version, plaintext: Zeroizing::new(plaintext) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(wrapped_private_key: Option<&str>, has: Option<bool>) -> KeyBundleOut {
        KeyBundleOut {
            version: 1,
            format: 1,
            wrapped_master_key: "AQID".to_owned(),
            recovery_wrapped_master_key: "BAUG".to_owned(),
            public_key: b64(&[9u8; 32]),
            wrapped_private_key: wrapped_private_key.map(str::to_owned),
            has_wrapped_private_key: has,
        }
    }

    #[test]
    fn the_wrapped_private_key_is_never_decoded_when_absent() {
        // New servers: the flag says "none"; the value is the placeholder, null, or garbage.
        for value in [Some("AA"), None, Some(""), Some("!!not base64!!")] {
            assert!(key_bundle_from_wire(&bundle(value, Some(false)), 4096).is_ok(), "{value:?}");
        }
        // Old servers: no flag, the placeholder (or nothing).
        for value in [Some("AA"), None, Some("")] {
            assert!(key_bundle_from_wire(&bundle(value, None), 4096).is_ok(), "{value:?}");
        }
        // A real value is still only shape-checked.
        assert!(key_bundle_from_wire(&bundle(Some("AQIDBA"), Some(true)), 4096).is_ok());
        assert!(key_bundle_from_wire(&bundle(Some("AQIDBA"), None), 4096).is_ok());
        assert_eq!(
            key_bundle_from_wire(&bundle(Some("!!"), Some(true)), 4096).unwrap_err(),
            ApiError::violation(Violation::InvalidField("key_bundle.wrapped_private_key"))
        );
    }

    #[test]
    fn debug_never_prints_the_credentials() {
        let c = StorageConnection {
            version: 3,
            plaintext: Zeroizing::new(b"-----BEGIN OPENSSH PRIVATE KEY-----".to_vec()),
        };
        let s = format!("{c:?}");
        assert!(s.contains("version: 3") && !s.contains("OPENSSH") && !s.contains("45"), "{s}");
    }
}
