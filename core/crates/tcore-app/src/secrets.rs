// SPDX-License-Identifier: Apache-2.0
//! Where a profile's secrets live: the app's keychain, behind [`SecretStore`].
//!
//! The facade never writes a key, token, password or storage credential to disk itself. One
//! store per profile (the app scopes it, e.g. a Keychain service per profile). Items:
//!
//! | Key | Content |
//! |---|---|
//! | `session` | account id, device id, session expiry, bearer token |
//! | `master-key` | the account's 32-byte master key |
//! | `storage` | the storage connection: host, port, user, root, pinned host key, SSH private key |
//! | `storage-key-pending` | an SSH key generated for a connection that is not finished yet |
//! | `floors` | viewer profiles only: the server floors (as `floors.bin`), so a purged profile directory does not lower them (META-MODEL §11) |
//! | `server-contact` | viewer profiles only: when an authenticated server request last succeeded (unix ms, 8 bytes big-endian), for the 24-hour storage lock |

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use tcore_api::{
    AccountId, DeviceId, SessionStore, SessionStoreError, SessionToken, StoredSession,
};
use tcore_meta::codec::{Reader, Writer};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

/// Item names.
pub(crate) const SESSION: &str = "session";
pub(crate) const MASTER_KEY: &str = "master-key";
pub(crate) const STORAGE: &str = "storage";
pub(crate) const PENDING_KEY: &str = "storage-key-pending";
/// Viewer profiles: the floors mirror.
pub(crate) const FLOORS: &str = "floors";
/// Viewer profiles: the last successful authenticated server request.
pub(crate) const SERVER_CONTACT: &str = "server-contact";

/// A failure of the secret store, described without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretError(pub String);

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecretError {}

impl From<SecretError> for AppError {
    fn from(e: SecretError) -> Self {
        Self::SecretStore(e.0)
    }
}

/// The app's keychain for one profile. Calls are synchronous and quick; implementations must
/// never log values.
pub trait SecretStore: Send + Sync + fmt::Debug {
    /// The value of `key`, if set.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SecretError>;

    /// Sets `key`.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError>;

    /// Removes `key` (absent is fine).
    ///
    /// # Errors
    ///
    /// The store failed.
    fn delete(&self, key: &str) -> Result<(), SecretError>;
}

/// Secrets in memory (tests, tools). Values are wiped when replaced or dropped.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    items: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemorySecretStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Names of the items present (tests).
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        let mut k: Vec<String> =
            self.items.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect();
        k.sort();
        k
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SecretError> {
        Ok(self.items.lock().unwrap_or_else(PoisonError::into_inner).get(key).map(|v| v.to_vec()))
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner).remove(key);
        Ok(())
    }
}

/// The API client's session store on top of the profile's [`SecretStore`].
#[derive(Debug)]
pub(crate) struct SecretSessionStore(pub(crate) Arc<dyn SecretStore>);

fn encode_session(s: &StoredSession) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    w.u8(1);
    w.raw(s.account_id.as_bytes());
    w.raw(s.device_id.as_bytes());
    w.u64(u64::from_be_bytes(s.expires_at.to_be_bytes()));
    w.str(s.token.expose_secret());
    Zeroizing::new(w.finish())
}

fn decode_session(b: &[u8]) -> Option<StoredSession> {
    let mut r = Reader::new(b);
    if r.u8().ok()? != 1 {
        return None;
    }
    let account_id = AccountId(r.array().ok()?);
    let device_id = DeviceId(r.array().ok()?);
    let expires_at = i64::from_be_bytes(r.u64().ok()?.to_be_bytes());
    let token = SessionToken::parse(r.str(256).ok()?).ok()?;
    r.finish().ok()?;
    Some(StoredSession { account_id, device_id, token, expires_at })
}

impl SessionStore for SecretSessionStore {
    fn load(&self) -> Result<Option<StoredSession>, SessionStoreError> {
        let raw = self.0.get(SESSION).map_err(|e| SessionStoreError(e.0))?;
        Ok(raw.and_then(|b| decode_session(&Zeroizing::new(b))))
    }

    fn save(&self, session: &StoredSession) -> Result<(), SessionStoreError> {
        self.0.set(SESSION, &encode_session(session)).map_err(|e| SessionStoreError(e.0))
    }

    fn clear(&self) -> Result<(), SessionStoreError> {
        self.0.delete(SESSION).map_err(|e| SessionStoreError(e.0))
    }
}

pub(crate) fn get_secret(
    store: &dyn SecretStore,
    key: &str,
) -> AppResult<Option<Zeroizing<Vec<u8>>>> {
    Ok(store.get(key)?.map(Zeroizing::new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_round_trip_through_the_secret_store() {
        let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let store = SecretSessionStore(Arc::clone(&secrets));
        assert!(store.load().unwrap().is_none());
        let s = StoredSession {
            account_id: AccountId([1; 16]),
            device_id: DeviceId([2; 16]),
            token: SessionToken::parse("tds1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into())
                .unwrap(),
            expires_at: -5,
        };
        store.save(&s).unwrap();
        assert_eq!(store.load().unwrap(), Some(s));
        store.clear().unwrap();
        assert!(store.load().unwrap().is_none());
        // Garbage is treated as "no session", not as a crash.
        secrets.set(SESSION, b"garbage").unwrap();
        assert!(store.load().unwrap().is_none());
    }
}
