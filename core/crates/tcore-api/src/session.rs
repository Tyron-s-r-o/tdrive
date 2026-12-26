// SPDX-License-Identifier: Apache-2.0
//! Device sessions (the sign-in protocol as implemented): an opaque bearer token `tds1_…`, sliding
//! expiry (refreshed by the server on the first use each day and reported on every authenticated
//! answer as `TDrive-Session-Expires`), no rotation and no refresh token.
//!
//! The token is kept behind [`SessionStore`]; the apps back it with the Keychain (shared with
//! their extensions through an App Group). This crate reads the store on every authenticated
//! request, so a sign-in or sign-out by another process is seen at once.
//!
//! When the server answers `401 unauthorized` the call fails with
//! [`ApiError::SessionExpired`](crate::ApiError::SessionExpired). The stored session is **not**
//! deleted automatically (a proxy or a misbehaving server must not be able to wipe it) and is
//! never replaced by a silent re-login, which would need the password. The app shows its
//! sign-in screen and calls [`ApiClient::login`](crate::ApiClient::login), or
//! [`ApiClient::forget_session`](crate::ApiClient::forget_session) to drop it.

use std::fmt;
use std::sync::Mutex;

use serde::Deserialize;
use tcore_crypto::{AccountId, DeviceId};
use zeroize::Zeroizing;

use crate::{ApiError, Violation};

const PREFIX: &str = "tds1_";
const BODY_LEN: usize = 43;

/// A device session bearer token. Zeroised on drop, redacted in `Debug`, never in a URL or log.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(Zeroizing<String>);

impl SessionToken {
    /// Validates the shape `tds1_` + 43 base64url characters (32 random bytes).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for anything else.
    pub fn parse(token: String) -> Result<Self, ApiError> {
        let token = Zeroizing::new(token);
        if valid(&token) { Ok(Self(token)) } else { Err(ApiError::InvalidInput("session token")) }
    }

    /// The token, for the keychain and the `Authorization` header. Never log it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// A token received from the server.
    pub(crate) fn from_server(token: SecretString) -> Result<Self, ApiError> {
        if valid(&token.0) {
            Ok(Self(token.0))
        } else {
            Err(ApiError::violation(Violation::InvalidField("session.token")))
        }
    }
}

fn valid(token: &str) -> bool {
    token.strip_prefix(PREFIX).is_some_and(|body| {
        body.len() == BODY_LEN
            && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

/// A string from the server that is a secret (tokens, tickets). Zeroised on drop.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretString(pub(crate) Zeroizing<String>);

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// What is persisted for a signed-in device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    /// The account.
    pub account_id: AccountId,
    /// This device, as the server numbered it at sign-in (a new id on every sign-in).
    pub device_id: DeviceId,
    /// The bearer token.
    pub token: SessionToken,
    /// Expiry (unix seconds) as the server last reported it: at sign-in, then from the
    /// `TDrive-Session-Expires` header of authenticated answers and from `GET /v1/session`
    /// (the client saves the session again when the value changes, at most daily).
    pub expires_at: i64,
}

impl StoredSession {
    /// The non-secret part.
    #[must_use]
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            account_id: self.account_id,
            device_id: self.device_id,
            expires_at: self.expires_at,
            role: None,
        }
    }
}

/// The non-secret part of a [`StoredSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInfo {
    /// The account.
    pub account_id: AccountId,
    /// This device.
    pub device_id: DeviceId,
    /// Expiry as last reported by the server (unix seconds).
    pub expires_at: i64,
    /// The device's role as the server reported it ([`ApiClient::server_session`]); `None`
    /// when read from the local store, which does not keep it.
    ///
    /// [`ApiClient::server_session`]: crate::ApiClient::server_session
    pub role: Option<crate::DeviceRole>,
}

/// A failure of the session store, described without secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStoreError(pub String);

impl fmt::Display for SessionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionStoreError {}

/// Where the session of one profile is kept. Implementations must be quick (a Keychain lookup
/// is fine) and must never log the token.
pub trait SessionStore: Send + Sync + fmt::Debug {
    /// The stored session, if any.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn load(&self) -> Result<Option<StoredSession>, SessionStoreError>;

    /// Replaces the stored session.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn save(&self, session: &StoredSession) -> Result<(), SessionStoreError>;

    /// Deletes the stored session.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn clear(&self) -> Result<(), SessionStoreError>;
}

/// A session store in memory (tests, tools, the smoke example).
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    inner: Mutex<Option<StoredSession>>,
}

impl MemorySessionStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<StoredSession>> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SessionStore for MemorySessionStore {
    fn load(&self) -> Result<Option<StoredSession>, SessionStoreError> {
        Ok(self.lock().clone())
    }

    fn save(&self, session: &StoredSession) -> Result<(), SessionStoreError> {
        *self.lock() = Some(session.clone());
        Ok(())
    }

    fn clear(&self) -> Result<(), SessionStoreError> {
        *self.lock() = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "tds1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn token_shape_and_redaction() {
        let t = SessionToken::parse(GOOD.to_owned()).unwrap();
        assert_eq!(t.expose_secret(), GOOD);
        assert!(!format!("{t:?}").contains("AAAA"));
        for bad in [
            "",
            "tds1_",
            "tdt1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &GOOD[..47],
            "tds1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ] {
            assert!(SessionToken::parse(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn memory_store_round_trip() {
        let store = MemorySessionStore::new();
        assert_eq!(store.load().unwrap(), None);
        let s = StoredSession {
            account_id: AccountId([1; 16]),
            device_id: DeviceId([2; 16]),
            token: SessionToken::parse(GOOD.to_owned()).unwrap(),
            expires_at: 9,
        };
        store.save(&s).unwrap();
        assert_eq!(store.load().unwrap(), Some(s.clone()));
        assert!(!format!("{s:?}").contains("AAAA"));
        store.clear().unwrap();
        assert_eq!(store.load().unwrap(), None);
    }
}
