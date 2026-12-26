// SPDX-License-Identifier: AGPL-3.0-or-later
//! OPAQUE (RFC 9807) via `opaque-ke` 4.0.1: cipher suite 1, server-side registration and login
//! steps, and the in-memory store of pending logins.

use std::collections::HashMap;
use std::sync::Mutex;

use opaque_ke::{
    CipherSuite, CredentialFinalization, CredentialRequest, RegistrationRequest,
    RegistrationUpload, Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration,
    ServerSetup, TripleDh,
};
use rand_core::OsRng;

use crate::ratelimit::RateKey;

/// Cipher suite 1 (`opaque_suite = 1`): ristretto255-SHA512 OPRF, 3DH over ristretto255 with
/// SHA-512, Argon2id key stretching.
///
/// The Argon2id *parameters* (m = 256 MiB, t = 3, p = 1 for suite 1) are chosen and enforced by
/// the client: `opaque-ke` runs the KSF only on the client, so the server cannot observe them.
#[derive(Debug, Clone, Copy)]
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

/// The suite id stored in `accounts.opaque_suite` and advertised in `/v1/meta`.
pub const SUITE_ID: i64 = 1;

/// AKE context string bound into every login.
pub const CONTEXT: &[u8] = b"tdrive/v1";

fn params() -> ServerLoginParameters<'static, 'static> {
    ServerLoginParameters { context: Some(CONTEXT), identifiers: opaque_ke::Identifiers::default() }
}

/// An OPAQUE message could not be parsed or verified.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("OPAQUE message rejected")]
pub struct OpaqueError;

/// Registration step 2: answers a client's `RegistrationRequest`. Deterministic for a given
/// setup, request and credential identifier, so it needs no server state.
///
/// # Errors
///
/// [`OpaqueError`] if the request does not parse.
pub fn registration_response(
    setup: &ServerSetup<Suite>,
    request: &[u8],
    credential_identifier: &[u8],
) -> Result<Vec<u8>, OpaqueError> {
    let request = RegistrationRequest::<Suite>::deserialize(request).map_err(|_| OpaqueError)?;
    let result = ServerRegistration::<Suite>::start(setup, request, credential_identifier)
        .map_err(|_| OpaqueError)?;
    Ok(result.message.serialize().to_vec())
}

/// Registration step 4: turns the client's upload into the stored password file.
///
/// # Errors
///
/// [`OpaqueError`] if the upload does not parse.
pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>, OpaqueError> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| OpaqueError)?;
    Ok(ServerRegistration::<Suite>::finish(upload).serialize().to_vec())
}

/// Login step 2. `record = None` produces the RFC's fake response, indistinguishable from a real
/// one; `opaque-ke` computes the dummy record unconditionally, so both paths do the same work.
///
/// # Errors
///
/// [`OpaqueError`] if KE1 or the stored record does not parse.
pub fn login_start(
    setup: &ServerSetup<Suite>,
    record: Option<&[u8]>,
    ke1: &[u8],
    credential_identifier: &[u8],
) -> Result<(Vec<u8>, ServerLogin<Suite>), OpaqueError> {
    let password_file = match record {
        Some(bytes) => {
            Some(ServerRegistration::<Suite>::deserialize(bytes).map_err(|_| OpaqueError)?)
        }
        None => None,
    };
    let request = CredentialRequest::<Suite>::deserialize(ke1).map_err(|_| OpaqueError)?;
    let result = ServerLogin::start(
        &mut OsRng,
        setup,
        password_file,
        request,
        credential_identifier,
        params(),
    )
    .map_err(|_| OpaqueError)?;
    Ok((result.message.serialize().to_vec(), result.state))
}

/// Login step 4: verifies KE3. Fails for a wrong password, a fake (unknown-account) login and
/// malformed input alike.
///
/// # Errors
///
/// [`OpaqueError`] if the client did not prove knowledge of the password.
pub fn login_finish(state: ServerLogin<Suite>, ke3: &[u8]) -> Result<(), OpaqueError> {
    let message = CredentialFinalization::<Suite>::deserialize(ke3).map_err(|_| OpaqueError)?;
    state.finish(message, params()).map(|_| ()).map_err(|_| OpaqueError)
}

/// What a pending login is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// `login/start` → `login/finish` (new device).
    Login,
    /// `reauth/start` → `reauth/finish`, bound to the session that started it.
    Reauth {
        /// The session id that must finish the re-authentication.
        session_id: [u8; 16],
    },
}

/// What `*/start` stores ([`PendingLogins::insert`]).
pub struct NewLogin {
    /// The `opaque-ke` server state.
    pub state: ServerLogin<Suite>,
    /// `None` for an unknown address (the client cannot tell).
    pub account_id: Option<[u8; 16]>,
    /// What the login is for.
    pub purpose: Purpose,
    /// SHA-256 of the OPAQUE record used.
    pub record_hash: Option<[u8; 32]>,
}

impl std::fmt::Debug for NewLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewLogin").field("purpose", &self.purpose).finish_non_exhaustive()
    }
}

/// Server state between `*/start` and `*/finish`.
pub struct PendingLogin {
    /// The `opaque-ke` server state.
    pub state: ServerLogin<Suite>,
    /// The real account, or `None` for a fake login of an unknown e-mail.
    pub account_id: Option<[u8; 16]>,
    /// Login or re-authentication.
    pub purpose: Purpose,
    /// SHA-256 of the OPAQUE record `start` used (`None` for a fake login). `finish` compares
    /// it with the current record: a password change in between gets `password_changed`
    /// instead of a key bundle the client cannot open.
    pub record_hash: Option<[u8; 32]>,
    created_at: i64,
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin").field("purpose", &self.purpose).finish_non_exhaustive()
    }
}

/// Why a pending login could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakeError {
    /// Unknown, already used, or older than the TTL.
    Expired,
}

/// The store of pending logins is full: refused, nothing was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

/// Pending OPAQUE logins, in memory only, with a TTL and a size
/// cap so that unfinished logins cannot grow memory without bound. When it is full, room comes from
/// the source with the most pending logins, so one busy source costs nobody else theirs; that
/// source itself is refused. When no source has more than one, the oldest login goes.
#[derive(Debug)]
pub struct PendingLogins {
    inner: Mutex<HashMap<[u8; 16], (RateKey, PendingLogin)>>,
    max: usize,
    ttl_secs: i64,
}

impl PendingLogins {
    /// An empty store.
    #[must_use]
    pub fn new(max: usize, ttl_secs: i64) -> Self {
        Self { inner: Mutex::new(HashMap::new()), max, ttl_secs }
    }

    /// Stores a login that `source` (a client address; the session for a re-authentication)
    /// started and returns its id.
    ///
    /// # Errors
    ///
    /// [`Full`] when the store is full and `source` has the most logins in it (more than one).
    pub fn insert(&self, source: RateKey, login: NewLogin, now: i64) -> Result<[u8; 16], Full> {
        let id = crate::crypto::new_id();
        let mut map = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= self.max {
            let ttl = self.ttl_secs;
            map.retain(|_, (_, p)| now - p.created_at <= ttl);
        }
        if map.len() >= self.max {
            let mut counts: HashMap<RateKey, usize> = HashMap::new();
            for (s, _) in map.values() {
                *counts.entry(*s).or_default() += 1;
            }
            let most = counts.values().copied().max().unwrap_or(0);
            if most > 1 && counts.get(&source) == Some(&most) {
                return Err(Full);
            }
            // Every source with the most is as good as the other; with one each, that is all.
            let oldest = map
                .iter()
                .filter(|(_, (s, _))| counts.get(s) == Some(&most))
                .min_by_key(|(_, (_, p))| p.created_at)
                .map(|(id, _)| *id);
            if let Some(id) = oldest {
                map.remove(&id);
            }
        }
        let NewLogin { state, account_id, purpose, record_hash } = login;
        map.insert(
            id,
            (source, PendingLogin { state, account_id, purpose, record_hash, created_at: now }),
        );
        Ok(id)
    }

    /// Removes and returns a pending login (single use).
    ///
    /// # Errors
    ///
    /// [`TakeError::Expired`] if unknown or older than the TTL.
    pub fn take(&self, id: &[u8; 16], now: i64) -> Result<PendingLogin, TakeError> {
        let mut map = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match map.remove(id) {
            Some((_, p)) if now - p.created_at <= self.ttl_secs => Ok(p),
            _ => Err(TakeError::Expired),
        }
    }

    /// Drops expired entries (called periodically).
    pub fn prune(&self, now: i64) {
        let ttl = self.ttl_secs;
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, (_, p)| now - p.created_at <= ttl);
    }

    /// Number of pending logins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }

    /// Whether there are no pending logins.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use opaque_ke::{ClientLogin, ServerSetup};

    use super::*;

    fn login() -> NewLogin {
        let mut rng = rand_core::OsRng;
        let setup = ServerSetup::<Suite>::new(&mut rng);
        let ke1 = ClientLogin::<Suite>::start(&mut rng, b"pw").unwrap().message.serialize();
        let (_, state) = login_start(&setup, None, &ke1, &[7; 16]).unwrap();
        NewLogin { state, account_id: None, purpose: Purpose::Login, record_hash: None }
    }

    /// One source that starts logins without end fills the store; whoever is in the middle of
    /// signing in, and whoever comes next, is not affected.
    #[test]
    fn a_flood_from_one_source_costs_nobody_else_their_login() {
        let (flood, honest, late) = ([1; 16], [2; 16], [3; 16]);
        let store = PendingLogins::new(8, 120);
        let first = store.insert(honest, login(), 100).unwrap();
        for t in 0..7 {
            store.insert(flood, login(), 101 + t).unwrap();
        }
        assert_eq!(store.insert(flood, login(), 110), Err(Full));
        let second = store.insert(late, login(), 111).unwrap();
        assert_eq!(store.len(), 8);
        assert!(store.take(&first, 112).is_ok(), "the oldest login was not evicted");
        assert!(store.take(&second, 112).is_ok());
        // Expired logins make room again.
        for t in 0..2 {
            store.insert(flood, login(), 113 + t).unwrap();
        }
        assert_eq!(store.insert(flood, login(), 115), Err(Full));
        store.insert(flood, login(), 1000).unwrap();
        assert_eq!(store.len(), 1);
    }

    /// A flood from many networks, one login each, must not lock everybody out: the oldest goes,
    /// also when the newcomer has one already.
    #[test]
    fn a_store_full_of_single_logins_still_takes_new_ones() {
        let store = PendingLogins::new(3, 120);
        let ids: Vec<_> =
            (0..3u8).map(|i| store.insert([i; 16], login(), 100 + i64::from(i)).unwrap()).collect();
        let new = store.insert([9; 16], login(), 103).unwrap();
        let again = store.insert([2; 16], login(), 104).unwrap();
        assert_eq!(store.len(), 3);
        assert!(store.take(&ids[0], 105).is_err() && store.take(&ids[1], 105).is_err());
        assert!([ids[2], new, again].iter().all(|id| store.take(id, 105).is_ok()));
    }
}
