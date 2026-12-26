// SPDX-License-Identifier: Apache-2.0
//! The client side of OPAQUE (RFC 9807) with `opaque-ke` 4.0.1, cipher suite 1 — byte for byte
//! what the server runs (`server/src/opaque.rs`) and `docs/format/keys.md` §6 specifies:
//! ristretto255 OPRF, 3DH over ristretto255 with SHA-512, Argon2id KSF, AKE context
//! `"tdrive/v1"`, default identifiers.
//!
//! The Argon2id cost comes from [`KsfPolicy`] (the suite id this build knows), never from the
//! server. Key stretching (0.7 s and 256 MiB on an M-series Mac for suite 1) runs on Tokio's
//! blocking pool so it never stalls a runtime worker. A wrong password or an unknown account
//! fails *locally* in `finish` (the envelope does not open); the client then never sends KE3.

use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
    Ristretto255, TripleDh,
};
use rand_core::OsRng;
use zeroize::{Zeroize, Zeroizing};

use crate::{ApiError, KsfPolicy, Password, Violation};

/// Cipher suite 1.
pub(crate) struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

/// The only suite id this build implements.
pub(crate) const SUITE_ID: i64 = 1;

/// AKE context bound into every login.
const CONTEXT: &[u8] = tcore_crypto::ksf::AKE_CONTEXT;

/// Largest OPAQUE message accepted from the server (the server's own limit is 1 KiB).
pub(crate) const MESSAGE_MAX: usize = 1024;

/// Checks a suite id the server announced.
pub(crate) fn check_suite(suite: Option<i64>) -> Result<(), ApiError> {
    match suite {
        None | Some(SUITE_ID) => Ok(()),
        Some(_) => Err(ApiError::UnsupportedServer("OPAQUE suite")),
    }
}

/// Registration step 1.
pub(crate) struct Registration {
    state: ClientRegistration<Suite>,
    /// `RegistrationRequest` bytes.
    pub request: Vec<u8>,
}

pub(crate) fn registration_start(password: &Password) -> Result<Registration, ApiError> {
    let start = ClientRegistration::<Suite>::start(&mut OsRng, password.as_bytes())
        .map_err(|_| ApiError::Internal("OPAQUE registration start"))?;
    Ok(Registration { request: start.message.serialize().to_vec(), state: start.state })
}

/// Registration step 3: the record to upload and the export key.
pub(crate) async fn registration_finish(
    registration: Registration,
    password: Password,
    response: Vec<u8>,
    ksf: KsfPolicy,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ApiError> {
    blocking(move || {
        let response = RegistrationResponse::<Suite>::deserialize(&response)
            .map_err(|_| ApiError::violation(Violation::InvalidField("registration_response")))?;
        let argon = ksf.argon2()?;
        let params = ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&argon));
        let mut finish = registration
            .state
            .finish(&mut OsRng, password.as_bytes(), response, params)
            .map_err(|_| ApiError::violation(Violation::InvalidField("registration_response")))?;
        let export_key = Zeroizing::new(finish.export_key.to_vec());
        finish.export_key.as_mut_slice().zeroize();
        Ok((finish.message.serialize().to_vec(), export_key))
    })
    .await
}

/// Login step 1.
pub(crate) struct Login {
    state: ClientLogin<Suite>,
    /// KE1 bytes.
    pub ke1: Vec<u8>,
}

pub(crate) fn login_start(password: &Password) -> Result<Login, ApiError> {
    let start = ClientLogin::<Suite>::start(&mut OsRng, password.as_bytes())
        .map_err(|_| ApiError::Internal("OPAQUE login start"))?;
    Ok(Login { ke1: start.message.serialize().to_vec(), state: start.state })
}

/// Login step 3: KE3 and the export key, or [`ApiError::InvalidCredentials`] if the envelope
/// does not open (wrong password, unknown account, or a server that answered wrongly).
pub(crate) async fn login_finish(
    login: Login,
    password: Password,
    ke2: Vec<u8>,
    ksf: KsfPolicy,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), ApiError> {
    blocking(move || {
        let ke2 = CredentialResponse::<Suite>::deserialize(&ke2)
            .map_err(|_| ApiError::violation(Violation::InvalidField("ke2")))?;
        let argon = ksf.argon2()?;
        let params =
            ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), Some(&argon));
        let mut finish = login
            .state
            .finish(&mut OsRng, password.as_bytes(), ke2, params)
            .map_err(|_| ApiError::InvalidCredentials)?;
        let export_key = Zeroizing::new(finish.export_key.to_vec());
        finish.export_key.as_mut_slice().zeroize();
        finish.session_key.as_mut_slice().zeroize();
        Ok((finish.message.serialize().to_vec(), export_key))
    })
    .await
}

/// Runs CPU-heavy work on the blocking pool of the current Tokio runtime.
async fn blocking<T, F>(work: F) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(_) => Err(ApiError::Internal("key stretching was aborted")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites() {
        assert!(check_suite(Some(1)).is_ok());
        assert!(check_suite(None).is_ok());
        assert_eq!(check_suite(Some(2)), Err(ApiError::UnsupportedServer("OPAQUE suite")));
    }

    #[tokio::test]
    async fn malformed_server_messages_are_violations_not_panics() {
        let password = Password::new("pw".to_owned()).unwrap();
        let login = login_start(&password).unwrap();
        let err = login_finish(login, password.clone(), vec![0xff; 7], KsfPolicy::default()).await;
        assert_eq!(err.unwrap_err(), ApiError::violation(Violation::InvalidField("ke2")));
        let reg = registration_start(&password).unwrap();
        let err = registration_finish(reg, password, vec![1, 2, 3], KsfPolicy::default()).await;
        assert_eq!(
            err.unwrap_err(),
            ApiError::violation(Violation::InvalidField("registration_response"))
        );
    }
}
