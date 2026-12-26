// SPDX-License-Identifier: Apache-2.0
//! Companion profiles: a second profile of the same account on the same Apple
//! device, owned by an app extension (the File Provider), in its own directory with its own
//! install secret, device name and secret store.
//!
//! The core never lets two processes open one profile (two engines would seal ops with the same
//! device counters), so an extension that must read and write the drive while the app runs gets
//! its own device. It signs in like any device (OPAQUE, a new device on the server); its
//! storage connection comes sealed from the server as for every sign-in.
//!
//! **Install secret (R3).** The server replaces the earlier device of an install secret. A
//! companion signed in with the app's secret would sign the app out, so the companion needs a
//! secret of its own (keep one per companion, so re-enabling it replaces its own earlier device)
//! and the app passes its own secret as `forbid_install_secret`.

use std::path::Path;
use std::sync::Arc;

use tcore_api::InstallSecret;

use crate::config::ProfileConfig;
use crate::error::{AppError, AppResult};
use crate::profile::Profile;
use crate::secrets::SecretStore;

/// Creates a companion profile in `dir` (created if missing; it must not hold a signed-in
/// profile): opens it with `config` and `secrets` (the companion's own store), signs in with
/// `email` and `password` as a new device named `device_name`, and returns the open profile —
/// synchronising when the account has storage. Close it with [`Profile::shutdown`]; remove it
/// (sign out, forget its secrets, delete its directory) with [`Profile::sign_out_and_wipe`].
///
/// # Errors
///
/// - [`AppError::InvalidInput`] when `config.install_secret` is missing or equals
///   `forbid_install_secret` (the app's own secret: signing in with it would sign the app out);
/// - [`AppError::AlreadySignedIn`] when `dir` holds a signed-in profile;
/// - [`AppError::ProfileInUse`] when another opener holds `dir`;
/// - the errors of [`Profile::open`] and [`Profile::sign_in`] (wrong password, device limit,
///   network). On a failed sign-in the profile is closed and stays signed out.
pub async fn create_companion_profile(
    dir: impl AsRef<Path>,
    config: ProfileConfig,
    secrets: Arc<dyn SecretStore>,
    email: &str,
    password: String,
    device_name: &str,
    forbid_install_secret: Option<&InstallSecret>,
) -> AppResult<Profile> {
    let Some(own) = config.install_secret.as_ref() else {
        return Err(AppError::InvalidInput(
            "a companion profile needs its own install secret".into(),
        ));
    };
    if forbid_install_secret.is_some_and(|f| f == own) {
        return Err(AppError::InvalidInput(
            "a companion profile must not use the app's install secret".into(),
        ));
    }
    let profile = Profile::open(dir, config, secrets).await?;
    match profile.sign_in(email, password, device_name).await {
        Ok(_) => Ok(profile),
        Err(e) => {
            profile.shutdown().await;
            Err(e)
        }
    }
}
