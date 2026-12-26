// SPDX-License-Identifier: Apache-2.0
//! Web access for the apps (`tcore_app` web reader): whether the
//! web client can read this drive, turning it on with the account password, turning it off.
//!
//! A child module of `drive` (declared there with `#[path]`) so it can reach the profile.

use std::sync::Arc;

use tcore_app::WebAccessState;

use super::{DriveProfile, R};
use crate::cancel::CancelToken;
use crate::runtime;

/// Whether the web client can read this drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WebAccessStateKind {
    /// On: the server verified that it can read this drive's storage.
    On {
        /// When it last verified it (unix seconds).
        verified_at: i64,
    },
    /// Off (turning it on needs the account password).
    Off,
    /// This server has no web app.
    Unsupported,
}

impl From<WebAccessState> for WebAccessStateKind {
    fn from(s: WebAccessState) -> Self {
        match s {
            WebAccessState::On { verified_at } => Self::On { verified_at },
            WebAccessState::Off => Self::Off,
            WebAccessState::Unsupported => Self::Unsupported,
        }
    }
}

#[uniffi::export]
impl DriveProfile {
    /// Whether the web client can read this drive now.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`](super::DriveError::NotSignedIn),
    /// [`DriveError::StorageNotConnected`](super::DriveError::StorageNotConnected), network
    /// errors.
    pub async fn web_access_state(&self, token: Arc<CancelToken>) -> R<WebAccessStateKind> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.web_access_state().await?.into()) }).await
        })
        .await
    }

    /// Turns web access on: the server re-checks `password`, gets a read-only key for this
    /// drive's storage (installed on the storage account) and proves it can read a probe.
    ///
    /// # Errors
    ///
    /// `PasswordRequired`, `InvalidCredentials`, `Rejected` (no web app on this server, a
    /// storage the server may not read), `StorageUnreachable` (the server could not read the
    /// storage), `RateLimited`, `Offline`.
    pub async fn enable_web_access(
        &self,
        password: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.enable_web_access(password).await?) }).await
        })
        .await
    }

    /// Turns web access off: the server's key is destroyed and its line removed from the
    /// storage account.
    ///
    /// # Errors
    ///
    /// `StorageUnreachable` and other storage errors (the server's key is gone, but its line
    /// could not be removed from the storage), network and server errors.
    pub async fn disable_web_access(&self, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            super::cancellable(&token, async { Ok(p.disable_web_access().await?) }).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_cross_one_to_one() {
        assert_eq!(
            WebAccessStateKind::from(WebAccessState::On { verified_at: 7 }),
            WebAccessStateKind::On { verified_at: 7 }
        );
        assert_eq!(WebAccessStateKind::from(WebAccessState::Off), WebAccessStateKind::Off);
        assert_eq!(
            WebAccessStateKind::from(WebAccessState::Unsupported),
            WebAccessStateKind::Unsupported
        );
    }
}
