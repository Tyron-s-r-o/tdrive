// SPDX-License-Identifier: Apache-2.0
//! The one TLS client configuration, shared by HTTP and the WebSocket.
//!
//! - rustls 0.23 with the aws-lc-rs provider: the same crypto library the SFTP stack (`russh`)
//!   already links, so the app carries one TLS-capable crypto implementation, not two.
//! - Certificates are verified by the operating system through `rustls-platform-verifier`
//!   (`SecTrust` on Apple platforms): system roots and their distrust decisions, revocation
//!   checks, and roots the user or an MDM profile installed — which is how a self-hoster with a
//!   private CA is supported. There is no option to disable verification; local development uses
//!   plain HTTP on a loopback address instead ([`ServerUrl`](crate::ServerUrl)).
//! - ALPN `http/1.1` only: the API is small JSON requests plus one WebSocket.

use std::sync::Arc;

use rustls::ClientConfig;

use crate::ApiError;

/// Builds the client configuration.
///
/// # Errors
///
/// [`ApiError::Tls`] if the platform verifier cannot be created.
pub(crate) fn client_config() -> Result<Arc<ClientConfig>, ApiError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|_| ApiError::Tls)?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ApiError::Tls)?
        // `dangerous()` is only rustls' gate for installing a custom verifier; the platform
        // verifier does full chain, host-name and revocation checks.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    #[test]
    fn builds() {
        let config = super::client_config().unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(config.key_log.will_log("CLIENT_RANDOM").eq(&false), "no key log");
    }
}
