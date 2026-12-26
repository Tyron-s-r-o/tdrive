// SPDX-License-Identifier: Apache-2.0
//! TLS is really verified: a localhost server with a self-signed certificate is refused over
//! HTTPS and WSS with [`ApiError::Tls`], and nothing in the API can turn that off.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tcore_api::ws::{TungsteniteConnector, WsConnector, WsRequest};
use tcore_api::{
    ApiClient, ApiError, CancelToken, ClientConfig, ClientIdentity, MemorySessionStore, Platform,
    ServerUrl, SessionToken,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn self_signed_server() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = served.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                // A handshake that completes would mean the client accepted the certificate.
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}").await;
                }
            });
        }
    });
    (port, served)
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_certificates_are_refused_over_https_and_wss() {
    let (port, served) = self_signed_server().await;
    let config = ClientConfig::new(
        ServerUrl::parse(&format!("https://localhost:{port}")).unwrap(),
        ClientIdentity::new(Platform::Macos, "1.0.0").unwrap(),
    );
    let client = ApiClient::new(config, Arc::new(MemorySessionStore::new())).unwrap();
    assert_eq!(client.server_meta(&CancelToken::new()).await.unwrap_err(), ApiError::Tls);
    assert_eq!(
        client.signup_start("a@example.org", &CancelToken::new()).await.unwrap_err(),
        ApiError::Tls
    );

    let request = WsRequest {
        url: format!("wss://localhost:{port}/v1/ws"),
        host: "localhost".to_owned(),
        port,
        tls: true,
        bearer: SessionToken::parse(format!("tds1_{}", "A".repeat(43))).unwrap(),
        client_header: "macos/1.0.0".to_owned(),
    };
    let ws = TungsteniteConnector::new().unwrap();
    assert_eq!(ws.connect(request, Duration::from_secs(5)).await.err(), Some(ApiError::Tls));
    assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 0, "no handshake ever completed");
}
