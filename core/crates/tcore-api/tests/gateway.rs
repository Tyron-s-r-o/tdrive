// SPDX-License-Identifier: Apache-2.0
//! The photo-upload gateway's management against the real server, delivering to a throwaway local
//! `sshd`: set-up with re-authentication, verification before and after the key is installed,
//! upload tokens, an upload as the extension sends it (result headers parsed by this crate), the
//! `gateway_upload_stored` event, the upload list checked against the box, forgetting, disabling;
//! and the typed errors of a server without gateway or a refused storage host.

mod common;

use std::time::Duration;

use common::sshd::Sshd;
use common::*;
use sha2::{Digest, Sha256};
use tcore_api::{
    AccountEvent, ApiError, FeedEvent, FeedOptions, GatewayTarget, GatewayUploadResult, UploadId,
    UploadMode, UploadState, UploadTokenRequest, VerifyDetail,
};

fn target(sshd: &Sshd) -> GatewayTarget {
    GatewayTarget {
        host: "127.0.0.1".to_owned(),
        port: sshd.port,
        username: sshd.user.clone(),
        inbox_path: sshd.inbox().display().to_string(),
        host_key_fingerprint: sshd.host_fingerprint.clone(),
    }
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_a_gateway_says_so() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let meta = c.server_meta(&tok()).await.unwrap();
    assert!(!meta.gateway);
    assert_eq!(meta.gateway_url, None);
    assert_eq!(c.gateway(&tok()).await.unwrap_err(), ApiError::GatewayDisabled);
    assert_eq!(
        c.create_upload_token(&UploadTokenRequest::default(), &tok()).await.unwrap_err(),
        ApiError::GatewayDisabled
    );
    assert_eq!(c.gateway_uploads(None, &tok()).await.unwrap_err(), ApiError::GatewayDisabled);
    // Uploads sent to the main API are misdirected (the extension maps the answer with this crate).
    let r = raw_request(server.port, "POST", "/v1/uploads", &[("TDrive-Client", "ios/1.0.0")], b"")
        .await;
    assert_eq!((r.status, r.error()), (421, ApiError::Misdirected));
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_hosts_the_server_may_not_reach_are_refused() {
    let server =
        TestServer::start_with_gateway(&[("TDRIVE_GATEWAY__STORAGE_ALLOW_LOOPBACK", "false")])
            .await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let target = GatewayTarget {
        host: "127.0.0.1".to_owned(),
        port: 22,
        username: "u1".to_owned(),
        inbox_path: "tdrive/v1/inbox".to_owned(),
        host_key_fingerprint: format!("SHA256:{}", "A".repeat(43)),
    };
    assert_eq!(
        c.enable_gateway(&password("pw"), &target, &tok()).await.unwrap_err(),
        ApiError::StorageHostNotAllowed
    );
    let bad = GatewayTarget { username: "not a user".to_owned(), ..target.clone() };
    assert_eq!(
        c.enable_gateway(&password("pw"), &bad, &tok()).await.unwrap_err(),
        ApiError::InvalidRequest
    );
    let no_fingerprint = GatewayTarget { host_key_fingerprint: "MD5:aa".to_owned(), ..target };
    assert!(matches!(
        c.enable_gateway(&password("pw"), &no_fingerprint, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    assert_eq!(c.gateway(&tok()).await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_set_up_upload_and_adoption() {
    let server = TestServer::start_with_gateway(&[]).await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let meta = c.server_meta(&tok()).await.unwrap();
    let upload_url = format!("{}/v1/uploads", server.gateway_url());
    assert!(meta.gateway);
    assert_eq!(meta.gateway_url.as_deref(), Some(upload_url.as_str()));

    // Nothing set up yet.
    assert_eq!(c.gateway(&tok()).await.unwrap(), None);
    assert_eq!(
        c.create_upload_token(&UploadTokenRequest::default(), &tok()).await.unwrap_err(),
        ApiError::GatewayNotEnabled
    );
    assert_eq!(c.verify_gateway(&tok()).await.unwrap_err(), ApiError::NotFound);
    assert_eq!(
        c.forget_gateway_upload(UploadId([1; 16]), &tok()).await.unwrap_err(),
        ApiError::NotFound
    );
    assert!(c.gateway_uploads(None, &tok()).await.unwrap().is_empty());

    let sshd = match Sshd::start() {
        Ok(sshd) => sshd,
        Err(reason) => {
            eprintln!(
                "SKIPPED gateway_set_up_upload_and_adoption (set-up, upload, delivery): no local sshd: {reason}"
            );
            return;
        }
    };

    // Set-up: re-authentication, then the server's new key for the box.
    assert_eq!(
        c.enable_gateway(&password("wrong"), &target(&sshd), &tok()).await.unwrap_err(),
        ApiError::InvalidCredentials
    );
    let key = c.enable_gateway(&password("pw"), &target(&sshd), &tok()).await.unwrap();
    assert!(
        key.ssh_public_key.starts_with("ssh-ed25519 ")
            && key.ssh_key_fingerprint.starts_with("SHA256:"),
        "{key:?}"
    );
    let settings = c.gateway(&tok()).await.unwrap().expect("set up");
    assert_eq!((settings.host.as_str(), settings.port), ("127.0.0.1", sshd.port));
    assert_eq!(settings.ssh_public_key, key.ssh_public_key);
    assert_eq!(settings.verified_at, None);
    assert_eq!(settings.upload_url.as_deref(), Some(upload_url.as_str()));

    // Verification before the key is on the box: the box refuses it (its host key matched).
    let v = c.verify_gateway(&tok()).await.unwrap();
    assert_eq!((v.ok, &v.detail), (false, &VerifyDetail::AuthFailed), "{}", sshd.log());
    sshd.authorize(&key.ssh_public_key);
    let v = c.verify_gateway(&tok()).await.unwrap();
    assert!(v.ok && v.sha256_ok && v.detail == VerifyDetail::Ok, "{v:?}\n{}", sshd.log());
    assert!(c.gateway(&tok()).await.unwrap().unwrap().verified_at.is_some());

    // A token for the extension.
    let request = UploadTokenRequest {
        single_use: true,
        lifetime_days: Some(2),
        ..UploadTokenRequest::default()
    };
    let token = c.create_upload_token(&request, &tok()).await.unwrap();
    assert_eq!((token.mode, token.single_use), (UploadMode::SealOnReceipt, true));
    assert!(token.expires_at > now() + 86_400 && token.expires_at <= now() + 2 * 86_400 + 60);
    let ciphertext = c
        .create_upload_token(
            &UploadTokenRequest {
                mode: Some(UploadMode::Ciphertext),
                max_bytes: Some(1 << 20),
                ..UploadTokenRequest::default()
            },
            &tok(),
        )
        .await
        .unwrap();
    assert_eq!((ciphertext.mode, ciphertext.max_bytes), (UploadMode::Ciphertext, 1 << 20));

    upload_deliver_and_adopt(&server, &c, &sshd, &token, &upload_url).await;

    // Disabled: no settings, no tokens.
    c.disable_gateway(&tok()).await.unwrap();
    assert_eq!(c.gateway(&tok()).await.unwrap(), None);
    assert_eq!(
        c.create_upload_token(&UploadTokenRequest::default(), &tok()).await.unwrap_err(),
        ApiError::GatewayNotEnabled
    );
    let cipher_bearer = format!("Bearer {}", ciphertext.token.expose_secret());
    let r = raw_request(
        server.gateway_port.unwrap(),
        "POST",
        "/v1/uploads",
        &[("Authorization", cipher_bearer.as_str()), ("Upload-Complete", "?1")],
        b"x",
    )
    .await;
    assert_eq!(r.status, 401, "tokens die with the gateway: {r:?}");
}

/// One upload with `token` as the extension sends it, its delivery to the box, the checks the
/// app makes before adopting it, and forgetting it.
async fn upload_deliver_and_adopt(
    server: &TestServer,
    c: &tcore_api::ApiClient,
    sshd: &Sshd,
    token: &tcore_api::UploadToken,
    upload_url: &str,
) {
    assert_eq!(token.upload_url.as_deref(), Some(upload_url));
    let mut feed = c.subscribe(0, FeedOptions::default(), None).unwrap();

    // The upload, as the extension's background URLSession sends it.
    let photo: Vec<u8> = (0..300_000u32).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let bearer = format!("Bearer {}", token.token.expose_secret());
    let headers = [
        ("Authorization", bearer.as_str()),
        ("TDrive-Client", "ios/1.0.0"),
        ("Upload-Draft-Interop-Version", "6"),
        ("Upload-Complete", "?1"),
    ];
    let gw = server.gateway_port.unwrap();
    let r = raw_request(gw, "POST", "/v1/uploads", &headers, &photo).await;
    assert_eq!(r.status, 201, "{r:?}");
    let result =
        GatewayUploadResult::from_headers(r.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())))
            .unwrap();
    assert_eq!(result.mode, UploadMode::SealOnReceipt);
    assert_eq!(result.received, photo.len() as u64);
    assert!(result.blobs >= 2, "envelope and at least one segment: {result:?}");
    // The single-use token is used up.
    assert_eq!(raw_request(gw, "POST", "/v1/uploads", &headers, &photo).await.status, 401);

    // Delivered to the box: announced on the feed.
    let stored = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match feed.next().await {
                Some(FeedEvent::Account(AccountEvent::GatewayUploadStored(id))) => return id,
                Some(FeedEvent::Ended(end)) => panic!("feed ended: {end:?}"),
                Some(_) => {}
                None => panic!("feed closed"),
            }
        }
    })
    .await
    .expect("gateway_upload_stored within 60 s");
    assert_eq!(stored, result.upload_id);

    // The list agrees with the result headers and with the box, which the app checks itself.
    let uploads = c.gateway_uploads(Some(UploadState::Stored), &tok()).await.unwrap();
    assert_eq!(uploads.len(), 1);
    let u = &uploads[0];
    assert_eq!(
        (u.upload_id, u.mode, u.state),
        (result.upload_id, UploadMode::SealOnReceipt, UploadState::Stored)
    );
    assert_eq!(
        (u.target_name.as_str(), u.received_bytes, u.stored_bytes),
        (result.name.as_str(), result.received, result.stored_bytes)
    );
    assert_eq!((u.blobs.len() as u64, u.sha256), (result.blobs, Some(result.sha256)));
    let mut digests = Vec::new();
    for blob in &u.blobs {
        assert!(blob.stored && blob.name.starts_with(&u.target_name), "{blob:?}");
        let bytes = std::fs::read(sshd.inbox().join(&blob.name)).unwrap();
        assert_eq!(bytes.len() as u64, blob.size);
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(hash, blob.sha256, "{}", blob.name);
        assert!(!bytes.windows(64).any(|w| w == &photo[1000..1064]), "no plaintext on the box");
        digests.extend_from_slice(&hash);
    }
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&digests)), result.sha256);
    assert_eq!(c.gateway_uploads(None, &tok()).await.unwrap().len(), 1);
    assert!(c.gateway_uploads(Some(UploadState::Failed), &tok()).await.unwrap().is_empty());

    // Adopted: forget it.
    c.forget_gateway_upload(result.upload_id, &tok()).await.unwrap();
    assert_eq!(
        c.forget_gateway_upload(result.upload_id, &tok()).await.unwrap_err(),
        ApiError::NotFound
    );
    assert!(c.gateway_uploads(None, &tok()).await.unwrap().is_empty());
    feed.shutdown().await;
}
