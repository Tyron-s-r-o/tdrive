// SPDX-License-Identifier: Apache-2.0
//! Share links against the real server and a throwaway local `sshd`: the
//! reader key with re-authentication and the probe, registration (idempotent repeat, typed
//! refusals), the list, `PATCH`, revoke; the public API with the access token (status, ranged
//! objects, identical 404s, 410 after revoke, reports); a server without share links.

mod common;

use common::sshd::Sshd;
use common::*;
use sha2::{Digest, Sha256};
use tcore_api::{
    ApiError, ClientIdentity, NewShare, ObjectRange, Platform, PublicShareClient, ServerCode,
    ShareKind, ShareReaderDetail, ShareReaderTarget, ShareState, ShareUpdate,
};
use tcore_crypto::rng::OsRandom;
use tcore_share::{ManifestName, ShareKeys, ShareSecret, ShareSigningKey};

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap()
}

async fn share_server() -> (TestServer, u16) {
    let port = free_port().await;
    let listen = format!("127.0.0.1:{port}");
    let public = format!("http://localhost:{port}");
    let server = TestServer::start_with(&[
        ("TDRIVE_SHARES__ENABLED", "true"),
        ("TDRIVE_SHARES__LISTEN", &listen),
        ("TDRIVE_SHARES__PUBLIC_URL", &public),
        ("TDRIVE_SHARES__STORAGE_ALLOW_LOOPBACK", "true"),
        ("TDRIVE_SHARES__SFTP_CONNECT_TIMEOUT_SECS", "3"),
    ])
    .await;
    // The share listener comes up with the main API.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    (server, port)
}

fn target(sshd: &Sshd) -> ShareReaderTarget {
    ShareReaderTarget {
        host: "127.0.0.1".into(),
        port: sshd.port,
        username: sshd.user.clone(),
        shares_dir: "shares".into(),
        host_key_fingerprint: sshd.host_fingerprint.clone(),
    }
}

/// A share's keys and a manifest-sized object written straight into the sshd's folder (the
/// server only `lstat`s it at registration and serves it as bytes).
struct Fixture {
    signing: ShareSigningKey,
    keys: ShareKeys,
    name: ManifestName,
    manifest_bytes: Vec<u8>,
}

fn fixture(sshd: &Sshd) -> Fixture {
    let mut rng = OsRandom;
    let secret = ShareSecret::generate(&mut rng).unwrap();
    let signing = ShareSigningKey::generate(&mut rng).unwrap();
    let keys = ShareKeys::new(&secret, signing.share_id());
    let name = ManifestName::first(tcore_crypto::ObjectId([9; 16]));
    let manifest_bytes: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let dir = sshd.root().join("shares").join(signing.share_id().to_hex());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name.to_name()), &manifest_bytes).unwrap();
    Fixture { signing, keys, name, manifest_bytes }
}

fn new_share(f: &Fixture, expires_at: i64) -> NewShare {
    NewShare {
        share_id: f.signing.share_id().0,
        public_key: f.signing.public_key(),
        kind: ShareKind::Photos,
        access_hash: f.keys.access_token().hash(),
        expires_at,
        manifest_name: f.name.to_name(),
        record: vec![0x5a; 300],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_share_links_answers_404() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let meta = c.server_meta(&tok()).await.unwrap();
    assert_eq!(meta.shares, None);
    assert_eq!(c.share_reader(&tok()).await.unwrap(), None);
    assert_eq!(c.list_shares(None, 10, &tok()).await.unwrap_err(), ApiError::NotFound);
    assert_eq!(c.revoke_share(&[1; 16], &tok()).await.unwrap_err(), ApiError::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines, reason = "one linear scenario")]
async fn reader_registration_list_patch_revoke_and_the_public_api() {
    let sshd = match Sshd::start() {
        Ok(s) => s,
        Err(reason) => {
            eprintln!("SKIPPED: local sshd unavailable: {reason}");
            return;
        }
    };
    let (server, share_port) = share_server().await;
    let c = client(&server.url());
    signup(&server, &c, &email(), "pw").await;

    // Meta announces the share host.
    let meta = c.server_meta(&tok()).await.unwrap();
    let shares = meta.shares.expect("share links on");
    assert_eq!(shares.public_url, format!("http://localhost:{share_port}"));
    assert_eq!(shares.max_lifetime_days, 365);

    // Reader: re-auth needed; nothing registers without a verified reader.
    assert_eq!(c.share_reader(&tok()).await.unwrap(), None);
    assert_eq!(
        c.enable_share_reader(&password("wrong"), &target(&sshd), &tok()).await.unwrap_err(),
        ApiError::InvalidCredentials
    );
    let f = fixture(&sshd);
    assert_eq!(
        c.create_share(&new_share(&f, now() + 3600), &tok()).await.unwrap_err(),
        ApiError::ShareReaderNotVerified
    );
    let key = c.enable_share_reader(&password("pw"), &target(&sshd), &tok()).await.unwrap();
    assert!(key.ssh_public_key.starts_with("ssh-ed25519 "));
    assert!(key.ssh_public_key.contains("tdrive-share-reader"));
    let settings = c.share_reader(&tok()).await.unwrap().unwrap();
    assert_eq!((settings.shares_dir.as_str(), settings.verified_at), ("shares", None));

    // Verify: the probe, before and after the key is on the box.
    let probe = format!("probe-{}", "ab".repeat(16));
    let probe_bytes = [0x42u8; 32];
    std::fs::write(sshd.root().join("shares").join(&probe), probe_bytes).unwrap();
    let sha: [u8; 32] = Sha256::digest(probe_bytes).into();
    let v = c.verify_share_reader(&probe, &sha, &tok()).await.unwrap();
    assert_eq!((v.ok, v.detail), (false, ShareReaderDetail::AuthFailed));
    sshd.authorize(&key.ssh_public_key);
    let v = c.verify_share_reader(&probe, &[0; 32], &tok()).await.unwrap();
    assert_eq!(v.detail, ShareReaderDetail::IntegrityMismatch);
    let v = c.verify_share_reader(&probe, &sha, &tok()).await.unwrap();
    assert_eq!((v.ok, v.detail), (true, ShareReaderDetail::Ok));
    assert!(c.verify_share_reader("probe-x", &sha, &tok()).await.is_err());
    assert!(c.share_reader(&tok()).await.unwrap().unwrap().verified_at.is_some());

    // Register; an identical repeat is 200 with the same share; another token is share_exists.
    let created = c.create_share(&new_share(&f, now() + 3600), &tok()).await.unwrap();
    assert_eq!(created.share_id, f.signing.share_id().0);
    let again = c.create_share(&new_share(&f, now() + 3600), &tok()).await.unwrap();
    assert_eq!(again.created_at, created.created_at);
    let mut other = new_share(&f, now() + 3600);
    other.access_hash = [1; 32];
    assert_eq!(c.create_share(&other, &tok()).await.unwrap_err(), ApiError::ShareExists);
    // A share whose manifest is not on the box.
    let missing =
        Fixture { name: ManifestName::first(tcore_crypto::ObjectId([3; 16])), ..fixture(&sshd) };
    assert_eq!(
        c.create_share(&new_share(&missing, now() + 3600), &tok()).await.unwrap_err(),
        ApiError::ManifestNotFound
    );
    assert_eq!(
        c.create_share(&new_share(&f, now() - 5), &tok()).await.unwrap_err(),
        ApiError::InvalidRequest
    );

    // List.
    let list = c.list_all_shares(&tok()).await.unwrap();
    let row = list.iter().find(|r| r.share_id == created.share_id).unwrap();
    assert_eq!(
        (row.state, row.kind, row.record_version, row.record.len()),
        (ShareState::Active, ShareKind::Photos, 1, 300)
    );
    assert_eq!(row.manifest_name, f.name.to_name());
    let page = c.list_shares(None, 1, &tok()).await.unwrap();
    assert_eq!(page.shares.len(), 1);

    // PATCH: shorten without a ticket, lengthening needs one, stale version conflicts.
    let up = c
        .update_share(
            &created.share_id,
            &ShareUpdate {
                expected_version: 1,
                expires_at: Some(now() + 1800),
                record: Some(vec![0x6b; 310]),
                reauth: None,
            },
            &tok(),
        )
        .await
        .unwrap();
    assert_eq!(up.record_version, 2);
    let longer = ShareUpdate {
        expected_version: 2,
        expires_at: Some(now() + 7200),
        ..ShareUpdate::default()
    };
    assert_eq!(
        c.update_share(&created.share_id, &longer, &tok()).await.unwrap_err(),
        ApiError::InvalidTicket
    );
    let ticket = c.reauthenticate(&password("pw"), &tok()).await.unwrap();
    let longer = ShareUpdate { reauth: Some(ticket), ..longer };
    assert_eq!(c.update_share(&created.share_id, &longer, &tok()).await.unwrap().record_version, 3);
    let stale =
        ShareUpdate { expected_version: 1, record: Some(vec![1; 10]), ..ShareUpdate::default() };
    assert_eq!(
        c.update_share(&created.share_id, &stale, &tok()).await.unwrap_err(),
        ApiError::VersionConflict { current: Some(3) }
    );

    // Public API.
    let public = PublicShareClient::new(
        &shares.public_url,
        &ClientIdentity::new(Platform::Macos, "1.0.0").unwrap(),
    )
    .unwrap();
    let id = f.signing.share_id().to_base64();
    let token = f.keys.access_token().to_base64();
    let st = public.status(&id, &token, &tok()).await.unwrap();
    assert_eq!((st.kind, st.manifest.as_str()), (ShareKind::Photos, f.name.to_name().as_str()));
    // Wrong token, unknown id: the same NotFound.
    let wrong =
        ShareKeys::new(&ShareSecret::generate(&mut OsRandom).unwrap(), f.signing.share_id())
            .access_token()
            .to_base64();
    assert_eq!(public.status(&id, &wrong, &tok()).await.unwrap_err(), ApiError::NotFound);
    let unknown = tcore_share::ShareId([5; 16]).to_base64();
    assert_eq!(public.status(&unknown, &token, &tok()).await.unwrap_err(), ApiError::NotFound);
    // Whole object and a range.
    let mut whole =
        public.object(&id, &token, &f.name.to_name(), None, 1 << 20, &tok()).await.unwrap();
    let mut got = Vec::new();
    while let Some(chunk) = whole.next_chunk(&tok()).await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, f.manifest_bytes);
    let range = ObjectRange { start: 100, end: Some(151) };
    let mut part =
        public.object(&id, &token, &f.name.to_name(), Some(range), 1 << 20, &tok()).await.unwrap();
    assert_eq!((part.offset, part.total, part.length), (100, Some(5000), Some(52)));
    let mut got = Vec::new();
    while let Some(chunk) = part.next_chunk(&tok()).await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got[..], f.manifest_bytes[100..152]);
    assert_eq!(
        public
            .object(&id, &token, "c-00000000000000000000000000000000.s0", None, 1 << 20, &tok())
            .await
            .unwrap_err(),
        ApiError::ObjectNotFound
    );
    // Reports are always accepted.
    public.report(&id, Some(&token), "other", Some("test"), None, &tok()).await.unwrap();
    public.report(&unknown, None, "abuse", None, None, &tok()).await.unwrap();

    // Revoke (idempotent): public answers 410 revoked, PATCH share_gone, the list says revoked.
    c.revoke_share(&created.share_id, &tok()).await.unwrap();
    c.revoke_share(&created.share_id, &tok()).await.unwrap();
    assert_eq!(
        public.status(&id, &token, &tok()).await.unwrap_err(),
        ApiError::ShareGone { state: ServerCode::sanitize("revoked") }
    );
    let after =
        ShareUpdate { expected_version: 3, record: Some(vec![1; 10]), ..ShareUpdate::default() };
    assert_eq!(
        c.update_share(&created.share_id, &after, &tok()).await.unwrap_err(),
        ApiError::ShareGone { state: ServerCode::sanitize("revoked") }
    );
    let list = c.list_all_shares(&tok()).await.unwrap();
    assert_eq!(
        list.iter().find(|r| r.share_id == created.share_id).unwrap().state,
        ShareState::Revoked
    );

    // Disabling the reader revokes the rest.
    let g = fixture(&sshd);
    c.create_share(&new_share(&g, now() + 3600), &tok()).await.unwrap();
    assert_eq!(c.disable_share_reader(&tok()).await.unwrap(), 1);
    assert_eq!(c.share_reader(&tok()).await.unwrap(), None);
}
