// SPDX-License-Identifier: Apache-2.0
//! Account, session, device and key-material flows against the real server.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use tcore_api::{
    ApiClient, ApiError, MemorySessionStore, Platform, SessionStore, SessionToken, StoredSession,
    Violation,
};
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread")]
async fn signup_then_login_on_a_second_device_unwraps_the_same_master_key() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let meta = mac.server_meta(&tok()).await.unwrap();
    assert_eq!(meta.api_version, 1);
    assert!(meta.opaque_suites.contains(&1));

    let email = email();
    let up = signup(&server, &mac, &email, "correct horse battery").await;
    assert_eq!(mac.session().unwrap().unwrap().account_id, up.account_id);
    assert_eq!(up.recovery_phrase.to_words().split(' ').count(), 24);

    let phone = client(&server.url());
    let pw = password("correct horse battery");
    let signed_in = phone.login(&email, &pw, &device(Platform::Ios), &tok()).await.unwrap();
    assert_eq!(signed_in.account_id, up.account_id);
    assert_ne!(signed_in.device_id, up.device_id, "every sign-in is a new device");
    assert!(signed_in.master_key.ct_eq(&up.master_key), "same master key on both devices");
    assert_eq!(signed_in.key_bundle.version, 1);
    assert_eq!(signed_in.op_log.head, 0);
    assert!(signed_in.storage_connection.is_none());

    // Both sessions work; each device sees itself as current.
    let devices = mac.devices(&tok()).await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.current && d.device_id == up.device_id));
    let account = phone.account(&tok()).await.unwrap();
    assert_eq!(account.email, email);
    assert_eq!(account.devices, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_and_unknown_account_are_the_same_error() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    let email = email();
    signup(&server, &c, &email, "right password").await;
    let other = client(&server.url());
    let wrong =
        other.login(&email, &password("wrong password"), &device(Platform::Ios), &tok()).await;
    assert_eq!(wrong.unwrap_err(), ApiError::InvalidCredentials);
    let unknown = other
        .login("nobody@example.org", &password("whatever"), &device(Platform::Ios), &tok())
        .await;
    assert_eq!(unknown.unwrap_err(), ApiError::InvalidCredentials);
    assert_eq!(other.session().unwrap(), None, "no session after failed logins");
    assert_eq!(other.devices(&tok()).await.unwrap_err(), ApiError::NotSignedIn);
}

#[tokio::test(flavor = "multi_thread")]
async fn signup_codes_and_tickets_are_checked() {
    let server = TestServer::start().await;
    let c = client(&server.url());
    let email = email();
    // The test server mails without a resend interval, and says so.
    assert_eq!(c.signup_start(&email, &tok()).await.unwrap(), Some(0));
    let code = server.code(&email, 0).await;
    let wrong = if code == "00000000" { "11111111" } else { "00000000" };
    assert_eq!(c.signup_verify(&email, wrong, &tok()).await.unwrap_err(), ApiError::InvalidCode);
    assert!(matches!(c.signup_verify(&email, "123", &tok()).await, Err(ApiError::InvalidInput(_))));
    let ticket = c.signup_verify(&email, &code, &tok()).await.unwrap();
    assert_eq!(
        c.signup_verify(&email, &code, &tok()).await.unwrap_err(),
        ApiError::InvalidCode,
        "single use"
    );
    c.signup_complete(ticket, &password("pw one"), &device(Platform::Macos), &tok()).await.unwrap();
    // An existing address gets a "you already have an account" mail and no code.
    c.signup_start(&email, &tok()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(server.codes_sent(&email), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn reauth_and_password_change_rewrap_only() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup(&server, &mac, &email, "old password").await;
    let phone = client(&server.url());
    phone.login(&email, &password("old password"), &device(Platform::Ios), &tok()).await.unwrap();

    assert_eq!(
        mac.reauthenticate(&password("nope"), &tok()).await.unwrap_err(),
        ApiError::InvalidCredentials
    );
    mac.reauthenticate(&password("old password"), &tok()).await.unwrap();

    let wrong =
        mac.change_password(&password("not it"), &password("new password"), false, &tok()).await;
    assert_eq!(wrong.unwrap_err(), ApiError::InvalidCredentials);
    let version = mac
        .change_password(&password("old password"), &password("new password"), true, &tok())
        .await
        .unwrap();
    assert_eq!(version, 2);

    // The other device was signed out; the old password no longer works; the master key is
    // unchanged under the new one.
    assert_eq!(phone.devices(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    let tablet = client(&server.url());
    let old =
        tablet.login(&email, &password("old password"), &device(Platform::Ipados), &tok()).await;
    assert_eq!(old.unwrap_err(), ApiError::InvalidCredentials);
    let new = tablet
        .login(&email, &password("new password"), &device(Platform::Ipados), &tok())
        .await
        .unwrap();
    assert!(new.master_key.ct_eq(&up.master_key));
    assert_eq!(new.key_bundle.version, 2);
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 2, "the changing device stays signed in");
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_with_the_phrase_then_a_new_phrase() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup(&server, &mac, &email, "forgotten").await;
    let phrase = up.recovery_phrase.clone();

    let lost = client(&server.url());
    assert_eq!(lost.recovery_start(&email, &tok()).await.unwrap(), Some(0));
    let code = server.code(&email, 1).await;
    let other_phrase = tcore_api::RecoveryPhrase::from_entropy([7; 32]);
    assert_eq!(
        lost.recovery_verify(&email, &code, &other_phrase, &tok()).await.unwrap_err(),
        ApiError::InvalidRecovery
    );
    let ticket = lost.recovery_verify(&email, &code, &phrase, &tok()).await.unwrap();
    assert_eq!(ticket.account_id, up.account_id);
    let signed_in = lost
        .recovery_complete(ticket, &password("remembered"), &device(Platform::Ios), &tok())
        .await
        .unwrap();
    assert!(signed_in.master_key.ct_eq(&up.master_key));
    assert_eq!(signed_in.key_bundle.version, 2);
    assert_eq!(
        mac.account(&tok()).await.unwrap_err(),
        ApiError::SessionExpired,
        "others signed out"
    );

    let (new_phrase, version) =
        lost.replace_recovery_phrase(&password("remembered"), &tok()).await.unwrap();
    assert_eq!(version, 3);
    assert_ne!(new_phrase.to_words(), phrase.to_words());
    // The old phrase is dead, the new one works.
    lost.recovery_start(&email, &tok()).await.unwrap();
    let code = server.code(&email, 2).await;
    assert_eq!(
        lost.recovery_verify(&email, &code, &phrase, &tok()).await.unwrap_err(),
        ApiError::InvalidRecovery
    );
    let t = lost.recovery_verify(&email, &code, &new_phrase, &tok()).await.unwrap();
    assert_eq!(t.account_id, up.account_id);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_device_removal_and_revoked_sessions() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    let p = phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    let tablet = client(&server.url());
    tablet.login(&email, &password("pw"), &device(Platform::Ipados), &tok()).await.unwrap();

    // Removing another device revokes it; its stored session stays (never wiped by a 401).
    mac.remove_device(p.device_id, &tok()).await.unwrap();
    assert_eq!(phone.account(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    assert!(phone.session().unwrap().is_some());
    assert_eq!(mac.remove_device(p.device_id, &tok()).await.unwrap_err(), ApiError::NotFound);
    phone.forget_session().unwrap();
    assert_eq!(phone.account(&tok()).await.unwrap_err(), ApiError::NotSignedIn);

    // Logout clears the stored session; a second logout is a no-op.
    tablet.logout(&tok()).await.unwrap();
    assert_eq!(tablet.session().unwrap(), None);
    tablet.logout(&tok()).await.unwrap();
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 1);

    // A well-formed but unknown token is an expired session, not a crash.
    let store = Arc::new(MemorySessionStore::new());
    let me = mac.session().unwrap().unwrap();
    store
        .save(&StoredSession {
            account_id: me.account_id,
            device_id: me.device_id,
            token: SessionToken::parse(format!("tds1_{}", "A".repeat(43))).unwrap(),
            expires_at: 0,
        })
        .unwrap();
    let forged = ApiClient::new(config(&server.url()), store).unwrap();
    assert_eq!(forged.op_log_position(&tok()).await.unwrap_err(), ApiError::SessionExpired);

    // Removing the calling device signs it out locally too.
    let own = mac.session().unwrap().unwrap().device_id;
    mac.remove_device(own, &tok()).await.unwrap();
    assert_eq!(mac.session().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_names_are_sealed_and_readable_by_other_devices() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup(&server, &mac, &email, "pw").await;
    let mk = up.master_key.metadata_key();
    mac.set_device_name(&mk, up.device_id, "Alice's Mac", &tok()).await.unwrap();
    let phone = client(&server.url());
    let p = phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    let devices = phone.devices(&tok()).await.unwrap();
    let mac_entry = devices.iter().find(|d| d.device_id == up.device_id).unwrap();
    assert_eq!(
        phone.open_device_name(&p.master_key.metadata_key(), mac_entry).as_deref(),
        Some("Alice's Mac")
    );
    assert!(
        !String::from_utf8_lossy(mac_entry.display_name_ct.as_ref().unwrap()).contains("Alice")
    );
    mac.rename_device(up.device_id, None, &tok()).await.unwrap();
    let devices = phone.devices(&tok()).await.unwrap();
    assert!(
        devices.iter().find(|d| d.device_id == up.device_id).unwrap().display_name_ct.is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_connection_versions_conflicts_and_read_modify_write() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    let p = phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    let (mk_mac, mk_phone) = (up.master_key.metadata_key(), p.master_key.metadata_key());

    assert_eq!(mac.storage_connection(&tok()).await.unwrap(), None);
    assert!(mac.open_storage_connection(&mk_mac, &tok()).await.unwrap().is_none());
    // Raw put with optimistic versions.
    assert_eq!(mac.put_storage_connection(0, b"raw v1", &tok()).await.unwrap(), 1);
    assert_eq!(
        phone.put_storage_connection(0, b"stale", &tok()).await.unwrap_err(),
        ApiError::VersionConflict { current: Some(1) }
    );
    let raw = phone.storage_connection(&tok()).await.unwrap().unwrap();
    assert_eq!((raw.version, raw.blob.as_slice()), (1, b"raw v1".as_slice()));

    // The raw blob is not a sealed object, so the sealed helper refuses it.
    let err = mac.update_storage_connection(&mk_mac, |_| None, &tok()).await.unwrap_err();
    assert!(matches!(err, ApiError::ProtocolViolation(Violation::InvalidField(_))));
    assert_eq!(
        mac.put_storage_connection(1, &seal_counter(&mac, &mk_mac, 2, 0), &tok()).await.unwrap(),
        2
    );

    // Two devices increment a counter concurrently; every increment survives.
    let increments = 6;
    let run = |c: ApiClient, mk: tcore_api::MetadataKey| async move {
        for _ in 0..increments {
            c.update_storage_connection(
                &mk,
                |current| {
                    let n = current.map_or(0, |b| u64::from_be_bytes(b.try_into().unwrap()));
                    Some(Zeroizing::new((n + 1).to_be_bytes().to_vec()))
                },
                &tok(),
            )
            .await
            .unwrap();
        }
    };
    tokio::join!(run(mac.clone(), mk_mac.clone()), run(phone.clone(), mk_phone.clone()));
    let final_value = phone.open_storage_connection(&mk_phone, &tok()).await.unwrap().unwrap();
    assert_eq!(
        u64::from_be_bytes(final_value.plaintext.as_slice().try_into().unwrap()),
        2 * increments
    );
    assert_eq!(final_value.version, 2 + 2 * increments);
    // `None` from the closure writes nothing.
    let v = mac.update_storage_connection(&mk_mac, |_| None, &tok()).await.unwrap();
    assert_eq!(v, final_value.version);
}

fn seal_counter(client: &ApiClient, mk: &tcore_api::MetadataKey, version: u64, n: u64) -> Vec<u8> {
    let account = client.session().unwrap().unwrap().account_id;
    tcore_format::envelope::seal(
        mk,
        &tcore_format::envelope::ObjectContext::StorageConnection { account, version },
        &n.to_be_bytes(),
        &mut tcore_crypto::OsRandom,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn key_bundle_and_floors_detect_rollback() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    let bundle = mac.key_bundle(&tok()).await.unwrap();
    assert_eq!(bundle.version, 1);
    // A persisted floor from "earlier" makes the current server state look rolled back.
    let mut floors = mac.floors();
    floors.key_bundle_version = 5;
    mac.raise_floors(floors);
    assert_eq!(
        mac.key_bundle(&tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::VersionRegressed { known: 5, served: 1 })
    );
    let mut floors = mac.floors();
    floors.op_head = 40;
    mac.raise_floors(floors);
    assert_eq!(
        mac.op_log_position(&tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::HeadRegressed { known: 40, served: 0 })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits_carry_retry_after() {
    // The server no longer limits code requests per address with a 429 (a second
    // request within the resend interval silently sends nothing); the per-source limit remains.
    let server =
        TestServer::start_with(&[("TDRIVE_LIMITS__MAIL_START_PER_IP_PER_HOUR", "1.0")]).await;
    let c = client(&server.url());
    let email = email();
    c.signup_start(&email, &tok()).await.unwrap();
    match c.signup_start(&email, &tok()).await.unwrap_err() {
        ApiError::RateLimited { retry_after } => assert!(retry_after >= Duration::from_secs(1)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn closed_signup_and_old_clients() {
    let server = TestServer::start_with(&[
        ("TDRIVE_ACCOUNTS__SIGNUP", "closed"),
        ("TDRIVE_ACCOUNTS__MIN_CLIENT_VERSIONS__MACOS", "2.0.0"),
    ])
    .await;
    let c = client(&server.url());
    assert_eq!(c.signup_start(&email(), &tok()).await.unwrap_err(), ApiError::ClientTooOld);
    let mut cfg = config(&server.url());
    cfg.client = tcore_api::ClientIdentity::new(Platform::Macos, "2.1.0").unwrap();
    let newer = ApiClient::new(cfg, Arc::new(MemorySessionStore::new())).unwrap();
    assert_eq!(newer.signup_start(&email(), &tok()).await.unwrap_err(), ApiError::SignupClosed);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancellation_and_offline_server() {
    let port = free_port().await;
    let c = client(&format!("http://127.0.0.1:{port}"));
    // Nobody listens: the server is unavailable (after the GET retries).
    let err = c.server_meta(&tok()).await.unwrap_err();
    assert_eq!(err, ApiError::ServerUnavailable { retry_after: None });
    let cancelled = tok();
    cancelled.cancel();
    assert_eq!(c.server_meta(&cancelled).await.unwrap_err(), ApiError::Cancelled);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_with_the_same_install_secret_replaces_the_installs_device() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "correct horse battery").await;
    let pw = password("correct horse battery");
    let secret = tcore_api::InstallSecret::from_bytes(&[5; 32]).unwrap();
    assert!(tcore_api::InstallSecret::from_bytes(&[5; 31]).is_err());
    assert!(!format!("{secret:?}").contains('5'), "never printed");
    let tagged = device(Platform::Ios).with_install_secret(Some(secret));

    let first = client(&server.url());
    let a = first.login(&email, &pw, &tagged, &tok()).await.unwrap();
    assert_eq!(a.replaced_devices, 0);
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 2);

    // the same install again (re-install, lost container): replaces its own device
    let again = client(&server.url());
    let b = again.login(&email, &pw, &tagged, &tok()).await.unwrap();
    assert_eq!(b.replaced_devices, 1);
    let devices = mac.devices(&tok()).await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.device_id == b.device_id));
    assert!(!devices.iter().any(|d| d.device_id == a.device_id));
    assert!(first.devices(&tok()).await.is_err(), "the replaced session is gone");

    // without a secret a sign-in still adds a device
    let plain = client(&server.url());
    let c = plain.login(&email, &pw, &device(Platform::Ios), &tok()).await.unwrap();
    assert_eq!(c.replaced_devices, 0);
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 3);
}
