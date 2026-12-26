// SPDX-License-Identifier: Apache-2.0
//! The account and session life cycle, against the real server: the
//! required `TDrive-Client` header, signup without the wrapped-private-key placeholder, the
//! session's expiry, device names set once the id is known, signing out the other devices or all,
//! account deletion with re-authentication, the export, `password_changed`, and the `429` for a
//! new device in an unfamiliar place.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use futures::future::BoxFuture;
use serde_json::Value;
use tcore_api::transport::{HttpRequest, HttpResponse, HttpTransport, ReqwestTransport};
use tcore_api::ws::TungsteniteConnector;
use tcore_api::{
    ApiClient, ApiError, ConnectionState, DeviceInfo, Feed, FeedEnd, FeedEvent, FeedObserver,
    FeedOptions, MemorySessionStore, NewOp, OpId, Platform, SessionStore,
};
use tcore_crypto::OsRandom;

fn fast() -> FeedOptions {
    FeedOptions {
        backoff: tcore_api::Backoff::new(
            Duration::from_millis(100),
            Duration::from_millis(800),
            Duration::from_millis(20),
        ),
        handshake_timeout: Duration::from_secs(5),
        ..FeedOptions::default()
    }
}

#[derive(Default)]
struct Connected(Mutex<bool>);

impl FeedObserver for Connected {
    fn connection_state_changed(&self, state: &ConnectionState) {
        if matches!(state, ConnectionState::Connected { .. }) {
            *self.0.lock().unwrap() = true;
        }
    }
}

/// A feed that is connected (so the server has a socket to close).
async fn connected_feed(client: &ApiClient) -> Feed {
    let seen = Arc::new(Connected::default());
    let feed = client.subscribe(0, fast(), Some(seen.clone())).unwrap();
    for _ in 0..400 {
        if *seen.0.lock().unwrap() {
            return feed;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the feed did not connect");
}

async fn feed_end(feed: &mut Feed) -> FeedEnd {
    loop {
        match tokio::time::timeout(Duration::from_secs(15), feed.next())
            .await
            .expect("the feed ends")
            .expect("an end event")
        {
            FeedEvent::Ended(end) => return end,
            FeedEvent::Account(_) | FeedEvent::Ops(_) | FeedEvent::Head(_) => {}
        }
    }
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_client_header_is_required_and_always_sent() {
    let server = TestServer::start().await;
    // A foreign HTTP stack without the header is refused, on the WebSocket endpoint too.
    for path in ["/v1/meta", "/v1/ws", "/v1/account"] {
        let r = raw_request(server.port, "GET", path, &[], b"").await;
        assert_eq!(r.status, 400, "{path}");
        assert_eq!(r.error(), ApiError::ClientHeaderRequired, "{path}");
    }
    let r =
        raw_request(server.port, "GET", "/v1/meta", &[("TDrive-Client", "macos/1.0.0")], b"").await;
    assert_eq!(r.status, 200);
    let r = raw_request(server.port, "GET", "/v1/meta", &[("TDrive-Client", "macos")], b"").await;
    assert_eq!(r.error(), ApiError::InvalidRequest, "malformed header");
    // This crate sends it on every request and on the WebSocket upgrade.
    let c = client(&server.url());
    assert_eq!(c.config().client.header_value(), "macos/1.0.0");
    c.server_meta(&tok()).await.unwrap();
    signup(&server, &c, &email(), "pw").await;
    c.account(&tok()).await.unwrap();
    connected_feed(&c).await.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn signup_sends_no_wrapped_private_key() {
    let server = TestServer::start().await;
    let (c, store) = client_with_store(&server.url());
    let email = email();
    let up = signup(&server, &c, &email, "pw").await;
    let token = store.load().unwrap().unwrap().token.expose_secret().to_owned();
    let bearer = format!("Bearer {token}");
    let r = raw_request(
        server.port,
        "GET",
        "/v1/account/key-bundle",
        &[("TDrive-Client", "macos/1.0.0"), ("Authorization", &bearer)],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    let bundle = r.json();
    assert_eq!(bundle["has_wrapped_private_key"], Value::Bool(false), "{bundle}");
    // The placeholder is still served for older clients; this one never decodes it.
    assert_eq!(bundle["wrapped_private_key"], "AA");
    assert_eq!(c.key_bundle(&tok()).await.unwrap().version, 1);
    let phone = client(&server.url());
    let signed =
        phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    assert!(signed.master_key.ct_eq(&up.master_key));
}

#[tokio::test(flavor = "multi_thread")]
async fn session_expiry_is_reported_and_persisted() {
    let server = TestServer::start().await;
    let (c, store) = client_with_store(&server.url());
    let up = signup(&server, &c, &email(), "pw").await;
    assert!(up.session_expires_at > now() + 170 * 86_400, "180 days by default");
    assert_eq!(c.session_expires_at(), None, "no authenticated answer yet");
    c.account(&tok()).await.unwrap();
    let reported =
        c.session_expires_at().expect("TDrive-Session-Expires on an authenticated answer");
    assert!(reported >= up.session_expires_at);
    // A stale stored value is replaced by the next authenticated answer.
    let mut stale = store.load().unwrap().unwrap();
    stale.expires_at = 5;
    store.save(&stale).unwrap();
    c.devices(&tok()).await.unwrap();
    assert_eq!(store.load().unwrap().unwrap().expires_at, reported);
    // Also on error answers of authenticated endpoints.
    stale.expires_at = 6;
    store.save(&stale).unwrap();
    assert!(matches!(
        c.put_storage_connection(7, b"x", &tok()).await,
        Err(ApiError::VersionConflict { .. })
    ));
    assert_eq!(c.session().unwrap().unwrap().expires_at, reported);
    // GET /v1/session.
    stale.expires_at = 7;
    store.save(&stale).unwrap();
    let s = c.server_session(&tok()).await.unwrap();
    assert_eq!((s.account_id, s.device_id, s.expires_at), (up.account_id, up.device_id, reported));
    assert_eq!(c.session().unwrap().unwrap().expires_at, reported);
    c.logout(&tok()).await.unwrap();
    assert_eq!(c.server_session(&tok()).await.unwrap_err(), ApiError::NotSignedIn);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_names_are_set_once_the_id_is_known() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    let up = signup_as(
        &server,
        &mac,
        &email,
        "pw",
        &device(Platform::Macos).with_display_name("Test Mac"),
    )
    .await;
    assert_eq!(up.device_name_error, None);
    let phone = client(&server.url());
    let named = device(Platform::Ios).with_display_name("Test Phone");
    let p = phone.login(&email, &password("pw"), &named, &tok()).await.unwrap();
    assert_eq!(p.device_name_error, None);

    let (mk_mac, mk_phone) = (up.master_key.metadata_key(), p.master_key.metadata_key());
    let name_of =
        |c: &ApiClient, mk: &tcore_api::MetadataKey, list: &[tcore_api::DeviceRecord], id| {
            c.open_device_name(mk, list.iter().find(|d| d.device_id == id).unwrap())
        };
    let list = phone.devices(&tok()).await.unwrap();
    assert_eq!(name_of(&phone, &mk_phone, &list, up.device_id).as_deref(), Some("Test Mac"));
    assert_eq!(name_of(&phone, &mk_phone, &list, p.device_id).as_deref(), Some("Test Phone"));

    // Renaming the calling device (`PATCH /v1/devices/current`), seen from the other one.
    phone.set_current_device_name(&mk_phone, "Renamed Phone", &tok()).await.unwrap();
    let list = mac.devices(&tok()).await.unwrap();
    assert_eq!(name_of(&mac, &mk_mac, &list, p.device_id).as_deref(), Some("Renamed Phone"));
    phone.rename_current_device(None, &tok()).await.unwrap();
    let list = mac.devices(&tok()).await.unwrap();
    assert!(list.iter().find(|d| d.device_id == p.device_id).unwrap().display_name_ct.is_none());
    // And by id, from another device.
    mac.set_device_name(&mk_mac, p.device_id, "Phone, named by the Mac", &tok()).await.unwrap();
    let list = phone.devices(&tok()).await.unwrap();
    assert_eq!(
        name_of(&phone, &mk_phone, &list, p.device_id).as_deref(),
        Some("Phone, named by the Mac")
    );

    // Both forms at once, or an oversized name, are refused before anything is sent.
    let mut both = device(Platform::Ipados).with_display_name("x");
    both.display_name_ct = Some(vec![1]);
    assert!(matches!(
        client(&server.url()).login(&email, &password("pw"), &both, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    let long = DeviceInfo::new(Platform::Ipados, "1.0.0")
        .with_display_name(&"x".repeat(DeviceInfo::DISPLAY_NAME_MAX_BYTES + 1));
    assert!(matches!(
        client(&server.url()).login(&email, &password("pw"), &long, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_the_other_devices_and_all_devices() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    let tablet = client(&server.url());
    tablet.login(&email, &password("pw"), &device(Platform::Ipados), &tok()).await.unwrap();
    let mut feed = connected_feed(&phone).await;

    assert_eq!(mac.logout_others(&tok()).await.unwrap(), 2);
    assert_eq!(feed_end(&mut feed).await, FeedEnd::SessionExpired, "close 4401");
    assert_eq!(phone.account(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    assert_eq!(tablet.account(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    assert_eq!(mac.devices(&tok()).await.unwrap().len(), 1, "this device stays");
    assert_eq!(mac.logout_others(&tok()).await.unwrap(), 0);

    let laptop = client(&server.url());
    laptop.login(&email, &password("pw"), &device(Platform::Macos), &tok()).await.unwrap();
    let mut feed = connected_feed(&laptop).await;
    assert_eq!(mac.logout_all(&tok()).await.unwrap(), 2);
    assert_eq!(mac.session().unwrap(), None, "signed out here too");
    assert_eq!(feed_end(&mut feed).await, FeedEnd::SessionExpired, "close 4401");
    assert_eq!(laptop.account(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    assert_eq!(mac.logout_all(&tok()).await.unwrap_err(), ApiError::NotSignedIn);
}

#[tokio::test(flavor = "multi_thread")]
async fn account_deletion_needs_the_password() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    let phone = client(&server.url());
    phone.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    let mut feed = connected_feed(&phone).await;

    assert_eq!(
        mac.delete_account(&password("wrong"), &tok()).await.unwrap_err(),
        ApiError::InvalidCredentials
    );
    mac.account(&tok()).await.unwrap();
    // A ticket of another session does not delete this account.
    let ticket = phone.reauthenticate(&password("pw"), &tok()).await.unwrap();
    assert_eq!(
        mac.delete_account_with_ticket(ticket, &tok()).await.unwrap_err(),
        ApiError::InvalidTicket
    );
    assert!(mac.session().unwrap().is_some());

    mac.delete_account(&password("pw"), &tok()).await.unwrap();
    assert_eq!(mac.session().unwrap(), None);
    assert_eq!(feed_end(&mut feed).await, FeedEnd::DeviceRemoved, "close 4403");
    assert_eq!(phone.account(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    let again =
        client(&server.url()).login(&email, &password("pw"), &device(Platform::Ios), &tok()).await;
    assert_eq!(again.unwrap_err(), ApiError::InvalidCredentials, "the account is gone");
    // The address can sign up again.
    signup(&server, &client(&server.url()), &email, "new").await;
}

fn keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                keys(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| keys(v, out)),
        _ => {}
    }
}

/// The device's push token for silent background pushes: registered, replaced, removed; a
/// bundle id the server does not push to is refused.
#[tokio::test(flavor = "multi_thread")]
async fn push_tokens_are_registered_and_removed() {
    let server =
        TestServer::start_with(&[("TDRIVE_PUSH__APNS_TOPICS", "[\"dev.tdrive.photos\"]")]).await;
    let phone = client(&server.url());
    signup(&server, &phone, &email(), "pw").await;
    let tokens = |c: ApiClient| async move {
        let mut bytes = Vec::new();
        c.export_account(&mut bytes, 64 << 20, &tok()).await.unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        doc["push_tokens"].as_array().unwrap().clone()
    };
    let (first, second) = ("a1".repeat(32), "b2".repeat(32));
    phone.set_push_token(&first, true, "dev.tdrive.photos", "hint-1", &tok()).await.unwrap();
    phone.set_push_token(&second, false, "dev.tdrive.photos", "hint-2", &tok()).await.unwrap();
    let stored = tokens(phone.clone()).await;
    assert_eq!(stored.len(), 1, "one token per device: {stored:?}");
    assert_eq!(stored[0]["kind"], "apns_background");
    assert_eq!(stored[0]["environment"], "production");
    assert_eq!(stored[0]["topic"], "dev.tdrive.photos");
    assert_eq!(stored[0]["routing_hint"], "hint-2");

    assert!(matches!(
        phone.set_push_token(&first, true, "dev.other.app", "hint", &tok()).await,
        Err(ApiError::InvalidTopic)
    ));
    for bad in ["", "A1B2C3D4E5F6A7B8", "not hex at all!!", "abc"] {
        assert!(matches!(
            phone.set_push_token(bad, true, "dev.tdrive.photos", "hint", &tok()).await,
            Err(ApiError::InvalidInput(_))
        ));
    }
    phone.clear_push_token(&tok()).await.unwrap();
    assert!(tokens(phone.clone()).await.is_empty());
    phone.clear_push_token(&tok()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_export_streams_the_account_without_verifiers() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let up = signup(&server, &mac, &email(), "pw").await;
    let op = NewOp { client_op_id: OpId::random(&mut OsRandom).unwrap(), payload: vec![7; 100] };
    mac.submit_ops(&[op], None, &tok()).await.unwrap();

    let mut bytes = Vec::new();
    let written = mac.export_account(&mut bytes, 64 << 20, &tok()).await.unwrap();
    assert_eq!(written, bytes.len() as u64);
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["format"], "tdrive-server-export");
    assert_eq!(doc["account"]["account_id"], up.account_id.to_string());
    assert!(doc["key_bundle"]["wrapped_private_key"].is_null());
    assert_eq!(doc["op_log"]["ops"].as_array().unwrap().len(), 1);
    assert_eq!(doc["devices"].as_array().unwrap().len(), 1);
    let mut names = Vec::new();
    keys(&doc, &mut names);
    for k in &names {
        assert!(
            !k.contains("record")
                && !k.contains("_hash")
                && !k.contains("private_key_ct")
                && !k.contains("ssh_private"),
            "{k}"
        );
    }
    // Bounded by the caller.
    let err = mac.export_account(&mut Vec::new(), 100, &tok()).await.unwrap_err();
    assert!(
        matches!(
            err,
            ApiError::ProtocolViolation(tcore_api::Violation::BodyTooLarge { limit: 100 })
        ),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// password_changed: the password changes between `*/start` and `*/finish`

type Hook = BoxFuture<'static, ()>;

/// The real transport, running a hook once before the request to `path` is sent.
#[derive(Default)]
struct Hooks(Mutex<Vec<(&'static str, Hook)>>);

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hooks")
    }
}

#[derive(Debug)]
struct Hooked {
    inner: ReqwestTransport,
    hooks: Arc<Hooks>,
}

#[async_trait]
impl HttpTransport for Hooked {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let hook = {
            let mut hooks = self.hooks.0.lock().unwrap();
            hooks.iter().position(|(p, _)| request.url.ends_with(p)).map(|i| hooks.remove(i).1)
        };
        if let Some(hook) = hook {
            hook.await;
        }
        self.inner.send(request).await
    }
}

fn hooked(url: &str) -> (ApiClient, Arc<Hooks>) {
    let config = config(url);
    let hooks = Arc::new(Hooks::default());
    let http =
        Arc::new(Hooked { inner: ReqwestTransport::new(&config).unwrap(), hooks: hooks.clone() });
    let ws = Arc::new(TungsteniteConnector::new().unwrap());
    (ApiClient::with_transports(config, Arc::new(MemorySessionStore::new()), http, ws), hooks)
}

#[tokio::test(flavor = "multi_thread")]
async fn password_changed_between_start_and_finish() {
    let server = TestServer::start().await;
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "one").await;

    // Login: the Mac changes the password after this device's login/start.
    let (phone, hooks) = hooked(&server.url());
    let m = mac.clone();
    hooks.0.lock().unwrap().push((
        "/v1/auth/login/finish",
        Box::pin(async move {
            m.change_password(&password("one"), &password("two"), false, &tok()).await.unwrap();
        }),
    ));
    let err =
        phone.login(&email, &password("one"), &device(Platform::Ios), &tok()).await.unwrap_err();
    assert_eq!(err, ApiError::PasswordChanged);
    assert_eq!(phone.session().unwrap(), None);
    phone.login(&email, &password("two"), &device(Platform::Ios), &tok()).await.unwrap();

    // Re-authentication: the same between reauth/start and reauth/finish.
    let m = mac.clone();
    hooks.0.lock().unwrap().push((
        "/v1/auth/reauth/finish",
        Box::pin(async move {
            m.change_password(&password("two"), &password("three"), false, &tok()).await.unwrap();
        }),
    ));
    assert_eq!(
        phone.reauthenticate(&password("two"), &tok()).await.unwrap_err(),
        ApiError::PasswordChanged
    );
    phone.reauthenticate(&password("three"), &tok()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn login_start_429_is_a_rate_limit_with_retry_after() {
    let server = TestServer::start_with(&[
        ("TDRIVE_LIMITS__LOGIN_UNFAMILIAR_PER_EMAIL_PER_HOUR", "1.0"),
        ("TDRIVE_LIMITS__LOGIN_PER_EMAIL_AND_SOURCE_PER_15MIN", "2.0"),
    ])
    .await;
    let expect_429 = |result: Result<tcore_api::SignedIn, ApiError>| match result.unwrap_err() {
        ApiError::RateLimited { retry_after } => assert!(retry_after >= Duration::from_secs(1)),
        other => panic!("{other:?}"),
    };
    // Signing in from a place no device of the account used: limited per address (the server
    // treats unknown addresses identically, so this is the "new device in a new place while the
    // address is under attack" case).
    let nobody = email();
    let first =
        client(&server.url()).login(&nobody, &password("pw"), &device(Platform::Ios), &tok()).await;
    assert_eq!(first.unwrap_err(), ApiError::InvalidCredentials);
    expect_429(
        client(&server.url()).login(&nobody, &password("pw"), &device(Platform::Ios), &tok()).await,
    );
    // From a familiar place (the signup's): limited per address and place.
    let mac = client(&server.url());
    let email = email();
    signup(&server, &mac, &email, "pw").await;
    for _ in 0..2 {
        client(&server.url())
            .login(&email, &password("pw"), &device(Platform::Ios), &tok())
            .await
            .unwrap();
    }
    expect_429(
        client(&server.url()).login(&email, &password("pw"), &device(Platform::Ios), &tok()).await,
    );
}
