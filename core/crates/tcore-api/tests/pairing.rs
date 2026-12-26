// SPDX-License-Identifier: Apache-2.0
//! Device pairing through `tcore_api::pairing`: a TV client and a phone
//! client against the real server, a hostile server (responses rewritten in the transport) and
//! a stolen session.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use common::*;
use serde_json::Value;
use tcore_api::pairing::{
    HelloNonce, NetworkHint, PairingPayload, PayloadError, PhoneApproval, TvPairing, TvPollState,
};
use tcore_api::transport::{
    HttpRequest, HttpResponse, HttpTransport, Method, ReqwestTransport, ResponseBody,
};
use tcore_api::ws::TungsteniteConnector;
use tcore_api::{
    ApiClient, ApiError, DeviceInfo, DeviceRole, MasterKey, MemorySessionStore, NewOp, OpId,
    Platform, SessionStore, SignedUp, Violation,
};
use tcore_crypto::OsRandom;
use zeroize::Zeroizing;

// ----- helpers -----

/// The phone: a signed-up full device whose account has a storage connection (version 2).
struct Phone {
    client: ApiClient,
    store: Arc<MemorySessionStore>,
    account: SignedUp,
    email: String,
}

async fn phone(server: &TestServer) -> Phone {
    let (client, store) = client_with_store(&server.url());
    let email = email();
    let account = signup(server, &client, &email, "pw").await;
    let mk = account.master_key.metadata_key();
    for text in [&b"box one"[..], b"box two"] {
        client
            .update_storage_connection(&mk, |_| Some(Zeroizing::new(text.to_vec())), &tok())
            .await
            .unwrap();
    }
    Phone { client, store, account, email }
}

/// A client that allows `http://127.0.0.1` pairing payloads (debug builds only).
fn pairing_client(url: &str) -> ApiClient {
    let mut config = config(url);
    config.allow_loopback_http = true;
    ApiClient::new(config, Arc::new(MemorySessionStore::new())).unwrap()
}

fn phone_client(server: &TestServer) -> (ApiClient, Arc<MemorySessionStore>) {
    let mut config = config(&server.url());
    config.allow_loopback_http = true;
    let store = Arc::new(MemorySessionStore::new());
    (ApiClient::new(config, store.clone()).unwrap(), store)
}

fn tv_device() -> DeviceInfo {
    DeviceInfo::new(Platform::Other, "1.0.0")
        .with_install_secret(Some(tcore_api::InstallSecret::from_bytes(&[5; 32]).unwrap()))
        .with_display_name("Living room TV")
}

/// Polls until the state is not `Waiting` (the test server allows fast polls).
async fn poll_change(tv: &TvPairing) -> Result<TvPollState, ApiError> {
    for _ in 0..200 {
        match tv.poll(&tok()).await? {
            TvPollState::Waiting => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            other => return Ok(other),
        }
    }
    panic!("the link never left waiting");
}

/// Scans the TV's QR with the phone (a phone client that allows loopback http payloads).
async fn inspect(phone: &ApiClient, tv: &TvPairing) -> Result<PhoneApproval, ApiError> {
    phone.pairing_inspect(&tv.payload(), &tok()).await
}

/// TV begins, phone inspects, the code the TV shows is typed, the phone approves, the TV sees
/// `Approved`. Returns the TV pairing ready to claim.
async fn approved(tv_client: &ApiClient, phone: &Phone, phone_api: &ApiClient) -> TvPairing {
    let tv = tv_client.pairing_begin(&tv_device(), "Living room", &tok()).await.unwrap();
    let approval = inspect(phone_api, &tv).await.unwrap();
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!("no code") };
    approval.check_code(code.as_str(), &tok()).await.unwrap();
    approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap();
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Approved));
    tv
}

/// A phone client sharing the phone's session store, with loopback payloads allowed.
fn phone_api(server: &TestServer, phone: &Phone) -> ApiClient {
    let mut config = config(&server.url());
    config.allow_loopback_http = true;
    let api = ApiClient::new(config, phone.store.clone()).unwrap();
    api.raise_floors(phone.client.floors());
    api
}

// ----- hostile transport -----

type Rewrite = Box<dyn Fn(&mut Value) + Send + Sync>;

/// Rules keyed by method and the end of the path (link ids vary).
#[derive(Default)]
struct Rules(Mutex<Vec<(Method, &'static str, Rewrite)>>);

impl std::fmt::Debug for Rules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rules")
    }
}

#[derive(Debug)]
struct Tamper {
    inner: ReqwestTransport,
    rules: Arc<Rules>,
}

struct Fixed(Option<Bytes>);

#[async_trait]
impl ResponseBody for Fixed {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        Ok(self.0.take())
    }
}

#[async_trait]
impl HttpTransport for Tamper {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let method = request.method;
        let path = request.url.split("/v1").nth(1).unwrap_or_default().to_owned();
        let mut response = self.inner.send(request).await?;
        let hit = |rules: &Rules| {
            rules.0.lock().unwrap().iter().any(|(m, p, _)| *m == method && path.ends_with(p))
        };
        if !hit(&self.rules) || !(200..300).contains(&response.status) {
            return Ok(response);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.body.next_chunk().await? {
            body.extend_from_slice(&chunk);
        }
        let mut json: Value = serde_json::from_slice(&body).unwrap();
        {
            let rules = self.rules.0.lock().unwrap();
            if let Some((_, _, rewrite)) =
                rules.iter().find(|(m, p, _)| *m == method && path.ends_with(p))
            {
                rewrite(&mut json);
            }
        }
        let body = serde_json::to_vec(&json).unwrap();
        response.content_length = Some(body.len() as u64);
        response.body = Box::new(Fixed(Some(Bytes::from(body))));
        Ok(response)
    }
}

fn tampered(url: &str) -> (ApiClient, Arc<Rules>) {
    let config = config(url);
    let rules = Arc::new(Rules::default());
    let http =
        Arc::new(Tamper { inner: ReqwestTransport::new(&config).unwrap(), rules: rules.clone() });
    let ws = Arc::new(TungsteniteConnector::new().unwrap());
    (ApiClient::with_transports(config, Arc::new(MemorySessionStore::new()), http, ws), rules)
}

fn rule(
    rules: &Rules,
    method: Method,
    suffix: &'static str,
    f: impl Fn(&mut Value) + Send + Sync + 'static,
) {
    let mut r = rules.0.lock().unwrap();
    r.clear();
    r.push((method, suffix, Box::new(f)));
}

// ----- behaviours 4–10: the whole protocol -----

#[tokio::test(flavor = "multi_thread")]
async fn tv_and_phone_pair_through_the_real_server() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);
    let tv_client = pairing_client(&server.url());

    // 4. The TV creates the link; the payload is canonical and names this server.
    let tv = tv_client.pairing_begin(&tv_device(), "Obývačka\u{202E}", &tok()).await.unwrap();
    let qr = tv.payload();
    let parsed = PairingPayload::parse(&qr, true).unwrap();
    assert_eq!(parsed.server_origin, tv_client.config().server.origin());
    assert_eq!(parsed.tv_name, "Obývačka\u{FFFD}");
    assert!(tv.expires_at() > 0);
    assert_eq!(tv.poll_interval(), std::time::Duration::from_secs(2));
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Waiting));
    let debug = format!("{tv:?}");
    assert!(!debug.contains(qr.split('.').nth(3).unwrap()) && !debug.contains("tdp1_"), "{debug}");

    // 6. The phone says hello; what it shows comes from the server and (name) the QR.
    let approval = inspect(&phone_api, &tv).await.unwrap();
    let info = approval.info();
    assert_eq!(info.role, DeviceRole::Viewer);
    assert_eq!(info.platform, "other");
    assert_eq!(info.client_version, "1.0.0");
    assert_eq!(info.network, NetworkHint::Unknown, "loopback is never `same`");
    assert_eq!(info.tv_name, "Obývačka\u{FFFD}");
    assert!(info.expires_at >= info.created_at);

    // 4. The TV shows the code of keys.md §3.2.
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!("no code") };
    let expected = tcore_crypto::pairing::confirmation_code(
        &parsed.secret,
        &parsed.link_id,
        &approval.hello_nonce(),
        &parsed.tv_public_key,
        &parsed.server_origin,
    );
    assert_eq!(code.as_str(), expected.as_str());
    assert_eq!(code.grouped(), format!("{} {}", &code.as_str()[..3], &code.as_str()[3..]));
    assert!(!format!("{code:?}").contains(code.as_str()));
    // The same nonce on the next poll shows the same code.
    let TvPollState::Code(again) = tv.poll(&tok()).await.unwrap() else { panic!("code gone") };
    assert_eq!(again, code);

    // 7. One wrong code, then the right one with spaces.
    let wrong = if code.as_str() == "000000" { "000001" } else { "000000" };
    assert_eq!(
        approval.check_code(wrong, &tok()).await.unwrap_err(),
        ApiError::PairingCodeMismatch { remaining: 2 }
    );
    approval.check_code(&code.grouped(), &tok()).await.unwrap();

    // 8. Approve; the TV sees `approved` and claims.
    approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap();
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Approved));
    let paired = tv.claim_and_finish(&tok()).await.unwrap();

    // 10. The TV has the phone's master key, a new viewer device and a working session.
    let signed_in = &paired.signed_in;
    assert_eq!(signed_in.account_id, phone.account.account_id);
    assert!(signed_in.master_key.ct_eq(&phone.account.master_key));
    assert_ne!(signed_in.device_id, phone.account.device_id);
    assert_eq!(paired.email, phone.email);
    assert_eq!(paired.approver_device_id, phone.account.device_id);
    assert_eq!(&paired.storage.plaintext[..], b"box two");
    assert_eq!(paired.storage.version, 2);
    assert!(signed_in.device_name_error.is_none(), "{:?}", signed_in.device_name_error);
    let stored = tv_client.session().unwrap().unwrap();
    assert_eq!(stored.device_id, signed_in.device_id);
    let status = tv_client.server_session(&tok()).await.unwrap();
    assert_eq!(status.role, Some(DeviceRole::Viewer));
    let floors = tv_client.floors();
    assert_eq!(floors.account, Some(phone.account.account_id));
    assert!(floors.storage_connection_version >= 2 && floors.key_bundle_version >= 1);
    // A viewer may read but not write.
    tv_client.op_log_position(&tok()).await.unwrap();
    let op = NewOp { client_op_id: OpId([1; 16]), payload: vec![1; 8] };
    assert_eq!(
        tv_client.submit_ops(&[op], None, &tok()).await.unwrap_err(),
        ApiError::ViewOnlyDevice
    );
    // The phone lists it as a viewer with the TV's sealed name.
    let devices = phone.client.devices(&tok()).await.unwrap();
    let tv_record = devices.iter().find(|d| d.device_id == signed_in.device_id).unwrap();
    assert_eq!(tv_record.role, DeviceRole::Viewer);
    assert_eq!(tv_record.platform, "other");
    let name = phone.client.open_device_name(&phone.account.master_key.metadata_key(), tv_record);
    assert_eq!(name.as_deref(), Some("Living room TV"));
    let me = devices.iter().find(|d| d.current).unwrap();
    assert_eq!(me.role, DeviceRole::Full);
    // Debug of the result shows no key, e-mail or storage credentials.
    let debug = format!("{paired:?}");
    assert!(!debug.contains(&phone.email) && !debug.contains("box two"), "{debug}");

    // Single use: the TV cannot claim again, the link is gone for the phone.
    assert!(tv.claim_and_finish(&tok()).await.is_err());
    assert_eq!(
        approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap_err(),
        ApiError::PairingExpired
    );
}

// ----- behaviour 7: three wrong codes -----

#[tokio::test(flavor = "multi_thread")]
async fn the_third_wrong_code_cancels_the_link() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);
    let tv_client = pairing_client(&server.url());
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let approval = inspect(&phone_api, &tv).await.unwrap();
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!() };
    let wrong = if code.as_str() == "111111" { "222222" } else { "111111" };
    for remaining in [2, 1, 0] {
        assert_eq!(
            approval.check_code(wrong, &tok()).await.unwrap_err(),
            ApiError::PairingCodeMismatch { remaining }
        );
    }
    assert_eq!(
        approval.check_code(code.as_str(), &tok()).await.unwrap_err(),
        ApiError::PairingExpired
    );
    assert_eq!(
        approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap_err(),
        ApiError::PairingExpired
    );
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));
    // Malformed input does not count as a try.
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let approval = inspect(&phone_api, &tv).await.unwrap();
    assert!(matches!(approval.check_code("12a456", &tok()).await, Err(ApiError::InvalidInput(_))));
    assert!(matches!(
        approval.approve(&phone.account.master_key, &phone.email, &tok()).await,
        Err(ApiError::InvalidInput(_))
    ));
    approval.cancel(&tok()).await.unwrap();
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));
}

// ----- behaviour 6: wrong server, bad payloads, nonce reuse -----

#[tokio::test(flavor = "multi_thread")]
async fn a_payload_for_another_server_is_refused_before_any_request() {
    // Nothing listens on this port and nobody is signed in: an attempted request would fail
    // with another error.
    let port = free_port().await;
    let client = pairing_client(&format!("http://127.0.0.1:{port}"));
    let other = PairingPayload {
        link_id: tcore_api::pairing::LinkId([1; 16]),
        tv_public_key: tcore_crypto::IdentityPublicKey::from_bytes([9; 32]),
        secret: tcore_api::pairing::PairingSecret::from_bytes([2; 32]),
        server_origin: "https://drive.example.com:8443".into(),
        tv_name: "TV".into(),
    };
    assert_eq!(
        client.pairing_inspect(&other.format().unwrap(), &tok()).await.unwrap_err(),
        ApiError::PairingWrongServer { host: "drive.example.com:8443".into() }
    );
    assert_eq!(
        client.pairing_inspect("https://example.com/not-a-pairing-code", &tok()).await.unwrap_err(),
        ApiError::PairingPayload(PayloadError::Prefix)
    );
    // The same origin but no session: the session is needed only after the local checks.
    let same = PairingPayload { server_origin: client.config().server.origin(), ..other };
    assert_eq!(
        client.pairing_inspect(&same.format().unwrap(), &tok()).await.unwrap_err(),
        ApiError::NotSignedIn
    );
    // Without the debug flag an http origin is not a valid payload at all.
    let strict = client_with_store(&format!("http://127.0.0.1:{port}")).0;
    assert_eq!(
        strict.pairing_inspect(&same.format().unwrap(), &tok()).await.unwrap_err(),
        ApiError::PairingPayload(PayloadError::Origin)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hello_is_replayed_with_the_same_nonce_and_refused_with_another() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);
    let tv_client = pairing_client(&server.url());
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let nonce = HelloNonce::random(&mut OsRandom).unwrap();
    let first = phone_api.pairing_inspect_with_nonce(&tv.payload(), nonce, &tok()).await.unwrap();
    // "Scan again" after a lost answer: the same nonce continues the same link.
    let again = phone_api.pairing_inspect_with_nonce(&tv.payload(), nonce, &tok()).await.unwrap();
    assert_eq!(again.hello_nonce(), first.hello_nonce());
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!() };
    again.check_code(code.as_str(), &tok()).await.unwrap();
    // A fresh nonce on the same link is refused by the server.
    assert_eq!(inspect(&phone_api, &tv).await.unwrap_err(), ApiError::PairingState);
    again.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap();
    // A byte-identical retry of the approval is accepted again (lost answer).
    again.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap();
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Approved));
    tv.claim_and_finish(&tok()).await.unwrap();
    drop(first);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_cannot_approve_and_another_phone_finds_the_link_in_use() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);
    // A paired TV (viewer) tries to approve another TV.
    let tv_client = pairing_client(&server.url());
    let tv = approved(&tv_client, &phone, &phone_api).await;
    tv.claim_and_finish(&tok()).await.unwrap();
    let second = pairing_client(&server.url());
    let tv2 = second.pairing_begin(&tv_device(), "TV 2", &tok()).await.unwrap();
    assert_eq!(inspect(&tv_client, &tv2).await.unwrap_err(), ApiError::ViewOnlyDevice);
    // The phone says hello; a second full device of the account then finds it in use.
    let _held = inspect(&phone_api, &tv2).await.unwrap();
    let (other, _store) = phone_client(&server);
    other.login(&phone.email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    assert_eq!(inspect(&other, &tv2).await.unwrap_err(), ApiError::PairingInUse);
}

// ----- behaviour 9: the device role -----

#[tokio::test(flavor = "multi_thread")]
async fn the_device_role_is_sent_and_read() {
    let server = TestServer::start().await;
    let full = client(&server.url());
    let email = email();
    signup(&server, &full, &email, "pw").await;
    assert_eq!(full.server_session(&tok()).await.unwrap().role, Some(DeviceRole::Full));
    let viewer = client(&server.url());
    let dev = device(Platform::Other).with_role(DeviceRole::Viewer);
    viewer.login(&email, &password("pw"), &dev, &tok()).await.unwrap();
    assert_eq!(viewer.server_session(&tok()).await.unwrap().role, Some(DeviceRole::Viewer));
    assert_eq!(viewer.session().unwrap().unwrap().role, None, "the store does not know it");
    let roles: Vec<DeviceRole> =
        full.devices(&tok()).await.unwrap().iter().map(|d| d.role).collect();
    assert_eq!(roles.iter().filter(|r| **r == DeviceRole::Viewer).count(), 1);
    assert_eq!(roles.iter().filter(|r| **r == DeviceRole::Full).count(), 1);
    // Sign-up refuses a viewer descriptor (server rule), before anything is created.
    let other = client(&server.url());
    let mail = common::email();
    let skip = server.codes_sent(&mail);
    other.signup_start(&mail, &tok()).await.unwrap();
    let code = server.code(&mail, skip).await;
    let ticket = other.signup_verify(&mail, &code, &tok()).await.unwrap();
    assert_eq!(
        other.signup_complete(ticket, &password("pw"), &dev, &tok()).await.unwrap_err(),
        ApiError::InvalidRequest
    );
}

// ----- behaviour 11: a hostile server -----

async fn expect_refused(
    server: &TestServer,
    phone: &Phone,
    phone_api: &ApiClient,
    method: Method,
    suffix: &'static str,
    f: impl Fn(&mut Value) + Send + Sync + 'static,
    check: impl Fn(&ApiError) -> bool,
) {
    let (tv_client, rules) = tampered(&server.url());
    let before = phone.client.devices(&tok()).await.unwrap().len();
    let tv = approved(&tv_client, phone, phone_api).await;
    rule(&rules, method, suffix, f);
    let err = tv.claim_and_finish(&tok()).await.unwrap_err();
    assert!(check(&err), "{suffix}: {err:?}");
    assert_eq!(tv_client.session().unwrap(), None, "{suffix}: nothing saved");
    assert_eq!(
        phone.client.devices(&tok()).await.unwrap().len(),
        before,
        "{suffix}: the TV removed the device it had just got"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one case per forged field, read top to bottom
async fn a_hostile_server_cannot_complete_a_claim() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);
    let other = client(&server.url());
    let other_account = signup(&server, &other, &common::email(), "pw").await;
    let other_id = other_account.account_id.to_string();
    let other_public = {
        let kb = other.key_bundle(&tok()).await.unwrap();
        base64_url(kb.public_key.as_bytes())
    };

    // An altered grant byte.
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        |v| {
            let g = v["grant"].as_str().unwrap().to_owned();
            let mut b = g.into_bytes();
            b[100] = if b[100] == b'A' { b'B' } else { b'A' };
            v["grant"] = Value::String(String::from_utf8(b).unwrap());
        },
        |e| *e == ApiError::ProtocolViolation(Violation::Pairing("grant does not open")),
    )
    .await;
    // A claim answer naming another account (the grant's AAD binds the account).
    let id = other_id.clone();
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        move |v| {
            v["account_id"] = Value::String(id.clone());
        },
        |e| *e == ApiError::ProtocolViolation(Violation::Pairing("grant does not open")),
    )
    .await;
    // The key bundle of another account.
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        move |v| {
            v["key_bundle"]["public_key"] = Value::String(other_public.clone());
        },
        |e| {
            *e == ApiError::ProtocolViolation(Violation::KeyBundle(
                "public key does not match the master key",
            ))
        },
    )
    .await;
    // A storage connection older than the grant's floor (the phone has seen version 2).
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        |v| {
            v["storage_connection"]["version"] = Value::from(1);
        },
        |e| *e == ApiError::ProtocolViolation(Violation::VersionRegressed { known: 2, served: 1 }),
    )
    .await;
    // An op-log head below the grant's floor.
    phone
        .client
        .submit_ops(&[NewOp { client_op_id: OpId([4; 16]), payload: vec![4; 8] }], None, &tok())
        .await
        .unwrap();
    phone_api.raise_floors(phone.client.floors());
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        |v| {
            v["op_log"]["head"] = Value::from(0);
        },
        |e| {
            matches!(
                e,
                ApiError::ProtocolViolation(Violation::HeadRegressed { known: 1, served: 0 })
            )
        },
    )
    .await;
    // No storage connection at all.
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Post,
        "/claim",
        |v| {
            v["storage_connection"] = Value::Null;
        },
        |e| {
            matches!(
                e,
                ApiError::ProtocolViolation(Violation::VersionRegressed { .. })
                    | ApiError::PairingNoStorage
            )
        },
    )
    .await;
    // The account's e-mail as the server reports it differs from the approver's.
    expect_refused(
        &server,
        &phone,
        &phone_api,
        Method::Get,
        "/account",
        |v| {
            v["email"] = Value::String("mallory@example.org".into());
        },
        |e| {
            *e == ApiError::ProtocolViolation(Violation::Pairing(
                "e-mail differs from the approver's",
            ))
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_server_cannot_steer_the_poll_or_the_hello() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let phone_api = phone_api(&server, &phone);

    // `approved` without a `hello` the TV showed a code for: the TV cancels the link.
    let (tv_client, rules) = tampered(&server.url());
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    rule(&rules, Method::Get, "", |v| {
        if v["state"] == "waiting" {
            v["state"] = Value::String("approved".into());
            v["hello_nonce"] = Value::String("AAAAAAAAAAAAAAAAAAAAAA".into());
        }
    });
    assert!(matches!(tv.poll(&tok()).await.unwrap_err(), ApiError::PairingProtocol(_)));
    rules.0.lock().unwrap().clear();
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone), "the TV deleted the link");
    assert_eq!(inspect(&phone_api, &tv).await.unwrap_err(), ApiError::PairingExpired);
    assert!(tv.claim_and_finish(&tok()).await.is_err());
    assert_eq!(tv_client.session().unwrap(), None);

    // A hello answer that is not for a viewer: the phone cancels.
    let rules = Arc::new(Rules::default());
    let honest_tv = pairing_client(&server.url());
    let tv = honest_tv.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let hostile_phone = {
        let mut config = config(&server.url());
        config.allow_loopback_http = true;
        let http = Arc::new(Tamper {
            inner: ReqwestTransport::new(&config).unwrap(),
            rules: rules.clone(),
        });
        let ws = Arc::new(TungsteniteConnector::new().unwrap());
        ApiClient::with_transports(config, phone.store.clone(), http, ws)
    };
    rule(&rules, Method::Post, "/hello", |v| v["role"] = Value::String("full".into()));
    assert_eq!(
        inspect(&hostile_phone, &tv).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::Pairing("not a viewer"))
    );
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));
    // A challenge that does not open with the account's key.
    let tv = honest_tv.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    rule(&rules, Method::Post, "/hello", |v| v["challenge"] = Value::String("A".repeat(107)));
    let approval = inspect(&hostile_phone, &tv).await.unwrap();
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!() };
    approval.check_code(code.as_str(), &tok()).await.unwrap();
    assert_eq!(
        approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::Pairing("challenge does not open"))
    );
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));
}

fn base64_url(bytes: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(bytes)
}

// ----- behaviour 12: a stolen session without the master key -----

#[tokio::test(flavor = "multi_thread")]
async fn a_stolen_session_cannot_approve() {
    let server = TestServer::start().await;
    let phone = phone(&server).await;
    let stolen = phone.store.load().unwrap().unwrap();
    let thief_store = Arc::new(MemorySessionStore::new());
    thief_store.save(&stolen).unwrap();
    let mut config = config(&server.url());
    config.allow_loopback_http = true;
    let thief = ApiClient::new(config, thief_store).unwrap();
    let tv_client = pairing_client(&server.url());

    // Through the API: the challenge does not open without the account's master key.
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let approval = inspect(&thief, &tv).await.unwrap();
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!() };
    approval.check_code(code.as_str(), &tok()).await.unwrap();
    let guess = MasterKey::generate(&mut OsRandom).unwrap();
    assert_eq!(
        approval.approve(&guess, &phone.email, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::Pairing("challenge does not open"))
    );
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));

    // Raw: any grant with a guessed response is refused once and the link is gone.
    let tv = tv_client.pairing_begin(&tv_device(), "TV", &tok()).await.unwrap();
    let approval = inspect(&thief, &tv).await.unwrap();
    let TvPollState::Code(code) = poll_change(&tv).await.unwrap() else { panic!() };
    approval.check_code(code.as_str(), &tok()).await.unwrap();
    let link = PairingPayload::parse(&tv.payload(), true).unwrap().link_id;
    let body = serde_json::json!({
        "grant": base64_url(&[7u8; 560]),
        "response": base64_url(&[9u8; 32]),
    })
    .to_string();
    let bearer = format!("Bearer {}", stolen.token.expose_secret());
    let raw = raw_request(
        server.port,
        "POST",
        &format!("/v1/pairing/links/{link}/approve"),
        &[
            ("TDrive-Client", "ios/1.0.0"),
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(raw.error(), ApiError::PairingProofInvalid);
    assert!(matches!(tv.poll(&tok()).await.unwrap(), TvPollState::Gone));
    assert_eq!(
        approval.approve(&phone.account.master_key, &phone.email, &tok()).await.unwrap_err(),
        ApiError::PairingExpired
    );
}

#[test]
fn pairing_types_are_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<TvPairing>();
    check::<PhoneApproval>();
}
