// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passkeys of the web client: registration from a signed-in web
//! device, discoverable sign-in that creates or reuses one `web` viewer device per passkey, the
//! opaque `wrapped_mk`, listing and deleting passkeys — against a software authenticator written
//! here (P-256, attestation `none`, CBOR by hand), checked by the server's `WebAuthn` library.

#![allow(clippy::too_many_lines, clippy::cast_possible_truncation, clippy::cast_sign_loss)] // test scenarios

mod common;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::mail::MailKind;

const PW: &str = "passkey password";
const ORIGIN: &str = "http://localhost:8094";
const RP_ID: &str = "localhost";

fn config(c: &mut Config) {
    relaxed(c);
    c.web_app.enabled = true;
    c.web_app.origin = Some(ORIGIN.into());
}

// ---- a software authenticator ------------------------------------------------------------------

fn cbor_head(major: u8, n: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 256 {
        out.push(m | 0x18);
        out.push(n as u8);
    } else {
        out.push(m | 0x19);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    }
}

fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, b.len(), out);
    out.extend_from_slice(b);
}

fn cbor_text(t: &str, out: &mut Vec<u8>) {
    cbor_head(3, t.len(), out);
    out.extend_from_slice(t.as_bytes());
}

/// A CBOR integer (−24 … 23 is all we need).
fn cbor_int(i: i64, out: &mut Vec<u8>) {
    if i >= 0 {
        cbor_head(0, i as usize, out);
    } else {
        cbor_head(1, (-1 - i) as usize, out);
    }
}

struct Authenticator {
    key: EcdsaKeyPair,
    credential_id: Vec<u8>,
    user_handle: Option<Vec<u8>>,
    counter: u32,
}

impl Authenticator {
    fn new() -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        Self { key, credential_id: random::<32>().to_vec(), user_handle: None, counter: 0 }
    }

    fn cose_key(&self) -> Vec<u8> {
        let point = self.key.public_key().as_ref();
        assert_eq!(point.len(), 65);
        let mut out = Vec::new();
        cbor_head(5, 5, &mut out);
        cbor_int(1, &mut out);
        cbor_int(2, &mut out); // kty: EC2
        cbor_int(3, &mut out);
        cbor_int(-7, &mut out); // alg: ES256
        cbor_int(-1, &mut out);
        cbor_int(1, &mut out); // crv: P-256
        cbor_int(-2, &mut out);
        cbor_bytes(&point[1..33], &mut out);
        cbor_int(-3, &mut out);
        cbor_bytes(&point[33..65], &mut out);
        out
    }

    /// flags: UP | UV | BE | BS (a synced passkey), plus AT for registration.
    fn auth_data(&self, attested: bool) -> Vec<u8> {
        let mut d = sha256(RP_ID.as_bytes()).to_vec();
        d.push(0x01 | 0x04 | 0x08 | 0x10 | if attested { 0x40 } else { 0 });
        d.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            d.extend_from_slice(&[0u8; 16]);
            d.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
            d.extend_from_slice(&self.credential_id);
            d.extend_from_slice(&self.cose_key());
        }
        d
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    /// `navigator.credentials.create()` answered as the web app sends it to `register/finish`.
    fn create(&mut self, options: &Value, wrapped_mk: &[u8]) -> Value {
        self.create_with(options, wrapped_mk, ORIGIN)
    }

    fn create_with(&mut self, options: &Value, wrapped_mk: &[u8], origin: &str) -> Value {
        assert_eq!(options["rp"]["id"], RP_ID, "{options}");
        self.user_handle = Some(unb64(options["user"]["id"].as_str().unwrap()));
        let client_data =
            Self::client_data("webauthn.create", options["challenge"].as_str().unwrap(), origin);
        let mut att = Vec::new();
        cbor_head(5, 3, &mut att);
        cbor_text("fmt", &mut att);
        cbor_text("none", &mut att);
        cbor_text("attStmt", &mut att);
        cbor_head(5, 0, &mut att);
        cbor_text("authData", &mut att);
        cbor_bytes(&self.auth_data(true), &mut att);
        json!({
            "id": b64(&self.credential_id), "type": "public-key",
            "response": {"client_data_json": b64(&client_data), "attestation_object": b64(&att),
                         "transports": ["internal", "hybrid"]},
            "wrapped_mk": b64(wrapped_mk),
        })
    }

    /// `navigator.credentials.get()` answered as the web app sends it to `login/finish`.
    fn get(&mut self, options: &Value) -> Value {
        self.get_with(options, ORIGIN)
    }

    fn get_with(&mut self, options: &Value, origin: &str) -> Value {
        assert_eq!(options["rp_id"], RP_ID, "{options}");
        let client_data =
            Self::client_data("webauthn.get", options["challenge"].as_str().unwrap(), origin);
        let auth_data = self.auth_data(false);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&client_data));
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": b64(&self.credential_id), "type": "public-key",
            "response": {"client_data_json": b64(&client_data), "authenticator_data": b64(&auth_data),
                         "signature": b64(sig.as_ref()),
                         "user_handle": self.user_handle.as_ref().map(|h| b64(h))},
        })
    }
}

// ---- helpers --------------------------------------------------------------------------------------

async fn register(
    server: &TestServer,
    token: &str,
    auth: &mut Authenticator,
    wrapped: &[u8],
) -> Resp {
    let api = server.api();
    let o = api.post("/v1/webauthn/register/begin", json!({}), Some(token)).await;
    assert_eq!(o.status, StatusCode::OK, "{:?}", o.body);
    api.post("/v1/webauthn/register/finish", auth.create(&o.body, wrapped), Some(token)).await
}

async fn login(server: &TestServer, auth: &mut Authenticator) -> Resp {
    let api = server.api();
    let o = api
        .send_as("web/0.1.0", Method::POST, "/v1/webauthn/login/begin", Some(json!({})), None)
        .await;
    assert_eq!(o.status, StatusCode::OK, "{:?}", o.body);
    api.send_as(
        "web/0.1.0",
        Method::POST,
        "/v1/webauthn/login/finish",
        Some(auth.get(&o.body)),
        None,
    )
    .await
}

fn web_devices(list: &Resp) -> Vec<String> {
    list.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["platform"] == "web")
        .map(|d| d["device_id"].as_str().unwrap().to_owned())
        .collect()
}

// ---- tests ------------------------------------------------------------------------------------------

#[tokio::test]
async fn register_then_sign_in_with_one_touch_reusing_one_device() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey@example.org", PW).await;
    // the browser signed in (pairing creates a web viewer device; the e-mail login stands in)
    let web = user.login_viewer(&server, "web").await;

    let o = api.post("/v1/webauthn/register/begin", json!({}), Some(&web.token)).await;
    assert_eq!(o.status, StatusCode::OK, "{:?}", o.body);
    assert_eq!(o.body["rp"], json!({"id": RP_ID, "name": "tDrive"}));
    assert_eq!(unb64(o.body["user"]["id"].as_str().unwrap()).len(), 16);
    assert_eq!(o.body["user"]["name"], "passkey@example.org");
    assert_eq!(o.body["exclude_credentials"], json!([]));
    assert!(o.body["timeout"].as_u64().unwrap() >= 60_000);
    assert!(unb64(o.body["challenge"].as_str().unwrap()).len() >= 16);
    let mut auth = Authenticator::new();
    let wrapped = random::<73>();
    let r = api
        .post("/v1/webauthn/register/finish", auth.create(&o.body, &wrapped), Some(&web.token))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // listed, bound to this web device
    let list = api.get("/v1/webauthn/credentials", Some(&web.token)).await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.body);
    let creds = list.body["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0]["credential_id"], b64(&auth.credential_id));
    assert_eq!(creds[0]["device_id"], web.device_id.as_str());

    // sign-in: the login answer + credential_id + wrapped_mk; the same web device, a new session
    let r = login(&server, &mut auth).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["account_id"], user.first.account_id.as_str());
    assert_eq!(r.body["device_id"], web.device_id.as_str(), "the passkey's device is reused");
    assert_eq!(r.body["credential_id"], b64(&auth.credential_id));
    assert_eq!(unb64(r.body["wrapped_mk"].as_str().unwrap()), wrapped.to_vec());
    assert!(r.body["key_bundle"]["public_key"].is_string());
    assert!(r.body["op_log"]["head"].is_i64());
    let token = r.body["session"]["token"].as_str().unwrap().to_owned();
    let exp = r.body["session"]["expires_at"].as_i64().unwrap();
    assert!(exp <= server.state.now() + 12 * 3600, "a web session: at most 12 h");
    // the old session of that device is gone, the new one works and is a viewer
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::UNAUTHORIZED);
    let s = api.get("/v1/session", Some(&token)).await;
    assert_eq!(s.status, StatusCode::OK);
    assert_eq!(s.body["role"], "viewer");
    let r = api.post("/v1/ops", json!({"ops": []}), Some(&token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));

    // a reload signs in again: still one web device
    let r = login(&server, &mut auth).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    assert_eq!(web_devices(&list), vec![web.device_id.clone()]);

    // signing out (deleting the device) ends the passkey with it
    let token = r.body["session"]["token"].as_str().unwrap().to_owned();
    assert_eq!(
        api.delete("/v1/devices/current", Some(&token)).await.status,
        StatusCode::NO_CONTENT
    );
    let r = login(&server, &mut auth).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    assert!(web_devices(&list).is_empty());
    let creds = api.get("/v1/webauthn/credentials", Some(&user.first.token)).await;
    assert_eq!(creds.body["credentials"], json!([]));
}

#[tokio::test]
async fn forged_or_replayed_assertions_are_refused() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey-forge@example.org", PW).await;
    let web = user.login_viewer(&server, "web").await;
    let mut auth = Authenticator::new();
    assert_eq!(
        register(&server, &web.token, &mut auth, &[1; 73]).await.status,
        StatusCode::NO_CONTENT
    );

    let begin = || async {
        api.send_as("web/0.1.0", Method::POST, "/v1/webauthn/login/begin", Some(json!({})), None)
            .await
    };
    let srv = &server;
    let finish = |body: Value| async move {
        srv.api()
            .send_as("web/0.1.0", Method::POST, "/v1/webauthn/login/finish", Some(body), None)
            .await
    };
    // another key with the same credential id and user handle
    let o = begin().await;
    let mut impostor = Authenticator::new();
    impostor.credential_id.clone_from(&auth.credential_id);
    impostor.user_handle.clone_from(&auth.user_handle);
    let r = finish(impostor.get(&o.body)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    // a wrong origin
    let o = begin().await;
    let r = finish(auth.get_with(&o.body, "https://evil.example")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    // a challenge the server never issued, then a replay of a good answer
    let r = finish(auth.get(&json!({"rp_id": RP_ID, "challenge": b64(&random::<32>())}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    let o = begin().await;
    let good = auth.get(&o.body);
    assert_eq!(finish(good.clone()).await.status, StatusCode::OK);
    assert_eq!(finish(good).await.status, StatusCode::UNAUTHORIZED, "single-use challenge");
    // an unknown credential
    let o = begin().await;
    let mut stranger = Authenticator::new();
    stranger.user_handle.clone_from(&auth.user_handle);
    assert_eq!(finish(stranger.get(&o.body)).await.status, StatusCode::UNAUTHORIZED);
    // a tampered signature
    let o = begin().await;
    let mut bad = auth.get(&o.body);
    let mut sig = unb64(bad["response"]["signature"].as_str().unwrap());
    let last = sig.len() - 1;
    sig[last] ^= 1;
    bad["response"]["signature"] = json!(b64(&sig));
    assert_eq!(finish(bad).await.status, StatusCode::UNAUTHORIZED);
    // malformed bodies
    let o = begin().await;
    let mut bad = auth.get(&o.body);
    bad["response"]["client_data_json"] = json!("not base64!");
    assert_eq!(finish(bad).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(finish(json!({"id": 1})).await.status, StatusCode::BAD_REQUEST);
    // an expired ceremony
    let o = begin().await;
    server.clock.advance(10 * 60);
    assert_eq!(finish(auth.get(&o.body)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn registration_rules() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey-reg@example.org", PW).await;
    let web = user.login_viewer(&server, "web").await;
    let mut auth = Authenticator::new();
    // finish without begin
    let r = api
        .post(
            "/v1/webauthn/register/finish",
            auth.create(&json!({"rp": {"id": RP_ID}, "user": {"id": b64(&[0; 16])}, "challenge": b64(&[0; 32])}), &[1; 73]),
            Some(&web.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    // a wrong origin, a missing or oversized wrapped_mk
    let o = api.post("/v1/webauthn/register/begin", json!({}), Some(&web.token)).await;
    let r = api
        .post(
            "/v1/webauthn/register/finish",
            auth.create_with(&o.body, &[1; 73], "https://evil.example"),
            Some(&web.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    for wrapped in [&[][..], &[7u8; 600][..]] {
        let o = api.post("/v1/webauthn/register/begin", json!({}), Some(&web.token)).await;
        let r = api
            .post("/v1/webauthn/register/finish", auth.create(&o.body, wrapped), Some(&web.token))
            .await;
        assert!(
            matches!(r.status, StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE),
            "{:?}",
            r.body
        );
    }
    assert_eq!(
        register(&server, &web.token, &mut auth, &[1; 73]).await.status,
        StatusCode::NO_CONTENT
    );
    // the same credential again is refused; begin now excludes it; the user handle stays
    let o = api.post("/v1/webauthn/register/begin", json!({}), Some(&web.token)).await;
    assert_eq!(o.body["exclude_credentials"], json!([b64(&auth.credential_id)]));
    assert_eq!(unb64(o.body["user"]["id"].as_str().unwrap()), auth.user_handle.clone().unwrap());
    let r = api
        .post("/v1/webauthn/register/finish", auth.create(&o.body, &[1; 73]), Some(&web.token))
        .await;
    assert_eq!(r.status.as_u16() / 100, 4, "{:?}", r.body);
    // no session, no registration; login/begin needs none
    let r = api.post("/v1/webauthn/register/begin", json!({}), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn deleting_a_passkey_needs_a_full_device_and_signs_its_device_out() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey-del@example.org", PW).await;
    let web = user.login_viewer(&server, "web").await;
    let mut auth = Authenticator::new();
    assert_eq!(
        register(&server, &web.token, &mut auth, &[1; 73]).await.status,
        StatusCode::NO_CONTENT
    );
    let id = b64(&auth.credential_id);
    let path = format!("/v1/webauthn/credentials/{id}");
    let r = api.delete(&path, Some(&web.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));
    // a full device lists it and removes it; its web device is signed out
    let list = api.get("/v1/webauthn/credentials", Some(&user.first.token)).await;
    assert_eq!(list.body["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(api.delete(&path, Some(&user.first.token)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.delete(&path, Some(&user.first.token)).await.status, StatusCode::NOT_FOUND);
    let r = login(&server, &mut auth).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a deleted passkey no longer signs in");
    // another account cannot delete or see it
    let other = User::signup(&server, "passkey-other@example.org", PW).await;
    let web2 = user.login_viewer(&server, "web").await;
    let mut auth2 = Authenticator::new();
    assert_eq!(
        register(&server, &web2.token, &mut auth2, &[2; 73]).await.status,
        StatusCode::NO_CONTENT
    );
    let path2 = format!("/v1/webauthn/credentials/{}", b64(&auth2.credential_id));
    assert_eq!(api.delete(&path2, Some(&other.first.token)).await.status, StatusCode::NOT_FOUND);
    let list = api.get("/v1/webauthn/credentials", Some(&other.first.token)).await;
    assert_eq!(list.body["credentials"], json!([]));
    // a disabled account's passkey does not sign in
    sqlx::query("UPDATE accounts SET status = 'disabled' WHERE email = ?")
        .bind("passkey-del@example.org")
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = login(&server, &mut auth2).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "account_disabled"));
}

#[tokio::test]
async fn lock_keeps_the_passkey_device_through_pruning() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey-lock@example.org", PW).await;
    let web = user.login_viewer(&server, "web").await;
    let mut auth = Authenticator::new();
    assert_eq!(
        register(&server, &web.token, &mut auth, &[1; 73]).await.status,
        StatusCode::NO_CONTENT
    );
    // Lock: only the session ends
    assert_eq!(api.delete("/v1/session", Some(&web.token)).await.status, StatusCode::NO_CONTENT);
    server.clock.advance(3600);
    tdrive_server::web::sessions::prune(&server.state).await.unwrap();
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    assert_eq!(web_devices(&list), vec![web.device_id.clone()], "a passkey's device is kept");
    let r = login(&server, &mut auth).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["device_id"], web.device_id.as_str());
    // a paired web device without a passkey is pruned once it has no session
    let other = user.login_viewer(&server, "web").await;
    assert_eq!(api.delete("/v1/session", Some(&other.token)).await.status, StatusCode::NO_CONTENT);
    let (_, devices) = tdrive_server::web::sessions::prune(&server.state).await.unwrap();
    assert_eq!(devices, 1);
}

// ---- A passkey must not outlive its device or a revocation ----------------

async fn change_password(server: &TestServer, user: &User, token: &str, revoke: bool) {
    let api = server.api();
    let ticket = reauth(server, token, &user.password).await;
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        &user.password,
        Some(token),
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let version = api.get("/v1/account/key-bundle", Some(token)).await.body["version"].clone();
    let r = api
        .post(
            "/v1/account/password/complete",
            json!({"reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped),
                   "expected_key_bundle_version": version, "revoke_other_sessions": revoke}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

async fn recover(server: &TestServer, user: &User) {
    let api = server.api();
    let r = api.post("/v1/auth/recovery/start", json!({"email": user.email}), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = server.code(&user.email, MailKind::RecoveryCode, 0).await;
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": user.email, "code": code, "recovery_auth_key": b64(&user.keys.rak())}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ticket = r.body["recovery_ticket"].as_str().unwrap().to_owned();
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/auth/recovery/register",
        json!({"recovery_ticket": ticket}),
        &user.password,
        None,
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let r = api
        .post(
            "/v1/auth/recovery/complete",
            json!({"recovery_ticket": ticket, "registration_record": b64(&record),
                   "wrapped_master_key": b64(&wrapped), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// A user with a web device and a registered passkey.
async fn with_passkey(server: &TestServer, email: &str) -> (User, Session, Authenticator) {
    let user = User::signup(server, email, PW).await;
    let web = user.login_viewer(server, "web").await;
    let mut auth = Authenticator::new();
    assert_eq!(
        register(server, &web.token, &mut auth, &[1; 73]).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(login(server, &mut auth).await.status, StatusCode::OK);
    (user, web, auth)
}

async fn passkeys_of(server: &TestServer, token: &str) -> usize {
    let r = server.api().get("/v1/webauthn/credentials", Some(token)).await;
    r.body["credentials"].as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn only_a_web_viewer_device_registers_passkeys() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, "passkey-only-web@example.org", PW).await;
    let tv = user.login_viewer(&server, "other").await;
    let phone = user.login_viewer(&server, "ios").await;
    let ((full_web, _), _) =
        login_with_device(&server, &user.email, PW, device("web")).await.unwrap();
    for (who, token) in [
        ("TV viewer", tv.token.as_str()),
        ("ios viewer", phone.token.as_str()),
        ("full web device", full_web.token.as_str()),
        ("full macOS device", user.first.token.as_str()),
    ] {
        let r = api.post("/v1/webauthn/register/begin", json!({}), Some(token)).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "view_only_device"),
            "{who} begin"
        );
        let mut auth = Authenticator::new();
        let fake =
            json!({"rp": {"id": RP_ID}, "user": {"id": b64(&[0; 16])}, "challenge": b64(&[0; 32])});
        let r = api
            .post("/v1/webauthn/register/finish", auth.create(&fake, &[1; 73]), Some(token))
            .await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "view_only_device"),
            "{who} finish"
        );
    }
    assert_eq!(passkeys_of(&server, &user.first.token).await, 0);
}

#[tokio::test]
async fn removing_the_device_kills_the_passkey() {
    let server = TestServer::start_with(config).await;
    let (user, web, mut auth) = with_passkey(&server, "passkey-rm@example.org").await;
    let r = server
        .api()
        .delete(&format!("/v1/devices/{}", web.device_id), Some(&user.first.token))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(passkeys_of(&server, &user.first.token).await, 0);
    assert_eq!(login(&server, &mut auth).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sign_out_everywhere_password_change_and_recovery_kill_passkeys() {
    let server = TestServer::start_with(config).await;
    let api = server.api();

    // "sign out everywhere"
    let (user, _web, mut auth) = with_passkey(&server, "passkey-all@example.org").await;
    let r = api.post("/v1/auth/logout/all", json!({}), Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(login(&server, &mut auth).await.status, StatusCode::UNAUTHORIZED);
    let fresh = user.login(&server, "macos").await;
    assert_eq!(passkeys_of(&server, &fresh.token).await, 0);

    // a password change with revocation (without revocation the web device and passkey stay)
    let (user, _web, mut auth) = with_passkey(&server, "passkey-pw@example.org").await;
    change_password(&server, &user, &user.first.token, false).await;
    assert_eq!(login(&server, &mut auth).await.status, StatusCode::OK);
    change_password(&server, &user, &user.first.token, true).await;
    assert_eq!(login(&server, &mut auth).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(passkeys_of(&server, &user.first.token).await, 0);

    // recovery
    let (user, _web, mut auth) = with_passkey(&server, "passkey-rec@example.org").await;
    recover(&server, &user).await;
    assert_eq!(login(&server, &mut auth).await.status, StatusCode::UNAUTHORIZED);
    let fresh = user.login(&server, "macos").await;
    assert_eq!(passkeys_of(&server, &fresh.token).await, 0);
}
