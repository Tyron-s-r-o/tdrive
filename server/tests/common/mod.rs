// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test harness: a real server on 127.0.0.1 with a file database, an in-memory mailer and an
//! adjustable clock, plus a client that speaks the real API with a real `opaque-ke` client and
//! real client-side key wrapping (HKDF + XChaCha20-Poly1305), as `tcore` will.

#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]

pub mod proxy;
pub mod sshd;
pub mod upload_client;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use rand_core::{OsRng, RngCore};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tdrive_server::clock::OffsetClock;
use tdrive_server::config::SecretsConfig;
use tdrive_server::gateway::GatewayOptions;
use tdrive_server::mail::{MailKind, MemoryMailer};
use tdrive_server::managed::ManagedHooks;
use tdrive_server::opaque::{CONTEXT, Suite};
use tdrive_server::push::NoopPush;
use tdrive_server::{AppState, Config, Deps, db, secrets};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use base64::Engine;
pub use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn unb64(text: &str) -> Vec<u8> {
    B64.decode(text).expect("base64url")
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn uuid() -> String {
    let mut b: [u8; 16] = random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = tdrive_server::crypto::hex(&b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A running server.
pub struct TestServer {
    pub base: String,
    pub ws_base: String,
    pub addr: SocketAddr,
    /// The upload listener (plain HTTP), when `gateway.enabled`.
    pub upload_addr: Option<SocketAddr>,
    /// The share listener, when `shares.enabled`.
    pub share_addr: Option<SocketAddr>,
    /// The admin listener, when `admin.enabled`.
    pub admin_addr: Option<SocketAddr>,
    pub mailer: Arc<MemoryMailer>,
    pub clock: Arc<OffsetClock>,
    pub state: AppState,
    pub db_path: PathBuf,
    pub dir: tempfile::TempDir,
    pub config: Config,
    pub options: GatewayOptions,
    pub managed_hooks: ManagedHooks,
    shutdown: CancellationToken,
    handle: Option<JoinHandle<std::io::Result<()>>>,
}

/// Limits that do not get in the way of functional tests (all requests come from 127.0.0.1).
pub fn relaxed(config: &mut Config) {
    let l = &mut config.limits;
    l.mail_start_per_ip_per_hour = 100_000.0;
    l.mail_global_per_hour = 100_000.0;
    l.verify_per_ip_per_hour = 100_000.0;
    l.login_per_ip_per_min = 100_000.0;
    l.login_per_ip_per_hour = 100_000.0;
    l.login_per_email_and_source_per_15min = 10_000.0;
    l.login_unfamiliar_per_email_per_hour = 10_000.0;
    l.reauth_per_session_per_15min = 10_000.0;
    l.auth_other_per_ip_per_min = 100_000.0;
    l.recovery_verify_per_email_and_source_per_day = 1000.0;
    l.mail_recovery_reserved_per_hour = 10_000.0;
    l.session_requests_per_min = 100_000.0;
    l.snapshot_min_interval_secs = 1;
}

impl TestServer {
    /// A server with relaxed limits.
    pub async fn start() -> Self {
        Self::start_with(relaxed).await
    }

    /// A server with default limits after `configure` ran (call [`relaxed`] yourself if
    /// wanted).
    pub async fn start_with(configure: impl FnOnce(&mut Config)) -> Self {
        Self::start_full(configure, GatewayOptions::default()).await
    }

    /// Like [`Self::start_with`] with gateway hooks.
    pub async fn start_full(configure: impl FnOnce(&mut Config), options: GatewayOptions) -> Self {
        Self::start_managed(configure, options, ManagedHooks::default()).await
    }

    /// Like [`Self::start_full`] with managed-storage hooks.
    pub async fn start_managed(
        configure: impl FnOnce(&mut Config),
        options: GatewayOptions,
        hooks: ManagedHooks,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.server.public_url = Some("http://localhost:8080".into());
        config.database.path = dir.path().join("tdrive.sqlite3");
        config.secrets = SecretsConfig {
            opaque_server_setup: dir.path().join("secrets/opaque-server-setup.bin"),
            server_hmac_key: dir.path().join("secrets/server-hmac.key"),
            gateway_key_encryption_key: dir.path().join("secrets/gateway-kek.key"),
        };
        config.gateway.temp_dir = dir.path().join("uploads");
        config.metrics.enabled = false;
        config.push.apns_topics = vec!["dev.tdrive.app".into()];
        // The local sshd of the gateway tests listens on 127.0.0.1 (tests of the destination
        // policy switch this off again).
        config.gateway.storage_allow_loopback = true;
        config.shares.storage_allow_loopback = true;
        configure(&mut config);
        // Boxed: the launch future is large (clippy::large_futures in every caller).
        Box::pin(Self::launch(dir, config, options, hooks, Arc::new(OffsetClock::default()))).await
    }

    async fn launch(
        dir: tempfile::TempDir,
        config: Config,
        options: GatewayOptions,
        hooks: ManagedHooks,
        clock: Arc<OffsetClock>,
    ) -> Self {
        config.validate().expect("valid test config");
        let db_path = config.database.path.clone();
        let pool = db::connect(&config.database).await.unwrap();
        db::migrate(&pool).await.unwrap();
        let secrets = secrets::load_or_init(&config.secrets, &pool).await.unwrap();
        let mailer = Arc::new(MemoryMailer::default());
        let deps = Deps {
            mailer: mailer.clone(),
            push: Arc::new(NoopPush),
            clock: clock.clone(),
            gateway: options,
            managed: hooks.clone(),
        };
        let shutdown = CancellationToken::new();
        let state =
            AppState::build(config.clone(), pool, secrets, deps, shutdown.clone()).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upload_addr = if config.gateway.enabled {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tdrive_server::start_gateway_listener(&state, l, None).unwrap();
            Some(a)
        } else {
            None
        };
        let share_addr = if config.shares.enabled {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tdrive_server::start_share_listener(&state, l).unwrap();
            Some(a)
        } else {
            None
        };
        let admin_addr = if config.admin.enabled {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tdrive_server::start_admin_listener(&state, l).unwrap();
            Some(a)
        } else {
            None
        };
        let handle =
            tokio::spawn(tdrive_server::serve(listener, state.clone(), Duration::from_secs(5)));
        Self {
            base: format!("http://{addr}"),
            ws_base: format!("ws://{addr}"),
            addr,
            upload_addr,
            share_addr,
            admin_addr,
            mailer,
            clock,
            state,
            db_path,
            dir,
            config,
            options,
            managed_hooks: hooks,
            shutdown,
            handle: Some(handle),
        }
    }

    /// Stops the server and starts a new one on the same database, secrets and temp directory
    /// (new ports).
    pub async fn restart(mut self) -> Self {
        self.stop().await;
        let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
        let config = self.config.clone();
        let clock = self.clock.clone();
        let hooks = self.managed_hooks.clone();
        Box::pin(Self::launch(dir, config, self.options, hooks, clock)).await
    }

    pub fn api(&self) -> Api {
        Api { http: reqwest::Client::new(), base: self.base.clone() }
    }

    /// Triggers shutdown and waits for `serve` to return.
    pub async fn stop(&mut self) {
        self.shutdown.cancel();
        if let Some(handle) = self.handle.take() {
            tokio::time::timeout(Duration::from_secs(15), handle)
                .await
                .expect("server stops in time")
                .expect("server task")
                .expect("server result");
        }
        self.state.db.close().await;
    }

    /// Waits for the code mailed to `email` (the `skip`-th message of that kind).
    pub async fn code(&self, email: &str, kind: MailKind, skip: usize) -> String {
        let mail = self
            .mailer
            .wait_for(email, kind, skip, Duration::from_secs(5))
            .await
            .expect("mail arrives");
        mail.body
            .split_whitespace()
            .find(|w| w.len() >= 8 && w[..8].bytes().all(|b| b.is_ascii_digit()))
            .unwrap()[..8]
            .to_owned()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// HTTP response in tests.
#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub body: Value,
    pub headers: reqwest::header::HeaderMap,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct Api {
    pub http: reqwest::Client,
    pub base: String,
}

impl Api {
    pub async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Resp {
        let req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("tdrive-client", "macos/1.0.0");
        self.send_request(req, body, token).await
    }

    /// A POST as if forwarded by a proxy: `X-Forwarded-For: <forwarded>`.
    pub async fn post_via(
        &self,
        path: &str,
        body: Value,
        forwarded: &str,
        token: Option<&str>,
    ) -> Resp {
        let req = self
            .http
            .post(format!("{}{path}", self.base))
            .header("tdrive-client", "macos/1.0.0")
            .header("x-forwarded-for", forwarded);
        self.send_request(req, Some(body), token).await
    }

    /// Like [`Self::send`] without the `TDrive-Client` header.
    pub async fn send_bare(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Resp {
        let req = self.http.request(method, format!("{}{path}", self.base));
        self.send_request(req, body, token).await
    }

    async fn send_request(
        &self,
        mut req: reqwest::RequestBuilder,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Resp {
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.expect("request");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        Resp { status, body, headers }
    }

    pub async fn post(&self, path: &str, body: Value, token: Option<&str>) -> Resp {
        self.send(reqwest::Method::POST, path, Some(body), token).await
    }

    pub async fn put(&self, path: &str, body: Value, token: Option<&str>) -> Resp {
        self.send(reqwest::Method::PUT, path, Some(body), token).await
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> Resp {
        self.send(reqwest::Method::GET, path, None, token).await
    }

    pub async fn delete(&self, path: &str, token: Option<&str>) -> Resp {
        self.send(reqwest::Method::DELETE, path, None, token).await
    }
}

/// Cheap Argon2id parameters: the KSF runs only on the client, so tests need not pay for
/// suite 1's 256 MiB (the server cannot tell the difference).
pub fn ksf() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, None).unwrap())
}

fn hkdf(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info, &mut out).unwrap();
    out
}

pub fn kek(export_key: &[u8], account_id: &str) -> [u8; 32] {
    let mut info = b"tdrive/v1/kek".to_vec();
    info.extend_from_slice(account_id.as_bytes());
    hkdf(export_key, &info)
}

/// `nonce ‖ XChaCha20-Poly1305(key, plaintext, aad)`.
pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce: [u8; 24] = random();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .unwrap();
    [nonce.to_vec(), ct].concat()
}

pub fn open(key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let (nonce, ct) = sealed.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
}

fn mk_aad(account_id: &str) -> Vec<u8> {
    [b"tdrive/v1/mk".as_slice(), account_id.as_bytes()].concat()
}

/// Client-side secrets of a test account.
#[derive(Debug, Clone)]
pub struct Keys {
    pub master_key: [u8; 32],
    pub recovery_entropy: [u8; 32],
}

impl Keys {
    pub fn new() -> Self {
        Self { master_key: random(), recovery_entropy: random() }
    }
    pub fn rk(&self) -> [u8; 32] {
        hkdf(&self.recovery_entropy, b"tdrive/v1/recovery-wrap")
    }
    pub fn rak(&self) -> [u8; 32] {
        hkdf(&self.recovery_entropy, b"tdrive/v1/recovery-auth")
    }
    pub fn metadata_key(&self) -> [u8; 32] {
        hkdf(&self.master_key, b"tdrive/v1/metadata")
    }
    /// The X25519 identity derived from the master key, as the format specifies
    /// (`docs/format/keys.md` §2): the gateway seals file keys to its public half.
    pub fn identity(&self) -> tcore_crypto::IdentityKeyPair {
        tcore_crypto::MasterKey::from_slice(&self.master_key).unwrap().identity()
    }
}

impl Default for Keys {
    fn default() -> Self {
        Self::new()
    }
}

/// A signed-in device.
#[derive(Debug, Clone)]
pub struct Session {
    pub account_id: String,
    pub device_id: String,
    pub token: String,
}

/// Registers through the full OPAQUE registration with `register_path`, returning the record
/// upload and the export key.
pub async fn opaque_register(
    api: &Api,
    register_path: &str,
    mut body: Value,
    password: &str,
    token: Option<&str>,
) -> (Vec<u8>, Vec<u8>, Value) {
    let start = ClientRegistration::<Suite>::start(&mut OsRng, password.as_bytes()).unwrap();
    body["registration_request"] = json!(b64(&start.message.serialize()));
    let r = api.post(register_path, body, token).await;
    assert_eq!(r.status, StatusCode::OK, "{register_path}: {:?}", r.body);
    let response = RegistrationResponse::<Suite>::deserialize(&unb64(
        r.body["registration_response"].as_str().unwrap(),
    ))
    .unwrap();
    let ksf = ksf();
    let finish = start
        .state
        .finish(
            &mut OsRng,
            password.as_bytes(),
            response,
            ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&ksf)),
        )
        .unwrap();
    (finish.message.serialize().to_vec(), finish.export_key.to_vec(), r.body)
}

/// Result of the client side of an OPAQUE login.
pub enum LoginOutcome {
    /// KE3 and export key.
    Ok { login_id: String, ke3: Vec<u8>, export_key: Vec<u8> },
    /// The client could not open the envelope (wrong password or unknown account).
    ClientRejected { login_id: String },
}

/// `login/start` (or `reauth/start`) and the client's `finish`.
pub async fn opaque_login(
    api: &Api,
    start_path: &str,
    email: Option<&str>,
    password: &str,
    token: Option<&str>,
) -> (Resp, Option<LoginOutcome>) {
    let start = ClientLogin::<Suite>::start(&mut OsRng, password.as_bytes()).unwrap();
    let mut body = json!({"ke1": b64(&start.message.serialize())});
    if let Some(e) = email {
        body["email"] = json!(e);
    }
    let r = api.post(start_path, body, token).await;
    if r.status != StatusCode::OK {
        return (r, None);
    }
    let login_id = r.body["login_id"].as_str().unwrap().to_owned();
    let ke2 =
        CredentialResponse::<Suite>::deserialize(&unb64(r.body["ke2"].as_str().unwrap())).unwrap();
    let ksf = ksf();
    let outcome = match start.state.finish(
        &mut OsRng,
        password.as_bytes(),
        ke2,
        ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), Some(&ksf)),
    ) {
        Ok(f) => LoginOutcome::Ok {
            login_id,
            ke3: f.message.serialize().to_vec(),
            export_key: f.export_key.to_vec(),
        },
        Err(_) => LoginOutcome::ClientRejected { login_id },
    };
    (r, Some(outcome))
}

pub fn device(platform: &str) -> Value {
    json!({"platform": platform, "client_version": "1.0.0", "display_name_ct": b64(b"\x01opaque-device-name-ciphertext")})
}

/// A device descriptor that asks for `role` (`"full"`, `"viewer"`, or anything else to test the
/// refusal).
pub fn device_with_role(platform: &str, role: &str) -> Value {
    let mut d = device(platform);
    d["role"] = json!(role);
    d
}

/// A signup that went through `start`, `verify` and `register` and waits for `complete` (so a
/// test can send `complete` with different device descriptors and the same ticket).
#[derive(Debug, Clone)]
pub struct PendingSignup {
    pub email: String,
    pub password: String,
    pub keys: Keys,
    pub account_id: String,
    /// The `signup/complete` body without `device`.
    pub body: Value,
}

impl PendingSignup {
    pub async fn start(server: &TestServer, email: &str, password: &str) -> Self {
        let api = server.api();
        let r = api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
        let code = server.code(email, MailKind::SignupCode, 0).await;
        let r =
            api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
        let account_id = r.body["account_id"].as_str().unwrap().to_owned();
        let (record, export_key, _) = opaque_register(
            &api,
            "/v1/auth/signup/register",
            json!({"signup_ticket": ticket}),
            password,
            None,
        )
        .await;
        let keys = Keys::new();
        let kek = kek(&export_key, &account_id);
        let body = json!({
            "signup_ticket": ticket,
            "registration_record": b64(&record),
            "key_bundle": {
                "format": 1,
                "wrapped_master_key": b64(&seal(&kek, &keys.master_key, &mk_aad(&account_id))),
                "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &keys.master_key, &mk_aad(&account_id))),
                "recovery_auth_hash": b64(&sha256(&keys.rak())),
                "public_key": b64(keys.identity().public_key().as_bytes()),
            },
        });
        Self { email: email.to_owned(), password: password.to_owned(), keys, account_id, body }
    }

    /// `POST /v1/auth/signup/complete` with `device`.
    pub async fn complete(&self, server: &TestServer, device: Value) -> Resp {
        let mut body = self.body.clone();
        body["device"] = device;
        server.api().post("/v1/auth/signup/complete", body, None).await
    }
}

impl User {
    /// Logs in a new device with `device.role = "viewer"` (the TV's e-mail fallback).
    pub async fn login_viewer(&self, server: &TestServer, platform: &str) -> Session {
        let ((session, _), body) = login_with_device(
            server,
            &self.email,
            &self.password,
            device_with_role(platform, "viewer"),
        )
        .await
        .expect("viewer login succeeds");
        assert_eq!(body["account_id"], self.first.account_id.as_str());
        session
    }
}

impl Api {
    /// Like [`Self::send`] with a given `TDrive-Client` header value.
    pub async fn send_as(
        &self,
        client: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: Option<&str>,
    ) -> Resp {
        let req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("tdrive-client", client);
        self.send_request(req, body, token).await
    }
}

/// A test user: signs up and logs in through the real API.
#[derive(Debug, Clone)]
pub struct User {
    pub email: String,
    pub password: String,
    pub keys: Keys,
    pub first: Session,
}

impl User {
    pub async fn signup(server: &TestServer, email: &str, password: &str) -> User {
        let api = server.api();
        let skip = server
            .mailer
            .messages()
            .iter()
            .filter(|m| m.to == email && m.kind == MailKind::SignupCode)
            .count();
        let r = api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
        let code = server.code(email, MailKind::SignupCode, skip).await;
        let r =
            api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
        let account_id = r.body["account_id"].as_str().unwrap().to_owned();
        let (record, export_key, _) = opaque_register(
            &api,
            "/v1/auth/signup/register",
            json!({"signup_ticket": ticket}),
            password,
            None,
        )
        .await;
        let keys = Keys::new();
        let kek = kek(&export_key, &account_id);
        let r = api
            .post(
                "/v1/auth/signup/complete",
                json!({
                    "signup_ticket": ticket,
                    "registration_record": b64(&record),
                    "key_bundle": {
                        "format": 1,
                        "wrapped_master_key": b64(&seal(&kek, &keys.master_key, &mk_aad(&account_id))),
                        "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &keys.master_key, &mk_aad(&account_id))),
                        "recovery_auth_hash": b64(&sha256(&keys.rak())),
                        "public_key": b64(keys.identity().public_key().as_bytes()),
                    },
                    "device": device("macos"),
                }),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        assert_eq!(r.body["account_id"], account_id);
        let first = Session {
            account_id,
            device_id: r.body["device_id"].as_str().unwrap().to_owned(),
            token: r.body["session"]["token"].as_str().unwrap().to_owned(),
        };
        User { email: email.to_owned(), password: password.to_owned(), keys, first }
    }

    /// Logs in a new device; checks that the wrapped master key opens.
    pub async fn login(&self, server: &TestServer, platform: &str) -> Session {
        let (s, body) =
            login(server, &self.email, &self.password, platform).await.expect("login succeeds");
        let export_key = s.1;
        let wrapped = unb64(body["key_bundle"]["wrapped_master_key"].as_str().unwrap());
        let mk = open(&kek(&export_key, &s.0.account_id), &wrapped, &mk_aad(&s.0.account_id))
            .expect("MK unwraps");
        assert_eq!(mk, self.keys.master_key);
        s.0
    }
}

/// Full login; `Err((status, body))` if the server refused, `Err((401, …))` with
/// `client_rejected` if the client could not open the envelope.
pub async fn login(
    server: &TestServer,
    email: &str,
    password: &str,
    platform: &str,
) -> Result<((Session, Vec<u8>), Value), (StatusCode, Value)> {
    login_with_device(server, email, password, device(platform)).await
}

/// [`login`] with a given device descriptor (for example one with an `install_tag`).
pub async fn login_with_device(
    server: &TestServer,
    email: &str,
    password: &str,
    device: Value,
) -> Result<((Session, Vec<u8>), Value), (StatusCode, Value)> {
    let api = server.api();
    let (r, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(email), password, None).await;
    let Some(outcome) = outcome else { return Err((r.status, r.body)) };
    let (login_id, ke3, export_key) = match outcome {
        LoginOutcome::Ok { login_id, ke3, export_key } => (login_id, ke3, export_key),
        LoginOutcome::ClientRejected { login_id } => {
            return Err((
                StatusCode::UNAUTHORIZED,
                json!({"code": "client_rejected", "login_id": login_id}),
            ));
        }
    };
    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3), "device": device}),
            None,
        )
        .await;
    if r.status != StatusCode::OK {
        return Err((r.status, r.body));
    }
    let session = Session {
        account_id: r.body["account_id"].as_str().unwrap().to_owned(),
        device_id: r.body["device_id"].as_str().unwrap().to_owned(),
        token: r.body["session"]["token"].as_str().unwrap().to_owned(),
    };
    Ok(((session, export_key), r.body))
}

/// Re-authenticates `token` and returns a reauth ticket.
pub async fn reauth(server: &TestServer, token: &str, password: &str) -> String {
    let api = server.api();
    let (r, outcome) =
        opaque_login(&api, "/v1/auth/reauth/start", None, password, Some(token)).await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else {
        panic!("reauth start failed: {:?}", r.body)
    };
    let r = api
        .post(
            "/v1/auth/reauth/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3)}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["reauth_ticket"].as_str().unwrap().to_owned()
}

pub fn mk_aad_pub(account_id: &str) -> Vec<u8> {
    mk_aad(account_id)
}

/// Builds an op payload the way a client would: AEAD under the metadata key with
/// `AAD = "tdrive-op-v1" ‖ account_id ‖ device_id ‖ client_op_id`.
pub fn encrypt_op(
    keys: &Keys,
    account_id: &str,
    device_id: &str,
    client_op_id: &str,
    body: &Value,
) -> Vec<u8> {
    let aad = [
        b"tdrive-op-v1".as_slice(),
        account_id.as_bytes(),
        device_id.as_bytes(),
        client_op_id.as_bytes(),
    ]
    .concat();
    seal(&keys.metadata_key(), body.to_string().as_bytes(), &aad)
}

pub fn decrypt_op(keys: &Keys, account_id: &str, op: &Value) -> Option<Value> {
    let aad = [
        b"tdrive-op-v1".as_slice(),
        account_id.as_bytes(),
        op["device_id"].as_str()?.as_bytes(),
        op["client_op_id"].as_str()?.as_bytes(),
    ]
    .concat();
    let plain = open(&keys.metadata_key(), &unb64(op["payload"].as_str()?), &aad)?;
    serde_json::from_slice(&plain).ok()
}

/// Submits `ops` (`(client_op_id, payload)` pairs).
pub async fn submit(
    api: &Api,
    token: &str,
    ops: &[(String, Vec<u8>)],
    expected_head: Option<i64>,
) -> Resp {
    let ops: Vec<Value> =
        ops.iter().map(|(id, p)| json!({"client_op_id": id, "payload": b64(p)})).collect();
    let mut body = json!({ "ops": ops });
    if let Some(h) = expected_head {
        body["expected_head"] = json!(h);
    }
    api.post("/v1/ops", body, Some(token)).await
}

/// Fetches every op after `after` by paging.
pub async fn fetch_all(api: &Api, token: &str, after: i64, limit: u32) -> (Vec<Value>, usize) {
    let mut cursor = after;
    let mut ops = Vec::new();
    let mut pages = 0;
    loop {
        let r = api.get(&format!("/v1/ops?after={cursor}&limit={limit}"), Some(token)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        pages += 1;
        let page = r.body["ops"].as_array().unwrap().clone();
        if let Some(last) = page.last() {
            cursor = last["seq"].as_i64().unwrap();
        }
        ops.extend(page);
        if !r.body["has_more"].as_bool().unwrap() {
            return (ops, pages);
        }
    }
}

/// Enables the upload gateway for `user` against `port` on 127.0.0.1 (the local sshd or a proxy
/// in front of it), installs the generated key, verifies it and returns an upload token.
pub async fn enable_gateway(
    server: &TestServer,
    sshd: &sshd::LocalSshd,
    port: u16,
    user: &User,
    mode: &str,
) -> String {
    let api = server.api();
    let token = &user.first.token;
    let ticket = reauth(server, token, &user.password).await;
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": port, "username": sshd.user,
                   "inbox_path": sshd.inbox().display().to_string(), "host_key_fingerprint": sshd.host_fingerprint}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    let r = api.post("/v1/gateway/verify", json!({}), Some(token)).await;
    assert_eq!(r.body["ok"], true, "verify: {:?}", r.body);
    let r = api.post("/v1/gateway/upload-tokens", json!({"mode": mode}), Some(token)).await;
    r.body["token"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------------------------
// device pairing by QR code

/// The origin the TV writes into its QR for the harness server (`server.public_url`).
pub const PAIRING_ORIGIN: &str = "http://localhost:8080";

/// `POST /v1/pairing/links` body of a TV (platform `other`).
pub fn tv_link_body() -> Value {
    json!({"protocol": 1, "role": "viewer", "device": {"platform": "other", "client_version": "1.0.0"}})
}

/// `POST …/claim` body of a TV with a fresh install secret.
pub fn tv_claim_body() -> Value {
    json!({"device": {"platform": "other", "client_version": "1.0.0", "install_tag": b64(&random::<32>())}})
}

impl Api {
    /// A request with an optional `TDrive-Pairing-Token`, Bearer and `X-Forwarded-For`.
    pub async fn send_pairing(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        pairing_token: Option<&str>,
        bearer: Option<&str>,
        forwarded: Option<&str>,
    ) -> Resp {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .header("tdrive-client", "other/1.0.0");
        if let Some(t) = pairing_token {
            req = req.header("tdrive-pairing-token", t);
        }
        if let Some(f) = forwarded {
            req = req.header("x-forwarded-for", f);
        }
        self.send_request(req, body, bearer).await
    }
}

/// The TV side of one link: what its QR carries (key pair, pairing secret, link id) and the
/// claim token, as tPhotos for tvOS will hold them.
pub struct Tv {
    pub link_id: String,
    pub claim_token: String,
    pub expires_at: i64,
    pub key: tcore_crypto::IdentityKeyPair,
    pub secret: tcore_crypto::pairing::PairingSecret,
    /// The `201` body of the creation.
    pub created: Value,
}

impl Tv {
    /// Creates a link (asserting `201`).
    pub async fn create(api: &Api) -> Tv {
        Self::create_via(api, None).await
    }

    /// Creates a link as if forwarded from `forwarded` (asserting `201`).
    pub async fn create_via(api: &Api, forwarded: Option<&str>) -> Tv {
        let r = api
            .send_pairing(
                reqwest::Method::POST,
                "/v1/pairing/links",
                Some(tv_link_body()),
                None,
                None,
                forwarded,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let mut rng = tcore_crypto::OsRandom;
        Tv {
            link_id: r.body["link_id"].as_str().unwrap().to_owned(),
            claim_token: r.body["claim_token"].as_str().unwrap().to_owned(),
            expires_at: r.body["expires_at"].as_i64().unwrap(),
            key: tcore_crypto::pairing::generate_tv_key_pair(&mut rng).unwrap(),
            secret: tcore_crypto::pairing::PairingSecret::generate(&mut rng).unwrap(),
            created: r.body,
        }
    }

    pub fn link(&self) -> tcore_crypto::LinkId {
        self.link_id.parse().unwrap()
    }

    pub fn path(&self) -> String {
        format!("/v1/pairing/links/{}", self.link_id)
    }

    /// `GET` with the claim token.
    pub async fn poll(&self, api: &Api) -> Resp {
        api.send_pairing(
            reqwest::Method::GET,
            &self.path(),
            None,
            Some(&self.claim_token),
            None,
            None,
        )
        .await
    }

    /// `POST …/claim` with the claim token.
    pub async fn claim(&self, api: &Api, body: Value) -> Resp {
        api.send_pairing(
            reqwest::Method::POST,
            &format!("{}/claim", self.path()),
            Some(body),
            Some(&self.claim_token),
            None,
            None,
        )
        .await
    }

    /// `DELETE` with the claim token.
    pub async fn cancel(&self, api: &Api) -> Resp {
        api.send_pairing(
            reqwest::Method::DELETE,
            &self.path(),
            None,
            Some(&self.claim_token),
            None,
            None,
        )
        .await
    }
}

/// `POST …/hello` from the phone `token` with `nonce`.
pub async fn phone_hello(api: &Api, tv: &Tv, token: &str, nonce: &[u8]) -> Resp {
    api.post(&format!("{}/hello", tv.path()), json!({"hello_nonce": b64(nonce)}), Some(token)).await
}

/// What the phone sends with `approve`.
pub struct Approval {
    pub grant: Vec<u8>,
    pub response: [u8; 32],
}

impl Approval {
    pub fn body(&self) -> Value {
        json!({"grant": b64(&self.grant), "response": b64(&self.response)})
    }
}

/// The phone's crypto (keys.md §3.2): opens the challenge with the identity key derived from
/// MK and its own device id, seals the grant to the TV and computes the response.
pub fn phone_approval(user: &User, device_id: &str, tv: &Tv, challenge_b64: &str) -> Approval {
    use tcore_crypto::pairing::{
        GrantFloors, GrantPlaintext, challenge_response, open_challenge, seal_grant,
    };
    let device: tcore_crypto::DeviceId = device_id.parse().unwrap();
    let c = open_challenge(&user.keys.identity(), &tv.link(), &device, &unb64(challenge_b64))
        .expect("challenge opens with the identity key");
    let plaintext = GrantPlaintext {
        account_id: user.first.account_id.parse().unwrap(),
        master_key: tcore_crypto::MasterKey::from_slice(&user.keys.master_key).unwrap(),
        floors: GrantFloors { key_bundle_version: 1, ..GrantFloors::default() },
        approver_device_id: device,
        issued_at: 1,
        email: zeroize::Zeroizing::new(user.email.clone()),
    };
    let grant = seal_grant(
        &tv.key.public_key(),
        &tv.secret,
        &tv.link(),
        PAIRING_ORIGIN,
        &plaintext,
        &mut tcore_crypto::OsRandom,
    )
    .unwrap();
    let response = challenge_response(&c, &tv.link(), &grant);
    Approval { grant, response }
}

/// `hello` and `approve` from `phone` (asserting `200` and `204`); returns the approval.
pub async fn pair(api: &Api, user: &User, phone: &Session, tv: &Tv) -> Approval {
    let r = phone_hello(api, tv, &phone.token, &random::<16>()).await;
    assert_eq!(r.status, StatusCode::OK, "hello: {:?}", r.body);
    let approval =
        phone_approval(user, &phone.device_id, tv, r.body["challenge"].as_str().unwrap());
    let r = api.post(&format!("{}/approve", tv.path()), approval.body(), Some(&phone.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "approve: {:?}", r.body);
    approval
}
