// SPDX-License-Identifier: AGPL-3.0-or-later
//! Managed storage and the admin API: slots on a fake Hetzner API
//! (axum on 127.0.0.1, recording every call) and a real local `sshd` for the SSH parts
//! (installing the slot key, `du`). Tests that need `sshd` skip with a message where it cannot run.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode as HttpStatus};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::config::Config;
use tdrive_server::managed::ManagedHooks;

const PW: &str = "managed storage password";
const HETZNER_TOKEN: &str = "test-hetzner-token-0123456789";
const BOX_ID: u64 = 42;
const GIB: i64 = 1 << 30;

// ---------------------------------------------------------------------------------------------
// fake Hetzner API

#[derive(Debug, Clone)]
struct Call {
    method: String,
    path: String,
    body: Value,
}

#[derive(Default)]
struct FakeState {
    calls: Vec<Call>,
    subs: HashMap<u64, Value>,
    next_id: u64,
    next_action: u64,
    /// The next `create` answers with this error (status, code).
    fail_create: Option<(u16, &'static str)>,
    username: String,
    unauthorized: u32,
    /// This many `DELETE …/subaccounts/{id}` calls answer 503 (Hetzner trouble).
    fail_delete: u32,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<FakeState>>);

impl Fake {
    fn calls(&self) -> Vec<Call> {
        self.0.lock().unwrap().calls.clone()
    }
    fn calls_to(&self, suffix: &str) -> Vec<Call> {
        self.calls().into_iter().filter(|c| c.path.ends_with(suffix)).collect()
    }
    /// A sub-account that exists at Hetzner already (made in the console, not by a slot).
    fn seed_sub(&self, sid: u64, home: &str, description: &str, readonly: bool) {
        let mut st = self.0.lock().unwrap();
        let user = st.username.clone();
        st.subs.insert(
            sid,
            json!({"id": sid, "username": user, "server": "127.0.0.1", "home_directory": home,
                   "description": description,
                   "access_settings": {"samba_enabled": true, "ssh_enabled": true,
                       "webdav_enabled": false, "reachable_externally": true, "readonly": readonly}}),
        );
    }
}

fn hetzner_error(status: u16, code: &str) -> Response {
    (
        HttpStatus::from_u16(status).unwrap(),
        Json(json!({"error": {"code": code, "message": format!("fake {code}"), "details": {}}})),
    )
        .into_response()
}

fn record(fake: &Fake, method: &str, path: &str, headers: &HeaderMap, body: Value) -> bool {
    let mut st = fake.0.lock().unwrap();
    let ok = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {HETZNER_TOKEN}"));
    if !ok {
        st.unauthorized += 1;
    }
    st.calls.push(Call { method: method.into(), path: path.into(), body });
    ok
}

fn action(fake: &Fake, status: &str) -> Value {
    let mut st = fake.0.lock().unwrap();
    st.next_action += 1;
    json!({"id": st.next_action, "command": "x", "status": status, "progress": 0, "error": null})
}

async fn get_box(State(f): State<Fake>, Path(id): Path<u64>, h: HeaderMap) -> Response {
    if !record(&f, "GET", &format!("/storage_boxes/{id}"), &h, Value::Null) {
        return hetzner_error(401, "unauthorized");
    }
    Json(json!({"storage_box": {
        "id": id, "server": "u42.your-storagebox.example",
        "storage_box_type": {"name": "bx21", "size": 5_497_558_138_880_u64},
        "stats": {"size": 1_000_000, "size_data": 900_000, "size_snapshots": 100_000},
    }}))
    .into_response()
}

async fn create_sub(
    State(f): State<Fake>,
    Path(id): Path<u64>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !record(&f, "POST", &format!("/storage_boxes/{id}/subaccounts"), &h, body.clone()) {
        return hetzner_error(401, "unauthorized");
    }
    if let Some((status, code)) = f.0.lock().unwrap().fail_create.take() {
        return hetzner_error(status, code);
    }
    let sub = {
        let mut st = f.0.lock().unwrap();
        st.next_id += 1;
        let sid = st.next_id;
        let user = st.username.clone();
        st.subs.insert(
            sid,
            json!({"id": sid, "username": user, "server": "127.0.0.1",
                   "home_directory": body["home_directory"], "access_settings": body["access_settings"]}),
        );
        sid
    };
    // "running": the server must poll the action.
    (
        HttpStatus::CREATED,
        Json(
            json!({"subaccount": {"id": sub, "storage_box": id}, "action": action(&f, "running")}),
        ),
    )
        .into_response()
}

async fn list_subs(State(f): State<Fake>, Path(id): Path<u64>, h: HeaderMap) -> Response {
    if !record(&f, "GET", &format!("/storage_boxes/{id}/subaccounts"), &h, Value::Null) {
        return hetzner_error(401, "unauthorized");
    }
    let mut subs: Vec<Value> = f.0.lock().unwrap().subs.values().cloned().collect();
    subs.sort_by_key(|s| s["id"].as_u64());
    Json(json!({"subaccounts": subs})).into_response()
}

async fn get_sub(
    State(f): State<Fake>,
    Path((id, sid)): Path<(u64, u64)>,
    h: HeaderMap,
) -> Response {
    if !record(&f, "GET", &format!("/storage_boxes/{id}/subaccounts/{sid}"), &h, Value::Null) {
        return hetzner_error(401, "unauthorized");
    }
    let sub = f.0.lock().unwrap().subs.get(&sid).cloned();
    match sub {
        Some(s) => Json(json!({"subaccount": s})).into_response(),
        None => hetzner_error(404, "not_found"),
    }
}

async fn delete_sub(
    State(f): State<Fake>,
    Path((id, sid)): Path<(u64, u64)>,
    h: HeaderMap,
) -> Response {
    if !record(&f, "DELETE", &format!("/storage_boxes/{id}/subaccounts/{sid}"), &h, Value::Null) {
        return hetzner_error(401, "unauthorized");
    }
    {
        let mut st = f.0.lock().unwrap();
        if st.fail_delete > 0 {
            st.fail_delete -= 1;
            return hetzner_error(503, "unavailable");
        }
    }
    if f.0.lock().unwrap().subs.remove(&sid).is_none() {
        return hetzner_error(404, "not_found");
    }
    Json(json!({"action": action(&f, "success")})).into_response()
}

async fn sub_action(
    State(f): State<Fake>,
    Path((id, sid, name)): Path<(u64, u64, String)>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let path = format!("/storage_boxes/{id}/subaccounts/{sid}/actions/{name}");
    if !record(&f, "POST", &path, &h, body) {
        return hetzner_error(401, "unauthorized");
    }
    if !f.0.lock().unwrap().subs.contains_key(&sid) {
        return hetzner_error(404, "not_found");
    }
    (HttpStatus::CREATED, Json(json!({"action": action(&f, "running")}))).into_response()
}

async fn get_action(State(f): State<Fake>, Path(aid): Path<u64>, h: HeaderMap) -> Response {
    if !record(&f, "GET", &format!("/storage_boxes/actions/{aid}"), &h, Value::Null) {
        return hetzner_error(401, "unauthorized");
    }
    Json(json!({"action": {"id": aid, "command": "x", "status": "success", "progress": 100, "error": null}}))
        .into_response()
}

async fn fake_hetzner(username: &str) -> (Fake, String) {
    let fake = Fake::default();
    username.clone_into(&mut fake.0.lock().unwrap().username);
    let app = Router::new()
        .route("/v1/storage_boxes/actions/{aid}", get(get_action))
        .route("/v1/storage_boxes/{id}", get(get_box))
        .route("/v1/storage_boxes/{id}/subaccounts", get(list_subs).post(create_sub))
        .route("/v1/storage_boxes/{id}/subaccounts/{sid}", get(get_sub).delete(delete_sub))
        .route("/v1/storage_boxes/{id}/subaccounts/{sid}/actions/{name}", post(sub_action))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (fake, url)
}

// ---------------------------------------------------------------------------------------------
// environment

struct Env {
    server: TestServer,
    sshd: LocalSshd,
    fake: Fake,
    admin: Api,
    token: String,
    _secrets: tempfile::TempDir,
}

impl Env {
    async fn admin(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Resp {
        self.admin.send(method, path, body, Some(&self.token)).await
    }
    async fn admin_get(&self, path: &str) -> Resp {
        self.admin(reqwest::Method::GET, path, None).await
    }
    async fn admin_post(&self, path: &str, body: Value) -> Resp {
        self.admin(reqwest::Method::POST, path, Some(body)).await
    }
    async fn create(&self, label: &str, quota: i64) -> (String, String) {
        let r =
            self.admin_post("/admin/v1/slots", json!({"label": label, "quota_bytes": quota})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        (
            r.body["slot"]["id"].as_str().unwrap().to_owned(),
            r.body["invite_code"].as_str().unwrap().to_owned(),
        )
    }
    fn managed(&self) -> &tdrive_server::managed::Managed {
        self.server.state.managed.as_deref().unwrap()
    }
}

fn base_config(c: &mut Config, secrets: &std::path::Path, hetzner: &str, ssh_port: u16) {
    relaxed(c);
    let m = &mut c.managed_storage;
    m.enabled = true;
    hetzner.clone_into(&mut m.hetzner_api_base);
    m.hetzner_token_file = secrets.join("hetzner.token");
    m.storage_box_id = BOX_ID;
    m.ssh_port = ssh_port;
    m.du_command = "du -sk".into();
    c.admin.enabled = true;
    c.admin.token_file = secrets.join("admin.token");
}

async fn env() -> Option<Env> {
    env_with(|_| {}).await
}

async fn env_with(more: impl FnOnce(&mut Config)) -> Option<Env> {
    let sshd = match LocalSshd::start_with(SshdOptions { keys_in_root: true, ..Default::default() })
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("skipping: local sshd unavailable: {e}");
            return None;
        }
    };
    // The local sshd has no password login: provisioning uses this bootstrap key instead.
    let (seed, public, _) = tdrive_server::gateway::keys::generate("bootstrap").unwrap();
    sshd.authorize(&public);
    let (fake, url) = fake_hetzner(&sshd.user).await;
    let secrets = tempfile::tempdir().unwrap();
    std::fs::write(secrets.path().join("hetzner.token"), format!("{HETZNER_TOKEN}\n")).unwrap();
    let token = tdrive_server::managed::admin::init_token(&secrets.path().join("admin.token"))
        .unwrap()
        .to_string();
    let hooks = ManagedHooks {
        bootstrap_key: Some(tdrive_server::gateway::keys::shared(&seed)),
        login_dir: Some(sshd.root.display().to_string()),
        action_poll_initial: Some(Duration::from_millis(10)),
        action_timeout: Some(Duration::from_secs(5)),
        // Each slot's files in <sshd root>/<home_directory> (all fake sub-accounts are one user).
        removal_in_home: true,
    };
    let (dir, port) = (secrets.path().to_path_buf(), sshd.port);
    let server = TestServer::start_managed(
        |c| {
            base_config(c, &dir, &url, port);
            more(c);
        },
        tdrive_server::gateway::GatewayOptions::default(),
        hooks,
    )
    .await;
    let admin = Api {
        http: reqwest::Client::new(),
        base: format!("http://{}", server.admin_addr.unwrap()),
    };
    Some(Env { server, sshd, fake, admin, token, _secrets: secrets })
}

fn claim_body(code: &str) -> Value {
    json!({ "code": code })
}

// ---------------------------------------------------------------------------------------------
// tests

/// The whole slot life cycle against the fake Hetzner API and a real sshd.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn slot_lifecycle_claim_measure_enforce_delete() {
    let Some(e) = Box::pin(env()).await else { return };
    let api = e.server.api();

    // --- admin authentication
    let r = e.admin.send(reqwest::Method::GET, "/admin/v1/overview", None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r =
        e.admin.send(reqwest::Method::GET, "/admin/v1/overview", None, Some("tdadm1_wrong")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "unauthorized");
    let r = e
        .admin
        .send(reqwest::Method::GET, "/admin/v1/slots", None, Some(&format!("{}x", e.token)))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = e.admin_get("/admin/v1/overview").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["managed_storage_enabled"], true);
    assert_eq!(r.body["box"]["id"], BOX_ID);
    assert_eq!(r.body["box"]["capacity_bytes"], 5_497_558_138_880_u64);
    assert_eq!(r.body["box"]["used_bytes"], 1_000_000);
    assert_eq!(api.get("/v1/meta", None).await.body["managed_storage"], true);

    // --- validation
    for bad in [
        json!({"label": "", "quota_bytes": GIB}),
        json!({"label": "x", "quota_bytes": 1000}),
        json!({"label": "y".repeat(81), "quota_bytes": GIB}),
    ] {
        let r = e.admin_post("/admin/v1/slots", bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    }

    // --- create: the fake sees the right body, the key lands in authorized_keys
    let (slot1, code1) = e.create("Friend", 2 * GIB).await;
    assert!(code1.len() == 18 && code1.starts_with("TDM-"), "{code1}");
    let creates = e.fake.calls_to("/subaccounts");
    assert_eq!(creates.len(), 1);
    let body = &creates[0].body;
    assert_eq!(body["home_directory"], format!("tdrive-users/{slot1}"));
    assert_eq!(body["description"], "tdrive slot Friend");
    assert_eq!(
        body["access_settings"],
        json!({"samba_enabled": false, "ssh_enabled": true, "webdav_enabled": false,
               "reachable_externally": true, "readonly": false})
    );
    let password1 = body["password"].as_str().unwrap().to_owned();
    assert_eq!(password1.len(), 32);
    assert_eq!(e.fake.0.lock().unwrap().unauthorized, 0, "every call carries the bearer token");
    assert!(
        !e.fake.calls_to("/storage_boxes/actions/1").is_empty(),
        "the create action was polled"
    );
    let keys = std::fs::read_to_string(e.sshd.root.join(".ssh/authorized_keys")).unwrap();
    assert!(keys.contains(&format!("tdrive-managed {slot1}")), "{keys}");
    let r = e.admin_get(&format!("/admin/v1/slots/{slot1}")).await;
    assert_eq!(r.body["state"], "ready");
    assert_eq!(r.body["username"], e.sshd.user.as_str());
    assert_eq!(r.body["server"], "127.0.0.1");
    assert!(r.body["invite_expires_at"].as_str().unwrap().ends_with('Z'));
    assert!(r.body["account_id"].is_null() && r.body["used_bytes"].is_null());
    // the password and the invite code are never stored in the clear
    let stored: Vec<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT password_ct, invite_hash FROM managed_slots")
            .fetch_all(&e.server.state.db)
            .await
            .unwrap();
    for (pw, inv) in &stored {
        assert!(!pw.windows(password1.len()).any(|w| w == password1.as_bytes()));
        assert!(!inv.windows(4).any(|w| w == &code1.as_bytes()[4..8]));
    }

    // --- claim (case- and dash-insensitive), idempotent, complete wipes the password
    let alice = User::signup(&e.server, "alice@example.org", PW).await;
    let a = &alice.first.token;
    let r = api.get("/v1/managed-storage", Some(a)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "not_managed"));
    let loose = code1.to_lowercase().replace('-', " ");
    let r = api.post("/v1/managed-storage/claim", claim_body(&loose), Some(a)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["slot_id"], slot1.as_str());
    assert_eq!(r.body["host"], "127.0.0.1");
    assert_eq!(r.body["port"], e.sshd.port);
    assert_eq!(r.body["username"], e.sshd.user.as_str());
    assert_eq!(r.body["password"], password1.as_str());
    assert_eq!(r.body["host_key_fingerprint"], e.sshd.host_fingerprint.as_str());
    assert_eq!(r.body["quota_bytes"], 2 * GIB);
    assert!(r.body["home"].is_string());
    let r = api.post("/v1/managed-storage/claim", claim_body(&code1), Some(a)).await;
    assert_eq!(r.status, StatusCode::OK, "re-claim: {:?}", r.body);
    assert_eq!(r.body["password"], password1.as_str());
    let r = api.get("/v1/managed-storage", Some(a)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["slot_id"], slot1.as_str());
    assert!(r.body["used_bytes"].is_null() && r.body["measured_at"].is_null());
    assert_eq!(
        (r.body["over_quota"].clone(), r.body["readonly"].clone()),
        (json!(false), json!(false))
    );
    let r = api.post("/v1/managed-storage/claim/complete", json!({}), Some(a)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = api.post("/v1/managed-storage/claim", claim_body(&code1), Some(a)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "password_gone"));
    let r = e.admin_get(&format!("/admin/v1/slots/{slot1}")).await;
    assert_eq!(r.body["state"], "claimed");
    assert_eq!(r.body["account_id"], alice.first.account_id.as_str());
    assert_eq!(r.body["account_email"], "alice@example.org");
    assert!(r.body["claimed_at"].is_string() && r.body["invite_expires_at"].is_null());
    // the invite of a claimed slot cannot be regenerated
    let r = e.admin_post(&format!("/admin/v1/slots/{slot1}/invite"), json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "already_claimed"));

    // --- a second slot: one slot per account, wrong and expired codes are one 404
    let (slot2, code2) = e.create("Second", GIB).await;
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2), Some(a)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "already_managed"));
    let bob = User::signup(&e.server, "bob@example.org", PW).await;
    let b = &bob.first.token;
    let r = api.post("/v1/managed-storage/claim", claim_body("TDM-0000-0000-0000"), Some(b)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "invite_invalid"));
    let r = api.post("/v1/managed-storage/claim", claim_body(&code1), Some(b)).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::NOT_FOUND, "invite_invalid"),
        "claimed by another"
    );
    let r = api.post("/v1/managed-storage/claim", claim_body("hello"), Some(b)).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"));
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    e.server.clock.advance(15 * 86_400);
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2), Some(b)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "invite_invalid"), "expired");
    // regenerating resets the Hetzner password and issues a new code
    let r = e.admin_post(&format!("/admin/v1/slots/{slot2}/invite"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let code2b = r.body["invite_code"].as_str().unwrap().to_owned();
    assert_ne!(code2b, code2);
    let resets = e.fake.calls_to("/actions/reset_subaccount_password");
    assert_eq!(resets.len(), 1);
    let password2 = resets[0].body["password"].as_str().unwrap().to_owned();
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2), Some(b)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "the old code is dead");
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2b), Some(b)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["password"], password2.as_str());

    // --- the password is wiped password_retention_hours after a claim even without complete
    e.server.clock.advance(23 * 3600);
    tdrive_server::managed::housekeeping(&e.server.state, e.managed()).await.unwrap();
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2b), Some(b)).await;
    assert_eq!(r.status, StatusCode::OK, "still within the retention");
    e.server.clock.advance(2 * 3600);
    let wiped = tdrive_server::managed::housekeeping(&e.server.state, e.managed()).await.unwrap();
    assert_eq!(wiped, 1);
    let r = api.post("/v1/managed-storage/claim", claim_body(&code2b), Some(b)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "password_gone"));

    // --- measuring with du over SSH (the slot key, pinned host key)
    std::fs::write(e.sshd.root.join("payload.bin"), vec![7u8; 3 << 20]).unwrap();
    let r = e.admin_post(&format!("/admin/v1/slots/{slot1}/measure"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}\n{}", r.body, e.sshd.log());
    let used = r.body["used_bytes"].as_i64().unwrap();
    assert!(used >= 3 << 20, "du measured {used}");
    assert_eq!(r.body["readonly"], false);
    assert!(r.body["measured_at"].is_string() && r.body["last_error"].is_null());
    assert!(e.fake.calls_to("/actions/update_access_settings").is_empty(), "under the limit");
    // over the hard limit (quota lowered in the database; the API's minimum is 1 GiB)
    sqlx::query("UPDATE managed_slots SET quota_bytes = ? WHERE id = ?")
        .bind(1i64 << 20)
        .bind(&tdrive_server::crypto::parse_uuid(&slot1).unwrap()[..])
        .execute(&e.server.state.db)
        .await
        .unwrap();
    let r = e.admin_post(&format!("/admin/v1/slots/{slot1}/measure"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["readonly"], true, "{:?}", r.body);
    assert_eq!(r.body["over_quota"], true);
    let toggles = e.fake.calls_to("/actions/update_access_settings");
    assert_eq!(toggles.len(), 1);
    assert_eq!(toggles[0].body["readonly"], true);
    assert_eq!(toggles[0].body["ssh_enabled"], true);
    let r = api.get("/v1/managed-storage", Some(a)).await;
    assert_eq!(
        (r.body["over_quota"].clone(), r.body["readonly"].clone()),
        (json!(true), json!(true))
    );
    // raising the quota lifts read-only at once
    let r = e
        .admin(
            reqwest::Method::PATCH,
            &format!("/admin/v1/slots/{slot1}"),
            Some(json!({"quota_bytes": 2 * GIB, "label": "Friend 2"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["readonly"], false);
    assert_eq!(r.body["label"], "Friend 2");
    let toggles = e.fake.calls_to("/actions/update_access_settings");
    assert_eq!(toggles.len(), 2);
    assert_eq!(toggles[1].body["readonly"], false);
    let r = e
        .admin(
            reqwest::Method::PATCH,
            &format!("/admin/v1/slots/{slot1}"),
            Some(json!({"quota_bytes": 5})),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = e.admin_get("/admin/v1/overview").await;
    assert_eq!(r.body["slots"]["count"], 2);
    assert_eq!(r.body["slots"]["quota_bytes_total"], 3 * GIB);
    assert_eq!(r.body["accounts"]["count"], 2);

    // --- accounts: list, disable (sessions end), enable
    let r = e.admin_get("/admin/v1/accounts").await;
    let list = r.body["accounts"].as_array().unwrap();
    let entry = list.iter().find(|x| x["email"] == "alice@example.org").unwrap();
    assert_eq!(entry["storage"], "managed");
    assert_eq!(entry["slot_id"], slot1.as_str());
    assert_eq!(entry["status"], "active");
    assert_eq!(entry["devices"], 1);
    assert_eq!(entry["last_seen_day"].as_str().unwrap().len(), 10);
    let r = e
        .admin_post(&format!("/admin/v1/accounts/{}/disable", alice.first.account_id), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(api.get("/v1/managed-storage", Some(a)).await.status, StatusCode::UNAUTHORIZED);
    let r = e.admin_get("/admin/v1/overview").await;
    assert_eq!(r.body["accounts"]["disabled"], 1);
    let denied = login(&e.server, "alice@example.org", PW, "ios").await;
    assert!(denied.is_err(), "a disabled account cannot sign in");
    let r = e
        .admin_post(&format!("/admin/v1/accounts/{}/enable", alice.first.account_id), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let again = alice.login(&e.server, "ios").await;
    assert_eq!(api.get("/v1/managed-storage", Some(&again.token)).await.status, StatusCode::OK);
    let r = e.admin_post(&format!("/admin/v1/accounts/{}/disable", uuid()), json!({})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // --- delete: the label must be repeated; the slot's folder is emptied, Hetzner deletes the
    // sub-account and the row goes (the same removal as an account deletion)
    let del = |label: &str| json!({ "confirm_label": label });
    let r = e
        .admin(reqwest::Method::DELETE, &format!("/admin/v1/slots/{slot1}"), Some(del("Friend")))
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "confirm_mismatch"));
    assert!(e.fake.calls().iter().all(|c| c.method != "DELETE"));
    let home1 = slot_home(&e, &slot1);
    std::fs::create_dir_all(home1.join("tdrive/x/y")).unwrap();
    std::fs::write(home1.join("tdrive/x/y/obj"), b"ciphertext").unwrap();
    std::fs::write(home1.join("top.bin"), b"ciphertext").unwrap();
    let r = e
        .admin(reqwest::Method::DELETE, &format!("/admin/v1/slots/{slot1}"), Some(del("Friend 2")))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body, json!({"deleted": true, "directory_left": null}));
    assert_eq!(dir_entries(&home1), Vec::<String>::new(), "the slot's folder is emptied");
    assert!(e.sshd.root.join("payload.bin").exists(), "nothing outside the slot's folder");
    let deletes: Vec<Call> = e.fake.calls().into_iter().filter(|c| c.method == "DELETE").collect();
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].path.starts_with(&format!("/storage_boxes/{BOX_ID}/subaccounts/")));
    assert_eq!(
        e.admin_get(&format!("/admin/v1/slots/{slot1}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(api.get("/v1/managed-storage", Some(&again.token)).await.code(), "not_managed");

    // --- deleting an account removes its slot too (data, sub-account, row)
    let ticket = reauth(&e.server, b, PW).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(b),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    wait_gone(&e, &slot2).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM managed_slots")
        .fetch_one(&e.server.state.db)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(e.fake.calls().iter().filter(|c| c.method == "DELETE").count(), 2);
}

/// `<sshd root>/<home>` of a slot the server created (`removal_in_home`).
fn slot_home(e: &Env, slot: &str) -> std::path::PathBuf {
    e.sshd.root.join(format!("tdrive-users/{slot}"))
}

/// Names in a directory, sorted (empty when it does not exist).
fn dir_entries(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|r| {
            r.filter_map(Result::ok).map(|d| d.file_name().to_string_lossy().into_owned()).collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Waits (up to 20 s) until the admin API no longer knows the slot.
async fn wait_gone(e: &Env, slot: &str) {
    for _ in 0..200 {
        let r = e.admin_get(&format!("/admin/v1/slots/{slot}")).await;
        if r.status == StatusCode::NOT_FOUND {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = e.admin_get(&format!("/admin/v1/slots/{slot}")).await;
    panic!("slot {slot} was not removed: {:?}\n{}", r.body, e.sshd.log());
}

/// Waits (up to 20 s) until the slot recorded at least `n` failed removal attempts; returns it.
async fn wait_attempts(e: &Env, slot: &str, n: i64) -> Value {
    for _ in 0..200 {
        let r = e.admin_get(&format!("/admin/v1/slots/{slot}")).await;
        if r.body["delete_attempts"].as_i64().unwrap_or(0) >= n {
            return r.body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("slot {slot} never reached {n} removal attempts");
}

async fn subaccount_of(e: &Env, slot: &str) -> u64 {
    let sub: i64 = sqlx::query_scalar("SELECT subaccount_id FROM managed_slots WHERE id = ?")
        .bind(&tdrive_server::crypto::parse_uuid(slot).unwrap()[..])
        .fetch_one(&e.server.state.db)
        .await
        .unwrap();
    u64::try_from(sub).unwrap()
}

async fn delete_account(e: &Env, user: &User) {
    let ticket = reauth(&e.server, &user.first.token, PW).await;
    let r = e
        .server
        .api()
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
}

/// Deleting an account removes its Tyron storage: the slot's folder is emptied over SFTP (symlinks
/// removed, not followed; a read-only sub-account is made writable first), the sub-account is
/// deleted at Hetzner, the row goes. Another account's slot is untouched; an adopted sub-account
/// loses only the deleted account's folder; a folder another sub-account lives in is refused.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn account_deletion_removes_tyron_storage() {
    let Some(e) = Box::pin(env()).await else { return };
    let api = e.server.api();
    let (slot_a, code_a) = e.create("Alice", GIB).await;
    let (slot_b, code_b) = e.create("Bob", GIB).await;
    let alice = User::signup(&e.server, "alice@example.org", PW).await;
    let bob = User::signup(&e.server, "bob@example.org", PW).await;
    for (code, user) in [(&code_a, &alice), (&code_b, &bob)] {
        let r =
            api.post("/v1/managed-storage/claim", claim_body(code), Some(&user.first.token)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    }
    let (home_a, home_b) = (slot_home(&e, &slot_a), slot_home(&e, &slot_b));
    let alice_dir = home_a.join(account_dir(&alice.first.account_id));
    std::fs::create_dir_all(alice_dir.join("objects/ab")).unwrap();
    std::fs::write(alice_dir.join("objects/ab/one"), vec![1u8; 4096]).unwrap();
    std::fs::write(alice_dir.join("objects/two"), b"x").unwrap();
    std::fs::create_dir_all(home_a.join(".ssh")).unwrap();
    std::fs::write(home_a.join(".ssh/authorized_keys"), "ssh-ed25519 AAAA device\n").unwrap();
    std::fs::write(home_a.join(".hidden"), b"x").unwrap();
    let bob_dir = home_b.join(account_dir(&bob.first.account_id));
    std::fs::create_dir_all(&bob_dir).unwrap();
    std::fs::write(bob_dir.join("obj"), b"bob's").unwrap();
    // a symlink into Bob's folder must be removed, never followed
    std::os::unix::fs::symlink(&home_b, home_a.join("link-to-bob")).unwrap();
    // over the hard limit: read-only at Hetzner, which would refuse the deletes
    sqlx::query("UPDATE managed_slots SET readonly = 1 WHERE id = ?")
        .bind(&tdrive_server::crypto::parse_uuid(&slot_a).unwrap()[..])
        .execute(&e.server.state.db)
        .await
        .unwrap();
    let sub_a = subaccount_of(&e, &slot_a).await;

    delete_account(&e, &alice).await;
    wait_gone(&e, &slot_a).await;
    assert_eq!(dir_entries(&home_a), Vec::<String>::new(), "Alice's folder is empty, .ssh too");
    assert_eq!(std::fs::read(bob_dir.join("obj")).unwrap(), b"bob's", "Bob's data untouched");
    let deletes: Vec<Call> = e.fake.calls().into_iter().filter(|c| c.method == "DELETE").collect();
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    assert_eq!(deletes[0].path, format!("/storage_boxes/{BOX_ID}/subaccounts/{sub_a}"));
    let toggles = e.fake.calls_to(&format!("/subaccounts/{sub_a}/actions/update_access_settings"));
    assert_eq!(toggles.len(), 1);
    assert_eq!(toggles[0].body["readonly"], false, "made writable before deleting");
    // Bob keeps his slot and it still works
    let r = e.admin_get(&format!("/admin/v1/slots/{slot_b}")).await;
    assert_eq!(
        (r.body["state"].clone(), r.body["account_email"].clone()),
        (json!("claimed"), json!("bob@example.org"))
    );
    let r = e.admin_post(&format!("/admin/v1/slots/{slot_b}/measure"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(api.get("/v1/managed-storage", Some(&bob.first.token)).await.status, StatusCode::OK);

    // --- an adopted sub-account: only the deleted account's folder goes
    e.fake.seed_sub(100, "sub1", "riso", false);
    let dave = User::signup(&e.server, "dave@example.org", PW).await;
    let r =
        e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &dave.first.account_id, true)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let adopted = r.body["slot"]["id"].as_str().unwrap().to_owned();
    let sub1 = e.sshd.root.join("sub1");
    let dave_dir = sub1.join(account_dir(&dave.first.account_id));
    std::fs::create_dir_all(dave_dir.join("objects")).unwrap();
    std::fs::write(dave_dir.join("objects/o"), b"x").unwrap();
    std::fs::create_dir_all(sub1.join("tdrive/v1")).unwrap();
    std::fs::write(sub1.join("tdrive/v1/legacy"), b"x").unwrap();
    std::fs::write(sub1.join("notes.txt"), b"not ours").unwrap();
    delete_account(&e, &dave).await;
    wait_gone(&e, &adopted).await;
    assert!(!dave_dir.exists(), "the account's folder is gone");
    assert_eq!(dir_entries(&sub1), ["notes.txt", "tdrive"]);
    assert_eq!(dir_entries(&sub1.join("tdrive")), ["v1"]);
    assert!(
        e.fake.calls().iter().any(|c| c.method == "DELETE" && c.path.ends_with("/subaccounts/100"))
    );

    // --- a folder another sub-account lives in: refused, nothing deleted (admin Delete)
    let (slot_c, _) = e.create("Shared", GIB).await;
    let home_c = slot_home(&e, &slot_c);
    std::fs::create_dir_all(&home_c).unwrap();
    std::fs::write(home_c.join("file"), b"x").unwrap();
    e.fake.seed_sub(200, &format!("tdrive-users/{slot_c}/inner"), "someone else", false);
    let sub_c = subaccount_of(&e, &slot_c).await;
    let r = e
        .admin(
            reqwest::Method::DELETE,
            &format!("/admin/v1/slots/{slot_c}"),
            Some(json!({"confirm_label": "Shared"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    assert_eq!(r.body["deleted"], false);
    assert_eq!(r.body["slot"]["state"], "delete_failed");
    let err = r.body["slot"]["last_error"].as_str().unwrap();
    assert!(err.contains("sub-account 200"), "{err}");
    assert!(home_c.join("file").exists());
    assert!(
        !e.fake
            .calls()
            .iter()
            .any(|c| c.method == "DELETE" && c.path.ends_with(&format!("/subaccounts/{sub_c}")))
    );
    // slots being removed are listed with their state; measuring them is refused
    let r = e.admin_post(&format!("/admin/v1/slots/{slot_c}/measure"), json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "slot_not_ready"));
}

/// A Hetzner failure after the data is deleted: retried with backoff (not before it is due), given
/// up after 7 days (`delete_failed`), restarted by the admin's Delete, and finished by the next
/// server process after a restart.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn removal_retries_gives_up_and_survives_restart() {
    let Some(e) = Box::pin(env()).await else { return };
    let api = e.server.api();
    let (slot, code) = e.create("Carol", GIB).await;
    let carol = User::signup(&e.server, "carol@example.org", PW).await;
    let r =
        api.post("/v1/managed-storage/claim", claim_body(&code), Some(&carol.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let home = slot_home(&e, &slot);
    let dir = home.join(account_dir(&carol.first.account_id));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("obj"), b"x").unwrap();
    let sub = subaccount_of(&e, &slot).await;
    let deletes = |e: &Env| e.fake.calls().iter().filter(|c| c.method == "DELETE").count();
    e.fake.0.lock().unwrap().fail_delete = 1000;

    delete_account(&e, &carol).await;
    let s = wait_attempts(&e, &slot, 1).await;
    assert_eq!(s["state"], "deleting", "{s:?}");
    assert!(s["account_id"].is_null() && s["account_email"].is_null());
    let err = s["last_error"].as_str().unwrap();
    assert!(err.contains("attempt 1") && err.contains("unavailable"), "{err}");
    assert!(s["data_deleted_at"].is_string() && s["delete_next_at"].is_string(), "{s:?}");
    assert_eq!(dir_entries(&home), Vec::<String>::new(), "data deleted before Hetzner failed");
    assert_eq!(deletes(&e), 1);
    let next_at = |e: &Env| {
        let db = e.server.state.db.clone();
        let id = tdrive_server::crypto::parse_uuid(&slot).unwrap();
        async move {
            sqlx::query_scalar::<_, Option<i64>>(
                "SELECT delete_next_at FROM managed_slots WHERE id = ?",
            )
            .bind(&id[..])
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };
    // (the test clock follows real time: allow one second of drift)
    let pause = next_at(&e).await.unwrap() - e.server.state.now();
    assert!((59..=60).contains(&pause), "first pause {pause}");

    // not due yet: nothing happens
    let m = e.managed();
    assert_eq!(tdrive_server::managed::run_due_removals(&e.server.state, m).await, 0);
    assert_eq!(deletes(&e), 1);
    // due: the second attempt fails too, the pause doubles; SSH is not needed again
    e.server.clock.advance(61);
    assert_eq!(tdrive_server::managed::run_due_removals(&e.server.state, m).await, 0);
    assert_eq!(deletes(&e), 2);
    let pause = next_at(&e).await.unwrap() - e.server.state.now();
    assert!((119..=120).contains(&pause), "second pause {pause}");
    let s = e.admin_get(&format!("/admin/v1/slots/{slot}")).await.body;
    assert_eq!(s["delete_attempts"], 2);

    // after 7 days of failures: delete_failed, no more attempts
    e.server.clock.advance(8 * 86_400);
    assert_eq!(tdrive_server::managed::run_due_removals(&e.server.state, m).await, 0);
    let s = e.admin_get(&format!("/admin/v1/slots/{slot}")).await.body;
    assert_eq!(s["state"], "delete_failed", "{s:?}");
    assert!(s["last_error"].as_str().unwrap().contains("giving up"), "{s:?}");
    assert!(s["delete_next_at"].is_null());
    let before = deletes(&e);
    e.server.clock.advance(86_400);
    assert_eq!(tdrive_server::managed::run_due_removals(&e.server.state, m).await, 0);
    assert_eq!(deletes(&e), before);

    // the admin's Delete starts a new round (Hetzner still failing) ...
    let r = e
        .admin(
            reqwest::Method::DELETE,
            &format!("/admin/v1/slots/{slot}"),
            Some(json!({"confirm_label": "Carol"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    assert_eq!(r.body["slot"]["state"], "deleting");
    assert!(deletes(&e) > before);
    // ... the server restarts in the middle, Hetzner recovers, the new process finishes it
    e.fake.0.lock().unwrap().fail_delete = 0;
    e.server.clock.advance(3600);
    let Env { server, sshd: _sshd, fake, _secrets: _keep, .. } = e;
    let server = server.restart().await;
    let mut left = 1;
    for _ in 0..200 {
        left = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM managed_slots")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(left, 0, "the restarted server finished the removal");
    assert!(!fake.0.lock().unwrap().subs.contains_key(&sub), "the sub-account is deleted");
}

fn adopt_body(sub: u64, account: &str, force: bool) -> Value {
    json!({"subaccount_id": sub, "account_id": account, "label": format!("Adopted {sub}"),
           "quota_bytes": 3 * GIB, "force": force})
}

/// The account's folder name the apps use: `tdrive/<account id as 32 lower-case hex>`.
fn account_dir(account_id: &str) -> String {
    format!("tdrive/{}", account_id.replace('-', ""))
}

/// Adopting sub-accounts that accounts connected before managed storage existed: the list
/// shows managed and unmanaged ones; adoption checks the account's folder (refuses without
/// `force`), refuses doubles, binds, measures, and the account then sees its quota.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn adopt_existing_subaccounts() {
    let Some(e) = Box::pin(env()).await else { return };
    let api = e.server.api();
    e.fake.seed_sub(100, "sub1", "riso", false);
    e.fake.seed_sub(101, "sub2", "", false);
    let (slot1, _) = e.create("Made here", GIB).await;

    // --- the list: Hetzner's sub-accounts, the one made by a slot names it
    let r = e.admin_get("/admin/v1/hetzner/subaccounts").await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let list = r.body["subaccounts"].as_array().unwrap().clone();
    assert_eq!(list.len(), 3, "{list:?}");
    let entry = |list: &[Value], sid: u64| {
        list.iter().find(|s| s["subaccount_id"] == sid).cloned().unwrap()
    };
    assert_eq!(entry(&list, 1)["managed_slot_id"], slot1.as_str());
    let riso = entry(&list, 100);
    assert!(riso["managed_slot_id"].is_null());
    assert_eq!(riso["username"], e.sshd.user.as_str());
    assert_eq!(riso["home_directory"], "sub1");
    assert_eq!(riso["description"], "riso");
    assert_eq!(riso["readonly"], false);
    // cached for a minute: a second read does not ask Hetzner again
    let lists = e
        .fake
        .calls()
        .iter()
        .filter(|c| c.method == "GET" && c.path.ends_with("/subaccounts"))
        .count();
    e.admin_get("/admin/v1/hetzner/subaccounts").await;
    assert_eq!(
        e.fake
            .calls()
            .iter()
            .filter(|c| c.method == "GET" && c.path.ends_with("/subaccounts"))
            .count(),
        lists
    );

    let alice = User::signup(&e.server, "alice@example.org", PW).await;
    let bob = User::signup(&e.server, "bob@example.org", PW).await;
    let a_id = alice.first.account_id.clone();
    let b_id = bob.first.account_id.clone();
    let slot_count = |e: &Env| {
        let db = e.server.state.db.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM managed_slots")
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };

    // --- validation
    for bad in [
        json!({"subaccount_id": 100, "account_id": a_id, "label": "", "quota_bytes": GIB}),
        json!({"subaccount_id": 100, "account_id": a_id, "label": "x", "quota_bytes": 1000}),
        json!({"subaccount_id": 100, "account_id": "nope", "label": "x", "quota_bytes": GIB}),
    ] {
        let r = e.admin_post("/admin/v1/slots/adopt", bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{:?}", r.body);
    }
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &uuid(), false)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "account_not_found"));
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(999, &a_id, false)).await;
    assert_eq!((r.status, r.code()), (StatusCode::NOT_FOUND, "subaccount_not_found"));
    assert_eq!(slot_count(&e).await, 1);

    // --- the account's folder is missing: refused (the row rolled back, no key installed)
    let resets_before = e.fake.calls_to("/actions/reset_subaccount_password").len();
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &a_id, false)).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "account_folder_missing"),
        "{:?}",
        r.body
    );
    assert_eq!(r.body["account_dir"], account_dir(&a_id));
    assert_eq!(
        (r.body["account_dir_found"].clone(), r.body["legacy_dir_found"].clone()),
        (json!(false), json!(false))
    );
    assert_eq!(slot_count(&e).await, 1, "rolled back");
    assert_eq!(
        e.fake.calls_to("/actions/reset_subaccount_password").len(),
        resets_before + 1,
        "the password was reset before the check"
    );
    let keys = std::fs::read_to_string(e.sshd.root.join(".ssh/authorized_keys")).unwrap();
    assert_eq!(keys.matches("tdrive-managed").count(), 1, "only the created slot's key: {keys}");
    // only the legacy folder: still refused
    std::fs::create_dir_all(e.sshd.root.join("tdrive/v1")).unwrap();
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &a_id, false)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "account_folder_missing"));
    assert_eq!(r.body["legacy_dir_found"], true);
    assert_eq!(slot_count(&e).await, 1);

    // --- with the folder: bound, measured, quota visible to the account
    std::fs::create_dir_all(e.sshd.root.join(account_dir(&a_id))).unwrap();
    std::fs::write(e.sshd.root.join(account_dir(&a_id)).join("blob"), vec![1u8; 2 << 20]).unwrap();
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &a_id, false)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}\n{}", r.body, e.sshd.log());
    let slot = r.body["slot"].clone();
    let adopted = slot["id"].as_str().unwrap().to_owned();
    assert_eq!(slot["state"], "claimed");
    assert_eq!(slot["account_id"], a_id.as_str());
    assert_eq!(slot["account_email"], "alice@example.org");
    assert_eq!(slot["home_directory"], "sub1");
    assert_eq!(slot["username"], e.sshd.user.as_str());
    assert_eq!(slot["label"], "Adopted 100");
    assert_eq!(slot["quota_bytes"], 3 * GIB);
    assert!(slot["claimed_at"].is_string() && slot["invite_expires_at"].is_null());
    assert!(slot["used_bytes"].as_i64().unwrap() >= 2 << 20, "measured right away: {slot:?}");
    assert!(slot["last_error"].is_null(), "{slot:?}");
    let keys = std::fs::read_to_string(e.sshd.root.join(".ssh/authorized_keys")).unwrap();
    assert!(keys.contains(&format!("tdrive-managed {adopted}")), "{keys}");
    let (pw, fp): (Option<Vec<u8>>, Option<String>) =
        sqlx::query_as("SELECT password_ct, host_key_fingerprint FROM managed_slots WHERE id = ?")
            .bind(&tdrive_server::crypto::parse_uuid(&adopted).unwrap()[..])
            .fetch_one(&e.server.state.db)
            .await
            .unwrap();
    assert!(pw.is_none(), "the reset password is never stored");
    assert_eq!(fp.as_deref(), Some(e.sshd.host_fingerprint.as_str()));
    let r = api.get("/v1/managed-storage", Some(&alice.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["slot_id"], adopted.as_str());
    assert_eq!(r.body["quota_bytes"], 3 * GIB);
    assert!(r.body["used_bytes"].as_i64().unwrap() >= 2 << 20);
    let r = e.admin_get("/admin/v1/accounts").await;
    let acc = r.body["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["email"] == "alice@example.org")
        .cloned()
        .unwrap();
    assert_eq!(
        (acc["storage"].clone(), acc["slot_id"].clone()),
        (json!("managed"), json!(adopted))
    );

    // --- doubles are refused
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(100, &b_id, true)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "already_managed_subaccount"));
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(1, &b_id, true)).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::CONFLICT, "already_managed_subaccount"),
        "a slot's own"
    );
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(101, &a_id, true)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "already_managed"));
    assert_eq!(slot_count(&e).await, 2);

    // --- force binds without the folder
    let r = e.admin_post("/admin/v1/slots/adopt", adopt_body(101, &b_id, true)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["slot"]["account_email"], "bob@example.org");
    assert_eq!(api.get("/v1/managed-storage", Some(&bob.first.token)).await.status, StatusCode::OK);

    // --- the list now names both slots (the cache was dropped by the adoption)
    let r = e.admin_get("/admin/v1/hetzner/subaccounts").await;
    let list = r.body["subaccounts"].as_array().unwrap().clone();
    assert_eq!(entry(&list, 100)["managed_slot_id"], adopted.as_str());
    assert!(entry(&list, 101)["managed_slot_id"].is_string());
}

/// A failing Hetzner call leaves the slot in `error` with `last_error`; `retry` finishes it
/// without creating a second sub-account.
#[tokio::test]
async fn hetzner_failure_sets_error_and_retry_recovers() {
    let Some(e) = Box::pin(env()).await else { return };
    e.fake.0.lock().unwrap().fail_create = Some((422, "invalid_input"));
    let r = e.admin_post("/admin/v1/slots", json!({"label": "Flaky", "quota_bytes": GIB})).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_GATEWAY, "hetzner_failed"), "{:?}", r.body);
    assert_eq!(r.body["hetzner_code"], "invalid_input");
    let failed_id = r.body["slot_id"].as_str().expect("failed create names its slot").to_owned();
    let r = e.admin_get("/admin/v1/slots").await;
    let slot = &r.body["slots"][0];
    assert_eq!(slot["id"], failed_id.as_str());
    assert_eq!(slot["state"], "error");
    assert!(slot["last_error"].as_str().unwrap().contains("invalid_input"), "{slot:?}");
    let id = slot["id"].as_str().unwrap().to_owned();
    // only slots in error can be retried; measuring an errored slot is refused
    let r = e.admin_post(&format!("/admin/v1/slots/{id}/measure"), json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "slot_not_ready"));
    let r = e.admin_post(&format!("/admin/v1/slots/{id}/retry"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["slot"]["state"], "ready");
    assert!(r.body["slot"]["last_error"].is_null());
    assert!(r.body["invite_code"].is_string());
    let r = e.admin_post(&format!("/admin/v1/slots/{id}/retry"), json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "slot_not_in_error"));
    // `provisioning` that is still moving is busy; one that stood still for minutes was
    // interrupted (for example a panel whose request was cut) and can be retried
    let raw_id: Vec<u8> = sqlx::query_scalar("SELECT id FROM managed_slots")
        .fetch_one(&e.server.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE managed_slots SET state = 'provisioning', updated_at = ? WHERE id = ?")
        .bind(e.server.state.now())
        .bind(&raw_id)
        .execute(&e.server.state.db)
        .await
        .unwrap();
    let r = e.admin_post(&format!("/admin/v1/slots/{id}/retry"), json!({})).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "slot_not_in_error"));
    sqlx::query("UPDATE managed_slots SET updated_at = ? WHERE id = ?")
        .bind(e.server.state.now() - 3600)
        .bind(&raw_id)
        .execute(&e.server.state.db)
        .await
        .unwrap();
    let r = e.admin_post(&format!("/admin/v1/slots/{id}/retry"), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["slot"]["state"], "ready");
    let code = r.body["invite_code"].as_str().unwrap().to_owned();
    // a second retry after a failed create does not create twice
    let creates = e
        .fake
        .calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path.ends_with("/subaccounts"))
        .count();
    assert_eq!(creates, 2, "one refused, one created");
    let user = User::signup(&e.server, "carol@example.org", PW).await;
    let r = e
        .server
        .api()
        .post("/v1/managed-storage/claim", claim_body(&code), Some(&user.first.token))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // the overview still answers after the failures
    let r = e.admin_get("/admin/v1/overview").await;
    assert_eq!(r.status, StatusCode::OK);
}

/// With managed storage off: `/v1` answers 503, meta says false, the admin API still lists
/// accounts but refuses slot work.
#[tokio::test]
async fn disabled_managed_storage_and_admin_only() {
    let secrets = tempfile::tempdir().unwrap();
    let token = tdrive_server::managed::admin::init_token(&secrets.path().join("admin.token"))
        .unwrap()
        .to_string();
    let path = secrets.path().join("admin.token");
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.admin.enabled = true;
        c.admin.token_file = path;
    })
    .await;
    let api = server.api();
    assert_eq!(api.get("/v1/meta", None).await.body["managed_storage"], false);
    let user = User::signup(&server, "dave@example.org", PW).await;
    let t = &user.first.token;
    for (method, path) in [
        (reqwest::Method::POST, "/v1/managed-storage/claim"),
        (reqwest::Method::POST, "/v1/managed-storage/claim/complete"),
        (reqwest::Method::GET, "/v1/managed-storage"),
    ] {
        let body = (method == reqwest::Method::POST).then(|| claim_body("TDM-0000-0000-0000"));
        let r = api.send(method, path, body, Some(t)).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::SERVICE_UNAVAILABLE, "managed_storage_disabled"),
            "{path}"
        );
    }
    let admin = Api {
        http: reqwest::Client::new(),
        base: format!("http://{}", server.admin_addr.unwrap()),
    };
    let r = admin.send(reqwest::Method::GET, "/admin/v1/overview", None, Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["managed_storage_enabled"], false);
    assert!(r.body["box"].is_null());
    let r = admin.send(reqwest::Method::GET, "/admin/v1/accounts", None, Some(&token)).await;
    let list = r.body["accounts"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["storage"], "none");
    assert!(list[0]["slot_id"].is_null());
    let r = admin
        .send(
            reqwest::Method::POST,
            "/admin/v1/slots",
            Some(json!({"label": "x", "quota_bytes": GIB})),
            Some(&token),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::SERVICE_UNAVAILABLE, "managed_storage_disabled"));
    let r = admin.send(reqwest::Method::GET, "/admin/v1/nothing", None, Some(&token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // the admin API is not on the public listener
    assert_eq!(api.get("/admin/v1/overview", None).await.status, StatusCode::NOT_FOUND);
    // a second init-token never overwrites
    assert!(
        tdrive_server::managed::admin::init_token(&secrets.path().join("admin.token")).is_err()
    );
}

/// The admin listener must be loopback unless explicitly overridden; a missing token file
/// stops the start.
#[tokio::test]
async fn admin_listener_refuses_non_loopback_and_needs_a_token() {
    let mut config = Config::default();
    config.server.public_url = Some("http://localhost:8080".into());
    config.admin.enabled = true;
    config.validate().unwrap();
    config.admin.listen = "0.0.0.0:8093".parse().unwrap();
    let err = config.validate().unwrap_err().to_string();
    assert!(err.contains("not a loopback address"), "{err}");
    config.admin.allow_non_loopback = true;
    config.validate().unwrap();

    let missing = tempfile::tempdir().unwrap();
    let file = missing.path().join("absent.token");
    let err = tdrive_server::managed::admin::Admin::load(&file).unwrap_err().to_string();
    assert!(err.contains("init-token"), "{err}");
    std::fs::write(&file, "short\n").unwrap();
    assert!(tdrive_server::managed::admin::Admin::load(&file).is_err(), "too short");
}

/// Album access (shared folders and albums) on Tyron storage: a set-up the server did not finish
/// because it was restarted, and one that is being removed, both come to an end.
#[tokio::test]
#[allow(clippy::many_single_char_names)]
async fn an_interrupted_album_set_up_is_taken_over_once() {
    use tdrive_server::spaces::managed::{STALE_AFTER, run_due};
    let made = Box::pin(env_with(|c| {
        c.shares.enabled = true;
        c.shares.public_url = Some("http://localhost:8723".into());
        c.shares.storage_allow_loopback = true;
    }));
    let Some(e) = made.await else { return };
    let api = e.server.api();
    let (slot, code) = e.create("Dana", GIB).await;
    let dana = User::signup(&e.server, "dana@example.org", PW).await;
    let token = dana.first.token.clone();
    let r = api.post("/v1/managed-storage/claim", claim_body(&code), Some(&token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let account = tdrive_server::crypto::parse_uuid(&dana.first.account_id).unwrap();
    let slot_id = tdrive_server::crypto::parse_uuid(&slot).unwrap();
    let dir = format!("{}/spaces", account_dir(&dana.first.account_id));
    std::fs::create_dir_all(slot_home(&e, &slot).join(&dir).join("inbox")).unwrap();
    let creates = |f: &Fake| {
        f.calls().iter().filter(|c| c.method == "POST" && c.path.ends_with("/subaccounts")).count()
    };
    let before = creates(&e.fake);
    let status = |api: Api, token: String| async move {
        api.get("/v1/spaces/box-key", Some(&token)).await.body["managed"].clone()
    };

    // As a server that was stopped right after the start leaves it.
    let put = |state: &'static str, age: i64| {
        let (db, now) = (e.server.state.db.clone(), e.server.state.now());
        let dir = dir.clone();
        async move {
            sqlx::query(
                "INSERT OR REPLACE INTO space_subaccounts \
                 (account_id, slot_id, spaces_dir, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&account[..])
            .bind(&slot_id[..])
            .bind(dir)
            .bind(state)
            .bind(now - age)
            .bind(now - age)
            .execute(&db)
            .await
            .unwrap();
        }
    };
    let m = e.server.state.managed.clone().unwrap();
    put("provisioning", STALE_AFTER - 60).await;
    assert_eq!(run_due(&e.server.state, &m).await, 0, "somebody may still work on it");
    assert_eq!(status(e.server.api(), token.clone()).await, "provisioning");
    assert_eq!(creates(&e.fake), before);
    // Old enough: taken over, by one of two rounds at once.
    e.server.clock.advance(61);
    let (a, b) = tokio::join!(run_due(&e.server.state, &m), run_due(&e.server.state, &m));
    assert_eq!(a + b, 1);
    assert_eq!(status(e.server.api(), token.clone()).await, "ready");
    assert_eq!(creates(&e.fake), before + 2, "one read and one write sub-account");
    assert_eq!(run_due(&e.server.state, &m).await, 0);

    // Being removed while Hetzner fails: tried again until it is gone; then a new start works.
    sqlx::query("UPDATE space_subaccounts SET state = 'deleting'")
        .execute(&e.server.state.db)
        .await
        .unwrap();
    e.fake.0.lock().unwrap().fail_delete = 1;
    run_due(&e.server.state, &m).await;
    assert_eq!(status(e.server.api(), token.clone()).await, "deleting");
    run_due(&e.server.state, &m).await;
    assert_eq!(api.get("/v1/spaces/box-key", Some(&token)).await.status, StatusCode::NOT_FOUND);
    let body = json!({"spaces_dir": dir});
    let r = api.post("/v1/spaces/box-key/managed", body, Some(&token)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{:?}", r.body);
    let mut state = Value::Null;
    for _ in 0..200 {
        state = status(e.server.api(), token.clone()).await;
        if state == "ready" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(state, "ready");
}
