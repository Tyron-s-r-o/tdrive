// SPDX-License-Identifier: Apache-2.0
//! A malicious server: the real server behind a transport that rewrites chosen responses. The
//! client must refuse every forgery with a typed protocol violation and keep no state from it.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use common::*;
use serde_json::Value;
use tcore_api::transport::{
    HttpRequest, HttpResponse, HttpTransport, Method, ReqwestTransport, ResponseBody,
};
use tcore_api::ws::TungsteniteConnector;
use tcore_api::{ApiClient, ApiError, MemorySessionStore, NewOp, OpId, Platform, Violation};

type Rewrite = Box<dyn Fn(&mut Value) + Send + Sync>;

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
        let path = request
            .url
            .split("/v1")
            .nth(1)
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default()
            .to_owned();
        let mut response = self.inner.send(request).await?;
        let matches = |rules: &Rules| {
            rules.0.lock().unwrap().iter().any(|(m, p, _)| *m == method && *p == path)
        };
        if !matches(&self.rules) {
            return Ok(response);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.body.next_chunk().await? {
            body.extend_from_slice(&chunk);
        }
        let mut json: Value = serde_json::from_slice(&body).unwrap();
        if (200..300).contains(&response.status) {
            let rules = self.rules.0.lock().unwrap();
            if let Some((_, _, rewrite)) = rules.iter().find(|(m, p, _)| *m == method && *p == path)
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
    path: &'static str,
    f: impl Fn(&mut Value) + Send + Sync + 'static,
) {
    let mut r = rules.0.lock().unwrap();
    r.clear();
    r.push((method, path, Box::new(f)));
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_key_material_at_login_is_refused() {
    let server = TestServer::start().await;
    let email = email();
    signup(&server, &client(&server.url()), &email, "pw").await;
    let (c, rules) = tampered(&server.url());
    let (pw, dev, t) = (password("pw"), device(Platform::Ios), tok());
    let login = || c.login(&email, &pw, &dev, &t);

    rule(&rules, Method::Post, "/auth/login/finish", |v| {
        v["key_bundle"]["public_key"] = Value::String("A".repeat(43));
    });
    assert_eq!(
        login().await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::KeyBundle(
            "public key does not match the master key"
        ))
    );
    rule(&rules, Method::Post, "/auth/login/finish", |v| {
        v["key_bundle"]["wrapped_master_key"] =
            v["key_bundle"]["recovery_wrapped_master_key"].clone();
    });
    assert_eq!(
        login().await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::KeyBundle("wrapped master key does not open"))
    );
    rule(&rules, Method::Post, "/auth/login/finish", |v| {
        v["session"]["token"] = Value::String("tds1_short".into());
    });
    assert_eq!(
        login().await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::InvalidField("session.token"))
    );
    rule(&rules, Method::Post, "/auth/login/start", |v| v["opaque_suite"] = Value::from(2));
    assert_eq!(login().await.unwrap_err(), ApiError::UnsupportedServer("OPAQUE suite"));
    rule(&rules, Method::Post, "/auth/login/start", |v| v["ke2"] = Value::String("AAAA".into()));
    assert_eq!(
        login().await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::InvalidField("ke2"))
    );
    assert_eq!(c.session().unwrap(), None, "nothing from a forged answer was stored");

    rules.0.lock().unwrap().clear();
    login().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn withheld_reordered_and_rolled_back_ops_are_detected() {
    let server = TestServer::start().await;
    let email = email();
    let honest = client(&server.url());
    signup(&server, &honest, &email, "pw").await;
    let ops: Vec<NewOp> =
        (0..5u8).map(|i| NewOp { client_op_id: OpId([i + 1; 16]), payload: vec![i; 40] }).collect();
    honest.submit_ops(&ops, None, &tok()).await.unwrap();

    let (c, rules) = tampered(&server.url());
    c.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();

    rule(&rules, Method::Get, "/ops", |v| {
        v["ops"].as_array_mut().unwrap().remove(2);
    });
    assert_eq!(
        c.fetch_ops(0, 100, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::LogGap { expected: 3, found: 4 })
    );
    rule(&rules, Method::Get, "/ops", |v| v["ops"].as_array_mut().unwrap().swap(0, 1));
    assert!(matches!(
        c.fetch_ops(0, 100, &tok()).await,
        Err(ApiError::ProtocolViolation(Violation::LogGap { .. }))
    ));
    rule(&rules, Method::Get, "/ops", |v| {
        v["ops"].as_array_mut().unwrap().truncate(3);
    });
    assert_eq!(
        c.fetch_ops(0, 100, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::InconsistentPage(
            "page ends below head without has_more"
        ))
    );
    rule(&rules, Method::Get, "/ops", |v| v["ops"][1]["payload"] = Value::String("!!".into()));
    assert_eq!(
        c.fetch_ops(0, 100, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::InvalidField("ops.payload"))
    );

    rules.0.lock().unwrap().clear();
    let page = c.fetch_ops(0, 100, &tok()).await.unwrap();
    assert_eq!(page.ops.len(), 5);
    // Having seen head 5, a server that now claims 2 is rolling back.
    rule(&rules, Method::Get, "/ops/head", |v| v["head"] = Value::from(2));
    assert_eq!(
        c.op_log_position(&tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::HeadRegressed { known: 5, served: 2 })
    );
    rule(&rules, Method::Get, "/ops", |v| v["head"] = Value::from(3));
    assert_eq!(
        c.fetch_ops(4, 10, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::HeadRegressed { known: 4, served: 3 })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_submit_answers_are_detected() {
    let server = TestServer::start().await;
    let (c, rules) = tampered(&server.url());
    signup(&server, &c, &email(), "pw").await;
    let ops: Vec<NewOp> =
        (0..3u8).map(|i| NewOp { client_op_id: OpId([i + 9; 16]), payload: vec![i; 8] }).collect();
    rule(&rules, Method::Post, "/ops", |v| v["results"].as_array_mut().unwrap().swap(0, 2));
    assert_eq!(
        c.submit_ops(&ops, None, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::SubmitMismatch("results not in submission order"))
    );
    rule(&rules, Method::Post, "/ops", |v| v["results"][1]["seq"] = Value::from(500));
    assert_eq!(
        c.submit_ops(&ops, None, &tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::SubmitMismatch("seq out of range or repeated"))
    );
    rules.0.lock().unwrap().clear();
    let outcome = c.submit_ops(&ops, None, &tok()).await.unwrap();
    assert!(
        outcome.acks.iter().all(|a| a.duplicate),
        "the forged runs were stored; the retry finds them"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_connection_rollback_is_detected() {
    let server = TestServer::start().await;
    let (c, rules) = tampered(&server.url());
    signup(&server, &c, &email(), "pw").await;
    c.put_storage_connection(0, b"one", &tok()).await.unwrap();
    c.put_storage_connection(1, b"two", &tok()).await.unwrap();
    c.storage_connection(&tok()).await.unwrap();
    rule(&rules, Method::Get, "/storage-connection", |v| v["version"] = Value::from(1));
    assert_eq!(
        c.storage_connection(&tok()).await.unwrap_err(),
        ApiError::ProtocolViolation(Violation::VersionRegressed { known: 2, served: 1 })
    );
}
