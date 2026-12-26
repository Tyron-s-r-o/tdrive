// SPDX-License-Identifier: Apache-2.0
//! A hostile or broken server, simulated with scripted transports: every error mapping,
//! oversized / truncated / mistyped bodies, absurd cursors, retry and timeout rules, and hostile
//! WebSocket frames. The client must answer each with a typed error, bounded memory and no
//! panic.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tcore_api::transport::{HttpRequest, HttpResponse, HttpTransport, Method, ResponseBody};
use tcore_api::ws::{WsConnector, WsMessage, WsRequest, WsStream};
use tcore_api::{
    AccountEvent, AccountId, ApiClient, ApiError, CancelToken, ClientConfig, ClientIdentity,
    DeviceId, FeedEnd, FeedEvent, FeedOptions, MemorySessionStore, NewOp, OpId, Platform,
    ServerUrl, SessionStore, SessionToken, StoredSession, Violation,
};

// ---------------------------------------------------------------------------------------------
// scripted HTTP

#[derive(Clone)]
enum Body {
    Chunks(Vec<Bytes>),
    /// Never ends; counts the bytes handed out.
    Endless(Arc<AtomicUsize>),
    /// Never yields.
    Hang,
}

#[derive(Clone)]
struct Reply {
    status: u16,
    content_type: Option<&'static str>,
    retry_after: Option<&'static str>,
    content_length: Option<u64>,
    body: Body,
}

#[allow(clippy::unnecessary_wraps)] // used as a transport answer
fn json(status: u16, body: &str) -> Result<Reply, ApiError> {
    Ok(Reply {
        status,
        content_type: Some(if status < 300 {
            "application/json"
        } else {
            "application/problem+json"
        }),
        retry_after: None,
        content_length: Some(body.len() as u64),
        body: Body::Chunks(vec![Bytes::from(body.to_owned())]),
    })
}

#[allow(clippy::unnecessary_wraps)] // used as a transport answer
fn raw(status: u16, content_type: Option<&'static str>, body: &str) -> Result<Reply, ApiError> {
    Ok(Reply {
        status,
        content_type,
        retry_after: None,
        content_length: None,
        body: Body::Chunks(vec![Bytes::from(body.to_owned())]),
    })
}

type Responder = Box<dyn Fn(&HttpRequest, usize) -> Result<Reply, ApiError> + Send + Sync>;

struct MockHttp {
    responder: Responder,
    calls: Mutex<Vec<(Method, String)>>,
    /// `TDrive-Session-Expires` on every answer.
    expires: Option<&'static str>,
}

impl std::fmt::Debug for MockHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MockHttp")
    }
}

struct MockBody(Body, usize);

#[async_trait]
impl ResponseBody for MockBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        match &mut self.0 {
            Body::Chunks(chunks) => Ok(if self.1 < chunks.len() {
                self.1 += 1;
                Some(chunks[self.1 - 1].clone())
            } else {
                None
            }),
            Body::Endless(pulled) => {
                pulled.fetch_add(16 * 1024, Ordering::SeqCst);
                Ok(Some(Bytes::from(vec![b'['; 16 * 1024])))
            }
            Body::Hang => std::future::pending().await,
        }
    }
}

#[async_trait]
impl HttpTransport for MockHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let index = {
            let mut calls = self.calls.lock().unwrap();
            calls.push((request.method, request.url.clone()));
            calls.len() - 1
        };
        let reply = (self.responder)(&request, index)?;
        Ok(HttpResponse {
            status: reply.status,
            content_type: reply.content_type.map(str::to_owned),
            content_length: reply.content_length,
            retry_after: reply.retry_after.map(str::to_owned),
            session_expires: self.expires.map(str::to_owned),
            body: Box::new(MockBody(reply.body, 0)),
        })
    }
}

impl MockHttp {
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

// ---------------------------------------------------------------------------------------------
// scripted WebSocket

#[derive(Clone)]
enum Step {
    Msg(WsMessage),
    Text(String),
    /// The connection drops.
    End,
}

#[derive(Default)]
struct MockWs {
    connections: Mutex<VecDeque<Result<Vec<Step>, ApiError>>>,
    sent: Arc<Mutex<Vec<String>>>,
}

impl std::fmt::Debug for MockWs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MockWs")
    }
}

struct MockStream {
    steps: VecDeque<Step>,
    sent: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl WsStream for MockStream {
    async fn send_text(&mut self, text: String) -> Result<(), ApiError> {
        self.sent.lock().unwrap().push(text);
        Ok(())
    }

    async fn send_ping(&mut self) -> Result<(), ApiError> {
        self.sent.lock().unwrap().push("<ping>".to_owned());
        Ok(())
    }

    async fn recv(&mut self) -> Option<Result<WsMessage, ApiError>> {
        match self.steps.pop_front() {
            Some(Step::Msg(m)) => Some(Ok(m)),
            Some(Step::Text(t)) => Some(Ok(WsMessage::Text(t))),
            Some(Step::End) => None,
            None => std::future::pending().await,
        }
    }

    async fn close(&mut self, _code: u16) {}
}

#[async_trait]
impl WsConnector for MockWs {
    async fn connect(
        &self,
        _request: WsRequest,
        _timeout: Duration,
    ) -> Result<Box<dyn WsStream>, ApiError> {
        match self.connections.lock().unwrap().pop_front() {
            Some(Ok(steps)) => {
                Ok(Box::new(MockStream { steps: steps.into(), sent: self.sent.clone() }))
            }
            Some(Err(e)) => Err(e),
            None => Err(ApiError::ServerUnavailable { retry_after: None }),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// fixtures

const ACCOUNT: AccountId = AccountId([0x11; 16]);
const DEVICE: DeviceId = DeviceId([0x22; 16]);

fn config() -> ClientConfig {
    let mut c = ClientConfig::new(
        ServerUrl::parse("http://127.0.0.1:9").unwrap(),
        ClientIdentity::new(Platform::Ios, "1.0.0").unwrap(),
    );
    c.request_timeout = Duration::from_millis(400);
    c.retry.backoff = tcore_api::Backoff::new(
        Duration::from_millis(5),
        Duration::from_millis(10),
        Duration::ZERO,
    );
    c
}

fn session_store() -> Arc<MemorySessionStore> {
    let store = Arc::new(MemorySessionStore::new());
    store
        .save(&StoredSession {
            account_id: ACCOUNT,
            device_id: DEVICE,
            token: SessionToken::parse(format!("tds1_{}", "Q".repeat(43))).unwrap(),
            expires_at: 0,
        })
        .unwrap();
    store
}

fn mock(
    responder: impl Fn(&HttpRequest, usize) -> Result<Reply, ApiError> + Send + Sync + 'static,
) -> (ApiClient, Arc<MockHttp>, Arc<MockWs>) {
    let http = Arc::new(MockHttp {
        responder: Box::new(responder),
        calls: Mutex::default(),
        expires: None,
    });
    let ws = Arc::new(MockWs::default());
    (ApiClient::with_transports(config(), session_store(), http.clone(), ws.clone()), http, ws)
}

fn tok() -> CancelToken {
    CancelToken::new()
}

fn uuid(b: u8) -> String {
    OpId([b; 16]).to_string()
}

fn op_json(seq: i64) -> String {
    format!(
        r#"{{"seq":{seq},"device_id":"{}","client_op_id":"{}","payload":"AAEC","received_at":1}}"#,
        uuid(0x22),
        uuid(u8::try_from(seq % 250).unwrap())
    )
}

fn page(ops: &[i64], head: i64, has_more: bool) -> String {
    let ops: Vec<String> = ops.iter().map(|s| op_json(*s)).collect();
    format!(
        r#"{{"ops":[{}],"head":{head},"compacted_through":0,"has_more":{has_more}}}"#,
        ops.join(",")
    )
}

fn violation(v: Violation) -> ApiError {
    ApiError::ProtocolViolation(v)
}

// ---------------------------------------------------------------------------------------------
// HTTP mapping

#[tokio::test]
async fn statuses_and_codes_map_end_to_end() {
    let cases: Vec<(Result<Reply, ApiError>, ApiError)> = vec![
        (json(401, r#"{"code":"unauthorized","status":401}"#), ApiError::SessionExpired),
        (json(403, r#"{"code":"account_disabled"}"#), ApiError::AccountDisabled),
        (json(404, r#"{"code":"not_found"}"#), ApiError::NotFound),
        (json(426, r#"{"code":"client_too_old"}"#), ApiError::ClientTooOld),
        (
            json(409, r#"{"code":"version_conflict","version":7}"#),
            ApiError::VersionConflict { current: Some(7) },
        ),
        (json(409, r#"{"code":"head_mismatch"}"#), violation(Violation::InvalidField("head"))),
        (
            json(418, r#"{"code":"i'm a teapot"}"#),
            ApiError::UnknownServerError {
                status: 418,
                code: tcore_api::ServerCode::sanitize("x x"),
            },
        ),
        (
            json(400, r#"{"code":"brand_new_code"}"#),
            ApiError::UnknownServerError {
                status: 400,
                code: tcore_api::ServerCode::sanitize("brand_new_code"),
            },
        ),
        (
            raw(502, Some("text/html"), "<html>bad gateway</html>"),
            ApiError::ServerUnavailable { retry_after: None },
        ),
        (raw(404, Some("text/plain"), "not here"), violation(Violation::UnexpectedStatus(404))),
        (raw(302, None, ""), violation(Violation::UnexpectedStatus(302))),
        (raw(101, None, ""), violation(Violation::UnexpectedStatus(101))),
        (json(507, r#"{"code":"quota_exceeded"}"#), ApiError::QuotaExceeded),
        (raw(413, Some("text/html"), "too big"), ApiError::PayloadTooLarge),
        (json(500, "{not json"), ApiError::ServerInternal),
        (Err(ApiError::Offline), ApiError::Offline),
        (Err(ApiError::Tls), ApiError::Tls),
    ];
    for (reply, expected) in cases {
        let (client, _, _) = mock(move |_, _| reply.clone());
        assert_eq!(client.account(&tok()).await.unwrap_err(), expected);
    }
    let (client, _, _) = mock(|_, _| {
        let mut r = raw(429, Some("text/plain"), "slow down")?;
        r.retry_after = Some("42");
        Ok(r)
    });
    assert_eq!(
        client.account(&tok()).await.unwrap_err(),
        ApiError::RateLimited { retry_after: Duration::from_secs(42) }
    );
}

#[tokio::test]
async fn oversized_bodies_are_refused_with_bounded_memory() {
    // Declared too large: refused before reading.
    let pulled = Arc::new(AtomicUsize::new(0));
    let p = pulled.clone();
    let (client, _, _) = mock(move |_, _| {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: Some(10 << 30),
            body: Body::Endless(p.clone()),
        })
    });
    assert_eq!(
        client.account(&tok()).await.unwrap_err(),
        violation(Violation::BodyTooLarge { limit: 1 << 20 })
    );
    assert_eq!(pulled.load(Ordering::SeqCst), 0);
    // Endless chunked body: reading stops right after the limit.
    let pulled = Arc::new(AtomicUsize::new(0));
    let p = pulled.clone();
    let (client, _, _) = mock(move |_, _| {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: None,
            body: Body::Endless(p.clone()),
        })
    });
    assert_eq!(
        client.account(&tok()).await.unwrap_err(),
        violation(Violation::BodyTooLarge { limit: 1 << 20 })
    );
    assert!(pulled.load(Ordering::SeqCst) <= (1 << 20) + 16 * 1024);
    // An endless error body still maps by status, after at most 64 KiB.
    let pulled = Arc::new(AtomicUsize::new(0));
    let p = pulled.clone();
    let (client, _, _) = mock(move |_, _| {
        Ok(Reply {
            status: 503,
            content_type: Some("application/problem+json"),
            retry_after: Some("1"),
            content_length: None,
            body: Body::Endless(p.clone()),
        })
    });
    assert_eq!(
        client.account(&tok()).await.unwrap_err(),
        ApiError::ServerUnavailable { retry_after: Some(Duration::from_secs(1)) }
    );
    assert!(
        pulled.load(Ordering::SeqCst) <= 3 * (64 * 1024 + 16 * 1024),
        "three attempts, each bounded"
    );
}

#[tokio::test]
async fn wrong_content_types_and_broken_json() {
    let account = r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"devices":1}}"#;
    let ok =
        |ct: Option<&'static str>, body: &'static str| move |_: &HttpRequest, _| raw(200, ct, body);
    let (c, _, _) = mock(ok(Some("text/html"), account));
    assert_eq!(c.account(&tok()).await.unwrap_err(), violation(Violation::ContentType));
    let (c, _, _) = mock(ok(None, account));
    assert_eq!(c.account(&tok()).await.unwrap_err(), violation(Violation::ContentType));
    let (c, _, _) = mock(ok(Some("application/json; charset=utf-8"), account));
    assert_eq!(c.account(&tok()).await.unwrap().devices, 1);
    let with_extras = r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"devices":1,"future":true},"brand_new":[1,2,{"x":null}]}"#;
    let (c, _, _) = mock(ok(Some("application/json"), with_extras));
    assert_eq!(c.account(&tok()).await.unwrap().devices, 1, "unknown fields are ignored");
    for broken in [
        r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"#,
        r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":"1","key_bundle_version":1,"usage":{"op_bytes":0,"devices":1}}"#,
        r#"{"account_id":"11111111-1111-1111-1111-111111111111","account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"devices":1}}"#,
        r#"{"email":"a@b.c"}"#,
        "",
        "null",
    ] {
        let (c, _, _) = mock(move |_, _| raw(200, Some("application/json"), broken));
        assert_eq!(
            c.account(&tok()).await.unwrap_err(),
            violation(Violation::MalformedBody),
            "{broken}"
        );
    }
    let deep: &'static str =
        Box::leak(format!("{}{}", "[".repeat(100_000), "]".repeat(100_000)).into_boxed_str());
    let (c, _, _) = mock(move |_, _| raw(200, Some("application/json"), deep));
    assert_eq!(
        c.account(&tok()).await.unwrap_err(),
        violation(Violation::MalformedBody),
        "deep nesting, no overflow"
    );
    let (c, _, _) = mock(|_, _| {
        raw(
            200,
            Some("application/json"),
            r#"{"account_id":"nope","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"devices":1}}"#,
        )
    });
    assert_eq!(
        c.account(&tok()).await.unwrap_err(),
        violation(Violation::InvalidField("account_id"))
    );
    let (c, _, _) = mock(|_, _| {
        raw(
            200,
            Some("application/json"),
            r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":-3,"usage":{"op_bytes":0,"devices":1}}"#,
        )
    });
    assert_eq!(
        c.account(&tok()).await.unwrap_err(),
        violation(Violation::InvalidField("key_bundle_version"))
    );
}

#[tokio::test]
async fn absurd_cursors_and_pages_are_violations() {
    let cases: Vec<(String, ApiError)> = vec![
        (page(&[], -1, false), violation(Violation::InvalidField("head"))),
        (page(&[6, 7], 7, false), violation(Violation::LogGap { expected: 4, found: 6 })),
        (page(&[4, 4], 5, true), violation(Violation::LogGap { expected: 5, found: 4 })),
        (page(&[4, 5], 4, false), violation(Violation::InconsistentPage("op above head"))),
        (page(&[], 9, true), violation(Violation::InconsistentPage("empty page with has_more"))),
        (page(&[], 9, false), violation(Violation::InconsistentPage("no ops although below head"))),
        (page(&[4, 5], 5, true), violation(Violation::InconsistentPage("has_more at head"))),
        (page(&[], 1, false), violation(Violation::HeadRegressed { known: 3, served: 1 })),
        (
            page(&[4], i64::MAX, false),
            violation(Violation::InconsistentPage("page ends below head without has_more")),
        ),
        (page(&[0], 5, true), violation(Violation::InvalidField("ops.seq"))),
        (
            page(&[4, 5, 6], 9, true),
            violation(Violation::InconsistentPage("more ops than the limit")),
        ),
        (
            r#"{"ops":[],"head":5,"compacted_through":6,"has_more":false}"#.to_owned(),
            violation(Violation::InconsistentPage("ops served below the compaction point")),
        ),
        (
            page(&[4], 4, false).replace("AAEC", ""),
            violation(Violation::InvalidField("ops.payload")),
        ),
        (
            page(&[4], 4, false).replace("AAEC", &"A".repeat(90_000)),
            violation(Violation::InvalidField("ops.payload")),
        ),
        (
            page(&[4], 4, false).replace(&uuid(0x22), "not-a-device"),
            violation(Violation::InvalidField("ops.device_id")),
        ),
    ];
    for (body, expected) in cases {
        let body: &'static str = Box::leak(body.into_boxed_str());
        let (c, _, _) = mock(move |_, _| json(200, body));
        assert_eq!(c.fetch_ops(3, 2, &tok()).await.unwrap_err(), expected, "{body:.120}");
    }
    let (c, _, _) = mock(|_, _| {
        json(410, r#"{"code":"cursor_compacted","compacted_through":2,"latest_snapshot":null}"#)
    });
    assert_eq!(
        c.fetch_ops(3, 2, &tok()).await.unwrap_err(),
        violation(Violation::InvalidField("compacted_through"))
    );
    let (c, _, _) = mock(|_, _| {
        json(
            410,
            r#"{"code":"cursor_compacted","compacted_through":20,"latest_snapshot":{"seq":20,"locator":"AQ","device_id":"22222222-2222-2222-2222-222222222222","created_at":5}}"#,
        )
    });
    match c.fetch_ops(3, 2, &tok()).await.unwrap_err() {
        ApiError::CursorCompacted { compacted_through: 20, latest_snapshot: Some(s) } => {
            assert_eq!(s.seq, 20);
        }
        other => panic!("{other:?}"),
    }
    let (c, _, _) = mock(|_, _| json(200, &page(&[4, 5], 5, false)));
    assert_eq!(c.fetch_ops(3, 2, &tok()).await.unwrap().ops.len(), 2);
}

/// Answers to concurrent requests arrive in any order: a page the server computed before
/// another request's commit may arrive after that request reported the higher head. Only a
/// head lower than what was known when the request was sent is a regression (an app loop saw
/// `HeadRegressed { known: 573, served: 572 }` halt a device under concurrent uploads).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_answer_to_an_earlier_request_is_not_a_regression() {
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let (c, http, _) = mock(move |req, index| {
        if index == 0 {
            // The fetch: its page (head 5) is held back until the head request answered 6.
            release_rx.lock().unwrap().recv().unwrap();
            return json(200, Box::leak(page(&[4, 5], 5, false).into_boxed_str()));
        }
        assert!(req.url.contains("/ops/head"), "{}", req.url);
        json(200, r#"{"head":6,"compacted_through":0,"latest_snapshot":null}"#)
    });
    let fetcher = c.clone();
    let fetch = tokio::spawn(async move { fetcher.fetch_ops(3, 2, &tok()).await });
    while http.count() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(c.op_log_position(&tok()).await.unwrap().head, 6);
    release_tx.send(()).unwrap();
    let served = fetch
        .await
        .unwrap()
        .expect("not a violation: the page was requested before head 6 was known");
    assert_eq!(served.head, 5);
    // A request sent after head 6 was known may not answer 5.
    let (c, _, _) = mock(|req, _| {
        if req.url.contains("/ops/head") {
            json(200, r#"{"head":6,"compacted_through":0,"latest_snapshot":null}"#)
        } else {
            json(200, Box::leak(page(&[4, 5], 5, false).into_boxed_str()))
        }
    });
    assert_eq!(c.op_log_position(&tok()).await.unwrap().head, 6);
    assert_eq!(
        c.fetch_ops(3, 2, &tok()).await.unwrap_err(),
        violation(Violation::HeadRegressed { known: 6, served: 5 })
    );
}

#[tokio::test]
async fn retries_only_where_safe() {
    // Idempotent GET: 503, 503, 200.
    let (c, http, _) =
        mock(|_, i| if i < 2 { raw(503, None, "") } else { json(200, &page(&[], 0, false)) });
    c.fetch_ops(0, 5, &tok()).await.unwrap();
    assert_eq!(http.count(), 3);
    // Retry-After beyond what the client waits for itself: returned at once.
    let (c, http, _) = mock(|_, _| {
        let mut r = raw(503, None, "")?;
        r.retry_after = Some("30");
        Ok(r)
    });
    assert_eq!(
        c.fetch_ops(0, 5, &tok()).await.unwrap_err(),
        ApiError::ServerUnavailable { retry_after: Some(Duration::from_secs(30)) }
    );
    assert_eq!(http.count(), 1);
    // 429 is the caller's to handle.
    let (c, http, _) = mock(|_, _| json(429, r#"{"code":"rate_limited"}"#));
    assert!(matches!(c.fetch_ops(0, 5, &tok()).await, Err(ApiError::RateLimited { .. })));
    assert_eq!(http.count(), 1);
    // The resend hint of signup/recovery start is advisory: a 202 without it is fine.
    let (c, _, _) = mock(|_, _| raw(202, None, ""));
    assert_eq!(c.signup_start("a@b.c", &tok()).await.unwrap(), None);
    let (c, _, _) = mock(|_, _| json(202, r#"{"resend_after_secs":120}"#));
    assert_eq!(c.recovery_start("a@b.c", &tok()).await.unwrap(), Some(120));
    // Non-idempotent POSTs are never repeated.
    let (c, http, _) = mock(|_, _| Err(ApiError::ConnectionLost));
    assert_eq!(c.signup_start("a@b.c", &tok()).await.unwrap_err(), ApiError::ConnectionLost);
    assert_eq!(c.register_snapshot(1, b"x", &tok()).await.unwrap_err(), ApiError::ConnectionLost);
    assert_eq!(
        c.put_storage_connection(0, b"x", &tok()).await.unwrap_err(),
        ApiError::ConnectionLost
    );
    assert_eq!(http.count(), 3);
    // Op submits carry idempotency keys: retried, and the stored answer is accepted.
    let ok = format!(
        r#"{{"results":[{{"client_op_id":"{}","seq":1,"duplicate":true}}],"head":1}}"#,
        uuid(9)
    );
    let (c, http, _) =
        mock(move |_, i| if i == 0 { Err(ApiError::ConnectionLost) } else { json(200, &ok) });
    let outcome = c
        .submit_ops(&[NewOp { client_op_id: OpId([9; 16]), payload: vec![1] }], None, &tok())
        .await
        .unwrap();
    assert!(outcome.acks[0].duplicate);
    assert_eq!(http.count(), 2);
}

#[tokio::test]
async fn timeouts_and_cancellation() {
    let hang = || {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: None,
            body: Body::Hang,
        })
    };
    let (c, http, _) = mock(move |_, _| hang());
    let started = std::time::Instant::now();
    assert_eq!(c.account(&tok()).await.unwrap_err(), ApiError::Timeout);
    assert_eq!(http.count(), 3, "timeouts of idempotent requests are retried");
    assert!(started.elapsed() < Duration::from_secs(5));
    let (c, http, _) = mock(move |_, _| hang());
    assert_eq!(c.logout(&tok()).await.unwrap_err(), ApiError::Timeout);
    assert_eq!(http.count(), 1);
    let (c, _, _) = mock(move |_, _| hang());
    let token = tok();
    let t2 = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t2.cancel();
    });
    let started = std::time::Instant::now();
    assert_eq!(c.account(&token).await.unwrap_err(), ApiError::Cancelled);
    assert!(started.elapsed() < Duration::from_millis(300));
}

#[tokio::test]
async fn sessions_are_never_wiped_or_replaced_silently() {
    let store = session_store();
    let http = Arc::new(MockHttp {
        responder: Box::new(|_, _| json(401, r#"{"code":"unauthorized"}"#)),
        calls: Mutex::default(),
        expires: None,
    });
    let c = ApiClient::with_transports(
        config(),
        store.clone(),
        http.clone(),
        Arc::new(MockWs::default()),
    );
    assert_eq!(c.devices(&tok()).await.unwrap_err(), ApiError::SessionExpired);
    assert!(store.load().unwrap().is_some(), "kept until the app decides");
    assert_eq!(http.count(), 1, "no re-login attempt");
    c.forget_session().unwrap();
    assert_eq!(c.devices(&tok()).await.unwrap_err(), ApiError::NotSignedIn);
    assert!(c.subscribe(0, FeedOptions::default(), None).is_err());
}

#[test]
fn errors_never_contain_secrets() {
    let token = SessionToken::parse(format!("tds1_{}", "S".repeat(43))).unwrap();
    let password = tcore_api::Password::new("hunter2-secret".to_owned()).unwrap();
    assert!(
        !format!("{token:?}{password:?}").contains("SSSS")
            && !format!("{password:?}").contains("hunter2")
    );
    let all = [
        ApiError::InvalidCredentials,
        ApiError::UnknownServerError {
            status: 400,
            code: tcore_api::ServerCode::sanitize("<script>alert(1)</script>"),
        },
        violation(Violation::KeyBundle("public key does not match the master key")),
    ];
    for e in all {
        let text = format!("{e} {e:?}");
        assert!(!text.contains("script") && !text.contains('@'), "{text}");
    }
}

// ---------------------------------------------------------------------------------------------
// WebSocket feed

fn welcome(head: i64) -> Step {
    Step::Text(format!(
        r#"{{"t":"welcome","head":{head},"compacted_through":0,"heartbeat_secs":25}}"#
    ))
}

fn inline(seqs: &[i64], head: i64) -> Step {
    let ops: Vec<String> = seqs.iter().map(|s| op_json(*s)).collect();
    Step::Text(format!(r#"{{"t":"ops","ops":[{}],"head":{head}}}"#, ops.join(",")))
}

fn feed_options() -> FeedOptions {
    FeedOptions {
        backoff: tcore_api::Backoff::new(
            Duration::from_millis(5),
            Duration::from_millis(20),
            Duration::ZERO,
        ),
        shutdown_jitter: Duration::from_millis(10),
        ..FeedOptions::default()
    }
}

async fn ended(
    client: &ApiClient,
    ws: &MockWs,
    cursor: u64,
    connections: Vec<Result<Vec<Step>, ApiError>>,
) -> (Vec<FeedEvent>, FeedEnd) {
    ws.connections.lock().unwrap().extend(connections);
    let mut feed = client.subscribe(cursor, feed_options(), None).unwrap();
    let mut events = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), feed.next())
            .await
            .expect("feed answers")
            .expect("an end event")
        {
            FeedEvent::Ended(end) => return (events, end),
            e => events.push(e),
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scripted feed, read top to bottom
async fn hostile_frames_end_the_feed_with_typed_errors() {
    let cases: Vec<(u64, Vec<Step>, FeedEnd)> = vec![
        (
            0,
            vec![welcome(0), Step::Msg(WsMessage::Binary(3))],
            FeedEnd::Failed(violation(Violation::Frame("binary frame"))),
        ),
        (
            0,
            vec![welcome(0), Step::Text("{\"t\":\"head\",\"head\":".into())],
            FeedEnd::Failed(violation(Violation::Frame("malformed frame"))),
        ),
        (
            0,
            vec![welcome(0), Step::Text("[1,2,3]".into())],
            FeedEnd::Failed(violation(Violation::Frame("malformed frame"))),
        ),
        (
            5,
            vec![welcome(2)],
            FeedEnd::Failed(violation(Violation::HeadRegressed { known: 5, served: 2 })),
        ),
        (
            0,
            vec![welcome(0), welcome(0)],
            FeedEnd::Failed(violation(Violation::Frame("second welcome"))),
        ),
        (
            0,
            vec![Step::Text(r#"{"t":"head","head":3}"#.into())],
            FeedEnd::Failed(violation(Violation::Frame("frame before welcome"))),
        ),
        (
            0,
            vec![
                welcome(0),
                Step::Text(r#"{"t":"welcome","head":-1,"compacted_through":0}"#.into()),
            ],
            FeedEnd::Failed(violation(Violation::Frame("second welcome"))),
        ),
        (
            0,
            vec![Step::Text(
                r#"{"t":"welcome","head":0,"compacted_through":0,"heartbeat_secs":0}"#.into(),
            )],
            FeedEnd::Failed(violation(Violation::InvalidField("heartbeat_secs"))),
        ),
        (
            0,
            vec![Step::Text(r#"{"t":"welcome","head":3,"compacted_through":4}"#.into())],
            FeedEnd::Failed(violation(Violation::InconsistentPage("compacted_through above head"))),
        ),
        (
            0,
            vec![
                welcome(0),
                Step::Text(r#"{"t":"event","kind":"device_added","device_id":"x"}"#.into()),
            ],
            FeedEnd::Failed(violation(Violation::InvalidField("event.device_id"))),
        ),
        (
            0,
            vec![
                welcome(0),
                Step::Text(r#"{"t":"event","kind":"key_bundle_changed","version":-2}"#.into()),
            ],
            FeedEnd::Failed(violation(Violation::InvalidField("event.version"))),
        ),
        (
            0,
            vec![
                welcome(0),
                Step::Text(
                    r#"{"t":"event","kind":"gateway_upload_stored","upload_id":"x"}"#.into(),
                ),
            ],
            FeedEnd::Failed(violation(Violation::InvalidField("event.upload_id"))),
        ),
        (
            0,
            vec![welcome(0), Step::Text(r#"{"t":"event","kind":"gateway_upload_stored"}"#.into())],
            FeedEnd::Failed(violation(Violation::InvalidField("event.upload_id"))),
        ),
        (
            0,
            vec![welcome(0), inline(&[1, 3], 3)],
            FeedEnd::Failed(violation(Violation::Frame("inline ops not contiguous up to head"))),
        ),
        (
            0,
            vec![welcome(0), inline(&[1, 2], 1)],
            FeedEnd::Failed(violation(Violation::Frame("inline ops not contiguous up to head"))),
        ),
        (0, vec![welcome(0), Step::Msg(WsMessage::Close(Some(4401)))], FeedEnd::SessionExpired),
        (0, vec![welcome(0), Step::Msg(WsMessage::Close(Some(4403)))], FeedEnd::DeviceRemoved),
        (
            0,
            vec![Step::Text(r#"{"t":"error","code":"cursor_compacted"}"#.into()), Step::End],
            FeedEnd::CursorCompacted { compacted_through: None, latest_snapshot: None },
        ),
    ];
    for (cursor, script, expected) in cases {
        let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
        let (_, end) = ended(&client, &ws, cursor, vec![Ok(script)]).await;
        assert_eq!(end, expected);
    }
    // A head that goes backwards on one connection.
    let (client, _, ws) = mock(|_, _| json(200, &page(&[1, 2, 3, 4, 5], 5, false)));
    let script = vec![
        welcome(0),
        Step::Text(r#"{"t":"head","head":5}"#.into()),
        Step::Text(r#"{"t":"head","head":4}"#.into()),
    ];
    let (events, end) = ended(&client, &ws, 0, vec![Ok(script)]).await;
    assert_eq!(end, FeedEnd::Failed(violation(Violation::HeadRegressed { known: 5, served: 4 })));
    assert_eq!(events.len(), 1, "the five ops were delivered before the alarm");
}

#[tokio::test]
async fn unknown_frames_and_events_are_skipped() {
    let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
    let script = vec![
        welcome(0),
        Step::Text(r#"{"t":"something_new","x":1}"#.into()),
        // Unknown event kinds are skipped (`gateway_upload_stored` was the example before the
        // server defined it; it is a known event now, below).
        Step::Text(r#"{"t":"event","kind":"brand_new_event","upload_id":"x"}"#.into()),
        Step::Text(format!(r#"{{"t":"event","kind":"device_added","device_id":"{}"}}"#, uuid(7))),
        Step::Text(format!(
            r#"{{"t":"event","kind":"gateway_upload_stored","upload_id":"{}"}}"#,
            uuid(8)
        )),
        Step::Msg(WsMessage::Ping),
        Step::Msg(WsMessage::Close(Some(4403))),
    ];
    let (events, end) = ended(&client, &ws, 0, vec![Ok(script)]).await;
    assert_eq!(
        events,
        vec![
            FeedEvent::Account(AccountEvent::DeviceAdded(DeviceId([7; 16]))),
            FeedEvent::Account(AccountEvent::GatewayUploadStored(tcore_api::UploadId([8; 16]))),
        ]
    );
    assert_eq!(end, FeedEnd::DeviceRemoved);
}

#[tokio::test]
async fn gaps_are_fetched_and_reconnects_never_duplicate() {
    // Connection 1: inline 1..=2, then 5 (a gap: 3, 4 come by HTTP), then the server goes away.
    // Connection 2 (after 4008): inline repeats 4..=6; only 6 is new.
    let (client, http, ws) = mock(|req, _| {
        assert!(req.url.contains("/v1/ops?after=2"), "{}", req.url);
        json(200, &page(&[3, 4, 5], 5, false))
    });
    let connections = vec![
        Ok(vec![
            welcome(0),
            inline(&[1, 2], 2),
            inline(&[5], 5),
            Step::Msg(WsMessage::Close(Some(4008))),
        ]),
        Err(ApiError::ServerUnavailable { retry_after: None }),
        Ok(vec![welcome(5), inline(&[4, 5, 6], 6), Step::Msg(WsMessage::Close(Some(4403)))]),
    ];
    let (events, end) = ended(&client, &ws, 0, connections).await;
    assert_eq!(end, FeedEnd::DeviceRemoved);
    let seqs: Vec<u64> = events
        .iter()
        .flat_map(|e| match e {
            FeedEvent::Ops(b) => b.ops.iter().map(|o| o.seq).collect(),
            _ => vec![],
        })
        .collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(http.count(), 1);
    let sent = ws.sent.lock().unwrap().clone();
    let hellos: Vec<&String> = sent.iter().filter(|s| s.contains("hello")).collect();
    assert_eq!(hellos, vec![r#"{"t":"hello","cursor":0}"#, r#"{"t":"hello","cursor":5}"#]);
    assert!(sent.contains(&r#"{"t":"ack","seq":5}"#.to_owned()), "ack after catch-up: {sent:?}");
}

#[tokio::test]
async fn connect_failures_are_classified() {
    let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
    let (_, end) = ended(&client, &ws, 0, vec![Err(ApiError::SessionExpired)]).await;
    assert_eq!(end, FeedEnd::SessionExpired);
    let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
    let (_, end) = ended(&client, &ws, 0, vec![Err(ApiError::ClientTooOld)]).await;
    assert_eq!(end, FeedEnd::Failed(ApiError::ClientTooOld));
    let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
    let connections = vec![
        Err(ApiError::Offline),
        Err(ApiError::Timeout),
        Err(ApiError::RateLimited { retry_after: Duration::from_millis(1) }),
        Ok(vec![welcome(0), Step::Msg(WsMessage::Close(Some(1001)))]),
        Ok(vec![welcome(0), Step::Msg(WsMessage::Close(Some(4401)))]),
    ];
    let (_, end) = ended(&client, &ws, 0, connections).await;
    assert_eq!(end, FeedEnd::SessionExpired);
}

#[tokio::test]
async fn silence_counts_as_a_dead_connection() {
    let (client, _, ws) = mock(|_, _| Err(ApiError::Offline));
    // The idle timeout is at least twice the server's heartbeat (here 1 s).
    let quick =
        Step::Text(r#"{"t":"welcome","head":0,"compacted_through":0,"heartbeat_secs":1}"#.into());
    ws.connections.lock().unwrap().extend([
        Ok(vec![quick.clone()]),
        Ok(vec![quick, Step::Msg(WsMessage::Close(Some(4403)))]),
    ]);
    let options = FeedOptions {
        idle_timeout: Duration::from_millis(200),
        ping_after: Duration::from_millis(50),
        ..feed_options()
    };
    let mut feed = client.subscribe(0, options, None).unwrap();
    let end = tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap().unwrap();
    assert_eq!(end, FeedEvent::Ended(FeedEnd::DeviceRemoved));
    assert!(ws.sent.lock().unwrap().contains(&"<ping>".to_owned()), "pinged before giving up");
}

// ---------------------------------------------------------------------------------------------
// later additions to the server's protocol

#[tokio::test]
async fn the_client_header_is_on_every_request() {
    let (client, http, _) = mock(|req, _| {
        assert_eq!(req.client_header, "ios/1.0.0");
        json(404, r#"{"code":"not_found"}"#)
    });
    assert_eq!(client.account(&tok()).await.unwrap_err(), ApiError::NotFound);
    assert!(http.count() >= 1);
    assert_eq!(config().client.header_value(), "ios/1.0.0");
}

#[tokio::test]
async fn session_expiry_headers_are_recorded_and_persisted() {
    let store = session_store();
    let account = r#"{"account_id":"11111111-1111-1111-1111-111111111111","email":"a@b.c","created_at":1,"key_bundle_version":1,"usage":{"op_bytes":0,"devices":1}}"#;
    let http = Arc::new(MockHttp {
        responder: Box::new(move |_, _| json(200, account)),
        calls: Mutex::default(),
        expires: Some("1900000000"),
    });
    let c = ApiClient::with_transports(config(), store.clone(), http, Arc::new(MockWs::default()));
    assert_eq!(c.session_expires_at(), None);
    c.account(&tok()).await.unwrap();
    assert_eq!(c.session_expires_at(), Some(1_900_000_000));
    assert_eq!(store.load().unwrap().unwrap().expires_at, 1_900_000_000, "persisted");
    assert_eq!(c.session().unwrap().unwrap().expires_at, 1_900_000_000);
    // Garbage is ignored; error answers carry it too.
    let store = session_store();
    let http = Arc::new(MockHttp {
        responder: Box::new(|_, _| json(409, r#"{"code":"version_conflict"}"#)),
        calls: Mutex::default(),
        expires: Some("soon"),
    });
    let c = ApiClient::with_transports(config(), store.clone(), http, Arc::new(MockWs::default()));
    assert!(c.account(&tok()).await.is_err());
    assert_eq!((c.session_expires_at(), store.load().unwrap().unwrap().expires_at), (None, 0));
    let http = Arc::new(MockHttp {
        responder: Box::new(|_, _| json(409, r#"{"code":"version_conflict"}"#)),
        calls: Mutex::default(),
        expires: Some("1800000000"),
    });
    let c = ApiClient::with_transports(config(), store.clone(), http, Arc::new(MockWs::default()));
    assert!(c.account(&tok()).await.is_err());
    assert_eq!(
        (c.session_expires_at(), store.load().unwrap().unwrap().expires_at),
        (Some(1_800_000_000), 1_800_000_000)
    );
}

#[tokio::test]
async fn reauth_needs_the_suite_and_new_codes_map() {
    let (c, _, _) =
        mock(|_, _| json(200, &format!(r#"{{"login_id":"{}","ke2":"AAAA"}}"#, uuid(1))));
    let err = c
        .reauthenticate(&tcore_api::Password::new("pw".into()).unwrap(), &tok())
        .await
        .unwrap_err();
    assert_eq!(err, violation(Violation::InvalidField("opaque_suite")));
    let (c, _, _) = mock(|_, _| {
        json(200, &format!(r#"{{"login_id":"{}","ke2":"AAAA","opaque_suite":2}}"#, uuid(1)))
    });
    let err = c
        .reauthenticate(&tcore_api::Password::new("pw".into()).unwrap(), &tok())
        .await
        .unwrap_err();
    assert_eq!(err, ApiError::UnsupportedServer("OPAQUE suite"));
    let cases: Vec<(Result<Reply, ApiError>, ApiError)> = vec![
        (json(401, r#"{"code":"password_changed"}"#), ApiError::PasswordChanged),
        (json(400, r#"{"code":"client_header_required"}"#), ApiError::ClientHeaderRequired),
        (json(501, r#"{"code":"gateway_disabled"}"#), ApiError::GatewayDisabled),
        (json(409, r#"{"code":"gateway_not_enabled"}"#), ApiError::GatewayNotEnabled),
        (
            json(421, r#"{"code":"misdirected","upload_url":"https://upload.example/v1/uploads"}"#),
            ApiError::Misdirected,
        ),
    ];
    for (reply, expected) in cases {
        let (client, _, _) = mock(move |_, _| reply.clone());
        assert_eq!(client.gateway(&tok()).await.unwrap_err(), expected);
    }
    let (client, _, _) = mock(|_, _| json(404, r#"{"code":"not_found"}"#));
    assert_eq!(client.gateway(&tok()).await.unwrap(), None, "no gateway set up");
}

#[tokio::test]
async fn gateway_answers_are_validated() {
    // `ok` must agree with `detail`.
    let (c, _, _) =
        mock(|_, _| json(200, r#"{"ok":true,"sha256_ok":true,"detail":"auth_failed"}"#));
    assert_eq!(
        c.verify_gateway(&tok()).await.unwrap_err(),
        violation(Violation::InvalidField("ok"))
    );
    let (c, _, _) =
        mock(|_, _| json(200, r#"{"ok":false,"sha256_ok":false,"detail":"unreachable"}"#));
    assert_eq!(
        c.verify_gateway(&tok()).await.unwrap().detail,
        tcore_api::VerifyDetail::Unreachable
    );
    // A token that is not an upload token, or another mode than asked for.
    let token = |t: &'static str, mode: &'static str| {
        move |_: &HttpRequest, _| {
            json(
                200,
                &format!(
                    r#"{{"token":"{t}","expires_at":9,"mode":"{mode}","max_bytes":100,"single_use":false,"upload_url":null}}"#
                ),
            )
        }
    };
    let request = tcore_api::UploadTokenRequest {
        mode: Some(tcore_api::UploadMode::Ciphertext),
        ..Default::default()
    };
    let (c, _, _) = mock(token("tds1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ciphertext"));
    assert_eq!(
        c.create_upload_token(&request, &tok()).await.unwrap_err(),
        violation(Violation::InvalidField("token"))
    );
    let (c, _, _) =
        mock(token("tdu1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "seal_on_receipt"));
    assert_eq!(
        c.create_upload_token(&request, &tok()).await.unwrap_err(),
        violation(Violation::InvalidField("upload token"))
    );
    let (c, _, _) = mock(token("tdu1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ciphertext"));
    let t = c.create_upload_token(&request, &tok()).await.unwrap();
    assert!(!format!("{t:?}").contains("AAAA"), "token redacted");
    // A filtered list must hold only that state.
    let (c, http, _) = mock(|_, _| {
        json(
            200,
            &format!(
                r#"{{"uploads":[{{"upload_id":"{}","mode":"ciphertext","state":"failed","target_name":"ab12","client_meta_ct":null,"length":1,"stored_bytes":0,"sha256":null,"last_error":"auth_failed","attempts":20,"created_at":1,"updated_at":2,"expires_at":3,"blobs":[]}}]}}"#,
                uuid(3)
            ),
        )
    });
    assert_eq!(
        c.gateway_uploads(Some(tcore_api::UploadState::Stored), &tok()).await.unwrap_err(),
        violation(Violation::InvalidField("uploads.state"))
    );
    let all = c.gateway_uploads(None, &tok()).await.unwrap();
    assert_eq!(all[0].last_error.as_ref().map(tcore_api::ServerCode::as_str), Some("auth_failed"));
    assert_eq!(
        http.calls.lock().unwrap()[0].1,
        "http://127.0.0.1:9/v1/gateway/uploads?state=stored"
    );
}

#[tokio::test]
async fn exports_stream_with_bounded_memory() {
    // An endless export stops right after `max_bytes`; nothing is buffered beyond one chunk.
    let pulled = Arc::new(AtomicUsize::new(0));
    let p = pulled.clone();
    let (c, _, _) = mock(move |_, _| {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: None,
            body: Body::Endless(p.clone()),
        })
    });
    let mut sink = Vec::new();
    let err = c.export_account(&mut sink, 1 << 20, &tok()).await.unwrap_err();
    assert_eq!(err, violation(Violation::BodyTooLarge { limit: 1 << 20 }));
    assert!(sink.len() <= 1 << 20 && pulled.load(Ordering::SeqCst) <= (1 << 20) + 16 * 1024);
    // A stalled export times out; one that arrives is written as is.
    let (c, _, _) = mock(|_, _| {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: None,
            body: Body::Hang,
        })
    });
    assert_eq!(
        c.export_account(&mut Vec::new(), 1 << 20, &tok()).await.unwrap_err(),
        ApiError::Timeout
    );
    let (c, http, _) = mock(|_, _| {
        Ok(Reply {
            status: 200,
            content_type: Some("application/json"),
            retry_after: None,
            content_length: None,
            body: Body::Chunks(vec![
                Bytes::from_static(b"{\"format\":"),
                Bytes::from_static(b"\"tdrive-server-export\"}"),
            ]),
        })
    });
    let mut out = Vec::new();
    assert_eq!(c.export_account(&mut out, 1 << 20, &tok()).await.unwrap(), 33);
    assert_eq!(out, b"{\"format\":\"tdrive-server-export\"}");
    assert_eq!(http.count(), 1);
    // Errors map like everywhere else and are not retried (the server allows few exports).
    let (c, http, _) = mock(|_, _| {
        let mut r = json(429, r#"{"code":"rate_limited"}"#)?;
        r.retry_after = Some("900");
        Ok(r)
    });
    assert_eq!(
        c.export_account(&mut Vec::new(), 1 << 20, &tok()).await.unwrap_err(),
        ApiError::RateLimited { retry_after: Duration::from_mins(15) }
    );
    let (c2, http2, _) = mock(|_, _| raw(503, None, ""));
    assert_eq!(
        c2.export_account(&mut Vec::new(), 1 << 20, &tok()).await.unwrap_err(),
        ApiError::ServerUnavailable { retry_after: None }
    );
    assert_eq!((http.count(), http2.count()), (1, 1));
    let (c, _, _) = mock(|_, _| raw(200, Some("text/html"), "<html>"));
    assert_eq!(
        c.export_account(&mut Vec::new(), 1 << 20, &tok()).await.unwrap_err(),
        violation(Violation::ContentType)
    );
}

// ---------------------------------------------------------------------------------------------
// managed storage

fn meta_json(extra: &str) -> String {
    format!(
        r#"{{"api_version":1,"server_version":"0.1.0","instance_id":"i","restore_epoch":0,
            "opaque_suites":[1],"signup":"open","server_time":1{extra}}}"#
    )
}

#[tokio::test]
async fn meta_says_whether_the_server_offers_managed_storage() {
    for (extra, expected) in
        [("", false), (r#","managed_storage":false"#, false), (r#","managed_storage":true"#, true)]
    {
        let body = meta_json(extra);
        let (c, _, _) = mock(move |_, _| json(200, &body));
        assert_eq!(c.server_meta(&tok()).await.unwrap().managed_storage, expected, "{extra}");
    }
}

#[tokio::test]
async fn managed_storage_calls_and_their_errors() {
    // claim: the request carries the code; the answer is checked.
    let (c, http, _) = mock(|r, _| {
        assert_eq!(r.method, Method::Post);
        assert!(r.url.ends_with("/v1/managed-storage/claim"), "{}", r.url);
        let body = String::from_utf8(r.json_body.as_ref().unwrap().to_vec()).unwrap();
        assert_eq!(body, r#"{"code":"TDM-ABCD-EFGH-JKMN"}"#);
        json(
            200,
            r#"{"slot_id":"s1","host":"127.0.0.1","port":2222,"username":"u","password":"pw",
                "host_key_fingerprint":"SHA256:abc","home":".","quota_bytes":1073741824}"#,
        )
    });
    let claim = c.claim_managed_storage("  TDM-ABCD-EFGH-JKMN ", &tok()).await.unwrap();
    assert_eq!((claim.port, claim.password.as_str(), claim.quota_bytes), (2222, "pw", 1 << 30));
    assert_eq!(http.count(), 1);
    assert_eq!(
        c.claim_managed_storage("   ", &tok()).await.unwrap_err(),
        ApiError::InvalidInput("invite code")
    );

    for (reply, expected) in [
        (json(404, r#"{"code":"invite_invalid"}"#), ApiError::InviteInvalid),
        (json(409, r#"{"code":"already_managed"}"#), ApiError::AlreadyManaged),
        (json(409, r#"{"code":"password_gone"}"#), ApiError::PasswordGone),
        (json(503, r#"{"code":"managed_storage_disabled"}"#), ApiError::ManagedStorageDisabled),
        (json(400, r#"{"code":"invalid_request"}"#), ApiError::InvalidRequest),
    ] {
        let (c, http, _) = mock(move |_, _| reply.clone());
        assert_eq!(c.claim_managed_storage("TDM-X", &tok()).await.unwrap_err(), expected);
        assert_eq!(http.count(), 1, "{expected:?} is not retried");
    }
    let (c, _, _) = mock(|_, _| json(200, r#"{"slot_id":"s","host":"h"}"#));
    assert_eq!(
        c.claim_managed_storage("TDM-X", &tok()).await.unwrap_err(),
        violation(Violation::MalformedBody)
    );

    // complete
    let (c, _, _) = mock(|r, _| {
        assert!(r.url.ends_with("/v1/managed-storage/claim/complete") && r.json_body.is_none());
        Ok(Reply {
            status: 204,
            content_type: None,
            retry_after: None,
            content_length: Some(0),
            body: Body::Chunks(Vec::new()),
        })
    });
    c.complete_managed_claim(&tok()).await.unwrap();

    // status: none for an account without a slot, also on servers that predate the endpoint
    for reply in [json(404, r#"{"code":"not_managed"}"#), json(404, r#"{"code":"not_found"}"#)] {
        let (c, _, _) = mock(move |_, _| reply.clone());
        assert_eq!(c.managed_storage(&tok()).await.unwrap(), None);
    }
    let (c, _, _) = mock(|_, _| json(503, r#"{"code":"managed_storage_disabled"}"#));
    assert_eq!(c.managed_storage(&tok()).await.unwrap_err(), ApiError::ManagedStorageDisabled);
    let (c, _, _) = mock(|r, _| {
        assert_eq!(r.method, Method::Get);
        json(
            200,
            r#"{"slot_id":"s","quota_bytes":100,"used_bytes":120,"measured_at":"2026-12-18T10:00:00Z",
                "over_quota":true,"readonly":true}"#,
        )
    });
    let s = c.managed_storage(&tok()).await.unwrap().unwrap();
    assert_eq!(
        (s.quota_bytes, s.used_bytes, s.over_quota, s.readonly),
        (100, Some(120), true, true)
    );
}
