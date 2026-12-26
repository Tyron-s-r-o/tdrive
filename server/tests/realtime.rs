// SPDX-License-Identifier: AGPL-3.0-or-later
//! WebSocket protocol `tdrive.v1`: live delivery, resume, events,
//! revocation, limits, a deliberately slow consumer and shutdown.

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const PW: &str = "real time password";

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn connect(
    server: &TestServer,
    token: &str,
) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (ws, response) = tokio_tungstenite::connect_async(request).await?;
    assert_eq!(response.headers()["sec-websocket-protocol"], "tdrive.v1");
    Ok(ws)
}

async fn hello(ws: &mut Ws, cursor: i64) -> Value {
    ws.send(Message::Text(json!({"t": "hello", "cursor": cursor}).to_string().into()))
        .await
        .unwrap();
    next_json(ws).await.expect("welcome")
}

/// Next JSON text frame (skipping pings), or `None` on close; panics after 5 s.
async fn next_json(ws: &mut Ws) -> Option<Value> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("frame within 5 s")?;
        match msg {
            Ok(Message::Text(t)) => return Some(serde_json::from_str(&t).unwrap()),
            Ok(Message::Ping(_) | Message::Pong(_)) => {}
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(other) => panic!("unexpected frame {other:?}"),
        }
    }
}

/// Reads until the close frame; returns its code.
async fn close_code(ws: &mut Ws) -> Option<u16> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("close within 10 s")
        {
            Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
            Some(Ok(_)) => {}
            Some(Err(_)) | None => return None,
        }
    }
}

fn ops(n: usize, size: usize) -> Vec<(String, Vec<u8>)> {
    (0..n).map(|_| (uuid(), vec![0x5a; size])).collect()
}

#[tokio::test]
async fn live_delivery_inline_when_caught_up_and_head_otherwise() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "live@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();

    let mut ws = connect(&server, &phone.token).await.unwrap();
    let welcome = hello(&mut ws, 0).await;
    assert_eq!(
        welcome,
        json!({"t": "welcome", "head": 0, "compacted_through": 0, "heartbeat_secs": 25})
    );

    // caught up → the ops arrive inline, exactly as stored
    let batch = ops(2, 40);
    submit(&api, &user.first.token, &batch, None).await;
    let frame = next_json(&mut ws).await.unwrap();
    assert_eq!(frame["t"], "ops");
    assert_eq!(frame["head"], 2);
    let delivered = frame["ops"].as_array().unwrap();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0]["client_op_id"], batch[0].0.as_str());
    assert_eq!(unb64(delivered[1]["payload"].as_str().unwrap()), batch[1].1);
    assert_eq!(delivered[0]["device_id"], user.first.device_id.as_str());

    // too large to inline → only a head signal; the client catches up over HTTP
    submit(&api, &user.first.token, &ops(2, 40 * 1024), None).await;
    let frame = next_json(&mut ws).await.unwrap();
    assert_eq!(frame, json!({"t": "head", "head": 4}));
    // not caught up any more → heads only, even for small ops
    submit(&api, &user.first.token, &ops(1, 10), None).await;
    assert_eq!(next_json(&mut ws).await.unwrap(), json!({"t": "head", "head": 5}));
    // after an ack the connection is caught up again → inline
    ws.send(Message::Text(json!({"t": "ack", "seq": 5}).to_string().into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    submit(&api, &user.first.token, &ops(1, 10), None).await;
    let frame = next_json(&mut ws).await.unwrap();
    assert_eq!((frame["t"].as_str(), frame["head"].as_i64()), (Some("ops"), Some(6)));

    // unknown message types are ignored; a second hello is a protocol error
    ws.send(Message::Text(json!({"t": "future-thing"}).to_string().into())).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    assert_eq!(close_code(&mut ws).await, Some(4400));
}

#[tokio::test]
async fn resume_from_cursor_after_disconnect() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "resume@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();

    let mut ws = connect(&server, &phone.token).await.unwrap();
    hello(&mut ws, 0).await;
    submit(&api, &user.first.token, &ops(3, 10), None).await;
    let frame = next_json(&mut ws).await.unwrap();
    let cursor = frame["head"].as_i64().unwrap();
    drop(ws);

    // while disconnected
    submit(&api, &user.first.token, &ops(4, 10), None).await;

    let mut ws = connect(&server, &phone.token).await.unwrap();
    let welcome = hello(&mut ws, cursor).await;
    assert_eq!(welcome["head"], 7, "welcome tells the client how far behind it is");
    // gaps are filled over HTTP, never replayed on the socket
    let (missed, _) = fetch_all(&api, &phone.token, cursor, 1000).await;
    assert_eq!(
        missed.iter().map(|o| o["seq"].as_i64().unwrap()).collect::<Vec<_>>(),
        vec![4, 5, 6, 7]
    );
    ws.send(Message::Text(json!({"t": "ack", "seq": 7}).to_string().into())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    submit(&api, &user.first.token, &ops(1, 10), None).await;
    let frame = next_json(&mut ws).await.unwrap();
    assert_eq!((frame["t"].as_str(), frame["ops"][0]["seq"].as_i64()), (Some("ops"), Some(8)));
}

#[tokio::test]
async fn account_events_and_revocation_close_codes() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "events@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();
    let mut ws = connect(&server, &user.first.token).await.unwrap();
    hello(&mut ws, 0).await;

    let laptop = user.login(&server, "macos").await;
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_added", "device_id": laptop.device_id}));

    api.put(
        "/v1/storage-connection",
        json!({"expected_version": 0, "blob": b64(b"ct")}),
        Some(&phone.token),
    )
    .await;
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "storage_connection_changed", "version": 1}));

    // removing a device closes its sockets with 4403 and tells the others
    let mut phone_ws = connect(&server, &phone.token).await.unwrap();
    hello(&mut phone_ws, 0).await;
    assert_eq!(
        api.delete(&format!("/v1/devices/{}", phone.device_id), Some(&laptop.token)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(close_code(&mut phone_ws).await, Some(4403));
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_removed", "device_id": phone.device_id}));

    // logout closes with 4401
    let mut laptop_ws = connect(&server, &laptop.token).await.unwrap();
    hello(&mut laptop_ws, 0).await;
    api.post("/v1/auth/logout", json!({}), Some(&laptop.token)).await;
    assert_eq!(close_code(&mut laptop_ws).await, Some(4401));

    // a revoked token cannot open a socket
    let err = connect(&server, &laptop.token).await.unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[tokio::test]
async fn protocol_requirements_and_connection_limits() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.ws_per_device = 2;
        c.limits.ws_hello_timeout_secs = 1;
    })
    .await;
    let user = User::signup(&server, "limits@example.org", PW).await;

    // the subprotocol is required
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    let err = tokio_tungstenite::connect_async(request).await.unwrap_err();
    assert!(err.to_string().contains("400"), "{err}");

    // no hello within the timeout → 4400
    let mut silent = connect(&server, &user.first.token).await.unwrap();
    assert_eq!(close_code(&mut silent).await, Some(4400));

    // per-device limit → 4429
    let mut a = connect(&server, &user.first.token).await.unwrap();
    hello(&mut a, 0).await;
    let mut b = connect(&server, &user.first.token).await.unwrap();
    hello(&mut b, 0).await;
    let mut c = connect(&server, &user.first.token).await.unwrap();
    assert_eq!(close_code(&mut c).await, Some(4429));
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut d = connect(&server, &user.first.token).await.unwrap();
    assert_eq!(hello(&mut d, 0).await["t"], "welcome", "a slot frees when a socket closes");

    // a binary frame is a protocol error
    d.send(Message::Binary(vec![1, 2, 3].into())).await.unwrap();
    assert_eq!(close_code(&mut d).await, Some(4400));
}

#[tokio::test]
async fn cursor_below_compaction_is_refused_with_4410() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "compact@example.org", PW).await;
    let api = server.api();
    submit(&api, &user.first.token, &ops(10, 10), None).await;
    api.post("/v1/snapshots", json!({"seq": 5, "locator": b64(b"loc")}), Some(&user.first.token))
        .await;
    server.clock.advance(40 * 86_400);
    tdrive_server::oplog::compact_all(&server.state).await.unwrap();
    let mut ws = connect(&server, &user.first.token).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 2}).to_string().into())).await.unwrap();
    assert_eq!(
        next_json(&mut ws).await.unwrap(),
        json!({"t": "error", "code": "cursor_compacted"})
    );
    assert_eq!(close_code(&mut ws).await, Some(4410));
    let mut ws = connect(&server, &user.first.token).await.unwrap();
    assert_eq!(hello(&mut ws, 5).await["compacted_through"], 5);
}

/// A client that stops reading must not make the server buffer without bound: heads coalesce
/// in a `watch`, the next frame is produced only after the previous one was written, and a
/// write blocked for `ws_slow_consumer_secs` closes the socket with 4008. Other connections of
/// the same account keep receiving.
#[tokio::test]
async fn slow_consumer_is_closed_and_does_not_block_others() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.ws_slow_consumer_secs = 2;
        c.limits.op_rate_burst = 1e9;
    })
    .await;
    let user = User::signup(&server, "slow@example.org", PW).await;
    let reader_session = user.login(&server, "ios").await;
    let api = server.api();

    // a tiny client receive buffer makes the kernel buffers fill quickly
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let stream = socket.connect(server.addr).await.unwrap();
    let config = WebSocketConfig::default();
    let (mut slow, _) =
        tokio_tungstenite::client_async_with_config(request, stream, Some(config)).await.unwrap();
    slow.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();

    let mut reader = connect(&server, &reader_session.token).await.unwrap();
    hello(&mut reader, 0).await;

    // ~60 KiB inline frames, one per commit; the slow socket stops reading after the hello
    let started = std::time::Instant::now();
    let mut head = 0;
    let mut reader_head = 0;
    while started.elapsed() < Duration::from_secs(20) {
        let r = submit(&api, &reader_session.token, &ops(1, 44 * 1024), None).await;
        head = r.body["head"].as_i64().unwrap();
        // the healthy reader keeps up (it gets head or ops frames)
        while reader_head < head {
            let f = next_json(&mut reader).await.expect("reader stays connected");
            if let Some(h) = f["head"].as_i64() {
                reader_head = h;
            }
            if f["t"] == "head" {
                // fell behind: catch up and ack
                ws_ack(&mut reader, h_of(&f)).await;
            }
        }
        if server.state.hub.connections(&uuid_bytes(&user.first.account_id)) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        server.state.hub.connections(&uuid_bytes(&user.first.account_id)),
        1,
        "the slow socket was dropped (head {head}) while the reader stayed"
    );
    // the slow client finally reads: buffered frames, then the 4008 close (or a reset if the
    // close frame itself could not be written)
    let code = close_code_drain(&mut slow).await;
    eprintln!("slow consumer closed after head {head} with {code:?} in {:?}", started.elapsed());
    assert!(matches!(code, Some(4008) | None), "{code:?}");
}

async fn ws_ack(ws: &mut Ws, seq: i64) {
    ws.send(Message::Text(json!({"t": "ack", "seq": seq}).to_string().into())).await.unwrap();
}

fn h_of(f: &Value) -> i64 {
    f["head"].as_i64().unwrap()
}

fn uuid_bytes(text: &str) -> [u8; 16] {
    tdrive_server::crypto::parse_uuid(text).unwrap()
}

async fn close_code_drain<S>(ws: &mut WebSocketStream<S>) -> Option<u16>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next()).await.expect("ends") {
            Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
            Some(Ok(_)) => {}
            Some(Err(_)) | None => return None,
        }
    }
}

#[tokio::test]
async fn shutdown_closes_sockets_with_1001() {
    let mut server = TestServer::start().await;
    let user = User::signup(&server, "bye@example.org", PW).await;
    let mut ws = connect(&server, &user.first.token).await.unwrap();
    hello(&mut ws, 0).await;
    let closing = tokio::spawn(async move { close_code(&mut ws).await });
    server.stop().await;
    assert_eq!(closing.await.unwrap(), Some(1001));
}
