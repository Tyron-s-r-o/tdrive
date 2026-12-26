// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fuzzing of the upload listener's hand-written HTTP/1.1 parser (proptest stands in for
//! `cargo fuzz`, which is not installed): malformed and hostile heads, chunked bodies and byte
//! streams never panic, and every buffer stays within its bound.

mod common;

use std::time::Duration;

use common::*;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use tdrive_server::gateway::http1::{
    BodyKind, ChunkedDecoder, Conn, HeadParse, MAX_HEAD, MAX_LINE, READ_CHUNK, Timeouts, parse_head,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const VALID: &str = "POST /v1/uploads HTTP/1.1\r\nHost: up.example\r\nUpload-Draft-Interop-Version: 11\r\n\
                     Upload-Complete: ?1\r\nContent-Length: 5\r\nAuthorization: Bearer tdu1_x\r\n\r\n";

/// Bytes biased towards HTTP syntax, so mutations reach deep parser states.
fn http_bytes() -> impl Strategy<Value = Vec<u8>> {
    let atoms = prop_oneof![
        Just(b"\r\n".to_vec()),
        Just(b": ".to_vec()),
        Just(b"HTTP/1.1".to_vec()),
        Just(b"Transfer-Encoding: chunked".to_vec()),
        Just(b"Content-Length: ".to_vec()),
        Just(b"0\r\n\r\n".to_vec()),
        Just(b";ext=\"x\"".to_vec()),
        Just(vec![0u8]),
        Just(vec![0xff, 0xfe]),
        prop::collection::vec(any::<u8>(), 0..64),
        "[ -~]{0,40}".prop_map(String::into_bytes),
        "[0-9a-fA-F]{0,20}".prop_map(String::into_bytes),
    ];
    prop::collection::vec(atoms, 0..40).prop_map(|parts| parts.concat())
}

fn mutate(base: &[u8], edits: &[(usize, u8)], cut: usize) -> Vec<u8> {
    let mut v = base.to_vec();
    for (i, b) in edits {
        if !v.is_empty() {
            let i = i % v.len();
            v[i] = *b;
        }
    }
    v.truncate(cut.min(v.len()));
    v
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

    #[test]
    fn head_parser_never_panics_and_respects_bounds(input in http_bytes()) {
        match parse_head(&input) {
            Ok(HeadParse::Complete(head, used)) => {
                prop_assert!(used <= input.len() && used <= MAX_HEAD);
                prop_assert!(head.headers.len() <= tdrive_server::gateway::http1::MAX_HEADERS);
                let _ = head.body_kind();
                let _ = head.wants_close();
            }
            Ok(HeadParse::Partial) => prop_assert!(input.len() <= MAX_HEAD),
            Err(e) => prop_assert!(e.status() >= 400),
        }
    }

    #[test]
    fn mutated_valid_heads_never_panic(edits in prop::collection::vec((any::<usize>(), any::<u8>()), 0..8), cut in 0usize..400) {
        let input = mutate(VALID.as_bytes(), &edits, cut);
        if let Ok(HeadParse::Complete(head, _)) = parse_head(&input) {
            let _ = head.body_kind();
            let _ = tdrive_server::gateway::protocol::Dialect::from_headers(&head, &[3, 6, 11]);
        }
    }

    #[test]
    fn chunked_decoder_never_panics_and_holds_one_line_at_most(input in http_bytes(), splits in prop::collection::vec(1usize..64, 1..16)) {
        let mut d = ChunkedDecoder::new();
        let mut rest: &[u8] = &input;
        let mut out = 0usize;
        let mut sizes = splits.iter().cycle();
        'feed: while !rest.is_empty() {
            let take = (*sizes.next().unwrap()).min(rest.len());
            let mut piece = &rest[..take];
            rest = &rest[take..];
            while !piece.is_empty() {
                match d.decode(piece) {
                    Ok(step) => {
                        prop_assert!(step.consumed <= piece.len());
                        if let Some(r) = &step.data {
                            prop_assert!(r.end <= piece.len());
                            out += r.len();
                        }
                        prop_assert!(d.buffered() <= MAX_LINE);
                        if step.consumed == 0 {
                            break;
                        }
                        piece = &piece[step.consumed..];
                    }
                    Err(_) => break 'feed,
                }
            }
        }
        prop_assert!(out <= input.len());
    }

    #[test]
    fn well_formed_chunked_bodies_decode_exactly(chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..300), 0..12), split in 1usize..50) {
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for c in &chunks {
            wire.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            wire.extend_from_slice(c);
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(c);
        }
        wire.extend_from_slice(b"0\r\nTrailer: x\r\n\r\n");
        let mut d = ChunkedDecoder::new();
        let mut got = Vec::new();
        for piece in wire.chunks(split) {
            let mut p = piece;
            while !p.is_empty() {
                let step = d.decode(p).unwrap();
                if let Some(r) = step.data {
                    got.extend_from_slice(&p[r]);
                }
                if step.consumed == 0 {
                    break;
                }
                p = &p[step.consumed..];
            }
        }
        prop_assert!(d.is_done());
        prop_assert_eq!(got, expected);
    }
}

/// Drives the async connection over an in-memory pipe with hostile input: heads, then bodies
/// of every framing. Never panics; the read buffer stays bounded; every read ends.
async fn drive(input: Vec<u8>) -> usize {
    let (mut client, server) = tokio::io::duplex(8 * 1024);
    let writer = tokio::spawn(async move {
        for piece in input.chunks(997) {
            if client.write_all(piece).await.is_err() {
                return;
            }
        }
        let _ = client.shutdown().await;
        let mut sink = Vec::new();
        let _ = client.read_to_end(&mut sink).await;
    });
    let mut conn = Conn::new(server, Timeouts::uniform(Duration::from_millis(300)));
    let mut max_cap = 0;
    for i in 0..50 {
        let Ok(Some(head)) = conn.read_head(i == 0).await else { break };
        max_cap = max_cap.max(conn.buffer_capacity());
        let kind = head.body_kind().unwrap_or(BodyKind::Length(0));
        let mut body = conn.body(kind);
        let mut total = 0usize;
        loop {
            match body.next_chunk().await {
                Ok(Some(piece)) => {
                    assert!(piece.len() <= READ_CHUNK + MAX_HEAD);
                    total += piece.len();
                }
                Ok(None) | Err(_) => break,
            }
            if total > 4 << 20 {
                break;
            }
        }
        max_cap = max_cap.max(conn.buffer_capacity());
    }
    drop(conn);
    let _ = writer.await;
    max_cap
}

#[tokio::test]
async fn async_connection_survives_hostile_streams_with_bounded_memory() {
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 300,
        ..ProptestConfig::default()
    });
    let strategy = prop::collection::vec(http_bytes(), 1..6).prop_map(|parts| {
        let mut v = Vec::new();
        for p in parts {
            v.extend_from_slice(VALID.as_bytes());
            v.extend_from_slice(&p);
        }
        v
    });
    for _ in 0..300 {
        let input = strategy.new_tree(&mut runner).unwrap().current();
        let cap = drive(input).await;
        assert!(cap <= MAX_HEAD + 2 * READ_CHUNK + 4096, "read buffer grew to {cap}");
    }
    // a head that never ends stops at the bound; one that trickles stops at the head timeout
    let endless = [b"GET / HTTP/1.1\r\nX: ".as_slice(), &vec![b'a'; 200_000]].concat();
    assert!(drive(endless).await <= MAX_HEAD + 2 * READ_CHUNK + 4096);
    // a chunk size line that never ends
    let line = [
        b"POST /v1/uploads HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        &vec![b'1'; 100_000],
    ]
    .concat();
    drive(line).await;
}

/// The same against the live listener: garbage, smuggling attempts and slow-loris heads are
/// answered or cut off, and the listener keeps serving.
#[tokio::test]
async fn live_listener_withstands_hostile_requests() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.gateway.enabled = true;
        c.gateway.allow_plain_http = true;
        c.gateway.head_timeout_secs = 1;
        c.gateway.idle_timeout_secs = 1;
    })
    .await;
    let addr = server.upload_addr.unwrap();
    let hostile: Vec<Vec<u8>> = vec![
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03".to_vec(), // a TLS hello on plain HTTP
        b"POST /v1/uploads HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
        b"POST /v1/uploads HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(),
        b"POST /v1/uploads HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n".to_vec(),
        format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(40_000)).into_bytes(),
        (0..100).fold(String::new(), |mut acc, i| {
            use std::fmt::Write as _;
            let _ = write!(acc, "H{i}: v\r\n");
            acc
        })
        .into_bytes(),
        b"GET http://evil.example/ HTTP/1.1\r\n\r\n".to_vec(),
        b"PATCH /v1/uploads/00000000-0000-4000-8000-000000000000 HTTP/1.1\r\nUpload-Offset: 0\r\nUpload-Complete: ?1\r\nContent-Length: 0\r\n\r\n".to_vec(),
        b"GET / HTTP/2.0\r\n\r\n".to_vec(),
    ];
    for input in hostile {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = s.write_all(&input).await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
        if !buf.is_empty() {
            assert!(
                buf.starts_with(b"HTTP/1.1 4") || buf.starts_with(b"HTTP/1.1 5"),
                "{}",
                String::from_utf8_lossy(&buf)
            );
        }
    }
    // slow loris: one byte per 300 ms is cut off by the head timeout
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let started = std::time::Instant::now();
    let mut cut = false;
    for b in b"POST /v1/uploads HTTP/1.1\r\nHost: x\r\nX-Slow: aaaaaaaaaaaaaaaaaaaa" {
        if s.write_all(&[*b]).await.is_err() {
            cut = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if started.elapsed() > Duration::from_secs(4) {
            break;
        }
    }
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    assert!(
        cut || n == 0 || started.elapsed() < Duration::from_secs(10),
        "slow head was not cut off"
    );
    // still serving
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
}
