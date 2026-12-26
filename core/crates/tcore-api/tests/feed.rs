// SPDX-License-Identifier: Apache-2.0
//! The WebSocket feed against the real server: live delivery, forced disconnects, server restart,
//! revocation, signals mode, a slow consumer and clean shutdown.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tcore_api::{
    AccountEvent, ApiClient, ConnectionState, Disconnect, Feed, FeedEnd, FeedEvent, FeedMode,
    FeedObserver, FeedOptions, NewOp, OpId, Platform,
};
use tcore_crypto::{OsRandom, SecureRandom};

fn fast() -> FeedOptions {
    FeedOptions {
        backoff: tcore_api::Backoff::new(
            Duration::from_millis(100),
            Duration::from_millis(800),
            Duration::from_millis(20),
        ),
        shutdown_jitter: Duration::from_millis(300),
        handshake_timeout: Duration::from_secs(5),
        ..FeedOptions::default()
    }
}

#[derive(Default)]
struct States(Mutex<Vec<ConnectionState>>);

impl FeedObserver for States {
    fn connection_state_changed(&self, state: &ConnectionState) {
        self.0.lock().unwrap().push(state.clone());
    }
}

impl States {
    fn snapshot(&self) -> Vec<ConnectionState> {
        self.0.lock().unwrap().clone()
    }

    async fn wait_connected(&self, count: usize) {
        for _ in 0..400 {
            if self
                .snapshot()
                .iter()
                .filter(|s| matches!(s, ConnectionState::Connected { .. }))
                .count()
                >= count
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("not connected {count} times: {:?}", self.snapshot());
    }
}

fn ops(n: usize) -> Vec<NewOp> {
    (0..n)
        .map(|_| {
            let mut payload = vec![0u8; 64];
            OsRandom.fill(&mut payload).unwrap();
            NewOp { client_op_id: OpId::random(&mut OsRandom).unwrap(), payload }
        })
        .collect()
}

/// Collects op seqs from the feed until `until` is delivered; asserts strict +1 order.
async fn collect(feed: &mut Feed, next_expected: &mut u64, until: u64) -> Vec<AccountEvent> {
    let mut events = Vec::new();
    while *next_expected <= until {
        let event = tokio::time::timeout(Duration::from_secs(20), feed.next())
            .await
            .unwrap_or_else(|_| panic!("feed stalled before seq {next_expected}"))
            .expect("feed ended");
        match event {
            FeedEvent::Ops(batch) => {
                for op in batch.ops {
                    assert_eq!(op.seq, *next_expected, "no gaps, no duplicates");
                    *next_expected += 1;
                }
            }
            FeedEvent::Account(e) => events.push(e),
            other => panic!("unexpected {other:?}"),
        }
    }
    events
}

async fn two_devices(
    server: &TestServer,
    url_b: &str,
) -> (ApiClient, ApiClient, tcore_api::SignedIn) {
    let a = client(&server.url());
    let email = email();
    signup(server, &a, &email, "pw").await;
    let b = client(url_b);
    let signed = b.login(&email, &password("pw"), &device(Platform::Ios), &tok()).await.unwrap();
    (a, b, signed)
}

#[tokio::test(flavor = "multi_thread")]
async fn live_delivery_and_catch_up_from_a_cursor() {
    let server = TestServer::start().await;
    let (a, b, _) = two_devices(&server, &server.url()).await;
    a.submit_ops(&ops(7), None, &tok()).await.unwrap();
    // Subscribe at 3: 4..=7 come by HTTP catch-up, later ops inline.
    let states = Arc::new(States::default());
    let mut feed = b.subscribe(3, fast(), Some(states.clone())).unwrap();
    let mut next = 4;
    collect(&mut feed, &mut next, 7).await;
    for round in 0..5 {
        a.submit_ops(&ops(round + 1), None, &tok()).await.unwrap();
    }
    collect(&mut feed, &mut next, 7 + 15).await;
    // Account events arrive too.
    let c = client(&server.url());
    let email = a.account(&tok()).await.unwrap().email;
    let signed = c.login(&email, &password("pw"), &device(Platform::Macos), &tok()).await.unwrap();
    let event = tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap().unwrap();
    assert_eq!(event, FeedEvent::Account(AccountEvent::DeviceAdded(signed.device_id)));
    feed.shutdown().await;
    let states = states.snapshot();
    assert!(matches!(states.first(), Some(ConnectionState::Connecting { attempt: 0 })));
    assert!(matches!(states.last(), Some(ConnectionState::Stopped)));
}

#[tokio::test(flavor = "multi_thread")]
async fn forced_disconnects_resume_without_gaps_or_duplicates() {
    let server = TestServer::start().await;
    let proxy = Proxy::start(server.port).await;
    let (a, b, _) = two_devices(&server, &proxy.url()).await;
    let states = Arc::new(States::default());
    let mut feed = b.subscribe(0, fast(), Some(states.clone())).unwrap();
    let mut next = 1;
    a.submit_ops(&ops(5), None, &tok()).await.unwrap();
    collect(&mut feed, &mut next, 5).await;
    for round in 1..=4usize {
        proxy.sever();
        // Ops written while the device is disconnected come by HTTP after the reconnect.
        a.submit_ops(&ops(10), None, &tok()).await.unwrap();
        collect(&mut feed, &mut next, 5 + 10 * round as u64).await;
        states.wait_connected(round + 1).await;
    }
    // reconnect_now reconnects at once and also resumes.
    feed.reconnect_now();
    a.submit_ops(&ops(3), None, &tok()).await.unwrap();
    collect(&mut feed, &mut next, 48).await;
    let s = states.snapshot();
    assert!(s.iter().any(|s| matches!(
        s,
        ConnectionState::Waiting { cause: Disconnect::ReconnectRequested, .. }
    )));
    assert!(s.iter().any(|s| matches!(
        s,
        ConnectionState::Waiting { cause: Disconnect::Error(_) | Disconnect::Closed { .. }, .. }
    )));
    feed.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn server_restart_mid_stream() {
    let mut server = TestServer::start().await;
    let (a, b, _) = two_devices(&server, &server.url()).await;
    let states = Arc::new(States::default());
    let mut feed = b.subscribe(0, fast(), Some(states.clone())).unwrap();
    let mut next = 1;
    a.submit_ops(&ops(6), None, &tok()).await.unwrap();
    collect(&mut feed, &mut next, 6).await;

    server.stop().await;
    // While the server is down the feed keeps trying; nothing is delivered.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        states.snapshot().iter().any(|s| matches!(
            s,
            ConnectionState::Waiting { cause: Disconnect::ServerShutdown, .. }
        ))
    );
    server.restart().await;
    a.submit_ops(&ops(9), None, &tok()).await.unwrap();
    collect(&mut feed, &mut next, 15).await;
    states.wait_connected(2).await;
    a.submit_ops(&ops(2), None, &tok()).await.unwrap();
    collect(&mut feed, &mut next, 17).await;
    feed.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_sessions_end_the_feed() {
    let server = TestServer::start().await;
    let (a, b, signed) = two_devices(&server, &server.url()).await;
    let mut feed = b.subscribe(0, fast(), None).unwrap();
    a.submit_ops(&ops(1), None, &tok()).await.unwrap();
    let mut next = 1;
    collect(&mut feed, &mut next, 1).await;
    a.remove_device(signed.device_id, &tok()).await.unwrap();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap().unwrap() {
            FeedEvent::Ended(end) => break end,
            FeedEvent::Account(_) => {}
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(end, FeedEnd::DeviceRemoved);
    assert!(feed.next().await.is_none());

    // Logout of the subscribing device: session revoked.
    let mut feed = a.subscribe(1, fast(), None).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    a.logout(&tok()).await.unwrap();
    let end = loop {
        if let FeedEvent::Ended(end) =
            tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap().unwrap()
        {
            break end;
        }
    };
    assert_eq!(end, FeedEnd::SessionExpired);
}

#[tokio::test(flavor = "multi_thread")]
async fn signals_mode_reports_heads_and_takes_acks() {
    let server = TestServer::start().await;
    let (a, b, _) = two_devices(&server, &server.url()).await;
    a.submit_ops(&ops(2), None, &tok()).await.unwrap();
    let options = FeedOptions { mode: FeedMode::Signals, ..fast() };
    let mut feed = b.subscribe(0, options, None).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap(),
        Some(FeedEvent::Head(2))
    );
    let page = b.fetch_ops(0, 100, &tok()).await.unwrap();
    feed.ack(page.head);
    a.submit_ops(&ops(3), None, &tok()).await.unwrap();
    let mut head = 0;
    while head < 5 {
        match tokio::time::timeout(Duration::from_secs(10), feed.next()).await.unwrap().unwrap() {
            FeedEvent::Head(h) => {
                assert!(h > head, "heads only grow");
                head = h;
            }
            FeedEvent::Account(_) => {}
            other => panic!("{other:?}"),
        }
    }
    feed.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_consumer_gets_everything_with_a_bounded_buffer() {
    let server = TestServer::start().await;
    let (a, b, _) = two_devices(&server, &server.url()).await;
    let options = FeedOptions { buffer: 1, page_limit: 10, ..fast() };
    let mut feed = b.subscribe(0, options, None).unwrap();
    for _ in 0..30 {
        a.submit_ops(&ops(5), None, &tok()).await.unwrap();
    }
    // The consumer only starts reading now; the feed waited instead of buffering.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut next = 1;
    collect(&mut feed, &mut next, 150).await;
    feed.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_feed_stops_it() {
    let server = TestServer::start().await;
    let (_a, b, _) = two_devices(&server, &server.url()).await;
    let states = Arc::new(States::default());
    let feed = b.subscribe(0, fast(), Some(states.clone())).unwrap();
    states.wait_connected(1).await;
    drop(feed);
    for _ in 0..100 {
        if matches!(states.snapshot().last(), Some(ConnectionState::Stopped)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("feed did not stop: {:?}", states.snapshot());
}
