// SPDX-License-Identifier: AGPL-3.0-or-later
//! Op log over HTTP: ordering, idempotency, every rejection rule,
//! paging, limits, snapshots and compaction.

mod common;

use std::collections::HashSet;

use common::*;
use reqwest::StatusCode;
use serde_json::json;

const PW: &str = "op log password";

fn ops(n: usize, size: usize) -> Vec<(String, Vec<u8>)> {
    (0..n).map(|_| (uuid(), random::<32>().iter().cycle().take(size).copied().collect())).collect()
}

#[tokio::test]
async fn submit_assigns_gapless_sequences_and_returns_payloads_verbatim() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "seq@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();

    let batch = ops(3, 100);
    let r = submit(&api, &user.first.token, &batch, None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["head"], 3);
    let results = r.body["results"].as_array().unwrap();
    for (i, res) in results.iter().enumerate() {
        assert_eq!(res["client_op_id"], batch[i].0.as_str());
        assert_eq!(res["seq"], i64::try_from(i).unwrap() + 1);
        assert_eq!(res["duplicate"], false);
    }
    let r = submit(&api, &phone.token, &ops(2, 10), None).await;
    assert_eq!(r.body["head"], 5);

    let (all, _) = fetch_all(&api, &phone.token, 0, 1000).await;
    assert_eq!(
        all.iter().map(|o| o["seq"].as_i64().unwrap()).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    for (op, (id, payload)) in all.iter().zip(&batch) {
        assert_eq!(op["client_op_id"], id.as_str());
        assert_eq!(unb64(op["payload"].as_str().unwrap()), *payload, "byte-for-byte");
        assert_eq!(op["device_id"], user.first.device_id.as_str(), "device id from the session");
        assert!(op["received_at"].as_i64().unwrap() > 0);
    }
    assert_eq!(all[3]["device_id"], phone.device_id.as_str());
    let r = api.get("/v1/ops/head", Some(&phone.token)).await;
    assert_eq!(r.body, json!({"head": 5, "compacted_through": 0, "latest_snapshot": null}));

    // accounts are isolated
    let other = User::signup(&server, "iso@example.org", PW).await;
    let r = submit(&api, &other.first.token, &ops(1, 10), None).await;
    assert_eq!(r.body["head"], 1);
    let r = api.get("/v1/ops?after=0", Some(&other.first.token)).await;
    assert_eq!(r.body["ops"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn retries_are_idempotent_and_conflicting_reuse_is_rejected() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "idem@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    let first = ops(2, 50);
    let r = submit(&api, token, &first, None).await;
    assert_eq!(r.body["head"], 2);

    // exact retry: same seqs, duplicate = true, head unchanged
    let r = submit(&api, token, &first, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["head"], 2);
    assert!(r.body["results"].as_array().unwrap().iter().all(|x| x["duplicate"] == true));
    assert_eq!(r.body["results"][1]["seq"], 2);

    // a retry mixed with new ops: old ones keep their seq, new ones are appended in order
    let mut mixed = vec![first[1].clone()];
    mixed.extend(ops(2, 50));
    let r = submit(&api, token, &mixed, None).await;
    let seqs: Vec<_> = r.body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["seq"].as_i64().unwrap(), x["duplicate"].as_bool().unwrap()))
        .collect();
    assert_eq!(seqs, vec![(2, true), (3, false), (4, false)]);

    // same id, different payload: 409 and nothing of the batch is stored
    let conflicting = vec![(uuid(), vec![1; 10]), (first[0].0.clone(), vec![9; 10])];
    let r = submit(&api, token, &conflicting, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "idempotency_conflict"));
    let r = api.get("/v1/ops/head", Some(token)).await;
    assert_eq!(r.body["head"], 4, "all-or-nothing");

    // a retried compare-and-swap batch stays idempotent although the head moved
    let cas = ops(1, 10);
    let r = submit(&api, token, &cas, Some(4)).await;
    assert_eq!(r.body["head"], 5);
    let r = submit(&api, token, &cas, Some(4)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["results"][0]["seq"], 5);
}

#[tokio::test]
async fn expected_head_is_compare_and_swap() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "cas@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    submit(&api, token, &ops(3, 10), None).await;
    let r = submit(&api, token, &ops(1, 10), Some(2)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "head_mismatch"));
    assert_eq!(r.body["head"], 3);
    let r = submit(&api, token, &ops(1, 10), Some(3)).await;
    assert_eq!((r.status, &r.body["head"]), (StatusCode::OK, &json!(4)));
}

#[tokio::test]
async fn every_validation_rule_rejects_the_whole_request() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.op_payload_max_bytes = 1024;
        c.limits.op_batch_max_ops = 5;
        c.limits.op_request_max_bytes = 16 * 1024;
    })
    .await;
    let user = User::signup(&server, "rules@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    let cases = [
        (json!({"ops": []}), StatusCode::BAD_REQUEST, "invalid_request"),
        (json!({}), StatusCode::BAD_REQUEST, "invalid_request"),
        (
            json!({"ops": [{"client_op_id": "nope", "payload": b64(b"x")}]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"ops": [{"client_op_id": uuid(), "payload": "not base64!"}]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"ops": [{"client_op_id": uuid(), "payload": b64(b"x") + "="}]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"ops": [{"client_op_id": uuid(), "payload": ""}]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"ops": [{"client_op_id": uuid(), "payload": b64(&[0; 1025])}]}),
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ),
        (
            json!({"ops": (0..6).map(|_| json!({"client_op_id": uuid(), "payload": b64(b"x")})).collect::<Vec<_>>()}),
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ),
        (
            json!({"ops": [{"client_op_id": uuid(), "payload": b64(b"x")}], "expected_head": -1}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"ops": (0..4).map(|_| json!({"client_op_id": uuid(), "payload": b64(&[0; 1000]).repeat(5)})).collect::<Vec<_>>()}),
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
        ),
    ];
    for (body, status, code) in cases {
        let r = api.post("/v1/ops", body.clone(), Some(token)).await;
        assert_eq!((r.status, r.code()), (status, code), "{body}");
        assert_eq!(r.headers["content-type"], "application/problem+json");
    }
    let id = uuid();
    let r = api
        .post("/v1/ops", json!({"ops": [{"client_op_id": id, "payload": b64(b"a")}, {"client_op_id": id, "payload": b64(b"a")}]}), Some(token))
        .await;
    assert_eq!(r.code(), "invalid_request", "duplicate id inside one batch");
    assert_eq!(api.get("/v1/ops/head", Some(token)).await.body["head"], 0, "nothing stored");
    assert_eq!(api.get("/v1/ops", None).await.status, StatusCode::UNAUTHORIZED);
    for q in ["after=-1", "after=x", "limit=0", "limit=1001"] {
        let r = api.get(&format!("/v1/ops?{q}"), Some(token)).await;
        assert_eq!(r.code(), "invalid_request", "{q}");
    }
}

#[tokio::test]
async fn quota_and_rate_limits_per_account() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.op_log_max_bytes_per_account = 1000;
        c.limits.op_rate_burst = 10.0;
        c.limits.op_rate_per_sec = 0.5;
    })
    .await;
    let user = User::signup(&server, "quota@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    assert_eq!(submit(&api, token, &ops(1, 900), None).await.status, StatusCode::OK);
    let r = submit(&api, token, &ops(1, 101), None).await;
    assert_eq!((r.status, r.code()), (StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"));
    assert_eq!(
        submit(&api, token, &ops(1, 100), None).await.status,
        StatusCode::OK,
        "exactly at the quota"
    );
    let r = api.get("/v1/account", Some(token)).await;
    assert_eq!(r.body["usage"]["op_bytes"], 1000);

    // 3 tokens used; a batch of 8 exceeds the remaining 7
    let r = submit(&api, token, &ops(8, 1), None).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    assert!(r.headers["retry-after"].to_str().unwrap().parse::<u64>().unwrap() >= 2);
    // another account is unaffected
    let other = User::signup(&server, "quota2@example.org", PW).await;
    assert_eq!(submit(&api, &other.first.token, &ops(8, 1), None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn paging_across_many_batches_with_count_and_byte_limits() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.op_page_max_bytes = 64 * 1024;
    })
    .await;
    let user = User::signup(&server, "pages@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    let mut submitted = Vec::new();
    for _ in 0..40 {
        let batch = ops(25, 200);
        assert_eq!(submit(&api, token, &batch, None).await.status, StatusCode::OK);
        submitted.extend(batch);
    }
    // count-limited pages
    let (all, pages) = fetch_all(&api, token, 0, 7).await;
    assert_eq!(all.len(), 1000);
    assert_eq!(pages, 1000usize.div_ceil(7));
    for (i, op) in all.iter().enumerate() {
        assert_eq!(op["seq"].as_i64().unwrap(), i64::try_from(i).unwrap() + 1);
        assert_eq!(op["client_op_id"], submitted[i].0.as_str());
    }
    // byte-limited pages: 200-byte payloads, 64 KiB pages → far fewer than 1000 per page
    let r = api.get("/v1/ops?after=0&limit=1000", Some(token)).await;
    let n = r.body["ops"].as_array().unwrap().len();
    assert!(n > 50 && n < 1000, "page of {n} ops");
    assert_eq!(r.body["has_more"], true);
    // resume from the middle
    let r = api.get("/v1/ops?after=990&limit=1000", Some(token)).await;
    assert_eq!(r.body["ops"].as_array().unwrap().len(), 10);
    assert_eq!(r.body["has_more"], false);
    // beyond the head: empty, no error
    let r = api.get("/v1/ops?after=5000", Some(token)).await;
    assert_eq!(
        (r.status, r.body["ops"].as_array().unwrap().len(), &r.body["has_more"]),
        (StatusCode::OK, 0, &json!(false))
    );
    // a single op larger than the byte budget is still delivered alone
    let big = ops(1, 60 * 1024);
    submit(&api, token, &big, None).await;
    let r = api.get("/v1/ops?after=1000", Some(token)).await;
    assert_eq!(r.body["ops"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_submitters_get_a_total_order_without_gaps() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "race@example.org", PW).await;
    let mut tokens = vec![user.first.token.clone()];
    for p in ["ios", "ipados", "macos"] {
        tokens.push(user.login(&server, p).await.token);
    }
    let api = server.api();
    let mut tasks = Vec::new();
    for t in 0..12 {
        let api = api.clone();
        let token = tokens[t % tokens.len()].clone();
        tasks.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            for _ in 0..15 {
                let batch = ops(1 + t % 4, 64);
                let r = submit(&api, &token, &batch, None).await;
                assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
                for res in r.body["results"].as_array().unwrap() {
                    mine.push((
                        res["client_op_id"].as_str().unwrap().to_owned(),
                        res["seq"].as_i64().unwrap(),
                    ));
                }
            }
            mine
        }));
    }
    let mut assigned = Vec::new();
    for t in tasks {
        assigned.extend(t.await.unwrap());
    }
    let (all, _) = fetch_all(&api, &tokens[0], 0, 1000).await;
    let total = assigned.len();
    assert_eq!(all.len(), total);
    let seqs: HashSet<i64> = assigned.iter().map(|(_, s)| *s).collect();
    assert_eq!(seqs.len(), total, "no seq handed out twice");
    assert_eq!(seqs, (1..=i64::try_from(total).unwrap()).collect(), "gapless");
    for (id, seq) in &assigned {
        assert_eq!(
            all[usize::try_from(*seq).unwrap() - 1]["client_op_id"],
            id.as_str(),
            "own op at its assigned seq"
        );
    }
}

/// Compaction uses only snapshots of devices that belong to the account.
#[tokio::test]
async fn a_snapshot_of_a_removed_device_deletes_nothing() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "removed@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    submit(&api, token, &ops(10, 100), None).await;
    let other = user.login(&server, "macos").await;
    let snapshot = |seq: i64| json!({"seq": seq, "locator": b64(b"locator")});
    let r = api.post("/v1/snapshots", snapshot(10), Some(&other.token)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    // Removed before the snapshot is old enough to count.
    server.clock.advance(5 * 86_400);
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 0);
    let r = api.delete(&format!("/v1/devices/{}", other.device_id), Some(token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    server.clock.advance(40 * 86_400);
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 0);
    let r = api.get("/v1/ops?after=0", Some(token)).await;
    assert_eq!(r.body["ops"].as_array().unwrap().len(), 10, "the whole history is there");

    submit(&api, token, &ops(5, 100), None).await;
    // one registration per interval (1 s in these tests)
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let r = api.post("/v1/snapshots", snapshot(12), Some(token)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    server.clock.advance(40 * 86_400);
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 12);
}

#[tokio::test]
async fn snapshots_and_compaction() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "snap@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    for _ in 0..10 {
        submit(&api, token, &ops(10, 100), None).await;
    }
    let locator = b64(&seal(&user.keys.master_key, b"meta/snapshot-60", b"locator"));
    assert_eq!(api.get("/v1/snapshots/latest", Some(token)).await.status, StatusCode::NOT_FOUND);
    let r = api.post("/v1/snapshots", json!({"seq": 101, "locator": locator}), Some(token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "snapshot_out_of_order"), "above head");
    // attempts count against the 1-per-interval limit (1 s in these tests)
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let r = api.post("/v1/snapshots", json!({"seq": 60, "locator": locator}), Some(token)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = api.post("/v1/snapshots", json!({"seq": 50, "locator": locator}), Some(token)).await;
    assert!(matches!(r.status, StatusCode::CONFLICT | StatusCode::TOO_MANY_REQUESTS));
    let r = api.get("/v1/snapshots/latest", Some(token)).await;
    assert_eq!(
        (r.body["seq"].as_i64(), r.body["locator"].as_str()),
        (Some(60), Some(locator.as_str()))
    );
    assert_eq!(r.body["device_id"], user.first.device_id.as_str());

    // too young: nothing compacted
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 0);
    // snapshot older than 7 days but ops younger than 30 days: still nothing
    server.clock.advance(8 * 86_400);
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 0);
    // ops older than the retention window: everything up to the snapshot goes
    server.clock.advance(31 * 86_400);
    assert_eq!(tdrive_server::oplog::compact_all(&server.state).await.unwrap(), 60);
    let r = api.get("/v1/ops/head", Some(token)).await;
    assert_eq!(
        (r.body["head"].as_i64(), r.body["compacted_through"].as_i64()),
        (Some(100), Some(60))
    );
    assert_eq!(r.body["latest_snapshot"]["seq"], 60);
    let r = api.get("/v1/account", Some(token)).await;
    assert_eq!(r.body["usage"]["op_bytes"], 40 * 100, "bytes released");

    let r = api.get("/v1/ops?after=59", Some(token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::GONE, "cursor_compacted"));
    assert_eq!(r.body["latest_snapshot"]["seq"], 60);
    let r = api.get("/v1/ops?after=60", Some(token)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["ops"][0]["seq"], 61);

    // a compacted id can no longer be recognised as a retry (documented, 3.3); others still are
    let r = submit(&api, token, &ops(1, 10), None).await;
    assert_eq!(r.body["head"], 101);
}

#[tokio::test]
async fn snapshot_registrations_are_rate_limited() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.snapshot_min_interval_secs = 60;
    })
    .await;
    let user = User::signup(&server, "snaprl@example.org", PW).await;
    let api = server.api();
    let token = &user.first.token;
    submit(&api, token, &ops(5, 10), None).await;
    let r = api.post("/v1/snapshots", json!({"seq": 2, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = api.post("/v1/snapshots", json!({"seq": 3, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
}
