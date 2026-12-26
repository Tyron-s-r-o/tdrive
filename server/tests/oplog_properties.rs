// SPDX-License-Identifier: AGPL-3.0-or-later
//! Property test: any interleaving of concurrent submissions from several devices — with
//! batches, lost responses (retries) and stale views — yields a gapless total order in which a
//! client verifier accepts every op.
//!
//! Each simulated device builds its ops like `tcore` will: the integrity fields
//! (`device_counter`, `prev_device_op_hash`, `base_seq`, `base_chain_hash`) live inside the
//! AEAD payload, bound by `AAD = "tdrive-op-v1" ‖ account ‖ device ‖ client_op_id`. The server
//! sees none of them; it must only store and return what makes the checks possible.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use reqwest::StatusCode;
use serde_json::{Value, json};

const PW: &str = "property password";

/// The chain of 8.3 check 4: `C_n = H(C_{n-1} ‖ n_le64 ‖ client_op_id ‖ H(payload_n))`.
#[derive(Clone)]
struct Chain {
    hashes: Vec<[u8; 32]>, // hashes[n] = C_n
}

impl Chain {
    fn new(account_id: &str) -> Self {
        Self {
            hashes: vec![sha256(&[b"tdrive-chain-v1".as_slice(), account_id.as_bytes()].concat())],
        }
    }
    fn head(&self) -> i64 {
        i64::try_from(self.hashes.len()).unwrap() - 1
    }
    fn push(&mut self, op: &Value) {
        let n = op["seq"].as_i64().unwrap();
        assert_eq!(n, self.head() + 1, "contiguity (check 5)");
        let id = tdrive_server::crypto::parse_uuid(op["client_op_id"].as_str().unwrap()).unwrap();
        let payload = unb64(op["payload"].as_str().unwrap());
        let prev = *self.hashes.last().unwrap();
        let next = sha256(&[prev.as_slice(), &n.to_le_bytes(), &id, &sha256(&payload)].concat());
        self.hashes.push(next);
    }
    fn at(&self, seq: i64) -> [u8; 32] {
        self.hashes[usize::try_from(seq).unwrap()]
    }
}

#[allow(clippy::struct_field_names)]
struct Device {
    token: String,
    device_id: String,
    counter: u64,
    prev_hash: [u8; 32],
    view: Chain,
    own: Vec<(String, i64, [u8; 32])>,
}

impl Device {
    async fn sync(&mut self, api: &Api) {
        let (ops, _) = fetch_all(api, &self.token, self.view.head(), 1000).await;
        for op in &ops {
            self.view.push(op);
        }
    }

    fn build(&mut self, keys: &Keys, account_id: &str, n: usize) -> Vec<(String, Vec<u8>)> {
        let base_seq = self.view.head();
        let base_chain_hash = self.view.at(base_seq);
        (0..n)
            .map(|_| {
                self.counter += 1;
                let id = uuid();
                let inner = json!({
                    "account_id": account_id,
                    "device_id": self.device_id,
                    "device_counter": self.counter,
                    "prev_device_op_hash": b64(&self.prev_hash),
                    "base_seq": base_seq,
                    "base_chain_hash": b64(&base_chain_hash),
                    "body": {"op": "rename", "item": uuid()},
                });
                let payload = encrypt_op(keys, account_id, &self.device_id, &id, &inner);
                self.prev_hash = sha256(&payload);
                (id, payload)
            })
            .collect()
    }
}

/// The client-side verifier over the complete log.
fn verify(log: &[Value], keys: &Keys, account_id: &str, devices: &[Device]) {
    let mut chain = Chain::new(account_id);
    let mut counters: HashMap<String, (u64, [u8; 32])> = HashMap::new();
    for op in log {
        let n = op["seq"].as_i64().unwrap();
        // 1. AEAD with the outer device_id and client_op_id; 2. header consistency
        let inner = decrypt_op(keys, account_id, op).expect("AEAD opens with the outer labels");
        assert_eq!(inner["account_id"], account_id);
        assert_eq!(inner["device_id"], op["device_id"]);
        // 3. per-device chain
        let device = op["device_id"].as_str().unwrap().to_owned();
        let (last, prev) = counters.get(&device).copied().unwrap_or((0, [0; 32]));
        assert_eq!(
            inner["device_counter"].as_u64().unwrap(),
            last + 1,
            "device counter contiguous"
        );
        assert_eq!(inner["prev_device_op_hash"], b64(&prev), "previous-op hash");
        let payload = unb64(op["payload"].as_str().unwrap());
        counters.insert(device, (last + 1, sha256(&payload)));
        // 4. global chain: the author's view is a prefix of what we see
        let base_seq = inner["base_seq"].as_i64().unwrap();
        assert!(base_seq < n, "base_seq {base_seq} < {n}");
        assert_eq!(
            inner["base_chain_hash"],
            b64(&chain.at(base_seq)),
            "author saw the same history"
        );
        // 5. contiguity (inside push)
        chain.push(op);
    }
    // 6. own ops at exactly their assigned seq with the same payload hash
    for d in devices {
        for (id, seq, hash) in &d.own {
            let op = &log[usize::try_from(*seq).unwrap() - 1];
            assert_eq!(op["client_op_id"], id.as_str());
            assert_eq!(sha256(&unb64(op["payload"].as_str().unwrap())), *hash);
        }
    }
}

#[derive(Debug, Clone)]
struct Step {
    batch: usize,
    retry: bool,
    pause_ms: u64,
    sync_first: bool,
}

fn step() -> impl Strategy<Value = Step> {
    (1usize..6, prop::bool::weighted(0.3), 0u64..4, prop::bool::weighted(0.7)).prop_map(
        |(batch, retry, pause_ms, sync_first)| Step { batch, retry, pause_ms, sync_first },
    )
}

async fn run_case(plans: Vec<Vec<Step>>) {
    let server = TestServer::start().await;
    let user = User::signup(&server, "prop@example.org", PW).await;
    let api = server.api();
    let account_id = user.first.account_id.clone();
    let mut devices = vec![Device {
        token: user.first.token.clone(),
        device_id: user.first.device_id.clone(),
        counter: 0,
        prev_hash: [0; 32],
        view: Chain::new(&account_id),
        own: Vec::new(),
    }];
    for platform in ["ios", "ipados", "macos"].iter().take(plans.len() - 1) {
        let s = user.login(&server, platform).await;
        devices.push(Device {
            token: s.token,
            device_id: s.device_id,
            counter: 0,
            prev_hash: [0; 32],
            view: Chain::new(&account_id),
            own: Vec::new(),
        });
    }

    let mut tasks = Vec::new();
    for (mut device, plan) in devices.into_iter().zip(plans) {
        let api = api.clone();
        let keys = user.keys.clone();
        let account_id = account_id.clone();
        tasks.push(tokio::spawn(async move {
            for s in plan {
                if s.sync_first {
                    device.sync(&api).await;
                }
                let batch = device.build(&keys, &account_id, s.batch);
                let r = submit(&api, &device.token, &batch, None).await;
                assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
                let first: Vec<i64> = r.body["results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x["seq"].as_i64().unwrap())
                    .collect();
                if s.retry {
                    // the response was "lost": the retry must return the same seqs
                    let again = submit(&api, &device.token, &batch, None).await;
                    assert_eq!(again.status, StatusCode::OK);
                    let seqs: Vec<i64> = again.body["results"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x["seq"].as_i64().unwrap())
                        .collect();
                    assert_eq!(seqs, first);
                    assert!(
                        again.body["results"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|x| x["duplicate"] == true)
                    );
                }
                for ((id, payload), seq) in batch.iter().zip(first) {
                    device.own.push((id.clone(), seq, sha256(payload)));
                }
                tokio::time::sleep(Duration::from_millis(s.pause_ms)).await;
            }
            device
        }));
    }
    let mut devices = Vec::new();
    for t in tasks {
        devices.push(t.await.unwrap());
    }
    let (log, _) = fetch_all(&api, &devices[0].token, 0, 37).await;
    let expected: usize = devices.iter().map(|d| d.own.len()).sum();
    assert_eq!(log.len(), expected, "every acknowledged op is in the log exactly once");
    verify(&log, &user.keys, &account_id, &devices);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, max_shrink_iters: 0, .. ProptestConfig::default() })]

    #[test]
    fn concurrent_interleavings_keep_a_verifiable_gapless_log(
        plans in prop::collection::vec(prop::collection::vec(step(), 1..12), 2..5)
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
        rt.block_on(run_case(plans));
    }
}

/// The verifier is not vacuous: a reordered log is rejected.
#[tokio::test]
#[should_panic(expected = "contiguous")]
async fn verifier_rejects_a_reordered_log() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "neg@example.org", PW).await;
    let api = server.api();
    let mut d = Device {
        token: user.first.token.clone(),
        device_id: user.first.device_id.clone(),
        counter: 0,
        prev_hash: [0; 32],
        view: Chain::new(&user.first.account_id),
        own: Vec::new(),
    };
    let batch = d.build(&user.keys, &user.first.account_id, 3);
    submit(&api, &d.token, &batch, None).await;
    let (mut log, _) = fetch_all(&api, &d.token, 0, 100).await;
    log.swap(0, 2);
    verify(&log, &user.keys, &user.first.account_id, &[d]);
}
