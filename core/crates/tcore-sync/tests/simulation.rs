// SPDX-License-Identifier: Apache-2.0
//! Deterministic simulation runs (see `sim/mod.rs`). The fast subset runs in `cargo test`; the
//! long run is `#[ignore]`d:
//!
//! ```sh
//! TDRIVE_SIM_SEEDS=20000 cargo test --release -p tcore-sync --test simulation -- --ignored --nocapture
//! ```
//!
//! A failure prints its seed and configuration; `sim_one_seed` with `TDRIVE_SIM_SEED=<n>`
//! (and `TDRIVE_SIM_CONFIG=<name>`) reproduces it; `TDRIVE_SIM_TRACE=1` adds every delivered
//! request to the printed trace. `TDRIVE_SIM_ONLY=<name>` limits the long run to one
//! configuration; `TDRIVE_CRASH_SEEDS=<n>` sets the scenarios of the long crash sweep.

#![allow(clippy::redundant_closure_for_method_calls, reason = "test")]

mod sim;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use sim::{Attack, SimConfig, World};

fn configs() -> Vec<(&'static str, SimConfig)> {
    let mut v = vec![
        ("calm-2", SimConfig::calm(2, 250)),
        ("honest-3", SimConfig::honest(3, 400)),
        ("honest-5", SimConfig::honest(5, 500)),
        (
            "crashy-3",
            SimConfig { crash_weight: 8, mid_tx_crash: 0.15, ..SimConfig::honest(3, 400) },
        ),
        (
            "lossy-3",
            SimConfig {
                request_fail: 0.15,
                response_loss: 0.15,
                duplicate_submit: 0.2,
                ..SimConfig::honest(3, 400)
            },
        ),
        (
            "offline-compaction-3",
            SimConfig {
                long_offline: true,
                compaction: true,
                offline_weight: 6,
                ..SimConfig::honest(3, 500)
            },
        ),
        ("backup-restore-3", SimConfig { backup_restore: true, ..SimConfig::honest(3, 400) }),
        (
            "photo-races-3",
            SimConfig {
                photo_races: true,
                crash_weight: 4,
                mid_tx_crash: 0.1,
                ..SimConfig::honest(3, 400)
            },
        ),
        (
            "stress-4",
            SimConfig {
                crash_weight: 6,
                mid_tx_crash: 0.1,
                long_offline: true,
                compaction: true,
                offline_weight: 6,
                request_fail: 0.1,
                response_loss: 0.1,
                duplicate_submit: 0.1,
                ..SimConfig::honest(4, 700)
            },
        ),
    ];
    for a in Attack::ALL {
        v.push((attack_name(a), SimConfig { attack: Some(a), ..SimConfig::honest(3, 300) }));
    }
    v
}

const fn attack_name(a: Attack) -> &'static str {
    match a {
        Attack::Tamper => "attack-tamper",
        Attack::Reattribute => "attack-reattribute",
        Attack::Drop => "attack-drop",
        Attack::DropRenumber => "attack-drop-renumber",
        Attack::Reorder => "attack-reorder",
        Attack::Replay => "attack-replay",
        Attack::Rollback => "attack-rollback",
        Attack::Freeze => "attack-freeze",
        Attack::LieAck => "attack-lie-ack",
        Attack::Fork => "attack-fork",
        Attack::ForkCompaction => "attack-fork-compaction",
    }
}

fn run_range(name: &str, cfg: &SimConfig, seeds: std::ops::Range<u64>) -> Vec<String> {
    let mut failures = Vec::new();
    for seed in seeds {
        if let Err(e) = World::run(seed, cfg.clone()) {
            failures.push(format!("[{name}] {e}"));
            if failures.len() >= 3 {
                break;
            }
        }
    }
    failures
}

#[test]
fn simulation_fast_subset() {
    let mut failures = Vec::new();
    for (name, cfg) in configs() {
        let seeds = if name.starts_with("attack") { 0..4 } else { 0..8 };
        failures.extend(run_range(name, &cfg, seeds));
    }
    assert!(failures.is_empty(), "{} failing runs:\n{}", failures.len(), failures.join("\n---\n"));
}

/// Crash consistency, systematically: the same run is repeated with device 0 crashing at its
/// k-th crash-hook call (between two statements of a transaction, or just before a commit), for
/// every k up to the number of hook calls of the uninterrupted run (sampled evenly when there
/// are more than `max` points). Every run must recover without loss or duplication.
fn crash_sweep(seed: u64, max: u64) -> Vec<String> {
    let base = SimConfig { crash_at_hook: None, ..SimConfig::calm(2, 120) };
    let report = World::run(seed, base.clone()).expect("uninterrupted run");
    let hooks = report.stats.get("hooks_d0").copied().unwrap_or(0);
    assert!(hooks > 50, "the scenario exercises the database ({hooks} hook calls)");
    let step = (hooks / max).max(1);
    let mut failures = Vec::new();
    let mut k = 1;
    while k <= hooks {
        let cfg =
            SimConfig { crash_at_hook: Some((0, i64::try_from(k).unwrap_or(1))), ..base.clone() };
        if let Err(e) = World::run(seed, cfg) {
            failures.push(format!("crash at hook {k}: {e}"));
        }
        k += step;
    }
    failures
}

#[test]
fn crash_at_every_hook_point() {
    let failures = crash_sweep(5, 60);
    assert!(failures.is_empty(), "{}", failures.join("\n---\n"));
}

#[test]
#[ignore = "long run: every hook point of several scenarios"]
fn crash_at_every_hook_point_long() {
    let seeds: u64 =
        std::env::var("TDRIVE_CRASH_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(20);
    let started = Instant::now();
    let failures = std::sync::Mutex::new(Vec::new());
    let runs = AtomicU64::new(0);
    let next = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            s.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::SeqCst);
                    if seed >= seeds {
                        break;
                    }
                    let base = SimConfig { crash_at_hook: None, ..SimConfig::calm(2, 120) };
                    let hooks = World::run(seed, base)
                        .expect("run")
                        .stats
                        .get("hooks_d0")
                        .copied()
                        .unwrap_or(0);
                    runs.fetch_add(hooks, Ordering::Relaxed);
                    failures.lock().expect("lock").extend(crash_sweep(seed, u64::MAX));
                }
            });
        }
    });
    println!(
        "crash sweep: {seeds} scenarios, {} crash points, {:.1} s",
        runs.load(Ordering::Relaxed),
        started.elapsed().as_secs_f64()
    );
    let f = failures.into_inner().expect("lock");
    assert!(f.is_empty(), "{}", f.join("\n---\n"));
}

#[test]
fn simulation_is_deterministic() {
    for seed in [1, 7, 42] {
        let a = World::run(seed, SimConfig::honest(3, 300)).expect("run");
        let b = World::run(seed, SimConfig::honest(3, 300)).expect("run");
        assert_eq!(a.final_hash, b.final_hash, "seed {seed}");
        assert_eq!(a.stats, b.stats, "seed {seed}");
        assert_eq!(a.ops, b.ops, "seed {seed}");
    }
}

#[test]
fn sim_one_seed() {
    let Ok(seed) = std::env::var("TDRIVE_SIM_SEED") else { return };
    let seed: u64 = seed.parse().expect("seed");
    let wanted = std::env::var("TDRIVE_SIM_CONFIG").unwrap_or_else(|_| "honest-3".into());
    let (_, cfg) = configs().into_iter().find(|(n, _)| *n == wanted).expect("config name");
    match World::run(seed, cfg) {
        Ok(r) => println!("ok: {} ops, halts {:?}, stats {:?}", r.ops, r.halts, r.stats),
        Err(e) => panic!("{e}"),
    }
}

#[test]
#[ignore = "long run: TDRIVE_SIM_SEEDS seeds per configuration, release mode"]
fn simulation_long_run() {
    let per_config: u64 =
        std::env::var("TDRIVE_SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000);
    let first: u64 =
        std::env::var("TDRIVE_SIM_FIRST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1_000);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let started = Instant::now();
    let total = AtomicU64::new(0);
    let ops = AtomicU64::new(0);
    let mut all_failures = Vec::new();
    let only = std::env::var("TDRIVE_SIM_ONLY").ok();
    for (name, cfg) in configs() {
        if only.as_deref().is_some_and(|o| o != name) {
            continue;
        }
        let next = AtomicU64::new(first);
        let failures = std::sync::Mutex::new(Vec::new());
        let sums = std::sync::Mutex::new(std::collections::BTreeMap::<String, u64>::new());
        let t0 = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    loop {
                        let seed = next.fetch_add(1, Ordering::SeqCst);
                        if seed >= first + per_config {
                            break;
                        }
                        match World::run(seed, cfg.clone()) {
                            Ok(r) => {
                                ops.fetch_add(r.ops, Ordering::Relaxed);
                                let mut m = sums.lock().expect("lock");
                                for k in [
                                    "gc_deleted",
                                    "gc_paused_unsettled",
                                    "fork_views",
                                    "head_checkpoints_checked",
                                    "snapshot_reads",
                                    "photo_duplicate_creates",
                                ] {
                                    *m.entry(k.to_string()).or_insert(0) +=
                                        r.stats.get(k).copied().unwrap_or(0);
                                }
                                for (_, code) in &r.halts {
                                    *m.entry(format!("halt:{code}")).or_insert(0) += 1;
                                }
                            }
                            Err(e) => failures.lock().expect("lock").push(format!("[{name}] {e}")),
                        }
                        total.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });
        let f = failures.into_inner().expect("lock");
        println!(
            "{name}: {per_config} seeds from {first}, {} failures, {:.1} s",
            f.len(),
            t0.elapsed().as_secs_f64()
        );
        println!("{name} totals: {:?}", sums.into_inner().expect("lock"));
        all_failures.extend(f.into_iter().take(5));
    }
    println!(
        "total: {} runs, {} ops in logs, {:.1} s on {threads} threads",
        total.load(Ordering::Relaxed),
        ops.load(Ordering::Relaxed),
        started.elapsed().as_secs_f64()
    );
    assert!(all_failures.is_empty(), "failing seeds:\n{}", all_failures.join("\n---\n"));
}
