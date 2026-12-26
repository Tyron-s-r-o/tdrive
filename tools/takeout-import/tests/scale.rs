// SPDX-License-Identifier: Apache-2.0
//! Scale test: `cargo test --release --test scale -- --ignored --nocapture`.
//!
//! Builds a synthetic export of 200,000+ entries as ZIP parts (streamed to disk),
//! scans it with the CLI under `/usr/bin/time` and prints wall time and peak
//! resident memory. Set `TAKEOUT_SCALE_ENTRIES` to change the size and
//! `TAKEOUT_SCALE_DIR` to keep the files.

use std::process::Command;
use std::time::Instant;
use takeout_import::fixture::write_scale_export;

#[test]
#[ignore = "builds ~200k entries on disk; run explicitly"]
fn two_hundred_thousand_entries() {
    let entries: usize =
        std::env::var("TAKEOUT_SCALE_ENTRIES").ok().and_then(|v| v.parse().ok()).unwrap_or(200_000);
    let keep = std::env::var("TAKEOUT_SCALE_DIR").ok();
    let tmp = tempfile::tempdir().unwrap();
    let dir =
        keep.as_ref().map(std::path::PathBuf::from).unwrap_or_else(|| tmp.path().join("export"));
    let t = Instant::now();
    let parts = write_scale_export(&dir, entries, 6).unwrap();
    let bytes: u64 = parts.iter().map(|p| std::fs::metadata(p).unwrap().len()).sum();
    println!(
        "generated {} parts, {:.1} MB, in {:.1}s",
        parts.len(),
        bytes as f64 / 1e6,
        t.elapsed().as_secs_f64()
    );

    let plan_path = tmp.path().join("plan.json");
    let state_path = tmp.path().join("state.json");
    let run = |label: &str| {
        let t = Instant::now();
        let (prog, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
            ("/usr/bin/time", vec!["-l"])
        } else {
            ("/usr/bin/time", vec!["-v"])
        };
        let out = Command::new(prog)
            .args(args)
            .arg(env!("CARGO_BIN_EXE_takeout-import"))
            .arg("scan")
            .arg(&dir)
            .arg("--out")
            .arg(&plan_path)
            .arg("--state")
            .arg(&state_path)
            .arg("--quiet")
            .output()
            .expect("run");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let secs = t.elapsed().as_secs_f64();
        let err = String::from_utf8_lossy(&out.stderr);
        let rss = err
            .lines()
            .find_map(|l| {
                let l = l.trim();
                if l.ends_with("maximum resident set size") {
                    l.split_whitespace().next().and_then(|n| n.parse::<f64>().ok()).map(|b| b / 1e6)
                } else if l.starts_with("Maximum resident set size") {
                    l.rsplit(':').next().and_then(|n| n.trim().parse::<f64>().ok()).map(|k| k / 1e3)
                } else {
                    None
                }
            })
            .unwrap_or(f64::NAN);
        println!("{label}: {secs:.1}s wall, peak RSS {rss:.0} MB");
        println!("{}", String::from_utf8_lossy(&out.stdout));
        (secs, rss)
    };
    let (_, rss) = run("first scan");
    let plan: takeout_import::Plan =
        serde_json::from_slice(&std::fs::read(&plan_path).unwrap()).unwrap();
    println!(
        "plan.json {:.1} MB, state.json {:.1} MB",
        std::fs::metadata(&plan_path).unwrap().len() as f64 / 1e6,
        std::fs::metadata(&state_path).unwrap().len() as f64 / 1e6
    );
    assert!(plan.stats.files_seen >= entries as u64);
    assert!(plan.stats.items_found > 0);
    assert!(plan.attention.is_empty(), "{:?}", &plan.attention[..plan.attention.len().min(3)]);
    assert!(rss.is_nan() || rss < 2000.0, "peak memory {rss} MB");
    let (_, _) = run("incremental re-run");
    let plan: takeout_import::Plan =
        serde_json::from_slice(&std::fs::read(&plan_path).unwrap()).unwrap();
    assert!(plan.items.is_empty() && plan.stats.hashes_computed == 0);
}
