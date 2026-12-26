// SPDX-License-Identifier: Apache-2.0
//! The command-line tool.

mod common;

use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;
use takeout_import::fixture::{Parts, kitchen_sink};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_takeout-import"))
}

/// (relative path, length, mtime, sha256) of everything below `dir`.
fn snapshot(dir: &Path) -> Vec<(String, u64, std::time::SystemTime, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let m = std::fs::metadata(&p).unwrap();
                let bytes = std::fs::read(&p).unwrap();
                out.push((
                    p.strip_prefix(dir).unwrap().to_string_lossy().into_owned(),
                    m.len(),
                    m.modified().unwrap(),
                    format!("{:x?}", Sha256::digest(bytes)),
                ));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn scan_prints_statistics_writes_the_plan_and_never_touches_the_input() {
    let input = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    kitchen_sink().write_zips(input.path(), &Parts::SplitSidecars, "20240101T000000Z").unwrap();
    let before = snapshot(input.path());
    let out = work.path().join("plan.json");
    let res = cli()
        .args(["scan"])
        .arg(input.path())
        .arg("--out")
        .arg(&out)
        .arg("--quiet")
        .output()
        .unwrap();
    assert!(res.status.success(), "{}", String::from_utf8_lossy(&res.stderr));
    let stdout = String::from_utf8(res.stdout).unwrap();
    for label in [
        "Items found",
        "Live Photo pairs merged",
        "Duplicates skipped",
        "Items needing attention",
        "(matched by content)",
    ] {
        assert!(stdout.contains(label), "missing '{label}' in:\n{stdout}");
    }
    let plan: takeout_import::Plan = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert!(plan.stats.items_found > 20);
    assert_eq!(snapshot(input.path()), before, "input must be byte-identical and keep its mtimes");
}

#[test]
fn state_file_makes_the_second_run_incremental() {
    let input = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    kitchen_sink().write_zips(input.path(), &Parts::Single, "20240101T000000Z").unwrap();
    let (out, state) = (work.path().join("plan.json"), work.path().join("state.json"));
    let run = || {
        cli()
            .arg("scan")
            .arg(input.path())
            .arg("--out")
            .arg(&out)
            .arg("--state")
            .arg(&state)
            .arg("--quiet")
            .output()
            .unwrap()
    };
    assert!(run().status.success());
    assert!(state.exists());
    let second = run();
    assert!(second.status.success());
    let text = String::from_utf8(second.stdout).unwrap();
    assert!(text.contains("New since previous run") && text.contains("0  ("), "{text}");
    let plan: takeout_import::Plan = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert!(plan.items.is_empty());
    assert!(plan.stats.hashes_reused > 0 && plan.stats.hashes_computed == 0);
}

#[test]
fn refuses_to_write_inside_an_input_directory() {
    let input = tempfile::tempdir().unwrap();
    kitchen_sink().write_dir(input.path()).unwrap();
    let res = cli()
        .arg("scan")
        .arg(input.path())
        .arg("--out")
        .arg(input.path().join("plan.json"))
        .arg("--quiet")
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(!input.path().join("plan.json").exists());
    assert!(String::from_utf8_lossy(&res.stderr).contains("refusing to write"));
}

#[test]
fn plan_on_stdout_and_usage_errors() {
    let input = tempfile::tempdir().unwrap();
    kitchen_sink().write_zips(input.path(), &Parts::Single, "20240101T000000Z").unwrap();
    let res = cli().arg("scan").arg(input.path()).args(["--out", "-", "--quiet"]).output().unwrap();
    assert!(res.status.success());
    let v: serde_json::Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(v["format_version"], 1);
    let bad = cli().arg("scan").output().unwrap();
    assert!(!bad.status.success());
    let missing = cli().arg("scan").arg("/definitely/not/here").output().unwrap();
    assert!(!missing.status.success());
}
