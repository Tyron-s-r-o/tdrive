// SPDX-License-Identifier: Apache-2.0
//! End-to-end (real server binary, local `sshd`): removing old devices in a device's settings
//! must not stop syncing (it once halted a Mac with "history mismatch" an
//! hour after five unused devices were removed; see `tcore-sync/tests/device_removal.rs`).
//!
//! Skipped with a message (and passing) when the local `sshd` cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect,
    clippy::case_sensitive_file_extension_comparisons,
    reason = "test"
)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Device, TestServer, connect, device, email, location, sign_up, sshd};
use tcore_app::{NodeId, SyncState};

const PW: &str = "correct horse battery staple";
const IDLE: Duration = Duration::from_secs(60);

async fn idle(d: &Device, who: &str) {
    let s = d.profile.wait_idle(IDLE).await;
    assert_eq!(s.sync, SyncState::Idle, "{who} not idle: {s:?}");
    assert!(s.problems.is_empty(), "{who}: {:?}", s.problems);
}

fn own_heads(root: &Path, device: &tcore_app::DeviceId) -> Vec<PathBuf> {
    let prefix: String = device.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::read_dir(root.join("meta/heads")).map_or_else(
        |_| Vec::new(),
        |rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(&prefix) && !n.ends_with(".part"))
                })
                .collect()
        },
    )
}

async fn this_device(d: &Device) -> tcore_app::DeviceId {
    d.profile.devices().await.unwrap().into_iter().find(|x| x.current).unwrap().id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_old_devices_keeps_every_device_syncing() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let root = PathBuf::from(location(&sshd, None).root);

    // A (the Mac), B (a phone that keeps running), C and D (old devices, unused).
    let a = device(&url, "rm-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.create_folder(NodeId::ROOT, "x").await.unwrap();
    idle(&a, "A").await;
    let mut others = Vec::new();
    for tag in ["rm-b", "rm-c", "rm-d"] {
        let d = device(&url, tag, false).await;
        d.profile.sign_in(&mail, PW.into(), tag).await.unwrap();
        idle(&d, tag).await;
        others.push(d);
    }
    let d = others.pop().unwrap();
    let c = others.pop().unwrap();
    let b = others.pop().unwrap();
    let (ida, idc, idd) = (this_device(&a).await, this_device(&c).await, this_device(&d).await);
    c.profile.shutdown().await;
    d.profile.shutdown().await;
    a.profile.sync_now();
    b.profile.sync_now();
    idle(&a, "A").await;
    idle(&b, "B").await;
    assert!(!own_heads(&root, &ida).is_empty());

    // A removes the old devices in its settings.
    a.profile.remove_device(idc).await.unwrap();
    a.profile.remove_device(idd).await.unwrap();
    assert_eq!(a.profile.devices().await.unwrap().len(), 2);

    // A's garbage collection runs (every 2 s here) and every device keeps reading checkpoints
    // (every 2 s): nobody halts, and A's own checkpoint stays on the box.
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        for (who, x) in [("A", &a), ("B", &b)] {
            let s = x.profile.status();
            assert_ne!(
                s.sync,
                SyncState::Halted,
                "{who} halted after the removal: {:?}",
                s.problems
            );
        }
    }
    assert!(!own_heads(&root, &ida).is_empty(), "A's own checkpoints were deleted");

    // Then two uploads on A (what the owner did): they reach B.
    a.profile.import_bytes(NodeId::ROOT, "one.txt", b"first".to_vec(), 1).await.unwrap();
    a.profile.import_bytes(NodeId::ROOT, "two.txt", vec![7; 5000], 1).await.unwrap();
    idle(&a, "A").await;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_ne!(a.profile.status().sync, SyncState::Halted, "{:?}", a.profile.status());
    }
    b.profile.sync_now();
    idle(&b, "B").await;
    let names: Vec<String> = b
        .profile
        .list(NodeId::ROOT, tcore_app::ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&"one.txt".into()) && names.contains(&"two.txt".into()), "{names:?}");

    a.profile.shutdown().await;
    b.profile.shutdown().await;
    for x in [&a, &b, &c, &d] {
        let _ = std::fs::remove_dir_all(&x.dir);
    }
}
