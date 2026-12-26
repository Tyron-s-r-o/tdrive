// SPDX-License-Identifier: Apache-2.0
//! Download speed of a share link (benchmark, ignored by default).
//!
//! A large single-file link made by the core on a local `sshd` box is served by the real
//! `tdrive-server` through a latency proxy in front of the box (VPS ↔ Storage Box round trip),
//! and downloaded with the viewer's own modules in Node (`server/share-viewer/test/e2e/speed.mjs`:
//! the server alone, decrypt speed, the verified download directly and over an emulated
//! wide-area link) and, with `TDRIVE_E2E_BROWSERS=chrome,firefox`, in headless browsers through
//! the Service Worker (`browser.mjs … speed`).
//!
//! ```sh
//! TDRIVE_SERVER_BIN=<release tdrive-server> cargo test --release -p tcore-app \
//!     --test shares_download_speed -- --ignored --nocapture
//! ```
//!
//! Knobs: `SPEED_MIB` (file size, default 320: two segments), `SPEED_SFTP_RTT_MS` (default 20),
//! `SPEED_CLIENT_RTT_MS` / `SPEED_CONN_MBPS` / `SPEED_LINK_MBPS` (the emulated client link, see
//! `common.mjs` `startShaper`). A debug server binary measures the debug build, not the server.

mod common;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use tcore_app::{NodeId, ShareItemInput, ShareKind, ShareRequest};
use tcore_store::testing::LocalSshd;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const IDLE: Duration = Duration::from_secs(600);

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn viewer_dir() -> PathBuf {
    std::fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/share-viewer"),
    )
    .unwrap()
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One direction of the latency proxy: every chunk is written `delay` after it was read.
async fn delayed_pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    delay_us: Arc<AtomicU64>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(4096);
    let read = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let due = tokio::time::Instant::now()
                        + Duration::from_micros(delay_us.load(Ordering::Relaxed));
                    if tx.send((due, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    };
    let write = async move {
        while let Some((due, data)) = rx.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(read, write);
}

/// A TCP proxy to `127.0.0.1:upstream` that delays both directions by `delay_us` (half the
/// emulated round trip; changeable while running). Bandwidth is not limited.
async fn latency_proxy(upstream: u16, delay_us: Arc<AtomicU64>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let delay = delay_us.clone();
            tokio::spawn(async move {
                let Ok(up) = TcpStream::connect(("127.0.0.1", upstream)).await else { return };
                let _ = client.set_nodelay(true);
                let _ = up.set_nodelay(true);
                let (cr, cw) = client.into_split();
                let (ur, uw) = up.into_split();
                tokio::join!(delayed_pipe(cr, uw, delay.clone()), delayed_pipe(ur, cw, delay));
            });
        }
    });
    port
}

/// `mib` MiB of pseudo-random bytes (incompressible, deterministic).
fn random_file(path: &Path, mib: u64) {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut block = vec![0u8; 1 << 20];
    for _ in 0..mib {
        for chunk in block.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *chunk = x.to_le_bytes();
        }
        f.write_all(&block).unwrap();
    }
    f.flush().unwrap();
}

async fn node(script: &str, args: &[&str]) {
    let path = viewer_dir().join("test").join("e2e").join(script);
    let out = tokio::process::Command::new("node")
        .arg(&path)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .expect("node runs");
    println!(
        "---- node {script} {args:?}\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "node {script} failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --ignored --nocapture (see the module docs)"]
async fn share_download_speed() {
    let Some(sshd) = sshd_in_root() else { return };
    let mib = env_u64("SPEED_MIB", 320);
    let sftp_rtt_ms = env_u64("SPEED_SFTP_RTT_MS", 20);
    let delay = Arc::new(AtomicU64::new(0));
    let box_port = latency_proxy(sshd.config("").port, delay.clone()).await;
    let viewer = viewer_dir().to_string_lossy().into_owned();
    let server = TestServer::start_with(&[
        ("TDRIVE_SHARES__VIEWER_DIR", &viewer),
        ("TDRIVE_LOG__FILTER", "warn"),
        ("TDRIVE_SHARES__REQUESTS_PER_SHARE_PER_MIN", "100000.0"),
        ("TDRIVE_SHARES__REQUESTS_PER_IP_PER_MIN", "100000.0"),
    ])
    .await;
    let d = device(&server.url(), "speed-a", true).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, Some(box_port)).await;
    d.profile.set_up_share_reader_for_tests(Some("pw".into()), &home(&sshd)).await.unwrap();
    let work = scratch("speed-work");
    let file = work.join("big.bin");
    random_file(&file, mib);
    let started = std::time::Instant::now();
    let node_id = d.profile.import_file(NodeId::ROOT, &file, None).await.unwrap();
    let st = d.profile.wait_idle(IDLE).await;
    assert_eq!(st.pending_uploads, 0, "{st:?}");
    println!("uploaded {mib} MiB in {:.1} s", started.elapsed().as_secs_f64());
    let link = d
        .profile
        .create_share(
            ShareRequest {
                kind: ShareKind::Files,
                title: None,
                expires_at: now() + 3600,
                items: vec![ShareItemInput::DriveNode { node: node_id }],
            },
            None,
            &tcore_api::CancelToken::new(),
        )
        .await
        .unwrap();
    let plan = work.join("plan.json");
    std::fs::write(
        &plan,
        format!(
            "{{\"server\":{},\"real_media\":true,\"sftp_rtt_ms\":{sftp_rtt_ms},\"links\":{{\"speed\":\
             {{\"url\":{},\"size\":{},\"original\":{},\"name\":\"big.bin\"}}}}}}",
            json_str(&format!("http://127.0.0.1:{}", server.share_port)),
            json_str(&link.url),
            mib << 20,
            json_str(&file.to_string_lossy()),
        ),
    )
    .unwrap();
    // From here on the box is `sftp_rtt_ms` away from the server.
    delay.store(sftp_rtt_ms * 500, Ordering::Relaxed);
    d.profile.shutdown().await;
    let plan_arg = plan.to_string_lossy().into_owned();
    node("speed.mjs", &[&plan_arg]).await;
    let browsers = std::env::var("TDRIVE_E2E_BROWSERS").unwrap_or_default();
    let browsers: Vec<&str> = browsers.split(',').filter(|b| !b.trim().is_empty()).collect();
    if !browsers.is_empty() {
        let mut args = vec![plan_arg.as_str(), "speed"];
        args.extend(&browsers);
        node("browser.mjs", &args).await;
    }
    let mut server = server;
    server.stop().await;
    let _ = std::fs::remove_dir_all(&work);
}
