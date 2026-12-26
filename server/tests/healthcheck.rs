// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tdrive-server healthcheck`: the binary against a running server, a closed port, a server
//! that answers with an error and one that never answers.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::TestServer;

/// Runs the binary with `server.listen = addr` from the environment, as in the Docker image.
fn healthcheck(addr: SocketAddr) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tdrive-server"))
        .arg("healthcheck")
        .env_clear()
        .env("TDRIVE_SERVER__LISTEN", addr.to_string())
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_server_is_healthy() {
    let server = TestServer::start().await;
    let addr = server.addr;
    let out = tokio::task::spawn_blocking(move || healthcheck(addr)).await.unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ok\n");
    // The address from a configuration file.
    let file = server.dir.path().join("health.toml");
    std::fs::write(&file, format!("[server]\nlisten = \"{addr}\"\n")).unwrap();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_tdrive-server"))
            .args(["healthcheck", "--config"])
            .arg(file)
            .env_clear()
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_closed_port_is_unhealthy() {
    let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let out = healthcheck(addr);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("unhealthy: "), "{out:?}");
}

#[test]
fn an_error_status_is_unhealthy() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.read(&mut [0u8; 512]);
        let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
    });
    assert_eq!(healthcheck(addr).status.code(), Some(1));
    server.join().unwrap();
}

#[test]
fn a_silent_server_is_unhealthy_in_time() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let start = Instant::now();
    let out = healthcheck(listener.local_addr().unwrap());
    assert_eq!(out.status.code(), Some(1));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}
