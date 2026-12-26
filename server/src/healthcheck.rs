// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tdrive-server healthcheck`: asks the running server's `/healthz` over plain HTTP, for the
//! container's `HEALTHCHECK` (the image has no curl) and for scripts.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

/// How long the whole check may take.
pub const TIMEOUT: Duration = Duration::from_secs(3);

/// Where to reach a server that listens on `listen`: an unspecified address (`0.0.0.0`, `[::]`)
/// is reached over loopback.
#[must_use]
pub fn target(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// `GET /healthz` at `listen` (the value of `server.listen`). Blocks for at most about
/// `timeout`.
///
/// # Errors
///
/// No connection, no answer in time, or any status but `200`.
pub fn check(listen: SocketAddr, timeout: Duration) -> anyhow::Result<()> {
    let addr = target(listen);
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("connecting to {addr}"))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(stream, "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
        .context("sending the request")?;
    // Only the status line matters.
    let mut head = Vec::new();
    let mut buf = [0u8; 256];
    while !head.contains(&b'\n') && head.len() < 1024 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("no answer from {addr} in time");
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buf).with_context(|| format!("waiting for {addr}"))? {
            0 => break,
            n => head.extend_from_slice(&buf[..n]),
        }
    }
    let line = String::from_utf8_lossy(&head);
    let line = line.lines().next().unwrap_or_default();
    match line.split(' ').nth(1) {
        Some("200") if line.starts_with("HTTP/1.") => Ok(()),
        _ => bail!("{addr} answered {line:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unspecified_addresses_are_reached_over_loopback() {
        for (listen, reach) in [
            ("0.0.0.0:8080", "127.0.0.1:8080"),
            ("[::]:8080", "[::1]:8080"),
            ("127.0.0.1:9", "127.0.0.1:9"),
            ("10.0.0.5:80", "10.0.0.5:80"),
        ] {
            assert_eq!(target(listen.parse().unwrap()), reach.parse().unwrap(), "{listen}");
        }
    }
}
