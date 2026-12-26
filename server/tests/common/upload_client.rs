// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::cast_possible_truncation)] // test sizes are small

//! A deliberately raw HTTP/1.1 resumable-upload client (from the upload probe's `client.rs`):
//! every interop dialect, interim responses, abrupt disconnects.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// `Upload-Complete` or the inverted `Upload-Incomplete`.
    pub fn complete(&self) -> Option<bool> {
        if let Some(v) = self.header("upload-complete") {
            return Some(v == "?1");
        }
        self.header("upload-incomplete").map(|v| v == "?0")
    }

    pub fn offset(&self) -> Option<u64> {
        self.header("upload-offset").and_then(|v| v.parse().ok())
    }
}

/// The upload listener and the token to present.
#[derive(Debug, Clone)]
pub struct Target {
    pub addr: SocketAddr,
    pub token: Option<String>,
}

impl Target {
    pub fn new(addr: SocketAddr, token: &str) -> Self {
        Self { addr, token: Some(token.to_owned()) }
    }

    pub fn anonymous(&self) -> Self {
        Self { addr: self.addr, token: None }
    }

    pub fn with_token(&self, token: &str) -> Self {
        Self { addr: self.addr, token: Some(token.to_owned()) }
    }
}

/// Path of an absolute or relative `Location`.
pub fn resource_path(location: &str) -> String {
    match location.strip_prefix("http://").or_else(|| location.strip_prefix("https://")) {
        Some(rest) => rest.find('/').map_or_else(|| "/".to_owned(), |i| rest[i..].to_owned()),
        None => location.to_owned(),
    }
}

pub struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    pub async fn open(t: &Target) -> Self {
        let stream = tokio::time::timeout(TIMEOUT, TcpStream::connect(t.addr))
            .await
            .expect("connect timeout")
            .expect("connect");
        stream.set_nodelay(true).ok();
        Self { stream, buf: Vec::new() }
    }

    pub async fn send_head(
        &mut self,
        t: &Target,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
    ) -> Result<(), String> {
        use std::fmt::Write as _;
        let mut s = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\n", t.addr);
        if let Some(tok) = &t.token {
            let _ = write!(s, "Authorization: Bearer {tok}\r\n");
        }
        for (n, v) in headers {
            let _ = write!(s, "{n}: {v}\r\n");
        }
        s.push_str("\r\n");
        self.stream.write_all(s.as_bytes()).await.map_err(|e| e.to_string())
    }

    pub async fn send_raw(&mut self, data: &[u8]) -> Result<(), String> {
        self.stream.write_all(data).await.map_err(|e| e.to_string())?;
        self.stream.flush().await.map_err(|e| e.to_string())
    }

    pub async fn drop_connection(mut self) {
        let _ = self.stream.shutdown().await;
    }

    async fn fill(&mut self) -> Result<usize, String> {
        let mut tmp = vec![0u8; 16 * 1024];
        let n = tokio::time::timeout(TIMEOUT, self.stream.read(&mut tmp))
            .await
            .map_err(|_| "read timeout".to_owned())?
            .map_err(|e| e.to_string())?;
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// One response (interim or final).
    pub async fn read_response(&mut self, head_request: bool) -> Result<RawResponse, String> {
        loop {
            let mut hs = [httparse::EMPTY_HEADER; 64];
            let mut r = httparse::Response::new(&mut hs);
            match r.parse(&self.buf).map_err(|e| e.to_string())? {
                httparse::Status::Complete(len) => {
                    let status = r.code.unwrap_or(0);
                    let headers: Vec<(String, String)> = r
                        .headers
                        .iter()
                        .map(|h| (h.name.to_owned(), String::from_utf8_lossy(h.value).into_owned()))
                        .collect();
                    self.buf.drain(..len);
                    let mut resp = RawResponse { status, headers, body: Vec::new() };
                    if !((100..200).contains(&status) || status == 204 || head_request) {
                        let cl: usize =
                            resp.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                        while self.buf.len() < cl {
                            if self.fill().await? == 0 {
                                return Err("eof in body".into());
                            }
                        }
                        resp.body = self.buf.drain(..cl).collect();
                    }
                    return Ok(resp);
                }
                httparse::Status::Partial => {
                    if self.fill().await? == 0 {
                        return Err("connection closed before a response".into());
                    }
                }
            }
        }
    }

    /// Interim responses, then the final one.
    pub async fn read_final(
        &mut self,
        head_request: bool,
    ) -> Result<(Vec<RawResponse>, RawResponse), String> {
        let mut interim = Vec::new();
        loop {
            let r = self.read_response(head_request).await?;
            if (100..200).contains(&r.status) {
                interim.push(r);
            } else {
                return Ok((interim, r));
            }
        }
    }

    /// True if the server closed the connection.
    pub async fn sees_eof(&mut self) -> bool {
        matches!(self.fill().await, Ok(0) | Err(_))
    }
}

/// Dialect headers: interop ≥ 4 `Upload-Complete`, ≤ 3 `Upload-Incomplete` with the interop
/// header, `None` = Apple's article (`Upload-Incomplete`, no interop header).
pub fn completeness(interop: Option<u32>, complete: bool) -> Vec<(&'static str, String)> {
    match interop {
        Some(v) if v <= 3 => vec![
            ("Upload-Draft-Interop-Version", v.to_string()),
            ("Upload-Incomplete", if complete { "?0" } else { "?1" }.into()),
        ],
        Some(v) => vec![
            ("Upload-Draft-Interop-Version", v.to_string()),
            ("Upload-Complete", if complete { "?1" } else { "?0" }.into()),
        ],
        None => vec![("Upload-Incomplete", if complete { "?0" } else { "?1" }.into())],
    }
}

pub fn creation_headers(
    interop: Option<u32>,
    complete: bool,
    len: usize,
) -> Vec<(&'static str, String)> {
    let mut h = vec![("Content-Length", len.to_string())];
    h.extend(completeness(interop, complete));
    h
}

pub async fn options(t: &Target, interop: Option<u32>) -> RawResponse {
    let mut c = Conn::open(t).await;
    let mut h = Vec::new();
    if let Some(v) = interop {
        h.push(("Upload-Draft-Interop-Version", v.to_string()));
    }
    c.send_head(t, "OPTIONS", "/v1/uploads", &h).await.unwrap();
    c.read_final(false).await.unwrap().1
}

/// One-request upload. Returns the interim responses and the final response.
pub async fn full_upload(
    t: &Target,
    data: &[u8],
    interop: Option<u32>,
    expect_continue: bool,
) -> Result<(Vec<RawResponse>, RawResponse), String> {
    let mut c = Conn::open(t).await;
    let mut h = creation_headers(interop, true, data.len());
    if expect_continue {
        h.push(("Expect", "100-continue".into()));
    }
    c.send_head(t, "POST", "/v1/uploads", &h).await?;
    let mut early = Vec::new();
    if expect_continue {
        let r = c.read_response(false).await?;
        if r.status == 104 {
            early.push(r);
            let r2 = c.read_response(false).await?;
            if r2.status != 100 {
                return Ok((early, r2));
            }
            early.push(r2);
        } else if r.status == 100 {
            early.push(r);
        } else {
            return Ok((early, r));
        }
    }
    c.send_raw(data).await?;
    let (later, fin) = c.read_final(false).await?;
    Ok((early.into_iter().chain(later).collect(), fin))
}

pub async fn head(t: &Target, resource: &str, interop: Option<u32>) -> RawResponse {
    let mut c = Conn::open(t).await;
    let mut h = Vec::new();
    if let Some(v) = interop {
        h.push(("Upload-Draft-Interop-Version", v.to_string()));
    }
    c.send_head(t, "HEAD", resource, &h).await.unwrap();
    c.read_final(true).await.unwrap().1
}

pub async fn patch(
    t: &Target,
    resource: &str,
    offset: u64,
    data: &[u8],
    complete: bool,
    interop: Option<u32>,
) -> Result<RawResponse, String> {
    let mut c = Conn::open(t).await;
    let mut h = vec![
        ("Upload-Offset", offset.to_string()),
        ("Content-Length", data.len().to_string()),
        ("Content-Type", "application/partial-upload".to_owned()),
    ];
    h.extend(completeness(interop, complete));
    c.send_head(t, "PATCH", resource, &h).await?;
    c.send_raw(data).await?;
    Ok(c.read_final(false).await?.1)
}

pub async fn delete(t: &Target, resource: &str) -> RawResponse {
    let mut c = Conn::open(t).await;
    c.send_head(t, "DELETE", resource, &[("Upload-Draft-Interop-Version", "11".into())])
        .await
        .unwrap();
    c.read_final(false).await.unwrap().1
}

/// Starts a creation, sends `cut` body bytes, waits for the 104 and drops the connection.
/// Returns the resource path.
pub async fn start_and_cut(
    t: &Target,
    data: &[u8],
    cut: usize,
    interop: Option<u32>,
) -> Result<String, String> {
    let mut c = Conn::open(t).await;
    c.send_head(t, "POST", "/v1/uploads", &creation_headers(interop, true, data.len())).await?;
    c.send_raw(&data[..cut]).await?;
    let r104 = c.read_response(false).await?;
    if r104.status != 104 {
        return Err(format!("expected 104, got {}", r104.status));
    }
    let resource = resource_path(r104.header("location").ok_or("104 without Location")?);
    // Let the server take in what was sent before the connection goes.
    tokio::time::sleep(Duration::from_millis(150)).await;
    c.drop_connection().await;
    Ok(resource)
}

/// Interrupts a creation after `cut` bytes, resumes with HEAD + PATCH, returns the final
/// response of the PATCH.
pub async fn interrupted_then_resumed(
    t: &Target,
    data: &[u8],
    cut: usize,
    interop: Option<u32>,
) -> Result<RawResponse, String> {
    let resource = start_and_cut(t, data, cut, interop).await?;
    let h = head(t, &resource, interop).await;
    if !(h.status == 204 || h.status == 200) {
        return Err(format!("HEAD status {}", h.status));
    }
    if h.header("cache-control") != Some("no-store") {
        return Err("HEAD without Cache-Control: no-store".into());
    }
    let offset = h.offset().ok_or("HEAD without Upload-Offset")?;
    if offset as usize > cut {
        return Err(format!("offset {offset} > sent {cut}"));
    }
    if h.complete() != Some(false) {
        return Err("HEAD says complete after an interruption".into());
    }
    let fin = patch(t, &resource, offset, &data[offset as usize..], true, interop).await?;
    if fin.status != 200 || fin.complete() != Some(true) {
        return Err(format!("PATCH final {} complete {:?}", fin.status, fin.complete()));
    }
    Ok(fin)
}

/// Deterministic pseudo-random test data starting like a JPEG.
pub fn test_data(len: usize, seed: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
    let mut x: u32 = 0x1234_5678 ^ seed.wrapping_mul(0x9E37_79B9);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        v.push(x as u8);
    }
    v.truncate(len);
    v
}
