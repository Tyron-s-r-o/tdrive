// SPDX-License-Identifier: AGPL-3.0-or-later
//! HTTP/1.1 framing for the upload listener: request heads, request bodies (`Content-Length`
//! and `chunked`), interim (1xx) and final responses.
//!
//! hyper (and therefore axum) turns a 1xx response from a server into a `500`, but the
//! resumable-upload draft and `PhotoKit` need `104 (Upload Resumption Supported)` while the body
//! is still streaming in. This module writes those bytes itself:
//!
//! - the parsers are sans-IO ([`parse_head`], [`ChunkedDecoder`]), so they can be fuzzed
//!   without sockets (`tests/gateway_fuzz.rs`);
//! - every buffer is bounded: the head ([`MAX_HEAD`]), header count ([`MAX_HEADERS`]),
//!   chunk-size and trailer lines ([`MAX_LINE`]) and trailers in total ([`MAX_TRAILERS`]); the
//!   connection buffer never holds more than one read beyond the head limit;
//! - request smuggling is refused: `Transfer-Encoding` together with `Content-Length`, any
//!   transfer coding other than a lone `chunked`, conflicting or malformed `Content-Length`;
//! - slow clients are cut off: the whole head must arrive within the head timeout, and every
//!   body read within the idle timeout.

use std::io;
use std::ops::Range;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest request head (request line plus headers).
pub const MAX_HEAD: usize = 16 * 1024;
/// Most header fields in one request.
pub const MAX_HEADERS: usize = 64;
/// Longest chunk-size or trailer line.
pub const MAX_LINE: usize = 1024;
/// Most trailer bytes after the last chunk.
pub const MAX_TRAILERS: usize = 8 * 1024;
/// Bytes read from the socket at once (also the largest body piece handed out).
pub const READ_CHUNK: usize = 64 * 1024;

/// Why a request could not be framed. Each maps to a status the listener answers with before
/// closing the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Malformed request line, header or body framing (`400`).
    Malformed(&'static str),
    /// The head is larger than [`MAX_HEAD`] (`431`).
    HeadTooLarge,
    /// More than [`MAX_HEADERS`] fields (`431`).
    TooManyHeaders,
    /// A transfer coding other than `chunked` (`501`).
    UnsupportedCoding,
    /// `HTTP/2` or another version (`505`).
    Version,
}

impl FrameError {
    /// The status to answer with.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::Malformed(_) => 400,
            Self::HeadTooLarge | Self::TooManyHeaders => 431,
            Self::UnsupportedCoding => 501,
            Self::Version => 505,
        }
    }
}

/// A parsed request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    /// Method, e.g. `POST`.
    pub method: String,
    /// Request target as sent (path and query, or `*`).
    pub target: String,
    /// 0 for HTTP/1.0, 1 for HTTP/1.1.
    pub minor_version: u8,
    /// Header fields in order (names as sent, values lossily decoded as UTF-8).
    pub headers: Vec<(String, String)>,
}

impl RequestHead {
    /// First header with this name (case-insensitive), trimmed.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
    }

    /// Whether a header is present.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }

    /// The path without the query string.
    #[must_use]
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    /// Whether the connection should close after this request.
    #[must_use]
    pub fn wants_close(&self) -> bool {
        match self.header("connection") {
            Some(v) => v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")),
            None => self.minor_version == 0,
        }
    }

    /// `Expect: 100-continue`.
    #[must_use]
    pub fn expects_continue(&self) -> bool {
        self.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    }

    /// How the request body is framed (RFC 9112 §6.3), refusing ambiguous framing.
    ///
    /// # Errors
    ///
    /// [`FrameError`] for conflicting, unsupported or malformed framing headers.
    pub fn body_kind(&self) -> Result<BodyKind, FrameError> {
        let te: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
            .map(|(_, v)| v.trim())
            .collect();
        let cl: Vec<&str> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.trim())
            .collect();
        if !te.is_empty() {
            if !cl.is_empty() {
                return Err(FrameError::Malformed("both Transfer-Encoding and Content-Length"));
            }
            if self.minor_version == 0 {
                return Err(FrameError::Malformed("Transfer-Encoding in HTTP/1.0"));
            }
            let codings: Vec<&str> = te.iter().flat_map(|v| v.split(',')).map(str::trim).collect();
            return if codings.len() == 1 && codings[0].eq_ignore_ascii_case("chunked") {
                Ok(BodyKind::Chunked)
            } else {
                Err(FrameError::UnsupportedCoding)
            };
        }
        let mut length: Option<u64> = None;
        for value in cl {
            // A list of identical values is tolerated (RFC 9112 §6.3), anything else is not.
            for part in value.split(',').map(str::trim) {
                let n = parse_decimal(part).ok_or(FrameError::Malformed("bad Content-Length"))?;
                if length.is_some_and(|l| l != n) {
                    return Err(FrameError::Malformed("conflicting Content-Length"));
                }
                length = Some(n);
            }
        }
        Ok(BodyKind::Length(length.unwrap_or(0)))
    }
}

/// Strict non-negative decimal (no sign, no whitespace, at most 19 digits).
#[must_use]
pub fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// How a request body is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// Exactly this many bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// Result of [`parse_head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadParse {
    /// A complete head that used this many bytes of the input.
    Complete(RequestHead, usize),
    /// More bytes are needed.
    Partial,
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses a request head from the start of `buf` (sans-IO).
///
/// # Errors
///
/// [`FrameError`] for malformed or oversized heads. A partial head longer than [`MAX_HEAD`] is
/// already an error.
pub fn parse_head(buf: &[u8]) -> Result<HeadParse, FrameError> {
    // Tolerate (RFC 9112 §2.2) but bound empty lines before the request line.
    let mut start = 0;
    while start < buf.len() && start < 8 && (buf[start] == b'\r' || buf[start] == b'\n') {
        start += 1;
    }
    let input = &buf[start..];
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let status = match req.parse(input) {
        Ok(s) => s,
        Err(httparse::Error::TooManyHeaders) => return Err(FrameError::TooManyHeaders),
        Err(httparse::Error::Version) => return Err(FrameError::Version),
        Err(_) => return Err(FrameError::Malformed("bad request head")),
    };
    match status {
        httparse::Status::Partial => {
            if buf.len() > MAX_HEAD {
                Err(FrameError::HeadTooLarge)
            } else {
                Ok(HeadParse::Partial)
            }
        }
        httparse::Status::Complete(len) => {
            if start + len > MAX_HEAD {
                return Err(FrameError::HeadTooLarge);
            }
            // httparse accepts bare LF line ends; refuse them, so this
            // parser never frames a request differently from a strict intermediary.
            if input[..len]
                .iter()
                .enumerate()
                .any(|(i, &b)| b == b'\n' && (i == 0 || input[i - 1] != b'\r'))
            {
                return Err(FrameError::Malformed("bare LF in request head"));
            }
            let method = req.method.unwrap_or("");
            if method.is_empty() || !method.bytes().all(is_token_char) {
                return Err(FrameError::Malformed("bad method"));
            }
            let target = req.path.unwrap_or("");
            if !(target.starts_with('/') || target == "*") || target.len() > 2048 {
                return Err(FrameError::Malformed("bad request target"));
            }
            let minor_version = req.version.unwrap_or(1);
            let headers = req
                .headers
                .iter()
                .map(|h| (h.name.to_owned(), String::from_utf8_lossy(h.value).into_owned()))
                .collect();
            Ok(HeadParse::Complete(
                RequestHead {
                    method: method.to_owned(),
                    target: target.to_owned(),
                    minor_version,
                    headers,
                },
                start + len,
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(u64),
    DataCr,
    DataLf,
    Trailers,
    Done,
}

/// One step of [`ChunkedDecoder::decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Input bytes consumed by this step.
    pub consumed: usize,
    /// Content bytes found in the input (a range of it), if any.
    pub data: Option<Range<usize>>,
}

/// Sans-IO decoder of a `chunked` body. Holds at most one line ([`MAX_LINE`]) of state.
#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    state: ChunkState,
    line: Vec<u8>,
    trailer_bytes: usize,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    /// A decoder at the start of a body.
    #[must_use]
    pub fn new() -> Self {
        Self { state: ChunkState::Size, line: Vec::new(), trailer_bytes: 0 }
    }

    /// Whether the terminating chunk and trailers were read.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// Bytes of line state held (bounded by [`MAX_LINE`]).
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.line.len()
    }

    /// Consumes a prefix of `input`. Call repeatedly with the unconsumed rest; a step that
    /// consumes nothing needs more input.
    ///
    /// # Errors
    ///
    /// [`FrameError::Malformed`] for bad chunk sizes, missing CRLFs or oversized lines.
    pub fn decode(&mut self, input: &[u8]) -> Result<Decoded, FrameError> {
        let mut pos = 0;
        while pos < input.len() {
            match self.state {
                ChunkState::Done => break,
                ChunkState::Data(remaining) => {
                    let take =
                        usize::try_from(remaining).unwrap_or(usize::MAX).min(input.len() - pos);
                    let left = remaining - take as u64;
                    self.state =
                        if left == 0 { ChunkState::DataCr } else { ChunkState::Data(left) };
                    return Ok(Decoded { consumed: pos + take, data: Some(pos..pos + take) });
                }
                ChunkState::DataCr => {
                    if input[pos] != b'\r' {
                        return Err(FrameError::Malformed("missing CRLF after chunk data"));
                    }
                    pos += 1;
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    if input[pos] != b'\n' {
                        return Err(FrameError::Malformed("missing CRLF after chunk data"));
                    }
                    pos += 1;
                    self.state = ChunkState::Size;
                }
                ChunkState::Size | ChunkState::Trailers => {
                    let b = input[pos];
                    pos += 1;
                    if b == b'\n' {
                        let mut line = std::mem::take(&mut self.line);
                        if line.last() == Some(&b'\r') {
                            line.pop();
                        } else {
                            return Err(FrameError::Malformed("bare LF in chunked framing"));
                        }
                        if self.state == ChunkState::Size {
                            let size = parse_chunk_size(&line)?;
                            self.state = if size == 0 {
                                ChunkState::Trailers
                            } else {
                                ChunkState::Data(size)
                            };
                        } else if line.is_empty() {
                            self.state = ChunkState::Done;
                            return Ok(Decoded { consumed: pos, data: None });
                        } else {
                            self.trailer_bytes += line.len() + 2;
                            if self.trailer_bytes > MAX_TRAILERS {
                                return Err(FrameError::Malformed("trailers too large"));
                            }
                        }
                    } else {
                        if self.line.len() >= MAX_LINE {
                            return Err(FrameError::Malformed("chunk line too long"));
                        }
                        self.line.push(b);
                    }
                }
            }
        }
        Ok(Decoded { consumed: pos, data: None })
    }
}

/// `chunk-size [ chunk-ext ]`: hex digits (at most 15, so the value fits easily), optional
/// extensions after `;` (ignored, but only printable characters).
fn parse_chunk_size(line: &[u8]) -> Result<u64, FrameError> {
    let bad = FrameError::Malformed("bad chunk size");
    let (size, ext) = match line.iter().position(|&b| b == b';') {
        Some(i) => (&line[..i], &line[i..]),
        None => (line, &line[line.len()..]),
    };
    // No whitespace before the size; only "BWS" between the size and `;` (RFC 9112 §7.1.1).
    let size = trim_ascii_ws(size);
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        return Err(bad);
    }
    if size.is_empty() || size.len() > 15 || !size.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad);
    }
    if !valid_chunk_ext(ext) {
        return Err(bad);
    }
    let text = std::str::from_utf8(size).map_err(|_| bad)?;
    u64::from_str_radix(text, 16).map_err(|_| bad)
}

/// `*( BWS ";" BWS token [ BWS "=" BWS ( token / quoted-string ) ] )` (RFC 9112 §7.1.1).
fn valid_chunk_ext(mut s: &[u8]) -> bool {
    fn ws(s: &mut &[u8]) {
        while let [b' ' | b'\t', rest @ ..] = *s {
            *s = rest;
        }
    }
    fn token(s: &mut &[u8]) -> bool {
        let n = s.iter().take_while(|b| is_token_char(**b)).count();
        *s = &s[n..];
        n > 0
    }
    fn quoted(s: &mut &[u8]) -> bool {
        let [b'"', rest @ ..] = *s else { return false };
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                b'"' => {
                    *s = &rest[i + 1..];
                    return true;
                }
                b'\\'
                    if i + 1 < rest.len()
                        && (rest[i + 1] == b'\t' || (0x20..0x7f).contains(&rest[i + 1])) =>
                {
                    i += 2;
                }
                b'\t' | 0x20..=0x7e => i += 1,
                _ => return false,
            }
        }
        false
    }
    loop {
        ws(&mut s);
        if s.is_empty() {
            return true;
        }
        let [b';', rest @ ..] = s else { return false };
        s = rest;
        ws(&mut s);
        if !token(&mut s) {
            return false;
        }
        ws(&mut s);
        if let [b'=', rest @ ..] = s {
            s = rest;
            ws(&mut s);
            if !(token(&mut s) || quoted(&mut s)) {
                return false;
            }
        }
    }
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if *first == b' ' || *first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if *last == b' ' || *last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// A response head plus an optional body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header fields.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// An empty response.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Self { status, headers: Vec::new(), body: Vec::new() }
    }

    /// Adds a header (builder).
    #[must_use]
    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }

    /// Adds a header.
    pub fn push_header(&mut self, name: &str, value: impl Into<String>) {
        self.headers.push((name.to_owned(), value.into()));
    }

    /// Sets the body and its type (builder).
    #[must_use]
    pub fn with_body(mut self, content_type: &str, body: Vec<u8>) -> Self {
        self.headers.push(("Content-Type".to_owned(), content_type.to_owned()));
        self.body = body;
        self
    }
}

/// Reason phrase of a status.
#[must_use]
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        104 => "Upload Resumption Supported",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        507 => "Insufficient Storage",
        _ => "Status",
    }
}

fn serialize_head(status: u16, headers: &[(String, String)], extra: &[(&str, String)]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    for (n, v) in headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .chain(extra.iter().map(|(n, v)| (*n, v.as_str())))
    {
        // Header values are built by the server; never let one inject a line break.
        if n.bytes().all(is_token_char) && !v.bytes().any(|b| b == b'\r' || b == b'\n') {
            out.push_str(n);
            out.push_str(": ");
            out.push_str(v);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Timeouts of one connection.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// A new connection's first byte must arrive within this.
    pub first_byte: Duration,
    /// The whole request head must arrive within this once it started.
    pub head: Duration,
    /// Wait for the next request on a kept-alive connection; also bounds every write.
    pub idle: Duration,
    /// Longest pause while a body is read.
    pub body: Duration,
    /// After `rate_grace`, a body must have averaged at least this many bytes per second.
    pub min_rate: u64,
    /// See `min_rate`.
    pub rate_grace: Duration,
}

impl Timeouts {
    /// Uniform timeouts (tests and fuzzing): every wait `t`, no minimum rate.
    #[must_use]
    pub const fn uniform(t: Duration) -> Self {
        Self { first_byte: t, head: t, idle: t, body: t, min_rate: 0, rate_grace: t }
    }
}

/// Read buffer capacity: a full head plus two read chunks. Allocated once and never grown, so
/// no reallocation leaves copies of body bytes (plaintext in the sealing mode) in freed memory.
const BUF_CAPACITY: usize = MAX_HEAD + 2 * READ_CHUNK;

/// One connection: the stream and its read buffer.
pub struct Conn<S> {
    io: S,
    buf: Vec<u8>,
    pos: usize,
    timeouts: Timeouts,
}

impl<S> Drop for Conn<S> {
    /// The read buffer held request bodies — plaintext photos in the sealing mode: wipe it.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.buf);
    }
}

impl<S> std::fmt::Debug for Conn<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("buffered", &(self.buf.len() - self.pos))
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    /// Wraps a stream.
    pub fn new(io: S, timeouts: Timeouts) -> Self {
        Self { io, buf: Vec::with_capacity(BUF_CAPACITY), pos: 0, timeouts }
    }

    /// Bytes received but not consumed.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Capacity of the read buffer (bounded; checked by the fuzz tests).
    #[must_use]
    pub fn buffer_capacity(&self) -> usize {
        self.buf.capacity()
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    /// Reads more bytes into the buffer within `timeout`. `Ok(0)` is EOF.
    async fn fill(&mut self, timeout: Duration) -> io::Result<usize> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let old = self.buf.len();
        let room = READ_CHUNK.min(self.buf.capacity().saturating_sub(old));
        if room == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "read buffer full"));
        }
        self.buf.resize(old + room, 0);
        let res = tokio::time::timeout(timeout, self.io.read(&mut self.buf[old..])).await;
        let n = match res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                self.buf.truncate(old);
                return Err(e);
            }
            Err(_) => {
                self.buf.truncate(old);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "read timeout"));
            }
        };
        self.buf.truncate(old + n);
        Ok(n)
    }

    /// Reads the next request head. `Ok(None)` on a clean EOF (or idle timeout) between
    /// requests. The wait for the first byte is `first_byte` on a new connection
    /// (`first_request`) and `idle` between requests; once a head has started, all of it must
    /// arrive within `head`.
    ///
    /// # Errors
    ///
    /// `Err(Ok(frame error))` for a malformed head (answer, then close); `Err(Err(io))` for I/O
    /// failures and timeouts in the middle of a head.
    pub async fn read_head(
        &mut self,
        first_request: bool,
    ) -> Result<Option<RequestHead>, Result<FrameError, io::Error>> {
        let mut deadline = tokio::time::Instant::now() + self.timeouts.head;
        let mut first = true;
        loop {
            if !self.buffered().is_empty() {
                match parse_head(self.buffered()) {
                    Ok(HeadParse::Complete(head, len)) => {
                        self.consume(len);
                        return Ok(Some(head));
                    }
                    Ok(HeadParse::Partial) => {}
                    Err(e) => return Err(Ok(e)),
                }
            }
            let timeout = if first && self.buffered().is_empty() {
                // Waiting for the first byte of a request.
                if first_request { self.timeouts.first_byte } else { self.timeouts.idle }
            } else {
                deadline.saturating_duration_since(tokio::time::Instant::now())
            };
            let waited_for_start = first && self.buffered().is_empty();
            first = false;
            match self.fill(timeout).await {
                Ok(0) => {
                    return if self.buffered().is_empty() {
                        Ok(None)
                    } else {
                        Err(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                Ok(_) => {
                    if waited_for_start {
                        // The head's own deadline counts from its first byte.
                        deadline = tokio::time::Instant::now() + self.timeouts.head;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut && self.buffered().is_empty() => {
                    return Ok(None);
                }
                Err(e) => return Err(Err(e)),
            }
        }
    }

    /// Writes an interim (1xx) response. Only for HTTP/1.1 requests.
    ///
    /// # Errors
    ///
    /// Socket errors.
    pub async fn write_interim(
        &mut self,
        status: u16,
        headers: &[(String, String)],
    ) -> io::Result<()> {
        let bytes = serialize_head(status, headers, &[]);
        // Bounded like final responses: a client that stopped reading cannot pin the
        // connection and the account's streaming slot.
        tokio::time::timeout(self.timeouts.idle, async {
            self.io.write_all(&bytes).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
    }

    /// Writes a final response; `head_only` suppresses the body (HEAD requests).
    ///
    /// # Errors
    ///
    /// Socket errors.
    pub async fn write_response(
        &mut self,
        resp: &Response,
        head_only: bool,
        close: bool,
    ) -> io::Result<()> {
        let mut extra: Vec<(&str, String)> = Vec::new();
        let has_len = resp.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("content-length"));
        if resp.status != 204 && resp.status >= 200 && !has_len {
            extra.push(("Content-Length", resp.body.len().to_string()));
        }
        if close {
            extra.push(("Connection", "close".to_owned()));
        }
        let mut bytes = serialize_head(resp.status, &resp.headers, &extra);
        if !head_only && resp.status != 204 {
            bytes.extend_from_slice(&resp.body);
        }
        tokio::time::timeout(self.timeouts.idle, async {
            self.io.write_all(&bytes).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timeout"))?
    }

    /// Half-closes, then discards what the client still sends for a short while (at most
    /// 1 MiB / 2 s), so a response sent before the body was read is not lost to a TCP reset.
    pub async fn linger(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.io.shutdown()).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut seen = 0usize;
        let mut tmp = vec![0u8; 16 * 1024];
        while seen < 1024 * 1024 {
            match tokio::time::timeout_at(deadline, self.io.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => seen += n,
                _ => break,
            }
        }
        zeroize::Zeroize::zeroize(&mut tmp);
    }

    /// Closes the write side.
    pub async fn shutdown(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.io.shutdown()).await;
    }

    /// Starts reading a body with the given framing.
    pub fn body(&mut self, kind: BodyKind) -> Body<'_, S> {
        let state = match kind {
            BodyKind::Length(n) => BodyState::Fixed(n),
            BodyKind::Chunked => BodyState::Chunked(ChunkedDecoder::new()),
        };
        Body { conn: self, state, started: tokio::time::Instant::now(), received: 0 }
    }
}

enum BodyState {
    Fixed(u64),
    Chunked(ChunkedDecoder),
}

/// A request body being read; yields decoded content pieces of at most [`READ_CHUNK`] bytes.
pub struct Body<'a, S> {
    conn: &'a mut Conn<S>,
    state: BodyState,
    started: tokio::time::Instant,
    received: u64,
}

impl<S> std::fmt::Debug for Body<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Body<'_, S> {
    /// True once all content was read.
    #[must_use]
    pub fn at_end(&self) -> bool {
        match &self.state {
            BodyState::Fixed(n) => *n == 0,
            BodyState::Chunked(d) => d.is_done(),
        }
    }

    /// Next piece of content, `Ok(None)` at the end. EOF before the end is `UnexpectedEof`;
    /// framing errors are `InvalidData`.
    ///
    /// # Errors
    ///
    /// Socket errors, timeouts, framing errors.
    pub async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let wait = self.wait();
            if wait.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "request body too slow"));
            }
            let idle = wait;
            match &mut self.state {
                BodyState::Fixed(remaining) => {
                    if *remaining == 0 {
                        return Ok(None);
                    }
                    if self.conn.buffered().is_empty() && self.conn.fill(idle).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(self.conn.buffered().len())
                        .min(READ_CHUNK);
                    let piece = self.conn.buffered()[..take].to_vec();
                    self.conn.consume(take);
                    *remaining -= take as u64;
                    self.received += take as u64;
                    return Ok(Some(piece));
                }
                BodyState::Chunked(decoder) => {
                    if decoder.is_done() {
                        return Ok(None);
                    }
                    if self.conn.buffered().is_empty() && self.conn.fill(idle).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let step = decoder.decode(self.conn.buffered()).map_err(|e| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}"))
                    })?;
                    // The range lies in the bounded read buffer (at most MAX_HEAD + READ_CHUNK).
                    let data = step.data.map(|r| self.conn.buffered()[r].to_vec());
                    self.conn.consume(step.consumed);
                    if let Some(data) = data
                        && !data.is_empty()
                    {
                        self.received += data.len() as u64;
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    /// How long the next read may wait: the pause limit, shortened so the body keeps the
    /// minimum average rate after the grace period (progress-based; a large upload at a decent
    /// rate is never cut off, a trickle is).
    fn wait(&self) -> Duration {
        let t = self.conn.timeouts;
        if t.min_rate == 0 {
            return t.body;
        }
        let allowed = t.rate_grace + Duration::from_secs(self.received / t.min_rate);
        let left = (self.started + allowed).saturating_duration_since(tokio::time::Instant::now());
        t.body.min(left)
    }

    /// Reads and discards the rest of the body, up to `limit` bytes. `Ok(false)` if longer.
    ///
    /// # Errors
    ///
    /// As [`Self::next_chunk`].
    pub async fn drain(&mut self, limit: u64) -> io::Result<bool> {
        let mut seen = 0u64;
        while let Some(mut c) = self.next_chunk().await? {
            seen += c.len() as u64;
            zeroize::Zeroize::zeroize(&mut c);
            if seen > limit {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &str) -> RequestHead {
        match parse_head(raw.as_bytes()).unwrap() {
            HeadParse::Complete(h, _) => h,
            HeadParse::Partial => panic!("partial"),
        }
    }

    #[test]
    fn heads_and_framing() {
        let h = head("POST /v1/uploads HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello");
        assert_eq!(h.body_kind(), Ok(BodyKind::Length(5)));
        assert_eq!(parse_head(b"POST /x HTTP/1.1\r\nHost: x\r\n"), Ok(HeadParse::Partial));
        let both =
            head("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n");
        assert!(matches!(both.body_kind(), Err(FrameError::Malformed(_))));
        let gz = head("POST /x HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n");
        assert_eq!(gz.body_kind(), Err(FrameError::UnsupportedCoding));
        let dup = head("POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n");
        assert!(dup.body_kind().is_err());
        let same = head("POST /x HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\n");
        assert_eq!(same.body_kind(), Ok(BodyKind::Length(5)));
        let neg = head("POST /x HTTP/1.1\r\nContent-Length: -1\r\n\r\n");
        assert!(neg.body_kind().is_err());
        assert!(matches!(
            parse_head(b"GET http://evil/ HTTP/1.1\r\n\r\n"),
            Err(FrameError::Malformed(_))
        ));
        assert_eq!(head("OPTIONS * HTTP/1.1\r\n\r\n").target, "*");
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(parse_head(big.as_bytes()), Err(FrameError::HeadTooLarge));
    }

    #[test]
    fn chunked_decoder_handles_split_input() {
        let body = b"5;ext=1\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n";
        for split in 0..body.len() {
            let mut d = ChunkedDecoder::new();
            let mut out = Vec::new();
            for part in [&body[..split], &body[split..]] {
                let mut input = part;
                while !input.is_empty() {
                    let step = d.decode(input).unwrap();
                    if let Some(r) = step.data {
                        out.extend_from_slice(&input[r]);
                    }
                    input = &input[step.consumed..];
                    if step.consumed == 0 {
                        break;
                    }
                }
            }
            assert!(d.is_done(), "split {split}");
            assert_eq!(out, b"hello");
        }
        for bad in [&b"zz\r\n"[..], b"5\r\nhelloXX", b"5\nhello", b"1234567890123456\r\n"] {
            let mut d = ChunkedDecoder::new();
            let mut input = bad;
            let mut failed = false;
            while !input.is_empty() {
                match d.decode(input) {
                    Ok(s) if s.consumed > 0 => input = &input[s.consumed..],
                    Ok(_) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            assert!(failed, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// No bare LF line ends, no whitespace before a chunk size, chunk
    /// extensions only in the RFC 9112 grammar.
    #[test]
    fn lenient_framing_is_refused() {
        assert!(matches!(
            parse_head(b"POST /v1/uploads HTTP/1.1\nHost: x\nContent-Length: 5\n\nhello"),
            Err(FrameError::Malformed(_))
        ));
        assert!(matches!(
            parse_head(b"POST /v1/uploads HTTP/1.1\r\nHost: x\nX: y\r\n\r\n"),
            Err(FrameError::Malformed(_))
        ));
        assert!(matches!(
            parse_head(b"\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            Ok(HeadParse::Complete(..))
        ));
        let decodes = |body: &[u8]| {
            let mut d = ChunkedDecoder::new();
            let mut input = body;
            while !input.is_empty() {
                match d.decode(input) {
                    Ok(s) if s.consumed > 0 => input = &input[s.consumed..],
                    Ok(_) => break,
                    Err(_) => return false,
                }
            }
            d.is_done()
        };
        assert!(!decodes(b"  5\r\nhello\r\n0\r\n\r\n"), "whitespace before the size");
        assert!(!decodes(b"5;\"x\r\nhello\r\n0\r\n\r\n"), "garbage extension");
        assert!(!decodes(b"5;=x\r\nhello\r\n0\r\n\r\n"), "extension without a name");
        assert!(
            decodes(b"5 ;a=b; c = \"q \\\" x\"\r\nhello\r\n0\r\n\r\n"),
            "valid extensions with BWS"
        );
        assert!(decodes(b"5;ext\r\nhello\r\n0\r\n\r\n"));
    }

    #[test]
    fn response_heads_never_carry_injected_lines() {
        let bytes = serialize_head(
            200,
            &[("X-A".into(), "ok".into()), ("X-B".into(), "bad\r\nInjected: 1".into())],
            &[],
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("X-A: ok") && !text.contains("Injected"));
    }
}
