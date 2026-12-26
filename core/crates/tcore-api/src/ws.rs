// SPDX-License-Identifier: Apache-2.0
//! The WebSocket seam (`GET /v1/ws`, subprotocol `tdrive.v1`).
//!
//! [`WsConnector`] opens one authenticated connection; the feed logic ([`crate::feed`]) runs on
//! top of the [`WsStream`] it returns, so tests can script hostile servers. The production
//! [`TungsteniteConnector`] does DNS, TCP and TLS itself (the same rustls configuration as HTTP),
//! then runs the WebSocket handshake with `tokio-tungstenite`. Frames from the server are limited
//! to 64 KiB; larger ones fail the connection.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};

use crate::client::{is_media, map_problem};
use crate::error::parse_retry_after;
use crate::transport::{classify_io, is_tls_failure};
use crate::wire::ProblemOut;
use crate::{ApiError, SessionToken, Violation};

/// The subprotocol.
pub const SUBPROTOCOL: &str = "tdrive.v1";

/// Largest server frame.
pub const MAX_SERVER_FRAME: usize = 64 << 10;

/// One connection request. `Debug` never shows the token.
#[derive(Clone)]
pub struct WsRequest {
    /// `ws://…/v1/ws` or `wss://…/v1/ws`.
    pub url: String,
    /// Host for TCP and TLS (IPv6 without brackets).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Whether to run TLS.
    pub tls: bool,
    /// Session token for the `Authorization` header.
    pub bearer: SessionToken,
    /// `TDrive-Client` header value.
    pub client_header: String,
}

impl fmt::Debug for WsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsRequest").field("url", &self.url).finish_non_exhaustive()
    }
}

/// A received frame, reduced to what the protocol needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    /// A text frame.
    Text(String),
    /// A binary frame (never allowed by `tdrive.v1`); its length.
    Binary(usize),
    /// Ping (answered by the implementation).
    Ping,
    /// Pong.
    Pong,
    /// Close, with the code if one was sent.
    Close(Option<u16>),
}

/// An open connection.
#[async_trait]
pub trait WsStream: Send {
    /// Sends a text frame.
    ///
    /// # Errors
    ///
    /// Transport errors.
    async fn send_text(&mut self, text: String) -> Result<(), ApiError>;

    /// Sends a ping.
    ///
    /// # Errors
    ///
    /// Transport errors.
    async fn send_ping(&mut self) -> Result<(), ApiError>;

    /// The next frame; `None` when the connection is gone. Must be cancel-safe.
    async fn recv(&mut self) -> Option<Result<WsMessage, ApiError>>;

    /// Sends a close frame with `code` and waits briefly for the close to complete.
    async fn close(&mut self, code: u16);
}

/// Opens connections.
#[async_trait]
pub trait WsConnector: Send + Sync + fmt::Debug {
    /// Connects and completes the WebSocket handshake.
    ///
    /// # Errors
    ///
    /// Transport errors, or the mapped HTTP error if the server refused the upgrade
    /// ([`ApiError::SessionExpired`] for `401`, …).
    async fn connect(
        &self,
        request: WsRequest,
        timeout: Duration,
    ) -> Result<Box<dyn WsStream>, ApiError>;
}

/// `tokio-tungstenite` over our own TCP + rustls stream.
#[derive(Clone)]
pub struct TungsteniteConnector {
    tls: Arc<rustls::ClientConfig>,
}

impl fmt::Debug for TungsteniteConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TungsteniteConnector")
    }
}

impl TungsteniteConnector {
    /// A connector with the platform certificate verifier.
    ///
    /// # Errors
    ///
    /// [`ApiError::Tls`] if the TLS configuration cannot be built.
    pub fn new() -> Result<Self, ApiError> {
        Ok(Self::with_tls(crate::tls::client_config()?))
    }

    pub(crate) fn with_tls(tls: Arc<rustls::ClientConfig>) -> Self {
        Self { tls }
    }

    async fn open(&self, request: WsRequest) -> Result<Box<dyn WsStream>, ApiError> {
        let tcp = TcpStream::connect((request.host.as_str(), request.port))
            .await
            .map_err(|e| io_error(&e))?;
        let _ = tcp.set_nodelay(true);
        if request.tls {
            let name = ServerName::try_from(request.host.clone())
                .map_err(|_| ApiError::InvalidInput("server host name"))?;
            let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
                .connect(name, tcp)
                .await
                .map_err(|e| io_error(&e))?;
            handshake(tls, &request).await
        } else {
            handshake(tcp, &request).await
        }
    }
}

#[async_trait]
impl WsConnector for TungsteniteConnector {
    async fn connect(
        &self,
        request: WsRequest,
        timeout: Duration,
    ) -> Result<Box<dyn WsStream>, ApiError> {
        tokio::time::timeout(timeout, self.open(request)).await.unwrap_or(Err(ApiError::Timeout))
    }
}

fn io_error(e: &std::io::Error) -> ApiError {
    if is_tls_failure(e) {
        return ApiError::Tls;
    }
    // Resolver failures surface as uncategorised errors before any connection exists.
    classify_io(e).unwrap_or(ApiError::Offline)
}

async fn handshake<S>(stream: S, request: &WsRequest) -> Result<Box<dyn WsStream>, ApiError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut http = request
        .url
        .as_str()
        .into_client_request()
        .map_err(|_| ApiError::InvalidInput("WebSocket URL"))?;
    let headers = http.headers_mut();
    let mut auth = tungstenite::http::HeaderValue::from_str(&format!(
        "Bearer {}",
        request.bearer.expose_secret()
    ))
    .map_err(|_| ApiError::Internal("session token header"))?;
    auth.set_sensitive(true);
    headers.insert(tungstenite::http::header::AUTHORIZATION, auth);
    headers.insert(
        tungstenite::http::header::SEC_WEBSOCKET_PROTOCOL,
        tungstenite::http::HeaderValue::from_static(SUBPROTOCOL),
    );
    headers.insert(
        crate::transport::CLIENT_HEADER,
        tungstenite::http::HeaderValue::from_str(&request.client_header)
            .map_err(|_| ApiError::InvalidInput("client header"))?,
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_SERVER_FRAME))
        .max_frame_size(Some(MAX_SERVER_FRAME));
    let (ws, response) = tokio_tungstenite::client_async_with_config(http, stream, Some(config))
        .await
        .map_err(|e| ws_error(&e))?;
    let protocol = response.headers().get(tungstenite::http::header::SEC_WEBSOCKET_PROTOCOL);
    if protocol.and_then(|p| p.to_str().ok()) != Some(SUBPROTOCOL) {
        return Err(ApiError::violation(Violation::Frame("server did not select tdrive.v1")));
    }
    Ok(Box::new(Tungstenite(ws)))
}

/// Maps a `tungstenite` error (handshake or connection).
fn ws_error(e: &tungstenite::Error) -> ApiError {
    use tungstenite::Error as E;
    match e {
        E::Http(response) => {
            let status = response.status().as_u16();
            let header = |name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v: &tungstenite::http::HeaderValue| v.to_str().ok())
            };
            let retry_after = parse_retry_after(header(tungstenite::http::header::RETRY_AFTER));
            let content_type = header(tungstenite::http::header::CONTENT_TYPE);
            let problem = response
                .body()
                .as_deref()
                .filter(|_| {
                    is_media(content_type, "application/problem+json")
                        || is_media(content_type, "application/json")
                })
                .filter(|b| b.len() <= 64 << 10)
                .and_then(|b| serde_json::from_slice::<ProblemOut>(b).ok());
            match (status, &problem) {
                (401, None) => ApiError::SessionExpired,
                _ => map_problem(status, problem.as_ref(), retry_after),
            }
        }
        E::Io(io) => io_error(io),
        E::Tls(_) => ApiError::Tls,
        E::Capacity(_) => ApiError::violation(Violation::Frame("frame larger than 64 KiB")),
        // The TCP connection ended without a close frame, or during the handshake: a network
        // failure, not a protocol violation.
        E::Protocol(
            tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
            | tungstenite::error::ProtocolError::HandshakeIncomplete
            | tungstenite::error::ProtocolError::SendAfterClosing
            | tungstenite::error::ProtocolError::ReceivedAfterClosing,
        ) => ApiError::ConnectionLost,
        E::Protocol(_) | E::Utf8(_) | E::AttackAttempt | E::HttpFormat(_) => {
            ApiError::violation(Violation::Frame("WebSocket protocol error"))
        }
        _ => ApiError::ConnectionLost,
    }
}

struct Tungstenite<S>(WebSocketStream<S>);

#[async_trait]
impl<S> WsStream for Tungstenite<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    async fn send_text(&mut self, text: String) -> Result<(), ApiError> {
        self.0.send(Message::Text(text.into())).await.map_err(|e| ws_error(&e))
    }

    async fn send_ping(&mut self) -> Result<(), ApiError> {
        self.0.send(Message::Ping(Vec::new().into())).await.map_err(|e| ws_error(&e))
    }

    async fn recv(&mut self) -> Option<Result<WsMessage, ApiError>> {
        let message = match self.0.next().await? {
            Ok(m) => m,
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                return None;
            }
            Err(e) => return Some(Err(ws_error(&e))),
        };
        Some(Ok(match message {
            Message::Text(text) => WsMessage::Text(text.to_string()),
            Message::Binary(bytes) => WsMessage::Binary(bytes.len()),
            Message::Ping(_) => WsMessage::Ping,
            Message::Pong(_) => WsMessage::Pong,
            Message::Close(frame) => WsMessage::Close(frame.map(|f| u16::from(f.code))),
            Message::Frame(_) => WsMessage::Binary(0),
        }))
    }

    async fn close(&mut self, code: u16) {
        let frame = CloseFrame { code: CloseCode::from(code), reason: "".into() };
        let _ = tokio::time::timeout(Duration::from_secs(1), self.0.close(Some(frame))).await;
    }
}
