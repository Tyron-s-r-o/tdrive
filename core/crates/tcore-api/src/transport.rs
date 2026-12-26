// SPDX-License-Identifier: Apache-2.0
//! The HTTP seam.
//!
//! [`ApiClient`](crate::ApiClient) speaks to the server through [`HttpTransport`]. The production
//! implementation is [`ReqwestTransport`]; tests plug in scripted transports to exercise every
//! error mapping and hostile responses, and a platform transport (for example one on
//! `URLSession`) could be plugged in later. A transport only moves bytes: size limits, status and
//! content-type checks, JSON decoding, retries and timeouts all live above it, so they hold for
//! every transport.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use zeroize::Zeroizing;

use crate::{ApiError, ClientConfig, SessionToken};

/// Request header naming the client: `TDrive-Client: <platform>/<version>`, required on every
/// `/v1` request and on the WebSocket upgrade.
pub const CLIENT_HEADER: &str = "tdrive-client";

/// Request header with a pairing link's claim token (`tdp1_…`); marked
/// sensitive, never in a URL.
pub const PAIRING_TOKEN_HEADER: &str = "tdrive-pairing-token";

/// Response header with the session's current expiry (unix seconds) on authenticated answers.
pub const SESSION_EXPIRES_HEADER: &str = "tdrive-session-expires";

/// HTTP methods the API uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

/// One request. `Debug` never shows the token or the body.
#[derive(Clone)]
pub struct HttpRequest {
    /// Method.
    pub method: Method,
    /// Absolute URL; never contains secrets.
    pub url: String,
    /// `Authorization: Bearer …`, if the endpoint needs a session.
    pub bearer: Option<SessionToken>,
    /// `TDrive-Pairing-Token: tdp1_…`, for the TV's routes of a pairing link.
    pub pairing_token: Option<crate::pairing::PairingToken>,
    /// `TDrive-Client` header value.
    pub client_header: String,
    /// JSON body (`Content-Type: application/json`), if any.
    pub json_body: Option<Zeroizing<Vec<u8>>>,
    /// Upper bound for the whole exchange (the caller also enforces it).
    pub timeout: Duration,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("bearer", &self.bearer.as_ref().map(|_| "<redacted>"))
            .field("pairing_token", &self.pairing_token.as_ref().map(|_| "<redacted>"))
            .field("json_body", &self.json_body.as_ref().map(|b| b.len()))
            .finish_non_exhaustive()
    }
}

/// A response whose body has not been read yet.
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// `Content-Type`, if present.
    pub content_type: Option<String>,
    /// `Content-Length`, if present.
    pub content_length: Option<u64>,
    /// `Retry-After`, if present.
    pub retry_after: Option<String>,
    /// `TDrive-Session-Expires` (unix seconds of the session's current expiry), if present.
    pub session_expires: Option<String>,
    /// The body, read chunk by chunk.
    pub body: Box<dyn ResponseBody>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

/// A response body.
#[async_trait]
pub trait ResponseBody: Send {
    /// The next chunk, `None` at the end.
    ///
    /// # Errors
    ///
    /// Transport errors ([`ApiError::ConnectionLost`], [`ApiError::Timeout`], …).
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, ApiError>;
}

/// Moves one request and its response.
#[async_trait]
pub trait HttpTransport: Send + Sync + fmt::Debug {
    /// Sends `request` and returns the response head with an unread body.
    ///
    /// # Errors
    ///
    /// Only transport classes: [`ApiError::Offline`], [`ApiError::Timeout`], [`ApiError::Tls`],
    /// [`ApiError::ConnectionLost`], [`ApiError::ServerUnavailable`].
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError>;
}

/// `reqwest` over the shared rustls configuration: HTTP/1.1 with keep-alive, no redirects, no
/// proxy, no cookies, no decompression.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Builds the transport.
    ///
    /// # Errors
    ///
    /// [`ApiError::Tls`] if the TLS configuration cannot be built, [`ApiError::Internal`] if
    /// `reqwest` rejects the configuration.
    pub fn new(config: &ClientConfig) -> Result<Self, ApiError> {
        Self::with_tls(config, &*crate::tls::client_config()?)
    }

    pub(crate) fn with_tls(
        config: &ClientConfig,
        tls: &rustls::ClientConfig,
    ) -> Result<Self, ApiError> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls.clone())
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Duration::from_secs(30))
            .user_agent(concat!("tdrive-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ApiError::Internal("HTTP client configuration"))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let method = match request.method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut builder = self
            .client
            .request(method, &request.url)
            .timeout(request.timeout)
            .header(CLIENT_HEADER, &request.client_header)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(token) = &request.bearer {
            let mut value = reqwest::header::HeaderValue::from_str(&format!(
                "Bearer {}",
                token.expose_secret()
            ))
            .map_err(|_| ApiError::Internal("session token header"))?;
            value.set_sensitive(true);
            builder = builder.header(reqwest::header::AUTHORIZATION, value);
        }
        if let Some(token) = &request.pairing_token {
            let mut value = reqwest::header::HeaderValue::from_str(token.expose_secret())
                .map_err(|_| ApiError::Internal("pairing token header"))?;
            value.set_sensitive(true);
            builder = builder.header(PAIRING_TOKEN_HEADER, value);
        }
        if let Some(body) = &request.json_body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        let response = builder.send().await.map_err(|e| classify(&e))?;
        let header = |name: reqwest::header::HeaderName| {
            response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
        };
        Ok(HttpResponse {
            status: response.status().as_u16(),
            content_type: header(reqwest::header::CONTENT_TYPE),
            retry_after: header(reqwest::header::RETRY_AFTER),
            session_expires: header(reqwest::header::HeaderName::from_static(
                SESSION_EXPIRES_HEADER,
            )),
            content_length: response.content_length(),
            body: Box::new(ReqwestBody(response)),
        })
    }
}

struct ReqwestBody(reqwest::Response);

#[async_trait]
impl ResponseBody for ReqwestBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        self.0.chunk().await.map_err(|e| classify(&e))
    }
}

/// Maps a `reqwest` error to a transport class by walking its source chain.
fn classify(err: &reqwest::Error) -> ApiError {
    if err.is_timeout() {
        return ApiError::Timeout;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut dns = false;
    while let Some(e) = source {
        if e.downcast_ref::<rustls::Error>().is_some() {
            return ApiError::Tls;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if is_tls_failure(io) {
                return ApiError::Tls;
            }
            if let Some(class) = classify_io(io) {
                return class;
            }
        }
        // hyper-util reports resolver failures as a ConnectError "dns error".
        dns |= e.to_string().starts_with("dns error");
        source = e.source();
    }
    if dns {
        ApiError::Offline
    } else if err.is_connect() {
        ApiError::ServerUnavailable { retry_after: None }
    } else {
        ApiError::ConnectionLost
    }
}

/// Whether an I/O error wraps a rustls error (hyper-rustls and tokio-rustls nest `io::Error`s:
/// `Other(InvalidData(rustls::Error))`).
pub(crate) fn is_tls_failure(io: &std::io::Error) -> bool {
    let mut current = io;
    for _ in 0..8 {
        let Some(inner) = current.get_ref() else { return false };
        if inner.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        match inner.downcast_ref::<std::io::Error>() {
            Some(next) => current = next,
            None => return false,
        }
    }
    false
}

/// Transport class of an I/O error, if the kind says enough.
pub(crate) fn classify_io(io: &std::io::Error) -> Option<ApiError> {
    use std::io::ErrorKind as K;
    Some(match io.kind() {
        K::TimedOut => ApiError::Timeout,
        K::ConnectionRefused => ApiError::ServerUnavailable { retry_after: None },
        K::NetworkUnreachable
        | K::HostUnreachable
        | K::NetworkDown
        | K::NotConnected
        | K::AddrNotAvailable => ApiError::Offline,
        K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => {
            ApiError::ConnectionLost
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_debug_without_secrets() {
        let token = SessionToken::parse(format!("tds1_{}", &"SECRET".repeat(8)[..43])).unwrap();
        let req = HttpRequest {
            method: Method::Post,
            url: "https://example.com/v1/ops".into(),
            bearer: Some(token),
            pairing_token: None,
            client_header: "ios/1.0.0".into(),
            json_body: Some(Zeroizing::new(b"{\"ticket\":\"tdt1_hidden\"}".to_vec())),
            timeout: Duration::from_secs(1),
        };
        let text = format!("{req:?}");
        assert!(!text.contains("SECRET") && !text.contains("hidden"), "{text}");
    }

    #[test]
    fn io_kinds() {
        use std::io::{Error, ErrorKind};
        assert_eq!(
            classify_io(&Error::from(ErrorKind::ConnectionRefused)),
            Some(ApiError::ServerUnavailable { retry_after: None })
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::NetworkUnreachable)),
            Some(ApiError::Offline)
        );
        assert_eq!(
            classify_io(&Error::from(ErrorKind::ConnectionReset)),
            Some(ApiError::ConnectionLost)
        );
        assert_eq!(classify_io(&Error::from(ErrorKind::TimedOut)), Some(ApiError::Timeout));
        assert_eq!(classify_io(&Error::from(ErrorKind::Other)), None);
    }

    #[tokio::test]
    async fn builds_with_the_platform_verifier() {
        let config = ClientConfig::new(
            crate::ServerUrl::parse("https://example.com").unwrap(),
            crate::ClientIdentity::new(crate::Platform::Other, "0.0.0").unwrap(),
        );
        ReqwestTransport::new(&config).expect("reqwest accepts the preconfigured rustls config");
    }
}
