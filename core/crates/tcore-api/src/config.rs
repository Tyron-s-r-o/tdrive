// SPDX-License-Identifier: Apache-2.0
//! Client configuration: which server, how this client identifies itself, timeouts, retries,
//! response-size limits and the OPAQUE key-stretching policy.

use std::net::IpAddr;
use std::time::Duration;

use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use tcore_crypto::ksf::{self, Argon2idParams};

use crate::{ApiError, Backoff};

/// The server's base URL, validated: `https://`, or `http://` only for a loopback host
/// (`localhost`, `127.0.0.0/8`, `::1`) — the development server. No credentials, query or
/// fragment; an optional path prefix is kept (a server behind a reverse-proxy path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    tls: bool,
    host: String,
    port: u16,
    prefix: String,
}

impl ServerUrl {
    /// Parses and validates a base URL.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for anything but the forms above.
    pub fn parse(text: &str) -> Result<Self, ApiError> {
        let url =
            reqwest::Url::parse(text.trim()).map_err(|_| ApiError::InvalidInput("server URL"))?;
        let tls = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(ApiError::InvalidInput("server URL must be https://")),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ApiError::InvalidInput("server URL must not contain credentials"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ApiError::InvalidInput("server URL must not have a query or fragment"));
        }
        let host = url.host_str().ok_or(ApiError::InvalidInput("server URL has no host"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if host.is_empty() {
            return Err(ApiError::InvalidInput("server URL has no host"));
        }
        let port = url.port_or_known_default().ok_or(ApiError::InvalidInput("server URL port"))?;
        let prefix = url.path().trim_end_matches('/').to_owned();
        let parsed = Self { tls, host, port, prefix };
        if !tls && !parsed.is_loopback() {
            return Err(ApiError::InvalidInput(
                "plain http:// is only allowed for a loopback host",
            ));
        }
        Ok(parsed)
    }

    /// Whether the host is a loopback name or address.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        if self.host == "localhost" {
            return true;
        }
        self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Whether the connection uses TLS.
    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.tls
    }

    /// Host name or address (IPv6 without brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// TCP port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host[:port]`, without the scheme's default port (so the `Host` header is the plain name).
    fn authority(&self) -> String {
        let host =
            if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default { host } else { format!("{host}:{}", self.port) }
    }

    /// The server's origin in the canonical form of the pairing protocol — the one function both
    /// pairing parties derive it with: `https://host[:port]` (`http` for a loopback
    /// development server), host in lower case (international names in A-label form as parsed),
    /// an IPv6 literal in brackets in RFC 5952 form, no trailing dot, the port only when it is
    /// not the scheme's default, and no path: two servers under one origin with different path
    /// prefixes compare equal (the hello then fails with `404`), two host names of one server
    /// compare unequal.
    #[must_use]
    pub fn origin(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let host = self.host.trim_end_matches('.');
        let host = match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]"),
            Err(_) => host.to_owned(),
        };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }

    /// Absolute URL of a `/v1` endpoint; `path` starts with `/`.
    #[must_use]
    pub(crate) fn endpoint(&self, path: &str) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}{}/v1{path}", self.authority(), self.prefix)
    }

    /// Absolute URL of the WebSocket endpoint.
    #[must_use]
    pub(crate) fn websocket(&self) -> String {
        let scheme = if self.tls { "wss" } else { "ws" };
        format!("{scheme}://{}{}/v1/ws", self.authority(), self.prefix)
    }
}

/// Platforms the server knows (`devices.platform`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    /// iPhone.
    Ios,
    /// iPad.
    Ipados,
    /// Mac.
    Macos,
    /// Android.
    Android,
    /// Windows.
    Windows,
    /// Linux.
    Linux,
    /// Anything else (tools, tests).
    Other,
}

impl Platform {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Ipados => "ipados",
            Self::Macos => "macos",
            Self::Android => "android",
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Other => "other",
        }
    }
}

/// How this client identifies itself: `TDrive-Client: <platform>/<version>` on every request
/// and on the WebSocket upgrade (the server answers `400 client_header_required` without it and
/// `426 client_too_old` below its minimum). The value is exactly what the server parses: the
/// platform and the app version, nothing else (it reads everything after the first `/` as the
/// version, at most 64 characters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    platform: Platform,
    version: String,
}

impl ClientIdentity {
    /// A platform and an app version `MAJOR.MINOR.PATCH` (an optional `-pre`/`+build` suffix of
    /// `[0-9A-Za-z.-]` is allowed).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] if the version is not of that form.
    pub fn new(platform: Platform, version: &str) -> Result<Self, ApiError> {
        if !valid_version(version) {
            return Err(ApiError::InvalidInput("client version must be MAJOR.MINOR.PATCH"));
        }
        Ok(Self { platform, version: version.to_owned() })
    }

    /// The platform.
    #[must_use]
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// The app version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The `TDrive-Client` header value, `<platform>/<version>` (for example `ios/1.2.3`). Every
    /// request of this crate carries it; other HTTP stacks of the app that talk to the server
    /// (the photo-upload extension) should send the same value.
    #[must_use]
    pub fn header_value(&self) -> String {
        self.header()
    }

    pub(crate) fn header(&self) -> String {
        format!("{}/{}", self.platform.as_str(), self.version)
    }
}

fn valid_version(text: &str) -> bool {
    if text.is_empty() || text.len() > 64 {
        return false;
    }
    let core = text.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// Retries of a single request. Only idempotent requests and op submissions are ever retried,
/// and only after a timeout, a lost connection, `500`, or `502`–`504`. A `Retry-After` longer
/// than `max_retry_after` is returned to the caller instead of being slept through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts in total, at least 1.
    pub max_attempts: u32,
    /// Delay between attempts.
    pub backoff: Backoff,
    /// Longest `Retry-After` this client waits for by itself.
    pub max_retry_after: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            backoff: Backoff::default(),
            max_retry_after: Duration::from_secs(5),
        }
    }
}

/// Upper bounds on what the server may send. Responses beyond them are
/// [`Violation::BodyTooLarge`](crate::Violation::BodyTooLarge); the client never buffers more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseLimits {
    /// Any JSON response except op pages (the server's own request limit is 1 MiB).
    pub json_bytes: usize,
    /// One page of ops (the server stops pages at about 8 MiB of payload).
    pub ops_page_bytes: usize,
    /// One sealed op (64 KiB).
    pub op_payload_bytes: usize,
    /// Ops per submission (500).
    pub ops_per_batch: usize,
    /// Body of one submission (4 MiB).
    pub submit_body_bytes: usize,
    /// The storage-connection blob (16 KiB).
    pub storage_connection_bytes: usize,
    /// One wrapped key, display name or snapshot locator (server: 4 KiB).
    pub key_material_bytes: usize,
}

impl Default for ResponseLimits {
    fn default() -> Self {
        Self {
            json_bytes: 1 << 20,
            ops_page_bytes: 10 << 20,
            op_payload_bytes: 64 << 10,
            ops_per_batch: 500,
            submit_body_bytes: 4 << 20,
            storage_connection_bytes: 16 << 10,
            key_material_bytes: 4 << 10,
        }
    }
}

/// The Argon2id parameters used inside OPAQUE. They come from the suite id this build knows
/// (suite 1: m = 256 MiB, t = 3, p = 1, `docs/format/keys.md` §6), never from the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KsfPolicy {
    params: Argon2idParams,
}

impl KsfPolicy {
    /// The policy of `suite`, if this build knows the suite and its cost is within bounds.
    #[must_use]
    pub fn for_suite(suite: u32) -> Option<Self> {
        ksf::suite(suite).map(|params| Self { params })
    }

    /// Cheap parameters for tests (m = 8 KiB, t = 1). Produces different export keys than suite
    /// 1, so accounts created with it only work with it. Never for app builds.
    #[cfg(feature = "test-util")]
    #[must_use]
    pub fn insecure_for_tests() -> Self {
        Self { params: Argon2idParams { memory_kib: 8, iterations: 1, parallelism: 1 } }
    }

    /// The Argon2id parameters.
    #[must_use]
    pub fn params(&self) -> Argon2idParams {
        self.params
    }

    /// Runs the key-stretching function once on a fixed input and returns how long it took
    /// (diagnostics: the suite-1 cost on the oldest supported device). Blocks
    /// the calling thread for that long and allocates the suite's memory; run it on a blocking
    /// thread.
    ///
    /// # Errors
    ///
    /// [`ApiError::Internal`] if the parameters are rejected or the computation fails.
    pub fn benchmark(&self) -> Result<std::time::Duration, ApiError> {
        let argon = self.argon2()?;
        let input = [0x5au8; ksf::KSF_OUTPUT_LEN];
        let mut out = zeroize::Zeroizing::new([0u8; ksf::KSF_OUTPUT_LEN]);
        let started = std::time::Instant::now();
        argon
            .hash_password_into(&input, &ksf::KSF_SALT, out.as_mut_slice())
            .map_err(|_| ApiError::Internal("Argon2 failed"))?;
        Ok(started.elapsed())
    }

    pub(crate) fn argon2(&self) -> Result<Argon2<'static>, ApiError> {
        let p = self.params;
        let params =
            Params::new(p.memory_kib, p.iterations, p.parallelism, Some(ksf::KSF_OUTPUT_LEN))
                .map_err(|_| ApiError::Internal("Argon2 parameters"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Default for KsfPolicy {
    /// Suite 1.
    fn default() -> Self {
        Self { params: ksf::SUITE_1 }
    }
}

/// Everything an [`ApiClient`](crate::ApiClient) needs to know besides its session store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// The server.
    pub server: ServerUrl,
    /// `TDrive-Client` header.
    pub client: ClientIdentity,
    /// TCP + TLS set-up.
    pub connect_timeout: Duration,
    /// One HTTP exchange, from connecting to the last body byte.
    pub request_timeout: Duration,
    /// Retries of idempotent requests.
    pub retry: RetryPolicy,
    /// Response-size limits.
    pub limits: ResponseLimits,
    /// OPAQUE key stretching.
    pub ksf: KsfPolicy,
    /// Accept pairing payloads whose origin is `http://` on a loopback host (a development
    /// server). Honoured only in debug builds; default `false`.
    pub allow_loopback_http: bool,
}

impl ClientConfig {
    /// Defaults: connect 10 s, request 30 s, three attempts for idempotent requests, the limits of
    /// the rules of the op log, suite 1.
    #[must_use]
    pub fn new(server: ServerUrl, client: ClientIdentity) -> Self {
        Self {
            server,
            client,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            retry: RetryPolicy::default(),
            limits: ResponseLimits::default(),
            ksf: KsfPolicy::default(),
            allow_loopback_http: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = ServerUrl::parse("https://Drive.Example.com/").unwrap();
        assert_eq!(u.endpoint("/meta"), "https://drive.example.com/v1/meta");
        assert_eq!(u.websocket(), "wss://drive.example.com/v1/ws");
        assert_eq!(u.port(), 443);
        let p = ServerUrl::parse("https://example.com:8443/tdrive/").unwrap();
        assert_eq!(p.endpoint("/ops"), "https://example.com:8443/tdrive/v1/ops");
        let l = ServerUrl::parse("http://127.0.0.1:8080").unwrap();
        assert!(l.is_loopback() && !l.uses_tls());
        assert_eq!(l.websocket(), "ws://127.0.0.1:8080/v1/ws");
        assert!(ServerUrl::parse("http://localhost:1").is_ok());
        assert_eq!(
            ServerUrl::parse("http://[::1]:9").unwrap().endpoint("/x"),
            "http://[::1]:9/v1/x"
        );
        for bad in [
            "http://example.com",
            "http://10.0.0.1",
            "ftp://example.com",
            "https://user:pw@example.com",
            "https://example.com/?x=1",
            "https://example.com/#f",
            "not a url",
            "http://localhost.example.com",
        ] {
            assert!(ServerUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn origins_are_canonical() {
        let o = |u: &str| ServerUrl::parse(u).unwrap().origin();
        assert_eq!(o("HTTPS://Api.Example.org:443/"), "https://api.example.org");
        assert_eq!(o("https://api.example.org"), "https://api.example.org");
        assert_eq!(o("https://api.example.org:8443/tdrive/"), "https://api.example.org:8443");
        assert_eq!(o("https://api.example.org./"), "https://api.example.org");
        assert_eq!(o("https://[2001:DB8:0:0::1]:443/"), "https://[2001:db8::1]");
        assert_eq!(o("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(o("http://[::1]:80"), "http://[::1]");
        assert_eq!(o("https://bücher.example"), "https://xn--bcher-kva.example");
        // Another host or port is another server.
        assert_ne!(o("https://api.example.org"), o("https://api.example.org:8443"));
        assert_ne!(o("https://api.example.org"), o("https://www.example.org"));
        for u in [
            "HTTPS://Api.Example.org:443/",
            "https://[2001:DB8:0:0::1]:8443",
            "https://api.example.org:8443/p",
            "http://localhost:3000",
        ] {
            assert!(crate::pairing::is_canonical_origin(&o(u), true), "{u}");
        }
    }

    #[test]
    fn identities() {
        assert_eq!(ClientIdentity::new(Platform::Ios, "1.2.3").unwrap().header(), "ios/1.2.3");
        assert!(ClientIdentity::new(Platform::Macos, "1.2.3-beta.1+7").is_ok());
        for bad in ["", "1.2", "1.x.3", "1.2.3 ", "1.2.3\n", "1.2.3/4"] {
            assert!(ClientIdentity::new(Platform::Macos, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ksf_policy_is_suite_one_unless_tests() {
        assert_eq!(KsfPolicy::default().params(), ksf::SUITE_1);
        assert_eq!(KsfPolicy::for_suite(1), Some(KsfPolicy::default()));
        assert_eq!(KsfPolicy::for_suite(2), None);
        assert!(KsfPolicy::default().argon2().is_ok());
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn the_benchmark_runs_the_function() {
        let t = KsfPolicy::insecure_for_tests().benchmark().unwrap();
        assert!(t < std::time::Duration::from_secs(5));
    }
}
