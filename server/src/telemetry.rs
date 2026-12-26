// SPDX-License-Identifier: AGPL-3.0-or-later
//! Structured logging.
//!
//! Privacy rules: never log request bodies, query strings, bearer
//! tokens, tickets, e-mail addresses, codes, OPAQUE messages, push tokens or client IP
//! addresses (unless `log.log_client_ip`). Request spans carry only the method and the *route
//! template* (`/v1/devices/{device_id}`), never the concrete path. Accounts appear only as
//! `acct=<8 hex>`, an HMAC under a key that rotates daily ([`crate::AppState::acct_tag`]).

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, MatchedPath};
use axum::http::Request;
use tracing::Span;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::{LogConfig, LogFormat};

/// Installs the global tracing subscriber.
///
/// # Errors
///
/// Fails if `config.filter` is not a valid `EnvFilter` directive or a global subscriber is
/// already installed.
pub fn init(config: &LogConfig) -> anyhow::Result<()> {
    let filter = EnvFilter::try_new(&config.filter)?;
    let registry = tracing_subscriber::registry().with(filter);
    match config.format {
        LogFormat::Json => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(false),
            )
            .try_init()?,
        LogFormat::Pretty => registry.with(tracing_subscriber::fmt::layer()).try_init()?,
    }
    Ok(())
}

/// Span for one HTTP request: method + matched route template only (plus the client IP when
/// `log_client_ip` is set).
pub fn request_span<B>(request: &Request<B>, log_client_ip: bool) -> Span {
    let route =
        request.extensions().get::<MatchedPath>().map_or("<unmatched>", MatchedPath::as_str);
    if log_client_ip {
        let ip = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_default();
        tracing::info_span!("http", method = %request.method(), route = %route, client_ip = %ip)
    } else {
        tracing::info_span!("http", method = %request.method(), route = %route)
    }
}
