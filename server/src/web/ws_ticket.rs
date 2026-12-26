// SPDX-License-Identifier: AGPL-3.0-or-later
//! WebSocket tickets. Browsers cannot set headers on a WebSocket, so the web
//! client first calls `POST /v1/ws/ticket` with its Bearer session and then opens
//! `/v1/ws?ticket=tdt1_…`. A ticket is single-use, valid for `web_app.ws_ticket_ttl_secs`
//! (≤ 30 s by default), bound to the session that asked for it, kept in memory only (as its
//! SHA-256), and accepted only with an `Origin` equal to the app's origin. The session is
//! authenticated again when the ticket is used, so a session revoked in between cannot connect.
//! The access log never contains query strings.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, ORIGIN};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::lock;
use crate::AppState;
use crate::api::{AuthSession, SessionLookup};
use crate::crypto::{NewToken, TokenKind, token_hash};
use crate::error::{ApiError, ApiResult};

/// Outstanding tickets per session at most (older ones are dropped).
const PER_SESSION: usize = 8;
/// Outstanding tickets in total at most (a full store refuses new tickets with `503`).
const MAX_TICKETS: usize = 100_000;

#[derive(Debug, Clone, Copy)]
struct Entry {
    account: [u8; 16],
    session: [u8; 16],
    expires_at: i64,
}

/// The ticket store: `SHA-256(ticket)` → session.
#[derive(Debug)]
pub struct Tickets {
    ttl: i64,
    map: Mutex<HashMap<[u8; 32], Entry>>,
}

impl Tickets {
    /// Tickets valid for `ttl` seconds.
    #[must_use]
    pub fn new(ttl: i64) -> Self {
        Self { ttl, map: Mutex::default() }
    }

    /// Mints a ticket for `session`; `None` when the store is full.
    #[must_use]
    pub fn issue(&self, account: [u8; 16], session: [u8; 16], now: i64) -> Option<(String, i64)> {
        let token = NewToken::mint(TokenKind::Ticket);
        let expires_at = now + self.ttl;
        let mut map = lock(&self.map);
        map.retain(|_, e| e.expires_at > now);
        let mut mine: Vec<([u8; 32], i64)> = map
            .iter()
            .filter(|(_, e)| e.session == session)
            .map(|(h, e)| (*h, e.expires_at))
            .collect();
        if mine.len() >= PER_SESSION {
            mine.sort_by_key(|(_, exp)| *exp);
            for (h, _) in &mine[..=mine.len() - PER_SESSION] {
                map.remove(h);
            }
        }
        if map.len() >= MAX_TICKETS {
            return None;
        }
        map.insert(token.hash, Entry { account, session, expires_at });
        Some((token.value.clone(), expires_at))
    }

    /// Takes a ticket (single use): the session it is bound to, if it exists and has not
    /// expired. A malformed, unknown, used or expired ticket is `None`.
    #[must_use]
    pub fn redeem(&self, presented: &str, now: i64) -> Option<[u8; 16]> {
        let hash = token_hash(TokenKind::Ticket, presented)?;
        let entry = lock(&self.map).remove(&hash)?;
        (entry.expires_at > now).then_some(entry.session)
    }

    /// Drops expired tickets.
    pub fn prune(&self, now: i64) {
        lock(&self.map).retain(|_, e| e.expires_at > now);
    }

    /// Drops every ticket of an account (deleted).
    pub fn forget_account(&self, account: &[u8; 16]) {
        lock(&self.map).retain(|_, e| e.account != *account);
    }

    /// Tickets outstanding (tests).
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.map).len()
    }

    /// Whether no ticket is outstanding.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `POST /v1/ws/ticket` (viewer and full): `{ticket: "tdt1_…", expires_at}`.
///
/// # Errors
///
/// `404` with the web client off, `503` when the ticket store is full.
pub async fn issue(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let web = super::enabled(&state)?;
    let (ticket, expires_at) = web
        .tickets
        .issue(auth.account_id, auth.session_id, state.now())
        .ok_or_else(|| ApiError::unavailable(5))?;
    Ok(Json(json!({"ticket": ticket, "expires_at": expires_at})).into_response())
}

/// Whether `request` is `GET /v1/ws?ticket=…` (the browser's socket, which cannot carry a
/// `TDrive-Client` header). Only a route check: the ticket is verified by [`WsAuth`].
#[must_use]
pub fn is_ticket_upgrade<B>(request: &axum::http::Request<B>) -> bool {
    request.method() == axum::http::Method::GET
        && matches!(request.uri().path(), "/v1/ws" | "/ws")
        && request.uri().query().is_some_and(|q| q.split('&').any(|p| p.starts_with("ticket=")))
}

/// The `ticket` query parameter (raw: a valid ticket never needs percent-encoding).
fn ticket_param(parts: &Parts) -> Option<&str> {
    parts.uri.query()?.split('&').find_map(|p| p.strip_prefix("ticket="))
}

/// The session of a `GET /v1/ws` request: `Authorization: Bearer` (native apps, unchanged) or,
/// with the web client on, `?ticket=` from the app's origin.
#[derive(Debug, Clone, Copy)]
pub struct WsAuth(pub AuthSession);

impl FromRequestParts<AppState> for WsAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if parts.headers.contains_key(AUTHORIZATION) {
            return AuthSession::from_request_parts(parts, state).await.map(Self);
        }
        let (Some(web), Some(ticket)) = (state.web.as_ref(), ticket_param(parts)) else {
            return Err(ApiError::unauthorized());
        };
        let origin_ok = parts
            .headers
            .get(ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| o == web.origin);
        if !origin_ok {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "origin_not_allowed")
                .with_detail("WebSocket tickets are accepted only from the web app's origin"));
        }
        let session = web.tickets.redeem(ticket, state.now()).ok_or_else(ApiError::unauthorized)?;
        AuthSession::authenticate(parts, state, SessionLookup::Id(session)).await.map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_are_single_use_and_expire() {
        let t = Tickets::new(30);
        let (a, s) = ([1; 16], [2; 16]);
        let (ticket, exp) = t.issue(a, s, 1000).unwrap();
        assert!(ticket.starts_with("tdt1_") && ticket.len() == 48, "{ticket}");
        assert_eq!(exp, 1030);
        assert_eq!(t.redeem(&ticket, 1001), Some(s));
        assert_eq!(t.redeem(&ticket, 1001), None, "single use");
        let (ticket, _) = t.issue(a, s, 1000).unwrap();
        assert_eq!(t.redeem(&ticket, 1030), None, "expired at expires_at");
        assert_eq!(t.redeem("tdt1_short", 1000), None);
        assert_eq!(t.redeem("tds1_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 1000), None);
    }

    #[test]
    fn a_session_holds_few_tickets_and_deleted_accounts_none() {
        let t = Tickets::new(30);
        let (a, s) = ([1; 16], [2; 16]);
        let first = t.issue(a, s, 1000).unwrap().0;
        for i in 0..20 {
            let _ = t.issue(a, s, 1000 + i);
        }
        assert_eq!(t.len(), PER_SESSION);
        assert_eq!(t.redeem(&first, 1001), None, "the oldest were dropped");
        let _ = t.issue([3; 16], [4; 16], 1000);
        t.forget_account(&a);
        assert_eq!(t.len(), 1);
        t.prune(2000);
        assert!(t.is_empty());
    }
}
