// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device roles and the viewer allow-list (2.6.1).
//!
//! A `viewer` device (a paired TV, or a sign-in that asked for less) may use only the routes in
//! [`VIEWER_ROUTES`] and, for its own device, [`VIEWER_OWN_DEVICE_ROUTES`]. Every other route
//! that takes a device session answers `403 view_only_device`, including routes added later until
//! they are listed here (default deny). The check is one rule in the [`super::AuthSession`]
//! extractor, keyed on the method and the matched route template, so no handler has to remember
//! it. Routes that take no device session (unauthenticated, `tdu1_`, `tdr1_`, the pairing routes
//! authenticated by `TDrive-Pairing-Token`) never reach it.
//!
//! Adding a route to the lists is a security decision: it widens what a stolen TV session can do.

use axum::http::{Method, StatusCode};

use crate::crypto::parse_uuid;
use crate::error::ApiError;

/// `devices.role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceRole {
    /// A normal device; may use every route.
    #[default]
    Full,
    /// Limited to [`VIEWER_ROUTES`] and its own device.
    Viewer,
}

impl DeviceRole {
    /// The stored and wire form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Viewer => "viewer",
        }
    }

    /// Parses the stored and wire form (exact, lower case).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "full" => Some(Self::Full),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }
}

/// Routes a viewer session may use: `(method, matched route template)`, as `axum` reports it in
/// `MatchedPath` (with the `/v1` prefix). `HEAD` is not listed, so it is refused.
pub const VIEWER_ROUTES: &[(&str, &str)] = &[
    // sign-out of itself
    ("POST", "/v1/auth/logout"),
    // reads
    ("GET", "/v1/session"),
    ("GET", "/v1/account"),
    ("GET", "/v1/account/key-bundle"),
    ("GET", "/v1/storage-connection"),
    ("GET", "/v1/devices"),
    ("GET", "/v1/ops"),
    ("GET", "/v1/ops/head"),
    ("GET", "/v1/snapshots/latest"),
    ("GET", "/v1/gateway"),
    ("GET", "/v1/gateway/uploads"),
    ("GET", "/v1/managed-storage"),
    ("GET", "/v1/shares"),
    ("GET", "/v1/shares/reader"),
    // its own device's push tokens (the route only ever names `current`)
    ("PUT", "/v1/devices/current/push-tokens/{kind}"),
    ("DELETE", "/v1/devices/current/push-tokens/{kind}"),
    // real-time
    ("GET", "/v1/ws"),
    // the web client: a browser is a `web` viewer device
    ("POST", "/v1/ws/ticket"),
    ("DELETE", "/v1/session"),
    ("GET", "/v1/box/o/{class}/{name}"),
    ("GET", "/v1/web/reader"),
    ("POST", "/v1/webauthn/register/begin"),
    ("POST", "/v1/webauthn/register/finish"),
    ("GET", "/v1/webauthn/credentials"),
];

/// Routes a viewer may use only when `{device_id}` is `current` or its own id.
pub const VIEWER_OWN_DEVICE_ROUTES: &[(&str, &str)] =
    &[("PATCH", "/v1/devices/{device_id}"), ("DELETE", "/v1/devices/{device_id}")];

/// Whether a viewer session may use `method` on `route` (the matched template; `None` when no
/// route matched). `device_param` is the `{device_id}` path parameter, if the route has one;
/// `own_device` the session's device.
#[must_use]
pub fn viewer_may(
    method: &Method,
    route: Option<&str>,
    device_param: Option<&str>,
    own_device: &[u8; 16],
) -> bool {
    let Some(route) = route else { return false };
    let listed =
        |list: &[(&str, &str)]| list.iter().any(|(m, r)| *m == method.as_str() && *r == route);
    if listed(VIEWER_ROUTES) {
        return true;
    }
    if listed(VIEWER_OWN_DEVICE_ROUTES) {
        // Parsed exactly as the handler parses it, so the guard and the handler agree on which
        // device is meant.
        return match device_param {
            Some("current") => true,
            Some(text) => parse_uuid(text).is_some_and(|id| id == *own_device),
            None => false,
        };
    }
    false
}

/// `403 view_only_device`.
#[must_use]
pub fn view_only_device() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "view_only_device")
        .with_detail("this device is view-only and may not do this")
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: [u8; 16] = [0x11; 16];
    const OWN_TEXT: &str = "11111111-1111-1111-1111-111111111111";

    fn may(method: &Method, route: &str) -> bool {
        viewer_may(method, Some(route), None, &OWN)
    }

    #[test]
    fn roles_parse_exactly() {
        for role in [DeviceRole::Full, DeviceRole::Viewer] {
            assert_eq!(DeviceRole::parse(role.as_str()), Some(role));
        }
        for bad in ["", "Full", "VIEWER", "admin", " viewer", "viewer "] {
            assert_eq!(DeviceRole::parse(bad), None, "{bad:?}");
        }
        assert_eq!(DeviceRole::default(), DeviceRole::Full);
    }

    #[test]
    fn allow_list_matches_the_spec_table() {
        // the device roles, row by row.
        assert!(may(&Method::POST, "/v1/auth/logout"));
        for read in [
            "/v1/session",
            "/v1/account",
            "/v1/account/key-bundle",
            "/v1/storage-connection",
            "/v1/devices",
            "/v1/ops",
            "/v1/ops/head",
            "/v1/snapshots/latest",
            "/v1/gateway",
            "/v1/gateway/uploads",
            "/v1/managed-storage",
            "/v1/shares",
            "/v1/shares/reader",
            "/v1/ws",
        ] {
            assert!(may(&Method::GET, read), "{read}");
            assert!(!may(&Method::HEAD, read), "HEAD {read} is not listed");
        }
        let push = "/v1/devices/current/push-tokens/{kind}";
        assert!(may(&Method::PUT, push) && may(&Method::DELETE, push));
        // the web client
        for (method, route) in [
            (Method::POST, "/v1/ws/ticket"),
            (Method::DELETE, "/v1/session"),
            (Method::GET, "/v1/box/o/{class}/{name}"),
            (Method::GET, "/v1/web/reader"),
            (Method::POST, "/v1/webauthn/register/begin"),
            (Method::POST, "/v1/webauthn/register/finish"),
            (Method::GET, "/v1/webauthn/credentials"),
        ] {
            assert!(may(&method, route), "{method} {route}");
        }
        assert_eq!(VIEWER_ROUTES.len(), 24, "a new entry widens what a stolen TV can do");
        assert_eq!(VIEWER_OWN_DEVICE_ROUTES.len(), 2);
    }

    #[test]
    fn everything_else_is_refused() {
        // the device roles, plus the pairing routes and routes that
        // do not exist yet: default deny.
        for (method, route) in [
            (Method::POST, "/v1/auth/reauth/start"),
            (Method::POST, "/v1/auth/reauth/finish"),
            (Method::POST, "/v1/auth/logout/others"),
            (Method::POST, "/v1/auth/logout/all"),
            (Method::DELETE, "/v1/account"),
            (Method::GET, "/v1/account/export"),
            (Method::POST, "/v1/account/password/register"),
            (Method::POST, "/v1/account/password/complete"),
            (Method::PUT, "/v1/account/recovery"),
            (Method::PUT, "/v1/storage-connection"),
            (Method::POST, "/v1/ops"),
            (Method::POST, "/v1/snapshots"),
            (Method::DELETE, "/v1/gateway"),
            (Method::POST, "/v1/gateway/enable"),
            (Method::POST, "/v1/gateway/verify"),
            (Method::POST, "/v1/gateway/upload-tokens"),
            (Method::DELETE, "/v1/gateway/uploads/{upload_id}"),
            (Method::POST, "/v1/managed-storage/claim"),
            (Method::POST, "/v1/managed-storage/claim/complete"),
            (Method::POST, "/v1/shares/reader"),
            (Method::DELETE, "/v1/shares/reader"),
            (Method::POST, "/v1/shares/reader/verify"),
            (Method::POST, "/v1/shares"),
            (Method::PATCH, "/v1/shares/{share_id}"),
            (Method::DELETE, "/v1/shares/{share_id}"),
            (Method::POST, "/v1/pairing/links/{link_id}/hello"),
            (Method::POST, "/v1/pairing/links/{link_id}/approve"),
            (Method::DELETE, "/v1/pairing/links/{link_id}"),
            (Method::GET, "/v1/some/future/route"),
            (Method::POST, "/v1/session"),
            (Method::OPTIONS, "/v1/devices"),
            // the web client: managing web access and passkeys needs a full device
            (Method::POST, "/v1/web/reader"),
            (Method::DELETE, "/v1/web/reader"),
            (Method::POST, "/v1/web/reader/verify"),
            (Method::DELETE, "/v1/webauthn/credentials/{credential_id}"),
            (Method::HEAD, "/v1/box/o/{class}/{name}"),
        ] {
            assert!(!may(&method, route), "{method} {route}");
        }
        assert!(!viewer_may(&Method::GET, None, None, &OWN), "no matched route");
    }

    #[test]
    fn own_device_only() {
        let route = Some("/v1/devices/{device_id}");
        for method in [Method::PATCH, Method::DELETE] {
            assert!(viewer_may(&method, route, Some("current"), &OWN));
            assert!(viewer_may(&method, route, Some(OWN_TEXT), &OWN));
            assert!(viewer_may(&method, route, Some(&OWN_TEXT.to_uppercase()), &OWN));
            for other in [
                "22222222-2222-2222-2222-222222222222",
                "Current",
                "not-a-uuid",
                "11111111111111111111111111111111",
                "",
            ] {
                assert!(!viewer_may(&method, route, Some(other), &OWN), "{method} {other:?}");
            }
            assert!(!viewer_may(&method, route, None, &OWN));
        }
        assert!(!viewer_may(&Method::GET, route, Some("current"), &OWN));
        assert!(!viewer_may(&Method::PUT, route, Some("current"), &OWN));
    }
}
