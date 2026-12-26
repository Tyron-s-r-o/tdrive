// SPDX-License-Identifier: Apache-2.0
//! Managed storage: storage on
//! the server operator's box, handed out with an invite code.
//!
//! - `POST /v1/managed-storage/claim` binds the invite's slot to the account and returns the
//!   sub-account's SSH credentials, the password included (again, while the server still keeps
//!   it). The app installs its own key with that password exactly as with a box of its own.
//! - `POST /v1/managed-storage/claim/complete` tells the server the app is connected; the server
//!   deletes the password.
//! - `GET /v1/managed-storage`: quota, measured usage and limits of the account's slot.
//!
//! Whether a server offers managed storage at all is [`ServerMeta::managed_storage`](crate::ServerMeta::managed_storage).

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::client::Call;
use crate::transport::Method;
use crate::{ApiClient, ApiError, CancelToken, Violation};

/// Longest invite code accepted as input (the canonical form is 18 characters; spaces and
/// dashes are ignored by the server).
const CODE_MAX: usize = 64;

/// What `claim` returns: the slot's SSH account. `Debug` never shows the password.
#[derive(Clone, PartialEq, Eq)]
pub struct ManagedClaim {
    /// The slot (UUID).
    pub slot_id: String,
    /// SSH host of the sub-account.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user name.
    pub username: String,
    /// The sub-account's password, for installing this device's key once.
    pub password: Zeroizing<String>,
    /// The host key the server pinned when it provisioned the slot (`SHA256:…`).
    pub host_key_fingerprint: String,
    /// The sub-account's home relative to the login directory (`.` on a Storage Box; an absolute
    /// path on test servers).
    pub home: String,
    /// The quota in bytes.
    pub quota_bytes: u64,
}

impl fmt::Debug for ManagedClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedClaim")
            .field("slot_id", &self.slot_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("host_key_fingerprint", &self.host_key_fingerprint)
            .field("home", &self.home)
            .field("quota_bytes", &self.quota_bytes)
            .finish()
    }
}

/// What `GET /v1/managed-storage` says about the account's slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedStatus {
    /// The slot (UUID).
    pub slot_id: String,
    /// The quota in bytes.
    pub quota_bytes: u64,
    /// The last measured usage of the whole slot, if it was measured.
    pub used_bytes: Option<u64>,
    /// When it was measured (RFC 3339, UTC).
    pub measured_at: Option<String>,
    /// Usage reached the quota (soft limit): the app says the storage is full.
    pub over_quota: bool,
    /// Usage passed the hard limit: the sub-account is read-only, writes fail.
    pub readonly: bool,
}

#[derive(Serialize)]
struct ClaimBody<'a> {
    code: &'a str,
}

#[derive(Deserialize)]
struct ClaimOut {
    slot_id: String,
    host: String,
    port: i64,
    username: String,
    password: Zeroizing<String>,
    host_key_fingerprint: String,
    home: String,
    quota_bytes: i64,
}

#[derive(Deserialize)]
struct StatusOut {
    slot_id: String,
    quota_bytes: i64,
    #[serde(default)]
    used_bytes: Option<i64>,
    #[serde(default)]
    measured_at: Option<String>,
    #[serde(default)]
    over_quota: bool,
    #[serde(default)]
    readonly: bool,
}

fn bad(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

fn text(field: &'static str, value: String, max: usize) -> Result<String, ApiError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(bad(field));
    }
    Ok(value)
}

fn bytes(field: &'static str, value: i64) -> Result<u64, ApiError> {
    u64::try_from(value).map_err(|_| bad(field))
}

fn claim_from_wire(out: ClaimOut) -> Result<ManagedClaim, ApiError> {
    let host = text("host", out.host, 253)?;
    if host.chars().any(char::is_whitespace) {
        return Err(bad("host"));
    }
    let fingerprint = text("host_key_fingerprint", out.host_key_fingerprint, 128)?;
    if !fingerprint.starts_with("SHA256:") {
        return Err(bad("host_key_fingerprint"));
    }
    if out.password.is_empty() || out.password.len() > 1024 {
        return Err(bad("password"));
    }
    Ok(ManagedClaim {
        slot_id: text("slot_id", out.slot_id, 64)?,
        host,
        port: u16::try_from(out.port).ok().filter(|p| *p > 0).ok_or_else(|| bad("port"))?,
        username: text("username", out.username, 64)?,
        password: out.password,
        host_key_fingerprint: fingerprint,
        home: text("home", out.home, 1024)?,
        quota_bytes: bytes("quota_bytes", out.quota_bytes)?,
    })
}

fn status_from_wire(out: StatusOut) -> Result<ManagedStatus, ApiError> {
    Ok(ManagedStatus {
        slot_id: text("slot_id", out.slot_id, 64)?,
        quota_bytes: bytes("quota_bytes", out.quota_bytes)?,
        used_bytes: out.used_bytes.map(|u| bytes("used_bytes", u)).transpose()?,
        measured_at: out.measured_at.map(|t| text("measured_at", t, 64)).transpose()?,
        over_quota: out.over_quota,
        readonly: out.readonly,
    })
}

impl ApiClient {
    /// `POST /v1/managed-storage/claim`: binds the slot of `code` to the account and returns its
    /// SSH account. Calling it again for the same account returns the same answer until
    /// [`complete_managed_claim`](Self::complete_managed_claim) (or the server's retention time)
    /// removed the password.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for an empty or overlong code (nothing sent),
    /// [`ApiError::InviteInvalid`] (unknown, expired or someone else's),
    /// [`ApiError::InvalidRequest`] (not an invite code), [`ApiError::AlreadyManaged`],
    /// [`ApiError::PasswordGone`], [`ApiError::ManagedStorageDisabled`],
    /// [`ApiError::RateLimited`], session and transport errors.
    pub async fn claim_managed_storage(
        &self,
        code: &str,
        cancel: &CancelToken,
    ) -> Result<ManagedClaim, ApiError> {
        let code = code.trim();
        if code.is_empty() || code.len() > CODE_MAX || code.chars().any(char::is_control) {
            return Err(ApiError::InvalidInput("invite code"));
        }
        let call = Call::send(
            Method::Post,
            "/managed-storage/claim",
            crate::client::Auth::Session,
            &ClaimBody { code },
            self.inner.config.limits.json_bytes,
        )?
        // Idempotent for this account (the server returns the same slot).
        .retrying();
        let out: ClaimOut = self.call(&call, cancel).await?.json()?;
        claim_from_wire(out)
    }

    /// `POST /v1/managed-storage/claim/complete`: the app is connected; the server deletes the
    /// slot's password.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotManaged`], [`ApiError::ManagedStorageDisabled`], session and transport
    /// errors.
    pub async fn complete_managed_claim(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Post,
            "/managed-storage/claim/complete",
            self.inner.config.limits.json_bytes,
        )
        .retrying();
        self.call(&call, cancel).await?;
        Ok(())
    }

    /// `GET /v1/managed-storage`: the account's slot, or `None` when the account has none
    /// (`404 not_managed`, and `404 not_found` from servers that predate managed storage).
    ///
    /// # Errors
    ///
    /// [`ApiError::ManagedStorageDisabled`] (the server offers no managed storage), session and
    /// transport errors, [`ApiError::ProtocolViolation`] for a malformed answer.
    pub async fn managed_storage(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<ManagedStatus>, ApiError> {
        let call = Call::get("/managed-storage", self.inner.config.limits.json_bytes);
        let out: StatusOut = match self.call(&call, cancel).await {
            Ok(reply) => reply.json()?,
            Err(ApiError::NotManaged | ApiError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        status_from_wire(out).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim_json(password: &str, fingerprint: &str, port: i64) -> String {
        format!(
            r#"{{"slot_id":"8b7e2a52-0d7b-4c8e-9f55-1c3c2b6c9a10","host":"u1-sub3.your-storagebox.de",
               "port":{port},"username":"u1-sub3","password":"{password}",
               "host_key_fingerprint":"{fingerprint}","home":".","quota_bytes":107374182400}}"#
        )
    }

    #[test]
    fn claim_answers_parse_and_are_checked() {
        let out: ClaimOut =
            serde_json::from_str(&claim_json("s3cret-pw", "SHA256:abcDEF", 23)).unwrap();
        let c = claim_from_wire(out).unwrap();
        assert_eq!(c.host, "u1-sub3.your-storagebox.de");
        assert_eq!((c.port, c.username.as_str(), c.home.as_str()), (23, "u1-sub3", "."));
        assert_eq!(c.password.as_str(), "s3cret-pw");
        assert_eq!(c.quota_bytes, 100 << 30);
        let debug = format!("{c:?}");
        assert!(!debug.contains("s3cret") && debug.contains("<redacted>"), "{debug}");

        for (pw, fp, port, field) in [
            ("", "SHA256:x", 23, "password"),
            ("pw", "MD5:aa", 23, "host_key_fingerprint"),
            ("pw", "SHA256:x", 0, "port"),
            ("pw", "SHA256:x", 70_000, "port"),
        ] {
            let out: ClaimOut = serde_json::from_str(&claim_json(pw, fp, port)).unwrap();
            assert_eq!(claim_from_wire(out).unwrap_err(), bad(field), "{field}");
        }
        // A field missing: the body is malformed.
        assert!(serde_json::from_str::<ClaimOut>(r#"{"slot_id":"x","host":"h"}"#).is_err());
    }

    #[test]
    fn status_answers_parse_with_and_without_a_measurement() {
        let out: StatusOut = serde_json::from_str(
            r#"{"slot_id":"s","quota_bytes":2147483648,"used_bytes":null,"measured_at":null,
                "over_quota":false,"readonly":false}"#,
        )
        .unwrap();
        let s = status_from_wire(out).unwrap();
        assert_eq!(
            (s.quota_bytes, s.used_bytes, s.over_quota, s.readonly),
            (2 << 30, None, false, false)
        );
        let out: StatusOut = serde_json::from_str(
            r#"{"slot_id":"s","quota_bytes":1073741824,"used_bytes":1181116006,
                "measured_at":"2026-12-18T10:00:00Z","over_quota":true,"readonly":true}"#,
        )
        .unwrap();
        let s = status_from_wire(out).unwrap();
        assert_eq!(s.used_bytes, Some(1_181_116_006));
        assert_eq!(s.measured_at.as_deref(), Some("2026-12-18T10:00:00Z"));
        assert!(s.over_quota && s.readonly);
        let out: StatusOut = serde_json::from_str(r#"{"slot_id":"s","quota_bytes":-1}"#).unwrap();
        assert_eq!(status_from_wire(out).unwrap_err(), bad("quota_bytes"));
    }
}
