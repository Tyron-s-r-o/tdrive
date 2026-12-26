// SPDX-License-Identifier: Apache-2.0
//! Web access: the web box reader key, the browser client's way to the box.
//!
//! The browser cannot speak SFTP, so the server keeps a per-account read-only key rooted at the
//! drive's storage root, exactly like the share reader (§11.4) but for the whole drive. A full
//! device sets it up: [`ApiClient::enable_web_reader`] (re-authentication) → install the key on
//! the box → write `<root_dir>/probe-<32 hex>` → [`ApiClient::verify_web_reader`] → delete the
//! probe. [`ApiClient::disable_web_reader`] destroys the server's key; the app also removes the
//! key line from the box (only that is final). Whether the server has a web app at all is
//! [`ApiClient::web_app_available`] (`/v1/meta` does not say).
//!
//! The server is not trusted: every field is validated; the key line is only ever an
//! `ssh-ed25519` line.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::{Auth, Call};
use crate::codec::b64;
use crate::transport::Method;
use crate::{
    ApiClient, ApiError, CancelToken, Password, ReauthTicket, ShareReaderDetail,
    ShareReaderVerification, Violation,
};

/// `POST /v1/web/reader/verify` waits for the server's SFTP connect timeout when the box is
/// unreachable.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(120);

/// Where the web reader reads (`POST /v1/web/reader`): the box account and the drive's storage
/// root relative to its login directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReaderTarget {
    /// Host name or address of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// The storage root relative to the login directory (no leading `/`), or empty for the login
    /// directory itself (a sub-account whose directory is the storage root).
    pub root_dir: String,
    /// The box's pinned host key, `SHA256:<base64>`.
    pub host_key_fingerprint: String,
}

/// The web reader's key for the box (append [`ssh_public_key`](Self::ssh_public_key) to the
/// account's `.ssh/authorized_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReaderKey {
    /// One `authorized_keys` line (`ssh-ed25519 … tdrive-web-reader <host> day-<n>`).
    pub ssh_public_key: String,
    /// Its fingerprint (`SHA256:…`).
    pub ssh_key_fingerprint: String,
}

/// The account's web reader (`GET /v1/web/reader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebReaderSettings {
    /// Host of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// The storage root relative to the login directory (empty: the login directory).
    pub root_dir: String,
    /// The reader's public key line (to remove it from the box when web access ends).
    pub ssh_public_key: String,
    /// When the current key was generated.
    pub created_at: i64,
    /// When verification last succeeded for the current key; the box proxy needs it.
    pub verified_at: Option<i64>,
}

// ----- wire -----

#[derive(Serialize)]
struct EnableBody<'a> {
    reauth_ticket: &'a str,
    host: &'a str,
    port: u16,
    username: &'a str,
    root_dir: &'a str,
    host_key_fingerprint: &'a str,
}

#[derive(Deserialize)]
struct KeyOut {
    ssh_public_key: String,
    ssh_key_fingerprint: String,
}

#[derive(Deserialize)]
struct ReaderOut {
    #[serde(default)]
    enabled: Option<bool>,
    host: String,
    port: i64,
    username: String,
    root_dir: String,
    ssh_public_key: String,
    #[serde(default)]
    created_at: i64,
    #[serde(default)]
    verified_at: Option<i64>,
}

#[derive(Serialize)]
struct VerifyBody<'a> {
    probe_name: &'a str,
    probe_sha256: String,
}

#[derive(Deserialize)]
struct VerifyOut {
    ok: bool,
    detail: String,
}

fn bad(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

/// Short printable text from the server.
fn text_field(field: &'static str, value: String, max: usize) -> Result<String, ApiError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(bad(field));
    }
    Ok(value)
}

/// The `root_dir` grammar (the share link protocol `shares_dir`): empty, or 1–16 components of
/// `[A-Za-z0-9._-]{1,64}`, neither `.` nor `..`, at most 255 bytes, no leading `/`.
#[must_use]
pub fn valid_root_dir(dir: &str) -> bool {
    dir.is_empty()
        || (dir.len() <= 255
            && !dir.starts_with('/')
            && dir.split('/').count() <= 16
            && dir.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && c.len() <= 64
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }))
}

fn check_target(t: &WebReaderTarget) -> Result<(), ApiError> {
    let ok =
        |s: &str, max: usize| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    if !ok(&t.host, 253)
        || t.port == 0
        || !ok(&t.username, 64)
        || !valid_root_dir(&t.root_dir)
        || !t.host_key_fingerprint.starts_with("SHA256:")
        || !ok(&t.host_key_fingerprint, 128)
    {
        return Err(ApiError::InvalidInput(
            "web reader host, port, user, storage folder or host key fingerprint",
        ));
    }
    Ok(())
}

fn parse_detail(text: &str) -> ShareReaderDetail {
    match text {
        "ok" => ShareReaderDetail::Ok,
        "unreachable" => ShareReaderDetail::Unreachable,
        "auth_failed" => ShareReaderDetail::AuthFailed,
        "not_found" => ShareReaderDetail::NotFound,
        "integrity_mismatch" => ShareReaderDetail::IntegrityMismatch,
        "remote_error" => ShareReaderDetail::RemoteError,
        other => ShareReaderDetail::Other(crate::ServerCode::sanitize(other)),
    }
}

fn reader_from_wire(out: ReaderOut) -> Result<Option<WebReaderSettings>, ApiError> {
    if out.enabled == Some(false) {
        return Ok(None);
    }
    if !valid_root_dir(&out.root_dir) {
        return Err(bad("root_dir"));
    }
    let ssh_public_key = text_field("ssh_public_key", out.ssh_public_key, 1024)?;
    if !ssh_public_key.starts_with("ssh-ed25519 ") {
        return Err(bad("ssh_public_key"));
    }
    Ok(Some(WebReaderSettings {
        host: text_field("host", out.host, 253)?,
        port: u16::try_from(out.port).ok().filter(|p| *p > 0).ok_or_else(|| bad("port"))?,
        username: text_field("username", out.username, 64)?,
        root_dir: out.root_dir,
        ssh_public_key,
        created_at: out.created_at,
        verified_at: out.verified_at,
    }))
}

impl ApiClient {
    /// Whether this server has the web app (`web_app.enabled`): `GET /v1/webauthn/credentials`,
    /// routed only then, answers (`404` otherwise). Has no side effect.
    ///
    /// # Errors
    ///
    /// Session and transport errors.
    pub async fn web_app_available(&self, cancel: &CancelToken) -> Result<bool, ApiError> {
        let call = Call::get("/webauthn/credentials", self.inner.config.limits.json_bytes);
        match self.call(&call, cancel).await {
            Ok(_) => Ok(true),
            Err(ApiError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `GET /v1/web/reader`: the account's web reader, `None` if it has none (or the server has
    /// no web app: every web route is `404` then; tell them apart with
    /// [`web_app_available`](Self::web_app_available)).
    ///
    /// # Errors
    ///
    /// Session and transport errors, [`ApiError::ProtocolViolation`].
    pub async fn web_reader(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<WebReaderSettings>, ApiError> {
        let call = Call::get("/web/reader", self.inner.config.limits.json_bytes);
        let out: ReaderOut = match self.call(&call, cancel).await {
            Ok(reply) => reply.json()?,
            Err(ApiError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        reader_from_wire(out)
    }

    /// Sets the web reader up (or replaces its key) after re-authenticating with `password`.
    /// Install the returned key on the box, write the probe, then
    /// [`verify_web_reader`](Self::verify_web_reader).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], [`ApiError::PasswordChanged`], plus those of
    /// [`enable_web_reader_with_ticket`](Self::enable_web_reader_with_ticket).
    pub async fn enable_web_reader(
        &self,
        password: &Password,
        target: &WebReaderTarget,
        cancel: &CancelToken,
    ) -> Result<WebReaderKey, ApiError> {
        check_target(target)?;
        let ticket = self.reauthenticate(password, cancel).await?;
        self.enable_web_reader_with_ticket(ticket, target, cancel).await
    }

    /// `POST /v1/web/reader` with a re-authentication ticket: a new Ed25519 key on the server
    /// (the previous one stops working), verification reset.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (nothing sent), [`ApiError::InvalidRequest`],
    /// [`ApiError::StorageHostNotAllowed`], [`ApiError::InvalidTicket`],
    /// [`ApiError::RateLimited`], [`ApiError::Forbidden`] (a view-only device),
    /// [`ApiError::NotFound`] (no web app on this server), session and transport errors.
    pub async fn enable_web_reader_with_ticket(
        &self,
        ticket: ReauthTicket,
        target: &WebReaderTarget,
        cancel: &CancelToken,
    ) -> Result<WebReaderKey, ApiError> {
        check_target(target)?;
        let body = EnableBody {
            reauth_ticket: &ticket.ticket.0,
            host: &target.host,
            port: target.port,
            username: &target.username,
            root_dir: &target.root_dir,
            host_key_fingerprint: &target.host_key_fingerprint,
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/web/reader", Auth::Session, &body, limit)?;
        let out: KeyOut = self.call(&call, cancel).await?.json()?;
        let ssh_public_key = text_field("ssh_public_key", out.ssh_public_key, 1024)?;
        if !ssh_public_key.starts_with("ssh-ed25519 ") {
            return Err(bad("ssh_public_key"));
        }
        Ok(WebReaderKey {
            ssh_public_key,
            ssh_key_fingerprint: text_field("ssh_key_fingerprint", out.ssh_key_fingerprint, 128)?,
        })
    }

    /// `POST /v1/web/reader/verify`: the server reads `<root_dir>/<probe_name>` with the web
    /// reader key and compares its SHA-256. A failure is an answer (`ok` false), not an error.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for a probe name other than `probe-<32 hex>`,
    /// [`ApiError::NotFound`] (no reader), [`ApiError::RateLimited`], session and transport
    /// errors.
    pub async fn verify_web_reader(
        &self,
        probe_name: &str,
        probe_sha256: &[u8; 32],
        cancel: &CancelToken,
    ) -> Result<ShareReaderVerification, ApiError> {
        let hex_ok = probe_name.len() == 38
            && probe_name.starts_with("probe-")
            && probe_name[6..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex_ok {
            return Err(ApiError::InvalidInput("probe name"));
        }
        let body = VerifyBody { probe_name, probe_sha256: b64(probe_sha256) };
        let limit = self.inner.config.limits.json_bytes;
        let mut call = Call::send(Method::Post, "/web/reader/verify", Auth::Session, &body, limit)?;
        call.timeout = Some(VERIFY_TIMEOUT.max(self.inner.config.request_timeout));
        let out: VerifyOut = self.call(&call, cancel).await?.json()?;
        if out.detail.len() > 64 {
            return Err(bad("detail"));
        }
        let detail = parse_detail(&out.detail);
        if out.ok != (detail == ShareReaderDetail::Ok) {
            return Err(bad("ok"));
        }
        Ok(ShareReaderVerification { ok: out.ok, detail })
    }

    /// `DELETE /v1/web/reader`: destroys the web reader key and stops the account's box streams.
    /// Also remove the key line from the box (only that is final). Idempotent.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (no web app on this server), session and transport errors.
    pub async fn disable_web_reader(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        let call = Call::empty(Method::Delete, "/web/reader", self.inner.config.limits.json_bytes)
            .retrying();
        self.call(&call, cancel).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(dir: &str) -> WebReaderTarget {
        WebReaderTarget {
            host: "u1.your-storagebox.de".into(),
            port: 23,
            username: "u1".into(),
            root_dir: dir.into(),
            host_key_fingerprint: "SHA256:abc".into(),
        }
    }

    #[test]
    fn root_dirs_follow_the_server_grammar() {
        for good in ["", "tdrive/0123abcd/v1", "a", "a.b-c_d/e"] {
            assert!(check_target(&target(good)).is_ok(), "{good}");
        }
        let deep = vec!["a"; 17].join("/");
        let long = "a".repeat(65);
        for bad in ["/abs", "a//b", "./a", "a/..", "a b", "~/x", "a/", deep.as_str(), long.as_str()]
        {
            assert!(check_target(&target(bad)).is_err(), "{bad}");
        }
        assert!(check_target(&WebReaderTarget { port: 0, ..target("") }).is_err());
        assert!(
            check_target(&WebReaderTarget { host_key_fingerprint: "MD5:x".into(), ..target("") })
                .is_err()
        );
    }

    fn wire(root_dir: &str, key: &str) -> ReaderOut {
        ReaderOut {
            enabled: Some(true),
            host: "u1.your-storagebox.de".into(),
            port: 23,
            username: "u1".into(),
            root_dir: root_dir.into(),
            ssh_public_key: key.into(),
            created_at: 1,
            verified_at: Some(2),
        }
    }

    #[test]
    fn reader_answers_are_validated() {
        let ok =
            reader_from_wire(wire("tdrive/x/v1", "ssh-ed25519 AAAA tdrive-web-reader a day-1"))
                .unwrap()
                .unwrap();
        assert_eq!(ok.root_dir, "tdrive/x/v1");
        assert_eq!(ok.verified_at, Some(2));
        assert!(reader_from_wire(wire("../x", "ssh-ed25519 AAAA")).is_err());
        assert!(reader_from_wire(wire("", "ssh-rsa AAAA")).is_err());
        assert!(reader_from_wire(wire("", "ssh-ed25519 AAAA\nssh-ed25519 BBBB")).is_err());
        assert!(reader_from_wire(ReaderOut { port: 70_000, ..wire("", "ssh-ed25519 A") }).is_err());
        assert!(
            reader_from_wire(ReaderOut { enabled: Some(false), ..wire("", "ssh-ed25519 A") })
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn verification_details_are_parsed_and_sanitised() {
        assert_eq!(parse_detail("ok"), ShareReaderDetail::Ok);
        assert_eq!(parse_detail("auth_failed"), ShareReaderDetail::AuthFailed);
        assert!(matches!(parse_detail("weird\u{7}"), ShareReaderDetail::Other(_)));
    }
}
