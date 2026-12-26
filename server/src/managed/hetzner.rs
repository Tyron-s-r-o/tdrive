// SPDX-License-Identifier: AGPL-3.0-or-later
//! A small client for the Hetzner API's Storage Box endpoints (`https://api.hetzner.com/v1`):
//! read the box, create / read / delete sub-accounts, reset a sub-account password, change its
//! access settings, and wait for the asynchronous actions those calls start.
//!
//! The token is read from a file and never logged; request bodies (which carry passwords) are
//! never logged either. Errors carry Hetzner's `error.code` and `error.message`.

use std::path::Path;
use std::time::Duration;

use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// A failed Hetzner call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The API answered with an error object (or a non-2xx status without one).
    #[error("Hetzner API {status}: {code}: {message}")]
    Api {
        /// HTTP status.
        status: u16,
        /// Hetzner's `error.code` (e.g. `not_found`, `invalid_input`, `rate_limit_exceeded`).
        code: String,
        /// Hetzner's `error.message`.
        message: String,
    },
    /// An action finished with status `error`.
    #[error("Hetzner action failed: {code}: {message}")]
    Action {
        /// The action's `error.code`.
        code: String,
        /// The action's `error.message`.
        message: String,
    },
    /// The API could not be reached or the response did not parse.
    #[error("Hetzner API unreachable ({0})")]
    Transport(&'static str),
    /// An action did not finish in time.
    #[error("Hetzner action timed out")]
    Timeout,
}

impl Error {
    /// Stable code for metrics and logs.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::Api { code, .. } | Self::Action { code, .. } => code.clone(),
            Self::Transport(_) => "unreachable".to_owned(),
            Self::Timeout => "action_timeout".to_owned(),
        }
    }

    /// Whether the API said the resource does not exist.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Api { status: 404, .. })
            || matches!(self, Self::Api { code, .. } if code == "not_found")
    }

    /// A one-line description for `last_error` (bounded, no secrets: Hetzner's messages name
    /// fields, not values).
    #[must_use]
    pub fn summary(&self) -> String {
        let mut s = self.to_string();
        if s.len() > 300 {
            let mut cut = 300;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            s.truncate(cut);
        }
        s
    }
}

/// An asynchronous action (`{"action": {...}}`).
#[derive(Debug, Clone, Deserialize)]
pub struct Action {
    /// Action id.
    pub id: u64,
    /// `running`, `success` or `error`.
    pub status: String,
    /// Set when `status = error`.
    #[serde(default)]
    pub error: Option<ErrorBody>,
}

/// Hetzner's error object.
#[derive(Debug, Clone, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable code.
    #[serde(default)]
    pub code: String,
    /// Human-readable message.
    #[serde(default)]
    pub message: String,
}

/// What the overview needs from `GET /storage_boxes/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxInfo {
    /// SSH/SFTP host of the main account.
    pub server: Option<String>,
    /// Size of the box (`storage_box_type.size`).
    pub capacity_bytes: Option<u64>,
    /// Used space incl. snapshots (`stats.size`).
    pub used_bytes: Option<u64>,
}

/// A sub-account (`GET /storage_boxes/{id}/subaccounts/{subaccount_id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subaccount {
    /// Login name, e.g. `u123456-sub3`.
    pub username: String,
    /// SSH host of the sub-account.
    pub server: String,
}

/// A sub-account as the list (`GET /storage_boxes/{id}/subaccounts`) and the single read
/// describe it: what the admin needs to adopt one that exists already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubaccountInfo {
    /// Hetzner's id.
    pub id: u64,
    /// Login name, e.g. `u123456-sub3`.
    pub username: String,
    /// SSH host of the sub-account.
    pub server: String,
    /// Its home, relative to the box root.
    pub home_directory: String,
    /// Free text set in the Hetzner console.
    pub description: String,
    /// `access_settings.readonly`.
    pub readonly: bool,
}

impl SubaccountInfo {
    fn parse(s: &Value) -> Option<Self> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let info = Self {
            id: s["id"].as_u64()?,
            username: text(&s["username"]),
            server: text(&s["server"]),
            home_directory: text(&s["home_directory"]),
            description: text(&s["description"]),
            readonly: s["access_settings"]["readonly"].as_bool().unwrap_or(false),
        };
        (!info.username.is_empty() && !info.server.is_empty()).then_some(info)
    }
}

/// The client.
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: Zeroizing<String>,
    /// First pause between action polls (doubles up to 5 s).
    poll_initial: Duration,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("hetzner::Client").field("base", &self.base).finish_non_exhaustive()
    }
}

impl Client {
    /// A client for `base` with the token in `token_file` (mode 0600).
    ///
    /// # Errors
    ///
    /// Unreadable or empty token file; HTTP client errors.
    pub fn new(base: &str, token_file: &Path, poll_initial: Duration) -> anyhow::Result<Self> {
        crate::secrets::warn_if_shared(token_file);
        let token = Zeroizing::new(
            std::fs::read_to_string(token_file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", token_file.display()))?
                .trim()
                .to_owned(),
        );
        if token.is_empty() || token.contains(char::is_whitespace) {
            anyhow::bail!("{} does not hold a Hetzner API token", token_file.display());
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("tdrive-server/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { http, base: base.trim_end_matches('/').to_owned(), token, poll_initial })
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, Error> {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.token.as_str());
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.map_err(|e| {
            Error::Transport(if e.is_timeout() { "timeout" } else { "request failed" })
        })?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.map_err(|_| Error::Transport("response body"))?;
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        if (200..300).contains(&status) {
            return Ok(value);
        }
        let err: Option<ErrorBody> =
            value.get("error").and_then(|e| serde_json::from_value(e.clone()).ok());
        Err(match err {
            Some(e) => Error::Api { status, code: e.code, message: e.message },
            None => Error::Api { status, code: format!("http_{status}"), message: String::new() },
        })
    }

    fn action(value: &Value) -> Result<Action, Error> {
        value
            .get("action")
            .and_then(|a| serde_json::from_value(a.clone()).ok())
            .ok_or(Error::Transport("no action in the response"))
    }

    /// Polls `action` until it succeeds, fails or `limit` passes.
    ///
    /// # Errors
    ///
    /// [`Error::Action`], [`Error::Timeout`] or a failed poll.
    pub async fn wait(&self, mut action: Action, limit: Duration) -> Result<(), Error> {
        let deadline = tokio::time::Instant::now() + limit;
        let mut pause = self.poll_initial;
        loop {
            match action.status.as_str() {
                "success" => return Ok(()),
                "error" => {
                    let e = action.error.unwrap_or(ErrorBody {
                        code: "action_failed".into(),
                        message: String::new(),
                    });
                    return Err(Error::Action { code: e.code, message: e.message });
                }
                _ => {}
            }
            if tokio::time::Instant::now() + pause > deadline {
                return Err(Error::Timeout);
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(5));
            let v = self
                .call(Method::GET, &format!("/storage_boxes/actions/{}", action.id), None)
                .await?;
            action = Self::action(&v)?;
        }
    }

    /// `GET /storage_boxes/{id}`.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn storage_box(&self, id: u64) -> Result<BoxInfo, Error> {
        let v = self.call(Method::GET, &format!("/storage_boxes/{id}"), None).await?;
        let b = &v["storage_box"];
        Ok(BoxInfo {
            server: b["server"].as_str().map(str::to_owned),
            capacity_bytes: b["storage_box_type"]["size"].as_u64(),
            used_bytes: b["stats"]["size"].as_u64(),
        })
    }

    /// `POST /storage_boxes/{id}/subaccounts`: SSH on and reachable from outside, Samba and
    /// `WebDAV` off, writable. Returns the sub-account id and the action to wait for.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn create_subaccount(
        &self,
        box_id: u64,
        password: &str,
        home_directory: &str,
        description: &str,
    ) -> Result<(u64, Action), Error> {
        let body = json!({
            "password": password,
            "home_directory": home_directory,
            "access_settings": {
                "samba_enabled": false,
                "ssh_enabled": true,
                "webdav_enabled": false,
                "reachable_externally": true,
                "readonly": false,
            },
            "description": description,
        });
        let v = self
            .call(Method::POST, &format!("/storage_boxes/{box_id}/subaccounts"), Some(body))
            .await?;
        let id = v["subaccount"]["id"].as_u64().ok_or(Error::Transport("no subaccount id"))?;
        Ok((id, Self::action(&v)?))
    }

    /// `GET /storage_boxes/{id}/subaccounts/{subaccount_id}`.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn subaccount(&self, box_id: u64, sub: u64) -> Result<Subaccount, Error> {
        let v = self
            .call(Method::GET, &format!("/storage_boxes/{box_id}/subaccounts/{sub}"), None)
            .await?;
        let s = &v["subaccount"];
        match (s["username"].as_str(), s["server"].as_str()) {
            (Some(u), Some(h)) if !u.is_empty() && !h.is_empty() => {
                Ok(Subaccount { username: u.to_owned(), server: h.to_owned() })
            }
            _ => Err(Error::Transport("sub-account without username or server")),
        }
    }

    /// `GET /storage_boxes/{id}/subaccounts`, following `meta.pagination.next_page` when the
    /// API pages (at most 20 pages). Entries without a username or server are skipped.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn list_subaccounts(&self, box_id: u64) -> Result<Vec<SubaccountInfo>, Error> {
        let mut out = Vec::new();
        let mut page: Option<u64> = None;
        for _ in 0..20 {
            let path = match page {
                Some(p) => format!("/storage_boxes/{box_id}/subaccounts?page={p}"),
                None => format!("/storage_boxes/{box_id}/subaccounts"),
            };
            let v = self.call(Method::GET, &path, None).await?;
            let list = v["subaccounts"]
                .as_array()
                .ok_or(Error::Transport("no subaccounts in the list"))?;
            out.extend(list.iter().filter_map(SubaccountInfo::parse));
            match v["meta"]["pagination"]["next_page"].as_u64() {
                Some(next) if Some(next) != page => page = Some(next),
                _ => break,
            }
        }
        Ok(out)
    }

    /// `GET /storage_boxes/{id}/subaccounts/{subaccount_id}` with everything adoption needs.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn subaccount_info(&self, box_id: u64, sub: u64) -> Result<SubaccountInfo, Error> {
        let v = self
            .call(Method::GET, &format!("/storage_boxes/{box_id}/subaccounts/{sub}"), None)
            .await?;
        SubaccountInfo::parse(&v["subaccount"])
            .ok_or(Error::Transport("sub-account without id, username or server"))
    }

    /// `DELETE /storage_boxes/{id}/subaccounts/{subaccount_id}`.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn delete_subaccount(&self, box_id: u64, sub: u64) -> Result<Action, Error> {
        let v = self
            .call(Method::DELETE, &format!("/storage_boxes/{box_id}/subaccounts/{sub}"), None)
            .await?;
        Self::action(&v)
    }

    /// `POST …/subaccounts/{subaccount_id}/actions/reset_subaccount_password`.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn reset_password(
        &self,
        box_id: u64,
        sub: u64,
        password: &str,
    ) -> Result<Action, Error> {
        let v = self
            .call(
                Method::POST,
                &format!(
                    "/storage_boxes/{box_id}/subaccounts/{sub}/actions/reset_subaccount_password"
                ),
                Some(json!({ "password": password })),
            )
            .await?;
        Self::action(&v)
    }

    /// `POST …/subaccounts/{subaccount_id}/actions/update_access_settings` with the settings
    /// of a managed slot and `readonly`.
    ///
    /// # Errors
    ///
    /// [`Error`].
    pub async fn set_readonly(
        &self,
        box_id: u64,
        sub: u64,
        readonly: bool,
    ) -> Result<Action, Error> {
        let v = self
            .call(
                Method::POST,
                &format!(
                    "/storage_boxes/{box_id}/subaccounts/{sub}/actions/update_access_settings"
                ),
                Some(json!({
                    "samba_enabled": false,
                    "ssh_enabled": true,
                    "webdav_enabled": false,
                    "reachable_externally": true,
                    "readonly": readonly,
                })),
            )
            .await?;
        Self::action(&v)
    }
}
