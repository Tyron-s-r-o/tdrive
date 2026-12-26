// SPDX-License-Identifier: AGPL-3.0-or-later
//! APNs client: token-based authentication with an ES256 provider token,
//! HTTP/2, `POST /3/device/<token>`.
//!
//! Facts used (verified against Apple's documentation on 2026-12-08; this
//! unattended run had no network access to re-read them):
//!
//! - background pushes: `apns-push-type: background`, `apns-priority: 5` (10 is an error for
//!   background pushes), `apns-topic` = the app's bundle id, `aps` holds only
//!   `content-available: 1`; custom keys go outside `aps`; Apple advises two or three per hour;
//! - File Provider pushes: `apns-push-type: fileprovider`, topic `<bundle id>.pushkit.fileprovider`,
//!   payload `container-identifier` + `domain`;
//! - the provider token is a JWT (ES256, header `kid`, claims `iss` = team id, `iat`), refreshed
//!   no more often than every 20 and no less often than every 60 minutes;
//! - a token is dead on `410` (`Unregistered`, `ExpiredToken`; compare the `timestamp` with the
//!   registration time) and on `400` `BadDeviceToken` / `DeviceTokenNotForTopic`; back off on
//!   `429` and `5xx`; payloads are at most 4096 bytes.

use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::json;

use super::{Outcome, PushKind};
use crate::config::PushConfig;

/// A provider token is reused for this long (Apple: refresh between 20 and 60 minutes).
const TOKEN_REUSE_SECS: i64 = 40 * 60;
/// A forced refresh (after `ExpiredProviderToken`) is allowed only once the token is this old.
const TOKEN_MIN_AGE_SECS: i64 = 20 * 60;
/// Largest payload APNs accepts.
pub const MAX_PAYLOAD: usize = 4096;

/// The APNs provider key and the token signed with it.
pub struct ProviderKey {
    team_id: String,
    key_id: String,
    key: EcdsaKeyPair,
    rng: SystemRandom,
    cached: Mutex<Option<(String, i64)>>,
}

impl fmt::Debug for ProviderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderKey").field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

impl ProviderKey {
    /// Parses a `.p8` APNs auth key (PKCS#8 PEM, P-256).
    ///
    /// # Errors
    ///
    /// If the PEM or the key does not parse.
    pub fn from_pem(team_id: &str, key_id: &str, pem: &str) -> anyhow::Result<Self> {
        let body: String = pem
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        let der = zeroize::Zeroizing::new(
            STANDARD
                .decode(body.as_bytes())
                .map_err(|_| anyhow::anyhow!("APNs key: not a PEM file"))?,
        );
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|_| anyhow::anyhow!("APNs key: not a PKCS#8 P-256 key"))?;
        Ok(Self {
            team_id: team_id.to_owned(),
            key_id: key_id.to_owned(),
            key,
            rng: SystemRandom::new(),
            cached: Mutex::new(None),
        })
    }

    /// Loads the key file named in `[push]`.
    ///
    /// # Errors
    ///
    /// Missing settings, unreadable file, bad key.
    pub fn from_config(config: &PushConfig) -> anyhow::Result<Self> {
        let (Some(team), Some(kid), Some(path)) =
            (&config.apns_team_id, &config.apns_key_id, &config.apns_key_file)
        else {
            anyhow::bail!(
                "push.apns_team_id, push.apns_key_id and push.apns_key_file are required"
            );
        };
        let pem = zeroize::Zeroizing::new({
            crate::secrets::warn_if_shared(path);
            std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?
        });
        Self::from_pem(team, kid, &pem)
    }

    /// The bearer token for `now`, reused for up to 40 minutes; `force` renews one that is at
    /// least 20 minutes old.
    fn bearer(&self, now: i64, force: bool) -> Option<String> {
        let mut cached = self.cached.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((token, iat)) = cached.as_ref() {
            let age = now - iat;
            if age < TOKEN_REUSE_SECS && !(force && age >= TOKEN_MIN_AGE_SECS) {
                return Some(token.clone());
            }
        }
        let header =
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": self.key_id}).to_string());
        let claims = URL_SAFE_NO_PAD.encode(json!({"iss": self.team_id, "iat": now}).to_string());
        let signing_input = format!("{header}.{claims}");
        let signature = self.key.sign(&self.rng, signing_input.as_bytes()).ok()?;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        *cached = Some((token.clone(), now));
        Some(token)
    }
}

/// The APNs HTTP/2 client.
#[derive(Debug)]
pub struct ApnsClient {
    http: reqwest::Client,
    key: ProviderKey,
    production: String,
    sandbox: String,
    expiration_secs: i64,
}

/// One push request, independent of how the token reached the server.
#[derive(Debug, Clone)]
pub struct ApnsPush<'a> {
    /// Raw device token, lower-case hex.
    pub device_token: &'a str,
    /// `production` or `sandbox`.
    pub environment: &'a str,
    /// The app's bundle id.
    pub bundle_id: &'a str,
    /// Background or File Provider.
    pub kind: PushKind,
    /// Value for the payload's `r` (background) or `domain` (File Provider). `None`: omitted
    /// (relayed background pushes carry no account hint at all).
    pub hint: Option<&'a str>,
    /// When the token was registered (unix seconds), for the `410` timestamp rule.
    pub registered_at: i64,
}

impl ApnsClient {
    /// A client for the endpoints and key of `[push]`.
    ///
    /// # Errors
    ///
    /// Key or HTTP client errors.
    pub fn from_config(config: &PushConfig) -> anyhow::Result<Self> {
        let key = ProviderKey::from_config(config)?;
        Self::new(key, &config.apns_url, &config.apns_sandbox_url, config.expiration_secs)
    }

    /// A client with an explicit key and endpoints.
    ///
    /// # Errors
    ///
    /// HTTP client errors.
    pub fn new(
        key: ProviderKey,
        production: &str,
        sandbox: &str,
        expiration_secs: i64,
    ) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(600));
        // Real APNs negotiates HTTP/2 over TLS (ALPN); a loopback test endpoint speaks
        // cleartext HTTP/2 with prior knowledge.
        if production.starts_with("http://") || sandbox.starts_with("http://") {
            builder = builder.http2_prior_knowledge();
        }
        Ok(Self {
            http: builder.build()?,
            key,
            production: production.trim_end_matches('/').to_owned(),
            sandbox: sandbox.trim_end_matches('/').to_owned(),
            expiration_secs,
        })
    }

    /// Sends one push and classifies the answer.
    pub async fn send(&self, push: &ApnsPush<'_>, now: i64) -> Outcome {
        if push.device_token.is_empty()
            || push.device_token.len() > 400
            || !push.device_token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Outcome::DeadToken;
        }
        let base = if push.environment == "sandbox" { &self.sandbox } else { &self.production };
        let (push_type, topic, payload) = match push.kind {
            PushKind::Background => {
                let mut body = json!({"aps": {"content-available": 1}});
                if let Some(hint) = push.hint {
                    body["r"] = json!(hint);
                }
                ("background", push.bundle_id.to_owned(), body)
            }
            PushKind::FileProvider => (
                "fileprovider",
                format!("{}.pushkit.fileprovider", push.bundle_id),
                json!({
                    "container-identifier": "NSFileProviderWorkingSetContainerItemIdentifier",
                    "domain": push.hint.unwrap_or_default(),
                }),
            ),
        };
        let body = payload.to_string();
        if body.len() > MAX_PAYLOAD {
            return Outcome::Failed("payload too large");
        }
        for attempt in 0..2 {
            let Some(bearer) = self.key.bearer(now, attempt > 0) else {
                return Outcome::Failed("provider token");
            };
            let response = self
                .http
                .post(format!("{base}/3/device/{}", push.device_token))
                .header("authorization", format!("bearer {bearer}"))
                .header("apns-push-type", push_type)
                .header("apns-priority", "5")
                .header("apns-topic", topic.as_str())
                .header("apns-expiration", (now + self.expiration_secs).to_string())
                .header("apns-collapse-id", "sync")
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;
            let Ok(response) = response else { return Outcome::Retry(None) };
            let status = response.status().as_u16();
            if status == 200 {
                return Outcome::Delivered;
            }
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_secs);
            let detail: serde_json::Value = response.json().await.unwrap_or_default();
            let reason = detail["reason"].as_str().unwrap_or_default().to_owned();
            match (status, reason.as_str()) {
                (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => return Outcome::DeadToken,
                (410, _) => {
                    // Dead unless the device registered the token again after APNs noticed.
                    let invalid_since_ms = detail["timestamp"].as_i64().unwrap_or(i64::MAX);
                    return if invalid_since_ms >= push.registered_at.saturating_mul(1000) {
                        Outcome::DeadToken
                    } else {
                        Outcome::Failed("token re-registered after APNs unregistered it")
                    };
                }
                (403, "ExpiredProviderToken" | "InvalidProviderToken") if attempt == 0 => {}
                (429 | 500..=599, _) => return Outcome::Retry(retry_after),
                _ => {
                    tracing::warn!(status, reason = %reason, "APNs refused a push");
                    return Outcome::Failed("refused by APNs");
                }
            }
        }
        Outcome::Retry(None)
    }
}
