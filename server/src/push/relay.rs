// SPDX-License-Identifier: AGPL-3.0-or-later
//! The push relay: self-hosted servers cannot sign APNs
//! requests for the App Store app, so they ask a relay run by the app's operator to send an
//! opaque wake-up.
//!
//! ```text
//! app ──seal(device token, env, kind, topic; AAD = label ‖ installation id)──▶ relay public key
//!     └── PUT /v1/devices/current/push-tokens/…  {token: base64url(sealed)} ──▶ self-hosted server
//! self-hosted server ── POST /v1/relay/push {token} + Bearer tdr1_… ──▶ relay
//! relay: authenticate installation, rate-limit, open the token, APNs push without any hint
//! ```
//!
//! What each party learns:
//!
//! - the self-hosted server stores and forwards the sealed blob; it never sees the raw APNs
//!   token (it cannot open the seal, and the relay's public key is built into the app);
//! - the relay learns the device token (it must, to call APNs), the time of each wake-up, and —
//!   unavoidably, because requests are authenticated — which installation sent it (it also sees
//!   the sender's IP address). It never receives an account id, e-mail address, routing hint, op
//!   count or any content; one request carries one token, and the sender adds random jitter so
//!   that the wake-ups of one account's devices do not arrive together. The relay stores no
//!   tokens; it keeps only rate-limit counters keyed by a hash of the token, in memory;
//! - binding the seal to the installation id means a sealed token copied from one server's
//!   database is useless through another installation.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tcore_crypto::rng::OsRandom;
use tcore_crypto::{IdentityKeyPair, IdentityPublicKey};
use zeroize::Zeroizing;

use super::Outcome;
use super::apns::{ApnsClient, ApnsPush};
use crate::config::{PushConfig, RelayConfig};
use crate::crypto::{TokenKind, b64, sha256, unb64};
use crate::ratelimit::{TokenBuckets, rate_key};

/// AAD label of a relay-sealed device token (followed by the installation id's 16 bytes).
pub const TOKEN_AAD_LABEL: &[u8] = b"tdrive/v1/relay-token";
/// Smallest plausible sealed token (seal overhead plus a minimal plaintext).
pub const SEALED_TOKEN_MIN: usize = tcore_crypto::seal::OVERHEAD + 16;
/// Largest sealed token accepted.
pub const SEALED_TOKEN_MAX: usize = 768;
const KEY_MAGIC: &[u8; 8] = b"TDRELAY1";

/// What the app seals for the relay (JSON).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedTokenBody {
    /// Version, 1.
    pub v: u8,
    /// Raw APNs device token, lower-case hex.
    pub token: String,
    /// `production` or `sandbox`.
    pub env: String,
    /// `apns_background` or `apns_fileprovider`.
    pub kind: String,
    /// The app's bundle id (must be one of `relay.topics`).
    pub topic: String,
    /// File Provider pushes only: the `NSFileProviderDomain` identifier (random).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

fn aad(installation_id: &[u8; 16]) -> Vec<u8> {
    [TOKEN_AAD_LABEL, installation_id.as_slice()].concat()
}

/// Seals a device token for the relay, as the app does (tests and reference).
///
/// # Errors
///
/// A weak relay key or a random-source failure.
pub fn seal_token(
    relay_key: &IdentityPublicKey,
    installation_id: &[u8; 16],
    body: &SealedTokenBody,
) -> anyhow::Result<String> {
    let plain = Zeroizing::new(serde_json::to_vec(body)?);
    let sealed = tcore_crypto::seal::seal(relay_key, &aad(installation_id), &plain, &mut OsRandom)
        .map_err(|e| anyhow::anyhow!("sealing failed: {e:?}"))?;
    Ok(b64(&sealed))
}

/// Opens a sealed token for `installation_id`.
fn open_token(
    identity: &IdentityKeyPair,
    installation_id: &[u8; 16],
    sealed: &[u8],
) -> Option<SealedTokenBody> {
    let plain =
        Zeroizing::new(tcore_crypto::seal::open(identity, &aad(installation_id), sealed).ok()?);
    let body: SealedTokenBody = serde_json::from_slice(&plain).ok()?;
    let token_ok = (16..=400).contains(&body.token.len())
        && body.token.len().is_multiple_of(2)
        && body.token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let ok = body.v == 1
        && token_ok
        && matches!(body.env.as_str(), "production" | "sandbox")
        && matches!(body.kind.as_str(), "apns_background" | "apns_fileprovider")
        && body.domain.as_deref().is_none_or(|d| !d.is_empty() && d.len() <= 256);
    ok.then_some(body)
}

/// Loads the relay's X25519 secret key file.
///
/// # Errors
///
/// Unreadable or malformed file.
pub fn load_identity(path: &std::path::Path) -> anyhow::Result<IdentityKeyPair> {
    let bytes = Zeroizing::new(
        std::fs::read(path).map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?,
    );
    crate::secrets::warn_if_shared(path);
    let Some(secret) = bytes.strip_prefix(KEY_MAGIC.as_slice()) else {
        anyhow::bail!("{} is not a relay key file", path.display());
    };
    let secret: [u8; 32] = secret
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} has the wrong length", path.display()))?;
    Ok(IdentityKeyPair::from_secret_bytes(secret))
}

/// Writes a new relay key file (never overwrites) and returns the public key, base64url.
///
/// # Errors
///
/// The file exists or cannot be written.
pub fn generate_identity(path: &std::path::Path) -> anyhow::Result<String> {
    let secret: [u8; 32] = crate::crypto::random_bytes();
    let mut file = Zeroizing::new(KEY_MAGIC.to_vec());
    file.extend_from_slice(&secret);
    crate::secrets::write_new_secret(path, &file)?;
    Ok(b64(IdentityKeyPair::from_secret_bytes(secret).public_key().as_bytes()))
}

/// How the relay answered one wake-up request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayResult {
    /// Handed to APNs.
    Sent,
    /// The token cannot be used again (unopenable, or dead at APNs): the sender deletes it.
    Dead,
    /// Rate limited; retry after this many seconds.
    Limited(u64),
    /// APNs is unavailable; retry later.
    Unavailable,
    /// The token named a topic this relay does not serve, or APNs refused it.
    Refused,
}

/// The relay role: opens sealed tokens and sends through APNs.
#[derive(Debug)]
pub struct RelayServer {
    identity: IdentityKeyPair,
    apns: Arc<ApnsClient>,
    topics: Vec<String>,
    per_installation: TokenBuckets,
    per_token: TokenBuckets,
    global: TokenBuckets,
}

impl RelayServer {
    /// The relay for `[relay]`, sending through `apns`.
    ///
    /// # Errors
    ///
    /// The key file cannot be loaded.
    pub fn from_config(config: &RelayConfig, apns: Arc<ApnsClient>) -> anyhow::Result<Self> {
        Ok(Self {
            identity: load_identity(&config.secret_key_file)?,
            apns,
            topics: config.topics.clone(),
            per_installation: TokenBuckets::per(
                "relay_installation",
                config.per_installation_per_min,
                Duration::from_mins(1),
            ),
            per_token: TokenBuckets::per(
                "relay_token",
                config.per_token_per_hour,
                Duration::from_hours(1),
            ),
            global: TokenBuckets::new(
                "relay_global",
                config.global_per_sec.max(1.0),
                config.global_per_sec,
                Duration::from_secs(1),
            ),
        })
    }

    /// The relay's public key (base64url), for the app build.
    #[must_use]
    pub fn public_key(&self) -> String {
        b64(self.identity.public_key().as_bytes())
    }

    /// Handles one authenticated wake-up of `installation_id`.
    pub async fn wake(
        &self,
        installation_id: &[u8; 16],
        sealed_b64: &str,
        now: i64,
    ) -> RelayResult {
        if let Err(r) = self.global.check(&rate_key("relay-global", b""), 1.0) {
            return RelayResult::Limited(r.0);
        }
        if let Err(r) =
            self.per_installation.check(&rate_key("relay-installation", installation_id), 1.0)
        {
            return RelayResult::Limited(r.0);
        }
        let Some(sealed) =
            unb64(sealed_b64).filter(|s| (SEALED_TOKEN_MIN..=SEALED_TOKEN_MAX).contains(&s.len()))
        else {
            return RelayResult::Dead;
        };
        let Some(body) = open_token(&self.identity, installation_id, &sealed) else {
            return RelayResult::Dead;
        };
        if !self.topics.contains(&body.topic) {
            return RelayResult::Refused;
        }
        if let Err(r) =
            self.per_token.check(&rate_key("relay-token", &sha256(body.token.as_bytes())), 1.0)
        {
            return RelayResult::Limited(r.0);
        }
        let kind = if body.kind == "apns_fileprovider" {
            super::PushKind::FileProvider
        } else {
            super::PushKind::Background
        };
        let push = ApnsPush {
            device_token: &body.token,
            environment: &body.env,
            bundle_id: &body.topic,
            kind,
            // No account hint through the relay: the app syncs every relayed profile.
            hint: body.domain.as_deref(),
            registered_at: 0,
        };
        let outcome = self.apns.send(&push, now).await;
        crate::metrics::relay_received(outcome.label());
        match outcome {
            Outcome::Delivered => RelayResult::Sent,
            Outcome::DeadToken => RelayResult::Dead,
            Outcome::Retry(_) => RelayResult::Unavailable,
            Outcome::Failed(_) => RelayResult::Refused,
        }
    }

    /// Mints installation credentials: `(id, secret)`; only the secret's hash is stored.
    #[must_use]
    pub fn new_installation() -> ([u8; 16], crate::crypto::NewToken) {
        (crate::crypto::new_id(), crate::crypto::NewToken::mint(TokenKind::Relay))
    }
}

/// The self-hosted side (`push.mode = "relay"`): forwards one sealed token per request.
pub struct RelayForwarder {
    http: reqwest::Client,
    url: String,
    secret: Zeroizing<String>,
    jitter_ms: u64,
}

impl std::fmt::Debug for RelayForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayForwarder").field("url", &self.url).finish_non_exhaustive()
    }
}

impl RelayForwarder {
    /// A forwarder for `[push]` (`relay_url`, `relay_secret_file`).
    ///
    /// # Errors
    ///
    /// Missing settings, unreadable secret file, HTTP client errors.
    pub fn from_config(config: &PushConfig) -> anyhow::Result<Self> {
        let (Some(url), Some(path)) = (&config.relay_url, &config.relay_secret_file) else {
            anyhow::bail!("push.relay_url and push.relay_secret_file are required in relay mode");
        };
        let secret = Zeroizing::new(
            {
                crate::secrets::warn_if_shared(path);
                std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?
            }
            .trim()
            .to_owned(),
        );
        if crate::crypto::token_hash(TokenKind::Relay, &secret).is_none() {
            anyhow::bail!("{} does not hold a relay installation secret (tdr1_…)", path.display());
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            url: url.trim_end_matches('/').to_owned(),
            secret,
            jitter_ms: config.relay_jitter_millis,
        })
    }

    /// Forwards one sealed token.
    pub async fn forward(&self, sealed_token: &str) -> Outcome {
        if self.jitter_ms > 0 {
            let jitter =
                u64::from(rand_core::RngCore::next_u32(&mut rand_core::OsRng)) % self.jitter_ms;
            tokio::time::sleep(Duration::from_millis(jitter)).await;
        }
        let response = self
            .http
            .post(format!("{}/v1/relay/push", self.url))
            .bearer_auth(self.secret.as_str())
            .header(
                crate::http::CLIENT_HEADER,
                concat!("tdrive-server/", env!("CARGO_PKG_VERSION")),
            )
            .json(&serde_json::json!({"token": sealed_token}))
            .send()
            .await;
        let Ok(response) = response else { return Outcome::Retry(None) };
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs);
        match response.status().as_u16() {
            200..=299 => Outcome::Delivered,
            410 => Outcome::DeadToken,
            429 | 500..=599 => Outcome::Retry(retry_after),
            401 | 403 => {
                tracing::error!("the push relay rejected this installation's credentials");
                Outcome::Failed("relay credentials rejected")
            }
            _ => Outcome::Failed("refused by the relay"),
        }
    }
}
