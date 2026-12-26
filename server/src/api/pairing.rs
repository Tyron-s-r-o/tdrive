// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device pairing by QR code: the six `/v1/pairing/*` routes.
//!
//! The TV authenticates with `TDrive-Pairing-Token` (never a Bearer); the phone with its full
//! device session. The order of checks in each handler is the one 1.10.5 prescribes. Logs carry
//! the account tag and an outcome only: never a claim token, link id, nonce, challenge, `c`,
//! response, grant or the TV's descriptor together with an account (1.10.9).

use axum::Json;
use axum::extract::{FromRequestParts, RawPathParams, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tcore_crypto::IdentityPublicKey;
use tcore_crypto::pairing::HELLO_NONCE_LEN;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ApiJson, AuthSession, ClientIp, Device, DeviceRole, InstallTag, PLATFORMS, SignedIn,
    after_devices_removed, create_device_session, devices_counted_for_limit, parse_version,
    signed_in,
};
use crate::AppState;
use crate::crypto::{b64, parse_uuid, unb64, uuid_string};
use crate::error::{ApiError, ApiResult};
use crate::pairing::{Caller, PairingError, Source, TvDevice, claim_token_hash};
use crate::ratelimit::{TokenBuckets, rate_key, source_material};
use crate::realtime::{Event, close};

/// The TV's credential header.
pub const PAIRING_TOKEN_HEADER: &str = "tdrive-pairing-token";

/// `404 pairing_not_found`: one fixed body for every reason.
fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "pairing_not_found")
}

impl From<PairingError> for ApiError {
    fn from(err: PairingError) -> Self {
        match err {
            PairingError::NotFound => not_found(),
            PairingError::RateLimited(secs) => ApiError::rate_limited(secs),
            PairingError::InUse => ApiError::new(StatusCode::CONFLICT, "pairing_in_use"),
            PairingError::State => ApiError::new(StatusCode::CONFLICT, "pairing_state"),
            PairingError::ProofInvalid => {
                ApiError::new(StatusCode::FORBIDDEN, "pairing_proof_invalid")
            }
            PairingError::DeviceLimit => ApiError::new(StatusCode::FORBIDDEN, "device_limit"),
            PairingError::InvalidRequest(detail) => ApiError::invalid_request(detail),
            PairingError::NoIdentityKey => ApiError::new(StatusCode::CONFLICT, "no_identity_key"),
            PairingError::Busy(secs) => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "pairing_busy")
                    .with_retry_after(secs)
            }
        }
    }
}

/// The `{link_id}` path parameter: `None` when it is not a UUID, which the handler answers as an
/// unknown link at the point of the lookup (so the earlier checks keep their order).
#[derive(Debug, Clone, Copy)]
pub struct LinkIdPath(Option<[u8; 16]>);

impl FromRequestParts<AppState> for LinkIdPath {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let params = RawPathParams::from_request_parts(parts, state).await.ok();
        let id = params
            .as_ref()
            .and_then(|p| p.iter().find(|(name, _)| *name == "link_id").map(|(_, v)| v))
            .and_then(parse_uuid);
        Ok(Self(id))
    }
}

impl LinkIdPath {
    fn id(self) -> ApiResult<[u8; 16]> {
        self.0.ok_or_else(not_found)
    }
}

/// The SHA-256 of the presented claim token; `None` (a wrong token) when the header is missing
/// or malformed.
fn presented_token(headers: &HeaderMap) -> Option<[u8; 32]> {
    headers.get(PAIRING_TOKEN_HEADER).and_then(|v| v.to_str().ok()).and_then(claim_token_hash)
}

fn source(state: &AppState, ip: ClientIp, headers: &HeaderMap) -> Source {
    Source {
        ip: ip.0,
        untrusted_forwarding: state.trusted_proxies.is_empty()
            && headers.contains_key("x-forwarded-for"),
    }
}

/// A device descriptor of the pairing routes: only the named fields.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TvDescriptor {
    platform: String,
    client_version: String,
}

/// The claim's descriptor: also the optional install secret.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimDescriptor {
    platform: String,
    client_version: String,
    #[serde(default)]
    install_tag: Option<String>,
}

fn platform(text: &str) -> ApiResult<&'static str> {
    PLATFORMS
        .iter()
        .find(|p| **p == text)
        .copied()
        .ok_or_else(|| ApiError::invalid_request("unknown device platform"))
}

fn version(text: &str) -> ApiResult<String> {
    parse_version(text)
        .map(|_| text.to_owned())
        .ok_or_else(|| ApiError::invalid_request("client_version is not a version"))
}

/// `POST /v1/pairing/links` body.
#[derive(Debug, Deserialize)]
pub struct CreateBody {
    protocol: i64,
    role: String,
    device: TvDescriptor,
}

#[derive(Serialize)]
struct CreatedOut<'a> {
    link_id: String,
    claim_token: &'a str,
    expires_at: i64,
    poll_interval: i64,
}

/// Takes one token from every bucket or none: on a refusal the earlier buckets are refunded.
fn check_all(buckets: &[(&TokenBuckets, crate::ratelimit::RateKey)]) -> ApiResult<()> {
    for (i, (bucket, key)) in buckets.iter().enumerate() {
        if let Err(retry) = bucket.check(key, 1.0) {
            for (b, k) in &buckets[..i] {
                b.refund(k, 1.0);
            }
            return Err(ApiError::rate_limited(retry.0));
        }
    }
    Ok(())
}

/// `POST /v1/pairing/links` (no auth): body, limits per source, live-link cap, create.
pub async fn create(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    if body.protocol != 1 {
        return Err(ApiError::invalid_request("protocol must be 1"));
    }
    if body.role != "viewer" {
        return Err(ApiError::invalid_request("role must be \"viewer\""));
    }
    let device = TvDevice {
        platform: platform(&body.device.platform)?,
        client_version: version(&body.device.client_version)?,
    };
    // A browser can be paired only by this server's web client: with it off, a `web` link would
    // only put the browser wording on the phone's sheet.
    if device.platform == "web" && state.web.is_none() {
        return Err(ApiError::invalid_request("unknown device platform"));
    }
    let l = &state.limiters;
    let mut buckets = vec![
        (&l.pairing_create_minute, rate_key("pairing-create", &source_material(ip.0, 64))),
        (&l.pairing_create_hour, rate_key("pairing-create", &source_material(ip.0, 64))),
    ];
    if crate::config::canonical_ip(ip.0).is_ipv6() {
        buckets
            .push((&l.pairing_create_56, rate_key("pairing-create", &source_material(ip.0, 56))));
        buckets
            .push((&l.pairing_create_48, rate_key("pairing-create", &source_material(ip.0, 48))));
    }
    check_all(&buckets)?;
    let created = state.pairing.create(state.now(), source(&state, ip, &headers), device)?;
    tracing::info!(outcome = "created", "pairing link");
    let out = CreatedOut {
        link_id: uuid_string(&created.link_id),
        claim_token: &created.claim_token,
        expires_at: created.expires_at,
        poll_interval: crate::pairing::POLL_INTERVAL_SECS,
    };
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

/// `GET /v1/pairing/links/{link_id}` (claim token): lookup, poll bucket, token.
pub async fn poll(
    State(state): State<AppState>,
    link: LinkIdPath,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let id = link.id()?;
    let view = state.pairing.poll(&id, presented_token(&headers).as_ref(), state.now())?;
    let mut out = json!({"state": view.state.as_str(), "expires_at": view.expires_at});
    if let Some(nonce) = view.hello_nonce {
        out["hello_nonce"] = json!(b64(&nonce));
    }
    Ok(Json(out).into_response())
}

/// `hello` body.
#[derive(Debug, Deserialize)]
pub struct HelloBody {
    hello_nonce: String,
}

async fn identity_key(
    state: &AppState,
    account: &[u8; 16],
) -> ApiResult<Option<IdentityPublicKey>> {
    let key: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT public_key FROM key_bundles WHERE account_id = ?")
            .bind(&account[..])
            .fetch_optional(&state.db)
            .await?;
    Ok(key.and_then(|k| IdentityPublicKey::from_slice(&k).ok()))
}

/// `POST /v1/pairing/links/{link_id}/hello` (Bearer, full device): session, role, body,
/// per-session limit, link and state, live links of the account, identity key; then bind and
/// answer with the challenge.
pub async fn hello(
    State(state): State<AppState>,
    auth: AuthSession,
    ip: ClientIp,
    headers: HeaderMap,
    link: LinkIdPath,
    ApiJson(body): ApiJson<HelloBody>,
) -> ApiResult<Response> {
    auth.require_full()?;
    let nonce: [u8; HELLO_NONCE_LEN] = unb64(&body.hello_nonce)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| ApiError::invalid_request("hello_nonce must be 16 bytes of base64url"))?;
    state
        .limiters
        .pairing_hello
        .check(&rate_key("pairing-hello", &auth.session_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let key = identity_key(&state, &auth.account_id).await?;
    let id = link.id()?;
    let caller =
        Caller { account: auth.account_id, device: auth.device_id, session: auth.session_id };
    let answer =
        state.pairing.hello(&id, caller, source(&state, ip, &headers), nonce, key, state.now())?;
    if !answer.replay {
        tracing::info!(acct = %state.acct_tag(&auth.account_id), outcome = "hello", "pairing");
    }
    Ok(Json(json!({
        "created_at": answer.created_at,
        "expires_at": answer.expires_at,
        "device": {"platform": answer.device.platform, "client_version": answer.device.client_version},
        "role": DeviceRole::Viewer.as_str(),
        "network": answer.network.as_str(),
        "challenge": b64(&answer.challenge),
    }))
    .into_response())
}

/// `approve` body.
#[derive(Deserialize)]
pub struct ApproveBody {
    grant: String,
    response: String,
}

impl std::fmt::Debug for ApproveBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApproveBody(<redacted>)")
    }
}

impl Drop for ApproveBody {
    fn drop(&mut self) {
        self.grant.zeroize();
        self.response.zeroize();
    }
}

/// `POST /v1/pairing/links/{link_id}/approve` (Bearer, the hello session): session, role,
/// per-session limit, link and caller, lengths, state, response (one attempt), device limit.
pub async fn approve(
    State(state): State<AppState>,
    auth: AuthSession,
    link: LinkIdPath,
    ApiJson(body): ApiJson<ApproveBody>,
) -> ApiResult<StatusCode> {
    auth.require_full()?;
    state
        .limiters
        .pairing_approve
        .check(&rate_key("pairing-approve", &auth.session_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let invalid = || ApiError::invalid_request("grant and response must be base64url");
    let grant = Zeroizing::new(unb64(&body.grant).ok_or_else(invalid)?);
    let response = Zeroizing::new(unb64(&body.response).ok_or_else(invalid)?);
    // Every device counts here: the TV's install tag is not known before the claim.
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM devices WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&state.db)
        .await?;
    let id = link.id()?;
    let retried = state.pairing.approve(
        &id,
        &auth.session_id,
        grant,
        &response,
        devices >= state.config.limits.devices_per_account,
        state.now(),
    );
    match retried {
        Ok(false) => {
            tracing::info!(acct = %state.acct_tag(&auth.account_id), outcome = "approved", "pairing");
        }
        Ok(true) => {}
        Err(err @ (PairingError::ProofInvalid | PairingError::DeviceLimit)) => {
            tracing::info!(
                acct = %state.acct_tag(&auth.account_id),
                outcome = if err == PairingError::ProofInvalid { "proof_invalid" } else { "device_limit" },
                "pairing"
            );
            return Err(err.into());
        }
        Err(err) => return Err(err.into()),
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `claim` body.
#[derive(Debug, Deserialize)]
pub struct ClaimBody {
    device: ClaimDescriptor,
}

#[derive(Serialize)]
struct ClaimOut<'a> {
    #[serde(flatten)]
    signed_in: SignedIn,
    grant: &'a str,
}

/// `POST /v1/pairing/links/{link_id}/claim` (claim token): body, link, token, state; then the
/// link leaves the store and one transaction creates the `viewer` device and its session.
///
/// A failure after the link was taken (disabled or deleted account, device limit, database
/// error) answers that error and the link stays gone: the TV starts over with a new QR.
pub async fn claim(
    State(state): State<AppState>,
    link: LinkIdPath,
    headers: HeaderMap,
    ApiJson(body): ApiJson<ClaimBody>,
) -> ApiResult<Response> {
    let device = Device {
        platform: platform(&body.device.platform)?,
        client_version: version(&body.device.client_version)?,
        display_name_ct: None,
        install_tag: body.device.install_tag.as_deref().map(InstallTag::parse).transpose()?,
        requested_role: None,
    };
    let id = link.id()?;
    let claimed = state.pairing.take_for_claim(
        &id,
        presented_token(&headers).as_ref(),
        device.platform,
        &device.client_version,
        state.now(),
    )?;
    let account = claimed.account;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_optional(&mut *tx)
        .await?;
    match status.as_deref() {
        Some("active") => {}
        Some(_) => return Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled")),
        None => return Err(not_found()),
    }
    // The approving device must still be a full device of the account: a removal (or "sign out
    // everywhere") that committed between the link leaving the store and this transaction would
    // otherwise leave a new viewer behind.
    let approver: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND role = 'full'",
    )
    .bind(&claimed.approver_device[..])
    .bind(&account[..])
    .fetch_optional(&mut *tx)
    .await?;
    if approver.is_none() {
        tracing::info!(acct = %state.acct_tag(&account), outcome = "approver_gone", "pairing claim");
        return Err(not_found());
    }
    // As at login/finish: the devices this claim replaces (same install tag) do not count.
    if devices_counted_for_limit(&mut tx, &account, &device).await?
        >= state.config.limits.devices_per_account
    {
        crate::metrics::pairing("device_limit");
        tracing::info!(acct = %state.acct_tag(&account), outcome = "device_limit", "pairing claim");
        return Err(ApiError::new(StatusCode::FORBIDDEN, "device_limit"));
    }
    // Always `viewer`, whatever the client asked for.
    let created =
        create_device_session(&mut tx, &state, &account, &device, DeviceRole::Viewer).await?;
    let mut signed = signed_in(&mut tx, &account, &created.device_id, created.session).await?;
    signed.replaced_devices = created.replaced.len();
    tx.commit().await?;
    after_devices_removed(&state, &account, &created.replaced, close::DEVICE_REMOVED);
    state.hub.publish_event(&account, Event::DeviceAdded(created.device_id));
    crate::metrics::pairing("claimed");
    tracing::info!(
        acct = %state.acct_tag(&account),
        replaced = created.replaced.len(),
        outcome = "claimed",
        "pairing"
    );
    let grant = Zeroizing::new(b64(&claimed.grant));
    drop(claimed);
    let bytes = Zeroizing::new(
        serde_json::to_vec(&ClaimOut { signed_in: signed, grant: &grant })
            .map_err(|_| ApiError::internal())?,
    );
    Ok((
        StatusCode::CREATED,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        bytes.to_vec(),
    )
        .into_response())
}

/// `DELETE /v1/pairing/links/{link_id}`: with the claim token (poll bucket and strikes as for
/// `GET`), or with a Bearer of the hello session (only the session limit; any other session
/// `404` without a strike; a viewer `403 view_only_device` from the extractor).
pub async fn cancel(
    State(state): State<AppState>,
    link: LinkIdPath,
    headers: HeaderMap,
    auth: Result<AuthSession, ApiError>,
) -> ApiResult<StatusCode> {
    let use_bearer = !headers.contains_key(PAIRING_TOKEN_HEADER)
        && headers.contains_key(axum::http::header::AUTHORIZATION);
    if use_bearer {
        let auth = auth?;
        auth.require_full()?;
        let id = link.id()?;
        state.pairing.cancel_with_session(&id, &auth.session_id, state.now())?;
        tracing::info!(acct = %state.acct_tag(&auth.account_id), outcome = "cancelled", "pairing");
    } else {
        let id = link.id()?;
        state.pairing.cancel_with_token(&id, presented_token(&headers).as_ref(), state.now())?;
        tracing::info!(outcome = "cancelled", "pairing link");
    }
    Ok(StatusCode::NO_CONTENT)
}
