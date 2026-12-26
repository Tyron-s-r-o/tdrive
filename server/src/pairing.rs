// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device pairing by QR code: the in-memory link store.
//!
//! A link lives only in this process's memory: a map from link id to link with a size cap,
//! checked for expiry on every access and pruned every minute; a restart forgets every link.
//! Every transition runs under the one lock, so it is atomic with respect to every other request
//! on the same link. A removed link answers every later request as unknown.
//!
//! Secrets kept here — the claim token (only its SHA-256), the challenge value `c` and the grant —
//! are never logged or exported as metrics; `c` and the grant sit in zeroizing buffers and are
//! wiped when they leave the store. Nothing here touches `SQLite`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use tcore_crypto::pairing::{
    ChallengeSecret, HELLO_NONCE_LEN, RESPONSE_LEN, SEALED_GRANT_LEN, seal_challenge,
    verify_challenge_response,
};
use tcore_crypto::{DeviceId, IdentityPublicKey, LinkId, OsRandom};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{PairingLimits, canonical_ip};
use crate::crypto::{b64, ct_eq, new_id, random_bytes, sha256};

/// Wire prefix of a claim token.
pub const CLAIM_TOKEN_PREFIX: &str = "tdp1_";

/// The poll interval the TV is told, in seconds.
pub const POLL_INTERVAL_SECS: i64 = 2;

/// A new claim token: `tdp1_` + base64url(32 random bytes). The value goes to the TV once; the
/// store keeps only its SHA-256.
fn mint_claim_token() -> (Zeroizing<String>, [u8; 32]) {
    let mut raw: [u8; 32] = random_bytes();
    let value = Zeroizing::new(format!("{CLAIM_TOKEN_PREFIX}{}", b64(&raw)));
    raw.zeroize();
    let hash = sha256(value.as_bytes());
    (value, hash)
}

/// The SHA-256 of a presented claim token, if it has the token's shape (48 characters).
#[must_use]
pub fn claim_token_hash(presented: &str) -> Option<[u8; 32]> {
    let body = presented.strip_prefix(CLAIM_TOKEN_PREFIX)?;
    if body.len() != 43
        || !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(sha256(presented.as_bytes()))
}

/// The hint `network` of the hello answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// The same IPv4 address, or the same IPv6 /64.
    Same,
    /// Both addresses public and of one family, but not the same.
    Different,
    /// Loopback, private, link-local or unspecified addresses, mixed families, or a request
    /// forwarded while no trusted proxy is configured.
    Unknown,
}

impl Network {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Different => "different",
            Self::Unknown => "unknown",
        }
    }
}

/// Where a request came from: the canonical client IP (`ClientIp`) and whether it carried
/// `X-Forwarded-For` while no `trusted_proxies` is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// The client IP.
    pub ip: IpAddr,
    /// Forwarded, but the forwarding is not trusted.
    pub untrusted_forwarding: bool,
}

fn is_local(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(a) => {
            a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
        }
    }
}

/// Compares the creator's and the hello's addresses, independent of `auth_ipv6_prefix`.
#[must_use]
pub fn network(creator: Source, hello: Source) -> Network {
    if creator.untrusted_forwarding
        || hello.untrusted_forwarding
        || is_local(creator.ip)
        || is_local(hello.ip)
    {
        return Network::Unknown;
    }
    match (canonical_ip(creator.ip), canonical_ip(hello.ip)) {
        (IpAddr::V4(a), IpAddr::V4(b)) if a == b => Network::Same,
        (IpAddr::V6(a), IpAddr::V6(b)) if u128::from(a) >> 64 == u128::from(b) >> 64 => {
            Network::Same
        }
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => Network::Different,
        _ => Network::Unknown,
    }
}

/// The TV's device descriptor from the creation (`{platform, client_version}`).
#[derive(Debug, Clone)]
pub struct TvDevice {
    /// One of `api::PLATFORMS`.
    pub platform: &'static str,
    /// A semantic version (at most 64 characters).
    pub client_version: String,
}

/// The full device session that sends `hello`.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    /// Its account.
    pub account: [u8; 16],
    /// Its device.
    pub device: [u8; 16],
    /// Its session.
    pub session: [u8; 16],
}

/// Why a pairing request failed. The handlers map these to problem responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    /// `404 pairing_not_found`: unknown, expired or removed link, wrong claim token, or a caller
    /// that is not the link's hello session.
    NotFound,
    /// `429 rate_limited` with `Retry-After` seconds.
    RateLimited(u64),
    /// `409 pairing_in_use`: another session already greeted the link.
    InUse,
    /// `409 pairing_state`: the request does not fit the link's state.
    State,
    /// `403 pairing_proof_invalid`: wrong challenge response; the link was removed.
    ProofInvalid,
    /// `403 device_limit`; at `approve` the link was removed.
    DeviceLimit,
    /// `400 invalid_request` with a detail.
    InvalidRequest(&'static str),
    /// `409 no_identity_key`: the account's key bundle has no usable identity public key.
    NoIdentityKey,
    /// `503 pairing_busy` with `Retry-After` seconds: the live-link cap is reached.
    Busy(u64),
}

/// A created link: what the TV gets once.
pub struct Created {
    /// The link id (16 bytes, `UUIDv4`).
    pub link_id: [u8; 16],
    /// The claim token (`tdp1_…`), never stored.
    pub claim_token: Zeroizing<String>,
    /// Unix seconds.
    pub expires_at: i64,
}

impl std::fmt::Debug for Created {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Created(<redacted>)")
    }
}

/// The state names of `GET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateName {
    /// No hello yet.
    Waiting,
    /// A phone greeted it.
    Hello,
    /// The phone approved it.
    Approved,
}

impl StateName {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Hello => "hello",
            Self::Approved => "approved",
        }
    }
}

/// What a poll shows the TV.
#[derive(Debug, Clone, Copy)]
pub struct PollView {
    /// The state.
    pub state: StateName,
    /// Present exactly when the state is not `waiting`.
    pub hello_nonce: Option<[u8; HELLO_NONCE_LEN]>,
    /// Unix seconds.
    pub expires_at: i64,
}

/// The answer of `hello` (also replayed for the same session and nonce).
#[derive(Debug, Clone)]
pub struct HelloAnswer {
    /// When the TV created the link.
    pub created_at: i64,
    /// The extended expiry.
    pub expires_at: i64,
    /// The TV's descriptor.
    pub device: TvDevice,
    /// The network hint.
    pub network: Network,
    /// The 80-byte challenge sealed to the account's identity key.
    pub challenge: Vec<u8>,
    /// Whether this was a replay of an earlier answer.
    pub replay: bool,
}

/// What a successful `take_for_claim` hands to the claim transaction. The link is already gone.
pub struct Claimed {
    /// The approving account.
    pub account: [u8; 16],
    /// The approving (hello) device; the claim re-checks it still exists.
    pub approver_device: [u8; 16],
    /// The sealed grant, byte for byte as approved; wiped on drop.
    pub grant: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Claimed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Claimed(<redacted>)")
    }
}

/// A token bucket inside one link (poll and claim).
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(capacity: f64) -> Self {
        Self { tokens: capacity, last: Instant::now() }
    }

    fn take(&mut self, capacity: f64, per_sec: f64) -> Result<(), u64> {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * per_sec).min(capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(whole_secs((1.0 - self.tokens) / per_sec))
        }
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // bounded, positive
fn whole_secs(secs: f64) -> u64 {
    if secs.is_finite() && secs > 0.0 { (secs.ceil().min(1e9) as u64).max(1) } else { 1 }
}

/// The session a link is bound to from `hello` on.
#[derive(Debug, Clone, Copy)]
struct Bound {
    account: [u8; 16],
    device: [u8; 16],
    session: [u8; 16],
    nonce: [u8; HELLO_NONCE_LEN],
}

enum State {
    Waiting,
    Hello { bound: Bound, c: ChallengeSecret, challenge: Vec<u8>, network: Network },
    Approved { bound: Bound, grant: Zeroizing<Vec<u8>>, response: [u8; RESPONSE_LEN] },
}

impl State {
    fn bound(&self) -> Option<&Bound> {
        match self {
            Self::Waiting => None,
            Self::Hello { bound, .. } | Self::Approved { bound, .. } => Some(bound),
        }
    }
}

struct Link {
    token_hash: [u8; 32],
    created_at: i64,
    expires_at: i64,
    creator: Source,
    device: TvDevice,
    bad_tokens: u32,
    poll: Bucket,
    claim: Bucket,
    state: State,
}

type Links = HashMap<[u8; 16], Link>;

/// The live pairing links of this server process.
pub struct PairingStore {
    links: Mutex<Links>,
    limits: PairingLimits,
}

impl std::fmt::Debug for PairingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingStore").field("live", &self.len()).finish_non_exhaustive()
    }
}

fn report(map: &Links) {
    crate::metrics::pairing_live(map.len());
}

/// Removes the link if it has expired; counts it. Returns the live link, if any.
fn live<'a>(map: &'a mut Links, id: &[u8; 16], now: i64) -> Option<&'a mut Link> {
    if map.get(id).is_some_and(|l| l.expires_at <= now) {
        map.remove(id);
        crate::metrics::pairing("expired");
        report(map);
        return None;
    }
    map.get_mut(id)
}

impl PairingStore {
    /// An empty store with `limits`.
    #[must_use]
    pub fn new(limits: PairingLimits) -> Self {
        Self { links: Mutex::new(HashMap::new()), limits }
    }

    fn lock(&self) -> MutexGuard<'_, Links> {
        self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Number of links held (expired ones included until they are pruned or touched).
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no link is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `POST /v1/pairing/links` after validation and the per-source limits: the live-link cap,
    /// then a new link in `waiting`.
    ///
    /// # Errors
    ///
    /// [`PairingError::Busy`] with the seconds until the earliest link expires.
    pub fn create(
        &self,
        now: i64,
        creator: Source,
        device: TvDevice,
    ) -> Result<Created, PairingError> {
        let mut map = self.lock();
        if map.len() >= self.limits.max_links {
            prune_locked(&mut map, now);
            if map.len() >= self.limits.max_links {
                let earliest = map.values().map(|l| l.expires_at).min().unwrap_or(now + 1);
                crate::metrics::pairing("busy");
                return Err(PairingError::Busy(u64::try_from(earliest - now).unwrap_or(1).max(1)));
            }
        }
        let mut link_id = new_id();
        while map.contains_key(&link_id) {
            link_id = new_id();
        }
        let (claim_token, token_hash) = mint_claim_token();
        let expires_at = now + self.limits.link_ttl_secs;
        map.insert(
            link_id,
            Link {
                token_hash,
                created_at: now,
                expires_at,
                creator,
                device,
                bad_tokens: 0,
                poll: Bucket::full(self.limits.poll_burst),
                claim: Bucket::full(self.limits.poll_burst),
                state: State::Waiting,
            },
        );
        crate::metrics::pairing("created");
        report(&map);
        Ok(Created { link_id, claim_token, expires_at })
    }

    /// Checks a presented claim token in constant time; a wrong one counts toward the link's
    /// limit and the last allowed one removes it.
    fn check_token(
        &self,
        map: &mut Links,
        id: &[u8; 16],
        presented: Option<&[u8; 32]>,
    ) -> Result<(), PairingError> {
        let Some(link) = map.get_mut(id) else { return Err(PairingError::NotFound) };
        if presented.is_some_and(|p| ct_eq(p, &link.token_hash)) {
            return Ok(());
        }
        link.bad_tokens += 1;
        if link.bad_tokens >= self.limits.bad_tokens {
            map.remove(id);
            crate::metrics::pairing("bad_tokens");
            report(map);
        }
        Err(PairingError::NotFound)
    }

    /// `GET /v1/pairing/links/{id}`: lookup, the link's poll bucket, the token.
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`], [`PairingError::RateLimited`].
    pub fn poll(
        &self,
        id: &[u8; 16],
        presented: Option<&[u8; 32]>,
        now: i64,
    ) -> Result<PollView, PairingError> {
        let mut map = self.lock();
        let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
        link.poll
            .take(self.limits.poll_burst, self.limits.poll_per_sec)
            .map_err(|s| limited("pairing_poll", s))?;
        self.check_token(&mut map, id, presented)?;
        let link = map.get(id).ok_or(PairingError::NotFound)?;
        Ok(PollView {
            state: match link.state {
                State::Waiting => StateName::Waiting,
                State::Hello { .. } => StateName::Hello,
                State::Approved { .. } => StateName::Approved,
            },
            hello_nonce: link.state.bound().map(|b| b.nonce),
            expires_at: link.expires_at,
        })
    }

    /// `DELETE` with the claim token: as [`Self::poll`] (same bucket, same strikes), then the
    /// link is removed in any state.
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`], [`PairingError::RateLimited`].
    pub fn cancel_with_token(
        &self,
        id: &[u8; 16],
        presented: Option<&[u8; 32]>,
        now: i64,
    ) -> Result<(), PairingError> {
        let mut map = self.lock();
        let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
        link.poll
            .take(self.limits.poll_burst, self.limits.poll_per_sec)
            .map_err(|s| limited("pairing_poll", s))?;
        self.check_token(&mut map, id, presented)?;
        map.remove(id);
        crate::metrics::pairing("cancelled");
        report(&map);
        Ok(())
    }

    /// `DELETE` with a Bearer: only the hello session may; anyone else gets `404` without a
    /// strike.
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`].
    pub fn cancel_with_session(
        &self,
        id: &[u8; 16],
        session: &[u8; 16],
        now: i64,
    ) -> Result<[u8; 16], PairingError> {
        let mut map = self.lock();
        let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
        let account = match link.state.bound() {
            Some(b) if b.session == *session => b.account,
            _ => return Err(PairingError::NotFound),
        };
        map.remove(id);
        crate::metrics::pairing("cancelled");
        report(&map);
        Ok(account)
    }

    /// `POST …/hello` after the session, role, body and per-session checks. `identity_key` is
    /// the account's identity public key (`None` if the key bundle has no usable one).
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`], [`PairingError::InUse`], [`PairingError::State`],
    /// [`PairingError::RateLimited`] (live links of the account), [`PairingError::NoIdentityKey`].
    pub fn hello(
        &self,
        id: &[u8; 16],
        caller: Caller,
        hello_source: Source,
        nonce: [u8; HELLO_NONCE_LEN],
        identity_key: Option<IdentityPublicKey>,
        now: i64,
    ) -> Result<HelloAnswer, PairingError> {
        let mut map = self.lock();
        let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
        match &link.state {
            State::Waiting => {}
            State::Hello { bound, challenge, network, .. }
                if bound.session == caller.session && bound.nonce == nonce =>
            {
                // A lost answer retried: the same challenge, the current expiry.
                return Ok(HelloAnswer {
                    created_at: link.created_at,
                    expires_at: link.expires_at,
                    device: link.device.clone(),
                    network: *network,
                    challenge: challenge.clone(),
                    replay: true,
                });
            }
            State::Hello { bound, .. } | State::Approved { bound, .. }
                if bound.session != caller.session =>
            {
                return Err(PairingError::InUse);
            }
            _ => return Err(PairingError::State),
        }
        // At most `active_per_account` links of the account in hello or approved.
        let active: Vec<i64> = map
            .iter()
            .filter(|(k, l)| {
                *k != id
                    && l.expires_at > now
                    && l.state.bound().is_some_and(|b| b.account == caller.account)
            })
            .map(|(_, l)| l.expires_at)
            .collect();
        if active.len() >= self.limits.active_per_account {
            let earliest = active.iter().min().copied().unwrap_or(now + 1);
            crate::metrics::rate_limited("pairing_active");
            return Err(PairingError::RateLimited(
                u64::try_from(earliest - now).unwrap_or(1).max(1),
            ));
        }
        let key = identity_key.ok_or(PairingError::NoIdentityKey)?;
        let (c, challenge) =
            seal_challenge(&key, &LinkId(*id), &DeviceId(caller.device), &mut OsRandom)
                .map_err(|_| PairingError::NoIdentityKey)?;
        let link = map.get_mut(id).ok_or(PairingError::NotFound)?;
        let network = network(link.creator, hello_source);
        link.expires_at = link.expires_at.max(now + self.limits.hello_extension_secs);
        link.state = State::Hello {
            bound: Bound {
                account: caller.account,
                device: caller.device,
                session: caller.session,
                nonce,
            },
            c,
            challenge: challenge.clone(),
            network,
        };
        crate::metrics::pairing("hello");
        Ok(HelloAnswer {
            created_at: link.created_at,
            expires_at: link.expires_at,
            device: link.device.clone(),
            network,
            challenge,
            replay: false,
        })
    }

    /// `POST …/approve` after the session, role and per-session checks. `device_limit_reached`
    /// says whether the account already has `devices_per_account` devices (every device).
    /// Returns whether this was a retry of an identical approval.
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`], [`PairingError::InvalidRequest`] (lengths),
    /// [`PairingError::State`], [`PairingError::ProofInvalid`] and [`PairingError::DeviceLimit`]
    /// (both remove the link).
    pub fn approve(
        &self,
        id: &[u8; 16],
        session: &[u8; 16],
        grant: Zeroizing<Vec<u8>>,
        response: &[u8],
        device_limit_reached: bool,
        now: i64,
    ) -> Result<bool, PairingError> {
        let mut map = self.lock();
        let (proof_ok, bound) = {
            let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
            if link.state.bound().is_none_or(|b| b.session != *session) {
                return Err(PairingError::NotFound);
            }
            if grant.len() != SEALED_GRANT_LEN || response.len() != RESPONSE_LEN {
                return Err(PairingError::InvalidRequest(
                    "grant must be 560 bytes and response 32 bytes",
                ));
            }
            match &link.state {
                State::Approved { grant: g, response: r, .. } => {
                    // A retried approve whose answer was lost.
                    return if ct_eq(g, &grant) && ct_eq(r, response) {
                        Ok(true)
                    } else {
                        Err(PairingError::State)
                    };
                }
                State::Waiting => return Err(PairingError::NotFound),
                State::Hello { bound, c, .. } => {
                    (verify_challenge_response(c, &LinkId(*id), &grant, response), *bound)
                }
            }
        };
        // One attempt: a mismatch removes the link.
        if !proof_ok {
            map.remove(id);
            crate::metrics::pairing("proof_invalid");
            report(&map);
            return Err(PairingError::ProofInvalid);
        }
        if device_limit_reached {
            map.remove(id);
            crate::metrics::pairing("device_limit");
            report(&map);
            return Err(PairingError::DeviceLimit);
        }
        let mut stored = [0u8; RESPONSE_LEN];
        stored.copy_from_slice(response);
        // Replacing the state drops (and so wipes) `c`.
        let link = link_mut(&mut map, id)?;
        link.state = State::Approved { bound, grant, response: stored };
        link.expires_at = now + self.limits.claim_window_secs;
        crate::metrics::pairing("approved");
        Ok(false)
    }

    /// `POST …/claim` after body validation: lookup, the claim bucket, the token, the descriptor
    /// against the creation, state `approved`; then the link leaves the store (single use,
    /// whatever the claim transaction does next).
    ///
    /// # Errors
    ///
    /// [`PairingError::NotFound`], [`PairingError::RateLimited`],
    /// [`PairingError::InvalidRequest`] (another platform or version than at creation),
    /// [`PairingError::State`].
    pub fn take_for_claim(
        &self,
        id: &[u8; 16],
        presented: Option<&[u8; 32]>,
        platform: &str,
        client_version: &str,
        now: i64,
    ) -> Result<Claimed, PairingError> {
        let mut map = self.lock();
        let link = live(&mut map, id, now).ok_or(PairingError::NotFound)?;
        link.claim
            .take(self.limits.poll_burst, self.limits.poll_per_sec)
            .map_err(|s| limited("pairing_claim", s))?;
        self.check_token(&mut map, id, presented)?;
        let link = map.get(id).ok_or(PairingError::NotFound)?;
        if link.device.platform != platform || link.device.client_version != client_version {
            return Err(PairingError::InvalidRequest(
                "platform and client_version must equal those given at creation",
            ));
        }
        if !matches!(link.state, State::Approved { .. }) {
            return Err(PairingError::State);
        }
        let Some(Link { state: State::Approved { bound, grant, .. }, .. }) = map.remove(id) else {
            return Err(PairingError::State);
        };
        report(&map);
        Ok(Claimed { account: bound.account, approver_device: bound.device, grant })
    }

    /// Revocation: removes every link of `account` in hello or approved. Returns how
    /// many.
    pub fn revoke_account(&self, account: &[u8; 16]) -> usize {
        let mut map = self.lock();
        let before = map.len();
        map.retain(|_, l| l.state.bound().is_none_or(|b| b.account != *account));
        let removed = before - map.len();
        for _ in 0..removed {
            crate::metrics::pairing("revoked");
        }
        if removed > 0 {
            report(&map);
        }
        removed
    }

    /// Revocation when devices were removed: if one of them is the hello device of a link of
    /// `account`, every link of the account in hello or approved goes.
    pub fn revoke_if_hello_device(&self, account: &[u8; 16], devices: &[[u8; 16]]) -> usize {
        let hit = self.lock().values().any(|l| {
            l.state.bound().is_some_and(|b| b.account == *account && devices.contains(&b.device))
        });
        if hit { self.revoke_account(account) } else { 0 }
    }

    /// Drops expired links (every minute).
    pub fn prune(&self, now: i64) {
        let mut map = self.lock();
        prune_locked(&mut map, now);
    }
}

fn link_mut<'a>(map: &'a mut Links, id: &[u8; 16]) -> Result<&'a mut Link, PairingError> {
    map.get_mut(id).ok_or(PairingError::NotFound)
}

fn prune_locked(map: &mut Links, now: i64) {
    let before = map.len();
    map.retain(|_, l| l.expires_at > now);
    for _ in 0..before - map.len() {
        crate::metrics::pairing("expired");
    }
    report(map);
}

fn limited(name: &'static str, secs: u64) -> PairingError {
    crate::metrics::rate_limited(name);
    PairingError::RateLimited(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(ip: &str) -> Source {
        Source { ip: ip.parse().unwrap(), untrusted_forwarding: false }
    }

    #[test]
    fn network_rules() {
        assert_eq!(network(src("203.0.113.7"), src("203.0.113.7")), Network::Same);
        assert_eq!(network(src("203.0.113.7"), src("203.0.113.8")), Network::Different);
        assert_eq!(network(src("2001:db8::1"), src("2001:db8::ffff:1")), Network::Same);
        assert_eq!(network(src("2001:db8:0:1::1"), src("2001:db8:0:2::1")), Network::Different);
        assert_eq!(network(src("203.0.113.7"), src("2001:db8::1")), Network::Unknown);
        assert_eq!(network(src("::ffff:203.0.113.7"), src("203.0.113.7")), Network::Same);
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fd12::1",
            "fe80::1",
        ] {
            assert_eq!(network(src(local), src(local)), Network::Unknown, "{local}");
        }
        let forwarded = Source { untrusted_forwarding: true, ..src("203.0.113.7") };
        assert_eq!(network(forwarded, src("203.0.113.7")), Network::Unknown);
    }

    #[test]
    fn claim_tokens_have_the_specified_form() {
        let (token, hash) = mint_claim_token();
        assert!(token.starts_with("tdp1_") && token.len() == 48);
        assert_eq!(claim_token_hash(&token), Some(hash));
        assert_eq!(claim_token_hash(&token.replace("tdp1_", "tds1_")), None);
        assert_eq!(claim_token_hash("tdp1_short"), None);
    }

    /// The memory bound of the rate limits ("< 1 KB each"): the link itself plus, at most,
    /// a 64-character version string and an 80-byte challenge or a 560-byte grant on the heap.
    #[test]
    fn a_link_stays_below_one_kilobyte() {
        let inline = std::mem::size_of::<Link>() + 16;
        assert!(inline + 64 + SEALED_GRANT_LEN < 1024, "{inline}");
    }
}
