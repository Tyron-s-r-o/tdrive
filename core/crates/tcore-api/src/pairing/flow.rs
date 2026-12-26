// SPDX-License-Identifier: Apache-2.0
//! The two network halves of pairing: [`TvPairing`] for the new
//! device and [`PhoneApproval`] for the approving full device. Every secret lives in zeroising
//! buffers and no `Debug` prints one; nothing is persisted here.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tcore_crypto::pairing::{
    self as crypto, ConfirmationCode, GrantFloors, GrantPlaintext, HELLO_NONCE_LEN, HelloNonce,
    PairingSecret, SEALED_CHALLENGE_LEN, SEALED_GRANT_LEN,
};
use tcore_crypto::{
    AccountId, DeviceId, IdentityKeyPair, IdentityPublicKey, LinkId, MasterKey, OsRandom,
};
use zeroize::Zeroizing;

use super::payload::{PairingPayload, is_canonical_origin, sanitize_tv_name};
use crate::client::{Auth, Call, json_body};
use crate::codec::{b64, b64_secret, field_b64, field_id};
use crate::session::{SecretString, SessionToken};
use crate::transport::Method;
use crate::wire::{
    AccountOut, PairingApproveBody, PairingClaimBody, PairingClaimDeviceIn, PairingCreateBody,
    PairingCreatedOut, PairingDeviceIn, PairingGrantOut, PairingHelloBody, PairingHelloOut,
    PairingPollOut, SignedInOut,
};
use crate::{
    ApiClient, ApiError, CancelToken, ClientIdentity, DeviceInfo, DeviceRole, SignedIn,
    StorageConnection, Violation,
};

/// Wrong codes the phone accepts before it cancels the link.
const CODE_TRIES: u8 = 3;

/// Longest `poll_interval` the TV accepts from the server.
const MAX_POLL_INTERVAL: i64 = 60;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn pairing_violation(what: &'static str) -> ApiError {
    ApiError::violation(Violation::Pairing(what))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A pairing link's claim token (`tdp1_` + 43 base64url characters). Zeroised on drop,
/// redacted in `Debug`, sent only in the `TDrive-Pairing-Token` header.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingToken(Zeroizing<String>);

impl PairingToken {
    /// The token, for the request header. Never log it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    fn from_server(token: SecretString) -> Result<Self, ApiError> {
        let ok = token.0.strip_prefix("tdp1_").is_some_and(|body| {
            body.len() == 43
                && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if ok {
            Ok(Self(token.0))
        } else {
            Err(ApiError::violation(Violation::InvalidField("claim_token")))
        }
    }
}

impl fmt::Debug for PairingToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingToken(<redacted>)")
    }
}

/// The server's hint whether the TV and the phone share a network (weak evidence, honest
/// servers only; the phone warns unless it is `Same`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkHint {
    /// Same public IPv4 address or IPv6 /64.
    Same,
    /// Different public addresses.
    Different,
    /// Private, loopback or forwarded addresses; cannot tell.
    Unknown,
}

impl NetworkHint {
    fn from_wire(value: &str) -> Self {
        match value {
            "same" => Self::Same,
            "different" => Self::Different,
            // Anything else gives no assurance, like `unknown`.
            _ => Self::Unknown,
        }
    }
}

/// The six-digit code the TV shows. Zeroised on drop, redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode(Zeroizing<String>);

impl PairingCode {
    /// The six digits, e.g. `"048213"`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// For display: `"048 213"`.
    #[must_use]
    pub fn grouped(&self) -> String {
        let (a, b) = self.0.split_at(3.min(self.0.len()));
        format!("{a} {b}")
    }

    fn from_code(code: &ConfirmationCode) -> Self {
        Self(Zeroizing::new(code.as_str().to_owned()))
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode(<redacted>)")
    }
}

/// What a TV poll found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TvPollState {
    /// Nobody has scanned the QR yet: keep polling every
    /// [`poll_interval`](TvPairing::poll_interval).
    Waiting,
    /// A phone said hello: show this code ("Enter on your iPhone"), keep polling.
    Code(PairingCode),
    /// The phone approved: call [`claim_and_finish`](TvPairing::claim_and_finish).
    Approved,
    /// The link is unknown, expired, cancelled or used: start over with
    /// [`ApiClient::pairing_begin`].
    Gone,
}

/// The result of a pairing on the new device: what a password sign-in returns, the storage
/// connection already opened, and the account's e-mail (the server's, checked equal to the
/// approver's).
pub struct PairedSignIn {
    /// As [`ApiClient::login`] returns it: the session is saved in the session store; the
    /// device name (from the [`DeviceInfo`] given to [`ApiClient::pairing_begin`]) was set if
    /// [`SignedIn::device_name_error`] is `None`.
    pub signed_in: SignedIn,
    /// The account's e-mail address as `GET /v1/account` reports it (equal, ignoring case, to
    /// the one in the grant).
    pub email: String,
    /// The storage connection, opened with the master key (the TV needs one, §1.10.6 step 5).
    pub storage: StorageConnection,
    /// The device that approved.
    pub approver_device_id: DeviceId,
    /// When the approver sealed the grant (unix seconds; informational, not checked).
    pub issued_at: u64,
}

impl fmt::Debug for PairedSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedSignIn")
            .field("signed_in", &self.signed_in)
            .field("email", &"<redacted>")
            .field("storage", &self.storage)
            .field("approver_device_id", &self.approver_device_id)
            .field("issued_at", &self.issued_at)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// The TV

struct TvState {
    expires_at: i64,
    /// The nonce whose code is on screen.
    shown: Option<HelloNonce>,
    approved: bool,
    /// Cancelled, gone, claimed or failed: nothing more to do with this link.
    closed: bool,
}

/// The new device's half. Owns the TV's key pair, the pairing secret and
/// the claim token (all wiped on drop); `Send + Sync`, not `Clone`.
///
/// Loop: show [`payload`](Self::payload) as a QR code, call [`poll`](Self::poll) every
/// [`poll_interval`](Self::poll_interval); on [`TvPollState::Code`] show the code, on
/// [`TvPollState::Approved`] call [`claim_and_finish`](Self::claim_and_finish); on
/// [`TvPollState::Gone`], at [`expires_at`](Self::expires_at) or on an error, drop this and begin
/// again.
pub struct TvPairing {
    client: ApiClient,
    link_id: LinkId,
    path: String,
    token: PairingToken,
    keys: IdentityKeyPair,
    secret: PairingSecret,
    origin: String,
    payload: Zeroizing<String>,
    device: DeviceInfo,
    poll_interval: Duration,
    state: Mutex<TvState>,
}

impl fmt::Debug for TvPairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TvPairing")
            .field("origin", &self.origin)
            .field("expires_at", &self.expires_at())
            .finish_non_exhaustive()
    }
}

impl ApiClient {
    /// The TV's first step: fresh key pair and pairing secret,
    /// `POST /v1/pairing/links` (no session needed). `device` gives the platform, version and
    /// install secret (sent at the claim) and an optional display name (sealed and set after
    /// the claim, as at a password sign-in); its role is ignored (a paired device is always a
    /// viewer). `tv_name` goes into the QR only (at most 64 bytes; longer names are cut and
    /// control characters replaced).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for a bad version, [`ApiError::RateLimited`],
    /// [`ApiError::PairingBusy`], transport errors, [`ApiError::ProtocolViolation`].
    pub async fn pairing_begin(
        &self,
        device: &DeviceInfo,
        tv_name: &str,
        cancel: &CancelToken,
    ) -> Result<TvPairing, ApiError> {
        ClientIdentity::new(device.platform, &device.client_version)?;
        let origin = self.inner.config.server.origin();
        if !is_canonical_origin(&origin, true) {
            return Err(ApiError::InvalidInput("server address cannot be paired with"));
        }
        let keys = crypto::generate_tv_key_pair(&mut OsRandom)?;
        let secret = PairingSecret::generate(&mut OsRandom)?;
        let body = PairingCreateBody {
            protocol: 1,
            role: DeviceRole::Viewer.as_str(),
            device: PairingDeviceIn {
                platform: device.platform.as_str(),
                client_version: &device.client_version,
            },
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/pairing/links", Auth::None, &body, limit)?;
        let out: PairingCreatedOut = self.call(&call, cancel).await?.json()?;
        let link_id: LinkId = field_id("link_id", &out.link_id)?;
        let token = PairingToken::from_server(out.claim_token)?;
        if out.expires_at <= 0 {
            return Err(ApiError::violation(Violation::InvalidField("expires_at")));
        }
        if !(1..=MAX_POLL_INTERVAL).contains(&out.poll_interval) {
            return Err(ApiError::violation(Violation::InvalidField("poll_interval")));
        }
        let payload = PairingPayload {
            link_id,
            tv_public_key: keys.public_key(),
            secret: PairingSecret::from_bytes(*secret.expose_secret()),
            server_origin: origin.clone(),
            tv_name: sanitize_tv_name(tv_name),
        }
        .format()
        .map_err(|_| ApiError::Internal("pairing payload"))?;
        Ok(TvPairing {
            client: self.clone(),
            link_id,
            path: format!("/pairing/links/{link_id}"),
            token,
            keys,
            secret,
            origin,
            payload,
            device: device.clone(),
            poll_interval: Duration::from_secs(out.poll_interval.unsigned_abs()),
            state: Mutex::new(TvState {
                expires_at: out.expires_at,
                shown: None,
                approved: false,
                closed: false,
            }),
        })
    }
}

impl TvPairing {
    /// The QR text (`TDPAIR1.…`). Contains the pairing secret: show it, never log it.
    #[must_use]
    pub fn payload(&self) -> Zeroizing<String> {
        self.payload.clone()
    }

    /// When the link expires (unix seconds, from the latest answer). Start over then.
    #[must_use]
    pub fn expires_at(&self) -> i64 {
        lock(&self.state).expires_at
    }

    /// How often to poll (the server's `poll_interval`).
    #[must_use]
    pub fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    fn close(&self) {
        let mut s = lock(&self.state);
        s.closed = true;
        s.approved = false;
    }

    /// Closes the link and deletes it on the server (best effort) before returning `err`.
    async fn abort(&self, err: ApiError, cancel: &CancelToken) -> ApiError {
        self.close();
        let _ = self.delete(cancel).await;
        err
    }

    /// `GET /v1/pairing/links/{id}`. A `hello` computes the code
    /// (keys.md §3.2); the same nonce later shows the same code; `approved` counts only for the
    /// nonce whose code is shown.
    ///
    /// # Errors
    ///
    /// [`ApiError::PairingProtocol`] when the link leaves its order (a new nonce after a code
    /// was shown, `approved` without a shown code, back to `waiting`); the link was then
    /// deleted. [`ApiError::RateLimited`], transport errors, [`ApiError::ProtocolViolation`].
    pub async fn poll(&self, cancel: &CancelToken) -> Result<TvPollState, ApiError> {
        if lock(&self.state).closed {
            return Ok(TvPollState::Gone);
        }
        let mut call = Call::get(self.path.clone(), self.client.inner.config.limits.json_bytes);
        call.auth = Auth::Pairing(self.token.clone());
        let out: PairingPollOut = match self.client.call(&call, cancel).await {
            Ok(reply) => reply.json()?,
            Err(ApiError::PairingExpired) => {
                self.close();
                return Ok(TvPollState::Gone);
            }
            Err(e) => return Err(e),
        };
        if out.expires_at <= 0 {
            return Err(ApiError::violation(Violation::InvalidField("expires_at")));
        }
        let nonce = match (out.state.as_str(), out.hello_nonce.as_deref()) {
            ("waiting", None) => None,
            ("hello" | "approved", Some(n)) => {
                let bytes = field_b64("hello_nonce", n, HELLO_NONCE_LEN)?;
                Some(
                    HelloNonce::from_slice(&bytes)
                        .map_err(|_| ApiError::violation(Violation::InvalidField("hello_nonce")))?,
                )
            }
            _ => return Err(ApiError::violation(Violation::InvalidField("state"))),
        };
        let approved = out.state == "approved";
        let outcome = {
            let mut s = lock(&self.state);
            if s.closed {
                return Ok(TvPollState::Gone);
            }
            s.expires_at = out.expires_at;
            match (nonce, s.shown) {
                (None, None) => Ok(TvPollState::Waiting),
                (None, Some(_)) => Err("the link went back to waiting"),
                (Some(n), Some(shown)) if n != shown => Err("a new hello after the code was shown"),
                (Some(_), None) if approved => Err("approved before a code was shown"),
                (Some(n), _) if approved => {
                    debug_assert_eq!(Some(n), s.shown);
                    s.approved = true;
                    Ok(TvPollState::Approved)
                }
                (Some(n), _) => {
                    s.shown = Some(n);
                    let code = crypto::confirmation_code(
                        &self.secret,
                        &self.link_id,
                        &n,
                        &self.keys.public_key(),
                        &self.origin,
                    );
                    Ok(TvPollState::Code(PairingCode::from_code(&code)))
                }
            }
        };
        match outcome {
            Ok(state) => Ok(state),
            Err(what) => Err(self.abort(ApiError::PairingProtocol(what), cancel).await),
        }
    }

    /// Claims the device and finishes the sign-in, only after
    /// [`poll`](Self::poll) answered [`TvPollState::Approved`]. Checks, in order: the grant
    /// opens with this TV's key, the pairing secret, the link, the answer's account id and this
    /// client's origin (keys.md §3.2) and names that account; the identity key derived from the
    /// master key is the served one; the floors for the account are raised to the grant's and
    /// the served key-bundle and storage-connection versions, op-log head and compaction point
    /// are at least them; a storage connection exists and opens with the master key;
    /// `GET /v1/account` with the new session names the same account and the grant's e-mail.
    /// Only then are the floors raised and the session saved; the device name is set last.
    /// On any failure after the claim the new device is deleted with its new session (best
    /// effort) and nothing is saved. Single use: the link is closed whatever happens.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] before `Approved`, [`ApiError::PairingExpired`] (gone),
    /// [`ApiError::PairingNoStorage`], [`ApiError::DeviceLimit`], [`ApiError::AccountDisabled`],
    /// [`ApiError::ProtocolViolation`] (grant, key bundle, floors, e-mail), transport errors.
    pub async fn claim_and_finish(&self, cancel: &CancelToken) -> Result<PairedSignIn, ApiError> {
        {
            let mut s = lock(&self.state);
            if s.closed {
                return Err(ApiError::PairingExpired);
            }
            if !s.approved {
                return Err(ApiError::InvalidInput("claim only after the TV saw Approved"));
            }
            s.closed = true;
        }
        let install_tag = self.device.install_secret.as_ref().map(|s| b64(s.as_bytes()));
        let body = PairingClaimBody {
            device: PairingClaimDeviceIn {
                platform: self.device.platform.as_str(),
                client_version: &self.device.client_version,
                install_tag,
            },
        };
        let limit = self.client.inner.config.limits.json_bytes;
        let mut call =
            Call::send(Method::Post, format!("{}/claim", self.path), Auth::None, &body, limit)?;
        call.auth = Auth::Pairing(self.token.clone());
        let reply = self.client.call(&call, cancel).await?;
        let out: SignedInOut = reply.json()?;
        let grant: PairingGrantOut = reply.json()?;
        drop(reply);
        // From here on the server has created a device: remove it again on any failure.
        let new_session = SessionToken::from_server(out.session.token.clone()).ok();
        match self.finish_claim(out, &grant.grant, cancel).await {
            Ok(paired) => Ok(paired),
            Err(err) => {
                if let Some(token) = new_session {
                    let mut call = Call::empty(Method::Delete, "/devices/current", limit);
                    call.auth = Auth::Token(token);
                    let _ = self.client.call(&call, &CancelToken::new()).await;
                }
                Err(err)
            }
        }
    }

    async fn finish_claim(
        &self,
        out: SignedInOut,
        grant: &SecretString,
        cancel: &CancelToken,
    ) -> Result<PairedSignIn, ApiError> {
        let client = &self.client;
        let answer = client.parse_sign_in(out)?;
        let sealed = Zeroizing::new(field_b64("grant", &grant.0, SEALED_GRANT_LEN)?);
        if sealed.len() != SEALED_GRANT_LEN {
            return Err(ApiError::violation(Violation::InvalidField("grant")));
        }
        let GrantPlaintext { account_id, master_key, floors, approver_device_id, issued_at, email } =
            crypto::open_grant(
                &self.keys,
                &self.secret,
                &self.link_id,
                &answer.account_id,
                &self.origin,
                &sealed,
            )
            .map_err(|_| pairing_violation("grant does not open"))?;
        if account_id != answer.account_id {
            // `open_grant` already checks this; kept so the binding is visible here.
            return Err(pairing_violation("grant does not open"));
        }
        let kept = client.check_sign_in(&answer, &master_key, Some(&floors))?;
        let blob = answer.storage_connection.as_ref().ok_or(ApiError::PairingNoStorage)?;
        let storage = crate::keymaterial::open(&master_key.metadata_key(), account_id, blob)?;
        let mut call = Call::get("/account", client.inner.config.limits.json_bytes);
        call.auth = Auth::Token(answer.token.clone());
        let account: AccountOut = client.call(&call, cancel).await?.json()?;
        if field_id::<AccountId>("account_id", &account.account_id)? != account_id {
            return Err(ApiError::violation(Violation::InvalidField("account_id")));
        }
        if account.email.len() > 254 || account.email.to_lowercase() != email.to_lowercase() {
            return Err(pairing_violation("e-mail differs from the approver's"));
        }
        let mut signed_in = client.commit_sign_in(answer, master_key, kept)?;
        signed_in.device_name_error = client
            .name_new_device(
                &signed_in.master_key,
                signed_in.account_id,
                signed_in.device_id,
                &self.device,
                cancel,
            )
            .await;
        Ok(PairedSignIn { signed_in, email: account.email, storage, approver_device_id, issued_at })
    }

    /// Cancels the link (`DELETE` with the claim token); a link that is already gone counts as
    /// cancelled. Use it when the TV leaves the pairing screen.
    ///
    /// # Errors
    ///
    /// Transport errors, [`ApiError::RateLimited`].
    pub async fn cancel(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        if lock(&self.state).closed {
            return Ok(());
        }
        self.close();
        self.delete(cancel).await
    }

    async fn delete(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        let mut call = Call::empty(
            Method::Delete,
            self.path.clone(),
            self.client.inner.config.limits.json_bytes,
        );
        call.auth = Auth::Pairing(self.token.clone());
        match self.client.call(&call, cancel).await {
            Ok(_) | Err(ApiError::PairingExpired) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The phone

/// What the phone shows on "Add this TV?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRequestInfo {
    /// The TV's platform as it registered (`other` for tvOS).
    pub platform: String,
    /// The TV's app version.
    pub client_version: String,
    /// The role the TV will get (always [`DeviceRole::Viewer`]; checked).
    pub role: DeviceRole,
    /// Whether the server saw both on one network; warn unless [`NetworkHint::Same`].
    pub network: NetworkHint,
    /// When the TV created the link (unix seconds).
    pub created_at: i64,
    /// When the link expires (unix seconds).
    pub expires_at: i64,
    /// The TV's name from the QR: **untrusted**, sanitised, show it in quotes.
    pub tv_name: String,
}

struct PhoneState {
    misses: u8,
    confirmed: bool,
    closed: bool,
    /// The sealed approval, kept so a retry sends the byte-identical body.
    body: Option<Zeroizing<Vec<u8>>>,
    /// The pairing secret until the grant is sealed or the approval ends (wiped then).
    secret: Option<PairingSecret>,
    /// The expected code until it was accepted or the approval ends.
    code: Option<ConfirmationCode>,
}

impl PhoneState {
    /// Ends the approval: wipes the secret, the code and the cached body.
    fn close(&mut self) {
        self.closed = true;
        self.body = None;
        self.secret = None;
        self.code = None;
    }
}

/// The approving device's half, after a successful hello.
/// Owns the pairing secret and the code (wiped on drop); `Send + Sync`, not `Clone`.
///
/// Order: show [`info`](Self::info); [`check_code`](Self::check_code) with what the person
/// typed (three tries); device-owner authentication (the app's); [`approve`](Self::approve).
/// [`cancel`](Self::cancel) whenever the person backs out.
pub struct PhoneApproval {
    client: ApiClient,
    link_id: LinkId,
    path: String,
    tv_public_key: IdentityPublicKey,
    origin: String,
    nonce: HelloNonce,
    challenge: Vec<u8>,
    account_id: AccountId,
    device_id: DeviceId,
    info: PairingRequestInfo,
    state: Mutex<PhoneState>,
}

impl fmt::Debug for PhoneApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneApproval").field("info", &self.info).finish_non_exhaustive()
    }
}

impl ApiClient {
    /// The phone's first steps with a fresh hello nonce: see
    /// [`pairing_inspect_with_nonce`](Self::pairing_inspect_with_nonce).
    ///
    /// # Errors
    ///
    /// As [`pairing_inspect_with_nonce`](Self::pairing_inspect_with_nonce).
    pub async fn pairing_inspect(
        &self,
        payload: &str,
        cancel: &CancelToken,
    ) -> Result<PhoneApproval, ApiError> {
        let nonce = HelloNonce::random(&mut OsRandom)?;
        self.pairing_inspect_with_nonce(payload, nonce, cancel).await
    }

    /// Parses the scanned `payload` (with [`ClientConfig::allow_loopback_http`]), refuses one for
    /// another server **before any request**, then sends `hello` with `nonce` on the stored
    /// (full) session and checks the answer: role `viewer`, an 80-byte challenge (otherwise the
    /// link is cancelled). A lost answer is retried with the same nonce (the server replays
    /// it). To scan the same QR again after a failure that may have reached the server, pass
    /// the same nonce again (a new one gets [`ApiError::PairingState`]): draw it with
    /// [`HelloNonce::random`] and keep it per link ([`PairingPayload::link_id`]).
    ///
    /// [`ClientConfig::allow_loopback_http`]: crate::ClientConfig::allow_loopback_http
    ///
    /// # Errors
    ///
    /// [`ApiError::PairingPayload`], [`ApiError::PairingWrongServer`] (no request made),
    /// [`ApiError::NotSignedIn`], [`ApiError::ViewOnlyDevice`], [`ApiError::PairingExpired`],
    /// [`ApiError::PairingInUse`], [`ApiError::PairingState`], [`ApiError::NoIdentityKey`],
    /// [`ApiError::RateLimited`], [`ApiError::ProtocolViolation`], session and transport errors.
    pub async fn pairing_inspect_with_nonce(
        &self,
        payload: &str,
        nonce: HelloNonce,
        cancel: &CancelToken,
    ) -> Result<PhoneApproval, ApiError> {
        let config = &self.inner.config;
        let payload = PairingPayload::parse(payload, config.allow_loopback_http)
            .map_err(ApiError::PairingPayload)?;
        if payload.server_origin != config.server.origin() {
            return Err(ApiError::PairingWrongServer {
                host: payload.server_authority().to_owned(),
            });
        }
        let session = self.stored_session()?;
        let PairingPayload { link_id, tv_public_key, secret, server_origin, tv_name } = payload;
        let path = format!("/pairing/links/{link_id}");
        let encoded = b64(nonce.as_bytes());
        let body = PairingHelloBody { hello_nonce: &encoded };
        let limit = config.limits.json_bytes;
        let call = Call::send(Method::Post, format!("{path}/hello"), Auth::Session, &body, limit)?;
        let out: PairingHelloOut = self.call(&call.retrying(), cancel).await?.json()?;
        let checked = (|| {
            if out.role != DeviceRole::Viewer.as_str() {
                return Err(pairing_violation("not a viewer"));
            }
            let challenge = field_b64("challenge", &out.challenge, SEALED_CHALLENGE_LEN)
                .ok()
                .filter(|c| c.len() == SEALED_CHALLENGE_LEN)
                .ok_or_else(|| pairing_violation("challenge length"))?;
            if out.device.platform.is_empty()
                || out.device.platform.len() > 32
                || out.device.client_version.len() > 64
                || out.created_at <= 0
                || out.expires_at <= 0
            {
                return Err(ApiError::violation(Violation::InvalidField("hello")));
            }
            Ok(challenge)
        })();
        let challenge = match checked {
            Ok(c) => c,
            Err(e) => {
                let _ = delete_as_phone(self, &path, cancel).await;
                return Err(e);
            }
        };
        let code =
            crypto::confirmation_code(&secret, &link_id, &nonce, &tv_public_key, &server_origin);
        let info = PairingRequestInfo {
            platform: sanitize_tv_name(&out.device.platform),
            client_version: sanitize_tv_name(&out.device.client_version),
            role: DeviceRole::Viewer,
            network: NetworkHint::from_wire(&out.network),
            created_at: out.created_at,
            expires_at: out.expires_at,
            tv_name,
        };
        Ok(PhoneApproval {
            client: self.clone(),
            link_id,
            path,
            tv_public_key,
            origin: server_origin,
            nonce,
            challenge,
            account_id: session.account_id,
            device_id: session.device_id,
            info,
            state: Mutex::new(PhoneState {
                misses: 0,
                confirmed: false,
                closed: false,
                body: None,
                secret: Some(secret),
                code: Some(code),
            }),
        })
    }
}

/// `DELETE /v1/pairing/links/{id}` with the stored (hello) session; gone counts as done.
async fn delete_as_phone(
    client: &ApiClient,
    path: &str,
    cancel: &CancelToken,
) -> Result<(), ApiError> {
    let call = Call::empty(Method::Delete, path.to_owned(), client.inner.config.limits.json_bytes);
    match client.call(&call, cancel).await {
        Ok(_) | Err(ApiError::PairingExpired) => Ok(()),
        Err(e) => Err(e),
    }
}

impl PhoneApproval {
    /// What to show on "Add this TV?".
    #[must_use]
    pub fn info(&self) -> &PairingRequestInfo {
        &self.info
    }

    /// The hello nonce this approval used (keep it to scan the same QR again, see
    /// [`ApiClient::pairing_inspect_with_nonce`]).
    #[must_use]
    pub fn hello_nonce(&self) -> HelloNonce {
        self.nonce
    }

    /// Whether the typed code was accepted.
    #[must_use]
    pub fn code_confirmed(&self) -> bool {
        lock(&self.state).confirmed
    }

    /// Wrong codes typed so far.
    #[must_use]
    pub fn code_misses(&self) -> u8 {
        lock(&self.state).misses
    }

    /// Carries the wrong codes of an earlier approval for the same link (the same QR scanned
    /// again): the three tries of the pairing protocol are per link, not per scan.
    /// Never lowers the count.
    pub fn carry_code_misses(&self, earlier: u8) {
        let mut s = lock(&self.state);
        s.misses = s.misses.max(earlier.min(CODE_TRIES));
    }

    /// Compares the typed code (spaces ignored) with the one this phone computes, in constant
    /// time. The third wrong code cancels the link.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for anything but six digits (not counted),
    /// [`ApiError::PairingCodeMismatch`] with the tries left (at `0` the link was cancelled),
    /// [`ApiError::PairingExpired`] once cancelled.
    pub async fn check_code(&self, typed: &str, cancel: &CancelToken) -> Result<(), ApiError> {
        let typed: Zeroizing<String> =
            Zeroizing::new(typed.chars().filter(|c| !c.is_whitespace()).collect());
        if typed.len() != 6 || !typed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ApiError::InvalidInput("the code has 6 digits"));
        }
        let remaining = {
            let mut s = lock(&self.state);
            if s.closed {
                return Err(ApiError::PairingExpired);
            }
            if s.confirmed {
                return Ok(());
            }
            if s.code.as_ref().is_some_and(|c| c.matches(&typed)) {
                s.confirmed = true;
                s.code = None;
                return Ok(());
            }
            s.misses += 1;
            let remaining = CODE_TRIES.saturating_sub(s.misses);
            if remaining == 0 {
                s.close();
            }
            remaining
        };
        if remaining == 0 {
            let _ = delete_as_phone(&self.client, &self.path, cancel).await;
        }
        Err(ApiError::PairingCodeMismatch { remaining })
    }

    /// Approves, after [`check_code`](Self::check_code)
    /// accepted the code and the app's device-owner authentication: opens the challenge with the
    /// identity key derived from `master_key` and this device's id, seals the grant (this
    /// account, `master_key`, this client's [`floors`](ApiClient::floors), this device, now,
    /// `email` — give the account's address as the server reports it,
    /// [`ApiClient::account`]) and sends it with the response. A retry after a lost answer sends
    /// the byte-identical body (the server answers `204` again while the TV has not claimed).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] before the code was accepted or for an e-mail over 254 bytes,
    /// [`ApiError::ProtocolViolation`] with `"challenge does not open"` (wrong master key or a
    /// misbehaving server; the link is cancelled), [`ApiError::PairingProofInvalid`],
    /// [`ApiError::DeviceLimit`], [`ApiError::PairingExpired`], [`ApiError::ViewOnlyDevice`],
    /// [`ApiError::RateLimited`], session and transport errors (retry).
    pub async fn approve(
        &self,
        master_key: &MasterKey,
        email: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let email = email.trim();
        if email.is_empty() || email.len() > crypto::MAX_EMAIL_LEN {
            return Err(ApiError::InvalidInput("e-mail address"));
        }
        let existing = {
            let s = lock(&self.state);
            if s.closed {
                return Err(ApiError::PairingExpired);
            }
            if !s.confirmed {
                return Err(ApiError::InvalidInput("check the code first"));
            }
            s.body.clone()
        };
        let body = match existing {
            Some(body) => body,
            None => match self.seal(master_key, email) {
                Ok(body) => {
                    let mut s = lock(&self.state);
                    s.body = Some(body.clone());
                    // Sealed once; a retry resends the body, so the secret is no longer needed.
                    s.secret = None;
                    drop(s);
                    body
                }
                Err(e) => {
                    lock(&self.state).close();
                    let _ = delete_as_phone(&self.client, &self.path, cancel).await;
                    return Err(e);
                }
            },
        };
        let call = Call {
            method: Method::Post,
            path: format!("{}/approve", self.path),
            auth: Auth::Session,
            body: Some(body),
            retry: true,
            limit: self.client.inner.config.limits.json_bytes,
            timeout: None,
        };
        match self.client.call(&call, cancel).await {
            Ok(_) => Ok(()),
            Err(e) => {
                if matches!(
                    e,
                    ApiError::PairingProofInvalid
                        | ApiError::DeviceLimit
                        | ApiError::PairingExpired
                        | ApiError::PairingState
                        | ApiError::ViewOnlyDevice
                        | ApiError::InvalidRequest
                ) {
                    lock(&self.state).close();
                }
                Err(e)
            }
        }
    }

    /// Opens the challenge and builds the approval body.
    fn seal(&self, master_key: &MasterKey, email: &str) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let identity = master_key.identity();
        let c = crypto::open_challenge(&identity, &self.link_id, &self.device_id, &self.challenge)
            .map_err(|_| pairing_violation("challenge does not open"))?;
        let f = self.client.floors();
        let floors = if f.account == Some(self.account_id) {
            GrantFloors {
                key_bundle_version: f.key_bundle_version,
                storage_connection_version: f.storage_connection_version,
                op_head: f.op_head,
                compacted_through: f.compacted_through,
            }
        } else {
            GrantFloors::default()
        };
        let plaintext = GrantPlaintext {
            account_id: self.account_id,
            master_key: master_key.clone(),
            floors,
            approver_device_id: self.device_id,
            issued_at: now(),
            email: Zeroizing::new(email.to_owned()),
        };
        let secret = lock(&self.state).secret.clone().ok_or(ApiError::PairingExpired)?;
        let grant = Zeroizing::new(crypto::seal_grant(
            &self.tv_public_key,
            &secret,
            &self.link_id,
            &self.origin,
            &plaintext,
            &mut OsRandom,
        )?);
        drop(secret);
        let response = crypto::challenge_response(&c, &self.link_id, &grant);
        let grant = b64_secret(&grant);
        let response = b64_secret(&response);
        json_body(&PairingApproveBody { grant: &grant, response: &response })
    }

    /// Cancels the link (`DELETE` with this session); a link already gone counts as cancelled.
    ///
    /// # Errors
    ///
    /// Session and transport errors.
    pub async fn cancel(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        {
            let mut s = lock(&self.state);
            if s.closed {
                return Ok(());
            }
            s.close();
        }
        delete_as_phone(&self.client, &self.path, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_tokens_are_redacted() {
        let code = PairingCode(Zeroizing::new("048213".into()));
        assert_eq!(code.grouped(), "048 213");
        assert!(!format!("{code:?}").contains("048"));
        assert!(!format!("{:?}", TvPollState::Code(code)).contains("048"));
        let token = PairingToken::from_server(SecretString(Zeroizing::new(format!(
            "tdp1_{}",
            "x".repeat(43)
        ))))
        .unwrap();
        assert!(!format!("{token:?}").contains("xxx"));
        for bad in ["tdp1_short", "tds1_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", ""] {
            assert!(PairingToken::from_server(SecretString(Zeroizing::new(bad.into()))).is_err());
        }
    }

    #[test]
    fn network_hints() {
        assert_eq!(NetworkHint::from_wire("same"), NetworkHint::Same);
        assert_eq!(NetworkHint::from_wire("different"), NetworkHint::Different);
        assert_eq!(NetworkHint::from_wire("unknown"), NetworkHint::Unknown);
        assert_eq!(NetworkHint::from_wire("SAME"), NetworkHint::Unknown);
    }
}
