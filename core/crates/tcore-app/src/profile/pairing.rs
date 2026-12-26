// SPDX-License-Identifier: Apache-2.0
//! Pairing by QR code: the TV half ([`PairingOffer`], a signed-out
//! viewer profile pairs itself) and the phone half ([`PairingApproval`], a ready full profile
//! approves a TV). The protocol, its checks and the secrets are `tcore_api::pairing`'s; this
//! module sequences them, persists the result exactly as a password sign-in does and refuses
//! what a profile in its role and state may not do.
//!
//! Nothing pairing-related reaches the secret store or the profile directory before a claim
//! succeeded: the TV's key pair, the pairing secret and the claim token live in the
//! [`TvPairing`] in memory (wiped on drop); after the claim the profile writes the same items a
//! password sign-in writes. Log lines and errors carry outcomes only.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tcore_api::pairing::{
    HelloNonce, LinkId, PairedSignIn, PairingPayload, PairingRequestInfo, PhoneApproval, TvPairing,
    TvPollState,
};
use tcore_api::{ApiError, CancelToken};
use tcore_crypto::OsRandom;
use zeroize::Zeroizing;

use super::{Profile, sanitize_device_name};
use crate::error::{AppError, AppResult};
use crate::status::AccountState;
use crate::storage::ConnectionRecord;

/// How long a TV keeps renewing its QR code before it pauses and waits for a button press.
pub const PAIRING_RENEWAL_BUDGET: Duration = Duration::from_mins(30);
/// How long the phone remembers the hello nonce it used for a link ("Scan again" after a lost
/// answer reuses it; a link lives at most 10 minutes plus the hello extension).
const NONCE_KEEP: Duration = Duration::from_mins(15);
/// Waits between failed attempts to create a link (doubling up to the maximum).
const BEGIN_BACKOFF_MIN: Duration = Duration::from_secs(2);
const BEGIN_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// What the TV shows next ([`PairingOffer::next`]).
#[derive(Clone, PartialEq, Eq)]
pub enum PairingStep {
    /// Show this QR code (a new link: new keys, new secret). `payload` is the complete
    /// `TDPAIR1.…` text and contains the pairing secret: draw it, never log or store it. The
    /// link expires at `expires_at` (unix seconds); the offer renews it by itself.
    ShowQr {
        /// The QR text.
        payload: Zeroizing<String>,
        /// When the link expires (unix seconds).
        expires_at: i64,
    },
    /// A phone scanned the code: show these six digits ("Enter on your iPhone"; group them as
    /// `048 213`).
    ShowCode {
        /// Six ASCII digits.
        code: String,
    },
    /// The phone approved: the TV is claiming its device and checking what it received.
    Finishing,
    /// Paired: the profile is signed in as after a password sign-in (`state` is
    /// [`AccountState::Ready`]; the account always has storage) and synchronising. The offer
    /// is finished.
    Done {
        /// The profile's state.
        state: AccountState,
        /// The account's e-mail address as the server reports it (checked against the one the
        /// phone sealed into the grant): show it, keep it in the app's account record.
        account_email: String,
    },
    /// Renewing for [`PairingOffer::set_renewal_budget`] (30 minutes) without a pairing: the
    /// offer stopped. [`PairingOffer::resume`] (a button press) starts again.
    Paused,
    /// Something failed. When the person can do nothing about it (a server that pairs nothing,
    /// an update needed) the offer is finished ([`next`](PairingOffer::next) then returns
    /// `None`); otherwise the next step is a new [`ShowQr`](Self::ShowQr) (a failed claim,
    /// Show the error as a notice under the new code) or, while the
    /// server is out of reach, a retry after a short wait.
    Failed(AppError),
}

impl std::fmt::Debug for PairingStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShowQr { expires_at, .. } => f
                .debug_struct("ShowQr")
                .field("payload", &"<redacted>")
                .field("expires_at", expires_at)
                .finish(),
            Self::ShowCode { .. } => f.write_str("ShowCode(<redacted>)"),
            Self::Finishing => f.write_str("Finishing"),
            Self::Done { state, .. } => f
                .debug_struct("Done")
                .field("state", state)
                .field("account_email", &"<redacted>")
                .finish(),
            Self::Paused => f.write_str("Paused"),
            Self::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Needs a new link (not before `retry_at`).
    NeedLink,
    /// Showing a QR or a code and polling.
    Polling,
    /// The phone approved: claim next.
    Claiming,
    /// Renewal budget used up; waits for [`PairingOffer::resume`].
    Paused,
    /// Done, failed for good or cancelled.
    Finished,
}

struct OfferState {
    phase: Phase,
    link: Option<TvPairing>,
    /// When the renewal budget started counting (offer start or the last resume).
    since: Instant,
    /// Earliest time of the next poll or link creation.
    wait_until: Option<tokio::time::Instant>,
    backoff: Duration,
    /// The code on screen (only a new code is yielded again).
    shown_code: Option<String>,
}

/// The TV's pairing ([`Profile::pairing_start`]): call [`next`](Self::next) in a loop and show
/// each step. It creates a link, renews it at its expiry or when it vanished, polls at the
/// server's interval (honouring `Retry-After`), shows the code after a phone's hello, and after
/// the approval claims the device, checks it and signs the profile in exactly as a password
/// sign-in does. [`cancel`](Self::cancel) when the screen goes away (dropping the offer cancels
/// too, best effort). `next` and `cancel` may run concurrently: `cancel` ends a pending `next`.
pub struct PairingOffer {
    profile: Profile,
    name: String,
    stop: CancelToken,
    budget_ms: AtomicU64,
    state: tokio::sync::Mutex<OfferState>,
    /// Tests: make the persistence after a successful claim fail once.
    #[cfg(feature = "test-util")]
    fail_after_claim: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for PairingOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingOffer").finish_non_exhaustive()
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Sleeps until `at` unless `stop` fires first (`false` then).
async fn sleep_until(at: Option<tokio::time::Instant>, stop: &CancelToken) -> bool {
    let Some(at) = at else { return !stop.is_cancelled() };
    stop.run(tokio::time::sleep_until(at)).await.is_some()
}

/// The facade's error for a pairing call's `ApiError`.
fn pairing_error(e: ApiError) -> AppError {
    match e {
        // An old server without the pairing routes.
        ApiError::NotFound => AppError::PairingUnavailable,
        other => AppError::from(other),
    }
}

impl PairingOffer {
    fn new(profile: Profile, name: &str) -> Self {
        Self {
            profile,
            name: name.to_owned(),
            stop: CancelToken::new(),
            budget_ms: AtomicU64::new(
                u64::try_from(PAIRING_RENEWAL_BUDGET.as_millis()).unwrap_or(u64::MAX),
            ),
            state: tokio::sync::Mutex::new(OfferState {
                phase: Phase::NeedLink,
                link: None,
                since: Instant::now(),
                wait_until: None,
                backoff: BEGIN_BACKOFF_MIN,
                shown_code: None,
            }),
            #[cfg(feature = "test-util")]
            fail_after_claim: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// How long the offer renews its code before it pauses (default
    /// [`PAIRING_RENEWAL_BUDGET`]). Counts from the start or the last [`resume`](Self::resume).
    pub fn set_renewal_budget(&self, budget: Duration) {
        self.budget_ms
            .store(u64::try_from(budget.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    fn budget(&self) -> Duration {
        Duration::from_millis(self.budget_ms.load(Ordering::SeqCst))
    }

    /// Tests: the next successful claim fails while persisting (as a secret store or storage
    /// failure would), to exercise the pairing protocol.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn fail_after_claim_for_tests(&self) {
        self.fail_after_claim.store(true, Ordering::SeqCst);
    }

    /// The next step to show; `None` once the offer is finished (paired, failed for good,
    /// cancelled) or paused (until [`resume`](Self::resume)). Waits as long as nothing changes
    /// (polling meanwhile).
    #[allow(clippy::too_many_lines, reason = "one state machine reads best in one place")]
    pub async fn next(&self) -> Option<PairingStep> {
        let mut st = self.state.lock().await;
        loop {
            if self.stop.is_cancelled() {
                st.phase = Phase::Finished;
            }
            match st.phase {
                Phase::Finished | Phase::Paused => return None,
                Phase::NeedLink => {
                    if st.since.elapsed() >= self.budget() {
                        st.phase = Phase::Paused;
                        return Some(PairingStep::Paused);
                    }
                    if !sleep_until(st.wait_until.take(), &self.stop).await {
                        continue;
                    }
                    let device = self.profile.pairing_device(&self.name);
                    match self
                        .profile
                        .inner
                        .api
                        .pairing_begin(&device, &self.name, &self.stop)
                        .await
                    {
                        Ok(link) => {
                            let step = PairingStep::ShowQr {
                                payload: link.payload(),
                                expires_at: link.expires_at(),
                            };
                            st.wait_until =
                                Some(tokio::time::Instant::now() + link.poll_interval());
                            st.link = Some(link);
                            st.phase = Phase::Polling;
                            st.backoff = BEGIN_BACKOFF_MIN;
                            st.shown_code = None;
                            return Some(step);
                        }
                        Err(ApiError::Cancelled) => {}
                        Err(e) => {
                            let err = pairing_error(e);
                            match &err {
                                AppError::Offline => {
                                    st.wait_until = Some(tokio::time::Instant::now() + st.backoff);
                                    st.backoff = (st.backoff * 2).min(BEGIN_BACKOFF_MAX);
                                }
                                AppError::RateLimited { retry_after_secs } => {
                                    st.wait_until = Some(
                                        tokio::time::Instant::now()
                                            + Duration::from_secs((*retry_after_secs).max(1)),
                                    );
                                }
                                _ => st.phase = Phase::Finished,
                            }
                            return Some(PairingStep::Failed(err));
                        }
                    }
                }
                Phase::Polling => {
                    let expired =
                        st.link.as_ref().is_none_or(|link| unix_now() >= link.expires_at());
                    if expired {
                        // The link is gone at its expiry; nothing to delete.
                        st.link = None;
                        st.phase = Phase::NeedLink;
                        continue;
                    }
                    if !sleep_until(st.wait_until.take(), &self.stop).await {
                        continue;
                    }
                    let Some(link) = st.link.as_ref() else { continue };
                    let interval = link.poll_interval();
                    let polled = link.poll(&self.stop).await;
                    st.wait_until = Some(tokio::time::Instant::now() + interval);
                    match polled {
                        // Nobody scanned yet; or `cancel` ended the poll (seen at the top).
                        Ok(TvPollState::Waiting) | Err(ApiError::Cancelled) => {}
                        Ok(TvPollState::Code(code)) => {
                            let code = code.as_str().to_owned();
                            if st.shown_code.as_deref() != Some(code.as_str()) {
                                st.shown_code = Some(code.clone());
                                return Some(PairingStep::ShowCode { code });
                            }
                        }
                        Ok(TvPollState::Approved) => {
                            st.phase = Phase::Claiming;
                            return Some(PairingStep::Finishing);
                        }
                        Ok(TvPollState::Gone) => {
                            // Cancelled by the phone, three wrong codes, expired, server
                            // restarted (§1.10.6 step 2): a new link.
                            st.link = None;
                            st.phase = Phase::NeedLink;
                        }
                        Err(ApiError::RateLimited { retry_after }) => {
                            st.wait_until =
                                Some(tokio::time::Instant::now() + retry_after.max(interval));
                        }
                        Err(_) => {
                            // Any other failure (out of order, unreachable after the client's
                            // retries): start over with a new link (§1.10.6 steps 2–4; an
                            // out-of-order link was already deleted).
                            if let Some(link) = st.link.take() {
                                let _ = link.cancel(&CancelToken::new()).await;
                            }
                            st.phase = Phase::NeedLink;
                        }
                    }
                }
                Phase::Claiming => {
                    let Some(link) = st.link.take() else {
                        st.phase = Phase::NeedLink;
                        continue;
                    };
                    #[cfg(feature = "test-util")]
                    let fail = self.fail_after_claim.swap(false, Ordering::SeqCst);
                    #[cfg(not(feature = "test-util"))]
                    let fail = false;
                    let result =
                        self.profile.finish_pairing(&link, &self.name, fail, &self.stop).await;
                    drop(link);
                    match result {
                        Ok((state, account_email)) => {
                            st.phase = Phase::Finished;
                            return Some(PairingStep::Done { state, account_email });
                        }
                        Err(AppError::Cancelled) => st.phase = Phase::Finished,
                        Err(e @ AppError::AlreadySignedIn) => {
                            st.phase = Phase::Finished;
                            return Some(PairingStep::Failed(e));
                        }
                        Err(e) => {
                            // §1.10.6 step 7: everything undone; a new code follows.
                            st.phase = Phase::NeedLink;
                            return Some(PairingStep::Failed(e));
                        }
                    }
                }
            }
        }
    }

    /// After [`PairingStep::Paused`] (a button press): starts renewing again with a fresh
    /// budget; the next [`next`](Self::next) shows a new code. Does nothing otherwise.
    pub async fn resume(&self) {
        let mut st = self.state.lock().await;
        if st.phase == Phase::Paused {
            st.phase = Phase::NeedLink;
            st.since = Instant::now();
            st.wait_until = None;
            st.backoff = BEGIN_BACKOFF_MIN;
        }
    }

    /// Leaves the pairing screen: ends a pending [`next`](Self::next), deletes the live link on
    /// the server (best effort) and wipes its secrets. Idempotent; after it `next` returns
    /// `None`. A claim already under way is undone (its new device deleted).
    pub async fn cancel(&self) {
        self.stop.cancel();
        let mut st = self.state.lock().await;
        st.phase = Phase::Finished;
        if let Some(link) = st.link.take() {
            let _ = link.cancel(&CancelToken::new()).await;
        }
    }
}

impl Drop for PairingOffer {
    fn drop(&mut self) {
        self.stop.cancel();
        let link = self.state.get_mut().link.take();
        if let (Some(link), Ok(rt)) = (link, tokio::runtime::Handle::try_current()) {
            rt.spawn(async move {
                let _ = link.cancel(&CancelToken::new()).await;
            });
        }
    }
}

// -------------------------------------------------------------------------------------------
// The phone

/// The phone's approval of one TV ([`Profile::pairing_inspect`]): show [`info`](Self::info)
/// ("Add this TV?"), [`check_code`](Self::check_code) what the person typed (three tries), let
/// the app confirm the owner (Face ID / passcode), then [`approve`](Self::approve). A lost
/// answer of `approve` can be retried (the same sealed approval is sent again).
/// [`cancel`](Self::cancel) whenever the person backs out.
pub struct PairingApproval {
    profile: Profile,
    link_id: LinkId,
    inner: PhoneApproval,
    /// The account's e-mail from the server, read once for the grant.
    email: Mutex<Option<String>>,
}

impl std::fmt::Debug for PairingApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingApproval").field("info", self.inner.info()).finish_non_exhaustive()
    }
}

impl PairingApproval {
    /// What to show on "Add this TV?": the TV's name from the QR (untrusted, sanitised: show it
    /// in quotes), platform, version, role (always viewer), the network hint (warn unless
    /// `Same`), when the link expires.
    #[must_use]
    pub fn info(&self) -> &PairingRequestInfo {
        self.inner.info()
    }

    /// Compares the typed code (spaces ignored) with the one the TV shows, in constant time.
    ///
    /// # Errors
    ///
    /// [`AppError::PairingCodeMismatch`] (at `remaining: 0` the link was cancelled),
    /// [`AppError::InvalidInput`] for something that is not six digits (not counted),
    /// [`AppError::PairingExpired`] after the third miss, network errors.
    pub async fn check_code(&self, typed: &str) -> AppResult<()> {
        let r = self.inner.check_code(typed, &CancelToken::new()).await;
        if matches!(
            r,
            Err(ApiError::PairingCodeMismatch { remaining: 0 } | ApiError::PairingExpired)
        ) {
            self.profile.forget_nonce(&self.link_id);
        } else if matches!(r, Err(ApiError::PairingCodeMismatch { .. })) {
            // The tries are per link: a scan of the same QR continues the count.
            self.profile.inner.pairing_nonces.note_misses(&self.link_id, self.inner.code_misses());
        }
        r.map_err(pairing_error)
    }

    /// Seals the master key to the TV and approves (after [`check_code`](Self::check_code) and
    /// the app's owner check). The grant carries the account's e-mail as the server reports it
    /// and this device's floors. A retry after a lost answer sends the identical approval.
    ///
    /// # Errors
    ///
    /// [`AppError::ReadOnlyProfile`], [`AppError::PairingExpired`] (link gone, refused, or at
    /// the wrong step), [`AppError::DeviceLimit`], [`AppError::ServerMisbehaved`] (the
    /// challenge did not open: the link was cancelled), [`AppError::Offline`] (retry).
    pub async fn approve(&self) -> AppResult<()> {
        self.profile.ensure_writable()?;
        let cached = self.email.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let email = if let Some(e) = cached {
            e
        } else {
            let e = self
                .profile
                .inner
                .api
                .account(&CancelToken::new())
                .await
                .map_err(pairing_error)?
                .email;
            *self.email.lock().unwrap_or_else(PoisonError::into_inner) = Some(e.clone());
            e
        };
        self.approve_with(&email).await
    }

    /// Tests: approves with `email` in the grant instead of the server's (the TV must refuse).
    ///
    /// # Errors
    ///
    /// As [`approve`](Self::approve).
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub async fn approve_with_email_for_tests(&self, email: &str) -> AppResult<()> {
        self.profile.ensure_writable()?;
        self.approve_with(email).await
    }

    async fn approve_with(&self, email: &str) -> AppResult<()> {
        let mk = self.profile.inner.master_key()?;
        let r = self.inner.approve(&mk, email, &CancelToken::new()).await;
        if !matches!(r, Err(ApiError::Offline | ApiError::Timeout | ApiError::ConnectionLost)) {
            self.profile.forget_nonce(&self.link_id);
        }
        r.map_err(pairing_error)
    }

    /// Backs out: deletes the link (a link already gone counts as cancelled).
    ///
    /// # Errors
    ///
    /// Network errors (the link then expires by itself).
    pub async fn cancel(&self) -> AppResult<()> {
        self.profile.forget_nonce(&self.link_id);
        self.inner.cancel(&CancelToken::new()).await.map_err(pairing_error)
    }
}

// -------------------------------------------------------------------------------------------
// Profile entry points

/// The phone's hello nonces per link (a lost hello answer is retried
/// with the same nonce, also when the person scans the same code again), with the wrong codes
/// typed for the link so far (step 5: three tries per link).
#[derive(Debug, Default)]
pub(crate) struct NonceMemory(Mutex<HashMap<LinkId, (HelloNonce, Instant, u8)>>);

impl NonceMemory {
    /// The link's nonce (drawn on first use) and its wrong codes so far.
    fn get_or_draw(&self, link: LinkId) -> AppResult<(HelloNonce, u8)> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        m.retain(|_, (_, at, _)| at.elapsed() < NONCE_KEEP);
        if let Some((n, _, misses)) = m.get(&link) {
            return Ok((*n, *misses));
        }
        let n = HelloNonce::random(&mut OsRandom)
            .map_err(|_| AppError::Internal("random nonce".into()))?;
        m.insert(link, (n, Instant::now(), 0));
        Ok((n, 0))
    }

    /// Records the wrong codes typed for `link` (never lowers the count).
    fn note_misses(&self, link: &LinkId, misses: u8) {
        if let Some(entry) = self.0.lock().unwrap_or_else(PoisonError::into_inner).get_mut(link) {
            entry.2 = entry.2.max(misses);
        }
    }

    fn forget(&self, link: &LinkId) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).remove(link);
    }
}

impl Profile {
    /// The TV: starts pairing this signed-out viewer profile. `name` is
    /// shown in the QR code (at most 64 bytes, control characters replaced) and becomes the
    /// device's sealed display name. Nothing is sent before the first
    /// [`PairingOffer::next`].
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] on a full profile (only a viewer pairs itself; full devices sign
    /// in with the password), [`AppError::AlreadySignedIn`].
    pub fn pairing_start(&self, name: &str) -> AppResult<PairingOffer> {
        if !self.inner.viewer() {
            return Err(AppError::Rejected("only a viewer profile can be paired".into()));
        }
        if self.inner.api.session()?.is_some() {
            return Err(AppError::AlreadySignedIn);
        }
        Ok(PairingOffer::new(self.clone(), name))
    }

    /// The phone, before scanning (without the passcode check,
    /// which is the app's): this profile may approve a TV. No request.
    ///
    /// # Errors
    ///
    /// [`AppError::ReadOnlyProfile`] on a viewer, [`AppError::NotSignedIn`],
    /// [`AppError::StorageNotConnected`] when the account has no storage yet (the TV could not
    /// use it).
    pub fn pairing_preflight(&self) -> AppResult<()> {
        self.ensure_writable()?;
        if self.inner.api.session()?.is_none() {
            return Err(AppError::NotSignedIn);
        }
        if self.inner.connection()?.is_none() {
            return Err(AppError::StorageNotConnected);
        }
        Ok(())
    }

    /// The phone: reads a scanned TV code and says hello to its link.
    /// Refuses locally, before any request, a profile that may not approve
    /// ([`pairing_preflight`](Self::pairing_preflight)), a text that is not a pairing code and
    /// a code for another server. Scanning the same code again reuses the hello nonce, so a
    /// hello whose answer was lost is replayed instead of refused.
    ///
    /// # Errors
    ///
    /// As [`pairing_preflight`](Self::pairing_preflight); [`AppError::PairingUnreadable`],
    /// [`AppError::PairingWrongServer`], [`AppError::PairingExpired`],
    /// [`AppError::PairingInUse`], [`AppError::RateLimited`], [`AppError::ServerMisbehaved`]
    /// (the answer was not for a viewer or malformed; the link was cancelled), network errors.
    pub async fn pairing_inspect(&self, payload: &str) -> AppResult<PairingApproval> {
        self.pairing_preflight()?;
        let link_id = PairingPayload::parse(payload, self.allows_loopback_http())
            .map_err(|_| AppError::PairingUnreadable)?
            .link_id;
        let (nonce, misses) = self.inner.pairing_nonces.get_or_draw(link_id)?;
        let inner = match self
            .inner
            .api
            .pairing_inspect_with_nonce(payload, nonce, &CancelToken::new())
            .await
        {
            Ok(a) => a,
            Err(e) => {
                if !matches!(e, ApiError::Offline | ApiError::Timeout | ApiError::ConnectionLost) {
                    self.forget_nonce(&link_id);
                }
                return Err(pairing_error(e));
            }
        };
        inner.carry_code_misses(misses);
        Ok(PairingApproval { profile: self.clone(), link_id, inner, email: Mutex::new(None) })
    }

    fn forget_nonce(&self, link: &LinkId) {
        self.inner.pairing_nonces.forget(link);
    }

    /// Whether this profile's server is a loopback `http://` development server (then a TV's
    /// `http` origin is accepted in debug builds).
    pub(crate) fn allows_loopback_http(&self) -> bool {
        self.inner.config.server_url.starts_with("http://")
    }

    /// The descriptor a pairing TV registers with: as a sign-in's, with the display name sealed
    /// and set after the claim.
    fn pairing_device(&self, name: &str) -> tcore_api::DeviceInfo {
        let name = sanitize_device_name(name);
        let device = self.device_info();
        if name.is_empty() { device } else { device.with_display_name(&name) }
    }

    /// Claims the approved link and persists the result as a password sign-in does.
    /// On a failure after the claim everything is undone: the
    /// new device is deleted on the server and nothing stays in the secret store or the profile
    /// directory.
    async fn finish_pairing(
        &self,
        link: &TvPairing,
        name: &str,
        fail_for_tests: bool,
        cancel: &CancelToken,
    ) -> AppResult<(AccountState, String)> {
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.api.session()?.is_some() {
            // Signed in with the password meanwhile.
            let _ = link.cancel(&CancelToken::new()).await;
            return Err(AppError::AlreadySignedIn);
        }
        // tcore-api deletes the new device itself when its own checks fail.
        let paired = link.claim_and_finish(cancel).await.map_err(pairing_error)?;
        let result = if fail_for_tests {
            Err(AppError::SecretStore("injected failure after the claim".into()))
        } else {
            self.persist_paired(&paired, name).await
        };
        match result {
            Ok(state) => Ok((state, paired.email.clone())),
            Err(e) => {
                self.undo_paired_locked().await;
                Err(e)
            }
        }
    }

    async fn persist_paired(&self, paired: &PairedSignIn, name: &str) -> AppResult<AccountState> {
        let record = ConnectionRecord::decode(&paired.storage.plaintext)?;
        let signed = &paired.signed_in;
        // The name was sealed and set after the claim; try again only if that failed.
        let name = if signed.device_name_error.is_some() { name } else { "" };
        self.after_sign_in(
            signed.account_id,
            signed.device_id,
            &signed.master_key,
            Some(record),
            name,
        )
        .await
    }

    /// Undoes a claim whose result could not be kept: removes the new device on the server
    /// with its session (best effort), stops what started, forgets every secret and wipes the
    /// profile directory.
    async fn undo_paired_locked(&self) {
        let _ = self.inner.api.logout(&CancelToken::new()).await;
        self.stop_locked(false).await;
        let _ = self.inner.api.forget_session();
        let _ = self.inner.delete_secrets();
        self.inner.layout.wipe();
        let _ = self.inner.layout.create();
        self.inner.publish_status();
    }
}
