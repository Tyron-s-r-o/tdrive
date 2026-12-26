// SPDX-License-Identifier: Apache-2.0
//! Pairing a TV by QR code for the apps (`tcore_app`'s
//! [`PairingOffer`] and [`PairingApproval`]).
//!
//! The TV (a signed-out viewer profile) calls [`DriveProfile::pairing_start`] and pulls
//! [`PairingOfferHandle::next`] in a loop; the phone (a ready full profile) calls
//! [`DriveProfile::pairing_inspect`] with the scanned text and drives the returned
//! [`PairingApprovalHandle`]. The QR payload and the six-digit code cross the boundary because
//! the TV must draw them; nothing here logs them and every `Debug` hides them. The master key
//! never crosses: the phone's approval seals it inside the core.

use std::sync::Arc;

use tcore_app::{NetworkHint, PairingApproval, PairingOffer, PairingRequestInfo, PairingStep};

use super::{AccountStateKind, DeviceRoleKind, DriveError, DriveProfile, R, cancellable};
use crate::cancel::CancelToken;
use crate::runtime;

// ------------------------------------------------------------------------------------------
// The TV

/// What the TV shows next ([`PairingOfferHandle::next`]).
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PairingStepRecord {
    /// Show this QR code: a new link (new keys, new secret). `payload` is the complete
    /// `TDPAIR1.…` text and contains the pairing secret: draw it, never log or store it. The
    /// link expires at `expires_at` (unix seconds); the offer renews it by itself.
    ShowQr { payload: String, expires_at: i64 },
    /// A phone scanned the code: show these six ASCII digits (group them as `048 213`).
    ShowCode { code: String },
    /// The phone approved: the TV is claiming its device and checking what it received.
    Finishing,
    /// Paired: the profile is signed in as after a password sign-in (`state` is `Ready`) and
    /// synchronising; `account_email` is the account's address as the server reports it. The
    /// offer is finished.
    Done { state: AccountStateKind, account_email: String },
    /// Renewed for 30 minutes without a pairing: the offer stopped ([`PairingOfferHandle::next`]
    /// returns `None`) until [`PairingOfferHandle::resume`] (a button press).
    Paused,
    /// Something failed. When the person can do nothing about it (a server that pairs nothing,
    /// an update needed, the profile signed in meanwhile) the offer is finished (`next` then
    /// returns `None`); otherwise the next step is a new `ShowQr` (a failed claim: show the
    /// error as a notice under the new code) or, while the server is out of reach, a retry
    /// after a short wait.
    Failed { error: DriveError },
}

impl std::fmt::Debug for PairingStepRecord {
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
            Self::Failed { error } => f.debug_struct("Failed").field("error", error).finish(),
        }
    }
}

impl From<PairingStep> for PairingStepRecord {
    fn from(step: PairingStep) -> Self {
        match step {
            // The core's copy is zeroised when `payload` drops here; the FFI copy cannot be.
            PairingStep::ShowQr { payload, expires_at } => {
                Self::ShowQr { payload: payload.as_str().to_owned(), expires_at }
            }
            PairingStep::ShowCode { code } => Self::ShowCode { code },
            PairingStep::Finishing => Self::Finishing,
            PairingStep::Done { state, account_email } => {
                Self::Done { state: state.into(), account_email }
            }
            PairingStep::Paused => Self::Paused,
            PairingStep::Failed(e) => Self::Failed { error: e.into() },
        }
    }
}

/// The TV's pairing ([`DriveProfile::pairing_start`]): call [`next`](Self::next) in a loop and
/// show each step. Dropping the handle cancels the pairing (the live link is deleted on the
/// server, its secrets wiped).
#[derive(uniffi::Object)]
pub struct PairingOfferHandle {
    offer: Arc<PairingOffer>,
}

impl std::fmt::Debug for PairingOfferHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingOfferHandle")
    }
}

impl Drop for PairingOfferHandle {
    fn drop(&mut self) {
        // The core's own `Drop` deletes the link only from inside a Tokio context, which a
        // foreign thread does not have: cancel on the core runtime instead.
        let offer = Arc::clone(&self.offer);
        runtime::spawn_detached(async move { offer.cancel().await });
    }
}

#[uniffi::export]
impl PairingOfferHandle {
    /// The next step to show; `None` once the offer is finished (paired, failed for good,
    /// cancelled) or paused (until [`resume`](Self::resume)). Waits as long as nothing changes
    /// (polling meanwhile). Cancelling `token` cancels the whole pairing (as
    /// [`cancel`](Self::cancel)), never half a claim; the call then fails with
    /// [`DriveError::Cancelled`] (unless the pairing had just finished: then `Done`).
    ///
    /// # Errors
    ///
    /// [`DriveError::Cancelled`]. Failures of the pairing itself are a
    /// [`PairingStepRecord::Failed`] step.
    pub async fn next(&self, token: Arc<CancelToken>) -> R<Option<PairingStepRecord>> {
        let offer = Arc::clone(&self.offer);
        runtime::spawn(async move {
            let next = offer.next();
            tokio::pin!(next);
            tokio::select! {
                step = &mut next => Ok(step.map(Into::into)),
                () = token.cancelled() => {
                    // `next` holds the offer's lock until it sees the cancellation, so the
                    // cancel runs beside it rather than in place of polling it.
                    let cancelling = Arc::clone(&offer);
                    runtime::spawn_detached(async move { cancelling.cancel().await });
                    match next.await {
                        Some(done @ PairingStep::Done { .. }) => Ok(Some(done.into())),
                        _ => Err(DriveError::Cancelled),
                    }
                }
            }
        })
        .await
    }

    /// After [`PairingStepRecord::Paused`] (a button press): starts renewing again with a fresh
    /// 30 minutes; the next [`next`](Self::next) shows a new code. Does nothing otherwise.
    pub async fn resume(&self) {
        let offer = Arc::clone(&self.offer);
        runtime::spawn(async move { offer.resume().await }).await;
    }

    /// Leaves the pairing screen: ends a pending [`next`](Self::next), deletes the live link on
    /// the server (best effort) and wipes its secrets; a claim under way is undone. Returns at
    /// once (the work continues on the core runtime); idempotent; afterwards `next` returns
    /// `None`.
    pub fn cancel(&self) {
        let offer = Arc::clone(&self.offer);
        runtime::spawn_detached(async move { offer.cancel().await });
    }
}

// ------------------------------------------------------------------------------------------
// The phone

/// Whether the server saw the phone and the TV on one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PairingNetworkKind {
    /// Same public address: no warning.
    Same,
    /// Different public addresses: warn.
    Different,
    /// The server cannot tell (private or forwarded addresses): warn.
    Unknown,
}

impl From<NetworkHint> for PairingNetworkKind {
    fn from(hint: NetworkHint) -> Self {
        match hint {
            NetworkHint::Same => Self::Same,
            NetworkHint::Different => Self::Different,
            NetworkHint::Unknown => Self::Unknown,
        }
    }
}

/// What the phone shows about the TV it is asked to add ("Add this TV?").
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PairingRequestRecord {
    /// The TV's name from its QR code: **untrusted** (sanitised by the core); show it in quotes.
    pub tv_name: String,
    /// The TV's platform as it registered (`other` for tvOS).
    pub platform: String,
    /// The TV's app version.
    pub client_version: String,
    /// The role the TV gets (always [`DeviceRoleKind::Viewer`]; the core checks it).
    pub role: DeviceRoleKind,
    /// Whether the server saw both on one network; warn unless `Same`.
    pub network: PairingNetworkKind,
    /// When the TV created its code (unix seconds).
    pub created_at: i64,
    /// When the TV's code expires (unix seconds).
    pub expires_at: i64,
}

impl From<&PairingRequestInfo> for PairingRequestRecord {
    fn from(i: &PairingRequestInfo) -> Self {
        Self {
            tv_name: i.tv_name.clone(),
            platform: i.platform.clone(),
            client_version: i.client_version.clone(),
            role: i.role.into(),
            network: i.network.into(),
            created_at: i.created_at,
            expires_at: i.expires_at,
        }
    }
}

/// The phone's approval of one TV ([`DriveProfile::pairing_inspect`]): show
/// [`info`](Self::info), [`check_code`](Self::check_code) what the person typed (three tries),
/// confirm the owner (Face ID / passcode, the app's), then [`approve`](Self::approve).
/// [`cancel`](Self::cancel) whenever the person backs out (not after a successful approve). The
/// handle keeps its profile open: release it when the flow ends.
#[derive(Debug, uniffi::Object)]
pub struct PairingApprovalHandle {
    inner: Arc<PairingApproval>,
}

#[uniffi::export]
impl PairingApprovalHandle {
    /// What to show on "Add this TV?".
    #[must_use]
    pub fn info(&self) -> PairingRequestRecord {
        self.inner.info().into()
    }

    /// Compares the typed code (spaces ignored) with the one the TV shows, in constant time.
    /// A code already accepted is accepted again without counting.
    ///
    /// # Errors
    ///
    /// [`DriveError::PairingCodeMismatch`] (at `remaining: 0` the TV's code was cancelled),
    /// [`DriveError::InvalidInput`] for anything but six digits (not counted),
    /// [`DriveError::PairingExpired`] after the third miss, [`DriveError::Cancelled`].
    pub async fn check_code(&self, code: String, token: Arc<CancelToken>) -> R<()> {
        let inner = Arc::clone(&self.inner);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(inner.check_code(&code).await?) }).await
        })
        .await
    }

    /// Checks `code` (if not yet accepted), then seals the master key to the TV and approves.
    /// Call it only after the person confirmed on this device. The grant carries the account's
    /// e-mail as the server reports it. A retry after [`DriveError::Offline`] sends the
    /// identical approval.
    ///
    /// # Errors
    ///
    /// As [`check_code`](Self::check_code); [`DriveError::ReadOnlyProfile`],
    /// [`DriveError::PairingExpired`] (gone, refused, wrong step), [`DriveError::DeviceLimit`],
    /// [`DriveError::ServerMisbehaved`] (the TV's challenge did not open; its code was
    /// cancelled), [`DriveError::Offline`] (retry).
    pub async fn approve(&self, code: String, token: Arc<CancelToken>) -> R<()> {
        let inner = Arc::clone(&self.inner);
        runtime::spawn(async move {
            cancellable(&token, async {
                inner.check_code(&code).await?;
                Ok(inner.approve().await?)
            })
            .await
        })
        .await
    }

    /// Backs out: deletes the TV's link (one already gone counts as cancelled). Runs to the end.
    ///
    /// # Errors
    ///
    /// Network errors (the link then expires by itself).
    pub async fn cancel(&self) -> R<()> {
        let inner = Arc::clone(&self.inner);
        runtime::spawn(async move { Ok(inner.cancel().await?) }).await
    }
}

// ------------------------------------------------------------------------------------------
// Profile entry points

#[uniffi::export]
impl DriveProfile {
    /// The TV: starts pairing this signed-out viewer profile. `device_name` is shown in the QR
    /// code (at most 64 bytes, control characters replaced) and becomes the device's sealed
    /// name. Nothing is sent before the first [`PairingOfferHandle::next`].
    ///
    /// # Errors
    ///
    /// [`DriveError::Rejected`] on a full profile (full devices sign in with the password),
    /// [`DriveError::AlreadySignedIn`].
    pub fn pairing_start(&self, device_name: String) -> R<Arc<PairingOfferHandle>> {
        let offer = self.inner.pairing_start(&device_name)?;
        Ok(Arc::new(PairingOfferHandle { offer: Arc::new(offer) }))
    }

    /// The phone, before opening the scanner: this profile may approve a TV. No request (the
    /// passcode check is the app's).
    ///
    /// # Errors
    ///
    /// [`DriveError::ReadOnlyProfile`] on a viewer, [`DriveError::NotSignedIn`],
    /// [`DriveError::StorageNotConnected`].
    pub fn pairing_preflight(&self) -> R<()> {
        Ok(self.inner.pairing_preflight()?)
    }

    /// The phone: reads a scanned TV code and says hello to its link. Refuses locally, before
    /// any request, what [`pairing_preflight`](Self::pairing_preflight) refuses, a text that is
    /// not a pairing code and a code for another server. Scanning the same code again replays
    /// the hello. `payload` is never logged.
    ///
    /// # Errors
    ///
    /// As `pairing_preflight`; [`DriveError::PairingUnreadable`],
    /// [`DriveError::PairingWrongServer`], [`DriveError::PairingExpired`],
    /// [`DriveError::PairingInUse`], [`DriveError::RateLimited`],
    /// [`DriveError::ServerMisbehaved`], [`DriveError::Offline`], [`DriveError::Cancelled`].
    pub async fn pairing_inspect(
        &self,
        payload: String,
        token: Arc<CancelToken>,
    ) -> R<Arc<PairingApprovalHandle>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let approval = p.pairing_inspect(&payload).await?;
                Ok(Arc::new(PairingApprovalHandle { inner: Arc::new(approval) }))
            })
            .await
        })
        .await
    }
}

// ------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tcore_app::AppError;

    use super::super::tests::{MemoryKeychain, dir, settings};
    use super::super::{PlatformKind, ProfileRoleKind, ProfileSettings};
    use super::*;
    use crate::runtime::test_support::block_on_foreign;

    fn viewer() -> ProfileSettings {
        ProfileSettings {
            platform: PlatformKind::Tvos,
            role: Some(ProfileRoleKind::Viewer),
            ..settings()
        }
    }

    #[test]
    fn every_pairing_error_has_its_own_drive_error() {
        let cases = [
            (AppError::PairingUnreadable, DriveError::PairingUnreadable),
            (
                AppError::PairingWrongServer { host: "tv.example:8443".into() },
                DriveError::PairingWrongServer { host: "tv.example:8443".into() },
            ),
            (
                AppError::PairingCodeMismatch { remaining: 2 },
                DriveError::PairingCodeMismatch { remaining: 2 },
            ),
            (
                AppError::PairingCodeMismatch { remaining: 0 },
                DriveError::PairingCodeMismatch { remaining: 0 },
            ),
            (AppError::PairingExpired, DriveError::PairingExpired),
            (AppError::PairingInUse, DriveError::PairingInUse),
            (AppError::PairingUnavailable, DriveError::PairingUnavailable),
            // Existing variants the pairing reuses.
            (AppError::DeviceLimit, DriveError::DeviceLimit),
            (AppError::StorageNotConnected, DriveError::StorageNotConnected),
            (AppError::ReadOnlyProfile, DriveError::ReadOnlyProfile),
            (
                AppError::RateLimited { retry_after_secs: 1 },
                DriveError::RateLimited { retry_after_secs: 1 },
            ),
        ];
        for (app, ffi) in cases {
            assert_eq!(DriveError::from(app), ffi);
        }
    }

    #[test]
    fn steps_map_and_hide_their_secrets() {
        let payload = "TDPAIR1.secret-payload";
        let qr = PairingStepRecord::from(PairingStep::ShowQr {
            payload: payload.to_owned().into(),
            expires_at: 1_800_000_000,
        });
        assert_eq!(
            qr,
            PairingStepRecord::ShowQr { payload: payload.into(), expires_at: 1_800_000_000 }
        );
        let code = PairingStepRecord::from(PairingStep::ShowCode { code: "048213".into() });
        let done = PairingStepRecord::from(PairingStep::Done {
            state: tcore_app::AccountState::Ready,
            account_email: "jana@example.com".into(),
        });
        assert_eq!(
            done,
            PairingStepRecord::Done {
                state: AccountStateKind::Ready,
                account_email: "jana@example.com".into()
            }
        );
        assert_eq!(PairingStepRecord::from(PairingStep::Finishing), PairingStepRecord::Finishing);
        assert_eq!(PairingStepRecord::from(PairingStep::Paused), PairingStepRecord::Paused);
        assert_eq!(
            PairingStepRecord::from(PairingStep::Failed(AppError::Offline)),
            PairingStepRecord::Failed { error: DriveError::Offline }
        );
        let printed = format!("{qr:?} {code:?} {done:?}");
        for secret in [payload, "secret", "048213", "jana@example.com"] {
            assert!(!printed.contains(secret), "{printed}");
        }
        assert!(printed.contains("1800000000"));
    }

    #[test]
    fn request_info_maps_field_by_field() {
        let info = PairingRequestInfo {
            platform: "other".into(),
            client_version: "1.4.0".into(),
            role: tcore_app::DeviceRole::Viewer,
            network: NetworkHint::Different,
            created_at: 10,
            expires_at: 610,
            tv_name: "Living Room".into(),
        };
        assert_eq!(
            PairingRequestRecord::from(&info),
            PairingRequestRecord {
                tv_name: "Living Room".into(),
                platform: "other".into(),
                client_version: "1.4.0".into(),
                role: DeviceRoleKind::Viewer,
                network: PairingNetworkKind::Different,
                created_at: 10,
                expires_at: 610,
            }
        );
        assert_eq!(PairingNetworkKind::from(NetworkHint::Same), PairingNetworkKind::Same);
        assert_eq!(PairingNetworkKind::from(NetworkHint::Unknown), PairingNetworkKind::Unknown);
        assert_eq!(DeviceRoleKind::from(tcore_app::DeviceRole::Full), DeviceRoleKind::Full);
    }

    #[test]
    fn only_a_signed_out_viewer_starts_pairing_and_only_a_ready_full_profile_approves() {
        let full = block_on_foreign(DriveProfile::open(
            dir("pair-full"),
            settings(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        assert!(matches!(full.pairing_start("Mac".into()), Err(DriveError::Rejected { .. })));
        // Signed out: refused before the payload is even read, so nothing is sent.
        assert_eq!(full.pairing_preflight(), Err(DriveError::NotSignedIn));
        assert_eq!(
            block_on_foreign(full.pairing_inspect("garbage".into(), Arc::new(CancelToken::new())))
                .map(|_| ()),
            Err(DriveError::NotSignedIn)
        );

        let tv = block_on_foreign(DriveProfile::open(
            dir("pair-viewer"),
            viewer(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        assert_eq!(tv.pairing_preflight(), Err(DriveError::ReadOnlyProfile));
        assert_eq!(
            block_on_foreign(tv.pairing_inspect("TDPAIR1.x".into(), Arc::new(CancelToken::new())))
                .map(|_| ()),
            Err(DriveError::ReadOnlyProfile)
        );
        assert!(tv.pairing_start("Living Room".into()).is_ok());
    }

    /// The offer's next step on the core runtime; panics when it takes longer than `limit`.
    fn next_within(offer: &Arc<PairingOffer>, limit: Duration) -> Option<PairingStep> {
        let offer = Arc::clone(offer);
        block_on_foreign(runtime::spawn(async move {
            tokio::time::timeout(limit, offer.next()).await.expect("the offer kept waiting")
        }))
    }

    #[test]
    fn cancelling_or_dropping_the_handle_ends_the_offer() {
        // The server (port 9) refuses connections: a live offer answers `Failed(Offline)` and
        // keeps retrying; a cancelled one answers `None` at once.
        let tv = block_on_foreign(DriveProfile::open(
            dir("pair-drop"),
            viewer(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();

        let live = tv.pairing_start("Living Room".into()).unwrap();
        let first = block_on_foreign(live.next(Arc::new(CancelToken::new()))).unwrap();
        assert!(
            matches!(first, Some(PairingStepRecord::Failed { error: DriveError::Offline })),
            "{first:?}"
        );

        let dropped = tv.pairing_start("Living Room".into()).unwrap();
        let offer = Arc::clone(&dropped.offer);
        drop(dropped);
        assert_eq!(next_within(&offer, Duration::from_secs(5)), None);

        let cancelled = tv.pairing_start("Living Room".into()).unwrap();
        let offer = Arc::clone(&cancelled.offer);
        cancelled.cancel();
        assert_eq!(next_within(&offer, Duration::from_secs(5)), None);
        assert_eq!(block_on_foreign(cancelled.next(Arc::new(CancelToken::new()))), Ok(None));
    }

    #[test]
    fn a_cancelled_token_cancels_the_pairing() {
        let tv = block_on_foreign(DriveProfile::open(
            dir("pair-token"),
            viewer(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        let handle = tv.pairing_start("Living Room".into()).unwrap();
        // The first step fails at once (no server); the second waits out the back-off.
        let _ = block_on_foreign(handle.next(Arc::new(CancelToken::new()))).unwrap();
        let token = Arc::new(CancelToken::new());
        let waiting = Arc::clone(&token);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            waiting.cancel();
        });
        assert_eq!(block_on_foreign(handle.next(token)), Err(DriveError::Cancelled));
        canceller.join().unwrap();
        // The whole offer is over, not just that call.
        assert_eq!(block_on_foreign(handle.next(Arc::new(CancelToken::new()))), Ok(None));
    }
}
