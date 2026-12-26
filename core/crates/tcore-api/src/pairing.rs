// SPDX-License-Identifier: Apache-2.0
//! Device pairing by QR code (byte formats `docs/format/keys.md` §3.2).
//!
//! A new `viewer` device ("the TV") creates a link and shows [`PairingPayload`] as a QR code; a
//! signed-in `full` device of the account ("the phone") scans it, says hello, checks the
//! six-digit code the TV then shows, seals the master key to the TV and approves; the TV claims
//! its device and session and opens the grant.
//!
//! - [`PairingPayload`]: the QR text `TDPAIR1.<link>.<tv key>.<secret>.<origin>.<name>`, its
//!   strict parser and writer. No network stack needed (builds without the `net` feature).
//! - With `net`: the TV half [`TvPairing`] (from [`ApiClient::pairing_begin`]) and the phone half
//!   [`PhoneApproval`] (from [`ApiClient::pairing_inspect`]).
//!
//! Nothing here persists anything: the caller (`tcore-app`) stores what a password sign-in
//! stores once [`TvPairing::claim_and_finish`] has returned.
//!
//! [`ApiClient::pairing_begin`]: crate::ApiClient::pairing_begin
//! [`ApiClient::pairing_inspect`]: crate::ApiClient::pairing_inspect

mod payload;

#[cfg(feature = "net")]
mod flow;

pub use payload::{
    MAX_ORIGIN_BYTES, MAX_TV_NAME_BYTES, PAYLOAD_PREFIX, PairingPayload, PayloadError,
    is_canonical_origin, origin_authority, sanitize_tv_name,
};
pub use tcore_crypto::LinkId;
pub use tcore_crypto::pairing::{GrantFloors, HelloNonce, PairingSecret};

#[cfg(feature = "net")]
pub use flow::{
    NetworkHint, PairedSignIn, PairingCode, PairingRequestInfo, PairingToken, PhoneApproval,
    TvPairing, TvPollState,
};
