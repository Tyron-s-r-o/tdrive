// SPDX-License-Identifier: Apache-2.0
//! Plain data types of the API surface.

use std::fmt;

use tcore_crypto::{AccountId, DeviceId, IdentityPublicKey, MasterKey, RecoveryPhrase};
use zeroize::Zeroizing;

use crate::oplog::OpLogPosition;
use crate::session::SecretString;
use crate::{ApiError, Platform};

/// A password, only in memory. Zeroised on drop, redacted in `Debug`, no `Display`.
#[derive(Clone)]
pub struct Password(Zeroizing<Vec<u8>>);

impl Password {
    /// Takes the text the user typed (the `String` is consumed and wiped).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] if empty. Strength rules are the UI's job.
    pub fn new(text: String) -> Result<Self, ApiError> {
        let text = Zeroizing::new(text);
        if text.is_empty() {
            return Err(ApiError::InvalidInput("empty password"));
        }
        Ok(Self(Zeroizing::new(text.as_bytes().to_vec())))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

/// What a device may do: `Full` devices are the account; `Viewer` devices
/// (a paired TV, or a sign-in that asked for it) may only read (§2.6.1, otherwise
/// [`ApiError::ViewOnlyDevice`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeviceRole {
    /// Every route.
    #[default]
    Full,
    /// Read-only routes, own device, sign-out.
    Viewer,
}

impl DeviceRole {
    /// The wire name (`"full"`, `"viewer"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Viewer => "viewer",
        }
    }

    /// Reads a served role; absent means `full` (servers before the role existed had only
    /// full devices).
    pub(crate) fn from_wire(field: &'static str, value: Option<&str>) -> Result<Self, ApiError> {
        match value {
            None | Some("full") => Ok(Self::Full),
            Some("viewer") => Ok(Self::Viewer),
            Some(_) => Err(ApiError::ProtocolViolation(crate::Violation::InvalidField(field))),
        }
    }
}

/// The device being signed in (the HTTP API device descriptor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Platform.
    pub platform: Platform,
    /// App version `MAJOR.MINOR.PATCH`.
    pub client_version: String,
    /// Encrypted display name, if already sealed; sent in the sign-in descriptor as is. The
    /// name's AAD contains the device id, which the server assigns only at sign-in, so a ciphertext
    /// made before cannot open for the new device: prefer [`display_name`](Self::display_name).
    pub display_name_ct: Option<Vec<u8>>,
    /// The display name in clear text. Not sent at sign-in: once the server has assigned the
    /// device id, the sign-in call seals it for that id with the account's metadata key and sets
    /// it with `PATCH /v1/devices/current` ([`SignedIn::device_name_error`] tells whether that
    /// worked). At most [`DeviceInfo::DISPLAY_NAME_MAX_BYTES`]; excludes `display_name_ct`.
    pub display_name: Option<String>,
    /// The app install's random secret: a sign-in with the same secret replaces the account's
    /// earlier device of this install on the server (re-install, lost container). `None`: the
    /// server adds a device, as before.
    pub install_secret: Option<InstallSecret>,
    /// The role to sign in with ([`DeviceRole::Full`] by default; sent only when `Viewer`).
    /// Sign-up and recovery create full devices only (the server refuses `Viewer` there);
    /// pairing ignores it (a paired device is always a viewer).
    pub role: DeviceRole,
}

/// A random 32-byte secret the app keeps once per install (in the Keychain) and sends at
/// sign-in, so the server can replace that install's earlier device. The server stores only a
/// hash bound to the account. Never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct InstallSecret([u8; InstallSecret::LEN]);

impl InstallSecret {
    /// Length in bytes.
    pub const LEN: usize = 32;

    /// From exactly [`InstallSecret::LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ApiError> {
        <[u8; Self::LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| ApiError::InvalidInput("install secret must be 32 bytes"))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for InstallSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstallSecret(<redacted>)")
    }
}

impl DeviceInfo {
    /// Longest [`display_name`](Self::display_name) in UTF-8 bytes (its sealed form must fit the
    /// server's 4 KiB limit).
    pub const DISPLAY_NAME_MAX_BYTES: usize = 1024;

    /// A device without a display name.
    #[must_use]
    pub fn new(platform: Platform, client_version: &str) -> Self {
        Self {
            platform,
            client_version: client_version.to_owned(),
            display_name_ct: None,
            display_name: None,
            install_secret: None,
            role: DeviceRole::Full,
        }
    }

    /// The same device with `role`.
    #[must_use]
    pub fn with_role(mut self, role: DeviceRole) -> Self {
        self.role = role;
        self
    }

    /// The same device with the install secret (see [`InstallSecret`]).
    #[must_use]
    pub fn with_install_secret(mut self, secret: Option<InstallSecret>) -> Self {
        self.install_secret = secret;
        self
    }

    /// The same device with a clear-text display name, set right after sign-in.
    #[must_use]
    pub fn with_display_name(mut self, name: &str) -> Self {
        self.display_name = Some(name.to_owned());
        self
    }
}

/// Proof that the e-mail address was verified (`signup/verify`); single use, 30 minutes.
pub struct SignupTicket {
    pub(crate) ticket: SecretString,
    /// The account id the server reserved; it binds the KEK and the wrapped master key.
    pub account_id: AccountId,
    /// Expiry (unix seconds).
    pub expires_at: i64,
}

impl fmt::Debug for SignupTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignupTicket").field("account_id", &self.account_id).finish_non_exhaustive()
    }
}

/// A completed signup. Show the recovery phrase once; keep the master key in the keychain.
#[derive(Debug)]
pub struct SignedUp {
    /// The new account.
    pub account_id: AccountId,
    /// This device.
    pub device_id: DeviceId,
    /// The account's master key.
    pub master_key: MasterKey,
    /// The 24-word recovery phrase. Never stored by the app.
    pub recovery_phrase: RecoveryPhrase,
    /// Session expiry (unix seconds, slides with use).
    pub session_expires_at: i64,
    /// Why [`DeviceInfo::display_name`] could not be set after the sign-in, if it was given and
    /// failed (the sign-in itself succeeded; set it later with
    /// [`ApiClient::set_current_device_name`](crate::ApiClient::set_current_device_name)).
    pub device_name_error: Option<ApiError>,
}

/// The key bundle as the server keeps it (`docs/format/keys.md` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBundleInfo {
    /// Optimistic-concurrency version; never decreases.
    pub version: u64,
    /// Format of the bundle (1).
    pub format: u32,
    /// Master key under the password KEK (wrapped key, purpose 0x01).
    pub wrapped_master_key: Vec<u8>,
    /// Master key under the recovery key (purpose 0x02).
    pub recovery_wrapped_master_key: Vec<u8>,
    /// The account's X25519 identity public key.
    pub public_key: IdentityPublicKey,
}

/// A versioned opaque blob (the storage connection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedBlob {
    /// Version; never decreases.
    pub version: u64,
    /// Ciphertext.
    pub blob: Vec<u8>,
}

/// A signed-in device with its unlocked master key (login, recovery).
#[derive(Debug)]
pub struct SignedIn {
    /// The account.
    pub account_id: AccountId,
    /// The new id of this device.
    pub device_id: DeviceId,
    /// The master key, unwrapped and checked against the served public key.
    pub master_key: MasterKey,
    /// The key bundle as served.
    pub key_bundle: KeyBundleInfo,
    /// The storage connection, if one was uploaded.
    pub storage_connection: Option<VersionedBlob>,
    /// Op-log position at sign-in.
    pub op_log: OpLogPosition,
    /// Earlier devices of this install the server replaced ([`DeviceInfo::install_secret`]);
    /// their checkpoints are for this device to retire. `0` from older servers.
    pub replaced_devices: u64,
    /// Session expiry (unix seconds, slides with use).
    pub session_expires_at: i64,
    /// Why [`DeviceInfo::display_name`] could not be set after the sign-in, if it was given and
    /// failed (the sign-in itself succeeded; set it later with
    /// [`ApiClient::set_current_device_name`](crate::ApiClient::set_current_device_name)).
    pub device_name_error: Option<ApiError>,
}

/// A re-authentication ticket for one sensitive action (single use, 5 minutes, bound to this
/// session).
pub struct ReauthTicket {
    pub(crate) ticket: SecretString,
    /// Expiry (unix seconds).
    pub expires_at: i64,
}

impl fmt::Debug for ReauthTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthTicket").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

/// The verified first half of a recovery: e-mail code and phrase accepted, master key unwrapped.
pub struct RecoveryTicket {
    pub(crate) ticket: SecretString,
    pub(crate) master_key: MasterKey,
    /// The account being recovered.
    pub account_id: AccountId,
    /// Expiry (unix seconds), if the server said.
    pub expires_at: Option<i64>,
}

impl fmt::Debug for RecoveryTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryTicket")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// One device of the account (`GET /v1/devices`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Device id.
    pub device_id: DeviceId,
    /// Platform as the server stores it.
    pub platform: String,
    /// App version as the device reported it.
    pub client_version: String,
    /// Encrypted display name, if set.
    pub display_name_ct: Option<Vec<u8>>,
    /// Unix seconds.
    pub created_at: i64,
    /// Day number of the last use (coarse on purpose).
    pub last_seen_day: i64,
    /// Whether this is the calling device.
    pub current: bool,
    /// The device's role (`Full` from servers that do not report one).
    pub role: DeviceRole,
}

/// `GET /v1/account`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    /// The account.
    pub account_id: AccountId,
    /// The verified e-mail address.
    pub email: String,
    /// Unix seconds.
    pub created_at: i64,
    /// Current key-bundle version.
    pub key_bundle_version: u64,
    /// Retained op-log bytes.
    pub op_bytes: u64,
    /// Number of devices.
    pub devices: u64,
}

/// `GET /v1/meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMeta {
    /// API version (1).
    pub api_version: u32,
    /// Server software version.
    pub server_version: String,
    /// Random id of the instance.
    pub instance_id: String,
    /// Bumped when the operator restored a backup (clients then see a rollback).
    pub restore_epoch: i64,
    /// OPAQUE suites the server offers.
    pub opaque_suites: Vec<i64>,
    /// `open`, `invite` or `closed`.
    pub signup: String,
    /// Largest op payload, if advertised.
    pub op_payload_max_bytes: Option<u64>,
    /// Largest batch, if advertised.
    pub op_batch_max_ops: Option<u64>,
    /// Push mode.
    pub push: Option<String>,
    /// Whether the upload gateway is available.
    pub gateway: bool,
    /// Base URL of the upload host's endpoint (`…/v1/uploads`), if the server publishes one.
    pub gateway_url: Option<String>,
    /// Share links, when the server serves them (`shares.enabled` with a public URL).
    pub shares: Option<SharesMeta>,
    /// The server hands out storage on its operator's box (`managed_storage`): the
    /// app offers an invite code on "Connect your storage". `false` when absent (older servers).
    pub managed_storage: bool,
    /// Server clock (unix seconds).
    pub server_time: i64,
}

/// What `GET /v1/meta` says about share links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharesMeta {
    /// The share host's origin, `https://<host>` (`http://localhost…` on development servers):
    /// links are `<public_url>/p|f/<id>#<secret>`.
    pub public_url: String,
    /// Longest lifetime of a link, in days.
    pub max_lifetime_days: u32,
    /// Where reports go, if the operator published an address.
    pub report_email: Option<String>,
}
