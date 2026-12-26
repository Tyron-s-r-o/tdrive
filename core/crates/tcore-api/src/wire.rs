// SPDX-License-Identifier: Apache-2.0
//! JSON shapes of `/v1` (the HTTP API as implemented in `server/src/api`). Response structs
//! ignore unknown fields (the API grows additively) and reject wrong types, missing required
//! fields and duplicate keys. Integers are read as `i64` (what the server stores) and range-checked
//! where they are turned into API types.

use serde::{Deserialize, Serialize};

use crate::session::SecretString;

// ----- requests -----

#[derive(Serialize)]
pub(crate) struct EmailBody<'a> {
    pub email: &'a str,
}

#[derive(Serialize)]
pub(crate) struct VerifyBody<'a> {
    pub email: &'a str,
    pub code: &'a str,
}

#[derive(Serialize)]
pub(crate) struct SignupRegisterBody<'a> {
    pub signup_ticket: &'a str,
    pub registration_request: &'a str,
}

#[derive(Serialize)]
pub(crate) struct KeyBundleIn<'a> {
    pub format: i64,
    pub wrapped_master_key: &'a str,
    pub recovery_wrapped_master_key: &'a str,
    pub recovery_auth_hash: &'a str,
    pub public_key: &'a str,
    /// Unused in key-bundle format 1 and therefore never sent (the server stores "none").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapped_private_key: Option<&'a str>,
}

#[derive(Serialize)]
pub(crate) struct DeviceIn<'a> {
    pub platform: &'a str,
    pub client_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name_ct: Option<String>,
    /// The install secret (base64url, 32 bytes); absent for old behaviour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_tag: Option<String>,
    /// `"viewer"`; absent for a full device (the server's default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<&'static str>,
}

#[derive(Serialize)]
pub(crate) struct SignupCompleteBody<'a> {
    pub signup_ticket: &'a str,
    pub registration_record: &'a str,
    pub key_bundle: KeyBundleIn<'a>,
    pub device: DeviceIn<'a>,
}

#[derive(Serialize)]
pub(crate) struct LoginStartBody<'a> {
    pub email: &'a str,
    pub ke1: &'a str,
}

#[derive(Serialize)]
pub(crate) struct LoginFinishBody<'a> {
    pub login_id: &'a str,
    pub ke3: &'a str,
    pub device: DeviceIn<'a>,
}

#[derive(Serialize)]
pub(crate) struct ReauthStartBody<'a> {
    pub ke1: &'a str,
}

#[derive(Serialize)]
pub(crate) struct ReauthFinishBody<'a> {
    pub login_id: &'a str,
    pub ke3: &'a str,
}

#[derive(Serialize)]
pub(crate) struct RecoveryVerifyBody<'a> {
    pub email: &'a str,
    pub code: &'a str,
    pub recovery_auth_key: &'a str,
}

#[derive(Serialize)]
pub(crate) struct TicketRegisterBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_ticket: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reauth_ticket: Option<&'a str>,
    pub registration_request: &'a str,
}

#[derive(Serialize)]
pub(crate) struct RecoveryCompleteBody<'a> {
    pub recovery_ticket: &'a str,
    pub registration_record: &'a str,
    pub wrapped_master_key: &'a str,
    pub device: DeviceIn<'a>,
}

#[derive(Serialize)]
pub(crate) struct PasswordCompleteBody<'a> {
    pub reauth_ticket: &'a str,
    pub registration_record: &'a str,
    pub wrapped_master_key: &'a str,
    pub expected_key_bundle_version: i64,
    pub revoke_other_sessions: bool,
}

#[derive(Serialize)]
pub(crate) struct RecoveryUpdateBody<'a> {
    pub reauth_ticket: &'a str,
    pub recovery_wrapped_master_key: &'a str,
    pub recovery_auth_hash: &'a str,
    pub expected_key_bundle_version: i64,
}

#[derive(Serialize)]
pub(crate) struct StoragePutBody<'a> {
    pub expected_version: i64,
    pub blob: &'a str,
}

#[derive(Serialize)]
pub(crate) struct PatchDeviceBody {
    pub display_name_ct: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct PushTokenBody<'a> {
    pub token: &'a str,
    pub environment: &'a str,
    pub topic: &'a str,
    pub routing_hint: &'a str,
}

#[derive(Serialize)]
pub(crate) struct ReauthTicketBody<'a> {
    pub reauth_ticket: &'a str,
}

#[derive(Serialize)]
pub(crate) struct GatewayEnableBody<'a> {
    pub reauth_ticket: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub inbox_path: &'a str,
    pub host_key_fingerprint: &'a str,
}

#[derive(Serialize)]
pub(crate) struct UploadTokenBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    pub single_use: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_days: Option<u32>,
}

#[derive(Serialize)]
pub(crate) struct OpIn {
    pub client_op_id: String,
    pub payload: String,
}

#[derive(Serialize)]
pub(crate) struct SubmitBody {
    pub ops: Vec<OpIn>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_head: Option<i64>,
}

#[derive(Serialize)]
pub(crate) struct SnapshotBody<'a> {
    pub seq: i64,
    pub locator: &'a str,
}

// ----- responses -----

#[derive(Deserialize)]
pub(crate) struct SignupVerifyOut {
    pub signup_ticket: SecretString,
    pub expires_at: i64,
    pub account_id: String,
}

#[derive(Deserialize)]
pub(crate) struct RegisterOut {
    pub registration_response: String,
    #[serde(default)]
    pub opaque_suite: Option<i64>,
    #[serde(default)]
    pub account_id: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct SessionOut {
    pub token: SecretString,
    pub expires_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct SignupCompleteOut {
    pub account_id: String,
    pub device_id: String,
    pub session: SessionOut,
}

#[derive(Deserialize)]
pub(crate) struct LoginStartOut {
    pub login_id: String,
    pub ke2: String,
    #[serde(default)]
    pub opaque_suite: Option<i64>,
}

#[derive(Deserialize)]
pub(crate) struct KeyBundleOut {
    pub version: i64,
    pub format: i64,
    pub wrapped_master_key: String,
    pub recovery_wrapped_master_key: String,
    pub public_key: String,
    /// `"AA"` (one zero byte) when none is stored; `null` in exports. Never decoded when
    /// `has_wrapped_private_key` is `false`.
    #[serde(default)]
    pub wrapped_private_key: Option<String>,
    /// Additive; absent from older servers.
    #[serde(default)]
    pub has_wrapped_private_key: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct VersionedBlobOut {
    pub version: i64,
    pub blob: String,
}

#[derive(Deserialize)]
pub(crate) struct SnapshotOut {
    pub seq: i64,
    pub locator: String,
    pub device_id: String,
    pub created_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct PositionOut {
    pub head: i64,
    pub compacted_through: i64,
    #[serde(default)]
    pub latest_snapshot: Option<SnapshotOut>,
}

#[derive(Deserialize)]
pub(crate) struct SignedInOut {
    pub account_id: String,
    pub device_id: String,
    pub session: SessionOut,
    pub key_bundle: KeyBundleOut,
    #[serde(default)]
    pub storage_connection: Option<VersionedBlobOut>,
    pub op_log: PositionOut,
    /// Additive (install tag); absent from older servers.
    #[serde(default)]
    pub replaced_devices: u64,
}

#[derive(Deserialize)]
pub(crate) struct ReauthFinishOut {
    pub reauth_ticket: SecretString,
    pub expires_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct RecoveryVerifyOut {
    pub recovery_ticket: SecretString,
    #[serde(default)]
    pub expires_at: Option<i64>,
    pub account_id: String,
    pub recovery_wrapped_master_key: String,
    #[serde(default)]
    pub opaque_suite: Option<i64>,
}

#[derive(Deserialize)]
pub(crate) struct SessionStatusOut {
    pub account_id: String,
    pub device_id: String,
    pub expires_at: i64,
    /// Additive; absent from older servers.
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct DevicesRemovedOut {
    pub devices_removed: i64,
}

#[derive(Deserialize)]
pub(crate) struct KeyBundleVersionOut {
    pub key_bundle_version: i64,
}

#[derive(Deserialize)]
pub(crate) struct VersionOut {
    pub version: i64,
}

#[derive(Deserialize)]
pub(crate) struct UsageOut {
    pub op_bytes: i64,
    pub devices: i64,
}

#[derive(Deserialize)]
pub(crate) struct AccountOut {
    pub account_id: String,
    pub email: String,
    pub created_at: i64,
    pub key_bundle_version: i64,
    pub usage: UsageOut,
}

#[derive(Deserialize)]
pub(crate) struct DeviceOut {
    pub device_id: String,
    pub platform: String,
    pub client_version: String,
    #[serde(default)]
    pub display_name_ct: Option<String>,
    pub created_at: i64,
    pub last_seen_day: i64,
    pub current: bool,
    /// Additive; absent from older servers.
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct DevicesOut {
    pub devices: Vec<DeviceOut>,
}

#[derive(Deserialize)]
pub(crate) struct OpOutcomeOut {
    pub client_op_id: String,
    pub seq: i64,
    pub duplicate: bool,
}

#[derive(Deserialize)]
pub(crate) struct SubmitOut {
    pub results: Vec<OpOutcomeOut>,
    pub head: i64,
}

#[derive(Deserialize)]
pub(crate) struct OpOut {
    pub seq: i64,
    pub device_id: String,
    pub client_op_id: String,
    pub payload: String,
    pub received_at: i64,
}

#[derive(Deserialize)]
pub(crate) struct PageOut {
    pub ops: Vec<OpOut>,
    pub head: i64,
    pub compacted_through: i64,
    pub has_more: bool,
}

#[derive(Deserialize)]
pub(crate) struct MetaLimitsOut {
    #[serde(default)]
    pub op_payload_max_bytes: Option<i64>,
    #[serde(default)]
    pub op_batch_max_ops: Option<i64>,
}

#[derive(Deserialize)]
pub(crate) struct MetaOut {
    pub api_version: i64,
    pub server_version: String,
    pub instance_id: String,
    pub restore_epoch: i64,
    pub opaque_suites: Vec<i64>,
    pub signup: String,
    #[serde(default)]
    pub limits: Option<MetaLimitsOut>,
    #[serde(default)]
    pub push: Option<String>,
    #[serde(default)]
    pub gateway: Option<bool>,
    #[serde(default)]
    pub gateway_url: Option<String>,
    #[serde(default)]
    pub shares: Option<MetaSharesOut>,
    /// Absent on older servers.
    #[serde(default)]
    pub managed_storage: Option<bool>,
    pub server_time: i64,
}

/// `shares` of `GET /v1/meta`.
#[derive(Deserialize)]
pub(crate) struct MetaSharesOut {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(default)]
    pub max_lifetime_days: Option<i64>,
    #[serde(default)]
    pub report_email: Option<String>,
}

// ----- upload gateway -----

#[derive(Deserialize)]
pub(crate) struct GatewayOut {
    pub enabled: bool,
    pub host: String,
    pub port: i64,
    pub username: String,
    pub inbox_path: String,
    pub host_key_fingerprint: String,
    pub ssh_public_key: String,
    pub created_at: i64,
    #[serde(default)]
    pub verified_at: Option<i64>,
    #[serde(default)]
    pub upload_url: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct GatewayKeyOut {
    pub ssh_public_key: String,
    pub ssh_key_fingerprint: String,
}

#[derive(Deserialize)]
pub(crate) struct GatewayVerifyOut {
    pub ok: bool,
    #[serde(default)]
    pub sha256_ok: Option<bool>,
    pub detail: String,
}

#[derive(Deserialize)]
pub(crate) struct UploadTokenOut {
    pub token: SecretString,
    pub expires_at: i64,
    pub mode: String,
    pub max_bytes: u64,
    pub single_use: bool,
    #[serde(default)]
    pub upload_url: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct UploadBlobOut {
    pub name: String,
    pub size: i64,
    pub sha256: String,
    pub stored: bool,
}

#[derive(Deserialize)]
pub(crate) struct UploadOut {
    pub upload_id: String,
    pub mode: String,
    pub state: String,
    pub target_name: String,
    #[serde(default)]
    pub client_meta_ct: Option<String>,
    pub length: i64,
    pub stored_bytes: i64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    pub attempts: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub blobs: Vec<UploadBlobOut>,
}

#[derive(Deserialize)]
pub(crate) struct UploadsOut {
    pub uploads: Vec<UploadOut>,
}

/// A problem+json error body (RFC 9457 with the server's `code` and extension members).
#[derive(Deserialize, Default)]
pub(crate) struct ProblemOut {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub head: Option<i64>,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub compacted_through: Option<i64>,
    #[serde(default)]
    pub latest_snapshot: Option<SnapshotOut>,
    /// `version_conflict` of `PATCH /v1/shares/{id}` names the current version so.
    #[serde(default)]
    pub record_version: Option<i64>,
    /// `share_gone`: `expired` or `revoked`.
    #[serde(default)]
    pub state: Option<String>,
    /// `share_removed`: the takedown reason.
    #[serde(default)]
    pub reason: Option<String>,
}

// ----- pairing -----

/// The TV's descriptor at link creation: only these two fields.
#[derive(Serialize)]
pub(crate) struct PairingDeviceIn<'a> {
    pub platform: &'a str,
    pub client_version: &'a str,
}

#[derive(Serialize)]
pub(crate) struct PairingCreateBody<'a> {
    pub protocol: i64,
    pub role: &'static str,
    pub device: PairingDeviceIn<'a>,
}

#[derive(Deserialize)]
pub(crate) struct PairingCreatedOut {
    pub link_id: String,
    pub claim_token: SecretString,
    pub expires_at: i64,
    pub poll_interval: i64,
}

#[derive(Deserialize)]
pub(crate) struct PairingPollOut {
    pub state: String,
    #[serde(default)]
    pub hello_nonce: Option<String>,
    pub expires_at: i64,
}

#[derive(Serialize)]
pub(crate) struct PairingHelloBody<'a> {
    pub hello_nonce: &'a str,
}

#[derive(Deserialize)]
pub(crate) struct PairingTvDeviceOut {
    pub platform: String,
    pub client_version: String,
}

#[derive(Deserialize)]
pub(crate) struct PairingHelloOut {
    pub created_at: i64,
    pub expires_at: i64,
    pub device: PairingTvDeviceOut,
    pub role: String,
    pub network: String,
    pub challenge: String,
}

#[derive(Serialize)]
pub(crate) struct PairingApproveBody<'a> {
    pub grant: &'a str,
    pub response: &'a str,
}

/// The claim's descriptor: the creation's platform and version, the install secret.
#[derive(Serialize)]
pub(crate) struct PairingClaimDeviceIn<'a> {
    pub platform: &'a str,
    pub client_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_tag: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct PairingClaimBody<'a> {
    pub device: PairingClaimDeviceIn<'a>,
}

/// The claim answer's addition to the `login/finish` answer ([`SignedInOut`]).
#[derive(Deserialize)]
pub(crate) struct PairingGrantOut {
    pub grant: SecretString,
}

// ----- WebSocket -----

#[derive(Serialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub(crate) enum ClientFrame {
    Hello { cursor: i64 },
    Ack { seq: i64 },
}

/// A server frame. Unknown `t` values are tolerated (`Other`).
#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub(crate) enum ServerFrame {
    Welcome {
        head: i64,
        compacted_through: i64,
        #[serde(default)]
        heartbeat_secs: Option<i64>,
    },
    Head {
        head: i64,
    },
    Ops {
        ops: Vec<OpOut>,
        head: i64,
    },
    Event {
        kind: String,
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        version: Option<i64>,
        #[serde(default)]
        seq: Option<i64>,
        #[serde(default)]
        upload_id: Option<String>,
    },
    Error {
        #[serde(default)]
        code: Option<String>,
    },
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_role_is_sent_only_for_a_viewer() {
        let device = |role| DeviceIn {
            platform: "other",
            client_version: "1.0.0",
            display_name_ct: None,
            install_tag: None,
            role,
        };
        let full = serde_json::to_value(device(None)).unwrap();
        assert_eq!(full, serde_json::json!({"platform": "other", "client_version": "1.0.0"}));
        let viewer = serde_json::to_value(device(Some("viewer"))).unwrap();
        assert_eq!(viewer["role"], "viewer");
        // The pairing descriptors carry only platform and version (+ install tag at claim).
        let create = PairingCreateBody {
            protocol: 1,
            role: "viewer",
            device: PairingDeviceIn { platform: "other", client_version: "1.0.0" },
        };
        assert_eq!(
            serde_json::to_value(create).unwrap(),
            serde_json::json!({"protocol": 1, "role": "viewer",
                "device": {"platform": "other", "client_version": "1.0.0"}})
        );
        let claim = PairingClaimBody {
            device: PairingClaimDeviceIn {
                platform: "other",
                client_version: "1.0.0",
                install_tag: None,
            },
        };
        assert_eq!(
            serde_json::to_value(claim).unwrap(),
            serde_json::json!({"device": {"platform": "other", "client_version": "1.0.0"}})
        );
    }

    #[test]
    fn signup_bundle_omits_the_wrapped_private_key() {
        let kb = KeyBundleIn {
            format: 1,
            wrapped_master_key: "AQ",
            recovery_wrapped_master_key: "Ag",
            recovery_auth_hash: "Aw",
            public_key: "BA",
            wrapped_private_key: None,
        };
        let json = serde_json::to_string(&kb).unwrap();
        assert!(!json.contains("wrapped_private_key"), "{json}");
        assert!(!json.contains("\"AA\""), "no placeholder: {json}");
    }

    #[test]
    fn key_bundles_with_and_without_the_new_flag_parse() {
        let old: KeyBundleOut = serde_json::from_str(
            r#"{"version":1,"format":1,"wrapped_master_key":"AQ","recovery_wrapped_master_key":"Ag","public_key":"BA","wrapped_private_key":"AA"}"#,
        )
        .unwrap();
        assert_eq!(
            (old.wrapped_private_key.as_deref(), old.has_wrapped_private_key),
            (Some("AA"), None)
        );
        let new: KeyBundleOut = serde_json::from_str(
            r#"{"version":1,"format":1,"wrapped_master_key":"AQ","recovery_wrapped_master_key":"Ag","public_key":"BA","wrapped_private_key":null,"has_wrapped_private_key":false}"#,
        )
        .unwrap();
        assert_eq!((new.wrapped_private_key, new.has_wrapped_private_key), (None, Some(false)));
    }
}
