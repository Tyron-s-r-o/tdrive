// SPDX-License-Identifier: Apache-2.0
//! Devices: list, rename (encrypted display name), remove, and this device's
//! push token for silent background pushes.
//!
//! A display name is sealed with the account's metadata key and bound to the account and the
//! device id (`docs/format/objects.md` §2, purpose 0x04). A new device learns its id only from
//! the sign-in answer, so its name is set right after it (`PATCH /v1/devices/current`); the
//! sign-in calls do that themselves for [`DeviceInfo::display_name`](crate::DeviceInfo).
//!
//! Removing a device revokes its sessions and push tokens and closes its sockets (`4403`); no
//! re-authentication is needed because revocation is a safety action. Removing the calling
//! device is a sign-out, so its stored session is deleted too.

use tcore_crypto::{AccountId, DeviceId, MetadataKey, OsRandom};
use tcore_format::envelope::{self, ObjectContext};

use crate::client::{Auth, Call};
use crate::codec::{b64, field_b64, field_id};
use crate::transport::Method;
use crate::wire::{DevicesOut, PatchDeviceBody, PushTokenBody};
use crate::{ApiClient, ApiError, CancelToken, DeviceRecord, Violation};

impl ApiClient {
    /// `GET /v1/devices`. Exactly one entry is the calling device.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProtocolViolation`] for malformed entries or a wrong `current` marker, session
    /// and transport errors.
    pub async fn devices(&self, cancel: &CancelToken) -> Result<Vec<DeviceRecord>, ApiError> {
        let session = self.stored_session()?;
        let limits = self.inner.config.limits;
        let out: DevicesOut =
            self.call(&Call::get("/devices", limits.json_bytes), cancel).await?.json()?;
        let mut devices = Vec::with_capacity(out.devices.len());
        for d in out.devices {
            if d.platform.len() > 32 || d.client_version.len() > 64 {
                return Err(ApiError::violation(Violation::InvalidField("devices")));
            }
            devices.push(DeviceRecord {
                device_id: field_id("devices.device_id", &d.device_id)?,
                platform: d.platform,
                client_version: d.client_version,
                display_name_ct: d
                    .display_name_ct
                    .as_deref()
                    .map(|ct| field_b64("devices.display_name_ct", ct, limits.key_material_bytes))
                    .transpose()?,
                created_at: d.created_at,
                last_seen_day: d.last_seen_day,
                current: d.current,
                role: crate::DeviceRole::from_wire("devices.role", d.role.as_deref())?,
            });
        }
        let current: Vec<_> = devices.iter().filter(|d| d.current).collect();
        if current.len() != 1 || current[0].device_id != session.device_id {
            return Err(ApiError::violation(Violation::InvalidField("devices.current")));
        }
        Ok(devices)
    }

    /// `PATCH /v1/devices/{id}`: sets (or with `None` clears) a device's encrypted display name.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`], session and transport errors.
    pub async fn rename_device(
        &self,
        device_id: DeviceId,
        display_name_ct: Option<&[u8]>,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        self.patch_device_name(&device_id.to_string(), display_name_ct, cancel).await
    }

    /// `PATCH /v1/devices/current`: sets (or with `None` clears) the calling device's encrypted
    /// display name. Seal it for this device's id ([`session`](Self::session)), or use
    /// [`set_current_device_name`](Self::set_current_device_name).
    ///
    /// # Errors
    ///
    /// As [`rename_device`](Self::rename_device).
    pub async fn rename_current_device(
        &self,
        display_name_ct: Option<&[u8]>,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        self.patch_device_name("current", display_name_ct, cancel).await
    }

    async fn patch_device_name(
        &self,
        target: &str,
        display_name_ct: Option<&[u8]>,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let limits = self.inner.config.limits;
        if display_name_ct.is_some_and(|ct| ct.is_empty() || ct.len() > limits.key_material_bytes) {
            return Err(ApiError::InvalidInput("display name size"));
        }
        let body = PatchDeviceBody { display_name_ct: display_name_ct.map(b64) };
        let call = Call::send(
            Method::Patch,
            format!("/devices/{target}"),
            Auth::Session,
            &body,
            limits.json_bytes,
        )?;
        self.call(&call.retrying(), cancel).await?;
        Ok(())
    }

    /// Seals `name` for this device (the stored session's account and device id) and sets it
    /// with `PATCH /v1/devices/current`.
    ///
    /// # Errors
    ///
    /// As [`set_device_name`](Self::set_device_name).
    pub async fn set_current_device_name(
        &self,
        metadata_key: &MetadataKey,
        name: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let session = self.stored_session()?;
        self.set_new_device_name(metadata_key, session.account_id, session.device_id, name, cancel)
            .await
    }

    /// Seals `name` for `device` of `account` and sets it on the calling device.
    pub(crate) async fn set_new_device_name(
        &self,
        metadata_key: &MetadataKey,
        account: AccountId,
        device: DeviceId,
        name: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let sealed = seal_name(metadata_key, account, device, name)?;
        self.rename_current_device(Some(&sealed), cancel).await
    }

    /// Seals `name` as a device-name object (`docs/format/objects.md` §2, purpose 0x04, bound to
    /// the account and the device) and sets it on `device_id`.
    ///
    /// # Errors
    ///
    /// As [`rename_device`](Self::rename_device); [`ApiError::InvalidInput`] for a name over
    /// about 4 KiB sealed.
    pub async fn set_device_name(
        &self,
        metadata_key: &MetadataKey,
        device_id: DeviceId,
        name: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let account = self.stored_session()?.account_id;
        let sealed = seal_name(metadata_key, account, device_id, name)?;
        self.rename_device(device_id, Some(&sealed), cancel).await
    }

    /// Opens a device's display name, if it has one that opens.
    #[must_use]
    pub fn open_device_name(
        &self,
        metadata_key: &MetadataKey,
        device: &DeviceRecord,
    ) -> Option<String> {
        let account = self.stored_session().ok()?.account_id;
        let ct = device.display_name_ct.as_deref()?;
        let plain = envelope::open(
            metadata_key,
            &ObjectContext::DeviceName { account, device: device.device_id },
            ct,
        )
        .ok()?;
        String::from_utf8(plain).ok()
    }

    /// `PUT /v1/devices/current/push-tokens/apns_background`: registers (or replaces) this
    /// device's APNs token for silent background pushes. `token` is the raw device token in
    /// lower-case hex, `topic` the app's bundle id, `routing_hint` a random value of the app's
    /// choice that the server echoes in the push payload (`r`). The token is never logged.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidTopic`] (the server does not push to this app),
    /// [`ApiError::InvalidInput`] (not a hex token, empty or oversized values), session and
    /// transport errors.
    pub async fn set_push_token(
        &self,
        token: &str,
        sandbox: bool,
        topic: &str,
        routing_hint: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let hex = token.len().is_multiple_of(2)
            && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex || !(16..=1024).contains(&token.len()) {
            return Err(ApiError::InvalidInput("push token"));
        }
        if topic.is_empty() || topic.len() > 255 {
            return Err(ApiError::InvalidInput("push topic"));
        }
        if routing_hint.is_empty() || routing_hint.len() > 256 {
            return Err(ApiError::InvalidInput("push routing hint"));
        }
        let body = PushTokenBody {
            token,
            environment: if sandbox { "sandbox" } else { "production" },
            topic,
            routing_hint,
        };
        let call = Call::send(
            Method::Put,
            "/devices/current/push-tokens/apns_background",
            Auth::Session,
            &body,
            self.inner.config.limits.json_bytes,
        )?;
        self.call(&call.retrying(), cancel).await?;
        Ok(())
    }

    /// `DELETE /v1/devices/current/push-tokens/apns_background`: this device is no longer woken.
    ///
    /// # Errors
    ///
    /// Session and transport errors.
    pub async fn clear_push_token(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Delete,
            "/devices/current/push-tokens/apns_background",
            self.inner.config.limits.json_bytes,
        );
        self.call(&call, cancel).await?;
        Ok(())
    }

    /// `DELETE /v1/devices/{id}`. Removing this device deletes the stored session as well.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`], session and transport errors.
    pub async fn remove_device(
        &self,
        device_id: DeviceId,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let own = self.stored_session()?.device_id == device_id;
        let call = Call::empty(
            Method::Delete,
            format!("/devices/{device_id}"),
            self.inner.config.limits.json_bytes,
        );
        self.call(&call, cancel).await?;
        if own {
            self.inner.sessions.clear()?;
        }
        Ok(())
    }
}

/// A device-name object (purpose 0x04) bound to `account` and `device`.
fn seal_name(
    metadata_key: &MetadataKey,
    account: AccountId,
    device: DeviceId,
    name: &str,
) -> Result<Vec<u8>, ApiError> {
    envelope::seal(
        metadata_key,
        &ObjectContext::DeviceName { account, device },
        name.as_bytes(),
        &mut OsRandom,
    )
    .map_err(|_| ApiError::InvalidInput("device name too long"))
}
