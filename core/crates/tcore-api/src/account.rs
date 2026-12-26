// SPDX-License-Identifier: Apache-2.0
//! Account flows (§4.2–4.4 as implemented): signup, login on a new device,
//! re-authentication, password change, recovery, a new recovery phrase, logout (this device,
//! the others, all), the session's expiry, account deletion and the account export.
//!
//! Key handling is `tcore_crypto::account`: `export_key → KEK(account_id) → master key`. The
//! master key is never sent; only wraps of it are. After every sign-in the client unwraps the
//! master key and checks the served public key against the one derived from it, so a server
//! that substitutes key material is caught (§8.2).

use std::time::Duration;

use tcore_crypto::{AccountId, DeviceId, MasterKey, ObjectId, OsRandom, RecoveryPhrase, account};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::client::{Auth, Call, Floors, check_head};
use crate::codec::{b64, b64_secret, field_b64, field_id, field_u64, request_i64};
use crate::keymaterial::{key_bundle_from_wire, versioned_from_wire};
use crate::opaque::{self, MESSAGE_MAX};
use crate::oplog::position_from_wire;
use crate::session::{SessionToken, StoredSession};
use crate::transport::Method;
use crate::wire::{
    AccountOut, DeviceIn, DevicesRemovedOut, EmailBody, KeyBundleIn, KeyBundleVersionOut,
    LoginFinishBody, LoginStartBody, LoginStartOut, MetaOut, PasswordCompleteBody,
    ReauthFinishBody, ReauthFinishOut, ReauthStartBody, ReauthTicketBody, RecoveryCompleteBody,
    RecoveryUpdateBody, RecoveryVerifyBody, RecoveryVerifyOut, RegisterOut, SessionStatusOut,
    SignedInOut, SignupCompleteBody, SignupCompleteOut, SignupRegisterBody, SignupVerifyOut,
    TicketRegisterBody, VerifyBody,
};
use crate::{
    AccountInfo, ApiClient, ApiError, CancelToken, ClientIdentity, DeviceInfo, DeviceRole,
    KeyBundleInfo, OpLogPosition, Password, ReauthTicket, RecoveryTicket, ServerMeta, SessionInfo,
    SignedIn, SignedUp, SignupTicket, Violation,
};

/// The key-bundle format this build writes and reads (`docs/format/keys.md` §4).
const KEY_BUNDLE_FORMAT: i64 = 1;

/// Longest time an account export may stream (the pauses between its pieces are bounded by the
/// request timeout).
const EXPORT_MAX_DURATION: Duration = Duration::from_hours(24);

fn check_email(email: &str) -> Result<&str, ApiError> {
    let email = email.trim();
    if email.is_empty()
        || email.len() > 254
        || !email.contains('@')
        || email.chars().any(char::is_control)
    {
        return Err(ApiError::InvalidInput("e-mail address"));
    }
    Ok(email)
}

fn check_code(code: &str) -> Result<&str, ApiError> {
    let code = code.trim();
    if code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(code)
    } else {
        Err(ApiError::InvalidInput("the code has 8 digits"))
    }
}

fn violation(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

/// A `login/finish`-shaped answer with its fields validated, before any key check.
pub(crate) struct SignInAnswer {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub token: SessionToken,
    pub expires_at: i64,
    pub key_bundle: KeyBundleInfo,
    pub storage_connection: Option<crate::VersionedBlob>,
    pub op_log: OpLogPosition,
    pub replaced_devices: u64,
}

impl ApiClient {
    fn device_in<'d>(&self, device: &'d DeviceInfo) -> Result<DeviceIn<'d>, ApiError> {
        ClientIdentity::new(device.platform, &device.client_version)?;
        if let Some(name) = &device.display_name {
            if device.display_name_ct.is_some() {
                return Err(ApiError::InvalidInput(
                    "give display_name or display_name_ct, not both",
                ));
            }
            if name.is_empty() || name.len() > DeviceInfo::DISPLAY_NAME_MAX_BYTES {
                return Err(ApiError::InvalidInput("display name size"));
            }
        }
        let display_name_ct = match &device.display_name_ct {
            Some(ct) if ct.is_empty() || ct.len() > self.inner.config.limits.key_material_bytes => {
                return Err(ApiError::InvalidInput("display name size"));
            }
            Some(ct) => Some(b64(ct)),
            None => None,
        };
        Ok(DeviceIn {
            platform: device.platform.as_str(),
            client_version: &device.client_version,
            display_name_ct,
            install_tag: device.install_secret.as_ref().map(|s| b64(s.as_bytes())),
            // Only a viewer is named: `full` is the server's default for an absent role.
            role: (device.role == DeviceRole::Viewer).then_some(DeviceRole::Viewer.as_str()),
        })
    }

    fn limit(&self) -> usize {
        self.inner.config.limits.json_bytes
    }

    /// `GET /v1/meta`: server facts. Checks that the server speaks API version 1 and offers
    /// OPAQUE suite 1.
    ///
    /// # Errors
    ///
    /// [`ApiError::UnsupportedServer`], transport errors, [`ApiError::ProtocolViolation`].
    pub async fn server_meta(&self, cancel: &CancelToken) -> Result<ServerMeta, ApiError> {
        let mut call = Call::get("/meta", self.limit());
        call.auth = Auth::None;
        let out: MetaOut = self.call(&call, cancel).await?.json()?;
        if out.api_version != 1 {
            return Err(ApiError::UnsupportedServer("API version"));
        }
        if !out.opaque_suites.contains(&opaque::SUITE_ID) {
            return Err(ApiError::UnsupportedServer("OPAQUE suite"));
        }
        let limits = out.limits.as_ref();
        let small = |v: &str| v.len() <= 256;
        if !small(&out.server_version) || !small(&out.instance_id) || !small(&out.signup) {
            return Err(violation("meta"));
        }
        Ok(ServerMeta {
            api_version: 1,
            server_version: out.server_version,
            instance_id: out.instance_id,
            restore_epoch: out.restore_epoch,
            opaque_suites: out.opaque_suites,
            signup: out.signup,
            op_payload_max_bytes: limits
                .and_then(|l| l.op_payload_max_bytes)
                .and_then(|v| u64::try_from(v).ok()),
            op_batch_max_ops: limits
                .and_then(|l| l.op_batch_max_ops)
                .and_then(|v| u64::try_from(v).ok()),
            push: out.push.filter(|p| small(p)),
            gateway: out.gateway.unwrap_or(false),
            gateway_url: out.gateway_url.filter(|u| {
                u.len() <= 2048
                    && (u.starts_with("https://") || u.starts_with("http://"))
                    && !u.chars().any(char::is_control)
            }),
            shares: out.shares.and_then(|sh| {
                let url = sh.public_url.filter(|u| crate::shares::valid_origin(u))?;
                sh.enabled.then(|| crate::SharesMeta {
                    public_url: url.trim_end_matches('/').to_owned(),
                    max_lifetime_days: sh
                        .max_lifetime_days
                        .and_then(|d| u32::try_from(d).ok())
                        .filter(|d| (1..=36_500).contains(d))
                        .unwrap_or(365),
                    report_email: sh
                        .report_email
                        .filter(|e| e.len() <= 254 && !e.chars().any(char::is_control)),
                })
            }),
            managed_storage: out.managed_storage.unwrap_or(false),
            server_time: out.server_time,
        })
    }

    // ------------------------------------------------------------------------------------
    // signup

    /// `POST /v1/auth/signup/start`: asks the server to mail an 8-digit code. Always succeeds
    /// for a well-formed address (the server does not reveal whether it is registered).
    ///
    /// Returns the server's `resend_after_secs` (how long before another mail can be asked
    /// for), or `None` when the server does not say (older servers answer `202` without a body).
    ///
    /// # Errors
    ///
    /// [`ApiError::SignupClosed`], [`ApiError::RateLimited`], [`ApiError::InvalidRequest`],
    /// transport errors.
    pub async fn signup_start(
        &self,
        email: &str,
        cancel: &CancelToken,
    ) -> Result<Option<u64>, ApiError> {
        let body = EmailBody { email: check_email(email)? };
        let reply = self
            .call(
                &Call::send(Method::Post, "/auth/signup/start", Auth::None, &body, self.limit())?,
                cancel,
            )
            .await?;
        Ok(resend_after(&reply.body))
    }

    /// `POST /v1/auth/signup/verify`: exchanges the mailed code for a signup ticket.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCode`] (wrong, expired, too many attempts), [`ApiError::RateLimited`].
    pub async fn signup_verify(
        &self,
        email: &str,
        code: &str,
        cancel: &CancelToken,
    ) -> Result<SignupTicket, ApiError> {
        let body = VerifyBody { email: check_email(email)?, code: check_code(code)? };
        let call =
            Call::send(Method::Post, "/auth/signup/verify", Auth::None, &body, self.limit())?;
        let out: SignupVerifyOut = self.call(&call, cancel).await?.json()?;
        if !out.signup_ticket.0.starts_with("tdt1_") || out.signup_ticket.0.len() > 128 {
            return Err(violation("signup_ticket"));
        }
        Ok(SignupTicket {
            account_id: field_id("account_id", &out.account_id)?,
            ticket: out.signup_ticket,
            expires_at: out.expires_at,
        })
    }

    /// Finishes signup: OPAQUE registration (`signup/register`), a new master key, recovery
    /// phrase and key bundle (`tcore_crypto::account::create`), then `signup/complete`, which
    /// creates the account, this device and its session (saved to the session store).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidTicket`] (expired or used), [`ApiError::EmailTaken`],
    /// [`ApiError::OpaqueRejected`], transport errors, [`ApiError::ProtocolViolation`].
    pub async fn signup_complete(
        &self,
        ticket: SignupTicket,
        password: &Password,
        device: &DeviceInfo,
        cancel: &CancelToken,
    ) -> Result<SignedUp, ApiError> {
        let descriptor = self.device_in(device)?;
        let registration = opaque::registration_start(password)?;
        let request = b64(&registration.request);
        let body =
            SignupRegisterBody { signup_ticket: &ticket.ticket.0, registration_request: &request };
        let call =
            Call::send(Method::Post, "/auth/signup/register", Auth::None, &body, self.limit())?;
        let out: RegisterOut = self.call(&call, cancel).await?.json()?;
        opaque::check_suite(out.opaque_suite)?;
        if let Some(id) = &out.account_id
            && field_id::<AccountId>("account_id", id)? != ticket.account_id
        {
            return Err(violation("account_id"));
        }
        let response = field_b64("registration_response", &out.registration_response, MESSAGE_MAX)?;
        let (record, export_key) = cancel
            .guard(opaque::registration_finish(
                registration,
                password.clone(),
                response,
                self.inner.config.ksf,
            ))
            .await?;
        cancel.check()?;
        let new = account::create(&export_key, &ticket.account_id, &mut OsRandom)?;
        let (wrapped, recovery_wrapped, auth_hash, public_key) = (
            b64(&new.bundle.wrapped_master_key),
            b64(&new.bundle.recovery_wrapped_master_key),
            b64(&new.bundle.recovery_auth_hash),
            b64(new.bundle.public_key.as_bytes()),
        );
        let record = b64(&record);
        let body = SignupCompleteBody {
            signup_ticket: &ticket.ticket.0,
            registration_record: &record,
            key_bundle: KeyBundleIn {
                format: KEY_BUNDLE_FORMAT,
                wrapped_master_key: &wrapped,
                recovery_wrapped_master_key: &recovery_wrapped,
                recovery_auth_hash: &auth_hash,
                public_key: &public_key,
                // Unused in format 1: omitted.
                wrapped_private_key: None,
            },
            device: descriptor,
        };
        let call =
            Call::send(Method::Post, "/auth/signup/complete", Auth::None, &body, self.limit())?;
        let out: SignupCompleteOut = self.call(&call, cancel).await?.json()?;
        let account_id: AccountId = field_id("account_id", &out.account_id)?;
        if account_id != ticket.account_id {
            return Err(violation("account_id"));
        }
        let device_id: DeviceId = field_id("device_id", &out.device_id)?;
        let token = SessionToken::from_server(out.session.token)?;
        self.with_floors(account_id, |f| {
            f.key_bundle_version = f.key_bundle_version.max(1);
            Ok(())
        })?;
        self.inner.sessions.save(&StoredSession {
            account_id,
            device_id,
            token,
            expires_at: out.session.expires_at,
        })?;
        let device_name_error =
            self.name_new_device(&new.master_key, account_id, device_id, device, cancel).await;
        Ok(SignedUp {
            account_id,
            device_id,
            master_key: new.master_key,
            recovery_phrase: new.recovery_phrase,
            session_expires_at: out.session.expires_at,
            device_name_error,
        })
    }

    /// Sets the clear-text display name of `device` (if it has one) on the device just signed
    /// in, sealed for its new id. Returns the error instead of failing the sign-in.
    pub(crate) async fn name_new_device(
        &self,
        master_key: &MasterKey,
        account: AccountId,
        device_id: DeviceId,
        device: &DeviceInfo,
        cancel: &CancelToken,
    ) -> Option<ApiError> {
        let name = device.display_name.as_deref()?;
        self.set_new_device_name(&master_key.metadata_key(), account, device_id, name, cancel)
            .await
            .err()
    }

    // ------------------------------------------------------------------------------------
    // login

    /// Signs this device in: OPAQUE login (`login/start`, local `finish`, `login/finish`), then
    /// unwraps the master key with the KEK from the export key, checks the served public key and
    /// saves the new session. Each sign-in creates a new device id.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`] for a wrong password **or** an unknown address (the
    /// protocol makes them indistinguishable), [`ApiError::PasswordChanged`] (the password was
    /// changed during this sign-in: start again with the current one), [`ApiError::LoginExpired`],
    /// [`ApiError::AccountDisabled`], [`ApiError::DeviceLimit`], [`ApiError::RateLimited`] (also
    /// for a new device in an unfamiliar place while the address is under attack: wait or use
    /// recovery), [`ApiError::ProtocolViolation`] if the key bundle is not the account's.
    ///
    /// A [`DeviceInfo::display_name`] is set once the device id is known; see
    /// [`SignedIn::device_name_error`].
    pub async fn login(
        &self,
        email: &str,
        password: &Password,
        device: &DeviceInfo,
        cancel: &CancelToken,
    ) -> Result<SignedIn, ApiError> {
        let descriptor = self.device_in(device)?;
        let login = opaque::login_start(password)?;
        let ke1 = b64(&login.ke1);
        let body = LoginStartBody { email: check_email(email)?, ke1: &ke1 };
        let call = Call::send(Method::Post, "/auth/login/start", Auth::None, &body, self.limit())?;
        let out: LoginStartOut = self.call(&call, cancel).await?.json()?;
        opaque::check_suite(Some(out.opaque_suite.ok_or_else(|| violation("opaque_suite"))?))?;
        let login_id: ObjectId = field_id("login_id", &out.login_id)?;
        let ke2 = field_b64("ke2", &out.ke2, MESSAGE_MAX)?;
        let (ke3, export_key) = cancel
            .guard(opaque::login_finish(login, password.clone(), ke2, self.inner.config.ksf))
            .await?;
        cancel.check()?;
        let ke3 = b64(&ke3);
        let login_id = login_id.to_string();
        let body = LoginFinishBody { login_id: &login_id, ke3: &ke3, device: descriptor };
        let call = Call::send(Method::Post, "/auth/login/finish", Auth::None, &body, self.limit())?;
        let out: SignedInOut = self.call(&call, cancel).await?.json()?;
        let mut signed_in = self.finish_sign_in(out, &export_key, None, None)?;
        signed_in.device_name_error = self
            .name_new_device(
                &signed_in.master_key,
                signed_in.account_id,
                signed_in.device_id,
                device,
                cancel,
            )
            .await;
        Ok(signed_in)
    }

    /// Validates a sign-in answer (login, recovery), unlocks the master key and saves the
    /// session. `expected` pins the account; `recovered` is the master key the recovery phrase
    /// produced, which the new wrap must reproduce.
    fn finish_sign_in(
        &self,
        out: SignedInOut,
        export_key: &[u8],
        expected: Option<AccountId>,
        recovered: Option<&tcore_crypto::MasterKey>,
    ) -> Result<SignedIn, ApiError> {
        let answer = self.parse_sign_in(out)?;
        if expected.is_some_and(|e| e != answer.account_id) {
            return Err(violation("account_id"));
        }
        let master_key =
            account::unlock(export_key, &answer.account_id, &answer.key_bundle.wrapped_master_key)
                .map_err(|_| {
                    ApiError::violation(Violation::KeyBundle("wrapped master key does not open"))
                })?;
        let floors = self.check_sign_in(&answer, &master_key, None)?;
        if recovered.is_some_and(|mk| !mk.ct_eq(&master_key)) {
            return Err(ApiError::violation(Violation::KeyBundle(
                "stored master key differs from the recovered one",
            )));
        }
        self.commit_sign_in(answer, master_key, floors)
    }

    /// Validates the fields of a `login/finish`-shaped answer (also the pairing claim's).
    pub(crate) fn parse_sign_in(&self, out: SignedInOut) -> Result<SignInAnswer, ApiError> {
        let limits = self.inner.config.limits;
        let account_id: AccountId = field_id("account_id", &out.account_id)?;
        let device_id: DeviceId = field_id("device_id", &out.device_id)?;
        let token = SessionToken::from_server(out.session.token)?;
        let key_bundle = key_bundle_from_wire(&out.key_bundle, limits.key_material_bytes)?;
        let storage_connection = out
            .storage_connection
            .as_ref()
            .map(|b| versioned_from_wire(b, limits.storage_connection_bytes))
            .transpose()?;
        let op_log = position_from_wire(&out.op_log)?;
        Ok(SignInAnswer {
            account_id,
            device_id,
            token,
            expires_at: out.session.expires_at,
            key_bundle,
            storage_connection,
            op_log,
            replaced_devices: out.replaced_devices,
        })
    }

    /// The checks every sign-in makes once it holds the master key (password, recovery and
    /// pairing; the client-side checks, §1.10.6 step 5): the served identity key is
    /// the one derived from `master_key`; the key-bundle and storage-connection versions, the
    /// op-log head and compaction point are at least the floors this client holds for the
    /// account, raised first to `grant` (the approver's floors, pairing only). Returns the
    /// floors to keep; nothing is changed yet ([`commit_sign_in`](Self::commit_sign_in)).
    pub(crate) fn check_sign_in(
        &self,
        answer: &SignInAnswer,
        master_key: &MasterKey,
        grant: Option<&tcore_crypto::pairing::GrantFloors>,
    ) -> Result<Floors, ApiError> {
        account::check_public_key(master_key, &answer.key_bundle.public_key).map_err(|_| {
            ApiError::violation(Violation::KeyBundle("public key does not match the master key"))
        })?;
        let mut floor = self.floors();
        if floor.account != Some(answer.account_id) {
            floor = Floors { account: Some(answer.account_id), ..Floors::default() };
        }
        if let Some(g) = grant {
            floor.key_bundle_version = floor.key_bundle_version.max(g.key_bundle_version);
            floor.storage_connection_version =
                floor.storage_connection_version.max(g.storage_connection_version);
            floor.op_head = floor.op_head.max(g.op_head);
            floor.compacted_through = floor.compacted_through.max(g.compacted_through);
        }
        let kb = answer.key_bundle.version;
        if kb < floor.key_bundle_version {
            return Err(ApiError::violation(Violation::VersionRegressed {
                known: floor.key_bundle_version,
                served: kb,
            }));
        }
        let sc = answer.storage_connection.as_ref().map_or(0, |s| s.version);
        if sc < floor.storage_connection_version {
            return Err(ApiError::violation(Violation::VersionRegressed {
                known: floor.storage_connection_version,
                served: sc,
            }));
        }
        let (head, compacted) = (answer.op_log.head, answer.op_log.compacted_through);
        check_head((floor.op_head, floor.compacted_through), head, compacted)?;
        Ok(Floors {
            account: Some(answer.account_id),
            op_head: head,
            compacted_through: compacted,
            key_bundle_version: kb,
            storage_connection_version: sc,
        })
    }

    /// Raises the floors to `floors`, saves the session and assembles the result.
    pub(crate) fn commit_sign_in(
        &self,
        answer: SignInAnswer,
        master_key: MasterKey,
        floors: Floors,
    ) -> Result<SignedIn, ApiError> {
        self.with_floors(answer.account_id, |f| {
            f.op_head = f.op_head.max(floors.op_head);
            f.compacted_through = f.compacted_through.max(floors.compacted_through);
            f.key_bundle_version = f.key_bundle_version.max(floors.key_bundle_version);
            f.storage_connection_version =
                f.storage_connection_version.max(floors.storage_connection_version);
            Ok(())
        })?;
        self.inner.sessions.save(&StoredSession {
            account_id: answer.account_id,
            device_id: answer.device_id,
            token: answer.token,
            expires_at: answer.expires_at,
        })?;
        Ok(SignedIn {
            account_id: answer.account_id,
            device_id: answer.device_id,
            master_key,
            key_bundle: answer.key_bundle,
            storage_connection: answer.storage_connection,
            op_log: answer.op_log,
            replaced_devices: answer.replaced_devices,
            session_expires_at: answer.expires_at,
            device_name_error: None,
        })
    }

    // ------------------------------------------------------------------------------------
    // re-authentication and sensitive actions

    /// Proves the password again for one sensitive action (`reauth/start|finish`, bound to this
    /// session). The ticket is single use and expires after 5 minutes.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], [`ApiError::PasswordChanged`] (changed meanwhile; run
    /// again with the current password), [`ApiError::SessionExpired`], [`ApiError::NotSignedIn`],
    /// [`ApiError::RateLimited`].
    pub async fn reauthenticate(
        &self,
        password: &Password,
        cancel: &CancelToken,
    ) -> Result<ReauthTicket, ApiError> {
        Ok(self.reauth(password, cancel).await?.0)
    }

    async fn reauth(
        &self,
        password: &Password,
        cancel: &CancelToken,
    ) -> Result<(ReauthTicket, Zeroizing<Vec<u8>>), ApiError> {
        let login = opaque::login_start(password)?;
        let ke1 = b64(&login.ke1);
        let call = Call::send(
            Method::Post,
            "/auth/reauth/start",
            Auth::Session,
            &ReauthStartBody { ke1: &ke1 },
            self.limit(),
        )?;
        let out: LoginStartOut = self.call(&call, cancel).await?.json()?;
        // The server names the account's suite; check it like login does.
        opaque::check_suite(Some(out.opaque_suite.ok_or_else(|| violation("opaque_suite"))?))?;
        let login_id: ObjectId = field_id("login_id", &out.login_id)?;
        let ke2 = field_b64("ke2", &out.ke2, MESSAGE_MAX)?;
        let (ke3, export_key) = cancel
            .guard(opaque::login_finish(login, password.clone(), ke2, self.inner.config.ksf))
            .await?;
        cancel.check()?;
        let ke3 = b64(&ke3);
        let login_id = login_id.to_string();
        let body = ReauthFinishBody { login_id: &login_id, ke3: &ke3 };
        let call =
            Call::send(Method::Post, "/auth/reauth/finish", Auth::Session, &body, self.limit())?;
        let out: ReauthFinishOut = self.call(&call, cancel).await?.json()?;
        if !out.reauth_ticket.0.starts_with("tdt1_") || out.reauth_ticket.0.len() > 128 {
            return Err(violation("reauth_ticket"));
        }
        Ok((ReauthTicket { ticket: out.reauth_ticket, expires_at: out.expires_at }, export_key))
    }

    /// Changes the password: re-authenticates with `current`, unwraps the master key with it,
    /// registers `new` and re-wraps the **same** master key under the new KEK
    /// (`password/register|complete`). With `revoke_other_devices` every other device is signed
    /// out. Returns the new key-bundle version.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`] (wrong current password), [`ApiError::VersionConflict`]
    /// (the key bundle changed concurrently; run again), [`ApiError::InvalidTicket`],
    /// [`ApiError::ProtocolViolation`].
    pub async fn change_password(
        &self,
        current: &Password,
        new: &Password,
        revoke_other_devices: bool,
        cancel: &CancelToken,
    ) -> Result<u64, ApiError> {
        let session = self.stored_session()?;
        let bundle = self.key_bundle(cancel).await?;
        let (ticket, export_key) = self.reauth(current, cancel).await?;
        let master_key =
            account::unlock(&export_key, &session.account_id, &bundle.wrapped_master_key)
                .map_err(|_| ApiError::VersionConflict { current: Some(bundle.version) })?;
        let registration = opaque::registration_start(new)?;
        let request = b64(&registration.request);
        let body = TicketRegisterBody {
            recovery_ticket: None,
            reauth_ticket: Some(&ticket.ticket.0),
            registration_request: &request,
        };
        let call = Call::send(
            Method::Post,
            "/account/password/register",
            Auth::Session,
            &body,
            self.limit(),
        )?;
        let out: RegisterOut = self.call(&call, cancel).await?.json()?;
        let response = field_b64("registration_response", &out.registration_response, MESSAGE_MAX)?;
        let (record, new_export_key) = cancel
            .guard(opaque::registration_finish(
                registration,
                new.clone(),
                response,
                self.inner.config.ksf,
            ))
            .await?;
        cancel.check()?;
        let wrapped = account::change_password(
            &new_export_key,
            &session.account_id,
            &master_key,
            &mut OsRandom,
        )?;
        let (record, wrapped) = (b64(&record), b64(&wrapped));
        let body = PasswordCompleteBody {
            reauth_ticket: &ticket.ticket.0,
            registration_record: &record,
            wrapped_master_key: &wrapped,
            expected_key_bundle_version: request_i64("key bundle version", bundle.version)?,
            revoke_other_sessions: revoke_other_devices,
        };
        let call = Call::send(
            Method::Post,
            "/account/password/complete",
            Auth::Session,
            &body,
            self.limit(),
        )?;
        let out: KeyBundleVersionOut = self.call(&call, cancel).await?.json()?;
        self.raise_key_bundle_version(session.account_id, bundle.version, out.key_bundle_version)
    }

    /// Replaces the recovery phrase (`PUT /v1/account/recovery`) after re-authenticating with the
    /// password; returns the new phrase (show it once) and the new key-bundle version. Recommended
    /// right after a recovery, because the old phrase was just typed in.
    ///
    /// # Errors
    ///
    /// As [`change_password`](Self::change_password).
    pub async fn replace_recovery_phrase(
        &self,
        password: &Password,
        cancel: &CancelToken,
    ) -> Result<(RecoveryPhrase, u64), ApiError> {
        let session = self.stored_session()?;
        let bundle = self.key_bundle(cancel).await?;
        let (ticket, export_key) = self.reauth(password, cancel).await?;
        let master_key =
            account::unlock(&export_key, &session.account_id, &bundle.wrapped_master_key)
                .map_err(|_| ApiError::VersionConflict { current: Some(bundle.version) })?;
        let update =
            account::replace_recovery_phrase(&session.account_id, &master_key, &mut OsRandom)?;
        let (wrapped, hash) =
            (b64(&update.recovery_wrapped_master_key), b64(&update.recovery_auth_hash));
        let body = RecoveryUpdateBody {
            reauth_ticket: &ticket.ticket.0,
            recovery_wrapped_master_key: &wrapped,
            recovery_auth_hash: &hash,
            expected_key_bundle_version: request_i64("key bundle version", bundle.version)?,
        };
        let call =
            Call::send(Method::Put, "/account/recovery", Auth::Session, &body, self.limit())?;
        let out: KeyBundleVersionOut = self.call(&call, cancel).await?.json()?;
        let version = self.raise_key_bundle_version(
            session.account_id,
            bundle.version,
            out.key_bundle_version,
        )?;
        Ok((update.phrase, version))
    }

    fn raise_key_bundle_version(
        &self,
        account: AccountId,
        before: u64,
        served: i64,
    ) -> Result<u64, ApiError> {
        let version = field_u64("key_bundle_version", served)?;
        if version != before + 1 {
            return Err(violation("key_bundle_version"));
        }
        self.with_floors(account, |f| {
            f.key_bundle_version = f.key_bundle_version.max(version);
            Ok(version)
        })
    }

    // ------------------------------------------------------------------------------------
    // recovery

    /// `POST /v1/auth/recovery/start`: asks for a recovery code by mail. Always succeeds for a
    /// well-formed address.
    ///
    /// Returns the server's `resend_after_secs`, as [`signup_start`](Self::signup_start).
    ///
    /// # Errors
    ///
    /// [`ApiError::RateLimited`], transport errors.
    pub async fn recovery_start(
        &self,
        email: &str,
        cancel: &CancelToken,
    ) -> Result<Option<u64>, ApiError> {
        let body = EmailBody { email: check_email(email)? };
        let reply = self
            .call(
                &Call::send(Method::Post, "/auth/recovery/start", Auth::None, &body, self.limit())?,
                cancel,
            )
            .await?;
        Ok(resend_after(&reply.body))
    }

    /// `POST /v1/auth/recovery/verify` with the mailed code and the recovery phrase's
    /// authentication key; on success unwraps the master key with the phrase.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidRecovery`] (code or phrase wrong; deliberately generic),
    /// [`ApiError::RateLimited`], [`ApiError::ProtocolViolation`] if the served wrap does not open
    /// with the phrase.
    pub async fn recovery_verify(
        &self,
        email: &str,
        code: &str,
        phrase: &RecoveryPhrase,
        cancel: &CancelToken,
    ) -> Result<RecoveryTicket, ApiError> {
        let rak = b64_secret(phrase.auth_key().expose_secret());
        let body = RecoveryVerifyBody {
            email: check_email(email)?,
            code: check_code(code)?,
            recovery_auth_key: &rak,
        };
        let call =
            Call::send(Method::Post, "/auth/recovery/verify", Auth::None, &body, self.limit())?;
        let out: RecoveryVerifyOut = self.call(&call, cancel).await?.json()?;
        opaque::check_suite(out.opaque_suite)?;
        if !out.recovery_ticket.0.starts_with("tdt1_") || out.recovery_ticket.0.len() > 128 {
            return Err(violation("recovery_ticket"));
        }
        let account_id: AccountId = field_id("account_id", &out.account_id)?;
        let wrapped = field_b64(
            "recovery_wrapped_master_key",
            &out.recovery_wrapped_master_key,
            self.inner.config.limits.key_material_bytes,
        )?;
        let master_key = account::recover(phrase, &account_id, &wrapped).map_err(|_| {
            ApiError::violation(Violation::KeyBundle("recovery wrap does not open with the phrase"))
        })?;
        Ok(RecoveryTicket {
            ticket: out.recovery_ticket,
            master_key,
            account_id,
            expires_at: out.expires_at,
        })
    }

    /// Finishes a recovery: registers `new_password`, wraps the recovered master key under the new
    /// KEK and signs this device in (`recovery/register|complete`). The server signs every other
    /// device out. Follow with [`replace_recovery_phrase`](Self::replace_recovery_phrase).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidTicket`] (expired or used), [`ApiError::ProtocolViolation`].
    pub async fn recovery_complete(
        &self,
        ticket: RecoveryTicket,
        new_password: &Password,
        device: &DeviceInfo,
        cancel: &CancelToken,
    ) -> Result<SignedIn, ApiError> {
        let descriptor = self.device_in(device)?;
        let registration = opaque::registration_start(new_password)?;
        let request = b64(&registration.request);
        let body = TicketRegisterBody {
            recovery_ticket: Some(&ticket.ticket.0),
            reauth_ticket: None,
            registration_request: &request,
        };
        let call =
            Call::send(Method::Post, "/auth/recovery/register", Auth::None, &body, self.limit())?;
        let out: RegisterOut = self.call(&call, cancel).await?.json()?;
        let response = field_b64("registration_response", &out.registration_response, MESSAGE_MAX)?;
        let (record, export_key) = cancel
            .guard(opaque::registration_finish(
                registration,
                new_password.clone(),
                response,
                self.inner.config.ksf,
            ))
            .await?;
        cancel.check()?;
        let wrapped = account::change_password(
            &export_key,
            &ticket.account_id,
            &ticket.master_key,
            &mut OsRandom,
        )?;
        let (record, wrapped) = (b64(&record), b64(&wrapped));
        let body = RecoveryCompleteBody {
            recovery_ticket: &ticket.ticket.0,
            registration_record: &record,
            wrapped_master_key: &wrapped,
            device: descriptor,
        };
        let call =
            Call::send(Method::Post, "/auth/recovery/complete", Auth::None, &body, self.limit())?;
        let out: SignedInOut = self.call(&call, cancel).await?.json()?;
        let mut signed_in = self.finish_sign_in(
            out,
            &export_key,
            Some(ticket.account_id),
            Some(&ticket.master_key),
        )?;
        signed_in.device_name_error = self
            .name_new_device(
                &signed_in.master_key,
                signed_in.account_id,
                signed_in.device_id,
                device,
                cancel,
            )
            .await;
        Ok(signed_in)
    }

    // ------------------------------------------------------------------------------------
    // session end and account facts

    /// Signs this device out on the server (`POST /v1/auth/logout`, which also removes the device)
    /// and deletes the stored session. A session the server already rejected counts as signed out.
    ///
    /// # Errors
    ///
    /// Transport errors (the stored session is kept, so the call can be repeated),
    /// [`ApiError::SessionStore`].
    pub async fn logout(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        match self.call(&Call::empty(Method::Post, "/auth/logout", self.limit()), cancel).await {
            Ok(_) | Err(ApiError::SessionExpired | ApiError::NotSignedIn) => {
                Ok(self.inner.sessions.clear()?)
            }
            Err(e) => Err(e),
        }
    }

    /// `POST /v1/auth/logout/others`: signs out every other device of the account (they are
    /// removed; their feeds end with [`FeedEnd::SessionExpired`](crate::FeedEnd::SessionExpired)).
    /// No re-authentication. Returns how many devices were removed.
    ///
    /// # Errors
    ///
    /// Session and transport errors, [`ApiError::ProtocolViolation`].
    pub async fn logout_others(&self, cancel: &CancelToken) -> Result<u64, ApiError> {
        let call = Call::empty(Method::Post, "/auth/logout/others", self.limit());
        let out: DevicesRemovedOut = self.call(&call, cancel).await?.json()?;
        field_u64("devices_removed", out.devices_removed)
    }

    /// `POST /v1/auth/logout/all`: signs out every device of the account, this one included, and
    /// deletes the stored session. Returns how many devices were removed.
    ///
    /// # Errors
    ///
    /// Session and transport errors (the stored session is kept), [`ApiError::ProtocolViolation`].
    pub async fn logout_all(&self, cancel: &CancelToken) -> Result<u64, ApiError> {
        let call = Call::empty(Method::Post, "/auth/logout/all", self.limit());
        let out: DevicesRemovedOut = self.call(&call, cancel).await?.json()?;
        self.inner.sessions.clear()?;
        field_u64("devices_removed", out.devices_removed)
    }

    /// `GET /v1/session`: the calling session as the server sees it, with its current (sliding)
    /// expiry, which is also written to the stored session.
    ///
    /// # Errors
    ///
    /// [`ApiError::SessionExpired`], [`ApiError::NotSignedIn`], transport errors,
    /// [`ApiError::ProtocolViolation`] if the server names another account or device.
    pub async fn server_session(&self, cancel: &CancelToken) -> Result<SessionInfo, ApiError> {
        let session = self.stored_session()?;
        let out: SessionStatusOut =
            self.call(&Call::get("/session", self.limit()), cancel).await?.json()?;
        let account_id: AccountId = field_id("account_id", &out.account_id)?;
        let device_id: DeviceId = field_id("device_id", &out.device_id)?;
        if account_id != session.account_id {
            return Err(violation("account_id"));
        }
        if device_id != session.device_id {
            return Err(violation("device_id"));
        }
        if out.expires_at <= 0 {
            return Err(violation("expires_at"));
        }
        let role = DeviceRole::from_wire("role", out.role.as_deref())?;
        self.observe_session_expiry(&session.token, out.expires_at);
        Ok(SessionInfo { account_id, device_id, expires_at: out.expires_at, role: Some(role) })
    }

    /// Deletes the account after re-authenticating with `password` (`reauth/start|finish`, then
    /// `DELETE /v1/account`). Irreversible: the server deletes everything it stores for the
    /// account at once (files on the user's storage are not touched), every device is signed out
    /// (feeds end with [`FeedEnd::DeviceRemoved`](crate::FeedEnd::DeviceRemoved)) and the stored
    /// session is deleted.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], [`ApiError::PasswordChanged`], plus the errors of
    /// [`delete_account_with_ticket`](Self::delete_account_with_ticket).
    pub async fn delete_account(
        &self,
        password: &Password,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let ticket = self.reauthenticate(password, cancel).await?;
        self.delete_account_with_ticket(ticket, cancel).await
    }

    /// `DELETE /v1/account {reauth_ticket}` with a ticket from
    /// [`reauthenticate`](Self::reauthenticate) (single use, bound to this session). Deletes the
    /// stored session on success. Not retried: if the answer is lost
    /// ([`ApiError::Timeout`], [`ApiError::ConnectionLost`]) the account may be gone; a later
    /// call then fails with [`ApiError::SessionExpired`].
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidTicket`] (expired, used, or another session's), session and transport
    /// errors.
    pub async fn delete_account_with_ticket(
        &self,
        ticket: ReauthTicket,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let body = ReauthTicketBody { reauth_ticket: &ticket.ticket.0 };
        let call = Call::send(Method::Delete, "/account", Auth::Session, &body, self.limit())?;
        self.call(&call, cancel).await?;
        self.inner.sessions.clear()?;
        Ok(())
    }

    /// `GET /v1/account/export`: streams the server's JSON export of the account (account, key
    /// bundle, storage connection, devices, sessions, tokens' metadata, snapshots, gateway
    /// settings and uploads, the whole op log; no password verifier, hashes or private keys) into
    /// `writer` as it arrives, without holding it in memory, and returns the number of bytes
    /// written. The bytes are written as received (not parsed). Stops with
    /// [`Violation::BodyTooLarge`] past `max_bytes`; pauses longer than the request timeout are
    /// [`ApiError::Timeout`]. The server allows a few exports per hour
    /// ([`ApiError::RateLimited`]). On an error, `writer` may hold a partial document.
    ///
    /// # Errors
    ///
    /// Session and transport errors, [`ApiError::RateLimited`], [`ApiError::LocalIo`] if writing
    /// fails, [`ApiError::Cancelled`].
    pub async fn export_account<W>(
        &self,
        writer: &mut W,
        max_bytes: u64,
        cancel: &CancelToken,
    ) -> Result<u64, ApiError>
    where
        W: AsyncWrite + Unpin + Send + ?Sized,
    {
        let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let mut call = Call::get("/account/export", limit);
        call.retry = false;
        let mut response = self.open_stream(&call, EXPORT_MAX_DURATION, cancel).await?;
        if response.content_length.is_some_and(|len| len > max_bytes) {
            return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
        }
        let pause = self.inner.config.request_timeout;
        let mut written = 0u64;
        loop {
            let chunk =
                match cancel.run(tokio::time::timeout(pause, response.body.next_chunk())).await {
                    None => return Err(ApiError::Cancelled),
                    Some(Err(_elapsed)) => return Err(ApiError::Timeout),
                    Some(Ok(chunk)) => chunk?,
                };
            let Some(chunk) = chunk else { break };
            written = written.saturating_add(chunk.len() as u64);
            if written > max_bytes {
                return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
            }
            match cancel.run(writer.write_all(&chunk)).await {
                None => return Err(ApiError::Cancelled),
                Some(result) => result.map_err(|e| ApiError::LocalIo(e.kind()))?,
            }
        }
        writer.flush().await.map_err(|e| ApiError::LocalIo(e.kind()))?;
        Ok(written)
    }

    /// `GET /v1/account`.
    ///
    /// # Errors
    ///
    /// Session and transport errors, [`ApiError::ProtocolViolation`].
    pub async fn account(&self, cancel: &CancelToken) -> Result<AccountInfo, ApiError> {
        let session = self.stored_session()?;
        let out: AccountOut =
            self.call(&Call::get("/account", self.limit()), cancel).await?.json()?;
        let account_id: AccountId = field_id("account_id", &out.account_id)?;
        if account_id != session.account_id {
            return Err(violation("account_id"));
        }
        if out.email.len() > 254 {
            return Err(violation("email"));
        }
        Ok(AccountInfo {
            account_id,
            email: out.email,
            created_at: out.created_at,
            key_bundle_version: field_u64("key_bundle_version", out.key_bundle_version)?,
            op_bytes: field_u64("usage.op_bytes", out.usage.op_bytes)?,
            devices: field_u64("usage.devices", out.usage.devices)?,
        })
    }
}

/// `resend_after_secs` of a `202` from `signup/start` or `recovery/start`. Advisory only (it sets
/// a countdown), so anything unexpected — no body (servers before it was added), not JSON, a
/// missing, negative or absurd value — is `None` rather than an error. Capped at a day.
fn resend_after(body: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    value.get("resend_after_secs")?.as_u64().filter(|s| *s <= 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_input_checks() {
        assert_eq!(check_email(" a@b.c ").unwrap(), "a@b.c");
        assert!(
            check_email("").is_err()
                && check_email("nope").is_err()
                && check_email("a@b\nc").is_err()
        );
        assert_eq!(check_code(" 01234567 ").unwrap(), "01234567");
        assert!(check_code("1234567").is_err() && check_code("1234567a").is_err());
    }

    #[test]
    fn resend_hint_is_optional_and_never_an_error() {
        assert_eq!(resend_after(br#"{"resend_after_secs":300}"#), Some(300));
        assert_eq!(resend_after(br#"{"resend_after_secs":0,"x":1}"#), Some(0));
        for body in [
            &b""[..],
            b"{}",
            b"null",
            b"not json",
            br#"{"resend_after_secs":-1}"#,
            br#"{"resend_after_secs":"60"}"#,
            br#"{"resend_after_secs":90000}"#,
        ] {
            assert_eq!(resend_after(body), None, "{}", String::from_utf8_lossy(body));
        }
    }
}
