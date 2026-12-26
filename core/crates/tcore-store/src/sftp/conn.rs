// SPDX-License-Identifier: Apache-2.0
//! One authenticated SSH connection: SFTP channels and `exec` on top of `russh`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::rawsession::Limits;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::config::{HostKeyPolicy, SftpConfig, SftpKey};
use super::errors::{map_sftp, map_ssh};
use crate::error::{StoreError, StoreResult};

/// Largest stdout/stderr kept from an `exec` command.
const EXEC_OUTPUT_CAP: usize = 64 * 1024;

/// Host-key state shared by all connections of one store.
#[derive(Debug)]
pub(crate) struct HostKeys {
    policy: HostKeyPolicy,
    observed: Mutex<Option<String>>,
    mismatch: Mutex<Option<(String, String)>>,
}

impl HostKeys {
    pub(crate) fn new(policy: HostKeyPolicy) -> Self {
        Self { policy, observed: Mutex::new(None), mismatch: Mutex::new(None) }
    }

    /// Fingerprint accepted so far (pinned match or first use).
    pub(crate) fn observed(&self) -> Option<String> {
        self.observed.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn check(&self, fingerprint: &str) -> bool {
        let mut observed = self.observed.lock().unwrap_or_else(PoisonError::into_inner);
        let expected = match &self.policy {
            HostKeyPolicy::Pinned(pins) => {
                if pins.iter().any(|p| p == fingerprint) {
                    *observed = Some(fingerprint.to_owned());
                    return true;
                }
                pins.join(", ")
            }
            HostKeyPolicy::TrustOnFirstUse => match observed.as_deref() {
                None => {
                    *observed = Some(fingerprint.to_owned());
                    return true;
                }
                Some(prev) if prev == fingerprint => return true,
                Some(prev) => prev.to_owned(),
            },
        };
        *self.mismatch.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((expected, fingerprint.to_owned()));
        false
    }

    pub(crate) fn take_mismatch(&self) -> Option<StoreError> {
        self.mismatch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(|(expected, actual)| StoreError::HostKeyMismatch { expected, actual })
    }
}

/// `russh` client handler: only verifies the host key.
#[derive(Debug)]
pub(crate) struct ClientHandler {
    pub(crate) host_keys: Arc<HostKeys>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let fingerprint = server_public_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        std::future::ready(Ok(self.host_keys.check(&fingerprint)))
    }
}

/// Facts about the server, recorded from the first SFTP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// SFTP protocol version (3 for OpenSSH).
    pub sftp_version: u32,
    /// Advertised extensions with their versions (`posix-rename@openssh.com` → `1`, …).
    pub extensions: BTreeMap<String, String>,
    /// Largest read request the server accepts, if it says (`limits@openssh.com`).
    pub max_read_len: Option<u64>,
    /// Largest write request the server accepts, if it says.
    pub max_write_len: Option<u64>,
}

impl ServerInfo {
    /// Whether the server advertises `name`.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.extensions.contains_key(name)
    }
}

/// Output of a remote command.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExecOutput {
    pub(crate) exit_status: Option<u32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Builds the shared `russh` client configuration.
pub(crate) fn ssh_config(cfg: &SftpConfig) -> Arc<client::Config> {
    let mut c = client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(cfg.keepalive_interval),
        keepalive_max: cfg.keepalive_max,
        nodelay: true,
        window_size: 8 * 1024 * 1024,
        ..Default::default()
    };
    // Blobs are ciphertext: compression only burns CPU.
    c.preferred.compression = Cow::Borrowed(&[russh::compression::NONE]);
    Arc::new(c)
}

/// One SSH connection of the pool.
pub(crate) struct Conn {
    pub(crate) id: u64,
    handle: Handle<ClientHandler>,
    /// Channel slots (SFTP + exec), at most `max_channels_per_connection`.
    channel_slots: Arc<Semaphore>,
    /// SFTP channels not leased right now, ready for reuse (opening one costs ~200 ms).
    idle: Mutex<Vec<SftpChannel>>,
    /// Streams (leases) currently on this connection.
    pub(crate) active: AtomicUsize,
    broken: AtomicBool,
    last_used: Mutex<Instant>,
    sftp_cfg: russh_sftp::client::Config,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("id", &self.id)
            .field("active", &self.active.load(Ordering::Relaxed))
            .field("alive", &self.is_alive())
            .finish_non_exhaustive()
    }
}

/// An open SFTP session (one SSH channel) and its channel slot.
pub(crate) struct SftpChannel {
    pub(crate) raw: RawSftpSession,
    _slot: OwnedSemaphorePermit,
}

impl std::fmt::Debug for SftpChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SftpChannel")
    }
}

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Opens and authenticates one connection.
///
/// Errors: TCP failures → `ConnectionLost`/`Timeout`; a server that closes the
/// connection during the handshake → `Busy` (what a connection limit looks
/// like); rejected key → `AuthFailed`; wrong host key → `HostKeyMismatch`.
pub(crate) async fn connect(
    cfg: &SftpConfig,
    ssh_cfg: &Arc<client::Config>,
    key: &SftpKey,
    host_keys: &Arc<HostKeys>,
) -> StoreResult<Conn> {
    let to = cfg.connect_timeout;
    let tcp =
        tokio::time::timeout(to, tokio::net::TcpStream::connect((cfg.host.as_str(), cfg.port)))
            .await
            .map_err(|_| StoreError::Timeout)?
            .map_err(|e| StoreError::ConnectionLost(format!("tcp connect: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let handler = ClientHandler { host_keys: Arc::clone(host_keys) };
    let handshake =
        tokio::time::timeout(to, client::connect_stream(Arc::clone(ssh_cfg), tcp, handler)).await;
    let mut handle = match handshake {
        Err(_) => return Err(StoreError::Timeout),
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            if let Some(mismatch) = host_keys.take_mismatch() {
                return Err(mismatch);
            }
            return Err(match e {
                russh::Error::UnknownKey => StoreError::Backend("host key rejected".into()),
                russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_) => {
                    StoreError::Busy(format!(
                        "server closed the connection during the handshake: {e}"
                    ))
                }
                other => map_ssh(&other),
            });
        }
    };
    let hash = if key.0.algorithm().is_rsa() {
        handle.best_supported_rsa_hash().await.ok().flatten().flatten()
    } else {
        None
    };
    let auth = tokio::time::timeout(
        to,
        handle.authenticate_publickey(
            cfg.user.clone(),
            PrivateKeyWithHashAlg::new(Arc::clone(&key.0), hash),
        ),
    )
    .await
    .map_err(|_| StoreError::Timeout)?
    .map_err(|e| map_ssh(&e))?;
    if !auth.success() {
        // russh reports a session that died while authenticating as a failure
        // with no methods left; a server that rejects the key lists the
        // methods that may continue (Storage Box: publickey, password).
        let lost = handle.is_closed()
            || match &auth {
                russh::client::AuthResult::Failure { remaining_methods, .. } => {
                    remaining_methods.is_empty()
                }
                russh::client::AuthResult::Success => false,
            };
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err(if lost {
            StoreError::ConnectionLost("connection closed during authentication".into())
        } else {
            StoreError::AuthFailed
        });
    }
    let request_timeout_secs = cfg.request_timeout.as_secs().max(1);
    Ok(Conn {
        id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
        handle,
        channel_slots: Arc::new(Semaphore::new(cfg.pool.max_channels_per_connection)),
        idle: Mutex::new(Vec::new()),
        active: AtomicUsize::new(0),
        broken: AtomicBool::new(false),
        last_used: Mutex::new(Instant::now()),
        sftp_cfg: russh_sftp::client::Config {
            max_packet_len: 1 << 20,
            request_timeout_secs,
            ..Default::default()
        },
    })
}

impl Conn {
    /// Whether the connection can still carry requests.
    pub(crate) fn is_alive(&self) -> bool {
        !self.broken.load(Ordering::Relaxed) && !self.handle.is_closed()
    }

    /// Marks the connection as dead; the pool replaces it.
    pub(crate) fn mark_broken(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }

    pub(crate) fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    pub(crate) fn idle_for(&self) -> Duration {
        self.last_used.lock().unwrap_or_else(PoisonError::into_inner).elapsed()
    }

    /// A reusable SFTP channel if one is idle, otherwise a new one.
    pub(crate) async fn take_channel(
        &self,
        info: &OnceLock<ServerInfo>,
    ) -> StoreResult<SftpChannel> {
        if let Some(ch) = self.idle.lock().unwrap_or_else(PoisonError::into_inner).pop() {
            return Ok(ch);
        }
        self.open_sftp(info).await
    }

    /// Returns a healthy channel for reuse.
    pub(crate) fn put_back(&self, ch: SftpChannel, keep: usize) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < keep && self.is_alive() {
            idle.push(ch);
        }
    }

    /// Drops all idle channels (closing them).
    pub(crate) fn drop_idle(&self) {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    async fn open_sftp(&self, info: &OnceLock<ServerInfo>) -> StoreResult<SftpChannel> {
        let slot = Arc::clone(&self.channel_slots)
            .try_acquire_owned()
            .map_err(|_| StoreError::Busy("no free channel on this connection".into()))?;
        let to = Duration::from_secs(self.sftp_cfg.request_timeout_secs);
        let channel = tokio::time::timeout(to, self.handle.channel_open_session())
            .await
            .map_err(|_| StoreError::Timeout)?
            .map_err(|e| self.ssh_error(&e))?;
        channel.request_subsystem(true, "sftp").await.map_err(|e| self.ssh_error(&e))?;
        let mut raw = RawSftpSession::new_with_config(channel.into_stream(), self.sftp_cfg.clone());
        let version = tokio::time::timeout(to, raw.init())
            .await
            .map_err(|_| StoreError::Timeout)?
            .map_err(map_sftp)?;
        let extensions: BTreeMap<String, String> = version.extensions.into_iter().collect();
        let mut limits = Limits::default();
        if extensions.contains_key("limits@openssh.com")
            && let Ok(l) = raw.limits().await
        {
            limits = Limits::from(l);
            raw.set_limits(limits);
        }
        let _ = info.set(ServerInfo {
            sftp_version: version.version,
            extensions,
            max_read_len: limits.read_len,
            max_write_len: limits.write_len,
        });
        Ok(SftpChannel { raw, _slot: slot })
    }

    fn ssh_error(&self, e: &russh::Error) -> StoreError {
        let mapped = map_ssh(e);
        if matches!(mapped, StoreError::ConnectionLost(_)) {
            self.mark_broken();
        }
        mapped
    }

    /// Runs `command` on an `exec` channel of this connection.
    ///
    /// The Storage Box accepts the exec request even for unknown commands and
    /// then exits with status 8, so callers must check the exit status.
    pub(crate) async fn exec(&self, command: &str, timeout: Duration) -> StoreResult<ExecOutput> {
        let _slot = tokio::time::timeout(timeout, Arc::clone(&self.channel_slots).acquire_owned())
            .await
            .map_err(|_| StoreError::Busy("no free channel for exec".into()))?
            .map_err(|_| StoreError::ConnectionLost("connection closed".into()))?;
        let mut channel = tokio::time::timeout(timeout, self.handle.channel_open_session())
            .await
            .map_err(|_| StoreError::Timeout)?
            .map_err(|e| self.ssh_error(&e))?;
        channel.exec(true, command).await.map_err(|e| self.ssh_error(&e))?;
        let mut out = ExecOutput::default();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut closed = false;
        let collect = async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } if stdout.len() < EXEC_OUTPUT_CAP => {
                        stdout.extend_from_slice(&data);
                    }
                    ChannelMsg::ExtendedData { data, .. } if stderr.len() < EXEC_OUTPUT_CAP => {
                        stderr.extend_from_slice(&data);
                    }
                    ChannelMsg::ExitStatus { exit_status } => out.exit_status = Some(exit_status),
                    ChannelMsg::Failure | ChannelMsg::Close => {
                        closed = true;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let finished = tokio::time::timeout(timeout, collect).await.is_ok();
        let _ = channel.close().await;
        if !finished {
            return Err(StoreError::Timeout);
        }
        if !closed && out.exit_status.is_none() && !self.is_alive() {
            return Err(StoreError::ConnectionLost("connection closed during exec".into()));
        }
        out.stdout = String::from_utf8_lossy(&stdout).into_owned();
        out.stderr = String::from_utf8_lossy(&stderr).into_owned();
        Ok(out)
    }

    /// Polite SSH disconnect.
    pub(crate) async fn disconnect(&self) {
        self.mark_broken();
        self.drop_idle();
        let _ = self.handle.disconnect(Disconnect::ByApplication, "", "en").await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_on_first_use_then_pinned() {
        let hk = HostKeys::new(HostKeyPolicy::TrustOnFirstUse);
        assert!(hk.check("SHA256:a"));
        assert!(hk.check("SHA256:a"));
        assert!(!hk.check("SHA256:b"));
        assert_eq!(
            hk.take_mismatch(),
            Some(StoreError::HostKeyMismatch {
                expected: "SHA256:a".into(),
                actual: "SHA256:b".into()
            })
        );
        assert_eq!(hk.observed().as_deref(), Some("SHA256:a"));
    }

    #[test]
    fn pinned_rejects_unknown_keys() {
        let hk = HostKeys::new(HostKeyPolicy::Pinned(vec!["SHA256:x".into()]));
        assert!(!hk.check("SHA256:y"));
        assert!(matches!(hk.take_mismatch(), Some(StoreError::HostKeyMismatch { .. })));
        assert!(hk.check("SHA256:x"));
        assert_eq!(hk.observed().as_deref(), Some("SHA256:x"));
    }
}
