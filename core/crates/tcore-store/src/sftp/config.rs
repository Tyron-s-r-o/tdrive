// SPDX-License-Identifier: Apache-2.0
//! Configuration, credentials and host-key policy of the SFTP provider.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKey};

use crate::backoff::Backoff;
use crate::error::{StoreError, StoreResult};
use crate::path::is_path_byte;

/// SSH port of a Hetzner Storage Box that serves SFTP with the extended command set.
pub const DEFAULT_PORT: u16 = 23;

/// Where and how to connect. Credentials ([`SftpKey`]) are passed separately.
#[derive(Clone)]
pub struct SftpConfig {
    /// Host name of the box or sub-account.
    pub host: String,
    /// TCP port ([`DEFAULT_PORT`]).
    pub port: u16,
    /// SSH user name.
    pub user: String,
    /// Remote directory that is the store root: relative to the login directory
    /// (`""` = the login directory itself, `"tdrive/v1"`) or absolute. Same
    /// alphabet as blob paths; created on first use if missing.
    pub root: String,
    /// How the server's host key is checked.
    pub host_key: HostKeyPolicy,
    /// Connection budget and lanes.
    pub pool: PoolConfig,
    /// Request sizes and pipelining depth.
    pub io: IoTuning,
    /// TCP connect + SSH handshake + authentication, each bounded by this.
    pub connect_timeout: Duration,
    /// Time allowed for one SFTP reply, counted from when the request is sent.
    pub request_timeout: Duration,
    /// SSH keepalive interval (default: 15 s).
    pub keepalive_interval: Duration,
    /// Unanswered keepalives before the connection counts as dead.
    pub keepalive_max: usize,
    /// Remote hashing command (Storage Box: `sha256sum`); run as `<command> <path>`.
    pub hash_command: String,
}

impl SftpConfig {
    /// Defaults for a Storage Box: port 23, login directory as root, trust on
    /// first use (pin the observed key before trusting the store with data).
    #[must_use]
    pub fn new(host: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: DEFAULT_PORT,
            user: user.into(),
            root: String::new(),
            host_key: HostKeyPolicy::TrustOnFirstUse,
            pool: PoolConfig::default(),
            io: IoTuning::default(),
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            keepalive_interval: Duration::from_secs(15),
            keepalive_max: 3,
            hash_command: "sha256sum".into(),
        }
    }

    pub(crate) fn validate(&self) -> StoreResult<()> {
        let root = self.root.strip_prefix('/').unwrap_or(&self.root);
        let root = root.strip_suffix('/').unwrap_or(root);
        let ok = root.is_empty()
            || root
                .split('/')
                .all(|s| !s.is_empty() && s != "." && s != ".." && s.bytes().all(is_path_byte));
        if !ok {
            return Err(StoreError::InvalidArgument("invalid remote root directory".into()));
        }
        if !self.hash_command.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-/".contains(&b)) {
            return Err(StoreError::InvalidArgument("invalid hash command".into()));
        }
        self.pool.validate()
    }

    /// The root without a trailing slash (`""` = login directory).
    pub(crate) fn normalized_root(&self) -> String {
        let r = self.root.trim_end_matches('/');
        if r.is_empty() && self.root.starts_with('/') { "/".into() } else { r.to_owned() }
    }
}

impl fmt::Debug for SftpConfig {
    /// Host and user are redacted: they identify the user's storage account.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpConfig")
            .field("host", &"<redacted>")
            .field("port", &self.port)
            .field("user", &"<redacted>")
            .field("root", &self.root)
            .field("host_key", &self.host_key)
            .field("pool", &self.pool)
            .field("io", &self.io)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_max", &self.keepalive_max)
            .field("hash_command", &self.hash_command)
            .finish()
    }
}

/// How the server's host key is verified. A changed key is never accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accept only keys with these SHA-256 fingerprints (`SHA256:…`, as printed by
    /// `ssh-keygen -l`). The normal mode once an account is set up.
    Pinned(Vec<String>),
    /// Accept the first key this store sees, then require that key on every
    /// further connection. The caller reads it with
    /// [`SftpStore::observed_host_key`](super::SftpStore::observed_host_key) and
    /// records it (account setup), so later stores use [`HostKeyPolicy::Pinned`].
    TrustOnFirstUse,
}

/// The connection budget of one device for one storage account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// Connections of the interactive lane (default 1).
    pub interactive_connections: usize,
    /// Connections of the bulk lane (default 2). 0: bulk work shares the interactive lane's
    /// connections (the smallest footprint, one connection in all with one interactive).
    pub bulk_connections: usize,
    /// Concurrent streams (each its own SFTP channel) on an interactive connection.
    /// Channels isolate requests: `sftp-server` answers in order, so a small read
    /// must not queue behind a large one (default 4).
    pub interactive_streams_per_connection: usize,
    /// Concurrent streams on a bulk connection (default 3). Channels add no bandwidth, but each
    /// blob costs a dozen round trips besides its bytes (stat, open, fsync, close, remote hash,
    /// rename): with one stream per connection a photo library of 3–8 MB files spent most of its
    /// time waiting on them (two blobs at once moved ~9 of 16 MB/s at 26 ms RTT). Three channels
    /// per connection overlap those round trips without a connection more.
    pub bulk_streams_per_connection: usize,
    /// Hard cap of channels per connection, including `exec` channels
    /// (OpenSSH `MaxSessions`, 10 on the Storage Box).
    pub max_channels_per_connection: usize,
    /// Streams of the interactive lane that writes (uploads, renames, deletes, directories)
    /// never take, so reads the person waits for — thumbnails, opening a photo — always find
    /// one free while thumbnails and metadata of an import are written on the same lane
    /// (default 1; at most the lane's streams minus one).
    pub interactive_read_reserve: usize,
    /// Backoff after a failed or refused connection attempt.
    pub reconnect: Backoff,
    /// Idle connections (no stream for this long) are closed.
    pub idle_timeout: Duration,
    /// How long a caller waits for a connection when every slot is backing off.
    pub acquire_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            interactive_connections: 1,
            bulk_connections: 2,
            interactive_streams_per_connection: 4,
            bulk_streams_per_connection: 3,
            max_channels_per_connection: 10,
            interactive_read_reserve: 1,
            reconnect: Backoff::new(Duration::from_millis(500), Duration::from_secs(30)),
            idle_timeout: Duration::from_secs(120),
            acquire_timeout: Duration::from_secs(60),
        }
    }
}

impl PoolConfig {
    /// Total connections this pool may open.
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.interactive_connections + self.bulk_connections
    }

    fn validate(&self) -> StoreResult<()> {
        let bad = self.interactive_connections == 0
            || self.interactive_streams_per_connection == 0
            || self.bulk_streams_per_connection == 0
            || self.max_channels_per_connection < 2
            || self.interactive_streams_per_connection >= self.max_channels_per_connection
            || self.bulk_streams_per_connection >= self.max_channels_per_connection;
        if bad {
            return Err(StoreError::InvalidArgument("invalid pool configuration".into()));
        }
        Ok(())
    }
}

/// SFTP request sizes and pipelining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoTuning {
    /// Bytes per write request (default: 32 KiB).
    pub write_chunk: usize,
    /// Write requests in flight per writer (default: 64 → 2 MiB window).
    pub write_depth: usize,
    /// Bytes per read request.
    pub read_chunk: u32,
    /// Read requests in flight per reader.
    pub read_depth: usize,
}

impl Default for IoTuning {
    fn default() -> Self {
        Self { write_chunk: 32 * 1024, write_depth: 64, read_chunk: 32 * 1024, read_depth: 64 }
    }
}

/// The client's private key, held in memory only.
#[derive(Clone)]
pub struct SftpKey(pub(crate) Arc<PrivateKey>);

impl SftpKey {
    /// Parses an OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----…`).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the text is not a usable key or the
    /// passphrase is wrong.
    pub fn from_openssh(text: &str, passphrase: Option<&str>) -> StoreResult<Self> {
        russh::keys::decode_secret_key(text, passphrase)
            .map(|k| Self(Arc::new(k)))
            .map_err(|e| StoreError::InvalidArgument(format!("unusable private key: {e}")))
    }

    /// A new Ed25519 key derived from 32 random bytes the caller draws from the operating
    /// system's generator (this crate has no random source of its own).
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if the key cannot be assembled (never for valid input).
    pub fn ed25519_from_seed(seed: &[u8; 32], comment: &str) -> StoreResult<Self> {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        let pair = Ed25519Keypair::from_seed(seed);
        PrivateKey::new(KeypairData::Ed25519(pair), comment)
            .map(|k| Self(Arc::new(k)))
            .map_err(|e| StoreError::Backend(format!("key generation: {e}")))
    }

    /// The private key in OpenSSH format, for the platform keychain. Never log it.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if the key cannot be encoded.
    pub fn to_openssh(&self) -> StoreResult<zeroize::Zeroizing<String>> {
        let text = self
            .0
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .map_err(|e| StoreError::Backend(format!("key encoding: {e}")))?;
        Ok(zeroize::Zeroizing::new(text.as_str().to_owned()))
    }

    /// The public half in `authorized_keys` format.
    ///
    /// # Errors
    ///
    /// [`StoreError::Backend`] if the key cannot be encoded.
    pub fn public_key_openssh(&self) -> StoreResult<String> {
        self.0.public_key().to_openssh().map_err(|e| StoreError::Backend(e.to_string()))
    }

    /// SHA-256 fingerprint of the public half (`SHA256:…`).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.0.public_key().fingerprint(HashAlg::Sha256).to_string()
    }
}

impl fmt::Debug for SftpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SftpKey({} {})", self.0.algorithm(), self.fingerprint())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_validation() {
        let mut c = SftpConfig::new("h", "u");
        for ok in ["", "tdrive/v1", "/abs/dir", "/abs/dir/", "a-b_c.d"] {
            c.root = ok.into();
            assert!(c.validate().is_ok(), "{ok}");
        }
        for bad in ["../x", "a//b", "a b", "a;b", "a/./b"] {
            c.root = bad.into();
            assert!(c.validate().is_err(), "{bad}");
        }
        c.root = "/a/b/".into();
        assert_eq!(c.normalized_root(), "/a/b");
        c.root = "/".into();
        assert_eq!(c.normalized_root(), "/");
    }

    #[test]
    fn debug_redacts_account() {
        let c = SftpConfig::new("secret-host.example", "secret-user");
        let s = format!("{c:?}");
        assert!(!s.contains("secret-host") && !s.contains("secret-user"), "{s}");
    }

    #[test]
    fn pool_validation() {
        let mut p = PoolConfig::default();
        assert!(p.validate().is_ok());
        assert_eq!(p.max_connections(), 3);
        p.bulk_connections = 0;
        assert!(p.validate().is_ok(), "bulk work shares the interactive lane");
        assert_eq!(p.max_connections(), 1);
        p.interactive_connections = 0;
        assert!(p.validate().is_err());
        p = PoolConfig { interactive_streams_per_connection: 10, ..PoolConfig::default() };
        assert!(p.validate().is_err());
    }

    #[test]
    fn generated_keys_round_trip_through_openssh_text() {
        let key = SftpKey::ed25519_from_seed(&[7; 32], "tdrive test").unwrap();
        let again = SftpKey::ed25519_from_seed(&[7; 32], "tdrive test").unwrap();
        assert_eq!(key.fingerprint(), again.fingerprint(), "deterministic from the seed");
        let text = key.to_openssh().unwrap();
        assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        let parsed = SftpKey::from_openssh(&text, None).unwrap();
        assert_eq!(parsed.fingerprint(), key.fingerprint());
        let public = key.public_key_openssh().unwrap();
        assert!(public.starts_with("ssh-ed25519 "), "{public}");
        assert_ne!(
            SftpKey::ed25519_from_seed(&[8; 32], "x").unwrap().fingerprint(),
            key.fingerprint()
        );
    }

    #[test]
    fn rejects_garbage_keys() {
        assert!(matches!(
            SftpKey::from_openssh("not a key", None),
            Err(StoreError::InvalidArgument(_))
        ));
    }
}
