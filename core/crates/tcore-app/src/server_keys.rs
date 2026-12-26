// SPDX-License-Identifier: Apache-2.0
//! Keys the server holds for this drive's storage (photo gateway, share reader, web reader,
//! shared-album folder) and their lines in the storage account's `authorized_keys`.
//!
//! The server destroys its half when a feature is turned off, set up again or the account is
//! deleted. Only removing the line on the box is final: an old backup of the server's database
//! may still hold the encrypted key. So every such step also takes the line off the box, signing
//! in with this drive's own key. When that fails the caller learns it, and the line is remembered
//! in the profile (`<profile>/stale-server-keys`; public keys only) and removed by the next
//! set-up, removal or hourly maintenance.
//!
//! The key to remove is named by the server, which must not be able to make the app remove any
//! other: the drive's own key is refused, and a line only goes when its comment is the one the
//! server gives keys of that feature.
//!
//! A child module of `profile` (declared there) so it can use the running state.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tcore_api::spaces::SpaceBoxKey;
use tcore_api::{GatewaySettings, ShareReaderSettings, WebReaderSettings};
use tcore_store::StoreError;
use tcore_store::sftp::{HostKeyPolicy, KeyInstallAuth};

use crate::error::{AppError, AppResult};
use crate::profile::Profile;
use crate::storage::ConnectionRecord;

/// A key of the server and the box account it was installed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerKey {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// First word of the comment of this feature's keys.
    pub comment: &'static str,
    /// The public key, one `authorized_keys` line.
    pub line: String,
}

const GATEWAY: &str = "tdrive-gateway";
const SHARE_READER: &str = "tdrive-share-reader";
/// The comment of the web reader's keys.
pub(crate) const WEB_READER: &str = "tdrive-web-reader";
const ALBUM_BOX: &str = "tdrive-album-box";

impl From<GatewaySettings> for ServerKey {
    fn from(s: GatewaySettings) -> Self {
        Self {
            host: s.host,
            port: s.port,
            user: s.username,
            comment: GATEWAY,
            line: s.ssh_public_key,
        }
    }
}

impl From<ShareReaderSettings> for ServerKey {
    fn from(s: ShareReaderSettings) -> Self {
        Self {
            host: s.host,
            port: s.port,
            user: s.username,
            comment: SHARE_READER,
            line: s.ssh_public_key,
        }
    }
}

impl From<WebReaderSettings> for ServerKey {
    fn from(s: WebReaderSettings) -> Self {
        Self {
            host: s.host,
            port: s.port,
            user: s.username,
            comment: WEB_READER,
            line: s.ssh_public_key,
        }
    }
}

impl From<SpaceBoxKey> for ServerKey {
    fn from(s: SpaceBoxKey) -> Self {
        Self {
            host: s.host,
            port: s.port,
            user: s.username,
            comment: ALBUM_BOX,
            line: s.ssh_public_key,
        }
    }
}

/// Algorithm and key body of a public key line.
fn key_of(line: &str) -> Option<(&str, &str)> {
    let mut fields = line.split_whitespace();
    Some((fields.next()?, fields.next()?))
}

impl ServerKey {
    /// Whether the key is on the account `record` signs in to (only there can it be removed).
    fn is_on(&self, record: &ConnectionRecord) -> bool {
        self.host == record.location.host
            && self.port == record.location.port
            && self.user == record.location.user
    }

    /// One line of the stale list. The key line comes last: only it may contain spaces.
    fn encode(&self) -> String {
        format!("{} {} {} {} {}", self.host, self.port, self.user, self.comment, self.line.trim())
    }

    fn decode(text: &str) -> Option<Self> {
        let mut f = text.splitn(5, ' ');
        let key = Self {
            host: f.next()?.to_owned(),
            port: f.next()?.parse().ok()?,
            user: f.next()?.to_owned(),
            comment: {
                let c = f.next()?;
                [GATEWAY, SHARE_READER, WEB_READER, ALBUM_BOX].into_iter().find(|k| *k == c)?
            },
            line: f.next()?.to_owned(),
        };
        key_of(&key.line).is_some().then_some(key)
    }
}

/// Removes `line` from the `authorized_keys` of `record`'s account (signing in with the drive's
/// key). Whether it was there. Refuses the drive's own key: the line comes from the server, and
/// a wrong answer must not lock the drive out of its storage.
pub(crate) async fn remove_line(
    record: &ConnectionRecord,
    line: &str,
    comment: &str,
    home: &str,
) -> AppResult<bool> {
    let key = record.key()?;
    let own = key.public_key_openssh().map_err(AppError::from)?;
    if key_of(line).is_some() && key_of(line) == key_of(&own) {
        return Err(AppError::Rejected("the server named this drive's own storage key".into()));
    }
    let mut cfg = crate::storage::sftp_config(&record.location);
    cfg.host_key = HostKeyPolicy::Pinned(vec![record.host_key.clone()]);
    tcore_store::sftp::remove_public_key(&cfg, KeyInstallAuth::Key(key), line, comment, home)
        .await
        .map_err(|e| match e {
            StoreError::InvalidArgument(m) => AppError::Rejected(m),
            e => e.into(),
        })
}

static LOCK: Mutex<()> = Mutex::new(());

fn stale_file(profile: &Path) -> PathBuf {
    profile.join("stale-server-keys")
}

fn stale(profile: &Path) -> Vec<ServerKey> {
    std::fs::read_to_string(stale_file(profile))
        .map(|t| t.lines().filter_map(ServerKey::decode).collect())
        .unwrap_or_default()
}

/// Applies `change` to the remembered keys and writes them (no file when none is left).
fn update_stale(profile: &Path, change: impl FnOnce(&mut Vec<ServerKey>)) -> AppResult<()> {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut keys = stale(profile);
    change(&mut keys);
    let file = stale_file(profile);
    if keys.is_empty() {
        return match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let text: String = keys.iter().map(|k| k.encode() + "\n").collect();
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, &file)?;
    Ok(())
}

impl Profile {
    fn remember(&self, key: ServerKey) -> AppResult<()> {
        if key_of(&key.line).is_none() {
            return Ok(());
        }
        update_stale(self.directory(), |keys| {
            if !keys.contains(&key) {
                keys.push(key);
            }
        })
    }

    /// A set-up replaced `old` (if any) by the key `new` on the server: the old line is to be
    /// removed by the next [`Self::retire_server_keys`], whatever becomes of this set-up.
    pub(crate) fn remember_server_key(&self, old: Option<ServerKey>, new: &str) {
        if let Some(old) = old.filter(|o| key_of(&o.line) != key_of(new)) {
            let _ = self.remember(old);
        }
    }

    /// The server no longer uses `key` (if any): takes its line off the box, together with the
    /// lines that could not be removed earlier. The key is remembered first, so whatever goes
    /// wrong, a later call removes it. Keys on another account than this drive's cannot be
    /// removed from here and are forgotten.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageUnreachable`] and other storage errors: not all lines are gone yet, the
    /// rest stays remembered. [`AppError::Rejected`]: the server named a key that is not its own;
    /// it was left alone and forgotten.
    pub(crate) async fn retire_server_keys(
        &self,
        key: Option<ServerKey>,
        home: &str,
    ) -> AppResult<()> {
        if let Some(key) = key {
            self.remember(key)?;
        }
        let keys = stale(self.directory());
        if keys.is_empty() {
            return Ok(());
        }
        let Some(record) = self.inner.connection()? else { return Ok(()) };
        let mut refused = Ok(());
        for key in keys {
            if key.is_on(&record)
                && let Err(e) = remove_line(&record, &key.line, key.comment, home).await
            {
                if !matches!(e, AppError::Rejected(_)) {
                    return Err(e);
                }
                refused = Err(e);
            }
            update_stale(self.directory(), |all| all.retain(|k| *k != key))?;
        }
        refused
    }

    /// Every key the server holds for this account's storage. Asked before the account is
    /// deleted; what the server does not answer is left out.
    pub(crate) async fn server_keys(&self) -> Vec<ServerKey> {
        let (api, cancel) = (&self.inner.api, tcore_api::CancelToken::new());
        let mut keys = stale(self.directory());
        keys.extend(api.gateway(&cancel).await.ok().flatten().map(ServerKey::from));
        keys.extend(api.share_reader(&cancel).await.ok().flatten().map(ServerKey::from));
        keys.extend(api.web_reader(&cancel).await.ok().flatten().map(ServerKey::from));
        keys.extend(api.space_box_key(&cancel).await.ok().flatten().map(ServerKey::from));
        keys
    }

    /// Account deletion: takes `keys` off the box. No profile is left to retry later, so a box
    /// that does not answer is tried three times; then the lines stay.
    pub(crate) async fn remove_server_keys(&self, keys: &[ServerKey], home: &str) {
        let Ok(Some(record)) = self.inner.connection() else { return };
        let mut attempts = 3;
        for key in keys.iter().filter(|k| k.is_on(&record) && key_of(&k.line).is_some()) {
            while let Err(e) = remove_line(&record, &key.line, key.comment, home).await {
                if matches!(e, AppError::Rejected(_)) {
                    break;
                }
                attempts -= 1;
                if attempts == 0 {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ServerKey {
        ServerKey {
            host: "u1.example.com".into(),
            port: 23,
            user: "u1".into(),
            comment: SHARE_READER,
            line: format!("ssh-ed25519 AAAA{n} tdrive-share-reader share.example.com day-{n}"),
        }
    }

    #[test]
    fn stale_keys_survive_and_the_file_goes_with_the_last() {
        let d = std::env::temp_dir().join(format!(
            "tcore-stale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        assert!(stale(&d).is_empty());
        update_stale(&d, |k| k.extend([key(1), key(2)])).unwrap();
        assert_eq!(stale(&d), [key(1), key(2)]);
        update_stale(&d, |k| k.retain(|k| *k != key(1))).unwrap();
        assert_eq!(stale(&d), [key(2)]);
        update_stale(&d, Vec::clear).unwrap();
        assert!(!stale_file(&d).exists());
        std::fs::write(stale_file(&d), "torn\nh x u tdrive-gateway ssh-ed25519 A\nh 23 u other ssh-ed25519 A\nh 23 u tdrive-gateway ssh-ed25519\n").unwrap();
        assert!(stale(&d).is_empty(), "malformed lines are ignored");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The line comes from the server: naming the drive's own key must never lock it out. Refused
    /// before anything connects (the host does not exist).
    #[tokio::test]
    async fn the_drives_own_key_is_never_removed() {
        let own = crate::storage::generate_key().unwrap();
        let record = ConnectionRecord {
            location: crate::storage::StorageLocation {
                host: "storage.invalid".into(),
                port: 23,
                user: "u1".into(),
                root: "drive".into(),
            },
            host_key: "SHA256:x".into(),
            private_key: own.to_openssh().unwrap(),
        };
        let line = format!("{} tdrive-share-reader x day-1", own.public_key_openssh().unwrap());
        let err = remove_line(&record, &line, SHARE_READER, "").await.unwrap_err();
        assert!(matches!(err, AppError::Rejected(_)), "{err}");
    }
}
