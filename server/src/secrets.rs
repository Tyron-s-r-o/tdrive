// SPDX-License-Identifier: AGPL-3.0-or-later
//! Server secrets kept outside the database:
//!
//! - the OPAQUE `ServerSetup` (`oprf_seed`, server key-exchange key pair, fake key pair);
//! - the server HMAC key (e-mail code hashes, fake OPAQUE credential identifiers, rate-limit
//!   keys, log tags).
//!
//! Each lives in its own file, mode 0600. The database stores only their fingerprints in
//! `server_meta`. A fresh instance (no fingerprints, no accounts) generates them; an initialised
//! instance refuses to start if a file is missing or does not match, because a different
//! `oprf_seed` would lock every user out and a different HMAC key would change the fake
//! responses for unknown e-mails (account enumeration across restarts).

use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail};
use opaque_ke::ServerSetup;
use rand_core::OsRng;
use sqlx::SqlitePool;
use zeroize::{Zeroize, Zeroizing};

use crate::config::SecretsConfig;
use crate::crypto::{HmacKey, random_bytes, sha256};
use crate::opaque::Suite;

const SETUP_MAGIC: &[u8; 8] = b"TDSETUP1";
const HMAC_MAGIC: &[u8; 8] = b"TDHMAC01";
const META_SETUP_FP: &str = "opaque_setup_fingerprint";
const META_HMAC_FP: &str = "server_hmac_fingerprint";

/// Loaded server secrets.
pub struct ServerSecrets {
    /// OPAQUE server setup.
    pub opaque: ServerSetup<Suite>,
    /// Root HMAC key; use the derived sub-keys below.
    hmac: HmacKey,
    /// Sub-key for e-mail verification code hashes.
    pub code_key: HmacKey,
    /// Sub-key for fake OPAQUE credential identifiers of unknown e-mails.
    pub fake_identity_key: HmacKey,
    /// Sub-key for rate-limit keys derived from e-mail addresses.
    pub ratelimit_key: HmacKey,
    /// Sub-key for managed-storage invite code hashes.
    pub managed_invite_key: HmacKey,
    setup_fingerprint: String,
    hmac_fingerprint: String,
}

impl std::fmt::Debug for ServerSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerSecrets(<redacted>)")
    }
}

impl ServerSecrets {
    fn from_parts(setup_bytes: &[u8], hmac_bytes: [u8; 32]) -> anyhow::Result<Self> {
        let opaque = ServerSetup::<Suite>::deserialize(setup_bytes)
            .map_err(|_| anyhow::anyhow!("OPAQUE server setup does not parse"))?;
        let hmac = HmacKey::from_bytes(hmac_bytes);
        Ok(Self {
            opaque,
            code_key: hmac.derive("email-code"),
            fake_identity_key: hmac.derive("fake-credential-identifier"),
            ratelimit_key: hmac.derive("rate-limit"),
            managed_invite_key: hmac.derive("managed-invite"),
            setup_fingerprint: fingerprint("opaque-server-setup", setup_bytes),
            hmac_fingerprint: fingerprint("server-hmac-key", &hmac_bytes),
            hmac,
        })
    }

    /// Fresh secrets for tests and tooling (not persisted).
    ///
    /// # Errors
    ///
    /// Never in practice: a freshly generated setup always parses.
    pub fn generate_ephemeral() -> anyhow::Result<Self> {
        let setup = Zeroizing::new(ServerSetup::<Suite>::new(&mut OsRng).serialize().to_vec());
        Self::from_parts(&setup, random_bytes())
    }

    /// Sub-key for the daily-rotating account tags in logs (`acct=<8 hex>`).
    #[must_use]
    pub fn log_tag_key(&self, day: i64) -> HmacKey {
        self.hmac.derive(&format!("log-account-tag/{day}"))
    }
}

fn fingerprint(label: &str, bytes: &[u8]) -> String {
    let mut input = Vec::with_capacity(64 + bytes.len());
    input.extend_from_slice(b"tdrive/v1/secret-fingerprint/");
    input.extend_from_slice(label.as_bytes());
    input.push(0);
    input.extend_from_slice(bytes);
    let digest = sha256(&input);
    input.zeroize();
    crate::crypto::hex(&digest)
}

/// Writes both secret files for a new instance (`tdrive-server init-secrets`). Never overwrites.
///
/// # Errors
///
/// Fails if either file already exists or cannot be written.
pub fn init_files(config: &SecretsConfig) -> anyhow::Result<()> {
    for path in [&config.opaque_server_setup, &config.server_hmac_key] {
        if path.exists() {
            bail!("{} already exists; refusing to overwrite a server secret", path.display());
        }
    }
    let setup = ServerSetup::<Suite>::new(&mut OsRng);
    let mut setup_file = Zeroizing::new(SETUP_MAGIC.to_vec());
    setup_file.extend_from_slice(&setup.serialize());
    write_new_secret(&config.opaque_server_setup, &setup_file)?;
    let mut hmac_file = Zeroizing::new(HMAC_MAGIC.to_vec());
    hmac_file.extend_from_slice(&random_bytes::<32>());
    write_new_secret(&config.server_hmac_key, &hmac_file)?;
    Ok(())
}

/// Writes `contents` to a new file with mode 0600: temp file, fsync, no-clobber hard link,
/// directory fsync.
///
/// # Errors
///
/// The file exists or cannot be written.
pub fn write_new_secret(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    create_private_dir(&dir)?;
    let tmp = dir.join(format!(
        ".tdrive-secret-{}.tmp",
        crate::crypto::uuid_string(&crate::crypto::new_id())
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> anyhow::Result<()> {
        let mut file = options.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        // A hard link fails if the target exists: no race can overwrite an existing secret.
        std::fs::hard_link(&tmp, path).with_context(|| format!("creating {}", path.display()))?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp);
    result?;
    if let Ok(dir_handle) = std::fs::File::open(&dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).with_context(|| format!("creating {}", dir.display()))
}

/// Warns when a secret file is readable by group or others. Used for every secret the server
/// reads: OPAQUE setup, HMAC key, gateway KEK, relay key, APNs key, relay and SMTP credentials.
pub fn warn_if_shared(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.permissions().mode() & 0o077 != 0
        {
            tracing::warn!(path = %path.display(), "secret file is readable by group or others; use mode 0600");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn read_secret(path: &Path, magic: [u8; 8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let bytes =
        Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    warn_if_shared(path);
    let Some(body) = bytes.strip_prefix(magic.as_slice()) else {
        bail!("{} is not a tdrive-server secret of the expected kind", path.display());
    };
    Ok(Zeroizing::new(body.to_vec()))
}

fn load_files(config: &SecretsConfig) -> anyhow::Result<ServerSecrets> {
    let setup = read_secret(&config.opaque_server_setup, *SETUP_MAGIC)?;
    let hmac = read_secret(&config.server_hmac_key, *HMAC_MAGIC)?;
    let hmac: [u8; 32] = hmac.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!("{} has the wrong length", config.server_hmac_key.display())
    })?;
    ServerSecrets::from_parts(&setup, hmac)
}

/// Loads the secrets for `serve`, generating them on a fresh instance, and checks them against
/// the fingerprints recorded in the database.
///
/// # Errors
///
/// Refuses to continue when the database is initialised (fingerprints recorded or accounts
/// present) and a secret file is missing or does not match.
pub async fn load_or_init(
    config: &SecretsConfig,
    pool: &SqlitePool,
) -> anyhow::Result<ServerSecrets> {
    let recorded_setup = crate::db::meta_get(pool, META_SETUP_FP).await?;
    let recorded_hmac = crate::db::meta_get(pool, META_HMAC_FP).await?;
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts").fetch_one(pool).await?;
    let initialised = recorded_setup.is_some() || recorded_hmac.is_some() || accounts > 0;

    let setup_exists = config.opaque_server_setup.exists();
    let hmac_exists = config.server_hmac_key.exists();
    if !setup_exists || !hmac_exists {
        if initialised {
            bail!(
                "the database is initialised but secret file(s) are missing ({}{}{}). Restore them \
                 from the separate secrets backup; generating new ones would lock every user out",
                if setup_exists { "" } else { "secrets.opaque_server_setup" },
                if !setup_exists && !hmac_exists { ", " } else { "" },
                if hmac_exists { "" } else { "secrets.server_hmac_key" },
            );
        }
        if setup_exists || hmac_exists {
            bail!(
                "only one of the two secret files exists; restore the other or remove both on a fresh instance"
            );
        }
        init_files(config)?;
        tracing::info!(
            "generated new server secrets for a fresh instance; back them up separately from the database"
        );
    }

    let secrets = load_files(config)?;
    match (&recorded_setup, &recorded_hmac) {
        (Some(setup_fp), Some(hmac_fp)) => {
            if setup_fp != &secrets.setup_fingerprint {
                bail!(
                    "secrets.opaque_server_setup does not match the fingerprint recorded in the database"
                );
            }
            if hmac_fp != &secrets.hmac_fingerprint {
                bail!(
                    "secrets.server_hmac_key does not match the fingerprint recorded in the database"
                );
            }
        }
        (None, None) if accounts == 0 => {
            crate::db::meta_set(pool, META_SETUP_FP, &secrets.setup_fingerprint).await?;
            crate::db::meta_set(pool, META_HMAC_FP, &secrets.hmac_fingerprint).await?;
        }
        _ => bail!(
            "the database has accounts or a partial secret fingerprint record; refusing to start"
        ),
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_writes_private_files_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let config = SecretsConfig {
            opaque_server_setup: dir.path().join("s/setup.bin"),
            server_hmac_key: dir.path().join("s/hmac.key"),
            ..SecretsConfig::default()
        };
        init_files(&config).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&config.opaque_server_setup).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let first = load_files(&config).unwrap();
        assert!(init_files(&config).is_err(), "second init must refuse");
        let second = load_files(&config).unwrap();
        assert_eq!(first.setup_fingerprint, second.setup_fingerprint);
        // swapped files are detected by their magic
        let swapped = SecretsConfig {
            opaque_server_setup: config.server_hmac_key.clone(),
            server_hmac_key: config.opaque_server_setup.clone(),
            ..SecretsConfig::default()
        };
        assert!(load_files(&swapped).is_err());
        // no temp files left behind
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("s")).unwrap().collect();
        assert_eq!(leftovers.len(), 2);
    }
}
