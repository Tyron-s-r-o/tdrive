// SPDX-License-Identifier: AGPL-3.0-or-later
//! The gateway's per-account SSH keys and the key-encryption key that
//! protects them at rest.
//!
//! `POST /v1/gateway/enable` draws a 32-byte Ed25519 seed; the database stores only
//! `XChaCha20-Poly1305(gateway KEK, nonce, aad = label ‖ account_id, seed)`. The KEK lives in a
//! secret file next to the OPAQUE setup (mode 0600, outside database backups). This protects
//! database backups only: the running server can use every key, by design.

use std::path::Path;
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{HashAlg, PrivateKey};
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::crypto::random_bytes;

const KEK_MAGIC: &[u8; 8] = b"TDGWKEK1";
const META_FP: &str = "gateway_kek_fingerprint";
const AAD_LABEL: &[u8] = b"tdrive/v1/gateway-ssh-key";

/// The gateway key-encryption key.
pub struct GatewayKek(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for GatewayKek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GatewayKek(<redacted>)")
    }
}

impl GatewayKek {
    /// A random key (tests).
    #[must_use]
    pub fn ephemeral() -> Self {
        Self(Zeroizing::new(random_bytes()))
    }

    fn fingerprint(&self) -> String {
        crate::crypto::hex(&crate::crypto::sha256(
            &[b"tdrive/v1/secret-fingerprint/gateway-kek\0".as_slice(), self.0.as_slice()].concat(),
        ))
    }

    /// Loads the KEK file, creating it while no gateway credentials exist (nothing depends on it
    /// yet). With credentials present, a missing or different file stops the server: a new key
    /// could not decrypt the stored SSH keys.
    ///
    /// # Errors
    ///
    /// Missing or mismatched file on an instance with gateway credentials; I/O errors.
    pub async fn load_or_init(path: &Path, pool: &SqlitePool) -> anyhow::Result<Self> {
        // Share reader keys and managed-slot keys and passwords
        // are sealed under the same key.
        let credentials: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM gateway_credentials) + (SELECT count(*) FROM share_readers) \
             + (SELECT count(*) FROM managed_slots WHERE ssh_private_key_ct IS NOT NULL OR password_ct IS NOT NULL)",
        )
        .fetch_one(pool)
        .await?;
        let recorded = crate::db::meta_get(pool, META_FP).await?;
        if !path.exists() {
            if credentials > 0 || recorded.is_some() {
                anyhow::bail!(
                    "{} is missing but gateway credentials exist; restore it from the secrets backup \
                     (a new key cannot decrypt the stored SSH keys)",
                    path.display()
                );
            }
            let mut file = Zeroizing::new(KEK_MAGIC.to_vec());
            file.extend_from_slice(&random_bytes::<32>());
            crate::secrets::write_new_secret(path, &file)?;
            tracing::info!(
                "generated the gateway key-encryption key; back it up with the other secrets"
            );
        }
        let bytes = Zeroizing::new(
            std::fs::read(path).map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?,
        );
        crate::secrets::warn_if_shared(path);
        let Some(body) = bytes.strip_prefix(KEK_MAGIC.as_slice()) else {
            anyhow::bail!("{} is not a gateway key-encryption key", path.display());
        };
        let key: [u8; 32] = body
            .try_into()
            .map_err(|_| anyhow::anyhow!("{} has the wrong length", path.display()))?;
        let kek = Self(Zeroizing::new(key));
        match recorded {
            Some(fp) if fp != kek.fingerprint() => {
                anyhow::bail!(
                    "{} does not match the fingerprint recorded in the database",
                    path.display()
                )
            }
            Some(_) => {}
            None => crate::db::meta_set(pool, META_FP, &kek.fingerprint()).await?,
        }
        Ok(kek)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.as_slice().into())
    }

    /// Encrypts an Ed25519 seed for `account`: `nonce[24] ‖ ciphertext ‖ tag`.
    ///
    /// # Errors
    ///
    /// Never in practice.
    pub fn seal(&self, account: &[u8; 16], seed: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        self.seal_labeled(AAD_LABEL, account, seed)
    }

    /// Decrypts a seed stored for `account`.
    ///
    /// # Errors
    ///
    /// Wrong key, wrong account or a damaged value.
    pub fn open(&self, account: &[u8; 16], sealed: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        self.open_labeled(AAD_LABEL, account, sealed)
    }

    /// [`Self::seal`] under another AAD label (`label ‖ account_id`): the share reader key uses
    /// `tdrive-server/share-reader/v1`, so neither seed opens as the other or
    /// for another account.
    ///
    /// # Errors
    ///
    /// Never in practice.
    pub fn seal_labeled(
        &self,
        label: &[u8],
        account: &[u8; 16],
        seed: &[u8; 32],
    ) -> anyhow::Result<Vec<u8>> {
        let nonce: [u8; 24] = random_bytes();
        let aad = [label, account.as_slice()].concat();
        let ct = self
            .cipher()
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: seed, aad: &aad })
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        Ok([nonce.as_slice(), &ct].concat())
    }

    /// [`Self::open`] under another AAD label.
    ///
    /// # Errors
    ///
    /// Wrong key, label or account, or a damaged value.
    pub fn open_labeled(
        &self,
        label: &[u8],
        account: &[u8; 16],
        sealed: &[u8],
    ) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        if sealed.len() != 24 + 32 + 16 {
            anyhow::bail!("stored SSH key has the wrong length");
        }
        let aad = [label, account.as_slice()].concat();
        let (nonce, ct) = sealed.split_at(24);
        let plain = Zeroizing::new(
            self.cipher()
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| anyhow::anyhow!("stored SSH key does not decrypt"))?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&plain);
        Ok(seed)
    }
}

impl GatewayKek {
    /// Encrypts a value of any length (a sub-account password) under `label ‖ id`:
    /// `nonce[24] ‖ ciphertext ‖ tag`.
    ///
    /// # Errors
    ///
    /// Never in practice.
    pub fn seal_bytes(&self, label: &[u8], id: &[u8; 16], plain: &[u8]) -> anyhow::Result<Vec<u8>> {
        let nonce: [u8; 24] = random_bytes();
        let aad = [label, id.as_slice()].concat();
        let ct = self
            .cipher()
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        Ok([nonce.as_slice(), &ct].concat())
    }

    /// Decrypts a value sealed with [`Self::seal_bytes`].
    ///
    /// # Errors
    ///
    /// Wrong key, label or id, or a damaged value.
    pub fn open_bytes(
        &self,
        label: &[u8],
        id: &[u8; 16],
        sealed: &[u8],
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < 24 + 16 {
            anyhow::bail!("sealed value is too short");
        }
        let aad = [label, id.as_slice()].concat();
        let (nonce, ct) = sealed.split_at(24);
        self.cipher()
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map(Zeroizing::new)
            .map_err(|_| anyhow::anyhow!("sealed value does not decrypt"))
    }
}

/// An Ed25519 key from its seed, with the comment the spec asks for.
#[must_use]
pub fn private_key(seed: &[u8; 32], comment: &str) -> PrivateKey {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(seed));
    key.set_comment(comment);
    key
}

/// A fresh key: `(seed, OpenSSH public key line, SHA-256 fingerprint)`.
///
/// # Errors
///
/// Encoding failures (not expected for Ed25519).
pub fn generate(comment: &str) -> anyhow::Result<(Zeroizing<[u8; 32]>, String, String)> {
    let seed = Zeroizing::new(random_bytes::<32>());
    let key = private_key(&seed, comment);
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow::anyhow!("encoding the public key: {e}"))?;
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok((seed, public, fingerprint))
}

/// The private key as an `Arc` for the SFTP client.
#[must_use]
pub fn shared(seed: &[u8; 32]) -> Arc<PrivateKey> {
    Arc::new(private_key(seed, "tdrive-gateway"))
}

/// OpenSSH private-key text (tests install it nowhere; used only to check round trips).
///
/// # Errors
///
/// Encoding failures.
pub fn openssh_private(seed: &[u8; 32]) -> anyhow::Result<Zeroizing<String>> {
    private_key(seed, "tdrive-gateway")
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_length_seal_is_bound_to_label_and_id() {
        let kek = GatewayKek::ephemeral();
        let id = [3u8; 16];
        let sealed = kek.seal_bytes(b"label-a", &id, b"a password of any length").unwrap();
        assert_eq!(
            &kek.open_bytes(b"label-a", &id, &sealed).unwrap()[..],
            b"a password of any length"
        );
        assert!(kek.open_bytes(b"label-b", &id, &sealed).is_err(), "other label");
        assert!(kek.open_bytes(b"label-a", &[4u8; 16], &sealed).is_err(), "other id");
        assert!(kek.open_bytes(b"label-a", &id, &sealed[..20]).is_err(), "truncated");
        let empty = kek.seal_bytes(b"label-a", &id, b"").unwrap();
        assert!(kek.open_bytes(b"label-a", &id, &empty).unwrap().is_empty());
    }
}
