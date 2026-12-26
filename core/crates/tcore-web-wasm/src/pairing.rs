// SPDX-License-Identifier: Apache-2.0
//! The browser as the viewer ("TV") side of QR pairing (keys.md §3.2), on
//! the primitives of `tcore_crypto::pairing` and the QR codec
//! (`tcore_api::pairing`, built without the `net` feature).
//!
//! Per link: an X25519 key pair and the pairing secret, drawn from the entropy pool (TV key
//! first, then the secret), kept only here and wiped by `lock`, by a new link and after the
//! grant opened. The link id and origin given to [`Pairing::qr`] are the ones the code and the
//! grant are bound to.

use tcore_api::pairing::{PairingPayload, is_canonical_origin};
use tcore_crypto::pairing::{
    GrantPlaintext, HelloNonce, PairingSecret, confirmation_code, generate_tv_key_pair, open_grant,
};
use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{AccountId, IdentityKeyPair, IdentityPublicKey, LinkId};
use zeroize::Zeroizing;

use crate::passkey;

/// Errors of pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    /// Bad input (origin form, link id, nonce, lengths).
    Input(&'static str),
    /// No keys or no link yet (`pairing_keys`, then `pairing_qr`).
    NoKeys,
    /// No randomness.
    Random,
    /// The grant does not open (wrong link, account, origin, secret or tampered bytes).
    Authentication,
    /// The grant's plaintext violates the layout.
    Format,
    /// The master key in the grant does not match the key bundle's identity.
    IdentityMismatch,
}

/// One link's secrets.
pub struct Pairing {
    tv: IdentityKeyPair,
    secret: PairingSecret,
    /// `tv_public_key`.
    pub public_key: [u8; 32],
    /// The link and origin the QR was made for.
    pub link: Option<(LinkId, String)>,
}

impl std::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pairing")
            .field("link", &self.link.as_ref().map(|l| &l.1))
            .finish_non_exhaustive()
    }
}

/// Checks the origin form of the pairing protocol (`http` only for a loopback host).
///
/// # Errors
///
/// [`PairingError::Input`].
pub fn check_origin(origin: &str) -> Result<(), PairingError> {
    if is_canonical_origin(origin, true) {
        Ok(())
    } else {
        Err(PairingError::Input("origin is not in the form scheme://host[:port]"))
    }
}

impl Pairing {
    /// Fresh keys for one link.
    ///
    /// # Errors
    ///
    /// [`PairingError::Random`].
    pub fn new(rng: &mut impl SecureRandom) -> Result<Self, PairingError> {
        let tv = generate_tv_key_pair(rng).map_err(|_| PairingError::Random)?;
        let secret = PairingSecret::generate(rng).map_err(|_| PairingError::Random)?;
        let public_key = tv.public_key().to_bytes();
        Ok(Self { tv, secret, public_key, link: None })
    }

    /// The QR text for `link_id` (16 bytes), `origin` and the device name (cut to 64 bytes at
    /// a character boundary). Remembers link and origin for the later steps.
    ///
    /// # Errors
    ///
    /// [`PairingError::Input`] for a bad link id or an origin not in the §1.10.3 form.
    pub fn qr(
        &mut self,
        link_id: &[u8],
        origin: &str,
        name: &str,
    ) -> Result<Zeroizing<String>, PairingError> {
        let link = LinkId::from_slice(link_id)
            .map_err(|_| PairingError::Input("link id must be 16 bytes"))?;
        check_origin(origin)?;
        let mut cut = name.len().min(64);
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        let payload = PairingPayload {
            link_id: link,
            tv_public_key: IdentityPublicKey::from_bytes(self.public_key),
            secret: PairingSecret::from_bytes(*self.secret.expose_secret()),
            server_origin: origin.to_owned(),
            tv_name: name[..cut].to_owned(),
        };
        let text = payload.format().map_err(|_| PairingError::Input("QR payload"))?;
        self.link = Some((link, origin.to_owned()));
        Ok(text)
    }

    fn link(&self, origin: &str) -> Result<&(LinkId, String), PairingError> {
        let link = self.link.as_ref().ok_or(PairingError::NoKeys)?;
        if !origin.is_empty() && origin != link.1 {
            return Err(PairingError::Input("origin differs from the one in the QR"));
        }
        Ok(link)
    }

    /// The six-digit confirmation code for the phone's hello nonce (keys.md §3.2). `origin`
    /// may be empty (the QR's is used); otherwise it must equal it.
    ///
    /// # Errors
    ///
    /// [`PairingError::NoKeys`] before `qr`, [`PairingError::Input`] for a bad nonce.
    pub fn code(
        &self,
        hello_nonce: &[u8],
        origin: &str,
    ) -> Result<Zeroizing<String>, PairingError> {
        let (link, origin) = self.link(origin)?;
        let nonce = HelloNonce::from_slice(hello_nonce)
            .map_err(|_| PairingError::Input("hello nonce must be 16 bytes"))?;
        let code = confirmation_code(&self.secret, link, &nonce, &self.tv.public_key(), origin);
        Ok(Zeroizing::new(code.as_str().to_owned()))
    }

    /// Opens the grant (keys.md §3.2) for `account` and checks the master key against the key
    /// bundle's identity public key (constant time).
    ///
    /// # Errors
    ///
    /// [`PairingError`] for anything wrong; nothing is returned unless every check passed.
    pub fn finish(
        &self,
        grant: &[u8],
        account: &AccountId,
        bundle: &IdentityPublicKey,
    ) -> Result<GrantPlaintext, PairingError> {
        let (link, origin) = self.link("")?;
        let plain = open_grant(&self.tv, &self.secret, link, account, origin, grant).map_err(
            |e| match e {
                tcore_crypto::CryptoError::Malformed { .. } => PairingError::Format,
                _ => PairingError::Authentication,
            },
        )?;
        passkey::check_identity(&plain.master_key, bundle)
            .map_err(|_| PairingError::IdentityMismatch)?;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        for ok in [
            "https://drive.example.com",
            "https://drive.example.com:8443",
            "http://localhost:8080",
            "http://127.0.0.1",
            "https://[2001:db8::1]:9000",
        ] {
            assert!(check_origin(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "drive.example.com",
            "https://Drive.example.com",
            "https://drive.example.com/",
            "https://drive.example.com:443",
            "https://d.example.com:08443",
            "http://drive.example.com",
            "https://a@b.com",
            "ftp://x.com",
            "https://x.com.",
        ] {
            assert!(check_origin(bad).is_err(), "{bad}");
        }
    }
}
