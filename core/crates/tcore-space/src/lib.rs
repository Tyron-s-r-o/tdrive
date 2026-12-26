// SPDX-License-Identifier: Apache-2.0
//! Shared albums between tPhotos accounts — the reference implementation of
//! `docs/format/shared-albums.md`.
//!
//! # Responsibility
//!
//! - [`identity`]: the account signing key (Ed25519 from the master key), the identity card that
//!   binds it to the account's X25519 key, and the safety code two people compare;
//! - [`invite`]: the invite link (secret and owner key out of band), the server token and the
//!   join MAC that stop the server from substituting a member's key;
//! - [`entry`]: the signed, hash-chained entries of an album's shared log;
//! - [`body`]: what entries carry (membership, sealed album-key grants, encrypted item manifests);
//! - [`state`]: the verifier every device runs over the log — signatures, chain, owner-only
//!   membership, key versions, pinned keys (TOFU with a hard stop), rollback floors;
//! - [`names`]: object names inside the album folder on the owner's box.
//!
//! # Rules
//!
//! No I/O; randomness comes from the caller. Untrusted input never panics.

#![forbid(unsafe_code)]

pub mod body;
pub mod entry;
pub mod identity;
pub mod invite;
pub mod names;
pub mod state;

mod error;
mod text;

#[cfg(test)]
mod tests;

pub use error::SpaceError;
pub use identity::{AccountSigningKey, IdentityCard, SigningPublicKey, safety_code};
pub use invite::{InviteLink, InviteSecret, JoinRequest};

/// A shared album's id: 16 random bytes, also the folder name `spaces/<32 hex>/` on the box.
pub type SpaceId = [u8; 16];
/// An item id inside a shared album: 16 random bytes.
pub type ItemId = [u8; 16];
