//! Share links of tDrive / tPhotos — the reference implementation of `docs/format/shares.md`
//! (format revision 6).
//!
//! # Responsibility
//!
//! Everything a sender device and a recipient (the apps' core, and the web viewer through
//! `tcore-share-wasm`) need to agree on byte for byte:
//!
//! - [`link`]: the link `https://<host>/p|f/<share id>#<secret>`, canonical base64url, version by
//!   fragment length;
//! - [`keys`]: the per-share secret, the Ed25519 signing key whose hash is the share id, and the
//!   three HKDF outputs (access token, share manifest key, thumbnail entry keys);
//! - [`manifest`]: the signed JSON manifest — model, strict parser, writer, padding, encryption in
//!   the content format, and the reader that checks share id, signature and every rule of §6;
//! - [`thumbs`]: the thumbnail pack (§7);
//! - [`object`]: content objects of a share (`c-<id>.s<k>`): segment pins (header salt and
//!   whole-segment SHA-256), block decryption and range plans for streaming;
//! - [`record`]: the share record, sealed-object purpose `0x06` (§8);
//! - [`names`]: box names, file-name sanitising and the inline media-type list (§6.6).
//!
//! # Rules
//!
//! No I/O and no randomness of its own: callers pass bytes in and a
//! [`SecureRandom`](tcore_crypto::SecureRandom) where something is drawn. Untrusted input never
//! panics; every limit of the specification is enforced while reading, before memory grows.

#![forbid(unsafe_code)]

mod b64;
mod error;
mod json;

pub mod keys;
pub mod link;
pub mod manifest;
pub mod names;
pub mod object;
pub mod record;
pub mod thumbs;

#[cfg(test)]
mod tests;

pub use error::ShareError;
pub use keys::{AccessToken, ShareId, ShareKeys, ShareSecret, ShareSigningKey};
pub use link::{Kind, Link, LinkError, LinkOptions};
pub use manifest::{
    Item, ItemType, Manifest, ManifestName, ManifestReader, ObjectEntry, ObjectRef, OpenedManifest,
    Role, SegmentPin, ThumbRef,
};
pub use record::{ItemRef, ShareRecord};
// SPDX-License-Identifier: Apache-2.0
