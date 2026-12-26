// SPDX-License-Identifier: Apache-2.0
//! Bodies of log entries (`shared-albums.md` §5.2, §6) and the album-key grants (§3.3).
//!
//! Membership bodies are clear JSON (cards and sealed grants; the server knows the membership
//! anyway). Every other body is JSON encrypted under the album metadata key of the entry's key
//! version:
//!
//! ```text
//! meta key = HKDF-SHA256(album key_v, "", "tdrive/v1/space/meta" ‖ space_id ‖ v (u32 BE))
//! body     = nonce[24] ‖ XChaCha20-Poly1305(meta key, nonce, AAD = entry header, JSON)
//! grant    = seal(member X25519, AAD = "tdrive/v1/space/grant" ‖ space_id ‖ v ‖ member account
//!                 ‖ owner ed25519 key, album key_v)
//! ```

use serde::{Deserialize, Serialize};
use tcore_crypto::aead::{AeadKey, NONCE_LEN};
use tcore_crypto::kdf::hkdf_sha256;
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::seal;
use tcore_crypto::{IdentityKeyPair, IdentityPublicKey, SpaceKey};
use zeroize::Zeroizing;

use crate::entry::{HEADER_LEN, Header};
use crate::identity::{SigningPublicKey, label};
use crate::text::{serde_b64, serde_b64_32, serde_id};
use crate::{ItemId, SpaceError, SpaceId};

/// One sealed album key for one account and key version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Recipient account.
    #[serde(with = "serde_id")]
    pub account: [u8; 16],
    /// Key version.
    pub v: u32,
    /// Sealed key.
    #[serde(with = "serde_b64")]
    pub sealed: Vec<u8>,
}

fn grant_aad(space: &SpaceId, v: u32, account: &[u8; 16], owner: &SigningPublicKey) -> Vec<u8> {
    [label::GRANT, space, &v.to_be_bytes(), account, &owner.0].concat()
}

impl Grant {
    /// Seals `key` (version `v`) to a member.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Crypto`] for a low-order key or a failing random source.
    pub fn seal(
        space: &SpaceId,
        v: u32,
        key: &SpaceKey,
        account: [u8; 16],
        recipient: &IdentityPublicKey,
        owner: &SigningPublicKey,
        rng: &mut impl SecureRandom,
    ) -> Result<Self, SpaceError> {
        let sealed =
            seal::seal(recipient, &grant_aad(space, v, &account, owner), key.expose_secret(), rng)?;
        Ok(Self { account, v, sealed })
    }

    /// Opens a grant addressed to `me`.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Crypto`] if it does not open.
    pub fn open(
        &self,
        space: &SpaceId,
        me: &IdentityKeyPair,
        owner: &SigningPublicKey,
    ) -> Result<SpaceKey, SpaceError> {
        let plain = Zeroizing::new(seal::open(
            me,
            &grant_aad(space, self.v, &self.account, owner),
            &self.sealed,
        )?);
        Ok(SpaceKey::from_slice(&plain)?)
    }
}

/// Body of `Genesis` and `AddMember`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MemberBody {
    /// The member's (for genesis: the owner's) identity card.
    #[serde(with = "serde_b64")]
    pub card: Vec<u8>,
    /// Grants to that account (genesis: version 0; add: every version so far).
    pub grants: Vec<Grant>,
    /// Display name the owner gives the member (e-mail or name), optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Genesis only: what the space is (absent = an album; `shared-folders.md` §2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_kind: Option<SpaceKind>,
    /// `AddMember` in a shared folder: the member's permission (absent = `edit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perm: Option<Perm>,
}

/// What a space is. Fixed by the genesis entry for the life of the space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpaceKind {
    /// A shared photo album of tPhotos (`shared-albums.md`).
    #[default]
    Album,
    /// A shared folder of tDrive (`shared-folders.md`).
    Folder,
}

/// A member's permission in a shared folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Perm {
    /// May read only.
    Read,
    /// May create, rename, move, trash and write new versions.
    #[default]
    Edit,
}

/// Body of `SetPermission` (clear; `subject` names the member).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermBody {
    /// The new permission.
    pub perm: Perm,
}

/// Body of `RemoveMember` and `Rotate`: grants of the new key version to every remaining member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateBody {
    /// One grant per remaining member, owner included.
    pub grants: Vec<Grant>,
}

/// Album info (`SetInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InfoBody {
    /// Title.
    pub title: String,
    /// Limit of member contributions in bytes (owner's box), 0 = none allowed.
    #[serde(default)]
    pub contribution_limit: u64,
    /// For the owner's devices only: which library album this album publishes, sealed under a
    /// key derived from the owner's master key (members cannot open it). Lets every device of
    /// the owner keep the album in step with the library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_ref: Option<String>,
}

/// A segment of a content object in the album folder, pinned by its whole-segment SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentEntry {
    /// Object name inside the album folder (`names` grammar).
    pub name: String,
    /// SHA-256 of the whole stored segment.
    #[serde(with = "serde_b64_32")]
    pub sha256: [u8; 32],
    /// Stored size of the segment in bytes.
    pub size: u64,
}

/// What a file of an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileRole {
    /// The original photo or video.
    Original,
    /// An edited rendition.
    Edited,
    /// The video of a Live Photo.
    Motion,
    /// The thumbnail (JPEG), re-encrypted for the album.
    Thumb,
}

/// One content object of an item: the existing library object (hard-linked, same file key) or a
/// re-encrypted / contributed one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Role.
    pub role: FileRole,
    /// File id of the content object (bound into the segment keys and the 0x05 wrap).
    #[serde(with = "serde_id")]
    pub file_id: [u8; 16],
    /// Plaintext size.
    pub size: u64,
    /// Media type, e.g. `image/heic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    /// Content block size (content.md).
    pub block_size: u32,
    /// Blocks per segment.
    pub segment_blocks: u32,
    /// Segments in order.
    pub segments: Vec<SegmentEntry>,
    /// Key version the file key is wrapped under.
    pub kv: u32,
    /// The file key wrapped under the album key, purpose 0x05.
    #[serde(with = "serde_b64")]
    pub key: Vec<u8>,
}

/// Geographic point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Latitude.
    pub lat: f64,
    /// Longitude.
    pub lon: f64,
}

/// What an `AddItem` entry carries: the signed item manifest (R4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ItemManifest {
    /// Item id (new, random).
    #[serde(with = "serde_id")]
    pub item: ItemId,
    /// `photo`, `video` or `live`.
    pub kind: String,
    /// Capture time (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_ms: Option<i64>,
    /// Location (members always see it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<Location>,
    /// Caption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Original file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Pixel size, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Pixel size, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// The content objects.
    pub files: Vec<FileEntry>,
    /// The member who contributed it (32 hex), on an item the owner adopted into the library
    /// and published again. Only the owner may set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Shared folders: the parent folder item (32 hex); absent = the shared folder's root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Shared folders: modification time of the content (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_ms: Option<i64>,
}

/// `EditItem`: new metadata and/or a new version (never overwrites the original objects).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EditBody {
    /// Item.
    #[serde(with = "serde_id")]
    pub item: ItemId,
    /// New caption (`Some("")` clears).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// New capture time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_ms: Option<i64>,
    /// New location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<Location>,
    /// New files replacing those of the same role (a new version).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileEntry>,
    /// Shared folders: new name (rename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Shared folders: new parent (move): 32 hex of a folder item, or `""` for the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Shared folders, with `files`: the file id of the `original` the writer started from. An
    /// edit whose base is not the current version has no effect (`shared-folders.md` §6); an
    /// honest writer rebuilds it as a conflict copy instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Shared folders: modification time of the new content (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_ms: Option<i64>,
}

/// `TrashItem`, `RestoreItem`, `PurgeItem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRefBody {
    /// Item.
    #[serde(with = "serde_id")]
    pub item: ItemId,
}

/// The AEAD key of encrypted bodies for one key version.
///
/// # Panics
///
/// Never: 32 bytes is within the HKDF output limit.
#[must_use]
pub fn meta_key(space: &SpaceId, v: u32, key: &SpaceKey) -> AeadKey {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha256(key.expose_secret(), &[], &[label::META, space, &v.to_be_bytes()], out.as_mut())
        .expect("32 bytes is within the HKDF limit");
    AeadKey::from_bytes(*out)
}

/// Encrypts a JSON body for `header` (whose `key_version` selects `key`).
///
/// # Errors
///
/// [`SpaceError::Crypto`].
pub fn encrypt(
    header: &Header,
    key: &SpaceKey,
    json: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, SpaceError> {
    let total = NONCE_LEN + json.len() + 16;
    let len = u32::try_from(total).map_err(|_| SpaceError::Invalid { what: "body too large" })?;
    let aad = header.encode(len);
    let nonce: [u8; NONCE_LEN] = random_array(rng)?;
    let ct = meta_key(&header.space, header.key_version, key).seal(&nonce, &aad, json)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts an encrypted body; `header_bytes` is the entry's signed header.
///
/// # Errors
///
/// [`SpaceError::Crypto`] if it does not authenticate.
pub fn decrypt(
    header: &Header,
    header_bytes: &[u8; HEADER_LEN],
    key: &SpaceKey,
    body: &[u8],
) -> Result<Vec<u8>, SpaceError> {
    if body.len() < NONCE_LEN + 16 {
        return Err(SpaceError::Invalid { what: "encrypted body" });
    }
    let (nonce, ct) = body.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] =
        nonce.try_into().map_err(|_| SpaceError::Invalid { what: "nonce" })?;
    Ok(meta_key(&header.space, header.key_version, key).open(&nonce, header_bytes, ct)?)
}

/// JSON helper.
///
/// # Errors
///
/// [`SpaceError::Invalid`].
pub fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>, SpaceError> {
    serde_json::to_vec(v).map_err(|_| SpaceError::Invalid { what: "json" })
}

/// JSON helper.
///
/// # Errors
///
/// [`SpaceError::Invalid`].
pub fn from_json<'a, T: Deserialize<'a>>(b: &'a [u8]) -> Result<T, SpaceError> {
    serde_json::from_slice(b).map_err(|_| SpaceError::Invalid { what: "entry body json" })
}
