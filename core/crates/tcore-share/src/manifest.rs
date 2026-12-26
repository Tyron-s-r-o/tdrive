//! The share manifest (`shares.md` §6): model, strict reader, canonical writer, signing,
//! padding and encryption in the content format.
//!
//! ```text
//! object name  m-<revision, 20 digits>-<object id, 32 hex>
//! object       content format, file key = share manifest key(object id), file id = object id,
//!              B = 1 MiB, N = 256 (readers refuse other parameters)
//! plaintext    signature[64] ‖ public_key[32] ‖ json ‖ 0x80 ‖ 0x00 × z    (multiple of 4 096, ≤ 4 MiB)
//! ```
//!
//! Readers check, in this order: the ciphertext and plaintext limits while decrypting, the
//! padding, the share id against the public key, the strict Ed25519 signature, the strict JSON
//! (§6.5), and every limit and cross-reference of §6.2–§6.4 (and the folder rules of §6.3.1).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use tcore_crypto::hash::sha256;
use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{FileId, FileKey, ObjectId};
use tcore_format::FormatError;
use tcore_format::content::{
    ContentLayout, ContentParams, HEADER_LEN, SegmentHeader, StreamDecryptor, StreamEncryptor,
};
use zeroize::Zeroizing;

use crate::json::{self, MAX_INT, Value, Writer};
use crate::keys::{
    KEY_LEN, SIGNATURE_LEN, ShareId, ShareKeys, ShareSecret, ShareSigningKey,
    verify_manifest_signature,
};
use crate::link::Kind;
use crate::names::valid_name;
use crate::{ShareError, b64};

/// The manifest plaintext is padded to a multiple of this many bytes.
pub const PAD_BLOCK: usize = 4096;
/// Largest padded manifest plaintext (4 MiB).
pub const MAX_PLAINTEXT: usize = 4 << 20;
/// Largest manifest object: 4 MiB + one segment header + 4 · 64 block tags.
pub const MAX_CIPHERTEXT: u64 = 4_194_420;
/// Smallest manifest object (one padding block in one block).
pub const MIN_CIPHERTEXT: u64 = 4_164;
/// Most items in a manifest (folders count as items).
pub const MAX_ITEMS: usize = 1000;
/// Most objects in a manifest.
pub const MAX_OBJECTS: usize = 4000;
/// Longest title in bytes.
pub const MAX_TITLE: usize = 200;
/// Longest name in bytes.
pub const MAX_NAME: usize = 255;
/// Longest media type in bytes.
pub const MAX_MIME: usize = 100;
/// Most segments of one object.
pub const MAX_SEGMENTS: usize = 65_536;
/// Highest thumbnail pack number.
pub const MAX_PACK: u32 = 9999;
/// Shortest and longest thumbnail pack entry (1 … 256 KiB of JPEG plus salt and tag).
pub const THUMB_ENTRY_LEN: std::ops::RangeInclusive<u32> = 49..=262_192;
/// Deepest folder nesting of a `files` manifest (a folder directly in the shared root has
/// depth 1).
pub const MAX_FOLDER_DEPTH: usize = 32;
/// Deepest JSON nesting.
pub const MAX_JSON_DEPTH: usize = 8;

const fn invalid(what: &'static str) -> ShareError {
    ShareError::Invalid { what }
}

/// An object id of the manifest's `objects` map (32 lower-case hex in JSON, `c-<hex>.s<k>`
/// on the box).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectRef(pub [u8; 16]);

impl ObjectRef {
    /// 32 lower-case hex digits.
    #[must_use]
    pub fn to_hex(self) -> String {
        b64::hex(&self.0)
    }

    /// Parses 32 lower-case hex digits.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] otherwise.
    pub fn from_hex(text: &str) -> Result<Self, ShareError> {
        b64::unhex_exact(text).map(Self).ok_or(invalid("object id"))
    }

    /// The box name of segment `k`: `c-<object id>.s<k>`.
    #[must_use]
    pub fn segment_name(self, k: u32) -> String {
        format!("c-{}.s{k}", self.to_hex())
    }
}

impl fmt::Debug for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectRef({})", self.to_hex())
    }
}

/// The name of a manifest object: `m-<revision, 20 digits>-<object id, 32 hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestName {
    /// The revision (1 in version 1).
    pub revision: u64,
    /// The manifest object id (file id of the manifest object, input of its keys).
    pub object_id: ObjectId,
}

impl ManifestName {
    /// The version 1 name of a new manifest: revision 1.
    #[must_use]
    pub const fn first(object_id: ObjectId) -> Self {
        Self { revision: 1, object_id }
    }

    /// Parses a manifest name.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] unless the name is exactly `m-` + 20 digits + `-` + 32 lower-case
    /// hex digits with a revision in `1 … 2^53 − 1`.
    pub fn parse(name: &str) -> Result<Self, ShareError> {
        const BAD: ShareError = invalid("manifest name");
        let rest = name.strip_prefix("m-").ok_or(BAD)?;
        let (digits, hex) = rest.split_once('-').ok_or(BAD)?;
        if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        let revision: u64 = digits.parse().map_err(|_| BAD)?;
        if !(1..=MAX_INT).contains(&revision) {
            return Err(BAD);
        }
        let id = b64::unhex_exact::<16>(hex).ok_or(BAD)?;
        Ok(Self { revision, object_id: ObjectId(id) })
    }

    /// The box name.
    #[must_use]
    pub fn to_name(self) -> String {
        format!("m-{:020}-{}", self.revision, b64::hex(self.object_id.as_bytes()))
    }
}

/// The role of an object (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A rendition made for the share (`web`, `motion`).
    Rendition,
    /// An original (`original`, `original_motion`; `file` items).
    Original,
}

impl Role {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Rendition => "rendition",
            Self::Original => "original",
        }
    }
}

/// One segment's pins (§6.4): the SHA-256 of the whole segment blob and the salt of its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentPin {
    /// SHA-256 of the segment blob (header and blocks).
    pub sha256: [u8; 32],
    /// The 32-byte salt of the segment header.
    pub salt: [u8; 32],
}

/// An entry of `objects` (§6.4).
#[derive(Debug, Clone)]
pub struct ObjectEntry {
    /// Rendition or original.
    pub role: Role,
    /// The content file id (a hard-linked original keeps its library version's).
    pub file_id: FileId,
    /// The file key.
    pub key: FileKey,
    /// Plaintext length; authoritative for random access.
    pub size: u64,
    /// Media type, `type/subtype` in lower case without parameters.
    pub mime: String,
    /// Block size and segment blocks of every segment.
    pub params: ContentParams,
    /// One pin per segment, in order.
    pub segments: Vec<SegmentPin>,
}

impl ObjectEntry {
    /// The layout of the object (from the signed size and parameters).
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] if the size cannot be addressed (refused when parsing).
    pub fn layout(&self) -> Result<ContentLayout, ShareError> {
        Ok(self.params.layout(self.size)?)
    }

    fn validate(&self) -> Result<(), ShareError> {
        if self.size > MAX_INT {
            return Err(invalid("object size"));
        }
        if !valid_mime(&self.mime) {
            return Err(invalid("object mime"));
        }
        let expected = self.size.div_ceil(self.params.segment_size()).max(1);
        if expected > MAX_SEGMENTS as u64 || self.segments.len() as u64 != expected {
            return Err(invalid("object segment count"));
        }
        Ok(())
    }
}

/// The capture time of a photo: local date-time without zone, `YYYY-MM-DDTHH:MM:SS`.
fn valid_taken(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let mut n = 0u32;
        for &c in &b[r] {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + u32::from(c - b'0');
        }
        Some(n)
    };
    let (Some(_), Some(mo), Some(d), Some(h), Some(mi), Some(s)) =
        (num(0..4), num(5..7), num(8..10), num(11..13), num(14..16), num(17..19))
    else {
        return false;
    };
    (1..=12).contains(&mo) && (1..=31).contains(&d) && h <= 23 && mi <= 59 && s <= 59
}

/// `type/subtype`, lower case, without parameters, ≤ 100 bytes (§6.4).
pub(crate) fn valid_mime(mime: &str) -> bool {
    let token = |t: &str| {
        !t.is_empty()
            && t.as_bytes()[0].is_ascii_alphanumeric()
            && t.bytes().all(|c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(c, b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-')
            })
    };
    mime.len() <= MAX_MIME && mime.split_once('/').is_some_and(|(t, s)| token(t) && token(s))
}

/// Where an item's thumbnail lives (§6.3, §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThumbRef {
    /// Pack number `n` of `t-<n>`.
    pub pack: u32,
    /// Byte offset of the entry in the pack (≥ 8).
    pub offset: u64,
    /// Length of the entry (salt ‖ ciphertext).
    pub length: u32,
    /// SHA-256 of the entry.
    pub sha256: [u8; 32],
}

/// The type of an item (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemType {
    /// A still photo (`photos`).
    Photo,
    /// A video (`photos`).
    Video,
    /// A Live Photo: still and motion (`photos`).
    Live,
    /// A file (`files`).
    File,
    /// A folder (`files`, §6.3.1).
    Folder,
    /// A type this build does not know: shown as "needs a newer app", never interpreted.
    Unknown(String),
}

impl ItemType {
    fn as_str(&self) -> &str {
        match self {
            Self::Photo => "photo",
            Self::Video => "video",
            Self::Live => "live",
            Self::File => "file",
            Self::Folder => "folder",
            Self::Unknown(s) => s,
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "photo" => Self::Photo,
            "video" => Self::Video,
            "live" => Self::Live,
            "file" => Self::File,
            "folder" => Self::Folder,
            other => Self::Unknown(other.to_owned()),
        }
    }

    const fn fits(&self, kind: Kind) -> bool {
        matches!(
            (self, kind),
            (Self::Unknown(_), _)
                | (Self::Photo | Self::Video | Self::Live, Kind::Photos)
                | (Self::File | Self::Folder, Kind::Files)
        )
    }
}

/// One item of the manifest; its index in [`Manifest::items`] is its `item_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_field_names)]
pub struct Item {
    /// The type.
    pub item_type: ItemType,
    /// File or folder name (required for `file` and `folder`; for photos only with originals).
    pub name: Option<String>,
    /// `files` only: index of the containing `folder` item, `None` for the shared root.
    pub parent: Option<u32>,
    /// Pixel width of the displayed rendition.
    pub w: u64,
    /// Pixel height of the displayed rendition.
    pub h: u64,
    /// Duration of a video or a Live Photo's motion.
    pub duration_ms: u64,
    /// Capture time, `YYYY-MM-DDTHH:MM:SS`, local, without zone.
    pub taken: Option<String>,
    /// The thumbnail.
    pub thumb: Option<ThumbRef>,
    /// The displayed rendition.
    pub web: Option<ObjectRef>,
    /// The motion rendition of a Live Photo.
    pub motion: Option<ObjectRef>,
    /// The original.
    pub original: Option<ObjectRef>,
    /// The original video of a Live Photo with originals.
    pub original_motion: Option<ObjectRef>,
}

impl Item {
    /// An item of `item_type` with every other field empty (null, 0).
    #[must_use]
    pub const fn new(item_type: ItemType) -> Self {
        Self {
            item_type,
            name: None,
            parent: None,
            w: 0,
            h: 0,
            duration_ms: 0,
            taken: None,
            thumb: None,
            web: None,
            motion: None,
            original: None,
            original_motion: None,
        }
    }

    fn refs(&self) -> [(Option<ObjectRef>, Role); 4] {
        [
            (self.web, Role::Rendition),
            (self.motion, Role::Rendition),
            (self.original, Role::Original),
            (self.original_motion, Role::Original),
        ]
    }
}

/// The manifest (§6.2).
#[derive(Debug, Clone)]
pub struct Manifest {
    /// The share id; equals the link's.
    pub share_id: ShareId,
    /// The revision; equals the name's (1 in version 1).
    pub rev: u64,
    /// The kind; authoritative over the link's letter.
    pub kind: Kind,
    /// The title.
    pub title: Option<String>,
    /// Creation time, unix seconds (informational).
    pub created: u64,
    /// The items in display order.
    pub items: Vec<Item>,
    /// The objects by object id.
    pub objects: BTreeMap<ObjectRef, ObjectEntry>,
}

impl Manifest {
    /// Checks every limit and cross-reference of §6.2–§6.4 and §6.3.1.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] naming the first rule broken.
    pub fn validate(&self) -> Result<(), ShareError> {
        if !(1..=MAX_INT).contains(&self.rev) || self.created > MAX_INT {
            return Err(invalid("rev or created out of range"));
        }
        if self.title.as_ref().is_some_and(|t| t.len() > MAX_TITLE) {
            return Err(invalid("title longer than 200 bytes"));
        }
        if self.items.is_empty() || self.items.len() > MAX_ITEMS {
            return Err(invalid("item count"));
        }
        if self.objects.is_empty() || self.objects.len() > MAX_OBJECTS {
            return Err(invalid("object count"));
        }
        for entry in self.objects.values() {
            entry.validate()?;
        }
        let mut named = BTreeSet::new();
        let mut depth = vec![0usize; self.items.len()];
        let mut names_in_folder = BTreeSet::new();
        for (index, item) in self.items.iter().enumerate() {
            self.validate_item(index, item, &mut depth, &mut names_in_folder)?;
            for (object, role) in item.refs() {
                let Some(object) = object else { continue };
                let entry = self.objects.get(&object).ok_or(invalid("dangling object id"))?;
                if !matches!(item.item_type, ItemType::Unknown(_)) && entry.role != role {
                    return Err(invalid("object role does not match its use"));
                }
                named.insert(object);
            }
        }
        if named.len() != self.objects.len() {
            return Err(invalid("object not named by any item"));
        }
        Ok(())
    }

    fn validate_item(
        &self,
        index: usize,
        item: &Item,
        depth: &mut [usize],
        names_in_folder: &mut BTreeSet<(Option<u32>, String)>,
    ) -> Result<(), ShareError> {
        use ItemType::{File, Folder, Live, Photo, Unknown, Video};
        if !item.item_type.fits(self.kind) {
            return Err(invalid("item type does not fit the manifest kind"));
        }
        if let Some(name) = &item.name
            && !valid_name(name)
        {
            return Err(invalid("item name"));
        }
        if item.w > MAX_INT || item.h > MAX_INT || item.duration_ms > MAX_INT {
            return Err(invalid("item integer out of range"));
        }
        if let Some(taken) = &item.taken
            && !valid_taken(taken)
        {
            return Err(invalid("item taken"));
        }
        if let Some(t) = &item.thumb
            && (t.pack > MAX_PACK
                || t.offset < 8
                || t.offset > MAX_INT
                || !THUMB_ENTRY_LEN.contains(&t.length))
        {
            return Err(invalid("item thumb"));
        }
        // Folders (§6.3.1): parents come before their children, so cycles cannot occur.
        match (self.kind, item.parent) {
            (Kind::Photos, Some(_)) => return Err(invalid("parent in a photos manifest")),
            (Kind::Files, Some(parent)) => {
                let p = parent as usize;
                if p >= index {
                    return Err(invalid("parent is not an earlier item"));
                }
                if self.items[p].item_type != Folder {
                    return Err(invalid("parent is not a folder"));
                }
                depth[index] = depth[p] + usize::from(item.item_type == Folder);
            }
            _ => depth[index] = usize::from(item.item_type == Folder),
        }
        if depth[index] > MAX_FOLDER_DEPTH {
            return Err(invalid("folders nested too deep"));
        }
        let none = item.web.is_none() && item.motion.is_none() && item.original_motion.is_none();
        let ok = match item.item_type {
            Photo | Video => {
                item.web.is_some()
                    && item.motion.is_none()
                    && item.original_motion.is_none()
                    && (item.item_type == Video || item.duration_ms == 0)
                    && (item.name.is_none() || item.original.is_some())
            }
            Live => {
                item.web.is_some()
                    && item.motion.is_some()
                    && (item.original_motion.is_none() || item.original.is_some())
                    && (item.name.is_none() || item.original.is_some())
            }
            File => {
                item.name.is_some()
                    && item.original.is_some()
                    && none
                    && item.w == 0
                    && item.h == 0
                    && item.duration_ms == 0
                    && item.taken.is_none()
            }
            Folder => {
                item.name.is_some()
                    && none
                    && item.original.is_none()
                    && item.thumb.is_none()
                    && item.w == 0
                    && item.h == 0
                    && item.duration_ms == 0
                    && item.taken.is_none()
            }
            Unknown(_) => true,
        };
        if !ok {
            return Err(invalid("item fields do not fit its type"));
        }
        if self.kind == Kind::Files
            && matches!(item.item_type, File | Folder)
            && let Some(name) = &item.name
            && !names_in_folder.insert((item.parent, name.to_ascii_lowercase()))
        {
            return Err(invalid("duplicate name in one folder"));
        }
        Ok(())
    }

    /// The canonical JSON (no whitespace, fields in the order of §6.2). Validates first.
    ///
    /// # Errors
    ///
    /// As [`Manifest::validate`]; [`ShareError::Invalid`] for an item of unknown type
    /// (writers emit none in version 1).
    pub fn to_json(&self) -> Result<String, ShareError> {
        self.validate()?;
        if self.items.iter().any(|i| matches!(i.item_type, ItemType::Unknown(_))) {
            return Err(invalid("writers emit no unknown item types"));
        }
        let mut w = Writer::new();
        w.begin_obj();
        w.key("v");
        w.int(1);
        w.key("share_id");
        w.string(&self.share_id.to_base64());
        w.key("rev");
        w.int(self.rev);
        w.key("kind");
        w.string(self.kind.as_str());
        w.key("title");
        w.opt_string(self.title.as_deref());
        w.key("created");
        w.int(self.created);
        w.key("items");
        w.begin_arr();
        for item in &self.items {
            write_item(&mut w, self.kind, item);
        }
        w.end_arr();
        w.key("objects");
        w.begin_obj();
        for (id, entry) in &self.objects {
            w.key(&id.to_hex());
            write_entry(&mut w, entry);
        }
        w.end_obj();
        w.end_obj();
        Ok(w.finish())
    }

    /// Parses and checks the manifest JSON of share `share_id` at revision `rev` (§6.5).
    ///
    /// # Errors
    ///
    /// [`ShareError::Json`] for JSON outside the strict dialect, [`ShareError::NewerVersion`]
    /// for `v` ≠ 1, [`ShareError::Invalid`] for any other rule.
    pub fn from_json(json: &[u8], share_id: &ShareId, rev: u64) -> Result<Self, ShareError> {
        if json.len() > MAX_PLAINTEXT {
            return Err(ShareError::TooLarge { what: "manifest" });
        }
        let root = json::parse(json, MAX_JSON_DEPTH)?;
        if !matches!(root, Value::Obj(_)) {
            return Err(invalid("manifest is not an object"));
        }
        match root.get("v") {
            Some(Value::Int(1)) => {}
            Some(Value::Int(_)) => return Err(ShareError::NewerVersion),
            _ => return Err(invalid("v")),
        }
        let id = ShareId::from_base64(req_str(&root, "share_id")?)?;
        if id != *share_id {
            return Err(invalid("share_id differs from the link"));
        }
        let manifest_rev = req_int(&root, "rev")?;
        if manifest_rev != rev {
            return Err(invalid("rev differs from the manifest name"));
        }
        let kind = Kind::from_name(req_str(&root, "kind")?).ok_or(invalid("kind"))?;
        let title = opt_str(&root, "title")?.map(str::to_owned);
        let created = req_int(&root, "created")?;
        let Some(Value::Arr(items)) = root.get("items") else {
            return Err(invalid("items"));
        };
        if items.is_empty() || items.len() > MAX_ITEMS {
            return Err(invalid("item count"));
        }
        let Some(Value::Obj(objects)) = root.get("objects") else {
            return Err(invalid("objects"));
        };
        if objects.is_empty() || objects.len() > MAX_OBJECTS {
            return Err(invalid("object count"));
        }
        let objects = objects
            .iter()
            .map(|(k, v)| Ok((ObjectRef::from_hex(k)?, parse_entry(v)?)))
            .collect::<Result<BTreeMap<_, _>, ShareError>>()?;
        let items = items
            .iter()
            .map(|v| parse_item(v, kind, &objects))
            .collect::<Result<Vec<_>, ShareError>>()?;
        let manifest = Self { share_id: id, rev, kind, title, created, items, objects };
        manifest.validate()?;
        Ok(manifest)
    }
}

fn write_ref(w: &mut Writer, key: &str, r: Option<ObjectRef>) {
    w.key(key);
    match r {
        Some(r) => w.string(&r.to_hex()),
        None => w.null(),
    }
}

fn write_item(w: &mut Writer, kind: Kind, item: &Item) {
    w.begin_obj();
    w.key("type");
    w.string(item.item_type.as_str());
    w.key("name");
    w.opt_string(item.name.as_deref());
    if kind == Kind::Files {
        w.key("parent");
        match item.parent {
            Some(p) => w.int(u64::from(p)),
            None => w.null(),
        }
    }
    if item.item_type == ItemType::Folder {
        w.end_obj();
        return;
    }
    w.key("w");
    w.int(item.w);
    w.key("h");
    w.int(item.h);
    w.key("duration_ms");
    w.int(item.duration_ms);
    w.key("taken");
    w.opt_string(item.taken.as_deref());
    w.key("thumb");
    match &item.thumb {
        Some(t) => {
            w.begin_obj();
            w.key("pack");
            w.int(u64::from(t.pack));
            w.key("offset");
            w.int(t.offset);
            w.key("length");
            w.int(u64::from(t.length));
            w.key("sha256");
            w.string(&b64::hex(&t.sha256));
            w.end_obj();
        }
        None => w.null(),
    }
    write_ref(w, "web", item.web);
    write_ref(w, "motion", item.motion);
    write_ref(w, "original", item.original);
    write_ref(w, "original_motion", item.original_motion);
    w.end_obj();
}

fn write_entry(w: &mut Writer, e: &ObjectEntry) {
    w.begin_obj();
    w.key("role");
    w.string(e.role.as_str());
    w.key("file_id");
    w.string(&b64::hex(e.file_id.as_bytes()));
    w.key("key");
    w.string(&b64::encode(e.key.expose_secret()));
    w.key("size");
    w.int(e.size);
    w.key("mime");
    w.string(&e.mime);
    w.key("block_size");
    w.int(u64::from(e.params.block_size()));
    w.key("segment_blocks");
    w.int(u64::from(e.params.segment_blocks()));
    w.key("segments");
    w.begin_arr();
    for s in &e.segments {
        w.begin_obj();
        w.key("sha256");
        w.string(&b64::hex(&s.sha256));
        w.key("salt");
        w.string(&b64::hex(&s.salt));
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
}

fn req<'a>(obj: &'a Value, key: &'static str) -> Result<&'a Value, ShareError> {
    obj.get(key).ok_or(invalid(key))
}

fn req_int(obj: &Value, key: &'static str) -> Result<u64, ShareError> {
    match req(obj, key)? {
        Value::Int(n) => Ok(*n),
        _ => Err(invalid(key)),
    }
}

fn req_str<'a>(obj: &'a Value, key: &'static str) -> Result<&'a str, ShareError> {
    match req(obj, key)? {
        Value::Str(s) => Ok(s),
        _ => Err(invalid(key)),
    }
}

fn opt_str<'a>(obj: &'a Value, key: &'static str) -> Result<Option<&'a str>, ShareError> {
    match req(obj, key)? {
        Value::Str(s) => Ok(Some(s)),
        Value::Null => Ok(None),
        _ => Err(invalid(key)),
    }
}

fn opt_ref(obj: &Value, key: &'static str) -> Result<Option<ObjectRef>, ShareError> {
    opt_str(obj, key)?.map(ObjectRef::from_hex).transpose()
}

fn hex32(v: &Value, what: &'static str) -> Result<[u8; 32], ShareError> {
    match v {
        Value::Str(s) => b64::unhex_exact(s).ok_or(invalid(what)),
        _ => Err(invalid(what)),
    }
}

/// Parses an object entry (§6.4) from its JSON value; also used by the wasm module, which
/// receives single entries from the viewer's page.
pub(crate) fn parse_entry(v: &Value) -> Result<ObjectEntry, ShareError> {
    if !matches!(v, Value::Obj(_)) {
        return Err(invalid("object entry"));
    }
    let role = match req_str(v, "role")? {
        "rendition" => Role::Rendition,
        "original" => Role::Original,
        _ => return Err(invalid("role")),
    };
    let file_id = FileId(b64::unhex_exact(req_str(v, "file_id")?).ok_or(invalid("file_id"))?);
    let key = b64::decode_exact::<KEY_LEN>(req_str(v, "key")?).ok_or(invalid("key"))?;
    let key = FileKey::from_bytes(*Zeroizing::new(key));
    let size = req_int(v, "size")?;
    let mime = req_str(v, "mime")?.to_owned();
    let block_size = u32::try_from(req_int(v, "block_size")?).map_err(|_| invalid("block_size"))?;
    let segment_blocks =
        u32::try_from(req_int(v, "segment_blocks")?).map_err(|_| invalid("segment_blocks"))?;
    let params = ContentParams::new(block_size, segment_blocks)
        .map_err(|_| invalid("content parameters"))?;
    let Value::Arr(segments) = req(v, "segments")? else {
        return Err(invalid("segments"));
    };
    let expected = size.div_ceil(params.segment_size()).max(1);
    if segments.len() as u64 != expected || segments.len() > MAX_SEGMENTS {
        return Err(invalid("object segment count"));
    }
    let segments = segments
        .iter()
        .map(|s| {
            Ok(SegmentPin {
                sha256: hex32(req(s, "sha256")?, "sha256")?,
                salt: hex32(req(s, "salt")?, "salt")?,
            })
        })
        .collect::<Result<Vec<_>, ShareError>>()?;
    let entry = ObjectEntry { role, file_id, key, size, mime, params, segments };
    entry.validate()?;
    Ok(entry)
}

/// Parses one object entry from JSON bytes (the viewer passes entries to its worker).
///
/// # Errors
///
/// [`ShareError::Json`] or [`ShareError::Invalid`].
pub fn parse_object_entry(json: &[u8]) -> Result<ObjectEntry, ShareError> {
    if json.len() > MAX_PLAINTEXT {
        return Err(ShareError::TooLarge { what: "object entry" });
    }
    parse_entry(&json::parse(json, MAX_JSON_DEPTH)?)
}

fn int_field_zero_or_absent(v: &Value, key: &str) -> bool {
    matches!(v.get(key), None | Some(Value::Null | Value::Int(0)))
}

fn parse_item(
    v: &Value,
    kind: Kind,
    objects: &BTreeMap<ObjectRef, ObjectEntry>,
) -> Result<Item, ShareError> {
    if !matches!(v, Value::Obj(_)) {
        return Err(invalid("item"));
    }
    let item_type = ItemType::parse(req_str(v, "type")?);
    let mut item = Item::new(item_type.clone());
    let parent = |required: bool| -> Result<Option<u32>, ShareError> {
        match v.get("parent") {
            None if !required => Ok(None),
            Some(Value::Null) => Ok(None),
            Some(Value::Int(n)) => u32::try_from(*n).map(Some).map_err(|_| invalid("parent")),
            _ => Err(invalid("parent")),
        }
    };
    match item_type {
        ItemType::Unknown(_) => {
            // Never interpreted; only its references count, so that an object named only by
            // a newer item type is not refused as unnamed.
            item.parent = parent(false)?;
            for (key, slot) in [
                ("web", &mut item.web),
                ("motion", &mut item.motion),
                ("original", &mut item.original),
                ("original_motion", &mut item.original_motion),
            ] {
                if let Some(Value::Str(s)) = v.get(key)
                    && let Ok(r) = ObjectRef::from_hex(s)
                    && objects.contains_key(&r)
                {
                    *slot = Some(r);
                }
            }
            return Ok(item);
        }
        ItemType::Folder => {
            item.name = opt_str(v, "name")?.map(str::to_owned);
            item.parent = parent(true)?;
            for key in ["w", "h", "duration_ms"] {
                if !int_field_zero_or_absent(v, key) {
                    return Err(invalid("item fields do not fit its type"));
                }
            }
            for key in ["taken", "thumb", "web", "motion", "original", "original_motion"] {
                if !matches!(v.get(key), None | Some(Value::Null)) {
                    return Err(invalid("item fields do not fit its type"));
                }
            }
            return Ok(item);
        }
        _ => {}
    }
    item.name = opt_str(v, "name")?.map(str::to_owned);
    item.parent = parent(kind == Kind::Files)?;
    item.w = req_int(v, "w")?;
    item.h = req_int(v, "h")?;
    item.duration_ms = req_int(v, "duration_ms")?;
    item.taken = opt_str(v, "taken")?.map(str::to_owned);
    item.thumb = match req(v, "thumb")? {
        Value::Null => None,
        t @ Value::Obj(_) => Some(ThumbRef {
            pack: u32::try_from(req_int(t, "pack")?).map_err(|_| invalid("thumb"))?,
            offset: req_int(t, "offset")?,
            length: u32::try_from(req_int(t, "length")?).map_err(|_| invalid("thumb"))?,
            sha256: hex32(req(t, "sha256")?, "thumb sha256")?,
        }),
        _ => return Err(invalid("thumb")),
    };
    item.web = opt_ref(v, "web")?;
    item.motion = opt_ref(v, "motion")?;
    item.original = opt_ref(v, "original")?;
    item.original_motion = opt_ref(v, "original_motion")?;
    Ok(item)
}

/// Builds the padded plaintext `signature ‖ public_key ‖ json ‖ 0x80 ‖ 0x00 × z` of a
/// manifest. `json` is signed as given; [`seal_manifest`] passes the canonical JSON.
///
/// # Errors
///
/// [`ShareError::TooLarge`] above 4 MiB.
pub fn manifest_plaintext(
    signing: &ShareSigningKey,
    object_id: &ObjectId,
    json: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ShareError> {
    let unpadded = SIGNATURE_LEN + KEY_LEN + json.len() + 1;
    let padded = unpadded.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    if padded > MAX_PLAINTEXT {
        return Err(ShareError::TooLarge { what: "manifest" });
    }
    let mut out = Zeroizing::new(Vec::with_capacity(padded));
    out.extend_from_slice(&signing.sign_manifest(object_id, json));
    out.extend_from_slice(&signing.public_key());
    out.extend_from_slice(json);
    out.push(0x80);
    out.resize(padded, 0);
    Ok(out)
}

/// Encrypts a manifest plaintext in the content format (B = 1 MiB, N = 256) under the share
/// manifest key of `object_id`, with the segment salt from `rng`.
///
/// # Errors
///
/// [`ShareError::TooLarge`] above 4 MiB; random-source failures.
pub fn encrypt_manifest_plaintext(
    keys: &ShareKeys,
    object_id: &ObjectId,
    plaintext: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, ShareError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(ShareError::TooLarge { what: "manifest" });
    }
    let mut enc = StreamEncryptor::new(
        keys.manifest_key(object_id),
        FileId(*object_id.as_bytes()),
        ContentParams::V1,
    );
    let mut out = Vec::with_capacity(plaintext.len() + 52 + 16 * 4);
    for chunk in enc.update(plaintext, rng)? {
        out.extend_from_slice(&chunk.bytes);
    }
    for chunk in enc.finish(rng)? {
        out.extend_from_slice(&chunk.bytes);
    }
    Ok(out)
}

/// A sealed manifest: the object to write as `m-<revision>-<object id>` and its JSON.
#[derive(Debug, Clone)]
pub struct SealedManifest {
    /// The manifest object (write it last, §5).
    pub bytes: Vec<u8>,
    /// The canonical JSON that was signed (it holds file keys: never log it).
    pub json: Zeroizing<String>,
}

/// Signs, pads and encrypts a manifest (§6.1). `manifest.share_id` must be the signing key's
/// share id and `manifest.rev` the name's revision.
///
/// # Errors
///
/// As [`Manifest::to_json`]; [`ShareError::Invalid`] for a mismatched share id or revision;
/// [`ShareError::TooLarge`] above 4 MiB.
pub fn seal_manifest(
    signing: &ShareSigningKey,
    secret: &ShareSecret,
    name: &ManifestName,
    manifest: &Manifest,
    rng: &mut impl SecureRandom,
) -> Result<SealedManifest, ShareError> {
    let share_id = signing.share_id();
    if manifest.share_id != share_id {
        return Err(invalid("manifest share_id is not the signing key's"));
    }
    if manifest.rev != name.revision {
        return Err(invalid("manifest rev is not the name's"));
    }
    let json = Zeroizing::new(manifest.to_json()?);
    let plaintext = manifest_plaintext(signing, &name.object_id, json.as_bytes())?;
    let keys = ShareKeys::new(secret, share_id);
    let bytes = encrypt_manifest_plaintext(&keys, &name.object_id, &plaintext, rng)?;
    Ok(SealedManifest { bytes, json })
}

/// Removes the padding of a manifest plaintext (§6.1) and returns `signature ‖ public_key ‖
/// json`.
///
/// # Errors
///
/// [`ShareError::Invalid`] if more than 4 095 zero bytes end it, no `0x80` follows them, fewer
/// than 97 bytes remain, or (stricter than §6.1 requires) the length is not a multiple of
/// 4 096.
pub fn unpad(plaintext: &[u8]) -> Result<&[u8], ShareError> {
    let zeros = plaintext.iter().rev().take_while(|&&b| b == 0).count();
    if zeros > PAD_BLOCK - 1 {
        return Err(invalid("more than 4095 padding zeros"));
    }
    let end = plaintext.len() - zeros;
    if end == 0 || plaintext[end - 1] != 0x80 {
        return Err(invalid("padding without 0x80"));
    }
    let body = &plaintext[..end - 1];
    if body.len() < SIGNATURE_LEN + KEY_LEN + 1 {
        return Err(invalid("manifest plaintext too short"));
    }
    if !plaintext.len().is_multiple_of(PAD_BLOCK) {
        return Err(invalid("manifest plaintext not a multiple of 4096"));
    }
    Ok(body)
}

/// A verified and parsed manifest.
#[derive(Debug, Clone)]
pub struct OpenedManifest {
    /// The parsed manifest.
    pub manifest: Manifest,
    /// The exact signed JSON bytes (strictly validated; holds file keys).
    pub json: Zeroizing<Vec<u8>>,
    /// The share's public key.
    pub public_key: [u8; KEY_LEN],
}

/// Verifies and parses a decrypted manifest plaintext of share `share_id` named `name`:
/// padding, share id, signature, JSON — in this order (§3, §6.5).
///
/// # Errors
///
/// [`ShareError::ShareIdMismatch`], [`ShareError::WeakPublicKey`], [`ShareError::BadSignature`],
/// otherwise as [`unpad`] and [`Manifest::from_json`].
pub fn open_plaintext(
    share_id: &ShareId,
    name: &ManifestName,
    plaintext: &[u8],
) -> Result<OpenedManifest, ShareError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(ShareError::TooLarge { what: "manifest" });
    }
    let body = unpad(plaintext)?;
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&body[..SIGNATURE_LEN]);
    let mut public_key = [0u8; KEY_LEN];
    public_key.copy_from_slice(&body[SIGNATURE_LEN..SIGNATURE_LEN + KEY_LEN]);
    let json = &body[SIGNATURE_LEN + KEY_LEN..];
    verify_manifest_signature(share_id, &name.object_id, &public_key, &signature, json)?;
    let manifest = Manifest::from_json(json, share_id, name.revision)?;
    Ok(OpenedManifest { manifest, json: Zeroizing::new(json.to_vec()), public_key })
}

/// Decrypts a manifest object as a stream (§6.1), refusing as soon as more than
/// [`MAX_CIPHERTEXT`] bytes or more than [`MAX_PLAINTEXT`] bytes of plaintext arrive.
pub struct ManifestReader {
    keys: ShareKeys,
    name: ManifestName,
    head: Vec<u8>,
    decryptor: Option<StreamDecryptor>,
    plaintext: Zeroizing<Vec<u8>>,
    received: u64,
    failed: bool,
}

impl ManifestReader {
    /// A reader for manifest `name` of the share whose keys are `keys`.
    #[must_use]
    pub fn new(keys: &ShareKeys, name: ManifestName) -> Self {
        Self {
            keys: keys.clone(),
            name,
            head: Vec::with_capacity(HEADER_LEN),
            decryptor: None,
            plaintext: Zeroizing::new(Vec::new()),
            received: 0,
            failed: false,
        }
    }

    /// The name of the manifest being read.
    #[must_use]
    pub const fn name(&self) -> ManifestName {
        self.name
    }

    /// Feeds the next ciphertext bytes.
    ///
    /// # Errors
    ///
    /// [`ShareError::TooLarge`] past the limits; [`ShareError::Invalid`] for a segment header
    /// with other parameters than B = 1 MiB, N = 256, segment 0; content-format errors. After an
    /// error the reader refuses everything.
    pub fn push(&mut self, mut data: &[u8]) -> Result<(), ShareError> {
        if self.failed {
            return Err(invalid("manifest reader failed earlier"));
        }
        let result = self.push_inner(&mut data);
        if result.is_err() {
            self.failed = true;
            self.plaintext.clear();
        }
        result
    }

    fn push_inner(&mut self, data: &mut &[u8]) -> Result<(), ShareError> {
        self.received = self.received.saturating_add(data.len() as u64);
        if self.received > MAX_CIPHERTEXT {
            return Err(ShareError::TooLarge { what: "manifest object" });
        }
        if self.decryptor.is_none() {
            let take = (HEADER_LEN - self.head.len()).min(data.len());
            self.head.extend_from_slice(&data[..take]);
            *data = &data[take..];
            if self.head.len() < HEADER_LEN {
                return Ok(());
            }
            let header = SegmentHeader::decode(&self.head)?;
            if header.params() != ContentParams::V1 || header.segment_index() != 0 {
                return Err(invalid("manifest segment parameters"));
            }
            let mut decryptor = StreamDecryptor::new(
                self.keys.manifest_key(&self.name.object_id),
                FileId(*self.name.object_id.as_bytes()),
            );
            let out = Zeroizing::new(decryptor.update(&self.head)?);
            self.decryptor = Some(decryptor);
            self.append(&out)?;
        }
        if let Some(decryptor) = self.decryptor.as_mut() {
            let out = Zeroizing::new(decryptor.update(data)?);
            self.append(&out)?;
        }
        Ok(())
    }

    fn append(&mut self, out: &[u8]) -> Result<(), ShareError> {
        if self.plaintext.len() + out.len() > MAX_PLAINTEXT {
            return Err(ShareError::TooLarge { what: "manifest plaintext" });
        }
        self.plaintext.extend_from_slice(out);
        Ok(())
    }

    /// Ends the stream, then verifies and parses the manifest.
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] with `Truncated` for a missing end; as [`open_plaintext`].
    pub fn finish(mut self) -> Result<OpenedManifest, ShareError> {
        if self.failed {
            return Err(invalid("manifest reader failed earlier"));
        }
        let decryptor = self.decryptor.take().ok_or(ShareError::Format(FormatError::Truncated))?;
        let tail = Zeroizing::new(decryptor.finish()?);
        self.append(&tail)?;
        open_plaintext(self.keys.share_id(), &self.name, &self.plaintext)
    }
}

impl fmt::Debug for ManifestReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestReader")
            .field("name", &self.name.to_name())
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

/// Decrypts, verifies and parses a whole manifest object.
///
/// # Errors
///
/// As [`ManifestReader::push`] and [`ManifestReader::finish`].
pub fn open_manifest(
    keys: &ShareKeys,
    name: ManifestName,
    bytes: &[u8],
) -> Result<OpenedManifest, ShareError> {
    let mut reader = ManifestReader::new(keys, name);
    reader.push(bytes)?;
    reader.finish()
}

/// SHA-256 helper for writers that pin data (thumbnail entries, segments).
#[must_use]
pub fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    sha256(&[bytes])
}
// SPDX-License-Identifier: Apache-2.0
