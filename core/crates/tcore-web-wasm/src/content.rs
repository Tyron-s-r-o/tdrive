// SPDX-License-Identifier: Apache-2.0
//! Reading one content object: a file version in segments or in a pack, or a thumbnail.
//!
//! A [`Source`] holds the file key and where the ciphertext lives. The page or the Service
//! Worker fetches ciphertext from the box proxy (`GET /v1/box/o/{class}/{name}` with `Range`)
//! and hands it here:
//!
//! - segments: random access block by block ([`Source::range_plan`], [`Source::block_decrypt`]
//!   with the segment's 52-byte header, checked against the expected index and the layout), or a
//!   whole segment ([`Source::segment_open`], which first checks its length and the SHA-256
//!   pinned in the signed op);
//! - packed files and thumbnails: one AEAD entry ([`Source::entry_open`]).
//!
//! [`Source::export`] / [`Source::import`] move one source (with its file key, never the master
//! key) to another wasm instance, e.g. the Service Worker's.

use tcore_crypto::hash::sha256;
use tcore_crypto::wrap::unwrap_file_key;
use tcore_crypto::{BlobId, CollectionKeyId, FileId, FileKey, MasterKey, ObjectId};
use tcore_format::content::{
    ContentLayout, ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader,
};
use tcore_format::pack::{self, PACK_HEADER_LEN};
use tcore_meta::codec::{Reader, Writer};
use tcore_meta::op::SegmentRef;
use tcore_meta::sealed::id_hex;
use tcore_meta::{Content, Version};
use zeroize::Zeroizing;

use crate::json::Json;

/// Errors of content reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentError {
    /// Bad argument (index, range, kind of source).
    Input(&'static str),
    /// Decryption or format failure (authentication, header, length).
    Format(String),
    /// A whole segment does not match its pinned length or SHA-256.
    Hash,
}

/// Where the ciphertext lives.
#[derive(Debug, Clone)]
pub enum Place {
    /// Content-format segments, one blob each.
    Segments {
        /// Block size and segment blocks.
        params: ContentParams,
        /// The segment blobs and their pinned SHA-256.
        segments: Vec<SegmentRef>,
    },
    /// One entry of a pack blob.
    Packed {
        /// Pack blob.
        pack: BlobId,
        /// Entry offset.
        offset: u64,
        /// Entry length.
        length: u32,
    },
    /// A thumbnail blob: pack header and one entry (`thumbs/<ab>/<id>`).
    Thumb {
        /// Thumbnail id (also the entry's object id).
        id: [u8; 16],
        /// Entry length.
        length: u32,
    },
}

/// One readable content object.
pub struct Source {
    /// Content file id (the version id, or the thumbnail id).
    pub file_id: FileId,
    key: FileKey,
    /// Plaintext size (thumbnails: entry length − 48).
    pub size: u64,
    /// Where it lives.
    pub place: Place,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("file_id", &self.file_id)
            .field("size", &self.size)
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

fn fmt_err(e: impl std::fmt::Display) -> ContentError {
    ContentError::Format(e.to_string())
}

/// Path of a segment blob below `blobs/`, as the box proxy names it: the id in hex.
fn hex(id: &[u8; 16]) -> String {
    id_hex(id)
}

/// A thumbnail reference (`tcore-app` `ThumbRef`): `u8 1 ‖ version[16] ‖ id[16] ‖ bytes(wrapped) ‖ u32 length`.
#[derive(Debug, Clone)]
pub struct ThumbRef {
    /// The version it was rendered from.
    pub version: FileId,
    /// Thumbnail id.
    pub id: [u8; 16],
    /// Wrapped file key (purpose 3, file id = thumbnail id).
    pub wrapped: Vec<u8>,
    /// Entry length.
    pub length: u32,
}

impl ThumbRef {
    /// Decodes the attribute value.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.u8().ok()? != 1 {
            return None;
        }
        let t = Self {
            version: FileId(r.array().ok()?),
            id: r.array().ok()?,
            wrapped: r.bytes(256).ok()?,
            length: r.u32().ok()?,
        };
        r.finish().ok()?;
        Some(t)
    }
}

/// The collection key every file of the drive uses today (`tcore-sync` `DRIVE_COLLECTION`):
/// taken from the version's wrapped key, so another collection works the same way.
fn file_key(
    mk: &MasterKey,
    collection: CollectionKeyId,
    file: FileId,
    wrapped: &[u8],
) -> Result<FileKey, ContentError> {
    unwrap_file_key(&mk.collection_key(collection), &file, wrapped).map_err(fmt_err)
}

impl Source {
    /// A file version.
    ///
    /// # Errors
    ///
    /// [`ContentError::Format`] if the file key does not unwrap or the layout is invalid.
    pub fn version(mk: &MasterKey, v: &Version) -> Result<Self, ContentError> {
        let cid = CollectionKeyId { collection: v.key.collection, epoch: v.key.epoch };
        let key = file_key(mk, cid, v.id, &v.key.wrapped)?;
        let place = match &v.content {
            Content::Segments { block_size, segment_blocks, segments } => {
                let params = ContentParams::new(*block_size, *segment_blocks).map_err(fmt_err)?;
                let layout = params.layout(v.size).map_err(fmt_err)?;
                if layout.segment_count() as usize != segments.len() {
                    return Err(ContentError::Format(
                        "segment count does not match the size".into(),
                    ));
                }
                Place::Segments { params, segments: segments.clone() }
            }
            Content::Packed { pack, offset, length } => {
                if u64::from(*length) != v.size + pack::ENTRY_OVERHEAD as u64 {
                    return Err(ContentError::Format(
                        "pack entry length does not match the size".into(),
                    ));
                }
                Place::Packed { pack: *pack, offset: *offset, length: *length }
            }
        };
        Ok(Self { file_id: v.id, key, size: v.size, place })
    }

    /// A thumbnail from its attribute value.
    ///
    /// # Errors
    ///
    /// [`ContentError::Format`] for a malformed reference or a key that does not unwrap.
    pub fn thumb(
        mk: &MasterKey,
        collection: CollectionKeyId,
        value: &[u8],
    ) -> Result<Self, ContentError> {
        let t =
            ThumbRef::decode(value).ok_or(ContentError::Format("thumbnail reference".into()))?;
        let overhead = u32::try_from(pack::ENTRY_OVERHEAD).unwrap_or(u32::MAX);
        if t.length <= overhead
            || t.length as usize > pack::ENTRY_OVERHEAD + pack::MAX_ENTRY_PLAINTEXT
        {
            return Err(ContentError::Format("thumbnail length".into()));
        }
        let key = file_key(mk, collection, FileId(t.id), &t.wrapped)?;
        Ok(Self {
            file_id: FileId(t.id),
            key,
            size: u64::from(t.length - overhead),
            place: Place::Thumb { id: t.id, length: t.length },
        })
    }

    fn layout(&self) -> Result<(ContentLayout, &[SegmentRef]), ContentError> {
        match &self.place {
            Place::Segments { params, segments } => {
                Ok((params.layout(self.size).map_err(fmt_err)?, segments))
            }
            _ => Err(ContentError::Input("not a segmented object")),
        }
    }

    /// JSON: the objects to fetch and how to read them.
    ///
    /// `{"kind":"segments","size","blockSize","segmentBlocks","headerLen":52,"objects":[{"class":"blobs","name","size"}]}`,
    /// `{"kind":"packed","size","objects":[{"class":"packs","name","offset","length"}]}`,
    /// `{"kind":"thumb","size","objects":[{"class":"thumbs","name","offset":0,"length"}]}`.
    ///
    /// # Errors
    ///
    /// [`ContentError::Format`] for an invalid layout.
    pub fn plan_json(&self, j: &mut Json) -> Result<(), ContentError> {
        j.key_u64("size", self.size);
        match &self.place {
            Place::Segments { params, segments } => {
                let layout = params.layout(self.size).map_err(fmt_err)?;
                j.key_str("kind", "segments");
                j.key_u64("blockSize", u64::from(params.block_size()));
                j.key_u64("segmentBlocks", u64::from(params.segment_blocks()));
                j.key_u64("headerLen", HEADER_LEN as u64);
                j.key("objects");
                j.arr_start();
                for (k, s) in segments.iter().enumerate() {
                    let len = u32::try_from(k)
                        .ok()
                        .and_then(|k| layout.segment_ciphertext_len(k))
                        .unwrap_or(0);
                    j.obj_start();
                    j.key_str("class", "blobs");
                    j.key_str("name", &hex(&s.blob.0));
                    j.key_u64("size", len);
                    j.obj_end();
                }
                j.arr_end();
            }
            Place::Packed { pack, offset, length } => {
                j.key_str("kind", "packed");
                j.key("objects");
                j.arr_start();
                j.obj_start();
                j.key_str("class", "packs");
                j.key_str("name", &hex(&pack.0));
                j.key_u64("offset", *offset);
                j.key_u64("length", u64::from(*length));
                j.obj_end();
                j.arr_end();
            }
            Place::Thumb { id, length } => {
                j.key_str("kind", "thumb");
                j.key("objects");
                j.arr_start();
                j.obj_start();
                j.key_str("class", "thumbs");
                j.key_str("name", &hex(id));
                j.key_u64("offset", 0);
                j.key_u64("length", PACK_HEADER_LEN as u64 + u64::from(*length));
                j.obj_end();
                j.arr_end();
            }
        }
        Ok(())
    }

    /// The block reads for plaintext `start .. end` as JSON
    /// `[{"segment","block","ciphertext_start","ciphertext_end","plaintext_offset","skip","take"}]`
    /// (the share viewer's shape, so `objstream.js` logic carries over).
    ///
    /// # Errors
    ///
    /// [`ContentError::Input`] for a range outside the object or a non-segmented source.
    pub fn range_plan(&self, start: u64, end: u64) -> Result<String, ContentError> {
        const OUTSIDE: ContentError = ContentError::Input("range outside the object");
        let (layout, _) = self.layout()?;
        if start > end || end > self.size {
            return Err(OUTSIDE);
        }
        let params = layout.params();
        let block_size = u64::from(params.block_size());
        let mut j = Json::new();
        j.arr_start();
        if start < end {
            let mut offset = start - start % block_size;
            while offset < end {
                let pos = params.locate(offset).ok_or(OUTSIDE)?;
                let len =
                    u64::from(layout.block_plaintext_len(pos.segment, pos.block).ok_or(OUTSIDE)?);
                let ct = layout.block_ciphertext_range(pos.segment, pos.block).ok_or(OUTSIDE)?;
                let skip = start.saturating_sub(offset);
                let take = end.min(offset + len) - (offset + skip);
                j.obj_start();
                j.key_u64("segment", u64::from(pos.segment));
                j.key_u64("block", u64::from(pos.block));
                j.key_u64("ciphertext_start", ct.start);
                j.key_u64("ciphertext_end", ct.end);
                j.key_u64("plaintext_offset", offset);
                j.key_u64("skip", skip);
                j.key_u64("take", take);
                j.obj_end();
                offset += block_size;
            }
        }
        j.arr_end();
        Ok(j.finish())
    }

    /// Decrypts block `block` of segment `k`; `header` is the segment's first 52 bytes.
    ///
    /// # Errors
    ///
    /// [`ContentError::Format`] for a header of another segment or other parameters, a wrong
    /// length or failed authentication.
    pub fn block_decrypt(
        &self,
        k: u32,
        header: &[u8],
        block: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        let (layout, segments) = self.layout()?;
        if k as usize >= segments.len() {
            return Err(ContentError::Input("segment index"));
        }
        let header =
            SegmentHeader::decode(header.get(..HEADER_LEN).unwrap_or(header)).map_err(fmt_err)?;
        let cipher =
            SegmentCipher::for_segment(&self.key, &self.file_id, &header, k).map_err(fmt_err)?;
        Ok(Zeroizing::new(
            cipher.open_block_in_layout(&layout, block, ciphertext).map_err(fmt_err)?,
        ))
    }

    /// Decrypts consecutive blocks of segment `k` starting at `first`; `ciphertext` holds whole
    /// blocks back to back (one ranged read). Returns their plaintext concatenated.
    ///
    /// # Errors
    ///
    /// [`ContentError::Input`] if the ciphertext ends inside a block or runs past the segment;
    /// as [`Source::block_decrypt`].
    pub fn blocks_decrypt(
        &self,
        k: u32,
        header: &[u8],
        first: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        let (layout, segments) = self.layout()?;
        if k as usize >= segments.len() {
            return Err(ContentError::Input("segment index"));
        }
        let header =
            SegmentHeader::decode(header.get(..HEADER_LEN).unwrap_or(header)).map_err(fmt_err)?;
        let cipher =
            SegmentCipher::for_segment(&self.key, &self.file_id, &header, k).map_err(fmt_err)?;
        let blocks = layout.segment_block_count(k).ok_or(ContentError::Input("segment index"))?;
        let mut out = Zeroizing::new(Vec::new());
        let mut at = 0usize;
        let mut b = first;
        while at < ciphertext.len() {
            if b >= blocks {
                return Err(ContentError::Input("ciphertext runs past the segment"));
            }
            let r = layout.block_ciphertext_range(k, b).ok_or(ContentError::Input("block"))?;
            let len = usize::try_from(r.end - r.start).map_err(|_| ContentError::Input("block"))?;
            let ct = ciphertext
                .get(at..at + len)
                .ok_or(ContentError::Input("ciphertext ends inside a block"))?;
            out.extend_from_slice(&Zeroizing::new(
                cipher.open_block_in_layout(&layout, b, ct).map_err(fmt_err)?,
            ));
            at += len;
            b += 1;
        }
        Ok(out)
    }

    /// Verifies a whole segment blob (length and pinned SHA-256) and decrypts it.
    ///
    /// # Errors
    ///
    /// [`ContentError::Hash`] for a truncated, extended or replaced blob; as [`Source::block_decrypt`].
    pub fn segment_open(&self, k: u32, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        let (layout, segments) = self.layout()?;
        let pin = segments.get(k as usize).ok_or(ContentError::Input("segment index"))?;
        let expected =
            layout.segment_ciphertext_len(k).ok_or(ContentError::Input("segment index"))?;
        if blob.len() as u64 != expected || sha256(&[blob]) != pin.sha256 {
            return Err(ContentError::Hash);
        }
        let header = SegmentHeader::decode(&blob[..HEADER_LEN]).map_err(fmt_err)?;
        let cipher =
            SegmentCipher::for_segment(&self.key, &self.file_id, &header, k).map_err(fmt_err)?;
        let blocks = layout.segment_block_count(k).ok_or(ContentError::Input("segment index"))?;
        let cap = usize::try_from(layout.segment_plaintext_len(k).unwrap_or(0)).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(cap));
        for b in 0..blocks {
            let r = layout.block_ciphertext_range(k, b).ok_or(ContentError::Input("block"))?;
            let ct = blob
                .get(
                    usize::try_from(r.start).unwrap_or(usize::MAX)
                        ..usize::try_from(r.end).unwrap_or(usize::MAX),
                )
                .ok_or(ContentError::Hash)?;
            out.extend_from_slice(&Zeroizing::new(
                cipher.open_block_in_layout(&layout, b, ct).map_err(fmt_err)?,
            ));
        }
        Ok(out)
    }

    /// Decrypts a packed file's entry (exactly its `offset .. offset + length` bytes) or a
    /// thumbnail blob (pack header and entry, `0 .. 8 + length`).
    ///
    /// # Errors
    ///
    /// [`ContentError::Format`] for a wrong length, header or failed authentication.
    pub fn entry_open(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        let object = ObjectId(self.file_id.0);
        match &self.place {
            Place::Packed { length, .. } => {
                if bytes.len() != *length as usize {
                    return Err(ContentError::Format("pack entry length".into()));
                }
                Ok(Zeroizing::new(pack::open_entry(&self.key, &object, bytes).map_err(fmt_err)?))
            }
            Place::Thumb { length, .. } => {
                if bytes.len() != PACK_HEADER_LEN + *length as usize {
                    return Err(ContentError::Format("thumbnail length".into()));
                }
                pack::check_pack_header(bytes).map_err(fmt_err)?;
                Ok(Zeroizing::new(
                    pack::open_entry(&self.key, &object, &bytes[PACK_HEADER_LEN..])
                        .map_err(fmt_err)?,
                ))
            }
            Place::Segments { .. } => Err(ContentError::Input("not a packed object")),
        }
    }

    /// Binary form for another instance (holds the file key; zeroise after use):
    /// `01 ‖ kind u8 ‖ file_id[16] ‖ key[32] ‖ size u64 ‖ place`, place =
    /// segments `block_size u32 ‖ segment_blocks u32 ‖ count u32 ‖ (blob[16] ‖ sha256[32])…`,
    /// packed `pack[16] ‖ offset u64 ‖ length u32`, thumb `id[16] ‖ length u32`.
    #[must_use]
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(1);
        w.u8(match self.place {
            Place::Segments { .. } => 1,
            Place::Packed { .. } => 2,
            Place::Thumb { .. } => 3,
        });
        w.raw(self.file_id.as_bytes());
        w.raw(self.key.expose_secret());
        w.u64(self.size);
        match &self.place {
            Place::Segments { params, segments } => {
                w.u32(params.block_size());
                w.u32(params.segment_blocks());
                w.u32(u32::try_from(segments.len()).unwrap_or(u32::MAX));
                for s in segments {
                    w.raw(s.blob.as_bytes());
                    w.raw(&s.sha256);
                }
            }
            Place::Packed { pack, offset, length } => {
                w.raw(pack.as_bytes());
                w.u64(*offset);
                w.u32(*length);
            }
            Place::Thumb { id, length } => {
                w.raw(id);
                w.u32(*length);
            }
        }
        Zeroizing::new(w.finish())
    }

    /// Parses [`Source::export`].
    ///
    /// # Errors
    ///
    /// [`ContentError::Input`] for a malformed entry.
    pub fn import(bytes: &[u8]) -> Result<Self, ContentError> {
        const BAD: ContentError = ContentError::Input("malformed source entry");
        let mut r = Reader::new(bytes);
        if r.u8().map_err(|_| BAD)? != 1 {
            return Err(BAD);
        }
        let kind = r.u8().map_err(|_| BAD)?;
        let file_id = FileId(r.array().map_err(|_| BAD)?);
        let key = FileKey::from_bytes(*Zeroizing::new(r.array::<32>().map_err(|_| BAD)?));
        let size = r.u64().map_err(|_| BAD)?;
        let place = match kind {
            1 => {
                let params =
                    ContentParams::new(r.u32().map_err(|_| BAD)?, r.u32().map_err(|_| BAD)?)
                        .map_err(|_| BAD)?;
                let n = r.u32().map_err(|_| BAD)? as usize;
                let layout = params.layout(size).map_err(|_| BAD)?;
                if n != layout.segment_count() as usize {
                    return Err(BAD);
                }
                let mut segments = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    segments.push(SegmentRef {
                        blob: BlobId(r.array().map_err(|_| BAD)?),
                        sha256: r.array().map_err(|_| BAD)?,
                    });
                }
                Place::Segments { params, segments }
            }
            2 => Place::Packed {
                pack: BlobId(r.array().map_err(|_| BAD)?),
                offset: r.u64().map_err(|_| BAD)?,
                length: r.u32().map_err(|_| BAD)?,
            },
            3 => {
                Place::Thumb { id: r.array().map_err(|_| BAD)?, length: r.u32().map_err(|_| BAD)? }
            }
            _ => return Err(BAD),
        };
        r.finish().map_err(|_| BAD)?;
        Ok(Self { file_id, key, size, place })
    }
}
