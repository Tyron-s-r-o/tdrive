// SPDX-License-Identifier: Apache-2.0
//! The capture location embedded in an original (the location backfill):
//! EXIF GPS in JPEG (APP1), TIFF-based RAW and PNG (`eXIf`), the `Exif` item of HEIC/HEIF/AVIF,
//! and the `QuickTime` / MP4 location of a video (`©xyz` in `udta`, or the `mdta` key
//! `com.apple.quicktime.location.ISO6709`).
//!
//! The parser works on a [`Sparse`] file: the few blocks a reader fetched so far (`tcore-app`
//! reads 1 MiB content blocks of the encrypted original). When it needs bytes it does not
//! have, it answers [`Outcome::NeedMore`] with the offset; the caller fetches the block holding
//! it (up to a small cap) and asks again. Every read is bounds-checked and every walk has an
//! iteration limit, so damaged or hostile input ends in [`Outcome::Absent`], never a panic or a
//! large allocation.

use std::collections::BTreeMap;

/// Bump when the parser finds locations it did not find before (photos marked "no location
/// found" are looked at again).
pub const PARSER_VERSION: u32 = 1;

/// A location read from a file (WGS 84 degrees; altitude in metres).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coordinates {
    /// Latitude, −90…90.
    pub lat: f64,
    /// Longitude, −180…180.
    pub lon: f64,
    /// Altitude, if the file has one.
    pub alt: Option<f64>,
}

/// What [`probe`] found.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    /// The location.
    Found(Coordinates),
    /// The file has none (or is damaged, or of a kind this parser does not read).
    Absent,
    /// The answer needs bytes at this offset that are not here yet.
    NeedMore(u64),
}

/// Parts of a file at known offsets.
#[derive(Debug, Clone, Default)]
pub struct Sparse {
    size: u64,
    /// Start → bytes; adjacent parts are merged, so a read across a block boundary works.
    parts: BTreeMap<u64, Vec<u8>>,
}

/// Why a read stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// Bytes from this offset are missing.
    Need(u64),
    /// Out of the file or malformed.
    Bad,
}

type R<T> = Result<T, Stop>;

impl Sparse {
    /// An empty view of a file of `size` bytes.
    #[must_use]
    pub fn new(size: u64) -> Self {
        Self { size, parts: BTreeMap::new() }
    }

    /// The file's size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Bytes held.
    #[must_use]
    pub fn held(&self) -> u64 {
        self.parts.values().map(|p| p.len() as u64).sum()
    }

    /// Adds the bytes at `offset` (cut at the file's end; overlaps keep the first copy).
    pub fn insert(&mut self, offset: u64, bytes: Vec<u8>) {
        let (mut offset, mut bytes) = (offset, bytes);
        // Starts inside a part: keep the part, take what follows it.
        if let Some((&prev, p)) = self.parts.range(..=offset).next_back() {
            let p_end = prev + p.len() as u64;
            if p_end > offset {
                let skip = usize::try_from(p_end - offset).unwrap_or(usize::MAX);
                if skip >= bytes.len() {
                    return;
                }
                bytes.drain(..skip);
                offset = p_end;
            }
        }
        if offset >= self.size || bytes.is_empty() {
            return;
        }
        let room = usize::try_from(self.size - offset).unwrap_or(usize::MAX);
        bytes.truncate(room);
        // Cut at the next part (keep what is there).
        if let Some((&next, _)) = self.parts.range(offset + 1..).next() {
            let max = usize::try_from(next - offset).unwrap_or(usize::MAX);
            bytes.truncate(max);
        }
        let mut start = offset;
        // Merge with the part ending exactly here.
        if let Some((&prev, p)) = self.parts.range(..offset).next_back()
            && prev + p.len() as u64 == offset
        {
            let mut joined = self.parts.remove(&prev).unwrap_or_default();
            joined.extend_from_slice(&bytes);
            bytes = joined;
            start = prev;
        }
        let end = start + bytes.len() as u64;
        if let Some(next) = self.parts.remove(&end) {
            bytes.extend_from_slice(&next);
        }
        self.parts.insert(start, bytes);
    }

    fn get(&self, offset: u64, len: u64) -> R<&[u8]> {
        let end = offset.checked_add(len).ok_or(Stop::Bad)?;
        if end > self.size {
            return Err(Stop::Bad);
        }
        match self.parts.range(..=offset).next_back() {
            Some((&start, p)) => {
                let p_end = start + p.len() as u64;
                if end <= p_end {
                    let a = usize::try_from(offset - start).map_err(|_| Stop::Bad)?;
                    let b = usize::try_from(end - start).map_err(|_| Stop::Bad)?;
                    Ok(&p[a..b])
                } else if offset < p_end {
                    Err(Stop::Need(p_end))
                } else {
                    Err(Stop::Need(offset))
                }
            }
            None => Err(Stop::Need(offset)),
        }
    }

    fn u8(&self, at: u64) -> R<u8> {
        Ok(self.get(at, 1)?[0])
    }

    fn be16(&self, at: u64) -> R<u16> {
        let b = self.get(at, 2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn be32(&self, at: u64) -> R<u32> {
        let b = self.get(at, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn be64(&self, at: u64) -> R<u64> {
        let b = self.get(at, 8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// A big-endian unsigned integer of 0, 4 or 8 bytes (HEIF `iloc` fields).
    fn be_sized(&self, at: u64, size: u8) -> R<u64> {
        match size {
            0 => Ok(0),
            4 => self.be32(at).map(u64::from),
            8 => self.be64(at),
            _ => Err(Stop::Bad),
        }
    }
}

/// Looks for the capture location in `file`.
#[must_use]
pub fn probe(file: &Sparse) -> Outcome {
    match probe_inner(file) {
        Ok(Some(c)) => Outcome::Found(c),
        Ok(None) | Err(Stop::Bad) => Outcome::Absent,
        Err(Stop::Need(at)) => Outcome::NeedMore(at),
    }
}

fn probe_inner(f: &Sparse) -> R<Option<Coordinates>> {
    if f.size < 8 {
        return Ok(None);
    }
    let head = f.get(0, 8)?;
    if head[0] == 0xFF && head[1] == 0xD8 {
        return jpeg(f);
    }
    if &head[..4] == b"II*\0" || &head[..4] == b"MM\0*" {
        return tiff(f, 0, f.size);
    }
    if head == b"\x89PNG\r\n\x1a\n" {
        return png(f);
    }
    if is_box_type(&head[4..8]) {
        return bmff(f);
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// JPEG

fn jpeg(f: &Sparse) -> R<Option<Coordinates>> {
    let mut pos = 2u64;
    for _ in 0..4096 {
        if f.u8(pos)? != 0xFF {
            return Err(Stop::Bad);
        }
        let marker = f.u8(pos + 1)?;
        match marker {
            0xFF => {
                pos += 1; // fill byte
                continue;
            }
            0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            // Start of scan or end of image: no metadata after this point.
            0xDA | 0xD9 => return Ok(None),
            _ => {}
        }
        let len = u64::from(f.be16(pos + 2)?);
        if len < 2 {
            return Err(Stop::Bad);
        }
        if marker == 0xE1 && len >= 8 && f.get(pos + 4, 6)? == b"Exif\0\0" {
            let base = pos + 10;
            // A second APP1 (XMP) may follow; the first Exif one counts.
            return tiff(f, base, len - 8);
        }
        pos += 2 + len;
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// TIFF / EXIF

const TAG_GPS_IFD: u16 = 0x8825;
const MAX_IFD_ENTRIES: u16 = 1024;

#[derive(Clone, Copy)]
struct Tiff {
    base: u64,
    limit: u64,
    le: bool,
}

impl Tiff {
    fn u16(self, f: &Sparse, off: u64) -> R<u16> {
        let b = f.get(self.at(off, 2)?, 2)?;
        Ok(if self.le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    }

    fn u32(self, f: &Sparse, off: u64) -> R<u32> {
        let b = f.get(self.at(off, 4)?, 4)?;
        let a = [b[0], b[1], b[2], b[3]];
        Ok(if self.le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    }

    /// Absolute offset of `len` bytes at TIFF offset `off`, inside the TIFF data.
    fn at(self, off: u64, len: u64) -> R<u64> {
        if off.checked_add(len).is_none_or(|e| e > self.limit) {
            return Err(Stop::Bad);
        }
        self.base.checked_add(off).ok_or(Stop::Bad)
    }
}

struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    /// TIFF offset of the value field (the value itself when it fits in 4 bytes).
    field: u64,
}

fn type_size(typ: u16) -> u64 {
    match typ {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => 0,
    }
}

impl Entry {
    /// TIFF offset of the value.
    fn value(&self, t: Tiff, f: &Sparse) -> R<u64> {
        let size = type_size(self.typ).checked_mul(u64::from(self.count)).ok_or(Stop::Bad)?;
        if size == 0 {
            return Err(Stop::Bad);
        }
        if size <= 4 { Ok(self.field) } else { t.u32(f, self.field).map(u64::from) }
    }

    fn rationals(&self, t: Tiff, f: &Sparse, n: u32) -> R<Vec<f64>> {
        if !matches!(self.typ, 5 | 10) || self.count < n {
            return Err(Stop::Bad);
        }
        let at = self.value(t, f)?;
        let mut out = Vec::with_capacity(n as usize);
        for i in 0..u64::from(n) {
            let a = t.u32(f, at + i * 8)?;
            let b = t.u32(f, at + i * 8 + 4)?;
            let (num, den) = if self.typ == 10 {
                (f64::from(a.cast_signed()), f64::from(b.cast_signed()))
            } else {
                (f64::from(a), f64::from(b))
            };
            #[allow(clippy::float_cmp)]
            if den == 0.0 {
                return Err(Stop::Bad);
            }
            out.push(num / den);
        }
        Ok(out)
    }

    fn ascii_first(&self, t: Tiff, f: &Sparse) -> R<u8> {
        if self.typ != 2 || self.count == 0 {
            return Err(Stop::Bad);
        }
        let at = self.value(t, f)?;
        f.u8(t.at(at, 1)?)
    }

    fn byte(&self, t: Tiff, f: &Sparse) -> R<u8> {
        if !matches!(self.typ, 1 | 7) || self.count == 0 {
            return Err(Stop::Bad);
        }
        f.u8(t.at(self.field, 1)?)
    }
}

fn ifd(t: Tiff, f: &Sparse, off: u64) -> R<Vec<Entry>> {
    let n = t.u16(f, off)?;
    if n > MAX_IFD_ENTRIES {
        return Err(Stop::Bad);
    }
    // One read for the whole table (fails early when it lies past the data).
    let len = u64::from(n) * 12;
    f.get(t.at(off + 2, len)?, len)?;
    let mut out = Vec::with_capacity(usize::from(n));
    for i in 0..u64::from(n) {
        let e = off + 2 + i * 12;
        out.push(Entry {
            tag: t.u16(f, e)?,
            typ: t.u16(f, e + 2)?,
            count: t.u32(f, e + 4)?,
            field: e + 8,
        });
    }
    Ok(out)
}

/// EXIF GPS from TIFF data at `base` (`limit` bytes at most).
fn tiff(f: &Sparse, base: u64, limit: u64) -> R<Option<Coordinates>> {
    let head = f.get(base, 8)?;
    let le = match &head[..4] {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return Err(Stop::Bad),
    };
    let t = Tiff { base, limit, le };
    let ifd0 = u64::from(t.u32(f, 4)?);
    let Some(gps) = ifd(t, f, ifd0)?.into_iter().find(|e| e.tag == TAG_GPS_IFD) else {
        return Ok(None);
    };
    if !matches!(gps.typ, 4 | 13) || gps.count == 0 {
        return Err(Stop::Bad);
    }
    let gps_off = u64::from(t.u32(f, gps.field)?);
    let entries = ifd(t, f, gps_off)?;
    let find = |tag: u16| entries.iter().find(|e| e.tag == tag);
    let (Some(lat), Some(lon)) = (find(2), find(4)) else { return Ok(None) };
    let dms = |e: &Entry| -> R<f64> {
        let v = e.rationals(t, f, 3)?;
        Ok(v[0].abs() + v[1].abs() / 60.0 + v[2].abs() / 3600.0)
    };
    let mut la = dms(lat)?;
    let mut lo = dms(lon)?;
    match find(1).map(|e| e.ascii_first(t, f)).transpose()? {
        Some(b'S' | b's') => la = -la,
        Some(b'N' | b'n') | None => {}
        Some(_) => return Err(Stop::Bad),
    }
    match find(3).map(|e| e.ascii_first(t, f)).transpose()? {
        Some(b'W' | b'w') => lo = -lo,
        Some(b'E' | b'e') | None => {}
        Some(_) => return Err(Stop::Bad),
    }
    let alt = match find(6) {
        Some(e) => match e.rationals(t, f, 1) {
            Ok(v) => {
                let below = find(5).and_then(|r| r.byte(t, f).ok()) == Some(1);
                Some(if below { -v[0].abs() } else { v[0] })
            }
            Err(Stop::Need(at)) => return Err(Stop::Need(at)),
            Err(Stop::Bad) => None,
        },
        None => None,
    };
    Ok(valid(la, lo, alt))
}

/// Range checks; (0, 0) is a camera without a fix, not a place.
#[allow(clippy::float_cmp)]
fn valid(lat: f64, lon: f64, alt: Option<f64>) -> Option<Coordinates> {
    if !lat.is_finite() || !lon.is_finite() || lat.abs() > 90.0 || lon.abs() > 180.0 {
        return None;
    }
    if lat == 0.0 && lon == 0.0 {
        return None;
    }
    let alt = alt.filter(|a| a.is_finite() && a.abs() < 100_000.0);
    Some(Coordinates { lat, lon, alt })
}

// ---------------------------------------------------------------------------------------------
// PNG

fn png(f: &Sparse) -> R<Option<Coordinates>> {
    let mut pos = 8u64;
    for _ in 0..4096 {
        let len = u64::from(f.be32(pos)?);
        let typ = f.get(pos + 4, 4)?;
        match typ {
            b"eXIf" => return tiff(f, pos + 8, len),
            b"IEND" => return Ok(None),
            _ => {}
        }
        pos = pos.checked_add(12 + len).ok_or(Stop::Bad)?;
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// ISO base media (HEIF, MP4, QuickTime)

fn is_box_type(t: &[u8]) -> bool {
    matches!(t, b"ftyp" | b"moov" | b"mdat" | b"wide" | b"free" | b"skip" | b"meta" | b"pnot")
}

#[derive(Debug, Clone, Copy)]
struct BoxHead {
    typ: [u8; 4],
    /// Payload start.
    body: u64,
    /// End of the box.
    end: u64,
}

/// The box at `pos` (inside `[.., end)`).
fn box_at(f: &Sparse, pos: u64, end: u64) -> R<BoxHead> {
    let size = u64::from(f.be32(pos)?);
    let t = f.get(pos + 4, 4)?;
    let typ = [t[0], t[1], t[2], t[3]];
    let (body, size) = match size {
        0 => (pos + 8, end - pos),
        1 => (pos + 16, f.be64(pos + 8)?),
        s => (pos + 8, s),
    };
    let box_end = pos.checked_add(size).ok_or(Stop::Bad)?;
    if box_end < body || box_end > end {
        return Err(Stop::Bad);
    }
    Ok(BoxHead { typ, body, end: box_end })
}

/// Children of `[start, end)` (headers only; a walk ends at 4096 boxes).
fn children(f: &Sparse, start: u64, end: u64, mut visit: impl FnMut(BoxHead) -> R<bool>) -> R<()> {
    let mut pos = start;
    for _ in 0..4096 {
        if pos + 8 > end {
            return Ok(());
        }
        let b = box_at(f, pos, end)?;
        if !visit(b)? {
            return Ok(());
        }
        if b.end <= pos {
            return Err(Stop::Bad);
        }
        pos = b.end;
    }
    Ok(())
}

fn bmff(f: &Sparse) -> R<Option<Coordinates>> {
    let mut found: Option<R<Option<Coordinates>>> = None;
    children(f, 0, f.size, |b| {
        match &b.typ {
            b"meta" => {
                // HEIF: the image metadata box (a full box) at the top level.
                found = Some(heif(f, b.body + 4, b.end));
                Ok(false)
            }
            b"moov" => {
                found = Some(movie(f, b.body, b.end));
                Ok(false)
            }
            _ => Ok(true),
        }
    })?;
    found.unwrap_or(Ok(None))
}

// --- HEIF

fn heif(f: &Sparse, start: u64, end: u64) -> R<Option<Coordinates>> {
    let mut iinf = None;
    let mut iloc = None;
    let mut idat = None;
    children(f, start, end, |b| {
        match &b.typ {
            b"iinf" => iinf = Some(b),
            b"iloc" => iloc = Some(b),
            b"idat" => idat = Some(b),
            _ => {}
        }
        Ok(true)
    })?;
    let (Some(iinf), Some(iloc)) = (iinf, iloc) else { return Ok(None) };
    let Some(item) = exif_item(f, iinf)? else { return Ok(None) };
    let Some((at, len)) = item_extent(f, iloc, idat, item)? else { return Ok(None) };
    // Exif item: u32 offset to the TIFF header, then (usually) "Exif\0\0", then TIFF.
    let skip = u64::from(f.be32(at)?);
    let tiff_at = at.checked_add(4 + skip).ok_or(Stop::Bad)?;
    let room = len.checked_sub(4 + skip).ok_or(Stop::Bad)?;
    tiff(f, tiff_at, room)
}

fn exif_item(f: &Sparse, iinf: BoxHead) -> R<Option<u32>> {
    let version = f.u8(iinf.body)?;
    let first = if version == 0 { iinf.body + 6 } else { iinf.body + 8 };
    let mut item = None;
    children(f, first, iinf.end, |b| {
        if &b.typ != b"infe" {
            return Ok(true);
        }
        let v = f.u8(b.body)?;
        let (id, typ_at) = match v {
            2 => (u32::from(f.be16(b.body + 4)?), b.body + 8),
            3 => (f.be32(b.body + 4)?, b.body + 10),
            _ => return Ok(true),
        };
        if typ_at + 4 <= b.end && f.get(typ_at, 4)? == b"Exif" {
            item = Some(id);
            return Ok(false);
        }
        Ok(true)
    })?;
    Ok(item)
}

/// Absolute offset and length of `item`'s first extent.
fn item_extent(
    f: &Sparse,
    iloc: BoxHead,
    idat: Option<BoxHead>,
    item: u32,
) -> R<Option<(u64, u64)>> {
    let v = f.u8(iloc.body)?;
    if v > 2 {
        return Ok(None);
    }
    let sizes = f.u8(iloc.body + 4)?;
    let more = f.u8(iloc.body + 5)?;
    let (off_size, len_size, base_size) = (sizes >> 4, sizes & 15, more >> 4);
    let index_size = if v == 0 { 0 } else { more & 15 };
    let mut pos = iloc.body + 6;
    let count = if v < 2 {
        let c = u32::from(f.be16(pos)?);
        pos += 2;
        c
    } else {
        let c = f.be32(pos)?;
        pos += 4;
        c
    };
    for _ in 0..count.min(65_536) {
        if pos >= iloc.end {
            return Err(Stop::Bad);
        }
        let id = if v < 2 {
            let i = u32::from(f.be16(pos)?);
            pos += 2;
            i
        } else {
            let i = f.be32(pos)?;
            pos += 4;
            i
        };
        let method = if v == 0 {
            0
        } else {
            let m = f.be16(pos)? & 15;
            pos += 2;
            m
        };
        pos += 2; // data reference index
        let base = f.be_sized(pos, base_size)?;
        pos += u64::from(base_size);
        let extents = f.be16(pos)?;
        pos += 2;
        let mut first = None;
        for _ in 0..extents {
            if v > 0 && index_size > 0 {
                f.be_sized(pos, index_size)?;
                pos += u64::from(index_size);
            }
            let off = f.be_sized(pos, off_size)?;
            pos += u64::from(off_size);
            let len = f.be_sized(pos, len_size)?;
            pos += u64::from(len_size);
            if first.is_none() {
                first = Some((off, len));
            }
        }
        if id != item {
            continue;
        }
        let Some((off, len)) = first else { return Ok(None) };
        let (origin, limit) = match method {
            0 => (0, f.size),
            1 => match idat {
                Some(d) => (d.body, d.end),
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        let at = origin.checked_add(base).and_then(|a| a.checked_add(off)).ok_or(Stop::Bad)?;
        let len = if len == 0 { limit.saturating_sub(at) } else { len };
        if at.checked_add(len).is_none_or(|e| e > limit) {
            return Err(Stop::Bad);
        }
        return Ok(Some((at, len)));
    }
    Ok(None)
}

// --- QuickTime / MP4

const KEY_ISO6709: &[u8] = b"com.apple.quicktime.location.ISO6709";
const MAX_STRING: u64 = 256;

fn movie(f: &Sparse, start: u64, end: u64) -> R<Option<Coordinates>> {
    let mut found = None;
    children(f, start, end, |b| {
        match &b.typ {
            b"udta" => found = udta(f, b)?,
            b"meta" => found = mdta(f, b)?,
            _ => {}
        }
        Ok(found.is_none())
    })?;
    Ok(found)
}

/// `©xyz`: u16 length, u16 language, then the ISO 6709 string.
fn udta(f: &Sparse, udta: BoxHead) -> R<Option<Coordinates>> {
    let mut found = None;
    children(f, udta.body, udta.end, |b| {
        if b.typ == [0xA9, b'x', b'y', b'z'] {
            let len = u64::from(f.be16(b.body)?).min(MAX_STRING);
            if b.body + 4 + len <= b.end {
                found = iso6709(f.get(b.body + 4, len)?);
            }
            return Ok(found.is_none());
        }
        Ok(true)
    })?;
    Ok(found)
}

/// `QuickTime` metadata: `keys` names the items, `ilst` holds them (`data` boxes).
fn mdta(f: &Sparse, meta: BoxHead) -> R<Option<Coordinates>> {
    // QuickTime's `meta` is a plain box, ISO's a full box: look where `hdlr` is.
    let start =
        if meta.body + 8 <= meta.end && matches!(f.get(meta.body + 4, 4)?, b"hdlr" | b"keys") {
            meta.body
        } else {
            meta.body + 4
        };
    let mut key_index = None;
    let mut ilst = None;
    children(f, start, meta.end, |b| {
        match &b.typ {
            b"keys" => {
                let n = f.be32(b.body + 4)?;
                let mut pos = b.body + 8;
                for i in 1..=n.min(1024) {
                    if pos + 8 > b.end {
                        break;
                    }
                    let size = u64::from(f.be32(pos)?);
                    if size < 8 || pos + size > b.end {
                        return Err(Stop::Bad);
                    }
                    if size - 8 == KEY_ISO6709.len() as u64
                        && f.get(pos + 8, size - 8)? == KEY_ISO6709
                    {
                        key_index = Some(i);
                    }
                    pos += size;
                }
            }
            b"ilst" => ilst = Some(b),
            _ => {}
        }
        Ok(true)
    })?;
    let (Some(want), Some(ilst)) = (key_index, ilst) else { return Ok(None) };
    let mut found = None;
    children(f, ilst.body, ilst.end, |item| {
        if u32::from_be_bytes(item.typ) != want {
            return Ok(true);
        }
        children(f, item.body, item.end, |d| {
            if &d.typ == b"data" && d.body + 8 <= d.end {
                let len = (d.end - d.body - 8).min(MAX_STRING);
                found = iso6709(f.get(d.body + 8, len)?);
            }
            Ok(found.is_none())
        })?;
        Ok(false)
    })?;
    Ok(found)
}

/// Parses an ISO 6709 point: `±DD.D±DDD.D[±AAA.A][CRS…]/` (also `±DDMM.M`, `±DDMMSS.S`).
#[must_use]
pub fn iso6709(raw: &[u8]) -> Option<Coordinates> {
    let s = std::str::from_utf8(raw).ok()?;
    let s = s.trim_end_matches(['\0', ' ']);
    let s = s.split('/').next()?;
    let s = s.split("CRS").next()?;
    let mut parts = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c == '+' || c == '-' {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else if !c.is_ascii_digit() && c != '.' {
            return None;
        }
        cur.push(c);
        if cur.len() > 24 {
            return None;
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let lat = angle(&parts[0], 2)?;
    let lon = angle(&parts[1], 3)?;
    let alt = parts.get(2).and_then(|a| a.parse::<f64>().ok());
    valid(lat, lon, alt)
}

/// `±DD.D`, `±DDMM.M` or `±DDMMSS.S` (`deg` = digits of whole degrees: 2 lat, 3 lon).
fn angle(p: &str, deg: usize) -> Option<f64> {
    let (sign, rest) = match p.as_bytes().first()? {
        b'+' => (1.0, &p[1..]),
        b'-' => (-1.0, &p[1..]),
        _ => return None,
    };
    let whole = rest.split('.').next()?;
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: f64 = rest.parse().ok()?;
    let v = match whole.len() {
        n if n == deg => value,
        n if n == deg + 2 => {
            let d = (value / 100.0).trunc();
            d + (value - d * 100.0) / 60.0
        }
        n if n == deg + 4 => {
            let d = (value / 10_000.0).trunc();
            let m = ((value - d * 10_000.0) / 100.0).trunc();
            d + m / 60.0 + (value - d * 10_000.0 - m * 100.0) / 3600.0
        }
        // Apple writes 2 digits for the latitude and 3 for the longitude; tolerate fewer.
        n if n < deg => value,
        _ => return None,
    };
    Some(sign * v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(b: &[u8]) -> Sparse {
        let mut s = Sparse::new(b.len() as u64);
        s.insert(0, b.to_vec());
        s
    }

    #[test]
    fn iso6709_forms() {
        let c = iso6709(b"+48.1486+017.1077+140.000/").unwrap();
        assert!((c.lat - 48.1486).abs() < 1e-9 && (c.lon - 17.1077).abs() < 1e-9);
        assert_eq!(c.alt, Some(140.0));
        let c = iso6709(b"-33.8568+151.2153/").unwrap();
        assert!((c.lat + 33.8568).abs() < 1e-9 && c.alt.is_none());
        let c = iso6709(b"+4807.50-01707.00/").unwrap();
        assert!((c.lat - (48.0 + 7.5 / 60.0)).abs() < 1e-9);
        assert!((c.lon + (17.0 + 7.0 / 60.0)).abs() < 1e-9);
        let c = iso6709(b"+480730+0170700CRSWGS_84/").unwrap();
        assert!((c.lat - (48.0 + 7.0 / 60.0 + 30.0 / 3600.0)).abs() < 1e-9);
        for bad in [&b""[..], b"/", b"+48.1", b"+91.0+010.0/", b"+48.0+181.0/", b"abc", b"+0+0/"] {
            assert!(iso6709(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn sparse_reads_need_what_is_missing_and_merge_neighbours() {
        let mut s = Sparse::new(100);
        assert_eq!(s.get(10, 4), Err(Stop::Need(10)));
        s.insert(0, vec![1; 40]);
        assert_eq!(s.get(30, 20), Err(Stop::Need(40)));
        s.insert(40, vec![2; 40]);
        assert_eq!(s.get(38, 4).unwrap(), &[1, 1, 2, 2]);
        assert_eq!(s.get(90, 20), Err(Stop::Bad), "past the end");
        assert_eq!(s.get(u64::MAX, 2), Err(Stop::Bad));
        s.insert(70, vec![3; 100]); // overlaps: the existing bytes stay
        assert_eq!(s.get(79, 2).unwrap(), &[2, 3]);
        assert_eq!(s.held(), 100);
    }

    #[test]
    fn unknown_and_tiny_files_have_no_location() {
        assert_eq!(probe(&whole(b"")), Outcome::Absent);
        assert_eq!(probe(&whole(b"hello world, not a photo")), Outcome::Absent);
        assert_eq!(probe(&whole(&[0xFF, 0xD8])), Outcome::Absent);
    }
}
