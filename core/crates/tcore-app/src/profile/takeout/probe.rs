// SPDX-License-Identifier: Apache-2.0
//! Reads the few facts the Takeout import needs from a media file's headers: pixel size (as
//! displayed, orientation applied), video duration, and the embedded capture time. No decoding,
//! no dependencies: JPEG (SOF + EXIF), PNG, GIF, WebP, HEIF/AVIF (`ispe` + `irot`) and
//! MP4/QuickTime (`mvhd` + the video track's `tkhd`). Anything unknown or damaged gives zeros.

#![allow(clippy::many_single_char_names, reason = "byte-level parsing reads best with short names")]

use std::io::{Read, Seek, SeekFrom};

/// What the headers say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MediaProbe {
    /// Displayed width (0 = unknown).
    pub width: u32,
    /// Displayed height (0 = unknown).
    pub height: u32,
    /// Duration of a video (ms; 0 for stills or unknown).
    pub duration_ms: u64,
    /// EXIF `DateTimeOriginal` as wall-clock seconds (as if UTC), if present.
    pub exif_local_secs: Option<i64>,
    /// EXIF `OffsetTimeOriginal` (minutes east of UTC), if present.
    pub exif_offset_min: Option<i16>,
    /// `QuickTime` `mvhd` creation time (UTC seconds), if set.
    pub video_created_utc_secs: Option<i64>,
}

/// Longest header region read for stills (EXIF and SOF sit near the start).
const HEAD: u64 = 512 * 1024;

/// Probes the file at `path`; never fails (unknown = zeros).
#[must_use]
pub fn probe_path(path: &std::path::Path) -> MediaProbe {
    std::fs::File::open(path).ok().map(|mut f| probe(&mut f)).unwrap_or_default()
}

/// Probes a seekable stream.
pub fn probe<R: Read + Seek>(r: &mut R) -> MediaProbe {
    let mut head = [0u8; 32];
    let Ok(n) = read_up_to(r, &mut head) else { return MediaProbe::default() };
    let head = &head[..n];
    let _ = r.seek(SeekFrom::Start(0));
    if head.starts_with(&[0xFF, 0xD8]) {
        let mut buf = Vec::new();
        let _ = r.take(HEAD).read_to_end(&mut buf);
        return jpeg(&buf);
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") && head.len() >= 24 {
        return MediaProbe {
            width: be32(&head[16..]),
            height: be32(&head[20..]),
            ..Default::default()
        };
    }
    if head.starts_with(b"GIF8") && head.len() >= 10 {
        return MediaProbe {
            width: u32::from(u16::from_le_bytes([head[6], head[7]])),
            height: u32::from(u16::from_le_bytes([head[8], head[9]])),
            ..Default::default()
        };
    }
    if head.len() >= 30 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        return webp(head);
    }
    if head.len() >= 8 && &head[4..8] == b"ftyp" {
        return bmff(r);
    }
    MediaProbe::default()
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn webp(h: &[u8]) -> MediaProbe {
    let (w, ht) = match &h[12..16] {
        b"VP8X" => (
            1 + (u32::from(h[24]) | u32::from(h[25]) << 8 | u32::from(h[26]) << 16),
            1 + (u32::from(h[27]) | u32::from(h[28]) << 8 | u32::from(h[29]) << 16),
        ),
        b"VP8L" if h.len() >= 25 => {
            let b = u32::from_le_bytes([h[21], h[22], h[23], h[24]]);
            (1 + (b & 0x3FFF), 1 + ((b >> 14) & 0x3FFF))
        }
        b"VP8 " => (
            u32::from(u16::from_le_bytes([h[26], h[27]]) & 0x3FFF),
            u32::from(u16::from_le_bytes([h[28], h[29]]) & 0x3FFF),
        ),
        _ => (0, 0),
    };
    MediaProbe { width: w, height: ht, ..Default::default() }
}

/// JPEG: frame size from the first SOF, orientation and dates from APP1 EXIF.
fn jpeg(b: &[u8]) -> MediaProbe {
    let mut out = MediaProbe::default();
    let mut orientation = 1u16;
    let mut i = 2;
    while i + 4 <= b.len() {
        if b[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = b[i + 1];
        if marker == 0xFF {
            i += 1;
            continue;
        }
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            i += 2;
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let len = usize::from(be16(&b[i + 2..]));
        if len < 2 {
            break;
        }
        let seg = &b[(i + 4).min(b.len())..(i + 2 + len).min(b.len())];
        let is_sof = matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC);
        if is_sof && seg.len() >= 5 {
            out.height = u32::from(be16(&seg[1..]));
            out.width = u32::from(be16(&seg[3..]));
            break;
        }
        if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
            exif(&seg[6..], &mut orientation, &mut out);
        }
        i += 2 + len;
    }
    if (5..=8).contains(&orientation) {
        std::mem::swap(&mut out.width, &mut out.height);
    }
    out
}

/// TIFF structure inside APP1: IFD0 orientation, Exif IFD date and offset.
fn exif(t: &[u8], orientation: &mut u16, out: &mut MediaProbe) {
    if t.len() < 8 {
        return;
    }
    let le = match &t[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return,
    };
    let u16_at = |o: usize| -> Option<u16> {
        let s = t.get(o..o + 2)?;
        Some(if le { u16::from_le_bytes([s[0], s[1]]) } else { u16::from_be_bytes([s[0], s[1]]) })
    };
    let u32_at = |o: usize| -> Option<u32> {
        let s = t.get(o..o + 4)?;
        let a = [s[0], s[1], s[2], s[3]];
        Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    };
    let ascii = |count: u32, value_at: usize| -> Option<String> {
        let count = usize::try_from(count).ok()?;
        let off = if count <= 4 { value_at } else { usize::try_from(u32_at(value_at)?).ok()? };
        let s = t.get(off..off + count)?;
        Some(String::from_utf8_lossy(s).trim_end_matches('\0').trim().to_owned())
    };
    let walk = |ifd: usize, f: &mut dyn FnMut(u16, u16, u32, usize)| {
        let Some(n) = u16_at(ifd) else { return };
        for k in 0..usize::from(n).min(512) {
            let e = ifd + 2 + k * 12;
            let (Some(tag), Some(ty), Some(count)) = (u16_at(e), u16_at(e + 2), u32_at(e + 4))
            else {
                return;
            };
            f(tag, ty, count, e + 8);
        }
    };
    let Some(ifd0) = u32_at(4).and_then(|v| usize::try_from(v).ok()) else { return };
    let mut exif_ifd = None;
    walk(ifd0, &mut |tag, _, _, v| match tag {
        0x0112 => *orientation = u16_at(v).unwrap_or(1),
        0x8769 => exif_ifd = u32_at(v).and_then(|x| usize::try_from(x).ok()),
        _ => {}
    });
    let Some(ifd) = exif_ifd else { return };
    walk(ifd, &mut |tag, _, count, v| match tag {
        0x9003 => out.exif_local_secs = ascii(count, v).and_then(|s| parse_exif_date(&s)),
        0x9011 => out.exif_offset_min = ascii(count, v).and_then(|s| parse_offset(&s)),
        _ => {}
    });
}

/// `"2019:05:09 17:47:33"` → wall-clock seconds (as if UTC).
#[must_use]
pub fn parse_exif_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.trim().parse().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if y < 1900 || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// `"+02:00"` → 120.
fn parse_offset(s: &str) -> Option<i16> {
    let b = s.as_bytes();
    if b.len() < 6 || !(b[0] == b'+' || b[0] == b'-') || b[3] != b':' {
        return None;
    }
    let h: i16 = s.get(1..3)?.parse().ok()?;
    let m: i16 = s.get(4..6)?.parse().ok()?;
    if h > 14 || m > 59 {
        return None;
    }
    let v = h * 60 + m;
    Some(if b[0] == b'-' { -v } else { v })
}

/// Days since 1970-01-01 of a civil date (H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One ISO BMFF box: (type, payload start, payload end).
fn boxes<R: Read + Seek>(r: &mut R, start: u64, end: u64) -> Vec<([u8; 4], u64, u64)> {
    let mut out = Vec::new();
    let mut at = start;
    while at + 8 <= end && out.len() < 4096 {
        if r.seek(SeekFrom::Start(at)).is_err() {
            break;
        }
        let mut h = [0u8; 16];
        let Ok(n) = read_up_to(r, &mut h) else { break };
        if n < 8 {
            break;
        }
        let ty = [h[4], h[5], h[6], h[7]];
        let (size, header) = match be32(&h) {
            0 => (end - at, 8),
            1 if n >= 16 => (be64(&h[8..]), 16),
            s => (u64::from(s), 8),
        };
        if size < header || at + size > end {
            break;
        }
        out.push((ty, at + header, at + size));
        at += size;
    }
    out
}

fn read_range<R: Read + Seek>(r: &mut R, from: u64, to: u64, cap: u64) -> Vec<u8> {
    let mut v = Vec::new();
    if r.seek(SeekFrom::Start(from)).is_ok() {
        let _ = r.take((to - from).min(cap)).read_to_end(&mut v);
    }
    v
}

fn bmff<R: Read + Seek>(r: &mut R) -> MediaProbe {
    let Ok(end) = r.seek(SeekFrom::End(0)) else { return MediaProbe::default() };
    let top = boxes(r, 0, end);
    let mut out = MediaProbe::default();
    if let Some(&(_, s, e)) = top.iter().find(|b| &b.0 == b"moov") {
        movie(r, s, e, &mut out);
    } else if let Some(&(_, s, e)) = top.iter().find(|b| &b.0 == b"meta") {
        // HEIF: `meta` is a full box (4 bytes version/flags).
        heif(r, s + 4, e, &mut out);
    }
    out
}

fn movie<R: Read + Seek>(r: &mut R, s: u64, e: u64, out: &mut MediaProbe) {
    for (ty, bs, be) in boxes(r, s, e) {
        match &ty {
            b"mvhd" => {
                let b = read_range(r, bs, be, 64);
                if b.len() >= 32 {
                    let (created, scale, dur) = if b[0] == 1 {
                        (be64(&b[4..]), be32(&b[20..]), be64(&b[24..]))
                    } else {
                        (u64::from(be32(&b[4..])), be32(&b[12..]), u64::from(be32(&b[16..])))
                    };
                    if scale > 0 {
                        out.duration_ms = dur.saturating_mul(1000) / u64::from(scale);
                    }
                    // Seconds since 1904-01-01; 0 = unset.
                    if created > 2_082_844_800 {
                        out.video_created_utc_secs = i64::try_from(created - 2_082_844_800).ok();
                    }
                }
            }
            b"trak" if out.width == 0 => {
                for (t2, s2, e2) in boxes(r, bs, be) {
                    if &t2 == b"tkhd" {
                        let b = read_range(r, s2, e2, 128);
                        let base = if b.first() == Some(&1) { 36 } else { 24 };
                        // reserved 8, layer 2, group 2, volume 2, reserved 2, matrix 36, w, h.
                        let m = base + 16;
                        if b.len() >= m + 44 {
                            let (a, bb) = (be32(&b[m..]), be32(&b[m + 4..]));
                            let w = be32(&b[m + 36..]) >> 16;
                            let h = be32(&b[m + 40..]) >> 16;
                            if w > 0 && h > 0 {
                                let rotated = a == 0 && (bb == 0x0001_0000 || bb == 0xFFFF_0000);
                                (out.width, out.height) = if rotated { (h, w) } else { (w, h) };
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn heif<R: Read + Seek>(r: &mut R, s: u64, e: u64, out: &mut MediaProbe) {
    let Some((_, ps, pe)) = boxes(r, s, e).into_iter().find(|b| &b.0 == b"iprp") else { return };
    let Some((_, cs, ce)) = boxes(r, ps, pe).into_iter().find(|b| &b.0 == b"ipco") else {
        return;
    };
    let mut rotated = false;
    for (ty, bs, be) in boxes(r, cs, ce) {
        let b = read_range(r, bs, be, 32);
        match &ty {
            b"ispe" if b.len() >= 12 => {
                let (w, h) = (be32(&b[4..]), be32(&b[8..]));
                if u64::from(w) * u64::from(h) > u64::from(out.width) * u64::from(out.height) {
                    (out.width, out.height) = (w, h);
                }
            }
            b"irot" if !b.is_empty() => rotated |= b[0] & 1 == 1,
            _ => {}
        }
    }
    if rotated {
        std::mem::swap(&mut out.width, &mut out.height);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    /// A minimal JPEG: SOI, APP1 EXIF (orientation, date, offset), SOF0 with the size, EOI.
    pub(crate) fn jpeg_bytes(
        w: u16,
        h: u16,
        orientation: u16,
        date: Option<&str>,
        tag: &str,
    ) -> Vec<u8> {
        let mut tiff = b"MM\0\x2a\0\0\0\x08".to_vec();
        // IFD0: 2 entries (orientation, Exif pointer), next 0.
        let ifd0_len = 2 + 2 * 12 + 4;
        let exif_ifd = 8 + ifd0_len;
        tiff.extend_from_slice(&2u16.to_be_bytes());
        tiff.extend_from_slice(&[0x01, 0x12, 0, 3, 0, 0, 0, 1]);
        tiff.extend_from_slice(&orientation.to_be_bytes());
        tiff.extend_from_slice(&[0, 0]);
        tiff.extend_from_slice(&[0x87, 0x69, 0, 4, 0, 0, 0, 1]);
        tiff.extend_from_slice(&u32::try_from(exif_ifd).unwrap().to_be_bytes());
        tiff.extend_from_slice(&[0, 0, 0, 0]);
        // Exif IFD: date (20 bytes ASCII) and offset (7 bytes), data after the IFD.
        let data_at = exif_ifd + 2 + 2 * 12 + 4;
        let d = date.unwrap_or("0000:00:00 00:00:00");
        tiff.extend_from_slice(&2u16.to_be_bytes());
        tiff.extend_from_slice(&[0x90, 0x03, 0, 2, 0, 0, 0, 20]);
        tiff.extend_from_slice(&u32::try_from(data_at).unwrap().to_be_bytes());
        tiff.extend_from_slice(&[0x90, 0x11, 0, 2, 0, 0, 0, 7]);
        tiff.extend_from_slice(&u32::try_from(data_at + 20).unwrap().to_be_bytes());
        tiff.extend_from_slice(&[0, 0, 0, 0]);
        tiff.extend_from_slice(d.as_bytes());
        tiff.push(0);
        tiff.extend_from_slice(b"+02:00\0");
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1];
        v.extend_from_slice(&u16::try_from(tiff.len() + 8).unwrap().to_be_bytes());
        v.extend_from_slice(b"Exif\0\0");
        v.extend_from_slice(&tiff);
        v.extend_from_slice(&[0xFF, 0xC0, 0, 17, 8]);
        v.extend_from_slice(&h.to_be_bytes());
        v.extend_from_slice(&w.to_be_bytes());
        v.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        // A comment carrying `tag` keeps distinct photos distinct.
        v.extend_from_slice(&[0xFF, 0xFE]);
        v.extend_from_slice(&u16::try_from(tag.len() + 2).unwrap().to_be_bytes());
        v.extend_from_slice(tag.as_bytes());
        v.extend_from_slice(&[0xFF, 0xD9]);
        v
    }

    pub(crate) fn bx(ty: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = u32::try_from(body.len() + 8).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(&ty);
        v.extend_from_slice(body);
        v
    }

    /// A minimal HEIF: `ftyp`, `meta` › `iprp` › `ipco` › `ispe` (+ `irot`).
    pub(crate) fn heic_bytes(w: u32, h: u32, rot90: bool, tag: &str) -> Vec<u8> {
        let mut ispe = vec![0, 0, 0, 0];
        ispe.extend_from_slice(&w.to_be_bytes());
        ispe.extend_from_slice(&h.to_be_bytes());
        let mut ipco = bx(*b"ispe", &ispe);
        if rot90 {
            ipco.extend(bx(*b"irot", &[1]));
        }
        let iprp = bx(*b"iprp", &bx(*b"ipco", &ipco));
        let mut meta = vec![0, 0, 0, 0];
        meta.extend(iprp);
        let mut v = bx(*b"ftyp", b"heic\0\0\0\0mif1heic");
        v.extend(bx(*b"meta", &meta));
        v.extend(bx(*b"free", tag.as_bytes()));
        v
    }

    /// A minimal MP4 with `moov` at the end: `mvhd` (duration) and one `tkhd` (size, rotation).
    pub(crate) fn mp4_bytes(w: u32, h: u32, duration_ms: u32, rot90: bool, tag: &str) -> Vec<u8> {
        let mut mvhd = vec![0u8; 100];
        mvhd[4..8].copy_from_slice(&3_700_000_000u32.to_be_bytes());
        mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd[16..20].copy_from_slice(&duration_ms.to_be_bytes());
        let mut tkhd = vec![0u8; 84];
        let m = 24 + 16;
        let (a, b) = if rot90 { (0u32, 0x0001_0000u32) } else { (0x0001_0000, 0) };
        tkhd[m..m + 4].copy_from_slice(&a.to_be_bytes());
        tkhd[m + 4..m + 8].copy_from_slice(&b.to_be_bytes());
        tkhd[m + 36..m + 40].copy_from_slice(&(w << 16).to_be_bytes());
        tkhd[m + 40..m + 44].copy_from_slice(&(h << 16).to_be_bytes());
        let mut moov = bx(*b"mvhd", &mvhd);
        moov.extend(bx(*b"trak", &bx(*b"tkhd", &tkhd)));
        let mut v = bx(*b"ftyp", b"isom\0\0\0\0isommp42");
        v.extend(bx(*b"mdat", tag.as_bytes()));
        v.extend(bx(*b"moov", &moov));
        v
    }

    #[test]
    fn jpeg_size_orientation_and_dates() {
        let b = jpeg_bytes(4032, 3024, 6, Some("2019:05:09 17:47:33"), "a");
        let p = probe(&mut Cursor::new(b));
        assert_eq!((p.width, p.height), (3024, 4032), "orientation 6 swaps");
        assert_eq!(p.exif_local_secs, Some(1_557_416_853 + 2 * 3600));
        assert_eq!(p.exif_offset_min, Some(120));
        let p = probe(&mut Cursor::new(jpeg_bytes(800, 600, 1, None, "b")));
        assert_eq!((p.width, p.height, p.exif_local_secs), (800, 600, None));
    }

    #[test]
    fn heif_and_mp4() {
        let p = probe(&mut Cursor::new(heic_bytes(4032, 3024, true, "x")));
        assert_eq!((p.width, p.height), (3024, 4032));
        let p = probe(&mut Cursor::new(mp4_bytes(1920, 1080, 12_345, true, "x")));
        assert_eq!((p.width, p.height, p.duration_ms), (1080, 1920, 12_345));
        assert!(p.video_created_utc_secs.is_some());
    }

    #[test]
    fn unknown_and_damaged_give_zeros() {
        assert_eq!(probe(&mut Cursor::new(b"hello".to_vec())), MediaProbe::default());
        assert_eq!(probe(&mut Cursor::new(vec![0xFF, 0xD8, 0xFF])), MediaProbe::default());
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        let p = probe(&mut Cursor::new(png));
        assert_eq!((p.width, p.height), (640, 480));
    }
}
