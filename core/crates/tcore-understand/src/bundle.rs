// SPDX-License-Identifier: Apache-2.0
//! Index files (`docs/format/photo-index.md` §3): monthly **bundles** and per-device
//! **deltas**, in plaintext. `tcore-app` encrypts each file before it goes to the storage.
//!
//! ```text
//! file   = magic "TPIX" | version u8 = 1 | kind u8 (1 bundle, 2 delta) | flags u16 = 0
//!          | zlib(body)
//! body   = header | count var | count × (month u32 | record_len var | record)
//! header (bundle) = month u32 | generation u64 | writer [16] | created_ms i64
//!                   | absorbed var | absorbed × (device [16] | seq u64)
//! header (delta)  = device [16] | seq u64 | created_ms i64
//! ```
//!
//! Names on the storage (`photo-index/`):
//! - bundle `b-<YYYYMM>-<generation:016x>-<writer:8 hex>.tpix` (month `000000` = no date)
//! - delta `d-<device:32 hex>-<seq:016x>.tpix`
//!
//! Merging is a join ([`crate::index::Index::apply`]): files can be read in any order and any
//! number of times. A compacting device writes a new bundle generation that contains what it
//! read, then deletes only the files it read (`absorbed` names the deltas folded in).

use crate::codec::{Reader, Writer};
use crate::record::PhotoRecord;
use crate::{Error, PhotoId};

const MAGIC: &[u8; 4] = b"TPIX";
/// Plaintext limit of one decompressed file (a month of 30 000 photos at ~1.5 KB).
pub const MAX_BODY: usize = 64 << 20;
/// Records in one file.
pub const MAX_RECORDS: usize = 200_000;
/// Deltas one bundle can name as absorbed.
pub const MAX_ABSORBED: usize = 100_000;
/// One encoded record.
pub const MAX_RECORD: usize = 16 * 1024;

/// A month key: `YYYYMM` of the capture date (UTC), 0 when the photo has no date.
pub type Month = u32;

/// One delta's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeltaId {
    /// The writing device.
    pub device: [u8; 16],
    /// Its sequence number (per device, increasing).
    pub seq: u64,
}

/// A monthly bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    /// Its month.
    pub month: Month,
    /// Generation (one more than the highest generation the writer read).
    pub generation: u64,
    /// Writer device.
    pub writer: [u8; 16],
    /// When written (Unix ms).
    pub created_ms: i64,
    /// Deltas whose records for this month are included.
    pub absorbed: Vec<DeltaId>,
    /// Records (all of this month).
    pub records: Vec<PhotoRecord>,
}

/// A delta: new records from one device, any months.
#[derive(Debug, Clone, PartialEq)]
pub struct Delta {
    /// Identity.
    pub id: DeltaId,
    /// When written (Unix ms).
    pub created_ms: i64,
    /// `(month, record)`.
    pub records: Vec<(Month, PhotoRecord)>,
}

/// A decoded file.
#[derive(Debug, Clone, PartialEq)]
pub enum IndexFile {
    /// A monthly bundle.
    Bundle(Bundle),
    /// A delta.
    Delta(Delta),
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// What a file name says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileName {
    /// `b-…`
    Bundle {
        /// Month.
        month: Month,
        /// Generation.
        generation: u64,
        /// First 4 bytes of the writer id.
        writer: [u8; 4],
    },
    /// `d-…`
    Delta(DeltaId),
}

impl FileName {
    /// Parses a storage name; `None` for anything else (other files are ignored).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".tpix")?;
        if let Some(rest) = stem.strip_prefix("b-") {
            let mut it = rest.split('-');
            let (m, g, w) = (it.next()?, it.next()?, it.next()?);
            if it.next().is_some() || m.len() != 6 || g.len() != 16 {
                return None;
            }
            let month: Month = m.parse().ok()?;
            if !valid_month(month) {
                return None;
            }
            return Some(Self::Bundle {
                month,
                generation: u64::from_str_radix(g, 16).ok()?,
                writer: unhex::<4>(w)?,
            });
        }
        let rest = stem.strip_prefix("d-")?;
        let (d, s) = rest.split_once('-')?;
        if s.len() != 16 {
            return None;
        }
        Some(Self::Delta(DeltaId {
            device: unhex::<16>(d)?,
            seq: u64::from_str_radix(s, 16).ok()?,
        }))
    }

    /// The storage name.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Bundle { month, generation, writer } => {
                format!("b-{month:06}-{generation:016x}-{}.tpix", hex(writer))
            }
            Self::Delta(d) => format!("d-{}-{:016x}.tpix", hex(&d.device), d.seq),
        }
    }
}

/// Whether `m` is 0 or a plausible `YYYYMM`.
#[must_use]
pub fn valid_month(m: Month) -> bool {
    m == 0 || ((1800..=2200).contains(&(m / 100)) && (1..=12).contains(&(m % 100)))
}

/// The month of a capture time (Unix ms, UTC; `None` = no date).
#[must_use]
pub fn month_of(utc_ms: Option<i64>) -> Month {
    let Some(ms) = utc_ms else { return 0 };
    let days = ms.div_euclid(86_400_000);
    let (y, m, _) = crate::query::civil_from_days(days);
    let Ok(y) = u32::try_from(y) else { return 0 };
    let m = y * 100 + m;
    if valid_month(m) { m } else { 0 }
}

fn write_records<'a>(w: &mut Writer, it: impl ExactSizeIterator<Item = (Month, &'a PhotoRecord)>) {
    w.var(it.len() as u64);
    for (m, r) in it {
        w.u32(m);
        w.bytes(&r.encode());
    }
}

fn read_records(r: &mut Reader<'_>) -> Result<Vec<(Month, PhotoRecord)>, Error> {
    let n = r.len(MAX_RECORDS)?;
    let mut out = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let m = r.u32()?;
        if !valid_month(m) {
            return Err(Error::Malformed("month".into()));
        }
        out.push((m, PhotoRecord::decode(r.bytes(MAX_RECORD)?)?));
    }
    Ok(out)
}

fn wrap(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() / 2 + 16);
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.push(kind);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec_zlib(body, 6));
    out
}

impl Bundle {
    /// Encodes the file (records sorted by photo id, then analyzer id: canonical).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut recs: Vec<&PhotoRecord> = self.records.iter().collect();
        recs.sort_by(|a, b| (a.photo, &a.analyzer.id).cmp(&(b.photo, &b.analyzer.id)));
        let mut absorbed = self.absorbed.clone();
        absorbed.sort();
        absorbed.dedup();
        let mut w = Writer::new();
        w.u32(self.month);
        w.u64(self.generation);
        w.raw(&self.writer);
        w.i64(self.created_ms);
        w.var(absorbed.len() as u64);
        for d in &absorbed {
            w.raw(&d.device);
            w.u64(d.seq);
        }
        write_records(
            &mut w,
            recs.into_iter().map(|r| (self.month, r)).collect::<Vec<_>>().into_iter(),
        );
        wrap(1, &w.finish())
    }

    /// Its storage name.
    #[must_use]
    pub fn name(&self) -> String {
        let mut writer = [0u8; 4];
        writer.copy_from_slice(&self.writer[..4]);
        FileName::Bundle { month: self.month, generation: self.generation, writer }.render()
    }
}

impl Delta {
    /// Encodes the file.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.id.device);
        w.u64(self.id.seq);
        w.i64(self.created_ms);
        write_records(&mut w, self.records.iter().map(|(m, r)| (*m, r)));
        wrap(2, &w.finish())
    }

    /// Its storage name.
    #[must_use]
    pub fn name(&self) -> String {
        FileName::Delta(self.id).render()
    }

    /// The months it touches.
    #[must_use]
    pub fn months(&self) -> Vec<Month> {
        let mut m: Vec<Month> = self.records.iter().map(|(m, _)| *m).collect();
        m.sort_unstable();
        m.dedup();
        m
    }
}

impl IndexFile {
    /// Decodes a file.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::Unsupported`] (newer file version).
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 8 || &b[..4] != MAGIC {
            return Err(Error::Malformed("not an index file".into()));
        }
        if b[4] != 1 {
            return Err(Error::Unsupported(format!("index file version {}", b[4])));
        }
        if b[6..8] != [0, 0] {
            return Err(Error::Unsupported("index file flags".into()));
        }
        let body = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&b[8..], MAX_BODY)
            .map_err(|_| Error::Malformed("compressed body".into()))?;
        let mut r = Reader::new(&body);
        let file = match b[5] {
            1 => {
                let month = r.u32()?;
                if !valid_month(month) {
                    return Err(Error::Malformed("month".into()));
                }
                let generation = r.u64()?;
                let writer = r.array()?;
                let created_ms = r.i64()?;
                let na = r.len(MAX_ABSORBED)?;
                let mut absorbed = Vec::with_capacity(na.min(4096));
                for _ in 0..na {
                    absorbed.push(DeltaId { device: r.array()?, seq: r.u64()? });
                }
                let records = read_records(&mut r)?;
                if records.iter().any(|(m, _)| *m != month) {
                    return Err(Error::Malformed("record of another month".into()));
                }
                Self::Bundle(Bundle {
                    month,
                    generation,
                    writer,
                    created_ms,
                    absorbed,
                    records: records.into_iter().map(|(_, r)| r).collect(),
                })
            }
            2 => {
                let device = r.array()?;
                let seq = r.u64()?;
                let created_ms = r.i64()?;
                let records = read_records(&mut r)?;
                Self::Delta(Delta { id: DeltaId { device, seq }, created_ms, records })
            }
            k => return Err(Error::Unsupported(format!("index file kind {k}"))),
        };
        r.finish()?;
        Ok(file)
    }
}

/// Photos named in a list of records (for tests and status).
#[must_use]
pub fn photos(records: &[PhotoRecord]) -> Vec<PhotoId> {
    records.iter().map(|r| r.photo).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::sample;

    #[test]
    fn names_round_trip() {
        let b = FileName::Bundle { month: 202_503, generation: 7, writer: [1, 2, 3, 4] };
        assert_eq!(b.render(), "b-202503-0000000000000007-01020304.tpix");
        assert_eq!(FileName::parse(&b.render()), Some(b));
        let d = FileName::Delta(DeltaId { device: [0xab; 16], seq: 3 });
        assert_eq!(FileName::parse(&d.render()), Some(d));
        let undated = FileName::Bundle { month: 0, generation: 1, writer: [0; 4] };
        assert_eq!(FileName::parse(&undated.render()), Some(undated));
        for bad in
            ["b-202513-0000000000000007-01020304.tpix", "x.tpix", "d-ab-1.tpix", "b-202503.tpix"]
        {
            assert_eq!(FileName::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn bundle_and_delta_round_trip() {
        let bundle = Bundle {
            month: 202_512,
            generation: 3,
            writer: [5; 16],
            created_ms: 1,
            absorbed: vec![DeltaId { device: [1; 16], seq: 9 }],
            records: vec![sample(2), sample(1)],
        };
        let b = bundle.encode();
        let IndexFile::Bundle(d) = IndexFile::decode(&b).unwrap() else { panic!() };
        assert_eq!(d.records[0].photo, [1; 16], "sorted");
        assert_eq!(d.absorbed, bundle.absorbed);
        assert_eq!(d.encode(), b, "canonical");

        let delta = Delta {
            id: DeltaId { device: [7; 16], seq: 1 },
            created_ms: 2,
            records: vec![(202_512, sample(3)), (0, sample(4))],
        };
        let IndexFile::Delta(dd) = IndexFile::decode(&delta.encode()).unwrap() else { panic!() };
        assert_eq!(dd.encode(), delta.encode());
        assert_eq!(dd.id, delta.id);
        assert_eq!(dd.months(), vec![0, 202_512]);
    }

    #[test]
    fn damaged_files_fail_cleanly() {
        let b = Bundle {
            month: 202_512,
            generation: 1,
            writer: [0; 16],
            created_ms: 0,
            absorbed: vec![],
            records: vec![sample(1)],
        }
        .encode();
        assert!(IndexFile::decode(&b[..b.len() - 3]).is_err());
        let mut v2 = b.clone();
        v2[4] = 2;
        assert!(matches!(IndexFile::decode(&v2), Err(Error::Unsupported(_))));
        // A zip bomb larger than the limit is refused.
        let bomb = wrap(2, &vec![0u8; MAX_BODY + 1]);
        assert!(IndexFile::decode(&bomb).is_err());
    }

    #[test]
    fn months_from_capture_time() {
        assert_eq!(month_of(None), 0);
        assert_eq!(month_of(Some(0)), 197_001);
        // 2025-03-15T12:00Z
        assert_eq!(month_of(Some(1_742_040_000_000)), 202_503);
    }
}
