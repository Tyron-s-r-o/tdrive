// SPDX-License-Identifier: Apache-2.0
//! Analysis leases (`photo-index.md` §5): a device reserves months of the library for a while
//! so two devices do not analyze the same photos. A lease is a library attribute
//! `p.ixl.<device hex>` (a `SetMeta` op, sealed like every op), so it reaches every device
//! through the op log; the server sees only an opaque op. Leases are advisory: if two devices
//! do analyze the same photo, the records merge deterministically ([`crate::record`]).

use std::collections::BTreeSet;

use crate::Error;
use crate::bundle::Month;
use crate::codec::{Reader, Writer};

/// Attribute key prefix (followed by the device id in hex, 32 characters).
pub const KEY_PREFIX: &str = "p.ixl.";
/// Months one lease can hold (keeps the op small).
pub const MAX_MONTHS: usize = 256;
/// Default lease length.
pub const DEFAULT_MS: i64 = 30 * 60 * 1000;
/// Clock skew tolerated between devices.
pub const SKEW_MS: i64 = 2 * 60 * 1000;

/// What a lease is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Analyzing photos of these months.
    Analyze = 1,
    /// Compacting the bundles of these months.
    Compact = 2,
}

/// One device's lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The holder.
    pub device: [u8; 16],
    /// What for.
    pub purpose: Purpose,
    /// Reserved months.
    pub months: BTreeSet<Month>,
    /// Until (Unix ms, the holder's clock).
    pub expires_ms: i64,
    /// The holder's analyzer id (an analyzer with other capabilities may still work the same
    /// months: a Windows vector model does not collide with an Apple caption model).
    pub analyzer: String,
}

impl Lease {
    /// The attribute key of `device`'s lease.
    #[must_use]
    pub fn key(device: &[u8; 16]) -> String {
        let mut s = String::from(KEY_PREFIX);
        for b in device {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// Encodes (version 1).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        w.raw(&self.device);
        w.u8(self.purpose as u8);
        w.i64(self.expires_ms);
        w.str(&self.analyzer);
        let months: Vec<&Month> = self.months.iter().take(MAX_MONTHS).collect();
        w.var(months.len() as u64);
        for m in months {
            w.u32(*m);
        }
        w.finish()
    }

    /// Decodes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`], [`Error::Unsupported`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let v = r.u8()?;
        if v != 1 {
            return Err(Error::Unsupported(format!("lease version {v}")));
        }
        let device = r.array()?;
        let purpose = match r.u8()? {
            1 => Purpose::Analyze,
            2 => Purpose::Compact,
            p => return Err(Error::Unsupported(format!("lease purpose {p}"))),
        };
        let expires_ms = r.i64()?;
        let analyzer = r.str(crate::record::limits::ID)?;
        let n = r.len(MAX_MONTHS)?;
        let mut months = BTreeSet::new();
        for _ in 0..n {
            months.insert(r.u32()?);
        }
        r.finish()?;
        Ok(Self { device, purpose, months, expires_ms, analyzer })
    }

    /// Whether it still holds at `now_ms` (with skew tolerance in the holder's favour).
    #[must_use]
    pub fn active(&self, now_ms: i64) -> bool {
        now_ms < self.expires_ms.saturating_add(SKEW_MS)
    }
}

/// Months other devices hold for `purpose` (and, for analysis, the same analyzer id).
#[must_use]
pub fn held_by_others(
    leases: &[Lease],
    me: &[u8; 16],
    purpose: Purpose,
    analyzer: &str,
    now_ms: i64,
) -> BTreeSet<Month> {
    leases
        .iter()
        .filter(|l| &l.device != me && l.purpose == purpose && l.active(now_ms))
        .filter(|l| purpose == Purpose::Compact || l.analyzer == analyzer)
        .flat_map(|l| l.months.iter().copied())
        .collect()
}

/// Picks the months to lease: those with work (`pending`, month → photos needing analysis,
/// any order) not held by another device, newest month first, until `max_photos` are covered.
/// Returns the months and the photo count.
#[must_use]
pub fn plan(
    pending: &[(Month, usize)],
    held: &BTreeSet<Month>,
    max_photos: usize,
) -> (BTreeSet<Month>, usize) {
    let mut by_month: Vec<(Month, usize)> =
        pending.iter().copied().filter(|(m, n)| *n > 0 && !held.contains(m)).collect();
    // Newest first; undated (0) last.
    by_month.sort_by_key(|e| std::cmp::Reverse(e.0));
    let mut months = BTreeSet::new();
    let mut count = 0;
    for (m, n) in by_month {
        if count >= max_photos || months.len() >= MAX_MONTHS {
            break;
        }
        months.insert(m);
        count += n;
    }
    (months, count.min(max_photos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(dev: u8, months: &[Month], expires_ms: i64) -> Lease {
        Lease {
            device: [dev; 16],
            purpose: Purpose::Analyze,
            months: months.iter().copied().collect(),
            expires_ms,
            analyzer: "apple".into(),
        }
    }

    #[test]
    fn round_trip_and_key() {
        let l = lease(1, &[202_501, 0], 99);
        assert_eq!(Lease::decode(&l.encode()).unwrap(), l);
        assert_eq!(Lease::key(&[0xab; 16]).len(), KEY_PREFIX.len() + 32);
        assert!(Lease::key(&[0; 16]).len() <= 64, "SetMeta key limit");
    }

    #[test]
    fn two_devices_split_the_work() {
        let pending = [(202_501, 300), (202_502, 200), (202_503, 100), (0, 50)];
        let a = [1u8; 16];
        let b = [2u8; 16];
        let now = 1_000_000;
        // Device A plans first and publishes its lease.
        let (ma, _) = plan(&pending, &BTreeSet::new(), 250);
        assert_eq!(ma.iter().copied().collect::<Vec<_>>(), vec![202_502, 202_503]);
        let leases = vec![Lease { months: ma.clone(), ..lease(1, &[], now + DEFAULT_MS) }];
        // Device B sees it and takes other months.
        let held = held_by_others(&leases, &b, Purpose::Analyze, "apple", now);
        let (mb, _) = plan(&pending, &held, 1000);
        assert!(mb.is_disjoint(&ma));
        assert_eq!(mb.iter().copied().collect::<Vec<_>>(), vec![0, 202_501]);
        // A's own lease never blocks A.
        assert!(held_by_others(&leases, &a, Purpose::Analyze, "apple", now).is_empty());
        // Another analyzer id is not blocked by an Apple lease.
        assert!(held_by_others(&leases, &b, Purpose::Analyze, "windows", now).is_empty());
        // After expiry (plus skew) B may take A's months.
        let later = now + DEFAULT_MS + SKEW_MS + 1;
        assert!(held_by_others(&leases, &b, Purpose::Analyze, "apple", later).is_empty());
    }
}
