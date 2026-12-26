// SPDX-License-Identifier: Apache-2.0
//! Node identifiers and stamps.
//!
//! A [`NodeId`] names a file or folder for its whole life: renames and moves never change it,
//! and it is never reused (16 random bytes, UUID version 4). The root of the drive is the
//! all-zero id.
//!
//! A [`Stamp`] records which operation last set a property of a node: its position in the
//! log and its author. The conflict rules ask whether an operation's author had *seen* a stamp
//! ([`Stamp::seen_by`]).

use std::fmt;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{CryptoError, DeviceId, ID_LEN};

/// Identifier of a node (file or folder). Stable across renames and moves.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub [u8; ID_LEN]);

impl NodeId {
    /// The root folder of the drive.
    pub const ROOT: Self = Self([0; ID_LEN]);

    /// A new random id (UUID version 4).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn random(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut bytes = [0u8; ID_LEN];
        rng.fill(&mut bytes)?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Ok(Self(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Whether this is the root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        *self == Self::ROOT
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str("NodeId(root)");
        }
        write!(f, "NodeId(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…)")
    }
}

/// Sequence number a stamp carries for operations that are still in this device's outbox (the
/// local view replays them after every confirmed operation).
pub const PENDING_SEQ: u64 = u64::MAX;

/// Which operation set a property: its log position and its author's device chain position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Stamp {
    /// Log sequence number ([`PENDING_SEQ`] for an operation not confirmed yet).
    pub seq: u64,
    /// Authoring device.
    pub device: DeviceId,
    /// The author's device counter.
    pub counter: u64,
}

impl Stamp {
    /// The stamp of the genesis state (the root folder): seen by everyone.
    pub const GENESIS: Self = Self { seq: 0, device: DeviceId([0; ID_LEN]), counter: 0 };

    /// Whether an operation authored by `device` as its `counter`-th operation, while the
    /// author had applied the log up to `base_seq`, had seen the operation that set this stamp.
    ///
    /// True if the stamp lies in the author's log prefix, or if it was set by an earlier
    /// operation of the same device (a device always sees its own earlier operations).
    #[must_use]
    pub fn seen_by(&self, base_seq: u64, device: DeviceId, counter: u64) -> bool {
        self.seq <= base_seq || (self.device == device && self.counter < counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_by_prefix_or_own_chain() {
        let a = DeviceId([1; 16]);
        let b = DeviceId([2; 16]);
        let s = Stamp { seq: 10, device: a, counter: 3 };
        assert!(s.seen_by(10, b, 1));
        assert!(!s.seen_by(9, b, 99));
        assert!(s.seen_by(0, a, 4));
        assert!(!s.seen_by(0, a, 3));
        let pending = Stamp { seq: PENDING_SEQ, device: a, counter: 7 };
        assert!(pending.seen_by(0, a, 8));
        assert!(!pending.seen_by(1_000, b, 8));
        assert!(Stamp::GENESIS.seen_by(0, b, 1));
    }

    #[test]
    fn random_ids_are_not_root() {
        let mut rng = tcore_crypto::rng::testing::DeterministicRandom::new(b"ids");
        let id = NodeId::random(&mut rng).unwrap();
        assert!(!id.is_root());
        assert_eq!(id.0[6] >> 4, 4);
        assert_eq!(format!("{:?}", NodeId::ROOT), "NodeId(root)");
    }
}
