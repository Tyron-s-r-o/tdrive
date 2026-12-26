// SPDX-License-Identifier: Apache-2.0
//! The merged index in memory: every record of every file read so far, one per photo and
//! analyzer id, and the decisions built on it — what still needs analysis, which deltas a
//! compaction can fold, what a month's bundle would hold.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::PhotoId;
use crate::bundle::{Bundle, Delta, DeltaId, IndexFile, Month};
use crate::record::{AnalyzerTag, Capabilities, PhotoRecord};

/// One photo's records.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    /// Month of the photo (from the records' files).
    pub month: Month,
    /// One record per analyzer id.
    pub records: Vec<PhotoRecord>,
}

impl Entry {
    /// The record of `analyzer_id`.
    #[must_use]
    pub fn record(&self, analyzer_id: &str) -> Option<&PhotoRecord> {
        self.records.iter().find(|r| r.analyzer.id == analyzer_id)
    }

    /// Capabilities filled by any analyzer.
    #[must_use]
    pub fn caps(&self) -> Capabilities {
        self.records.iter().fold(Capabilities::default(), |c, r| c.union(r.caps))
    }
}

/// What an analyzing device asks: does this photo need my analyzer?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// No record of this analyzer yet.
    New,
    /// A record of an older version (or of other content: the photo was edited).
    Outdated,
    /// Up to date.
    Done,
}

/// Bundles of one month read so far: (generation, writer prefix) → absorbed deltas.
type Generations = BTreeMap<(u64, [u8; 4]), Vec<DeltaId>>;

/// The merged index.
#[derive(Debug, Clone, Default)]
pub struct Index {
    entries: HashMap<PhotoId, Entry>,
    /// Bundles read, per month: (generation, writer prefix) → absorbed deltas.
    bundles: BTreeMap<Month, Generations>,
    /// Deltas read and the months they touch.
    deltas: BTreeMap<DeltaId, Vec<Month>>,
    /// Bumped on every change (callers cache derived structures against it).
    revision: u64,
}

impl Index {
    /// An empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Changes so far (any change bumps it).
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Photos with at least one record.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No photo has a record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// One photo's records.
    #[must_use]
    pub fn entry(&self, photo: &PhotoId) -> Option<&Entry> {
        self.entries.get(photo)
    }

    /// Every entry.
    pub fn entries(&self) -> impl Iterator<Item = (&PhotoId, &Entry)> {
        self.entries.iter()
    }

    /// Merges one record. Returns whether the index changed. Commutative and idempotent.
    pub fn apply(&mut self, month: Month, record: PhotoRecord) -> bool {
        let e = self.entries.entry(record.photo).or_default();
        if e.records.is_empty() || month > e.month {
            // A photo whose date changed lands in the later month's files; reading both is
            // harmless (the records merge), the later month wins as its home.
            e.month = month;
        }
        let changed = match e.records.iter_mut().find(|r| r.analyzer.id == record.analyzer.id) {
            Some(old) if record.supersedes(old) => {
                *old = record;
                true
            }
            Some(_) => false,
            None => {
                e.records.push(record);
                e.records.sort_by(|a, b| a.analyzer.id.cmp(&b.analyzer.id));
                true
            }
        };
        if changed {
            self.revision += 1;
        }
        changed
    }

    /// Merges a decoded file.
    pub fn apply_file(&mut self, file: IndexFile) -> bool {
        let mut changed = false;
        match file {
            IndexFile::Bundle(b) => {
                let mut w = [0u8; 4];
                w.copy_from_slice(&b.writer[..4]);
                self.bundles.entry(b.month).or_default().insert((b.generation, w), b.absorbed);
                for r in b.records {
                    changed |= self.apply(b.month, r);
                }
            }
            IndexFile::Delta(d) => {
                self.deltas.insert(d.id, d.months());
                for (m, r) in d.records {
                    changed |= self.apply(m, r);
                }
            }
        }
        changed
    }

    /// Drops a photo (deleted from the library). Returns whether it had records.
    pub fn remove(&mut self, photo: &PhotoId) -> bool {
        let had = self.entries.remove(photo).is_some();
        if had {
            self.revision += 1;
        }
        had
    }

    /// Whether `photo` (content fingerprint `source`, 0 = unknown) needs `analyzer`.
    #[must_use]
    pub fn need(&self, photo: &PhotoId, analyzer: &AnalyzerTag, source: u64) -> Need {
        let Some(r) = self.entries.get(photo).and_then(|e| e.record(&analyzer.id)) else {
            return Need::New;
        };
        if r.analyzer.version < analyzer.version
            || (source != 0 && r.source != 0 && r.source != source)
        {
            Need::Outdated
        } else {
            Need::Done
        }
    }

    /// Like [`Self::need`], and a record that lacks capabilities the asking analyzer has (a
    /// phone without Apple Intelligence wrote no caption; a Mac with it can add one) is
    /// outdated too.
    #[must_use]
    pub fn need_with(
        &self,
        photo: &PhotoId,
        analyzer: &AnalyzerTag,
        caps: Capabilities,
        source: u64,
    ) -> Need {
        match self.need(photo, analyzer, source) {
            Need::Done => {
                let have = self
                    .entries
                    .get(photo)
                    .and_then(|e| e.record(&analyzer.id))
                    .map_or(Capabilities::default(), |r| r.caps);
                if caps.minus(Capabilities::PLACE).minus(have).is_empty() {
                    Need::Done
                } else {
                    Need::Outdated
                }
            }
            n => n,
        }
    }

    /// Highest generation read for `month`.
    #[must_use]
    pub fn generation(&self, month: Month) -> u64 {
        self.bundles.get(&month).and_then(|g| g.keys().next_back().map(|(g, _)| *g)).unwrap_or(0)
    }

    /// Months that have a delta not absorbed by any bundle of that month read so far.
    #[must_use]
    pub fn dirty_months(&self) -> BTreeSet<Month> {
        let mut out = BTreeSet::new();
        for (d, months) in &self.deltas {
            for m in months {
                if !self.absorbed_in(*m, d) {
                    out.insert(*m);
                }
            }
        }
        out
    }

    fn absorbed_in(&self, month: Month, d: &DeltaId) -> bool {
        self.bundles.get(&month).is_some_and(|g| g.values().any(|a| a.contains(d)))
    }

    /// The bundle a compaction of `month` writes: every record of the month, absorbing every
    /// delta read that touches it.
    #[must_use]
    pub fn compact(&self, month: Month, writer: [u8; 16], now_ms: i64) -> Bundle {
        let records: Vec<PhotoRecord> = self
            .entries
            .values()
            .filter(|e| e.month == month)
            .flat_map(|e| e.records.iter().cloned())
            .collect();
        let absorbed = self
            .deltas
            .iter()
            .filter(|(_, months)| months.contains(&month))
            .map(|(d, _)| *d)
            .collect();
        Bundle {
            month,
            generation: self.generation(month) + 1,
            writer,
            created_ms: now_ms,
            absorbed,
            records,
        }
    }

    /// Records a compaction this device wrote (so the index knows the new bundle without
    /// reading it back).
    pub fn note_bundle(&mut self, b: &Bundle) {
        let mut w = [0u8; 4];
        w.copy_from_slice(&b.writer[..4]);
        self.bundles.entry(b.month).or_default().insert((b.generation, w), b.absorbed.clone());
    }

    /// Deltas that every month they touch has absorbed in a bundle read here: safe to delete
    /// once those bundles are on the storage.
    #[must_use]
    pub fn deletable_deltas(&self) -> Vec<DeltaId> {
        self.deltas
            .iter()
            .filter(|(d, months)| months.iter().all(|m| self.absorbed_in(*m, d)))
            .map(|(d, _)| *d)
            .collect()
    }

    /// Bundles superseded by a newer generation of the same month (deletable).
    #[must_use]
    pub fn superseded_bundles(&self) -> Vec<(Month, u64, [u8; 4])> {
        let mut out = Vec::new();
        for (m, gens) in &self.bundles {
            let Some(top) = gens.keys().next_back().copied() else { continue };
            for k in gens.keys() {
                if *k != top {
                    out.push((*m, k.0, k.1));
                }
            }
        }
        out
    }

    /// Forgets a file that was deleted.
    pub fn forget_delta(&mut self, d: &DeltaId) {
        self.deltas.remove(d);
    }

    /// Forgets a deleted bundle.
    pub fn forget_bundle(&mut self, month: Month, generation: u64, writer: [u8; 4]) {
        if let Some(g) = self.bundles.get_mut(&month) {
            g.remove(&(generation, writer));
        }
    }

    /// A delta of `records` from `device`.
    #[must_use]
    pub fn delta(
        device: [u8; 16],
        seq: u64,
        now_ms: i64,
        records: Vec<(Month, PhotoRecord)>,
    ) -> Delta {
        Delta { id: DeltaId { device, seq }, created_ms: now_ms, records }
    }

    /// Bytes of the encoded records (status: average size per photo).
    #[must_use]
    pub fn encoded_bytes(&self) -> usize {
        self.entries.values().flat_map(|e| &e.records).map(|r| r.encode().len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::sample;

    #[test]
    fn merge_is_order_independent_and_idempotent() {
        let a = sample(1);
        let mut b = sample(1);
        b.analyzed_ms += 10;
        b.caption = "newer".into();
        let mut c = sample(1);
        c.analyzer = AnalyzerTag::new("geo", 1);
        let mut x = Index::new();
        let mut y = Index::new();
        for r in [a.clone(), b.clone(), c.clone(), a.clone()] {
            x.apply(202_501, r);
        }
        for r in [c, b, a] {
            y.apply(202_501, r);
        }
        let ex = x.entry(&[1; 16]).unwrap();
        assert_eq!(ex, y.entry(&[1; 16]).unwrap());
        assert_eq!(ex.records.len(), 2);
        assert_eq!(ex.record("apple").unwrap().caption, "newer");
    }

    #[test]
    fn need_follows_version_and_source() {
        let mut ix = Index::new();
        ix.apply(0, sample(1));
        let v1 = AnalyzerTag::new("apple", 1);
        assert_eq!(ix.need(&[1; 16], &v1, 42), Need::Done);
        assert_eq!(ix.need(&[1; 16], &v1, 43), Need::Outdated, "edited photo");
        assert_eq!(ix.need(&[1; 16], &AnalyzerTag::new("apple", 2), 42), Need::Outdated);
        assert_eq!(ix.need(&[2; 16], &v1, 0), Need::New);
        assert_eq!(ix.need(&[1; 16], &AnalyzerTag::new("windows", 1), 0), Need::New);
        // The record lacks PLACE only: a place-capable analyzer is not asked again for it,
        // but one that can fill a capability the record lacks is.
        assert_eq!(ix.need_with(&[1; 16], &v1, Capabilities::ALL, 42), Need::Done);
        let mut partial = sample(3);
        partial.caps = Capabilities::LABELS;
        ix.apply(0, partial);
        assert_eq!(ix.need_with(&[3; 16], &v1, Capabilities::LABELS, 42), Need::Done);
        assert_eq!(
            ix.need_with(&[3; 16], &v1, Capabilities::LABELS.union(Capabilities::CAPTION), 42),
            Need::Outdated
        );
    }

    #[test]
    fn compaction_absorbs_deltas_month_by_month() {
        let dev = [3; 16];
        let mut ix = Index::new();
        let d = Index::delta(dev, 1, 0, vec![(202_501, sample(1)), (202_502, sample(2))]);
        ix.apply_file(IndexFile::Delta(d.clone()));
        assert_eq!(ix.dirty_months().into_iter().collect::<Vec<_>>(), vec![202_501, 202_502]);
        let jan = ix.compact(202_501, dev, 5);
        assert_eq!(jan.generation, 1);
        assert_eq!(jan.records.len(), 1);
        ix.note_bundle(&jan);
        assert!(ix.deletable_deltas().is_empty(), "February still needs it");
        let feb = ix.compact(202_502, dev, 5);
        ix.note_bundle(&feb);
        assert_eq!(ix.deletable_deltas(), vec![d.id]);
        // A reader with only the bundles has the same records.
        let mut fresh = Index::new();
        fresh.apply_file(IndexFile::decode(&jan.encode()).unwrap());
        fresh.apply_file(IndexFile::decode(&feb.encode()).unwrap());
        assert_eq!(fresh.len(), 2);
        assert!(fresh.dirty_months().is_empty());
        // The next compaction supersedes generation 1.
        let jan2 = fresh.compact(202_501, [4; 16], 6);
        assert_eq!(jan2.generation, 2);
        fresh.note_bundle(&jan2);
        assert_eq!(fresh.superseded_bundles(), vec![(202_501, 1, [3; 4])]);
    }
}
