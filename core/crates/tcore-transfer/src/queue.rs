// SPDX-License-Identifier: Apache-2.0
//! Persistence of the transfer queue.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use tcore_store::StoreResult;

use crate::job::{JobId, JobRecord};

/// Where the queue keeps its records so they survive an app restart.
///
/// Implemented in memory here; the SQLite implementation belongs to the
/// local database. Calls are synchronous and made while the
/// scheduler decides, so they must be fast (a WAL-mode SQLite upsert is).
/// Records are saved on every state change, not on every progress tick.
pub trait QueueStore: Send + Sync + fmt::Debug {
    /// All stored records (any order).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn load(&self) -> StoreResult<Vec<JobRecord>>;

    /// Inserts or replaces `record`.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn save(&self, record: &JobRecord) -> StoreResult<()>;

    /// Deletes a record; missing records are fine.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn remove(&self, id: JobId) -> StoreResult<()>;

    /// A fresh id, never returned before (also across restarts).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn next_id(&self) -> StoreResult<JobId>;
}

/// [`QueueStore`] in memory (tests, and until the database exists).
#[derive(Debug, Default)]
pub struct MemoryQueueStore {
    records: Mutex<BTreeMap<JobId, JobRecord>>,
    next: AtomicU64,
}

impl MemoryQueueStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Whether nothing is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl QueueStore for MemoryQueueStore {
    fn load(&self) -> StoreResult<Vec<JobRecord>> {
        Ok(self.records.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect())
    }

    fn save(&self, record: &JobRecord) -> StoreResult<()> {
        let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        self.next.fetch_max(record.id.0, Ordering::SeqCst);
        records.insert(record.id, record.clone());
        Ok(())
    }

    fn remove(&self, id: JobId) -> StoreResult<()> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        Ok(())
    }

    fn next_id(&self) -> StoreResult<JobId> {
        Ok(JobId(self.next.fetch_add(1, Ordering::SeqCst) + 1))
    }
}
