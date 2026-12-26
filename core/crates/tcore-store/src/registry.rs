// SPDX-License-Identifier: Apache-2.0
//! One writer per blob, enforced inside one store instance.
//!
//! Measured: two writers on one blob leave holes that `stat`
//! does not reveal. Writers are append-only, so a single
//! writer is always in order; this registry makes sure there is only one.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;

#[derive(Debug, Default, Clone)]
pub(crate) struct WriterRegistry {
    open: Arc<Mutex<HashSet<String>>>,
}

impl WriterRegistry {
    /// Claims `path` for one writer; the claim is released on drop.
    pub(crate) fn claim(&self, path: &BlobPath) -> StoreResult<WriterClaim> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if !open.insert(path.as_str().to_owned()) {
            return Err(StoreError::Conflict(format!("a writer is already open on {path}")));
        }
        Ok(WriterClaim { open: Arc::clone(&self.open), key: path.as_str().to_owned() })
    }

    /// Whether `path` currently has a writer.
    #[cfg(test)]
    pub(crate) fn is_claimed(&self, path: &BlobPath) -> bool {
        self.open.lock().unwrap_or_else(PoisonError::into_inner).contains(path.as_str())
    }
}

#[derive(Debug)]
pub(crate) struct WriterClaim {
    open: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for WriterClaim {
    fn drop(&mut self) {
        self.open.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_writer_is_refused_until_the_first_is_gone() {
        let reg = WriterRegistry::default();
        let p = BlobPath::new("a/b").unwrap();
        let claim = reg.claim(&p).unwrap();
        assert!(matches!(reg.claim(&p), Err(StoreError::Conflict(_))));
        assert!(reg.is_claimed(&p));
        drop(claim);
        assert!(!reg.is_claimed(&p));
        let _again = reg.claim(&p).unwrap();
    }
}
