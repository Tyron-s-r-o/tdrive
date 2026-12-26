// SPDX-License-Identifier: Apache-2.0
//! Crash safety of share creation: the share id is written to the profile **before** the first
//! write on the box (`<profile>/shares/pending`, one `<32 hex> <unix seconds>` line per share)
//! and removed once the share is registered or its folder is gone. A pending id the server does
//! not list (after a grace period, so a request still in flight can land) has its folder
//! deleted. Share ids are not secret; nothing else is written.
//!
//! `<profile>/shares/maintenance` holds the unix time of the last cleanup run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{AppError, AppResult};

/// A pending id is reconciled against the server's list only when it is at least this old: a
/// registration whose answer was lost may still land meanwhile.
pub(crate) const PENDING_GRACE_SECS: u64 = 10 * 60;

static LOCK: Mutex<()> = Mutex::new(());

fn dir(profile: &Path) -> PathBuf {
    profile.join("shares")
}

fn file(profile: &Path) -> PathBuf {
    dir(profile).join("pending")
}

fn hex(id: &[u8; 16]) -> String {
    tcore_meta::sealed::id_hex(id)
}

/// The pending ids with the time they were recorded.
pub(crate) fn load(profile: &Path) -> BTreeMap<[u8; 16], u64> {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    read(profile)
}

fn read(profile: &Path) -> BTreeMap<[u8; 16], u64> {
    let Ok(text) = std::fs::read_to_string(file(profile)) else { return BTreeMap::new() };
    text.lines()
        .filter_map(|l| {
            let (id, at) = l.split_once(' ')?;
            Some((tcore_meta::sealed::parse_id_hex(id)?, at.trim().parse().ok()?))
        })
        .collect()
}

fn write(profile: &Path, ids: &BTreeMap<[u8; 16], u64>) -> AppResult<()> {
    std::fs::create_dir_all(dir(profile))?;
    let mut text = String::new();
    for (id, at) in ids {
        text.push_str(&hex(id));
        text.push(' ');
        text.push_str(&at.to_string());
        text.push('\n');
    }
    let tmp = file(profile).with_extension("tmp");
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, file(profile)).map_err(AppError::from)
}

/// Records `id` as pending (durable before it returns).
pub(crate) fn add(profile: &Path, id: &[u8; 16], now: u64) -> AppResult<()> {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut ids = read(profile);
    ids.insert(*id, now);
    write(profile, &ids)
}

/// Forgets `id` (registered, or its folder deleted).
pub(crate) fn remove(profile: &Path, id: &[u8; 16]) -> AppResult<()> {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut ids = read(profile);
    if ids.remove(id).is_some() {
        write(profile, &ids)?;
    }
    Ok(())
}

/// Share ids whose creation is running in this process. Reconciliation never deletes their
/// folders, however old the pending entry is (an upload of originals can outlast the grace
/// period).
static IN_FLIGHT: Mutex<std::collections::BTreeSet<[u8; 16]>> =
    Mutex::new(std::collections::BTreeSet::new());

/// Marks `id` as being created until the guard is dropped.
pub(crate) struct InFlight([u8; 16]);

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.0);
    }
}

/// Marks `id` as being created by this process (see [`InFlight`]).
pub(crate) fn begin(id: &[u8; 16]) -> InFlight {
    IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(*id);
    InFlight(*id)
}

/// Whether a creation of `id` is running in this process.
pub(crate) fn in_flight(id: &[u8; 16]) -> bool {
    IN_FLIGHT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(id)
}

/// When the maintenance last ran (unix seconds), `None` if never.
pub(crate) fn last_maintenance(profile: &Path) -> Option<u64> {
    std::fs::read_to_string(dir(profile).join("maintenance")).ok()?.trim().parse().ok()
}

/// Records a maintenance run (best effort).
pub(crate) fn set_last_maintenance(profile: &Path, at: u64) {
    if std::fs::create_dir_all(dir(profile)).is_ok() {
        let _ = std::fs::write(dir(profile).join("maintenance"), at.to_string());
    }
}

/// Whether this profile ever used links (a pending file or a maintenance record exists): the
/// daily maintenance only runs then, so accounts without links never call the share API.
pub(crate) fn used(profile: &Path) -> bool {
    dir(profile).is_dir()
}

/// Marks the profile as using links.
pub(crate) fn mark_used(profile: &Path) {
    let _ = std::fs::create_dir_all(dir(profile));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_ids_survive_and_are_removed() {
        let d = std::env::temp_dir().join(format!(
            "tcore-pending-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        assert!(load(&d).is_empty());
        assert!(!used(&d));
        add(&d, &[1; 16], 100).unwrap();
        add(&d, &[2; 16], 200).unwrap();
        assert!(used(&d));
        let ids = load(&d);
        assert_eq!(ids.get(&[1; 16]), Some(&100));
        assert_eq!(ids.len(), 2);
        remove(&d, &[1; 16]).unwrap();
        remove(&d, &[9; 16]).unwrap();
        assert_eq!(load(&d).into_keys().collect::<Vec<_>>(), vec![[2; 16]]);
        // A torn line is ignored.
        std::fs::write(d.join("shares/pending"), "zz 1\n0202 x\n").unwrap();
        assert!(load(&d).is_empty());
        assert_eq!(last_maintenance(&d), None);
        set_last_maintenance(&d, 42);
        assert_eq!(last_maintenance(&d), Some(42));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn in_flight_lasts_as_long_as_the_guard() {
        let id = [0x5a; 16];
        assert!(!in_flight(&id));
        let guard = begin(&id);
        assert!(in_flight(&id));
        drop(guard);
        assert!(!in_flight(&id));
    }
}
