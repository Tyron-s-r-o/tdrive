// SPDX-License-Identifier: Apache-2.0
//! Private copies of imported files (`staging/uploads`) and their clean-up.
//!
//! An import copies the file into the staging directory, pins it and then records its change;
//! the upload row that keeps the copy alive is written only with that change, after the engine
//! lock (busy during a large import). The clean-up therefore never deletes a copy that an
//! import still prepares ([`StagingClaims`]), and judges age by a time the core sets (a copy
//! gets the current time as its modification time; a clone would keep the source's).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use tcore_meta::db::{Db, StateRead};

/// How old an unclaimed copy that no pending upload uses must be before it is removed.
pub(crate) const STAGING_GRACE: Duration = Duration::from_secs(600);

/// Staged copies that imports are still preparing (from before the copy starts until their
/// upload row exists, or the import gave up). Shared with the clean-up task.
#[derive(Debug, Clone, Default)]
pub(crate) struct StagingClaims(Arc<Mutex<BTreeMap<PathBuf, usize>>>);

impl StagingClaims {
    /// Claims `path` until the returned guard is dropped.
    pub(crate) fn claim(&self, path: PathBuf) -> Staged {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner).entry(path.clone()).or_insert(0) +=
            1;
        Staged { path, claims: self.clone() }
    }

    fn snapshot(&self) -> BTreeSet<PathBuf> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    fn holds(&self, path: &Path) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).contains_key(path)
    }
}

/// A staged copy an import holds; dropping it releases the claim (the file stays).
#[derive(Debug)]
pub(crate) struct Staged {
    /// The copy.
    pub path: PathBuf,
    claims: StagingClaims,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let mut m = self.claims.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.path) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.path);
            }
        }
    }
}

/// Gives a fresh copy the current time as its modification time (a clone keeps the source's,
/// which can be years old). Best effort: the claim protects the copy meanwhile anyway.
pub(crate) fn touch_now(path: &Path) {
    if let Ok(f) = std::fs::File::options().write(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Where the staged copy a record names is now. Records keep the absolute path the copy had
/// when the change was made, but iOS gives an app's data container a new path when the app is
/// updated (the files move with it): a recorded copy that is not at its path is looked up by
/// its name in `staging`, the profile's staging directory now. Returns the recorded path when
/// it exists or the copy is in neither place.
pub(crate) fn resolve_staged(recorded: &str, staging: &Path) -> PathBuf {
    let path = PathBuf::from(recorded);
    if path.exists() {
        return path;
    }
    let same_dir = path.parent().and_then(Path::file_name) == staging.file_name();
    if same_dir && let Some(name) = path.file_name() {
        let moved = staging.join(name);
        if moved.exists() {
            return moved;
        }
    }
    path
}

/// What a clean-up pass removed: `(file name, age)`. Names of staged copies are random ids.
pub(crate) type Removed = Vec<(String, Duration)>;

/// Removes staged copies that nothing uses: no pending upload, no import claim, and older than
/// [`STAGING_GRACE`] (crash leftovers, abandoned changes). Each removal is logged (id and age)
/// in the profile's diagnostics log.
pub(crate) fn clean_staging(staging: &Path, db_path: &Path, claims: &StagingClaims) -> Removed {
    let mut removed = Vec::new();
    // Claims first: an import that finishes after this has its upload row in the database
    // read below; one that starts later is either claimed when its file is looked at, or
    // younger than the grace period.
    let claimed = claims.snapshot();
    let Ok(db) = Db::open(db_path) else { return removed };
    let Ok(pending) = db.conn().pending_uploads() else { return removed };
    let used: BTreeSet<PathBuf> = pending
        .iter()
        .filter_map(|u| tcore_sync::SegmentSpec::decode(&u.spec).ok())
        // Recorded under an earlier path of the profile (iOS app update): still used.
        .map(|s| resolve_staged(&s.path, staging))
        .collect();
    let Ok(rd) = std::fs::read_dir(staging) else { return removed };
    for e in rd.filter_map(Result::ok) {
        let path = e.path();
        let Some(age) = e.metadata().and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok())
        else {
            continue;
        };
        if age <= STAGING_GRACE
            || used.contains(&path)
            || claimed.contains(&path)
            || claims.holds(&path)
        {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            let name = e.file_name().to_string_lossy().into_owned();
            let _ = tcore_meta::db::diag_add(
                db.conn(),
                tcore_sync::driver::now_ms(),
                "staging_removed",
                &format!("staged {name} age {}s", age.as_secs()),
            );
            removed.push((name, age));
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aged(path: &Path, secs: u64) {
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(secs)).unwrap();
    }

    #[test]
    fn the_clean_up_keeps_claimed_and_young_copies_and_removes_orphans() {
        let root = std::env::temp_dir().join(format!("tcore-staging-{}", std::process::id()));
        let staging = root.join("uploads");
        std::fs::create_dir_all(&staging).unwrap();
        let db_path = root.join("profile.sqlite3");
        drop(Db::open(&db_path).unwrap());
        let claims = StagingClaims::default();
        let write = |name: &str, age: u64| {
            let p = staging.join(name);
            std::fs::write(&p, b"x").unwrap();
            aged(&p, age);
            p
        };
        // An import between its copy and its change (the copy of an old file looks old).
        let claimed = write("aa", 3 * 365 * 86_400);
        let guard = claims.claim(claimed.clone());
        let orphan = write("bb", 3_600);
        let young = write("cc", 10);
        let removed = clean_staging(&staging, &db_path, &claims);
        assert!(claimed.exists(), "an import still owns it");
        assert!(young.exists(), "within the grace period");
        assert!(!orphan.exists(), "a crash leftover");
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].0, "bb");
        let log = tcore_meta::db::diag_recent(Db::open(&db_path).unwrap().conn(), 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].kind, "staging_removed");
        assert!(log[0].detail.starts_with("staged bb age "), "{}", log[0].detail);
        // The import gave up (its guard dropped): the next pass removes the copy.
        drop(guard);
        clean_staging(&staging, &db_path, &claims);
        assert!(!claimed.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_copy_recorded_under_an_earlier_profile_path_is_found_by_name() {
        let root = std::env::temp_dir().join(format!("tcore-resolve-{}", std::process::id()));
        let old = root.join("old").join("staging").join("uploads");
        let now = root.join("new").join("staging").join("uploads");
        std::fs::create_dir_all(&now).unwrap();
        std::fs::write(now.join("ab"), b"x").unwrap();
        let recorded = old.join("ab").to_string_lossy().into_owned();
        assert_eq!(resolve_staged(&recorded, &now), now.join("ab"));
        // Gone from both places: the recorded path (the caller reports it missing).
        let gone = old.join("cd").to_string_lossy().into_owned();
        assert_eq!(resolve_staged(&gone, &now), old.join("cd"));
        // Only copies of a staging directory are looked up there.
        let elsewhere = root.join("old").join("other").join("ab").to_string_lossy().into_owned();
        assert_eq!(resolve_staged(&elsewhere, &now), root.join("old").join("other").join("ab"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_fresh_copy_gets_the_current_time() {
        let root = std::env::temp_dir().join(format!("tcore-touch-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("f");
        std::fs::write(&p, b"x").unwrap();
        aged(&p, 3 * 365 * 86_400);
        touch_now(&p);
        let age = std::fs::metadata(&p).unwrap().modified().unwrap().elapsed().unwrap_or_default();
        assert!(age < Duration::from_secs(60), "{age:?}");
        std::fs::remove_dir_all(root).unwrap();
    }
}
