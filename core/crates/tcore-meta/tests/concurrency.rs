// SPDX-License-Identifier: Apache-2.0
//! One profile file, several connections (the sync engine, the facade's reader, the transfer
//! queue), all writing at once: no caller ever sees "database is locked" (an app integration
//! loop saw it about once in three runs from the transfer queue).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tcore_meta::db::{Db, SqliteQueueStore, StateRead};
use tcore_transfer::QueueStore;

#[test]
fn engine_reader_and_transfer_queue_write_concurrently_without_lock_errors() {
    let dir = std::env::temp_dir().join(format!("tcore-meta-concurrency-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("profile.sqlite3");
    drop(Db::open(&path).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    // Engine-like writers: short immediate transactions, back to back.
    for t in 0..2u8 {
        let path = path.clone();
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || -> Result<u64, String> {
            let mut db = Db::open(&path).map_err(|e| e.to_string())?;
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let tx = db.transaction().map_err(|e| format!("engine begin: {e}"))?;
                tx.kv_set_u64(&format!("writer-{t}"), n)
                    .map_err(|e| format!("engine write: {e}"))?;
                tx.commit().map_err(|e| format!("engine commit: {e}"))?;
                n += 1;
            }
            Ok(n)
        }));
    }
    // Facade-like reader.
    {
        let path = path.clone();
        let stop = Arc::clone(&stop);
        threads.push(std::thread::spawn(move || -> Result<u64, String> {
            let db = Db::open(&path).map_err(|e| e.to_string())?;
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                db.conn().applied_seq().map_err(|e| format!("reader: {e}"))?;
                db.conn().outbox().map_err(|e| format!("reader: {e}"))?;
                n += 1;
            }
            Ok(n)
        }));
    }
    // Transfer queue: ids (read, then write) and job records.
    let queue = {
        let path = path.clone();
        std::thread::spawn(move || -> Result<u64, String> {
            let q = SqliteQueueStore::open(&path).map_err(|e| e.to_string())?;
            for _ in 0..1500u64 {
                q.next_id().map_err(|e| format!("queue next_id: {e}"))?;
                let _ = q.load().map_err(|e| format!("queue load: {e}"))?;
            }
            Ok(1500)
        })
    };
    let queued = queue.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    let mut errors = Vec::new();
    if let Err(e) = queued {
        errors.push(e);
    }
    for t in threads {
        if let Err(e) = t.join().unwrap() {
            errors.push(e);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(errors.is_empty(), "{errors:?}");
}
