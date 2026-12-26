// SPDX-License-Identifier: Apache-2.0
//! The transfer queue of `tcore-transfer` in SQLite ([`QueueStore`]).
//!
//! One row per job, the record in a private canonical encoding; one upsert per state change
//! (WAL, a few hundred microseconds). Uses its own connection to the profile's database file,
//! because the transfer manager calls it from its own tasks.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rusqlite::{Connection, params};
use tcore_store::{BlobPath, ByteRange, Sha256Digest, StoreError, StoreResult};
use tcore_transfer::{
    DownloadSpec, FailReason, JobId, JobOutcome, JobRecord, JobSpec, JobState, LocalRef, Priority,
    QueueStore, UploadSpec, VerifiedBy, VerifyPolicy,
};

use crate::codec::{CodecError, CodecResult, Reader, Writer};

/// [`QueueStore`] on the profile database.
#[derive(Debug)]
pub struct SqliteQueueStore {
    conn: Mutex<Connection>,
}

fn store_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(format!("transfer queue: {e}"))
}

impl SqliteQueueStore {
    /// Opens the queue in the profile database at `path` (which [`super::Db::open`] created).
    ///
    /// # Errors
    ///
    /// SQLite failures as [`StoreError::Backend`].
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let mut conn = Connection::open(path).map_err(store_err)?;
        super::configure(&conn, true).map_err(store_err)?;
        super::migrate(&mut conn, super::MIGRATIONS).map_err(store_err)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    /// Caps the page cache of the queue's connection ([`super::set_cache_kib`]).
    ///
    /// # Errors
    ///
    /// SQLite failures as [`StoreError::Backend`].
    pub fn set_cache_kib(&self, kib: u32) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        super::set_cache_kib(&conn, kib).map_err(store_err)
    }

    /// A queue over an existing connection (tests: in-memory).
    ///
    /// # Errors
    ///
    /// SQLite failures as [`StoreError::Backend`].
    pub fn from_connection(mut conn: Connection) -> StoreResult<Self> {
        super::migrate(&mut conn, super::MIGRATIONS).map_err(store_err)?;
        Ok(Self { conn: Mutex::new(conn) })
    }
}

impl QueueStore for SqliteQueueStore {
    fn load(&self) -> StoreResult<Vec<JobRecord>> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut st = conn
            .prepare_cached("SELECT record FROM transfer_job ORDER BY id")
            .map_err(store_err)?;
        let rows = st
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        rows.iter().map(|b| decode_job_record(b).map_err(store_err)).collect()
    }

    fn save(&self, record: &JobRecord) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.prepare_cached(
            "INSERT INTO transfer_job (id, record) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET record = ?2",
        )
        .map_err(store_err)?
        .execute(params![i64::try_from(record.id.0).map_err(store_err)?, encode_job_record(record)])
        .map_err(store_err)?;
        Ok(())
    }

    fn remove(&self, id: JobId) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "DELETE FROM transfer_job WHERE id = ?1",
            params![i64::try_from(id.0).map_err(store_err)?],
        )
        .map_err(store_err)?;
        Ok(())
    }

    fn next_id(&self) -> StoreResult<JobId> {
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        // Immediate: it reads and then writes; a deferred transaction would fail at once with
        // "database is locked" when the engine committed in between (WAL snapshot upgrade).
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let stored: Option<Vec<u8>> = super::kv_get(&tx, "transfer_next_id").map_err(store_err)?;
        let stored = stored
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map_or(0, u64::from_be_bytes);
        let max_row: i64 = tx
            .query_row("SELECT coalesce(max(id), 0) FROM transfer_job", [], |r| r.get(0))
            .map_err(store_err)?;
        let next = stored.max(u64::try_from(max_row).unwrap_or(0)) + 1;
        tx.execute(
            "INSERT INTO kv (key, value) VALUES ('transfer_next_id', ?1) ON CONFLICT (key) DO UPDATE SET value = ?1",
            params![next.to_be_bytes().to_vec()],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(JobId(next))
    }
}

fn put_local(w: &mut Writer, l: &LocalRef) {
    match l {
        LocalRef::File(p) => {
            w.u8(1);
            w.bytes(p.to_string_lossy().as_bytes());
        }
        LocalRef::Opaque { kind, data } => {
            w.u8(2);
            w.str(kind);
            w.bytes(data);
        }
    }
}

fn get_local(r: &mut Reader<'_>) -> CodecResult<LocalRef> {
    match r.u8()? {
        1 => {
            let b = r.bytes(1 << 16)?;
            Ok(LocalRef::File(PathBuf::from(
                String::from_utf8(b).map_err(|_| CodecError::Invalid("path"))?,
            )))
        }
        2 => Ok(LocalRef::Opaque { kind: r.str(1024)?, data: r.bytes(1 << 20)? }),
        _ => Err(CodecError::Invalid("local ref")),
    }
}

fn put_path(w: &mut Writer, p: &BlobPath) {
    w.str(p.as_str());
}

fn get_path(r: &mut Reader<'_>) -> CodecResult<BlobPath> {
    BlobPath::new(r.str(BlobPath::MAX_LEN)?).map_err(|_| CodecError::Invalid("blob path"))
}

fn put_opt_u64(w: &mut Writer, v: Option<u64>) {
    match v {
        None => w.u8(0),
        Some(x) => {
            w.u8(1);
            w.u64(x);
        }
    }
}

fn get_opt_u64(r: &mut Reader<'_>) -> CodecResult<Option<u64>> {
    Ok(if r.bool()? { Some(r.u64()?) } else { None })
}

fn put_opt_digest(w: &mut Writer, d: Option<&Sha256Digest>) {
    match d {
        None => w.u8(0),
        Some(d) => {
            w.u8(1);
            w.raw(&d.0);
        }
    }
}

fn get_opt_digest(r: &mut Reader<'_>) -> CodecResult<Option<Sha256Digest>> {
    Ok(if r.bool()? { Some(Sha256Digest(r.array()?)) } else { None })
}

fn put_policy(w: &mut Writer, p: VerifyPolicy) {
    match p {
        VerifyPolicy::Auto { samples } => {
            w.u8(1);
            w.u32(samples);
        }
        VerifyPolicy::RemoteHash => w.u8(2),
        VerifyPolicy::Sampled { samples, sample_len } => {
            w.u8(3);
            w.u32(samples);
            w.u32(sample_len);
        }
        VerifyPolicy::FullReadBack => w.u8(4),
        VerifyPolicy::SizeOnly => w.u8(5),
    }
}

fn get_policy(r: &mut Reader<'_>) -> CodecResult<VerifyPolicy> {
    Ok(match r.u8()? {
        1 => VerifyPolicy::Auto { samples: r.u32()? },
        2 => VerifyPolicy::RemoteHash,
        3 => VerifyPolicy::Sampled { samples: r.u32()?, sample_len: r.u32()? },
        4 => VerifyPolicy::FullReadBack,
        5 => VerifyPolicy::SizeOnly,
        _ => return Err(CodecError::Invalid("verify policy")),
    })
}

fn put_reason(w: &mut Writer, f: &FailReason) {
    w.str(&f.code);
    w.str(&f.message);
}

fn get_reason(r: &mut Reader<'_>) -> CodecResult<FailReason> {
    Ok(FailReason { code: r.str(1024)?, message: r.str(u16::MAX as usize)? })
}

/// Encodes a job record.
#[must_use]
pub fn encode_job_record(j: &JobRecord) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(1);
    w.u64(j.id.0);
    match &j.spec {
        JobSpec::Upload(u) => {
            w.u8(1);
            put_local(&mut w, &u.source);
            put_path(&mut w, &u.dest);
            w.u64(u.block_size);
            put_policy(&mut w, u.verify);
            w.bool(u.replace);
            put_opt_digest(&mut w, u.expected_sha256.as_ref());
        }
        JobSpec::Download(d) => {
            w.u8(2);
            put_path(&mut w, &d.source);
            put_local(&mut w, &d.dest);
            match d.range {
                None => w.u8(0),
                Some(r) => {
                    w.u8(1);
                    w.u64(r.offset);
                    w.u64(r.len);
                }
            }
            w.u64(d.block_size);
            w.u64(d.parallel as u64);
            put_opt_u64(&mut w, d.expected_size);
        }
    }
    w.u8(match j.priority {
        Priority::Bulk => 0,
        Priority::Interactive => 1,
    });
    match &j.state {
        JobState::Queued => w.u8(0),
        JobState::Running => w.u8(1),
        JobState::Paused => w.u8(2),
        JobState::Retrying { attempt, next_attempt_unix_ms } => {
            w.u8(3);
            w.u32(*attempt);
            w.u64(*next_attempt_unix_ms);
        }
        JobState::Verifying => w.u8(4),
        JobState::Done => w.u8(5),
        JobState::Failed(f) => {
            w.u8(6);
            put_reason(&mut w, f);
        }
        JobState::Cancelled => w.u8(7),
    }
    w.u64(j.seq);
    w.u64(j.created_unix_ms);
    w.u64(j.updated_unix_ms);
    w.u32(j.attempts);
    w.u64(j.bytes_done);
    w.u64(j.bytes_total);
    match &j.last_error {
        None => w.u8(0),
        Some(f) => {
            w.u8(1);
            put_reason(&mut w, f);
        }
    }
    match &j.outcome {
        None => w.u8(0),
        Some(o) => {
            w.u8(1);
            w.u64(o.bytes);
            put_opt_digest(&mut w, o.sha256.as_ref());
            match o.verified {
                None => w.u8(0),
                Some(VerifiedBy::RemoteHash) => w.u8(1),
                Some(VerifiedBy::Sampled { windows }) => {
                    w.u8(2);
                    w.u32(windows);
                }
                Some(VerifiedBy::FullReadBack) => w.u8(3),
                Some(VerifiedBy::SizeOnly) => w.u8(4),
            }
            w.bool(o.already_present);
        }
    }
    w.finish()
}

/// Decodes a job record.
///
/// # Errors
///
/// [`CodecError`] for malformed input.
pub fn decode_job_record(b: &[u8]) -> CodecResult<JobRecord> {
    let mut r = Reader::new(b);
    if r.u8()? != 1 {
        return Err(CodecError::Invalid("job record version"));
    }
    let id = JobId(r.u64()?);
    let spec = match r.u8()? {
        1 => JobSpec::Upload(UploadSpec {
            source: get_local(&mut r)?,
            dest: get_path(&mut r)?,
            block_size: r.u64()?,
            verify: get_policy(&mut r)?,
            replace: r.bool()?,
            expected_sha256: get_opt_digest(&mut r)?,
        }),
        2 => JobSpec::Download(DownloadSpec {
            source: get_path(&mut r)?,
            dest: get_local(&mut r)?,
            range: if r.bool()? { Some(ByteRange::new(r.u64()?, r.u64()?)) } else { None },
            block_size: r.u64()?,
            parallel: usize::try_from(r.u64()?).map_err(|_| CodecError::Invalid("parallel"))?,
            expected_size: get_opt_u64(&mut r)?,
        }),
        _ => return Err(CodecError::Invalid("job spec")),
    };
    let priority = match r.u8()? {
        0 => Priority::Bulk,
        1 => Priority::Interactive,
        _ => return Err(CodecError::Invalid("priority")),
    };
    let state = match r.u8()? {
        0 => JobState::Queued,
        1 => JobState::Running,
        2 => JobState::Paused,
        3 => JobState::Retrying { attempt: r.u32()?, next_attempt_unix_ms: r.u64()? },
        4 => JobState::Verifying,
        5 => JobState::Done,
        6 => JobState::Failed(get_reason(&mut r)?),
        7 => JobState::Cancelled,
        _ => return Err(CodecError::Invalid("job state")),
    };
    let seq = r.u64()?;
    let created_unix_ms = r.u64()?;
    let updated_unix_ms = r.u64()?;
    let attempts = r.u32()?;
    let bytes_done = r.u64()?;
    let bytes_total = r.u64()?;
    let last_error = if r.bool()? { Some(get_reason(&mut r)?) } else { None };
    let outcome = if r.bool()? {
        let bytes = r.u64()?;
        let sha256 = get_opt_digest(&mut r)?;
        let verified = match r.u8()? {
            0 => None,
            1 => Some(VerifiedBy::RemoteHash),
            2 => Some(VerifiedBy::Sampled { windows: r.u32()? }),
            3 => Some(VerifiedBy::FullReadBack),
            4 => Some(VerifiedBy::SizeOnly),
            _ => return Err(CodecError::Invalid("verified by")),
        };
        Some(JobOutcome { bytes, sha256, verified, already_present: r.bool()? })
    } else {
        None
    };
    r.finish()?;
    Ok(JobRecord {
        id,
        spec,
        priority,
        state,
        seq,
        created_unix_ms,
        updated_unix_ms,
        attempts,
        bytes_done,
        bytes_total,
        last_error,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: u64, state: JobState) -> JobRecord {
        let mut up = UploadSpec::new(
            LocalRef::Opaque { kind: "segment".into(), data: vec![1, 2, 3] },
            BlobPath::new("blobs/ab/cd/x").unwrap(),
        );
        up.expected_sha256 = Some(Sha256Digest([7; 32]));
        JobRecord {
            id: JobId(id),
            spec: JobSpec::Upload(up),
            priority: Priority::Interactive,
            state,
            seq: id,
            created_unix_ms: 1,
            updated_unix_ms: 2,
            attempts: 3,
            bytes_done: 4,
            bytes_total: 5,
            last_error: Some(FailReason { code: "c".into(), message: "m".into() }),
            outcome: Some(JobOutcome {
                bytes: 5,
                sha256: Some(Sha256Digest([1; 32])),
                verified: Some(VerifiedBy::Sampled { windows: 4 }),
                already_present: false,
            }),
        }
    }

    #[test]
    fn records_round_trip_and_persist() {
        let q = SqliteQueueStore::from_connection(Connection::open_in_memory().unwrap()).unwrap();
        let a = q.next_id().unwrap();
        let b = q.next_id().unwrap();
        assert!(b > a);
        let mut dl = DownloadSpec::new(
            BlobPath::new("packs/aa/p").unwrap(),
            LocalRef::File("/tmp/x".into()),
        );
        dl.range = Some(ByteRange::new(10, 20));
        dl.expected_size = Some(99);
        let mut rec2 = sample(b.0, JobState::Retrying { attempt: 2, next_attempt_unix_ms: 77 });
        rec2.spec = JobSpec::Download(dl);
        for rec in [
            sample(a.0, JobState::Failed(FailReason { code: "x".into(), message: "y".into() })),
            rec2,
        ] {
            assert_eq!(decode_job_record(&encode_job_record(&rec)).unwrap(), rec);
            q.save(&rec).unwrap();
        }
        assert_eq!(q.load().unwrap().len(), 2);
        q.remove(a).unwrap();
        assert_eq!(q.load().unwrap().len(), 1);
        // Ids are never reused, even after the highest record is removed.
        q.remove(b).unwrap();
        assert!(q.next_id().unwrap() > b);
    }
}
