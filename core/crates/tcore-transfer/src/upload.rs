// SPDX-License-Identifier: Apache-2.0
//! Upload engine: one in-order writer per blob, crash-safe resume, verify, rename.
//!
//! Protocol:
//!
//! 1. If the final blob already exists with the expected size and content, the
//!    upload is already done (a crash between rename and the caller recording it).
//! 2. Open the single writer of `<final>.part` in resume mode. The storage may
//!    hold more than was acknowledged, so cut it back to the last whole block of
//!    the caller's stride (ciphertext block = 1 MiB + tag + framing) and continue.
//! 3. Hash the resumed prefix from the local source (local disk is fast), then
//!    stream the rest: pipelined writes in offset order, bounded memory.
//! 4. `fsync`, close, check the remote size (a short write never passes).
//! 5. Verify: remote `sha256sum` when available; otherwise sampled read-back
//!    (first and last window plus random samples compared with the source).
//! 6. Rename into place: no-replace for immutable blobs, atomic replace
//!    (`posix-rename`) for metadata. Only now does the final name exist.
//!
//! An integrity failure deletes the temporary blob, so the next attempt starts
//! from scratch. Nothing corrupt ever appears under the final name.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, CancelToken, ErrorClass, Lane, RenameMode, Sha256Digest,
    StoreError, StoreResult, WriteMode, jitter_fraction,
};

use crate::io::UploadSource;
use crate::observe::{EngineObserver, Phase};

/// How an upload is verified before it is renamed into place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifyPolicy {
    /// Remote SHA-256 if the store supports it, otherwise sampled read-back.
    Auto {
        /// Random samples for the fallback (besides the first and last window).
        samples: u32,
    },
    /// Remote SHA-256 only; fail with `Unsupported` if unavailable.
    RemoteHash,
    /// Read back the first and last window and `samples` random windows of
    /// `sample_len` bytes and compare them with the source.
    Sampled {
        /// Random samples besides the first and last window.
        samples: u32,
        /// Bytes per sample.
        sample_len: u32,
    },
    /// Read everything back and compare hashes (~3 min/GiB on a slow downlink).
    FullReadBack,
    /// Only check the size (for data that is verified otherwise).
    SizeOnly,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self::Auto { samples: 8 }
    }
}

/// Bytes per sample of the sampled fallback.
const DEFAULT_SAMPLE_LEN: u32 = 64 * 1024;

/// How an upload was actually verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifiedBy {
    /// The storage computed the SHA-256 and it matched.
    RemoteHash,
    /// Sampled read-back matched.
    Sampled {
        /// Windows compared (including first and last).
        windows: u32,
    },
    /// Full read-back matched.
    FullReadBack,
    /// Size only.
    SizeOnly,
}

/// What to upload where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRequest {
    /// Final path of the blob.
    pub dest: BlobPath,
    /// Temporary path (default `<dest>.part`); must be in the same directory.
    pub temp: Option<BlobPath>,
    /// Lane of the connection pool.
    pub lane: Lane,
    /// Resume boundary: a resumed upload continues from a multiple of this.
    /// Use the ciphertext block stride. `0` or `1` = any byte.
    pub block_size: u64,
    /// Verification before the rename.
    pub verify: VerifyPolicy,
    /// Replace an existing final blob atomically (metadata) instead of
    /// treating it as already uploaded or conflicting (immutable blobs).
    pub replace: bool,
    /// SHA-256 of the whole source if the caller knows it; a mismatch means
    /// the source changed and fails the upload.
    pub expected_sha256: Option<Sha256Digest>,
    /// Bytes read from the source per step (bounded memory).
    pub window: usize,
}

impl UploadRequest {
    /// Defaults: bulk lane, byte-granular resume, automatic verification,
    /// no replace, 1 MiB window.
    #[must_use]
    pub fn new(dest: BlobPath) -> Self {
        Self {
            dest,
            temp: None,
            lane: Lane::Bulk,
            block_size: 1,
            verify: VerifyPolicy::default(),
            replace: false,
            expected_sha256: None,
            window: 1 << 20,
        }
    }

    /// The temporary path used for this request.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if `dest` is the root.
    pub fn temp_path(&self) -> StoreResult<BlobPath> {
        match &self.temp {
            Some(t) => Ok(t.clone()),
            None => self.dest.with_suffix(".part"),
        }
    }
}

/// Result of a successful upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadOutcome {
    /// Size of the blob.
    pub bytes_total: u64,
    /// Bytes sent in this run.
    pub bytes_sent: u64,
    /// Offset the run resumed from (0 = fresh).
    pub resumed_from: u64,
    /// SHA-256 of the blob.
    pub sha256: Sha256Digest,
    /// How it was verified.
    pub verified_by: VerifiedBy,
    /// The final blob already existed with this content; nothing was sent.
    pub already_present: bool,
    /// Wall time of the run.
    pub elapsed: Duration,
}

/// Uploads `source` to `req.dest`. See the module docs for the protocol.
///
/// # Errors
///
/// Store errors (classified for retry), [`StoreError::IntegrityMismatch`] if
/// verification fails (the temporary blob is deleted),
/// [`StoreError::AlreadyExists`] if an immutable blob with other content
/// exists, [`StoreError::Cancelled`].
#[allow(clippy::too_many_lines, reason = "the protocol reads best as one sequence")]
pub async fn upload(
    store: &dyn BlobStore,
    source: &dyn UploadSource,
    req: &UploadRequest,
    observer: &dyn EngineObserver,
    cancel: &CancelToken,
) -> StoreResult<UploadOutcome> {
    let started = Instant::now();
    cancel.check()?;
    let lane = req.lane;
    let total = source.len();
    let temp = req.temp_path()?;
    let parent =
        req.dest.parent().ok_or_else(|| StoreError::InvalidArgument("no parent".into()))?;
    if temp.parent().as_ref() != Some(&parent) {
        return Err(StoreError::InvalidArgument("temp must be next to the destination".into()));
    }
    let window = req.window.max(4096);
    observer.on_phase(Phase::Transferring);

    // 1. Already there?
    if !req.replace {
        match cancel.guard(store.stat(lane, &req.dest)).await {
            Ok(st) if st.is_dir => {
                return Err(StoreError::Conflict(format!("{} is a directory", req.dest)));
            }
            Ok(st) => {
                let digest = hash_source(source, 0, total, window, None, cancel).await?;
                check_expected(req, digest)?;
                if st.size != total {
                    return Err(StoreError::AlreadyExists);
                }
                observer.on_phase(Phase::Verifying);
                let by = match verify(store, source, &req.dest, total, digest, req, cancel).await {
                    Ok(by) => by,
                    Err(e) if e.class() == ErrorClass::Integrity => {
                        return Err(StoreError::AlreadyExists);
                    }
                    Err(e) => return Err(e),
                };
                let _ = store.delete(lane, &temp).await;
                observer.on_bytes(total, total);
                return Ok(UploadOutcome {
                    bytes_total: total,
                    bytes_sent: 0,
                    resumed_from: total,
                    sha256: digest,
                    verified_by: by,
                    already_present: true,
                    elapsed: started.elapsed(),
                });
            }
            Err(StoreError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    cancel.guard(store.create_dir_all(lane, &parent)).await?;

    // 2. Single writer, resume at a block boundary.
    let mut writer = cancel.guard(store.open_writer(lane, &temp, WriteMode::Resume)).await?;
    let existing = writer.initial_size();
    let block = req.block_size.max(1);
    let resumed_from = if existing > total { 0 } else { existing / block * block };
    if writer.position() != resumed_from {
        cancel.guard(writer.truncate(resumed_from)).await?;
    }

    // 3. Hash the resumed prefix locally, then stream the rest.
    let mut hasher = Sha256::new();
    if resumed_from > 0 {
        hash_source(source, 0, resumed_from, window, Some(&mut hasher), cancel).await?;
    }
    observer.on_bytes(resumed_from, total);
    let mut offset = resumed_from;
    while offset < total {
        cancel.check()?;
        #[allow(clippy::cast_possible_truncation, reason = "bounded by window, a usize")]
        let n = (total - offset).min(window as u64) as usize;
        let data = cancel.guard(source.read_at(offset, n)).await?;
        if data.len() != n {
            return Err(StoreError::InvalidArgument("source is shorter than its length".into()));
        }
        hasher.update(&data);
        cancel.guard(writer.write(data)).await?;
        offset += n as u64;
        observer.on_bytes(offset, total);
    }
    cancel.guard(writer.finish(true)).await?;
    let digest = Sha256Digest::from_hasher(hasher);
    check_expected(req, digest)?;

    // 4. The size must match: a short write never passes.
    observer.on_phase(Phase::Verifying);
    let remote_size = cancel.guard(store.stat(lane, &temp)).await?.size;
    if remote_size != total {
        let _ = store.delete(lane, &temp).await;
        return Err(StoreError::IntegrityMismatch(format!(
            "remote size {remote_size} after writing {total} bytes"
        )));
    }

    // 5. Verify, then 6. rename into place.
    let verified_by = match verify(store, source, &temp, total, digest, req, cancel).await {
        Ok(by) => by,
        Err(e) => {
            if e.class() == ErrorClass::Integrity {
                let _ = store.delete(lane, &temp).await;
            }
            return Err(e);
        }
    };
    let mode = if req.replace { RenameMode::Replace } else { RenameMode::NoReplace };
    match cancel.guard(store.rename(lane, &temp, &req.dest, mode)).await {
        Ok(()) => {}
        Err(StoreError::AlreadyExists) => {
            // Someone (an earlier attempt whose reply was lost) finished first.
            if cancel.guard(store.stat(lane, &req.dest)).await?.size != total {
                return Err(StoreError::AlreadyExists);
            }
            match verify(store, source, &req.dest, total, digest, req, cancel).await {
                Ok(_) => {}
                Err(e) if e.class() == ErrorClass::Integrity => {
                    return Err(StoreError::AlreadyExists);
                }
                Err(e) => return Err(e),
            }
            let _ = store.delete(lane, &temp).await;
        }
        Err(e) => return Err(e),
    }
    Ok(UploadOutcome {
        bytes_total: total,
        bytes_sent: total - resumed_from,
        resumed_from,
        sha256: digest,
        verified_by,
        already_present: false,
        elapsed: started.elapsed(),
    })
}

fn check_expected(req: &UploadRequest, digest: Sha256Digest) -> StoreResult<()> {
    match req.expected_sha256 {
        Some(expected) if expected != digest => Err(StoreError::InvalidArgument(
            "the source does not match its expected SHA-256 (changed while uploading?)".into(),
        )),
        _ => Ok(()),
    }
}

/// Hashes `source[from..to]` into `into` (or a fresh hasher whose digest is returned).
async fn hash_source(
    source: &dyn UploadSource,
    from: u64,
    to: u64,
    window: usize,
    into: Option<&mut Sha256>,
    cancel: &CancelToken,
) -> StoreResult<Sha256Digest> {
    let mut own = Sha256::new();
    let hasher = match into {
        Some(h) => h,
        None => &mut own,
    };
    let mut offset = from;
    while offset < to {
        cancel.check()?;
        #[allow(clippy::cast_possible_truncation, reason = "bounded by window, a usize")]
        let n = (to - offset).min(window as u64) as usize;
        let data = source.read_at(offset, n).await?;
        if data.len() != n {
            return Err(StoreError::InvalidArgument("source is shorter than its length".into()));
        }
        hasher.update(&data);
        offset += n as u64;
    }
    Ok(Sha256Digest::from_hasher(own))
}

async fn verify(
    store: &dyn BlobStore,
    source: &dyn UploadSource,
    path: &BlobPath,
    total: u64,
    digest: Sha256Digest,
    req: &UploadRequest,
    cancel: &CancelToken,
) -> StoreResult<VerifiedBy> {
    let lane = req.lane;
    match req.verify {
        VerifyPolicy::SizeOnly => Ok(VerifiedBy::SizeOnly),
        VerifyPolicy::RemoteHash => {
            compare_remote(cancel.guard(store.remote_sha256(lane, path)).await?, digest)
        }
        VerifyPolicy::Auto { samples } => match cancel.guard(store.remote_sha256(lane, path)).await
        {
            Ok(d) => compare_remote(d, digest),
            Err(StoreError::Unsupported(_)) => {
                sampled(store, source, path, total, samples, DEFAULT_SAMPLE_LEN, lane, cancel).await
            }
            Err(e) => Err(e),
        },
        VerifyPolicy::Sampled { samples, sample_len } => {
            sampled(store, source, path, total, samples, sample_len, lane, cancel).await
        }
        VerifyPolicy::FullReadBack => {
            let mut reader = cancel.guard(store.open_reader(lane, path)).await?;
            let mut hasher = Sha256::new();
            let mut got = 0u64;
            let result = {
                let mut chunks = reader.chunks(ByteRange::new(0, total));
                loop {
                    match cancel.run(futures::StreamExt::next(&mut chunks)).await {
                        None => break Err(StoreError::Cancelled),
                        Some(None) => break Ok(()),
                        Some(Some(Ok(c))) => {
                            got += c.len() as u64;
                            hasher.update(&c);
                        }
                        Some(Some(Err(e))) => break Err(e),
                    }
                }
            };
            reader.close().await;
            result?;
            if got != total || Sha256Digest::from_hasher(hasher) != digest {
                return Err(StoreError::IntegrityMismatch("read-back differs".into()));
            }
            Ok(VerifiedBy::FullReadBack)
        }
    }
}

fn compare_remote(remote: Sha256Digest, local: Sha256Digest) -> StoreResult<VerifiedBy> {
    if remote == local {
        Ok(VerifiedBy::RemoteHash)
    } else {
        Err(StoreError::IntegrityMismatch(format!("remote sha256 {remote}, local {local}")))
    }
}

/// Compares the first and last window and `samples` random windows of the
/// stored blob with the source.
#[allow(clippy::too_many_arguments, reason = "internal helper")]
async fn sampled(
    store: &dyn BlobStore,
    source: &dyn UploadSource,
    path: &BlobPath,
    total: u64,
    samples: u32,
    sample_len: u32,
    lane: Lane,
    cancel: &CancelToken,
) -> StoreResult<VerifiedBy> {
    let len = u64::from(sample_len.max(1)).min(total);
    let mut offsets = vec![0, total - len];
    for _ in 0..samples {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss,
            reason = "a random offset; precision does not matter"
        )]
        let off = (jitter_fraction() * (total - len + 1) as f64) as u64;
        offsets.push(off.min(total - len));
    }
    offsets.sort_unstable();
    offsets.dedup();
    let mut reader = cancel.guard(store.open_reader(lane, path)).await?;
    let mut result = Ok(());
    for &off in &offsets {
        let remote = match cancel.guard(reader.read_at(ByteRange::new(off, len))).await {
            Ok(r) => r,
            Err(e) => {
                result = Err(e);
                break;
            }
        };
        #[allow(clippy::cast_possible_truncation, reason = "len <= sample_len, a u32")]
        let local = source.read_at(off, len as usize).await?;
        if remote != local {
            result =
                Err(StoreError::IntegrityMismatch(format!("read-back differs at offset {off}")));
            break;
        }
    }
    reader.close().await;
    result?;
    #[allow(clippy::cast_possible_truncation, reason = "at most samples + 2 windows")]
    Ok(VerifiedBy::Sampled { windows: offsets.len() as u32 })
}
