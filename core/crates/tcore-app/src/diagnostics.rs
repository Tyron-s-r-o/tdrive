// SPDX-License-Identifier: Apache-2.0
//! Diagnostics a test app can run on a real device, separate from the drive API: the
//! key-stretching cost and the SFTP throughput to configured storage.

use std::time::{Duration, Instant};

use bytes::Bytes;
use tcore_crypto::OsRandom;
use tcore_crypto::rng::random_array;
use tcore_store::sftp::{HostKeyPolicy, PoolConfig, SftpKey, SftpStore};
use tcore_store::{BlobPath, BlobStore, CancelToken, Lane};
use tcore_transfer::{
    BytesSource, DownloadRequest, DownloadSink, NoObserver, UploadRequest, VerifyPolicy, download,
    upload,
};

use crate::error::{AppError, AppResult};
use crate::storage::{StorageLocation, sftp_config};

/// Runs Argon2id with the suite-1 parameters (256 MiB, t = 3) once and returns how long it
/// took. Allocates 256 MiB; runs on a blocking thread.
///
/// # Errors
///
/// [`AppError::Internal`] if the computation fails (e.g. memory).
pub async fn argon2_suite1() -> AppResult<Duration> {
    tokio::task::spawn_blocking(|| tcore_api::KsfPolicy::default().benchmark())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
        .map_err(AppError::from)
}

/// Result of [`sftp_throughput`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThroughputReport {
    /// Connect + first SFTP channel.
    pub connect: Duration,
    /// Upload time (write, fsync, verify, rename).
    pub upload: Duration,
    /// Download time.
    pub download: Duration,
    /// Bytes each way.
    pub bytes: u64,
    /// Upload rate, MB/s (10^6 bytes).
    pub upload_mb_per_s: f64,
    /// Download rate, MB/s.
    pub download_mb_per_s: f64,
    /// The upload was verified by the server's own SHA-256.
    pub remote_hash: bool,
}

#[derive(Debug, Default)]
struct CountingSink {
    len: u64,
}

#[async_trait::async_trait]
impl DownloadSink for CountingSink {
    fn persisted_len(&self) -> u64 {
        0
    }
    async fn write_at(&mut self, offset: u64, data: Bytes) -> tcore_store::StoreResult<()> {
        self.len = offset + data.len() as u64;
        Ok(())
    }
    async fn finish(&mut self) -> tcore_store::StoreResult<()> {
        Ok(())
    }
}

/// Opens one SFTP session (one interactive and one bulk connection) to `location` with
/// `private_key` (OpenSSH text) and the pinned `host_key`, uploads `mib` MiB of random data to a
/// temporary file in the location's root, downloads it, deletes it and reports the throughput.
///
/// # Errors
///
/// Storage errors.
pub async fn sftp_throughput(
    location: &StorageLocation,
    host_key: &str,
    private_key: &str,
    mib: u32,
) -> AppResult<ThroughputReport> {
    let key = SftpKey::from_openssh(private_key, None)?;
    let mut cfg = sftp_config(location);
    cfg.host_key = HostKeyPolicy::Pinned(vec![host_key.to_owned()]);
    cfg.pool =
        PoolConfig { interactive_connections: 1, bulk_connections: 1, ..PoolConfig::default() };
    let store = SftpStore::new(cfg, key)?;
    let started = Instant::now();
    let result = async {
        store.connect().await?;
        let connect = started.elapsed();
        let bytes = u64::from(mib.clamp(1, 1024)) << 20;
        let mut data = vec![0u8; usize::try_from(bytes).unwrap_or(0)];
        // Random so nothing compresses; a cheap generator is enough.
        let seed: [u8; 32] =
            random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))?;
        let mut x = u64::from_le_bytes(seed[..8].try_into().unwrap_or([1; 8])) | 1;
        for chunk in data.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let b = x.to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        let name: [u8; 16] =
            random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))?;
        let path = BlobPath::new(format!("tdrive-diag-{}", tcore_meta::sealed::id_hex(&name)))?;
        let mut req = UploadRequest::new(path.clone());
        req.verify = VerifyPolicy::Auto { samples: 4 };
        let cancel = CancelToken::new();
        let t = Instant::now();
        let outcome =
            upload(&store, &BytesSource(Bytes::from(data)), &req, &NoObserver, &cancel).await;
        let upload_time = t.elapsed();
        let outcome = match outcome {
            Ok(o) => o,
            Err(e) => {
                let _ = store.delete(Lane::Bulk, &path).await;
                return Err(e.into());
            }
        };
        let t = Instant::now();
        let mut sink = CountingSink::default();
        let dl = download(
            &store,
            &DownloadRequest::new(path.clone()),
            &mut sink,
            None,
            &NoObserver,
            &cancel,
        )
        .await;
        let download_time = t.elapsed();
        let _ = store.delete(Lane::Bulk, &path).await;
        dl?;
        #[allow(clippy::cast_precision_loss, reason = "a rate for display")]
        let mb = bytes as f64 / 1e6;
        Ok(ThroughputReport {
            connect,
            upload: upload_time,
            download: download_time,
            bytes,
            upload_mb_per_s: mb / upload_time.as_secs_f64().max(1e-9),
            download_mb_per_s: mb / download_time.as_secs_f64().max(1e-9),
            remote_hash: outcome.verified_by == tcore_transfer::VerifiedBy::RemoteHash,
        })
    }
    .await;
    store.shutdown().await;
    result
}
