// SPDX-License-Identifier: Apache-2.0
//! A small, separate diagnostics API for a test app on a real device: key-stretching cost, SFTP
//! throughput, core version. Not part of the drive API.

use std::sync::Arc;

use crate::cancel::CancelToken;
use crate::drive::{DriveError, StorageLocationRecord};
use crate::runtime;

/// Result of [`diagnostics_sftp_throughput`].
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct ThroughputRecord {
    /// Connect + first channel (ms).
    pub connect_ms: f64,
    /// Upload time (ms) incl. fsync, verification, rename.
    pub upload_ms: f64,
    /// Download time (ms).
    pub download_ms: f64,
    /// Bytes each way.
    pub bytes: u64,
    /// Upload MB/s.
    pub upload_mb_per_s: f64,
    /// Download MB/s.
    pub download_mb_per_s: f64,
    /// Verified by the server's own SHA-256.
    pub remote_hash: bool,
}

/// Runs Argon2id with the suite-1 parameters (256 MiB, t = 3) once; returns seconds.
///
/// # Errors
///
/// [`DriveError::Cancelled`], [`DriveError::Internal`] (e.g. out of memory).
#[uniffi::export]
pub async fn diagnostics_argon2(token: Arc<CancelToken>) -> Result<f64, DriveError> {
    runtime::spawn(async move {
        token
            .run(async {
                tcore_app::diagnostics::argon2_suite1()
                    .await
                    .map(|d| d.as_secs_f64())
                    .map_err(DriveError::from)
            })
            .await
            .unwrap_or(Err(DriveError::Cancelled))
    })
    .await
}

/// Opens an SFTP session to `location` with `private_key` (OpenSSH text) and the pinned
/// `host_key`, moves `mib` MiB up and down, deletes the file and reports the throughput.
///
/// # Errors
///
/// Storage errors, [`DriveError::Cancelled`].
#[uniffi::export]
pub async fn diagnostics_sftp_throughput(
    location: StorageLocationRecord,
    host_key: String,
    private_key: String,
    mib: u32,
    token: Arc<CancelToken>,
) -> Result<ThroughputRecord, DriveError> {
    runtime::spawn(async move {
        let loc: tcore_app::StorageLocation = location.into();
        token
            .run(async {
                let r = tcore_app::diagnostics::sftp_throughput(&loc, &host_key, &private_key, mib)
                    .await?;
                Ok(ThroughputRecord {
                    connect_ms: r.connect.as_secs_f64() * 1e3,
                    upload_ms: r.upload.as_secs_f64() * 1e3,
                    download_ms: r.download.as_secs_f64() * 1e3,
                    bytes: r.bytes,
                    upload_mb_per_s: r.upload_mb_per_s,
                    download_mb_per_s: r.download_mb_per_s,
                    remote_hash: r.remote_hash,
                })
            })
            .await
            .unwrap_or(Err(DriveError::Cancelled))
    })
    .await
}
