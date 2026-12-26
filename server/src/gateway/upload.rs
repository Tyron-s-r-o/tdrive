// SPDX-License-Identifier: AGPL-3.0-or-later
//! One upload resource in memory, and the two sinks a body can flow into.
//!
//! - [`SealedSink`] ("Automatic", `seal_on_receipt`): `tcore-format`'s [`SealedUpload`] seals
//!   a fresh file key to the account's X25519 public key at creation and encrypts the body block
//!   by block as it arrives into ordinary content segments. The temp directory receives only
//!   ciphertext: the 114-byte envelope (`env`) and the segment blobs (`s0`, `s1`, …). Plaintext
//!   exists only in the network read buffer and in the encryptor's tail block (at most one block,
//!   zeroised), and the file key only in RAM — so an incomplete sealed upload cannot survive a
//!   restart (provisional). Memory per upload: one block plus one
//!   read (about 1.1 MiB with 1 MiB blocks).
//! - [`CipherSink`] ("Encrypted on device", `ciphertext`): the body is already a tDrive object;
//!   it is written as is, `fsync`ed every 8 MiB, and only `fsync`ed bytes are reported as the
//!   offset, so it resumes across restarts. The first bytes must be a tDrive object header, so
//!   a client bug can never put plaintext on this path unnoticed.

use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tcore_crypto::IdentityPublicKey;
use tcore_crypto::rng::OsRandom;
use tcore_format::content::{CiphertextChunk, ContentParams};
use tcore_format::upload::SealedUpload;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;

/// `fsync` at least this often while receiving ciphertext.
pub const SYNC_EVERY: u64 = 8 * 1024 * 1024;

/// Upload mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// "Automatic": plaintext in, sealed on receipt.
    Sealed,
    /// "Encrypted on device": ciphertext in, forwarded untouched.
    Ciphertext,
}

impl Mode {
    /// The database value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "seal_on_receipt",
            Self::Ciphertext => "ciphertext",
        }
    }

    /// From the database value.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "seal_on_receipt" => Some(Self::Sealed),
            "ciphertext" => Some(Self::Ciphertext),
            _ => None,
        }
    }
}

/// One blob of a finished upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// Order (0 = envelope or the single ciphertext blob).
    pub ord: u32,
    /// Name suffix in the inbox (`.env`, `.s0`, …, `.blob`); the local temp file is the
    /// suffix without its dot.
    pub suffix: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256 of the bytes.
    pub sha256: [u8; 32],
}

impl BlobInfo {
    /// The temp file name.
    #[must_use]
    pub fn local_name(&self) -> &str {
        self.suffix.trim_start_matches('.')
    }
}

/// The digest the result headers carry: for a single-blob
/// ciphertext upload the blob's SHA-256; for a sealed upload SHA-256 over the concatenated
/// per-blob SHA-256 values in order (`.env`, `.s0`, `.s1`, …).
#[must_use]
pub fn result_digest(mode: Mode, blobs: &[BlobInfo]) -> [u8; 32] {
    if let (Mode::Ciphertext, [one]) = (mode, blobs) {
        return one.sha256;
    }
    let mut h = Sha256::new();
    for b in blobs {
        h.update(b.sha256);
    }
    h.finalize().into()
}

/// Why writing to a sink failed.
#[derive(Debug)]
pub enum SinkError {
    /// The temp disk failed (`507`).
    Io(io::Error),
    /// Encryption failed (key or internal error).
    Crypto,
    /// Ciphertext mode: the body is not a tDrive object (`415`).
    NotTdrive,
}

impl From<io::Error> for SinkError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

struct SegmentFile {
    index: u32,
    file: tokio::fs::File,
    hasher: Sha256,
    written: u64,
}

/// Writes ciphertext chunks into segment files, hashing each.
struct SegmentWriter {
    dir: PathBuf,
    current: Option<SegmentFile>,
    blobs: Vec<BlobInfo>,
    disk_bytes: u64,
}

impl SegmentWriter {
    async fn write_chunk(&mut self, chunk: CiphertextChunk) -> Result<(), SinkError> {
        if self.current.as_ref().is_none_or(|c| c.index != chunk.segment) {
            if self.current.is_some() {
                return Err(SinkError::Crypto);
            }
            let path = self.dir.join(format!("s{}", chunk.segment));
            self.current = Some(SegmentFile {
                index: chunk.segment,
                file: create_file(&path).await?,
                hasher: Sha256::new(),
                written: 0,
            });
        }
        let Some(seg) = self.current.as_mut() else { return Err(SinkError::Crypto) };
        if seg.written != chunk.offset {
            return Err(SinkError::Crypto);
        }
        seg.file.write_all(&chunk.bytes).await?;
        seg.hasher.update(&chunk.bytes);
        seg.written += chunk.bytes.len() as u64;
        self.disk_bytes += chunk.bytes.len() as u64;
        if chunk.segment_complete {
            let Some(mut seg) = self.current.take() else { return Err(SinkError::Crypto) };
            seg.file.flush().await?;
            seg.file.sync_data().await?;
            self.blobs.push(BlobInfo {
                ord: seg.index + 1,
                suffix: format!(".s{}", seg.index),
                size: seg.written,
                sha256: seg.hasher.finalize().into(),
            });
        }
        Ok(())
    }
}

/// The sealing sink.
pub struct SealedSink {
    upload: SealedUpload,
    rng: OsRandom,
    out: SegmentWriter,
}

impl std::fmt::Debug for SealedSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSink")
            .field("accepted", &self.upload.plaintext_accepted())
            .finish_non_exhaustive()
    }
}

async fn create_file(path: &Path) -> io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

impl SealedSink {
    /// Starts a sealed upload into `dir` (created): draws the file id and key, seals the key to
    /// `account_key` and writes the envelope.
    ///
    /// # Errors
    ///
    /// A weak account key ([`SinkError::Crypto`]) or temp-disk errors.
    pub async fn create(
        dir: &Path,
        account_key: &IdentityPublicKey,
        params: ContentParams,
    ) -> Result<Self, SinkError> {
        let mut rng = OsRandom;
        let upload =
            SealedUpload::start(account_key, params, &mut rng).map_err(|_| SinkError::Crypto)?;
        let envelope = upload.envelope().to_vec();
        let mut file = create_file(&dir.join("env")).await?;
        file.write_all(&envelope).await?;
        file.sync_data().await?;
        let blobs = vec![BlobInfo {
            ord: 0,
            suffix: ".env".to_owned(),
            size: envelope.len() as u64,
            sha256: Sha256::digest(&envelope).into(),
        }];
        let out = SegmentWriter {
            dir: dir.to_path_buf(),
            current: None,
            blobs,
            disk_bytes: envelope.len() as u64,
        };
        Ok(Self { upload, rng, out })
    }

    /// Plaintext bytes accepted (the `Upload-Offset`).
    #[must_use]
    pub fn accepted(&self) -> u64 {
        self.upload.plaintext_accepted()
    }

    /// Ciphertext bytes on disk.
    #[must_use]
    pub const fn disk_bytes(&self) -> u64 {
        self.out.disk_bytes
    }

    /// Encrypts and writes received plaintext.
    ///
    /// # Errors
    ///
    /// Temp-disk or encryption failures (the upload cannot continue).
    pub async fn append(&mut self, plaintext: &[u8]) -> Result<(), SinkError> {
        let chunks = self.upload.update(plaintext, &mut self.rng).map_err(|_| SinkError::Crypto)?;
        for chunk in chunks {
            self.out.write_chunk(chunk).await?;
        }
        Ok(())
    }

    /// Flushes the open segment file (the plaintext tail stays in RAM by design).
    ///
    /// # Errors
    ///
    /// Temp-disk failures.
    pub async fn sync(&mut self) -> io::Result<()> {
        if let Some(seg) = self.out.current.as_mut() {
            seg.file.flush().await?;
        }
        Ok(())
    }

    /// Encrypts the last block and closes the last segment; the file key is dropped (zeroised).
    ///
    /// # Errors
    ///
    /// Temp-disk or encryption failures.
    pub async fn finish(self) -> Result<Vec<BlobInfo>, SinkError> {
        let Self { upload, mut rng, mut out } = self;
        let chunks = upload.finish(&mut rng).map_err(|_| SinkError::Crypto)?;
        for chunk in chunks {
            out.write_chunk(chunk).await?;
        }
        if out.current.is_some() {
            return Err(SinkError::Crypto);
        }
        Ok(out.blobs)
    }
}

/// The ciphertext sink.
#[derive(Debug)]
pub struct CipherSink {
    file: tokio::fs::File,
    hasher: Sha256,
    written: u64,
    durable: u64,
    since_sync: u64,
    head: Vec<u8>,
}

/// Bytes of the object header checked in ciphertext mode: magic `TDRV`, major version 1.
const HEADER_CHECK: usize = 5;

fn header_ok(head: &[u8]) -> bool {
    head.len() >= HEADER_CHECK && &head[..4] == b"TDRV" && head[4] == 1
}

impl CipherSink {
    /// A new blob file in `dir`.
    ///
    /// # Errors
    ///
    /// Temp-disk failures.
    pub async fn create(dir: &Path) -> io::Result<Self> {
        let file = create_file(&dir.join("blob")).await?;
        Ok(Self {
            file,
            hasher: Sha256::new(),
            written: 0,
            durable: 0,
            since_sync: 0,
            head: Vec::new(),
        })
    }

    /// Reopens a blob after a restart: truncates to the durable offset and re-hashes the prefix.
    ///
    /// # Errors
    ///
    /// Temp-disk failures (also when the file is shorter than `durable`).
    pub async fn reopen(dir: &Path, durable: u64) -> io::Result<Self> {
        let path = dir.join("blob");
        let mut file = tokio::fs::OpenOptions::new().read(true).write(true).open(&path).await?;
        if file.metadata().await?.len() < durable {
            return Err(io::Error::other("temp file shorter than its durable offset"));
        }
        file.set_len(durable).await?;
        file.seek(io::SeekFrom::Start(0)).await?;
        let mut hasher = Sha256::new();
        let mut head = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut seen = 0u64;
        while seen < durable {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if head.len() < HEADER_CHECK {
                head.extend_from_slice(&buf[..n.min(HEADER_CHECK - head.len())]);
            }
            hasher.update(&buf[..n]);
            seen += n as u64;
        }
        file.seek(io::SeekFrom::End(0)).await?;
        Ok(Self { file, hasher, written: durable, durable, since_sync: 0, head })
    }

    /// Durable (`fsync`ed) bytes: the `Upload-Offset`.
    #[must_use]
    pub const fn durable(&self) -> u64 {
        self.durable
    }

    /// Bytes written (synced or not).
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// Writes received ciphertext; `Ok(true)` when the durable offset advanced (persist it).
    ///
    /// # Errors
    ///
    /// [`SinkError::NotTdrive`] if the first bytes are not a tDrive object header; temp-disk
    /// failures.
    pub async fn append(&mut self, data: &[u8]) -> Result<bool, SinkError> {
        if self.head.len() < HEADER_CHECK {
            self.head.extend_from_slice(&data[..data.len().min(HEADER_CHECK - self.head.len())]);
            if self.head.len() >= HEADER_CHECK && !header_ok(&self.head) {
                return Err(SinkError::NotTdrive);
            }
        }
        self.file.write_all(data).await?;
        self.hasher.update(data);
        self.written += data.len() as u64;
        self.since_sync += data.len() as u64;
        if self.since_sync >= SYNC_EVERY {
            self.sync().await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// `fsync`s and advances the durable offset.
    ///
    /// # Errors
    ///
    /// Temp-disk failures.
    pub async fn sync(&mut self) -> io::Result<()> {
        self.file.flush().await?;
        self.file.sync_data().await?;
        self.durable = self.written;
        self.since_sync = 0;
        Ok(())
    }

    /// Finishes the blob.
    ///
    /// # Errors
    ///
    /// [`SinkError::NotTdrive`] for a blob too short to be a tDrive object; temp-disk failures.
    pub async fn finish(mut self) -> Result<Vec<BlobInfo>, SinkError> {
        if !header_ok(&self.head) {
            return Err(SinkError::NotTdrive);
        }
        self.sync().await?;
        Ok(vec![BlobInfo {
            ord: 0,
            suffix: ".blob".to_owned(),
            size: self.written,
            sha256: self.hasher.finalize().into(),
        }])
    }
}

/// Either sink.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // one per receiving upload; the sealing state is boxed
pub enum Sink {
    /// Sealing.
    Sealed(Box<SealedSink>),
    /// Pass-through.
    Cipher(CipherSink),
}

impl Sink {
    /// Bytes on the temp disk.
    #[must_use]
    pub fn disk_bytes(&self) -> u64 {
        match self {
            Self::Sealed(s) => s.disk_bytes(),
            Self::Cipher(c) => c.written(),
        }
    }
}

/// A finished upload.
#[derive(Debug, Clone)]
pub struct Completed {
    /// The blobs, in order.
    pub blobs: Vec<BlobInfo>,
    /// Body bytes received.
    pub received: u64,
}

/// Mutable state of one upload, behind the entry's lock.
#[derive(Debug)]
pub struct Inner {
    /// The offset to report.
    pub offset: u64,
    /// Known total body length.
    pub length: Option<u64>,
    /// Set when the resource was deactivated (cancelled, expired, failed).
    pub dead: Option<&'static str>,
    /// The sink while receiving.
    pub sink: Option<Sink>,
    /// The result once complete.
    pub completed: Option<Completed>,
    /// Temp bytes charged to the ledger for this upload.
    pub charged: u64,
    /// PATCH requests seen.
    pub appends: u32,
}

/// One upload resource while it is receiving.
#[derive(Debug)]
pub struct Entry {
    /// Upload id.
    pub id: [u8; 16],
    /// Owner.
    pub account: [u8; 16],
    /// Uploading device.
    pub device: [u8; 16],
    /// Mode.
    pub mode: Mode,
    /// Random name prefix in the inbox.
    pub target: String,
    /// Temp directory.
    pub dir: PathBuf,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// Largest total size: the creating token's `max_bytes`, capped by the configuration
    /// (enforced on every append).
    pub max_bytes: u64,
    /// Bumped by every request on the resource; an older transfer that sees a newer value stops
    /// (draft §10: a new request terminates the previous one).
    pub generation: watch::Sender<u64>,
    /// State.
    pub inner: tokio::sync::Mutex<Inner>,
}

impl Entry {
    /// Claims the resource for a new request; returns the claim's generation.
    pub fn bump(&self) -> u64 {
        let mut mine = 0;
        self.generation.send_modify(|g| {
            *g += 1;
            mine = *g;
        });
        mine
    }
}
