// SPDX-License-Identifier: Apache-2.0
//! Profile configuration and the per-profile on-disk layout.
//!
//! # On-disk layout (the directory the app passes in, one per profile)
//!
//! ```text
//! <profile>/
//!   profile.sqlite3 (+ -wal, -shm)  local database (tcore-meta schema): remote tree, local view,
//!                                   verification state, outbox, uploads, leases, conflict copies,
//!                                   transfer queue (table transfer_job)
//!   floors.bin                      highest server head / versions seen (rollback detection
//!                                   across launches; not secret)
//!   staging/uploads/<id>            copies of large files being imported, deleted once their
//!                                   upload is confirmed (the source may vanish meanwhile)
//!   staging/exports/<id>/           progress of exports (per segment), until finished
//!   thumbs/<blob hex>               bounded cache of encrypted thumbnails (ciphertext only)
//!   shares/pending                  share links being created (`<id hex> <unix s>` lines; ids are
//!                                   not secret), until registered or their folder is deleted
//!   shares/maintenance              time of the last cleanup of ended links' folders
//!   staging/shares/                 a shared item being saved to the library (plaintext, deleted
//!                                   once imported)
//! ```
//!
//! No key, token, password or storage credential is ever written here: those live in the
//! app's [`SecretStore`](crate::SecretStore). The database keeps file and folder names in
//! plaintext (listing, sorting and search need them); the app protects the directory with the
//! operating system (iOS Data Protection class "complete until first user authentication",
//! macOS app container and `FileVault`). Exported files and the export's `<dest>.tdpart` are
//! wherever the user chose.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tcore_api::{InstallSecret, Platform};
use tcore_format::content::ContentParams;
use tcore_sync::EngineConfig;

/// What a profile may do with the account (META-MODEL §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProfileRole {
    /// An ordinary device: reads and changes the library.
    #[default]
    Full,
    /// A read-only device (the Apple TV): reads and verifies the account like any other but
    /// never writes to the storage, never seals an operation and never changes the account.
    /// Every changing call returns [`AppError::ReadOnlyProfile`](crate::AppError::ReadOnlyProfile).
    /// A client policy, not a cryptographic limit: the device holds the same keys as any other.
    /// Fixed per profile directory (stored in its database).
    Viewer,
}

/// What a profile needs besides its directory and secret store.
#[derive(Debug, Clone)]
pub struct ProfileConfig {
    /// Server base URL (`https://…`; `http://` only for loopback development servers).
    pub server_url: String,
    /// Platform reported to the server.
    pub platform: Platform,
    /// App version `MAJOR.MINOR.PATCH`.
    pub app_version: String,
    /// The app install's secret, sent at sign-up, sign-in and recovery so the server replaces
    /// this install's earlier device instead of adding one (`None`: it adds one).
    pub install_secret: Option<InstallSecret>,
    /// Engine tuning (tests shrink block and segment sizes and intervals).
    pub engine: EngineConfig,
    /// How often the engine re-plans without input.
    pub tick: Duration,
    /// How often a full storage is looked at again (and, five times as long, how often a managed
    /// account with uploads waiting asks whether it is full).
    pub storage_check: Duration,
    /// Thumbnail cache size on disk (ciphertext).
    pub thumbnail_cache_bytes: u64,
    /// Decrypted blocks a file reader keeps (each up to one block, 1 MiB).
    pub reader_cache_blocks: usize,
    /// SFTP connections per lane: interactive, bulk (1 + 2).
    pub connections: (usize, usize),
    /// Interactive storage calls give up after this long when the server refuses connections
    /// (recommended default ~10 s).
    pub interactive_timeout: Duration,
    /// Keep the WebSocket to the server open for live changes (default `true`). Without it the
    /// profile fetches on [`sync_now`](crate::Profile::sync_now) and on the engine's poll
    /// interval only (a memory-tight app extension).
    pub websocket: bool,
    /// SQLite page cache per long-lived database connection, KiB (`None`: the default, 2 MiB).
    pub sqlite_cache_kib: Option<u32>,
    /// The profile's role (default [`ProfileRole::Full`]). A viewer's restrictions are applied
    /// on top of [`engine`](Self::engine) when synchronisation starts.
    pub role: ProfileRole,
    /// Cheap OPAQUE parameters (tests only; accounts created with them only work with them).
    #[cfg(feature = "test-util")]
    pub insecure_ksf_for_tests: bool,
}

impl ProfileConfig {
    /// Production defaults for `server_url`.
    #[must_use]
    pub fn new(
        server_url: impl Into<String>,
        platform: Platform,
        app_version: impl Into<String>,
    ) -> Self {
        Self {
            server_url: server_url.into(),
            platform,
            app_version: app_version.into(),
            install_secret: None,
            engine: EngineConfig::default(),
            tick: Duration::from_secs(1),
            storage_check: Duration::from_mins(1),
            thumbnail_cache_bytes: 64 << 20,
            reader_cache_blocks: 8,
            connections: (1, 2),
            interactive_timeout: Duration::from_secs(10),
            websocket: true,
            sqlite_cache_kib: None,
            role: ProfileRole::Full,
            #[cfg(feature = "test-util")]
            insecure_ksf_for_tests: false,
        }
    }

    /// The engine configuration synchronisation runs with: [`engine`](Self::engine), with a
    /// viewer's restrictions on top (no checkpoint, snapshot, trash purge, garbage collection,
    /// sealing or upload; reading intervals unchanged).
    #[must_use]
    pub fn effective_engine(&self) -> EngineConfig {
        let mut e = self.engine.clone();
        if self.role == ProfileRole::Viewer {
            e.write_checkpoints = false;
            e.write_snapshots = false;
            e.purge_trash = false;
            e.seal_ops = false;
            e.gc_interval_ms = 0;
            e.max_uploads = 0;
        }
        e
    }

    /// Small blocks and segments and short intervals, for tests (1 KiB blocks, 4 KiB segments,
    /// 2 KiB pack threshold).
    #[must_use]
    pub fn reduced_sizes_for_tests(mut self) -> Self {
        self.engine = EngineConfig {
            page_limit: 100,
            batch_limit: 50,
            poll_interval_ms: 30_000,
            checkpoint_interval_ms: 200,
            checkpoint_read_interval_ms: 2_000,
            snapshot_every_ops: 10,
            gc_interval_ms: 2_000,
            gc_quiet_ms: 0,
            gc_min_age_ms: 0,
            min_backoff_ms: 50,
            max_backoff_ms: 1_000,
            content_params: ContentParams::new(1024, 4).unwrap_or(ContentParams::V1),
            pack_threshold: 2048,
            max_pack_size: 64 * 1024,
            ..EngineConfig::default()
        };
        self.tick = Duration::from_millis(25);
        self.storage_check = Duration::from_millis(300);
        self
    }
}

/// Paths inside a profile directory.
#[derive(Debug, Clone)]
pub(crate) struct Layout {
    pub root: PathBuf,
}

impl Layout {
    pub fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf() }
    }
    pub fn database(&self) -> PathBuf {
        self.root.join("profile.sqlite3")
    }
    pub fn floors(&self) -> PathBuf {
        self.root.join("floors.bin")
    }
    pub fn uploads(&self) -> PathBuf {
        self.root.join("staging").join("uploads")
    }
    pub fn exports(&self) -> PathBuf {
        self.root.join("staging").join("exports")
    }
    pub fn thumbs(&self) -> PathBuf {
        self.root.join("thumbs")
    }

    /// Creates the directories.
    pub fn create(&self) -> std::io::Result<()> {
        for d in [self.root.clone(), self.uploads(), self.exports(), self.thumbs()] {
            std::fs::create_dir_all(d)?;
        }
        Ok(())
    }

    /// The lock file held while the profile is open (never wiped: a deleted lock file would let
    /// a second opener lock a new one).
    pub fn lock_file(&self) -> PathBuf {
        self.root.join("profile.lock")
    }

    /// Removes everything local (sign-out): database, staging, caches, floors.
    pub fn wipe(&self) {
        for f in ["profile.sqlite3", "profile.sqlite3-wal", "profile.sqlite3-shm", "floors.bin"] {
            let _ = std::fs::remove_file(self.root.join(f));
        }
        let _ = std::fs::remove_dir_all(self.root.join("staging"));
        let _ = std::fs::remove_dir_all(self.thumbs());
        // Share-link state (pending ids, last cleanup).
        let _ = std::fs::remove_dir_all(self.root.join("shares"));
        // The server's keys that were still to be removed from the storage.
        let _ = std::fs::remove_file(self.root.join("stale-server-keys"));
    }
}
