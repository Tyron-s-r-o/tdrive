// SPDX-License-Identifier: Apache-2.0
//! One conformance suite for every `BlobStore` provider: memory, local
//! directory and SFTP (against a throwaway local `sshd`; skipped with a
//! message if it cannot start). Every trait method and every error class the
//! provider can produce is exercised.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test arithmetic on small, known values"
)]

use std::sync::Arc;

use tcore_store::sftp::{HostKeyPolicy, SftpConfig, SftpStore};
use tcore_store::testing::{FaultyStore, LocalSshd, pattern, skip};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, Bytes, CancelToken, EntryKind, ErrorClass, Lane, LocalDirStore,
    MemoryConfig, MemoryStore, PutManyOptions, RenameMode, Sha256Digest, StoreError, WriteMode,
    delete_tree, list_all,
};

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

async fn write_blob(store: &dyn BlobStore, path: &BlobPath, data: &[u8], mode: WriteMode) {
    let mut w = store.open_writer(Lane::Bulk, path, mode).await.unwrap();
    for piece in data.chunks(10_000) {
        w.write(Bytes::copy_from_slice(piece)).await.unwrap();
    }
    assert_eq!(w.finish(true).await.unwrap(), data.len() as u64);
}

async fn read_blob(store: &dyn BlobStore, path: &BlobPath) -> Vec<u8> {
    let size = store.stat(Lane::Interactive, path).await.unwrap().size;
    store.read_range(Lane::Interactive, path, ByteRange::new(0, size)).await.unwrap().to_vec()
}

/// Exercises every method of the trait on an empty store.
#[allow(clippy::too_many_lines, reason = "one linear conformance script")]
async fn conformance(store: &dyn BlobStore) {
    let caps = store.capabilities();
    let lane = Lane::Interactive;

    // Directories and missing paths.
    assert_eq!(store.stat(lane, &p("nope")).await, Err(StoreError::NotFound));
    let missing_parent = store.open_writer(lane, &p("no/dir/x"), WriteMode::Truncate).await;
    assert_eq!(missing_parent.err(), Some(StoreError::NotFound));
    store.create_dir_all(lane, &p("d/e/f")).await.unwrap();
    store.create_dir_all(lane, &p("d/e/f")).await.unwrap();
    assert!(store.stat(lane, &p("d/e")).await.unwrap().is_dir);
    assert!(matches!(
        store.open_writer(lane, &BlobPath::root(), WriteMode::Truncate).await,
        Err(StoreError::InvalidArgument(_))
    ));

    // Write, stat, ranged reads.
    let data = pattern(1, 0, 300_000);
    let blob = p("d/blob");
    write_blob(store, &blob, &data, WriteMode::CreateNew).await;
    let st = store.stat(lane, &blob).await.unwrap();
    assert_eq!((st.size, st.is_dir), (300_000, false));
    assert!(read_blob(store, &blob).await == data, "content differs");
    let mid = store.read_range(lane, &blob, ByteRange::new(12_345, 70_000)).await.unwrap();
    assert!(mid[..] == data[12_345..82_345], "content differs");
    let tail = store.read_range(lane, &blob, ByteRange::new(299_990, 100)).await.unwrap();
    assert!(tail[..] == data[299_990..], "reads are short at end of blob");
    let past = store.read_range(lane, &blob, ByteRange::new(400_000, 10)).await.unwrap();
    assert!(past.is_empty());
    let mut reader = store.open_reader(lane, &blob).await.unwrap();
    assert_eq!(reader.size(), 300_000);
    assert!(reader.read_at(ByteRange::new(5, 5)).await.unwrap() == data[5..10], "content differs");
    reader.close().await;
    assert_eq!(store.open_reader(lane, &p("d/none")).await.err(), Some(StoreError::NotFound));

    // Exclusive create and one writer per blob.
    assert_eq!(
        store.open_writer(lane, &blob, WriteMode::CreateNew).await.err(),
        Some(StoreError::AlreadyExists)
    );
    let first = store.open_writer(lane, &p("d/w"), WriteMode::Truncate).await.unwrap();
    let second = store.open_writer(lane, &p("d/w"), WriteMode::Truncate).await;
    assert!(matches!(second, Err(StoreError::Conflict(_))), "{second:?}");
    assert_eq!(second.unwrap_err().class(), ErrorClass::Busy);
    drop(first);

    // Resume: keep, cut back to a block boundary, continue.
    let mut w = store.open_writer(lane, &blob, WriteMode::Resume).await.unwrap();
    assert_eq!((w.initial_size(), w.position()), (300_000, 300_000));
    w.truncate(262_144).await.unwrap();
    assert_eq!(w.position(), 262_144);
    w.write(Bytes::from(pattern(1, 262_144, 100_000))).await.unwrap();
    assert_eq!(w.finish(true).await.unwrap(), 362_144);
    assert!(read_blob(store, &blob).await == pattern(1, 0, 362_144), "content differs");
    write_blob(store, &blob, b"short", WriteMode::Truncate).await;
    assert_eq!(read_blob(store, &blob).await, b"short");

    // Remote hash.
    match store.remote_sha256(lane, &blob).await {
        Ok(d) => assert_eq!(d, Sha256Digest::of(b"short")),
        Err(StoreError::Unsupported(_)) => assert!(!store.capabilities().remote_sha256),
        Err(e) => panic!("remote_sha256: {e}"),
    }
    let missing_hash = store.remote_sha256(lane, &p("d/none")).await;
    assert!(
        matches!(missing_hash, Err(StoreError::NotFound | StoreError::Unsupported(_))),
        "{missing_hash:?}"
    );

    // Listing with paging.
    for i in 0..5 {
        write_blob(store, &p(&format!("d/e/f/n{i}")), &[i; 3], WriteMode::Truncate).await;
    }
    store.create_dir_all(lane, &p("d/e/f/sub")).await.unwrap();
    let page1 = store.list(lane, &p("d/e/f"), None, 4).await.unwrap();
    assert_eq!(page1.entries.len(), 4);
    let page2 = store.list(lane, &p("d/e/f"), page1.next.as_ref(), 4).await.unwrap();
    assert_eq!(page2.entries.len(), 2);
    assert!(page2.next.is_none());
    let names: Vec<_> =
        page1.entries.iter().chain(&page2.entries).map(|e| e.name.clone()).collect();
    assert_eq!(names, ["n0", "n1", "n2", "n3", "n4", "sub"]);
    assert_eq!(page2.entries[1].kind, EntryKind::Dir);
    assert_eq!(page1.entries[0].size, Some(3));
    // Files report their modification time (garbage collection's minimum age needs it).
    let modified = page1.entries[0].modified.expect("listing reports the modification time");
    let age = std::time::SystemTime::now().duration_since(modified).unwrap_or_default();
    assert!(age < std::time::Duration::from_secs(600), "{age:?}");
    assert_eq!(store.list(lane, &p("d/none"), None, 10).await.err(), Some(StoreError::NotFound));

    // Rename.
    write_blob(store, &p("d/a"), b"A", WriteMode::Truncate).await;
    write_blob(store, &p("d/b"), b"B", WriteMode::Truncate).await;
    assert_eq!(
        store.rename(lane, &p("d/a"), &p("d/b"), RenameMode::NoReplace).await,
        Err(StoreError::AlreadyExists)
    );
    store.rename(lane, &p("d/a"), &p("d/c"), RenameMode::NoReplace).await.unwrap();
    store.rename(lane, &p("d/c"), &p("d/b"), RenameMode::Replace).await.unwrap();
    assert_eq!(read_blob(store, &p("d/b")).await, b"A");
    assert_eq!(store.stat(lane, &p("d/c")).await, Err(StoreError::NotFound));
    assert_eq!(
        store.rename(lane, &p("d/zz"), &p("d/yy"), RenameMode::Replace).await,
        Err(StoreError::NotFound)
    );

    // Delete.
    store.delete(lane, &p("d/b")).await.unwrap();
    assert_eq!(store.delete(lane, &p("d/b")).await, Err(StoreError::NotFound));
    let many = store.delete_many(Lane::Bulk, &[p("d/e/f/n0"), p("d/missing"), p("d/e/f/n1")]).await;
    assert_eq!(many, vec![Ok(()), Err(StoreError::NotFound), Ok(())]);
    assert!(matches!(store.remove_dir(lane, &p("d/e/f")).await, Err(StoreError::Conflict(_))));
    store.remove_dir(lane, &p("d/e/f/sub")).await.unwrap();
    assert_eq!(store.remove_dir(lane, &p("d/e/f/sub")).await, Err(StoreError::NotFound));

    // Free space.
    match store.space(lane).await {
        Ok(s) => assert!(s.total >= s.free && s.total > 0, "{s:?}"),
        Err(StoreError::Unsupported(_)) => assert!(!caps.free_space),
        Err(e) => panic!("space: {e}"),
    }

    // Many small objects, atomic and not, with and without replace.
    store.create_dir_all(lane, &p("small")).await.unwrap();
    let items: Vec<_> = (0..40u64)
        .map(|i| (p(&format!("small/s{i:02}")), Bytes::from(pattern(i, 0, 4096))))
        .collect();
    let results = store.put_many(Lane::Bulk, items.clone(), PutManyOptions::default()).await;
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let plain = PutManyOptions { atomic: false, ..PutManyOptions::default() };
    assert!(store.put_many(Lane::Bulk, items[..5].to_vec(), plain).await.iter().all(Result::is_ok));
    let keep = PutManyOptions { no_replace: true, ..PutManyOptions::default() };
    let refused = store.put_many(Lane::Bulk, items[..2].to_vec(), keep).await;
    assert_eq!(refused, vec![Err(StoreError::AlreadyExists), Err(StoreError::AlreadyExists)]);
    let keep_plain =
        PutManyOptions { no_replace: true, atomic: false, ..PutManyOptions::default() };
    let refused = store.put_many(Lane::Bulk, items[..1].to_vec(), keep_plain).await;
    assert_eq!(refused, vec![Err(StoreError::AlreadyExists)]);
    let listed = list_all(store, lane, &p("small")).await.unwrap();
    assert_eq!(listed.len(), 40, "no .part files left behind");
    assert!(read_blob(store, &p("small/s07")).await == pattern(7, 0, 4096), "content differs");

    // Recursive delete.
    let (blobs, dirs) = delete_tree(store, Lane::Bulk, &p("d")).await.unwrap();
    assert!(blobs >= 5 && dirs == 3, "{blobs} {dirs}");
    assert_eq!(store.stat(lane, &p("d")).await, Err(StoreError::NotFound));
    delete_tree(store, Lane::Bulk, &p("small")).await.unwrap();
    assert!(delete_tree(store, Lane::Bulk, &BlobPath::root()).await.is_err());
    assert!(list_all(store, lane, &BlobPath::root()).await.unwrap().is_empty());
}

#[tokio::test]
async fn memory_store_conforms() {
    conformance(&MemoryStore::new()).await;
}

#[tokio::test]
async fn local_store_conforms() {
    let dir = scratch_dir("local");
    conformance(&LocalDirStore::new(&dir)).await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_store_conforms() {
    let sshd = match LocalSshd::start() {
        Ok(s) => s,
        Err(reason) => return skip("sftp_store_conforms", &reason),
    };
    let store = SftpStore::new(sshd.config("store"), sshd.key()).unwrap();
    let info = store.connect().await.unwrap();
    assert!(info.has("posix-rename@openssh.com"), "{info:?}");
    conformance(&store).await;
    let stats = store.pool_stats();
    assert!(stats.peak_connections <= 3, "{stats:?}");
    store.shutdown().await;
    assert_eq!(store.stat(Lane::Interactive, &p("x")).await, Err(StoreError::Cancelled));
}

#[tokio::test]
async fn memory_store_reports_a_full_store() {
    let store =
        MemoryStore::with_config(MemoryConfig { capacity: 1000, ..MemoryConfig::default() });
    let mut w = store.open_writer(Lane::Bulk, &p("x"), WriteMode::Truncate).await.unwrap();
    w.write(Bytes::from(vec![1; 600])).await.unwrap();
    let full = w.write(Bytes::from(vec![1; 600])).await;
    assert_eq!(full, Err(StoreError::QuotaExceeded));
    assert_eq!(full.unwrap_err().class(), ErrorClass::Fatal);
    assert_eq!(store.space(Lane::Bulk).await.unwrap().free, 400);
}

#[cfg(unix)]
#[tokio::test]
async fn local_store_reports_permission_denied() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir("perm");
    std::fs::create_dir(dir.join("ro")).unwrap();
    std::fs::set_permissions(dir.join("ro"), std::fs::Permissions::from_mode(0o500)).unwrap();
    let store = LocalDirStore::new(&dir);
    let denied = store.open_writer(Lane::Bulk, &p("ro/x"), WriteMode::Truncate).await;
    std::fs::set_permissions(dir.join("ro"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(denied.err(), Some(StoreError::PermissionDenied));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn injected_faults_surface_as_their_classes() {
    let faulty = FaultyStore::new(Arc::new(MemoryStore::new()));
    let lane = Lane::Bulk;
    faulty.faults().refuse.store(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(faulty.stat(lane, &p("x")).await.unwrap_err().class(), ErrorClass::Busy);
    faulty.faults().lose_connection.store(1, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(faulty.stat(lane, &p("x")).await.unwrap_err().class(), ErrorClass::Transient);
    assert_eq!(faulty.stat(lane, &p("x")).await, Err(StoreError::NotFound));

    write_blob(&faulty, &p("x"), b"hello", WriteMode::Truncate).await;
    faulty.faults().corrupt_hash.store(1, std::sync::atomic::Ordering::SeqCst);
    assert_ne!(faulty.remote_sha256(lane, &p("x")).await.unwrap(), Sha256Digest::of(b"hello"));
    assert_eq!(faulty.remote_sha256(lane, &p("x")).await.unwrap(), Sha256Digest::of(b"hello"));

    faulty.faults().cut_writes_after(3);
    let mut w = faulty.open_writer(lane, &p("y"), WriteMode::Truncate).await.unwrap();
    let cut = w.write(Bytes::from_static(b"abcdef")).await;
    assert_eq!(cut.unwrap_err().class(), ErrorClass::Transient);
    drop(w);
    assert_eq!(read_blob(&faulty, &p("y")).await, b"abc");

    faulty.faults().drop_tail_on_finish.store(2, std::sync::atomic::Ordering::SeqCst);
    let mut w = faulty.open_writer(lane, &p("z"), WriteMode::Truncate).await.unwrap();
    w.write(Bytes::from_static(b"abcdef")).await.unwrap();
    assert_eq!(w.finish(true).await.unwrap(), 6, "a short write lies about its length");
    assert_eq!(faulty.stat(lane, &p("z")).await.unwrap().size, 4);

    faulty.faults().cut_reads_after(2);
    let r = faulty.read_range(lane, &p("x"), ByteRange::new(0, 5)).await;
    assert_eq!(r.unwrap_err().class(), ErrorClass::Transient);

    let token = CancelToken::new();
    token.cancel();
    let cancelled = token.guard(faulty.stat(lane, &p("x"))).await;
    assert_eq!(cancelled.unwrap_err().class(), ErrorClass::Cancelled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_auth_and_host_key_errors() {
    let sshd = match LocalSshd::start() {
        Ok(s) => s,
        Err(reason) => return skip("sftp_auth_and_host_key_errors", &reason),
    };
    // Trust on first use records the key; the caller pins it.
    let mut cfg = sshd.config("");
    cfg.host_key = HostKeyPolicy::TrustOnFirstUse;
    let tofu = SftpStore::new(cfg, sshd.key()).unwrap();
    tofu.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    assert_eq!(tofu.observed_host_key().as_deref(), Some(sshd.host_fingerprint()));

    // A pinned key that does not match is refused, never retried.
    let mut cfg = sshd.config("");
    cfg.host_key = HostKeyPolicy::Pinned(vec!["SHA256:not-the-key".into()]);
    let wrong = SftpStore::new(cfg, sshd.key()).unwrap();
    let e = wrong.stat(Lane::Interactive, &BlobPath::root()).await.unwrap_err();
    assert!(
        matches!(&e, StoreError::HostKeyMismatch { actual, .. } if actual == sshd.host_fingerprint()),
        "{e:?}"
    );
    assert_eq!(e.class(), ErrorClass::Fatal);

    // A key the server does not know fails authentication.
    let other = LocalSshd::start().map(|o| o.key());
    if let Ok(other_key) = other {
        let stranger = SftpStore::new(sshd.config(""), other_key).unwrap();
        let e = stranger.stat(Lane::Interactive, &BlobPath::root()).await.unwrap_err();
        assert_eq!(e, StoreError::AuthFailed);
    }

    // No remote hashing: reported once as unsupported, then remembered.
    let mut cfg = sshd.config("nohash");
    cfg.hash_command = "tdrive-no-such-command".into();
    let store = SftpStore::new(cfg, sshd.key()).unwrap();
    store.connect().await.unwrap();
    write_blob(&store, &p("x"), b"abc", WriteMode::Truncate).await;
    assert!(store.capabilities().remote_sha256);
    assert!(matches!(
        store.remote_sha256(Lane::Bulk, &p("x")).await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(!store.capabilities().remote_sha256);
    store.shutdown().await;

    // A non-default SSH config proves the setting reaches the server: invalid root.
    let bad = SftpConfig { root: "../escape".into(), ..sshd.config("") };
    assert!(matches!(SftpStore::new(bad, sshd.key()), Err(StoreError::InvalidArgument(_))));
}

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tcore-store-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
