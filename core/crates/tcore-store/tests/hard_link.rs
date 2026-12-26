// SPDX-License-Identifier: Apache-2.0
//! `BlobStore::hard_link` on every provider (share links, `docs/format/shares.md` §5.1): a second
//! name of the same bytes in another directory, never replacing a target, surviving the deletion
//! of the original; and the fault switch that makes it unsupported.

use std::sync::Arc;

use tcore_store::sftp::SftpStore;
use tcore_store::testing::{FaultyStore, LocalSshd, pattern, skip};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, Bytes, Lane, LocalDirStore, MemoryStore, StoreError, WriteMode,
};

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

async fn write(store: &dyn BlobStore, path: &BlobPath, data: &[u8]) {
    let mut w = store.open_writer(Lane::Bulk, path, WriteMode::CreateNew).await.unwrap();
    w.write(Bytes::copy_from_slice(data)).await.unwrap();
    w.finish(true).await.unwrap();
}

async fn read(store: &dyn BlobStore, path: &BlobPath) -> Vec<u8> {
    let size = store.stat(Lane::Interactive, path).await.unwrap().size;
    store.read_range(Lane::Interactive, path, ByteRange::new(0, size)).await.unwrap().to_vec()
}

async fn hard_links(store: &dyn BlobStore) {
    assert!(store.capabilities().hard_link);
    let lane = Lane::Bulk;
    let data = pattern(7, 0, 200_000);
    store.create_dir_all(lane, &p("blobs/ab/cd")).await.unwrap();
    write(store, &p("blobs/ab/cd/original"), &data).await;

    // The share folder is created first; a link into a missing directory fails.
    assert_eq!(
        store.hard_link(lane, &p("blobs/ab/cd/original"), &p("shares/x/c-1.s0")).await,
        Err(StoreError::NotFound)
    );
    store.create_dir_all(lane, &p("shares/x")).await.unwrap();
    store.hard_link(lane, &p("blobs/ab/cd/original"), &p("shares/x/c-1.s0")).await.unwrap();
    assert!(read(store, &p("shares/x/c-1.s0")).await == data, "same bytes");

    // Never replaces an existing name; a missing source is NotFound; the root is refused.
    assert_eq!(
        store.hard_link(lane, &p("blobs/ab/cd/original"), &p("shares/x/c-1.s0")).await,
        Err(StoreError::AlreadyExists)
    );
    write(store, &p("shares/x/other"), b"other").await;
    assert_eq!(
        store.hard_link(lane, &p("blobs/ab/cd/original"), &p("shares/x/other")).await,
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(read(store, &p("shares/x/other")).await, b"other", "target untouched");
    assert_eq!(
        store.hard_link(lane, &p("blobs/ab/cd/missing"), &p("shares/x/c-2.s0")).await,
        Err(StoreError::NotFound)
    );
    assert!(matches!(
        store.hard_link(lane, &BlobPath::root(), &p("shares/x/c-3.s0")).await,
        Err(StoreError::InvalidArgument(_))
    ));

    // The original deleted (drive GC): the link is still readable, whole and ranged.
    store.delete(lane, &p("blobs/ab/cd/original")).await.unwrap();
    assert_eq!(store.stat(lane, &p("blobs/ab/cd/original")).await, Err(StoreError::NotFound));
    assert!(read(store, &p("shares/x/c-1.s0")).await == data, "link survives the original");
    let mid = store
        .read_range(Lane::Interactive, &p("shares/x/c-1.s0"), ByteRange::new(1000, 52))
        .await
        .unwrap();
    assert_eq!(mid[..], data[1000..1052]);

    // Deleting the link leaves nothing behind; the folder goes as a whole.
    tcore_store::delete_tree(store, lane, &p("shares/x")).await.unwrap();
    assert_eq!(store.stat(lane, &p("shares/x")).await, Err(StoreError::NotFound));
}

#[tokio::test]
async fn memory_store_hard_links() {
    hard_links(&MemoryStore::new()).await;
}

#[tokio::test]
async fn local_store_hard_links() {
    let dir = std::env::temp_dir().join(format!(
        "tcore-store-hardlink-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = LocalDirStore::new(&dir);
    hard_links(&store).await;
    // A real hard link: one inode, link count 2 while both names exist.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        store.create_dir_all(Lane::Bulk, &p("a")).await.unwrap();
        write(&store, &p("a/one"), b"x").await;
        store.hard_link(Lane::Bulk, &p("a/one"), &p("a/two")).await.unwrap();
        let one = std::fs::metadata(dir.join("a/one")).unwrap();
        let two = std::fs::metadata(dir.join("a/two")).unwrap();
        assert_eq!((one.ino(), one.nlink()), (two.ino(), 2));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sftp_store_hard_links() {
    let sshd = match LocalSshd::start() {
        Ok(s) => s,
        Err(reason) => return skip("sftp_store_hard_links", &reason),
    };
    let store = SftpStore::new(sshd.config("store"), sshd.key()).unwrap();
    let info = store.connect().await.unwrap();
    assert!(info.has("hardlink@openssh.com"), "{info:?}");
    hard_links(&store).await;
    store.shutdown().await;
}

#[tokio::test]
async fn an_injected_fault_makes_hard_links_unsupported() {
    let faulty = FaultyStore::new(Arc::new(MemoryStore::new()));
    faulty.create_dir_all(Lane::Bulk, &p("d")).await.unwrap();
    write(&faulty, &p("d/a"), b"abc").await;
    faulty.faults().hard_link_unsupported.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!faulty.capabilities().hard_link);
    assert!(matches!(
        faulty.hard_link(Lane::Bulk, &p("d/a"), &p("d/b")).await,
        Err(StoreError::Unsupported(_))
    ));
    faulty.faults().hard_link_unsupported.store(false, std::sync::atomic::Ordering::SeqCst);
    faulty.hard_link(Lane::Bulk, &p("d/a"), &p("d/b")).await.unwrap();
    assert_eq!(read(&faulty, &p("d/b")).await, b"abc");
}
