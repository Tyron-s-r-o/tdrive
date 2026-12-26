// SPDX-License-Identifier: Apache-2.0
//! Transfer manager: state machine, priorities, retries by class, pause,
//! resume, cancel, suspension, restore from the queue store, progress.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test arithmetic on small, known values"
)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tcore_store::testing::{FaultyStore, pattern};
use tcore_store::{
    Backoff, BlobPath, BlobStore, Bytes, CancelToken, MemoryStore, StoreError, StoreResult,
};
use tcore_transfer::{
    BytesSource, DownloadSink, DownloadSpec, JobId, JobProgress, JobResolver, JobSpec, JobState,
    LocalRef, ManagerConfig, MemoryQueueStore, Priority, QueueStore, RetryPolicy, TransferListener,
    TransferManager, UploadSource, UploadSpec,
};

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

/// Sources and sinks keyed by name, with an optional delay per read (slow jobs).
#[derive(Debug, Default)]
struct MemResolver {
    sources: Mutex<HashMap<String, Bytes>>,
    sinks: Mutex<HashMap<String, Arc<Mutex<Vec<u8>>>>>,
    read_delay: Mutex<Option<Duration>>,
}

impl MemResolver {
    fn add_source(&self, name: &str, data: Vec<u8>) -> LocalRef {
        self.sources.lock().unwrap().insert(name.into(), Bytes::from(data));
        LocalRef::Opaque { kind: "mem".into(), data: name.as_bytes().to_vec() }
    }

    fn sink(&self, name: &str) -> Vec<u8> {
        self.sinks.lock().unwrap().get(name).map(|s| s.lock().unwrap().clone()).unwrap_or_default()
    }
}

fn name_of(r: &LocalRef) -> String {
    match r {
        LocalRef::Opaque { data, .. } => String::from_utf8(data.clone()).unwrap(),
        LocalRef::File(f) => f.display().to_string(),
    }
}

#[derive(Debug)]
struct SlowSource(BytesSource, Option<Duration>);

#[async_trait]
impl UploadSource for SlowSource {
    fn len(&self) -> u64 {
        self.0.len()
    }

    async fn read_at(&self, offset: u64, len: usize) -> StoreResult<Bytes> {
        if let Some(d) = self.1 {
            tokio::time::sleep(d).await;
        }
        self.0.read_at(offset, len).await
    }
}

#[derive(Debug)]
struct SharedSink(Arc<Mutex<Vec<u8>>>);

#[async_trait]
impl DownloadSink for SharedSink {
    fn persisted_len(&self) -> u64 {
        self.0.lock().unwrap().len() as u64
    }

    async fn write_at(&mut self, offset: u64, data: Bytes) -> StoreResult<()> {
        let mut v = self.0.lock().unwrap();
        v.truncate(usize::try_from(offset).unwrap());
        v.extend_from_slice(&data);
        Ok(())
    }

    async fn finish(&mut self) -> StoreResult<()> {
        Ok(())
    }
}

#[async_trait]
impl JobResolver for MemResolver {
    async fn upload_source(&self, spec: &UploadSpec) -> StoreResult<Arc<dyn UploadSource>> {
        let data = self.sources.lock().unwrap().get(&name_of(&spec.source)).cloned();
        let data = data.ok_or(StoreError::InvalidArgument("unknown source".into()))?;
        let delay = *self.read_delay.lock().unwrap();
        Ok(Arc::new(SlowSource(BytesSource(data), delay)))
    }

    async fn download_sink(&self, spec: &DownloadSpec) -> StoreResult<Box<dyn DownloadSink>> {
        let shared = Arc::clone(self.sinks.lock().unwrap().entry(name_of(&spec.dest)).or_default());
        Ok(Box::new(SharedSink(shared)))
    }

    async fn discard_download(&self, spec: &DownloadSpec) {
        self.sinks.lock().unwrap().remove(&name_of(&spec.dest));
    }
}

#[derive(Default)]
struct Recorder {
    states: Mutex<Vec<(JobId, JobState)>>,
    progress: Mutex<Vec<JobProgress>>,
}

impl TransferListener for Recorder {
    fn on_state(&self, id: JobId, state: &JobState) {
        self.states.lock().unwrap().push((id, state.clone()));
    }

    fn on_progress(&self, progress: &JobProgress) {
        self.progress.lock().unwrap().push(*progress);
    }
}

impl Recorder {
    fn states_of(&self, id: JobId) -> Vec<JobState> {
        self.states
            .lock()
            .unwrap()
            .iter()
            .filter(|(i, _)| *i == id)
            .map(|(_, s)| s.clone())
            .collect()
    }
}

struct Rig {
    mem: Arc<MemoryStore>,
    store: Arc<FaultyStore>,
    queue: Arc<MemoryQueueStore>,
    resolver: Arc<MemResolver>,
    recorder: Arc<Recorder>,
    manager: TransferManager,
}

fn config(store: &dyn BlobStore) -> ManagerConfig {
    ManagerConfig {
        retry: RetryPolicy {
            backoff: Backoff::new(Duration::from_millis(10), Duration::from_millis(50)),
            ..RetryPolicy::default()
        },
        ..ManagerConfig::for_store(&store.capabilities())
    }
}

fn rig_with(
    queue: Arc<MemoryQueueStore>,
    mem: Arc<MemoryStore>,
    resolver: Arc<MemResolver>,
) -> Rig {
    let store = Arc::new(FaultyStore::new(Arc::clone(&mem) as Arc<dyn BlobStore>));
    let manager = TransferManager::new(
        Arc::clone(&store) as Arc<dyn BlobStore>,
        Arc::clone(&queue) as Arc<dyn QueueStore>,
        Arc::clone(&resolver) as Arc<dyn JobResolver>,
        config(&*store),
    )
    .unwrap();
    let recorder = Arc::new(Recorder::default());
    manager.set_listener(Some(Arc::clone(&recorder) as Arc<dyn TransferListener>));
    Rig { mem, store, queue, resolver, recorder, manager }
}

fn rig() -> Rig {
    rig_with(Arc::default(), Arc::default(), Arc::default())
}

impl Rig {
    fn upload(&self, name: &str, dest: &str, len: usize, seed: u64) -> JobSpec {
        let source = self.resolver.add_source(name, pattern(seed, 0, len));
        JobSpec::Upload(UploadSpec { block_size: 1 << 20, ..UploadSpec::new(source, p(dest)) })
    }

    async fn wait(&self, id: JobId) -> JobState {
        tokio::time::timeout(Duration::from_secs(20), self.manager.wait(id, &CancelToken::new()))
            .await
            .expect("job did not settle")
            .unwrap()
            .state
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_then_download_with_events() {
    let r = rig();
    r.manager.start();
    let up = r.manager.enqueue(r.upload("a", "blobs/a", 3_000_000, 1), Priority::Bulk).unwrap();
    assert_eq!(r.wait(up).await, JobState::Done);
    let rec = r.manager.job(up).unwrap();
    assert_eq!(rec.outcome.unwrap().bytes, 3_000_000);
    assert!(r.mem.contents(&p("blobs/a")).unwrap() == pattern(1, 0, 3_000_000), "content differs");
    let states = r.recorder.states_of(up);
    assert_eq!(states.first(), Some(&JobState::Queued));
    assert!(states.contains(&JobState::Running) && states.contains(&JobState::Verifying));
    assert_eq!(states.last(), Some(&JobState::Done));
    let last = *r.recorder.progress.lock().unwrap().iter().rfind(|p| p.id == up).unwrap();
    assert_eq!((last.bytes_done, last.bytes_total), (3_000_000, 3_000_000));
    assert_eq!(last.eta, Some(Duration::ZERO));

    let spec = JobSpec::Download(DownloadSpec::new(
        p("blobs/a"),
        LocalRef::Opaque { kind: "mem".into(), data: b"out".to_vec() },
    ));
    let down = r.manager.enqueue(spec, Priority::Interactive).unwrap();
    assert_eq!(r.wait(down).await, JobState::Done);
    assert!(r.resolver.sink("out") == pattern(1, 0, 3_000_000), "content differs");
    assert_eq!(r.manager.stats().done, 2);
    r.manager.forget(up).unwrap();
    assert!(r.manager.job(up).is_none() && r.queue.len() == 1);
    r.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_jobs_start_before_bulk_jobs() {
    let r = rig();
    r.manager.set_suspended(true);
    r.manager.start();
    let bulk: Vec<_> = (0..4)
        .map(|i| {
            r.manager
                .enqueue(r.upload(&format!("b{i}"), &format!("b/{i}"), 10_000, i), Priority::Bulk)
                .unwrap()
        })
        .collect();
    let inter = r.manager.enqueue(r.upload("i", "i/x", 10_000, 9), Priority::Interactive).unwrap();
    r.manager.set_suspended(false);
    for id in bulk.iter().chain([&inter]) {
        assert_eq!(r.wait(*id).await, JobState::Done);
    }
    let order: Vec<JobId> = r
        .recorder
        .states
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, s)| *s == JobState::Running)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(order.first(), Some(&inter), "interactive first: {order:?}");
    assert_eq!(order[1..].iter().filter(|i| bulk.contains(i)).count(), 4);
    assert_eq!(&order[1..3], &bulk[..2], "then bulk in FIFO order");
    r.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_follow_the_error_class() {
    let r = rig();
    r.manager.start();
    // Two lost connections, then success.
    r.store.faults().lose_connection.store(2, Ordering::SeqCst);
    let id = r.manager.enqueue(r.upload("a", "x/a", 100_000, 1), Priority::Bulk).unwrap();
    assert_eq!(r.wait(id).await, JobState::Done);
    let rec = r.manager.job(id).unwrap();
    assert_eq!(rec.attempts, 2);
    assert_eq!(rec.last_error.unwrap().code, "connection_lost");
    assert!(r.recorder.states_of(id).iter().any(|s| matches!(s, JobState::Retrying { .. })));

    // Refusals (busy) are retried too.
    r.store.faults().refuse.store(3, Ordering::SeqCst);
    let id = r.manager.enqueue(r.upload("b", "x/b", 100_000, 2), Priority::Bulk).unwrap();
    assert_eq!(r.wait(id).await, JobState::Done);

    // Integrity failures restart twice, then fail; nothing under the final name.
    r.store.faults().corrupt_hash.store(10, Ordering::SeqCst);
    let id = r.manager.enqueue(r.upload("c", "x/c", 100_000, 3), Priority::Bulk).unwrap();
    let JobState::Failed(reason) = r.wait(id).await else { panic!("should fail") };
    assert_eq!(reason.code, "integrity_mismatch");
    assert_eq!(r.manager.job(id).unwrap().attempts, 3);
    assert!(r.mem.contents(&p("x/c")).is_none() && r.mem.contents(&p("x/c.part")).is_none());
    r.store.faults().corrupt_hash.store(0, Ordering::SeqCst);

    // Fatal errors fail at once: an immutable blob with other content exists.
    let id = r.manager.enqueue(r.upload("d", "x/a", 100_000, 99), Priority::Bulk).unwrap();
    let JobState::Failed(reason) = r.wait(id).await else { panic!("should fail") };
    assert_eq!(reason.code, "already_exists");
    assert_eq!(r.manager.job(id).unwrap().attempts, 0);

    // A failed job can be resumed by the user.
    r.manager.resume(id).unwrap();
    assert!(matches!(r.wait(id).await, JobState::Failed(_)));
    r.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_resume_and_cancel_running_jobs() {
    let r = rig();
    *r.resolver.read_delay.lock().unwrap() = Some(Duration::from_millis(15));
    r.manager.start();
    let id = r.manager.enqueue(r.upload("a", "y/a", 8 << 20, 1), Priority::Bulk).unwrap();
    // Let it write a few blocks, then pause.
    for _ in 0..200 {
        if r.mem.contents(&p("y/a.part")).is_some_and(|c| c.len() >= 3 << 20) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    r.manager.pause(id).unwrap();
    for _ in 0..200 {
        if r.manager.job(id).unwrap().state == JobState::Paused {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.manager.job(id).unwrap().state, JobState::Paused);
    let partial = r.mem.contents(&p("y/a.part")).unwrap().len();
    assert!((3 << 20..8 << 20).contains(&partial), "{partial}");
    *r.resolver.read_delay.lock().unwrap() = None;
    r.manager.resume(id).unwrap();
    assert_eq!(r.wait(id).await, JobState::Done);
    assert!(r.mem.contents(&p("y/a")).unwrap() == pattern(1, 0, 8 << 20), "content differs");

    // Cancel a running job: temp discarded, nothing final.
    *r.resolver.read_delay.lock().unwrap() = Some(Duration::from_millis(15));
    let id = r.manager.enqueue(r.upload("b", "y/b", 8 << 20, 2), Priority::Bulk).unwrap();
    while r.mem.contents(&p("y/b.part")).is_none_or(|c| c.len() < 1 << 20) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    r.manager.cancel(id).unwrap();
    assert_eq!(r.wait(id).await, JobState::Cancelled);
    assert!(r.mem.contents(&p("y/b")).is_none());
    assert!(r.mem.contents(&p("y/b.part")).is_none(), "partial upload discarded");
    assert!(r.manager.cancel(id).is_err());
    assert_eq!(r.manager.pause(JobId(9999)), Err(StoreError::NotFound));
    r.manager.shutdown().await;
}

/// A held job stops writing at once without settling (its waiter keeps waiting), a held queued
/// job does not start, and both finish from where they stopped once released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_jobs_stop_and_resume_without_settling() {
    let r = rig();
    *r.resolver.read_delay.lock().unwrap() = Some(Duration::from_millis(15));
    r.manager.start();
    let running = r.manager.enqueue(r.upload("h", "z/h", 8 << 20, 3), Priority::Bulk).unwrap();
    let queued = r.manager.enqueue(r.upload("q", "z/q", 1 << 20, 4), Priority::Bulk).unwrap();
    r.manager.hold(queued);
    while r.mem.contents(&p("z/h.part")).is_none_or(|c| c.len() < 2 << 20) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let waiter = {
        let m = r.manager.clone();
        tokio::spawn(async move { m.wait(running, &CancelToken::new()).await.map(|j| j.state) })
    };
    r.manager.hold(running);
    assert!(r.manager.is_held(running));
    for _ in 0..200 {
        if r.manager.job(running).unwrap().state == JobState::Queued {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        r.manager.job(running).unwrap().state,
        JobState::Queued,
        "back in the queue, not paused"
    );
    let stopped = r.mem.contents(&p("z/h.part")).unwrap().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        r.mem.contents(&p("z/h.part")).unwrap().len(),
        stopped,
        "nothing written while held"
    );
    assert!(
        r.mem.contents(&p("z/q.part")).is_none() && r.mem.contents(&p("z/q")).is_none(),
        "a held job never starts"
    );
    assert!(!waiter.is_finished(), "the waiter keeps waiting");
    *r.resolver.read_delay.lock().unwrap() = None;
    r.manager.release(running);
    r.manager.release(queued);
    assert_eq!(waiter.await.unwrap(), Ok(JobState::Done));
    assert_eq!(r.wait(queued).await, JobState::Done);
    assert!(r.mem.contents(&p("z/h")).unwrap() == pattern(3, 0, 8 << 20), "content differs");
    r.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_queue_survives_a_restart() {
    let queue = Arc::new(MemoryQueueStore::new());
    let mem = Arc::new(MemoryStore::new());
    let resolver = Arc::new(MemResolver::default());
    *resolver.read_delay.lock().unwrap() = Some(Duration::from_millis(20));
    let first = rig_with(Arc::clone(&queue), Arc::clone(&mem), Arc::clone(&resolver));
    first.manager.start();
    let running =
        first.manager.enqueue(first.upload("a", "z/a", 6 << 20, 1), Priority::Bulk).unwrap();
    let paused = first.manager.enqueue(first.upload("b", "z/b", 1000, 2), Priority::Bulk).unwrap();
    first.manager.set_priority(paused, Priority::Bulk).unwrap();
    first.manager.pause(paused).ok();
    while mem.contents(&p("z/a.part")).is_none_or(|c| c.len() < 2 << 20) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // App stops: running jobs are requeued in the store.
    first.manager.shutdown().await;
    let saved: HashMap<JobId, JobState> =
        queue.load().unwrap().into_iter().map(|r| (r.id, r.state)).collect();
    assert_eq!(saved[&running], JobState::Queued);
    drop(first);

    *resolver.read_delay.lock().unwrap() = None;
    let second = rig_with(Arc::clone(&queue), Arc::clone(&mem), Arc::clone(&resolver));
    second.manager.start();
    assert_eq!(second.wait(running).await, JobState::Done);
    assert!(mem.contents(&p("z/a")).unwrap() == pattern(1, 0, 6 << 20), "content differs");
    let state = second.manager.job(paused).unwrap().state;
    if state == JobState::Paused {
        second.manager.resume(paused).unwrap();
    }
    assert_eq!(second.wait(paused).await, JobState::Done);
    // A new id never collides with restored ones.
    let fresh = second.manager.enqueue(second.upload("c", "z/c", 10, 3), Priority::Bulk).unwrap();
    assert!(fresh.0 > running.0.max(paused.0));
    second.manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_honours_its_cancel_token_and_suspension_requeues() {
    let r = rig();
    *r.resolver.read_delay.lock().unwrap() = Some(Duration::from_millis(20));
    r.manager.start();
    let id = r.manager.enqueue(r.upload("a", "w/a", 16 << 20, 1), Priority::Bulk).unwrap();
    let token = CancelToken::new();
    let t2 = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t2.cancel();
    });
    assert_eq!(r.manager.wait(id, &token).await.unwrap_err(), StoreError::Cancelled);
    r.manager.set_suspended(true);
    for _ in 0..200 {
        if r.manager.job(id).unwrap().state == JobState::Queued {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.manager.job(id).unwrap().state, JobState::Queued);
    *r.resolver.read_delay.lock().unwrap() = None;
    r.manager.set_suspended(false);
    r.manager.retry_now();
    assert_eq!(r.wait(id).await, JobState::Done);
    r.manager.shutdown().await;
    assert!(r.manager.enqueue(r.upload("b", "w/b", 1, 1), Priority::Bulk).is_err());
}
