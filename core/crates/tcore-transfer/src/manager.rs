// SPDX-License-Identifier: Apache-2.0
//! The transfer manager: a persistent-queue-ready scheduler over the engines.
//!
//! - Jobs are plain records ([`JobRecord`]) saved through a [`QueueStore`] on
//!   every state change; runtime objects (sources, sinks, verifiers) come from
//!   a [`JobResolver`] when a job starts, so a restored queue can run again.
//! - One dispatcher task starts jobs in order of priority, then enqueue order,
//!   into slots tied to the pool lanes: interactive jobs take interactive
//!   slots first and may borrow a free bulk slot; bulk jobs only use bulk slots.
//! - Each running job is one task with its own [`CancelToken`]; pause, cancel,
//!   global suspension and shutdown fire it and record the intent.
//! - Failures are retried by error class ([`RetryPolicy`]); progress is
//!   smoothed and throttled before it reaches the [`TransferListener`].
//! - Bounded: one dispatcher, at most `interactive_slots + bulk_slots` job
//!   tasks, and at most `finished_cap` settled records kept in memory.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tcore_store::{
    BlobStore, CancelToken, Capabilities, ErrorClass, Lane, StoreError, StoreResult,
};
use tokio::sync::{Notify, watch};

use crate::download::{DownloadRequest, download};
use crate::io::{BlockVerifier, DownloadSink, FileSink, FileSource, UploadSource};
use crate::job::{
    DownloadSpec, FailReason, JobId, JobOutcome, JobRecord, JobSpec, JobState, LocalRef, Priority,
    UploadSpec, now_unix_ms, unix_ms_after,
};
use crate::observe::{EngineObserver, Phase};
use crate::progress::{JobProgress, RateEstimator, Throttle, TransferListener};
use crate::queue::QueueStore;
use crate::retry::{Decision, RetryPolicy};
use crate::upload::{UploadRequest, upload};

/// Turns job specs into runtime objects when a job starts.
#[async_trait]
pub trait JobResolver: Send + Sync + fmt::Debug {
    /// The bytes of an upload.
    async fn upload_source(&self, spec: &UploadSpec) -> StoreResult<Arc<dyn UploadSource>>;

    /// The destination of a download; its persisted length is the resume point.
    async fn download_sink(&self, spec: &DownloadSpec) -> StoreResult<Box<dyn DownloadSink>>;

    /// The per-block verifier of a download (the crypto layer), if any.
    ///
    /// # Errors
    ///
    /// If the verifier cannot be built (e.g. missing key); the job fails.
    fn block_verifier(&self, spec: &DownloadSpec) -> StoreResult<Option<Arc<dyn BlockVerifier>>> {
        let _ = spec;
        Ok(None)
    }

    /// A cancelled download's partial local data should go away.
    async fn discard_download(&self, spec: &DownloadSpec) {
        let _ = spec;
    }
}

/// Resolves [`LocalRef::File`]: uploads read the file, downloads write it and
/// resume from its length. [`LocalRef::Opaque`] is unsupported.
#[derive(Debug, Clone, Copy, Default)]
pub struct FileResolver;

#[async_trait]
impl JobResolver for FileResolver {
    async fn upload_source(&self, spec: &UploadSpec) -> StoreResult<Arc<dyn UploadSource>> {
        match &spec.source {
            LocalRef::File(path) => Ok(Arc::new(FileSource::open(path.clone()).await?)),
            LocalRef::Opaque { .. } => Err(StoreError::Unsupported("opaque upload source")),
        }
    }

    async fn download_sink(&self, spec: &DownloadSpec) -> StoreResult<Box<dyn DownloadSink>> {
        match &spec.dest {
            LocalRef::File(path) => Ok(Box::new(FileSink::open(path.clone(), true).await?)),
            LocalRef::Opaque { .. } => Err(StoreError::Unsupported("opaque download sink")),
        }
    }

    async fn discard_download(&self, spec: &DownloadSpec) {
        if let LocalRef::File(path) = &spec.dest {
            let _ = tokio::fs::remove_file(path).await;
        }
    }
}

/// Settings of a [`TransferManager`].
#[derive(Debug, Clone, PartialEq)]
pub struct ManagerConfig {
    /// Jobs running on the interactive lane at once.
    pub interactive_slots: usize,
    /// Jobs running on the bulk lane at once.
    pub bulk_slots: usize,
    /// Retries by error class.
    pub retry: RetryPolicy,
    /// Least time between progress reports of a job.
    pub progress_interval: Duration,
    /// Progress change (fraction of the total) that is always reported.
    pub progress_fraction: f64,
    /// Time constant of the rate and ETA smoothing.
    pub rate_time_constant: Duration,
    /// Settled jobs kept in memory (older ones stay only in the queue store).
    pub finished_cap: usize,
}

impl ManagerConfig {
    /// Slots derived from a store's lanes: the interactive lane keeps two
    /// streams free for browsing; the bulk lane runs one job per stream.
    #[must_use]
    pub fn for_store(caps: &Capabilities) -> Self {
        Self {
            interactive_slots: caps.interactive_streams.saturating_sub(2).max(1),
            bulk_slots: caps.bulk_streams.max(1),
            retry: RetryPolicy::default(),
            progress_interval: Duration::from_millis(100),
            progress_fraction: 0.01,
            rate_time_constant: Duration::from_secs(3),
            finished_cap: 1000,
        }
    }
}

/// Counts of jobs by state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ManagerStats {
    /// Waiting for a slot.
    pub queued: usize,
    /// Running or verifying.
    pub running: usize,
    /// Paused.
    pub paused: usize,
    /// Waiting to retry.
    pub retrying: usize,
    /// Done (in memory).
    pub done: usize,
    /// Failed.
    pub failed: usize,
    /// Cancelled (in memory).
    pub cancelled: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Intent {
    None,
    Pause,
    Cancel,
    Requeue,
}

#[derive(Debug)]
struct Running {
    cancel: CancelToken,
    intent: Intent,
    lane: Lane,
}

#[derive(Debug, Default)]
struct Sched {
    jobs: BTreeMap<JobId, JobRecord>,
    running: HashMap<JobId, Running>,
    failures: HashMap<JobId, HashMap<ClassKey, u32>>,
    interactive_busy: usize,
    bulk_busy: usize,
    suspended: bool,
    /// Jobs held back ([`TransferManager::hold`]): not started until released. In memory only.
    held: HashSet<JobId>,
    next_seq: u64,
    settled: VecDeque<JobId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClassKey {
    Transient,
    Busy,
    Integrity,
    Other,
}

impl ClassKey {
    const fn of(c: ErrorClass) -> Option<Self> {
        match c {
            ErrorClass::Transient => Some(Self::Transient),
            ErrorClass::Busy => Some(Self::Busy),
            ErrorClass::Integrity => Some(Self::Integrity),
            ErrorClass::Other => Some(Self::Other),
            ErrorClass::Fatal | ErrorClass::Cancelled => None,
        }
    }
}

enum Event {
    State(JobId, JobState),
    Progress(JobProgress),
}

struct Inner {
    store: Arc<dyn BlobStore>,
    queue: Arc<dyn QueueStore>,
    resolver: Arc<dyn JobResolver>,
    listener: RwLock<Option<Arc<dyn TransferListener>>>,
    config: ManagerConfig,
    sched: Mutex<Sched>,
    wake: Arc<Notify>,
    changes: watch::Sender<u64>,
    stop: CancelToken,
    started: AtomicBool,
    tasks: AtomicUsize,
    tasks_done: Notify,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferManager").field("config", &self.config).finish_non_exhaustive()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Schedules upload and download jobs of one account over one store.
///
/// Cheap to clone. Call [`start`](Self::start) inside the core's Tokio
/// runtime, and [`shutdown`](Self::shutdown) before dropping it to requeue
/// running jobs cleanly.
#[derive(Debug, Clone)]
pub struct TransferManager {
    inner: Arc<Inner>,
}

impl TransferManager {
    /// Creates a manager and restores the queue: jobs that were running when
    /// the app stopped go back to `Queued` (they resume from the storage or the
    /// sink); paused, retrying and failed jobs keep their state.
    ///
    /// # Errors
    ///
    /// Queue store failures.
    pub fn new(
        store: Arc<dyn BlobStore>,
        queue: Arc<dyn QueueStore>,
        resolver: Arc<dyn JobResolver>,
        config: ManagerConfig,
    ) -> StoreResult<Self> {
        let mut sched = Sched::default();
        let mut records = queue.load()?;
        records.sort_by_key(|r| r.seq);
        for mut r in records {
            sched.next_seq = sched.next_seq.max(r.seq + 1);
            if r.state.is_active() {
                r.state = JobState::Queued;
                r.updated_unix_ms = now_unix_ms();
                queue.save(&r)?;
            }
            if r.state.is_settled() {
                sched.settled.push_back(r.id);
            }
            sched.jobs.insert(r.id, r);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                store,
                queue,
                resolver,
                listener: RwLock::new(None),
                config,
                sched: Mutex::new(sched),
                wake: Arc::new(Notify::new()),
                changes: watch::Sender::new(0),
                stop: CancelToken::new(),
                started: AtomicBool::new(false),
                tasks: AtomicUsize::new(0),
                tasks_done: Notify::new(),
            }),
        })
    }

    /// Sets (or clears) the event listener.
    pub fn set_listener(&self, listener: Option<Arc<dyn TransferListener>>) {
        *self.inner.listener.write().unwrap_or_else(PoisonError::into_inner) = listener;
    }

    /// Starts the dispatcher on the current Tokio runtime. Idempotent per manager.
    pub fn start(&self) {
        if self.inner.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let wake = Arc::clone(&self.inner.wake);
        let stop = self.inner.stop.clone();
        tokio::spawn(dispatcher(weak, wake, stop));
        self.inner.wake.notify_one();
    }

    /// Adds a job; returns its id.
    ///
    /// # Errors
    ///
    /// Queue store failures; [`StoreError::Cancelled`] after shutdown.
    pub fn enqueue(&self, spec: JobSpec, priority: Priority) -> StoreResult<JobId> {
        self.inner.stop.check()?;
        let id = self.inner.queue.next_id()?;
        let now = now_unix_ms();
        let record = {
            let mut s = self.inner.lock();
            let seq = s.next_seq;
            s.next_seq += 1;
            let record = JobRecord {
                id,
                spec,
                priority,
                state: JobState::Queued,
                seq,
                created_unix_ms: now,
                updated_unix_ms: now,
                attempts: 0,
                bytes_done: 0,
                bytes_total: 0,
                last_error: None,
                outcome: None,
            };
            self.inner.queue.save(&record)?;
            s.jobs.insert(id, record.clone());
            record
        };
        self.inner.emit(&[Event::State(id, record.state)]);
        self.inner.wake.notify_one();
        Ok(id)
    }

    /// Pauses a job; a running job stops at once and resumes later from where
    /// the storage (upload) or the sink (download) left off.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown job; [`StoreError::InvalidArgument`]
    /// if the job is settled.
    pub fn pause(&self, id: JobId) -> StoreResult<()> {
        self.inner.request(id, Intent::Pause)
    }

    /// Cancels a job; partial data is discarded.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown job; [`StoreError::InvalidArgument`]
    /// if it is done or already cancelled.
    pub fn cancel(&self, id: JobId) -> StoreResult<()> {
        self.inner.request(id, Intent::Cancel)
    }

    /// Requeues a paused, failed or retrying job (retry counters start over).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown job; [`StoreError::InvalidArgument`]
    /// if the job is not paused, failed or retrying.
    pub fn resume(&self, id: JobId) -> StoreResult<()> {
        let event = {
            let mut s = self.inner.lock();
            let job = s.jobs.get_mut(&id).ok_or(StoreError::NotFound)?;
            if !matches!(
                job.state,
                JobState::Paused | JobState::Failed(_) | JobState::Retrying { .. }
            ) {
                return Err(StoreError::InvalidArgument(format!("job {} cannot resume", id.0)));
            }
            set_state(job, JobState::Queued);
            let _ = self.inner.queue.save(job);
            s.failures.remove(&id);
            s.settled.retain(|x| *x != id);
            Event::State(id, JobState::Queued)
        };
        self.inner.emit(&[event]);
        self.inner.wake.notify_one();
        Ok(())
    }

    /// Changes the priority of a job that has not started yet (a running job
    /// keeps its lane until it ends).
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown job.
    pub fn set_priority(&self, id: JobId, priority: Priority) -> StoreResult<()> {
        {
            let mut s = self.inner.lock();
            let job = s.jobs.get_mut(&id).ok_or(StoreError::NotFound)?;
            job.priority = priority;
            let _ = self.inner.queue.save(job);
        }
        self.inner.wake.notify_one();
        Ok(())
    }

    /// Makes every retrying job due now (call it when connectivity returns).
    pub fn retry_now(&self) {
        {
            let mut s = self.inner.lock();
            for job in s.jobs.values_mut() {
                if let JobState::Retrying { attempt, .. } = job.state {
                    job.state = JobState::Retrying { attempt, next_attempt_unix_ms: 0 };
                }
            }
        }
        self.inner.wake.notify_one();
    }

    /// Suspends (no new jobs start; running jobs stop and go back to the queue)
    /// or lifts the suspension — for example when the app goes to the background.
    pub fn set_suspended(&self, suspended: bool) {
        {
            let mut s = self.inner.lock();
            s.suspended = suspended;
            if suspended {
                for run in s.running.values_mut() {
                    if run.intent == Intent::None {
                        run.intent = Intent::Requeue;
                    }
                    run.cancel.cancel();
                }
            }
        }
        self.inner.wake.notify_one();
    }

    /// Holds a job back: a running job stops at once and goes back to the queue (it resumes
    /// later from where the storage or the sink left off); a queued or retrying one does not
    /// start until [`release`](Self::release). Unlike [`pause`](Self::pause) the job does not
    /// settle, so whoever [`wait`](Self::wait)s for it keeps waiting. In memory only: a new
    /// manager (a relaunch) holds nothing. Unknown or settled jobs are ignored.
    pub fn hold(&self, id: JobId) {
        {
            let mut s = self.inner.lock();
            if s.jobs.get(&id).is_none_or(|j| j.state.is_settled()) {
                return;
            }
            s.held.insert(id);
            if let Some(run) = s.running.get_mut(&id) {
                if run.intent == Intent::None {
                    run.intent = Intent::Requeue;
                }
                run.cancel.cancel();
            }
        }
        self.inner.wake.notify_one();
    }

    /// Lets a held job start again.
    pub fn release(&self, id: JobId) {
        let released = self.inner.lock().held.remove(&id);
        if released {
            self.inner.wake.notify_one();
        }
    }

    /// Whether a job is held back.
    #[must_use]
    pub fn is_held(&self, id: JobId) -> bool {
        self.inner.lock().held.contains(&id)
    }

    /// A copy of a job's record (settled jobs only while they are in memory).
    #[must_use]
    pub fn job(&self, id: JobId) -> Option<JobRecord> {
        self.inner.lock().jobs.get(&id).cloned()
    }

    /// Copies of all jobs in memory, in enqueue order.
    #[must_use]
    pub fn jobs(&self) -> Vec<JobRecord> {
        let mut v: Vec<_> = self.inner.lock().jobs.values().cloned().collect();
        v.sort_by_key(|r| r.seq);
        v
    }

    /// Counts by state.
    #[must_use]
    pub fn stats(&self) -> ManagerStats {
        let s = self.inner.lock();
        let mut st = ManagerStats::default();
        for j in s.jobs.values() {
            match j.state {
                JobState::Queued => st.queued += 1,
                JobState::Running | JobState::Verifying => st.running += 1,
                JobState::Paused => st.paused += 1,
                JobState::Retrying { .. } => st.retrying += 1,
                JobState::Done => st.done += 1,
                JobState::Failed(_) => st.failed += 1,
                JobState::Cancelled => st.cancelled += 1,
            }
        }
        st
    }

    /// Removes a settled job from memory and from the queue store.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the job has not settled; store failures.
    pub fn forget(&self, id: JobId) -> StoreResult<()> {
        let mut s = self.inner.lock();
        if let Some(job) = s.jobs.get(&id) {
            if !job.state.is_settled() {
                return Err(StoreError::InvalidArgument("job has not settled".into()));
            }
            s.jobs.remove(&id);
            s.settled.retain(|x| *x != id);
            s.failures.remove(&id);
            s.held.remove(&id);
        }
        self.inner.queue.remove(id)
    }

    /// Waits until the job settles (done, failed or cancelled) and returns its record.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown job, [`StoreError::Cancelled`]
    /// if `cancel` fires or the manager shuts down first.
    pub async fn wait(&self, id: JobId, cancel: &CancelToken) -> StoreResult<JobRecord> {
        let mut changes = self.inner.changes.subscribe();
        loop {
            let job = self.job(id).ok_or(StoreError::NotFound)?;
            if job.state.is_settled() {
                return Ok(job);
            }
            tokio::select! {
                () = cancel.cancelled() => return Err(StoreError::Cancelled),
                () = self.inner.stop.cancelled() => return Err(StoreError::Cancelled),
                r = changes.changed() => if r.is_err() { return Err(StoreError::Cancelled) },
            }
        }
    }

    /// Stops the dispatcher, requeues running jobs and waits for their tasks.
    pub async fn shutdown(&self) {
        self.set_suspended(true);
        self.inner.stop.cancel();
        loop {
            let notified = self.inner.tasks_done.notified();
            if self.inner.tasks.load(Ordering::SeqCst) == 0 {
                break;
            }
            notified.await;
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Sched> {
        self.sched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Emits events outside the lock and wakes `wait`ers.
    fn emit(&self, events: &[Event]) {
        let listener = self.listener.read().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(l) = listener {
            for e in events {
                match e {
                    Event::State(id, state) => l.on_state(*id, state),
                    Event::Progress(p) => l.on_progress(p),
                }
            }
        }
        self.changes.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn request(&self, id: JobId, intent: Intent) -> StoreResult<()> {
        let mut events = Vec::new();
        let mut discard = None;
        {
            let mut s = self.lock();
            let job = s.jobs.get(&id).ok_or(StoreError::NotFound)?;
            let state = job.state.clone();
            if state.is_terminal() || (intent == Intent::Pause && state.is_settled()) {
                return Err(StoreError::InvalidArgument(format!("job {} has settled", id.0)));
            }
            if let Some(run) = s.running.get_mut(&id) {
                run.intent = intent;
                run.cancel.cancel();
            } else {
                let next =
                    if intent == Intent::Pause { JobState::Paused } else { JobState::Cancelled };
                if state == next {
                    return Ok(());
                }
                let job = s.jobs.get_mut(&id).ok_or(StoreError::NotFound)?;
                set_state(job, next.clone());
                let _ = self.queue.save(job);
                if next == JobState::Cancelled {
                    discard = Some(job.spec.clone());
                    s.settled.push_back(id);
                    s.failures.remove(&id);
                }
                events.push(Event::State(id, next));
            }
        }
        if let Some(spec) = discard {
            self.spawn_cleanup(spec);
        }
        self.emit(&events);
        self.wake.notify_one();
        Ok(())
    }

    fn spawn_cleanup(&self, spec: JobSpec) {
        let store = Arc::clone(&self.store);
        let resolver = Arc::clone(&self.resolver);
        tokio::spawn(async move { cleanup(&*store, &*resolver, &spec).await });
    }

    /// Starts every job that can start; returns the time until the next retry is due.
    fn dispatch(self: &Arc<Self>) -> Option<Duration> {
        let mut events = Vec::new();
        let mut start = Vec::new();
        let now = now_unix_ms();
        let mut next_due: Option<u64> = None;
        {
            let mut guard = self.lock();
            let s = &mut *guard;
            if s.suspended || self.stop.is_cancelled() {
                return None;
            }
            let mut ready: Vec<(Priority, u64, JobId)> = Vec::new();
            for job in s.jobs.values() {
                if s.held.contains(&job.id) {
                    continue;
                }
                match job.state {
                    JobState::Queued => ready.push((job.priority, job.seq, job.id)),
                    JobState::Retrying { next_attempt_unix_ms: t, .. } if t <= now => {
                        ready.push((job.priority, job.seq, job.id));
                    }
                    JobState::Retrying { next_attempt_unix_ms: t, .. } => {
                        next_due = Some(next_due.map_or(t, |n| n.min(t)));
                    }
                    _ => {}
                }
            }
            ready.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            for (priority, _, id) in ready {
                let lane = if priority == Priority::Interactive
                    && s.interactive_busy < self.config.interactive_slots
                {
                    Lane::Interactive
                } else if s.bulk_busy < self.config.bulk_slots {
                    Lane::Bulk
                } else {
                    continue;
                };
                match lane {
                    Lane::Interactive => s.interactive_busy += 1,
                    Lane::Bulk => s.bulk_busy += 1,
                }
                let Some(job) = s.jobs.get_mut(&id) else { continue };
                set_state(job, JobState::Running);
                let _ = self.queue.save(job);
                let cancel = CancelToken::new();
                s.running
                    .insert(id, Running { cancel: cancel.clone(), intent: Intent::None, lane });
                events.push(Event::State(id, JobState::Running));
                start.push((id, job.spec.clone(), lane, cancel));
            }
        }
        for (id, spec, lane, cancel) in start {
            self.tasks.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(run_job(Arc::clone(self), id, spec, lane, cancel));
        }
        self.emit(&events);
        next_due.map(|t| Duration::from_millis(t.saturating_sub(now)))
    }

    /// Records the end of a job run. A cancelled job's partial data is
    /// discarded before it is reported as cancelled.
    async fn finish(&self, id: JobId, result: StoreResult<JobOutcome>) {
        let (intent, spec) = {
            let mut guard = self.lock();
            let s = &mut *guard;
            let run = s.running.remove(&id);
            if let Some(r) = &run {
                match r.lane {
                    Lane::Interactive => s.interactive_busy -= 1,
                    Lane::Bulk => s.bulk_busy -= 1,
                }
            }
            (run.map_or(Intent::None, |r| r.intent), s.jobs.get(&id).map(|j| j.spec.clone()))
        };
        if intent == Intent::Cancel
            && let Some(spec) = &spec
        {
            cleanup(&*self.store, &*self.resolver, spec).await;
        }
        let mut events = Vec::new();
        {
            let mut guard = self.lock();
            let s = &mut *guard;
            if let Some(job) = s.jobs.get_mut(&id) {
                let next = match (intent, &result) {
                    (Intent::Cancel, _) => JobState::Cancelled,
                    (_, Ok(outcome)) => {
                        job.outcome = Some(*outcome);
                        job.bytes_done = outcome.bytes;
                        job.bytes_total = outcome.bytes;
                        JobState::Done
                    }
                    (Intent::Pause, Err(_)) => JobState::Paused,
                    (Intent::Requeue, Err(_)) => JobState::Queued,
                    (Intent::None, Err(e)) => {
                        job.last_error = Some(FailReason::from(e));
                        match ClassKey::of(e.class()) {
                            None if e.class() == ErrorClass::Cancelled => JobState::Queued,
                            None => JobState::Failed(FailReason::from(e)),
                            Some(key) => {
                                job.attempts += 1;
                                let n = s.failures.entry(id).or_default().entry(key).or_insert(0);
                                *n += 1;
                                match self.config.retry.decide(e.class(), *n) {
                                    Decision::RetryAfter(d) => JobState::Retrying {
                                        attempt: *n,
                                        next_attempt_unix_ms: unix_ms_after(d),
                                    },
                                    Decision::Fail => JobState::Failed(FailReason::from(e)),
                                }
                            }
                        }
                    }
                };
                set_state(job, next.clone());
                let _ = self.queue.save(job);
                if next.is_settled() {
                    s.failures.remove(&id);
                    s.settled.push_back(id);
                }
                events.push(Event::State(id, next));
            }
            while s.settled.len() > self.config.finished_cap {
                if let Some(old) = s.settled.pop_front() {
                    s.jobs.remove(&old);
                }
            }
        }
        self.emit(&events);
        self.wake.notify_one();
    }

    fn on_phase(&self, id: JobId, phase: Phase) {
        let state = match phase {
            Phase::Verifying => JobState::Verifying,
            Phase::Transferring => JobState::Running,
        };
        let changed = {
            let mut s = self.lock();
            match s.jobs.get_mut(&id) {
                Some(job) if job.state.is_active() && job.state != state => {
                    set_state(job, state.clone());
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.emit(&[Event::State(id, state)]);
        }
    }

    fn on_progress(&self, progress: JobProgress) {
        if let Some(job) = self.lock().jobs.get_mut(&progress.id) {
            job.bytes_done = progress.bytes_done;
            job.bytes_total = progress.bytes_total;
        }
        self.emit(&[Event::Progress(progress)]);
    }
}

fn set_state(job: &mut JobRecord, state: JobState) {
    debug_assert!(job.state.can_become(&state), "{:?} -> {state:?}", job.state);
    job.state = state;
    job.updated_unix_ms = now_unix_ms();
}

async fn cleanup(store: &dyn BlobStore, resolver: &dyn JobResolver, spec: &JobSpec) {
    match spec {
        JobSpec::Upload(u) => {
            if let Ok(temp) = u.dest.with_suffix(".part") {
                let _ = store.delete(Lane::Bulk, &temp).await;
            }
        }
        JobSpec::Download(d) => resolver.discard_download(d).await,
    }
}

async fn dispatcher(inner: Weak<Inner>, wake: Arc<Notify>, stop: CancelToken) {
    loop {
        let next = match inner.upgrade() {
            Some(i) => i.dispatch(),
            None => return,
        };
        let sleep = async {
            match next {
                Some(d) => tokio::time::sleep(d.max(Duration::from_millis(5))).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = wake.notified() => {}
            () = sleep => {}
        }
    }
}

/// Forwards engine progress to the manager: smoothed and throttled.
struct JobObserver {
    inner: Arc<Inner>,
    id: JobId,
    meter: Mutex<(RateEstimator, Throttle)>,
}

impl EngineObserver for JobObserver {
    fn on_bytes(&self, done: u64, total: u64) {
        let now = Instant::now();
        let report = {
            let mut m = self.meter.lock().unwrap_or_else(PoisonError::into_inner);
            let (rate, eta) = m.0.update(now, done, total);
            m.1.should_emit(now, done, total).then_some(JobProgress {
                id: self.id,
                bytes_done: done,
                bytes_total: total,
                bytes_per_sec: rate,
                eta,
            })
        };
        if let Some(p) = report {
            self.inner.on_progress(p);
        }
    }

    fn on_phase(&self, phase: Phase) {
        self.inner.on_phase(self.id, phase);
    }
}

async fn run_job(inner: Arc<Inner>, id: JobId, spec: JobSpec, lane: Lane, cancel: CancelToken) {
    let observer = JobObserver {
        inner: Arc::clone(&inner),
        id,
        meter: Mutex::new((
            RateEstimator::new(inner.config.rate_time_constant),
            Throttle::new(inner.config.progress_interval, inner.config.progress_fraction),
        )),
    };
    let result = match &spec {
        JobSpec::Upload(u) => run_upload(&inner, u, lane, &observer, &cancel).await,
        JobSpec::Download(d) => run_download(&inner, d, lane, &observer, &cancel).await,
    };
    inner.finish(id, result).await;
    drop(observer);
    if inner.tasks.fetch_sub(1, Ordering::SeqCst) == 1 {
        inner.tasks_done.notify_waiters();
    }
}

async fn run_upload(
    inner: &Inner,
    spec: &UploadSpec,
    lane: Lane,
    observer: &JobObserver,
    cancel: &CancelToken,
) -> StoreResult<JobOutcome> {
    let source = cancel.guard(inner.resolver.upload_source(spec)).await?;
    let req = UploadRequest {
        lane,
        block_size: spec.block_size,
        verify: spec.verify,
        replace: spec.replace,
        expected_sha256: spec.expected_sha256,
        ..UploadRequest::new(spec.dest.clone())
    };
    let o = upload(&*inner.store, &*source, &req, observer, cancel).await?;
    Ok(JobOutcome {
        bytes: o.bytes_total,
        sha256: Some(o.sha256),
        verified: Some(o.verified_by),
        already_present: o.already_present,
    })
}

async fn run_download(
    inner: &Inner,
    spec: &DownloadSpec,
    lane: Lane,
    observer: &JobObserver,
    cancel: &CancelToken,
) -> StoreResult<JobOutcome> {
    let mut sink = cancel.guard(inner.resolver.download_sink(spec)).await?;
    let verifier = inner.resolver.block_verifier(spec)?;
    let req = DownloadRequest {
        lane,
        range: spec.range,
        resume_from: sink.persisted_len(),
        block_size: spec.block_size,
        parallel: spec.parallel,
        expected_size: spec.expected_size,
        ..DownloadRequest::new(spec.source.clone())
    };
    let o =
        download(&*inner.store, &req, &mut *sink, verifier.as_deref(), observer, cancel).await?;
    Ok(JobOutcome {
        bytes: o.bytes_total,
        sha256: o.sha256,
        verified: None,
        already_present: false,
    })
}
