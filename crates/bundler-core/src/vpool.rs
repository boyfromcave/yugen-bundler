//! Proof verification off the job loop (decision C-29): a fixed set of worker threads behind a
//! bounded queue. The core stays sans-IO: [`crate::Bundler::admit_proof`] makes the job,
//! [`VerifyPool::try_submit`] queues it without blocking (a full queue hands it back),
//! [`VerifyPool::drain`] collects finished verdicts without blocking, and
//! [`crate::Bundler::finish_proof`] applies each.
//!
//! Several workers verify at once, and each verdict is released as soon as its check finishes
//! (decision record 2026-12-08 bundling throughput, V-6): one slow check no longer holds back the
//! verdicts queued after it. One order is kept: verdicts for the same task are released in the
//! order their jobs were queued, so of two copies of one task the one queued first is applied
//! first (as before). Across tasks the core never relied on queue order: [`crate::Bundler::finish_proof`]
//! re-checks every verdict against the task's current state, and A and B verdicts already came
//! from separate pools ([`SplitPool`]). With one worker the release order is the queue order.

use crate::bundler::PendingProof;
use crate::verify::ProofVerifier;
use crate::types::TaskId;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// A finished verification.
#[derive(Debug)]
pub struct Verdict {
    pub job: PendingProof,
    pub ok: bool,
    /// Wall time of the verifier call alone.
    pub took: Duration,
    /// Wall time from queueing to a worker taking the job.
    pub waited: Duration,
}

/// The queue side: the sender and the next sequence number, under one lock so numbers follow the
/// queue's order and a job handed back (queue full) takes none.
struct Queue {
    tx: Option<SyncSender<(u64, Instant, PendingProof)>>,
    next: u64,
}

/// The verdict side: finished verdicts not yet released, and the queued, unreleased job numbers
/// of each task.
struct Out {
    rx: Receiver<(u64, Verdict)>,
    held: BTreeMap<u64, Verdict>,
    open: HashMap<TaskId, BTreeSet<u64>>,
}

impl Out {
    fn collect(&mut self) {
        while let Ok((seq, v)) = self.rx.try_recv() {
            self.held.insert(seq, v);
        }
    }

    /// Releases the first finished verdict (lowest number) that no earlier job of its task waits
    /// for, if any.
    fn take(&mut self) -> Option<Verdict> {
        let seq = *self.held.iter().find(|(s, v)| self.open.get(&v.job.tid).and_then(|o| o.first()) == Some(s))?.0;
        let v = self.held.remove(&seq).unwrap();
        if let Some(o) = self.open.get_mut(&v.job.tid) {
            o.remove(&seq);
            if o.is_empty() {
                self.open.remove(&v.job.tid);
            }
        }
        Some(v)
    }

    /// Moves every verdict that may be released into `into`.
    fn release(&mut self, into: &mut Vec<Verdict>) {
        while let Some(v) = self.take() {
            into.push(v);
        }
    }
}

pub struct VerifyPool {
    queue: Mutex<Queue>,
    /// Behind a mutex so the pool is `Sync` (an API adapter shares it between request threads).
    out: Mutex<Out>,
    workers: Vec<JoinHandle<()>>,
}

impl VerifyPool {
    /// `threads` workers (at least one), at most `capacity` jobs waiting beside those in work.
    pub fn new(v: Arc<dyn ProofVerifier + Send + Sync>, threads: usize, capacity: usize) -> Self {
        let (tx, jobs) = mpsc::sync_channel::<(u64, Instant, PendingProof)>(capacity);
        let (out, rx) = mpsc::channel();
        let jobs = Arc::new(Mutex::new(jobs));
        let workers = (0..threads.max(1))
            .map(|i| {
                let (jobs, out, v) = (jobs.clone(), out.clone(), v.clone());
                std::thread::Builder::new()
                    .name(format!("verify-{i}"))
                    .spawn(move || loop {
                        let (seq, queued, job) = match jobs.lock().map(|r| r.recv()) {
                            Ok(Ok(job)) => job,
                            _ => return,
                        };
                        let t = Instant::now();
                        let waited = t.saturating_duration_since(queued);
                        // A verifier that panics refuses the proof; the worker lives on.
                        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.verify_task_at(job.kind, job.auth_mode, job.depth, &job.statement, &job.proof))).unwrap_or(false);
                        if out.send((seq, Verdict { job, ok, took: t.elapsed(), waited })).is_err() {
                            return;
                        }
                    })
                    .expect("spawn a verifier thread")
            })
            .collect();
        Self { queue: Mutex::new(Queue { tx: Some(tx), next: 0 }), out: Mutex::new(Out { rx, held: BTreeMap::new(), open: HashMap::new() }), workers }
    }

    /// The number of worker threads.
    pub fn threads(&self) -> usize {
        self.workers.len()
    }

    /// Queue `job`; never blocks. `Err(job)` when the queue is full.
    pub fn try_submit(&self, job: PendingProof) -> Result<(), PendingProof> {
        let mut q = self.queue.lock().unwrap();
        let seq = q.next;
        let tid = job.tid;
        // Registered before the send, so a verdict that finishes at once finds its number.
        self.out.lock().unwrap().open.entry(tid).or_default().insert(seq);
        match q.tx.as_ref().expect("pool open").try_send((seq, Instant::now(), job)) {
            Ok(()) => {
                q.next += 1;
                Ok(())
            }
            Err(TrySendError::Full((_, _, j))) | Err(TrySendError::Disconnected((_, _, j))) => {
                let mut o = self.out.lock().unwrap();
                if let Some(s) = o.open.get_mut(&tid) {
                    s.remove(&seq);
                    if s.is_empty() {
                        o.open.remove(&tid);
                    }
                }
                Err(j)
            }
        }
    }

    /// Every verdict finished so far, as it finished (a later verdict of the same task waits for
    /// that task's earlier ones); never blocks.
    pub fn drain(&self) -> Vec<Verdict> {
        let mut out = Vec::new();
        let mut o = self.out.lock().unwrap();
        o.collect();
        o.release(&mut out);
        out
    }

    /// Wait up to `timeout` for the next verdict that may be released (for tests and an idle
    /// loop; the job loop uses [`Self::drain`]).
    pub fn wait(&self, timeout: Duration) -> Option<Verdict> {
        let end = Instant::now() + timeout;
        loop {
            {
                // Not held across the sleep: `try_submit` takes this lock too.
                let mut o = self.out.lock().unwrap();
                o.collect();
                if let Some(v) = o.take() {
                    return Some(v);
                }
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for VerifyPool {
    fn drop(&mut self) {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).tx.take();
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

/// Where proofs go to be verified and verdicts come back from: one [`VerifyPool`], or a
/// [`SplitPool`] with System B on its own bounded queue.
pub trait VerdictSource {
    fn try_submit(&self, job: PendingProof) -> Result<(), PendingProof>;
    fn drain(&self) -> Vec<Verdict>;
}

impl VerdictSource for VerifyPool {
    fn try_submit(&self, job: PendingProof) -> Result<(), PendingProof> {
        VerifyPool::try_submit(self, job)
    }
    fn drain(&self) -> Vec<Verdict> {
        VerifyPool::drain(self)
    }
}

/// System A and System B on separate pools (decision C-31): a System B verification runs as its own
/// process and holds up to 9.6 GB, so it gets its own small worker set (sized to the host's cores
/// and memory by [`crate::b2proc::auto_workers`], or one) and bounded queue, and a slow B queue
/// never holds back System A proofs.
pub struct SplitPool {
    pub a: VerifyPool,
    pub b: VerifyPool,
}

impl SplitPool {
    pub fn new(v: Arc<dyn ProofVerifier + Send + Sync>, a_threads: usize, a_capacity: usize, b_threads: usize, b_capacity: usize) -> Self {
        Self { a: VerifyPool::new(v.clone(), a_threads, a_capacity), b: VerifyPool::new(v, b_threads, b_capacity) }
    }
}

impl VerdictSource for SplitPool {
    fn try_submit(&self, job: PendingProof) -> Result<(), PendingProof> {
        match job.kind {
            crate::types::TaskKind::A => self.a.try_submit(job),
            _ => self.b.try_submit(job),
        }
    }
    fn drain(&self) -> Vec<Verdict> {
        let mut v = self.a.drain();
        v.extend(self.b.drain());
        v
    }
}
