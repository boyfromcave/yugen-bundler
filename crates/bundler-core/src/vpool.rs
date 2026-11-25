//! Proof verification off the job loop (decision C-29): a fixed set of worker threads behind a
//! bounded queue. The core stays sans-IO: [`crate::Bundler::admit_proof`] makes the job,
//! [`VerifyPool::try_submit`] queues it without blocking (a full queue hands it back),
//! [`VerifyPool::drain`] collects finished verdicts without blocking, and
//! [`crate::Bundler::finish_proof`] applies each.

use crate::bundler::PendingProof;
use crate::verify::ProofVerifier;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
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
}

pub struct VerifyPool {
    tx: Option<SyncSender<PendingProof>>,
    /// Behind a mutex so the pool is `Sync` (an API adapter shares it between request threads).
    rx: Mutex<Receiver<Verdict>>,
    workers: Vec<JoinHandle<()>>,
}

impl VerifyPool {
    /// `threads` workers (at least one), at most `capacity` jobs waiting beside those in work.
    pub fn new(v: Arc<dyn ProofVerifier + Send + Sync>, threads: usize, capacity: usize) -> Self {
        let (tx, jobs) = mpsc::sync_channel::<PendingProof>(capacity);
        let (out, rx) = mpsc::channel();
        let jobs = Arc::new(Mutex::new(jobs));
        let workers = (0..threads.max(1))
            .map(|i| {
                let (jobs, out, v) = (jobs.clone(), out.clone(), v.clone());
                std::thread::Builder::new()
                    .name(format!("verify-{i}"))
                    .spawn(move || loop {
                        let job = match jobs.lock().map(|r| r.recv()) {
                            Ok(Ok(job)) => job,
                            _ => return,
                        };
                        let t = Instant::now();
                        // A verifier that panics refuses the proof; the worker lives on.
                        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| v.verify_task_at(job.kind, job.auth_mode, job.depth, &job.statement, &job.proof))).unwrap_or(false);
                        if out.send(Verdict { job, ok, took: t.elapsed() }).is_err() {
                            return;
                        }
                    })
                    .expect("spawn a verifier thread")
            })
            .collect();
        Self { tx: Some(tx), rx: Mutex::new(rx), workers }
    }

    /// Queue `job`; never blocks. `Err(job)` when the queue is full.
    pub fn try_submit(&self, job: PendingProof) -> Result<(), PendingProof> {
        match self.tx.as_ref().expect("pool open").try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(j)) | Err(TrySendError::Disconnected(j)) => Err(j),
        }
    }

    /// Every verdict finished so far; never blocks.
    pub fn drain(&self) -> Vec<Verdict> {
        let mut out = Vec::new();
        let rx = self.rx.lock().unwrap();
        loop {
            match rx.try_recv() {
                Ok(v) => out.push(v),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => return out,
            }
        }
    }

    /// Wait up to `timeout` for one verdict (for tests and an idle loop; the job loop uses [`Self::drain`]).
    pub fn wait(&self, timeout: Duration) -> Option<Verdict> {
        self.rx.lock().unwrap().recv_timeout(timeout).ok()
    }
}

impl Drop for VerifyPool {
    fn drop(&mut self) {
        self.tx.take();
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
/// process and holds up to 9.6 GB, so it gets its own small worker set (one by default) and bounded
/// queue, and a slow B queue never holds back System A proofs.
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
