//! System B node proofs verified by the `b2verify` binary of `yugen-proof-b2` (branch
//! `verifier-lib`, `230d9fc`, `docs/b2verify.md`), run as its own process (decision C-31).
//!
//! The verifier holds 5.25 GB (`node`) to 9.57 GB (`root`) of peak footprint, so it is never
//! linked into the bundler: each call is a child process with a timeout, at most `max_running` at
//! once (`yugen-bundlerd` sizes it to the host with [`auto_workers`]). A timeout, a crash, a
//! signal, any exit code but 0, or output other than one `ACCEPT` line is a rejection.
//!
//! With [`B2Config::serve`] (the default in `yugen-bundlerd`, `--b2serve 1`) the calls go to a pool
//! of persistent `b2verify serve` workers instead: each loads the plan and the root verifier once
//! (all four shapes; 8.9 GB peak measured, [`SERVE_WORKER_BYTES`] budgeted) and then answers one
//! check at a time over a pipe, `node` and `root` alike, in tens of milliseconds instead of the
//! 15-17 s a one-shot call spends loading the plan. A worker that dies, times out or answers out
//! of protocol is killed and replaced on the next call; its check is a rejection.
//!
//! Wire form of a System B task proof (the public words travel with the proof):
//! `LE32(n) || n bytes of public words (.inout) || proof bytes` (the form the node verifies,
//! ycash6 `3c5c5736c`).

use crate::types::{TaskKind, B32};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Upper bound on the public words (the 0.5.1 chain's are 7,592 bytes).
pub const INOUT_MAX: usize = 1 << 16;

/// Splits a System B task proof into its public words and proof bytes.
pub fn split(wire: &[u8]) -> Option<(&[u8], &[u8])> {
    // A prover's job framing may lead with "YB2" 0x01 (docs/task-protocol.md §4.2); the rest is this form.
    let wire = wire.strip_prefix(&WIRE_MAGIC[..]).unwrap_or(wire);
    let n = u32::from_le_bytes(wire.get(..4)?.try_into().ok()?) as usize;
    if n < 32 || n % 8 != 0 || n > INOUT_MAX || wire.len() <= 4 + n {
        return None;
    }
    Some((&wire[4..4 + n], &wire[4 + n..]))
}

/// The optional magic a prover's job framing puts before `LE32(n bytes) || words || proof`.
pub const WIRE_MAGIC: [u8; 4] = *b"YB2\x01";

/// The node's form of a System B proof (`submitbundle`, ycash6 yugen-leafverify `bb::verify`):
/// `LE32(word count) || words || proof`. Takes either bundler form (with or without the magic).
pub fn node_wire(wire: &[u8]) -> Option<Vec<u8>> {
    let (inout, proof) = split(wire)?;
    let mut v = ((inout.len() / 8) as u32).to_le_bytes().to_vec();
    v.extend_from_slice(inout);
    v.extend_from_slice(proof);
    Some(v)
}

/// The B proof as `submitbundle` sends it and the node hashes it (B5): the node's word-count wire
/// when `wire` parses as a job wire (with or without the magic), else the bytes as held. The
/// bundle's committed proof hash and the RPC body both use this one form.
pub fn submit_form(wire: &[u8]) -> Vec<u8> {
    node_wire(wire).unwrap_or_else(|| wire.to_vec())
}

pub fn join(inout: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut v = (inout.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(inout);
    v.extend_from_slice(proof);
    v
}

/// The b2verify kind of a task at `depth`.
pub fn b2_kind(kind: TaskKind, depth: u8) -> Option<&'static str> {
    match (kind, depth) {
        (TaskKind::BTop, 0) => Some("t0"),
        (TaskKind::BTop, _) => Some("t"),
        (TaskKind::BInternal(_), 0) => Some("i0"),
        (TaskKind::BInternal(_), _) => Some("i"),
        (TaskKind::A, _) => None,
    }
}

/// Peak footprint budgeted for one `b2verify node` call (5.25 GB measured, with headroom).
pub const NODE_CALL_BYTES: u64 = 6 << 30;
/// Peak footprint kept back for the `b2verify root` check, which runs beside the node calls.
pub const ROOT_CALL_BYTES: u64 = 10 << 30;
/// Memory budgeted for one persistent `b2verify serve` worker for its whole life: it holds the
/// plan and the root verifier (every shape, 9.57 GB peak in the b2 measurements, 8.9 GB measured
/// for `serve`), and serves root checks too, so no separate root reserve is kept.
pub const SERVE_WORKER_BYTES: u64 = 10 << 30;
/// Upper bound on the System B verification workers [`auto_workers`] picks.
pub const MAX_WORKERS: usize = 16;

/// System B verification workers for a host of `cores` processors and `mem` bytes of available
/// memory: one call a processor, as many as the memory holds at [`NODE_CALL_BYTES`] each after
/// [`ROOT_CALL_BYTES`], between 1 and [`MAX_WORKERS`]. With the memory unknown: one (each call
/// may hold over 5 GB).
pub fn auto_workers(cores: usize, mem: Option<u64>) -> usize {
    let by_mem = match mem {
        Some(m) => (m.saturating_sub(ROOT_CALL_BYTES) / NODE_CALL_BYTES) as usize,
        None => 1,
    };
    cores.min(by_mem).clamp(1, MAX_WORKERS)
}

/// Persistent workers for a host of `cores` processors and `mem` bytes of available memory: as
/// many as the memory holds at [`SERVE_WORKER_BYTES`] each, between 1 and [`MAX_WORKERS`] (and
/// not above `cores`). With the memory unknown: one.
pub fn auto_serve_workers(cores: usize, mem: Option<u64>) -> usize {
    let by_mem = mem.map_or(1, |m| (m / SERVE_WORKER_BYTES) as usize);
    cores.min(by_mem).clamp(1, MAX_WORKERS)
}

/// The host's processors and available memory (`MemAvailable` of `/proc/meminfo`; `None` where
/// the file is absent), for [`auto_workers`].
pub fn host_capacity() -> (usize, Option<u64>) {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mem = std::fs::read_to_string("/proc/meminfo").ok().and_then(|m| {
        let l = m.lines().find(|l| l.starts_with("MemAvailable:"))?;
        l.split_whitespace().nth(1)?.parse::<u64>().ok().map(|kib| kib * 1024)
    });
    (cores, mem)
}

#[derive(Clone, Debug)]
pub struct B2Config {
    pub bin: PathBuf,
    /// The plan directory (`recbench vplan` output); never written.
    pub plan: PathBuf,
    pub rate: u32,
    /// Directory for the per-call input files (created if missing).
    pub work: PathBuf,
    pub timeout: Duration,
    pub max_running: usize,
    /// Start each call in its own process group, so a timeout kills what it started too. Off under
    /// a supervisor that watches its own process group (a memory guard).
    pub own_group: bool,
    /// Persistent `b2verify serve` workers (at most `max_running`) instead of one process a call.
    /// `timeout` is then the time one check may take; loading the plan has [`Self::start_timeout`].
    pub serve: bool,
    /// The time a serve worker may take to load the plan and print `READY`.
    pub start_timeout: Duration,
}

impl B2Config {
    /// A one-shot configuration (one process a call), as before the persistent pool.
    pub fn one_shot(bin: PathBuf, plan: PathBuf, rate: u32, work: PathBuf, timeout: Duration, max_running: usize, own_group: bool) -> Self {
        Self { bin, plan, rate, work, timeout, max_running, own_group, serve: false, start_timeout: Duration::from_secs(600) }
    }
}

/// Why a call was rejected (for logs and tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum B2Reject {
    Malformed,
    NotB,
    Statement,
    Spawn(String),
    Timeout,
    Exit(Option<i32>, String),
    /// A serve worker failed to start, died, or answered out of protocol (it is killed).
    Worker(String),
}

/// One persistent `b2verify serve` process: its stdin, and its stdout lines from a reader thread.
struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    own_group: bool,
}

impl Worker {
    fn start(cfg: &B2Config) -> Result<Self, B2Reject> {
        let mut cmd = Command::new(&cfg.bin);
        cmd.arg("serve").arg(&cfg.plan).arg(cfg.rate.to_string()).arg("0");
        if cfg.own_group {
            std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        }
        // stderr goes to the bundler's own log (plan errors, panics).
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().map_err(|e| B2Reject::Spawn(e.to_string()))?;
        let stdin = child.stdin.take().unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::Builder::new()
            .name("b2serve-out".into())
            .spawn(move || {
                for l in BufReader::new(out).lines() {
                    let Ok(l) = l else { return };
                    if tx.send(l).is_err() {
                        return;
                    }
                }
            })
            .map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                B2Reject::Spawn(e.to_string())
            })?;
        let mut w = Worker { child, stdin, lines, own_group: cfg.own_group };
        match w.lines.recv_timeout(cfg.start_timeout) {
            Ok(l) if l.trim() == "READY" => Ok(w),
            Ok(l) => Err(B2Reject::Worker(format!("expected READY, got {l:?}"))),
            Err(RecvTimeoutError::Timeout) => Err(B2Reject::Worker("no READY before the start timeout".into())),
            Err(RecvTimeoutError::Disconnected) => Err(B2Reject::Worker(format!("exited before READY ({:?})", w.child.try_wait().ok().flatten()))),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.own_group {
            let _ = Command::new("kill").arg("-KILL").arg(format!("-{}", self.child.id())).status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct B2Process {
    pub cfg: B2Config,
    running: Mutex<usize>,
    free: Condvar,
    seq: AtomicU64,
    /// Serve workers not in use (at most `max_running`); a worker in use is held by its call.
    idle: Mutex<Vec<Worker>>,
    /// Serve workers started over the process's life (restarts included), for logs and tests.
    started: AtomicU64,
    /// This instance's number in the process: two `B2Process` on one work directory (the
    /// one-shot root check beside the pool) never share an input file name.
    inst: u64,
}

static INSTANCES: AtomicU64 = AtomicU64::new(0);

impl B2Process {
    pub fn new(cfg: B2Config) -> std::io::Result<Self> {
        std::fs::create_dir_all(&cfg.work)?;
        // Serve job lines are split on whitespace.
        if cfg.serve && cfg.work.to_string_lossy().chars().any(char::is_whitespace) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "b2 work directory must not contain whitespace"));
        }
        Ok(Self { cfg, running: Mutex::new(0), free: Condvar::new(), seq: AtomicU64::new(0), idle: Mutex::new(Vec::new()), started: AtomicU64::new(0), inst: INSTANCES.fetch_add(1, Ordering::Relaxed) })
    }

    /// Serve workers started so far (each restart counts).
    pub fn workers_started(&self) -> u64 {
        self.started.load(Ordering::Relaxed)
    }

    /// Start serve workers until `n` (at most `max_running`) are idle, one after another; the
    /// first error is returned (a `b2verify` without `serve` fails here, before any check).
    pub fn warm(&self, n: usize) -> Result<(), B2Reject> {
        if !self.cfg.serve {
            return Ok(());
        }
        let n = n.min(self.cfg.max_running.max(1));
        loop {
            let _slot = self.slot();
            // Workers in use are held by calls that hold the other taken slots (a call without a
            // worker yet starts one): count them, so warm never starts more than `n` alive.
            let busy = self.running.lock().unwrap().saturating_sub(1);
            if self.idle.lock().unwrap().len() + busy >= n {
                return Ok(());
            }
            let w = self.start_worker()?;
            self.idle.lock().unwrap().push(w);
        }
    }

    fn start_worker(&self) -> Result<Worker, B2Reject> {
        self.started.fetch_add(1, Ordering::Relaxed);
        Worker::start(&self.cfg)
    }

    /// `b2verify node` on a task proof. Every B proof must state `statement` as its public digest
    /// (its first four words; checked here on the words and again by b2verify): a top proof the
    /// node digest `bstmt`, an Internal proof its commitment `E` with the prover's record cell
    /// (`statement::internal_statement`, `yugen-proof-b2` `bvirt::native::commit_leaves` /
    /// `commit_cells`, asserted as `E[i]` by `node.rs` `Statement::Internal` / internal-0).
    pub fn verify_node(&self, kind: TaskKind, mode: u8, depth: u8, statement: &B32, wire: &[u8]) -> Result<(), B2Reject> {
        let k = b2_kind(kind, depth).ok_or(B2Reject::NotB)?;
        self.call("node", k, mode, Some(statement), wire)
    }

    /// `b2verify root` on a published root's top proof: the final checks (key words, leaf wiring,
    /// folded wiring claim) before the bundle is handed to the node.
    pub fn verify_root(&self, mode: u8, depth: u8, root: &B32, wire: &[u8]) -> Result<(), B2Reject> {
        self.call("root", if depth == 0 { "t0" } else { "t" }, mode, Some(root), wire)
    }

    fn call(&self, op: &str, kind: &str, mode: u8, digest: Option<&B32>, wire: &[u8]) -> Result<(), B2Reject> {
        let (inout, proof) = split(wire).ok_or(B2Reject::Malformed)?;
        if digest.is_some_and(|d| inout[..32] != d[..]) {
            return Err(B2Reject::Statement);
        }
        let _slot = self.slot();
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let base = self.cfg.work.join(format!("b2-{}-{}-{n}", std::process::id(), self.inst));
        let (fi, fp) = (base.with_extension("inout"), base.with_extension("proof"));
        let _clean = Cleanup(vec![fi.clone(), fp.clone()]);
        std::fs::write(&fi, inout).map_err(|e| B2Reject::Spawn(e.to_string()))?;
        std::fs::write(&fp, proof).map_err(|e| B2Reject::Spawn(e.to_string()))?;
        if self.cfg.serve {
            // Serve workers hold a mode-0 plan (the only mode `recbench vplan` writes); the
            // one-shot call refuses another mode byte too (b2verify exit 2).
            if mode != 0 {
                return Err(B2Reject::Exit(Some(2), format!("mode {mode}: serve workers hold a mode-0 plan")));
            }
            return self.serve_call(op, kind, &fi, &fp, digest);
        }
        let mut cmd = Command::new(&self.cfg.bin);
        cmd.arg(op).arg(&self.cfg.plan).arg(self.cfg.rate.to_string()).arg(mode.to_string()).arg(kind).arg(&fi).arg(&fp);
        if let Some(d) = digest {
            cmd.arg(d.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        // Its own process group, so a timeout kills whatever it started too.
        if self.cfg.own_group {
            std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        }
        let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| B2Reject::Spawn(e.to_string()))?;
        let mut out = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = out.read_to_string(&mut s);
            s
        });
        let t = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if t.elapsed() >= self.cfg.timeout => {
                    if self.cfg.own_group {
                        let _ = Command::new("kill").arg("-KILL").arg(format!("-{}", child.id())).status();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(reader); // not joined: a surviving grandchild could hold the pipe
                    return Err(B2Reject::Timeout);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(B2Reject::Spawn(e.to_string())),
            }
        };
        let stdout = reader.join().unwrap_or_default();
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        if status.code() == Some(0) && lines.len() == 1 && lines[0].starts_with("ACCEPT ") {
            Ok(())
        } else {
            Err(B2Reject::Exit(status.code(), stdout.trim().to_string()))
        }
    }

    /// One check on a serve worker (the caller holds a slot). Only an `ACCEPT` line naming this
    /// call's proof file passes; a `REJECT` line rejects and keeps the worker; anything else (no
    /// answer in time, the worker gone, an unexpected line) rejects and kills the worker, and the
    /// next call starts a new one.
    /// Note: a worker that died is replaced here, inside the slot, so such a check can take up to
    /// `start_timeout` plus `timeout`; root checks share these slots in serve mode.
    fn serve_call(&self, op: &str, kind: &str, fi: &std::path::Path, fp: &std::path::Path, digest: Option<&B32>) -> Result<(), B2Reject> {
        let popped = self.idle.lock().unwrap().pop();
        let mut w = match popped {
            Some(w) => w,
            None => self.start_worker()?,
        };
        // A line left over from an earlier exchange would be a protocol fault: drop the worker.
        if let Ok(l) = w.lines.try_recv() {
            return Err(B2Reject::Worker(format!("unexpected line {l:?}")));
        }
        let fp_s = fp.to_string_lossy().into_owned();
        let mut job = format!("{op} {kind} {} {fp_s}", fi.to_string_lossy());
        if let Some(d) = digest {
            job.push(' ');
            job.push_str(&d.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        if writeln!(w.stdin, "{job}").and_then(|_| w.stdin.flush()).is_err() {
            return Err(B2Reject::Worker("worker stdin closed".into()));
        }
        let line = match w.lines.recv_timeout(self.cfg.timeout) {
            Ok(l) => l,
            Err(RecvTimeoutError::Timeout) => return Err(B2Reject::Timeout),
            Err(RecvTimeoutError::Disconnected) => return Err(B2Reject::Worker("worker exited".into())),
        };
        let line = line.trim().to_string();
        let answer = if line.starts_with("ACCEPT ") && line.ends_with(&fp_s) {
            Ok(())
        } else if line.starts_with("REJECT ") && line.contains(&format!("{fp_s}:")) {
            Err(B2Reject::Exit(Some(1), line))
        } else {
            return Err(B2Reject::Worker(format!("unexpected answer {line:?}")));
        };
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < self.cfg.max_running.max(1) {
            idle.push(w);
        }
        answer
    }

    fn slot(&self) -> SlotGuard<'_> {
        let mut g = self.running.lock().unwrap();
        while *g >= self.cfg.max_running.max(1) {
            g = self.free.wait(g).unwrap();
        }
        *g += 1;
        SlotGuard(self)
    }
}

struct SlotGuard<'a>(&'a B2Process);
impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        *self.0.running.lock().unwrap() -= 1;
        self.0.free.notify_one();
    }
}

struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}
