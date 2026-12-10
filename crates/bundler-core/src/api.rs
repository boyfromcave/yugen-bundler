//! `bundler_proto::BundlerApi` over the core (docs/contract.md), so the RPC server serves the real
//! bundler. The core stays sans-IO: this adapter owns the lock, the clock and the long-poll.
//!
//! Where the contract and the core differ, the difference is marked `DIFF` below.

use crate::bundler::{Bundler, NoticeKind, WorkRefusal as CoreRefusal, WorkResult};
use crate::blob::{BlobKey, BlobStore};
use crate::intake::{Intake, IntakeBusy};
use crate::mempool::{Admit, HeldProofs, Refusal, Submission, SubmitResult, WalletProofs};
use crate::node::{Assignment, MinerInfo, NodeState};
use crate::statement;
use crate::types::*;
use crate::verify::{DepositCheck, ProofVerifier};
use crate::vpool::VerdictSource;
use std::sync::Arc;
use bundler_proto as wire;
use bundler_proto::{ApiError, BundlerApi, Bytes, Hash32};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use yugen_ref::params;
use yugen_ref::transfer::FLAG_LEAFFEE;

fn unix_ms() -> Ms {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as Ms)
}

fn sha256(b: &[u8]) -> Hash32 {
    Hash32(Sha256::digest(b).into())
}

/// A task input: bytes the core holds, or a wallet proof in the blob store by key and length.
enum Input {
    Bytes(Vec<u8>),
    Stored(BlobKey, u64),
}

impl Input {
    fn sha256(&self) -> Hash32 {
        match self {
            Input::Bytes(b) => sha256(b),
            Input::Stored(k, _) => Hash32(*k),
        }
    }
    fn len(&self) -> u64 {
        match self {
            Input::Bytes(b) => b.len() as u64,
            Input::Stored(_, n) => *n,
        }
    }
}

struct Inner<V> {
    b: Bundler<V>,
    /// Pull miners are known by their payout script.
    by_script: BTreeMap<Script, MinerId>,
    next_miner: u32,
    /// Per miner: notices not yet read (oldest dropped past `NOTICE_QUEUE_MAX`), and the last seq.
    notices: BTreeMap<MinerId, (u64, VecDeque<wire::BundleNotice>)>,
    /// Verdicts applied from the pool, waiting for the request that submitted them (C-31).
    verdicts: BTreeMap<(TaskId, MinerId), WorkResult>,
    /// Pull miners that have declared any of `slots`, `slots_a`, `slots_b`: their undeclared fields
    /// are 255; a miner that declared none has `Config::undeclared_slots`.
    declared: BTreeSet<MinerId>,
}

/// The wire `task_id` of one copy: `task.miner.copy` (docs/task-protocol.md §3.1). The copy index
/// keeps the ids of two copies of a task leased to one miner apart, so a notice about the earlier
/// copy never names the later one. `CoreApi::parse_id` also accepts the older `task.miner`.
fn wire_id(task: TaskId, miner: MinerId, copy: u32) -> String {
    format!("{}.{}.{}", task.0, miner.0, copy)
}

/// Verdicts kept for requests that gave up waiting; the oldest are dropped past this.
pub const VERDICTS_MAX: usize = 4096;

/// Notices kept per miner for `getbundlenotices`; older ones are dropped (the miner still learns
/// at submit, from `Expired`).
pub const NOTICE_QUEUE_MAX: usize = 4096;

impl<V: ProofVerifier + DepositCheck> Inner<V> {
    /// Moves the core's notices into the per-miner queues (C-28).
    fn route_notices(&mut self) {
        for n in self.b.drain_notices() {
            let (seq, q) = self.notices.entry(n.miner).or_default();
            *seq += 1;
            let (notice, records) = match n.kind {
                NoticeKind::Withdrawn => (wire::NoticeKind::Withdrawn, None),
                NoticeKind::Expired => (wire::NoticeKind::Expired, None),
                NoticeKind::Records(c) => (wire::NoticeKind::Records, Some(c.map(Hash32))),
            };
            q.push_back(wire::BundleNotice { seq: *seq, task_id: wire_id(n.task, n.miner, n.copy), notice, records });
            if q.len() > NOTICE_QUEUE_MAX {
                q.pop_front();
            }
        }
    }
}

pub struct CoreApi<V> {
    inner: Mutex<Inner<V>>,
    changed: Condvar,
    clock: fn() -> Ms,
    /// Prefix of the input URLs handed to miners (the relay's HTTPS side channel, O-4).
    pub inputs_url: String,
    /// When set, `submitbundlework` verifies off the lock on this pool (C-29, C-31) and waits up to
    /// `verify_wait` for its verdict; otherwise it verifies inline under the lock.
    pool: Option<Arc<dyn VerdictSource + Send + Sync>>,
    pub verify_wait: Duration,
    /// The arrival path's intake (docs/arrival-path.md §3); `None`: proofs are held in the core, as before.
    intake: Option<Arc<Intake>>,
}

impl<V: ProofVerifier + DepositCheck + Send + 'static> CoreApi<V> {
    pub fn new(b: Bundler<V>) -> Self {
        Self::with_clock(b, unix_ms)
    }

    pub fn with_clock(b: Bundler<V>, clock: fn() -> Ms) -> Self {
        CoreApi { inner: Mutex::new(Inner { b, by_script: BTreeMap::new(), next_miner: 1 << 30, notices: BTreeMap::new(), verdicts: BTreeMap::new(), declared: BTreeSet::new() }), changed: Condvar::new(), clock, inputs_url: "/bundleinputs".into(), pool: None, verify_wait: Duration::from_secs(900), intake: None }
    }

    /// Verify task proofs on `pool` (a `SplitPool` keeps System B on its own queue).
    pub fn with_pool(mut self, pool: Arc<dyn VerdictSource + Send + Sync>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Hands checked transfers to the planner through `intake` (docs/arrival-path.md §3): their
    /// proofs go to its blob store, the core holds records only.
    pub fn with_intake(mut self, intake: Arc<Intake>) -> Self {
        self.intake = Some(intake);
        self
    }

    pub fn intake(&self) -> Option<&Arc<Intake>> {
        self.intake.as_ref()
    }

    /// Admits a checked transfer: straight into the core (no intake: as before), or through the
    /// intake, then a planner step, answering what the core decided. `Err` only from the intake:
    /// no room in its log or store, or no answer from the planner yet (the caller answers `busy`).
    ///
    /// With an intake the core does not check the wallet proofs again: call this only after they
    /// were checked (the node-fed bundler calls it after the node's `yugen_checktransfer`).
    pub fn admit(&self, s: Submission, from: Source) -> Result<SubmitResult, IntakeBusy> {
        self.admit_with(s, from, false)
    }

    /// [`Self::admit`]; `b_unchecked`: only the cheap checks and System A have passed, the System B
    /// verdict comes later through [`Self::b_verdict`] (deferred System B, docs/arrival-path.md §4).
    pub fn admit_with(&self, s: Submission, from: Source, b_unchecked: bool) -> Result<SubmitResult, IntakeBusy> {
        let Some(i) = self.intake.clone() else {
            return Ok(self.with(|b, now| {
                let r = b.submit_transfer(now, s, from);
                if let (true, Admit::Accepted { .. }, Some(nf1)) = (b_unchecked, r.outcome, r.nf1) {
                    b.mark_b_pending(&nf1);
                }
                b.poll(now);
                r
            }));
        };
        let seq = i.stage_with(s, from, b_unchecked)?;
        self.plan_records();
        // The record was taken by this step or by an earlier one that another submitter ran. No
        // answer (the log could not be read): `busy`; the record is admitted when it can be, and
        // a resubmission is then answered `duplicate`.
        i.take_answer(seq).ok_or(IntakeBusy::StoreError)
    }

    /// The deferred System B verdict on the transfer `nf1` whose System B proof has the digest
    /// `proof_b` (docs/arrival-path.md §4): through the log when an intake is set (the planner
    /// applies it in order), straight to the core otherwise. A verdict on other bytes under the
    /// same `nf_1` changes nothing. Without an intake, returns whether it evicted; with one, whether
    /// the verdict was a fail (the planner applies it).
    pub fn b_verdict(&self, nf1: &Nf, proof_b: &B32, pass: bool) -> bool {
        if let Some(i) = self.intake.clone() {
            if i.log.append(&crate::log::LogEvent::BVerdict { nf1: *nf1, proof_b: *proof_b, pass }).is_ok() {
                self.plan_records();
                return !pass;
            }
        }
        self.with(|b, now| {
            let r = b.b_verdict(now, nf1, proof_b, pass);
            b.poll(now);
            r
        })
    }

    /// The planner's step of the arrival path: consumes the log from its committed offset, applies
    /// each event, commits, then sweeps unreferenced blobs when due. Returns the events taken.
    pub fn plan_records(&self) -> usize {
        let Some(i) = self.intake.clone() else { return 0 };
        let one = i.planner.lock().unwrap_or_else(|e| e.into_inner());
        let mut taken = 0;
        loop {
            let from = i.log.committed(crate::intake::PLANNER);
            let batch = match i.log.read(from, 256) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("arrival path: event log read at {from}: {e}");
                    break;
                }
            };
            let Some(&(last, _)) = batch.last() else { break };
            taken += batch.len();
            let answers = self.with(|b, now| {
                let mine = i.appended.lock().unwrap_or_else(|e| e.into_inner());
                let mut a = Vec::new();
                for (seq, e) in batch {
                    match e {
                        // Idempotent by nf_1: a record applied twice is `AlreadyHeld` the second time.
                        crate::log::LogEvent::TransferAdmitted { record, b_unchecked, from } => {
                            // A record whose System B check was in progress when an earlier process
                            // stopped: that check is gone with it, so it is not admitted (the wallet
                            // resubmits; its blobs are swept). Replay recovery would restart it.
                            if b_unchecked && !mine.contains_key(&seq) {
                                continue;
                            }
                            let r = b.submit_record(now, record, from);
                            if b_unchecked && matches!(r.outcome, Admit::Accepted { .. }) {
                                if let Some(nf1) = r.nf1 {
                                    b.mark_b_pending(&nf1);
                                }
                            }
                            a.push((seq, r));
                        }
                        // Idempotent by nf_1 and digest: a verdict on a transfer no longer pending changes nothing.
                        crate::log::LogEvent::BVerdict { nf1, proof_b, pass } => {
                            b.b_verdict(now, &nf1, &proof_b, pass);
                        }
                        _ => {}
                    }
                }
                drop(mine);
                b.poll(now);
                a
            });
            if let Err(e) = i.log.commit(crate::intake::PLANNER, last + 1) {
                eprintln!("arrival path: planner commit at {}: {e}", last + 1);
            }
            let mut appended = i.appended.lock().unwrap_or_else(|e| e.into_inner());
            for (seq, r) in answers {
                if let Some(at) = appended.remove(&seq) {
                    let us = at.elapsed().as_micros() as u64;
                    i.note(|st| {
                        st.planned += 1;
                        st.to_planner_us += us;
                        st.to_planner_max_us = st.to_planner_max_us.max(us);
                    });
                    i.answer(seq, r);
                }
            }
        }
        // Retention: with no replay yet (docs/arrival-path.md §3.4), events the planner committed
        // are not read again; the log keeps at most `RETAIN` of them.
        let committed = i.log.committed(crate::intake::PLANNER);
        let mut last = i.retained.lock().unwrap_or_else(|e| e.into_inner());
        if committed >= *last + crate::intake::RETAIN {
            match i.log.retain_from(committed) {
                Ok(()) => *last = committed,
                Err(e) => eprintln!("arrival path: retention at {committed}: {e}"),
            }
        }
        drop(last);
        drop(one);
        self.sweep_blobs(false);
        taken
    }

    /// Blob keys a held transfer or the reorg cache points to.
    fn live_keys(b: &Bundler<V>) -> std::collections::HashSet<BlobKey> {
        let held = b.mempool.entries.values().filter_map(|e| e.proofs.as_ref()).chain(b.mempool.proof_cache.iter().map(|x| &x.2));
        held.filter_map(|p| match p {
            HeldProofs::Stored(s) => Some([s.a, s.b]),
            HeldProofs::Inline(_) => None,
        })
        .flatten()
        .collect()
    }

    /// Removes blobs no held transfer points to (mined and out of the reorg cache, expired,
    /// replaced, refused), at most every `gc_every` unless `force`. Records in the log that the
    /// planner has not taken yet keep theirs. Returns how many were removed.
    pub fn sweep_blobs(&self, force: bool) -> usize {
        let Some(i) = self.intake.clone() else { return 0 };
        {
            let mut last = i.last_gc.lock().unwrap_or_else(|e| e.into_inner());
            if !force && last.is_some_and(|t| t.elapsed() < i.gc_every) {
                return 0;
            }
            *last = Some(std::time::Instant::now());
        }
        // Under the planner's lock: no record moves from the log to the core meanwhile.
        let _one = i.planner.lock().unwrap_or_else(|e| e.into_inner());
        let mut live = self.with(|b, _| Self::live_keys(b));
        let from = i.log.committed(crate::intake::PLANNER);
        if let Ok(pending) = i.log.read(from, usize::MAX) {
            for (_, e) in pending {
                if let crate::log::LogEvent::TransferAdmitted { record, .. } = e {
                    live.insert(record.stored.a);
                    live.insert(record.stored.b);
                }
            }
        } else {
            return 0;
        }
        let n = crate::blob::sweep(&*i.store, &live, i.gc_grace);
        i.note(|st| st.swept += n as u64);
        n
    }

    /// Applies every finished verdict (the owner's loop calls this; a waiting request does too).
    pub fn pump(&self) {
        let Some(pool) = self.pool.as_ref() else { return };
        let mut g = self.inner.lock().unwrap();
        let before = g.b.jobs_seq();
        let now = (self.clock)();
        let mut got = false;
        for v in pool.drain() {
            let key = (v.job.tid, v.job.mid);
            let (w, c) = (v.waited.as_millis() as Ms, v.took.as_millis() as Ms);
            let r = g.b.finish_proof_timed(now, v.job, v.ok, Some(w), Some(c));
            g.verdicts.insert(key, r);
            got = true;
        }
        if got {
            g.b.poll(now);
            g.route_notices();
            while g.verdicts.len() > VERDICTS_MAX {
                g.verdicts.pop_first();
            }
            self.changed.notify_all();
        } else if g.b.jobs_seq() != before {
            self.changed.notify_all();
        }
    }

    /// Several disjoint proven roots for one block (ruling 4).
    pub fn candidates(&self, max: usize) -> Vec<crate::bundler::Candidate> {
        self.inner.lock().unwrap().b.candidates(max)
    }

    fn submit_pooled(&self, pool: &Arc<dyn VerdictSource + Send + Sync>, tid: TaskId, mid: MinerId, proof: Vec<u8>, rtt: Option<Ms>) -> Result<WorkResult, ApiError> {
        {
            let mut g = self.inner.lock().unwrap();
            let now = (self.clock)();
            g.b.miner_seen(now, mid, rtt);
            let before = g.b.jobs_seq();
            match g.b.admit_proof(now, tid, mid, proof) {
                Err(r) => {
                    g.b.poll(now);
                    g.route_notices();
                    if g.b.jobs_seq() != before {
                        self.changed.notify_all();
                    }
                    return Ok(r);
                }
                Ok(p) => {
                    if pool.try_submit(p).is_err() {
                        return Err(ApiError::new(wire::codes::BUSY, "verifier queue full; retry"));
                    }
                }
            }
        }
        let until = std::time::Instant::now() + self.verify_wait;
        loop {
            self.pump();
            let g = self.inner.lock().unwrap();
            let mut g = g;
            if let Some(r) = g.verdicts.remove(&(tid, mid)) {
                return Ok(r);
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(ApiError::new(wire::codes::BUSY, "verification still running; the verdict applies when it finishes"));
            }
            let _ = self.changed.wait_timeout(g, left.min(Duration::from_millis(50))).unwrap();
        }
    }

    /// Runs `f` on the core under the lock, then wakes long-polls if ready tasks appeared.
    pub fn with<R>(&self, f: impl FnOnce(&mut Bundler<V>, Ms) -> R) -> R {
        let mut g = self.inner.lock().unwrap();
        let before = g.b.jobs_seq();
        let r = f(&mut g.b, (self.clock)());
        g.route_notices();
        if g.b.jobs_seq() != before {
            self.changed.notify_all();
        }
        r
    }

    /// Timers and the assembler; the owner calls this on its clock (see `Bundler::next_timer`) and
    /// after chain events. Returns the tasks pushed to push miners, for the caller's stratum.
    pub fn tick(&self) -> Vec<Assignment> {
        let r = self.with(|b, now| b.poll(now));
        // Blobs of transfers mined, expired or dropped since the last sweep (when an intake is set).
        self.sweep_blobs(false);
        r
    }

    fn task(b: &Bundler<V>, a: &Assignment, inputs_url: &str) -> wire::BundleTask {
        let n = &b.nodes[&a.node];
        let to_wire = |c: statement::Cells| wire::Cells { depth: c.depth, auth_mode: c.auth_mode, count: c.count, content: Hash32(c.content), attr: Hash32(c.attr), proofs: c.proofs };
        let inputs = b.inputs(a.node);
        // The tree of the node as this copy proves it: its pair's record list, or (an Internal copy,
        // before the pair is designated) the shape with no record claimed.
        let tree = match a.desig {
            Some(d) => n.desigs[d as usize].bound.tree.clone(),
            None => b.bind_pair(a.node, &vec![], &vec![]).tree,
        };
        let cells = match a.desig {
            Some(_) => statement::node_cells(&tree, &inputs, n.mode),
            None => statement::cells_open(&tree, &inputs, n.mode),
        };
        let children = if n.is_sub() { n.leaves.iter().map(|l| wire::Child::Leaf { lpi: Hash32(l.lpi), public: leaf_public_bytes(b, l, n.mode).map(Bytes) }).collect() } else { n.kids.iter().map(|k| wire::Child::Node { digest: Hash32(b.nodes[k].bound.as_ref().unwrap().digest), cells: to_wire(b.cells_of(*k)) }).collect() };
        let (kind, half, slot) = match a.kind {
            TaskKind::A => (wire::TaskKind::AJob, None, wire::Slot::A),
            TaskKind::BInternal(h) => (wire::TaskKind::BInternal, Some(h), if h == 0 { wire::Slot::I1 } else { wire::Slot::I2 }),
            TaskKind::BTop => (wire::TaskKind::BTop, None, wire::Slot::T),
        };
        let id = wire_id(a.task, a.miner, a.copy);
        // The partner of an A or Top copy: the other member of its pair (L2).
        let partner = a.desig.and_then(|d| {
            n.tasks.iter().filter(|t| **t != a.task).filter_map(|t| b.tasks.get(t)).filter(|t| t.paired()).find_map(|t| t.leases.iter().position(|l| l.desig == Some(d)).map(|i| wire_id(t.id, t.leases[i].miner, i as u32)))
        });
        // C-28 gap 2: an Internal copy carries the cells known now; the rest come by notice.
        let (known, pending) = match a.kind {
            TaskKind::BInternal(h) => {
                let own = statement::rec_cell(&a.payout);
                let slot = 1 + (h as usize & 1);
                let live = n.desigs.iter().rev().find(|d| !d.void).map(|d| statement::record_cells(&d.bound.tree)).filter(|c| c[slot] == own);
                match live {
                    Some(c) => (Some(c.map(Hash32)), vec![]),
                    None => {
                        let mut c = [[0u8; 32]; 4];
                        c[slot] = own;
                        let two = n.tasks.iter().filter(|t| b.tasks.get(t).is_some_and(|t| matches!(t.kind, TaskKind::BInternal(_)))).count() > 1;
                        let mut p = vec![wire::Slot::A];
                        if two {
                            p.push(if slot == 1 { wire::Slot::I2 } else { wire::Slot::I1 });
                        }
                        p.push(wire::Slot::T);
                        (Some(c.map(Hash32)), p)
                    }
                }
            }
            _ => (None, vec![]),
        };
        let blobs = Self::inputs(b, a.task);
        let flags: Vec<Option<(u64, u64)>> = n.leaves.iter().map(|l| Some((l.fee, l.class_fee))).collect();
        wire::BundleTask {
            node: Hash32(a.statement),
            kind,
            level: a.depth,
            class: a.class,
            critical: a.critical,
            auth_mode: a.auth_mode,
            statement: wire::Statement { digest: Hash32(a.statement), cells: to_wire(cells), children, half },
            inputs: blobs.iter().map(|(name, data)| wire::InputRef { name: name.clone(), url: format!("{inputs_url}/{id}/{name}"), sha256: data.sha256(), bytes: data.len() }).collect(),
            lease: wire::Lease { deadline_ms: a.deadline_ms, lease_ms: a.deadline_ms - a.issued_ms },
            payout: wire::Payout {
                script: Bytes(a.payout.clone()),
                slot,
                rec: Hash32(statement::rec_cell(&a.payout)),
                records: a.desig.map(|_| statement::record_cells(&tree).map(Hash32)),
                partner,
                known,
                pending,
                est_pay: statement::est_pay(&tree, &flags, a.kind),
            },
            work: statement::work(&tree, a.kind),
            task_id: id,
        }
    }

    /// The inputs a task's prover needs: wallet proofs of its leaves, its children's proofs, or
    /// the node's internal proofs.
    /// Stored wallet proofs are named by key and length: the lease path never reads them.
    fn inputs(b: &Bundler<V>, tid: TaskId) -> Vec<(String, Input)> {
        let Some(t) = b.tasks.get(&tid) else { return vec![] };
        let n = &b.nodes[&t.node];
        let mut out = Vec::new();
        let range = match t.kind {
            TaskKind::A => 0..n.arity(),
            TaskKind::BInternal(h) => statement::half_range(n.arity(), h).unwrap_or(0..0),
            TaskKind::BTop => {
                // The verified Internal proofs (the copies that won, whose cells the list names).
                for x in n.tasks.iter().map(|x| &b.tasks[x]) {
                    if let (TaskKind::BInternal(h), Some(p)) = (x.kind, &x.proof) {
                        out.push((format!("internal{h}.b"), Input::Bytes(p.clone())));
                    }
                }
                return out;
            }
        };
        let sys = if t.kind == TaskKind::A { "a" } else { "b" };
        for i in range {
            if n.is_sub() {
                let proofs = b.mempool.entries.get(&n.leaves[i].nf1).and_then(|e| e.proofs.as_ref());
                match proofs {
                    Some(HeldProofs::Inline(p)) => out.push((format!("leaf{i}.{sys}"), Input::Bytes(if sys == "a" { p.a.clone() } else { p.b.clone() }))),
                    Some(HeldProofs::Stored(s)) => {
                        let (k, n) = if sys == "a" { (s.a, s.len[0]) } else { (s.b, s.len[1]) };
                        out.push((format!("leaf{i}.{sys}"), Input::Stored(k, n)));
                    }
                    None => {}
                }
            } else if let Some(c) = b.nodes.get(&n.kids[i]) {
                let p = if sys == "a" { &c.proof_a } else { &c.proof_b };
                if let Some(p) = p {
                    out.push((format!("child{i}.{sys}"), Input::Bytes(p.clone())));
                }
            }
        }
        out
    }

    /// `task.miner.copy`, or `task.miner` as before the copy index: the task and the miner. A proof
    /// is held to the miner's latest copy of the task whichever copy its id names.
    fn parse_id(id: &str) -> Option<(TaskId, MinerId)> {
        let (t, rest) = id.split_once('.')?;
        let m = match rest.split_once('.') {
            Some((m, c)) => {
                c.parse::<u32>().ok()?;
                m
            }
            None => rest,
        };
        Some((TaskId(t.parse().ok()?), MinerId(m.parse().ok()?)))
    }
}

impl<V: ProofVerifier + DepositCheck + Send + 'static> BundlerApi for CoreApi<V> {
    fn submit_transfer(&self, req: wire::SubmitTransfer) -> Result<wire::SubmitTransferReply, ApiError> {
        let (transfer, proof_a, proof_b) = match req {
            // DIFF: the core does not parse transactions. The node takes a leaf transaction through
            // `sendrawtransaction`, and hands the core its leaf transfer with `Bundler::submit_transfer`.
            wire::SubmitTransfer::Leaf { .. } | wire::SubmitTransfer::Deposit { .. } => return Err(ApiError::new(wire::codes::INVALID_PARAMS, "routes leaf and deposit: the node decodes the transaction and submits its transfer to the bundler core")),
            wire::SubmitTransfer::Bundle { transfer, proof_a, proof_b } => (transfer.0, proof_a.0, proof_b.0),
        };
        let refuse = |nf1: Option<Nf>, r| wire::SubmitTransferReply { nf1: Hash32(nf1.unwrap_or([0; 32])), route: wire::Route::Bundle, accepted: false, reason: Some(r) };
        let Ok(rec) = statement::split_record(&transfer) else { return Ok(refuse(None, wire::TransferRefusal::Malformed)) };
        if rec.transfer.flags() & FLAG_LEAFFEE != 0 {
            return Ok(refuse(Some(rec.transfer.nf[0]), wire::TransferRefusal::WrongRoute));
        }
        let s = Submission { transfer: rec.transfer.encode(), vout: rec.vout, vin: rec.vin, proofs: WalletProofs { a: proof_a, b: proof_b } };
        let r = self.with(|b, now| {
            let r = b.submit_transfer(now, s, Source(0));
            b.poll(now);
            r
        });
        let reason = admit_reason(r.outcome);
        Ok(wire::SubmitTransferReply { nf1: Hash32(r.nf1.unwrap_or([0; 32])), route: wire::Route::Bundle, accepted: r.accepted(), reason })
    }

    fn reserve_check(&self, route: wire::Route, record: &[u8], proof_len: [u64; 2]) -> Result<Hash32, (Option<Hash32>, wire::TransferRefusal)> {
        // Capacity: the planner's lag at its bound means an upload would be refused busy anyway.
        if self.intake.as_ref().is_some_and(|i| i.log.lag(crate::intake::PLANNER) >= i.max_lag) {
            return Err((None, wire::TransferRefusal::Busy));
        }
        let rec = statement::split_record(record).map_err(|_| (None, wire::TransferRefusal::Malformed))?;
        let nf = Some(Hash32(rec.transfer.nf[0]));
        let leaf = rec.transfer.flags() & FLAG_LEAFFEE != 0;
        // The route the upload will name: leaf transfers carry LEAFFEE, deposits and bundle-only ones do not.
        if leaf != (route == wire::Route::Leaf) || (route == wire::Route::Deposit) != (rec.transfer.value_balance < 0) {
            return Err((nf, wire::TransferRefusal::WrongRoute));
        }
        let bytes = rec.transfer.encode();
        let r = self.with(|b, _| b.mempool.cheap_check(&b.cfg, &b.chain, &bytes, rec.vout.as_deref(), &rec.vin, proof_len));
        match r {
            Ok(nf1) => Ok(Hash32(nf1)),
            Err((n, a)) => Err((n.map(Hash32).or(nf), admit_reason(a).unwrap_or(wire::TransferRefusal::Malformed))),
        }
    }

    fn transfer_stage(&self, nf1: &Hash32) -> Option<wire::TransferStage> {
        Some(match self.with(|b, _| b.stage(&nf1.0))? {
            TransferStage::Admitted => wire::TransferStage { stage: wire::Stage::Admitted, cut_at_ms: None },
            TransferStage::Proving => wire::TransferStage { stage: wire::Stage::Proving, cut_at_ms: None },
            TransferStage::Cut { cut_at_ms } => wire::TransferStage { stage: wire::Stage::Cut, cut_at_ms: Some(cut_at_ms) },
            TransferStage::Delivered { cut_at_ms } => wire::TransferStage { stage: wire::Stage::Delivered, cut_at_ms },
        })
    }

    fn transfer_status(&self, nf1: &Hash32) -> Result<wire::TransferStatus, ApiError> {
        let (status, txid) = self.with(|b, _| (b.status(&nf1.0), b.mempool.mined_txid.get(&nf1.0).copied()));
        Ok(match status {
            TransferStatus::Unknown => wire::TransferStatus::Unknown,
            TransferStatus::Announced | TransferStatus::Pending => wire::TransferStatus::Pending { verifying: false },
            TransferStatus::InCandidate => wire::TransferStatus::InBundleCandidate,
            // The txid the node reported for the block's transfer (the bundle's for a bundled one).
            TransferStatus::Mined { height } => wire::TransferStatus::Mined { height, txid: Hash32(txid.unwrap_or([0; 32])) },
            TransferStatus::Dropped(r) => wire::TransferStatus::Dropped {
                reason: match r {
                    DropReason::Expired => wire::DropReason::Expired,
                    DropReason::ModeChange => wire::DropReason::ModeChange,
                    DropReason::BadProof => wire::DropReason::BadProof,
                    DropReason::NullifierSpent => wire::DropReason::ConflictMined,
                    DropReason::Replaced => wire::DropReason::Evicted,
                    DropReason::AnchorLost => wire::DropReason::Reorg,
                },
            },
        })
    }

    fn bundle_template(&self, req: &wire::TemplateRequest) -> Result<wire::BundleTemplate, ApiError> {
        if !statement::payout_script_ok(&req.payout.0) {
            return Err(ApiError::new(wire::codes::BAD_PAYOUT, "the payout script is not a record template (spec section 15.2)"));
        }
        let mut g = self.inner.lock().unwrap();
        if !g.b.cfg.node_bundle {
            return Err(ApiError::new(wire::codes::NOT_BUNDLING, "this node is not bundling"));
        }
        let now = (self.clock)();
        let mid = match g.by_script.get(&req.payout.0) {
            Some(m) => *m,
            None => {
                g.next_miner += 1;
                let mid = MinerId(g.next_miner);
                g.by_script.insert(req.payout.0.clone(), mid);
                // A pull miner: never pushed to. Until it declares slots it is taken for one card
                // (`Config::undeclared_slots`): what it cannot start now stays in the bundler's
                // queue for any free prover, instead of waiting in its own queue on a running lease.
                let (slots, slots_a, slots_b) = g.b.cfg.undeclared_slots;
                g.b.register_miner(now, MinerInfo { id: mid, payout: req.payout.0.clone(), system_a: true, system_b: true, slots, slots_a, slots_b, relay: 0, rtt_ms: 0, push: false });
                mid
            }
        };
        // Registration fields (contract §3.6, C-25) on any call: a miner may change them at any time.
        let declares = req.slots.is_some() || req.slots_a.is_some() || req.slots_b.is_some();
        let first_declaration = declares && g.declared.insert(mid);
        if let Some(m) = g.b.miners.get(&mid) {
            let mut info = m.info.clone();
            if first_declaration {
                // A miner that declares its slots is held to them alone: a field it leaves out is no
                // limit (255), as before `Config::undeclared_slots`.
                (info.slots, info.slots_a, info.slots_b) = (u8::MAX, u8::MAX, u8::MAX);
            }
            info.system_a = req.system_a.unwrap_or(info.system_a);
            info.system_b = req.system_b.unwrap_or(info.system_b);
            info.slots = req.slots.unwrap_or(info.slots);
            info.slots_a = req.slots_a.unwrap_or(info.slots_a);
            info.slots_b = req.slots_b.unwrap_or(info.slots_b);
            g.b.register_miner(now, info);
        }
        let want = |k: TaskKind, level: u8| {
            let wk = match k {
                TaskKind::A => wire::TaskKind::AJob,
                TaskKind::BInternal(_) => wire::TaskKind::BInternal,
                TaskKind::BTop => wire::TaskKind::BTop,
            };
            req.kinds.as_ref().map_or(true, |ks| ks.contains(&wk)) && req.max_level.map_or(true, |m| level <= m)
        };
        let before = g.b.jobs_seq();
        let ahead = g.b.cfg.prepared_max as usize;
        let got = g.b.pull_ahead(now, mid, req.max_tasks.unwrap_or(1) as usize, &want, ahead);
        let tasks = got.iter().map(|a| Self::task(&g.b, a, &self.inputs_url)).collect();
        g.route_notices();
        if g.b.jobs_seq() != before {
            self.changed.notify_all();
        }
        Ok(wire::BundleTemplate { longpollid: g.b.jobs_seq().to_string(), tasks, ready: g.b.ready_tasks() as u32 })
    }

    fn longpoll_id(&self) -> String {
        self.inner.lock().unwrap().b.jobs_seq().to_string()
    }

    fn wait_tasks(&self, id: &str, timeout: Duration) -> bool {
        let g = self.inner.lock().unwrap();
        // Prover liveness: a long-poll is held at most a third of `miner_silence_ms`, so a live prover
        // waiting in one is heard from well within the deadline (an early empty reply with the same
        // `longpollid` is the protocol's own "nothing changed": the prover polls again).
        let silence = g.b.cfg.miner_silence_ms;
        let timeout = if silence > 0 { timeout.min(Duration::from_millis(silence / 3)) } else { timeout };
        let (g, _) = self.changed.wait_timeout_while(g, timeout, |i| i.b.jobs_seq().to_string() == id).unwrap();
        g.b.jobs_seq().to_string() != id
    }

    fn submit_work(&self, req: wire::SubmitWork) -> Result<wire::SubmitWorkReply, ApiError> {
        let refused = |r| Ok(wire::SubmitWorkReply { task_id: req.task_id.clone(), verdict: wire::Verdict::Refused, reason: Some(r), unlocked: vec![] });
        let Some((tid, mid)) = Self::parse_id(&req.task_id) else { return refused(wire::WorkRefusal::Unknown) };
        // DIFF: the relay fetches a `proof_url`; the core takes the bytes.
        let Some(proof) = req.proof.as_ref().map(|p| p.0.clone()) else { return Err(ApiError::new(wire::codes::INVALID_PARAMS, "proof_url: the relay fetches the proof and submits its bytes")) };
        if proof.len() > params::PROOF_BYTES_MAX as usize || req.proof_sha256.as_ref().is_some_and(|h| *h != sha256(&proof)) {
            return refused(wire::WorkRefusal::Invalid);
        }
        let rtt = req.latency.as_ref().map(|l| l.rtt_ms as Ms);
        let r = if let Some(pool) = self.pool.clone() {
            self.submit_pooled(&pool, tid, mid, proof, rtt)?
        } else { self.with(|b, now| {
            b.miner_seen(now, mid, rtt);
            let r = b.submit_proof(now, tid, mid, proof);
            b.poll(now);
            r
        }) };
        match r {
            WorkResult::Accepted { unlocked, .. } => Ok(wire::SubmitWorkReply { task_id: req.task_id.clone(), verdict: wire::Verdict::Accepted, reason: None, unlocked: unlocked.iter().map(|t| t.0.to_string()).collect() }),
            // DIFF: the core never answers `Late`: a proof that verifies first is accepted even after
            // its lease ran out (prover-market design D-4).
            WorkResult::Refused(x) => refused(match x {
                CoreRefusal::Invalid => wire::WorkRefusal::Invalid,
                CoreRefusal::Unknown => wire::WorkRefusal::Unknown,
                CoreRefusal::Dead => wire::WorkRefusal::Dead,
                CoreRefusal::Duplicate => wire::WorkRefusal::Duplicate,
                CoreRefusal::Expired => wire::WorkRefusal::Expired,
            }),
        }
    }

    fn notices(&self, payout: &Bytes, after: u64) -> Result<wire::BundleNotices, ApiError> {
        let mut g = self.inner.lock().unwrap();
        g.route_notices();
        let Some(mid) = g.by_script.get(&payout.0).copied() else { return Ok(wire::BundleNotices { notices: vec![] }) };
        // Prover liveness: a prover reading its notices is heard from (oboro reads them every 0.5 s).
        let now = (self.clock)();
        g.b.miner_seen(now, mid, None);
        let notices = g.notices.get(&mid).map_or(vec![], |(_, q)| q.iter().filter(|n| n.seq > after).cloned().collect());
        Ok(wire::BundleNotices { notices })
    }

    fn leave(&self, payout: &Bytes) -> Result<bool, ApiError> {
        let mut g = self.inner.lock().unwrap();
        let Some(mid) = g.by_script.remove(&payout.0) else { return Ok(false) };
        g.b.remove_miner(mid);
        g.b.poll((self.clock)());
        g.route_notices();
        g.notices.remove(&mid);
        self.changed.notify_all();
        Ok(true)
    }

    fn bundle_inputs(&self, task_id: &str) -> Result<wire::BundleInputs, ApiError> {
        let Some((tid, mid)) = Self::parse_id(task_id) else { return Err(ApiError::new(wire::codes::INVALID_PARAMS, "no such task")) };
        let mut g = self.inner.lock().unwrap();
        if !g.b.tasks.contains_key(&tid) || !g.b.nodes.get(&g.b.tasks[&tid].node).is_some_and(|n| !matches!(n.state, NodeState::Dead(_))) {
            return Err(ApiError::new(wire::codes::INVALID_PARAMS, "no such task"));
        }
        // Prover liveness: fetching a task's inputs is hearing from the prover the task id names,
        // only if that prover was leased the task (a made-up id is no contact).
        if g.b.tasks[&tid].leases.iter().any(|l| l.miner == mid) {
            let now = (self.clock)();
            g.b.miner_seen(now, mid, None);
        }
        let list = Self::inputs(&g.b, tid);
        drop(g);
        // Stored wallet proofs are read from the blob store off the core's lock, checked against their key.
        let mut inputs = Vec::with_capacity(list.len());
        for (name, data) in list {
            let data = match data {
                Input::Bytes(d) => d,
                Input::Stored(k, _) => {
                    let store = self.intake.as_ref().map(|i| i.store.clone());
                    let got = store.as_deref().map(|s: &dyn BlobStore| s.get(&k));
                    match got {
                        Some(Ok(Some(d))) => {
                            if let Some(i) = &self.intake {
                                let n = d.len() as u64;
                                i.note(|st| st.proof_bytes_read += n);
                            }
                            d
                        }
                        _ => return Err(ApiError::new(wire::codes::INTERNAL, format!("input {name} unavailable"))),
                    }
                }
            };
            inputs.push(wire::InputBlob { name, sha256: sha256(&data), data: Bytes(data) });
        }
        Ok(wire::BundleInputs { task_id: task_id.to_string(), inputs })
    }

    fn candidate_bundle(&self) -> Result<Option<wire::CandidateBundle>, ApiError> {
        let g = self.inner.lock().unwrap();
        Ok(g.b.candidate().map(candidate_to_wire))
    }

    fn candidate_bundles(&self, max: usize) -> Result<Vec<wire::CandidateBundle>, ApiError> {
        Ok(self.candidates(max).into_iter().map(candidate_to_wire).collect())
    }
}

pub fn candidate_to_wire(c: crate::bundler::Candidate) -> wire::CandidateBundle {
    wire::CandidateBundle {
            root: Hash32(c.root),
            // DIFF: the core builds the Yugen field of the bundle transaction (section 15.1), not the
            // transaction; the node wraps it and fills `txid`.
            txid: Hash32([0; 32]),
            transfers: c.transfers,
            fees: c.fees,
            record_run: c.record_run.iter().map(|(s, v)| wire::RunOutput { script: Bytes(s.clone()), value: *v }).collect(),
            w5: wire::W5Term { bundle_weight: c.bundle_bytes + c.proof_bytes.0 + c.proof_bytes.1, run_bytes: c.run_bytes, limit: params::BLOCK_WEIGHT_MAX - params::LEAF_RESERVE },
            tx: Bytes(c.field),
            proof_a: Bytes(c.proof_a),
            proof_b: Bytes(c.proof_b),
    }
}

/// A leaf's public input as a depth-0 Internal prover takes it (contract revision 4): the 345
/// bytes of `leaf_pi_bytes`, sent only when they hash to the leaf's `lpi` (a body not yet
/// received has none).
fn leaf_public_bytes<V: ProofVerifier + DepositCheck>(b: &Bundler<V>, l: &crate::node::Leaf, mode: u8) -> Option<Vec<u8>> {
    let r = &l.rec;
    let (public, lpi) = statement::leaf_public(&r.transfer, r.vout.as_deref().unwrap_or_default(), &r.anchor, b.cfg.branch_id, b.cfg.network, mode);
    (lpi == l.lpi).then(|| yugen_ref::bundle::leaf_pi_bytes(&public))
}

/// The wire reason for the core's admission outcome (`None`: accepted).
pub fn admit_reason(a: Admit) -> Option<wire::TransferRefusal> {
    match a {
        Admit::Accepted { .. } => None,
        Admit::AlreadyHeld => Some(wire::TransferRefusal::Duplicate),
        Admit::Refused(x) => Some(match x {
            Refusal::Malformed | Refusal::Deposit => wire::TransferRefusal::Malformed,
            Refusal::WrongRoute => wire::TransferRefusal::WrongRoute,
            Refusal::FeeTooLow => wire::TransferRefusal::FeeTooLow,
            Refusal::AnchorWindow => wire::TransferRefusal::AnchorWindow,
            Refusal::Spent => wire::TransferRefusal::Spent,
            Refusal::Conflict => wire::TransferRefusal::Conflict,
            Refusal::BadProof => wire::TransferRefusal::BadProof,
        }),
    }
}
