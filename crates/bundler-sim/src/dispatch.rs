//! The dispatch-order study (`docs/dispatch-order.md`): one pool planning toward each block deadline
//! as `yugen-bundlerd` does (deadline cut, `cap_flight_max` 4, threshold 1, at most `per_block` roots
//! a block through one serial courier), push provers with one slot each, blocks every
//! `block_ms` exactly, task times drawn from distributions fitted to the fast testnet's figures.
//! Mock proofs. Every figure it produces is SIMULATED.

use crate::samples::Rng;
use bundler_core::testkit;
use bundler_core::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use yugen_ref::params;

/// Task times in seconds. System A uniform in `a`; System B log-normal around its median, clipped.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    pub a: (f64, f64),
    /// (median, sigma of ln, min, max).
    pub b_internal: (f64, f64, f64, f64),
    pub b_top: (f64, f64, f64, f64),
    /// The bundler's check of one proof (median, sigma, min, max).
    pub check: (f64, f64, f64, f64),
}

/// The fast testnet's figures (2026-12): System A 12-17 s, System B Internal median 19.7 s (max
/// about 37 s), Top 14.2 s, the bundler's check 0.6 s median.
pub const FASTNET: Times = Times { a: (12.0, 17.0), b_internal: (19.7, 0.2, 13.0, 37.0), b_top: (14.2, 0.15, 10.0, 30.0), check: (0.6, 0.3, 0.2, 3.0) };

#[derive(Clone, Copy, Debug)]
pub enum Arrivals {
    /// `n` transfers 1 s after the first block.
    Burst(u64),
    /// Poisson arrivals at `rate` a second for `secs` seconds from 1 s after the first block.
    Stream { rate: f64, secs: f64 },
}

#[derive(Clone, Debug)]
pub struct DParams {
    pub seed: u64,
    pub provers: u32,
    pub arrivals: Arrivals,
    pub order: DispatchOrder,
    pub times: Times,
    pub block_ms: Ms,
    pub deliver_margin_ms: Ms,
    pub root_check_ms: Ms,
    pub submit_ms: Ms,
    pub per_block: usize,
    pub max_bundle: usize,
    /// One prover goes silent (takes tasks, never answers) at this time after the first block.
    pub kill_at_ms: Option<Ms>,
    /// Blocks simulated at most after the first one.
    pub blocks_max: u32,
}

impl Default for DParams {
    fn default() -> Self {
        DParams { seed: 1, provers: 4, arrivals: Arrivals::Burst(220), order: DispatchOrder::LeafFirst, times: FASTNET, block_ms: 75_000, deliver_margin_ms: 5_000, root_check_ms: 3_000, submit_ms: 500, per_block: 4, max_bundle: 1_500, kill_at_ms: None, blocks_max: 40 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DReport {
    /// Transfers mined in each block after the first.
    pub per_block: Vec<u64>,
    /// Bundles mined in each block.
    pub bundles: Vec<usize>,
    /// For each delivered cap root: ms from its plan (the cut) to its acceptance by the node.
    pub cut_to_deliver_ms: Vec<Ms>,
    /// Prover time idle over the run (to the last transfer mined), as a share of the provers' time.
    pub idle_share: f64,
    /// Submission to the block that mined it, in seconds, over every transfer mined.
    pub latency_p50_s: f64,
    pub latency_max_s: f64,
    pub submitted: u64,
    pub mined: u64,
    /// Seconds from the first submission to the block that mined the last transfer.
    pub done_s: Option<f64>,
    pub leases_expired: u64,
    pub copies_issued: u64,
}

/// A candidate's transfers: `(nf, cm, live)`.
type Leaves = Vec<([Nf; 2], [B48; 2], bool)>;

enum Ev {
    Submit,
    Done(Assignment),
    Arrive(Assignment),
    Courier { root: B32, node: NodeId, leaves: Leaves },
    Block,
    Timer,
    Kill,
}

struct DSim {
    p: DParams,
    rng: Rng,
    rng_work: Rng,
    b: Bundler<MockVerifier>,
    now: Ms,
    seq: u64,
    heap: BinaryHeap<(Reverse<Ms>, Reverse<u64>)>,
    evs: BTreeMap<u64, Ev>,
    timer: Option<Ms>,
    /// Per prover: tasks proving and those waiting for its slot (a one-prover pair).
    running: BTreeMap<MinerId, BTreeSet<TaskId>>,
    queue: BTreeMap<MinerId, Vec<Assignment>>,
    /// Per prover: busy ms so far, and when it went silent.
    busy_ms: BTreeMap<MinerId, Ms>,
    dead: Option<(MinerId, Ms)>,
    submit_ms: BTreeMap<Nf, Ms>,
    sent: u64,
    seen: BTreeSet<B32>,
    courier_free: Ms,
    this_block: usize,
    pooled: Vec<(NodeId, Leaves)>,
    block0: Ms,
    rep: DReport,
    latencies: Vec<f64>,
    last_mined_ms: Ms,
}

fn ms(s: f64) -> Ms {
    (s * 1000.0).round() as Ms
}

impl DSim {
    fn at(&mut self, t: Ms, e: Ev) {
        self.seq += 1;
        self.heap.push((Reverse(t), Reverse(self.seq)));
        self.evs.insert(self.seq, e);
    }

    fn lognormal(&mut self, (median, sigma, lo, hi): (f64, f64, f64, f64)) -> f64 {
        // Box-Muller.
        let z = (-2.0 * self.rng.unit().ln()).sqrt() * (2.0 * std::f64::consts::PI * self.rng.unit()).cos();
        (median * (sigma * z).exp()).clamp(lo, hi)
    }

    fn prove_s(&mut self, kind: TaskKind) -> f64 {
        match kind {
            TaskKind::A => self.p.times.a.0 + (self.p.times.a.1 - self.p.times.a.0) * self.rng.unit(),
            TaskKind::BInternal(_) => self.lognormal(self.p.times.b_internal),
            TaskKind::BTop => self.lognormal(self.p.times.b_top),
        }
    }

    fn start(&mut self, a: Assignment) {
        if self.dead.is_some_and(|d| d.0 == a.miner) {
            return; // silent: takes the task, never answers
        }
        let prove = ms(self.prove_s(a.kind));
        let check = ms(self.lognormal(self.p.times.check));
        self.running.entry(a.miner).or_default().insert(a.task);
        *self.busy_ms.entry(a.miner).or_default() += prove;
        self.at(self.now + prove, Ev::Done(a.clone()));
        self.at(self.now + prove + check, Ev::Arrive(a));
    }

    fn after(&mut self) {
        let now = self.now;
        let alive: Vec<MinerId> = self.b.miners.keys().copied().filter(|m| self.dead.is_none_or(|d| d.0 != *m)).collect();
        for m in alive {
            self.b.miner_seen(now, m, None);
        }
        for a in self.b.poll(now) {
            let busy = self.b.miners[&a.miner].busy.clone();
            let run = self.running.entry(a.miner).or_default();
            run.retain(|t| busy.contains(t));
            if run.is_empty() {
                self.start(a);
            } else {
                self.queue.entry(a.miner).or_default().push(a);
            }
        }
        for c in self.b.candidates(self.p.per_block * 4) {
            if self.this_block >= self.p.per_block || self.seen.contains(&c.root) || c.transfers < 1 {
                continue;
            }
            self.seen.insert(c.root);
            self.courier_free = self.courier_free.max(now) + self.p.root_check_ms + self.p.submit_ms;
            let t = self.courier_free;
            self.at(t, Ev::Courier { root: c.root, node: c.node, leaves: c.leaves });
            self.this_block += 1;
        }
        if let Some(t) = self.b.next_timer(now) {
            if self.timer.is_none_or(|x| x <= now || t < x) {
                self.timer = Some(t);
                self.at(t, Ev::Timer);
            }
        }
    }

    fn freed(&mut self, miner: MinerId, task: TaskId) {
        let busy = self.b.miners.get(&miner).map(|m| m.busy.clone()).unwrap_or_default();
        let run = self.running.entry(miner).or_default();
        run.remove(&task);
        run.retain(|t| busy.contains(t));
        if !run.is_empty() {
            return;
        }
        let q = self.queue.entry(miner).or_default();
        while !q.is_empty() {
            let a = q.remove(0);
            if busy.contains(&a.task) {
                self.start(a);
                return;
            }
        }
    }

    fn block(&mut self) {
        let mut applied = Vec::new();
        let mut n = 0u64;
        let bundles = self.pooled.len();
        for (_, leaves) in std::mem::take(&mut self.pooled) {
            for (nf, cm, _) in leaves {
                applied.push(AppliedTransfer { nf, cm, txid: [0; 32] });
                if let Some(s) = self.submit_ms.remove(&nf[0]) {
                    self.latencies.push((self.now - s) as f64 / 1000.0);
                    self.last_mined_ms = self.now;
                    n += 1;
                }
            }
        }
        self.rep.per_block.push(n);
        self.rep.bundles.push(bundles);
        self.rep.mined += n;
        let h = self.b.chain.tip + 1;
        self.b.block_connected(self.now, &testkit::block(h, 0, applied));
        self.this_block = 0;
        self.at(self.now + self.p.block_ms, Ev::Block);
    }

    fn done(&self) -> bool {
        let all = match self.p.arrivals {
            Arrivals::Burst(n) => self.sent >= n,
            Arrivals::Stream { secs, .. } => self.now >= self.block0 + 1_000 + ms(secs),
        };
        all && self.submit_ms.is_empty()
    }
}

/// One run.
pub fn run(p: DParams) -> DReport {
    let mut cfg = Config {
        max_bundle_transfers: p.max_bundle,
        deadline_cut: true,
        cap_flight_max: 4,
        block_interval_ms: p.block_ms,
        deliver_margin_ms: p.deliver_margin_ms,
        dispatch_order: p.order,
        ..Config::default()
    };
    let t = p.times;
    cfg.predicted = TaskTimes { a_ms: ms((t.a.0 + t.a.1) / 2.0), b_internal_ms: ms(t.b_internal.0), b_top_ms: ms(t.b_top.0) };
    cfg.handoff_ms = ms(t.check.0);
    cfg.assumed_root_proof_bytes = Some((875_309, 713_602));
    let tip = params::ACTIVATION_HEIGHT + 300;
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, tip);
    for i in 0..p.provers {
        b.register_miner(0, testkit::miner(i));
    }
    let seed = p.seed;
    let mut s = DSim {
        rng: Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x6469_7370),
        rng_work: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x776f_726b),
        p,
        b,
        now: 1_000,
        seq: 0,
        heap: BinaryHeap::new(),
        evs: BTreeMap::new(),
        timer: None,
        running: BTreeMap::new(),
        queue: BTreeMap::new(),
        busy_ms: BTreeMap::new(),
        dead: None,
        submit_ms: BTreeMap::new(),
        sent: 0,
        seen: BTreeSet::new(),
        courier_free: 0,
        this_block: 0,
        pooled: vec![],
        block0: 1_000,
        rep: DReport::default(),
        latencies: vec![],
        last_mined_ms: 0,
    };
    // The first block: the deadline is known from here.
    let h = s.b.chain.tip + 1;
    s.b.block_connected(s.now, &testkit::block(h, 0, vec![]));
    let start = s.block0 + 1_000;
    s.at(s.block0 + s.p.block_ms, Ev::Block);
    match s.p.arrivals {
        Arrivals::Burst(_) => s.at(start, Ev::Submit),
        Arrivals::Stream { rate, .. } => {
            let g = s.rng_work.exp(1.0 / rate);
            s.at(start + ms(g), Ev::Submit);
        }
    }
    if let Some(k) = s.p.kill_at_ms {
        s.at(s.block0 + k, Ev::Kill);
    }
    let end = s.block0 + s.p.blocks_max as Ms * s.p.block_ms;
    while let Some((Reverse(t), Reverse(seq))) = s.heap.pop() {
        if t > end {
            break;
        }
        s.now = t;
        match s.evs.remove(&seq).unwrap() {
            Ev::Submit => match s.p.arrivals {
                Arrivals::Burst(n) => {
                    submit(&mut s, n);
                }
                Arrivals::Stream { rate, secs } => {
                    if s.now <= start + ms(secs) {
                        submit(&mut s, 1);
                        let g = s.rng_work.exp(1.0 / rate);
                        let next = s.now + ms(g).max(1);
                        s.at(next, Ev::Submit);
                    }
                }
            },
            Ev::Done(a) => {
                if s.dead.is_some_and(|d| d.0 == a.miner) {
                    continue;
                }
                s.b.miner_released(s.now, a.miner, a.task);
                s.freed(a.miner, a.task);
            }
            Ev::Arrive(a) => {
                if s.dead.is_some_and(|d| d.0 == a.miner) {
                    continue;
                }
                s.b.submit_proof(s.now, a.task, a.miner, testkit::prove(&a, 64));
            }
            Ev::Courier { root, node, leaves } => {
                if s.b.bundle_delivered(s.now, &root) {
                    if let Some(n) = s.b.nodes.get(&node).filter(|n| n.merge_kind == Some(MergeKind::Cap)) {
                        s.rep.cut_to_deliver_ms.push(s.now - n.created_ms);
                    }
                    s.pooled.push((node, leaves));
                }
            }
            Ev::Block => {
                s.block();
                if s.done() {
                    break;
                }
            }
            Ev::Timer => s.timer = None,
            Ev::Kill => {
                // The prover with the lowest id that is proving now goes silent.
                let m = s.running.iter().find(|(_, r)| !r.is_empty()).map(|(m, _)| *m).unwrap_or(MinerId(0));
                s.dead = Some((m, s.now));
            }
        }
        s.after();
    }
    finish(s)
}

fn submit(s: &mut DSim, n: u64) {
    for i in s.sent..s.sent + n {
        let t = testkit::transfer(s.p.seed << 32 | i, 0, s.b.chain.tip, false);
        let sub = testkit::submission(&s.b, &t, 64);
        let r = s.b.submit_transfer(s.now, sub, Source(0));
        assert!(r.accepted(), "{r:?}");
        s.submit_ms.insert(t.nf[0], s.now);
    }
    s.sent += n;
    s.rep.submitted += n;
}

fn finish(mut s: DSim) -> DReport {
    let span_end = if s.submit_ms.is_empty() { s.last_mined_ms } else { s.now };
    let span0 = s.block0 + 1_000;
    let mut alive_ms = 0;
    let mut busy = 0;
    for i in 0..s.p.provers {
        let m = MinerId(i);
        let until = s.dead.filter(|d| d.0 == m).map_or(span_end, |d| d.1.min(span_end));
        alive_ms += until.saturating_sub(span0);
        busy += s.busy_ms.get(&m).copied().unwrap_or(0).min(until.saturating_sub(span0));
    }
    s.rep.idle_share = 1.0 - busy as f64 / alive_ms.max(1) as f64;
    s.latencies.sort_by(|a, b| a.total_cmp(b));
    if !s.latencies.is_empty() {
        s.rep.latency_p50_s = s.latencies[s.latencies.len() / 2];
        s.rep.latency_max_s = *s.latencies.last().unwrap();
    }
    if s.submit_ms.is_empty() && s.rep.mined > 0 {
        s.rep.done_s = Some((s.last_mined_ms - (s.block0 + 1_000)) as f64 / 1000.0);
    }
    s.rep.leases_expired = s.b.stats.leases_expired;
    s.rep.copies_issued = s.b.stats.copies_issued;
    s.rep
}
