//! The simulation: wallets, pools with their own bundler and miners, Poisson blocks, relay of
//! pending transfers and of finished roots. Deterministic for a seed. Mock proofs throughout.
//! Every figure this produces is SIMULATED, from measured task records where stated.

use crate::samples::{Rng, Samples};
use bundler_core::testkit;
use bundler_core::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::Arc;
use yugen_ref::params;
use yugen_ref::transfer::Transfer;

#[derive(Clone, Debug)]
pub struct Params {
    pub seed: u64,
    pub pools: usize,
    /// Miners a pool, each with `slots` tasks in flight.
    pub miners: usize,
    pub slots: u8,
    /// Of a miner's slots, the most System A and System B tasks at once (`None`: no limit of its own).
    pub slots_a: Option<u8>,
    pub slots_b: Option<u8>,
    /// Transfers a second, network-wide (Poisson arrivals).
    pub rate: f64,
    /// Share of each fee class 0 to 3.
    pub class_mix: [f64; 4],
    pub duration_s: f64,
    pub block_mean_s: f64,
    /// Seconds between a verified output and its dependents seeing it (assumed 0.5).
    pub handoff_s: f64,
    /// Relay of a pending transfer from the pool it was submitted to, to the others (TP-1).
    pub ptx_latency_s: f64,
    /// Relay of a finished root (about 1.6 MB) to the other pools (TP-6).
    pub root_latency_s: f64,
    /// System B prove times are multiplied by this (1.0 = as measured).
    pub b_factor: f64,
    pub cfg: Config,
    /// All `n` transfers at time 0, no blocks: stop when one root holds them all.
    pub burst: Option<usize>,
    /// Each miner's round trip to its relay is drawn uniformly from this range (ms).
    pub rtt_ms: (u64, u64),
    /// The miners of a pool pay to this many distinct scripts (miner `i` to script `i mod n`).
    pub payees: Option<usize>,
    /// Every copy pays a script never used before (each miner takes a fresh address a task).
    pub fresh_payees: bool,
    /// Share of copies a miner takes and never returns (its slot frees at the normal time).
    pub drop_rate: f64,
    /// A one-slot miner holding both members of a pair proves the Top before the A (the order the
    /// leases were sized for before decision C-24). Off, the default: the A first, the order `poll`
    /// lists them in. Env `SIM_TOP_FIRST=1` turns it on.
    pub top_first: bool,
    /// Autoscaling: at each `(seconds, miners)` the pool's registered miners become `miners`. New
    /// miners register; leaving miners alternate between deregistering (`remove_miner`) and going
    /// silent (registered, never answering again: their leases run out, C-27).
    pub scale: Vec<(f64, usize)>,
    /// Every `silent_every`-th leaving miner goes silent, the others deregister (0: none silent).
    pub silent_every: u64,
    /// Every miner still answering is heard from this often (a prover reads its notices every
    /// 0.5 s, or waits in a long-poll the bundler answers within a third of its silence deadline):
    /// the prover liveness rule (`Config::miner_silence_ms`) sees a silent miner only. 0: miners
    /// are heard from only when they return a proof.
    pub heartbeat_s: f64,
    /// Burst mode: done when every transfer is under a proven root, one root or several (a burst
    /// above one bundle's 4,096 transfers at `BUNDLE_DEPTH_MAX` 5), not only one candidate.
    pub done_when_rooted: bool,
}

impl Default for Params {
    fn default() -> Self {
        Params { seed: 1, pools: 1, miners: 80, slots: 1, slots_a: None, slots_b: None, rate: 20.0, class_mix: [0.7, 0.15, 0.1, 0.05], duration_s: 1800.0, block_mean_s: 75.0, handoff_s: 0.5, ptx_latency_s: 0.2, root_latency_s: 2.0, b_factor: 1.0, cfg: Config::default(), burst: None, rtt_ms: (0, 0), payees: None, fresh_payees: false, drop_rate: 0.0, top_first: std::env::var("SIM_TOP_FIRST").is_ok(), scale: vec![], silent_every: 2, heartbeat_s: 0.5, done_when_rooted: false }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ClassStat {
    pub submitted: u64,
    pub confirmed: u64,
    pub mean_s: f64,
    pub p50_s: f64,
    pub p95_s: f64,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub blocks: u64,
    pub bundles_own: u64,
    pub bundles_foreign: u64,
    pub empty_blocks: u64,
    pub submitted: u64,
    pub confirmed: u64,
    /// Submitted at least two block intervals before the end and still unconfirmed.
    pub backlog: u64,
    pub per_block_mean: f64,
    pub per_block_max: u64,
    pub classes: [ClassStat; 4],
    pub dead_weight_bytes: u64,
    pub bundle_bytes: u64,
    /// Sums over the pools.
    pub stats: Stats,
    pub jobs: u64,
    pub cap_jobs: u64,
    /// Burst mode: seconds from the first task to the verified root over all transfers.
    pub burst_wall_s: Option<f64>,
    pub max_depth: u8,
    /// Over the bundles mined: the most transfers, record-run outputs (distinct paid scripts) and
    /// W5 bytes (bundle transaction, proofs, run) of one bundle.
    pub max_bundle_transfers: u32,
    pub max_run: usize,
    pub max_w5_bytes: u64,
    pub run_outputs: u64,
    /// Autoscaling: miners registered after the start, deregistered, and gone silent.
    pub miners_joined: u64,
    pub miners_left: u64,
    pub miners_silent: u64,
    /// Burst mode: proven roots holding the burst when it was done.
    pub roots: usize,
    /// Burst mode: transfers in each of those roots, largest first.
    pub root_transfers: Vec<usize>,
}

enum Ev {
    Submit,
    Ptx { pool: usize, tx: usize },
    /// The miner's slot is free.
    Done { pool: usize, a: Assignment },
    /// The proof is verified and known to the bundler.
    Arrive { pool: usize, a: Assignment },
    Block,
    Root { pool: usize, root: Arc<Candidate> },
    Timer { pool: usize },
    Scale { miners: usize },
    /// The miners of the pool that still answer are heard from (`Params::heartbeat_s`).
    Heartbeat { pool: usize },
}

struct Tx {
    t: Transfer,
    class: u8,
    submit_ms: Ms,
    confirmed_ms: Option<Ms>,
}

struct Pool {
    b: Bundler<MockVerifier>,
    foreign: Vec<Arc<Candidate>>,
    timer: Option<Ms>,
}

pub struct Sim<'a> {
    p: Params,
    samples: &'a Samples,
    /// Three independent streams, so that runs with one seed share their wallets and their blocks
    /// whatever the pools' miners do: the workload, the chain, and the task times.
    rng_work: Rng,
    rng_chain: Rng,
    rng: Rng,
    now: Ms,
    seq: u64,
    heap: BinaryHeap<(Reverse<Ms>, Reverse<u64>)>,
    evs: BTreeMap<u64, Ev>,
    pools: Vec<Pool>,
    txs: Vec<Tx>,
    by_nf: BTreeMap<Nf, usize>,
    applied: BTreeSet<Nf>,
    tip: u32,
    rep: Report,
    per_block: Vec<u64>,
    fresh: u64,
    /// By (pool, miner): the tasks its slots are proving and those waiting for a slot of it.
    cards: BTreeMap<(usize, MinerId), CardRun>,
    /// Autoscaling: per pool, the miners registered and answering, in joining order; the next index.
    active: Vec<Vec<MinerId>>,
    next_miner: Vec<usize>,
    /// Miners that left (deregistered or silent): their work is never returned.
    gone: BTreeSet<(usize, MinerId)>,
    leaves: u64,
}

/// A miner's card: at most `slots` tasks proving at once; the rest wait their turn (a one-prover
/// pair on a busy card). A task the bundler has cancelled is abandoned at once.
#[derive(Default)]
struct CardRun {
    running: BTreeSet<TaskId>,
    queue: std::collections::VecDeque<(Assignment, crate::samples::Rec, bool)>,
}

fn ms(s: f64) -> Ms {
    (s * 1000.0).round() as Ms
}

impl<'a> Sim<'a> {
    pub fn new(p: Params, samples: &'a Samples) -> Self {
        let tip = params::ACTIVATION_HEIGHT + 300;
        let mut rng = Rng(p.seed.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x7975_6765_6e);
        let mut pools = Vec::new();
        for pi in 0..p.pools {
            let mut cfg = p.cfg.clone();
            cfg.order_salt[0] = pi as u8; // each node has its own order salt
            cfg.handoff_ms = ms(p.handoff_s);
            cfg.assumed_root_proof_bytes = Some((875_309, 713_602));
            cfg.reorg_cache_blocks = cfg.reorg_cache_blocks.min(6); // no reorganisation is simulated
            let mut b = Bundler::new(cfg, MockVerifier);
            testkit::seed_chain(&mut b, tip);
            for mi in 0..p.miners {
                let mut info = testkit::miner((pi * 100_000 + mi) as u32);
                if let Some(n) = p.payees {
                    info.payout = testkit::script((pi * 100_000 + mi % n.max(1)) as u32);
                }
                info.slots = p.slots;
                info.slots_a = p.slots_a.unwrap_or(u8::MAX);
                info.slots_b = p.slots_b.unwrap_or(u8::MAX);
                info.rtt_ms = p.rtt_ms.0 + if p.rtt_ms.1 > p.rtt_ms.0 { rng.below(p.rtt_ms.1 - p.rtt_ms.0 + 1) } else { 0 };
                b.register_miner(0, info);
            }
            pools.push(Pool { b, foreign: vec![], timer: None });
        }
        let rng_work = Rng(p.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x776f_726b);
        let rng_chain = Rng(p.seed.wrapping_mul(0xd1b5_4a32_d192_ed03) ^ 0x6368_6169_6e);
        let active = (0..p.pools).map(|pi| (0..p.miners).map(|mi| MinerId((pi * 100_000 + mi) as u32)).collect()).collect();
        let next_miner = vec![p.miners; p.pools];
        Sim { p, samples, rng_work, rng_chain, rng, now: 0, seq: 0, heap: BinaryHeap::new(), evs: BTreeMap::new(), pools, txs: vec![], by_nf: BTreeMap::new(), applied: BTreeSet::new(), tip, rep: Report::default(), per_block: vec![], fresh: 0, cards: BTreeMap::new(), active, next_miner, gone: BTreeSet::new(), leaves: 0 }
    }

    fn at(&mut self, t: Ms, e: Ev) {
        self.seq += 1;
        self.heap.push((Reverse(t), Reverse(self.seq)));
        self.evs.insert(self.seq, e);
    }

    fn class(&mut self) -> u8 {
        let x = self.rng_work.unit();
        let mut acc = 0.0;
        for (c, w) in self.p.class_mix.iter().enumerate() {
            acc += w;
            if x <= acc {
                return c as u8;
            }
        }
        0
    }

    fn submit(&mut self) {
        let class = self.class();
        let i = self.txs.len();
        let t = testkit::transfer(self.p.seed << 32 | i as u64, class, self.tip, false);
        self.by_nf.insert(t.nf[0], i);
        self.txs.push(Tx { t, class, submit_ms: self.now, confirmed_ms: None });
        self.rep.submitted += 1;
        self.rep.classes[class as usize].submitted += 1;
        let home = self.rng_work.below(self.p.pools as u64) as usize;
        for pool in 0..self.p.pools {
            let d = if pool == home { 0 } else { ms(self.p.ptx_latency_s) };
            self.at(self.now + d, Ev::Ptx { pool, tx: i });
        }
    }

    /// Everything a pool does after an event: push tasks, relay a root, set its timer.
    fn after(&mut self, pi: usize) {
        let now = self.now;
        let mut polled = self.pools[pi].b.poll(now);
        if self.p.top_first {
            // One miner given both members of a pair proves the Top first (`poll` lists the A first).
            for i in 0..polled.len() {
                if polled[i].kind == TaskKind::A {
                    if let Some(j) = (i + 1..polled.len()).find(|&j| polled[j].kind == TaskKind::BTop && polled[j].miner == polled[i].miner && polled[j].node == polled[i].node) {
                        polled.swap(i, j);
                    }
                }
            }
        }
        for a in polled {
            if self.gone.contains(&(pi, a.miner)) {
                continue; // a silent miner takes the task and never answers
            }
            let r = self.samples.draw(&mut self.rng, a.kind, a.depth, a.arity as usize);
            if self.p.fresh_payees {
                self.fresh += 1;
                self.pools[pi].b.set_miner_payout(a.miner, testkit::script(0x8000_0000 | self.fresh as u32));
            }
            let dropped = self.p.drop_rate > 0.0 && self.rng.unit() < self.p.drop_rate;
            // The card proves at most `slots` tasks at once: a task given beyond that (the second
            // member of a one-prover pair) waits for a slot of this card. Cancelled tasks are abandoned.
            let m = &self.pools[pi].b.miners[&a.miner];
            let slots = (m.info.slots as usize).max(1);
            let card = self.cards.entry((pi, a.miner)).or_default();
            card.running.retain(|t| m.busy.contains(t));
            if card.running.len() < slots {
                self.start(pi, a, r, dropped);
            } else {
                card.queue.push_back((a, r, dropped));
            }
        }
        if self.p.pools > 1 {
            if let Some(c) = self.pools[pi].b.relay_decision(now) {
                let c = Arc::new(c);
                for other in (0..self.p.pools).filter(|o| *o != pi) {
                    self.at(now + ms(self.p.root_latency_s), Ev::Root { pool: other, root: c.clone() });
                }
            }
        }
        self.pools[pi].b.drain_events();
        if let Some(t) = self.pools[pi].b.next_timer(now) {
            if self.pools[pi].timer.map_or(true, |x| x <= now || t < x) {
                self.pools[pi].timer = Some(t);
                self.at(t, Ev::Timer { pool: pi });
            }
        }
    }

    /// The card starts proving `a` now: its slot is busy for fetch, prove and serialize.
    fn start(&mut self, pi: usize, a: Assignment, r: crate::samples::Rec, dropped: bool) {
        let f = if a.kind == TaskKind::A { 1.0 } else { self.p.b_factor };
        let rtt = self.pools[pi].b.miners[&a.miner].info.rtt_ms;
        let done = self.now + rtt / 2 + ms(r.fetch + r.prove * f + r.ser);
        self.cards.entry((pi, a.miner)).or_default().running.insert(a.task);
        self.at(done, Ev::Done { pool: pi, a: a.clone() });
        if !dropped {
            self.at(done + rtt / 2 + ms(r.verify + self.p.handoff_s), Ev::Arrive { pool: pi, a });
        }
    }

    /// A slot of the card is free: the tasks waiting for it start, those cancelled meanwhile do not.
    fn slot_freed(&mut self, pi: usize, miner: MinerId, task: TaskId) {
        let Some(m) = self.pools[pi].b.miners.get(&miner) else { return };
        let (slots, busy) = ((m.info.slots as usize).max(1), m.busy.clone());
        let card = self.cards.entry((pi, miner)).or_default();
        card.running.remove(&task);
        card.running.retain(|t| busy.contains(t));
        while self.cards[&(pi, miner)].running.len() < slots {
            let Some((a, r, dropped)) = self.cards.get_mut(&(pi, miner)).unwrap().queue.pop_front() else { break };
            if busy.contains(&a.task) {
                self.start(pi, a, r, dropped);
            }
        }
    }

    /// Autoscaling: the registered miners of every pool become `n`.
    fn scale(&mut self, n: usize) {
        for pi in 0..self.p.pools {
            while self.active[pi].len() < n {
                let mi = self.next_miner[pi];
                self.next_miner[pi] += 1;
                let mut info = testkit::miner((pi * 100_000 + mi) as u32);
                if let Some(k) = self.p.payees {
                    info.payout = testkit::script((pi * 100_000 + mi % k.max(1)) as u32);
                }
                info.slots = self.p.slots;
                info.slots_a = self.p.slots_a.unwrap_or(u8::MAX);
                info.slots_b = self.p.slots_b.unwrap_or(u8::MAX);
                info.rtt_ms = self.p.rtt_ms.0 + if self.p.rtt_ms.1 > self.p.rtt_ms.0 { self.rng.below(self.p.rtt_ms.1 - self.p.rtt_ms.0 + 1) } else { 0 };
                let id = info.id;
                self.pools[pi].b.register_miner(self.now, info);
                self.active[pi].push(id);
                self.rep.miners_joined += 1;
            }
            while self.active[pi].len() > n {
                let id = self.active[pi].pop().unwrap();
                self.gone.insert((pi, id));
                self.cards.remove(&(pi, id));
                self.leaves += 1;
                if self.p.silent_every == 0 || self.leaves % self.p.silent_every != 0 {
                    self.pools[pi].b.miner_seen(self.now, id, None);
                    self.pools[pi].b.remove_miner(id);
                    self.rep.miners_left += 1;
                } else {
                    self.rep.miners_silent += 1;
                }
            }
            self.after(pi);
        }
    }

    fn block(&mut self) {
        let w = self.rng_chain.below(self.p.pools as u64) as usize;
        let h = self.tip + 1;
        let live_fees = |c: &Candidate, applied: &BTreeSet<Nf>| -> u64 {
            if c.last_height < h {
                return 0;
            }
            let n = c.leaves.iter().filter(|l| !applied.contains(&l.0[0])).count() as u64;
            // Fees by class are not in the snapshot's leaves: weigh by the live share of the root's fees.
            if c.live_transfers == 0 { 0 } else { c.fees * n / c.live_transfers as u64 }
        };
        let mut best: Option<(u64, bool, Arc<Candidate>)> = self.pools[w].b.candidate().map(|c| (live_fees(&c, &self.applied), true, Arc::new(c)));
        for f in &self.pools[w].foreign {
            let fees = live_fees(f, &self.applied);
            if best.as_ref().map_or(true, |b| fees > b.0) {
                best = Some((fees, false, f.clone()));
            }
        }
        let mut applied = Vec::new();
        let mut bundles = Vec::new();
        self.rep.blocks += 1;
        match best.filter(|b| b.0 > 0) {
            Some((_, own, c)) => {
                if own { self.rep.bundles_own += 1 } else { self.rep.bundles_foreign += 1 }
                self.rep.bundle_bytes += c.bundle_bytes;
                self.rep.max_bundle_transfers = self.rep.max_bundle_transfers.max(c.transfers);
                self.rep.max_run = self.rep.max_run.max(c.record_run.len());
                self.rep.max_w5_bytes = self.rep.max_w5_bytes.max(c.weight());
                self.rep.run_outputs += c.record_run.len() as u64;
                bundles.push(c.root);
                self.rep.max_depth = self.rep.max_depth.max(c.depth);
                for (nf, cm, _) in &c.leaves {
                    if self.applied.insert(nf[0]) {
                        applied.push(AppliedTransfer { nf: *nf, cm: *cm, txid: [0; 32] });
                        let tx = &mut self.txs[self.by_nf[&nf[0]]];
                        tx.confirmed_ms = Some(self.now);
                    } else {
                        self.rep.dead_weight_bytes += 232;
                    }
                }
            }
            None => self.rep.empty_blocks += 1,
        }
        self.per_block.push(applied.len() as u64);
        self.tip = h;
        let mut b = testkit::block(h, 0, applied);
        b.bundles = bundles;
        for pi in 0..self.p.pools {
            self.pools[pi].b.block_connected(self.now, &b);
            let applied = &self.applied;
            self.pools[pi].foreign.retain(|c| c.last_height > h && c.leaves.iter().filter(|l| !applied.contains(&l.0[0])).count() * 2 >= c.leaves.len());
            self.after(pi);
        }
        let gap = self.rng_chain.exp(self.p.block_mean_s);
        self.at(self.now + ms(gap).max(1), Ev::Block);
    }

    pub fn run(mut self) -> Report {
        let end = ms(self.p.duration_s);
        if let Some(n) = self.p.burst {
            // Every transfer is in the mempool before the first pass of the assembler.
            for i in 0..n {
                let t = testkit::transfer(self.p.seed << 32 | i as u64, 0, self.tip, false);
                self.by_nf.insert(t.nf[0], i);
                let s = testkit::submission(&self.pools[0].b, &t, 64);
                self.pools[0].b.submit_transfer(0, s, Source(0));
                self.txs.push(Tx { t, class: 0, submit_ms: 0, confirmed_ms: None });
            }
            self.after(0);
        } else {
            let g = self.rng_work.exp(1.0 / self.p.rate);
            self.at(ms(g), Ev::Submit);
            let b = self.rng_chain.exp(self.p.block_mean_s);
            self.at(ms(b), Ev::Block);
        }
        for (t, n) in self.p.scale.clone() {
            self.at(ms(t), Ev::Scale { miners: n });
        }
        if self.p.heartbeat_s > 0.0 {
            for pool in 0..self.p.pools {
                self.at(ms(self.p.heartbeat_s), Ev::Heartbeat { pool });
            }
        }
        while let Some((Reverse(t), Reverse(seq))) = self.heap.pop() {
            if t > end {
                break;
            }
            self.now = t;
            match self.evs.remove(&seq).unwrap() {
                Ev::Submit => {
                    self.submit();
                    let g = self.rng_work.exp(1.0 / self.p.rate);
                    self.at(self.now + ms(g).max(1), Ev::Submit);
                }
                Ev::Ptx { pool, tx } => {
                    let s = testkit::submission(&self.pools[pool].b, &self.txs[tx].t, 64);
                    self.pools[pool].b.submit_transfer(self.now, s, Source(0));
                    self.after(pool);
                }
                Ev::Done { pool, a } if self.gone.contains(&(pool, a.miner)) => {}
                Ev::Arrive { pool, a } if self.gone.contains(&(pool, a.miner)) => {}
                Ev::Scale { miners } => self.scale(miners),
                Ev::Done { pool, a } => {
                    self.pools[pool].b.miner_released(self.now, a.miner, a.task);
                    self.slot_freed(pool, a.miner, a.task);
                    self.after(pool);
                }
                Ev::Arrive { pool, a } => {
                    self.pools[pool].b.submit_proof(self.now, a.task, a.miner, testkit::prove(&a, 64));
                    if let Some(n) = self.p.burst {
                        if self.pools[pool].b.candidate().is_some_and(|c| c.transfers as usize == n) {
                            self.rep.burst_wall_s = Some(self.now as f64 / 1000.0);
                            self.rep.max_depth = self.pools[pool].b.candidate().unwrap().depth;
                            self.rep.roots = 1;
                            self.rep.root_transfers = vec![n];
                            break;
                        }
                        if self.p.done_when_rooted {
                            let b = &self.pools[pool].b;
                            let roots: Vec<_> = b.nodes.values().filter(|x| x.parent.is_none() && x.state == bundler_core::node::NodeState::Proven).collect();
                            if roots.iter().map(|x| x.leaves.len()).sum::<usize>() == n {
                                self.rep.burst_wall_s = Some(self.now as f64 / 1000.0);
                                self.rep.max_depth = roots.iter().map(|x| x.depth).max().unwrap_or(0);
                                self.rep.roots = roots.len();
                                self.rep.root_transfers = roots.iter().map(|x| x.leaves.len()).collect();
                                self.rep.root_transfers.sort_unstable_by(|a, b| b.cmp(a));
                                break;
                            }
                        }
                    }
                    self.after(pool);
                }
                Ev::Block => self.block(),
                Ev::Root { pool, root } => {
                    self.pools[pool].foreign.retain(|c| c.root != root.root);
                    self.pools[pool].foreign.push(root);
                }
                Ev::Timer { pool } => {
                    self.pools[pool].timer = None;
                    self.after(pool);
                }
                Ev::Heartbeat { pool } => {
                    for id in self.active[pool].clone() {
                        self.pools[pool].b.miner_seen(self.now, id, None);
                    }
                    self.at(self.now + ms(self.p.heartbeat_s).max(1), Ev::Heartbeat { pool });
                }
            }
        }
        if std::env::var("SIM_DEBUG").is_ok() {
            for p in &self.pools {
                let mut by: BTreeMap<String, u32> = BTreeMap::new();
                for n in p.b.nodes.values() {
                    *by.entry(format!("d{} {:?} parent={} kind={:?} n={}", n.depth, n.state, n.parent.is_some(), n.merge_kind, n.leaves.len())).or_default() += 1;
                }
                eprintln!("now={} ready={} cand={:?} {:#?}", self.now, p.b.ready_tasks(), p.b.candidate().map(|c| c.transfers), by);
            }
        }
        self.finish(end)
    }

    fn finish(mut self, end: Ms) -> Report {
        let mut by_class: [Vec<f64>; 4] = Default::default();
        let horizon = end.saturating_sub(ms(2.0 * self.p.block_mean_s));
        for tx in &self.txs {
            match tx.confirmed_ms {
                Some(c) => {
                    by_class[tx.class as usize].push((c - tx.submit_ms) as f64 / 1000.0);
                    self.rep.confirmed += 1;
                }
                None if tx.submit_ms < horizon => self.rep.backlog += 1,
                None => {}
            }
        }
        for (c, v) in by_class.iter_mut().enumerate() {
            v.sort_by(|a, b| a.total_cmp(b));
            let s = &mut self.rep.classes[c];
            s.confirmed = v.len() as u64;
            if !v.is_empty() {
                s.mean_s = v.iter().sum::<f64>() / v.len() as f64;
                s.p50_s = v[v.len() / 2];
                s.p95_s = v[(v.len() * 95 / 100).min(v.len() - 1)];
            }
        }
        if !self.per_block.is_empty() {
            self.rep.per_block_mean = self.per_block.iter().sum::<u64>() as f64 / self.per_block.len() as f64;
            self.rep.per_block_max = *self.per_block.iter().max().unwrap();
        }
        let mut s = Stats::default();
        for p in &self.pools {
            let x = &p.b.stats;
            s.subs_built += x.subs_built;
            s.merges_regular += x.merges_regular;
            s.merges_cap += x.merges_cap;
            s.merges_drain += x.merges_drain;
            s.caps_planned += x.caps_planned;
            s.caps_superseded += x.caps_superseded;
            s.cap_merges_reused += x.cap_merges_reused;
            for i in 0..s.cap_triggers.len() {
                s.cap_triggers[i] += x.cap_triggers[i];
            }
            s.nodes_proven += x.nodes_proven;
            s.nodes_killed_proven += x.nodes_killed_proven;
            s.nodes_killed_unproven += x.nodes_killed_unproven;
            s.nodes_mined += x.nodes_mined;
            s.tasks_mined += x.tasks_mined;
            s.tasks_created += x.tasks_created;
            s.copies_issued += x.copies_issued;
            s.speculative_issued += x.speculative_issued;
            s.reassigned += x.reassigned;
            s.leases_expired += x.leases_expired;
            s.miners_gone += x.miners_gone;
            s.leases_released_silent += x.leases_released_silent;
            s.tasks_done += x.tasks_done;
            s.tasks_done_unpaid_on_chain += x.tasks_done_unpaid_on_chain;
            s.tasks_lost_to_overlap += x.tasks_lost_to_overlap;
            s.transfers_rebundled += x.transfers_rebundled;
            s.relays += x.relays;
            s.pairs_issued += x.pairs_issued;
            s.pairs_speculative += x.pairs_speculative;
            s.reissue_voids += x.reissue_voids;
            s.pairs_lost += x.pairs_lost;
            s.void_proofs += x.void_proofs;
            s.void_work += x.void_work;
            s.void_copies += x.void_copies;
            s.void_ms += x.void_ms;
            s.early_a_pairs += x.early_a_pairs;
            s.early_a_voids += x.early_a_voids;
            s.early_top_gone += x.early_top_gone;
            s.invalid_proofs += x.invalid_proofs;
            s.late_accepted += x.late_accepted;
            s.max_uncapped_wait_ms = s.max_uncapped_wait_ms.max(x.max_uncapped_wait_ms);
        }
        self.rep.jobs = s.subs_built + s.merges_regular + s.merges_cap + s.merges_drain;
        self.rep.cap_jobs = s.merges_cap;
        self.rep.stats = s;
        self.rep
    }
}

/// One burst: `n` transfers at once on one pool with `workers` miners; the seconds to the verified root.
pub fn burst(samples: &Samples, n: usize, workers: usize, handoff_s: f64, b_factor: f64, seed: u64) -> Option<f64> {
    burst_with(samples, n, workers, handoff_s, b_factor, seed, Config::default().early_a)
}

/// [`burst`] with the A-task policy chosen: `early_a` (C-22) or the pair after the Internals (C-18).
pub fn burst_with(samples: &Samples, n: usize, workers: usize, handoff_s: f64, b_factor: f64, seed: u64, early_a: bool) -> Option<f64> {
    burst_cfg(samples, n, workers, handoff_s, b_factor, seed, &Config { early_a, ..Config::default() })
}

/// [`burst`] with the A-task policy fields (`early_a`, `early_a_hold`, `early_a_first`) taken from `policy`.
pub fn burst_cfg(samples: &Samples, n: usize, workers: usize, handoff_s: f64, b_factor: f64, seed: u64, policy: &Config) -> Option<f64> {
    burst_report(samples, n, workers, handoff_s, b_factor, seed, policy).burst_wall_s
}

/// A worker's slots: tasks in flight at once, and the most of each proof system among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub slots: u8,
    pub slots_a: Option<u8>,
    pub slots_b: Option<u8>,
}

impl Default for Card {
    fn default() -> Self {
        Card { slots: 1, slots_a: None, slots_b: None }
    }
}

/// The whole report of one burst.
pub fn burst_report(samples: &Samples, n: usize, workers: usize, handoff_s: f64, b_factor: f64, seed: u64, policy: &Config) -> Report {
    burst_report_card(samples, n, workers, handoff_s, b_factor, seed, policy, Card::default())
}

/// [`burst_report`] on workers with the slots of `card`. The task times are the samples' as they
/// are: give samples measured at the same number of tasks in flight.
#[allow(clippy::too_many_arguments)]
pub fn burst_report_card(samples: &Samples, n: usize, workers: usize, handoff_s: f64, b_factor: f64, seed: u64, policy: &Config, card: Card) -> Report {
    let mut cfg = Config::one_shot();
    cfg.early_a = policy.early_a;
    cfg.early_a_hold = policy.early_a_hold;
    cfg.early_a_first = policy.early_a_first;
    cfg.predicted = policy.predicted;
    cfg.lease_growth_max = policy.lease_growth_max;
    cfg.pair_lease_both = policy.pair_lease_both;
    cfg.lease_kind_floor = policy.lease_kind_floor;
    cfg.miner_silence_ms = policy.miner_silence_ms;
    cfg.spec_dup_copies = 0; // a burst issues every task once
    let p = Params { seed, miners: workers, slots: card.slots, slots_a: card.slots_a, slots_b: card.slots_b, handoff_s, b_factor, cfg, burst: Some(n), duration_s: 3600.0, ..Params::default() };
    Sim::new(p, samples).run()
}

/// The fewest workers whose slowest of `runs` bursts is under `target_s` (bisection).
pub fn workers_needed(samples: &Samples, n: usize, handoff_s: f64, b_factor: f64, target_s: f64, runs: u64) -> Option<(usize, f64)> {
    workers_needed_cfg(samples, n, handoff_s, b_factor, target_s, 1, runs, &Config::default())
}

/// [`workers_needed`] over seeds `seed0 .. seed0 + runs` with the A-task policy of `policy`.
pub fn workers_needed_cfg(samples: &Samples, n: usize, handoff_s: f64, b_factor: f64, target_s: f64, seed0: u64, runs: u64, policy: &Config) -> Option<(usize, f64)> {
    workers_needed_card(samples, n, handoff_s, b_factor, target_s, seed0, runs, policy, Card::default())
}

/// [`workers_needed_cfg`] on workers with the slots of `card`.
#[allow(clippy::too_many_arguments)]
pub fn workers_needed_card(samples: &Samples, n: usize, handoff_s: f64, b_factor: f64, target_s: f64, seed0: u64, runs: u64, policy: &Config, card: Card) -> Option<(usize, f64)> {
    let worst = |w: usize| (seed0..seed0 + runs).map(|s| burst_report_card(samples, n, w, handoff_s, b_factor, s, policy, card).burst_wall_s.unwrap_or(f64::INFINITY)).fold(0.0, f64::max);
    let (mut lo, mut hi) = (1usize, 2048usize);
    if worst(hi) >= target_s {
        return None;
    }
    while lo < hi {
        let mid = (lo + hi) / 2;
        if worst(mid) < target_s { hi = mid } else { lo = mid + 1 }
    }
    Some((lo, worst(lo)))
}

/// Autoscaling (contract §3.6, C-27, C-28): one bundle of `n` transfers at time 0 on one pool whose
/// miners change by `scale` (`(seconds, miners)`, the first entry at 0 s is the start), the policy
/// of [`burst_report`]. Above 4,096 transfers (one root at `BUNDLE_DEPTH_MAX` 5) the burst is done
/// when every transfer is under a proven root (`roots` in the report).
pub fn autoscale_report(samples: &Samples, n: usize, scale: &[(f64, usize)], silent_every: u64, seed: u64, policy: &Config) -> Report {
    autoscale_report_card(samples, n, scale, silent_every, seed, policy, Card::default())
}

/// [`autoscale_report`] on workers with the slots of `card`, and the prover liveness deadline of
/// `policy` (`miner_silence_ms`, 0 = off).
pub fn autoscale_report_card(samples: &Samples, n: usize, scale: &[(f64, usize)], silent_every: u64, seed: u64, policy: &Config, card: Card) -> Report {
    let mut cfg = Config::one_shot();
    cfg.early_a = policy.early_a;
    cfg.early_a_hold = policy.early_a_hold;
    cfg.early_a_first = policy.early_a_first;
    cfg.predicted = policy.predicted;
    cfg.lease_growth_max = policy.lease_growth_max;
    cfg.pair_lease_both = policy.pair_lease_both;
    cfg.lease_kind_floor = policy.lease_kind_floor;
    cfg.miner_silence_ms = policy.miner_silence_ms;
    cfg.spec_dup_copies = 0;
    cfg.max_bundle_transfers = cfg.max_bundle_transfers.max(n);
    let start = scale.first().filter(|x| x.0 == 0.0).map_or(1, |x| x.1);
    let rest: Vec<(f64, usize)> = scale.iter().copied().filter(|x| x.0 > 0.0).collect();
    let p = Params { seed, miners: start, slots: card.slots, slots_a: card.slots_a, slots_b: card.slots_b, handoff_s: 0.5, cfg, burst: Some(n), duration_s: 14_400.0, scale: rest, silent_every, done_when_rooted: n > 4096, ..Params::default() };
    Sim::new(p, samples).run()
}
