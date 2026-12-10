//! The pull-prover study (`bundler-sim pull`, docs/sim.md "Pull provers and card queues"): one pool
//! planning toward each block deadline as `yugen-bundlerd` does, provers that take their work
//! through `getbundletemplate` ([`Bundler::pull_ahead`], as `CoreApi` calls it) and read their
//! notices, and a card model in which a job leased but not started waits in the card's own queue.
//! Mock proofs. Every figure it produces is SIMULATED.
//!
//! The prover client modelled (one payout a card, as a prover registers on the wire):
//!
//! - two lanes, System B on the card (`k_b` jobs at once, 2 by default) and System A on the host
//!   (`k_a`, 1); the jobs of a lane share it (processor sharing: two jobs at once each run at half
//!   speed, times `b_gain` for the pair);
//! - each lane calls `getbundletemplate` every `tick_ms` (500 ms) while it has fewer than `k + 1`
//!   jobs started or queued, for at most `2 - held` tasks (held: leased tasks it has not queued
//!   yet), and reads the payout's notices after each call;
//! - a task of the other system goes to the other lane at the end of the tick;
//! - an `expired` or `withdrawn` notice drops a held task whose `task_id` it names; a task already
//!   queued or proving is proved and submitted anyway;
//! - by default it declares no slots, so the bundler registers it with
//!   `Config::undeclared_slots` (255 each before the lease fix, docs/lease-sizing.md).
//!
//! `copy_ids` off models the wire `task_id` before the copy index (`task.prover`): a notice about an
//! earlier copy then names a later copy of the same task leased to the same prover.

use crate::samples::Rng;
use bundler_core::testkit;
use bundler_core::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use yugen_ref::params;

/// A card's job times in seconds when it runs alone: uniform (lo, hi) for A, log-normal
/// (median, sigma of ln, min, max) for B, by depth 0 and deeper.
#[derive(Clone, Copy, Debug)]
pub struct CardTimes {
    pub a_sub: (f64, f64),
    pub a_merge: (f64, f64),
    pub b_internal0: (f64, f64, f64, f64),
    pub b_top0: (f64, f64, f64, f64),
    pub b_internal: (f64, f64, f64, f64),
    pub b_top: (f64, f64, f64, f64),
    /// The bundler's check of one proof (A, B), seconds.
    pub check: (f64, f64),
}

/// Card times near the fast testnet's: a job alone takes about 1 s (A) and a few seconds (B).
pub const CARD: CardTimes = CardTimes {
    a_sub: (1.0, 1.4),
    a_merge: (1.2, 1.8),
    b_internal0: (5.0, 0.25, 2.5, 20.0),
    b_top0: (4.5, 0.2, 2.5, 15.0),
    b_internal: (5.5, 0.25, 2.5, 20.0),
    b_top: (5.0, 0.2, 2.5, 15.0),
    check: (0.2, 0.9),
};

#[derive(Clone, Debug)]
pub struct PParams {
    pub seed: u64,
    pub cards: u32,
    /// Transfers, arriving evenly over `arrive_ms` from `arrive_at_ms` after the first block.
    pub n: u64,
    pub arrive_ms: Ms,
    pub arrive_at_ms: Ms,
    pub times: CardTimes,
    /// Jobs a lane runs at once: System A on the host, System B on the card.
    pub k_a: usize,
    pub k_b: usize,
    /// Throughput of the B lane with two or more jobs at once, relative to one (1.0: none gained).
    pub b_gain: f64,
    pub tick_ms: Ms,
    /// Slots the client declares (`slots`, `slots_a`, `slots_b`); `None`: none, so the bundler
    /// registers it with `Config::undeclared_slots` (as `CoreApi` does).
    pub declared: Option<(u8, u8, u8)>,
    /// The wire `task_id` carries the copy index (`Assignment::copy`). Off: it names the task and the
    /// miner only (the bundler before the copy index), so a notice about an earlier copy drops a
    /// later copy of the same task leased to the same card.
    pub copy_ids: bool,
    /// One card vanishes (no call, no proof, no `leavebundlework`) this long after the first cut.
    pub kill_after_cut_ms: Option<Ms>,
    pub block_ms: Ms,
    pub blocks_max: u32,
    /// The bundler's configuration (deadline cut, predictions, the lease options).
    pub cfg: Config,
}

impl Default for PParams {
    fn default() -> Self {
        let cfg = Config {
            max_bundle_transfers: 4096,
            deadline_cut: true,
            cap_flight_max: 4,
            block_interval_ms: 60_000,
            deliver_margin_ms: 5_000,
            // Run 12's predictions (A 20 s, B Internal 25 s, B Top 24 s).
            predicted: TaskTimes { a_ms: 20_000, b_internal_ms: 25_000, b_top_ms: 24_000 },
            ..Config::default()
        };
        PParams { seed: 1, cards: 4, n: 219, arrive_ms: 20_000, arrive_at_ms: 25_000, times: CARD, k_a: 1, k_b: 2, b_gain: 1.0, tick_ms: 500, declared: None, copy_ids: true, kill_after_cut_ms: Some(100_000), block_ms: 60_000, blocks_max: 60, cfg }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PReport {
    /// Per delivered cap root: ms from its plan (the cut) to its acceptance.
    pub cut_to_deliver_ms: Vec<Ms>,
    /// Transfers in each delivered cap root.
    pub delivered: Vec<u32>,
    pub submitted: u64,
    pub mined: u64,
    /// Leases that ran out on their own clock (`Stats::leases_expired`).
    pub leases_expired: u64,
    /// Of those, leases held by a card still answering.
    pub expired_live: u64,
    pub released_silent: u64,
    pub copies_issued: u64,
    pub tasks_done: u64,
    /// Copies a client dropped on a notice before starting them, and copies it proved that were
    /// not accepted (late, duplicate or withdrawn).
    pub dropped: u64,
    pub wasted_proofs: u64,
    /// The most leases one live card held at once.
    pub max_held: usize,
    /// Seconds from the first transfer to the last one's block, if all were mined.
    pub done_s: Option<f64>,
}

type Leaves = Vec<([Nf; 2], [B48; 2], bool)>;

enum Ev {
    Submit,
    Tick { card: usize, lane: usize },
    LaneDone { card: usize, lane: usize, gen: u64 },
    Arrive { card: usize, a: Assignment },
    Courier { root: B32, node: NodeId, leaves: Leaves },
    Block,
    Timer,
    Kill,
}

struct Job {
    a: Assignment,
    /// Work left, in ms of the job running alone.
    left: f64,
}

#[derive(Default)]
struct Lane {
    held: VecDeque<Assignment>,
    inbox: Vec<Assignment>,
    queue: VecDeque<Assignment>,
    running: Vec<Job>,
    cursor: usize,
    last: Ms,
    gen: u64,
}

struct Card {
    mid: MinerId,
    lanes: [Lane; 2],
    notices: Vec<Notice>,
    dead: bool,
}

struct PSim {
    p: PParams,
    rng: Rng,
    b: Bundler<MockVerifier>,
    now: Ms,
    seq: u64,
    heap: BinaryHeap<(Reverse<Ms>, Reverse<u64>)>,
    evs: BTreeMap<u64, Ev>,
    timer: Option<Ms>,
    cards: Vec<Card>,
    by_mid: BTreeMap<MinerId, usize>,
    submit_ms: BTreeMap<Nf, Ms>,
    sent: u64,
    seen: BTreeSet<B32>,
    courier_free: Ms,
    this_block: usize,
    pooled: Vec<(NodeId, Leaves)>,
    first_cut: Option<Ms>,
    killed: bool,
    rep: PReport,
    last_mined_ms: Ms,
    start_ms: Ms,
}

fn ms(s: f64) -> Ms {
    (s * 1000.0).round() as Ms
}

/// The lane of a task: 0 System A, 1 System B.
fn lane_of(k: TaskKind) -> usize {
    if k == TaskKind::A { 0 } else { 1 }
}

impl PSim {
    fn at(&mut self, t: Ms, e: Ev) {
        self.seq += 1;
        self.heap.push((Reverse(t), Reverse(self.seq)));
        self.evs.insert(self.seq, e);
    }

    fn lognormal(&mut self, (median, sigma, lo, hi): (f64, f64, f64, f64)) -> f64 {
        let z = (-2.0 * self.rng.unit().ln()).sqrt() * (2.0 * std::f64::consts::PI * self.rng.unit()).cos();
        (median * (sigma * z).exp()).clamp(lo, hi)
    }

    fn job_ms(&mut self, a: &Assignment) -> f64 {
        let t = self.p.times;
        let s = match (a.kind, a.depth) {
            (TaskKind::A, 0) => t.a_sub.0 + (t.a_sub.1 - t.a_sub.0) * self.rng.unit(),
            (TaskKind::A, _) => t.a_merge.0 + (t.a_merge.1 - t.a_merge.0) * self.rng.unit(),
            (TaskKind::BInternal(_), 0) => self.lognormal(t.b_internal0),
            (TaskKind::BInternal(_), _) => self.lognormal(t.b_internal),
            (TaskKind::BTop, 0) => self.lognormal(t.b_top0),
            (TaskKind::BTop, _) => self.lognormal(t.b_top),
        };
        s * 1000.0
    }

    /// Every notice the bundler made goes to its card's list (both lanes read it).
    fn route_notices(&mut self) {
        for n in self.b.drain_notices() {
            // A silent release goes to a vanished card only: every expired notice to a live card
            // is a lease that ran out on its own clock.
            if n.kind == NoticeKind::Expired && self.by_mid.get(&n.miner).is_some_and(|c| !self.cards[*c].dead) {
                self.rep.expired_live += 1;
            }
            if let Some(c) = self.by_mid.get(&n.miner).copied() {
                self.cards[c].notices.push(n);
            }
        }
    }

    /// The jobs' progress up to now, at the lane's current sharing.
    fn advance(&mut self, c: usize, l: usize) {
        let now = self.now;
        let n = self.cards[c].lanes[l].running.len();
        let speed = self.speed(l, n);
        let lane = &mut self.cards[c].lanes[l];
        let dt = now.saturating_sub(lane.last) as f64;
        for j in lane.running.iter_mut() {
            j.left -= dt * speed;
        }
        lane.last = now;
    }

    fn speed(&self, l: usize, n: usize) -> f64 {
        if n == 0 {
            return 1.0;
        }
        let gain = if l == 1 && n >= 2 { self.p.b_gain } else { 1.0 };
        gain / n as f64
    }

    fn reschedule(&mut self, c: usize, l: usize) {
        let n = self.cards[c].lanes[l].running.len();
        let speed = self.speed(l, n);
        let lane = &mut self.cards[c].lanes[l];
        lane.gen += 1;
        let gen = lane.gen;
        if let Some(left) = lane.running.iter().map(|j| j.left).min_by(|a, b| a.total_cmp(b)) {
            let t = self.now + (left.max(0.0) / speed).ceil() as Ms;
            self.at(t, Ev::LaneDone { card: c, lane: l, gen });
        }
    }

    /// Queued jobs start while the lane has room; taken tasks are queued up to `k + 1`.
    fn fill(&mut self, c: usize, l: usize) {
        let k = if l == 0 { self.p.k_a } else { self.p.k_b };
        self.advance(c, l);
        loop {
            let lane = &mut self.cards[c].lanes[l];
            if lane.running.len() + lane.queue.len() > k {
                break;
            }
            let Some(i) = lane.held.iter().position(|a| lane_of(a.kind) == l) else { break };
            let a = lane.held.remove(i).unwrap();
            lane.queue.push_back(a);
        }
        let mut started = false;
        while self.cards[c].lanes[l].running.len() < k {
            let Some(a) = self.cards[c].lanes[l].queue.pop_front() else { break };
            let left = self.job_ms(&a);
            self.cards[c].lanes[l].running.push(Job { a, left });
            started = true;
        }
        if started {
            self.reschedule(c, l);
        }
    }

    fn tick(&mut self, c: usize, l: usize) {
        if self.cards[c].dead {
            return;
        }
        let now = self.now;
        let mid = self.cards[c].mid;
        let k = if l == 0 { self.p.k_a } else { self.p.k_b };
        let (taken, held) = {
            let lane = &self.cards[c].lanes[l];
            (lane.running.len() + lane.queue.len(), lane.held.len())
        };
        if taken < k + 1 && held < 2 {
            let ahead = self.b.cfg.prepared_max as usize;
            let got = self.b.pull_ahead(now, mid, 2 - held, &|_, _| true, ahead);
            self.cards[c].lanes[l].held.extend(got);
            self.b.poll(now);
        }
        // getbundlenotices
        self.b.miner_seen(now, mid, None);
        self.route_notices();
        let card = &mut self.cards[c];
        let from = card.lanes[l].cursor;
        let copy_ids = self.p.copy_ids;
        let drops: Vec<(TaskId, u32)> = card.notices[from..].iter().filter(|n| matches!(n.kind, NoticeKind::Expired | NoticeKind::Withdrawn)).map(|n| (n.task, n.copy)).collect();
        card.lanes[l].cursor = card.notices.len();
        for (t, copy) in drops {
            let before = card.lanes[l].held.len();
            card.lanes[l].held.retain(|a| a.task != t || (copy_ids && a.copy != copy));
            self.rep.dropped += (before - card.lanes[l].held.len()) as u64;
        }
        // The other system's tasks to the other lane; this lane adopts what it was handed.
        let o = 1 - l;
        let (mine, other): (Vec<_>, Vec<_>) = card.lanes[l].held.drain(..).partition(|a| lane_of(a.kind) == l);
        card.lanes[l].held = mine.into();
        card.lanes[o].inbox.extend(other);
        let inbox = std::mem::take(&mut card.lanes[l].inbox);
        card.lanes[l].held.extend(inbox);
        self.fill(c, l);
        let held_now: usize = self.b.tasks.values().filter(|t| t.leases.iter().any(|x| x.miner == mid && !x.expired && !x.released)).count();
        self.rep.max_held = self.rep.max_held.max(held_now);
        // The client polls at least `tick_ms` apart, from a loop that turns every 100 ms.
        let next = now + self.p.tick_ms + self.rng.below(100);
        self.at(next, Ev::Tick { card: c, lane: l });
    }

    fn lane_done(&mut self, c: usize, l: usize, gen: u64) {
        if self.cards[c].dead || self.cards[c].lanes[l].gen != gen {
            return;
        }
        self.advance(c, l);
        let lane = &mut self.cards[c].lanes[l];
        let Some(i) = lane.running.iter().enumerate().min_by(|x, y| x.1.left.total_cmp(&y.1.left)).map(|x| x.0) else { return };
        let j = lane.running.swap_remove(i);
        let check = ms(if l == 0 { self.p.times.check.0 } else { self.p.times.check.1 });
        self.at(self.now + check, Ev::Arrive { card: c, a: j.a });
        self.fill(c, l);
        self.reschedule(c, l);
    }

    fn after(&mut self) {
        let now = self.now;
        // Pull provers take no push; the outbox is empty for them.
        let _ = self.b.poll(now);
        self.route_notices();
        if self.first_cut.is_none() {
            if let Some(n) = self.b.nodes.values().filter(|n| n.merge_kind == Some(MergeKind::Cap)).map(|n| n.created_ms).min() {
                self.first_cut = Some(n);
                if let Some(k) = self.p.kill_after_cut_ms {
                    self.at(n + k, Ev::Kill);
                }
            }
        }
        for c in self.b.candidates(16) {
            if self.this_block >= 4 || self.seen.contains(&c.root) || c.transfers < 1 {
                continue;
            }
            self.seen.insert(c.root);
            self.courier_free = self.courier_free.max(now) + 3_500 + 550;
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

    fn block(&mut self) {
        let mut applied = Vec::new();
        for (_, leaves) in std::mem::take(&mut self.pooled) {
            for (nf, cm, _) in leaves {
                applied.push(AppliedTransfer { nf, cm, txid: [0; 32] });
                if self.submit_ms.remove(&nf[0]).is_some() {
                    self.last_mined_ms = self.now;
                    self.rep.mined += 1;
                }
            }
        }
        let h = self.b.chain.tip + 1;
        self.b.block_connected(self.now, &testkit::block(h, 0, applied));
        self.this_block = 0;
        self.at(self.now + self.p.block_ms, Ev::Block);
    }
}

/// One run.
pub fn run(p: PParams) -> PReport {
    let mut cfg = p.cfg.clone();
    cfg.block_interval_ms = p.block_ms;
    cfg.handoff_ms = 500;
    cfg.assumed_root_proof_bytes = Some((875_309, 713_602));
    let tip = params::ACTIVATION_HEIGHT + 300;
    let cfg_slots = cfg.undeclared_slots;
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, tip);
    let mut cards = Vec::new();
    let mut by_mid = BTreeMap::new();
    for i in 0..p.cards {
        let mut info = testkit::miner(i);
        // As `CoreApi::bundle_template` registers a pull miner, then the slots it declares.
        info.push = false;
        let (s, sa, sb) = p.declared.unwrap_or(cfg_slots);
        (info.slots, info.slots_a, info.slots_b) = (s, sa, sb);
        b.register_miner(0, info);
        by_mid.insert(MinerId(i), cards.len());
        cards.push(Card { mid: MinerId(i), lanes: [Lane::default(), Lane::default()], notices: vec![], dead: false });
    }
    let seed = p.seed;
    let p_arrive_at = p.arrive_at_ms;
    let mut s = PSim {
        rng: Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x7075_6c6c),
        p,
        b,
        now: 1_000,
        seq: 0,
        heap: BinaryHeap::new(),
        evs: BTreeMap::new(),
        timer: None,
        cards,
        by_mid,
        submit_ms: BTreeMap::new(),
        sent: 0,
        seen: BTreeSet::new(),
        courier_free: 0,
        this_block: 0,
        pooled: vec![],
        first_cut: None,
        killed: false,
        rep: PReport::default(),
        last_mined_ms: 0,
        start_ms: 1_000 + p_arrive_at,
    };
    let h = s.b.chain.tip + 1;
    s.b.block_connected(s.now, &testkit::block(h, 0, vec![]));
    s.at(1_000 + s.p.block_ms, Ev::Block);
    s.at(s.start_ms, Ev::Submit);
    for c in 0..s.cards.len() {
        for l in 0..2 {
            let off = s.rng.below(s.p.tick_ms);
            s.at(s.start_ms + off, Ev::Tick { card: c, lane: l });
        }
    }
    let end = 1_000 + s.p.blocks_max as Ms * s.p.block_ms;
    let gap = s.p.arrive_ms / s.p.n.max(1);
    while let Some((Reverse(t), Reverse(seq))) = s.heap.pop() {
        if t > end {
            break;
        }
        s.now = t;
        match s.evs.remove(&seq).unwrap() {
            Ev::Submit => {
                let i = s.sent;
                let tr = testkit::transfer(seed << 32 | i, 0, s.b.chain.tip, false);
                let sub = testkit::submission(&s.b, &tr, 64);
                let r = s.b.submit_transfer(s.now, sub, Source(0));
                assert!(r.accepted(), "{r:?}");
                s.submit_ms.insert(tr.nf[0], s.now);
                s.sent += 1;
                s.rep.submitted += 1;
                if s.sent < s.p.n {
                    let next = s.now + gap.max(1);
                    s.at(next, Ev::Submit);
                }
            }
            Ev::Tick { card, lane } => s.tick(card, lane),
            Ev::LaneDone { card, lane, gen } => s.lane_done(card, lane, gen),
            Ev::Arrive { card, a } => {
                if s.cards[card].dead {
                    continue;
                }
                let r = s.b.submit_proof(s.now, a.task, a.miner, testkit::prove(&a, 64));
                if !matches!(r, WorkResult::Accepted { .. }) {
                    s.rep.wasted_proofs += 1;
                }
            }
            Ev::Courier { root, node, leaves } => {
                if s.b.bundle_delivered(s.now, &root) {
                    if let Some(n) = s.b.nodes.get(&node).filter(|n| n.merge_kind == Some(MergeKind::Cap)) {
                        s.rep.cut_to_deliver_ms.push(s.now - n.created_ms);
                    }
                    s.rep.delivered.push(leaves.len() as u32);
                    s.pooled.push((node, leaves));
                }
            }
            Ev::Block => {
                if std::env::var("SIM_DEBUG").is_ok() {
                    let st = &s.b.stats;
                    eprintln!("block t={} ready={} leased={} expired={} silent={} done={} sent={} mined={} cut={:?} held={:?}", s.now, s.b.ready_tasks(), s.b.tasks.values().filter(|t| t.leases.iter().any(|l| !l.expired && !l.released)).count(), st.leases_expired, st.leases_released_silent, st.tasks_done, s.sent, s.rep.mined, s.first_cut, s.cards.iter().map(|c| (c.lanes[0].held.len()+c.lanes[0].inbox.len(), c.lanes[0].queue.len(), c.lanes[0].running.len(), c.lanes[1].held.len()+c.lanes[1].inbox.len(), c.lanes[1].queue.len(), c.lanes[1].running.len())).collect::<Vec<_>>());
                }
                s.block();
                if s.sent >= s.p.n && s.submit_ms.is_empty() {
                    break;
                }
            }
            Ev::Timer => s.timer = None,
            Ev::Kill => {
                if !s.killed {
                    s.killed = true;
                    // The card holding the most leases vanishes.
                    let held = |b: &Bundler<MockVerifier>, m: MinerId| b.tasks.values().filter(|t| t.leases.iter().any(|x| x.miner == m && !x.expired && !x.released)).count();
                    let c = (0..s.cards.len()).max_by_key(|c| (held(&s.b, s.cards[*c].mid), Reverse(*c))).unwrap_or(0);
                    s.cards[c].dead = true;
                    if std::env::var("SIM_DEBUG").is_ok() {
                        eprintln!("kill t={} card={c} held={}", s.now, held(&s.b, s.cards[c].mid));
                    }
                }
            }
        }
        s.after();
    }
    if std::env::var("SIM_DEBUG").is_ok() {
        for t in s.b.tasks.values() {
            if let Some(l) = t.leases.iter().find(|l| !l.expired && !l.released) {
                eprintln!("stuck task={:?} kind={:?} miner={:?} issued={} deadline={} copies={} timed_out={}", t.id, t.kind, l.miner, l.issued_ms, l.deadline_ms, t.leases.len(), t.leases.iter().filter(|x| x.timed_out).count());
            }
        }
    }
    s.rep.leases_expired = s.b.stats.leases_expired;
    s.rep.released_silent = s.b.stats.leases_released_silent;
    s.rep.copies_issued = s.b.stats.copies_issued;
    s.rep.tasks_done = s.b.stats.tasks_done;
    if s.submit_ms.is_empty() && s.rep.mined > 0 {
        s.rep.done_s = Some((s.last_mined_ms - s.start_ms) as f64 / 1000.0);
    }
    s.rep
}
