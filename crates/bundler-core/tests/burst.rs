//! Simulated bursts (decision record 2026-12-08, bundling throughput, task T-1): `n` transfers
//! arrive, miners prove, and a sidecar model delivers every candidate root as `yugen-bundlerd`
//! does (at most `PER_BLOCK` new roots a block, threshold 1) and mines what it delivered at the
//! next block. The assertions are on how many bundles reach the chain and how large they are.

use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use std::collections::{BTreeMap, BTreeSet};
use yugen_ref::params;
use yugen_ref::transfer::Transfer;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;
const BLOCK_MS: Ms = 75_000;
/// The sidecar's `per_block_max` default.
const PER_BLOCK: usize = 4;

struct Burst {
    n: u64,
    /// Arrivals spread evenly over this long, from 1 s after a block.
    spread_ms: Ms,
    proof_ms: Ms,
    miners: u32,
    blocks: u32,
}

/// The bundle sizes mined in each block after the burst starts.
fn run(cfg: Config, b: Burst) -> Vec<Vec<u32>> {
    run_checked(cfg, b, &mut |_| {})
}

fn run_checked(cfg: Config, b: Burst, check: &mut dyn FnMut(&Bundler<MockVerifier>)) -> Vec<Vec<u32>> {
    let mut core = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut core, TIP);
    let mut r = Rig::new(core, b.miners);
    r.a_ms = b.proof_ms;
    // Leases sized for the proof time, as a deployment's `--predict-*-ms` are.
    if b.proof_ms > 0 {
        r.b.cfg.predicted = TaskTimes { a_ms: b.proof_ms, b_internal_ms: b.proof_ms, b_top_ms: b.proof_ms };
    }
    r.b_ms = b.proof_ms;
    r.connect(0, &[]);
    let block0 = r.now;
    let start = block0 + 1_000;
    let mut by_nf: BTreeMap<Nf, Transfer> = BTreeMap::new();
    let mut sent = 0u64;
    let mut pending: Vec<(B32, Vec<Nf>, u32)> = Vec::new();
    let mut seen: BTreeSet<B32> = BTreeSet::new();
    let mut out = Vec::new();
    let mut this_block = 0usize;
    let mut t = start;
    for k in 1..=b.blocks as Ms {
        let block_at = block0 + k * BLOCK_MS;
        while t < block_at {
            // Arrivals due by `t`.
            let due = if t < start { 0 } else if b.spread_ms == 0 || t >= start + b.spread_ms { b.n } else { b.n * (t - start) / b.spread_ms };
            if due > sent {
                for tr in r.submit(sent, due - sent, 0) {
                    by_nf.insert(tr.nf[0], tr);
                }
                sent = due;
            }
            r.run_until(t);
            check(&r.b);
            for c in r.b.candidates(PER_BLOCK * 4) {
                if this_block >= PER_BLOCK || seen.contains(&c.root) || c.transfers < 1 {
                    continue;
                }
                seen.insert(c.root);
                if !r.b.bundle_delivered(r.now, &c.root) {
                    continue;
                }
                pending.push((c.root, c.leaves.iter().map(|l| l.0[0]).collect(), c.transfers));
                this_block += 1;
            }
            t += 100;
        }
        r.run_until(block_at);
        let mined: Vec<Transfer> = pending.iter().flat_map(|p| p.1.iter().map(|nf| by_nf[nf].clone())).collect();
        out.push(pending.iter().map(|p| p.2).collect());
        pending.clear();
        this_block = 0;
        r.connect(0, &mined);
    }
    out
}

fn total(v: &[Vec<u32>]) -> u32 {
    v.iter().flatten().sum()
}

/// The fast testnet's settings as deployed: the defaults, with the deadline cut on.
fn fastnet() -> Config {
    Config { max_bundle_transfers: 1_500, deadline_cut: true, cap_flight_max: 4, ..Config::default() }
}

#[test]
fn burst_100_instant_proofs_is_one_bundle_in_the_next_block() {
    let v = run(fastnet(), Burst { n: 100, spread_ms: 0, proof_ms: 0, miners: 40, blocks: 2 });
    println!("burst 100 at once, instant proofs: {v:?}");
    assert_eq!(v[0], vec![100], "{v:?}");
    assert_eq!(total(&v), 100);
}

#[test]
fn burst_100_over_10s_instant_proofs_is_one_bundle_in_the_next_block() {
    let v = run(fastnet(), Burst { n: 100, spread_ms: 10_000, proof_ms: 0, miners: 40, blocks: 2 });
    println!("burst 100 over 10 s, instant proofs: {v:?}");
    assert_eq!(v[0], vec![100], "{v:?}");
}

#[test]
fn burst_100_over_10s_card_proofs_is_one_bundle_in_the_next_block() {
    // Card times (about 2 s a proof): the tree must still finish before the block.
    let v = run(fastnet(), Burst { n: 100, spread_ms: 10_000, proof_ms: 2_000, miners: 40, blocks: 2 });
    println!("burst 100 over 10 s, 2 s proofs: {v:?}");
    assert_eq!(v[0], vec![100], "{v:?}");
}

#[test]
fn burst_1500_instant_proofs_is_one_bundle_in_the_next_block() {
    let v = run(fastnet(), Burst { n: 1_500, spread_ms: 0, proof_ms: 0, miners: 40, blocks: 2 });
    println!("burst 1500 at once, instant proofs: {v:?}");
    assert_eq!(v[0], vec![1_500], "{v:?}");
}

#[test]
fn burst_1500_over_one_block_instant_proofs() {
    // 20 a second for 75 s: what arrives before the cut is one bundle in the next block, the rest
    // one bundle in the block after; nothing is left behind.
    let v = run(fastnet(), Burst { n: 1_500, spread_ms: 74_000, proof_ms: 0, miners: 40, blocks: 3 });
    println!("burst 1500 over 74 s, instant proofs: {v:?}");
    assert_eq!(v[0].len(), 1, "{v:?}");
    assert_eq!(v[1].len(), 1, "{v:?}");
    assert_eq!(total(&v), 1_500, "{v:?}");
}

#[test]
fn lone_transfer_goes_in_the_next_block() {
    // Threshold 1: one transfer alone is still delivered for the next block.
    let v = run(fastnet(), Burst { n: 1, spread_ms: 0, proof_ms: 2_000, miners: 4, blocks: 1 });
    assert_eq!(v[0], vec![1], "{v:?}");
}

/// Before T-1 (the record's baseline): the defaults as deployed, deadline cut off.
#[test]
fn baseline_without_deadline_cut() {
    // Pinned: with the option off the planner behaves as before T-1 (lone groups of 4 first).
    let want: [Vec<Vec<u32>>; 5] = [
        vec![vec![100], vec![], vec![]],
        vec![vec![4, 4, 4, 4], vec![68, 16], vec![]],
        vec![vec![4, 4, 4, 4], vec![84], vec![]],
        vec![vec![1_500], vec![], vec![]],
        vec![vec![4, 4, 4, 4], vec![346, 100, 100, 100], vec![838]],
    ];
    for ((n, spread, proof), want) in [(100, 0, 0), (100, 10_000, 0), (100, 10_000, 2_000), (1_500, 0, 0), (1_500, 74_000, 0)].into_iter().zip(want) {
        let cfg = Config { max_bundle_transfers: 1_500, deadline_cut: false, ..Config::default() };
        let v = run(cfg, Burst { n, spread_ms: spread, proof_ms: proof, miners: 40, blocks: 3 });
        println!("baseline n={n} spread={spread} proof={proof}: {v:?}");
        assert_eq!(v, want, "n={n} spread={spread} proof={proof}");
    }
}

#[test]
fn steady_1500_a_block_card_proofs_one_bundle_a_block() {
    // 20 transfers a second for four blocks, 2 s proofs: after the first block every block carries
    // one bundle, and each cut takes what arrived since the last one (about a block's worth).
    let v = run(fastnet(), Burst { n: 6_000, spread_ms: 300_000, proof_ms: 2_000, miners: 80, blocks: 6 });
    println!("steady 20/s for 300 s, 2 s proofs: {v:?}");
    for b in &v[1..4] {
        assert_eq!(b.len(), 1, "{v:?}");
        assert!(b[0] >= 1_400 && b[0] <= 1_500, "{v:?}");
    }
    assert_eq!(total(&v), 6_000, "{v:?}");
}

#[test]
fn caps_in_flight_never_share_a_child_or_a_transfer() {
    // A small bundle limit (64) makes the full-tree trigger fire again and again while earlier caps
    // are still being proved, so several caps are in flight at once. The invariant relied on: a cap
    // is planned only over parentless nodes and a node has one parent, so live trees are disjoint;
    // and trigger caps stop at `cap_flight_max` (the deadline cut adds at most one a deadline).
    let mut most = 0;
    let mut check = |b: &Bundler<MockVerifier>| {
        most = most.max(b.caps_in_flight());
        let mut owner: BTreeMap<Nf, NodeId> = BTreeMap::new();
        for n in b.nodes.values().filter(|n| !matches!(n.state, node::NodeState::Dead(_))) {
            for k in &n.kids {
                if let Some(c) = b.nodes.get(k).filter(|c| !matches!(c.state, node::NodeState::Dead(_))) {
                    assert_eq!(c.parent, Some(n.id), "a live child names its live parent");
                }
            }
            if n.parent.is_none() && !n.superseded {
                for l in &n.leaves {
                    assert!(owner.insert(l.nf1, n.id).is_none(), "a transfer under two live roots");
                }
            }
        }
    };
    let cfg = Config { max_bundle_transfers: 64, ..fastnet() };
    let v = run_checked(cfg, Burst { n: 1_500, spread_ms: 74_000, proof_ms: 2_000, miners: 80, blocks: 4 }, &mut check);
    println!("1500 over 74 s, limit 64: {v:?}, most caps in flight {most}");
    assert!(most >= 2, "two caps were in flight at once");
    assert!(most <= 4 + 1, "at most cap_flight_max trigger caps and one cut cap: {most}");
    // The sidecar's four roots a block is the limit here, not the planner.
    assert!(v.iter().flatten().all(|&x| x == 64), "{v:?}");
}


#[test]
fn a_proof_waiting_for_its_verdict_does_not_expire_its_lease() {
    // The late-lease review: a proof in the verify queue past its lease used to expire the lease,
    // void its pair and double the next copy's lease (growth compounding with verify load).
    let mut core = Bundler::new(Config::default(), MockVerifier);
    testkit::seed_chain(&mut core, TIP);
    let mut r = Rig::new(core, 4);
    r.submit(0, 4, 0);
    let a = r.b.poll(r.now).into_iter().find(|a| matches!(a.kind, TaskKind::BInternal(_))).unwrap();
    let p = r.b.admit_proof(a.deadline_ms - 1, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    // The verdict comes long after the deadline.
    let late = a.deadline_ms + 60_000;
    r.b.poll(late);
    // Its own lease is still running (the other copies, never returned, did expire).
    let l = r.b.tasks[&a.task].leases.iter().find(|l| l.miner == a.miner).unwrap();
    assert!(!l.expired && !l.timed_out);
    assert!(matches!(r.b.finish_proof(late, p, true), WorkResult::Accepted { .. }));
}

/// Stage times of a deployment (the sidecar's serial courier, the proof check): a root is in the
/// node's mempool `root_check_ms + submit_ms` after it is offered, one root after another.
#[derive(Clone, Copy)]
struct Stages {
    root_check_ms: Ms,
    submit_ms: Ms,
    /// Added to every proof (the check after a worker is free).
    check_ms: Ms,
}

/// As `run`, with delivery and check latency: a root offered at `t` reaches the node's mempool when
/// the courier has finished it, and is mined by the first block after that.
fn run_staged(cfg: Config, b: Burst, s: Stages) -> Vec<Vec<u32>> {
    run_jitter(cfg, b, s, &[])
}

fn run_jitter(cfg: Config, b: Burst, s: Stages, gaps: &[Ms]) -> Vec<Vec<u32>> {
    let mut core = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut core, TIP);
    let mut r = Rig::new(core, b.miners);
    let p = b.proof_ms + s.check_ms;
    r.a_ms = p;
    r.b_ms = p;
    r.b.cfg.predicted = TaskTimes { a_ms: p.max(1), b_internal_ms: p.max(1), b_top_ms: p.max(1) };
    r.connect(0, &[]);
    let block0 = r.now;
    let start = block0 + 1_000;
    let mut by_nf: BTreeMap<Nf, Transfer> = BTreeMap::new();
    let mut sent = 0u64;
    // Roots in the courier: (in the node's mempool at, root, transfers).
    let mut courier: Vec<(Ms, B32, Vec<Nf>, u32)> = Vec::new();
    let mut free_at: Ms = 0;
    let mut pooled: Vec<(B32, Vec<Nf>, u32)> = Vec::new();
    let mut seen: BTreeSet<B32> = BTreeSet::new();
    let mut out = Vec::new();
    let mut this_block = 0usize;
    let mut t = start;
    let mut block_at = block0;
    for k in 1..=b.blocks as usize {
        block_at += gaps.get(k - 1).copied().unwrap_or(BLOCK_MS);
        while t < block_at {
            let due = if t < start { 0 } else if b.spread_ms == 0 || t >= start + b.spread_ms { b.n } else { b.n * (t - start) / b.spread_ms };
            if due > sent {
                for tr in r.submit(sent, due - sent, 0) {
                    by_nf.insert(tr.nf[0], tr);
                }
                sent = due;
            }
            r.run_until(t);
            let mut i = 0;
            while i < courier.len() {
                if courier[i].0 <= t {
                    let (_, root, nfs, n) = courier.remove(i);
                    if r.b.bundle_delivered(r.now, &root) {
                        pooled.push((root, nfs, n));
                    }
                } else {
                    i += 1;
                }
            }
            for c in r.b.candidates(PER_BLOCK * 4) {
                if this_block >= PER_BLOCK || seen.contains(&c.root) || c.transfers < 1 {
                    continue;
                }
                seen.insert(c.root);
                free_at = free_at.max(t) + s.root_check_ms + s.submit_ms;
                courier.push((free_at, c.root, c.leaves.iter().map(|l| l.0[0]).collect(), c.transfers));
                this_block += 1;
            }
            t += 100;
        }
        r.run_until(block_at);
        let mined: Vec<Transfer> = pooled.iter().flat_map(|p| p.1.iter().map(|nf| by_nf[nf].clone())).collect();
        out.push(pooled.iter().map(|p| p.2).collect());
        pooled.clear();
        this_block = 0;
        r.connect(0, &mined);
    }
    out
}

/// Run 8's stages today: proof check 30 ms, root check 0.2 s, and `submitbundle` taking about
/// `deliver_margin_ms` (100 s: the node still reloaded its verifier plan).
const RUN8_STAGES: Stages = Stages { root_check_ms: 200, submit_ms: 99_800, check_ms: 30 };
/// After the node fix: `submitbundle` about 0.5 s.
const FIXED_STAGES: Stages = Stages { root_check_ms: 200, submit_ms: 500, check_ms: 30 };

fn run8(margin: Ms) -> Config {
    Config { deliver_margin_ms: margin, ..fastnet() }
}

#[test]
fn margin_over_a_block_interval_aims_at_the_first_reachable_deadline() {
    // Run 8 (2026-12-09): deliver_margin 100 s over a 75 s block interval. Before this change the
    // cut lead (over 100 s) exceeded the interval, so a cut was due the moment each block arrived:
    // it took whatever was proven then (one or two transfers, the first 24 in run 8), and what was
    // proven after waited for the next block's arrival. Now the planner aims at the first deadline a
    // cut can still reach (the second block), cuts 50 s after the block, and the burst is one bundle.
    // The first transfers are mined no later than before: their root needs the margin anyway.
    for (n, spread) in [(100u64, 5_000u64), (100, 0)] {
        let v = run_staged(run8(100_000), Burst { n, spread_ms: spread, proof_ms: 1_500, miners: 4, blocks: 4 }, RUN8_STAGES);
        println!("run 8 margin 100 s, {n} over {spread} ms, 1.5 s proofs, submitbundle 100 s: {v:?}");
        assert_eq!(v.iter().filter(|b| !b.is_empty()).count(), 1, "{v:?}");
        assert_eq!(v.iter().flatten().count(), 1, "one bundle: {v:?}");
        assert_eq!(total(&v), n as u32, "{v:?}");
    }
}

#[test]
fn leftovers_after_a_cut_go_at_the_next_deadline() {
    // Admission at 1 a second (104 s for 104): the cut takes what is there; what arrives after it
    // goes at the next cut, one block later, never later than that.
    let v = run_staged(run8(5_000), Burst { n: 104, spread_ms: 104_000, proof_ms: 2_000, miners: 4, blocks: 6 }, FIXED_STAGES);
    println!("104 at 1/s, margin 5 s: {v:?}");
    assert_eq!(total(&v), 104, "{v:?}");
    let first = v.iter().position(|b| !b.is_empty()).unwrap();
    let last = v.iter().rposition(|b| !b.is_empty()).unwrap();
    assert!(last - first <= 1, "{v:?}");
    assert!(v.iter().all(|b| b.len() <= 1), "one bundle a block: {v:?}");
}

#[test]
fn run8_settings_reproduced() {
    // Run 8's settings and stages (margin 100 s, a `submitbundle` of about 100 s on one courier):
    // before this change this gave [[], [1], [], [], [70], [33]] (the first cut at the block's
    // arrival, the rest four blocks later behind the courier); the planner now gives the shape
    // below. The remaining spread is the courier's 100 s a root, which the node fix removes.
    let v = run_staged(run8(100_000), Burst { n: 104, spread_ms: 104_000, proof_ms: 2_000, miners: 4, blocks: 6 }, RUN8_STAGES);
    println!("run 8: 104 at 1/s, margin 100 s, submitbundle 100 s: {v:?}");
    assert_eq!(v, vec![vec![], vec![33], vec![], vec![70], vec![1], vec![]]);
}

#[test]
fn realistic_stages_margin_5s() {
    // The node fix deployed: margin 5 s, proofs 1-2 s, check 30 ms, root check 0.2 s, submitbundle
    // 0.5 s, 4 cards. 100 arriving together (admission at 20/s: 5 s) are one bundle in the next
    // block. At today's admission (1/s: 100 s) the burst spans more than a block interval and
    // splits at the cut (about 60 s of arrivals, then the rest), one bundle a block.
    for proof in [1_000, 2_000] {
        let fast = run_staged(run8(5_000), Burst { n: 100, spread_ms: 5_000, proof_ms: proof, miners: 4, blocks: 3 }, FIXED_STAGES);
        let slow = run_staged(run8(5_000), Burst { n: 100, spread_ms: 100_000, proof_ms: proof, miners: 4, blocks: 3 }, FIXED_STAGES);
        println!("margin 5 s, {proof} ms proofs: 100 over 5 s {fast:?}; 100 over 100 s {slow:?}");
        assert_eq!(fast[0], vec![100], "{fast:?}");
        assert_eq!(total(&slow), 100, "{slow:?}");
        assert!(slow.iter().all(|b| b.len() <= 1) && slow[2].is_empty(), "{slow:?}");
    }
    // 1,500 a block at 20/s with 80 cards: one bundle a block once the flow is steady.
    let v = run_staged(run8(5_000), Burst { n: 4_500, spread_ms: 225_000, proof_ms: 2_000, miners: 80, blocks: 5 }, FIXED_STAGES);
    println!("margin 5 s, 20/s for 225 s, 2 s proofs, 80 cards: {v:?}");
    assert_eq!(total(&v), 4_500, "{v:?}");
    assert!(v.iter().all(|b| b.len() <= 1), "{v:?}");
}
