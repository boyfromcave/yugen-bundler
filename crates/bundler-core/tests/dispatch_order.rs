//! The order ready tasks go out in (decision record `docs/dispatch-order.md`): pinned, so it cannot
//! drift silently. One pull prover takes one task at a time while a sub-bundle's tasks and a
//! regular merge's tasks are ready together.

use bundler_core::testkit::{self, prove, Rig};
use bundler_core::*;
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

/// A bundler with one pull prover, a proven depth-0 forest of four sub-bundles under a regular merge
/// whose tasks are ready, and a fresh sub-bundle of four whose tasks are ready too.
fn leaf_and_merge_ready(order: DispatchOrder) -> (Bundler<MockVerifier>, MinerId, Ms) {
    forest(Config { dispatch_order: order, ..Config::one_shot() }, false)
}

/// As [`leaf_and_merge_ready`]; with `cut`, a block is connected first (the deadline cut is on).
fn forest(cfg: Config, cut: bool) -> (Bundler<MockVerifier>, MinerId, Ms) {
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    if cut {
        b.block_connected(1_000, &testkit::block(TIP + 1, 0, vec![]));
    }
    let mut info = testkit::miner(0);
    info.push = false;
    info.slots = u8::MAX;
    let mid = info.id;
    assert!(b.register_miner(0, info));
    let mut r = Rig::new(b, 0);
    r.submit(0, 16, 0);
    let mut b = r.b;
    let mut now = 1_000;
    let merge_ready = |b: &Bundler<MockVerifier>| b.nodes.values().any(|n| n.merge_kind == Some(MergeKind::Regular) && n.state == node::NodeState::Open);
    for _ in 0..50 {
        b.poll(now);
        if merge_ready(&b) {
            break;
        }
        for a in b.pull(now, mid, 64, &|_, _| true) {
            assert!(matches!(b.submit_proof(now, a.task, a.miner, prove(&a, 64)), WorkResult::Accepted { .. }));
        }
        now += 1_000;
    }
    assert!(merge_ready(&b), "the regular merge over the four sub-bundles is open");
    submit(&mut b, now, 16..20);
    (b, mid, now)
}

fn submit(b: &mut Bundler<MockVerifier>, now: Ms, seeds: std::ops::Range<u64>) {
    for s in seeds {
        let t = testkit::transfer(s, 0, b.chain.tip, false);
        assert!(b.submit_transfer(now, testkit::submission(b, &t, 64), Source(0)).accepted());
    }
    b.poll(now);
}

/// Depths of the Internal tasks one prover is given, one pull at a time, no proof returned meanwhile.
fn pulled(b: &mut Bundler<MockVerifier>, mid: MinerId, now: Ms, n: usize) -> Vec<u8> {
    (0..n).flat_map(|_| b.pull(now, mid, 1, &|k, _| matches!(k, TaskKind::BInternal(_)))).map(|a| a.depth).collect()
}

fn order_of(order: DispatchOrder) -> Vec<u8> {
    let (mut b, mid, now) = leaf_and_merge_ready(order);
    pulled(&mut b, mid, now, 4)
}

/// The deadline cut's tree holds a regular merge (depth 1) and a sub-bundle, both still to prove;
/// a sub-bundle that arrived after the cut is outside it. The Internal tasks' depths in the order
/// one prover is given them.
fn cut_tree_order(order: DispatchOrder) -> Vec<u8> {
    let cfg = Config { dispatch_order: order, deadline_cut: true, cap_flight_max: 4, ..Config::default() };
    let (mut b, mid, now) = forest(cfg, true);
    // The cut: a little before the deadline (one block interval after the block at 1 s).
    let cut = 1_000 + b.cfg.block_interval_ms - b.cut_lead() + 1;
    assert!(cut > now);
    b.poll(cut);
    assert!(b.nodes.values().any(|n| n.merge_kind == Some(MergeKind::Cap) && n.state == node::NodeState::Waiting), "the cut planned a cap over the merge and the sub-bundle");
    submit(&mut b, cut, 20..24);
    pulled(&mut b, mid, cut, 6)
}

#[test]
fn the_default_dispatch_order_is_deadline_aware() {
    // Decision record docs/dispatch-order.md: the tree planned for the earliest deadline first.
    assert_eq!(Config::default().dispatch_order, DispatchOrder::DeadlineAware);
    // Inside the cut's tree: the merge (longest chain to the root, then the oldest task) and the
    // sub-bundle under the cap, then the sub-bundle outside it.
    assert_eq!(cut_tree_order(Config::default().dispatch_order), vec![1, 1, 0, 0, 0, 0]);
    // Outside a cap tree: leaf-first.
    assert_eq!(order_of(Config::default().dispatch_order), vec![0, 0, 1, 1]);
}

#[test]
fn leaf_first_under_a_cut_tree() {
    // The order before the record: only cap merges are ahead; the merge under the cap waits behind
    // every sub-bundle, the one outside the cut's tree included.
    assert_eq!(cut_tree_order(DispatchOrder::LeafFirst), vec![0, 0, 0, 0, 1, 1]);
}

#[test]
fn each_dispatch_order_outside_a_cap_tree() {
    assert_eq!(order_of(DispatchOrder::LeafFirst), vec![0, 0, 1, 1]);
    assert_eq!(order_of(DispatchOrder::MergeFirst), vec![1, 1, 0, 0]);
    // No cap is in flight here: the cap-tree orders fall back to leaf-first.
    assert_eq!(order_of(DispatchOrder::CapTreeFirst), vec![0, 0, 1, 1]);
    assert_eq!(order_of(DispatchOrder::DeadlineAware), vec![0, 0, 1, 1]);
}
