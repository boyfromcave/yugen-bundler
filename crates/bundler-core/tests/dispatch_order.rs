//! The order ready tasks go out in (decision record `docs/dispatch-order.md`): pinned, so it cannot
//! drift silently. One pull prover takes one Internal task at a time while tasks of several nodes
//! are ready together; the tests name the node and task each pull returns where a tie-break decides.

use bundler_core::node::NodeState;
use bundler_core::testkit::{self, prove, Rig};
use bundler_core::*;
use yugen_ref::params;

/// (node, task) pairs in the order they went out.
type Pulls = Vec<(NodeId, TaskId)>;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

/// A bundler with one pull prover (miner 0) and a proven forest of four sub-bundles under a regular
/// merge whose tasks are ready; then four more transfers (seeds 16..20), a sub-bundle whose tasks
/// are ready too. With `cut`, a block is connected first (the deadline cut is on).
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
    for _ in 0..50 {
        b.poll(now);
        if regular_merge(&b).is_some() {
            break;
        }
        for a in b.pull(now, mid, 64, &|_, _| true) {
            assert!(matches!(b.submit_proof(now, a.task, a.miner, prove(&a, 64)), WorkResult::Accepted { .. }));
        }
        now += 1_000;
    }
    assert!(regular_merge(&b).is_some(), "the regular merge over the four sub-bundles is open");
    submit(&mut b, now, 16..20, 0);
    (b, mid, now)
}

fn leaf_and_merge_ready(order: DispatchOrder) -> (Bundler<MockVerifier>, MinerId, Ms) {
    forest(Config { dispatch_order: order, ..Config::one_shot() }, false)
}

fn regular_merge(b: &Bundler<MockVerifier>) -> Option<NodeId> {
    b.nodes.values().find(|n| n.merge_kind == Some(MergeKind::Regular) && n.state == NodeState::Open).map(|n| n.id)
}

/// Submits transfers `seeds` of fee class `class`; returns them.
fn submit(b: &mut Bundler<MockVerifier>, now: Ms, seeds: std::ops::Range<u64>, class: u8) -> Vec<yugen_ref::transfer::Transfer> {
    let ts: Vec<_> = seeds.map(|s| testkit::transfer(s, class, b.chain.tip, false)).collect();
    for t in &ts {
        assert!(b.submit_transfer(now, testkit::submission(b, t, 64), Source(0)).accepted());
    }
    b.poll(now);
    ts
}

/// The live node holding transfer `nf1` at depth 0 (its sub-bundle).
fn sub_of(b: &Bundler<MockVerifier>, nf1: &Nf) -> NodeId {
    b.nodes.values().find(|n| n.depth == 0 && !matches!(n.state, NodeState::Dead(_)) && n.leaves.iter().any(|l| &l.nf1 == nf1)).unwrap().id
}

/// The node's Internal tasks in task-id order: the order a tie inside the node is broken in.
fn internals(b: &Bundler<MockVerifier>, node: NodeId) -> Vec<(NodeId, TaskId)> {
    let mut v: Vec<TaskId> = b.nodes[&node].tasks.iter().copied().filter(|t| matches!(b.tasks[t].kind, TaskKind::BInternal(_))).collect();
    v.sort();
    v.into_iter().map(|t| (node, t)).collect()
}

fn expect(b: &Bundler<MockVerifier>, nodes: &[NodeId]) -> Vec<(NodeId, TaskId)> {
    nodes.iter().flat_map(|n| internals(b, *n)).collect()
}

/// The (node, task) of the Internal tasks one prover is given, one pull at a time, no proof back.
fn pulled(b: &mut Bundler<MockVerifier>, mid: MinerId, now: Ms, n: usize) -> Vec<(NodeId, TaskId)> {
    (0..n).flat_map(|_| b.pull(now, mid, 1, &|k, _| matches!(k, TaskKind::BInternal(_)))).map(|a| (a.node, a.task)).collect()
}

fn depths(b: &Bundler<MockVerifier>, v: &[(NodeId, TaskId)]) -> Vec<u8> {
    v.iter().map(|(n, _)| b.nodes[n].depth).collect()
}

fn order_of(order: DispatchOrder) -> Vec<u8> {
    let (mut b, mid, now) = leaf_and_merge_ready(order);
    let v = pulled(&mut b, mid, now, 4);
    depths(&b, &v)
}

/// The deadline cut's time for the next deadline (a little before it).
fn cut_time(b: &Bundler<MockVerifier>, now: Ms) -> Ms {
    let (d, lead) = b.next_cut_target(now).unwrap();
    d - lead + 1
}

fn cut_cfg(order: DispatchOrder) -> Config {
    Config { dispatch_order: order, deadline_cut: true, cap_flight_max: 4, ..Config::default() }
}

/// The cut's tree: the regular merge and the sub-bundle of seeds 16..20, both still to prove.
struct CutTree {
    b: Bundler<MockVerifier>,
    mid: MinerId,
    now: Ms,
    merge: NodeId,
    sub: NodeId,
    sub_seeds: Vec<yugen_ref::transfer::Transfer>,
}

fn cut_tree(order: DispatchOrder) -> CutTree {
    let (mut b, mid, now) = forest(cut_cfg(order), true);
    let merge = regular_merge(&b).unwrap();
    let sub_seeds: Vec<_> = (16..20).map(|s| testkit::transfer(s, 0, b.chain.tip, false)).collect();
    let sub = sub_of(&b, &sub_seeds[0].nf[0]);
    let cut = cut_time(&b, now);
    assert!(cut > now);
    b.poll(cut);
    let cap = b.nodes[&merge].parent.expect("the cut planned a cap over the merge");
    assert_eq!(b.nodes[&sub].parent, Some(cap));
    assert_eq!(b.nodes[&cap].merge_kind, Some(MergeKind::Cap));
    CutTree { b, mid, now: cut, merge, sub, sub_seeds }
}

/// The cut's tree, then a sub-bundle of class `class` (seeds 20..24) arriving after the cut; the
/// pulls, and the expected sequences for "tree first" and for leaf-first.
fn after_cut(order: DispatchOrder, class: u8) -> (Pulls, Pulls, Pulls) {
    let CutTree { mut b, mid, now, merge, sub, .. } = cut_tree(order);
    let late = submit(&mut b, now, 20..24, class);
    let free = sub_of(&b, &late[0].nf[0]);
    assert_eq!(b.nodes[&free].parent, None);
    let tree_first = expect(&b, &[merge, sub, free]);
    let leaf_first = expect(&b, &[sub, free, merge]);
    (pulled(&mut b, mid, now, 6), tree_first, leaf_first)
}

#[test]
fn the_default_dispatch_order_is_leaf_first() {
    // Decision record docs/dispatch-order.md: DeadlineAware is recommended but ships behind
    // `--dispatch-order deadline` until a fast-testnet A/B on the pull path; the default is the
    // order before the record.
    assert_eq!(Config::default().dispatch_order, DispatchOrder::LeafFirst);
    assert_eq!(order_of(Config::default().dispatch_order), vec![0, 0, 1, 1]);
    let (got, _, leaf_first) = after_cut(Config::default().dispatch_order, 0);
    assert_eq!(got, leaf_first);
}

#[test]
fn each_dispatch_order_outside_a_cap_tree() {
    assert_eq!(order_of(DispatchOrder::LeafFirst), vec![0, 0, 1, 1]);
    assert_eq!(order_of(DispatchOrder::MergeFirst), vec![1, 1, 0, 0]);
    // No cap is in flight here: the cap-tree orders fall back to leaf-first.
    assert_eq!(order_of(DispatchOrder::CapTreeFirst), vec![0, 0, 1, 1]);
    assert_eq!(order_of(DispatchOrder::DeadlineAware), vec![0, 0, 1, 1]);
}

#[test]
fn deadline_aware_takes_the_cut_tree_first() {
    // Inside the cut's tree the merge and the sub-bundle are both one level under the cap root, so
    // the task id breaks the tie: the merge's tasks are older. Then the tree's sub-bundle, then the
    // sub-bundle that arrived after the cut.
    let (got, tree_first, _) = after_cut(DispatchOrder::DeadlineAware, 0);
    assert_eq!(got, tree_first);
}

#[test]
fn leaf_first_under_a_cut_tree() {
    // The order before the record: only cap merges are ahead; the merge under the cap waits behind
    // every sub-bundle, the one outside the cut's tree included (task-id order among them).
    let (got, _, leaf_first) = after_cut(DispatchOrder::LeafFirst, 0);
    assert_eq!(got, leaf_first);
}

#[test]
fn a_higher_fee_class_outside_the_cut_tree() {
    // A class-3 sub-bundle arriving after the cut. DeadlineAware (today's behaviour of the option):
    // the cut's tree still goes first; the class-3 transfers cannot make that deadline and wait
    // behind it. LeafFirst: class comes before depth outside a cap merge, so the class-3 sub-bundle
    // goes first, then the tree's class-0 sub-bundle, then its merge.
    let (got, tree_first, _) = after_cut(DispatchOrder::DeadlineAware, 3);
    assert_eq!(got, tree_first);
    let CutTree { mut b, mid, now, merge, sub, .. } = cut_tree(DispatchOrder::LeafFirst);
    let late = submit(&mut b, now, 20..24, 3);
    let free = sub_of(&b, &late[0].nf[0]);
    let want = expect(&b, &[free, sub, merge]);
    assert_eq!(pulled(&mut b, mid, now, 6), want);
}

#[test]
fn deadline_aware_two_cap_trees_earliest_planned_first() {
    // Tree 1: the first cut's (the merge and a sub-bundle, a root two levels up). Tree 2: the next
    // deadline's cut over five sub-bundles that arrived after the first cut (a root two levels up,
    // three sub-bundles of it two levels below). DeadlineAware takes tree 1 whole first; CapTreeFirst
    // (longest chain across trees) starts with tree 2's deepest sub-bundles.
    let run = |order: DispatchOrder| {
        let CutTree { mut b, mid, now, merge, sub, .. } = cut_tree(order);
        let t1 = b.nodes[&merge].parent.unwrap();
        let late = submit(&mut b, now, 20..40, 0);
        let late_nfs: Vec<Nf> = late.iter().map(|t| t.nf[0]).collect();
        let subs2: Vec<NodeId> = b.nodes.values().filter(|n| n.depth == 0 && n.leaves.iter().any(|l| late_nfs.contains(&l.nf1))).map(|n| n.id).collect();
        assert_eq!(subs2.len(), 5);
        let cut2 = cut_time(&b, now + 1);
        assert!(cut2 > now);
        b.poll(cut2);
        let root = |b: &Bundler<MockVerifier>, mut x: NodeId| {
            while let Some(p) = b.nodes[&x].parent {
                x = p;
            }
            x
        };
        let t2 = root(&b, subs2[0]);
        assert_ne!(t2, subs2[0], "the second cut planned a cap over the new sub-bundles");
        assert_ne!(root(&b, t1), t2);
        assert!(b.nodes[&t1].created_ms < b.nodes[&t2].created_ms);
        assert!(subs2.iter().all(|s| root(&b, *s) == t2));
        let got = pulled(&mut b, mid, cut2, 14);
        (b, got, merge, sub, subs2)
    };
    let (b, got, merge, sub, subs2) = run(DispatchOrder::DeadlineAware);
    assert_eq!(got[..4], expect(&b, &[merge, sub])[..], "tree 1 first");
    assert!(got[4..].iter().all(|(n, _)| subs2.contains(n)), "then tree 2: {got:?}");
    let (b, got, merge, sub, _) = run(DispatchOrder::CapTreeFirst);
    let first: Vec<NodeId> = got[..2].iter().map(|x| x.0).collect();
    assert!(!first.contains(&merge) && !first.contains(&sub), "longest chain across trees starts in tree 2: {got:?}");
    assert!(got.iter().all(|(n, _)| b.nodes[n].depth <= 1));
}

#[test]
fn a_dissolved_cap_falls_back_to_leaf_first() {
    // The cut's cap dies when its unproven sub-bundle dies (here: its four transfers are mined in
    // another bundle); the merge under it is parentless again and no cap is in flight, so
    // DeadlineAware orders as leaf-first: a new sub-bundle before the merge.
    let CutTree { mut b, mid, now, merge, sub, sub_seeds } = cut_tree(DispatchOrder::DeadlineAware);
    let cap = b.nodes[&merge].parent.unwrap();
    let h = b.chain.tip + 1;
    b.block_connected(now, &testkit::block(h, 0, sub_seeds.iter().map(testkit::applied).collect()));
    assert!(!b.nodes.contains_key(&sub) || matches!(b.nodes[&sub].state, NodeState::Dead(_)));
    assert!(matches!(b.nodes.get(&cap).map(|n| n.state), None | Some(NodeState::Dead(_))));
    assert_eq!(b.nodes[&merge].parent, None);
    let late = submit(&mut b, now, 20..24, 0);
    let free = sub_of(&b, &late[0].nf[0]);
    let want = expect(&b, &[free, merge]);
    assert_eq!(pulled(&mut b, mid, now, 4), want);
}

#[test]
fn a_requeued_task_keeps_its_place() {
    // An Internal whose lease ran out returns to the ready set under its own task id, so it goes
    // out again before the tasks created after it, in every order.
    for order in [DispatchOrder::LeafFirst, DispatchOrder::MergeFirst, DispatchOrder::CapTreeFirst, DispatchOrder::DeadlineAware] {
        let mut b = Bundler::new(Config { dispatch_order: order, ..Config::one_shot() }, MockVerifier);
        testkit::seed_chain(&mut b, TIP);
        for i in 0..2 {
            let mut info = testkit::miner(i);
            info.push = false;
            info.slots = u8::MAX;
            assert!(b.register_miner(0, info));
        }
        let ts = submit(&mut b, 1_000, 0..8, 0);
        let mut subs: Vec<NodeId> = ts.iter().map(|t| sub_of(&b, &t.nf[0])).collect();
        subs.sort();
        subs.dedup();
        assert_eq!(subs.len(), 2);
        let (s1, s2) = (subs[0], subs[1]);
        let first = pulled(&mut b, MinerId(0), 1_000, 1);
        assert_eq!(first, internals(&b, s1)[..1]);
        let a = b.tasks[&first[0].1].leases[0].deadline_ms;
        b.poll(a + 1);
        assert!(b.tasks[&first[0].1].leases[0].expired, "the lease ran out");
        let want = expect(&b, &[s1, s2]);
        assert_eq!(pulled(&mut b, MinerId(1), a + 1, 4), want, "{order:?}");
    }
}
