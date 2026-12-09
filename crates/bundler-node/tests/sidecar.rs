//! The sidecar against an in-memory node: leaf transactions from the mempool, a small bundle of 4,
//! miners over the contract, delivery by `submitbundle`, several bundles a block, then the block
//! that mines them. Mock proofs; the real verifiers are tested in bundler-verify.

use bundler_core::api::CoreApi;
use bundler_core::{testkit, Bundler, Config, MockVerifier, SplitPool, TaskKind, Ms};
use bundler_node::node::{BundleReply, NodeBlock, NodeRpc};
use bundler_node::rpc::RpcError;
use bundler_node::sidecar::{self, Sidecar};
use bundler_node::tx;
use bundler_proto::{self as wire, BundlerApi, Bytes, CandidateBundle, Hash32};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use yugen_ref::transfer::Transfer;

const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

#[derive(Default)]
struct Fake {
    blocks: Vec<NodeBlock>,
    mempool: Vec<(String, Vec<u8>)>,
    submitted: Vec<CandidateBundle>,
    /// `nf_1` of every record of an accepted, unmined bundle, and of other mempool transactions:
    /// a bundle holding one is refused as ycashd refuses it.
    held: BTreeSet<[u8; 32]>,
    /// Runs while `submitbundle` is in flight (the node checks the proofs for minutes).
    on_submit: Option<Box<dyn FnMut() + Send>>,
}

fn nfs_of(c: &CandidateBundle) -> Vec<[u8; 32]> {
    yugen_ref::bundle::Bundle::decode(&c.tx.0).unwrap().records.iter().map(|r| r.transfer.nf[0]).collect()
}

#[derive(Clone, Default)]
struct FakeNode(Arc<Mutex<Fake>>);

fn node_block(h: u32, fork: u64, transfers: Vec<Transfer>, bundles: Vec<[u8; 32]>) -> NodeBlock {
    let b = testkit::block(h, fork, vec![]);
    NodeBlock { height: h, hash: b.hash, root_after: b.anchor_root, transfers, txids: vec![], bundles, reg_root: None }
}

impl NodeRpc for FakeNode {
    fn info(&self) -> Result<(u32, bool), RpcError> {
        Ok((self.0.lock().unwrap().blocks.last().unwrap().height, true))
    }
    fn block(&self, height: u32) -> Result<NodeBlock, RpcError> {
        let g = self.0.lock().unwrap();
        g.blocks.iter().find(|b| b.height == height).cloned().ok_or(RpcError::Node(-8, "out of range".into()))
    }
    fn mempool(&self) -> Result<Vec<String>, RpcError> {
        Ok(self.0.lock().unwrap().mempool.iter().map(|m| m.0.clone()).collect())
    }
    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>, RpcError> {
        Ok(self.0.lock().unwrap().mempool.iter().find(|m| m.0 == txid).map(|m| m.1.clone()))
    }
    fn submit_bundle(&self, b: &CandidateBundle) -> Result<BundleReply, RpcError> {
        let hook = self.0.lock().unwrap().on_submit.take();
        if let Some(mut f) = hook {
            f();
        }
        let mut g = self.0.lock().unwrap();
        let dup = g.submitted.iter().any(|x| x.root == b.root);
        g.submitted.push(b.clone());
        if dup {
            return Ok(BundleReply { accepted: false, txid: None, reason: Some("duplicate".into()) });
        }
        let nfs = nfs_of(b);
        if nfs.iter().any(|n| g.held.contains(n)) {
            return Ok(BundleReply { accepted: false, txid: None, reason: Some("18: bad-yugen-nullifier-in-mempool".into()) });
        }
        g.held.extend(nfs);
        // The bundle sits in the node's mempool (not a leaf: the sidecar parses nothing from it).
        g.mempool.push((hex::encode(b.root.0), vec![1, 0, 0, 0, 0]));
        Ok(BundleReply { accepted: true, txid: Some(hex::encode(b.root.0)), reason: None })
    }
}

/// A bundler seeded with the node's blocks, for building the wallet proofs (mock proofs bind the chain).
fn wallet_view(cfg: &Config, node: &FakeNode) -> Bundler<MockVerifier> {
    let mut b = Bundler::new(cfg.clone(), MockVerifier);
    for nb in &node.0.lock().unwrap().blocks {
        b.seed_block(&sidecar::info_of(nb));
    }
    b
}

static NOW: AtomicU64 = AtomicU64::new(1_000_000);
fn clock() -> Ms {
    NOW.load(Ordering::SeqCst) as Ms
}
fn advance(ms: u64) {
    NOW.fetch_add(ms, Ordering::SeqCst);
}

fn kind(t: &wire::BundleTask) -> TaskKind {
    match (t.kind, t.statement.half) {
        (wire::TaskKind::AJob, _) => TaskKind::A,
        (wire::TaskKind::BInternal, h) => TaskKind::BInternal(h.unwrap()),
        (wire::TaskKind::BTop, _) => TaskKind::BTop,
    }
}

/// A pull miner over the contract until no task is ready. Returns the proofs accepted.
fn mine_tasks(api: &CoreApi<MockVerifier>) -> usize {
    let req = wire::TemplateRequest { payout: Bytes(testkit::script(3)), max_tasks: Some(16), ..Default::default() };
    let mut n = 0;
    for _ in 0..64 {
        let t = api.bundle_template(&req).unwrap();
        if t.tasks.is_empty() {
            break;
        }
        for task in &t.tasks {
            let p = bundler_core::MockVerifier::task_proof(kind(task), &task.statement.digest.0, 64);
            let w = wire::SubmitWork { task_id: task.task_id.clone(), proof: Some(Bytes(p)), proof_url: None, proof_sha256: None, latency: None };
            if api.submit_work(w).unwrap().verdict == wire::Verdict::Accepted {
                n += 1;
            }
        }
    }
    n
}

fn run(pooled: bool) {
    let cfg = Config { max_bundle_transfers: 4, ..Config::one_shot() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    // Eight leaf transactions and one transaction of another kind.
    let ts: Vec<Transfer> = (0..8).map(|s| testkit::transfer(100 + s, 1, TIP, true)).collect();
    {
        let mut g = node.0.lock().unwrap();
        for (i, t) in ts.iter().enumerate() {
            let s = testkit::submission(&seeded, t, 80);
            let raw = tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap());
            let p = tx::parse(&raw).unwrap();
            assert_eq!(p.transfer, *t);
            g.mempool.push((format!("{i:064x}"), raw));
        }
        g.mempool.push(("ff".repeat(32), vec![1, 0, 0, 0, 0]));
    }
    let b = Bundler::new(cfg, MockVerifier);
    let mut api = CoreApi::with_clock(b, clock);
    if pooled {
        api = api.with_pool(Arc::new(SplitPool::new(Arc::new(MockVerifier), 2, 8, 1, 2)));
    }
    let api = Arc::new(api);
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, ..Default::default() });

    let st = sc.step().unwrap();
    assert_eq!(st.absorbed.len(), 8, "{:?}", st.absorbed);
    assert!(st.absorbed.iter().all(|a| matches!(a.1, Some(bundler_core::Admit::Accepted { .. }))), "{:?}", st.absorbed);
    assert!(st.delivered.is_empty());
    // A second step absorbs nothing new.
    assert!(sc.step().unwrap().absorbed.is_empty());

    // Sub-bundles form after the wait; miners prove them.
    let mut delivered = vec![];
    for _ in 0..20 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
        delivered.extend(sc.step().unwrap().delivered);
        if delivered.len() >= 2 {
            break;
        }
    }
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 2, "two bundles of four for one block");
    assert!(delivered.iter().all(|d| d.1.as_ref().unwrap().accepted));
    let mut nfs = BTreeSet::new();
    for c in &sub {
        assert_eq!(c.transfers, 4);
        assert!(!c.proof_a.0.is_empty() && !c.proof_b.0.is_empty() && !c.tx.0.is_empty());
        let roots = yugen_ref::bundle::Bundle::decode(&c.tx.0).unwrap();
        for r in &roots.records {
            assert!(nfs.insert(r.transfer.nf[0]), "bundles are disjoint");
        }
    }
    assert_eq!(nfs.len(), 8);
    // Nothing is delivered twice.
    advance(1_000);
    assert!(sc.step().unwrap().delivered.is_empty());

    // The block that mines both bundles: the core sees them applied.
    {
        let mut g = node.0.lock().unwrap();
        g.blocks.push(node_block(TIP + 1, 0, ts.clone(), sub.iter().map(|c| c.root.0).collect()));
        g.mempool.clear();
    }
    let st = sc.step().unwrap();
    assert_eq!(st.connected, vec![TIP + 1]);
    for t in &ts {
        assert!(matches!(api.transfer_status(&Hash32(t.nf[0])).unwrap(), wire::TransferStatus::Mined { height, .. } if height == TIP + 1));
    }
    assert!(st.delivered.is_empty());

    // A reorganisation: the node replaces block TIP + 1 with an empty one.
    {
        let mut g = node.0.lock().unwrap();
        g.blocks.pop();
        g.blocks.push(node_block(TIP + 1, 7, vec![], vec![]));
    }
    let st = sc.step().unwrap();
    assert_eq!((st.disconnected, st.connected), (vec![TIP + 1], vec![TIP + 1]));
}

#[test]
fn leaf_transfers_to_two_bundles_inline_verify() {
    run(false);
}

#[test]
fn leaf_transfers_to_two_bundles_pooled_verify() {
    run(true);
}

#[test]
fn per_block_cap() {
    // per_block_max 1: one bundle this block, the second after the next block.
    let cfg = Config { max_bundle_transfers: 4, ..Config::one_shot() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    for i in 0..8u64 {
        let t = testkit::transfer(500 + i, 1, TIP, true);
        let s = testkit::submission(&seeded, &t, 80);
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap())));
    }
    let b = Bundler::new(cfg, MockVerifier);
    let api = Arc::new(CoreApi::with_clock(b, clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 1, seed_blocks: 130, ..Default::default() });
    for _ in 0..20 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
        sc.step().unwrap();
    }
    assert_eq!(node.0.lock().unwrap().submitted.len(), 1);
    node.0.lock().unwrap().blocks.push(node_block(TIP + 1, 0, vec![], vec![]));
    sc.step().unwrap();
    assert_eq!(node.0.lock().unwrap().submitted.len(), 2);
}

/// M2 devnet regression: activation 112, tip 140, seed_blocks 130. The node has no Yugen state below
/// activation (`-8`), so seeding must start at the activation height, not at tip - seed_blocks.
#[test]
fn seed_starts_at_activation() {
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (112..=140).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let api = Arc::new(CoreApi::with_clock(Bundler::new(Config::one_shot(), MockVerifier), clock));
    let mut sc = Sidecar::new(node, api, sidecar::Config { activation_height: 112, ..Default::default() });
    sc.step().expect("seeding below activation asked the node for a height it has no state for");
}

/// M2 devnet: a node that does not report `reg_root` means the empty registry, as the node's own leaf
/// checks bind it; zero bytes gave the prover a leaf public input the wallet's B proof does not verify under.
#[test]
fn absent_reg_root_is_the_empty_registry_root() {
    let b = node_block(TIP, 0, vec![], vec![]);
    assert_eq!(sidecar::info_of(&b).reg_root, yugen_ref::registry::Registry::default().root());
    assert_ne!(sidecar::info_of(&b).reg_root, [0u8; 48]);
}

/// M2: four leaves, subs of two (`sub_leaves_max` 2). With `min_transfers` 4 the sidecar delivers
/// no lone sub (the walk's run delivered one sub of two before its sibling was proven) and the root
/// it delivers carries all four transfers: the two subs merged.
#[test]
fn min_transfers_delivers_the_merge_not_a_lone_sub() {
    let cfg = Config { max_bundle_transfers: 4, sub_leaves_max: 2, ..Config::one_shot() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    for i in 0..4u64 {
        let t = testkit::transfer(700 + i, 1, TIP, true);
        let s = testkit::submission(&seeded, &t, 80);
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap())));
    }
    let api = Arc::new(CoreApi::with_clock(Bundler::new(cfg, MockVerifier), clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, min_transfers: 4, ..Default::default() });
    sc.step().unwrap();
    for _ in 0..40 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
        sc.step().unwrap();
        if !node.0.lock().unwrap().submitted.is_empty() {
            break;
        }
    }
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 1, "one root");
    assert_eq!(sub[0].transfers, 4, "the merge of two subs of two");
}

/// Fastnet 2026-12-05: bundle A (two records) was accepted into the node's mempool; a cap over A and
/// a new sub was then built and delivered, the node refused it (`bad-yugen-nullifier-in-mempool`),
/// and the new record was never bundled again. Now A's records are reserved until A is mined: the
/// new record is delivered in a bundle of its own, and no delivered bundle overlaps another.
/// `race`: the cap over A is planned and proven while A's `submitbundle` is in flight.
fn delivered_records_stay_reserved(race: bool) {
    let cfg = Config { max_bundle_transfers: 8, sub_leaves_max: 2, ..Config::default() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    let ts: Vec<Transfer> = (0..3).map(|i| testkit::transfer(900 + i, 1, TIP, true)).collect();
    let leaf = |t: &Transfer| {
        let s = testkit::submission(&seeded, t, 80);
        (tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap()), s)
    };
    for (i, t) in ts[..2].iter().enumerate() {
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), leaf(t).0));
    }
    let api = Arc::new(CoreApi::with_clock(Bundler::new(cfg, MockVerifier), clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, ..Default::default() });
    let (raw2, sub2) = leaf(&ts[2]);
    if race {
        // While the node checks A: the third record arrives, its sub is proven, a cap over A and it too.
        let a = api.clone();
        node.0.lock().unwrap().on_submit = Some(Box::new(move || {
            a.with(|core, now| core.submit_transfer(now, sub2.clone(), sidecar::FROM_NODE));
            for _ in 0..8 {
                advance(11_000);
                a.tick();
                a.pump();
                mine_tasks(&a);
            }
            assert!(a.candidates(4).iter().any(|c| c.transfers == 3), "the cap over A was built during the call");
        }));
    }
    sc.step().unwrap();
    for _ in 0..40 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
        sc.step().unwrap();
        if !node.0.lock().unwrap().submitted.is_empty() {
            break;
        }
    }
    let first = node.0.lock().unwrap().submitted.clone();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].transfers, 2, "A: the first two records");
    if !race {
        node.0.lock().unwrap().mempool.push((format!("{:064x}", 2), raw2));
    }
    for _ in 0..40 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
        sc.step().unwrap();
        if node.0.lock().unwrap().submitted.iter().any(|c| nfs_of(c).contains(&ts[2].nf[0])) {
            break;
        }
    }
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 2, "A, then a bundle with the third record; nothing refused: {:?}", sub.iter().map(|c| c.transfers).collect::<Vec<_>>());
    assert_eq!(nfs_of(&sub[1]), vec![ts[2].nf[0]], "the third record alone, not a tree over A");
}

#[test]
fn delivered_records_stay_reserved_until_mined() {
    delivered_records_stay_reserved(false);
}

#[test]
fn a_cap_built_over_a_root_in_submitbundle_dies_on_acceptance() {
    delivered_records_stay_reserved(true);
}

/// Steps with a pull miner between them until `done` holds or 40 rounds pass.
fn drive(sc: &mut Sidecar<FakeNode, MockVerifier>, api: &CoreApi<MockVerifier>, node: &FakeNode, done: impl Fn(&Fake) -> bool) {
    for _ in 0..40 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(api);
        sc.step().unwrap();
        if done(&node.0.lock().unwrap()) {
            return;
        }
    }
}

fn leaf_raw(seeded: &Bundler<MockVerifier>, t: &Transfer) -> Vec<u8> {
    let s = testkit::submission(seeded, t, 80);
    tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap())
}

/// Two records delivered as A (accepted, in the node's mempool); a third waits beside it.
fn delivered_pair(seed: u64) -> (FakeNode, Arc<CoreApi<MockVerifier>>, Sidecar<FakeNode, MockVerifier>, Vec<Transfer>, Bundler<MockVerifier>) {
    let cfg = Config { max_bundle_transfers: 8, sub_leaves_max: 2, ..Config::default() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    let ts: Vec<Transfer> = (0..3).map(|i| testkit::transfer(seed + i, 1, TIP, true)).collect();
    for (i, t) in ts[..2].iter().enumerate() {
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), leaf_raw(&seeded, t)));
    }
    let api = Arc::new(CoreApi::with_clock(Bundler::new(cfg, MockVerifier), clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, ..Default::default() });
    sc.step().unwrap();
    drive(&mut sc, &api, &node, |g| !g.submitted.is_empty());
    assert_eq!(node.0.lock().unwrap().submitted.len(), 1);
    // The third record arrives; it is bundled alone while A is held.
    node.0.lock().unwrap().mempool.push((format!("{:064x}", 2), leaf_raw(&seeded, &ts[2])));
    drive(&mut sc, &api, &node, |g| g.submitted.len() >= 2);
    assert_eq!(nfs_of(&node.0.lock().unwrap().submitted[1]), vec![ts[2].nf[0]]);
    (node, api, sc, ts, seeded)
}

/// Review 1: the node evicts A (gone from its mempool): A's records are free again and delivered
/// once more, in a new tree.
#[test]
fn a_bundle_the_node_lost_frees_its_records() {
    let (node, api, mut sc, ts, _) = delivered_pair(1000);
    {
        let mut g = node.0.lock().unwrap();
        let a = hex::encode(g.submitted[0].root.0);
        g.mempool.retain(|m| m.0 != a);
        for n in [ts[0].nf[0], ts[1].nf[0]] {
            g.held.remove(&n);
        }
    }
    drive(&mut sc, &api, &node, |g| g.submitted.len() >= 3);
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 3, "A's records delivered again");
    let nfs = nfs_of(&sub[2]);
    assert!(nfs.contains(&ts[0].nf[0]) && nfs.contains(&ts[1].nf[0]) && !nfs.contains(&ts[2].nf[0]), "not with the third, which the node holds");
}

/// Review 1: a block applies one of A's records through another transaction (A stays in the node's
/// mempool, alive by the half rule): A is void, its other record is delivered in a new tree.
#[test]
fn a_bundle_with_a_record_applied_elsewhere_frees_the_rest() {
    let (node, api, mut sc, ts, _) = delivered_pair(1100);
    {
        let mut g = node.0.lock().unwrap();
        g.held.remove(&ts[1].nf[0]);
        g.blocks.push(node_block(TIP + 1, 0, vec![ts[0].clone()], vec![]));
        g.mempool.retain(|m| m.0 != format!("{:064x}", 0));
    }
    drive(&mut sc, &api, &node, |g| g.submitted.len() >= 3);
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 3, "the unapplied record delivered again before A expires");
    assert!(nfs_of(&sub[2]).contains(&ts[1].nf[0]));
}

/// A tree refused for a nullifier already in the node's mempool (held by another transaction) dies;
/// its records are kept out of new trees until the next block (review 2: a new record proven meanwhile
/// does not pull them into a new root that is refused again), then delivered again.
#[test]
fn refused_for_a_mempool_nullifier_is_rebuilt_and_delivered_after_the_block() {
    let cfg = Config { max_bundle_transfers: 8, sub_leaves_max: 2, ..Config::default() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    let ts: Vec<Transfer> = (0..3).map(|i| testkit::transfer(950 + i, 1, TIP, true)).collect();
    for (i, t) in ts[..2].iter().enumerate() {
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), leaf_raw(&seeded, t)));
    }
    // Another transaction in the node's mempool spends the first record's nullifier.
    node.0.lock().unwrap().held.insert(ts[0].nf[0]);
    let api = Arc::new(CoreApi::with_clock(Bundler::new(cfg, MockVerifier), clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, ..Default::default() });
    sc.step().unwrap();
    drive(&mut sc, &api, &node, |g| !g.submitted.is_empty());
    assert_eq!(node.0.lock().unwrap().submitted.len(), 1, "refused once");
    // A third record arrives and is proven before the block: it is delivered alone, and the refused
    // records do not join it (a new root over them would be refused again).
    node.0.lock().unwrap().mempool.push((format!("{:064x}", 2), leaf_raw(&seeded, &ts[2])));
    drive(&mut sc, &api, &node, |g| g.submitted.len() >= 2);
    for _ in 0..5 {
        advance(11_000);
        sc.step().unwrap();
        mine_tasks(&api);
    }
    sc.step().unwrap();
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 2, "one refusal, then the third record alone; nothing offered again before the block");
    assert_eq!(nfs_of(&sub[1]), vec![ts[2].nf[0]]);
    // The block mines the other transaction: the first record is applied, the node holds it no more.
    {
        let mut g = node.0.lock().unwrap();
        g.held.remove(&ts[0].nf[0]);
        g.blocks.push(node_block(TIP + 1, 0, vec![ts[0].clone()], vec![]));
        g.mempool.retain(|m| m.0 != format!("{:064x}", 0));
    }
    drive(&mut sc, &api, &node, |g| g.submitted.len() > 2);
    let sub = node.0.lock().unwrap().submitted.clone();
    assert_eq!(sub.len(), 3, "delivered again after the block");
    assert!(nfs_of(&sub[2]).contains(&ts[1].nf[0]));
}

/// Delivery off the step loop: while `submitbundle` runs (here 1.5 s), steps return at once and
/// keep planning; the answer is applied by a later step, and the root's records are then reserved.
#[test]
fn courier_delivers_off_the_step_loop() {
    let cfg = Config { max_bundle_transfers: 4, ..Config::one_shot() };
    let node = FakeNode::default();
    node.0.lock().unwrap().blocks = (TIP - 130..=TIP).map(|h| node_block(h, 0, vec![], vec![])).collect();
    let seeded = wallet_view(&cfg, &node);
    for i in 0..8u64 {
        let t = testkit::transfer(900 + i, 1, TIP, true);
        let s = testkit::submission(&seeded, &t, 80);
        node.0.lock().unwrap().mempool.push((format!("{i:064x}"), tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap())));
    }
    node.0.lock().unwrap().on_submit = Some(Box::new(|| std::thread::sleep(std::time::Duration::from_millis(1_500))));
    let api = Arc::new(CoreApi::with_clock(Bundler::new(cfg, MockVerifier), clock));
    let mut sc = Sidecar::new(node.clone(), api.clone(), sidecar::Config { per_block_max: 4, seed_blocks: 130, ..Default::default() });
    sc.start_courier(node.clone());
    let mut slowest = std::time::Duration::ZERO;
    let mut answered = Vec::new();
    for _ in 0..60 {
        advance(11_000);
        let t = std::time::Instant::now();
        let st = sc.step().unwrap();
        mine_tasks(&api);
        slowest = slowest.max(t.elapsed());
        answered.extend(st.delivered);
        if answered.len() >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(slowest < std::time::Duration::from_millis(1_000), "a step waited for submitbundle: {slowest:?}");
    assert_eq!(answered.len(), 2, "both bundles answered");
    assert!(answered.iter().all(|(_, r)| r.as_ref().is_ok_and(|r| r.accepted)));
    assert_eq!(sc.delivering(), 0);
    // Each root handed over once.
    let sub = node.0.lock().unwrap().submitted.iter().map(|c| c.root).collect::<Vec<_>>();
    assert_eq!(sub.len(), 2);
    assert_ne!(sub[0], sub[1]);
}
