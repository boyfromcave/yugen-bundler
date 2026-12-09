//! Deferred System B (docs/arrival-path.md §4): a transfer reaches the planner after the node's
//! cheap checks and System A ("proof-a"); "proof-b" runs behind, and its verdict releases it or
//! evicts it. Off by default.

use bundler_core::api::CoreApi;
use bundler_core::{testkit, Bundler, Config, MockVerifier};
use bundler_node::node::{BundleReply, Checks, NodeBlock, NodeRpc};
use bundler_node::rpc::RpcError;
use bundler_node::serve::{DeferB, NodeFed, NodeVerifiedWallet};

type V = NodeVerifiedWallet<MockVerifier>;
use bundler_node::{sidecar, tx};
use bundler_proto::{BundlerApi, Bytes, CandidateBundle, DropReason, Hash32, SubmitTransfer, TransferRefusal, TransferStatus};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

/// A node with the split checks: "proof-a" answers `systems ["a"]`, "proof-b" `["b"]` after `b_time`,
/// refusing the bytes in `bad_b` (a transfer with one byte of its System B proof flipped).
#[derive(Clone, Default)]
struct SplitNode {
    split: bool,
    b_time: Duration,
    b_busy: bool,
    bad_b: Arc<Mutex<HashSet<Vec<u8>>>>,
    a_calls: Arc<AtomicUsize>,
    b_calls: Arc<AtomicUsize>,
    full_calls: Arc<AtomicUsize>,
}

impl NodeRpc for SplitNode {
    fn info(&self) -> Result<(u32, bool), RpcError> {
        Ok((TIP, true))
    }
    fn block(&self, h: u32) -> Result<NodeBlock, RpcError> {
        let b = testkit::block(h, 0, vec![]);
        Ok(NodeBlock { height: h, hash: b.hash, root_after: b.anchor_root, transfers: vec![], txids: vec![], bundles: vec![], reg_root: None })
    }
    fn mempool(&self) -> Result<Vec<String>, RpcError> {
        Ok(vec![])
    }
    fn raw_tx(&self, _: &str) -> Result<Option<Vec<u8>>, RpcError> {
        Ok(None)
    }
    fn submit_bundle(&self, _: &CandidateBundle) -> Result<BundleReply, RpcError> {
        Ok(BundleReply { accepted: true, txid: None, reason: None })
    }
    fn check_transfer(&self, tx: &[u8], _: &str) -> Result<[u8; 32], RpcError> {
        self.full_calls.fetch_add(1, Ordering::SeqCst);
        if self.bad_b.lock().unwrap().contains(tx) {
            return Err(RpcError::Node(-26, "bad-proof: bad-yugen-proof (REJECT proof B)".into()));
        }
        Ok([0; 32])
    }
    fn check_transfer_mode(&self, tx: &[u8], route: &str, checks: Checks) -> Result<([u8; 32], Option<Checks>), RpcError> {
        match checks {
            Checks::ProofA if self.split => {
                self.a_calls.fetch_add(1, Ordering::SeqCst);
                Ok(([0; 32], Some(Checks::ProofA)))
            }
            Checks::ProofB if self.split => {
                self.b_calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(self.b_time);
                if self.b_busy {
                    return Err(RpcError::Node(-25, "busy".into()));
                }
                if self.bad_b.lock().unwrap().contains(tx) {
                    return Err(RpcError::Node(-26, "bad-proof: bad-yugen-proof (REJECT proof B)".into()));
                }
                Ok(([0; 32], Some(Checks::ProofB)))
            }
            // A node without the split modes refuses the value.
            Checks::ProofA | Checks::ProofB => Err(RpcError::Node(-8, "unknown checks value".into())),
            _ => self.check_transfer(tx, route).map(|n| (n, Some(Checks::Proofs))),
        }
    }
}

fn setup(node: SplitNode, d: Option<DeferB>) -> (Bundler<MockVerifier>, Arc<CoreApi<V>>, Arc<NodeFed<V, SplitNode>>) {
    let cfg = Config { max_bundle_transfers: 128, ..Config::one_shot() };
    let mut wallet = Bundler::new(cfg.clone(), MockVerifier);
    let mut core = Bundler::new(cfg, NodeVerifiedWallet(MockVerifier));
    for h in TIP - 130..=TIP {
        let b = node.block(h).unwrap();
        wallet.seed_block(&sidecar::info_of(&b));
        core.seed_block(&sidecar::info_of(&b));
    }
    let api = Arc::new(CoreApi::new(core));
    let mut fed = NodeFed::new(api.clone(), node);
    fed.defer_b = d;
    let fed = Arc::new(fed);
    fed.start_verifiers();
    (wallet, api, fed)
}

/// A leaf transaction; `flip_b`: one byte of its System B proof flipped.
fn leaf(wallet: &Bundler<MockVerifier>, seed: u64, flip_b: bool) -> ([u8; 32], Vec<u8>) {
    let t = testkit::transfer(seed, 1, TIP, true);
    let mut s = testkit::submission(wallet, &t, 80);
    if flip_b {
        s.proofs.b[5] ^= 1;
    }
    (t.nf[0], tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap()))
}

fn submit(fed: &NodeFed<V, SplitNode>, raw: &[u8]) -> (bool, Option<TransferRefusal>) {
    let r = fed.submit_with(SubmitTransfer::Leaf { tx: Bytes(raw.to_vec()) }, None).unwrap();
    (r.accepted, r.reason)
}

fn wait(f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn off_by_default_both_proofs_before_the_planner() {
    let node = SplitNode { split: true, ..Default::default() };
    let (wallet, api, fed) = setup(node.clone(), None);
    let (_, raw) = leaf(&wallet, 1, false);
    assert_eq!(submit(&fed, &raw), (true, None));
    assert_eq!(node.a_calls.load(Ordering::SeqCst) + node.b_calls.load(Ordering::SeqCst), 0);
    assert_eq!(node.full_calls.load(Ordering::SeqCst), 1);
    assert!(api.with(|b, _| b.b_pending.is_empty()));
}

#[test]
fn a_pass_admits_and_the_b_pass_releases() {
    let node = SplitNode { split: true, b_time: Duration::from_millis(100), ..Default::default() };
    let (wallet, api, fed) = setup(node.clone(), Some(DeferB::default()));
    let (nf1, raw) = leaf(&wallet, 1, false);
    assert_eq!(submit(&fed, &raw), (true, None));
    // In the planner after System A alone, held back from delivery until System B passes.
    assert!(api.with(|b, _| b.mempool.entries.contains_key(&nf1)));
    assert!(api.with(|b, _| b.b_pending.contains_key(&nf1)));
    wait(|| api.with(|b, _| b.b_pending.is_empty()));
    assert_eq!(node.b_calls.load(Ordering::SeqCst), 1);
    assert!(matches!(fed.transfer_status(&Hash32(nf1)).unwrap(), TransferStatus::Pending { .. } | TransferStatus::InBundleCandidate));
}

#[test]
fn a_flipped_b_byte_passes_a_then_is_evicted_refused_and_charged() {
    let node = SplitNode { split: true, ..Default::default() };
    let (wallet, api, fed) = setup(node.clone(), Some(DeferB::default()));
    let (nf1, raw) = leaf(&wallet, 1, true);
    node.bad_b.lock().unwrap().insert(raw.clone());
    assert_eq!(submit(&fed, &raw), (true, None));
    wait(|| !api.with(|b, _| b.mempool.entries.contains_key(&nf1)));
    assert_eq!(fed.transfer_status(&Hash32(nf1)).unwrap(), TransferStatus::Dropped { reason: DropReason::BadProof });
    // The same bytes again: refused for good, without a node check.
    let calls = node.a_calls.load(Ordering::SeqCst);
    assert_eq!(submit(&fed, &raw), (false, Some(TransferRefusal::BadProof)));
    assert_eq!(node.a_calls.load(Ordering::SeqCst), calls);
    // Charged as a bad-proof sender: four strikes put the client on probation (full checks first).
    for s in 2..5 {
        let (n, r) = leaf(&wallet, s, true);
        node.bad_b.lock().unwrap().insert(r.clone());
        assert_eq!(submit(&fed, &r), (true, None), "seed {s} standing {:?}", fed.standing(&fed.client_id()));
        wait(|| !api.with(|b, _| b.mempool.entries.contains_key(&n)));
    }
    let (n, r) = leaf(&wallet, 9, true);
    node.bad_b.lock().unwrap().insert(r.clone());
    assert_eq!(submit(&fed, &r), (false, Some(TransferRefusal::BadProof)));
    assert!(!api.with(|b, _| b.mempool.entries.contains_key(&n)));
}

#[test]
fn a_timeout_is_never_a_pass() {
    let node = SplitNode { split: true, b_busy: true, ..Default::default() };
    let (wallet, api, fed) = setup(node.clone(), Some(DeferB { timeout: Duration::from_millis(300), retry: Duration::from_millis(20), ..Default::default() }));
    let (nf1, raw) = leaf(&wallet, 1, false);
    assert_eq!(submit(&fed, &raw), (true, None));
    wait(|| !api.with(|b, _| b.mempool.entries.contains_key(&nf1)));
    assert!(node.b_calls.load(Ordering::SeqCst) > 1);
    // Evicted, never passed; the sender is not charged for the node's silence and may send again.
    assert!(matches!(fed.transfer_status(&Hash32(nf1)).unwrap(), TransferStatus::Dropped { .. }));
    assert_eq!(fed.standing(&fed.client_id()), bundler_node::serve::Standing::Good);
}

#[test]
fn a_node_without_split_modes_gets_the_full_check() {
    let node = SplitNode { split: false, ..Default::default() };
    let (wallet, api, fed) = setup(node.clone(), Some(DeferB::default()));
    let (nf1, raw) = leaf(&wallet, 1, false);
    assert_eq!(submit(&fed, &raw), (true, None));
    assert_eq!(node.full_calls.load(Ordering::SeqCst), 1);
    assert!(api.with(|b, _| b.mempool.entries.contains_key(&nf1) && b.b_pending.is_empty()));
}
