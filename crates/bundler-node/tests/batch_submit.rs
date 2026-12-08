//! `submittransfers` in node mode (decision record docs/batch-submit.md): every item checked by
//! the node as `submittransfer` would, `batch_checks` node checks at once on a pool of their own
//! (never the wallet route's `--checks` slots), replies in item order.

use bundler_core::api::CoreApi;
use bundler_core::{testkit, Bundler, Config, MockVerifier, Ms};
use bundler_node::node::{BundleReply, NodeBlock, NodeRpc};
use bundler_node::rpc::RpcError;
use bundler_node::serve::NodeFed;
use bundler_node::{sidecar, tx};
use bundler_proto::{BundlerApi, Bytes, CandidateBundle, SubmitTransfer, TransferRefusal};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

static NOW: AtomicU64 = AtomicU64::new(1_000_000);
fn clock() -> Ms {
    NOW.load(Ordering::SeqCst) as Ms
}

/// A node whose `yugen_checktransfer` takes `delay`, refuses the transactions in `refuse` as a bad
/// proof, and records how many checks ran at once.
#[derive(Clone, Default)]
struct SlowNode {
    delay: Duration,
    refuse: Arc<Mutex<HashSet<Vec<u8>>>>,
    now: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl NodeRpc for SlowNode {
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        self.now.fetch_sub(1, Ordering::SeqCst);
        if self.refuse.lock().unwrap().contains(tx) {
            return Err(RpcError::Node(-26, "bad-proof: bad-yugen-proof-a".into()));
        }
        Ok([0; 32])
    }
}

fn setup(delay: Duration, max_bundle: usize) -> (Bundler<MockVerifier>, Arc<CoreApi<MockVerifier>>, NodeFed<MockVerifier, SlowNode>, SlowNode) {
    let node = SlowNode { delay, ..Default::default() };
    let cfg = Config { max_bundle_transfers: max_bundle, ..Config::one_shot() };
    let mut wallet = Bundler::new(cfg.clone(), MockVerifier);
    let mut core = Bundler::new(cfg, MockVerifier);
    for h in TIP - 130..=TIP {
        let b = node.block(h).unwrap();
        wallet.seed_block(&sidecar::info_of(&b));
        core.seed_block(&sidecar::info_of(&b));
    }
    let api = Arc::new(CoreApi::with_clock(core, clock));
    (wallet, api.clone(), NodeFed::new(api, node.clone()), node)
}

fn leaf(wallet: &Bundler<MockVerifier>, seed: u64) -> ([u8; 32], Vec<u8>) {
    let t = testkit::transfer(seed, 1, TIP, true);
    let s = testkit::submission(wallet, &t, 80);
    (t.nf[0], tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap()))
}

#[test]
fn ordered_mixed_replies_on_their_own_slots() {
    let (wallet, api, mut fed, node) = setup(Duration::from_millis(20), 64);
    // The wallet route's slots are all taken: a single submission is `busy`, a batch is not.
    fed.max_checks = 0;
    fed.batch_checks = 4;
    let leaves: Vec<_> = (100..120).map(|s| leaf(&wallet, s)).collect();
    node.refuse.lock().unwrap().insert(leaves[3].1.clone());
    node.refuse.lock().unwrap().insert(leaves[11].1.clone());
    assert_eq!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(leaves[0].1.clone()) }).unwrap().reason, Some(TransferRefusal::Busy));
    let mut reqs: Vec<SubmitTransfer> = leaves.iter().map(|(_, raw)| SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).collect();
    reqs.push(SubmitTransfer::Leaf { tx: Bytes(vec![0; 10]) }); // malformed: no node check
    reqs.push(SubmitTransfer::Leaf { tx: Bytes(leaves[5].1.clone()) }); // twice in one batch
    reqs.push(SubmitTransfer::Bundle { transfer: Bytes(vec![0; 232]), proof_a: Bytes(vec![1]), proof_b: Bytes(vec![1]) });
    let r = fed.submit_transfers(reqs);
    assert_eq!(r.len(), 23);
    for (i, (nf1, _)) in leaves.iter().enumerate() {
        let rep = r[i].as_ref().unwrap();
        assert_eq!(rep.nf1.0, *nf1, "item {i} in order");
        if i == 3 || i == 11 {
            assert_eq!((rep.accepted, rep.reason), (false, Some(TransferRefusal::BadProof)));
        } else {
            assert!(rep.accepted, "item {i}: {rep:?}");
        }
    }
    assert_eq!(r[20].as_ref().unwrap().reason, Some(TransferRefusal::Malformed));
    let dup = r[21].as_ref().unwrap();
    assert!(dup.accepted && dup.nf1.0 == leaves[5].0);
    assert!(r[22].is_err(), "the bundle route is an error, as for submittransfer");
    assert_eq!(node.peak.load(Ordering::SeqCst), 4, "batch_checks at once, no more");
    assert_eq!(api.with(|c, _| c.mempool.entries.len()), 18);
    // The refused bytes are remembered as for submittransfer: no second node check.
    let calls = node.calls.load(Ordering::SeqCst);
    let again = fed.submit_transfers(vec![SubmitTransfer::Leaf { tx: Bytes(leaves[3].1.clone()) }]);
    assert_eq!(again[0].as_ref().unwrap().reason, Some(TransferRefusal::BadProof));
    assert_eq!(node.calls.load(Ordering::SeqCst), calls);
}

#[test]
fn concurrent_batches_share_the_batch_slots() {
    let (wallet, _, mut fed, node) = setup(Duration::from_millis(30), 64);
    fed.batch_checks = 3;
    let fed = Arc::new(fed);
    let hs: Vec<_> = (0..3)
        .map(|k| {
            let reqs: Vec<_> = (0..6).map(|i| SubmitTransfer::Leaf { tx: Bytes(leaf(&wallet, 200 + k * 10 + i).1) }).collect();
            let fed = fed.clone();
            std::thread::spawn(move || fed.submit_transfers(reqs))
        })
        .collect();
    for h in hs {
        assert!(h.join().unwrap().iter().all(|r| r.as_ref().unwrap().accepted));
    }
    assert_eq!(node.peak.load(Ordering::SeqCst), 3, "three batches still hold three slots at most");
}

/// 100 transfers at once against a node check of `YB_CHECK_MS` (default 60 ms; the fast testnet's
/// was about 6 s): one call with `batch_checks` 8 against one after another on 2 slots.
#[test]
fn hundred_at_once_throughput() {
    let ms: u64 = std::env::var("YB_CHECK_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
    let (wallet, api, mut fed, _) = setup(Duration::from_millis(ms), 128);
    fed.batch_checks = 8;
    let reqs: Vec<_> = (0..100).map(|i| SubmitTransfer::Leaf { tx: Bytes(leaf(&wallet, 1000 + i).1) }).collect();
    let t = Instant::now();
    let r = fed.submit_transfers(reqs);
    let took = t.elapsed();
    assert!(r.iter().all(|r| r.as_ref().unwrap().accepted));
    assert_eq!(api.with(|c, _| c.mempool.entries.len()), 100);
    // 13 rounds of 8 checks; one at a time would be 100 checks.
    assert!(took < Duration::from_millis(ms * 100 / 2), "{took:?}");
    eprintln!("100 transfers, node check {ms} ms, batch_checks 8: {:.2} s ({:.1}/s; one at a time {:.1} s)", took.as_secs_f64(), 100.0 / took.as_secs_f64(), ms as f64 * 100.0 / 1000.0);
}
