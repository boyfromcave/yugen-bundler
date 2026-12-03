//! `submittransfer` in node mode (decision record yugen-bundler-first rules 2 and 3): routes leaf
//! and deposit, each checked by the node (`yugen_checktransfer`) before the core admits it.

use bundler_core::api::CoreApi;
use bundler_core::{statement, testkit, Bundler, Config, MockVerifier, Ms, System, TaskKind};
use bundler_proto as wire;
use std::sync::atomic::{AtomicU64, Ordering};
use bundler_node::node::{BundleReply, NodeBlock, NodeRpc};
use bundler_node::rpc::RpcError;
use bundler_node::serve::NodeFed;
use bundler_node::{sidecar, tx};
use bundler_proto::{BundlerApi, Bytes, CandidateBundle, Route, SubmitTransfer, TransferRefusal};
use std::sync::{Arc, Mutex};
use yugen_ref::bundle::{DepositInput, Outpoint};
use yugen_ref::transfer::Transfer;

const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

static NOW: AtomicU64 = AtomicU64::new(1_000_000);
fn clock() -> Ms {
    NOW.load(Ordering::SeqCst) as Ms
}
fn advance(ms: u64) {
    NOW.fetch_add(ms, Ordering::SeqCst);
}

/// A pull miner over the contract until no task is ready.
fn mine_tasks(api: &CoreApi<MockVerifier>) {
    let req = wire::TemplateRequest { payout: Bytes(testkit::script(3)), max_tasks: Some(16), ..Default::default() };
    for _ in 0..64 {
        let t = api.bundle_template(&req).unwrap();
        if t.tasks.is_empty() {
            break;
        }
        for task in &t.tasks {
            let k = match (task.kind, task.statement.half) {
                (wire::TaskKind::AJob, _) => TaskKind::A,
                (wire::TaskKind::BInternal, h) => TaskKind::BInternal(h.unwrap()),
                (wire::TaskKind::BTop, _) => TaskKind::BTop,
            };
            let p = MockVerifier::task_proof(k, &task.statement.digest.0, 64);
            api.submit_work(wire::SubmitWork { task_id: task.task_id.clone(), proof: Some(Bytes(p)), proof_url: None, proof_sha256: None, latency: None }).unwrap();
        }
    }
}

/// What the fake node answers to `yugen_checktransfer`.
#[derive(Clone)]
enum Check {
    Ok,
    Refuse(i64, &'static str),
    Down,
}

#[derive(Clone)]
struct FakeNode {
    check: Arc<Mutex<Check>>,
    calls: Arc<Mutex<Vec<(usize, String)>>>,
    /// Coins spent elsewhere (txid, index).
    spent: Arc<Mutex<Vec<([u8; 32], u32)>>>,
}

impl NodeRpc for FakeNode {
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
    fn coin_unspent(&self, txid: &[u8; 32], index: u32) -> Result<bool, RpcError> {
        Ok(!self.spent.lock().unwrap().contains(&(*txid, index)))
    }
    fn check_transfer(&self, tx: &[u8], route: &str) -> Result<[u8; 32], RpcError> {
        self.calls.lock().unwrap().push((tx.len(), route.to_string()));
        match *self.check.lock().unwrap() {
            Check::Ok => Ok([0; 32]),
            Check::Refuse(c, m) => Err(RpcError::Node(c, m.into())),
            Check::Down => Err(RpcError::Io("connection refused".into())),
        }
    }
}

fn setup(check: Check) -> (Bundler<MockVerifier>, Arc<CoreApi<MockVerifier>>, NodeFed<MockVerifier, FakeNode>, FakeNode) {
    setup_with(check, Config { max_bundle_transfers: 4, ..Config::one_shot() })
}

fn setup_with(check: Check, cfg: Config) -> (Bundler<MockVerifier>, Arc<CoreApi<MockVerifier>>, NodeFed<MockVerifier, FakeNode>, FakeNode) {
    let node = FakeNode { check: Arc::new(Mutex::new(check)), calls: Arc::default(), spent: Arc::default() };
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

fn leaf_tx(wallet: &Bundler<MockVerifier>, seed: u64) -> (Transfer, Vec<u8>) {
    let t = testkit::transfer(seed, 1, TIP, true);
    let s = testkit::submission(wallet, &t, 80);
    (t, tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap()))
}

/// A deposit of 1 YEC from two coins, its scriptSigs (opaque here) signing `dep_sighash`.
fn deposit_tx(wallet: &Bundler<MockVerifier>, seed: u64) -> (Transfer, Vec<DepositInput>, Vec<u8>) {
    let mut t = testkit::transfer(seed, 1, TIP, true);
    t.value_balance = -100_000_000;
    let vout = vec![0u8]; // no transparent outputs
    let vin: Vec<DepositInput> = (0..2).map(|i| DepositInput { prevout: Outpoint { txid: [seed as u8 + i; 32], index: i as u32 }, script_sig: vec![0x47; 72] }).collect();
    let anchor = wallet.chain.resolve(t.anchor_slot).unwrap().clone();
    let (_, lpi) = statement::leaf_public(&t, &vout, &anchor, wallet.cfg.branch_id, wallet.cfg.network, wallet.chain.mode);
    let (a, b) = (MockVerifier::wallet_proof(System::A, &lpi, 80), MockVerifier::wallet_proof(System::B, &lpi, 80));
    let raw = tx::build_with(&vin, &vout, &t.encode(), &a, &b, tx::leaf_expiry(&t.encode(), TIP + 1).unwrap());
    (t, vin, raw)
}

#[test]
fn leaf_accepted_after_node_check() {
    let (wallet, api, fed, node) = setup(Check::Ok);
    let (t, raw) = leaf_tx(&wallet, 1);
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
    assert!(r.accepted && r.reason.is_none(), "{r:?}");
    assert_eq!((r.route, r.nf1.0), (Route::Leaf, t.nf[0]));
    assert_eq!(*node.calls.lock().unwrap(), vec![(raw.len(), "leaf".to_string())]);
    assert!(api.with(|c, _| c.mempool.entries.contains_key(&t.nf[0])));
    // Again: a duplicate, answered without asking the node.
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap();
    assert_eq!((r.accepted, r.reason), (true, Some(TransferRefusal::Duplicate)));
    assert_eq!(node.calls.lock().unwrap().len(), 1);
}

#[test]
fn deposit_with_inputs_reaches_a_candidate_bundle() {
    let (wallet, api, fed, node) = setup(Check::Ok);
    let (t, vin, raw) = deposit_tx(&wallet, 7);
    // A deposit is not a leaf: route leaf refuses it before the node is asked.
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::WrongRoute)));
    assert!(node.calls.lock().unwrap().is_empty());
    let r = fed.submit_transfer(SubmitTransfer::Deposit { tx: Bytes(raw) }).unwrap();
    assert!(r.accepted && r.reason.is_none(), "{r:?}");
    assert_eq!(r.route, Route::Deposit);
    assert_eq!(node.calls.lock().unwrap()[0].1, "deposit");
    // Three leaf transfers beside it fill a bundle of four.
    for s in 20..23 {
        let (_, raw) = leaf_tx(&wallet, s);
        assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap().accepted);
    }
    let mut found = None;
    for _ in 0..30 {
        advance(11_000);
        api.tick();
        api.pump();
        mine_tasks(&api);
        api.pump();
        for c in api.candidates(8) {
            let bundle = yugen_ref::bundle::Bundle::decode(&bundler_core::api::candidate_to_wire(c).tx.0).unwrap();
            found = found.or(bundle.records.into_iter().find(|r| r.transfer == t));
        }
        if found.is_some() {
            break;
        }
    }
    let rec = found.expect("the deposit is in a candidate bundle record");
    assert_eq!(rec.vin, vin);
    assert_eq!(rec.vout.as_deref(), Some(&[0u8][..]));
}

#[test]
fn node_refusal_is_mapped() {
    for (code, reason, want) in [
        (-26, "bad-proof: bad-yugen-proof-a", TransferRefusal::BadProof),
        (-26, "conflict: bad-yugen-nullifier-in-mempool", TransferRefusal::Conflict),
        (-27, "duplicate: txn-already-in-mempool", TransferRefusal::Conflict),
        (-26, "spent: bad-yugen-nullifier-spent", TransferRefusal::Spent),
        (-26, "deposit-unconfirmed: bad-yugen-bundle-deposit-unconfirmed", TransferRefusal::Busy),
        (-26, "anchor-window", TransferRefusal::AnchorWindow),
        (-26, "capacity: bad-yugen-value-cap", TransferRefusal::Capacity),
        (-26, "capacity: bad-yugen-tree-full", TransferRefusal::Capacity),
        (-26, "fee-too-low: below the class", TransferRefusal::FeeTooLow),
        (-26, "wrong-route: bad-yugen-leaf-without-leaffee", TransferRefusal::WrongRoute),
        (-26, "not-active: bad-yugen-tx-before-activation", TransferRefusal::Busy),
        (-26, "node-fault: yugen-verifier-failed", TransferRefusal::Busy),
        (-25, "busy", TransferRefusal::Busy),
        (-26, "deposit-script: bad-yugen-bundle-deposit-script", TransferRefusal::Malformed),
        (-26, "malformed: TX decode failed", TransferRefusal::Malformed),
        // Exact codes only: a substring of a known code is not that code.
        (-26, "bad-yugen-proof-a", TransferRefusal::Malformed),
        (-26, "spent-ish: x", TransferRefusal::Malformed),
        (-28, "Loading block index...", TransferRefusal::Busy),
    ] {
        let (wallet, api, fed, _) = setup(Check::Refuse(code, reason));
        let (t, raw) = leaf_tx(&wallet, 3);
        let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap();
        assert_eq!((r.accepted, r.reason, r.nf1.0), (false, Some(want), t.nf[0]), "{reason}");
        assert!(api.with(|c, _| c.mempool.entries.is_empty()));
    }
}

#[test]
fn transport_error_is_busy_and_checks_are_bounded() {
    let (wallet, api, mut fed, _) = setup(Check::Down);
    let (_, raw) = leaf_tx(&wallet, 4);
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Busy)));
    assert!(api.with(|c, _| c.mempool.entries.is_empty()));
    // No check slot: busy without calling the node.
    fed.max_checks = 0;
    *fed.node.check.lock().unwrap() = Check::Ok;
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap();
    assert_eq!(r.reason, Some(TransferRefusal::Busy));
    assert_eq!(fed.node.calls.lock().unwrap().len(), 1);
    // The bundle route is not served in node mode.
    assert!(fed.submit_transfer(SubmitTransfer::Bundle { transfer: Bytes(vec![0; 232]), proof_a: Bytes(vec![1]), proof_b: Bytes(vec![1]) }).is_err());
}

#[test]
fn final_refusal_is_remembered_without_a_second_node_check() {
    let (wallet, _, fed, node) = setup(Check::Refuse(-26, "bad-proof: bad-yugen-proof-a"));
    let (_, raw) = leaf_tx(&wallet, 9);
    for _ in 0..3 {
        let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
        assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::BadProof)));
    }
    assert_eq!(node.calls.lock().unwrap().len(), 1);
    // A temporary refusal is not remembered: the node is asked again.
    let (wallet, _, fed, node) = setup(Check::Refuse(-25, "busy"));
    let (_, raw) = leaf_tx(&wallet, 10);
    for _ in 0..2 {
        assert_eq!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap().reason, Some(TransferRefusal::Busy));
    }
    assert_eq!(node.calls.lock().unwrap().len(), 2);
}

#[test]
fn malformed_bytes_never_reach_the_node() {
    let (_, _, fed, node) = setup(Check::Ok);
    for raw in [vec![0u8; 10], vec![0xff; 5000]] {
        let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
        assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Malformed)));
        let r = fed.submit_transfer(SubmitTransfer::Deposit { tx: Bytes(raw) }).unwrap();
        assert!(!r.accepted);
    }
    assert!(node.calls.lock().unwrap().is_empty());
}

#[test]
fn a_lone_transfer_becomes_a_bundle_of_one() {
    // Sparse network (lead ruling 2026-12-03): one transfer and nothing else still bundles, with the
    // daemon's default config (yugen-bundlerd: --max-bundle 8 on fastnet).
    let (wallet, api, fed, _) = setup_with(Check::Ok, Config { max_bundle_transfers: 8, ..Config::default() });
    let (t, raw) = leaf_tx(&wallet, 30);
    assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap().accepted);
    let mut found = None;
    for _ in 0..120 {
        advance(11_000);
        api.tick();
        api.pump();
        mine_tasks(&api);
        api.pump();
        found = api.candidates(8).into_iter().find(|c| c.transfers == 1);
        if found.is_some() {
            break;
        }
    }
    let c = found.expect("a candidate bundle of one");
    let bundle = yugen_ref::bundle::Bundle::decode(&bundler_core::api::candidate_to_wire(c).tx.0).unwrap();
    assert_eq!(bundle.records.len(), 1);
    assert_eq!(bundle.records[0].transfer, t);
}

#[test]
fn same_nf1_other_bytes_is_checked_again() {
    // The refusal memo is keyed by nf_1 and the bytes: a bad transaction carrying someone's nf_1
    // never answers for a different transaction with that nf_1.
    let (wallet, _, fed, node) = setup(Check::Refuse(-26, "bad-proof: bad-yugen-proof-a"));
    let (_, raw) = leaf_tx(&wallet, 11);
    fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).unwrap();
    let mut other = raw.clone();
    let last = other.len() - 5;
    other[last] ^= 1;
    if tx::parse(&other).is_ok() {
        fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(other) }).unwrap();
        assert_eq!(node.calls.lock().unwrap().len(), 2);
    }
}

#[test]
fn deposit_with_a_spent_input_leaves_the_candidate() {
    let (wallet, api, fed, node) = setup(Check::Ok);
    let (t, vin, raw) = deposit_tx(&wallet, 40);
    assert!(fed.submit_transfer(SubmitTransfer::Deposit { tx: Bytes(raw) }).unwrap().accepted);
    for s in 41..44 {
        let (_, raw) = leaf_tx(&wallet, s);
        assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap().accepted);
    }
    let holds = |api: &CoreApi<MockVerifier>| {
        api.candidates(8).into_iter().any(|c| {
            yugen_ref::bundle::Bundle::decode(&bundler_core::api::candidate_to_wire(c).tx.0).unwrap().records.iter().any(|r| r.transfer == t)
        })
    };
    for _ in 0..30 {
        advance(11_000);
        api.tick();
        api.pump();
        mine_tasks(&api);
        api.pump();
        if holds(&api) {
            break;
        }
    }
    assert!(holds(&api), "the deposit reached a candidate");
    let mut sc = sidecar::Sidecar::new(node.clone(), api.clone(), sidecar::Config::default());
    sc.step().unwrap();
    assert!(api.with(|c, _| c.mempool.entries.contains_key(&t.nf[0])), "unspent inputs: kept");
    // Its first input is spent elsewhere: the next check drops it and no candidate carries it.
    node.spent.lock().unwrap().push((vin[0].prevout.txid, vin[0].prevout.index));
    let mut dropped = vec![];
    for _ in 0..sidecar::DEPOSIT_CHECK_STEPS {
        dropped.extend(sc.step().unwrap().dropped_deposits);
    }
    assert_eq!(dropped, vec![t.nf[0]]);
    assert!(!api.with(|c, _| c.mempool.entries.contains_key(&t.nf[0])));
    assert!(!holds(&api), "no candidate carries the deposit");
}
