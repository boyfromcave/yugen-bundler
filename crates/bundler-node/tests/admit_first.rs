//! Admit first, verify behind (docs/admit-first.md): on the credentialed listener a transfer is
//! accepted after the node's cheap checks, its wallet proofs are verified in the background, and
//! only then does the core (and so any sub-bundle) see it.

use bundler_core::api::CoreApi;
use bundler_core::{testkit, Bundler, Config, MockVerifier, Ms};
use bundler_node::node::{BundleReply, Checks, NodeBlock, NodeRpc};
use bundler_node::rpc::RpcError;
use bundler_node::serve::{AdmitFirst, NodeFed, Standing, WalletFed};
use bundler_node::{sidecar, tx};
use bundler_proto::{BundlerApi, Bytes, CandidateBundle, DropReason, Hash32, SubmitTransfer, TransferRefusal, TransferStatus};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

static NOW: AtomicU64 = AtomicU64::new(1_000_000);
fn clock() -> Ms {
    NOW.load(Ordering::SeqCst) as Ms
}

/// The proof step of the fake node: a sleep, or the real `yugen-leafverify serve` pool.
type Prover = Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>;

/// A node with the two `yugen_checktransfer` modes: "cheap" takes `cheap`, "proofs" (and the full
/// check) run `prove`, refusing the bytes in `refuse` as a bad proof. `old`: a node without modes.
#[derive(Clone)]
struct ModeNode {
    cheap: Duration,
    prove: Prover,
    refuse: Arc<Mutex<HashSet<Vec<u8>>>>,
    old: bool,
    /// Answers a "proofs" call as if it had ignored the mode: cheap checks only, echo "cheap".
    lazy: bool,
    full_calls: Arc<AtomicUsize>,
    cheap_calls: Arc<AtomicUsize>,
    proof_calls: Arc<AtomicUsize>,
    /// The deadlines a cheap check was given (`check_transfer_mode_within`).
    within: Arc<Mutex<Vec<Duration>>>,
}

impl ModeNode {
    fn sleeping(cheap: Duration, proof: Duration) -> Self {
        let prove: Prover = Arc::new(move |bad| {
            std::thread::sleep(proof);
            if bad { Err("REJECT proof A: MerkleRootMismatch".into()) } else { Ok(()) }
        });
        Self { cheap, prove, refuse: Default::default(), old: false, lazy: false, full_calls: Default::default(), cheap_calls: Default::default(), proof_calls: Default::default(), within: Default::default() }
    }
    fn proofs(&self, tx: &[u8]) -> Result<(), RpcError> {
        let bad = self.refuse.lock().unwrap().contains(tx);
        (self.prove)(bad).map_err(|e| RpcError::Node(-26, format!("bad-proof: bad-yugen-proof ({e})")))
    }
}

impl NodeRpc for ModeNode {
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
        std::thread::sleep(self.cheap);
        self.proofs(tx).map(|_| [0; 32])
    }
    fn check_transfer_mode_within(&self, tx: &[u8], route: &str, checks: Checks, timeout: Duration) -> Result<([u8; 32], Option<Checks>), RpcError> {
        self.within.lock().unwrap().push(timeout);
        // A node slower than the deadline: the client gives up at the deadline, as the RPC client does.
        if checks == Checks::Cheap && !self.old && self.cheap > timeout {
            std::thread::sleep(timeout);
            return Err(RpcError::Io("timed out".into()));
        }
        self.check_transfer_mode(tx, route, checks)
    }
    fn check_transfer_mode(&self, tx: &[u8], route: &str, checks: Checks) -> Result<([u8; 32], Option<Checks>), RpcError> {
        if self.old {
            return self.check_transfer(tx, route).map(|n| (n, None));
        }
        std::thread::sleep(self.cheap);
        match checks {
            Checks::Cheap => {
                self.cheap_calls.fetch_add(1, Ordering::SeqCst);
                Ok(([0; 32], Some(Checks::Cheap)))
            }
            Checks::Proofs => {
                self.proof_calls.fetch_add(1, Ordering::SeqCst);
                if self.lazy {
                    return Ok(([0; 32], Some(Checks::Cheap)));
                }
                self.proofs(tx).map(|_| ([0; 32], Some(Checks::Proofs)))
            }
            // This node has no split modes: it runs every check.
            Checks::ProofA | Checks::ProofB => self.proofs(tx).map(|_| ([0; 32], Some(Checks::Proofs))),
        }
    }
}

type Fed = Arc<NodeFed<MockVerifier, ModeNode>>;

fn setup(node: ModeNode, af: Option<AdmitFirst>) -> (Bundler<MockVerifier>, Arc<CoreApi<MockVerifier>>, Fed) {
    let cfg = Config { max_bundle_transfers: 128, ..Config::one_shot() };
    let mut wallet = Bundler::new(cfg.clone(), MockVerifier);
    let mut core = Bundler::new(cfg, MockVerifier);
    for h in TIP - 130..=TIP {
        let b = node.block(h).unwrap();
        wallet.seed_block(&sidecar::info_of(&b));
        core.seed_block(&sidecar::info_of(&b));
    }
    let api = Arc::new(CoreApi::with_clock(core, clock));
    let mut fed = NodeFed::new(api.clone(), node);
    fed.batch_checks = 8;
    fed.admit_first = af;
    let fed = Arc::new(fed);
    fed.start_verifiers();
    (wallet, api, fed)
}

fn leaf(wallet: &Bundler<MockVerifier>, seed: u64) -> ([u8; 32], Vec<u8>) {
    let t = testkit::transfer(seed, 1, TIP, true);
    let s = testkit::submission(wallet, &t, 80);
    (t.nf[0], tx::build(&s.transfer, &s.proofs.a, &s.proofs.b, tx::leaf_expiry(&s.transfer, TIP + 1).unwrap()))
}

fn status(fed: &Fed, nf1: &[u8; 32]) -> TransferStatus {
    fed.transfer_status(&Hash32(*nf1)).unwrap()
}

fn held(api: &CoreApi<MockVerifier>, nf1: &[u8; 32]) -> bool {
    api.with(|c, _| c.mempool.entries.contains_key(nf1))
}

/// Waits until nothing is verifying; panics after `max`.
fn drain(fed: &Fed, max: Duration) -> Duration {
    let t = Instant::now();
    while fed.verifying() > 0 {
        assert!(t.elapsed() < max, "still verifying {} after {max:?}", fed.verifying());
        std::thread::sleep(Duration::from_millis(5));
    }
    t.elapsed()
}

fn af(proof_checks: usize) -> AdmitFirst {
    AdmitFirst { proof_checks, retry: Duration::from_millis(10), ..Default::default() }
}

#[test]
fn good_batch_admitted_fast_then_verified() {
    let node = ModeNode::sleeping(Duration::from_millis(5), Duration::from_millis(200));
    let (wallet, api, fed) = setup(node.clone(), Some(af(4)));
    let leaves: Vec<_> = (0..40).map(|i| leaf(&wallet, 100 + i)).collect();
    let t = Instant::now();
    let r = fed.submit_transfers(leaves.iter().map(|(_, raw)| SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).collect());
    let admitted = t.elapsed();
    assert!(r.iter().all(|r| r.as_ref().unwrap().accepted && r.as_ref().unwrap().reason.is_none()));
    // 40 cheap checks, 8 at once: far below one proof check per transfer (40 x 200 ms).
    assert!(admitted < Duration::from_millis(1500), "{admitted:?}");
    // Accepted, not yet in the core: pending and verifying.
    let (nf_last, _) = leaves[39];
    assert_eq!(status(&fed, &nf_last), TransferStatus::Pending { verifying: true });
    assert_eq!(node.full_calls.load(Ordering::SeqCst), 0, "no synchronous full check");
    drain(&fed, Duration::from_secs(10));
    assert_eq!(api.with(|c, _| c.mempool.entries.len()), 40);
    assert_eq!(node.proof_calls.load(Ordering::SeqCst), 40);
    for (nf1, _) in &leaves {
        assert!(matches!(status(&fed, nf1), TransferStatus::Pending { verifying: false } | TransferStatus::InBundleCandidate));
    }
    // A resubmission of a held transfer is a duplicate, with no node call.
    let calls = node.cheap_calls.load(Ordering::SeqCst);
    let d = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(leaves[0].1.clone()) }).unwrap();
    assert_eq!((d.accepted, d.reason), (true, Some(TransferRefusal::Duplicate)));
    assert_eq!(node.cheap_calls.load(Ordering::SeqCst), calls);
}

#[test]
fn bad_proof_never_reaches_the_core_and_is_dropped() {
    let node = ModeNode::sleeping(Duration::from_millis(2), Duration::from_millis(30));
    let (wallet, api, fed) = setup(node.clone(), Some(af(2)));
    let leaves: Vec<_> = (0..12).map(|i| leaf(&wallet, 300 + i)).collect();
    let bad: Vec<usize> = vec![2, 7, 11];
    for &i in &bad {
        node.refuse.lock().unwrap().insert(leaves[i].1.clone());
    }
    let r = fed.submit_transfers(leaves.iter().map(|(_, raw)| SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).collect());
    assert!(r.iter().all(|r| r.as_ref().unwrap().accepted), "all admitted on the cheap checks");
    // While they verify, the core never holds a bad one: no tree (and so no sub-bundle) can take it.
    let t = Instant::now();
    while fed.verifying() > 0 {
        for &i in &bad {
            assert!(!held(&api, &leaves[i].0), "bad leaf {i} reached the core");
        }
        assert!(t.elapsed() < Duration::from_secs(10));
    }
    for (i, (nf1, _)) in leaves.iter().enumerate() {
        if bad.contains(&i) {
            assert!(!held(&api, nf1));
            assert_eq!(status(&fed, nf1), TransferStatus::Dropped { reason: DropReason::BadProof });
        } else {
            assert!(held(&api, nf1), "good leaf {i}");
        }
    }
    // No candidate tree names a bad leaf.
    let cands = api.candidates(64);
    let in_trees: HashSet<[u8; 32]> = api.with(|c, _| c.nodes.values().flat_map(|n| n.leaves.iter().map(|l| l.nf1)).collect());
    for &i in &bad {
        assert!(!in_trees.contains(&leaves[i].0));
    }
    let _ = cands;
    // The same bytes again: answered from the refusal memo, no node call.
    let calls = node.cheap_calls.load(Ordering::SeqCst) + node.proof_calls.load(Ordering::SeqCst);
    let again = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(leaves[2].1.clone()) }).unwrap();
    assert_eq!((again.accepted, again.reason), (false, Some(TransferRefusal::BadProof)));
    assert_eq!(node.cheap_calls.load(Ordering::SeqCst) + node.proof_calls.load(Ordering::SeqCst), calls);
    // The JSON a wallet reads.
    let j = serde_json::to_value(status(&fed, &leaves[2].0)).unwrap();
    assert_eq!(j, serde_json::json!({"status": "dropped", "reason": "bad-proof"}));
    assert_eq!(serde_json::to_value(TransferStatus::Pending { verifying: true }).unwrap(), serde_json::json!({"status": "pending", "verifying": true}));
    assert_eq!(serde_json::to_value(TransferStatus::Pending { verifying: false }).unwrap(), serde_json::json!({"status": "pending"}));
    assert_eq!(serde_json::from_value::<TransferStatus>(serde_json::json!({"status": "pending"})).unwrap(), TransferStatus::Pending { verifying: false });
}

#[test]
fn status_transitions() {
    let node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(300));
    let (wallet, _api, fed) = setup(node.clone(), Some(af(1)));
    let (good, graw) = leaf(&wallet, 500);
    let (bad, braw) = leaf(&wallet, 501);
    node.refuse.lock().unwrap().insert(braw.clone());
    assert_eq!(status(&fed, &good), TransferStatus::Unknown);
    assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(graw) }).unwrap().accepted);
    assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(braw) }).unwrap().accepted);
    assert_eq!(status(&fed, &good), TransferStatus::Pending { verifying: true });
    assert_eq!(status(&fed, &bad), TransferStatus::Pending { verifying: true });
    drain(&fed, Duration::from_secs(5));
    assert!(matches!(status(&fed, &good), TransferStatus::Pending { verifying: false } | TransferStatus::InBundleCandidate));
    assert_eq!(status(&fed, &bad), TransferStatus::Dropped { reason: DropReason::BadProof });
}

#[test]
fn bad_proofs_put_the_credential_on_probation_then_ban_it() {
    let node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(5));
    let (wallet, _api, fed) = setup(node.clone(), Some(AdmitFirst { probation: 2, ban: 3, ..af(1) }));
    let mut seed = 700;
    let mut send_bad = || {
        let (nf1, raw) = leaf(&wallet, seed);
        seed += 1;
        node.refuse.lock().unwrap().insert(raw.clone());
        let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap();
        drain(&fed, Duration::from_secs(5));
        (nf1, r)
    };
    for _ in 0..2 {
        assert!(send_bad().1.accepted, "admitted first while in good standing");
    }
    assert_eq!(fed.standing("auth@-"), Standing::Probation);
    // On probation: the synchronous full check, refused at once like today.
    let full = node.full_calls.load(Ordering::SeqCst);
    let (_, r) = send_bad();
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::BadProof)));
    assert_eq!(node.full_calls.load(Ordering::SeqCst), full + 1);
    // Still counted: the third bad proof bans the credential.
    assert_eq!(fed.standing("auth@-"), Standing::Banned);
    let calls = node.cheap_calls.load(Ordering::SeqCst) + node.full_calls.load(Ordering::SeqCst);
    let (_, good) = leaf(&wallet, 900);
    let r = fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(good) }).unwrap();
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Busy)));
    assert_eq!(node.cheap_calls.load(Ordering::SeqCst) + node.full_calls.load(Ordering::SeqCst), calls, "a banned credential costs no node check");
}

/// One shared credential, two client addresses: the bad one is banned, the honest one keeps
/// admit-first; the credential-wide total still caps many addresses.
#[test]
fn penalties_are_per_client_address_with_a_credential_cap() {
    use std::net::IpAddr;
    let node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(2));
    let (wallet, _api, fed) = setup(node.clone(), Some(AdmitFirst { probation: 2, ban: 3, ban_total: 5, ..af(1) }));
    let bad_ip: IpAddr = "2001:db8:1:2::7".parse().unwrap();
    let mut seed = 1100;
    let mut send = |ip: IpAddr, bad: bool| {
        let (_, raw) = leaf(&wallet, seed);
        seed += 1;
        if bad {
            node.refuse.lock().unwrap().insert(raw.clone());
        }
        let r = bundler_proto::with_client(Some(ip), || fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap());
        drain(&fed, Duration::from_secs(5));
        r
    };
    for _ in 0..3 {
        send(bad_ip, true);
    }
    assert_eq!(fed.standing(&format!("auth@{bad_ip}")), Standing::Banned);
    // The client key is what the RPC server hands over (IPv6 by /64): the banned client.
    let r = send(bad_ip, false);
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Busy)));
    // An honest caller on the same credential is untouched: admitted first.
    let honest: IpAddr = "192.0.2.10".parse().unwrap();
    let cheap = node.cheap_calls.load(Ordering::SeqCst);
    let r = send(honest, false);
    assert!(r.accepted && r.reason.is_none());
    assert_eq!(node.cheap_calls.load(Ordering::SeqCst), cheap + 1, "admitted on the cheap checks");
    assert_eq!(fed.standing("auth@192.0.2.10"), Standing::Good);
    // Many addresses, one bad proof each: the credential total (5) bans every client.
    for i in 0..2 {
        send(format!("198.51.100.{i}").parse().unwrap(), true);
    }
    assert_eq!(fed.standing("auth@192.0.2.10"), Standing::Banned);
    let r = send(honest, false);
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Busy)));
}

/// A node that answers a "proofs" call without echoing "proofs" has not verified anything: the
/// transfer never reaches the core, and is dropped (`expired`) after `give_up`.
#[test]
fn a_proofs_pass_needs_the_proofs_echo() {
    let mut node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(1));
    node.lazy = true;
    let (wallet, api, fed) = setup(node.clone(), Some(AdmitFirst { give_up: Duration::from_millis(200), ..af(1) }));
    let (nf1, raw) = leaf(&wallet, 1200);
    assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap().accepted);
    std::thread::sleep(Duration::from_millis(50));
    assert!(!held(&api, &nf1));
    let (n, oldest) = fed.verifying_stats();
    assert_eq!(n, 1);
    assert!(oldest >= Duration::from_millis(40), "{oldest:?}");
    drain(&fed, Duration::from_secs(5));
    assert!(!held(&api, &nf1), "a cheap answer to a proofs call never counts as verified");
    assert!(node.proof_calls.load(Ordering::SeqCst) >= 2, "asked again");
    assert_eq!(status(&fed, &nf1), TransferStatus::Dropped { reason: DropReason::Expired });
    assert_eq!(fed.verifying_stats(), (0, Duration::ZERO));
}

#[test]
fn open_wallet_route_keeps_the_synchronous_check() {
    let node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(20));
    let (wallet, api, fed) = setup(node.clone(), Some(af(1)));
    let w = WalletFed(fed.clone(), Duration::from_secs(5));
    let (nf1, raw) = leaf(&wallet, 950);
    let r = w.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap();
    assert!(r.accepted && r.reason.is_none());
    assert_eq!((node.full_calls.load(Ordering::SeqCst), node.cheap_calls.load(Ordering::SeqCst)), (1, 0));
    assert!(held(&api, &nf1), "in the core at once: verified before the reply");
    assert_eq!(fed.verifying(), 0);
}

#[test]
fn an_old_node_without_modes_is_checked_in_full() {
    let mut node = ModeNode::sleeping(Duration::from_millis(1), Duration::from_millis(5));
    node.old = true;
    let (wallet, api, fed) = setup(node.clone(), Some(af(1)));
    let (nf1, raw) = leaf(&wallet, 960);
    assert!(fed.submit_transfer(SubmitTransfer::Leaf { tx: Bytes(raw) }).unwrap().accepted);
    assert_eq!(fed.verifying(), 0);
    assert!(held(&api, &nf1));
}

// ------------------------------------------------------------------ timing

/// `yugen-leafverify serve` processes, one request at a time each (the node's pool, in miniature).
struct Serve(Vec<Mutex<(Child, ChildStdin, BufReader<ChildStdout>)>>);

impl Serve {
    fn new(bin: &str, n: usize) -> Self {
        Serve(
            (0..n)
                .map(|_| {
                    let mut c = Command::new(bin).arg("serve").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("serve");
                    let (i, o) = (c.stdin.take().unwrap(), c.stdout.take().unwrap());
                    let mut o = BufReader::new(o);
                    let mut l = String::new();
                    o.read_line(&mut l).unwrap();
                    assert_eq!(l.trim(), "READY");
                    Mutex::new((c, i, o))
                })
                .collect(),
        )
    }
    fn verify(&self, doc: &str) -> String {
        loop {
            for w in &self.0 {
                if let Ok(mut g) = w.try_lock() {
                    let (_, i, o) = &mut *g;
                    writeln!(i, "{{\"cmd\":\"verify\",\"req\":{doc}}}").unwrap();
                    i.flush().unwrap();
                    let mut l = String::new();
                    o.read_line(&mut l).unwrap();
                    return l.trim().to_string();
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// 100 transfers in one call: time to all admitted, and to all verified. The proof step is a sleep of
/// `YB_PROOF_MS` (default 700, one persistent check on this Mac) on `YB_WORKERS` node workers (default
/// 4), or, with `YUGEN_LEAFVERIFY` (a `yugen-leafverify` with `serve`) and `YB_REQ_DIR` (prebuilt
/// verify requests r0, r2, r4, r5 that pass), the real verifier.
#[test]
fn hundred_admitted_then_verified() {
    let n: u64 = std::env::var("YB_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    let workers: usize = std::env::var("YB_WORKERS").ok().and_then(|v| v.parse().ok()).unwrap_or(4);
    let cheap = Duration::from_millis(std::env::var("YB_CHEAP_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(10));
    let (prove, what): (Prover, String) = match (std::env::var("YUGEN_LEAFVERIFY"), std::env::var("YB_REQ_DIR")) {
        (Ok(bin), Ok(dir)) => {
            let docs: Vec<String> = ["r0", "r2", "r4", "r5"].iter().map(|r| std::fs::read_to_string(format!("{dir}/{r}.json")).unwrap()).collect();
            let serve = Arc::new(Serve::new(&bin, workers));
            let k = Arc::new(AtomicUsize::new(0));
            (Arc::new(move |_| {
                let a = serve.verify(&docs[k.fetch_add(1, Ordering::SeqCst) % docs.len()]);
                if a == "ACCEPT" { Ok(()) } else { Err(a) }
            }), format!("real yugen-leafverify serve x{workers}"))
        }
        _ => {
            let ms: u64 = std::env::var("YB_PROOF_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(700);
            let slots = Arc::new((Mutex::new(0usize), std::sync::Condvar::new()));
            (Arc::new(move |_| {
                // The node's pool: `workers` proof checks at once.
                let (m, cv) = &*slots;
                let mut g = m.lock().unwrap();
                while *g >= workers {
                    g = cv.wait(g).unwrap();
                }
                *g += 1;
                drop(g);
                std::thread::sleep(Duration::from_millis(ms));
                *m.lock().unwrap() -= 1;
                cv.notify_one();
                Ok(())
            }), format!("fake proof {ms} ms on {workers} workers"))
        }
    };
    let node = ModeNode { cheap, prove, refuse: Default::default(), old: false, lazy: false, full_calls: Default::default(), cheap_calls: Default::default(), proof_calls: Default::default(), within: Default::default() };
    let (wallet, api, fed) = setup(node, Some(af(workers)));
    let reqs: Vec<_> = (0..n).map(|i| SubmitTransfer::Leaf { tx: Bytes(leaf(&wallet, 5000 + i).1) }).collect();
    let t = Instant::now();
    let r = fed.submit_transfers(reqs);
    let admitted = t.elapsed();
    assert!(r.iter().all(|r| r.as_ref().unwrap().accepted));
    drain(&fed, Duration::from_secs(600));
    let verified = t.elapsed();
    assert_eq!(api.with(|c, _| c.mempool.entries.len()), n as usize);
    eprintln!("{n} transfers ({what}, cheap check {} ms, 8 at once): admitted in {:.2} s, all verified in {:.2} s", cheap.as_millis(), admitted.as_secs_f64(), verified.as_secs_f64());
    assert!(admitted < Duration::from_secs(5), "admitted in {admitted:?}");
}

#[test]
fn the_cheap_check_has_the_batch_item_deadline() {
    let node = ModeNode::sleeping(Duration::from_secs(5), Duration::from_millis(1));
    // No verifiers needed for the cheap step: a fed with a short item deadline and one batch slot.
    let (wallet, api, _) = setup(node.clone(), None);
    let mut f = NodeFed::new(api, node.clone());
    f.batch_checks = 1;
    f.batch_check_timeout = Duration::from_millis(150);
    f.admit_first = Some(af(1));
    let f = Arc::new(f);
    f.start_verifiers();
    let leaves: Vec<_> = (0..3).map(|i| leaf(&wallet, 900 + i)).collect();
    let t = Instant::now();
    let r = f.submit_transfers(leaves.iter().map(|(_, raw)| SubmitTransfer::Leaf { tx: Bytes(raw.clone()) }).collect());
    // One slot, three items: the first runs out its deadline in the cheap check, the others in the
    // slot wait; nobody waits for the 5 s node.
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    for r in &r {
        let r = r.as_ref().unwrap();
        assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::Busy)));
    }
    let w = node.within.lock().unwrap().clone();
    assert!(!w.is_empty() && w.iter().all(|d| *d <= Duration::from_millis(150)), "{w:?}");
    assert_eq!(f.verifying(), 0);
}
