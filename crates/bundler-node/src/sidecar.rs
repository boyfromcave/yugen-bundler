//! One step of the sidecar loop (decision C-32). The owner calls [`Sidecar::step`] on a timer (and
//! on ZMQ `hashblock` when wired); every step is idempotent.

use crate::node::{NodeRpc, NodeBlock};
use crate::rpc::RpcError;
use crate::tx::{self, TxError};
use bundler_core::api::{candidate_to_wire, CoreApi};
use bundler_core::chain::{AppliedTransfer, BlockInfo};
use bundler_core::{Candidate, DepositCheck, ProofVerifier, Source, B32};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Debug)]
pub struct Config {
    /// Bundles delivered to the node per block at most (ruling 4: several a block).
    pub per_block_max: usize,
    /// Blocks below the tip read at start for the anchor window (§8: 96 + margin).
    pub seed_blocks: u32,
    /// Yugen's activation height: the node keeps no Yugen state below it, so seeding starts no lower.
    pub activation_height: u32,
    /// A root is delivered only when it carries at least this many transfers (default 1: any proven
    /// root). The M2 walk sets the pooled count, so a sub proven before its sibling is not delivered
    /// alone and the merge of the two is (one lone miner proves the subs one after another).
    pub min_transfers: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self { per_block_max: 4, seed_blocks: 130, activation_height: yugen_ref::params::ACTIVATION_HEIGHT, min_transfers: 1 }
    }
}

/// The source tag of transfers taken from the node's mempool.
pub const FROM_NODE: Source = Source(1);

/// What one step did.
#[derive(Debug, Default, Clone)]
pub struct Step {
    pub connected: Vec<u32>,
    pub disconnected: Vec<u32>,
    /// Leaf transfers handed to the core (accepted or not), by txid.
    /// Leaf transfers handed to the core: txid and the core's answer (`None`: not a valid Yugen
    /// transaction).
    pub absorbed: Vec<(String, Option<bundler_core::Admit>)>,
    pub delivered: Vec<(B32, Result<crate::node::BundleReply, String>)>,
    /// Deposits dropped because an input coin was spent elsewhere, by `nf_1`.
    pub dropped_deposits: Vec<B32>,
    /// Stage timing lines of this step (the core's and the sidecar's; see `bundler_core::timing`).
    pub log: Vec<String>,
}

/// The final check on a root before it leaves (System B `b2verify root`, decision C-31).
pub type RootCheck = Box<dyn Fn(&Candidate) -> bool + Send + Sync>;

pub struct Sidecar<N, V> {
    pub node: N,
    pub api: Arc<CoreApi<V>>,
    pub cfg: Config,
    pub root_check: Option<RootCheck>,
    /// Height to block hash of the blocks the core has.
    chain: BTreeMap<u32, B32>,
    seen: BTreeSet<String>,
    /// Roots handed to the node, with the tip they were handed at.
    delivered: BTreeMap<B32, u32>,
    /// Roots refused for a nullifier already in the node's mempool: offered again after a new block
    /// (the conflicting transaction is mined or gone by then), not before.
    refused_tmp: BTreeSet<B32>,
    /// Accepted roots by the txid the node gave, and whether the last mempool read missed it: two
    /// misses in a row and the node has lost it (its records are freed).
    pooled: BTreeMap<B32, (String, bool)>,
    /// The node's mempool as the last step read it.
    pool_txids: BTreeSet<String>,
    steps: u64,
    /// Delivery off the step loop ([`Sidecar::start_courier`]): roots out, answers back.
    courier: Option<Courier>,
}

/// One root handed to the courier.
struct Parcel(Candidate);

/// What the courier did with a root: the root check failed (`None`), or the node's answer.
struct Receipt(B32, Option<Result<crate::node::BundleReply, RpcError>>, Timed);

/// One delivery's stages: transfers, the root check's and `submitbundle`'s wall time.
#[derive(Clone, Copy, Default)]
struct Timed {
    transfers: u32,
    check_ms: u128,
    submit_ms: Option<u128>,
}

fn short(root: &B32) -> String {
    root[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// The root check, then `submitbundle` (unless the check failed), timed.
fn check_and_submit(check: Option<&RootCheck>, submit: impl FnOnce(Candidate) -> Result<crate::node::BundleReply, RpcError>, c: Candidate) -> (Option<Result<crate::node::BundleReply, RpcError>>, Timed) {
    let mut t = Timed { transfers: c.transfers, ..Timed::default() };
    let at = Instant::now();
    let pass = check.is_none_or(|f| f(&c));
    t.check_ms = at.elapsed().as_millis();
    if !pass {
        return (None, t);
    }
    let at = Instant::now();
    let r = submit(c);
    t.submit_ms = Some(at.elapsed().as_millis());
    (Some(r), t)
}

struct Courier {
    out: Sender<Parcel>,
    back: Receiver<Receipt>,
    /// Roots handed over and not answered yet.
    busy: BTreeSet<B32>,
    /// The root check the thread runs, taken back if the thread dies.
    check: Option<Arc<RootCheck>>,
}

/// Deposits' input coins are checked on every new block and every this many steps.
pub const DEPOSIT_CHECK_STEPS: u64 = 15;

/// The root of the empty exit registry (`yugen_ref::registry::Registry::default().root()`).
pub fn empty_reg_root() -> [u8; 48] {
    yugen_ref::registry::Registry::default().root()
}

/// The core's view of a node block.
pub fn info_of(b: &NodeBlock) -> BlockInfo {
    BlockInfo {
        height: b.height,
        hash: b.hash,
        anchor_root: b.root_after,
        // Not reported by the node yet: the empty exit registry's root (addendum §3.1), as the node's
        // leaf checks bind it (ycash6 `RegRoot()`), never zero bytes (M2 devnet: wallet B leaves failed).
        reg_root: b.reg_root.unwrap_or_else(empty_reg_root),
        auth_mode: 0,
        applied: b.transfers.iter().enumerate().map(|(i, t)| AppliedTransfer { nf: t.nf, cm: t.cm, txid: b.txids.get(i).copied().unwrap_or([0; 32]) }).collect(),
        spent_other: vec![],
        bundles: b.bundles.clone(),
    }
}

impl<N: NodeRpc, V: ProofVerifier + DepositCheck + Send + 'static> Sidecar<N, V> {
    pub fn new(node: N, api: Arc<CoreApi<V>>, cfg: Config) -> Self {
        Self { node, api, cfg, root_check: None, chain: BTreeMap::new(), seen: BTreeSet::new(), delivered: BTreeMap::new(), refused_tmp: BTreeSet::new(), pooled: BTreeMap::new(), pool_txids: BTreeSet::new(), steps: 0, courier: None }
    }

    /// Moves delivery off the step loop: the root check and `submitbundle` (together often longer
    /// than a block) run on a thread of their own, through `submitter`, one root after another in
    /// the order handed over, while steps go on following blocks, absorbing and planning. The root
    /// check set before this call moves to that thread. Answers are applied by the next step
    /// (see [`Sidecar::deliver`] for the invariants kept).
    pub fn start_courier<S: NodeRpc + Send + 'static>(&mut self, submitter: S) {
        let (out, rx) = mpsc::channel::<Parcel>();
        let (tx, back) = mpsc::channel::<Receipt>();
        let check = self.root_check.take().map(Arc::new);
        let kept = check.clone();
        std::thread::Builder::new()
            .name("deliver".into())
            .spawn(move || {
                for Parcel(c) in rx {
                    let root = c.root;
                    let (r, t) = check_and_submit(check.as_ref().map(|a| &**a), |c| submitter.submit_bundle(&candidate_to_wire(c)), c);
                    if tx.send(Receipt(root, r, t)).is_err() {
                        return;
                    }
                }
            })
            .expect("deliver thread");
        self.courier = Some(Courier { out, back, busy: BTreeSet::new(), check: kept });
    }

    /// Roots handed to the courier and not answered yet.
    pub fn delivering(&self) -> usize {
        self.courier.as_ref().map_or(0, |c| c.busy.len())
    }

    pub fn tip(&self) -> Option<u32> {
        self.chain.keys().next_back().copied()
    }

    pub fn step(&mut self) -> Result<Step, RpcError> {
        let mut st = Step::default();
        self.follow(&mut st)?;
        self.absorb(&mut st)?;
        self.steps += 1;
        if !st.connected.is_empty() || self.steps % DEPOSIT_CHECK_STEPS == 0 {
            self.deposits(&mut st)?;
        }
        self.api.tick();
        self.api.pump();
        self.deliver(&mut st)?;
        st.log.extend(self.api.with(|core, _| core.drain_log()));
        Ok(st)
    }

    fn follow(&mut self, st: &mut Step) -> Result<(), RpcError> {
        let (tip, _) = self.node.info()?;
        let pool = self.node.pool()?;
        self.api.with(|core, _| core.pool = pool);
        if self.chain.is_empty() {
            for h in tip.saturating_sub(self.cfg.seed_blocks).max(self.cfg.activation_height)..=tip {
                let b = self.node.block(h)?;
                self.api.with(|core, _| core.seed_block(&info_of(&b)));
                self.chain.insert(h, b.hash);
            }
            return Ok(());
        }
        // Back off over a reorganisation: drop our blocks whose hash the node no longer has.
        while let Some((&h, &hash)) = self.chain.iter().next_back() {
            if h <= tip && self.node.block(h)?.hash == hash {
                break;
            }
            self.api.with(|core, now| core.block_disconnected(now, h));
            self.chain.remove(&h);
            st.disconnected.push(h);
        }
        let from = self.tip().map_or(0, |t| t + 1);
        for h in from..=tip {
            let b = self.node.block(h)?;
            self.api.with(|core, now| core.block_connected(now, &info_of(&b)));
            self.chain.insert(h, b.hash);
            st.connected.push(h);
        }
        while self.chain.len() > self.cfg.seed_blocks as usize + 32 {
            self.chain.pop_first();
        }
        Ok(())
    }

    fn absorb(&mut self, st: &mut Step) -> Result<(), RpcError> {
        let pool: BTreeSet<String> = self.node.mempool()?.into_iter().collect();
        self.seen.retain(|t| pool.contains(t));
        self.pool_txids = pool.clone();
        // The new transactions' bytes are fetched first, outside the core lock and several at once
        // (`NodeRpc::raw_txs`); each is then handed to the core alone. A fetch error ends the pass
        // as before (the transaction stays unseen and is fetched again next step).
        // In chunks, so a large backlog is never held in memory at once (a leaf is about 1.4 MB).
        let new: Vec<String> = pool.into_iter().filter(|t| !self.seen.contains(t)).collect();
        // Timing: one line a pass (not a chunk: 1,500 transfers would be about 190 chunks a block).
        let (mut chunks, mut fetch_ms, mut fetch_max, mut yugen) = (0u32, 0u128, 0u128, 0u32);
        let timed = Instant::now();
        let fetched = new.chunks(crate::node::RAW_TX_AT_ONCE * 4).flat_map(|c| {
            let at = Instant::now();
            let r = self.node.raw_txs(c);
            let ms = at.elapsed().as_millis();
            chunks += 1;
            fetch_ms += ms;
            fetch_max = fetch_max.max(ms);
            c.iter().cloned().zip(r)
        });
        let fetched: Vec<_> = fetched.collect();
        let done = |st: &mut Step, yugen: u32| {
            if chunks > 0 {
                st.log.push(format!("timing absorb txs={} chunks={chunks} yugen={yugen} fetch_ms_total={fetch_ms} fetch_ms_max_chunk={fetch_max} pass_ms={}", new.len(), timed.elapsed().as_millis()));
            }
        };
        for (txid, raw) in fetched {
            let raw = match raw {
                Ok(r) => r,
                Err(e) => {
                    done(st, yugen);
                    return Err(e);
                }
            };
            let Some(raw) = raw else { continue };
            self.seen.insert(txid.clone());
            match tx::parse(&raw) {
                Err(TxError::NotYugen) => {}
                Err(_) => st.absorbed.push((txid, None)),
                Ok(leaf) => {
                    // The node verified both wallet proofs before admitting the transaction
                    // (N-VERIFY). `yugen-bundlerd`'s core does not verify them again: its wallet
                    // verifier is `NodeVerifiedWallet` (a non-empty proof passes); only the
                    // record checks (shape, fee, conflict, statement) run here.
                    let r = self.api.with(|core, now| core.submit_transfer(now, leaf.submission, FROM_NODE));
                    st.absorbed.push((txid, Some(r.outcome)));
                    yugen += 1;
                }
            }
        }
        done(st, yugen);
        Ok(())
    }

    /// Drops every held deposit one of whose input coins is spent (on chain or in the node's mempool):
    /// a bundle carrying it would be refused, so the transfer leaves the candidate.
    fn deposits(&mut self, st: &mut Step) -> Result<(), RpcError> {
        let held: Vec<(B32, Vec<(B32, u32)>)> = self.api.with(|c, _| {
            c.mempool.entries.values().filter(|e| !e.vin.is_empty()).map(|e| (e.nf1, e.vin.iter().map(|i| (i.prevout.txid, i.prevout.index)).collect())).collect()
        });
        for (nf1, coins) in held {
            let mut spent = false;
            for (txid, n) in coins {
                if !self.node.coin_unspent(&txid, n)? {
                    spent = true;
                    break;
                }
            }
            if spent && self.api.with(|c, now| c.drop_transfer(now, &nf1, bundler_core::DropReason::NullifierSpent)) {
                st.dropped_deposits.push(nf1);
            }
        }
        Ok(())
    }

    /// Applies the outcome of one root's delivery: the root check failed (`None`) or the node answered.
    fn settle(&mut self, root: B32, r: Option<Result<crate::node::BundleReply, RpcError>>, t: Timed, st: &mut Step) {
        let tip = self.tip().unwrap_or(0);
        let result = match &r {
            None => "root-check-failed".to_string(),
            Some(Ok(x)) if x.accepted => "accepted".into(),
            Some(Ok(x)) => format!("refused:{}", x.reason.as_deref().unwrap_or("-").split_whitespace().next().unwrap_or("-")),
            Some(Err(_)) => "transport-error".into(),
        };
        st.log.push(format!("timing deliver root={} transfers={} root_check_ms={} submitbundle_ms={} result={result}", short(&root), t.transfers, t.check_ms, t.submit_ms.map_or("-".into(), |x| x.to_string())));
        let Some(r) = r else {
            // Marked so it is not retried; its transfers stay in the core for another tree.
            self.delivered.insert(root, tip);
            st.delivered.push((root, Err("root check failed".into())));
            return;
        };
        // Any answer settles it (a refused root is not offered again); a transport error retries.
        match &r {
            Ok(reply) => {
                self.delivered.entry(root).or_insert(tip);
                if reply.accepted {
                    // Its records are reserved until it is mined: no other tree takes them meanwhile.
                    if self.api.with(|core, now| core.bundle_delivered(now, &root)) {
                        if let Some(t) = &reply.txid {
                            self.pooled.insert(root, (t.clone(), false));
                        }
                    }
                } else if reply.reason.as_deref().is_some_and(|m| m.contains("nullifier-in-mempool")) {
                    // The tree dies; its records not in conflict are bundled again at once.
                    self.api.with(|core, now| core.bundle_refused(now, &root));
                    self.refused_tmp.insert(root);
                }
            }
            Err(_) => {
                self.delivered.remove(&root);
            }
        }
        st.delivered.push((root, r.map_err(|e| format!("{e:?}"))));
    }

    /// Hands the next block's roots to the node: the core's candidates (T-1 decides which are
    /// offered), at most `per_block_max` new ones a block. With a courier (off the step loop) the
    /// invariants the inline path keeps by running to completion are kept explicitly: a root is
    /// marked delivered when handed over, so it counts against the block's room and is not offered
    /// twice; its records are reserved only when the node accepts it, as inline; a cap the core
    /// plans over a root still in `submitbundle` dies on acceptance (`bundle_delivered` kills every
    /// other live tree holding its records); answers are applied on the step loop, in order, so the
    /// core is only ever changed under its own lock by this thread.
    fn deliver(&mut self, st: &mut Step) -> Result<(), RpcError> {
        let tip = self.tip().unwrap_or(0);
        let this_block = self.delivered.values().filter(|&&h| h == tip).count();
        let room = self.cfg.per_block_max.saturating_sub(this_block);
        if !st.connected.is_empty() {
            for r in std::mem::take(&mut self.refused_tmp) {
                self.delivered.remove(&r);
            }
        }
        // Accepted roots: still in the node's mempool keeps their records reserved; gone twice in a
        // row (and not mined, which the core already knows) frees them.
        for (root, (txid, missed)) in std::mem::take(&mut self.pooled) {
            let keep = if self.pool_txids.contains(&txid) {
                self.api.with(|core, now| core.bundle_delivered(now, &root)).then_some(false)
            } else if missed {
                // The node may take the same root again.
                if self.api.with(|core, now| core.bundle_lost(now, &root)) {
                    self.delivered.remove(&root);
                }
                None
            } else {
                Some(true)
            };
            if let Some(m) = keep {
                self.pooled.insert(root, (txid, m));
            }
        }
        // Answers the courier has brought back since the last step.
        let receipts: Vec<Receipt> = self.courier.as_ref().map(|c| c.back.try_iter().collect()).unwrap_or_default();
        for Receipt(root, r, t) in receipts {
            if let Some(c) = self.courier.as_mut() {
                c.busy.remove(&root);
            }
            self.settle(root, r, t, st);
        }
        let fresh: Vec<Candidate> = self.api.candidates(self.cfg.per_block_max * 4).into_iter().filter(|c| !self.delivered.contains_key(&c.root) && c.transfers >= self.cfg.min_transfers && !self.courier.as_ref().is_some_and(|k| k.busy.contains(&c.root))).take(room).collect();
        for c in fresh {
            let root = c.root;
            if let Some(courier) = self.courier.as_mut() {
                // Counted against this block's room and never offered twice from now on, as an
                // answered root is; a transport error un-marks it (settle), so it is retried.
                self.delivered.insert(root, tip);
                courier.busy.insert(root);
                match courier.out.send(Parcel(c)) {
                    Ok(()) => continue,
                    Err(mpsc::SendError(Parcel(c))) => {
                        // The deliver thread is gone (it panicked): say so and deliver inline from now on.
                        eprintln!("deliver thread gone: delivering on the step loop");
                        let gone = self.courier.take().unwrap();
                        self.delivered.remove(&root);
                        if let Some(a) = gone.check {
                            match Arc::try_unwrap(a) {
                                Ok(f) => self.root_check = Some(f),
                                // Never deliver without the root check.
                                Err(_) => return Ok(()),
                            }
                        }
                        let node = &self.node;
                        let (r, t) = check_and_submit(self.root_check.as_ref(), |c| node.submit_bundle(&candidate_to_wire(c)), c);
                        self.settle(root, r, t, st);
                        continue;
                    }
                }
            }
            let node = &self.node;
            let (r, t) = check_and_submit(self.root_check.as_ref(), |c| node.submit_bundle(&candidate_to_wire(c)), c);
            self.settle(root, r, t, st);
        }
        // Forget roots far behind the tip.
        self.delivered.retain(|_, h| *h + self.cfg.seed_blocks >= tip);
        Ok(())
    }
}
