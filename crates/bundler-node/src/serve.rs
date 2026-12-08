//! The miner-facing service of the sidecar and its wallet-proof policy (decision C-32).

use crate::node::NodeRpc;
use crate::rpc::RpcError;
use crate::tx::{self, TxError};
use bundler_core::api::{admit_reason, CoreApi};
use bundler_core::{DepositCheck, ProofVerifier, Source, System, TaskKind, B32};
use bundler_proto::{Route, TransferRefusal};
use std::sync::atomic::{AtomicUsize, Ordering};
use bundler_proto::{codes, ApiError, BundleInputs, BundleNotices, BundleTemplate, BundlerApi, Bytes, CandidateBundle, Hash32, SubmitTransfer, SubmitTransferReply, SubmitWork, SubmitWorkReply, TemplateRequest, TransferStatus};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use yugen_ref::bundle::DepositInput;
use yugen_ref::statement::Public;
use yugen_ref::transfer::Transfer;

/// Wallet proofs of transfers taken from the node's mempool: `ycashd` verified both before it
/// admitted the transaction (the node interface, N-VERIFY), and the sidecar takes transfers only after
/// the node checked them ([`NodeFed`] asks it with `yugen_checktransfer`). Task proofs go to `tasks`.
pub struct NodeVerifiedWallet<T>(pub T);

impl<T: ProofVerifier> ProofVerifier for NodeVerifiedWallet<T> {
    fn verify_wallet(&self, _: System, _: &Public, _: &B32, proof: &[u8]) -> bool {
        !proof.is_empty()
    }
    fn verify_task(&self, k: TaskKind, s: &B32, p: &[u8]) -> bool {
        self.0.verify_task(k, s, p)
    }
    fn verify_task_in(&self, k: TaskKind, m: u8, s: &B32, p: &[u8]) -> bool {
        self.0.verify_task_in(k, m, s, p)
    }
    fn verify_task_at(&self, k: TaskKind, m: u8, d: u8, s: &B32, p: &[u8]) -> bool {
        self.0.verify_task_at(k, m, d, s, p)
    }
}

impl<T> DepositCheck for NodeVerifiedWallet<T> {
    /// The node checked the deposit's inputs and balance when it admitted the transaction.
    fn deposit_ok(&self, _: &Transfer, vin: &[DepositInput], _: &[u8]) -> bool {
        !vin.is_empty()
    }
}

/// The source tag of transfers wallets submitted to this bundler (`submittransfer`).
pub const FROM_WALLET: Source = Source(2);

/// Node checks (`yugen_checktransfer`) run at once at most, by default: a flood of submissions is
/// answered `busy` instead of stalling the RPC server or the sidecar loop.
pub const CHECKS_AT_ONCE: usize = 2;

/// Node checks of `submittransfers` batches (credentialed listener) run at once at most, by
/// default, across every batch in flight: a pool of its own, apart from [`CHECKS_AT_ONCE`], so a
/// batch never takes the open wallet route's slots (decision record docs/batch-submit.md). Keep
/// it below the node's `-rpcthreads` minus 3 (the sidecar's polls, `--checks` and operator calls
/// need the rest); the deployments run `-rpcthreads 8`.
pub const BATCH_CHECKS_AT_ONCE: usize = 4;

/// A batch item's deadline (`--batch-check-timeout-s`): waiting for a batch slot and the node
/// check each end at it; an item past it answers `busy`.
pub const BATCH_CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// The contract API in node mode (decision record yugen-bundler-first rules 2 and 3):
/// `submittransfer` routes `leaf` and `deposit` are checked by the node (`yugen_checktransfer`:
/// both wallet proofs, and a deposit's inputs under §15.5) and then admitted to the core; route
/// `bundle` is refused (the bundler has no wallet-proof verifier of its own, N-VERIFY).
pub struct NodeFed<V, N> {
    pub api: Arc<CoreApi<V>>,
    pub node: N,
    pub max_checks: usize,
    checks: AtomicUsize,
    /// Node checks of batches at once at most (`--batch-checks`); a batch item waits for one.
    pub batch_checks: usize,
    /// A batch item's slot wait and node check deadline (`--batch-check-timeout-s`).
    pub batch_check_timeout: Duration,
    batch: (Mutex<usize>, Condvar),
    /// Transactions the node refused for good (bad proof, malformed), by their `nf_1` and the
    /// digest of their bytes: the same transaction again is answered from here, without a node
    /// check (open wallet route, decision record docs/open-wallet-route.md). Keyed by both, so a
    /// bad transaction carrying someone else's `nf_1` never blocks that one's good transaction.
    /// Least recently refused out first.
    refused: Mutex<(HashMap<Key, (TransferRefusal, Instant)>, VecDeque<Key>)>,
}

/// A refusal memo key: `nf_1` and the SHAKE256 digest of the transaction bytes and route.
type Key = (B32, B32);

/// Refusals remembered at most, and for how long.
pub const REFUSED_MAX: usize = 4096;
pub const REFUSED_TTL: Duration = Duration::from_secs(600);

impl<V, N> NodeFed<V, N> {
    pub fn new(api: Arc<CoreApi<V>>, node: N) -> Self {
        Self { api, node, max_checks: CHECKS_AT_ONCE, checks: AtomicUsize::new(0), batch_checks: BATCH_CHECKS_AT_ONCE, batch_check_timeout: BATCH_CHECK_TIMEOUT, batch: Default::default(), refused: Mutex::default() }
    }

    fn known_refusal(&self, key: &Key) -> Option<TransferRefusal> {
        let mut r = self.refused.lock().unwrap();
        match r.0.get(key) {
            Some((why, at)) if at.elapsed() < REFUSED_TTL => Some(*why),
            Some(_) => {
                r.0.remove(key);
                None
            }
            None => None,
        }
    }

    fn remember_refusal(&self, key: Key, why: TransferRefusal) {
        // Only refusals that the same bytes can never overcome.
        if !matches!(why, TransferRefusal::BadProof | TransferRefusal::Malformed | TransferRefusal::WrongRoute) {
            return;
        }
        let mut r = self.refused.lock().unwrap();
        let (map, order) = &mut *r;
        while map.len() >= REFUSED_MAX {
            match order.pop_front() {
                Some(old) => {
                    map.remove(&old);
                }
                None => break,
            }
        }
        if map.insert(key, (why, Instant::now())).is_none() {
            order.push_back(key);
        }
    }
}

/// The wire refusal for the node's reject reason (`bad-yugen-…` and the mempool's own reasons).
pub fn refusal_of(code: i64, message: &str) -> TransferRefusal {
    // -25: another check is running; -28: warming up; -10: downloading blocks.
    if code == -25 || code == -28 || code == -10 {
        return TransferRefusal::Busy;
    }
    // The node's message is `<code>` or `<code>: <detail>`; the code is matched exactly.
    let refusal = message.split_once(": ").map_or(message, |(c, _)| c);
    match refusal {
        "busy" | "not-active" | "node-fault" => TransferRefusal::Busy,
        "wrong-route" => TransferRefusal::WrongRoute,
        "fee-too-low" => TransferRefusal::FeeTooLow,
        "anchor-window" => TransferRefusal::AnchorWindow,
        // A deposit's input not yet confirmed: temporary, the wallet waits and submits again.
        "deposit-unconfirmed" => TransferRefusal::Busy,
        "spent" => TransferRefusal::Spent,
        "conflict" | "duplicate" => TransferRefusal::Conflict,
        "bad-proof" => TransferRefusal::BadProof,
        "capacity" => TransferRefusal::Capacity,
        _ => TransferRefusal::Malformed,
    }
}

struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A batch node-check slot; released (and a waiting item woken) on drop.
struct BatchSlot<'a>(&'a (Mutex<usize>, Condvar));
impl Drop for BatchSlot<'_> {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
        self.0 .1.notify_one();
    }
}

impl<V: ProofVerifier + DepositCheck + Send + 'static, N: NodeRpc + Send + Sync + 'static> BundlerApi for NodeFed<V, N> {
    fn submit_transfer(&self, req: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
        self.submit_with(req, None)
    }
    fn submit_transfers(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        self.submit_batch(reqs)
    }
    fn transfer_status(&self, nf1: &Hash32) -> Result<TransferStatus, ApiError> {
        self.api.transfer_status(nf1)
    }
    fn bundle_template(&self, r: &TemplateRequest) -> Result<BundleTemplate, ApiError> {
        self.api.bundle_template(r)
    }
    fn longpoll_id(&self) -> String {
        self.api.longpoll_id()
    }
    fn wait_tasks(&self, id: &str, t: Duration) -> bool {
        self.api.wait_tasks(id, t)
    }
    fn submit_work(&self, r: SubmitWork) -> Result<SubmitWorkReply, ApiError> {
        self.api.submit_work(r)
    }
    fn bundle_inputs(&self, id: &str) -> Result<BundleInputs, ApiError> {
        self.api.bundle_inputs(id)
    }
    fn candidate_bundle(&self) -> Result<Option<CandidateBundle>, ApiError> {
        self.api.candidate_bundle()
    }
    fn candidate_bundles(&self, max: usize) -> Result<Vec<CandidateBundle>, ApiError> {
        self.api.candidate_bundles(max)
    }
    fn notices(&self, p: &Bytes, after: u64) -> Result<BundleNotices, ApiError> {
        self.api.notices(p, after)
    }
    fn leave(&self, p: &Bytes) -> Result<bool, ApiError> {
        self.api.leave(p)
    }
}

/// The open wallet listener's view of a [`NodeFed`]: the same core and check slots, the node check
/// cut off at its own shorter deadline (default [`WALLET_CHECK_TIMEOUT`]).
pub struct WalletFed<V, N>(pub Arc<NodeFed<V, N>>, pub Duration);

/// The open wallet route's node-check deadline: a slot is never held longer than this.
pub const WALLET_CHECK_TIMEOUT: Duration = Duration::from_secs(60);

impl<V: ProofVerifier + DepositCheck + Send + 'static, N: NodeRpc + Send + Sync + 'static> BundlerApi for WalletFed<V, N> {
    fn submit_transfer(&self, req: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
        self.0.submit_with(req, Some(self.1))
    }
    /// Never on the open wallet route (its listener does not serve the method either).
    fn submit_transfers(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        reqs.iter().map(|_| Err(ApiError::new(codes::METHOD_NOT_FOUND, "submittransfers: credentialed listener only"))).collect()
    }
    fn transfer_status(&self, nf1: &Hash32) -> Result<TransferStatus, ApiError> {
        self.0.transfer_status(nf1)
    }
    fn bundle_template(&self, r: &TemplateRequest) -> Result<BundleTemplate, ApiError> {
        self.0.bundle_template(r)
    }
    fn longpoll_id(&self) -> String {
        self.0.longpoll_id()
    }
    fn wait_tasks(&self, id: &str, t: Duration) -> bool {
        self.0.wait_tasks(id, t)
    }
    fn submit_work(&self, r: SubmitWork) -> Result<SubmitWorkReply, ApiError> {
        self.0.submit_work(r)
    }
    fn bundle_inputs(&self, id: &str) -> Result<BundleInputs, ApiError> {
        self.0.bundle_inputs(id)
    }
    fn candidate_bundle(&self) -> Result<Option<CandidateBundle>, ApiError> {
        self.0.candidate_bundle()
    }
    fn candidate_bundles(&self, max: usize) -> Result<Vec<CandidateBundle>, ApiError> {
        self.0.candidate_bundles(max)
    }
    fn notices(&self, p: &Bytes, after: u64) -> Result<BundleNotices, ApiError> {
        self.0.notices(p, after)
    }
    fn leave(&self, p: &Bytes) -> Result<bool, ApiError> {
        self.0.leave(p)
    }
}

impl<V: ProofVerifier + DepositCheck + Send + 'static, N: NodeRpc + Send + Sync + 'static> NodeFed<V, N> {
    /// `submittransfer`, the node check cut off at `timeout` when given.
    pub fn submit_with(&self, req: SubmitTransfer, timeout: Option<Duration>) -> Result<SubmitTransferReply, ApiError> {
        self.submit_inner(req, timeout, false)
    }

    /// `submittransfers`: every item checked and admitted as `submittransfer` would, the node
    /// checks `batch_checks` at once (shared by every batch in flight, never the `--checks`
    /// slots); a batch item waits for a slot instead of answering `busy`. Replies in item order.
    pub fn submit_batch(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        let n = reqs.len();
        // A later item with the `nf_1` of an earlier one gets no node check of its own: it is
        // answered from the first one's reply once that one is done (below).
        let mut first: HashMap<B32, usize> = HashMap::new();
        let mut dup_of: Vec<Option<usize>> = vec![None; n];
        for (i, r) in reqs.iter().enumerate() {
            if let Some(nf1) = nf1_of(r) {
                match first.get(&nf1) {
                    Some(&j) => dup_of[i] = Some(j),
                    None => {
                        first.insert(nf1, i);
                    }
                }
            }
        }
        let routes: Vec<Route> = reqs.iter().map(route_of).collect();
        let todo: Vec<(usize, SubmitTransfer)> = reqs.into_iter().enumerate().filter(|(i, _)| dup_of[*i].is_none()).collect();
        let workers = self.batch_checks.max(1).min(todo.len().max(1));
        let queue = Mutex::new(todo.into_iter());
        let out: Mutex<Vec<Option<Result<SubmitTransferReply, ApiError>>>> = Mutex::new((0..n).map(|_| None).collect());
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let Some((i, req)) = queue.lock().unwrap_or_else(|e| e.into_inner()).next() else { break };
                    // A panicking item answers an error; the rest of the batch completes.
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.submit_inner(req, Some(self.batch_check_timeout), true)))
                        .unwrap_or_else(|_| Err(ApiError::new(codes::INTERNAL, "item check failed")));
                    out.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(r);
                });
            }
        });
        let mut out: Vec<Option<Result<SubmitTransferReply, ApiError>>> = out.into_inner().unwrap_or_else(|e| e.into_inner());
        for i in 0..n {
            if let Some(j) = dup_of[i] {
                // As `submittransfer` answers for a held transfer; a refused first one's refusal.
                out[i] = Some(match out[j].clone() {
                    Some(Ok(mut rep)) => {
                        rep.route = routes[i];
                        if rep.accepted {
                            rep.reason = Some(TransferRefusal::Duplicate);
                        }
                        Ok(rep)
                    }
                    Some(e) => e,
                    None => Err(ApiError::new(codes::INTERNAL, "not run")),
                });
            }
        }
        out.into_iter().map(|r| r.unwrap_or_else(|| Err(ApiError::new(codes::INTERNAL, "not run")))).collect()
    }

    /// A batch slot, waiting at most `within`; `None` past it.
    fn batch_slot(&self, within: Duration) -> Option<BatchSlot<'_>> {
        let (m, cv) = &self.batch;
        let until = Instant::now() + within;
        let mut used = m.lock().unwrap_or_else(|e| e.into_inner());
        while *used >= self.batch_checks.max(1) {
            let left = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
            used = cv.wait_timeout(used, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        *used += 1;
        Some(BatchSlot(&self.batch))
    }

    fn submit_inner(&self, req: SubmitTransfer, timeout: Option<Duration>, batch: bool) -> Result<SubmitTransferReply, ApiError> {
        let (raw, route, name) = match req {
            SubmitTransfer::Leaf { tx } => (tx.0, Route::Leaf, "leaf"),
            SubmitTransfer::Deposit { tx } => (tx.0, Route::Deposit, "deposit"),
            SubmitTransfer::Bundle { .. } => return Err(ApiError::new(codes::INVALID_PARAMS, "this bundler takes routes leaf and deposit: its node checks the wallet proofs")),
        };
        let reply = |nf1: B32, accepted, reason| Ok(SubmitTransferReply { nf1: Hash32(nf1), route, accepted, reason });
        let parsed = if route == Route::Leaf { tx::parse(&raw) } else { tx::parse_deposit(&raw) };
        let leaf = match parsed {
            Ok(l) => l,
            Err(TxError::LeafDeposit) => return reply([0; 32], false, Some(TransferRefusal::WrongRoute)),
            Err(_) => return reply([0; 32], false, Some(TransferRefusal::Malformed)),
        };
        let nf1 = leaf.transfer.nf[0];
        // Already held: the earlier answer, without asking the node again.
        if self.api.with(|c, _| c.mempool.entries.contains_key(&nf1)) {
            return reply(nf1, true, Some(TransferRefusal::Duplicate));
        }
        // The same bytes refused for good before: that answer, without asking the node again.
        let mut digest = [0u8; 32];
        yugen_ref::hash::shake256(&[name.as_bytes(), &raw], &mut digest);
        let key = (nf1, digest);
        if let Some(why) = self.known_refusal(&key) {
            return reply(nf1, false, Some(why));
        }
        let (mut slot, mut bslot) = (None, None);
        let started = Instant::now();
        if batch {
            match self.batch_slot(timeout.unwrap_or(self.batch_check_timeout)) {
                Some(b) => bslot = Some(b),
                None => return reply(nf1, false, Some(TransferRefusal::Busy)),
            }
        } else {
            if self.checks.fetch_add(1, Ordering::SeqCst) >= self.max_checks {
                self.checks.fetch_sub(1, Ordering::SeqCst);
                return reply(nf1, false, Some(TransferRefusal::Busy));
            }
            slot = Some(Slot(&self.checks));
        }
        let checked = match timeout {
            Some(t) => match t.checked_sub(started.elapsed()).filter(|d| !d.is_zero()) {
                Some(left) => self.node.check_transfer_within(&raw, name, left),
                None => Err(RpcError::Io("deadline".into())),
            },
            None => self.node.check_transfer(&raw, name),
        };
        drop((slot, bslot));
        match checked {
            Ok(_) => {}
            Err(RpcError::Node(code, m)) => {
                let why = refusal_of(code, &m);
                self.remember_refusal(key, why);
                return reply(nf1, false, Some(why));
            }
            Err(_) => return reply(nf1, false, Some(TransferRefusal::Busy)),
        }
        let r = self.api.with(|b, now| {
            let r = b.submit_transfer(now, leaf.submission, FROM_WALLET);
            b.poll(now);
            r
        });
        reply(nf1, r.accepted(), admit_reason(r.outcome))
    }
}

fn route_of(r: &SubmitTransfer) -> Route {
    match r {
        SubmitTransfer::Leaf { .. } => Route::Leaf,
        SubmitTransfer::Deposit { .. } => Route::Deposit,
        SubmitTransfer::Bundle { .. } => Route::Bundle,
    }
}

/// An item's `nf_1`, when it parses (a batch's duplicates are found by it).
fn nf1_of(r: &SubmitTransfer) -> Option<B32> {
    match r {
        SubmitTransfer::Leaf { tx } => tx::parse(&tx.0).ok().map(|l| l.transfer.nf[0]),
        SubmitTransfer::Deposit { tx } => tx::parse_deposit(&tx.0).ok().map(|l| l.transfer.nf[0]),
        SubmitTransfer::Bundle { .. } => None,
    }
}
