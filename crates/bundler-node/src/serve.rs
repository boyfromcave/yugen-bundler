//! The miner-facing service of the sidecar and its wallet-proof policy (decision C-32).

use crate::node::{Checks, NodeRpc, PassCtx};
use crate::rpc::RpcError;
use crate::tx::{self, TxError};
use bundler_core::api::{admit_reason, CoreApi};
use bundler_core::{DepositCheck, ProofVerifier, Source, System, TaskKind, B32};
use bundler_proto::{Route, TransferRefusal};
use std::sync::atomic::{AtomicUsize, Ordering};
use bundler_proto::{codes, ApiError, DropReason as WireDrop, BundleInputs, BundleNotices, BundleTemplate, BundlerApi, Bytes, CandidateBundle, Hash32, SubmitTransfer, SubmitTransferReply, SubmitWork, SubmitWorkReply, TemplateRequest, TransferStatus};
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

/// SHA-256 of a proof (the blob key and the node's `proof_sha256`).
fn sha256(b: &[u8]) -> B32 {
    bundler_core::blob::blob_key(b)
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
    /// Admit first, verify behind (docs/admit-first.md), on the credentialed listener only; `None`:
    /// every submission waits for the node's full check, as before.
    pub admit_first: Option<AdmitFirst>,
    /// The credential name the credentialed listener's submissions are charged to.
    pub credential: String,
    af: (Mutex<AfState>, Condvar),
    /// Deferred System B (docs/arrival-path.md §4): `None` (the default), both wallet proofs pass
    /// before a transfer reaches the planner, as before.
    pub defer_b: Option<DeferB>,
    db: (Mutex<VecDeque<BJob>>, Condvar),
}

/// Deferred System B settings (docs/arrival-path.md §4): a transfer reaches the planner after the
/// node's cheap checks and its System A check; its System B check runs in the background and its
/// verdict arrives later. Penalties use the admit-first thresholds ([`AdmitFirst`]'s defaults
/// when admit-first is off): a client on probation gets the full check before admission, a banned
/// one is answered `busy`.
#[derive(Clone, Debug)]
pub struct DeferB {
    /// Background System B checks at once (`--b-checks`).
    pub workers: usize,
    /// A verdict not reached within this (node busy, unreachable) is a fail: never a pass.
    pub timeout: Duration,
    /// Wait before asking again after `busy`.
    pub retry: Duration,
    /// Transfers waiting for their System B verdict at most; more are checked in full first.
    pub max_pending: usize,
}

impl Default for DeferB {
    fn default() -> Self {
        Self { workers: 2, timeout: Duration::from_secs(30), retry: Duration::from_millis(200), max_pending: 1024 }
    }
}

/// A transfer waiting for its deferred System B verdict.
struct BJob {
    key: Key,
    /// The System B proof's digest (`proof_hash(2, ..)`): the verdict names it.
    proof_b: B32,
    /// SHA-256 of the two proofs held (the blob keys): every pass must name these bytes.
    sha: [B32; 2],
    /// The System A pass this job's System B pass must combine with.
    a_ctx: PassCtx,
    raw: Vec<u8>,
    route: &'static str,
    who: String,
    since: Instant,
    next_try: Instant,
}

/// Admit-first settings (docs/admit-first.md).
#[derive(Clone, Debug)]
pub struct AdmitFirst {
    /// Background proof checks at once (`yugen_checktransfer "proofs"`), `--proof-checks`.
    pub proof_checks: usize,
    /// Transfers admitted and not yet verified, at most (`--verify-queue-max`); a full set is `busy`.
    pub queue_max: usize,
    /// Copies with different bytes under one `nf_1` verifying at once, at most (a bad copy cannot
    /// squat on someone's `nf_1`; the first copy that verifies wins).
    pub copies_per_nf: usize,
    /// Bad-proof verdicts within `window` that put a client on probation (full synchronous checks).
    /// Counted per client address within the credential (the RPC server's client key: socket peer,
    /// or the trusted proxy's last `X-Forwarded-For` entry; IPv6 by /64), so one bad client never
    /// penalises the honest callers sharing the credential.
    pub probation: usize,
    /// Bad-proof verdicts within `window` that ban a client (`busy`) until they age out.
    pub ban: usize,
    /// Bad-proof verdicts within `window` across every client of the credential that ban the whole
    /// credential: many addresses cannot each spend a client's allowance.
    pub ban_total: usize,
    pub window: Duration,
    /// A transfer the node keeps answering `busy` for (or cannot be reached about) this long is dropped
    /// (`expired`): never a verdict on its proofs.
    pub give_up: Duration,
    /// Wait before asking again after `busy`.
    pub retry: Duration,
}

impl Default for AdmitFirst {
    fn default() -> Self {
        Self { proof_checks: 2, queue_max: 4096, copies_per_nf: 4, probation: 4, ban: 16, ban_total: 64, window: Duration::from_secs(600), give_up: Duration::from_secs(600), retry: Duration::from_millis(200) }
    }
}

/// A credential's standing (docs/admit-first.md, "Free bad proofs").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Good,
    /// Admit-first withdrawn for this client: full synchronous checks.
    Probation,
    /// Refused (`busy`).
    Banned,
}

struct Verifying {
    leaf: tx::LeafTx,
    raw: Vec<u8>,
    route: &'static str,
    /// The client the submission is charged to (`<credential>@<address>`).
    cred: String,
    since: Instant,
    next_try: Instant,
}

/// Dropped verdicts remembered for `gettransferstatus`, at most.
pub const AF_DROPPED_MAX: usize = 65536;

#[derive(Default)]
struct AfState {
    items: HashMap<Key, Verifying>,
    queue: VecDeque<Key>,
    dropped: HashMap<B32, WireDrop>,
    dropped_order: VecDeque<B32>,
    strikes: HashMap<String, VecDeque<Instant>>,
}

impl AfState {
    fn copies(&self, nf1: &B32) -> usize {
        self.items.keys().filter(|k| &k.0 == nf1).count()
    }
    fn record_drop(&mut self, nf1: B32, why: WireDrop) {
        while self.dropped.len() >= AF_DROPPED_MAX {
            match self.dropped_order.pop_front() {
                Some(old) => {
                    self.dropped.remove(&old);
                }
                None => break,
            }
        }
        if self.dropped.insert(nf1, why).is_none() {
            self.dropped_order.push_back(nf1);
        }
    }
}

/// A refusal memo key: `nf_1` and the SHAKE256 digest of the transaction bytes and route.
type Key = (B32, B32);

/// Refusals remembered at most, and for how long.
pub const REFUSED_MAX: usize = 4096;
pub const REFUSED_TTL: Duration = Duration::from_secs(600);

impl<V, N> NodeFed<V, N> {
    pub fn new(api: Arc<CoreApi<V>>, node: N) -> Self {
        Self { api, node, max_checks: CHECKS_AT_ONCE, checks: AtomicUsize::new(0), batch_checks: BATCH_CHECKS_AT_ONCE, batch_check_timeout: BATCH_CHECK_TIMEOUT, batch: Default::default(), refused: Mutex::default(), admit_first: None, credential: "auth".into(), af: Default::default(), defer_b: None, db: Default::default() }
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
        // The credentialed listener: admit first when configured (docs/admit-first.md).
        let who = self.client_id();
        self.submit_inner(req, None, false, Some(&who))
    }
    fn submit_transfers(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        self.submit_batch(reqs)
    }
    /// The core's cheap checks; a client banned for bad proofs gets no reservation.
    fn reserve_check(&self, route: Route, record: &[u8], proof_len: [u64; 2]) -> Result<Hash32, (Option<Hash32>, TransferRefusal)> {
        if self.standing(&self.client_id()) == Standing::Banned {
            return Err((None, TransferRefusal::Busy));
        }
        if route == Route::Bundle {
            return Err((None, TransferRefusal::WrongRoute));
        }
        self.api.reserve_check(route, record, proof_len)
    }
    fn transfer_status(&self, nf1: &Hash32) -> Result<TransferStatus, ApiError> {
        let core = self.api.transfer_status(nf1)?;
        if matches!(core, TransferStatus::Unknown | TransferStatus::Dropped { .. }) {
            let af = self.af.0.lock().unwrap();
            if af.copies(&nf1.0) > 0 {
                return Ok(TransferStatus::Pending { verifying: true });
            }
            if let (TransferStatus::Unknown, Some(why)) = (&core, af.dropped.get(&nf1.0)) {
                return Ok(TransferStatus::Dropped { reason: *why });
            }
        }
        Ok(core)
    }
    fn transfer_stage(&self, nf1: &Hash32) -> Option<bundler_proto::TransferStage> {
        self.api.transfer_stage(nf1)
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
    fn transfer_stage(&self, nf1: &Hash32) -> Option<bundler_proto::TransferStage> {
        self.0.transfer_stage(nf1)
    }
    fn reserve_check(&self, route: Route, record: &[u8], proof_len: [u64; 2]) -> Result<Hash32, (Option<Hash32>, TransferRefusal)> {
        self.0.reserve_check(route, record, proof_len)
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
        self.submit_inner(req, timeout, false, None)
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
        // The caller's client key, read on this thread before the workers start.
        let who = self.client_id();
        let out: Mutex<Vec<Option<Result<SubmitTransferReply, ApiError>>>> = Mutex::new((0..n).map(|_| None).collect());
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let Some((i, req)) = queue.lock().unwrap_or_else(|e| e.into_inner()).next() else { break };
                    // A panicking item answers an error; the rest of the batch completes.
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.submit_inner(req, Some(self.batch_check_timeout), true, Some(&who))))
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

    /// `cred`: the credential a credentialed-listener submission is charged to; `None` on the open
    /// wallet route, which never admits first.
    fn submit_inner(&self, req: SubmitTransfer, timeout: Option<Duration>, batch: bool, cred: Option<&str>) -> Result<SubmitTransferReply, ApiError> {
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
        // Admit first (docs/admit-first.md): a credential in good standing, and room in the verifying set.
        let mut first = None;
        if let (Some(af), Some(c)) = (&self.admit_first, cred) {
            match self.standing(c) {
                Standing::Banned => return reply(nf1, false, Some(TransferRefusal::Busy)),
                Standing::Probation => {}
                Standing::Good => {
                    let st = self.af.0.lock().unwrap();
                    if st.items.contains_key(&key) {
                        return reply(nf1, true, Some(TransferRefusal::Duplicate));
                    }
                    if st.items.len() >= af.queue_max || st.copies(&nf1) >= af.copies_per_nf {
                        return reply(nf1, false, Some(TransferRefusal::Busy));
                    }
                    first = Some(c);
                }
            }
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
        let mut verify_behind = false;
        let mut b_behind = false;
        let sha = [sha256(&leaf.submission.proofs.a), sha256(&leaf.submission.proofs.b)];
        let mut a_ctx = None;
        // Deferred System B: a client in good standing, and room among the pending verdicts.
        let who_b = if self.defer_b.is_some() && first.is_none() { Some(cred.map(str::to_string).unwrap_or_else(|| self.client_id())) } else { None };
        let defer = match (&self.defer_b, &who_b) {
            (Some(d), Some(w)) => match self.standing(w) {
                Standing::Banned => return reply(nf1, false, Some(TransferRefusal::Busy)),
                Standing::Probation => false,
                Standing::Good => self.db.0.lock().unwrap().len() < d.max_pending,
            },
            _ => false,
        };
        // A batch item's deadline covers its slot wait and the node check, cheap or full.
        let left = timeout.map(|t| t.checked_sub(started.elapsed()).filter(|d| !d.is_zero()));
        let checked = match (first, left) {
            (_, Some(None)) => Err(RpcError::Io("deadline".into())),
            (Some(_), left) => {
                let cheap = match left.flatten() {
                    Some(l) => self.node.check_transfer_mode_within(&raw, name, Checks::Cheap, l),
                    None => self.node.check_transfer_mode(&raw, name, Checks::Cheap),
                };
                cheap.map(|(n, echo)| {
                    // An older node ran every check (it ignores "checks", no echo): nothing left to verify.
                    verify_behind = echo == Some(Checks::Cheap);
                    n
                })
            }
            (None, left) if defer => {
                // Cheap checks and System A now; System B behind (docs/arrival-path.md §4). A node
                // without the split mode ran something else: then the full check, as before.
                let l = left.flatten().unwrap_or(crate::node::CHECK_TRANSFER_TIMEOUT);
                match self.node.check_transfer_bound(&raw, name, Checks::ProofA, l) {
                    // A System A pass bound to these bytes: System B behind. Without the binding
                    // (an older node) or for other bytes: the full check now.
                    Ok((n, Some(Checks::ProofA), Some(c))) if c.proof_sha256[0] == Some(sha[0]) => {
                        b_behind = true;
                        a_ctx = Some(c);
                        Ok(n)
                    }
                    Ok((n, None | Some(Checks::Proofs), _)) => Ok(n),
                    Ok(_) => self.node.check_transfer_within(&raw, name, l.saturating_sub(started.elapsed()).max(Duration::from_millis(1))),
                    // A node that refuses the mode value itself: the full check.
                    Err(RpcError::Node(_, m)) if m.contains("checks") => self.node.check_transfer_within(&raw, name, l.saturating_sub(started.elapsed()).max(Duration::from_millis(1))),
                    Err(e) => Err(e),
                }
            }
            (None, Some(Some(l))) => self.node.check_transfer_within(&raw, name, l),
            (None, None) => self.node.check_transfer(&raw, name),
        };
        drop((slot, bslot));
        match checked {
            Ok(_) if verify_behind => {
                let mut st = self.af.0.lock().unwrap();
                if st.items.contains_key(&key) {
                    return reply(nf1, true, Some(TransferRefusal::Duplicate));
                }
                let now = Instant::now();
                let route_name = if route == Route::Leaf { "leaf" } else { "deposit" };
                st.items.insert(key, Verifying { leaf, raw, route: route_name, cred: first.unwrap_or_default().to_string(), since: now, next_try: now });
                st.queue.push_back(key);
                st.dropped.remove(&nf1);
                drop(st);
                self.af.1.notify_one();
                return reply(nf1, true, None);
            }
            Ok(_) => {}
            Err(RpcError::Node(code, m)) => {
                let why = refusal_of(code, &m);
                self.remember_refusal(key, why);
                // A credential on probation keeps counting toward its ban (docs/admit-first.md).
                if let (Some(_), Some(c), TransferRefusal::BadProof) = (&self.admit_first, cred, why) {
                    self.strike(&mut self.af.0.lock().unwrap(), c);
                }
                return reply(nf1, false, Some(why));
            }
            Err(_) => return reply(nf1, false, Some(TransferRefusal::Busy)),
        }
        // Into the core, or through the intake's blob store and queue when one is set
        // (docs/arrival-path.md §3); a full intake answers `busy`.
        let proof_b = bundler_core::statement::proof_hash(2, &leaf.submission.proofs.b);
        match self.api.admit_with(leaf.submission, FROM_WALLET, b_behind) {
            Ok(r) => {
                if b_behind && matches!(r.outcome, bundler_core::Admit::Accepted { .. }) {
                    let now = Instant::now();
                    self.db.0.lock().unwrap().push_back(BJob { key, proof_b, sha, a_ctx: a_ctx.expect("a bound System A pass"), raw, route: name, who: who_b.unwrap_or_default(), since: now, next_try: now });
                    self.db.1.notify_one();
                }
                reply(nf1, r.accepted(), admit_reason(r.outcome))
            }
            Err(_) => reply(nf1, false, Some(TransferRefusal::Busy)),
        }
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

impl<V: ProofVerifier + DepositCheck + Send + 'static, N: NodeRpc + Send + Sync + 'static> NodeFed<V, N> {
    /// The calling client's penalty key, `<credential>@<address>` (the RPC server's client key on
    /// this thread, [`bundler_proto::current_client`]; `-` when it named none).
    pub fn client_id(&self) -> String {
        match bundler_proto::current_client() {
            Some(ip) => format!("{}@{ip}", self.credential),
            None => format!("{}@-", self.credential),
        }
    }

    /// The credential-wide strike key of a client key.
    fn total_key(who: &str) -> String {
        format!("{}*", who.split_once('@').map_or(who, |(c, _)| c))
    }

    /// One bad-proof verdict charged to `who` and to its credential's total.
    fn strike(&self, st: &mut AfState, who: &str) {
        let now = Instant::now();
        st.strikes.entry(who.to_string()).or_default().push_back(now);
        st.strikes.entry(Self::total_key(who)).or_default().push_back(now);
    }

    /// A client's standing from its bad-proof verdicts within the window: its own (probation, ban),
    /// and its credential's total across every client (ban at `ban_total`).
    pub fn standing(&self, who: &str) -> Standing {
        let thresholds = self.admit_first.clone().or_else(|| self.defer_b.as_ref().map(|_| AdmitFirst::default()));
        let Some(af) = &thresholds else { return Standing::Good };
        let mut st = self.af.0.lock().unwrap();
        let mut live = |k: &str| -> usize {
            let Some(q) = st.strikes.get_mut(k) else { return 0 };
            while q.front().is_some_and(|t| t.elapsed() >= af.window) {
                q.pop_front();
            }
            let n = q.len();
            if n == 0 {
                st.strikes.remove(k);
            }
            n
        };
        let total = live(&Self::total_key(who));
        let own = live(who);
        if own >= af.ban || total >= af.ban_total.max(1) {
            Standing::Banned
        } else if own >= af.probation {
            Standing::Probation
        } else {
            Standing::Good
        }
    }

    /// Transfers admitted and not yet verified.
    pub fn verifying(&self) -> usize {
        self.af.0.lock().unwrap().items.len()
    }

    /// The verifying set: how many transfers wait for their proof check, and the oldest one's age
    /// since admission (logged by the planner, docs/admit-first.md).
    pub fn verifying_stats(&self) -> (usize, Duration) {
        let st = self.af.0.lock().unwrap();
        let oldest = st.items.values().map(|v| v.since.elapsed()).max().unwrap_or_default();
        (st.items.len(), oldest)
    }

    /// Starts the background proof checks (`proof_checks` threads; docs/admit-first.md). Each takes the
    /// oldest due transfer, asks the node for its proofs, and hands it to the core only if they pass.
    pub fn start_verifiers(self: &Arc<Self>) {
        let n = self.admit_first.as_ref().map_or(0, |a| a.proof_checks.max(1));
        for _ in 0..n {
            let me = self.clone();
            std::thread::spawn(move || me.verify_loop());
        }
        for _ in 0..self.defer_b.as_ref().map_or(0, |d| d.workers.max(1)) {
            let me = self.clone();
            std::thread::spawn(move || me.b_loop());
        }
    }

    /// Transfers in the core waiting for their deferred System B verdict.
    pub fn b_pending(&self) -> usize {
        self.db.0.lock().unwrap().len()
    }

    fn b_loop(&self) {
        let d = self.defer_b.clone().unwrap_or_default();
        loop {
            let job = {
                let (m, cv) = &self.db;
                let mut q = m.lock().unwrap();
                loop {
                    let now = Instant::now();
                    if let Some(i) = q.iter().position(|j| j.next_try <= now) {
                        break q.remove(i).unwrap();
                    }
                    q = cv.wait_timeout(q, Duration::from_millis(100)).unwrap().0;
                }
            };
            self.b_check(&d, job);
        }
    }

    /// One deferred System B check, and its verdict to the planner.
    fn b_check(&self, d: &DeferB, mut job: BJob) {
        let left = d.timeout.checked_sub(job.since.elapsed()).filter(|l| !l.is_zero());
        let r = match left {
            Some(l) => self.combined_b(&job, l),
            None => Err(RpcError::Io("deadline".into())),
        };
        // (pass, a verdict on the bytes): a timeout fails the transfer but is no verdict on its proof.
        let (pass, verdict) = match r {
            Ok(true) => (true, true),
            // A verdict on the proof: the bytes are refused for good and the sender charged.
            Err(RpcError::Node(code, m)) if refusal_of(code, &m) == TransferRefusal::BadProof => (false, true),
            // Refused for another reason (anchor out of the window, a nullifier spent meanwhile):
            // evicted, but no verdict on the proof and no charge.
            Err(RpcError::Node(code, m)) if !matches!(refusal_of(code, &m), TransferRefusal::Busy | TransferRefusal::Capacity) => (false, false),
            // Busy, unreachable, or an answer that is no verdict: again until the deadline.
            _ if job.since.elapsed() < d.timeout => {
                job.next_try = Instant::now() + d.retry;
                self.db.0.lock().unwrap().push_back(job);
                return;
            }
            // Not checked in time: never a pass. The transfer is evicted; the sender is not charged,
            // so a slow or unreachable node never bans honest senders.
            _ => (false, false),
        };
        if !pass && !verdict {
            self.af.0.lock().unwrap().record_drop(job.key.0, WireDrop::Expired);
        }
        if !pass && verdict {
            // These bytes are refused for good, and the sender is charged as for a bad proof.
            self.remember_refusal(job.key, TransferRefusal::BadProof);
            let mut st = self.af.0.lock().unwrap();
            self.strike(&mut st, &job.who);
            st.record_drop(job.key.0, WireDrop::BadProof);
        }
        self.api.b_verdict(&job.key.0, &job.proof_b, pass);
    }

    /// System B for a deferred job, combined with its System A pass only under the binding rule
    /// (docs/arrival-path.md §4): both passes name the bytes held, and agree on txid, anchor height,
    /// registry root, tip height and tip hash. A System B pass at another tip re-runs System A at
    /// that tip; anything else that does not bind falls back to the combined "proofs" check.
    /// `Ok(false)`: no combinable pass (a retry); a refusal is `Err(Node)`.
    fn combined_b(&self, job: &BJob, left: Duration) -> Result<bool, RpcError> {
        let started = Instant::now();
        let rest = || left.saturating_sub(started.elapsed()).max(Duration::from_millis(1));
        let (_, echo, b) = self.node.check_transfer_bound(&job.raw, job.route, Checks::ProofB, left)?;
        let held = |c: &PassCtx, i: usize| c.proof_sha256[i] == Some(job.sha[i]);
        if let (Some(Checks::ProofB), Some(b)) = (echo, b.as_ref()) {
            if held(b, 1) && b.binds(&job.a_ctx) {
                return Ok(true);
            }
            if held(b, 1) && b.txid == job.a_ctx.txid {
                // The tip moved between the passes: System A again, at the System B pass's tip.
                if let Ok((_, Some(Checks::ProofA), Some(a))) = self.node.check_transfer_bound(&job.raw, job.route, Checks::ProofA, rest()) {
                    if held(&a, 0) && a.binds(b) {
                        return Ok(true);
                    }
                }
            }
        }
        // Never inferred from the parts: one combined check of both proofs.
        let (_, echo, c) = self.node.check_transfer_bound(&job.raw, job.route, Checks::Proofs, rest())?;
        Ok(match (echo, c) {
            (Some(Checks::Proofs), Some(c)) => held(&c, 0) && held(&c, 1),
            // A node without the binding fields: its combined pass, as before.
            (Some(Checks::Proofs), None) => true,
            _ => false,
        })
    }

    fn verify_loop(&self) {
        loop {
            let (key, raw, route) = {
                let (m, cv) = &self.af;
                let mut st = m.lock().unwrap();
                loop {
                    let now = Instant::now();
                    let due = st.queue.iter().position(|k| st.items.get(k).is_some_and(|v| v.next_try <= now));
                    if let Some(i) = due {
                        let k = st.queue.remove(i).unwrap();
                        let v = &st.items[&k];
                        break (k, v.raw.clone(), v.route);
                    }
                    // Items dropped meanwhile leave stale keys: forget them.
                    let items = std::mem::take(&mut st.items);
                    st.queue.retain(|k| items.contains_key(k));
                    st.items = items;
                    st = cv.wait_timeout(st, Duration::from_millis(100)).unwrap().0;
                }
            };
            let r = self.node.check_transfer_mode(&raw, route, Checks::Proofs);
            self.verified(key, r);
        }
    }

    /// The node's answer on a verifying transfer's proofs.
    /// A pass counts only when the node echoed `"checks": "proofs"`: a node that ignored the mode
    /// (or ran the cheap checks alone) has not verified the proofs.
    fn verified(&self, key: Key, r: Result<(B32, Option<Checks>), RpcError>) {
        let af = self.admit_first.clone().unwrap_or_default();
        let nf1 = key.0;
        let mut verdict = match r {
            Ok((_, Some(Checks::Proofs))) => None,
            // No proofs verdict: asked again until `give_up`, never handed to the core.
            Ok(_) => Some(TransferRefusal::Busy),
            Err(RpcError::Node(code, m)) => Some(refusal_of(code, &m)),
            Err(_) => Some(TransferRefusal::Busy),
        };
        // A verdict on these bytes is remembered before the item leaves the verifying set, so a
        // status read never falls between the two (no answer at all).
        if let Some(why @ (TransferRefusal::BadProof | TransferRefusal::Malformed | TransferRefusal::WrongRoute)) = verdict {
            self.remember_refusal(key, why);
        }
        let mut st = self.af.0.lock().unwrap();
        let mut r_core = None;
        if verdict.is_none() {
            // Passed: the item stays in the verifying set until the core holds it (or refused it),
            // so `verifying()` and `gettransferstatus` never see it in neither place.
            let Some(sub) = st.items.get(&key).map(|v| v.leaf.submission.clone()) else { return };
            drop(st);
            match self.api.admit(sub, FROM_WALLET) {
                Ok(r) => r_core = Some(r),
                // A full intake: asked again after `retry`, as a busy node is.
                Err(_) => verdict = Some(TransferRefusal::Busy),
            }
            st = self.af.0.lock().unwrap();
        }
        let Some(mut v) = st.items.remove(&key) else { return };
        let drop_reason = match verdict {
            None => {
                let r = r_core.take().unwrap();
                match r.outcome {
                    // In the core: other copies under this nf_1 are moot.
                    bundler_core::Admit::Accepted { .. } | bundler_core::Admit::AlreadyHeld => {
                        st.items.retain(|k, _| k.0 != nf1);
                        st.dropped.remove(&nf1);
                    }
                    other => {
                        let why = match admit_reason(other) {
                            Some(TransferRefusal::AnchorWindow) => WireDrop::Expired,
                            Some(TransferRefusal::Spent | TransferRefusal::Conflict) => WireDrop::ConflictMined,
                            Some(TransferRefusal::BadProof) => WireDrop::BadProof,
                            _ => WireDrop::Evicted,
                        };
                        if st.copies(&nf1) == 0 {
                            st.record_drop(nf1, why);
                        }
                    }
                }
                return;
            }
            Some(TransferRefusal::Busy | TransferRefusal::Capacity) => {
                if v.since.elapsed() < af.give_up {
                    v.next_try = Instant::now() + af.retry;
                    st.items.insert(key, v);
                    st.queue.push_back(key);
                    return;
                }
                WireDrop::Expired
            }
            Some(TransferRefusal::BadProof | TransferRefusal::Malformed | TransferRefusal::WrongRoute) => {
                // A verdict on these bytes: remembered (above), and charged to the submitter's credential.
                self.strike(&mut st, &v.cred);
                WireDrop::BadProof
            }
            Some(TransferRefusal::AnchorWindow) => WireDrop::Expired,
            Some(TransferRefusal::Spent | TransferRefusal::Conflict | TransferRefusal::Duplicate) => WireDrop::ConflictMined,
            Some(TransferRefusal::FeeTooLow) => WireDrop::Evicted,
        };
        let held = self.api.with(|c, _| c.mempool.entries.contains_key(&nf1));
        if st.copies(&nf1) == 0 && !held {
            st.record_drop(nf1, drop_reason);
        }
    }
}
