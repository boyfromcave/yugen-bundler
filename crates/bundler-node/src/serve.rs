//! The miner-facing service of the sidecar and its wallet-proof policy (decision C-32).

use crate::node::NodeRpc;
use crate::rpc::RpcError;
use crate::tx::{self, TxError};
use bundler_core::api::{admit_reason, CoreApi};
use bundler_core::{DepositCheck, ProofVerifier, Source, System, TaskKind, B32};
use bundler_proto::{Route, TransferRefusal};
use std::sync::atomic::{AtomicUsize, Ordering};
use bundler_proto::{codes, ApiError, BundleInputs, BundleNotices, BundleTemplate, BundlerApi, Bytes, CandidateBundle, Hash32, SubmitTransfer, SubmitTransferReply, SubmitWork, SubmitWorkReply, TemplateRequest, TransferStatus};
use std::sync::Arc;
use std::time::Duration;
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

/// The contract API in node mode (decision record yugen-bundler-first rules 2 and 3):
/// `submittransfer` routes `leaf` and `deposit` are checked by the node (`yugen_checktransfer`:
/// both wallet proofs, and a deposit's inputs under §15.5) and then admitted to the core; route
/// `bundle` is refused (the bundler has no wallet-proof verifier of its own, N-VERIFY).
pub struct NodeFed<V, N> {
    pub api: Arc<CoreApi<V>>,
    pub node: N,
    pub max_checks: usize,
    checks: AtomicUsize,
}

impl<V, N> NodeFed<V, N> {
    pub fn new(api: Arc<CoreApi<V>>, node: N) -> Self {
        Self { api, node, max_checks: CHECKS_AT_ONCE, checks: AtomicUsize::new(0) }
    }
}

/// The wire refusal for the node's reject reason (`bad-yugen-…` and the mempool's own reasons).
pub fn refusal_of(code: i64, reason: &str) -> TransferRefusal {
    let r = reason.to_ascii_lowercase();
    // -28: warming up; -10: downloading blocks.
    if code == -28 || code == -10 || r.contains("busy") || r.contains("full") || r.contains("warm") {
        TransferRefusal::Busy
    } else if r.contains("proof") {
        TransferRefusal::BadProof
    } else if r.contains("anchor") || r.contains("expir") || r.contains("window") {
        TransferRefusal::AnchorWindow
    } else if r.contains("fee") {
        TransferRefusal::FeeTooLow
    } else if r.contains("in-mempool") || r.contains("conflict") {
        TransferRefusal::Conflict
    } else if r.contains("spent") || r.contains("nullifier") || r.contains("missing-inputs") || r.contains("missingorspent") {
        TransferRefusal::Spent
    } else if r.contains("route") || r.contains("leaffee") {
        TransferRefusal::WrongRoute
    } else {
        TransferRefusal::Malformed
    }
}

struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<V: ProofVerifier + DepositCheck + Send + 'static, N: NodeRpc + Send + Sync + 'static> BundlerApi for NodeFed<V, N> {
    fn submit_transfer(&self, req: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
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
        if self.checks.fetch_add(1, Ordering::SeqCst) >= self.max_checks {
            self.checks.fetch_sub(1, Ordering::SeqCst);
            return reply(nf1, false, Some(TransferRefusal::Busy));
        }
        let slot = Slot(&self.checks);
        let checked = self.node.check_transfer(&raw, name);
        drop(slot);
        match checked {
            Ok(_) => {}
            Err(RpcError::Node(code, m)) => return reply(nf1, false, Some(refusal_of(code, &m))),
            Err(_) => return reply(nf1, false, Some(TransferRefusal::Busy)),
        }
        let r = self.api.with(|b, now| {
            let r = b.submit_transfer(now, leaf.submission, FROM_WALLET);
            b.poll(now);
            r
        });
        reply(nf1, r.accepted(), admit_reason(r.outcome))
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
