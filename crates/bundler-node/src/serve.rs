//! The miner-facing service of the sidecar and its wallet-proof policy (decision C-32).

use bundler_core::{DepositCheck, ProofVerifier, System, TaskKind, B32};
use bundler_proto::{codes, ApiError, BundleInputs, BundleNotices, BundleTemplate, BundlerApi, Bytes, CandidateBundle, Hash32, SubmitTransfer, SubmitTransferReply, SubmitWork, SubmitWorkReply, TemplateRequest, TransferStatus};
use std::sync::Arc;
use std::time::Duration;
use yugen_ref::bundle::DepositInput;
use yugen_ref::statement::Public;
use yugen_ref::transfer::Transfer;

/// Wallet proofs of transfers taken from the node's mempool: `ycashd` verified both before it
/// admitted the transaction (the node interface, N-VERIFY), and the sidecar takes transfers from nowhere
/// else ([`NodeFed`] refuses `submittransfer`). Task proofs go to `tasks`.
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

/// The contract API with `submittransfer` refused: in node mode, transfers reach the bundler only
/// through the node's mempool.
pub struct NodeFed(pub Arc<dyn BundlerApi>);

impl BundlerApi for NodeFed {
    fn submit_transfer(&self, _: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
        Err(ApiError::new(codes::INVALID_PARAMS, "this bundler takes transfers from its node's mempool: submit to ycashd"))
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
