//! Wire contract of the Yugen bundler (docs/contract.md): the wallet calls (TP-2), the miner calls
//! (TP-3), the candidate bundle in the block template (TP-5, TP-6), the P2P messages (TP-1,
//! spec 0.5.0 Appendix B), and the [`BundlerApi`] trait the RPC server calls and `bundler-core`
//! implements.

pub mod bnode;
pub mod p2p;
pub mod template;
pub mod wallet;

// The miner task protocol lives in its own crate (docs/task-protocol.md); its modules are
// re-exported under their old paths.
pub use yugen_task_proto::{codes, hex, limits, miner};
pub use hex::{Bytes, Hash32};
pub use miner::*;
pub use p2p::{BnInvEntry, P2pMessage, TransferAnnounce, WireError};
pub use template::*;
pub use wallet::*;

use std::time::Duration;

/// A call that failed for a reason other than a refusal the reply types carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: i32,
    pub message: String,
}

impl ApiError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

/// What the RPC server needs from the bundler. Every method is synchronous and must not block for
/// long, except [`BundlerApi::wait_tasks`], which the server calls on its own thread.
pub trait BundlerApi: Send + Sync + 'static {
    fn submit_transfer(&self, req: SubmitTransfer) -> Result<SubmitTransferReply, ApiError>;
    /// `submittransfers` (contract §2.1a, credentialed listener only): one result per item, in
    /// the items' order, each what `submit_transfer` answers for that item alone. The default runs
    /// them one after another; a node-fed bundler runs the node checks in parallel.
    fn submit_transfers(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        reqs.into_iter().map(|r| self.submit_transfer(r)).collect()
    }
    fn transfer_status(&self, nf1: &Hash32) -> Result<TransferStatus, ApiError>;
    /// The optional `stage` and `cut_at_ms` of a `gettransferstatus` answer (contract §2.2); the
    /// server adds them to a `pending` or `in-bundle-candidate` answer only. `None`: not known.
    fn transfer_stage(&self, nf1: &Hash32) -> Option<TransferStage> {
        let _ = nf1;
        None
    }
    /// Lease up to `max_tasks` ready tasks to `payout`, written for it.
    fn bundle_template(&self, req: &TemplateRequest) -> Result<BundleTemplate, ApiError>;
    /// The current long-poll id of the ready-task set.
    fn longpoll_id(&self) -> String;
    /// Block until the long-poll id differs from `id` or `timeout` passes. Returns whether it
    /// changed.
    fn wait_tasks(&self, id: &str, timeout: Duration) -> bool;
    fn submit_work(&self, req: SubmitWork) -> Result<SubmitWorkReply, ApiError>;
    fn bundle_inputs(&self, task_id: &str) -> Result<BundleInputs, ApiError>;
    /// The candidate bundle for the block template, if any node is proven.
    fn candidate_bundle(&self) -> Result<Option<CandidateBundle>, ApiError>;
    /// Up to `max` disjoint candidate bundles for one block (several bundles a block, lead
    /// architect's ruling 4). The default is the single candidate.
    fn candidate_bundles(&self, max: usize) -> Result<Vec<CandidateBundle>, ApiError> {
        Ok(self.candidate_bundle()?.into_iter().take(max).collect())
    }
    /// Notices after `after` for the miner known by `payout` (withdrawn, expired, records; C-28).
    fn notices(&self, payout: &Bytes, after: u64) -> Result<BundleNotices, ApiError> {
        let _ = (payout, after);
        Err(ApiError::new(codes::METHOD_NOT_FOUND, "getbundlenotices: not served"))
    }
    /// Reserve-then-upload (docs/arrival-path.md §6): the cheap checks of a transfer from its
    /// record alone (`transfer || vout || vin`, §15.1) and its declared proof lengths: decoding and
    /// route, the fee for its weight, the anchor window, nullifiers spent or held, proof size limits,
    /// capacity. `Ok(nf1)` when an upload may follow. Never checks a proof.
    /// `Err((nf1 when known, reason))`. The default (a bundler without the check) refuses every
    /// record as `wrong-route`, so a wallet falls back to another route instead of retrying.
    fn reserve_check(&self, route: Route, record: &[u8], proof_len: [u64; 2]) -> Result<Hash32, (Option<Hash32>, TransferRefusal)> {
        let _ = (route, record, proof_len);
        Err((None, TransferRefusal::WrongRoute))
    }
    /// The miner known by `payout` leaves: its leases are released at once (autoscaling). Returns
    /// whether such a miner was registered.
    fn leave(&self, payout: &Bytes) -> Result<bool, ApiError> {
        let _ = payout;
        Err(ApiError::new(codes::METHOD_NOT_FOUND, "leavebundlework: not served"))
    }
}

#[cfg(test)]
mod tests;

thread_local! {
    static CLIENT: std::cell::Cell<Option<std::net::IpAddr>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with `ip` as the calling client (the RPC server's client key: the socket peer, or the
/// trusted proxy's last `X-Forwarded-For` entry, an IPv6 address by its /64). [`BundlerApi`]
/// implementations read it with [`current_client`] (admit-first penalties, docs/admit-first.md).
pub fn with_client<R>(ip: Option<std::net::IpAddr>, f: impl FnOnce() -> R) -> R {
    let old = CLIENT.with(|c| c.replace(ip));
    let r = f();
    CLIENT.with(|c| c.set(old));
    r
}

/// The calling client set by [`with_client`] on this thread, if any.
pub fn current_client() -> Option<std::net::IpAddr> {
    CLIENT.with(|c| c.get())
}
