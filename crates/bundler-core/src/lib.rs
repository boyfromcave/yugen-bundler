//! bundler-core: the Yugen bundler's core (plan step 0.17; design-transfer-pipeline revision 2,
//! TP-1 to TP-6).
//!
//! - [`mempool`]: pending and leaf transfers, admission, the nullifier index, announcements, expiry,
//!   retention, status by `nf_1` (TP-1, TP-2).
//! - [`bundler`]: the assembler, the task DAG with leases and placement (TP-3), liveness (TP-4),
//!   the rolling close and the relay decision (TP-5, TP-6), behind [`Bundler`].
//! - [`statement`]: the one module that calls the specification's reference crate for digests, pay
//!   and weight, and the place where the temporary 0.5.0 record mapping lives.
//! - [`api`]: `bundler_proto::BundlerApi` over the core, for the RPC server.
//! - [`verify`]: the `ProofVerifier` trait and its mock.
//! - [`vpool`]: proof verification on worker threads behind a bounded queue (C-29).
//!
//! The core is sans-IO and deterministic: every call takes the caller's clock in milliseconds.

pub mod api;
pub mod blob;
pub mod b2proc;
pub mod bundler;
pub mod chain;
pub mod config;
pub mod intake;
pub mod log;
pub mod mempool;
pub mod node;
pub mod statement;
pub mod testkit;
pub mod timing;
pub mod types;
pub mod verify;
pub mod vpool;

pub use bundler::{Bundler, Candidate, Notice, NoticeKind, PendingProof, CapTrigger, Event, Stats, WorkRefusal, WorkResult};
pub use chain::{AppliedTransfer, BlockInfo, ChainState};
pub use config::{Config, DispatchOrder, LivenessPolicy, TaskTimes};
pub use mempool::{Admit, Announcement, HeldProofs, Refusal, StoredProofs, Submission, SubmitResult, TransferRecord, WalletProofs};
pub use node::{Assignment, FirstIdle, LatencyAware, MergeKind, MinerInfo, MinerView, Placement, TaskView};
pub use types::*;
pub use verify::{DepositCheck, MockVerifier, ProofVerifier};
pub use vpool::{SplitPool, Verdict, VerdictSource, VerifyPool};
