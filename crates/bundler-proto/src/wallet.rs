//! Wallet side (TP-2): `submittransfer`, `gettransferstatus`. Docs: contract.md §2.

use crate::hex::{Bytes, Hash32};
use serde::{Deserialize, Serialize};

/// What a wallet submits. Either route of design-transfer-pipeline §2.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "lowercase", deny_unknown_fields)]
pub enum SubmitTransfer {
    /// A leaf transaction (flag `LEAFFEE`), consensus serialization; the proofs are inside it.
    Leaf { tx: Bytes },
    /// A deposit (decision record yugen-bundler-first rule 2): the leaf envelope whose input
    /// scriptSigs sign `dep_sighash` (spec §15.5), a carrier for the record `transfer || vout || vin`.
    /// Not valid as a leaf transaction.
    Deposit { tx: Bytes },
    /// A bundle-only transfer (spec §7.1 encoding, 232 bytes or more) and its two wallet proofs.
    Bundle {
        transfer: Bytes,
        proof_a: Bytes,
        proof_b: Bytes,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    Leaf,
    Bundle,
    Deposit,
}

/// Why a transfer is not admitted (plan §7 admission, TP-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransferRefusal {
    /// The bytes do not decode (spec §7.1) or a size limit is exceeded.
    Malformed,
    /// A bundle-only transfer carries `LEAFFEE`, or a leaf transaction lacks it.
    WrongRoute,
    /// Below the class's fee or the fresh-fee admission rule.
    FeeTooLow,
    /// The anchor is outside the window, or too close to its end (`ANCHOR_MARGIN`).
    AnchorWindow,
    /// A nullifier is already spent on chain.
    Spent,
    /// A nullifier conflicts with a transfer in flight that pays no more.
    Conflict,
    /// Proof A or B does not verify for the transfer's public input.
    BadProof,
    /// Already held: the reply is the earlier one (`accepted` true).
    Duplicate,
    /// The node is not accepting transfers (full, or starting up).
    Busy,
    /// Temporary: the pool's value cap is reached or its note tree is full (the node's
    /// `capacity`, ycash6 `doc/yugen-bundler-first.md` ruling 2). The wallet waits and submits
    /// again; a leaf would be refused for the same reason.
    Capacity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTransferReply {
    /// The first nullifier of the transfer: the key of every later query (spec §15.9).
    pub nf1: Hash32,
    pub route: Route,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<TransferRefusal>,
}

/// Why a transfer held earlier left the pool without being mined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DropReason {
    /// Its anchor left the window before it was bundled.
    Expired,
    /// A conflicting transfer (same nullifier) was mined.
    ConflictMined,
    /// Evicted by a higher fee under pool limits.
    Evicted,
    /// The anchor block was reorganised away.
    Reorg,
    /// `auth_mode` changed (spec §15.8): the wallet proofs are for the old mode.
    ModeChange,
    /// Admitted first, then its wallet proofs failed the node's check (docs/admit-first.md).
    BadProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum TransferStatus {
    /// Unknown to this node.
    Unknown,
    /// Admitted, not yet in a proven node of the candidate bundle. `verifying`: admitted on the cheap
    /// checks, its wallet proofs not yet verified (admit first, docs/admit-first.md); absent = false,
    /// so `{"status":"pending"}` reads as before.
    Pending {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        verifying: bool,
    },
    /// Inside the current candidate root (TP-5 rule 1).
    InBundleCandidate,
    /// Applied in a block of the active chain.
    Mined { height: u32, txid: Hash32 },
    Dropped { reason: DropReason },
}

/// Where a held transfer is on its way to a bundle (contract §2.2, optional fields of a `pending` or
/// `in-bundle-candidate` answer). Diagnostic only: `status` is the answer a wallet acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// Held, in no node of the tree yet.
    Admitted,
    /// In a node of the tree (its proofs under way, or proven and waiting), not under a planned cap.
    Proving,
    /// Under a planned cap merge: the cut toward a block deadline, or a cap trigger.
    Cut,
    /// Its root was delivered to the node and is not mined yet.
    Delivered,
}

/// The optional progress fields of a `gettransferstatus` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferStage {
    pub stage: Stage,
    /// When the cap that took it was planned, in the bundler's Unix milliseconds (`cut` and
    /// `delivered` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_at_ms: Option<u64>,
}
