//! Identifiers and small shared types.

pub use yugen_ref::hash::{B32, B48};

/// Time in milliseconds on the caller's clock. The core never reads a clock: every call takes `now`.
pub type Ms = u64;
/// A nullifier. A transfer is keyed by its first nullifier, `nf_1` (§15.9, TP-2).
pub type Nf = B32;
/// A payout script: one of the three templates of §15.2, or empty (unclaimed).
pub type Script = Vec<u8>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinerId(pub u32);
/// Where a submission came from (a peer or an RPC client), for bans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Source(pub u64);

/// The route a wallet signed (§7.1 flag `LEAFFEE`, TP-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// A leaf transfer: an ordinary transaction, also a bundle candidate (§16.1).
    Leaf,
    /// A bundle-only transfer: the pending-transfer object `ptx` of TP-1.
    Bundle,
}

/// The two proof systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum System {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Its anchor left the window (§8.1).
    Expired,
    /// A block spent one of its nullifiers in another transfer.
    NullifierSpent,
    /// Replaced by a fee bump (plan §7).
    Replaced,
    /// Its anchor block was reorganised away (§8.4).
    AnchorLost,
    /// `auth_mode` changed (§15.8): the wallet proofs are for the old mode.
    ModeChange,
    /// Its System B wallet proof failed (or was not checked in time) after it was admitted on its
    /// System A check (deferred System B, docs/arrival-path.md §4).
    BadProof,
}

/// `gettransferstatus` (TP-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferStatus {
    Unknown,
    /// Known by announcement only (nullifiers in flight, no proof bodies held).
    Announced,
    Pending,
    /// Under the current candidate root.
    InCandidate,
    Mined { height: u32 },
    Dropped(DropReason),
}

/// Where a held transfer is on its way to a bundle (`Bundler::stage`; contract §2.2 `stage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferStage {
    /// Held, in no node of the tree yet.
    Admitted,
    /// In a node of the tree, not under a planned cap.
    Proving,
    /// Under a planned cap merge, planned at `cut_at_ms`.
    Cut { cut_at_ms: Ms },
    /// Its root was delivered to the node and is not mined yet.
    Delivered { cut_at_ms: Option<Ms> },
}

/// The kinds of task a node of the tree is proved by (docs/task-protocol.md §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskKind {
    /// System A: the whole node, one proof.
    A,
    /// System B: the internal 2-to-1 proof over half 0 or 1 of the node's inputs.
    BInternal(u8),
    /// System B: the top proof over the internal proofs (the published node).
    BTop,
}
