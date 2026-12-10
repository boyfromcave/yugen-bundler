//! The forest's nodes, the tasks they are proved by, and the miners.

use crate::config::TaskTimes;
use crate::statement::{Bound, Records};
use crate::types::*;
use std::collections::BTreeSet;

/// A transfer under a node, as it was when the node was built.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub nf1: Nf,
    /// The transfer's record and anchor, shared by every node above it: a bundle still encodes a
    /// transfer the mempool has let go.
    pub rec: std::sync::Arc<crate::statement::BundleLeaf>,
    pub fee: u64,
    pub class_fee: u64,
    pub anchor_height: u32,
    pub lpi: B32,
    pub record_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadReason {
    /// TP-4: fewer than half its transfers are unapplied (or, under R3.1.4's rule, any is applied).
    Applied,
    /// An anchor left the window (§8.1).
    Anchor,
    /// `auth_mode` changed (§15.8).
    Mode,
    /// An anchor block was reorganised away (§8.4).
    AnchorLost,
    /// A child died before it was proven.
    ChildDead,
    /// It was in a mined bundle: its records are paid.
    Mined,
    /// One of its records can no longer be mined (a deposit's input coin was spent elsewhere).
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    /// A planned merge whose children are not all proven.
    Waiting,
    /// Its tasks are issued.
    Open,
    Proven,
    Dead(DeadReason),
}

/// Why a merge was built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeKind {
    /// Four proven nodes of one depth (R3.1.1 rule 4).
    Regular,
    /// A cap merge (TP-5 rule 2).
    Cap,
    /// A leftover merge on an idle forest.
    Drain,
}

#[derive(Clone, Debug)]
pub struct BNode {
    pub id: NodeId,
    /// Empty for a sub-bundle.
    pub kids: Vec<NodeId>,
    pub leaves: Vec<Leaf>,
    pub class: u8,
    pub depth: u8,
    pub min_anchor: u32,
    pub max_anchor: u32,
    pub mode: u8,
    /// The record list as far as it is known: `I1`, `I2` from the verified Internal proofs (the
    /// script of the copy that won); `A`, `T` from the designation that proved the node.
    pub recs: Records,
    /// The (A, Top) designations of the node (L2): each fixes the whole record list, hence the
    /// node's digest. The first is issued once the Internal proofs are verified; a speculative
    /// duplicate of the Top is another pair; a reissue of either member voids its pair.
    pub desigs: Vec<Desig>,
    /// Set when the node is proven: the winning designation's tree and digest.
    pub bound: Option<Bound>,
    pub state: NodeState,
    pub parent: Option<NodeId>,
    pub merge_kind: Option<MergeKind>,
    pub created_ms: Ms,
    pub proven_ms: Option<Ms>,
    /// When the oldest sub-bundle under it was proven: what `CAP_MAX_WAIT` measures.
    pub oldest_proven_ms: Ms,
    pub tasks: Vec<TaskId>,
    pub proof_a: Option<Vec<u8>>,
    pub proof_b: Option<Vec<u8>>,
    /// Predicted time from this node's completion to its cap root's (0 for a root or outside a cap).
    pub remaining_ms: Ms,
    pub dead_height: u32,
    /// Transfers under it that are still held and unapplied, and their fees (refreshed on chain events).
    pub live: u32,
    pub live_fees: u64,
    /// Nodes in its subtree, itself included.
    pub n_nodes: u32,
    /// An upper bound on the distinct payout scripts of its subtree's records (set when proven).
    pub n_payees: u32,
    /// Bytes of the transfer records under it.
    pub record_bytes: u64,
    /// A cap root whose children a later cap took over (re-cap): still a candidate, no longer merged.
    pub superseded: bool,
}

impl BNode {
    pub fn is_sub(&self) -> bool {
        self.kids.is_empty()
    }
    /// A cap or drain merge: the closing layer above the regular forest.
    pub fn is_cap(&self) -> bool {
        matches!(self.merge_kind, Some(MergeKind::Cap | MergeKind::Drain))
    }
    pub fn in_flight(&self) -> bool {
        matches!(self.state, NodeState::Waiting | NodeState::Open)
    }
    pub fn arity(&self) -> usize {
        if self.is_sub() { self.leaves.len() } else { self.kids.len() }
    }
}

/// One (A, Top) pair of a node (L2): the A and Top provers named together, with the record list and
/// digest that follow.
#[derive(Clone, Debug)]
pub struct Desig {
    pub a: Script,
    pub t: Script,
    pub bound: Bound,
    /// Verified proofs of this pair.
    pub proof_a: Option<Vec<u8>>,
    pub proof_t: Option<Vec<u8>>,
    /// Voided by a reissue of either member, or by another pair proving the node first.
    pub void: bool,
    pub speculative: bool,
    /// Early A (decision C-22): the Internal scripts the digest was bound to when the A task went
    /// out with the Internals, and the Top's designated miner, issued once the Internals verify.
    /// `None` for a pair designated after the Internals (C-18).
    pub early: Option<EarlyDesig>,
}

#[derive(Clone, Debug)]
pub struct EarlyDesig {
    pub i: [Script; 2],
    pub top_miner: MinerId,
    pub top_issued: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    /// An A or Top task waiting for the node's Internal proofs.
    Blocked,
    Ready,
    Done,
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct Lease {
    pub miner: MinerId,
    /// The payout script of the miner this copy was issued to: its record.
    pub script: Script,
    /// The statement this copy is held to: an Internal copy's own (its cell), or its pair's digest.
    pub statement: B32,
    /// An A or Top copy: the index of its (A, Top) pair in `BNode::desigs`.
    pub desig: Option<u32>,
    pub issued_ms: Ms,
    pub deadline_ms: Ms,
    pub speculative: bool,
    pub expired: bool,
    /// The lease ran out at its deadline (not a cancellation): counts toward the next copy's growth.
    pub timed_out: bool,
    /// The miner's slot is free again (proof returned, cancelled, or the miner said so).
    pub released: bool,
    /// Its proof arrived and waits for its verdict (`Bundler::admit_proof`): the lease no longer
    /// runs out, since the proof time it bounds is over. The verdict releases or voids it.
    pub received: bool,
    /// When its proof arrived (`received`), for the timing lines.
    pub received_ms: Ms,
}

#[derive(Clone, Debug)]
pub struct Task {
    pub id: TaskId,
    pub node: NodeId,
    pub kind: TaskKind,
    pub state: TaskState,
    pub leases: Vec<Lease>,
    pub proof: Option<Vec<u8>>,
    pub done_by: Option<MinerId>,
    pub ready_ms: Ms,
}

impl Task {
    pub fn active(&self) -> usize {
        self.leases.iter().filter(|l| !l.expired && !l.released).count()
    }
    /// Whether the task is an A or Top task (designated in pairs, L2).
    pub fn paired(&self) -> bool {
        matches!(self.kind, TaskKind::A | TaskKind::BTop)
    }
}

/// What a miner can do and how it has performed.
#[derive(Clone, Debug)]
pub struct MinerInfo {
    pub id: MinerId,
    pub payout: Script,
    pub system_a: bool,
    pub system_b: bool,
    /// Tasks in flight at once.
    pub slots: u8,
    /// Of those, at most this many System A tasks and this many System B tasks (a held Top counts
    /// as B). `u8::MAX` = no limit beyond `slots`. A card that proves two A jobs at once but one
    /// B node proof has `slots` 2, `slots_a` 2, `slots_b` 1.
    pub slots_a: u8,
    pub slots_b: u8,
    /// The relay the miner sits behind (§0b).
    pub relay: u32,
    /// Round-trip time to its relay, as the relay measured it.
    pub rtt_ms: Ms,
    /// Push placement (D-2). A pull-only miner is served by `Bundler::pull` alone.
    pub push: bool,
}

#[derive(Clone, Debug)]
pub struct Miner {
    pub info: MinerInfo,
    pub times: TaskTimes,
    pub last_seen_ms: Ms,
    pub last_assigned_ms: Ms,
    pub busy: BTreeSet<TaskId>,
    /// The System A tasks among `busy`.
    pub busy_a: BTreeSet<TaskId>,
    /// Slots held for a designated early-A Top that is not issued yet (C-22).
    pub reserved: u32,
    pub missed: u32,
    pub done: u64,
    pub invalid: u32,
    /// Silent past `Config::miner_silence_ms` while holding leases: its leases were released and it
    /// gets no task until it is heard from again (any exchange clears this).
    pub gone: bool,
}

impl Miner {
    pub fn predicted(&self, kind: TaskKind) -> Ms {
        match kind {
            TaskKind::A => self.times.a_ms,
            TaskKind::BInternal(_) => self.times.b_internal_ms,
            TaskKind::BTop => self.times.b_top_ms,
        }
    }
    pub fn can(&self, kind: TaskKind) -> bool {
        match kind {
            TaskKind::A => self.info.system_a,
            _ => self.info.system_b,
        }
    }
    /// Whether a slot of the task's own system is free (`slots_a`, `slots_b`).
    pub fn room(&self, kind: TaskKind) -> bool {
        match kind {
            TaskKind::A => self.busy_a.len() < self.info.slots_a as usize,
            _ => self.busy.len() - self.busy_a.len() + (self.reserved as usize) < self.info.slots_b as usize,
        }
    }
    pub fn idle(&self) -> bool {
        self.busy.len() + (self.reserved as usize) < self.info.slots as usize
    }
    /// Free slots: neither busy nor held for a designated Top.
    pub fn free(&self) -> usize {
        (self.info.slots as usize).saturating_sub(self.busy.len() + self.reserved as usize)
    }
    /// Leases held beyond the card's slots: announced, not yet startable (C-28 "prepared").
    pub fn prepared(&self) -> usize {
        (self.busy.len() + self.reserved as usize).saturating_sub(self.info.slots as usize)
    }
    /// Leases of `kind`'s system that wait on the card behind others: the leases beyond its slots
    /// ([`Self::prepared`]), or beyond its slots of that system (`slots_a`, `slots_b`; a held Top
    /// counts as B), whichever is more. Counts a lease of that system just issued.
    pub fn waiting(&self, kind: TaskKind) -> usize {
        let own = match kind {
            TaskKind::A => self.busy_a.len().saturating_sub(self.info.slots_a as usize),
            _ => (self.busy.len() - self.busy_a.len() + self.reserved as usize).saturating_sub(self.info.slots_b as usize),
        };
        self.prepared().max(own)
    }
    /// Exponentially weighted record of the miner's own times (weight 0.3 on the new sample).
    pub fn observe(&mut self, kind: TaskKind, ms: Ms) {
        let mix = |old: Ms| (old * 7 + ms * 3) / 10;
        match kind {
            TaskKind::A => self.times.a_ms = mix(self.times.a_ms),
            TaskKind::BInternal(_) => self.times.b_internal_ms = mix(self.times.b_internal_ms),
            TaskKind::BTop => self.times.b_top_ms = mix(self.times.b_top_ms),
        }
    }
}

/// A task pushed to a miner.
#[derive(Clone, Debug)]
pub struct Assignment {
    pub task: TaskId,
    pub miner: MinerId,
    pub node: NodeId,
    pub kind: TaskKind,
    /// The statement to prove (the pair's node digest, or the Internal statement with this copy's cell).
    pub statement: B32,
    /// An A or Top copy: its pair in `BNode::desigs`.
    pub desig: Option<u32>,
    /// The payout script written for this copy.
    pub payout: Script,
    pub depth: u8,
    pub class: u8,
    /// Leaves of a sub-bundle or children of a merge (4 at most).
    pub arity: u8,
    /// `auth_mode` of the node (§15.8), for the prover and the verifier.
    pub auth_mode: u8,
    pub critical: bool,
    pub speculative: bool,
    pub issued_ms: Ms,
    pub deadline_ms: Ms,
    /// This copy's index among its task's leases (`Task::leases`): with the task and the miner it
    /// names this one lease (the wire `task_id`), so a notice about an earlier copy of the task
    /// leased to the same miner never names this one.
    pub copy: u32,
}

/// The placement policy (prover-market design D-2, §0b): which idle miner gets a task.
pub trait Placement {
    fn choose(&self, task: &TaskView, idle: &[MinerView]) -> Option<MinerId>;
}

#[derive(Clone, Copy, Debug)]
pub struct TaskView {
    pub kind: TaskKind,
    pub critical: bool,
    pub depth: u8,
    pub class: u8,
    /// The relay of the miner proving the sibling half, when one is in flight or done.
    pub sibling_relay: Option<u32>,
}

#[derive(Clone, Copy, Debug)]
pub struct MinerView {
    pub id: MinerId,
    pub predicted_ms: Ms,
    pub rtt_ms: Ms,
    pub relay: u32,
    /// Had an exchange within `miner_fresh_ms`.
    pub fresh: bool,
    pub last_assigned_ms: Ms,
    pub missed: u32,
}

/// The default policy. A critical-path task goes to the fresh miner with the least predicted proof
/// time plus round-trip time (counted twice across relays); any other task to the miner idle longest.
#[derive(Clone, Copy, Debug, Default)]
pub struct LatencyAware;

impl Placement for LatencyAware {
    fn choose(&self, task: &TaskView, idle: &[MinerView]) -> Option<MinerId> {
        if task.critical {
            let score = |m: &MinerView| {
                let hops = if task.sibling_relay.is_some_and(|r| r != m.relay) { 2 } else { 1 };
                (!m.fresh, m.missed.min(2), m.predicted_ms + hops * m.rtt_ms, m.id)
            };
            idle.iter().min_by_key(|m| score(m)).map(|m| m.id)
        } else {
            idle.iter().min_by_key(|m| (m.missed.min(2), m.last_assigned_ms, m.id)).map(|m| m.id)
        }
    }
}

/// First idle miner, whatever the task: the baseline the latency-aware policy is compared with.
#[derive(Clone, Copy, Debug, Default)]
pub struct FirstIdle;

impl Placement for FirstIdle {
    fn choose(&self, _task: &TaskView, idle: &[MinerView]) -> Option<MinerId> {
        idle.iter().min_by_key(|m| (m.last_assigned_ms, m.id)).map(|m| m.id)
    }
}
