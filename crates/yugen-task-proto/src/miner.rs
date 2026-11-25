//! Miner side (TP-3): `getbundletemplate`, `submitbundlework`, `getbundleinputs`, the `bundlejobs`
//! notice. Docs: contract.md §3.

use crate::hex::{Bytes, Hash32};
use serde::{Deserialize, Serialize};

/// The unit of work (prover-market design §0a): one System A proof of a node (`a_job`), or one
/// System B 2-to-1 proof. A node of 3 or 4 inputs is two `b_internal` tasks and one `b_top`; a
/// node of 1 or 2 inputs is one `b_internal` and one `b_top` (spec 0.5.1 §15.2 slot table,
/// `k_L = min(k, 2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    AJob,
    BInternal,
    BTop,
}

/// The six cells of a node statement (spec §15.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cells {
    pub depth: u8,
    pub auth_mode: u8,
    pub count: u16,
    pub content: Hash32,
    pub attr: Hash32,
    pub proofs: u32,
}

/// A child of the node: a leaf's public-input digest `lpi`, or a proven child's digest and cells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Child {
    /// `public` (contract revision 4): the leaf's 345-byte public input (spec
    /// `leaf_pi_bytes`), hex; the miner checks `H_leaf-pi(public) == lpi`. Optional on the wire.
    Leaf {
        lpi: Hash32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public: Option<Bytes>,
    },
    Node { digest: Hash32, cells: Cells },
}

/// The statement the node will hold the task's proof to. The miner recomputes it before proving.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// The digest the proof is held to. `a_job`, `b_top`: the node digest `D` (spec §15.3) for this
    /// task's pair's record list. `b_internal`: System B's Internal statement `E` with this proof's
    /// record cell (spec 0.5.1 BC-6 (a); contract.md §3.2).
    pub digest: Hash32,
    /// The node's six cells. For `b_internal`, `attr` is 32 zero bytes: the A and Top provers are
    /// not designated yet, so the node's record list is not known.
    pub cells: Cells,
    pub children: Vec<Child>,
    /// `b_internal` only: 0 joins children 1-2, 1 joins children 3-4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub half: Option<u8>,
}

/// The record slot of a proof in its node's record list (spec 0.5.1 §15.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    I1,
    I2,
    T,
}

/// The payout record of this one proof (spec 0.5.1 SPEC-207, SPEC-208: a record per proof).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payout {
    /// Empty (unclaimed), P2SH, P2PKH or `TX_PQPKH` template (spec §15.2).
    pub script: Bytes,
    /// The slot this proof's record takes.
    pub slot: Slot,
    /// This proof's record cell: `H_host-rec(Hvar_host-script(script) || LE16(0))`, or 32 zero
    /// bytes when unclaimed (spec 0.5.1 §15.3). A `b_internal` statement commits to it.
    pub rec: Hash32,
    /// `a_job`, `b_top`: the node's four record cells `c_A, c_I1, c_I2, c_T` (zero for an absent
    /// slot); `statement.cells.attr = H_node-recs(c_A || c_I1 || c_I2 || c_T)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<[Hash32; 4]>,
    /// `a_job`, `b_top`: the partner task of this pair (L2). A reissue of either voids both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner: Option<String>,
    /// `b_internal`: the four cells as known at issue (its own always; all four once the pair is
    /// designated). `records` stays absent on a `b_internal` (its statement does not open `attr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<[Hash32; 4]>,
    /// `b_internal`: the slots whose cells in `known` are not known yet (zero there); a `records`
    /// notice carries them when the pair is designated (contract §3.7 gap 2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<Slot>,
    /// The node's estimate of this proof's pay if the tree is mined as built (zatoshi).
    pub est_pay: u64,
}

/// One input blob, fetched over HTTPS and checked against `sha256` before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputRef {
    /// e.g. `leaf3.a`, `child2.b`, `internal0.b`.
    pub name: String,
    pub url: String,
    pub sha256: Hash32,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Unix milliseconds. After it the node may reassign the task (D-4).
    pub deadline_ms: u64,
    /// The lease length granted (sized per node proof, §0a).
    pub lease_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleTask {
    pub task_id: String,
    /// The tree node this task proves toward: `statement.digest` (for `b_internal`, `E`).
    pub node: Hash32,
    pub kind: TaskKind,
    /// Tree level: 0 for a sub-bundle, 1 to 5 for merges.
    pub level: u8,
    /// Fee class 0 to 3 of the transfers below this node.
    pub class: u8,
    /// On the critical path to a pending cap (TP-3, §0b placement).
    pub critical: bool,
    /// `auth_mode` of the node (§15.8), as in `statement.cells` (C-28 names it in the announcement).
    #[serde(default)]
    pub auth_mode: u8,
    pub statement: Statement,
    pub inputs: Vec<InputRef>,
    pub lease: Lease,
    pub payout: Payout,
    /// `w_q`, the weight of this proof (spec 0.5.1 §13.3.1: `WORK_A`, `WORK_BI_*`, `WORK_BT_*`).
    pub work: u64,
}

/// `getbundletemplate` arguments. Positional form: `[payout, kinds, max_level, options]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateRequest {
    /// The payout script (hex) the node writes into each task's record.
    pub payout: Bytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<TaskKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longpollid: Option<String>,
    /// Most tasks to lease in this reply (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tasks: Option<u32>,
    /// Registration (contract §3.6, decision C-25), applied on every call so a miner can change it:
    /// which proof systems it proves (default both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_a: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_b: Option<bool>,
    /// Tasks proving at once; of those at most `slots_a` System A and `slots_b` System B. Absent:
    /// 255 (no limit). Beyond `slots` the node announces at most 2 prepared tasks (C-28).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots_a: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots_b: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleTemplate {
    /// Pass back to block until the set of ready tasks changes (BIP 22 style).
    pub longpollid: String,
    /// Tasks leased to this payout; empty when none is ready.
    pub tasks: Vec<BundleTask>,
    /// Ready tasks left unleased after this reply.
    pub ready: u32,
}

/// The relay's measurement of the miner's link (prover-market design §0b). The relay fills it,
/// never the miner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Latency {
    pub relay_id: String,
    pub miner_id: String,
    /// Round-trip time of the last exchange (ms).
    pub rtt_ms: u32,
    /// Time to receive this proof from the miner (ms).
    pub transfer_ms: u32,
    /// Lease start to proof received at the relay (ms).
    pub turnaround_ms: u32,
}

/// One proof (decision O-6: one proof at a time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitWork {
    pub task_id: String,
    /// Inline proof bytes. Exactly one of `proof` and `proof_url` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_url: Option<String>,
    /// SHA-256 of the proof bytes; required with `proof_url`, checked when given with `proof`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_sha256: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<Latency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkRefusal {
    /// The proof fails to verify, is oversize, or its SHA-256 differs.
    Invalid,
    /// No such task at this node.
    Unknown,
    /// The lease ran out and the task is leased to another miner.
    Late,
    /// The node it proves toward is dead (TP-4).
    Dead,
    /// A proof for this task was already accepted.
    Duplicate,
    /// The task was withdrawn without its node dying (superseded or cancelled).
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Accepted,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitWorkReply {
    pub task_id: String,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<WorkRefusal>,
    /// Tasks that became ready because this proof verified (D-3 dataflow).
    #[serde(default)]
    pub unlocked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputBlob {
    pub name: String,
    pub sha256: Hash32,
    pub data: Bytes,
}

/// `getbundleinputs` reply: the blobs a task's `inputs` name, inline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInputs {
    pub task_id: String,
    pub inputs: Vec<InputBlob>,
}

/// The `bundlejobs` notice (ZMQ topic): raised when ready tasks appear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleJobsNotice {
    pub seq: u64,
    pub longpollid: String,
    pub ready: u32,
    pub critical: u32,
}

/// Kind of a [`BundleNotice`] (contract §3.7, decision C-28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoticeKind {
    /// The node withdrew the lease; a proof for it is refused `Expired`. Stop.
    Withdrawn,
    /// The lease ran out; the task may go to another miner. A proof that verifies first still counts.
    Expired,
    /// The four record cells of the task's node, now that its pair is designated.
    Records,
}

/// One notice about a lease the miner holds (`getbundlenotices`, ZMQ topic `bundlecancel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleNotice {
    /// Increasing per miner; pass the last one seen as `after`.
    pub seq: u64,
    pub task_id: String,
    pub notice: NoticeKind,
    /// `records` only: `c_A, c_I1, c_I2, c_T`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<[Hash32; 4]>,
}

/// `getbundlenotices` reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleNotices {
    pub notices: Vec<BundleNotice>,
}
