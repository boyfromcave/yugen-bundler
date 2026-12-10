//! Every constant of the bundler is configuration (TP-1 to TP-6: node policy, never consensus).

use crate::types::Ms;
use yugen_ref::params;

/// TP-4 and what it replaced, kept so the two can be compared on one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LivenessPolicy {
    /// TP-4 (decided 2026-11-23): a node is live while at least half its transfers are unapplied.
    HalfUnapplied,
    /// R3.1.4's first bullet (replaced): a node is dead once any transfer under it is applied.
    DeadOnAnyApplied,
}

/// The order ready tasks are handed to provers in, by push placement and by `getbundletemplate`
/// alike (`Bundler::priority`; decision record `docs/dispatch-order.md`). Fee class stays the first
/// key outside a cap tree in every order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DispatchOrder {
    /// Cap merges in flight first, longest remaining chain first (Hu 1961); then fee class; then
    /// sub-bundles before merges (leaf-first). The order as before the record, and the default
    /// until a fast-testnet A/B on the pull path decides (`docs/dispatch-order.md`).
    #[default]
    LeafFirst,
    /// Cap merges in flight first as in `LeafFirst`; then fee class; then the node nearest its root
    /// first (the deepest), a Top before an Internal (merge-first).
    MergeFirst,
    /// Every task of a tree a cap merge in flight is planned over (the cap merges and every node
    /// under them, the deadline cut's tree among them) first, longest remaining chain to the cap
    /// root first across all such trees (Hu 1961); the rest as in `LeafFirst`.
    CapTreeFirst,
    /// As `CapTreeFirst`, but the trees one after another: the tree whose root was planned first
    /// (the earliest deadline) first, longest remaining chain first inside it; the rest as in
    /// `LeafFirst` (deadline-aware). The record's recommendation, behind the option
    /// (`yugen-bundlerd --dispatch-order deadline`) until the fast-testnet A/B.
    DeadlineAware,
}

/// Predicted task times, used for leases and for the remaining-chain order until a miner has its own record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskTimes {
    pub a_ms: Ms,
    pub b_internal_ms: Ms,
    pub b_top_ms: Ms,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub branch_id: u32,
    pub network: u8,
    /// Yugen's activation height (regtest sets its own; default the reference's
    /// `params::ACTIVATION_HEIGHT`). No anchor below it is valid (§8.1).
    pub activation_height: u32,
    /// TP-1: this node is on the `NODE_BUNDLE` overlay (holds proof bodies and assembles). A plain node
    /// checks, announces and forwards without storing the proofs.
    pub node_bundle: bool,
    /// §16.1: a leaf transfer in the mempool may be bundled.
    pub absorb_leaf: bool,
    /// `ANCHOR_MARGIN`: blocks a transfer's window must still have for it to enter a new sub-bundle.
    pub anchor_margin: u32,
    /// Blocks a proven node's window must still have for it to be merged (it would take its parent with it).
    pub merge_margin: u32,
    /// `SUB_WAIT`: a class's last 1 to 3 transfers are issued after this.
    pub sub_wait_ms: Ms,
    pub cap_interval_ms: Ms,
    /// `CAP_GAIN` in permille (250 = 25 %).
    pub cap_gain_permille: u64,
    pub cap_max_wait_ms: Ms,
    /// The least time between two cap attempts, whatever the trigger (about one node proof).
    pub cap_min_gap_ms: Ms,
    /// When the previous root cannot be wrapped (depth), plan the cap over its non-cap descendants
    /// instead of starting a tree beside it (decision C-7). Off = TP-5 rule 3 to the letter.
    pub cap_recap: bool,
    /// Merge leftovers upward when nothing below them is in flight and no transfer is pending.
    pub idle_drain: bool,
    /// The relay rate limit of TP-6 ("once a block interval").
    pub block_interval_ms: Ms,
    /// Blocks the reorg cache keeps dead nodes, mined transfers and their wallet proofs (R3.1.4).
    pub reorg_cache_blocks: u32,
    /// Bytes of wallet proofs the reorg cache may hold; the oldest go first.
    pub reorg_cache_bytes: u64,
    pub liveness: LivenessPolicy,
    /// Lease = predicted time x this / 1000 (prover-market design D-2: 1.5).
    pub lease_permille: u64,
    pub predicted: TaskTimes,
    /// Decision C-23: a copy's lease doubles for each earlier copy of its task that timed out, at most
    /// this many times (6 = 64x). Bounds the copies of a task to about log2(true / lease) + 1.
    pub lease_growth_max: u8,
    /// Assumed hand-off after a verified output, for the remaining-chain order only.
    pub handoff_ms: Ms,
    /// D-5: speculative duplicates only for nodes at this depth or above (0 = sub-bundles)...
    pub spec_dup_min_depth: u8,
    /// ...and at most this many extra copies of a task (0 turns duplicates off).
    pub spec_dup_copies: u8,
    /// §0b: a miner with no exchange for longer than this gets no critical-path task.
    pub miner_fresh_ms: Ms,
    /// A miner silent for longer than this gets no task at all.
    pub miner_gone_ms: Ms,
    /// Prover liveness (docs/task-protocol.md §3.7): a miner that has not been heard from (any call
    /// that names it: `getbundletemplate`, `submitbundlework`, `getbundlenotices`,
    /// `getbundleinputs` for a task it was leased) for longer than this is treated as gone. Every
    /// lease it holds without a proof in hand is released at once and its task re-queued, without
    /// counting toward the task's lease doubling (C-23); it gets no task until it is heard from
    /// again. Leases still run out on their own clock whatever a miner sends. The long-poll hold is
    /// kept to a third of this. 0 turns the rule off.
    ///
    /// 60 s by default: the deployed prover client reads with a 60 s RPC timeout on one polling
    /// thread, so a stalled tunnel can keep a live prover silent that long. 20 s suits clients that
    /// put a short timeout on `getbundlenotices`. Relation to `miner_gone_ms` (push placement only):
    /// a push miner unseen for `miner_gone_ms` is offered no new task; its leases go at this
    /// deadline. `miner_gone_ms` <= this is intended (new work stops before old work is taken back).
    pub miner_silence_ms: Ms,
    /// Salt of the order inside a class, `H(salt || nf_1)`.
    pub order_salt: [u8; 32],
    /// Zatoshi per 1,000 weight units (`WEIGHT_RATE`).
    pub relay_rate: u64,
    /// Bytes of a bundle transaction outside its Yugen field (header, counts, lock time).
    pub tx_overhead_bytes: u64,
    /// When set, a root's two proofs are weighed at these lengths instead of the held bytes'
    /// (the simulator's mock proofs are short).
    pub assumed_root_proof_bytes: Option<(u64, u64)>,
    /// The most transfers a tree may hold (4,096 by shape).
    pub max_bundle_transfers: usize,
    /// T-1 (decision record 2026-12-08, bundling throughput): cut the remainder sub-bundles and plan
    /// the cap from the next block deadline and the predicted critical path, instead of the cadence
    /// and gain triggers; hold proven parentless nodes made since the last cut for that cap.
    pub deadline_cut: bool,
    /// T-1: time kept before the deadline for the root check and `submitbundle`.
    pub deliver_margin_ms: Ms,
    /// The most cap merges in flight at once for the trigger caps (was 1). The deadline cut makes one
    /// cap a deadline whatever this is.
    pub cap_flight_max: usize,
    /// The most transfers a sub-bundle takes (1 to `BUNDLE_LEAVES_MAX`; 4 by shape). A devnet sets 2
    /// to get two sub-bundles and a merge from four transfers (M2).
    pub sub_leaves_max: usize,
    /// R3.3 `-bundleage`: a class waiting this many blocks is ordered one class higher (0 = off).
    pub class_age_blocks: u32,
    /// Early A (decision C-22): issue a node's A task with its Internal tasks, its pair (A, Top)
    /// designated then; the Top goes out when the Internals verify. Off = C-18 (pair after them).
    pub early_a: bool,
    /// Early A: hold the designated Top miner's slot from designation until its Top is issued.
    /// Off: the miner keeps working, and its Top waits in a queue until the miner is idle.
    pub early_a_hold: bool,
    /// Early A: order a waiting A task as an Internal of its node; off, it only takes slots the
    /// ready tasks leave idle.
    pub early_a_first: bool,
    /// Decision C-24: when one prover holds both members of a pair, each member's lease also covers
    /// the other's predicted time, so either proving order fits. Off: only the A lease does (the
    /// behaviour before C-24, kept so the two can be compared on one run).
    pub pair_lease_both: bool,
    /// Decision C-27: a lease is sized from the larger of the miner's own average and `predicted` for
    /// the task's kind. Off: the miner's average alone (the lease as at 5fb9d32).
    pub lease_kind_floor: bool,
    /// Decision C-28: at most this many copies leased to a miner beyond its free slots (announced,
    /// not yet startable). `pull` announces up to this many ahead; push placement never exceeds it.
    pub prepared_max: u8,
    /// A root the node accepted keeps its records reserved this many blocks after it was last seen
    /// in the node's mempool ([`crate::Bundler::bundle_delivered`]); then they are free again.
    pub delivered_hold_blocks: u32,
    /// The order ready tasks go out in (`docs/dispatch-order.md`).
    pub dispatch_order: DispatchOrder,
    /// The slots (`slots`, `slots_a`, `slots_b`) of a pull miner that has declared none
    /// (`getbundletemplate` options, docs/task-protocol.md §3.1): one card proving one System A and
    /// two System B tasks at once. Each is leased at most that many tasks it can start, plus
    /// `prepared_max` announced ahead with leases that cover the wait (C-28); the rest stay in the
    /// bundler's queue, where any prover with a free slot takes them. `(255, 255, 255)` is the
    /// behaviour before: as many tasks as the miner asks for, each lease running while the task
    /// waits in the miner's own queue (docs/lease-sizing.md).
    pub undeclared_slots: (u8, u8, u8),
}

impl Config {
    /// No time-triggered caps: the tree closes by the idle drain alone. For one-shot bundles (a burst
    /// measured end to end) and for tests of exact shapes.
    pub fn one_shot() -> Config {
        Config { cap_interval_ms: Ms::MAX / 4, cap_gain_permille: u64::MAX / 4_000, cap_max_wait_ms: Ms::MAX / 4, ..Config::default() }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            branch_id: params::BRANCH_ID,
            network: 0,
            activation_height: params::ACTIVATION_HEIGHT,
            node_bundle: true,
            absorb_leaf: true,
            anchor_margin: 24,
            merge_margin: 4,
            sub_wait_ms: 10_000,
            cap_interval_ms: 15_000,
            cap_gain_permille: 250,
            cap_max_wait_ms: 45_000,
            cap_min_gap_ms: 3_000,
            cap_recap: true,
            idle_drain: true,
            block_interval_ms: 75_000,
            reorg_cache_blocks: params::REORG_DEPTH_MAX,
            reorg_cache_bytes: 8 << 30,
            liveness: LivenessPolicy::HalfUnapplied,
            lease_permille: 1500,
            // Default predictions, to be replaced by a deployment's own measured times (`--predict-*`).
            predicted: TaskTimes { a_ms: 850, b_internal_ms: 2400, b_top_ms: 2400 },
            lease_growth_max: 6,
            handoff_ms: 500,
            spec_dup_min_depth: 3,
            spec_dup_copies: 1,
            miner_fresh_ms: 5_000,
            miner_gone_ms: 30_000,
            miner_silence_ms: 60_000,
            order_salt: [0u8; 32],
            relay_rate: params::WEIGHT_RATE,
            tx_overhead_bytes: 200,
            assumed_root_proof_bytes: None,
            max_bundle_transfers: 4096,
            deadline_cut: false,
            deliver_margin_ms: 10_000,
            cap_flight_max: 1,
            sub_leaves_max: params::BUNDLE_LEAVES_MAX,
            class_age_blocks: 0,
            early_a: true,
            early_a_hold: true,
            early_a_first: false,
            pair_lease_both: true,
            lease_kind_floor: true,
            prepared_max: 2,
            delivered_hold_blocks: 3,
            dispatch_order: DispatchOrder::LeafFirst,
            undeclared_slots: (3, 1, 2),
        }
    }
}

impl Config {
    /// The effective liveness, lease and dispatch settings, one line for the daemon to print at
    /// start-up (the names are the `yugen-bundlerd` options').
    pub fn startup_line(&self) -> String {
        let order = match self.dispatch_order {
            DispatchOrder::LeafFirst => "leaf",
            DispatchOrder::MergeFirst => "merge",
            DispatchOrder::CapTreeFirst => "captree",
            DispatchOrder::DeadlineAware => "deadline",
        };
        format!(
            "config predict_a_ms={} predict_b_internal_ms={} predict_b_top_ms={} dispatch_order={order} miner_silence_ms={} miner_gone_ms={} lease_permille={} deadline_cut={}",
            self.predicted.a_ms, self.predicted.b_internal_ms, self.predicted.b_top_ms, self.miner_silence_ms, self.miner_gone_ms, self.lease_permille, self.deadline_cut
        )
    }
}
