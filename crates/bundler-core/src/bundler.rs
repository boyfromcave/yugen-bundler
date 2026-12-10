//! The bundler: mempool, assembler, task DAG, liveness, close and ship, behind one sans-IO type.
//! Every call takes the caller's clock; nothing here sleeps, spawns or reads a socket.

use crate::chain::{BlockInfo, ChainState};
use crate::config::{Config, DispatchOrder, LivenessPolicy, TaskTimes};
use crate::mempool::{Admit, Announcement, EntryState, Mempool, Submission, SubmitResult};
use crate::node::*;
use crate::statement::{self, BundleLeaf, Cells, Half, Records};
use crate::types::*;
use crate::verify::{DepositCheck, ProofVerifier};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::Arc;
use yugen_ref::params;

/// What the caller acts on (P2P, ZMQ, stratum). Drained with [`Bundler::drain_events`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Ready tasks appeared (`bundlejobs`, the long-poll).
    JobsReady { seq: u64 },
    /// A copy of a task is no longer wanted (`bundle.cancel`).
    CancelTask { task: TaskId, miner: MinerId },
    CandidateChanged { root: Option<B32>, fees: u64 },
    /// TP-1: relay the announcement to every peer.
    Announce { nf1: Nf },
    /// TP-1: relay the body to `NODE_BUNDLE` peers (a bundling node), or forward it to two or more
    /// of them without storing the proofs (a plain node).
    RelayBody { nf1: Nf, forward_only: bool },
    /// The body of an announced transfer is wanted (`getptx`).
    FetchBody { nf1: Nf },
    Ban { source: Source },
    TransferMined { nf1: Nf, height: u32 },
    TransferDropped { nf1: Nf, reason: DropReason },
}

/// What a miner is told about a lease it holds (contract §3.7, decision C-28).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// The node withdrew the copy (a void, a reissue, a cancelled node): stop, its proof is refused.
    Withdrawn,
    /// The lease ran out at its deadline. The task may go to another miner; a proof that verifies
    /// first still counts (D-4, C-13), so the miner may finish it.
    Expired,
    /// The four record cells `c_A, c_I1, c_I2, c_T` of the copy's node, completed when its pair is
    /// designated (an Internal copy is announced with its own cell only).
    Records([B32; 4]),
}

/// A notice to the named miner of one lease (`bundlecancel`, `bundlerecords`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub task: TaskId,
    pub miner: MinerId,
    pub kind: NoticeKind,
    /// The copy the notice is about (its index in `Task::leases`, [`Assignment::copy`]).
    pub copy: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkRefusal {
    Invalid,
    Unknown,
    /// The node the task proves toward is dead (TP-4).
    Dead,
    Duplicate,
    /// Withdrawn without its node dying.
    Expired,
}

/// A proof admitted by [`Bundler::admit_proof`] and waiting for its verdict (C-29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingProof {
    pub tid: TaskId,
    pub mid: MinerId,
    pub kind: TaskKind,
    /// The statement the miner's lease held the proof to at admission.
    pub statement: B32,
    /// `auth_mode` of the task's node (§15.8): the verifier proves under that mode's programs.
    pub auth_mode: u8,
    /// Depth of the task's node (0: a sub-bundle over transfers). System B's programs differ by it
    /// (b2verify kinds `t0`/`i0` at depth 0, `t`/`i` above).
    pub depth: u8,
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkResult {
    Accepted { unlocked: Vec<TaskId>, node_proven: bool },
    Refused(WorkRefusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapTrigger {
    Cadence,
    Gain,
    Latency,
    Full,
    /// T-1: the cut for the next block deadline (`Config::deadline_cut`).
    Deadline,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub subs_built: u64,
    pub merges_regular: u64,
    pub merges_cap: u64,
    pub merges_drain: u64,
    pub cap_merges_reused: u64,
    pub caps_superseded: u64,
    pub caps_planned: u64,
    pub cap_triggers: [u64; 5],
    pub nodes_proven: u64,
    pub nodes_killed_proven: u64,
    pub nodes_killed_unproven: u64,
    pub nodes_revived: u64,
    /// Nodes (and their tasks) that were in a mined bundle.
    pub nodes_mined: u64,
    pub tasks_mined: u64,
    pub tasks_created: u64,
    /// Copies issued: first issues, reassignments and speculative duplicates together.
    pub copies_issued: u64,
    pub speculative_issued: u64,
    pub reassigned: u64,
    pub leases_expired: u64,
    /// Prover liveness: miners declared gone for silence while holding leases (a silent idle miner
    /// is marked gone too but not counted here), and the leases released with them (not counted in
    /// `leases_expired`, and not toward any task's lease doubling).
    pub miners_gone: u64,
    pub leases_released_silent: u64,
    /// Tasks put back in the ready set, each a wake of the long-poll (`requeue`).
    pub requeue_wakes: u64,
    /// Copies announced to a miner with no free slot (C-28 prepared jobs).
    pub prepared_issued: u64,
    pub late_accepted: u64,
    pub invalid_proofs: u64,
    pub copies_cancelled: u64,
    pub tasks_done: u64,
    /// Done tasks whose prover no record of the proven node names. Zero under 0.5.1 (every proof
    /// has its own record); kept as a check.
    pub tasks_done_unpaid_on_chain: u64,
    /// (A, Top) pairs issued (L2), speculative ones included.
    pub pairs_issued: u64,
    pub pairs_speculative: u64,
    /// Pairs voided because one member was reissued (lease expiry, an invalid proof, a miner gone).
    pub reissue_voids: u64,
    /// Pairs voided because another pair of the node proved it first (speculative losers).
    pub pairs_lost: u64,
    /// Verified A or Top proofs thrown away with a voided pair, and their weight units (§13.3.1).
    pub void_proofs: u64,
    pub void_work: u64,
    /// In-flight A or Top copies cancelled with a voided pair.
    pub void_copies: u64,
    /// Miner time given up to voided pairs: proving time of discarded proofs and the elapsed time
    /// of cancelled copies (reissue voids only).
    pub void_ms: u64,
    /// Early A (C-22): pairs designated when the Internals were issued, and those voided because an
    /// Internal's cell changed (a reissue, or another copy of it verified first). Included in
    /// `pairs_issued` and `reissue_voids`.
    pub early_a_pairs: u64,
    pub early_a_voids: u64,
    /// Early pairs voided because the designated Top miner was gone when the Internals verified.
    pub early_top_gone: u64,
    /// Done tasks of nodes that died by overlap: proving that had to be given up.
    pub tasks_lost_to_overlap: u64,
    /// Transfers returned to pending from a dead proven sub-bundle: they are proved again.
    pub transfers_rebundled: u64,
    pub relays: u64,
    /// The longest a proven sub-bundle waited for its cap to be issued.
    pub max_uncapped_wait_ms: Ms,
}

/// The bundle a block template carries (TP-5 rule 1).
#[derive(Clone, Debug)]
pub struct Candidate {
    pub node: NodeId,
    /// `bstmt`.
    pub root: B32,
    pub depth: u8,
    pub transfers: u32,
    /// Transfers that would apply now, and their fees.
    pub live_transfers: u32,
    pub fees: u64,
    /// The Yugen field of the bundle transaction (§15.1).
    pub field: Vec<u8>,
    pub proof_a: Vec<u8>,
    pub proof_b: Vec<u8>,
    /// §13.3.12, with the fee budget not binding.
    pub record_run: Vec<(Script, u64)>,
    /// Transaction bytes (field plus `tx_overhead_bytes`) and W5's coinbase term.
    pub bundle_bytes: u64,
    pub run_bytes: u64,
    pub proof_bytes: (u64, u64),
    /// Bytes of transfers that would be skipped (TP-4's dead weight).
    pub dead_weight_bytes: u64,
    /// The last height at which the bundle can be mined (its oldest anchor's window, §8.1).
    pub last_height: u32,
    /// Every transfer under the root, in list order: `(nf, cm, live)`.
    pub leaves: Vec<([Nf; 2], [B48; 2], bool)>,
}

impl Candidate {
    pub fn weight(&self) -> u64 {
        self.bundle_bytes + self.run_bytes + self.proof_bytes.0 + self.proof_bytes.1
    }
}

pub struct Bundler<V> {
    pub cfg: Config,
    pub v: V,
    placement: Box<dyn Placement + Send>,
    pub chain: ChainState,
    pub mempool: Mempool,
    pub nodes: BTreeMap<NodeId, BNode>,
    pub tasks: BTreeMap<TaskId, Task>,
    pub miners: BTreeMap<MinerId, Miner>,
    /// Lazy indexes: members are re-checked when read.
    uncovered: BTreeSet<Nf>,
    tops: BTreeSet<NodeId>,
    flight: BTreeSet<NodeId>,
    /// Proven nodes that are not dead (exact, not lazy).
    proven: BTreeSet<NodeId>,
    ready: BTreeSet<TaskId>,
    leased: BTreeSet<TaskId>,
    cap_memo: BTreeMap<Vec<NodeId>, NodeId>,
    candidate: Option<NodeId>,
    candidate_leaves: BTreeSet<Nf>,
    /// Roots the node accepted into its mempool and has not mined yet ([`Bundler::bundle_delivered`]),
    /// with the height they were last known to be there.
    delivered: BTreeMap<NodeId, u32>,
    /// The records of those roots (`nf_1` to root): no other tree may hold them until the root is
    /// mined, dies, is lost by the node or is not seen there for `delivered_hold_blocks`.
    reserved: BTreeMap<Nf, NodeId>,
    /// The records of trees the node refused for a nullifier in its mempool: kept out of every new
    /// tree until the next block (the conflict is not known record by record).
    refused_hold: BTreeSet<Nf>,
    last_cap_ms: Ms,
    last_cap_try_ms: Ms,
    /// T-1: when the last block was connected live (0: none yet, no deadline known).
    last_block_ms: Ms,
    /// T-1: when the last deadline cut was made, and the deadline it was made for.
    last_cut_ms: Ms,
    cut_for_ms: Ms,
    /// T-1: the parentless nodes the last cut left out of its cap (alone, near expiry, or over a
    /// limit): they go out as they are.
    cut_left: BTreeSet<NodeId>,
    /// The last cap `plan_cap` planned: (root, merge levels, children, transfers, children still
    /// being proved), for the cut and cap timing lines.
    last_plan: Option<(NodeId, u8, usize, usize, usize)>,
    /// Stage timing lines for the owner to print (`drain_log`).
    pub timing: crate::timing::TimingLog,
    relayed: Option<(B32, u64, Ms)>,
    /// Transfers admitted after their System B wallet proof's check started and before its
    /// verdict (deferred System B, docs/arrival-path.md §4). Invariant: no bundle holding one of
    /// these is ever offered for delivery ([`Self::candidate_of`], [`Self::relay_decision`]).
    /// Keyed by `nf_1`, holding the System B proof digest (`proof_hash[1]`) the verdict must name.
    pub b_pending: BTreeMap<Nf, B32>,
    events: Vec<Event>,
    /// Notices to miners about their leases (C-28), drained by the owner.
    notices: Vec<Notice>,
    /// Pair members issued to push miners by a pull (`pull` designates the partner too); handed out
    /// by the next `poll`.
    outbox: Vec<Assignment>,
    /// Nodes whose A task may go out early (C-22) once an idle A prover exists.
    early_wait: BTreeSet<NodeId>,
    /// Early Tops for pull miners: a pull miner takes no outbox, so its Top waits here for its next pull.
    pull_box: Vec<Assignment>,
    /// Nodes whose early Top waits for its designated miner to be idle (`early_a_hold` off).
    top_queue: BTreeSet<NodeId>,
    /// Every payout script seen (miners and copies): a bound on the distinct scripts of a tree.
    known_payees: BTreeSet<Script>,
    pub stats: Stats,
    /// The pool as the node reports it (`yugen_getinfo`): `(pool_balance_zat, pool_cap_next_zat)`.
    /// `None` (an older node) selects every deposit, as before.
    pub pool: Option<(i64, i64)>,
    next_id: u64,
    jobs_seq: u64,
    /// Prover liveness: the earliest a miner still counted live can pass its silence deadline.
    silence_due: Ms,
    /// Card slots of leases released for silence, kept until the lease's original end.
    silent_slots: BTreeMap<(MinerId, TaskId), Ms>,
}

/// How long past its deadline a lease whose proof arrived waits for the verdict before it runs out
/// after all (the b2verify call's own timeout, `--b2timeout-s` 600).
pub const RECEIVED_BACKSTOP_MS: Ms = 600_000;

/// The root proofs' lengths used before a root exists (§16.2's figures, design-transfer-pipeline §4.1).
const ROOT_PROOF_EST: (u64, u64) = (875_309, 713_602);

impl<V: ProofVerifier + DepositCheck> Bundler<V> {
    pub fn new(cfg: Config, v: V) -> Self {
        let chain = ChainState { activation: cfg.activation_height, ..ChainState::default() };
        Bundler {
            cfg,
            v,
            placement: Box::new(LatencyAware),
            chain,
            mempool: Mempool::default(),
            nodes: BTreeMap::new(),
            tasks: BTreeMap::new(),
            miners: BTreeMap::new(),
            uncovered: BTreeSet::new(),
            tops: BTreeSet::new(),
            flight: BTreeSet::new(),
            proven: BTreeSet::new(),
            ready: BTreeSet::new(),
            leased: BTreeSet::new(),
            cap_memo: BTreeMap::new(),
            candidate: None,
            candidate_leaves: BTreeSet::new(),
            delivered: BTreeMap::new(),
            reserved: BTreeMap::new(),
            refused_hold: BTreeSet::new(),
            last_cap_ms: 0,
            last_cap_try_ms: 0,
            last_block_ms: 0,
            last_cut_ms: 0,
            cut_for_ms: 0,
            cut_left: BTreeSet::new(),
            last_plan: None,
            timing: Default::default(),
            relayed: None,
            b_pending: Default::default(),
            events: Vec::new(),
            notices: Vec::new(),
            outbox: Vec::new(),
            early_wait: BTreeSet::new(),
            pull_box: Vec::new(),
            top_queue: BTreeSet::new(),
            known_payees: BTreeSet::new(),
            stats: Stats::default(),
            next_id: 1,
            jobs_seq: 0,
            pool: None,
            silence_due: 0,
            silent_slots: BTreeMap::new(),
        }
    }

    pub fn set_placement(&mut self, p: Box<dyn Placement + Send>) {
        self.placement = p;
    }

    pub fn drain_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// The long-poll sequence: it moves whenever a task becomes ready.
    /// Notices to miners (withdrawal, expiry, completed record cells), oldest first (C-28).
    /// The stage timing lines queued since the last call (see [`crate::timing`]).
    pub fn drain_log(&mut self) -> Vec<String> {
        self.timing.drain()
    }

    pub fn drain_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    pub fn jobs_seq(&self) -> u64 {
        self.jobs_seq
    }

    pub fn ready_tasks(&self) -> usize {
        self.ready.len()
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    // ------------------------------------------------------------------ chain

    /// Records a block's anchor data without touching the mempool or the forest (start-up).
    pub fn seed_block(&mut self, b: &BlockInfo) {
        self.chain.record(b);
    }

    /// A connected block (TP-4, R3.1.4).
    pub fn block_connected(&mut self, now: Ms, b: &BlockInfo) {
        let old_mode = self.chain.mode;
        let first = self.chain.blocks.is_empty();
        self.chain.record(b);
        if !first && old_mode != b.auth_mode {
            // §15.8: every node and every wallet proof of the old mode is void.
            let ids: Vec<NodeId> = self.nodes.keys().copied().collect();
            for id in ids {
                self.kill(id, DeadReason::Mode);
            }
            let nfs: Vec<Nf> = self.mempool.entries.keys().copied().collect();
            for nf1 in nfs {
                self.mempool.remove(&nf1, DropReason::ModeChange, b.height);
                self.events.push(Event::TransferDropped { nf1, reason: DropReason::ModeChange });
            }
        }
        self.last_block_ms = now;
        self.timing.block(b.height);
        let cfg = self.cfg.clone();
        let (mined, dropped) = self.mempool.connect(&cfg, &self.chain, &b.applied, &b.spent_other);
        for nf1 in mined {
            self.events.push(Event::TransferMined { nf1, height: b.height });
        }
        for (nf1, reason) in dropped {
            self.events.push(Event::TransferDropped { nf1, reason });
        }
        // A bundle of the block that is a node of ours: the whole subtree was mined.
        for root in &b.bundles {
            let hit = self.proven.iter().copied().find(|id| self.nodes[id].bound.as_ref().is_some_and(|x| &x.digest == root));
            if let Some(id) = hit {
                let mut stack = vec![id];
                while let Some(x) = stack.pop() {
                    if let Some(n) = self.nodes.get(&x) {
                        stack.extend(n.kids.iter().copied());
                        if n.state == NodeState::Proven {
                            self.stats.nodes_mined += 1;
                            self.stats.tasks_mined += n.tasks.len() as u64;
                            self.kill(x, DeadReason::Mined);
                        }
                    }
                }
            }
        }
        self.refresh_liveness();
        // Delivered roots: one of whose records another transaction applied is void (the node drops
        // it), and one not seen in the node's mempool for `delivered_hold_blocks` frees its records.
        self.refused_hold.clear();
        let due: Vec<(NodeId, bool)> = self.delivered.iter().filter_map(|(id, h)| {
            let n = self.nodes.get(id)?;
            let applied = n.live < n.leaves.len() as u32;
            (applied || b.height >= h + self.cfg.delivered_hold_blocks).then_some((*id, applied))
        }).collect();
        if !due.is_empty() {
            for (id, applied) in due {
                if applied {
                    self.kill(id, DeadReason::Applied);
                } else {
                    self.release_reserved(id);
                }
            }
            self.refresh_liveness();
        }
        // The reorg cache: dead proven nodes leave after `reorg_cache_blocks`.
        let keep = b.height.saturating_sub(self.cfg.reorg_cache_blocks);
        let gone: Vec<NodeId> = self.nodes.values().filter(|n| matches!(n.state, NodeState::Dead(_)) && n.dead_height < keep).map(|n| n.id).collect();
        for id in gone {
            self.purge(id);
        }
        self.recompute_candidate(now);
    }

    /// A disconnected block (§8.4, R3.1.4): its transfers return, nodes on lost anchors die, and
    /// cached nodes that are live again are revived without re-proving.
    pub fn block_disconnected(&mut self, now: Ms, height: u32) {
        let (returned, lost) = self.mempool.disconnect(height);
        self.chain.blocks.split_off(&height);
        self.chain.tip = height.saturating_sub(1);
        for nf1 in lost {
            self.events.push(Event::TransferDropped { nf1, reason: DropReason::AnchorLost });
        }
        let hit: Vec<NodeId> = self.nodes.values().filter(|n| !matches!(n.state, NodeState::Dead(_)) && n.max_anchor >= height).map(|n| n.id).collect();
        for id in hit {
            self.kill(id, DeadReason::AnchorLost);
        }
        for nf1 in &returned {
            if self.mempool.restore_proofs(nf1) {
                self.mempool.entries.get_mut(nf1).unwrap().state = EntryState::Pending;
                self.uncovered.insert(*nf1);
            } else {
                self.events.push(Event::FetchBody { nf1: *nf1 });
            }
        }
        self.refresh_counts();
        // Revive, largest first, every cached node that is live again and whose transfers no other node holds.
        let mut cached: Vec<(Reverse<u8>, NodeId)> = self.nodes.values().filter(|n| matches!(n.state, NodeState::Dead(DeadReason::Applied | DeadReason::Mined)) && n.proof_a.is_some() && n.proof_b.is_some()).map(|n| (Reverse(n.depth), n.id)).collect();
        cached.sort();
        for (_, id) in cached {
            if self.revivable(id, height) {
                self.revive(id, None);
                self.tops.insert(id);
                self.stats.nodes_revived += 1;
            }
        }
        self.refresh_liveness();
        self.recompute_candidate(now);
    }

    fn revivable(&self, id: NodeId, height: u32) -> bool {
        let n = &self.nodes[&id];
        matches!(n.state, NodeState::Dead(DeadReason::Applied | DeadReason::Mined))
            && n.mode == self.chain.mode
            && n.max_anchor < height
            && self.chain.blocks_left(n.min_anchor) > 0
            && self.alive_by_policy(n.live, n.leaves.len() as u32)
            && !self.holds_reserved(n)
            && n.leaves.iter().all(|l| match self.mempool.entries.get(&l.nf1) {
                Some(e) => !matches!(e.state, EntryState::Covered(_)),
                None => true,
            })
    }

    fn revive(&mut self, id: NodeId, parent: Option<NodeId>) {
        let (kids, leaves): (Vec<NodeId>, Vec<Nf>) = {
            let n = self.nodes.get_mut(&id).unwrap();
            n.state = NodeState::Proven;
            n.parent = parent;
            self.proven.insert(id);
            (n.kids.clone(), n.leaves.iter().map(|l| l.nf1).collect())
        };
        for nf1 in leaves {
            if let Some(e) = self.mempool.entries.get_mut(&nf1) {
                if !matches!(e.state, EntryState::Covered(_)) {
                    e.state = EntryState::Covered(id);
                    self.uncovered.remove(&nf1);
                }
            }
        }
        for k in kids {
            if self.nodes.get(&k).is_some_and(|c| matches!(c.state, NodeState::Dead(DeadReason::Applied | DeadReason::Mined))) {
                self.revive(k, Some(id));
            }
        }
    }

    fn alive_by_policy(&self, live: u32, total: u32) -> bool {
        match self.cfg.liveness {
            LivenessPolicy::HalfUnapplied => live * 2 >= total && live > 0,
            LivenessPolicy::DeadOnAnyApplied => live == total,
        }
    }

    fn refresh_counts(&mut self) {
        let mp = &self.mempool;
        for n in self.nodes.values_mut() {
            let (mut live, mut fees) = (0, 0);
            for l in &n.leaves {
                if mp.is_live(&l.nf1) {
                    live += 1;
                    fees += l.fee;
                }
            }
            n.live = live;
            n.live_fees = fees;
        }
    }

    /// TP-4: recounts every node's unapplied transfers and kills what the policy, the anchor
    /// window or the mode says is dead.
    fn refresh_liveness(&mut self) {
        let ids: Vec<NodeId> = self.proven.iter().chain(self.flight.iter()).copied().collect();
        for id in &ids {
            if self.nodes.contains_key(id) {
                self.refresh_node(*id);
            }
        }
        let mut dead = Vec::new();
        for n in ids.iter().filter_map(|id| self.nodes.get(id)) {
            if matches!(n.state, NodeState::Dead(_)) {
                continue;
            }
            if self.chain.blocks_left(n.min_anchor) == 0 {
                dead.push((n.id, DeadReason::Anchor));
            } else if !self.alive_by_policy(n.live, n.leaves.len() as u32) {
                dead.push((n.id, DeadReason::Applied));
            }
        }
        for (id, why) in dead {
            self.kill(id, why);
        }
    }

    /// Marks a node dead: cancels its tasks, returns its transfers and children to the forest, and
    /// takes an unproven parent with it. A proven dead node stays in the reorg cache.
    fn kill(&mut self, id: NodeId, why: DeadReason) {
        let Some(n) = self.nodes.get_mut(&id) else { return };
        if matches!(n.state, NodeState::Dead(_)) {
            return;
        }
        let was_proven = n.state == NodeState::Proven;
        let held: Vec<MinerId> = n.desigs.iter().filter(|d| !d.void).filter_map(|d| d.early.as_ref()).filter(|e| !e.top_issued).map(|e| e.top_miner).collect();
        for x in n.desigs.iter_mut() {
            if x.early.as_ref().is_some_and(|e| !e.top_issued) {
                x.early.as_mut().unwrap().top_issued = true; // no longer held
            }
        }
        if n.merge_kind == Some(MergeKind::Cap) && n.in_flight() && why != DeadReason::Mined {
            // T-1: its children are top-level again; the next pass may cut for this deadline again.
            self.cut_for_ms = 0;
        }
        n.state = NodeState::Dead(why);
        if self.delivered.remove(&id).is_some() {
            self.reserved.retain(|_, r| *r != id);
        }
        for m in held.into_iter().filter(|_| self.cfg.early_a_hold) {
            if let Some(m) = self.miners.get_mut(&m) {
                m.reserved = m.reserved.saturating_sub(1);
            }
        }
        let n = self.nodes.get_mut(&id).unwrap();
        n.dead_height = self.chain.tip;
        let (kids, parent, tasks, leaves): (Vec<NodeId>, Option<NodeId>, Vec<TaskId>, Vec<Nf>) = (n.kids.clone(), n.parent, n.tasks.clone(), n.leaves.iter().map(|l| l.nf1).collect());
        self.tops.remove(&id);
        self.flight.remove(&id);
        self.proven.remove(&id);
        let mut done = 0;
        for t in tasks {
            if self.tasks.get(&t).is_some_and(|t| t.state == TaskState::Done) {
                done += 1;
            }
            self.cancel_task(t);
        }
        if why == DeadReason::Mined {
        } else if was_proven {
            self.stats.nodes_killed_proven += 1;
            if why == DeadReason::Applied {
                self.stats.tasks_lost_to_overlap += done;
            }
        } else {
            self.stats.nodes_killed_unproven += 1;
        }
        // Transfers this node covers go back to pending (they are proved again in another sub-bundle).
        // A dead node inside a live parent rides along (TP-4): the parent now holds its transfers.
        let heir = parent.filter(|p| was_proven && why != DeadReason::Mined && self.nodes.get(p).is_some_and(|p| !matches!(p.state, NodeState::Dead(_))));
        for nf1 in leaves {
            if let Some(e) = self.mempool.entries.get_mut(&nf1) {
                if e.state == EntryState::Covered(id) {
                    if let Some(p) = heir {
                        e.state = EntryState::Covered(p);
                        continue;
                    }
                    e.state = EntryState::Pending;
                    if was_proven {
                        self.stats.transfers_rebundled += 1;
                    }
                    if self.mempool.restore_proofs(&nf1) {
                        self.uncovered.insert(nf1);
                    } else {
                        self.mempool.entries.get_mut(&nf1).unwrap().state = EntryState::Announced;
                        self.events.push(Event::FetchBody { nf1 });
                    }
                }
            }
        }
        // Children that are still live become top-level again.
        for k in kids {
            if let Some(c) = self.nodes.get_mut(&k) {
                if c.parent == Some(id) {
                    c.parent = None;
                    if c.state == NodeState::Proven {
                        self.tops.insert(k);
                    }
                }
            }
        }
        if let Some(p) = parent {
            if !was_proven && self.nodes.get(&p).is_some_and(|p| p.in_flight()) {
                self.kill(p, DeadReason::ChildDead);
            }
        }
        if !was_proven {
            self.purge(id);
        }
        if self.candidate == Some(id) {
            self.candidate = None;
        }
    }

    fn purge(&mut self, id: NodeId) {
        if let Some(n) = self.nodes.remove(&id) {
            for t in n.tasks {
                self.tasks.remove(&t);
                self.ready.remove(&t);
                self.leased.remove(&t);
            }
            self.cap_memo.retain(|_, v| *v != id);
        }
    }

    fn cancel_task(&mut self, id: TaskId) {
        let Some(t) = self.tasks.get_mut(&id) else { return };
        if t.state != TaskState::Done {
            t.state = TaskState::Cancelled;
        }
        for (i, l) in t.leases.iter_mut().enumerate().filter(|(_, l)| !l.released) {
            l.released = true;
            self.events.push(Event::CancelTask { task: id, miner: l.miner });
            self.notices.push(Notice { task: id, miner: l.miner, kind: NoticeKind::Withdrawn, copy: i as u32 });
            self.stats.copies_cancelled += 1;
            if let Some(m) = self.miners.get_mut(&l.miner) {
                m.busy.remove(&id);
                m.busy_a.remove(&id);
            }
        }
        self.ready.remove(&id);
        self.leased.remove(&id);
    }

    /// Whether a node is, or overlaps, a root the node holds unmined: it is neither merged nor
    /// offered again (the node would refuse it: `bad-yugen-nullifier-in-mempool`).
    fn holds_reserved(&self, n: &BNode) -> bool {
        self.delivered.contains_key(&n.id)
            || ((!self.reserved.is_empty() || !self.refused_hold.is_empty()) && n.leaves.iter().any(|l| self.reserved.contains_key(&l.nf1) || self.refused_hold.contains(&l.nf1)))
    }

    /// Ends a root's reservation without killing it: a proven root is a top-level tree again.
    fn release_reserved(&mut self, id: NodeId) {
        if self.delivered.remove(&id).is_none() {
            return;
        }
        self.reserved.retain(|_, r| *r != id);
        if self.nodes.get(&id).is_some_and(|n| n.state == NodeState::Proven && n.parent.is_none()) {
            self.tops.insert(id);
        }
    }

    /// The node no longer holds `root` (evicted, expired, lost on restart): its records are free.
    pub fn bundle_lost(&mut self, now: Ms, root: &B32) -> bool {
        let Some(id) = self.root_node(root).filter(|id| self.delivered.contains_key(id)) else { return false };
        self.release_reserved(id);
        self.recompute_candidate(now);
        true
    }

    fn root_node(&self, root: &B32) -> Option<NodeId> {
        self.nodes.values().find(|n| !matches!(n.state, NodeState::Dead(_)) && n.bound.as_ref().is_some_and(|b| &b.digest == root)).map(|n| n.id)
    }

    /// The node accepted `root` into its mempool: its records are reserved until it is mined (or
    /// dies). Every other live tree holding one of them (a cap planned over it while `submitbundle`
    /// ran, a superseded cap) would be refused, so it dies and its other records are bundled again.
    pub fn bundle_delivered(&mut self, now: Ms, root: &B32) -> bool {
        let Some(id) = self.root_node(root) else { return false };
        let tip = self.chain.tip;
        if let Some(h) = self.delivered.get_mut(&id) {
            *h = tip; // seen in the node's mempool again
            return true;
        }
        let mut sub = BTreeSet::new();
        let mut stack = vec![id];
        while let Some(x) = stack.pop() {
            if sub.insert(x) {
                stack.extend(self.nodes.get(&x).map(|n| n.kids.clone()).unwrap_or_default());
            }
        }
        let nfs: Vec<Nf> = self.nodes[&id].leaves.iter().map(|l| l.nf1).collect();
        self.delivered.insert(id, tip);
        for nf1 in &nfs {
            self.reserved.insert(*nf1, id);
        }
        let overlap: Vec<NodeId> = self.nodes.values().filter(|n| !sub.contains(&n.id) && !matches!(n.state, NodeState::Dead(_)) && n.leaves.iter().any(|l| self.reserved.get(&l.nf1) == Some(&id))).map(|n| n.id).collect();
        // Parents first (higher depth), so no ancestor inherits a reserved record from a dying child.
        let mut overlap: Vec<(u8, NodeId)> = overlap.into_iter().map(|x| (self.nodes[&x].depth, x)).collect();
        overlap.sort_by_key(|x| Reverse(x.0));
        for (_, x) in overlap {
            self.kill(x, DeadReason::Invalid);
        }
        if let Some(n) = self.nodes.get_mut(&id) {
            n.parent = None;
        }
        for nf1 in &nfs {
            if let Some(e) = self.mempool.entries.get_mut(nf1) {
                // Announced too (a body still to fetch): no cached node may be revived over it.
                if matches!(e.state, EntryState::Pending | EntryState::Announced) {
                    e.state = EntryState::Covered(id);
                }
            }
            self.uncovered.remove(nf1);
        }
        self.recompute_candidate(now);
        true
    }

    /// The node refused `root` because a nullifier of it is already in its mempool: the tree dies.
    /// Its records stay out of every new tree until the next block (which record conflicts is not
    /// known); then they are merged and bundled again, except those reserved by a delivered root.
    pub fn bundle_refused(&mut self, now: Ms, root: &B32) -> bool {
        let Some(id) = self.root_node(root) else { return false };
        self.refused_hold.extend(self.nodes[&id].leaves.iter().map(|l| l.nf1));
        let mut chain = vec![id];
        while let Some(p) = chain.last().and_then(|x| self.nodes.get(x)).and_then(|n| n.parent) {
            chain.push(p);
        }
        for x in chain.into_iter().rev() {
            self.kill(x, DeadReason::Invalid);
        }
        self.refresh_liveness();
        self.recompute_candidate(now);
        true
    }

    // ---------------------------------------------------------------- mempool

    /// Drops a held transfer that can no longer be mined (a deposit whose input coin was spent
    /// elsewhere): out of the mempool with a tombstone, its nodes no longer live, the candidate
    /// recomputed without it. False when it was not held.
    pub fn drop_transfer(&mut self, now: Ms, nf1: &Nf, why: DropReason) -> bool {
        let h = self.chain.tip;
        if self.mempool.remove(nf1, why, h).is_none() {
            return false;
        }
        self.uncovered.remove(nf1);
        self.b_pending.remove(nf1);
        self.events.push(Event::TransferDropped { nf1: *nf1, reason: why });
        // Every node holding it, and every node above one, is a bundle that would be refused: they
        // die (ancestors first, so none inherits it); the other transfers go back to be bundled again.
        let holders: Vec<NodeId> = self.nodes.values().filter(|n| !matches!(n.state, NodeState::Dead(_)) && n.leaves.iter().any(|l| &l.nf1 == nf1)).map(|n| n.id).collect();
        for id in holders {
            let mut chain = vec![id];
            while let Some(p) = chain.last().and_then(|x| self.nodes.get(x)).and_then(|n| n.parent) {
                chain.push(p);
            }
            for x in chain.into_iter().rev() {
                self.kill(x, DeadReason::Invalid);
            }
        }
        self.refresh_liveness();
        self.recompute_candidate(now);
        true
    }

    /// `submittransfer` (TP-2): a pending transfer or a leaf transfer with its two wallet proofs.
    pub fn submit_transfer(&mut self, now: Ms, s: Submission, from: Source) -> SubmitResult {
        let cfg = self.cfg.clone();
        let a = self.mempool.submit(&cfg, &self.chain, &self.v, now, s);
        self.admitted(now, a, from)
    }

    /// Marks an admitted transfer as waiting for its System B verdict (deferred System B).
    pub fn mark_b_pending(&mut self, nf1: &Nf) {
        if let Some(e) = self.mempool.entries.get(nf1) {
            self.b_pending.insert(*nf1, e.proof_hash[1]);
        }
    }

    /// Whether a node holds a transfer still waiting for its System B verdict.
    fn awaits_b(&self, n: &BNode) -> bool {
        !self.b_pending.is_empty() && n.leaves.iter().any(|l| self.b_pending.contains_key(&l.nf1))
    }

    /// The deferred System B verdict on `nf1` (docs/arrival-path.md §4). A pass releases it for
    /// delivery; a fail (or a timeout, never taken as a pass) evicts it: every node holding it and
    /// every node above dies, their jobs are cancelled, the other transfers are bundled again.
    /// The verdict names the System B proof's digest: one on other bytes under the same `nf_1`
    /// (a replacement) changes nothing. Idempotent: a verdict on a transfer not pending changes
    /// nothing. Returns whether it evicted.
    pub fn b_verdict(&mut self, now: Ms, nf1: &Nf, proof_b: &B32, pass: bool) -> bool {
        if self.b_pending.get(nf1) != Some(proof_b) {
            return false;
        }
        self.b_pending.remove(nf1);
        if pass {
            return false;
        }
        self.drop_transfer(now, nf1, DropReason::BadProof)
    }

    /// An intake's record (docs/arrival-path.md §3): admitted as [`Self::submit_transfer`] admits,
    /// its wallet proofs held in the blob store by key.
    pub fn submit_record(&mut self, now: Ms, r: crate::mempool::TransferRecord, from: Source) -> SubmitResult {
        let cfg = self.cfg.clone();
        let a = self.mempool.submit_record(&cfg, &self.chain, &self.v, now, r);
        self.admitted(now, a, from)
    }

    fn admitted(&mut self, now: Ms, a: crate::mempool::Admitted, from: Source) -> SubmitResult {
        if a.ban {
            self.events.push(Event::Ban { source: from });
        }
        if let (Admit::Accepted { replaced }, Some(nf1)) = (a.result.outcome, a.result.nf1) {
            if let Some(old) = replaced {
                self.uncovered.remove(&old);
                self.b_pending.remove(&old);
                self.events.push(Event::TransferDropped { nf1: old, reason: DropReason::Replaced });
                // Plan §7: nodes holding the old transfer stay, with it marked dead.
                self.refresh_liveness();
                self.recompute_candidate(now);
            }
            self.events.push(Event::Announce { nf1 });
            self.events.push(Event::RelayBody { nf1, forward_only: !self.cfg.node_bundle });
            if self.cfg.node_bundle {
                self.uncovered.insert(nf1);
            }
        }
        a.result
    }

    /// An announcement from a peer (TP-1). A bundling node then asks for the body.
    pub fn announce(&mut self, now: Ms, a: Announcement) -> SubmitResult {
        let cfg = self.cfg.clone();
        let r = self.mempool.announce(&cfg, &self.chain, now, a);
        if let (Admit::Accepted { .. }, Some(nf1)) = (r.outcome, r.nf1) {
            self.events.push(Event::Announce { nf1 });
            if self.cfg.node_bundle {
                self.events.push(Event::FetchBody { nf1 });
            }
        }
        r
    }

    /// `gettransferstatus` (TP-2).
    pub fn status(&self, nf1: &Nf) -> TransferStatus {
        if let Some(e) = self.mempool.entries.get(nf1) {
            return match e.state {
                EntryState::Announced => TransferStatus::Announced,
                _ if self.candidate_leaves.contains(nf1) => TransferStatus::InCandidate,
                _ => TransferStatus::Pending,
            };
        }
        if let Some((h, _)) = self.mempool.mined.get(nf1) {
            return TransferStatus::Mined { height: *h };
        }
        match self.mempool.dropped.get(nf1) {
            Some((r, _)) => TransferStatus::Dropped(*r),
            None => TransferStatus::Unknown,
        }
    }

    /// Where a held transfer is on its way to a bundle (contract §2.2 `stage`); `None` when it is not
    /// held (or, never expected, a node on its path is missing). Walks from its sub-bundle to its
    /// root: under a cap or drain merge it is cut, and `cut_at_ms` is the topmost capped ancestor's
    /// `created_ms`, the plan time [`Self::cap_tree_of`] uses (a reused tree keeps its older time).
    pub fn stage(&self, nf1: &Nf) -> Option<TransferStage> {
        let e = self.mempool.entries.get(nf1)?;
        let EntryState::Covered(mut id) = e.state else { return Some(TransferStage::Admitted) };
        let mut cut = None;
        loop {
            let n = self.nodes.get(&id)?;
            if cut.is_some() || n.is_cap() {
                cut = Some(n.created_ms);
            }
            if self.delivered.contains_key(&id) {
                return Some(TransferStage::Delivered { cut_at_ms: cut });
            }
            match n.parent {
                Some(p) => id = p,
                None => break,
            }
        }
        Some(cut.map_or(TransferStage::Proving, |cut_at_ms| TransferStage::Cut { cut_at_ms }))
    }

    // ----------------------------------------------------------------- miners

    pub fn register_miner(&mut self, now: Ms, info: MinerInfo) -> bool {
        if !statement::payout_script_ok(&info.payout) {
            return false;
        }
        let times = self.cfg.predicted;
        let id = info.id;
        match self.miners.get_mut(&id) {
            Some(m) => {
                if m.gone {
                    self.timing.line(format!("liveness back miner={} silent_ms={}", id.0, now.saturating_sub(m.last_seen_ms)));
                }
                m.info = info;
                m.last_seen_ms = now;
                m.gone = false;
            }
            None => {
                self.timing.line(format!("liveness new miner={} payout_id={} push={}", id.0, crate::timing::payout_id(&info.payout), info.push));
                self.miners.insert(id, Miner { info, times, last_seen_ms: now, last_assigned_ms: 0, busy: BTreeSet::new(), busy_a: BTreeSet::new(), reserved: 0, missed: 0, done: 0, invalid: 0, gone: false });
            }
        }
        // A new or returning miner's deadline may come before the next one checked (`release_silent`).
        self.silence_due = self.silence_due.min(now + self.cfg.miner_silence_ms + 1);
        true
    }

    /// Any exchange with a miner, with the relay's measurement of its round trip (§0b).
    pub fn miner_seen(&mut self, now: Ms, id: MinerId, rtt_ms: Option<Ms>) {
        if let Some(m) = self.miners.get_mut(&id) {
            let silent_ms = now.saturating_sub(m.last_seen_ms);
            m.last_seen_ms = now;
            if m.gone {
                // Back: its deadline counts again.
                self.timing.line(format!("liveness back miner={} silent_ms={silent_ms}", id.0));
                m.gone = false;
                self.silence_due = self.silence_due.min(now + self.cfg.miner_silence_ms + 1);
            }
            if let Some(r) = rtt_ms {
                m.info.rtt_ms = r;
            }
        }
    }

    /// The miner's card is free again although its proof is still on the way (upload, verification).
    pub fn miner_released(&mut self, now: Ms, miner: MinerId, task: TaskId) {
        if let Some(m) = self.miners.get_mut(&miner) {
            m.busy.remove(&task);
            m.busy_a.remove(&task);
        }
        self.miner_seen(now, miner, None);
    }

    /// A miner leaves (deregisters). Every live lease it holds is released at once, not only those
    /// on its card: a proof on its way from a miner that left is not waited for (autoscaling).
    pub fn remove_miner(&mut self, id: MinerId) {
        if let Some(m) = self.miners.remove(&id) {
            let now = m.last_seen_ms;
            let mut held: BTreeSet<TaskId> = m.busy;
            held.extend(self.leased.iter().copied().filter(|t| self.tasks[t].leases.iter().any(|l| l.miner == id && !l.released && !l.expired)));
            for t in held {
                let mut voids = Vec::new();
                if let Some(task) = self.tasks.get_mut(&t) {
                    for l in task.leases.iter_mut().filter(|l| l.miner == id && !l.released) {
                        l.released = true;
                        l.expired = true;
                        voids.extend(l.desig.map(|d| (task.node, d)));
                    }
                    if task.paired() {
                        let node = task.node;
                        // L2: the member is reissued, which voids its pair.
                        for (n, d) in voids {
                            self.void_desig(now, n, d, true);
                        }
                        self.refresh_pair(node);
                    } else if task.state == TaskState::Ready && task.active() == 0 {
                        self.requeue(t);
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------- assembler

    fn leaf_of(&self, nf1: &Nf) -> Leaf {
        let e = &self.mempool.entries[nf1];
        Leaf {
            nf1: *nf1,
            rec: Arc::new(BundleLeaf { transfer: e.transfer.clone(), vout: e.vout.clone(), vin: e.vin.clone(), anchor: e.anchor.clone() }),
            fee: e.fee,
            class_fee: e.class_fee(),
            anchor_height: e.anchor.height,
            lpi: e.lpi,
            record_bytes: e.record_bytes,
        }
    }

    fn new_node(&mut self, now: Ms, kids: Vec<NodeId>, leaves: Vec<Leaf>, class: u8, depth: u8, kind: Option<MergeKind>, n_nodes: u32) -> NodeId {
        let id = NodeId(self.id());
        let n = BNode {
            id,
            kids,
            class,
            depth,
            min_anchor: leaves.iter().map(|l| l.anchor_height).min().unwrap(),
            max_anchor: leaves.iter().map(|l| l.anchor_height).max().unwrap(),
            mode: self.chain.mode,
            recs: Records::default(),
            desigs: Vec::new(),
            bound: None,
            state: NodeState::Waiting,
            parent: None,
            merge_kind: kind,
            created_ms: now,
            proven_ms: None,
            oldest_proven_ms: now,
            tasks: Vec::new(),
            proof_a: None,
            proof_b: None,
            remaining_ms: 0,
            dead_height: 0,
            live: leaves.len() as u32,
            live_fees: leaves.iter().map(|l| l.fee).sum(),
            n_nodes,
            n_payees: 0,
            record_bytes: leaves.iter().map(|l| l.record_bytes).sum(),
            superseded: false,
            leaves,
        };
        self.nodes.insert(id, n);
        self.flight.insert(id);
        id
    }

    fn new_sub(&mut self, now: Ms, nfs: &[Nf]) -> NodeId {
        let leaves: Vec<Leaf> = nfs.iter().map(|n| self.leaf_of(n)).collect();
        let class = self.mempool.entries[&nfs[0]].class;
        let id = self.new_node(now, vec![], leaves, class, 0, None, 1);
        for n in nfs {
            self.mempool.entries.get_mut(n).unwrap().state = EntryState::Covered(id);
            self.uncovered.remove(n);
        }
        self.stats.subs_built += 1;
        self.open(now, id);
        id
    }

    /// A merge over `kids`, in order. It opens at once when every child is proven.
    fn new_merge(&mut self, now: Ms, kids: Vec<NodeId>, kind: MergeKind) -> NodeId {
        let mut leaves = Vec::new();
        let (mut class, mut depth, mut n_nodes) = (0, 0, 1);
        for k in &kids {
            let c = &self.nodes[k];
            leaves.extend(c.leaves.iter().cloned());
            class = class.max(c.class);
            depth = depth.max(c.depth + 1);
            n_nodes += c.n_nodes;
        }
        assert!((2..=params::BUNDLE_ARITY_MAX).contains(&kids.len()) && depth <= params::BUNDLE_DEPTH_MAX);
        let id = self.new_node(now, kids.clone(), leaves, class, depth, Some(kind), n_nodes);
        for k in &kids {
            self.nodes.get_mut(k).unwrap().parent = Some(id);
            self.tops.remove(k);
        }
        match kind {
            MergeKind::Regular => self.stats.merges_regular += 1,
            MergeKind::Cap => self.stats.merges_cap += 1,
            MergeKind::Drain => self.stats.merges_drain += 1,
        }
        self.refresh_node(id);
        self.try_open(now, id);
        id
    }

    fn refresh_node(&mut self, id: NodeId) {
        let mp = &self.mempool;
        let n = self.nodes.get_mut(&id).unwrap();
        n.live = n.leaves.iter().filter(|l| mp.is_live(&l.nf1)).count() as u32;
        n.live_fees = n.leaves.iter().filter(|l| mp.is_live(&l.nf1)).map(|l| l.fee).sum();
    }

    fn try_open(&mut self, now: Ms, id: NodeId) {
        let n = &self.nodes[&id];
        if n.state == NodeState::Waiting && n.kids.iter().all(|k| self.nodes.get(k).is_some_and(|c| c.bound.is_some() && c.proof_a.is_some() && c.proof_b.is_some())) {
            self.open(now, id);
        }
    }

    /// Issues a node's tasks: one or two System B Internal tasks, ready now (each copy binds its own
    /// record cell when issued), and the System A and System B Top tasks, blocked until the
    /// Internal proofs are verified and then designated together (L2).
    fn open(&mut self, now: Ms, id: NodeId) {
        let arity = self.nodes[&id].arity();
        let mut kinds = vec![(TaskKind::A, TaskState::Blocked)];
        for h in 0..2u8 {
            if statement::half_range(arity, h).is_some() {
                kinds.push((TaskKind::BInternal(h), TaskState::Ready));
            }
        }
        kinds.push((TaskKind::BTop, TaskState::Blocked));
        let mut ids = Vec::new();
        for (kind, state) in kinds {
            let tid = TaskId(self.id());
            self.tasks.insert(tid, Task { id: tid, node: id, kind, state, leases: Vec::new(), proof: None, done_by: None, ready_ms: now });
            if state == TaskState::Ready {
                self.ready.insert(tid);
            }
            ids.push(tid);
            self.stats.tasks_created += 1;
        }
        let n = self.nodes.get_mut(&id).unwrap();
        n.tasks = ids;
        n.state = NodeState::Open;
        self.jobs_seq += 1;
    }

    /// Whether a transfer may enter a new sub-bundle now.
    fn candidate_ok(&self, nf1: &Nf) -> bool {
        !self.reserved.contains_key(nf1) && !self.refused_hold.contains(nf1) && self.mempool.entries.get(nf1).is_some_and(|e| {
            e.state == EntryState::Pending && e.proofs.is_some() && (e.route == Route::Bundle || self.cfg.absorb_leaf) && self.chain.blocks_left(e.anchor.height) >= self.cfg.anchor_margin
        })
    }

    fn eff_class(&self, nf1: &Nf) -> u8 {
        let e = &self.mempool.entries[nf1];
        if self.cfg.class_age_blocks == 0 {
            return e.class;
        }
        (e.class as u32 + self.chain.tip.saturating_sub(e.received_height) / self.cfg.class_age_blocks).min(3) as u8
    }

    /// Sub-bundles: class first, `H(nf_1)` order inside a class, four of one class; a class's last
    /// one to three after `SUB_WAIT`, or at once when `flush`.
    fn build_subs(&mut self, now: Ms, flush: bool) {
        let stale: Vec<Nf> = self.uncovered.iter().filter(|n| !self.mempool.entries.get(*n).is_some_and(|e| e.state == EntryState::Pending)).copied().collect();
        for n in stale {
            self.uncovered.remove(&n);
        }
        let mut by_class: [Vec<(B32, Nf, Ms)>; 4] = Default::default();
        for nf1 in &self.uncovered {
            if self.candidate_ok(nf1) {
                let e = &self.mempool.entries[nf1];
                by_class[self.eff_class(nf1) as usize].push((e.order_key, *nf1, e.received_ms));
            }
        }
        for v in by_class.iter_mut() {
            v.sort();
        }
        self.cap_filter(&mut by_class);
        for class in (0..4).rev() {
            let v = std::mem::take(&mut by_class[class]);
            let mut at = 0;
            let k = self.cfg.sub_leaves_max.clamp(1, params::BUNDLE_LEAVES_MAX);
            while v.len() - at >= k {
                let nfs: Vec<Nf> = v[at..at + k].iter().map(|x| x.1).collect();
                self.new_sub(now, &nfs);
                at += k;
            }
            let rest = &v[at..];
            if !rest.is_empty() && (flush || rest.iter().any(|x| x.2 + self.cfg.sub_wait_ms <= now)) {
                let nfs: Vec<Nf> = rest.iter().map(|x| x.1).collect();
                self.new_sub(now, &nfs);
            }
        }
    }

    /// The node's S3 (§13.3.6): a deposit is skipped when `B - debited - (vb + fee) > cap(h)`, and the
    /// beta5 node refuses a bundle holding a would-be-skipped transfer. Starting from the pool balance
    /// less the transfers already under live nodes, deposits are taken in selection order only while
    /// the running balance stays within the cap; the rest stay pending (they still expire).
    fn cap_filter(&self, by_class: &mut [Vec<(B32, Nf, Ms)>; 4]) {
        let Some((balance, cap)) = self.pool else { return };
        let delta = |e: &crate::mempool::Entry| e.transfer.value_balance as i128 + e.transfer.fee() as i128;
        let mut b = balance as i128 - self.mempool.entries.values().filter(|e| matches!(e.state, EntryState::Covered(_))).map(delta).sum::<i128>();
        for class in (0..4).rev() {
            by_class[class].retain(|x| {
                let e = &self.mempool.entries[&x.1];
                let d = delta(e);
                if e.transfer.value_balance < 0 && b - d > cap as i128 {
                    return false;
                }
                b -= d;
                true
            });
        }
    }

    fn mergeable(&self, n: &BNode) -> bool {
        n.state == NodeState::Proven && n.parent.is_none() && n.depth < params::BUNDLE_DEPTH_MAX && self.chain.blocks_left(n.min_anchor) >= self.cfg.merge_margin
    }

    fn live_tops(&mut self) -> Vec<NodeId> {
        let stale: Vec<NodeId> = self.tops.iter().filter(|id| !self.nodes.get(*id).is_some_and(|n| n.state == NodeState::Proven && n.parent.is_none() && !n.superseded)).copied().collect();
        for id in stale {
            self.tops.remove(&id);
        }
        // A tree holding a reserved or refused record stays a top; it is only not merged meanwhile.
        self.tops.iter().copied().filter(|id| !self.holds_reserved(&self.nodes[id])).collect()
    }

    /// Regular merges: four proven top-level nodes of one depth, highest class first.
    fn build_merges(&mut self, now: Ms) {
        let mut by_depth: BTreeMap<u8, Vec<(Reverse<u8>, NodeId)>> = BTreeMap::new();
        for id in self.live_tops() {
            let n = &self.nodes[&id];
            if !n.is_cap() && self.mergeable(n) {
                by_depth.entry(n.depth).or_default().push((Reverse(n.class), id));
            }
        }
        for (_, mut v) in by_depth {
            v.sort();
            for g in v.chunks_exact(params::BUNDLE_ARITY_MAX) {
                // A merge that could never ship (W5, the transfer limit) is not built.
                let (bytes, nodes, transfers, payees) = g.iter().fold((0, 1, 0, 0), |a, x| {
                    let n = &self.nodes[&x.1];
                    (a.0 + n.record_bytes, a.1 + n.n_nodes, a.2 + n.leaves.len(), a.3 + n.n_payees)
                });
                if transfers <= self.cfg.max_bundle_transfers && self.est_fits(bytes, nodes, payees, 1) {
                    self.new_merge(now, g.iter().map(|x| x.1).collect(), MergeKind::Regular);
                }
            }
        }
    }

    /// Whether `record_bytes` of transfer records under `nodes` tree nodes, of which `new` are not
    /// built yet, fit W5 with estimated root proofs (0.5.1: a payee table, 2-byte records, the run's
    /// coinbase term, CB-0). `payees` bounds the distinct scripts of the built nodes; a new node may
    /// add four.
    fn est_fits(&self, record_bytes: u64, nodes: u32, payees: u32, new: u32) -> bool {
        let (pa, pb) = self.cfg.assumed_root_proof_bytes.unwrap_or(ROOT_PROOF_EST);
        let fresh = 4 * new as u64;
        let scripts = (payees as u64 + fresh).min(self.known_payees.len().max(1) as u64 + fresh);
        if scripts > params::RECORD_RUN_MAX as u64 {
            return false;
        }
        let (tree, run) = statement::est_tree_and_run_bytes(nodes as u64, scripts);
        let bytes = self.cfg.tx_overhead_bytes + 2 + 129 * 6 + 64 + record_bytes + tree + run;
        statement::fits_block(bytes, pa, pb)
    }

    /// A root that cannot take one more sub-bundle of four (the transfer limit or W5).
    fn is_full(&self, n: &BNode) -> bool {
        n.leaves.len() + 4 > self.cfg.max_bundle_transfers || !self.est_fits(n.record_bytes + 4 * 232, n.n_nodes + 2, n.n_payees, 2)
    }

    /// The uncapped proven nodes: top-level, not themselves cap roots.
    fn uncapped(&mut self) -> Vec<NodeId> {
        self.live_tops().into_iter().filter(|id| !self.nodes[id].is_cap()).collect()
    }

    fn cap_trigger(&mut self, now: Ms) -> Option<CapTrigger> {
        if self.last_cap_try_ms != 0 && now < self.last_cap_try_ms + self.cfg.cap_min_gap_ms {
            return None;
        }
        let unc = self.uncapped();
        if unc.is_empty() {
            return None;
        }
        // The latency bound holds even while a cap is in flight; the other triggers wait for it.
        let oldest = unc.iter().map(|id| self.nodes[id].oldest_proven_ms).min().unwrap();
        // With the deadline cut on, every node is capped at the next cut, at most one block interval
        // plus the cut's lead away: the latency bound is only a backstop past that.
        let max_wait = if self.deadline_active() { self.cfg.cap_max_wait_ms.max(2 * self.cfg.block_interval_ms) } else { self.cfg.cap_max_wait_ms };
        if oldest + max_wait <= now {
            return Some(CapTrigger::Latency);
        }
        if self.caps_in_flight() >= self.cfg.cap_flight_max.max(1) {
            return None;
        }
        // A root that admits nothing more is a finished tree: what is beside it starts the next one.
        let deadline = self.deadline_active();
        let tops: Vec<NodeId> = self.live_tops().into_iter().filter(|id| !self.is_full(&self.nodes[id]) && !(deadline && self.nodes[id].is_cap())).collect();
        let transfers: usize = tops.iter().map(|id| self.nodes[id].leaves.len()).sum();
        let (bytes, nodes, payees) = tops.iter().fold((0, 0, 0), |a, id| (a.0 + self.nodes[id].record_bytes, a.1 + self.nodes[id].n_nodes, a.2 + self.nodes[id].n_payees));
        if transfers >= self.cfg.max_bundle_transfers || !self.est_fits(bytes, nodes + 2, payees, 2) {
            return Some(CapTrigger::Full);
        }
        if tops.len() < 2 || self.deadline_active() {
            // The deadline cut replaces the cadence and gain triggers (T-1).
            return None;
        }
        if self.last_cap_ms + self.cfg.cap_interval_ms <= now {
            return Some(CapTrigger::Cadence);
        }
        let cand = self.candidate.map_or(0, |c| self.nodes[&c].live_fees);
        let unc_fees: u64 = unc.iter().map(|id| self.nodes[id].live_fees).sum();
        if cand > 0 && unc_fees as u128 * 1000 >= cand as u128 * self.cfg.cap_gain_permille as u128 {
            return Some(CapTrigger::Gain);
        }
        None
    }

    /// The merges that join `items` under one root with the least depth: at each step the (up to)
    /// four shallowest are merged (decision C-6). Returns the groups in build order;
    /// an index at or past `items.len()` names an earlier group. Also returns the root's depth.
    fn huffman(depths: &[u8]) -> (Vec<Vec<usize>>, u8) {
        let n = depths.len();
        let mut heap: BinaryHeap<Reverse<(u8, usize)>> = depths.iter().enumerate().map(|(i, d)| Reverse((*d, i))).collect();
        let mut groups = Vec::new();
        let mut first = true;
        while heap.len() > 1 {
            let take = if first { ((heap.len() - 2) % 3) + 2 } else { 4 }.min(heap.len());
            first = false;
            let mut g = Vec::new();
            let mut d = 0;
            for _ in 0..take {
                let Reverse((kd, i)) = heap.pop().unwrap();
                d = d.max(kd + 1);
                g.push(i);
            }
            heap.push(Reverse((d, n + groups.len())));
            groups.push(g);
        }
        let depth = heap.pop().map_or(0, |Reverse((d, _))| d);
        (groups, depth)
    }

    /// The richest set of `items` that one root can hold: within depth 5, the transfer limit and W5.
    /// When the richest node admits nothing beside it, the rest are tried without it.
    fn select(&self, mut items: Vec<NodeId>) -> Vec<NodeId> {
        items.sort_by_key(|id| (Reverse(self.nodes[id].live_fees), *id));
        loop {
            let mut sel: Vec<NodeId> = Vec::new();
            let (mut transfers, mut bytes, mut nodes, mut payees) = (0usize, 0u64, 0u32, 0u32);
            for id in &items {
                let n = &self.nodes[id];
                let mut depths: Vec<u8> = sel.iter().map(|s| self.nodes[s].depth).collect();
                depths.push(n.depth);
                let merges = (depths.len() as u32).div_ceil(3) + 1;
                if Self::huffman(&depths).1 <= params::BUNDLE_DEPTH_MAX && transfers + n.leaves.len() <= self.cfg.max_bundle_transfers && self.est_fits(bytes + n.record_bytes, nodes + n.n_nodes + merges, payees + n.n_payees, merges) {
                    sel.push(*id);
                    transfers += n.leaves.len();
                    bytes += n.record_bytes;
                    nodes += n.n_nodes;
                    payees += n.n_payees;
                }
            }
            if sel.len() >= 2 || items.len() < 2 {
                return sel;
            }
            items.remove(0);
        }
    }

    /// TP-5 rules 2 and 3: cap merges over the top-level proven nodes, highest fees first, the
    /// previous root among them while depth allows. When it does not and `cap_recap` is set, the
    /// cap is planned over the previous caps' non-cap descendants instead (decision C-7).
    fn plan_cap(&mut self, now: Ms, with_flight: bool) -> bool {
        let mut tops = self.live_tops();
        if with_flight {
            // T-1: the cut also takes the parentless nodes still being proved; the cap merges wait
            // for them (a merge opens only once every child is proven and checked).
            tops.extend(self.flight_frontier());
        }
        let fresh_enough = |n: &BNode| (n.state == NodeState::Proven || (with_flight && n.in_flight())) && self.chain.blocks_left(n.min_anchor) >= self.cfg.merge_margin;
        // With the deadline cut on, a cap root is a finished tree on its way to the node: it is not
        // wrapped again (the wrapping cap would die when the node accepts the root).
        let deadline = self.deadline_active();
        let wrap: Vec<NodeId> = tops.into_iter().filter(|id| fresh_enough(&self.nodes[id]) && !self.is_full(&self.nodes[id]) && !(deadline && self.nodes[id].is_cap())).collect();
        let mut chosen = self.select(wrap.clone());
        let mut flattened: Vec<NodeId> = Vec::new();
        if self.cfg.cap_recap && wrap.iter().any(|id| self.nodes[id].is_cap() && !chosen.contains(id)) {
            let mut items = Vec::new();
            for id in &wrap {
                if !self.nodes[id].is_cap() {
                    items.push(*id);
                    continue;
                }
                flattened.push(*id);
                let mut stack = vec![*id];
                while let Some(x) = stack.pop() {
                    for k in &self.nodes[&x].kids {
                        let Some(c) = self.nodes.get(k) else { continue };
                        if c.parent != Some(x) || !fresh_enough(c) {
                            continue;
                        }
                        if c.is_cap() {
                            stack.push(*k);
                        } else {
                            items.push(*k);
                        }
                    }
                }
            }
            chosen = self.select(items);
        }
        if chosen.len() < 2 {
            return false;
        }
        let depths: Vec<u8> = chosen.iter().map(|id| self.nodes[id].depth).collect();
        let (groups, root_depth) = Self::huffman(&depths);
        let levels = root_depth.saturating_sub(depths.iter().copied().min().unwrap_or(0));
        let plan_transfers: usize = chosen.iter().map(|id| self.nodes[id].leaves.len()).sum();
        let plan_proving = chosen.iter().filter(|id| self.nodes[id].in_flight()).count();
        let mut made: Vec<NodeId> = Vec::new();
        let mut fresh = false;
        for g in &groups {
            // Children in list order: highest class, then richest, first.
            let mut kids: Vec<NodeId> = g.iter().map(|i| if *i < chosen.len() { chosen[*i] } else { made[*i - chosen.len()] }).collect();
            kids.sort_by_key(|id| (Reverse(self.nodes[id].class), Reverse(self.nodes[id].live_fees), *id));
            let reuse = self.cap_memo.get(&kids).copied().filter(|m| self.nodes.get(m).is_some_and(|n| !matches!(n.state, NodeState::Dead(_))));
            let m = match reuse {
                Some(m) => {
                    self.stats.cap_merges_reused += 1;
                    for k in &kids {
                        self.nodes.get_mut(k).unwrap().parent = Some(m);
                        self.tops.remove(k);
                    }
                    m
                }
                None => {
                    // A child may be re-parented from an older cap (re-cap): the older cap keeps its proof.
                    let m = self.new_merge(now, kids.clone(), MergeKind::Cap);
                    self.cap_memo.insert(kids, m);
                    fresh = true;
                    m
                }
            };
            self.nodes.get_mut(&m).unwrap().parent = None;
            if self.nodes[&m].state == NodeState::Proven {
                self.tops.insert(m);
            }
            made.push(m);
        }
        // The remaining chain of each cap merge, for critical-path-first ordering (Hu 1961).
        let step = self.cfg.predicted.b_internal_ms + self.cfg.predicted.b_top_ms + 2 * self.cfg.handoff_ms;
        for m in made.iter().rev() {
            let rem = self.nodes[m].parent.map_or(0, |p| self.nodes[&p].remaining_ms + step);
            self.nodes.get_mut(m).unwrap().remaining_ms = rem;
        }
        if let Some(root) = made.last() {
            self.last_plan = Some((*root, levels, chosen.len(), plan_transfers, plan_proving));
        }
        if fresh {
            self.stats.caps_planned += 1;
            // A flattened cap root keeps its proof and may stay the candidate; it is merged no more.
            for id in flattened {
                if made.contains(&id) {
                    continue; // the same cap came out of the plan again (memo)
                }
                self.nodes.get_mut(&id).unwrap().superseded = true;
                self.tops.remove(&id);
                self.stats.caps_superseded += 1;
                // Dissolve it: descendants the new plan did not take are top-level again, or they
                // would wait under a root that is never merged.
                let mut stack = vec![id];
                while let Some(x) = stack.pop() {
                    for k in self.nodes[&x].kids.clone() {
                        let Some(c) = self.nodes.get_mut(&k) else { continue };
                        if c.parent != Some(x) || made.contains(&k) {
                            continue;
                        }
                        if c.is_cap() {
                            c.superseded = true;
                            stack.push(k);
                        } else {
                            c.parent = None;
                            if c.state == NodeState::Proven {
                                self.tops.insert(k);
                            }
                        }
                    }
                }
            }
        }
        fresh
    }

    /// Idle drain: when nothing is pending and nothing at a lower depth is in flight, the leftover
    /// top-level nodes are merged upward, four shallowest at a time.
    fn drain(&mut self, now: Ms) {
        loop {
            if self.uncovered.iter().any(|n| self.candidate_ok(n)) {
                return;
            }
            let stale: Vec<NodeId> = self.flight.iter().filter(|id| !self.nodes.get(*id).is_some_and(|n| n.in_flight())).copied().collect();
            for id in stale {
                self.flight.remove(&id);
            }
            let floor = self.flight.iter().map(|id| self.nodes[id].depth).min().unwrap_or(u8::MAX);
            let mut g: Vec<(u8, Reverse<u8>, Reverse<u64>, NodeId)> = Vec::new();
            for id in self.live_tops() {
                let n = &self.nodes[&id];
                if self.mergeable(n) && n.depth < floor {
                    g.push((n.depth, Reverse(n.class), Reverse(n.live_fees), id));
                }
            }
            if g.len() < 2 {
                return;
            }
            g.sort();
            // The first merge is sized so that later ones are full (as in `huffman`).
            let take = if g.len() <= 4 { g.len() } else { ((g.len() - 2) % 3) + 2 };
            let (transfers, bytes, nodes, payees) = g[..take].iter().fold((0, 0, 0, 0), |a, x| {
                let n = &self.nodes[&x.3];
                (a.0 + n.leaves.len(), a.1 + n.record_bytes, a.2 + n.n_nodes, a.3 + n.n_payees)
            });
            if transfers > self.cfg.max_bundle_transfers || !self.est_fits(bytes, nodes + 1, payees, 1) {
                return;
            }
            let mut kids: Vec<NodeId> = g[..take].iter().map(|x| x.3).collect();
            kids.sort_by_key(|id| (Reverse(self.nodes[id].class), Reverse(self.nodes[id].live_fees), *id));
            self.new_merge(now, kids, MergeKind::Drain);
            self.last_cap_ms = now;
        }
    }

    /// T-1: whether the planner works toward the next block deadline (configured, and a block has
    /// been seen live, so the deadline is known).
    pub fn deadline_active(&self) -> bool {
        self.cfg.deadline_cut && self.last_block_ms != 0
    }

    /// T-1: the next block deadline: the last block's arrival plus whole block intervals, the first
    /// one still ahead that a cut can reach (see [`Self::next_cut_target`]).
    pub fn deadline(&self, now: Ms) -> Option<Ms> {
        self.next_deadline(now, 0, self.cut_lead())
    }

    /// The first deadline after `max(now, after)` whose cut time (`deadline - lead`) is not before the
    /// last block. A deadline whose cut time is before the last block's arrival cannot be met: its cut
    /// would be made at the block's arrival with whatever is proven then and its root would still
    /// reach the node after that deadline (the lead says so). Such a deadline is skipped and the
    /// pending work aims at the next one, which it reaches no later. With the lead under one block
    /// interval no deadline is skipped (the rule as before).
    fn next_deadline(&self, now: Ms, after: Ms, lead: Ms) -> Option<Ms> {
        if !self.deadline_active() {
            return None;
        }
        let i = self.cfg.block_interval_ms.max(1);
        let mut d = self.last_block_ms + i;
        // The first reachable deadline after this block.
        while d < self.last_block_ms + lead {
            d += i;
        }
        let floor = now.max(after);
        if d <= floor {
            d += (floor - d) / i * i + i;
        }
        Some(d)
    }

    /// T-1: the deadline the next cut is for: the first reachable deadline not cut yet. Cuts are made
    /// in deadline order, so a deadline at or before the last cut's is done (a dying cut cap resets
    /// the last cut, so its deadline is cut again).
    pub fn next_cut_target(&self, now: Ms) -> Option<(Ms, Ms)> {
        let lead = self.cut_lead();
        self.next_deadline(now, self.cut_for_ms, lead).map(|d| (d, lead))
    }

    /// T-1: the predicted time from a cut to a delivered root: one level of proofs for the sub-bundles
    /// and one per merge level of the tree the pending work makes, each level an Internal and a Top
    /// proof plus two hand-offs, then `deliver_margin_ms` for the root check and `submitbundle`.
    pub fn cut_lead(&self) -> Ms {
        let pending = self.uncovered.iter().filter(|n| self.candidate_ok(n)).count();
        let held = self.frontier_transfers();
        let subs = (pending + held).div_ceil(params::BUNDLE_LEAVES_MAX).max(1);
        let mut depth = 0u64;
        let mut w = 1usize;
        while w < subs {
            w *= params::BUNDLE_ARITY_MAX;
            depth += 1;
        }
        let step = self.cfg.predicted.b_internal_ms + self.cfg.predicted.b_top_ms + 2 * self.cfg.handoff_ms;
        (depth + 1) * step + self.cfg.deliver_margin_ms
    }

    /// The transfers under parentless, non-cap live nodes (proven or being proved).
    fn frontier_transfers(&self) -> usize {
        self.nodes.values().filter(|n| n.parent.is_none() && !n.is_cap() && !n.superseded && (n.in_flight() || n.state == NodeState::Proven)).map(|n| n.leaves.len()).sum()
    }

    /// Parentless non-cap nodes still being proved.
    fn flight_frontier(&self) -> Vec<NodeId> {
        self.flight.iter().filter(|id| self.nodes.get(*id).is_some_and(|n| n.in_flight() && n.parent.is_none() && !n.is_cap() && !n.superseded)).copied().collect()
    }

    /// Cap trees being proved (their roots). Invariant (T-1): caps are planned only over parentless nodes and a
    /// node has one parent, so caps in flight never share a child or a transfer.
    pub fn caps_in_flight(&self) -> usize {
        self.flight.iter().filter(|id| self.nodes.get(*id).is_some_and(|n| n.is_cap() && n.in_flight() && n.parent.is_none())).count()
    }

    /// The deadline a cut is due for now, if any, with the lead it was computed with.
    fn deadline_cut_due(&mut self, now: Ms) -> Option<(Ms, Ms)> {
        // One cut a deadline; not bounded by `cap_flight_max`, which bounds the trigger caps.
        self.next_cut_target(now).filter(|(d, lead)| now + lead >= *d)
    }

    /// T-1: whether a proven parentless node may be offered for delivery. With the deadline cut on,
    /// a parentless node is still to be merged into the tree of the next cut (it could not be mined
    /// before that block anyway). A cap root, a tree that admits nothing more, and the node the last
    /// cut left out of its cap (alone: threshold 1, a lone transfer still goes out for the next block;
    /// or near expiry, or over a limit) go out at once.
    pub fn offerable(&self, n: &BNode) -> bool {
        !self.deadline_active() || n.merge_kind == Some(MergeKind::Cap) || self.cut_left.contains(&n.id) || self.is_full(n)
    }

    /// One pass of the assembler: sub-bundles, regular merges, then the close rules (TP-5).
    pub fn assemble(&mut self, now: Ms) {
        if !self.cfg.node_bundle {
            return;
        }
        if let Some((target, lead)) = self.deadline_cut_due(now) {
            self.build_subs(now, true);
            self.build_merges(now);
            let mut frontier = self.uncapped();
            frontier.extend(self.flight_frontier());
            if !frontier.is_empty() {

                self.last_cap_try_ms = now;
                self.last_cut_ms = now;
                self.cut_for_ms = target;
                self.stats.cap_triggers[CapTrigger::Deadline as usize] += 1;
                let covered = frontier.len();
                self.last_plan = None;
                let planned = self.plan_cap(now, true);
                if planned {
                    self.last_cap_ms = now;
                }
                self.log_cap(now, "deadline", Some((target, lead)), covered);
                // Left out: everything when no cap could be planned (a lone node among them), and a
                // node too near its anchor's expiry to be merged. A node left over by a size limit
                // waits for the next cut, which takes it with what arrives meanwhile.
                let margin = self.cfg.merge_margin;
                self.cut_left = frontier.into_iter().filter(|id| self.nodes.get(id).is_some_and(|n| n.parent.is_none() && (!planned || self.chain.blocks_left(n.min_anchor) < margin))).collect();
                self.recompute_candidate(now);
            }
        }
        let trigger = self.cap_trigger(now);
        self.build_subs(now, trigger.is_some());
        self.build_merges(now);
        if let Some(t) = trigger {
            let wait = self.uncapped().iter().map(|id| now.saturating_sub(self.nodes[id].oldest_proven_ms)).max().unwrap_or(0);
            self.last_cap_try_ms = now;
            // With the deadline cut on, a trigger cap (full tree, latency backstop) also takes the
            // nodes being proved, as the cut does.
            let with_flight = self.deadline_active();
            self.last_plan = None;
            if self.plan_cap(now, with_flight) {
                let covered = self.last_plan.map_or(0, |p| p.2);
                self.log_cap(now, &format!("{t:?}").to_lowercase(), self.next_cut_target(now), covered);
                self.stats.cap_triggers[t as usize] += 1;
                self.stats.max_uncapped_wait_ms = self.stats.max_uncapped_wait_ms.max(wait);
                self.last_cap_ms = now;
            }
        }
        if self.cfg.idle_drain && !self.deadline_active() {
            self.drain(now);
        }
    }

    /// One line a cut or cap: the deadline it aims at, the nodes it covers and the predicted
    /// critical path (a level of proofs for children still being proved, one a merge level, then
    /// `deliver_margin_ms`).
    fn log_cap(&mut self, now: Ms, why: &str, target: Option<(Ms, Ms)>, covered: usize) {
        let step = self.cfg.predicted.b_internal_ms + self.cfg.predicted.b_top_ms + 2 * self.cfg.handoff_ms;
        let aim = target.map_or("-".into(), |(d, lead)| format!("{} lead_ms={lead}", d.saturating_sub(now)));
        let line = match self.last_plan {
            Some((_, levels, kids, transfers, proving)) => {
                let crit = (levels as u64 + (proving > 0) as u64) * step;
                format!(
                    "timing cut trigger={why} deadline_in_ms={aim} frontier_nodes={covered} cap_children={kids} proving={proving} transfers={transfers} levels={levels} crit_path_ms={crit} deliver_margin_ms={} predicted_root_ms={}",
                    self.cfg.deliver_margin_ms,
                    crit + self.cfg.deliver_margin_ms
                )
            }
            None => format!("timing cut trigger={why} deadline_in_ms={aim} frontier_nodes={covered} cap=none"),
        };
        self.timing.line(line);
    }

    // --------------------------------------------------------------- task DAG

    fn critical(&self, n: &BNode) -> bool {
        n.is_cap() && n.in_flight()
    }

    /// The order ready tasks are issued in (`Config::dispatch_order`, `docs/dispatch-order.md`).
    /// `LeafFirst`, the default: tasks under a pending cap first, longest remaining chain first
    /// (Hu 1961); then by class, then by the estimated chain above the node (sub-bundles first).
    /// `DeadlineAware`: every task of a tree a cap in flight is planned over first, the tree planned
    /// first (the earliest deadline) first, the longest chain to its root inside it.
    /// The task id breaks ties, so a task re-queued after its lease ran out keeps its place.
    fn priority(&self, t: &Task) -> (u8, Reverse<Ms>, Reverse<u8>, Reverse<u8>, TaskId) {
        let n = &self.nodes[&t.node];
        let p = &self.cfg.predicted;
        let within = match t.kind {
            TaskKind::BTop => p.b_top_ms,
            _ => p.b_internal_ms + p.b_top_ms,
        };
        if self.cfg.dispatch_order == DispatchOrder::DeadlineAware {
            if let Some((planned, levels)) = self.cap_tree_of(n) {
                // "Longest chain" counts merge levels from this node up to the tree's root, two
                // proofs a level (an Internal before its node's Top), not predicted times.
                let chain = 2 * levels + if t.kind == TaskKind::BTop { 0 } else { 1 };
                // Earliest planned root first. The slot is a `Reverse` for the other orders (largest
                // remaining chain first), so `Ms::MAX - planned` there sorts as `planned` ascending.
                return (0, Reverse(Ms::MAX - planned), Reverse(chain), Reverse(0), t.id);
            }
        }
        // In `DeadlineAware` mode a critical node always has a cap tree (itself), so it returned above:
        // the `critical` arm below is unreachable there and only orders `LeafFirst` and `MergeFirst`.
        let pending = match self.cfg.dispatch_order {
            DispatchOrder::CapTreeFirst => self.cap_tree_remaining(n),
            _ => self.critical(n).then_some(n.remaining_ms),
        };
        if let Some(rem) = pending {
            return (0, Reverse(rem + within), Reverse(0), Reverse(0), t.id);
        }
        let top = t.kind == TaskKind::BTop;
        match self.cfg.dispatch_order {
            DispatchOrder::MergeFirst => (1, Reverse(0), Reverse(n.class), Reverse(2 * n.depth + top as u8), t.id),
            _ => {
                let height = 2 * (params::BUNDLE_DEPTH_MAX - n.depth) + if top { 1 } else { 2 };
                (1, Reverse(0), Reverse(n.class), Reverse(height), t.id)
            }
        }
    }

    /// `DeadlineAware`: when a cap merge in flight is this node or above it, when the tree's root
    /// was planned and the merge levels from this node up to it. `planned` is the topmost
    /// ancestor's `created_ms` (the cut's or trigger's cap root, made at the plan), not the nearest
    /// cap's: every cap merge of one plan is made at the same time, and a tree reused from an
    /// earlier plan (`cap_memo`) keeps its older time, which is its earlier deadline.
    fn cap_tree_of(&self, n: &BNode) -> Option<(Ms, u8)> {
        let (mut x, mut levels, mut capped) = (n, 0u8, false);
        loop {
            capped |= self.critical(x);
            match x.parent.and_then(|p| self.nodes.get(&p)) {
                Some(p) => {
                    x = p;
                    levels += 1;
                }
                None => return capped.then_some((x.created_ms, levels)),
            }
        }
    }

    /// `CapTreeFirst`: the predicted chain from this node's completion to its cap root's, when a cap
    /// merge in flight is this node or above it (one merge level a step up to the nearest one).
    fn cap_tree_remaining(&self, n: &BNode) -> Option<Ms> {
        let step = self.cfg.predicted.b_internal_ms + self.cfg.predicted.b_top_ms + 2 * self.cfg.handoff_ms;
        let (mut x, mut levels) = (n, 0);
        loop {
            if self.critical(x) {
                return Some(x.remaining_ms + levels * step);
            }
            x = self.nodes.get(&x.parent?)?;
            levels += 1;
        }
    }

    /// When a lease runs out: its deadline, or once its proof is in, the deadline plus
    /// [`RECEIVED_BACKSTOP_MS`] (a verdict that never comes, a proof dropped by a full queue).
    fn lease_end(l: &crate::node::Lease) -> Ms {
        if l.received { l.deadline_ms + RECEIVED_BACKSTOP_MS } else { l.deadline_ms }
    }

    fn expire_leases(&mut self, now: Ms) {
        let ids: Vec<TaskId> = self.leased.iter().copied().collect();
        for id in ids {
            let mut voids = Vec::new();
            let t = self.tasks.get_mut(&id).unwrap();
            let node = t.node;
            let (kind, depth) = (t.kind, self.nodes.get(&node).map_or(0, |n| n.depth));
            for (i, l) in t.leases.iter_mut().enumerate().filter(|(_, l)| !l.expired && !l.released && Self::lease_end(l) <= now) {
                l.expired = true;
                l.timed_out = true;
                self.stats.leases_expired += 1;
                self.timing.lease_expired(l.miner.0, kind, depth, now.saturating_sub(l.issued_ms), Self::lease_end(l).saturating_sub(l.issued_ms));
                self.notices.push(Notice { task: id, miner: l.miner, kind: NoticeKind::Expired, copy: i as u32 });
                if let Some(m) = self.miners.get_mut(&l.miner) {
                    m.missed += 1;
                }
                voids.extend(l.desig);
            }
            if t.paired() {
                // L2: the expired member is reissued, which voids its pair.
                for d in voids {
                    self.void_desig(now, node, d, true);
                }
                self.refresh_pair(node);
            } else if t.state == TaskState::Ready && t.active() == 0 {
                self.requeue(id);
            }
        }
    }

    /// Prover liveness (`Config::miner_silence_ms`, docs/task-protocol.md §3.7): every miner not
    /// heard from within the deadline is gone. Each lease it holds without a proof in hand is
    /// released now and its task re-queued, as [`Self::remove_miner`] does, with these differences:
    /// - the lease is not `timed_out` (the task was not slow, so its next copy's lease does not
    ///   double, C-23);
    /// - the miner stays registered, so any later call brings it back with its registration;
    /// - its card slots (`busy`, `busy_a`) are kept: its card may still be proving those tasks, so
    ///   a prover that was only cut off briefly is not handed a full new set on top of them. Each
    ///   slot frees when its proof arrives or the released lease's original end passes
    ///   ([`Self::free_silent_slots`]). This leaves a held early-Top slot (`reserved`) alone, but
    ///   [`Self::void_desig`] frees it when its pair is voided: when the release voids a pair whose
    ///   A member this miner held, or when the Internals verify while it is gone
    ///   ([`Self::issue_early_top`]);
    /// - it is not counted `missed`: a relay or tunnel hiccup would otherwise rank down every
    ///   prover behind it.
    ///
    /// A proof it sends later is judged as one after expiry: an Internal that verifies first still
    /// counts (D-4), once; a voided pair member is refused `Expired`.
    fn release_silent(&mut self, now: Ms) {
        let limit = self.cfg.miner_silence_ms;
        if limit == 0 || now < self.silence_due {
            return;
        }
        let silent: BTreeSet<MinerId> = self.miners.values().filter(|m| !m.gone && now.saturating_sub(m.last_seen_ms) > limit).map(|m| m.info.id).collect();
        // The next time any miner still counted live can pass the deadline (`miner_seen` only moves
        // it later): until then the check is skipped.
        self.silence_due = self.miners.values().filter(|m| !m.gone && !silent.contains(&m.info.id)).map(|m| m.last_seen_ms + limit + 1).min().unwrap_or(Ms::MAX);
        if silent.is_empty() {
            return;
        }
        let live = |l: &crate::node::Lease| silent.contains(&l.miner) && !l.released && !l.expired && !l.received;
        let held: Vec<TaskId> = self.leased.iter().copied().filter(|t| self.tasks[t].leases.iter().any(live)).collect();
        let holders: BTreeSet<MinerId> = held.iter().flat_map(|t| self.tasks[t].leases.iter().filter(|l| live(l)).map(|l| l.miner)).collect();
        for id in &silent {
            let m = self.miners.get_mut(id).unwrap();
            // Gone until heard from: offered nothing (an idle one is offered nothing anyway).
            m.gone = true;
            if holders.contains(id) {
                self.stats.miners_gone += 1;
            }
        }
        // Observability only: the leases released from each silent miner, by kind.
        let mut released: BTreeMap<MinerId, BTreeMap<String, u64>> = BTreeMap::new();
        for t in held {
            let mut voids = Vec::new();
            let task = self.tasks.get_mut(&t).unwrap();
            let label = crate::timing::kind_label(task.kind, self.nodes.get(&task.node).map_or(0, |n| n.depth));
            for (i, l) in task.leases.iter_mut().enumerate().filter(|(_, l)| live(l)) {
                *released.entry(l.miner).or_default().entry(label.clone()).or_default() += 1;
                l.released = true;
                l.expired = true;
                self.stats.leases_released_silent += 1;
                self.notices.push(Notice { task: t, miner: l.miner, kind: NoticeKind::Expired, copy: i as u32 });
                self.silent_slots.insert((l.miner, t), Self::lease_end(l));
                voids.extend(l.desig);
            }
            let node = task.node;
            if task.paired() {
                // L2: the member is reissued, which voids its pair; `refresh_pair` moves the
                // long-poll sequence when the pair's tasks are ready again.
                for d in voids {
                    self.void_desig(now, node, d, true);
                }
                self.refresh_pair(node);
            } else if task.state == TaskState::Ready && task.active() == 0 {
                self.requeue(t);
            }
        }
        for id in &silent {
            let m = &self.miners[id];
            let kinds = released.get(id);
            let n: u64 = kinds.map_or(0, |k| k.values().sum());
            let list = kinds.map_or("-".into(), |k| k.iter().map(|(l, c)| format!("{l}:{c}")).collect::<Vec<_>>().join(","));
            self.timing.line(format!(
                "liveness gone miner={} payout_id={} silent_ms={} leases_released={n} kinds={list}",
                id.0,
                crate::timing::payout_id(&m.info.payout),
                now.saturating_sub(m.last_seen_ms)
            ));
            if holders.contains(id) {
                self.timing.miner_gone(n);
            }
        }
    }

    /// The card slots of leases released for silence whose original end has passed are free again,
    /// unless the miner holds a live copy of that task again.
    fn free_silent_slots(&mut self, now: Ms) {
        if self.silent_slots.first_key_value().is_none() {
            return;
        }
        let due: Vec<(MinerId, TaskId)> = self.silent_slots.iter().filter(|(_, end)| **end <= now).map(|(k, _)| *k).collect();
        for (mid, tid) in due {
            self.silent_slots.remove(&(mid, tid));
            let again = self.tasks.get(&tid).is_some_and(|t| t.leases.iter().any(|l| l.miner == mid && !l.released && !l.expired));
            if let Some(m) = self.miners.get_mut(&mid).filter(|_| !again) {
                m.busy.remove(&tid);
                m.busy_a.remove(&tid);
            }
        }
    }

    /// The inputs of a node: its leaves' digests, or its children's digests (children are proven).
    pub fn inputs(&self, id: NodeId) -> Vec<B32> {
        let n = &self.nodes[&id];
        if n.is_sub() {
            n.leaves.iter().map(|l| l.lpi).collect()
        } else {
            n.kids.iter().map(|k| self.nodes[k].bound.as_ref().unwrap().digest).collect()
        }
    }

    /// The six cells of a proven node.
    pub fn cells_of(&self, id: NodeId) -> Cells {
        let n = &self.nodes[&id];
        statement::node_cells(&n.bound.as_ref().unwrap().tree, &self.inputs(id), n.mode)
    }

    /// The statement of an Internal copy over half `h` of node `id` for the prover of `script`.
    pub fn internal_statement(&self, id: NodeId, h: u8, script: &[u8]) -> B32 {
        let n = &self.nodes[&id];
        let r = statement::half_range(n.arity(), h).expect("an Internal task exists only for an occupied half");
        let cell = statement::rec_cell(script);
        if n.is_sub() {
            let l: Vec<B32> = n.leaves[r].iter().map(|l| l.lpi).collect();
            statement::internal_statement(Half::Leaves(&l), &cell)
        } else {
            let c: Vec<Cells> = n.kids[r].iter().map(|k| self.cells_of(*k)).collect();
            statement::internal_statement(Half::Children(&c), &cell)
        }
    }

    /// The tree and digest of node `id` with the Internal records it has and `a`, `t` in slots A, T.
    pub fn bind_pair(&self, id: NodeId, a: &Script, t: &Script) -> statement::Bound {
        self.bind_records(id, Records { a: a.clone(), i: self.nodes[&id].recs.i.clone(), t: t.clone() })
    }

    /// The tree and digest of node `id` with record list `recs`.
    pub fn bind_records(&self, id: NodeId, recs: Records) -> statement::Bound {
        let n = &self.nodes[&id];
        let lpis: Vec<B32> = n.leaves.iter().map(|l| l.lpi).collect();
        if n.is_sub() {
            statement::bind_sub(&lpis, &recs, n.mode)
        } else {
            let kids = n.kids.iter().map(|k| self.nodes[k].bound.as_ref().unwrap().tree.clone()).collect();
            statement::bind_merge(kids, &lpis, &recs, n.mode)
        }
    }

    /// Pushes one copy of a task to a miner, held to `statement`.
    fn issue(&mut self, now: Ms, tid: TaskId, mid: MinerId, speculative: bool, script: Script, statement: B32, desig: Option<u32>) -> Assignment {
        let (predicted, rtt) = {
            let m = self.miners.get_mut(&mid).unwrap();
            m.busy.insert(tid);
            if self.tasks[&tid].kind == TaskKind::A {
                m.busy_a.insert(tid);
            }
            m.last_assigned_ms = now;
            (m.predicted(self.tasks[&tid].kind), m.info.rtt_ms)
        };
        // Decision C-27: the lease is sized from the larger of the miner's own average and the
        // configured prediction for the kind, so a few fast proofs cannot shrink it under the kind's mean.
        let floor = if self.cfg.lease_kind_floor { Self::kind_time(&self.cfg.predicted, self.tasks[&tid].kind) } else { 0 };
        let predicted = predicted.max(floor);
        self.known_payees.insert(script.clone());
        // Predicted proof time x 1.5 (D-2), plus the round trip and the hand-off the proof travels through.
        // Decision C-23: each earlier copy of this task that ran out doubles the lease (up to
        // 2^lease_growth_max), so a task whose true time exceeds any prediction still completes.
        let grown = self.tasks[&tid].leases.iter().filter(|l| l.timed_out).count().min(self.cfg.lease_growth_max as usize) as u32;
        let deadline_ms = now + (predicted * self.cfg.lease_permille / 1000) * (1u64 << grown) + 2 * rtt + self.cfg.handoff_ms;
        let (node, kind, copy) = {
            let t = self.tasks.get_mut(&tid).unwrap();
            if !t.leases.is_empty() && !speculative && !t.paired() {
                self.stats.reassigned += 1;
            }
            let copy = t.leases.len() as u32;
            t.leases.push(Lease { miner: mid, script: script.clone(), statement, desig, issued_ms: now, deadline_ms, speculative, expired: false, timed_out: false, released: false, received: false, received_ms: 0 });
            (t.node, t.kind, copy)
        };
        self.ready.remove(&tid);
        self.leased.insert(tid);
        self.stats.copies_issued += 1;
        if speculative {
            self.stats.speculative_issued += 1;
        }
        let n = &self.nodes[&node];
        Assignment { task: tid, miner: mid, node, kind, statement, desig, payout: script, depth: n.depth, class: n.class, arity: n.arity() as u8, auth_mode: n.mode, critical: self.critical(n), speculative, issued_ms: now, deadline_ms, copy }
    }

    /// C-28 gap 2: an Internal copy is announced with its own record cell; when its node's pair is
    /// designated, every live Internal copy of the node is sent the four cells of pair `d`.
    fn notify_records(&mut self, id: NodeId, d: u32) {
        let n = &self.nodes[&id];
        let cells = statement::record_cells(&n.desigs[d as usize].bound.tree);
        for tid in &n.tasks {
            let t = &self.tasks[tid];
            if !matches!(t.kind, TaskKind::BInternal(_)) {
                continue;
            }
            // A verified Internal's prover is told too: the list names its record.
            let to: Vec<(MinerId, u32)> = match (t.state, t.done_by) {
                (TaskState::Done, Some(m)) => t.leases.iter().rposition(|l| l.miner == m).map(|i| (m, i as u32)).into_iter().collect(),
                _ => t.leases.iter().enumerate().filter(|(_, l)| !l.released && !l.expired).map(|(i, l)| (l.miner, i as u32)).collect(),
            };
            for (miner, copy) in to {
                self.notices.push(Notice { task: *tid, miner, kind: NoticeKind::Records(cells), copy });
            }
        }
    }

    /// An Internal copy: its statement binds the miner's own record cell, fixed at issue (L2).
    fn assign_internal(&mut self, now: Ms, tid: TaskId, mid: MinerId, speculative: bool) -> Assignment {
        let script = self.miners[&mid].info.payout.clone();
        let (node, kind) = (self.tasks[&tid].node, self.tasks[&tid].kind);
        let TaskKind::BInternal(h) = kind else { unreachable!("assign_internal on {kind:?}") };
        let stmt = self.internal_statement(node, h, &script);
        if !speculative && !self.tasks[&tid].leases.is_empty() {
            // A reissue (C-22): the Internal's cell is the new copy's, so an early pair bound to
            // another cell is void.
            self.void_early(now, node, h, &script);
        }
        let a = self.issue(now, tid, mid, speculative, script, stmt, None);
        if self.cfg.early_a && !speculative {
            self.early_wait.insert(node);
        }
        a
    }

    /// Voids every live early pair of `id` bound to a cell other than `script`'s in half `h` (C-22).
    fn void_early(&mut self, now: Ms, id: NodeId, h: u8, script: &Script) {
        let Some(n) = self.nodes.get(&id) else { return };
        let ds: Vec<u32> = n.desigs.iter().enumerate().filter(|(_, d)| !d.void && d.early.as_ref().is_some_and(|e| &e.i[h as usize & 1] != script)).map(|(i, _)| i as u32).collect();
        for d in ds {
            self.stats.early_a_voids += 1;
            self.void_desig(now, id, d, true);
        }
    }

    /// The Internal scripts of node `id` as now issued: a verified Internal's, else the latest live
    /// non-speculative copy's. `None` while an Internal has no live copy.
    fn early_cells(&self, id: NodeId) -> Option<([Script; 2], Vec<(Ms, MinerId, TaskId)>)> {
        let n = &self.nodes[&id];
        let mut i = n.recs.i.clone();
        let mut provers = Vec::new();
        for tid in &n.tasks {
            let t = &self.tasks[tid];
            let TaskKind::BInternal(h) = t.kind else { continue };
            if t.state == TaskState::Done {
                continue;
            }
            let l = t.leases.iter().rev().find(|l| !l.speculative && !l.expired && !l.released)?;
            i[h as usize & 1] = l.script.clone();
            provers.push((l.deadline_ms, l.miner, *tid));
        }
        Some((i, provers))
    }

    /// Early A (C-22): with every Internal of node `id` issued and not all verified, designate its
    /// (A, Top) pair now: the A task goes to an idle A prover; the Top is held for the Internal
    /// prover predicted to finish last, and issued to it when the Internals verify.
    fn try_early_a(&mut self, now: Ms, id: NodeId) -> Option<Assignment> {
        self.try_early_a_for(now, id, None)
    }

    /// [`Self::try_early_a`]; with `puller`, a pull miner holding the node's Internals takes both members
    /// itself (a pull miner is never in `views`, and its Internal cannot be proved before the records
    /// are designated, C-28: without this a lone pull miner waits forever; M2 devnet).
    fn try_early_a_for(&mut self, now: Ms, id: NodeId, puller: Option<MinerId>) -> Option<Assignment> {
        let n = self.nodes.get(&id)?;
        if !self.cfg.early_a || n.state != NodeState::Open || n.tasks.is_empty() || self.live_desigs(id) > 0 {
            self.early_wait.remove(&id);
            return None;
        }
        let (ta, _) = self.pair_tasks(id);
        if self.tasks[&ta].state != TaskState::Blocked {
            self.early_wait.remove(&id);
            return None;
        }
        let Some((cells, provers)) = self.early_cells(id) else {
            self.early_wait.remove(&id);
            return None;
        };
        // The prover whose Internal lease ends last: the Top follows its own Internal.
        // With the slot held (C-22 `early_a_hold`), only a prover still proving its Internal qualifies:
        // its slot passes from the Internal to the Top. One whose card is already free (its proof on
        // the way) may have other work by now, and the Top would wait behind it past its lease (C-26).
        let hold = self.cfg.early_a_hold;
        let mt = provers
            .iter()
            .cloned()
            .filter(|(_, m, tid)| self.miners.get(m).is_some_and(|x| !x.gone && now.saturating_sub(x.last_seen_ms) <= self.cfg.miner_gone_ms && x.can(TaskKind::BTop) && (!hold || x.busy.contains(tid))))
            .max_by_key(|(dl, m, _)| (*dl, Reverse(*m)))
            .map(|(_, m, _)| m);
        let (mt, ma) = if let Some(p) = puller {
            let ok = provers.iter().any(|(_, m, _)| *m == p) && self.miners.get(&p).is_some_and(|x| x.can(TaskKind::A) && x.can(TaskKind::BTop));
            if !ok {
                return None;
            }
            (p, p)
        } else {
            let Some(mt) = mt else {
                self.early_wait.remove(&id);
                return None;
            };
            let idle = self.views(now, TaskKind::A, &[mt]);
            (mt, self.placement.choose(&self.task_view(&self.tasks[&ta]), &idle)?)
        };
        self.early_wait.remove(&id);
        let (sa, st) = (self.miners[&ma].info.payout.clone(), self.miners[&mt].info.payout.clone());
        let bound = self.bind_records(id, Records { a: sa.clone(), i: cells.clone(), t: st.clone() });
        let digest = bound.digest;
        let n = self.nodes.get_mut(&id).unwrap();
        let d = n.desigs.len() as u32;
        n.desigs.push(Desig { a: sa.clone(), t: st, bound, proof_a: None, proof_t: None, void: false, speculative: false, early: Some(EarlyDesig { i: cells, top_miner: mt, top_issued: false }) });
        self.stats.pairs_issued += 1;
        self.stats.early_a_pairs += 1;
        self.notify_records(id, d);
        if self.cfg.early_a_hold {
            self.miners.get_mut(&mt).unwrap().reserved += 1;
        }
        Some(self.issue(now, ta, ma, false, sa, digest, Some(d)))
    }

    /// The Internals of node `id` are verified: its live early pair's Top goes to the designated
    /// miner (into the outbox, handed out by the next `poll`).
    fn issue_early_top(&mut self, now: Ms, id: NodeId) {
        let Some(d) = self.nodes[&id].desigs.iter().position(|x| !x.void && x.early.as_ref().is_some_and(|e| !e.top_issued)) else { return };
        let d = d as u32;
        let (mt, st, digest) = {
            let x = &self.nodes[&id].desigs[d as usize];
            (x.early.as_ref().unwrap().top_miner, x.t.clone(), x.bound.digest)
        };
        let hold = self.cfg.early_a_hold;
        let here = self.miners.get(&mt).is_some_and(|m| !m.gone && (!hold || m.reserved > 0) && m.can(TaskKind::BTop));
        if !here {
            self.stats.early_top_gone += 1;
            self.void_desig(now, id, d, true);
            return;
        }
        let m = self.miners.get_mut(&mt).unwrap();
        if hold {
            m.reserved -= 1;
        } else if !m.idle() {
            // Not held: the Top waits until its miner is idle (`place`).
            self.top_queue.insert(id);
            return;
        }
        self.top_queue.remove(&id);
        self.nodes.get_mut(&id).unwrap().desigs[d as usize].early.as_mut().unwrap().top_issued = true;
        let (_, tt) = self.pair_tasks(id);
        let mut a = self.issue(now, tt, mt, false, st, digest, Some(d));
        // The miner may have been announced tasks beyond its slots since its slot was held (C-28):
        // the Top waits behind them on its card, so its lease covers them as theirs do.
        self.extend_prepared(&mut a);
        if self.miners.get(&mt).is_some_and(|m| m.info.push) {
            self.outbox.push(a);
        } else {
            self.pull_box.push(a);
        }
    }

    /// The A and Top tasks of node `id` designated together (L2): the record list is complete, so
    /// both copies are held to one digest. Returns `[A, Top]`.
    fn issue_pair(&mut self, now: Ms, id: NodeId, ma: MinerId, mt: MinerId, speculative: bool) -> [Assignment; 2] {
        let (sa, st) = (self.miners[&ma].info.payout.clone(), self.miners[&mt].info.payout.clone());
        let bound = self.bind_pair(id, &sa, &st);
        let digest = bound.digest;
        let (ta, tt) = self.pair_tasks(id);
        let n = self.nodes.get_mut(&id).unwrap();
        let d = n.desigs.len() as u32;
        n.desigs.push(Desig { a: sa.clone(), t: st.clone(), bound, proof_a: None, proof_t: None, void: false, speculative, early: None });
        self.stats.pairs_issued += 1;
        if speculative {
            self.stats.pairs_speculative += 1;
        }
        self.notify_records(id, d);
        let mut t = self.issue(now, tt, mt, speculative, st, digest, Some(d));
        let mut a = self.issue(now, ta, ma, speculative, sa, digest, Some(d));
        if ma == mt {
            // One prover for both members proves them one after the other, in the order it chooses:
            // each lease also covers the other member's predicted time (decision C-24; before it only
            // the A lease did, and a miner proving the A first lost its Top lease at measured times).
            let more = self.miners[&mt].predicted(TaskKind::BTop).max(if self.cfg.lease_kind_floor { self.cfg.predicted.b_top_ms } else { 0 });
            a.deadline_ms += more;
            self.tasks.get_mut(&ta).unwrap().leases.last_mut().unwrap().deadline_ms += more;
            if self.cfg.pair_lease_both {
                let more = self.miners[&ma].predicted(TaskKind::A).max(if self.cfg.lease_kind_floor { self.cfg.predicted.a_ms } else { 0 });
                t.deadline_ms += more;
                self.tasks.get_mut(&tt).unwrap().leases.last_mut().unwrap().deadline_ms += more;
            }
        }
        [a, t]
    }

    fn kind_time(p: &TaskTimes, kind: TaskKind) -> Ms {
        match kind {
            TaskKind::A => p.a_ms,
            TaskKind::BInternal(_) => p.b_internal_ms,
            TaskKind::BTop => p.b_top_ms,
        }
    }

    fn pair_tasks(&self, id: NodeId) -> (TaskId, TaskId) {
        let n = &self.nodes[&id];
        let find = |k: TaskKind| *n.tasks.iter().find(|t| self.tasks[*t].kind == k).expect("an open node has its A and Top tasks");
        (find(TaskKind::A), find(TaskKind::BTop))
    }

    fn live_desigs(&self, id: NodeId) -> usize {
        self.nodes[&id].desigs.iter().filter(|d| !d.void).count()
    }

    /// Keeps the A and Top tasks of a node in the ready set exactly while the node needs a pair:
    /// its Internal proofs are verified, it is not proven, and no pair is live.
    fn refresh_pair(&mut self, id: NodeId) {
        let Some(n) = self.nodes.get(&id) else { return };
        if n.state != NodeState::Open || n.tasks.is_empty() {
            return;
        }
        let (ta, tt) = self.pair_tasks(id);
        let live = self.live_desigs(id) > 0;
        let mut woke = false;
        for tid in [ta, tt] {
            if self.tasks[&tid].state != TaskState::Ready {
                continue;
            }
            if live {
                self.ready.remove(&tid);
                self.leased.insert(tid);
            } else {
                self.leased.remove(&tid);
                woke |= self.ready.insert(tid);
            }
        }
        if woke {
            self.jobs_seq += 1;
        }
    }

    /// Voids pair `d` of node `id`: its copies are cancelled and its verified proofs discarded.
    /// `reissue`: one member is being reissued (L2); otherwise another pair proved the node.
    fn void_desig(&mut self, now: Ms, id: NodeId, d: u32, reissue: bool) {
        let Some(n) = self.nodes.get_mut(&id) else { return };
        let Some(x) = n.desigs.get_mut(d as usize) else { return };
        if x.void {
            return;
        }
        x.void = true;
        let held = x.early.as_mut().filter(|e| !e.top_issued).map(|e| {
            e.top_issued = true; // no longer held
            e.top_miner
        });
        let early = x.early.is_some();
        let had = [x.proof_a.take().is_some(), x.proof_t.take().is_some()];
        if let Some(m) = held.filter(|_| self.cfg.early_a_hold).and_then(|m| self.miners.get_mut(&m)) {
            m.reserved = m.reserved.saturating_sub(1);
        }
        if early && reissue && self.cfg.early_a {
            self.early_wait.insert(id);
        }
        let tree = x.bound.tree.clone();
        if reissue {
            self.stats.reissue_voids += 1;
        } else {
            self.stats.pairs_lost += 1;
        }
        let (ta, tt) = self.pair_tasks(id);
        for (i, tid) in [ta, tt].into_iter().enumerate() {
            let kind = self.tasks[&tid].kind;
            let t = self.tasks.get_mut(&tid).unwrap();
            for (ci, l) in t.leases.iter_mut().enumerate().filter(|(_, l)| l.desig == Some(d)) {
                if had[i] && l.released && !l.expired {
                    // The member that was verified: its proving time is lost.
                    if reissue {
                        self.stats.void_ms += l.deadline_ms.min(now).saturating_sub(l.issued_ms);
                    }
                    continue;
                }
                if !l.released {
                    l.released = true;
                    l.expired = true;
                    self.stats.void_copies += 1;
                    if reissue {
                        self.stats.void_ms += now.saturating_sub(l.issued_ms);
                    }
                    self.events.push(Event::CancelTask { task: tid, miner: l.miner });
                    self.notices.push(Notice { task: tid, miner: l.miner, kind: NoticeKind::Withdrawn, copy: ci as u32 });
                    if let Some(m) = self.miners.get_mut(&l.miner) {
                        m.busy.remove(&tid);
                        m.busy_a.remove(&tid);
                    }
                }
            }
            if had[i] {
                self.stats.void_proofs += 1;
                self.stats.void_work += statement::work(&tree, kind);
            }
        }
    }

    /// The A and Top tasks become ready once every Internal proof of the node is verified.
    fn unblock_pair(&mut self, now: Ms, id: NodeId) -> Vec<TaskId> {
        let n = &self.nodes[&id];
        let internals_done = n.tasks.iter().all(|t| !matches!(self.tasks[t].kind, TaskKind::BInternal(_)) || self.tasks[t].state == TaskState::Done);
        if !internals_done {
            return vec![];
        }
        let (ta, tt) = self.pair_tasks(id);
        let mut out = Vec::new();
        for tid in [ta, tt] {
            let t = self.tasks.get_mut(&tid).unwrap();
            if t.state == TaskState::Blocked {
                t.state = TaskState::Ready;
                out.push(tid);
            }
        }
        self.early_wait.remove(&id);
        self.issue_early_top(now, id);
        self.refresh_pair(id);
        out
    }

    fn views(&self, now: Ms, kind: TaskKind, skip: &[MinerId]) -> Vec<MinerView> {
        self.miners
            .values()
            .filter(|m| m.info.push && !m.gone && m.idle() && m.can(kind) && m.room(kind) && now.saturating_sub(m.last_seen_ms) <= self.cfg.miner_gone_ms && !skip.contains(&m.info.id))
            .map(|m| MinerView { id: m.info.id, predicted_ms: m.predicted(kind), rtt_ms: m.info.rtt_ms, relay: m.info.relay, fresh: now.saturating_sub(m.last_seen_ms) <= self.cfg.miner_fresh_ms, last_assigned_ms: m.last_assigned_ms, missed: m.missed })
            .collect()
    }

    fn task_view(&self, t: &Task) -> TaskView {
        let n = &self.nodes[&t.node];
        let sibling_relay = n.tasks.iter().filter(|x| **x != t.id).filter_map(|x| self.tasks[x].leases.last()).filter_map(|l| self.miners.get(&l.miner)).map(|m| m.info.relay).next();
        TaskView { kind: t.kind, critical: self.critical(n), depth: n.depth, class: n.class, sibling_relay }
    }

    /// Chooses the two provers of a pair for node `id`: the Top's first, then the A's (L2).
    /// `fixed` is a miner already chosen for one member (a pull). `None` when either is missing.
    fn choose_pair(&self, now: Ms, id: NodeId, fixed: Option<(TaskKind, MinerId)>, skip: &[MinerId]) -> Option<(MinerId, MinerId)> {
        let (ta, tt) = self.pair_tasks(id);
        let pick = |kind: TaskKind, tid: TaskId, also: &[MinerId]| {
            let mut sk = skip.to_vec();
            sk.extend_from_slice(also);
            let idle = self.views(now, kind, &sk);
            self.placement.choose(&self.task_view(&self.tasks[&tid]), &idle)
        };
        // A miner with one free slot cannot take both members.
        let one_slot = |m: MinerId| self.miners.get(&m).is_some_and(|x| x.free() <= 1);
        match fixed {
            Some((TaskKind::BTop, mt)) => {
                let a = if self.miners[&mt].can(TaskKind::A) && self.miners[&mt].room(TaskKind::A) && !one_slot(mt) { Some(mt) } else { pick(TaskKind::A, ta, &[mt]) };
                a.map(|a| (a, mt))
            }
            Some((_, ma)) => {
                let t = if self.miners[&ma].can(TaskKind::BTop) && self.miners[&ma].room(TaskKind::BTop) && !one_slot(ma) { Some(ma) } else { pick(TaskKind::BTop, tt, &[ma]) };
                t.map(|t| (ma, t))
            }
            None => {
                let mt = pick(TaskKind::BTop, tt, &[])?;
                let also: Vec<MinerId> = if one_slot(mt) { vec![mt] } else { vec![] };
                // No other A prover idle: the Top's prover takes both, one after the other.
                let ma = pick(TaskKind::A, ta, &also).or_else(|| (self.miners[&mt].can(TaskKind::A) && self.miners[&mt].prepared() < self.cfg.prepared_max as usize).then_some(mt))?;
                Some((ma, mt))
            }
        }
    }

    /// Push placement (D-2): every ready task, in priority order, to the miner the policy picks
    /// (an A or Top task with its partner, L2); then speculative duplicates on the critical path
    /// (D-5) while miners are idle: another copy of an Internal task, or another (A, Top) pair.
    fn place(&mut self, now: Ms) -> Vec<Assignment> {
        let mut out = Vec::new();
        let queued: Vec<NodeId> = std::mem::take(&mut self.top_queue).into_iter().collect();
        for id in queued {
            if self.nodes.get(&id).is_some_and(|n| n.state == NodeState::Open) {
                self.issue_early_top(now, id);
            }
        }
        out.append(&mut self.outbox);
        if !self.miners.values().any(|m| m.info.push && m.idle()) {
            return out;
        }
        let mut order: Vec<_> = self.ready.iter().map(|t| self.priority(&self.tasks[t])).collect();
        // Early A (C-22): a waiting node's A task, ordered as an Internal of its node.
        let waiting: Vec<NodeId> = self.early_wait.iter().copied().collect();
        let mut early: BTreeSet<TaskId> = BTreeSet::new();
        for id in waiting {
            if self.nodes.get(&id).is_some_and(|n| n.state == NodeState::Open && !n.tasks.is_empty()) {
                let (ta, _) = self.pair_tasks(id);
                early.insert(ta);
                if self.cfg.early_a_first {
                    order.push(self.priority(&self.tasks[&ta]));
                }
            } else {
                self.early_wait.remove(&id);
            }
        }
        // Only as many tasks as there are idle slots can go out: with a long queue, order just those
        // (twice over, for miners that cannot take a kind).
        let slots: usize = self.miners.values().filter(|m| m.info.push).map(|m| m.free()).sum();
        if order.len() > 2 * slots + 8 {
            order.select_nth_unstable(2 * slots + 7);
            order.truncate(2 * slots + 8);
        }
        order.sort();
        for key in order {
            let tid = key.4;
            if !self.miners.values().any(|m| m.info.push && m.idle()) {
                break;
            }
            if early.contains(&tid) {
                let node = self.tasks[&tid].node;
                if let Some(a) = self.try_early_a(now, node) {
                    out.push(a);
                }
                continue;
            }
            if !self.ready.contains(&tid) {
                continue; // went out with its partner
            }
            let t = &self.tasks[&tid];
            if t.paired() {
                let node = t.node;
                if let Some((ma, mt)) = self.choose_pair(now, node, None, &[]) {
                    out.extend(self.issue_pair(now, node, ma, mt, false));
                }
                continue;
            }
            let idle = self.views(now, t.kind, &[]);
            if idle.is_empty() {
                continue;
            }
            if let Some(mid) = self.placement.choose(&self.task_view(t), &idle) {
                let node = t.node;
                out.push(self.assign_internal(now, tid, mid, false));
                // Its partner Internal may already be out: the A task can go now (C-22).
                if self.cfg.early_a_first && self.early_wait.contains(&node) {
                    out.extend(self.try_early_a(now, node));
                }
            }
        }
        if !self.cfg.early_a_first {
            // Early A tasks fill the slots the ready tasks leave idle, in node priority order.
            let mut ids: Vec<_> = self.early_wait.iter().filter(|id| self.nodes.get(id).is_some_and(|n| n.state == NodeState::Open && !n.tasks.is_empty())).map(|id| self.priority(&self.tasks[&self.pair_tasks(*id).0])).collect();
            ids.sort();
            for key in ids {
                if !self.miners.values().any(|m| m.info.push && m.idle() && m.can(TaskKind::A)) {
                    break;
                }
                let node = self.tasks[&key.4].node;
                out.extend(self.try_early_a(now, node));
            }
        }
        if self.cfg.spec_dup_copies > 0 {
            let max = 1 + self.cfg.spec_dup_copies as usize;
            let mut dup: Vec<_> = self
                .leased
                .iter()
                .map(|t| &self.tasks[t])
                .filter(|t| t.state == TaskState::Ready && self.nodes[&t.node].depth >= self.cfg.spec_dup_min_depth)
                .filter(|t| match t.kind {
                    TaskKind::BInternal(_) => t.active() >= 1 && t.active() < max,
                    // A pair is duplicated through its Top (L2); the A task is not duplicated alone.
                    TaskKind::BTop => (1..max).contains(&self.live_desigs(t.node)),
                    TaskKind::A => false,
                })
                .map(|t| self.priority(t))
                .collect();
            dup.sort();
            for key in dup {
                let tid = key.4;
                let t = &self.tasks[&tid];
                let node = t.node;
                if t.paired() {
                    let (ta, tt) = self.pair_tasks(node);
                    let on: Vec<MinerId> = [ta, tt].iter().flat_map(|x| self.tasks[x].leases.iter().filter(|l| !l.released).map(|l| l.miner)).collect();
                    if let Some((ma, mt)) = self.choose_pair(now, node, None, &on) {
                        out.extend(self.issue_pair(now, node, ma, mt, true));
                    }
                    continue;
                }
                let on: Vec<MinerId> = t.leases.iter().filter(|l| !l.released).map(|l| l.miner).collect();
                let idle = self.views(now, t.kind, &on);
                if let Some(mid) = self.placement.choose(&self.task_view(t), &idle) {
                    out.push(self.assign_internal(now, tid, mid, true));
                }
            }
        }
        out
    }

    /// Timers, the assembler and push placement. Call after any other call, and when a timer is due
    /// ([`Bundler::next_timer`]). Returns the tasks pushed to miners, pair members a pull
    /// designated for push miners first.
    pub fn poll(&mut self, now: Ms) -> Vec<Assignment> {
        let before = self.jobs_seq;
        self.release_silent(now);
        self.free_silent_slots(now);
        self.expire_leases(now);
        self.assemble(now);
        let mut out = std::mem::take(&mut self.outbox);
        out.extend(self.place(now));
        if self.jobs_seq != before && !self.ready.is_empty() {
            self.events.push(Event::JobsReady { seq: self.jobs_seq });
        }
        out
    }

    /// Pull (D-2's fallback, `getbundletemplate`): up to `max` ready tasks for one miner, in priority
    /// order. An A or Top task is taken only with its partner designated at once (L2): the puller
    /// itself when it can take both, else an idle push miner, whose copy waits in the outbox for
    /// the next `poll`.
    pub fn pull(&mut self, now: Ms, mid: MinerId, max: usize, want: &dyn Fn(TaskKind, u8) -> bool) -> Vec<Assignment> {
        self.pull_ahead(now, mid, max, want, 0)
    }

    /// [`Self::pull`] that also announces up to `ahead` tasks beyond the miner's free slots
    /// (prepared, C-28), never more than `Config::prepared_max`. The wire's `getbundletemplate` uses
    /// it, so a miner that declares its slots is told its next tasks as soon as their inputs exist.
    pub fn pull_ahead(&mut self, now: Ms, mid: MinerId, max: usize, want: &dyn Fn(TaskKind, u8) -> bool, ahead: usize) -> Vec<Assignment> {
        self.miner_seen(now, mid, None);
        // Cheap unless a silence deadline has passed (`silence_due`).
        self.release_silent(now);
        self.free_silent_slots(now);
        self.expire_leases(now);
        self.assemble(now);
        let mut order: Vec<_> = self.ready.iter().map(|t| self.priority(&self.tasks[t])).collect();
        order.sort();
        let mut out = Vec::new();
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pull_box).into_iter().partition(|a| a.miner == mid);
        self.pull_box = rest;
        out.extend(mine);
        let prep = ahead.min(self.cfg.prepared_max as usize);
        for key in order {
            let Some(m) = self.miners.get(&mid) else { break };
            // C-28: a miner with no free slot may still be announced up to `prepared_max` tasks it
            // starts when a slot frees (prepared); beyond that the task waits for another miner.
            let idle = m.idle();
            if out.len() >= max || (!idle && m.prepared() >= prep) {
                break;
            }
            if !self.ready.contains(&key.4) {
                continue;
            }
            let t = &self.tasks[&key.4];
            let depth = self.nodes[&t.node].depth;
            if !m.can(t.kind) || (idle && !m.room(t.kind)) || !want(t.kind, depth) {
                continue;
            }
            if !t.paired() {
                let mut a = self.assign_internal(now, key.4, mid, false);
                self.extend_prepared(&mut a);
                out.push(a);
                continue;
            }
            let (node, kind) = (t.node, t.kind);
            // The puller takes both members when it wants and can take both and has room for two: free
            // slots, or announced ahead within `prepared_max` (C-28; each lease then covers the wait,
            // `extend_prepared`). Free slots alone would starve a reissued pair once miners are held
            // to their slots (`Config::undeclared_slots`): a busy puller rarely has two.
            let other = if kind == TaskKind::A { TaskKind::BTop } else { TaskKind::A };
            let ahead_room = prep.saturating_sub(m.prepared());
            let both = m.can(other) && want(other, depth) && out.len() + 2 <= max && ((idle && m.room(other) && m.free() >= 2) || (ahead_room > 0 && m.free() + ahead_room >= 2));
            let pair = if both { Some((mid, mid)) } else { self.choose_pair(now, node, Some((kind, mid)), &[]).filter(|(a, t)| *a != *t) };
            // A lone pull miner whose client asks for one system (or one task) at a time: no other
            // miner can take the partner, so it takes both; the partner is returned with this task
            // and held by the client for its next call (the M2 walk's `--held`). Without this
            // the pair is never issued and the tree stalls after the Internals.
            let pair = pair.or_else(|| (idle && m.can(other) && !self.other_miner_for(mid, other)).then_some((mid, mid)));
            let Some((ma, mt)) = pair else { continue };
            for mut a in self.issue_pair(now, node, ma, mt, false) {
                if a.miner == mid {
                    self.extend_prepared(&mut a);
                    out.push(a);
                } else {
                    self.outbox.push(a);
                }
            }
        }
        // Early pairs for this pull miner: nodes whose Internals it holds (C-22 for pull miners).
        let waiting: Vec<NodeId> = self.early_wait.iter().copied().collect();
        for id in waiting {
            if out.len() >= max {
                break;
            }
            // Not bounded by its slots (one A for each node whose Internals it holds, so the A is
            // proved beside them), but its lease covers what waits ahead of it on the card.
            if let Some(mut a) = self.try_early_a_for(now, id, Some(mid)) {
                self.extend_prepared(&mut a);
                out.push(a);
            }
        }
        out
    }

    /// Whether a miner other than `mid` could prove `kind`.
    fn other_miner_for(&self, mid: MinerId, kind: TaskKind) -> bool {
        self.miners.iter().any(|(id, m)| *id != mid && !m.gone && m.can(kind))
    }

    /// A copy issued beyond its miner's slots, or beyond its slots of the copy's system (prepared,
    /// C-28), starts only when slots free: its lease also covers one predicted task time for each
    /// such copy up to and including it ([`crate::node::Miner::waiting`]).
    fn extend_prepared(&mut self, a: &mut Assignment) {
        let Some(m) = self.miners.get(&a.miner) else { return };
        let k = m.waiting(a.kind) as u64;
        if k == 0 {
            return;
        }
        let floor = if self.cfg.lease_kind_floor { Self::kind_time(&self.cfg.predicted, a.kind) } else { 0 };
        let more = k * m.predicted(a.kind).max(floor);
        a.deadline_ms += more;
        if let Some(l) = self.tasks.get_mut(&a.task).and_then(|t| t.leases.last_mut()) {
            l.deadline_ms += more;
        }
        self.stats.prepared_issued += 1;
    }

    /// The next time `poll` has something to do without another call arriving, if any. Call `poll`
    /// first: this reports future timers only.
    pub fn next_timer(&self, now: Ms) -> Option<Ms> {
        let mut t: Option<Ms> = None;
        // A time already past is not a timer: what is due is acted on by the next call anyway.
        let mut put = |x: Ms| {
            if x > now {
                t = Some(t.map_or(x, |y: Ms| y.min(x)))
            }
        };
        let silence = self.cfg.miner_silence_ms;
        for end in self.silent_slots.values() {
            put(*end);
        }
        for id in &self.leased {
            for l in self.tasks[id].leases.iter().filter(|l| !l.expired && !l.released) {
                put(Self::lease_end(l));
                // Prover liveness: the holder's silence deadline (one past it: the rule is "longer than").
                if silence > 0 && !l.received {
                    if let Some(m) = self.miners.get(&l.miner).filter(|m| !m.gone) {
                        put(m.last_seen_ms + silence + 1);
                    }
                }
            }
        }
        for nf1 in &self.uncovered {
            if self.candidate_ok(nf1) {
                put(self.mempool.entries[nf1].received_ms + self.cfg.sub_wait_ms);
            }
        }
        let mut any_top = 0;
        for id in &self.tops {
            if let Some(n) = self.nodes.get(id).filter(|n| n.state == NodeState::Proven && n.parent.is_none()) {
                any_top += 1;
                if !n.is_cap() {
                    put(n.oldest_proven_ms + self.cfg.cap_max_wait_ms);
                }
            }
        }
        // T-1: the next deadline cut (and the deadline itself, after which the next one is due).
        if let Some((d, lead)) = self.next_cut_target(now) {
            // A cut time already reached is acted on by the next poll (an arrival polls), not a timer.
            put(d.saturating_sub(lead));
            put(d);
        }
        if any_top >= 2 && !self.deadline_active() {
            put(self.last_cap_ms + self.cfg.cap_interval_ms);
            put(self.last_cap_try_ms + self.cfg.cap_min_gap_ms);
        }
        t
    }

    /// `submitbundlework`: one proof of one task (one proof at a time).
    /// Each copy is held to its own statement: an Internal copy to its cell, an A or Top copy to its
    /// pair's digest (L2). Verifies inline; [`Self::admit_proof`] and [`Self::finish_proof`] are the
    /// same steps with the verification moved off the job loop (C-29, `crate::vpool`).
    pub fn submit_proof(&mut self, now: Ms, tid: TaskId, mid: MinerId, proof: Vec<u8>) -> WorkResult {
        self.miner_seen(now, mid, None);
        let (li, stmt, kind, desig) = match self.proof_precheck(tid, mid) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let (mode, depth) = { let n = &self.nodes[&self.tasks[&tid].node]; (n.mode, n.depth) };
        let ok = proof.len() as u64 <= params::PROOF_BYTES_MAX && self.v.verify_task_at(kind, mode, depth, &stmt, &proof);
        self.note_proof(now, tid, li, kind, depth, ok, None, None);
        if !ok {
            return self.proof_invalid(now, tid, mid, desig);
        }
        self.proof_valid(now, tid, mid, li, kind, desig, proof)
    }

    /// The first half of [`Self::submit_proof`] (C-29): every check but the proof's own. `Ok` is the
    /// job a verifier thread runs; `Err` the answer now (an oversize proof is invalid at once).
    pub fn admit_proof(&mut self, now: Ms, tid: TaskId, mid: MinerId, proof: Vec<u8>) -> Result<PendingProof, WorkResult> {
        self.miner_seen(now, mid, None);
        let (li, statement, kind, desig) = self.proof_precheck(tid, mid)?;
        if proof.len() as u64 > params::PROOF_BYTES_MAX {
            return Err(self.proof_invalid(now, tid, mid, desig));
        }
        // The proof is in: its lease stops running while the proof waits for its verdict, so a
        // verify queue under load does not expire it, void its pair and double the next copy's
        // lease (the compounding the 2026-12-08 record names).
        if let Some(l) = self.tasks.get_mut(&tid).and_then(|t| t.leases.get_mut(li)) {
            l.received = true;
            l.received_ms = now;
        }
        let (auth_mode, depth) = self.tasks.get(&tid).and_then(|t| self.nodes.get(&t.node)).map_or((0, 0), |n| (n.mode, n.depth));
        Ok(PendingProof { tid, mid, kind, statement, auth_mode, depth, proof })
    }

    /// The second half (C-29): the verifier's verdict on `p`. The checks of [`Self::admit_proof`] are
    /// made again, since the task may have moved while it was verified; a proof for a statement its
    /// miner no longer holds is refused as expired. A failed proof is voided: its lease is reopened
    /// (released), a pair member's pair is voided and reissued, and no payout record is kept.
    pub fn finish_proof(&mut self, now: Ms, p: PendingProof, ok: bool) -> WorkResult {
        self.finish_proof_timed(now, p, ok, None, None)
    }

    /// [`Self::finish_proof`] with the verify pool's wait for a worker and check time, for the
    /// timing lines.
    pub fn finish_proof_timed(&mut self, now: Ms, p: PendingProof, ok: bool, worker_wait_ms: Option<Ms>, check_ms: Option<Ms>) -> WorkResult {
        let (li, stmt, kind, desig) = match self.proof_precheck(p.tid, p.mid) {
            Ok(x) => x,
            Err(r) => return r,
        };
        self.note_proof(now, p.tid, li, p.kind, p.depth, ok, worker_wait_ms, check_ms);
        if stmt != p.statement || kind != p.kind {
            return WorkResult::Refused(WorkRefusal::Expired);
        }
        if !ok {
            return self.proof_invalid(now, p.tid, p.mid, desig);
        }
        self.proof_valid(now, p.tid, p.mid, li, kind, desig, p.proof)
    }

    /// Hand a proof to `pool` (C-29). `Ok(None)`: queued, the verdict comes from
    /// [`Self::apply_verdicts`]; `Ok(Some(r))`: answered now; `Err(p)`: the queue is full, nothing
    /// changed but the miner's last-seen time, and the caller retries `p` later (never blocks).
    pub fn submit_proof_queued(&mut self, now: Ms, tid: TaskId, mid: MinerId, proof: Vec<u8>, pool: &impl crate::vpool::VerdictSource) -> Result<Option<WorkResult>, PendingProof> {
        match self.admit_proof(now, tid, mid, proof) {
            Err(r) => Ok(Some(r)),
            Ok(p) => pool.try_submit(p).map(|()| None),
        }
    }

    /// Apply every verdict `pool` has finished (C-29), in arrival order; never waits.
    pub fn apply_verdicts(&mut self, now: Ms, pool: &impl crate::vpool::VerdictSource) -> Vec<(TaskId, MinerId, WorkResult)> {
        pool.drain()
            .into_iter()
            .map(|v| {
                let (tid, mid) = (v.job.tid, v.job.mid);
                let (w, c) = (v.waited.as_millis() as Ms, v.took.as_millis() as Ms);
                (tid, mid, self.finish_proof_timed(now, v.job, v.ok, Some(w), Some(c)))
            })
            .collect()
    }

    /// The timing line of one proof's verdict (see [`crate::timing`]).
    #[allow(clippy::too_many_arguments)]
    fn note_proof(&mut self, now: Ms, tid: TaskId, li: usize, kind: TaskKind, depth: u8, ok: bool, worker_wait_ms: Option<Ms>, check_ms: Option<Ms>) {
        let Some(t) = self.tasks.get(&tid) else { return };
        let cap = self.nodes.get(&t.node).is_some_and(|n| n.is_cap());
        // A proof verified inline (`submit_proof`) is received and checked at once.
        let lease = t.leases.get(li);
        let received = |l: &crate::node::Lease| if l.received { l.received_ms } else { now };
        let timing = crate::timing::ProofTiming {
            prove_ms: lease.map(|l| received(l).saturating_sub(l.issued_ms)),
            to_checked_ms: lease.map(|l| now.saturating_sub(received(l))),
            worker_wait_ms,
            check_ms,
        };
        self.timing.proof(lease.map_or(u32::MAX, |l| l.miner.0), kind, depth, cap, ok, timing);
    }

    fn proof_precheck(&mut self, tid: TaskId, mid: MinerId) -> Result<(usize, B32, TaskKind, Option<u32>), WorkResult> {
        let Some(t) = self.tasks.get(&tid) else { return Err(WorkResult::Refused(WorkRefusal::Unknown)) };
        let node = t.node;
        match self.nodes.get(&node).map(|n| n.state) {
            None => return Err(WorkResult::Refused(WorkRefusal::Unknown)),
            Some(NodeState::Dead(_)) => {
                self.release(tid, mid);
                return Err(WorkResult::Refused(WorkRefusal::Dead));
            }
            _ => {}
        }
        match t.state {
            TaskState::Done => {
                self.release(tid, mid);
                return Err(WorkResult::Refused(WorkRefusal::Duplicate));
            }
            TaskState::Cancelled => return Err(WorkResult::Refused(WorkRefusal::Expired)),
            _ => {}
        }
        // The miner's latest copy of this task.
        let Some(li) = t.leases.iter().rposition(|l| l.miner == mid) else { return Err(WorkResult::Refused(WorkRefusal::Unknown)) };
        let (stmt, kind, desig) = (t.leases[li].statement, t.kind, t.leases[li].desig);
        if let Some(d) = desig {
            let x = &self.nodes[&node].desigs[d as usize];
            if x.void {
                // Its pair was voided by a reissue (L2) or beaten by another pair.
                self.release(tid, mid);
                return Err(WorkResult::Refused(WorkRefusal::Expired));
            }
            if (if kind == TaskKind::A { &x.proof_a } else { &x.proof_t }).is_some() {
                return Err(WorkResult::Refused(WorkRefusal::Duplicate));
            }
        }
        Ok((li, stmt, kind, desig))
    }

    fn proof_invalid(&mut self, now: Ms, tid: TaskId, mid: MinerId, desig: Option<u32>) -> WorkResult {
        self.stats.invalid_proofs += 1;
        if let Some(m) = self.miners.get_mut(&mid) {
            m.invalid += 1;
            m.missed += 2; // D-7: no critical-path task for a while
        }
        let node = self.tasks[&tid].node;
        self.release(tid, mid);
        if let Some(d) = desig {
            // The member must be proved again by someone else: a reissue, which voids the pair.
            self.void_desig(now, node, d, true);
            self.refresh_pair(node);
        }
        WorkResult::Refused(WorkRefusal::Invalid)
    }

    #[allow(clippy::too_many_arguments)]
    fn proof_valid(&mut self, now: Ms, tid: TaskId, mid: MinerId, li: usize, kind: TaskKind, desig: Option<u32>, proof: Vec<u8>) -> WorkResult {
        let node = self.tasks[&tid].node;
        let lease = self.tasks[&tid].leases[li].clone();
        if lease.expired {
            self.stats.late_accepted += 1;
        }
        if let Some(m) = self.miners.get_mut(&mid) {
            let travel = self.cfg.handoff_ms + m.info.rtt_ms;
            m.observe(kind, now.saturating_sub(lease.issued_ms).saturating_sub(travel).max(1));
            m.done += 1;
            m.missed = m.missed.saturating_sub(1);
        }
        self.stats.tasks_done += 1;
        let mut unlocked = Vec::new();
        let mut node_proven = false;
        match (kind, desig) {
            (TaskKind::BInternal(h), _) => {
                // First verified wins (D-6); its cell is the node's record in slot I1 or I2.
                let t = self.tasks.get_mut(&tid).unwrap();
                t.state = TaskState::Done;
                t.proof = Some(proof);
                t.done_by = Some(mid);
                self.nodes.get_mut(&node).unwrap().recs.i[h as usize & 1] = lease.script.clone();
                self.release(tid, mid);
                self.cancel_task(tid);
                // Another copy than the one an early pair was bound to won (C-22).
                self.void_early(now, node, h, &lease.script);
                unlocked.extend(self.unblock_pair(now, node));
            }
            (_, Some(d)) => {
                {
                    let t = self.tasks.get_mut(&tid).unwrap();
                    t.leases[li].released = true;
                }
                if let Some(m) = self.miners.get_mut(&mid) {
                    m.busy.remove(&tid);
                    m.busy_a.remove(&tid);
                }
                let x = &mut self.nodes.get_mut(&node).unwrap().desigs[d as usize];
                if kind == TaskKind::A {
                    x.proof_a = Some(proof);
                } else {
                    x.proof_t = Some(proof);
                }
                if x.proof_a.is_some() && x.proof_t.is_some() {
                    node_proven = true;
                    unlocked.extend(self.pair_proven(now, node, d));
                }
            }
            _ => unreachable!("an A or Top copy belongs to a pair"),
        }
        WorkResult::Accepted { unlocked, node_proven }
    }

    /// Pair `d` of node `id` has both proofs: the node is proven with its record list; every
    /// other pair is voided (speculative losers).
    fn pair_proven(&mut self, now: Ms, id: NodeId, d: u32) -> Vec<TaskId> {
        let others: Vec<u32> = self.nodes[&id].desigs.iter().enumerate().filter(|(i, x)| *i as u32 != d && !x.void).map(|(i, _)| i as u32).collect();
        for o in others {
            self.void_desig(now, id, o, false);
        }
        let (ta, tt) = self.pair_tasks(id);
        let x = self.nodes[&id].desigs[d as usize].clone();
        for (tid, p, script) in [(ta, x.proof_a.clone(), &x.a), (tt, x.proof_t.clone(), &x.t)] {
            let t = self.tasks.get_mut(&tid).unwrap();
            t.state = TaskState::Done;
            t.proof = p;
            t.done_by = t.leases.iter().find(|l| l.desig == Some(d)).map(|l| l.miner);
            if !t.leases.iter().any(|l| l.desig == Some(d) && &l.script == script) {
                self.stats.tasks_done_unpaid_on_chain += 1;
            }
            self.ready.remove(&tid);
            self.leased.remove(&tid);
        }
        let n = self.nodes.get_mut(&id).unwrap();
        n.recs.a = x.a.clone();
        n.recs.t = x.t.clone();
        n.bound = Some(x.bound.clone());
        self.on_proven(now, id)
    }

    /// An unpaired task whose last copy ended is ready again. The long-poll sequence moves, so a
    /// prover held in `getbundletemplate` is woken now, not at `LONGPOLL_MAX_MS` (contract §3.2).
    fn requeue(&mut self, tid: TaskId) {
        self.leased.remove(&tid);
        if self.ready.insert(tid) {
            self.jobs_seq += 1;
            self.stats.requeue_wakes += 1;
            self.timing.requeue_wake();
        }
    }

    fn release(&mut self, tid: TaskId, mid: MinerId) {
        let mut pair_node = None;
        if let Some(t) = self.tasks.get_mut(&tid) {
            for l in t.leases.iter_mut().filter(|l| l.miner == mid) {
                l.released = true;
            }
            if t.paired() {
                pair_node = Some(t.node);
            } else if t.state == TaskState::Ready && t.active() == 0 {
                self.requeue(tid);
            }
        }
        if let Some(m) = self.miners.get_mut(&mid) {
            m.busy.remove(&tid);
            m.busy_a.remove(&tid);
        }
        if let Some(id) = pair_node {
            self.refresh_pair(id);
        }
    }

    fn on_proven(&mut self, now: Ms, id: NodeId) -> Vec<TaskId> {
        let (pa, pb) = {
            let n = &self.nodes[&id];
            let get = |k: TaskKind| n.tasks.iter().map(|t| &self.tasks[t]).find(|t| t.kind == k).and_then(|t| t.proof.clone());
            (get(TaskKind::A), get(TaskKind::BTop))
        };
        let oldest = {
            let n = &self.nodes[&id];
            n.kids.iter().filter_map(|k| self.nodes.get(k)).map(|k| k.oldest_proven_ms).min().unwrap_or(now)
        };
        let kid_payees: u32 = self.nodes[&id].kids.iter().filter_map(|k| self.nodes.get(k)).map(|k| k.n_payees).sum();
        let n = self.nodes.get_mut(&id).unwrap();
        let own = n.bound.as_ref().map_or(0, |b| b.tree.records().iter().filter(|r| !r.1.is_empty()).map(|r| r.1).collect::<BTreeSet<_>>().len() as u32);
        n.n_payees = kid_payees + own;
        n.state = NodeState::Proven;
        n.proven_ms = Some(now);
        n.oldest_proven_ms = oldest;
        n.proof_a = pa;
        n.proof_b = pb;
        let (parent, is_sub, leaves): (Option<NodeId>, bool, Vec<Nf>) = (n.parent, n.is_sub(), n.leaves.iter().map(|l| l.nf1).collect());
        self.flight.remove(&id);
        self.proven.insert(id);
        self.stats.nodes_proven += 1;
        if is_sub {
            // TP-1 retention: merges never read wallet proofs.
            let (cfg, h) = (self.cfg.clone(), self.chain.tip);
            for nf1 in &leaves {
                self.mempool.drop_proofs(&cfg, nf1, h);
            }
        }
        let before: BTreeSet<TaskId> = self.ready.clone();
        match parent {
            None => {
                self.tops.insert(id);
            }
            Some(p) => self.try_open(now, p),
        }
        self.recompute_candidate(now);
        self.ready.difference(&before).copied().collect()
    }

    // --------------------------------------------------------- close and ship

    fn proof_lens(&self, n: &BNode) -> (u64, u64) {
        self.cfg.assumed_root_proof_bytes.unwrap_or((n.proof_a.as_ref().map_or(0, |p| p.len() as u64), n.proof_b.as_ref().map_or(0, |p| p.len() as u64)))
    }

    fn applied_flags(&self, n: &BNode) -> Vec<Option<(u64, u64)>> {
        n.leaves.iter().map(|l| self.mempool.is_live(&l.nf1).then_some((l.fee, l.class_fee))).collect()
    }

    /// Transaction bytes of a node as a bundle (the tree field with its payee table), W5's coinbase
    /// term, and whether the block rules admit it (W1 to W5, and CB-0's cap on the run).
    fn weigh(&self, n: &BNode) -> (u64, u64, bool) {
        let tree = &n.bound.as_ref().unwrap().tree;
        let mut anchors: Vec<u32> = n.leaves.iter().map(|l| l.anchor_height).collect();
        anchors.sort();
        anchors.dedup();
        let bytes = self.cfg.tx_overhead_bytes + 2 + 129 * anchors.len() as u64 + yugen_ref::bundle::encode_tree(tree).len() as u64 + n.leaves.iter().map(|l| l.record_bytes).sum::<u64>() + 64;
        let pay = statement::pay(tree, &self.applied_flags(n));
        let (run, term) = statement::record_run(&pay);
        let (pa, pb) = self.proof_lens(n);
        (bytes, term, statement::run_within_cap(&run) && statement::fits_block(bytes + term, pa, pb))
    }

    /// The candidate root (TP-5): the proven live node with the most applied fees that fits W5,
    /// the record run's term included (SPEC-205). The current candidate keeps a tie.
    fn recompute_candidate(&mut self, _now: Ms) {
        let mut best: Vec<(Reverse<u64>, bool, u8, NodeId)> = self.proven.iter().map(|id| &self.nodes[id]).filter(|n| n.state == NodeState::Proven && n.live > 0 && self.chain.blocks_left(n.min_anchor) > 0 && !self.holds_reserved(n) && (n.parent.is_none() || !self.deadline_active()) && self.offerable(n)).map(|n| (Reverse(n.live_fees), self.candidate != Some(n.id), n.depth, n.id)).collect();
        best.sort();
        let pick = best.iter().find(|b| self.weigh(&self.nodes[&b.3]).2).map(|b| b.3);
        if pick != self.candidate {
            self.candidate = pick;
            self.candidate_leaves = pick.map(|id| self.nodes[&id].leaves.iter().map(|l| l.nf1).collect()).unwrap_or_default();
            let (root, fees) = pick.map_or((None, 0), |id| (Some(self.nodes[&id].bound.as_ref().unwrap().digest), self.nodes[&id].live_fees));
            self.events.push(Event::CandidateChanged { root, fees });
        }
    }

    /// `bnode.encoding` of a proven node (contract.md §5): its record list with its own payee
    /// table, children by digest or leaves by `nf_1`.
    pub fn bnode_encoding(&self, id: NodeId) -> Option<Vec<u8>> {
        let n = self.nodes.get(&id)?;
        let tree = &n.bound.as_ref()?.tree;
        let records = tree.records().iter().map(|r| r.1.to_vec()).collect();
        let refs = if n.is_sub() { n.leaves.iter().map(|l| l.nf1).collect() } else { self.inputs(id) };
        Some(bundler_proto::bnode::BnodeEncoding { merge: !n.is_sub(), records, refs }.encode())
    }

    /// A miner's payout script changes (a new address); copies issued from now on carry it.
    pub fn set_miner_payout(&mut self, id: MinerId, script: Script) {
        if let Some(m) = self.miners.get_mut(&id) {
            m.info.payout = script;
        }
    }

    pub fn candidate_id(&self) -> Option<NodeId> {
        self.candidate
    }

    /// The candidate with everything a block template needs (TP-5 rule 1).
    pub fn candidate(&self) -> Option<Candidate> {
        self.candidate_of(self.candidate?)
    }

    /// Several bundles a block (ruling 4): up to `max` disjoint proven
    /// roots (top-level, live), the current candidate first, then by live fees. Each one is what
    /// [`Self::candidate`] would report for it; a root whose applied share is under half is left out
    /// (the dead-weight rule of [`Self::relay_decision`]).
    pub fn candidates(&self, max: usize) -> Vec<Candidate> {
        let mut ids: Vec<(bool, std::cmp::Reverse<u64>, NodeId)> = self
            .nodes
            .values()
            .filter(|n| n.state == NodeState::Proven && n.parent.is_none() && n.bound.is_some() && n.live * 2 >= n.leaves.len() as u32 && n.live > 0 && !self.holds_reserved(n) && self.offerable(n))
            .map(|n| (Some(n.id) != self.candidate, std::cmp::Reverse(n.live_fees), n.id))
            .collect();
        ids.sort();
        ids.into_iter().take(max).filter_map(|(_, _, id)| self.candidate_of(id)).collect()
    }

    fn candidate_of(&self, id: NodeId) -> Option<Candidate> {
        let n = self.nodes.get(&id)?;
        if self.awaits_b(n) {
            return None;
        }
        n.bound.as_ref()?;
        let tree = &n.bound.as_ref().unwrap().tree;
        let (pa, pb) = (n.proof_a.clone().unwrap_or_default(), n.proof_b.clone().unwrap_or_default());
        let leaves: Vec<BundleLeaf> = n.leaves.iter().map(|l| (*l.rec).clone()).collect();
        // The node hashes the B proof in the form `submitbundle` sends it (word-count wire, B5), not the job wire.
        let pb_node = crate::b2proc::submit_form(&pb);
        let field = statement::encode_bundle(tree, &leaves, [statement::proof_hash(1, &pa), statement::proof_hash(2, &pb_node)]);
        let flags = self.applied_flags(n);
        let pay = statement::pay(tree, &flags);
        let (record_run, run_bytes) = statement::record_run(&pay);
        Some(Candidate {
            node: n.id,
            root: n.bound.as_ref().unwrap().digest,
            depth: n.depth,
            transfers: n.leaves.len() as u32,
            live_transfers: n.live,
            fees: n.live_fees,
            bundle_bytes: field.len() as u64 + self.cfg.tx_overhead_bytes,
            field,
            proof_bytes: self.proof_lens(n),
            proof_a: pa,
            proof_b: pb,
            record_run,
            run_bytes,
            last_height: yugen_ref::transfer::expiry_height(n.min_anchor),
            dead_weight_bytes: n.leaves.iter().zip(&flags).filter(|(_, f)| f.is_none()).map(|(l, _)| l.record_bytes).sum(),
            leaves: n.leaves.iter().zip(&flags).map(|(l, f)| (l.rec.transfer.nf, l.rec.transfer.cm, f.is_some())).collect(),
        })
    }

    /// TP-6: whether to relay the candidate root as a mempool bundle now. The first candidate is
    /// relayed at once; a later one at most once a block interval, or when its fees grew by `CAP_GAIN`.
    pub fn relay_decision(&mut self, now: Ms) -> Option<Candidate> {
        let n = &self.nodes[&self.candidate?];
        // Never relayed while a transfer in it lacks its System B verdict (docs/arrival-path.md §4).
        if self.awaits_b(n) {
            return None;
        }
        let (root, fees) = (n.bound.as_ref().unwrap().digest, n.live_fees);
        // The dead-weight rule (plan §7): a bundle whose applied share is under half is not relayed.
        if n.live * 2 < n.leaves.len() as u32 {
            return None;
        }
        let go = match self.relayed {
            None => true,
            Some((r, _, _)) if r == root => false,
            Some((_, f, at)) => now >= at + self.cfg.block_interval_ms || fees as u128 * 1000 >= f as u128 * (1000 + self.cfg.cap_gain_permille as u128),
        };
        if !go {
            return None;
        }
        self.relayed = Some((root, fees, now));
        self.stats.relays += 1;
        self.candidate()
    }
}
