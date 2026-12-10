//! Stage timing lines (always on). The core is sans-IO: it queues the lines and its owner prints
//! them ([`crate::Bundler::drain_log`]). One line an event while that stays small; per block, a
//! summary line a proof kind (count, rejections, p50 and max of each stage). No transfer contents
//! and no secrets: kinds, counts, depths and durations in milliseconds only.
//!
//! Volume at 1,500 transfers a block (about 375 sub-bundles and 125 merges, so about 1,500 proofs):
//! at most [`PROOF_LINES_PER_BLOCK`] proof lines a block, plus every proof of a cap node (a few
//! dozen) and every rejection, plus one summary line a proof kind (at most six), plus one line a
//! cut or cap and one a delivery: about 100 to 150 lines a block from the core.

use crate::types::{Ms, TaskKind};
use std::collections::BTreeMap;

/// Proof lines a block beyond cap nodes and rejections; the rest only enter the block's summary.
pub const PROOF_LINES_PER_BLOCK: usize = 64;
/// Cap-node and rejected proof lines a block (a miner sending bad proofs cannot flood the log).
pub const OTHER_LINES_PER_BLOCK: usize = 128;
/// Samples kept a kind between blocks, and lines queued while nobody drains them.
const SAMPLES_MAX: usize = 20_000;
const LINES_MAX: usize = 10_000;

/// One proof's stages: grant to proof received, received to checked, and (with a verify pool) the
/// wait for a worker and the check itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProofTiming {
    pub prove_ms: Option<Ms>,
    pub to_checked_ms: Option<Ms>,
    pub worker_wait_ms: Option<Ms>,
    pub check_ms: Option<Ms>,
}

#[derive(Default)]
struct Series {
    n: u64,
    rejected: u64,
    prove: Vec<Ms>,
    to_checked: Vec<Ms>,
    wait: Vec<Ms>,
    check: Vec<Ms>,
}

fn p50_max(v: &mut [Ms]) -> String {
    if v.is_empty() {
        return "-".into();
    }
    v.sort_unstable();
    format!("{}/{}", v[v.len() / 2], v[v.len() - 1])
}

fn opt(x: Option<Ms>) -> String {
    x.map_or("-".into(), |v| v.to_string())
}

pub fn kind_label(k: TaskKind, depth: u8) -> String {
    let k = match k {
        TaskKind::A => "a",
        TaskKind::BInternal(_) => "b-int",
        TaskKind::BTop => "b-top",
    };
    format!("{k}/d{depth}")
}

/// A prover's payout script as the log names it: the first 4 bytes of its SHA-256, in hex (the
/// script itself is long and shares its template prefix with every other).
pub fn payout_id(script: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(script)[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
pub struct TimingLog {
    lines: Vec<String>,
    by_kind: BTreeMap<String, Series>,
    proof_lines: usize,
    other_lines: usize,
    expired: u64,
    released_silent: u64,
    miners_gone: u64,
    requeue_wakes: u64,
    dropped: u64,
}

impl TimingLog {
    pub fn line(&mut self, s: String) {
        if self.lines.len() >= LINES_MAX {
            self.dropped += 1;
            return;
        }
        self.lines.push(s);
    }

    pub fn drain(&mut self) -> Vec<String> {
        std::mem::take(&mut self.lines)
    }

    /// One proof's verdict from prover `miner`. `cap`: the node is in a cap tree (the critical
    /// path), always logged.
    pub fn proof(&mut self, miner: u32, kind: TaskKind, depth: u8, cap: bool, ok: bool, t: ProofTiming) {
        let label = kind_label(kind, depth);
        let s = self.by_kind.entry(label.clone()).or_default();
        s.n += 1;
        s.rejected += !ok as u64;
        if s.prove.len() < SAMPLES_MAX {
            s.prove.extend(t.prove_ms);
            s.to_checked.extend(t.to_checked_ms);
            s.wait.extend(t.worker_wait_ms);
            s.check.extend(t.check_ms);
        }
        let special = cap || !ok;
        let room = if special { self.other_lines < OTHER_LINES_PER_BLOCK } else { self.proof_lines < PROOF_LINES_PER_BLOCK };
        if room {
            if special {
                self.other_lines += 1;
            } else {
                self.proof_lines += 1;
            }
            self.line(format!(
                "timing proof miner={miner} kind={label}{} prove_ms={} recv_to_checked_ms={} worker_wait_ms={} check_ms={} verdict={}",
                if cap { " cap" } else { "" },
                opt(t.prove_ms),
                opt(t.to_checked_ms),
                opt(t.worker_wait_ms),
                opt(t.check_ms),
                if ok { "accept" } else { "reject" }
            ));
        }
    }

    /// A lease of `miner` ran out without its proof: `held_ms` from grant to expiry, `lease_ms` the
    /// lease it was given. Logged within the block's [`OTHER_LINES_PER_BLOCK`]; always counted.
    pub fn lease_expired(&mut self, miner: u32, kind: TaskKind, depth: u8, held_ms: Ms, lease_ms: Ms) {
        self.expired += 1;
        if self.other_lines < OTHER_LINES_PER_BLOCK {
            self.other_lines += 1;
            self.line(format!("timing lease_expired miner={miner} kind={} held_ms={held_ms} lease_ms={lease_ms}", kind_label(kind, depth)));
        }
    }

    /// Prover liveness: one silent prover marked gone, with the leases released from it (counted
    /// in the block line; the line itself is the caller's).
    pub fn miner_gone(&mut self, leases: u64) {
        self.miners_gone += 1;
        self.released_silent += leases;
    }

    /// A task re-queued (a wake of the long-poll), counted in the block line only.
    pub fn requeue_wake(&mut self) {
        self.requeue_wakes += 1;
    }

    /// The per-block summary (called when a block connects); resets the block's counters.
    pub fn block(&mut self, height: u32) {
        let by = std::mem::take(&mut self.by_kind);
        for (k, mut s) in by {
            self.line(format!(
                "timing block={height} proofs kind={k} n={} rejected={} prove_ms_p50/max={} recv_to_checked_ms={} worker_wait_ms={} check_ms={}",
                s.n,
                s.rejected,
                p50_max(&mut s.prove),
                p50_max(&mut s.to_checked),
                p50_max(&mut s.wait),
                p50_max(&mut s.check)
            ));
        }
        if self.expired > 0 || self.released_silent > 0 || self.miners_gone > 0 || self.requeue_wakes > 0 || self.dropped > 0 {
            let d = std::mem::take(&mut self.dropped);
            self.line(format!(
                "timing block={height} leases_expired={} leases_released_silent={} miners_gone={} requeue_wakes={} lines_dropped_undrained={d}",
                self.expired, self.released_silent, self.miners_gone, self.requeue_wakes
            ));
        }
        self.proof_lines = 0;
        self.other_lines = 0;
        self.expired = 0;
        self.released_silent = 0;
        self.miners_gone = 0;
        self.requeue_wakes = 0;
    }
}
