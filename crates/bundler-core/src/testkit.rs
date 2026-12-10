//! Deterministic builders and a small driver for tests and the simulator: chains, transfers with
//! mock wallet proofs, payout scripts, and miners that prove in fixed times. No real proving.

use crate::bundler::{Bundler, WorkResult};
use crate::chain::{AppliedTransfer, BlockInfo};
use crate::mempool::{Submission, WalletProofs};
use crate::node::{Assignment, MinerInfo};
use crate::statement;
use crate::types::*;
use crate::verify::MockVerifier;
use yugen_ref::transfer::{self, Transfer, FLAG_LEAFFEE};

fn h32(tag: &[u8], x: u64, y: u64) -> B32 {
    let mut o = [0u8; 32];
    yugen_ref::hash::shake256(&[b"yugen-bundler/testkit/", tag, &x.to_le_bytes(), &y.to_le_bytes()], &mut o);
    o
}

fn h48(tag: &[u8], x: u64, y: u64) -> B48 {
    let mut o = [0u8; 48];
    yugen_ref::hash::shake256(&[b"yugen-bundler/testkit/", tag, &x.to_le_bytes(), &y.to_le_bytes()], &mut o);
    o
}

/// The block at `height` on fork `fork` (0 = the main chain), applying `applied`.
pub fn block(height: u32, fork: u64, applied: Vec<AppliedTransfer>) -> BlockInfo {
    BlockInfo { height, hash: h32(b"block", height as u64, fork), anchor_root: h48(b"root", height as u64, fork), reg_root: h48(b"reg", height as u64, fork), auth_mode: 0, applied, spent_other: vec![], bundles: vec![] }
}

/// Seeds the anchor data of the 130 blocks up to `tip`.
pub fn seed_chain<V: crate::verify::ProofVerifier + crate::verify::DepositCheck>(b: &mut Bundler<V>, tip: u32) {
    for h in tip.saturating_sub(130)..=tip {
        b.seed_block(&block(h, 0, vec![]));
    }
}

/// A transfer with nullifiers and commitments derived from `seed`, at the wallet's anchor for `tip`.
pub fn transfer(seed: u64, class: u8, tip: u32, leaf: bool) -> Transfer {
    transfer_at(seed, class, transfer::wallet_anchor(tip), leaf)
}

pub fn transfer_at(seed: u64, class: u8, anchor_height: u32, leaf: bool) -> Transfer {
    Transfer {
        fee_class: class,
        anchor_slot: transfer::anchor_slot(anchor_height),
        nf: [h32(b"nf", seed, 1), h32(b"nf", seed, 2)],
        cm: [h48(b"cm", seed, 1), h48(b"cm", seed, 2)],
        otag: [[1; 8], [2; 8]],
        orec: [[3; 12], [4; 12]],
        itag: [[5; 6], [6; 6]],
        iamt: [[7; 8], [8; 8]],
        value_balance: 0,
        pkg: [None, None],
        canary: false,
        aux_flags: if leaf { FLAG_LEAFFEE } else { 0 },
    }
}

/// The submission of `t` with mock wallet proofs of `proof_len` bytes each, valid for the bundler's chain.
pub fn submission(b: &Bundler<MockVerifier>, t: &Transfer, proof_len: usize) -> Submission {
    let anchor = b.chain.resolve(t.anchor_slot).expect("the anchor is on the seeded chain").clone();
    let (_, lpi) = statement::leaf_public(t, &[], &anchor, b.cfg.branch_id, b.cfg.network, b.chain.mode);
    Submission { transfer: t.encode(), vout: None, vin: vec![], proofs: WalletProofs { a: MockVerifier::wallet_proof(System::A, &lpi, proof_len), b: MockVerifier::wallet_proof(System::B, &lpi, proof_len) } }
}

pub fn applied(t: &Transfer) -> AppliedTransfer {
    AppliedTransfer { nf: t.nf, cm: t.cm, txid: [0; 32] }
}

/// A `TX_PQPKH` payout script (§15.2) for prover `i`.
pub fn script(i: u32) -> Script {
    let mut s = vec![0x20];
    s.extend_from_slice(&h32(b"script", i as u64, 0));
    s.extend_from_slice(&[0x51, 0xc2]);
    s
}

pub fn miner(i: u32) -> MinerInfo {
    MinerInfo { id: MinerId(i), payout: script(i), system_a: true, system_b: true, slots: 1, slots_a: u8::MAX, slots_b: u8::MAX, relay: 0, rtt_ms: 0, push: true }
}

/// The mock proof an assignment asks for.
pub fn prove(a: &Assignment, len: usize) -> Vec<u8> {
    MockVerifier::task_proof(a.kind, &a.statement, len)
}

/// Miners that take fixed times a task kind, driven on a simulated clock.
pub struct Rig {
    pub b: Bundler<MockVerifier>,
    pub now: Ms,
    /// `(finish time, assignment)` of tasks being proved.
    pub flight: Vec<(Ms, Assignment)>,
    pub a_ms: Ms,
    pub b_ms: Ms,
    /// Miners that take a task and never return it (they keep calling: their leases run out on
    /// their own clock).
    pub silent: Vec<MinerId>,
    /// Miners that take a task and are never heard from again (no proof, no call).
    pub vanished: Vec<MinerId>,
    /// Every assignment ever issued.
    pub issued: Vec<Assignment>,
    pub proof_len: usize,
}

impl Rig {
    pub fn new(b: Bundler<MockVerifier>, miners: u32) -> Rig {
        let mut r = Rig { b, now: 1_000, flight: vec![], a_ms: 850, b_ms: 2_000, silent: vec![], vanished: vec![], issued: vec![], proof_len: 64 };
        for i in 0..miners {
            assert!(r.b.register_miner(r.now, miner(i)));
        }
        r
    }

    fn poll(&mut self) {
        for a in self.b.poll(self.now) {
            let d = if a.kind == TaskKind::A { self.a_ms } else { self.b_ms };
            self.issued.push(a.clone());
            if !self.silent.contains(&a.miner) && !self.vanished.contains(&a.miner) {
                self.flight.push((self.now + d, a));
            }
        }
    }

    /// Runs the clock to `until`, returning proofs as they finish and polling at every event and timer.
    pub fn run_until(&mut self, until: Ms) {
        loop {
            // Every miner but a vanished one is in touch all the time (a prover reads its notices
            // every half second): heard from now, before the timers run.
            let live: Vec<MinerId> = self.b.miners.keys().copied().filter(|m| !self.vanished.contains(m)).collect();
            for m in live {
                self.b.miner_seen(self.now, m, None);
            }
            self.poll();
            let next_done = self.flight.iter().map(|f| f.0).min();
            let next = [next_done, self.b.next_timer(self.now)].into_iter().flatten().min();
            match next {
                Some(t) if t <= until => {
                    self.now = t;
                    let mut i = 0;
                    while i < self.flight.len() {
                        if self.flight[i].0 <= self.now {
                            let (_, a) = self.flight.swap_remove(i);
                            let r = self.b.submit_proof(self.now, a.task, a.miner, prove(&a, self.proof_len));
                            debug_assert!(!matches!(r, WorkResult::Refused(crate::bundler::WorkRefusal::Invalid)), "{r:?} {a:?}");
                        } else {
                            i += 1;
                        }
                    }
                }
                _ => {
                    self.now = until;
                    self.poll();
                    return;
                }
            }
        }
    }

    /// Submits `n` bundle-route transfers of `class` with seeds from `first`; returns them.
    pub fn submit(&mut self, first: u64, n: u64, class: u8) -> Vec<Transfer> {
        (first..first + n)
            .map(|s| {
                let t = transfer(s, class, self.b.chain.tip, false);
                let r = self.b.submit_transfer(self.now, submission(&self.b, &t, 64), Source(0));
                assert!(r.accepted(), "{r:?}");
                t
            })
            .collect()
    }

    /// Connects the next block on fork `fork`, applying `ts`.
    pub fn connect(&mut self, fork: u64, ts: &[Transfer]) {
        let h = self.b.chain.tip + 1;
        self.b.block_connected(self.now, &block(h, fork, ts.iter().map(applied).collect()));
    }
}
