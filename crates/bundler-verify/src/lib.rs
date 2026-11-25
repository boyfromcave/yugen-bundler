//! The real node-proof verifiers behind `bundler_core::ProofVerifier` (decision C-29).
//!
//! - System A (`yugen-proof-a` at `f79c8b5`, specification 0.5.1): [`SystemA`] holds the consensus
//!   programs (masked leaf row 8, node row 9) and verifies a node proof with
//!   `bundle2::verify` for the node digest `D` the task names. The wire bytes are
//!   `bundle2::BundleProof::to_bytes`.
//! - System B (`yugen-proof-b2` `verifier-lib` at `230d9fc`): the `b2verify` binary in its own
//!   process (`bundler_core::b2proc`, decision C-31); without one, every B task proof is refused.
//!
//! Wallet proofs go to the wrapped verifier `W` (the mempool's path is unchanged by C-29).

use bundler_core::b2proc::B2Process;
use bundler_core::{DepositCheck, ProofVerifier, System, TaskKind, B32};
use stable_lean_vm_core_e2::StableProver;
use yugen_proof_a::bundle2::{self as bundle, BundleProof, LeafProgram, Programs};
use yugen_proof_a::circuit::{Circuit, Params, build};
use yugen_proof_a::e2;
use yugen_ref::bundle::DepositInput;
use yugen_ref::statement::Public;
use yugen_ref::transfer::Transfer;

/// The consensus leaf row (8, masked) and node row (9) of System A.
pub const A_LEAF_ROW: &verifier_e2::params::ParamSet = &verifier_e2::params::CAT1_TREE_LEAF_SALTED;
pub const A_NODE_ROW: &verifier_e2::params::ParamSet = &verifier_e2::params::CAT1_TREE_NODE;

/// System A's verifier: the masked mode-`mode` wallet program, its key and the two node programs.
pub struct SystemA {
    pub leaf: Circuit,
    pub key: e2::Key,
    pub programs: Programs,
    pub mode: u8,
}

impl SystemA {
    /// Builds the consensus programs for mode 0 (the only mode a 0.5.1 task names today: C-29).
    pub fn new() -> Result<Self, String> {
        {
            use isa_e2::Prover;
            StableProver::set_num_threads(3);
        }
        let leaf = build(&Params::wallet04_masked(), &[]);
        let key = e2::Key::new(&leaf);
        let programs = Programs::build(A_LEAF_ROW, A_NODE_ROW, LeafProgram { circuit: &leaf, key: &key })?;
        if !programs.is_consensus() {
            return Err("System A: the programs are not the consensus programs".into());
        }
        Ok(Self { leaf, key, programs, mode: 0 })
    }

    pub fn lp(&self) -> LeafProgram<'_> {
        LeafProgram { circuit: &self.leaf, key: &self.key }
    }

    /// Verify the wire bytes of a node proof for node digest `d`. The program (sub-bundle or merge)
    /// is the one the proof's claims name; the digest binds the node's depth, so a proof of the other
    /// program is a proof of another statement and is refused by the leanVM verifier.
    pub fn verify_node(&self, d: &B32, bytes: &[u8]) -> Result<(), String> {
        let proof = BundleProof::from_bytes(bytes).ok_or("System A: not a node proof's bytes")?;
        let kind = proof.points.kind();
        bundle::verify(&self.programs, self.lp(), self.mode, d, kind, &proof)
    }
}

/// `ProofVerifier` with real node-proof verification: System A when linked, System B when linked;
/// a kind without its system refuses every proof.
pub struct RealVerifier<W> {
    pub wallet: W,
    pub a: Option<SystemA>,
    pub b: Option<B2Process>,
}

impl<W: ProofVerifier> ProofVerifier for RealVerifier<W> {
    fn verify_wallet(&self, system: System, public: &Public, lpi: &B32, proof: &[u8]) -> bool {
        self.wallet.verify_wallet(system, public, lpi, proof)
    }
    fn verify_task(&self, kind: TaskKind, statement: &B32, proof: &[u8]) -> bool {
        match kind {
            TaskKind::A => self.a.as_ref().is_some_and(|a| a.verify_node(statement, proof).is_ok()),
            // Without the node's depth the b2verify kind is unknown: refuse (callers use verify_task_at).
            TaskKind::BInternal(_) | TaskKind::BTop => false,
        }
    }
    /// The consensus programs linked here are mode 0's: a proof for another
    /// `auth_mode` is refused rather than checked against the wrong programs.
    fn verify_task_in(&self, kind: TaskKind, auth_mode: u8, statement: &B32, proof: &[u8]) -> bool {
        auth_mode == 0 && self.verify_task(kind, statement, proof)
    }
    fn verify_task_at(&self, kind: TaskKind, auth_mode: u8, depth: u8, statement: &B32, proof: &[u8]) -> bool {
        match kind {
            TaskKind::A => self.verify_task_in(kind, auth_mode, statement, proof),
            // b2verify refuses a plan of another mode byte itself (exit 2 = reject).
            _ => self.b.as_ref().is_some_and(|b| b.verify_node(kind, auth_mode, depth, statement, proof).is_ok()),
        }
    }
}

impl<W: DepositCheck> DepositCheck for RealVerifier<W> {
    fn deposit_ok(&self, t: &Transfer, vin: &[DepositInput], vout: &[u8]) -> bool {
        self.wallet.deposit_ok(t, vin, vout)
    }
}
