//! Proof verification behind a trait. The default build carries the mock only; the real System A
//! and System B verifiers plug in here (`crates/bundler-verify`).

use crate::types::{System, TaskKind, B32};
use yugen_ref::bundle::DepositInput;
use yugen_ref::statement::Public;
use yugen_ref::transfer::Transfer;

pub trait ProofVerifier {
    /// A wallet proof of `system` for the public inputs `public` (digest `lpi`).
    fn verify_wallet(&self, system: System, public: &Public, lpi: &B32, proof: &[u8]) -> bool;
    /// A task's proof for its statement: the node digest for a System A or System B top task, the
    /// internal statement for a System B internal task.
    fn verify_task(&self, kind: TaskKind, statement: &B32, proof: &[u8]) -> bool;
    /// [`Self::verify_task`] under the node's `auth_mode` (§15.8). The default is for verifiers
    /// whose proofs do not depend on the mode (the mock); a real verifier overrides it and selects
    /// the mode's programs, or refuses a mode it does not carry.
    fn verify_task_in(&self, kind: TaskKind, auth_mode: u8, statement: &B32, proof: &[u8]) -> bool {
        let _ = auth_mode;
        self.verify_task(kind, statement, proof)
    }
    /// [`Self::verify_task_in`] for a task of a node at `depth` (System B's programs differ between
    /// depth 0 and above). The default ignores the depth.
    fn verify_task_at(&self, kind: TaskKind, auth_mode: u8, depth: u8, statement: &B32, proof: &[u8]) -> bool {
        let _ = depth;
        self.verify_task_in(kind, auth_mode, statement, proof)
    }
}

/// The host rule of §15.9: a deposit's input scripts and balance, checked before it is bundled.
pub trait DepositCheck {
    fn deposit_ok(&self, transfer: &Transfer, vin: &[DepositInput], vout: &[u8]) -> bool;
}

/// Mock proofs: `tag(1) || statement(32) || padding`. A proof for another statement or kind fails.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockVerifier;

fn wallet_tag(s: System) -> u8 {
    match s {
        System::A => 0x01,
        System::B => 0x02,
    }
}

fn task_tag(k: TaskKind) -> u8 {
    match k {
        TaskKind::A => 0x11,
        TaskKind::BInternal(h) => 0x20 + (h & 1),
        TaskKind::BTop => 0x2f,
    }
}

fn mock(tag: u8, stmt: &B32, len: usize) -> Vec<u8> {
    let mut p = vec![tag];
    p.extend_from_slice(stmt);
    p.resize(len.max(33), 0);
    p
}

impl MockVerifier {
    pub fn wallet_proof(system: System, lpi: &B32, len: usize) -> Vec<u8> {
        mock(wallet_tag(system), lpi, len)
    }
    pub fn task_proof(kind: TaskKind, statement: &B32, len: usize) -> Vec<u8> {
        mock(task_tag(kind), statement, len)
    }
}

impl ProofVerifier for MockVerifier {
    fn verify_wallet(&self, system: System, _public: &Public, lpi: &B32, proof: &[u8]) -> bool {
        proof.len() >= 33 && proof[0] == wallet_tag(system) && proof[1..33] == lpi[..]
    }
    fn verify_task(&self, kind: TaskKind, statement: &B32, proof: &[u8]) -> bool {
        proof.len() >= 33 && proof[0] == task_tag(kind) && proof[1..33] == statement[..]
    }
}

impl DepositCheck for MockVerifier {
    fn deposit_ok(&self, _t: &Transfer, vin: &[DepositInput], _vout: &[u8]) -> bool {
        !vin.is_empty()
    }
}

/// The real verifiers, behind the `real-verifier` feature. A STUB: no verifier is linked here (the
/// real ones are in `crates/bundler-verify`), so it cannot be constructed and never accepts a proof.
#[cfg(feature = "real-verifier")]
pub mod real {
    use super::*;

    #[derive(Debug)]
    pub struct NotLinked;

    /// `verify_task(A, D, p)` verifies a System A node proof against `D`; `verify_task(BTop, D, p)` a
    /// System B top proof against `D`; `verify_task(BInternal(_), s, p)` a System B step proof.
    pub struct RealVerifier {
        _private: (),
    }

    impl RealVerifier {
        pub fn new() -> Result<Self, NotLinked> {
            Err(NotLinked)
        }
    }

    impl ProofVerifier for RealVerifier {
        fn verify_wallet(&self, _system: System, _public: &Public, _lpi: &B32, _proof: &[u8]) -> bool {
            false
        }
        fn verify_task(&self, _kind: TaskKind, _statement: &B32, _proof: &[u8]) -> bool {
            false
        }
    }
}
