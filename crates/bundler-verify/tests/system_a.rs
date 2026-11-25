//! Decision C-29, System A: a real node proof of each kind (a sub-bundle of one masked leaf, a merge
//! of one child: the smallest shapes) verified through `RealVerifier` and through the bundler's
//! verifier pool, and each refused with one byte changed or under another digest.
//! The leaf is the specification vector `valid-shape-0` (yugen-proof-a's pinned statement vectors);
//! the `attr` cell is 0.5.1's `H_node-recs` of three claimed records. Proving a node takes about
//! 2.5 GB (yugen-proof-a `tests/bundle2_masked.rs`); run with `--test-threads=1`.

use bundler_core::{MinerId, MockVerifier, PendingProof, ProofVerifier, TaskId, TaskKind, VerifyPool};
use std::sync::Arc;
use std::time::Duration;
use bundler_verify::{A_LEAF_ROW, A_NODE_ROW, RealVerifier, SystemA};
use stable_lean_vm_core_e2::StableProver;
use std::time::Instant;
use yugen_proof_a::bundle2::{self as bundle, Leaf, Proved};
use yugen_proof_a::masking::{self, Seeds};
use yugen_proof_a::wallet::v04 as wallet;
use yugen_proof_a::{ProveOptions, e2, spec_vectors};

fn node_options() -> isa_e2::ProveOptions {
    isa_e2::ProveOptions { params: A_NODE_ROW, retain_codeword: false, zk_seed: None }
}

fn best_ms(f: &dyn Fn() -> bool) -> (bool, f64) {
    let mut best = f64::MAX;
    let mut ok = true;
    for _ in 0..3 {
        let t = Instant::now();
        ok &= f();
        best = best.min(t.elapsed().as_secs_f64() * 1e3);
    }
    (ok, best)
}

#[test]
fn system_a_sub_and_merge_valid_and_tampered() {
    let t = Instant::now();
    let a = SystemA::new().unwrap();
    eprintln!("SYSTEM-A programs built in {:.1} s", t.elapsed().as_secs_f64());
    // The masked consensus leaf (row 8).
    let vectors = spec_vectors::v04::load(spec_vectors::PATH_04);
    let v = vectors.iter().find(|v| v.name == "valid-shape-0").unwrap();
    let public = v.public.clone().unwrap();
    let mut raw = v.raw(&a.leaf.params).unwrap();
    masking::advice(&mut raw, &Seeds::from_seed(&[0x3c; 64]));
    let pi = wallet::public_input(&a.leaf.params, &public);
    let options = ProveOptions { params: A_LEAF_ROW, retain_codeword: false, zk_seed: Some([0x4d; 64].into()) };
    let (leaf_proof, _) = e2::prove_raw_with(&a.key, &a.leaf, &raw, &pi, 2, &options).unwrap();
    // The smallest nodes: a sub-bundle of the one leaf, and a merge of that one child.
    let attr = bundle::node_attr(&vec![vec![0x51; 25]; 3]);
    let leaves = [Leaf { public: &public, proof: &leaf_proof }];
    let sub: Proved = bundle::prove_sub::<StableProver>(&a.programs, a.lp(), 0, &attr, &leaves, 1, &node_options()).unwrap().0;
    let merge: Proved = bundle::prove_merge::<StableProver>(&a.programs, a.lp(), 0, &[sub.child()], 1, &node_options()).unwrap().0;
    let v = RealVerifier { wallet: MockVerifier, a: Some(a), b: None };
    for (name, node, other) in [("sub", &sub, &merge), ("merge", &merge, &sub)] {
        let d = node.cells.digest(0);
        let bytes = node.proof.to_bytes();
        let (ok, ms) = best_ms(&|| v.verify_task(TaskKind::A, &d, &bytes));
        assert!(ok, "{name}: the valid proof verifies");
        eprintln!("SYSTEM-A {name}: proof {} bytes, verify best of 3 {ms:.1} ms", bytes.len());
        // Tampered: one byte in the leanVM proof (the tail), one in the claims' points (the head).
        for at in [bytes.len() - 1, bytes.len() / 2, 9] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(!v.verify_task(TaskKind::A, &d, &bad), "{name}: byte {at} changed");
        }
        // Another node's digest; a B task kind; truncated bytes.
        assert!(!v.verify_task(TaskKind::A, &other.cells.digest(0), &bytes), "{name}: under the other node's digest");
        assert!(!v.verify_task(TaskKind::BTop, &d, &bytes), "{name}: as a B Top proof");
        assert!(!v.verify_task(TaskKind::A, &d, &bytes[..bytes.len() - 7]), "{name}: truncated");
    }
    // Through the bundler's verifier pool (C-29): the valid merge accepted, a tampered one refused.
    let (d, bytes) = (merge.cells.digest(0), merge.proof.to_bytes());
    let mut bad = bytes.clone();
    bad[bytes.len() / 3] ^= 1;
    let pool = VerifyPool::new(Arc::new(v), 2, 4);
    for (i, (p, want)) in [(bytes, true), (bad, false)].into_iter().enumerate() {
        pool.try_submit(PendingProof { tid: TaskId(i as u64), mid: MinerId(0), kind: TaskKind::A, statement: d, auth_mode: 0, depth: 0, proof: p }).unwrap();
        let got = pool.wait(Duration::from_secs(60)).expect("a verdict");
        assert_eq!(got.ok, want);
        eprintln!("SYSTEM-A pool verdict {want}: {:.1} ms", got.took.as_secs_f64() * 1e3);
    }
}
