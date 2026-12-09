//! Deferred System B (docs/arrival-path.md §4). Invariant: no bundle is offered for delivery while
//! any transfer in it lacks a passing System B verdict. A fail (or a timeout) evicts the transfer
//! and every node holding it; the others are bundled again.

use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn rig() -> Rig {
    let mut b = Bundler::new(Config::default(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    Rig::new(b, 8)
}

fn offered(r: &mut Rig) -> bool {
    let now = r.now;
    r.b.candidate().is_some() || !r.b.candidates(8).is_empty() || r.b.relay_decision(now).is_some()
}

#[test]
fn no_delivery_before_every_b_verdict_passes() {
    let mut r = rig();
    let ts = r.submit(1, 4, 0);
    for t in &ts {
        r.b.mark_b_pending(&t.nf[0]);
    }
    let pb = |r: &Rig, nf: &Nf| r.b.mempool.entries[nf].proof_hash[1];
    r.run_until(30_000);
    // Proven, but held back: three verdicts in, one still missing.
    assert_eq!(r.b.status(&ts[0].nf[0]), TransferStatus::InCandidate);
    for t in &ts[..3] {
        assert!(!offered(&mut r));
        let now = r.now;
        let h = pb(&r, &t.nf[0]);
        // A verdict naming other bytes under the same nf_1 changes nothing.
        assert!(!r.b.b_verdict(now, &t.nf[0], &[9; 32], false));
        assert!(!r.b.b_verdict(now, &t.nf[0], &h, true));
    }
    assert!(!offered(&mut r));
    let now = r.now;
    let h = pb(&r, &ts[3].nf[0]);
    r.b.b_verdict(now, &ts[3].nf[0], &h, true);
    // A repeated verdict is a no-op (at-least-once delivery from the log).
    assert!(!r.b.b_verdict(now, &ts[3].nf[0], &h, false));
    assert!(offered(&mut r));
    assert_eq!(r.b.candidate().unwrap().transfers, 4);
}

#[test]
fn a_failed_b_verdict_evicts_and_the_rest_are_bundled_again() {
    let mut r = rig();
    let ts = r.submit(1, 4, 0);
    let bad = ts[2].nf[0];
    r.b.mark_b_pending(&bad);
    let h = r.b.mempool.entries[&bad].proof_hash[1];
    r.run_until(30_000);
    let held: Vec<_> = r.b.nodes.values().filter(|n| n.leaves.iter().any(|l| l.nf1 == bad)).map(|n| n.id).collect();
    assert!(!held.is_empty());
    assert!(!offered(&mut r));
    let now = r.now;
    assert!(r.b.b_verdict(now, &bad, &h, false));
    assert!(r.b.b_pending.is_empty());
    assert_eq!(r.b.status(&bad), TransferStatus::Dropped(DropReason::BadProof));
    for id in held {
        assert!(matches!(r.b.nodes[&id].state, bundler_core::node::NodeState::Dead(_)));
    }
    // The three good transfers are planned again and delivered without it.
    r.run_until(90_000);
    let c = r.b.candidate().expect("re-bundled");
    assert_eq!(c.transfers, 3);
    assert!(c.leaves.iter().all(|l| l.0[0] != bad));
}
