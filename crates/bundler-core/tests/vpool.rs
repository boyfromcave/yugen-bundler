//! Decision C-29: proofs verified on worker threads behind a bounded queue; the job loop never
//! waits, and a proof that fails is voided with its lease reopened and no payout record.

use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use yugen_ref::params;
use yugen_ref::statement::Public;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn rig(miners: u32) -> Rig {
    let mut b = Bundler::new(Config::default(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    Rig::new(b, miners)
}

/// The mock verifier behind a gate: every call waits until the gate opens.
struct Gated(Arc<Mutex<()>>);

impl ProofVerifier for Gated {
    fn verify_wallet(&self, s: System, p: &Public, l: &B32, proof: &[u8]) -> bool {
        MockVerifier.verify_wallet(s, p, l, proof)
    }
    fn verify_task(&self, k: TaskKind, s: &B32, proof: &[u8]) -> bool {
        let _g = self.0.lock().unwrap();
        MockVerifier.verify_task(k, s, proof)
    }
}

fn verdict(r: &mut Rig, pool: &VerifyPool) -> (TaskId, MinerId, WorkResult) {
    let t = Instant::now();
    loop {
        let mut v = r.b.apply_verdicts(r.now, pool);
        if let Some(x) = v.pop() {
            assert!(v.is_empty());
            return x;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "no verdict");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_queued_valid_proof_is_accepted_and_a_tampered_one_voided() {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let pool = VerifyPool::new(Arc::new(MockVerifier), 2, 4);
    let issued = r.b.poll(r.now);
    let (a, b) = (&issued[0], &issued[1]);
    // Valid.
    assert_eq!(r.b.submit_proof_queued(r.now, a.task, a.miner, testkit::prove(a, 64), &pool), Ok(None));
    let (tid, _, res) = verdict(&mut r, &pool);
    assert_eq!(tid, a.task);
    assert!(matches!(res, WorkResult::Accepted { .. }), "{res:?}");
    // Tampered: one byte of a valid proof changed.
    let mut bad = testkit::prove(b, 64);
    bad[5] ^= 1;
    assert_eq!(r.b.submit_proof_queued(r.now, b.task, b.miner, bad, &pool), Ok(None));
    let (tid, _, res) = verdict(&mut r, &pool);
    assert_eq!((tid, res), (b.task, WorkResult::Refused(WorkRefusal::Invalid)));
    assert_eq!(r.b.stats.invalid_proofs, 1);
    assert!(r.b.tasks[&b.task].proof.is_none() && r.b.tasks[&b.task].done_by.is_none(), "no record of the voided proof");
    assert!(r.b.poll(r.now).iter().any(|x| x.task == b.task), "the lease is reopened: the task goes out again");
}

#[test]
fn the_job_loop_does_not_wait_for_the_verifier() {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let gate = Arc::new(Mutex::new(()));
    let pool = VerifyPool::new(Arc::new(Gated(gate.clone())), 1, 1);
    let issued = r.b.poll(r.now);
    let held = gate.lock().unwrap();
    let t = Instant::now();
    // One in work, one waiting; the third finds the queue full and is handed back.
    let (a, b) = (&issued[0], &issued[1]);
    assert_eq!(r.b.submit_proof_queued(r.now, a.task, a.miner, testkit::prove(a, 64), &pool), Ok(None));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(r.b.submit_proof_queued(r.now, b.task, b.miner, testkit::prove(b, 64), &pool), Ok(None));
    let full = r.b.submit_proof_queued(r.now, a.task, a.miner, testkit::prove(a, 64), &pool);
    assert!(matches!(full, Err(ref p) if p.tid == a.task), "{full:?}");
    // The loop goes on meanwhile.
    assert!(r.b.apply_verdicts(r.now, &pool).is_empty());
    let _ = r.b.poll(r.now);
    assert!(t.elapsed() < Duration::from_secs(1));
    drop(held);
    let t = Instant::now();
    let mut got = Vec::new();
    while got.len() < 2 && t.elapsed() < Duration::from_secs(10) {
        got.extend(r.b.apply_verdicts(r.now, &pool).into_iter().map(|v| v.0));
        std::thread::sleep(Duration::from_millis(1));
    }
    got.sort();
    let mut want = vec![a.task, b.task];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn a_verdict_for_a_task_that_moved_on_is_not_applied_twice() {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let a = r.b.poll(r.now).into_iter().next().unwrap();
    let p = r.b.admit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    // The same proof arrives inline and wins first.
    assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)), WorkResult::Accepted { .. }));
    assert_eq!(r.b.finish_proof(r.now, p, true), WorkResult::Refused(WorkRefusal::Duplicate));
    assert_eq!(r.b.stats.tasks_done, 1);
}

#[test]
fn an_oversize_proof_is_refused_before_the_queue() {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let a = r.b.poll(r.now).into_iter().next().unwrap();
    let pool = VerifyPool::new(Arc::new(MockVerifier), 1, 1);
    let big = testkit::prove(&a, params::PROOF_BYTES_MAX as usize + 1);
    assert_eq!(r.b.submit_proof_queued(r.now, a.task, a.miner, big, &pool), Ok(Some(WorkResult::Refused(WorkRefusal::Invalid))));
}
