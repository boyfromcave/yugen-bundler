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

/// Proofs whose verification time and verdict come from their bytes: byte 0 is the delay in
/// tens of milliseconds, byte 1 the verdict (1 accept).
struct Timed;

impl ProofVerifier for Timed {
    fn verify_wallet(&self, s: System, p: &Public, l: &B32, proof: &[u8]) -> bool {
        MockVerifier.verify_wallet(s, p, l, proof)
    }
    fn verify_task(&self, _k: TaskKind, _s: &B32, proof: &[u8]) -> bool {
        std::thread::sleep(Duration::from_millis(10 * proof[0] as u64));
        proof[1] == 1
    }
}

fn job(i: u64, delay: u8, ok: bool) -> PendingProof {
    PendingProof { tid: TaskId(i), mid: MinerId(7), kind: TaskKind::BTop, statement: [0; 32], auth_mode: 0, depth: 0, proof: vec![delay, ok as u8] }
}

/// The verdicts a pool of `threads` workers hands back for `jobs`, in the order it releases them.
fn run(threads: usize, jobs: &[(u8, bool)]) -> (Vec<(u64, bool)>, Duration) {
    let pool = VerifyPool::new(Arc::new(Timed), threads, jobs.len());
    assert_eq!(pool.threads(), threads.max(1));
    let t = Instant::now();
    for (i, &(d, ok)) in jobs.iter().enumerate() {
        assert!(pool.try_submit(job(i as u64, d, ok)).is_ok());
    }
    let mut got = Vec::new();
    while got.len() < jobs.len() {
        assert!(t.elapsed() < Duration::from_secs(10), "no verdict");
        got.extend(pool.drain().into_iter().map(|v| (v.job.tid.0, v.ok)));
        std::thread::sleep(Duration::from_millis(1));
    }
    (got, t.elapsed())
}

#[test]
fn workers_verify_at_once_and_release_in_queue_order() {
    // The first proof is the slowest: with four workers the others finish first, and still come
    // out after it.
    let jobs = [(30, true), (5, false), (5, true), (5, true)];
    let (got, took) = run(4, &jobs);
    assert_eq!(got, vec![(0, true), (1, false), (2, true), (3, true)]);
    // Four at once: about the slowest call (300 ms), not the sum (450 ms).
    assert!(took < Duration::from_millis(420), "{took:?}");
}

#[test]
fn more_workers_give_the_same_verdicts_in_the_same_order() {
    let jobs: Vec<(u8, bool)> = (0..12u8).map(|i| ((i * 7) % 5, i % 3 != 0)).collect();
    let (one, _) = run(1, &jobs);
    for threads in [2, 3, 8] {
        assert_eq!(run(threads, &jobs).0, one, "{threads} workers");
    }
}

#[test]
fn wait_hands_back_the_next_verdict_in_queue_order() {
    let pool = VerifyPool::new(Arc::new(Timed), 2, 2);
    assert!(pool.try_submit(job(0, 20, true)).is_ok());
    assert!(pool.try_submit(job(1, 0, false)).is_ok());
    let first = pool.wait(Duration::from_secs(5)).expect("a verdict");
    assert_eq!((first.job.tid, first.ok), (TaskId(0), true));
    let second = pool.wait(Duration::from_secs(5)).expect("a verdict");
    assert_eq!((second.job.tid, second.ok), (TaskId(1), false));
    assert!(pool.wait(Duration::from_millis(20)).is_none());
}

#[test]
fn a_full_queue_hands_the_job_back_without_a_number() {
    // One worker held on a slow proof, a queue of one: the third job is handed back, and the
    // next accepted one still follows the second in order.
    let pool = VerifyPool::new(Arc::new(Timed), 1, 1);
    assert!(pool.try_submit(job(0, 20, true)).is_ok());
    std::thread::sleep(Duration::from_millis(50));
    assert!(pool.try_submit(job(1, 0, true)).is_ok());
    assert!(matches!(pool.try_submit(job(2, 0, true)), Err(ref p) if p.tid == TaskId(2)));
    let mut got = Vec::new();
    let t = Instant::now();
    while got.len() < 2 {
        assert!(t.elapsed() < Duration::from_secs(5));
        got.extend(pool.drain().into_iter().map(|v| v.job.tid.0));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(pool.try_submit(job(3, 0, false)).is_ok());
    let v = pool.wait(Duration::from_secs(5)).expect("a verdict");
    assert_eq!((got, v.job.tid, v.ok), (vec![0, 1], TaskId(3), false));
}

// Decision C-33: a copy whose proof is with the verifier is held, not expired.

fn held_rig() -> (Rig, Assignment) {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let all = r.b.poll(r.now);
    let a = all.into_iter().next().unwrap();
    (r, a)
}

#[test]
fn a_verifier_slower_than_the_lease_does_not_reissue_or_discard() {
    let (mut r, a) = held_rig();
    let p = r.b.admit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    // The verifier takes well past the copy's deadline.
    r.now = a.deadline_ms + 60_000;
    let out = r.b.poll(r.now);
    assert!(!out.iter().any(|x| x.task == a.task), "no reissue or duplicate while verifying");
    assert!(!r.b.tasks[&a.task].leases[0].expired);
    assert!(matches!(r.b.finish_proof(r.now, p, true), WorkResult::Accepted { .. }));
    assert_eq!(r.b.stats.tasks_done, 1);
}

#[test]
fn an_invalid_verdict_releases_the_task_at_once() {
    let (mut r, a) = held_rig();
    let p = r.b.admit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    r.now += 1_000;
    assert_eq!(r.b.finish_proof(r.now, p, false), WorkResult::Refused(WorkRefusal::Invalid));
    assert_eq!(r.b.stats.invalid_proofs, 1);
    assert!(r.b.poll(r.now).iter().any(|x| x.task == a.task), "reissued before the old deadline");
}

#[test]
fn a_verifier_that_never_answers_frees_the_task_at_the_hold() {
    let (mut r, a) = held_rig();
    let _p = r.b.admit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    let hold = r.now + r.b.cfg.verify_hold_ms;
    r.now = hold - 1;
    let _ = r.b.poll(r.now);
    assert!(!r.b.tasks[&a.task].leases[0].expired);
    r.now = hold;
    let _ = r.b.poll(r.now);
    assert!(r.b.tasks[&a.task].leases[0].expired, "the copy runs out at the hold");
    assert!(r.b.tasks[&a.task].active() == 0 || r.b.tasks[&a.task].leases.len() > 1, "free for reissue");
}

#[test]
fn a_proof_handed_back_by_a_full_queue_keeps_its_old_deadline() {
    let (mut r, a) = held_rig();
    let p = r.b.admit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)).unwrap();
    r.b.proof_not_queued(&p);
    r.now = a.deadline_ms;
    let _ = r.b.poll(r.now);
    assert!(r.b.tasks[&a.task].leases[0].expired, "expired at the copy's own deadline");
}
