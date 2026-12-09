//! Verdicts released as their checks finish (decision record 2026-12-08 bundling throughput, V-6):
//! a slow check holds back no other task's verdict; verdicts of one task keep their queue order;
//! a verifier that panics or refuses never yields a pass.

use bundler_core::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use yugen_ref::statement::Public;

/// Byte 0 of the proof: delay in tens of milliseconds; byte 1: the verdict (1 accept, 2 panic).
struct Timed;

impl ProofVerifier for Timed {
    fn verify_wallet(&self, s: System, p: &Public, l: &B32, proof: &[u8]) -> bool {
        MockVerifier.verify_wallet(s, p, l, proof)
    }
    fn verify_task(&self, _k: TaskKind, _s: &B32, proof: &[u8]) -> bool {
        std::thread::sleep(Duration::from_millis(10 * proof[0] as u64));
        assert!(proof[1] != 2, "verifier panic");
        proof[1] == 1
    }
}

fn job(tid: u64, mid: u32, delay: u8, verdict: u8) -> PendingProof {
    PendingProof { tid: TaskId(tid), mid: MinerId(mid), kind: TaskKind::BTop, statement: [0; 32], auth_mode: 0, depth: 0, proof: vec![delay, verdict] }
}

fn collect(pool: &VerifyPool, n: usize) -> Vec<(u64, u32, bool, Instant)> {
    let t = Instant::now();
    let mut got = Vec::new();
    while got.len() < n {
        assert!(t.elapsed() < Duration::from_secs(10), "no verdict");
        got.extend(pool.drain().into_iter().map(|v| (v.job.tid.0, v.job.mid.0, v.ok, Instant::now())));
        std::thread::sleep(Duration::from_millis(1));
    }
    got
}

#[test]
fn a_slow_check_does_not_hold_back_later_verdicts() {
    let pool = VerifyPool::new(Arc::new(Timed), 4, 8);
    let t = Instant::now();
    pool.try_submit(job(0, 1, 60, 1)).unwrap();
    for i in 1..4 {
        pool.try_submit(job(i, 1, 1, 1)).unwrap();
    }
    let got = collect(&pool, 4);
    assert_eq!(got.last().unwrap().0, 0, "{got:?}");
    // The fast three are out long before the slow one finishes (600 ms).
    for g in &got[..3] {
        assert!(g.3.duration_since(t) < Duration::from_millis(400), "{:?}", g.3.duration_since(t));
    }
}

#[test]
fn verdicts_of_one_task_keep_their_queue_order() {
    // Two copies of task 7 from two miners: the first queued is slow, the second fast. The second
    // waits for the first; task 8's verdict does not wait for either.
    let pool = VerifyPool::new(Arc::new(Timed), 4, 8);
    pool.try_submit(job(7, 1, 40, 1)).unwrap();
    pool.try_submit(job(7, 2, 0, 1)).unwrap();
    pool.try_submit(job(8, 3, 0, 1)).unwrap();
    let got: Vec<(u64, u32)> = collect(&pool, 3).into_iter().map(|g| (g.0, g.1)).collect();
    assert_eq!(got, vec![(8, 3), (7, 1), (7, 2)]);
}

#[test]
fn a_handed_back_job_does_not_block_its_task() {
    // One worker busy, a queue of one: a third job is handed back, and a later job of its task is
    // not left waiting on it.
    let pool = VerifyPool::new(Arc::new(Timed), 1, 1);
    pool.try_submit(job(1, 1, 10, 1)).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    pool.try_submit(job(2, 1, 0, 1)).unwrap();
    assert!(pool.try_submit(job(3, 1, 0, 1)).is_err());
    let _ = collect(&pool, 2);
    pool.try_submit(job(3, 2, 0, 0)).unwrap();
    let v = pool.wait(Duration::from_secs(5)).expect("a verdict");
    assert_eq!((v.job.tid, v.job.mid, v.ok), (TaskId(3), MinerId(2), false));
}

#[test]
fn a_panic_or_a_refusal_is_never_a_pass() {
    let pool = VerifyPool::new(Arc::new(Timed), 2, 4);
    pool.try_submit(job(1, 1, 0, 2)).unwrap();
    pool.try_submit(job(2, 1, 0, 0)).unwrap();
    let mut got: Vec<(u64, bool)> = collect(&pool, 2).into_iter().map(|g| (g.0, g.2)).collect();
    got.sort();
    assert_eq!(got, vec![(1, false), (2, false)]);
}
