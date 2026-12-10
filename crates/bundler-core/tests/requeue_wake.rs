//! Every path that puts a task back in the ready set moves the long-poll sequence, so a prover
//! held in `getbundletemplate` with the current `longpollid` is woken at once (contract §3.2: the
//! call is held "until the ready set changes"), not after `LONGPOLL_MAX_MS`. Mock proofs.

use bundler_core::api::CoreApi;
use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Bytes};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

/// A bundler with one pull miner that has taken an Internal task: `(rig, task, deadline)`.
fn one_internal_leased() -> (Rig, TaskId, Ms) {
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let mut r = Rig::new(b, 0);
    let mut m = testkit::miner(1);
    m.push = false;
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 4, 0);
    let any = |_: TaskKind, _: u8| true;
    let got = r.b.pull(r.now, MinerId(1), 1, &any);
    assert_eq!(got.len(), 1);
    assert!(matches!(got[0].kind, TaskKind::BInternal(_)), "{:?}", got[0].kind);
    let (task, deadline) = (got[0].task, got[0].deadline_ms);
    assert_eq!(r.b.tasks[&task].active(), 1);
    (r, task, deadline)
}

#[test]
fn an_expired_internal_lease_moves_the_longpoll_sequence() {
    let (mut r, task, deadline) = one_internal_leased();
    let seq = r.b.jobs_seq();
    r.b.poll(deadline);
    assert_eq!(r.b.tasks[&task].active(), 0, "the lease ran out");
    assert!(r.b.stats.leases_expired >= 1);
    assert_ne!(r.b.jobs_seq(), seq, "the task is ready again: a held long-poll must be woken");
}

#[test]
fn a_leaving_miner_moves_the_longpoll_sequence() {
    let (mut r, task, _) = one_internal_leased();
    let seq = r.b.jobs_seq();
    r.b.remove_miner(MinerId(1));
    assert_eq!(r.b.tasks[&task].active(), 0);
    assert_ne!(r.b.jobs_seq(), seq, "its task is ready again: a held long-poll must be woken");
}

#[test]
fn an_invalid_internal_proof_moves_the_longpoll_sequence() {
    let (mut r, task, _) = one_internal_leased();
    let seq = r.b.jobs_seq();
    let bad = MockVerifier::task_proof(r.b.tasks[&task].kind, &[0xee; 32], 64);
    let res = r.b.submit_proof(r.now, task, MinerId(1), bad);
    assert!(matches!(res, WorkResult::Refused(_)), "{res:?}");
    assert_eq!(r.b.tasks[&task].active(), 0);
    assert_ne!(r.b.jobs_seq(), seq, "the task is ready again: a held long-poll must be woken");
}

#[test]
fn an_expired_pair_lease_moves_the_longpoll_sequence() {
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let mut r = Rig::new(b, 4);
    r.submit(0, 4, 0);
    for a in r.b.poll(r.now) {
        assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)), WorkResult::Accepted { .. }));
    }
    let pair = r.b.poll(r.now);
    assert_eq!(pair.len(), 2);
    let seq = r.b.jobs_seq();
    let before = r.b.stats.leases_expired;
    r.b.poll(pair.iter().map(|a| a.deadline_ms).min().unwrap());
    assert!(r.b.stats.leases_expired > before);
    assert_ne!(r.b.jobs_seq(), seq, "the pair is reissued (L2)");
}

/// End to end over the API: a prover held in the long-poll is woken by the expiry the owner's
/// tick finds, within a fraction of the hold.
#[test]
fn a_held_longpoll_wakes_when_a_lease_expires() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..4).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = Arc::new(CoreApi::with_clock(b, || NOW.load(Ordering::SeqCst)));
    for s in &subs {
        assert!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(s.transfer.clone()), proof_a: Bytes(s.proofs.a.clone()), proof_b: Bytes(s.proofs.b.clone()) }).unwrap().accepted);
    }
    // A silent prover takes every ready task; a second prover then finds none and holds.
    let silent = wire::TemplateRequest { payout: Bytes(testkit::script(8)), max_tasks: Some(16), slots: Some(16), slots_a: Some(16), slots_b: Some(16), ..Default::default() };
    let taken = api.bundle_template(&silent).unwrap();
    assert!(!taken.tasks.is_empty());
    assert_eq!(taken.ready, 0, "the silent prover holds every ready task");
    let idle = wire::TemplateRequest { payout: Bytes(testkit::script(9)), max_tasks: Some(1), ..Default::default() };
    let empty = api.bundle_template(&idle).unwrap();
    assert!(empty.tasks.is_empty());
    let deadline = api.with(|b, _| b.tasks.values().flat_map(|t| t.leases.iter()).map(|l| l.deadline_ms).min().unwrap());
    let id = empty.longpollid.clone();
    let waiter = {
        let api = api.clone();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let woke = api.wait_tasks(&id, Duration::from_secs(20));
            (woke, t0.elapsed())
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    NOW.store(deadline, Ordering::SeqCst);
    api.tick();
    let (woke, took) = waiter.join().unwrap();
    assert!(api.with(|b, _| b.stats.leases_expired) >= 1);
    assert!(woke && took < Duration::from_secs(5), "held {took:?} with work ready");
    assert!(!api.bundle_template(&idle).unwrap().tasks.is_empty(), "the woken prover gets the task");
}

/// With a verify pool, a refused proof's call also runs the timers: a lease that expires there
/// wakes the held long-poll too (the sequence moves under that call's lock, so it must notify).
#[test]
fn a_refused_pooled_proof_that_expires_a_lease_wakes_the_longpoll() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..4).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let pool = Arc::new(VerifyPool::new(Arc::new(MockVerifier), 1, 4));
    let api = Arc::new(CoreApi::with_clock(b, || NOW.load(Ordering::SeqCst)).with_pool(pool));
    for s in &subs {
        assert!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(s.transfer.clone()), proof_a: Bytes(s.proofs.a.clone()), proof_b: Bytes(s.proofs.b.clone()) }).unwrap().accepted);
    }
    let silent = wire::TemplateRequest { payout: Bytes(testkit::script(8)), max_tasks: Some(16), slots: Some(16), slots_a: Some(16), slots_b: Some(16), ..Default::default() };
    let taken = api.bundle_template(&silent).unwrap();
    assert_eq!(taken.ready, 0);
    let idle = wire::TemplateRequest { payout: Bytes(testkit::script(9)), max_tasks: Some(1), ..Default::default() };
    let empty = api.bundle_template(&idle).unwrap();
    assert!(empty.tasks.is_empty());
    let deadline = api.with(|b, _| b.tasks.values().flat_map(|t| t.leases.iter()).map(|l| l.deadline_ms).min().unwrap());
    let id = empty.longpollid.clone();
    let waiter = {
        let api = api.clone();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            let woke = api.wait_tasks(&id, Duration::from_secs(20));
            (woke, t0.elapsed())
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    NOW.store(deadline, Ordering::SeqCst);
    // A proof for a task the prover never held: refused before the pool, after the timers ran.
    let tid = taken.tasks[0].task_id.split_once('.').unwrap().0;
    let foreign = wire::SubmitWork { task_id: format!("{tid}.999999"), proof: Some(Bytes(vec![0; 64])), proof_url: None, proof_sha256: None, latency: None };
    let r = api.submit_work(foreign).unwrap();
    assert_eq!(r.verdict, wire::Verdict::Refused);
    let (woke, took) = waiter.join().unwrap();
    assert!(woke && took < Duration::from_secs(5), "held {took:?} with work ready");
}
