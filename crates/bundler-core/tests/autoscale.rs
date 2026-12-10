//! Contract §3.7 (decision C-28) gaps and the miner registration of §3.6: notices of withdrawal,
//! expiry and record cells; the early A's inputs; at most `prepared_max` prepared jobs a miner;
//! miners that join and leave; `auth_mode` passed to the verifier. Mock proofs.

use bundler_core::api::CoreApi;
use bundler_core::bundler::Event;
use bundler_core::statement;
use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Bytes};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use yugen_ref::bundle::DepositInput;
use yugen_ref::params;
use yugen_ref::statement::Public;
use yugen_ref::transfer::Transfer;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn rig_with(cfg: Config, miners: u32) -> Rig {
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    Rig::new(b, miners)
}

fn c18() -> Config {
    Config { early_a: false, ..Config::default() }
}

fn ok(r: WorkResult) -> bool {
    matches!(r, WorkResult::Accepted { .. })
}

// ------------------------------------------------------------- gap 1: notices

#[test]
fn every_withdrawal_and_every_lease_expiry_reaches_the_named_miner() {
    let mut r = rig_with(c18(), 4);
    r.submit(0, 4, 0);
    let internals = r.b.poll(r.now);
    for a in &internals {
        assert!(ok(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64))));
    }
    let pair = r.b.poll(r.now);
    let (a, t) = if pair[0].kind == TaskKind::A { (&pair[0], &pair[1]) } else { (&pair[1], &pair[0]) };
    r.b.drain_notices();
    r.b.drain_events();
    // The first member's lease runs out: an expiry notice to its miner; the other is withdrawn (L2).
    r.now = t.deadline_ms.min(a.deadline_ms);
    let (first, other) = if t.deadline_ms <= a.deadline_ms { (t, a) } else { (a, t) };
    r.b.poll(r.now);
    let notes = r.b.drain_notices();
    let cancels: Vec<_> = r.b.drain_events().into_iter().filter_map(|e| if let Event::CancelTask { task, miner } = e { Some((task, miner)) } else { None }).collect();
    assert!(notes.contains(&Notice { task: first.task, miner: first.miner, kind: NoticeKind::Expired, copy: first.copy }), "{notes:?}");
    assert!(notes.contains(&Notice { task: other.task, miner: other.miner, kind: NoticeKind::Withdrawn, copy: other.copy }), "{notes:?}");
    // Criterion: every CancelTask has its withdrawal notice to the same miner.
    assert!(!cancels.is_empty());
    for (task, miner) in cancels {
        assert!(notes.iter().any(|n| n.task == task && n.miner == miner && n.kind == NoticeKind::Withdrawn), "{task:?} {miner:?}: {notes:?}");
    }
    let expired = notes.iter().filter(|n| n.kind == NoticeKind::Expired).count() as u64;
    assert_eq!(expired, r.b.stats.leases_expired, "one expiry notice a lease that ran out");
}

#[test]
fn notices_are_served_per_miner_over_the_api() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..4).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = CoreApi::with_clock(b, || NOW.load(Ordering::SeqCst));
    for s in &subs {
        assert!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(s.transfer.clone()), proof_a: Bytes(s.proofs.a.clone()), proof_b: Bytes(s.proofs.b.clone()) }).unwrap().accepted);
    }
    let payout = Bytes(testkit::script(9));
    let got = api.bundle_template(&wire::TemplateRequest { payout: payout.clone(), max_tasks: Some(1), ..Default::default() }).unwrap();
    assert_eq!(got.tasks.len(), 1);
    let task = &got.tasks[0];
    // Gap 2: an Internal is announced with its own cell; the others follow by notice.
    assert_eq!(task.kind, wire::TaskKind::BInternal);
    assert_eq!(task.payout.records, None);
    let known = task.payout.known.unwrap();
    assert_eq!(known[1].0, statement::rec_cell(&testkit::script(9)));
    assert_eq!(task.payout.pending, vec![wire::Slot::A, wire::Slot::I2, wire::Slot::T]);
    assert_eq!(api.notices(&payout, 0).unwrap().notices, vec![]);
    // The lease runs out: the next call (any) moves the expiry notice into the miner's queue.
    NOW.store(task.lease.deadline_ms + 1, Ordering::SeqCst);
    api.tick();
    let n = api.notices(&payout, 0).unwrap().notices;
    assert_eq!(n.len(), 1);
    assert_eq!((n[0].task_id.as_str(), n[0].notice, n[0].seq), (task.task_id.as_str(), wire::NoticeKind::Expired, 1));
    assert!(api.notices(&payout, 1).unwrap().notices.is_empty(), "after = the last seq seen");
    assert!(api.notices(&Bytes(testkit::script(10)), 0).unwrap().notices.is_empty(), "another miner's notices are its own");
}

// ------------------------------------------------- gap 2: the cells of an Internal

#[test]
fn internal_holders_get_the_four_cells_when_the_pair_is_designated() {
    for early in [true, false] {
        let mut r = rig_with(Config { early_a: early, ..Config::default() }, 4);
        r.submit(0, 4, 0);
        let first = r.b.poll(r.now);
        let internals: Vec<_> = first.iter().filter(|a| matches!(a.kind, TaskKind::BInternal(_))).cloned().collect();
        assert_eq!(internals.len(), 2);
        if !early {
            assert!(r.b.drain_notices().is_empty(), "no pair yet");
            for a in &internals {
                assert!(ok(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64))));
            }
            r.b.poll(r.now);
        }
        let node = r.b.nodes.values().next().unwrap();
        let cells = statement::record_cells(&node.desigs[0].bound.tree);
        let notes = r.b.drain_notices();
        for a in &internals {
            assert!(notes.contains(&Notice { task: a.task, miner: a.miner, kind: NoticeKind::Records(cells), copy: a.copy }), "early={early}: {notes:?}");
            // The cells are the ones the pair's digest is over, its own included.
            let TaskKind::BInternal(h) = a.kind else { unreachable!() };
            assert_eq!(cells[1 + h as usize], statement::rec_cell(&a.payout));
        }
    }
}

// ---------------------------------------------------- gap 3: early A inputs exist

#[test]
fn no_a_announcement_names_an_input_that_does_not_exist() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    for i in 0..6 {
        b.register_miner(1_000, testkit::miner(i));
    }
    let subs: Vec<_> = (0..16).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = CoreApi::with_clock(b, || NOW.load(Ordering::SeqCst));
    for s in &subs {
        api.with(|b, now| b.submit_transfer(now, s.clone(), Source(0)));
    }
    let (mut early_a, mut merges) = (0, 0);
    for _ in 0..200 {
        let out = api.tick();
        if out.is_empty() && api.with(|b, _| b.candidate().is_some_and(|c| c.transfers == 16)) {
            break;
        }
        for a in &out {
            let (arity, internals_done, is_sub) = api.with(|b, _| {
                let n = &b.nodes[&a.node];
                let done = n.tasks.iter().filter(|t| matches!(b.tasks[t].kind, TaskKind::BInternal(_))).all(|t| b.tasks[t].proof.is_some());
                (n.arity(), done, n.is_sub())
            });
            if a.kind == TaskKind::A {
                // The A task's inputs are its children's System A outputs (wallet proofs or child A
                // proofs), never the Internal proofs: all exist when the A goes out (C-22).
                let inp = api.bundle_inputs(&format!("{}.{}", a.task.0, a.miner.0)).unwrap().inputs;
                assert_eq!(inp.len(), arity, "every input present");
                let want = if is_sub { "leaf" } else { "child" };
                assert!(inp.iter().all(|x| x.name.starts_with(want) && x.name.ends_with(".a") && !x.data.0.is_empty()), "{:?}", inp.iter().map(|x| &x.name).collect::<Vec<_>>());
                early_a += usize::from(!internals_done);
                merges += usize::from(!is_sub);
            }
        }
        for a in out {
            api.with(|b, now| {
                b.miner_released(now, a.miner, a.task);
                b.submit_proof(now, a.task, a.miner, testkit::prove(&a, 64))
            });
        }
        NOW.fetch_add(100, Ordering::SeqCst);
    }
    assert!(api.with(|b, _| b.candidate().is_some_and(|c| c.transfers == 16)));
    assert!(early_a > 0 && merges > 0, "early A tasks {early_a}, merge A tasks {merges}");
}

// ------------------------------------------------------- gap 4: prepared jobs

#[test]
fn a_third_prepared_job_waits() {
    let mut r = rig_with(c18(), 0);
    let mut m = testkit::miner(1);
    m.push = false;
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 16, 0);
    let any = |_: TaskKind, _: u8| true;
    assert_eq!(r.b.pull(r.now, MinerId(1), 10, &any).len(), 1, "plain pull: free slots only");
    let got0 = r.b.tasks.values().find(|t| t.active() > 0).map(|t| t.id).unwrap();
    let mut got = r.b.pull_ahead(r.now, MinerId(1), 10, &any, 5);
    // One task in the card's one slot and two prepared; the rest wait for other miners.
    assert_eq!(got.len(), 2, "ahead 5 is capped at prepared_max 2");
    assert_eq!(r.b.miners[&MinerId(1)].prepared(), 2);
    let first = r.b.tasks[&got0].leases[0].deadline_ms;
    assert!(got[0].deadline_ms > first && got[1].deadline_ms > got[0].deadline_ms, "a prepared lease covers the work ahead of it");
    assert!(r.b.pull_ahead(r.now, MinerId(1), 10, &any, 2).is_empty(), "the third prepared job waits");
    assert!(r.b.ready_tasks() > 0);
    assert_eq!(r.b.stats.prepared_issued, 2);
    // The first proof is in: one more may be announced.
    let a0 = r.b.tasks[&got0].clone();
    let stmt = a0.leases[0].statement;
    r.b.miner_released(r.now, MinerId(1), got0);
    assert!(ok(r.b.submit_proof(r.now, got0, MinerId(1), MockVerifier::task_proof(a0.kind, &stmt, 64))));
    got.clear();
    assert_eq!(r.b.pull_ahead(r.now, MinerId(1), 10, &any, 2).len(), 1);
    // A push miner registered beside it is never given more than `prepared_max` beyond its slots.
    for i in 2..6 {
        r.b.register_miner(r.now, testkit::miner(i));
    }
    r.run_until(r.now + 60_000);
    for m in r.b.miners.values() {
        assert!(m.prepared() <= r.b.cfg.prepared_max as usize);
    }
}

// ------------------------------------------------------------- autoscaling

#[test]
fn a_miner_that_leaves_releases_its_leases_at_once() {
    let mut r = rig_with(c18(), 2);
    r.submit(0, 4, 0);
    let got = r.b.poll(r.now);
    assert_eq!(got.len(), 2);
    let x = &got[0];
    // Its card is free (the proof is on its way), then it leaves: the proof is not waited for.
    r.b.miner_released(r.now, x.miner, x.task);
    r.b.remove_miner(x.miner);
    assert_eq!(r.b.tasks[&x.task].active(), 0);
    assert!(r.b.ready_tasks() >= 1);
    // A miner joining later takes it.
    r.b.register_miner(r.now, testkit::miner(7));
    assert!(r.b.poll(r.now).iter().any(|a| a.task == x.task && a.miner == MinerId(7)));
}

#[test]
fn a_silent_miner_loses_its_leases_at_expiry_and_the_bundle_completes() {
    let mut r = rig_with(Config::one_shot(), 6);
    r.silent = vec![MinerId(0), MinerId(1)];
    let ts = r.submit(0, 16, 0);
    r.run_until(r.now + 300_000);
    assert!(r.b.candidate().is_some_and(|c| c.transfers as usize == ts.len()));
    assert!(r.b.stats.leases_expired >= 1);
}

#[test]
fn registration_over_the_api_sets_slots_and_systems_and_leave_frees_the_tasks() {
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..16).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = CoreApi::new(b);
    for s in &subs {
        api.with(|b, now| b.submit_transfer(now, s.clone(), Source(0)));
    }
    let payout = Bytes(testkit::script(3));
    let req = wire::TemplateRequest { payout: payout.clone(), max_tasks: Some(10), slots: Some(1), slots_a: Some(1), slots_b: Some(1), system_a: Some(false), ..Default::default() };
    let got = api.bundle_template(&req).unwrap();
    assert_eq!(got.tasks.len(), 3, "one slot and two prepared");
    assert!(got.tasks.iter().all(|t| t.kind != wire::TaskKind::AJob));
    let info = api.with(|b, _| b.miners.values().find(|m| m.info.payout == payout.0).unwrap().info.clone());
    assert_eq!((info.slots, info.slots_a, info.slots_b, info.system_a, info.system_b), (1, 1, 1, false, true));
    let ready = got.ready;
    assert!(api.leave(&payout).unwrap());
    assert!(!api.leave(&payout).unwrap());
    assert_eq!(api.with(|b, _| b.ready_tasks() as u32), ready + 3, "its leases are free at once");
}

// ------------------------------------------------------------ auth_mode

#[derive(Clone, Default)]
struct ModeSeen(Arc<Mutex<Vec<u8>>>, u8);

impl ProofVerifier for ModeSeen {
    fn verify_wallet(&self, s: System, p: &Public, lpi: &B32, proof: &[u8]) -> bool {
        MockVerifier.verify_wallet(s, p, lpi, proof)
    }
    fn verify_task(&self, k: TaskKind, s: &B32, proof: &[u8]) -> bool {
        MockVerifier.verify_task(k, s, proof)
    }
    fn verify_task_in(&self, k: TaskKind, mode: u8, s: &B32, proof: &[u8]) -> bool {
        self.0.lock().unwrap().push(mode);
        mode == self.1 && self.verify_task(k, s, proof)
    }
}

impl DepositCheck for ModeSeen {
    fn deposit_ok(&self, t: &Transfer, vin: &[DepositInput], vout: &[u8]) -> bool {
        MockVerifier.deposit_ok(t, vin, vout)
    }
}

#[test]
fn the_verifier_is_given_the_nodes_auth_mode() {
    for accept in [0u8, 1] {
        let v = ModeSeen(Arc::default(), accept);
        let mut b = Bundler::new(Config { early_a: false, ..Config::default() }, v.clone());
        testkit::seed_chain(&mut b, TIP);
        b.register_miner(1_000, testkit::miner(1));
        for seed in 0..4 {
            let t = testkit::transfer(seed, 0, TIP, false);
            let anchor = b.chain.resolve(t.anchor_slot).unwrap().clone();
            let (_, lpi) = statement::leaf_public(&t, &[], &anchor, b.cfg.branch_id, b.cfg.network, b.chain.mode);
            let s = Submission { transfer: t.encode(), vout: None, vin: vec![], proofs: WalletProofs { a: MockVerifier::wallet_proof(System::A, &lpi, 64), b: MockVerifier::wallet_proof(System::B, &lpi, 64) } };
            assert!(b.submit_transfer(1_000, s, Source(0)).accepted());
        }
        let a = b.poll(1_000).remove(0);
        assert_eq!(a.auth_mode, b.chain.mode);
        let r = b.submit_proof(1_000, a.task, a.miner, testkit::prove(&a, 64));
        assert_eq!(*v.0.lock().unwrap(), vec![b.chain.mode]);
        assert_eq!(ok(r), accept == b.chain.mode, "a verifier for another mode refuses");
        let p = b.admit_proof(1_000, a.task, a.miner, testkit::prove(&a, 64));
        if let Ok(p) = p {
            assert_eq!(p.auth_mode, b.chain.mode);
        }
    }
}

// ------------------------------------------------------------- prover liveness

/// Card-sized tasks: a 40 s proof under a lease of 1.5 x 60 s, longer than the 20 s silence deadline.
fn slow_rig(miners: u32) -> Rig {
    let mut cfg = Config::one_shot();
    cfg.predicted = TaskTimes { a_ms: 60_000, b_internal_ms: 60_000, b_top_ms: 60_000 };
    let mut r = rig_with(cfg, miners);
    r.a_ms = 40_000;
    r.b_ms = 40_000;
    r
}

/// The live copies miner `m` holds: (task, lease index).
fn held_by(r: &Rig, m: MinerId) -> Vec<(TaskId, usize)> {
    r.b.tasks.values().flat_map(|t| t.leases.iter().enumerate().filter(|(_, l)| l.miner == m && !l.expired && !l.released).map(move |(i, _)| (t.id, i))).collect()
}

#[test]
fn a_vanished_prover_loses_every_lease_at_the_silence_deadline_without_doubling() {
    // Spare provers: a re-queued task is leased again at once.
    let mut r = slow_rig(20);
    let gone = MinerId(0);
    r.vanished = vec![gone];
    let ts = r.submit(0, 16, 0);
    let t0 = r.now;
    r.run_until(t0 + r.b.cfg.miner_silence_ms - 1_000);
    let held = held_by(&r, gone);
    assert!(!held.is_empty(), "the vanished prover took work");
    let lease_ms: Vec<Ms> = held.iter().map(|(t, i)| { let l = &r.b.tasks[t].leases[*i]; l.deadline_ms - l.issued_ms }).collect();
    assert!(r.b.tasks[&held[0].0].leases[held[0].1].deadline_ms > t0 + 60_000, "the lease alone would hold the task past a minute");
    r.run_until(t0 + r.b.cfg.miner_silence_ms + 2);
    assert!(r.b.miners[&gone].gone);
    assert_eq!(r.b.stats.miners_gone, 1);
    assert_eq!(r.b.stats.leases_released_silent, held.len() as u64);
    assert_eq!(r.b.stats.leases_expired, 0, "released for silence, not expired");
    let told = r.b.drain_notices().into_iter().filter(|n| n.miner == gone && n.kind == bundler_core::bundler::NoticeKind::Expired).count();
    assert_eq!(told, held.len(), "each released lease is noticed to its prover as expired");
    for ((t, i), was) in held.iter().zip(&lease_ms) {
        let task = &r.b.tasks[t];
        let l = &task.leases[*i];
        assert!(l.released && l.expired && !l.timed_out, "{l:?}");
        // Re-queued and leased again at once, to another prover, with a lease that did not double.
        let again = task.leases.iter().skip(i + 1).find(|l| !l.released).unwrap_or_else(|| panic!("task {t:?} re-issued"));
        assert_ne!(again.miner, gone);
        if !task.paired() {
            assert_eq!(again.deadline_ms - again.issued_ms, *was, "no doubling for a vanished prover");
        }
    }
    r.run_until(t0 + 900_000);
    assert!(r.b.candidate().is_some_and(|c| c.transfers as usize == ts.len()));
    assert!(r.b.miners[&gone].gone, "never heard from again");
}

#[test]
fn a_prover_that_comes_back_is_paid_for_a_first_late_proof_once_and_takes_new_work() {
    let mut r = slow_rig(20);
    let back = MinerId(0);
    r.vanished = vec![back];
    let ts = r.submit(0, 16, 0);
    let t0 = r.now;
    r.run_until(t0 + r.b.cfg.miner_silence_ms - 1_000);
    let mine: Vec<Assignment> = r.issued.iter().filter(|a| a.miner == back).cloned().collect();
    let internal = mine.iter().find(|a| matches!(a.kind, TaskKind::BInternal(_))).expect("an Internal copy").clone();
    r.run_until(t0 + r.b.cfg.miner_silence_ms + 2);
    assert!(r.b.miners[&back].gone);
    // Its Internal proof arrives after the release and before the re-issued copy's: it verifies
    // first, so it counts (D-4), once.
    r.now += 1;
    // Sniping: the re-issued copy is live, and the late proof still wins if it verifies first
    // (D-4, as after an expiry). Going silent gains the prover nothing: its proof would have won
    // the same way had it stayed in touch, and the release only gave it a competitor.
    assert!(r.b.tasks[&internal.task].leases.iter().any(|l| l.miner != back && !l.expired && !l.released), "a re-issued copy is live");
    let late = r.b.stats.late_accepted;
    assert!(ok(r.b.submit_proof(r.now, internal.task, back, testkit::prove(&internal, 64))));
    assert_eq!(r.b.stats.late_accepted, late + 1);
    assert!(!r.b.miners[&back].gone, "heard from again");
    let t = &r.b.tasks[&internal.task];
    assert_eq!((t.state, t.done_by), (bundler_core::node::TaskState::Done, Some(back)));
    let h = match internal.kind { TaskKind::BInternal(h) => h as usize & 1, _ => unreachable!() };
    assert_eq!(r.b.nodes[&internal.node].recs.i[h], testkit::script(0), "its record is the node's: paid once");
    // The re-issued copy's proof is a duplicate: no second payout.
    let other = r.issued.iter().rev().find(|a| a.task == internal.task && a.miner != back).expect("re-issued").clone();
    r.flight.retain(|(_, a)| a.task != internal.task);
    assert_eq!(r.b.submit_proof(r.now, other.task, other.miner, testkit::prove(&other, 64)), WorkResult::Refused(bundler_core::bundler::WorkRefusal::Duplicate));
    // A pair member it held was voided with its pair: refused as after an expiry.
    if let Some(p) = mine.iter().find(|a| a.desig.is_some()) {
        assert_eq!(r.b.submit_proof(r.now, p.task, back, testkit::prove(p, 64)), WorkResult::Refused(bundler_core::bundler::WorkRefusal::Expired));
    }
    // Back for good: it is offered work again. The others leave, so the bundle is finished by it
    // alone (a prover that missed is otherwise placed after those that did not).
    r.vanished.clear();
    for i in 1..20 {
        r.b.remove_miner(MinerId(i));
    }
    r.flight.retain(|(_, a)| a.miner == back);
    let since = r.issued.len();
    r.run_until(t0 + 900_000);
    assert!(r.issued[since..].iter().any(|a| a.miner == back), "a returning prover takes new work");
    assert!(r.b.candidate().is_some_and(|c| c.transfers as usize == ts.len()));
}

#[test]
fn a_prover_that_calls_but_never_proves_still_loses_its_leases_at_their_deadline() {
    // The abuse case: calling keeps a prover from being declared gone, never a lease alive.
    let mut r = slow_rig(4);
    let idle = MinerId(0);
    r.silent = vec![idle];
    let ts = r.submit(0, 16, 0);
    let t0 = r.now;
    r.run_until(t0 + 1_000);
    let held = held_by(&r, idle);
    assert!(!held.is_empty());
    let end = held.iter().map(|(t, i)| r.b.tasks[t].leases[*i].deadline_ms).max().unwrap();
    r.run_until(end + 1);
    assert!(!r.b.miners[&idle].gone);
    assert_eq!(r.b.stats.leases_released_silent, 0);
    for (t, i) in &held {
        let task = &r.b.tasks[t];
        let l = &task.leases[*i];
        assert!(l.expired && l.timed_out, "expired on its own clock: {l:?}");
    }
    r.run_until(t0 + 1_800_000);
    assert!(r.b.candidate().is_some_and(|c| c.transfers as usize == ts.len()));
    // A genuine timeout of a live prover still doubles the next copy's lease (C-23).
    let mut checked = 0;
    for (t, i) in held.iter().filter(|(t, _)| !r.b.tasks[t].paired()) {
        let task = &r.b.tasks[t];
        let (l, again) = (&task.leases[*i], &task.leases[i + 1]);
        assert!(again.deadline_ms - again.issued_ms >= 2 * (l.deadline_ms - l.issued_ms) - r.b.cfg.handoff_ms, "{again:?} vs {l:?}");
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn a_long_poll_is_held_a_third_of_the_silence_deadline_and_reading_notices_is_heard() {
    let mut b = Bundler::new(Config { miner_silence_ms: 300, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let api = CoreApi::new(b);
    let payout = Bytes(testkit::script(3));
    let t = api.bundle_template(&wire::TemplateRequest { payout: payout.clone(), ..Default::default() }).unwrap();
    let start = std::time::Instant::now();
    assert!(!api.wait_tasks(&t.longpollid, std::time::Duration::from_secs(60)));
    // Held about a third of the 300 ms deadline (100 ms), not the 60 s asked for.
    assert!(start.elapsed() < std::time::Duration::from_secs(1), "held {:?}", start.elapsed());
    let mid = api.with(|b, _| { let m = b.miners.values_mut().find(|m| m.info.payout == payout.0).unwrap(); m.last_seen_ms = 0; m.gone = true; m.info.id });
    api.notices(&payout, 0).unwrap();
    api.with(|b, now| {
        let m = &b.miners[&mid];
        assert!(!m.gone && m.last_seen_ms + 1_000 >= now);
    });
}

/// A 2-slot pull prover proving two Internals (40 s each, leases 90 s) is cut off for 25 s
/// (deadline 20 s) and returns with its card still busy on both: `(rig, its two copies, t0)`.
fn back_after_25_s() -> (Rig, Vec<Assignment>, Ms) {
    let mut cfg = Config { early_a: false, miner_silence_ms: 20_000, ..Config::one_shot() };
    cfg.predicted = TaskTimes { a_ms: 60_000, b_internal_ms: 60_000, b_top_ms: 60_000 };
    let mut r = rig_with(cfg, 0);
    let mut m = testkit::miner(5);
    (m.push, m.slots, m.slots_a, m.slots_b) = (false, 2, 2, 2);
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 16, 0);
    let mine = r.b.pull(r.now, MinerId(5), 2, &|_, _| true);
    assert_eq!(mine.len(), 2);
    let t0 = r.now;
    r.b.poll(t0 + 25_000);
    let m = &r.b.miners[&MinerId(5)];
    assert!(m.gone);
    assert_eq!(r.b.stats.leases_released_silent, 2);
    assert_eq!(m.busy.len(), 2, "its card is still proving both");
    assert_eq!(m.missed, 0, "a silence release is not a miss");
    // Back: no free slot, so nothing, although its two tasks are ready again.
    assert!(r.b.pull(t0 + 25_001, MinerId(5), 8, &|_, _| true).is_empty());
    assert!(!r.b.miners[&MinerId(5)].gone);
    (r, mine, t0)
}

#[test]
fn a_prover_back_from_a_short_silence_is_offered_only_its_truly_free_slots() {
    let (mut r, mine, t0) = back_after_25_s();
    let any = |_: TaskKind, _: u8| true;
    // One proof arrives (late, first): one slot is free, so one new task. Its other task, still on
    // its card, may come back to it as well: that takes no new slot (the same card work, re-bound).
    assert!(ok(r.b.submit_proof(t0 + 30_000, mine[0].task, MinerId(5), testkit::prove(&mine[0], 64))));
    let got = r.b.pull(t0 + 30_001, MinerId(5), 8, &any);
    assert!(got.iter().any(|a| a.task == mine[1].task), "its own task, still on its card, is offered back");
    let new: Vec<_> = got.iter().filter(|a| a.task != mine[1].task).collect();
    assert_eq!(new.len(), 1, "{:?}", got.iter().map(|a| (a.task, a.kind)).collect::<Vec<_>>());
    assert_eq!(r.b.miners[&MinerId(5)].busy.len(), 2);
}

#[test]
fn a_released_leases_slot_frees_at_its_original_end() {
    let (mut r, mine, _) = back_after_25_s();
    let end = mine.iter().map(|a| a.deadline_ms).max().unwrap();
    assert!(r.b.pull(end - 1, MinerId(5), 8, &|_, _| true).is_empty());
    assert_eq!(r.b.miners[&MinerId(5)].busy.len(), 2);
    assert!(r.b.next_timer(end - 1).is_some_and(|t| t <= end));
    assert_eq!(r.b.pull(end, MinerId(5), 8, &|_, _| true).len(), 2, "both slots free at the leases' end");
}

#[test]
fn a_silence_release_wakes_a_held_long_poll() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let cfg = Config { early_a: false, miner_silence_ms: 20_000, predicted: TaskTimes { a_ms: 60_000, b_internal_ms: 60_000, b_top_ms: 60_000 }, ..Config::one_shot() };
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..4).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = Arc::new(CoreApi::with_clock(b, || NOW.load(Ordering::SeqCst)));
    for s in &subs {
        api.with(|b, now| b.submit_transfer(now, s.clone(), Source(0)));
    }
    let gone = wire::TemplateRequest { payout: Bytes(testkit::script(8)), max_tasks: Some(16), slots: Some(16), slots_a: Some(16), slots_b: Some(16), ..Default::default() };
    assert_eq!(api.bundle_template(&gone).unwrap().ready, 0, "the vanishing prover holds every ready task");
    let idle = wire::TemplateRequest { payout: Bytes(testkit::script(9)), max_tasks: Some(1), ..Default::default() };
    let empty = api.bundle_template(&idle).unwrap();
    assert!(empty.tasks.is_empty());
    let id = empty.longpollid.clone();
    let waiter = {
        let api = api.clone();
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            (api.wait_tasks(&id, std::time::Duration::from_secs(60)), t0.elapsed())
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(100));
    // Past the silence deadline of the first prover, long before its 90 s leases end. The idle one
    // is heard from (its notices) meanwhile.
    NOW.store(1_000 + 20_002, Ordering::SeqCst);
    api.notices(&idle.payout, 0).unwrap();
    api.tick();
    let (woke, took) = waiter.join().unwrap();
    assert!(api.with(|b, _| b.stats.leases_released_silent) >= 1);
    assert_eq!(api.with(|b, _| b.stats.leases_expired), 0);
    assert!(woke && took < std::time::Duration::from_secs(5), "held {took:?} with work ready");
    assert!(!api.bundle_template(&idle).unwrap().tasks.is_empty(), "the woken prover gets the work");
}

#[test]
fn fetching_inputs_counts_as_contact_only_for_a_prover_leased_the_task() {
    let mut b = Bundler::new(Config { early_a: false, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..4).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = CoreApi::new(b);
    for s in &subs {
        api.with(|b, now| b.submit_transfer(now, s.clone(), Source(0)));
    }
    let (pa, pb) = (Bytes(testkit::script(3)), Bytes(testkit::script(4)));
    let got = api.bundle_template(&wire::TemplateRequest { payout: pa.clone(), ..Default::default() }).unwrap();
    let task = got.tasks[0].task_id.clone();
    api.bundle_template(&wire::TemplateRequest { payout: pb.clone(), kinds: Some(vec![]), ..Default::default() }).unwrap();
    let ids = api.with(|b, _| {
        let id = |p: &Bytes| b.miners.values().find(|m| m.info.payout == p.0).unwrap().info.id;
        (id(&pa), id(&pb))
    });
    api.with(|b, _| {
        for m in b.miners.values_mut() {
            m.last_seen_ms = 0;
        }
    });
    let tid = task.split_once('.').unwrap().0;
    // A made-up id naming the other prover: served (inputs are public) but no contact.
    api.bundle_inputs(&format!("{tid}.{}", ids.1 .0)).unwrap();
    assert_eq!(api.with(|b, _| b.miners[&ids.1].last_seen_ms), 0);
    api.bundle_inputs(&task).unwrap();
    assert!(api.with(|b, _| b.miners[&ids.0].last_seen_ms) > 0);
}
