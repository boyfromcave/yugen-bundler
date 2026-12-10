//! Leases and the prover's own queue (docs/lease-sizing.md). A prover that declares no slots is
//! leased only what one card can start now (`Config::undeclared_slots`) plus `prepared_max` ahead
//! with leases that cover the wait, so a healthy card proving at its predicted speed loses no lease
//! to the queue on its card; a vanished card's tasks are leased again within its silence deadline
//! plus one lease; and every copy has a wire id of its own, so a notice about an earlier copy never
//! names a later copy leased to the same prover. Over `CoreApi`, as a prover sees it. Mock proofs.

use bundler_core::api::CoreApi;
use bundler_core::testkit;
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Bytes};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;
const PREDICT: TaskTimes = TaskTimes { a_ms: 2_000, b_internal_ms: 10_000, b_top_ms: 10_000 };

fn task_kind(t: &wire::BundleTask) -> TaskKind {
    match (t.kind, t.statement.half) {
        (wire::TaskKind::AJob, _) => TaskKind::A,
        (wire::TaskKind::BInternal, h) => TaskKind::BInternal(h.unwrap()),
        (wire::TaskKind::BTop, _) => TaskKind::BTop,
    }
}

fn predicted(k: TaskKind) -> Ms {
    match k {
        TaskKind::A => PREDICT.a_ms,
        TaskKind::BInternal(_) => PREDICT.b_internal_ms,
        TaskKind::BTop => PREDICT.b_top_ms,
    }
}

/// A bundler holding `n` transfers, served over `CoreApi` on the clock `now`.
fn api_with(n: u64, now: fn() -> Ms) -> CoreApi<MockVerifier> {
    let cfg = Config { predicted: PREDICT, miner_silence_ms: 20_000, ..Config::one_shot() };
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..n).map(|s| testkit::submission(&b, &testkit::transfer(s, 0, TIP, false), 64)).collect();
    let api = CoreApi::with_clock(b, now);
    for s in &subs {
        assert!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(s.transfer.clone()), proof_a: Bytes(s.proofs.a.clone()), proof_b: Bytes(s.proofs.b.clone()) }).unwrap().accepted);
    }
    api
}

/// A prover's card: one System A job and two System B jobs at once, each taking `speed` (permille)
/// of its kind's predicted time. Every 500 ms, while fewer than two leased tasks wait in its own
/// queue, it asks for up to 8 more and declares no slots (as a deployed prover does); it reads its
/// notices and drops a waiting task whose id an `expired` or `withdrawn` notice names.
struct Card {
    payout: Bytes,
    speed: u64,
    queue: VecDeque<wire::BundleTask>,
    running: Vec<(wire::BundleTask, Ms)>,
    after: u64,
    gone: bool,
}

impl Card {
    fn new(i: u32, speed: u64) -> Card {
        Card { payout: Bytes(testkit::script(i)), speed, queue: VecDeque::new(), running: vec![], after: 0, gone: false }
    }

    fn step(&mut self, api: &CoreApi<MockVerifier>, now: Ms, poll: bool) {
        if self.gone {
            return;
        }
        // Finished jobs are submitted.
        let (done, run): (Vec<_>, Vec<_>) = std::mem::take(&mut self.running).into_iter().partition(|(_, end)| *end <= now);
        self.running = run;
        for (t, _) in done {
            let proof = MockVerifier::task_proof(task_kind(&t), &t.statement.digest.0, 70);
            api.submit_work(wire::SubmitWork { task_id: t.task_id.clone(), proof: Some(Bytes(proof)), proof_url: None, proof_sha256: None, latency: None }).unwrap();
        }
        if poll {
            if self.queue.len() < 2 {
                let got = api.bundle_template(&wire::TemplateRequest { payout: self.payout.clone(), max_tasks: Some(8), ..Default::default() }).unwrap();
                self.queue.extend(got.tasks);
            }
            for n in api.notices(&self.payout, self.after).unwrap().notices {
                self.after = n.seq;
                if matches!(n.notice, wire::NoticeKind::Expired | wire::NoticeKind::Withdrawn) {
                    self.queue.retain(|t| t.task_id != n.task_id);
                }
            }
        }
        // Waiting tasks start in order as their system has room.
        let busy = |run: &Vec<(wire::BundleTask, Ms)>, a: bool| run.iter().filter(|(t, _)| (t.kind == wire::TaskKind::AJob) == a).count();
        let mut i = 0;
        while i < self.queue.len() {
            let a = self.queue[i].kind == wire::TaskKind::AJob;
            if busy(&self.running, a) < if a { 1 } else { 2 } {
                let t = self.queue.remove(i).unwrap();
                let end = now + predicted(task_kind(&t)) * self.speed / 1000;
                self.running.push((t, end));
            } else {
                i += 1;
            }
        }
    }
}

/// Runs the cards in 100 ms steps until every transfer is under one proven root, or `until`.
fn run(api: &CoreApi<MockVerifier>, clock: &AtomicU64, cards: &mut [Card], n: u32, until: Ms, mut at: impl FnMut(Ms, &mut [Card])) -> Option<Ms> {
    let mut now = clock.load(Ordering::SeqCst);
    while now < until {
        now += 100;
        clock.store(now, Ordering::SeqCst);
        at(now, cards);
        for c in cards.iter_mut() {
            c.step(api, now, now % 500 == 0);
        }
        api.tick();
        if api.with(|b, _| b.candidate().is_some_and(|c| c.transfers == n)) {
            return Some(now);
        }
    }
    None
}

/// The regression of fast-testnet run 12: a healthy card that proves at its predicted speed, asking
/// for more work while it has little queued, must not lose leases to its own queue. Before the fix
/// it was leased every ready task it asked for and the later ones ran out while they waited.
#[test]
fn a_healthy_card_with_a_backlog_keeps_its_leases() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let api = api_with(64, || NOW.load(Ordering::SeqCst));
    let mut cards = [Card::new(1, 900), Card::new(2, 900)];
    let done = run(&api, &NOW, &mut cards, 64, 3_600_000, |_, _| {});
    assert!(done.is_some(), "the tree is proved");
    let (expired, max_held) = api.with(|b, _| (b.stats.leases_expired, b.miners.values().map(|m| m.busy.len()).max().unwrap_or(0)));
    assert_eq!(expired, 0, "no lease of a healthy card runs out");
    let (s, _, _) = Config::default().undeclared_slots;
    assert!(max_held <= s as usize + Config::default().prepared_max as usize, "held {max_held}");
}

/// A prover that declares its slots is held to them alone (a field it leaves out is no limit), and
/// one that declares none is held to `Config::undeclared_slots`.
#[test]
fn declared_slots_replace_the_undeclared_default() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let api = api_with(64, || NOW.load(Ordering::SeqCst));
    let quiet = Bytes(testkit::script(1));
    let loud = Bytes(testkit::script(2));
    let got = api.bundle_template(&wire::TemplateRequest { payout: quiet, max_tasks: Some(64), ..Default::default() }).unwrap();
    let (s, _, _) = Config::default().undeclared_slots;
    assert!(got.tasks.len() <= s as usize + Config::default().prepared_max as usize, "{}", got.tasks.len());
    let got = api.bundle_template(&wire::TemplateRequest { payout: loud, max_tasks: Some(16), slots: Some(16), ..Default::default() }).unwrap();
    assert_eq!(got.tasks.len(), 16, "slots 16 with slots_a and slots_b undeclared: 16 of any system");
}

/// A card vanishes (no call, no proof, no `leavebundlework`) while holding leases: each of its tasks
/// is leased again to the card still answering within the silence deadline plus one lease, and the
/// tree is proved. No task waits for a vanished card's lease to run out.
#[test]
fn a_vanished_cards_tasks_are_leased_again_within_the_silence_deadline_and_one_lease() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let api = api_with(64, || NOW.load(Ordering::SeqCst));
    let mut cards = [Card::new(1, 900), Card::new(2, 900)];
    let silence = api.with(|b, _| b.cfg.miner_silence_ms);
    let lease_max = api.with(|b, _| (PREDICT.b_internal_ms.max(PREDICT.b_top_ms) * b.cfg.lease_permille / 1000) + b.cfg.handoff_ms);
    let mut held: BTreeMap<TaskId, Ms> = BTreeMap::new();
    let mut vanished_at = None;
    let done = run(&api, &NOW, &mut cards, 64, 3_600_000, |now, cards| {
        if vanished_at.is_none() && now >= 20_000 && !cards[0].running.is_empty() {
            cards[0].gone = true;
            vanished_at = Some(now);
            // Its last call was its last poll (every 500 ms).
            let last = now - now % 500;
            for t in cards[0].running.iter().map(|x| &x.0).chain(cards[0].queue.iter()) {
                let tid = TaskId(t.task_id.split('.').next().unwrap().parse().unwrap());
                held.insert(tid, last);
            }
        }
    });
    let gone_mid = api.with(|b, _| b.miners.values().find(|m| m.info.payout == testkit::script(1)).map(|m| m.info.id).unwrap());
    assert!(vanished_at.is_some() && !held.is_empty());
    assert!(done.is_some(), "the tree is proved without the vanished card");
    api.with(|b, _| {
        assert!(b.stats.leases_released_silent > 0, "the silence deadline released its leases");
        for (tid, last) in &held {
            let Some(t) = b.tasks.get(tid) else { continue };
            // Its next copy, to another prover, if the task still needed one.
            let next = t.leases.iter().find(|l| l.miner != gone_mid && l.issued_ms > *last);
            if let Some(l) = next {
                // Plus one poll interval of the live card (500 ms): it is leased on its next call.
                assert!(l.issued_ms <= last + silence + 1 + lease_max + 500, "{tid:?} leased again at {} (last heard {last})", l.issued_ms);
            } else {
                assert!(t.leases.iter().all(|l| l.miner == gone_mid || l.issued_ms <= *last) && matches!(t.state, node::TaskState::Done | node::TaskState::Cancelled), "{tid:?} {:?}", t.state);
            }
        }
    });
}

/// A task leased again to the prover whose copy ran out gets an id of its own: the `expired`
/// notice names the earlier copy only, so a prover that drops what a notice names keeps the new one.
#[test]
fn a_copy_leased_again_to_the_same_prover_has_an_id_of_its_own() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let api = api_with(4, || NOW.load(Ordering::SeqCst));
    let payout = Bytes(testkit::script(1));
    let req = wire::TemplateRequest { payout: payout.clone(), max_tasks: Some(1), ..Default::default() };
    let first = api.bundle_template(&req).unwrap().tasks.remove(0);
    NOW.store(first.lease.deadline_ms + 1, Ordering::SeqCst);
    // The same prover's next call runs the expiry and is leased the task again.
    let again = api.bundle_template(&wire::TemplateRequest { max_tasks: Some(8), ..req }).unwrap().tasks;
    let task_of = |id: &str| id.split('.').next().unwrap().to_string();
    let second = again.iter().find(|t| task_of(&t.task_id) == task_of(&first.task_id)).expect("leased again");
    assert_ne!(second.task_id, first.task_id);
    let notices = api.notices(&payout, 0).unwrap().notices;
    let expired: Vec<_> = notices.iter().filter(|n| n.notice == wire::NoticeKind::Expired).map(|n| n.task_id.clone()).collect();
    assert_eq!(expired, vec![first.task_id.clone()]);
    // Inputs and proofs still take either form of id.
    assert!(api.bundle_inputs(&second.task_id).is_ok());
    let old_form = second.task_id.rsplit_once('.').unwrap().0.to_string();
    assert!(api.bundle_inputs(&old_form).is_ok());
}

/// A prover whose leases ran out and whose copies it dropped is not shut out: once another prover's
/// copy of each task verifies, the expired copies' slots free and it is leased work again.
#[test]
fn a_prover_whose_leases_ran_out_is_leased_again_once_the_tasks_are_done_elsewhere() {
    static NOW: AtomicU64 = AtomicU64::new(1_000);
    let api = api_with(256, || NOW.load(Ordering::SeqCst));
    let slow = wire::TemplateRequest { payout: Bytes(testkit::script(1)), max_tasks: Some(8), ..Default::default() };
    let held = api.bundle_template(&slow).unwrap().tasks;
    assert!(!held.is_empty());
    let end = held.iter().map(|t| t.lease.deadline_ms).max().unwrap();
    NOW.store(end + 1, Ordering::SeqCst);
    api.tick();
    // Another prover takes and proves every copy that went back out.
    let other = wire::TemplateRequest { payout: Bytes(testkit::script(2)), max_tasks: Some(64), slots: Some(u8::MAX), ..Default::default() };
    let task_of = |id: &str| id.split('.').next().unwrap().to_string();
    let mine: Vec<String> = held.iter().map(|t| task_of(&t.task_id)).collect();
    for t in api.bundle_template(&other).unwrap().tasks.iter().filter(|t| mine.contains(&task_of(&t.task_id))) {
        let proof = MockVerifier::task_proof(task_kind(t), &t.statement.digest.0, 70);
        api.submit_work(wire::SubmitWork { task_id: t.task_id.clone(), proof: Some(Bytes(proof)), proof_url: None, proof_sha256: None, latency: None }).unwrap();
    }
    assert!(api.with(|b, _| b.ready_tasks()) > 0, "work is left for the slow prover");
    let busy = api.with(|b, _| b.miners.values().find(|m| m.info.payout == testkit::script(1)).map(|m| m.busy.len()).unwrap());
    assert_eq!(busy, 0, "the slots of its expired copies are free once the tasks are done");
    let again = api.bundle_template(&slow).unwrap().tasks;
    assert!(!again.is_empty(), "the slow prover is leased work again");
}
