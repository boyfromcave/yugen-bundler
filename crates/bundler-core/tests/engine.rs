//! Acceptance tests of the bundler core on mock proofs (design-transfer-pipeline TP-1 to TP-6).

use bundler_core::bundler::Event;
use bundler_core::node::{MergeKind, NodeState, TaskState};
use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use std::collections::BTreeMap;
use yugen_ref::params;
use yugen_ref::safety::{self, TxKind, TxWeight};

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn rig_with(cfg: Config, miners: u32) -> Rig {
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    Rig::new(b, miners)
}

fn rig(miners: u32) -> Rig {
    rig_with(Config::default(), miners)
}

/// The C-18 policy (the pair designated after the Internals verify): the tests written for it keep
/// their assertions and run with early A off; early A has its own tests (C-22).
fn c18(mut cfg: Config) -> Config {
    cfg.early_a = false;
    cfg
}

fn fee(class: u8) -> u64 {
    params::BASE_FEE << class
}

// ------------------------------------------------------------------ mempool (TP-1, TP-2)

#[test]
fn admission_conflicts_and_status() {
    let mut r = rig(0);
    let t = testkit::transfer(1, 0, TIP, false);
    let s = testkit::submission(&r.b, &t, 64);
    let res = r.b.submit_transfer(r.now, s.clone(), Source(7));
    assert_eq!(res.outcome, Admit::Accepted { replaced: None });
    assert_eq!(res.route, Some(Route::Bundle));
    assert_eq!(r.b.status(&t.nf[0]), TransferStatus::Pending);
    let ev = r.b.drain_events();
    assert!(ev.contains(&Event::Announce { nf1: t.nf[0] }) && ev.contains(&Event::RelayBody { nf1: t.nf[0], forward_only: false }));
    // The same transfer again is idempotent.
    assert_eq!(r.b.submit_transfer(r.now, s.clone(), Source(7)).outcome, Admit::AlreadyHeld);
    // First seen wins: another transfer on the same nullifier at the same fee is refused...
    let mut c = t.clone();
    c.cm[0][0] ^= 1;
    assert_eq!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &c, 64), Source(8)).outcome, Admit::Refused(Refusal::Conflict));
    // ...and one that pays the old fee plus its own weight replaces it (plan section 7 fee bump).
    c.fee_class = 1;
    assert_eq!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &c, 64), Source(8)).outcome, Admit::Accepted { replaced: Some(t.nf[0]) });
    assert_eq!(r.b.mempool.entries[&c.nf[0]].transfer, c);
    assert_eq!(r.b.mempool.stats.replaced, 1);
    // A bad proof is refused and its source banned.
    let u = testkit::transfer(2, 0, TIP, false);
    let mut bad = testkit::submission(&r.b, &u, 64);
    bad.proofs.b[5] ^= 1;
    r.b.drain_events();
    assert_eq!(r.b.submit_transfer(r.now, bad, Source(9)).outcome, Admit::Refused(Refusal::BadProof));
    assert!(r.b.drain_events().contains(&Event::Ban { source: Source(9) }));
    assert_eq!(r.b.status(&u.nf[0]), TransferStatus::Unknown);
    // Malformed bytes; a canary claim (leaf route only); an anchor the chain cannot resolve.
    let mut m = testkit::submission(&r.b, &u, 64);
    m.transfer.pop();
    assert_eq!(r.b.submit_transfer(r.now, m, Source(9)).outcome, Admit::Refused(Refusal::Malformed));
    let mut far = testkit::submission(&r.b, &u, 64);
    far.transfer[1] = far.transfer[1].wrapping_add(100);
    assert_eq!(r.b.submit_transfer(r.now, far, Source(9)).outcome, Admit::Refused(Refusal::AnchorWindow));
    // A leaf transfer (LEAFFEE) is admitted as the leaf route and may be bundled (section 16.1).
    let l = testkit::transfer(3, 2, TIP, true);
    let res = r.b.submit_transfer(r.now, testkit::submission(&r.b, &l, 64), Source(1));
    assert!(res.accepted() && res.route == Some(Route::Leaf));
    assert_eq!(r.b.mempool.entries[&l.nf[0]].fee, fee(2) + params::LEAF_PROOF_FEE);
}

#[test]
fn fee_check_runs_before_any_proof() {
    let mut cfg = Config::default();
    cfg.relay_rate = 1_000_000; // 232 bytes then cost 232,000 zatoshi: above a class-0 fee
    let mut r = rig_with(cfg, 0);
    let t = testkit::transfer(1, 0, TIP, false);
    let res = r.b.submit_transfer(r.now, testkit::submission(&r.b, &t, 64), Source(1));
    assert_eq!(res.outcome, Admit::Refused(Refusal::FeeTooLow));
    assert_eq!(r.b.mempool.stats.wallet_proofs_verified, 0);
    let t = testkit::transfer(1, 2, TIP, false);
    assert!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &t, 64), Source(1)).accepted());
    assert_eq!(r.b.mempool.stats.wallet_proofs_verified, 2);
}

#[test]
fn plain_node_announces_and_forwards_without_holding_proofs() {
    let mut cfg = Config::default();
    cfg.node_bundle = false;
    let mut r = rig_with(cfg, 4);
    for t in (0..8).map(|s| testkit::transfer(s, 0, TIP, false)) {
        assert!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &t, 64), Source(1)).accepted());
        assert_eq!(r.b.status(&t.nf[0]), TransferStatus::Announced);
        assert!(r.b.mempool.entries[&t.nf[0]].proofs.is_none());
        let ev = r.b.drain_events();
        assert!(ev.contains(&Event::RelayBody { nf1: t.nf[0], forward_only: true }) && ev.contains(&Event::Announce { nf1: t.nf[0] }));
    }
    r.run_until(60_000);
    assert!(r.issued.is_empty() && r.b.nodes.is_empty());
    // The nullifier index still works network-wide: a conflicting transfer is refused.
    let mut c = testkit::transfer(3, 0, TIP, false);
    c.cm[1][7] ^= 1;
    assert_eq!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &c, 64), Source(2)).outcome, Admit::Refused(Refusal::Conflict));
}

#[test]
fn announcement_then_body_on_a_bundling_node() {
    let mut r = rig(0);
    let t = testkit::transfer(1, 0, TIP, false);
    let s = testkit::submission(&r.b, &t, 64);
    let a = Announcement { transfer: s.transfer.clone(), proof_hash: [[1; 32], [2; 32]] };
    assert!(r.b.announce(r.now, a).accepted());
    assert_eq!(r.b.status(&t.nf[0]), TransferStatus::Announced);
    assert!(r.b.drain_events().contains(&Event::FetchBody { nf1: t.nf[0] }));
    assert_eq!(r.b.submit_transfer(r.now, s, Source(1)).outcome, Admit::Accepted { replaced: None });
    assert_eq!(r.b.status(&t.nf[0]), TransferStatus::Pending);
}

#[test]
fn expiry_and_anchor_margin() {
    let mut r = rig(8);
    // Anchored 5 grid points back: 80 blocks of its 96 are gone, fewer than ANCHOR_MARGIN (24) are left.
    let old = testkit::transfer_at(1, 0, yugen_ref::transfer::wallet_anchor(TIP) - 80, false);
    assert!(r.b.submit_transfer(r.now, testkit::submission(&r.b, &old, 64), Source(1)).accepted());
    let fresh = r.submit(10, 4, 0);
    r.run_until(30_000);
    assert_eq!(r.b.status(&old.nf[0]), TransferStatus::Pending, "admitted, never bundled");
    assert!(r.b.nodes.values().all(|n| n.leaves.iter().all(|l| l.nf1 != old.nf[0])));
    assert_eq!(r.b.status(&fresh[0].nf[0]), TransferStatus::InCandidate);
    let left = r.b.chain.blocks_left(yugen_ref::transfer::wallet_anchor(TIP) - 80);
    for _ in 0..left {
        assert_eq!(r.b.status(&old.nf[0]), TransferStatus::Pending);
        r.connect(0, &[]);
    }
    assert_eq!(r.b.status(&old.nf[0]), TransferStatus::Dropped(DropReason::Expired));
    // The fresh node lives on until its own anchor leaves the window, then dies whole.
    let n = r.b.candidate().unwrap();
    assert_eq!(n.transfers, 4);
    while r.b.chain.blocks_left(yugen_ref::transfer::wallet_anchor(TIP)) > 0 {
        r.connect(0, &[]);
    }
    assert!(r.b.candidate().is_none());
    assert_eq!(r.b.status(&fresh[0].nf[0]), TransferStatus::Dropped(DropReason::Expired));
    assert!(r.b.nodes.values().all(|n| n.state == NodeState::Dead(bundler_core::node::DeadReason::Anchor)));
}

// ---------------------------------------------------------------- assembler

#[test]
fn class_first_four_of_one_class_and_sub_wait() {
    let mut r = rig_with(c18(Config::default()), 64);
    r.submit(100, 5, 0);
    r.submit(200, 4, 3);
    r.submit(300, 1, 2);
    let first = r.b.poll(r.now);
    // Two full sub-bundles exist at once; the class-3 one is issued first.
    let subs: Vec<_> = r.b.nodes.values().collect();
    assert_eq!(subs.len(), 2);
    assert!(subs.iter().all(|n| n.leaves.len() == 4));
    assert_eq!(first[0].class, 3);
    assert!(first.iter().position(|a| a.class == 0).unwrap() > first.iter().rposition(|a| a.class == 3).unwrap());
    // Inside a sub-bundle the transfers are in H(nf_1) order.
    for n in r.b.nodes.values() {
        let keys: Vec<_> = n.leaves.iter().map(|l| r.b.mempool.entries[&l.nf1].order_key).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        let classes: Vec<_> = n.leaves.iter().map(|l| r.b.mempool.entries[&l.nf1].class).collect();
        assert!(classes.windows(2).all(|w| w[0] == w[1]), "one class a sub-bundle");
    }
    // The leftovers wait SUB_WAIT (10 s), then go out as partial sub-bundles of one class each.
    r.now += 9_999;
    r.b.poll(r.now);
    assert_eq!(r.b.stats.subs_built, 2);
    r.now += 1;
    r.b.poll(r.now);
    assert_eq!(r.b.stats.subs_built, 4);
    let mut small: Vec<(u8, usize)> = r.b.nodes.values().filter(|n| n.leaves.len() < 4).map(|n| (n.class, n.leaves.len())).collect();
    small.sort();
    assert_eq!(small, vec![(0, 1), (2, 1)]);
}

#[test]
fn task_shapes_follow_the_unit_of_work() {
    let mut r = rig_with(c18(Config::default()), 64);
    r.submit(0, 4, 1); // a sub-bundle of 4
    r.submit(10, 2, 0); // after SUB_WAIT: a sub-bundle of 2
    r.run_until(r.now + 10_000);
    let kinds = |r: &Rig, n: usize| -> Vec<TaskKind> {
        let node = r.b.nodes.values().find(|x| x.is_sub() && x.leaves.len() == n).unwrap();
        let mut k: Vec<TaskKind> = node.tasks.iter().map(|t| r.b.tasks[t].kind).collect();
        k.sort();
        k
    };
    assert_eq!(kinds(&r, 4), vec![TaskKind::A, TaskKind::BInternal(0), TaskKind::BInternal(1), TaskKind::BTop]);
    assert_eq!(kinds(&r, 2), vec![TaskKind::A, TaskKind::BInternal(0), TaskKind::BTop]);
    // The A and Top proofs are issued only after the node's Internal proofs are in (dataflow,
    // D-3), together, as one pair held to one digest (L2).
    for top in r.issued.iter().filter(|a| a.kind == TaskKind::BTop) {
        let node = &r.b.nodes[&top.node];
        for t in node.tasks.iter().map(|t| &r.b.tasks[t]).filter(|t| matches!(t.kind, TaskKind::BInternal(_))) {
            let done = r.issued.iter().find(|a| a.task == t.id).unwrap().issued_ms + r.b_ms;
            assert!(done <= top.issued_ms);
        }
        let a = r.issued.iter().find(|a| a.node == top.node && a.kind == TaskKind::A && a.desig == top.desig).unwrap();
        assert_eq!((a.issued_ms, a.statement), (top.issued_ms, top.statement));
    }
    // Every copy carries the payout script of the miner it was assigned to; an Internal copy's
    // statement binds that script's cell.
    for a in &r.issued {
        assert_eq!(a.payout, r.b.miners[&a.miner].info.payout);
        assert!(r.b.tasks[&a.task].leases.iter().any(|l| l.miner == a.miner && l.script == a.payout && l.statement == a.statement));
        if let TaskKind::BInternal(h) = a.kind {
            assert_eq!(a.statement, r.b.internal_statement(a.node, h, &a.payout));
            assert_ne!(a.statement, r.b.internal_statement(a.node, h, &testkit::script(999)));
        }
    }
    // Every record of a proven node names the miner whose proof is in it.
    for n in r.b.nodes.values().filter(|n| n.bound.is_some()) {
        for t in n.tasks.iter().map(|t| &r.b.tasks[t]) {
            let slot = statement::slot(t.kind);
            let rec = n.bound.as_ref().unwrap().tree.records().into_iter().find(|x| x.0 == slot).unwrap().1.to_vec();
            assert_eq!(rec, r.b.miners[&t.done_by.unwrap()].info.payout);
        }
    }
}

#[test]
fn no_task_issued_twice_except_counted_speculative_duplicates() {
    let mut r = rig_with(c18(Config::one_shot()), 40);
    r.submit(0, 256, 0);
    r.run_until(r.now + 120_000);
    let c = r.b.candidate().unwrap();
    assert_eq!((c.transfers, c.depth), (256, 3));
    let mut copies: BTreeMap<TaskId, (u32, u32)> = BTreeMap::new();
    for a in &r.issued {
        let e = copies.entry(a.task).or_default();
        if a.speculative { e.1 += 1 } else { e.0 += 1 }
        if a.speculative {
            assert!(a.depth >= r.b.cfg.spec_dup_min_depth, "duplicates only on the critical path");
        }
    }
    assert!(copies.values().all(|c| c.0 == 1), "one plain copy a task");
    let spec: u64 = copies.values().map(|c| c.1 as u64).sum();
    assert!(spec > 0 && spec == r.b.stats.speculative_issued);
    assert!(copies.values().all(|c| c.1 <= r.b.cfg.spec_dup_copies as u32));
    assert_eq!((r.b.stats.reassigned, r.b.stats.reissue_voids), (0, 0));
    assert_eq!(r.b.stats.copies_issued, r.b.stats.tasks_created + r.b.stats.speculative_issued);
    // Speculative duplicates of a Top go out as (A, Top) pairs (L2); a losing pair's verified proofs
    // are voided.
    assert_eq!(r.b.stats.pairs_speculative * 2, r.issued.iter().filter(|a| a.speculative && a.desig.is_some()).count() as u64);
    assert!(r.issued.iter().filter(|a| a.speculative).all(|a| a.kind != TaskKind::A || r.issued.iter().any(|t| t.speculative && t.kind == TaskKind::BTop && t.desig == a.desig && t.node == a.node)));
    assert_eq!(r.b.stats.tasks_done, r.b.stats.tasks_created + r.b.stats.void_proofs);
    assert_eq!(r.b.stats.tasks_done_unpaid_on_chain, 0);
    // 64 sub-bundles + 16 + 4 + 1 merges; 4 tasks each.
    assert_eq!(r.b.stats.tasks_created, 4 * 85);
}

#[test]
fn an_expired_lease_is_reassigned_and_a_late_proof_still_counts() {
    let mut r = rig_with(c18(Config::default()), 6);
    r.silent = vec![MinerId(0)];
    r.submit(0, 8, 0);
    r.run_until(r.now + 60_000);
    assert!(r.b.stats.leases_expired >= 1 && r.b.stats.reassigned + r.b.stats.reissue_voids >= 1);
    assert_eq!(r.b.candidate().unwrap().transfers, 8);
    // Copies: every task once, plus the reassignments of Internal tasks and a new pair for each
    // voided one (no duplicates at these depths).
    assert_eq!(r.b.stats.copies_issued, r.b.stats.tasks_created + r.b.stats.reassigned + 2 * r.b.stats.reissue_voids);
    // A lease is the predicted time x 1.5.
    assert!(r.issued.iter().any(|a| a.kind == TaskKind::A && a.deadline_ms - a.issued_ms == 850 * 3 / 2 + r.b.cfg.handoff_ms));
    // A proof that fails is refused, a proof for a task already done is a duplicate.
    let t = *r.b.tasks.keys().next().unwrap();
    assert_eq!(r.b.submit_proof(r.now, t, MinerId(1), vec![0; 40]), WorkResult::Refused(WorkRefusal::Duplicate));
    assert_eq!(r.b.submit_proof(r.now, TaskId(999_999), MinerId(1), vec![0; 40]), WorkResult::Refused(WorkRefusal::Unknown));
}

#[test]
fn invalid_proof_is_refused_and_the_task_reissued() {
    let mut r = rig(2);
    r.submit(0, 4, 0);
    let a = r.b.poll(r.now).into_iter().next().unwrap();
    assert_eq!(r.b.submit_proof(r.now, a.task, a.miner, vec![9; 64]), WorkResult::Refused(WorkRefusal::Invalid));
    assert_eq!(r.b.stats.invalid_proofs, 1);
    let again = r.b.poll(r.now);
    assert!(again.iter().any(|x| x.task == a.task), "the task goes out again");
}

#[test]
fn a_reissued_pair_member_voids_its_partner() {
    // L2: the A and Top tasks share one record list, so a reissue of either voids the other.
    let mut r = rig_with(c18(Config::default()), 4);
    r.submit(0, 4, 0);
    let internals = r.b.poll(r.now);
    assert_eq!(internals.len(), 2, "the Internal tasks go out first, alone");
    for a in &internals {
        assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { .. }));
    }
    let pair = r.b.poll(r.now);
    assert_eq!(pair.len(), 2);
    let (a, t) = if pair[0].kind == TaskKind::A { (&pair[0], &pair[1]) } else { (&pair[1], &pair[0]) };
    assert_eq!((a.statement, a.desig), (t.statement, t.desig));
    assert_ne!(a.miner, t.miner, "two idle miners take the two members");
    assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { node_proven: false, .. }));
    // The Top's lease runs out: the pair is voided, the verified A proof with it.
    r.now = t.deadline_ms;
    let again = r.b.poll(r.now);
    let s = &r.b.stats;
    assert_eq!((s.reissue_voids, s.void_proofs, s.void_copies, s.pairs_issued), (1, 1, 1, 2));
    assert_eq!(s.void_work, params::WORK_A[3]);
    assert!(r.b.drain_events().contains(&Event::CancelTask { task: t.task, miner: t.miner }));
    assert_eq!(again.len(), 2, "a new pair");
    assert!(again.iter().all(|x| x.desig == Some(1) && x.statement == again[0].statement));
    // The old pair's proofs are refused, even a late Top.
    assert_eq!(r.b.submit_proof(r.now, t.task, t.miner, testkit::prove(t, 64)), WorkResult::Refused(WorkRefusal::Expired));
    for x in &again {
        r.b.submit_proof(r.now, x.task, x.miner, testkit::prove(x, 64));
    }
    let n = r.b.nodes.values().next().unwrap();
    assert_eq!(n.state, NodeState::Proven);
    assert_eq!(n.bound.as_ref().unwrap().digest, again[0].statement);
    assert_eq!(r.b.stats.tasks_done, 4 + 1);
    assert_eq!(r.b.stats.tasks_done_unpaid_on_chain, 0);
}

#[test]
fn records_and_the_payee_table_in_the_weight() {
    // Distinct scripts cost table bytes and coinbase bytes; one script costs them once (SPEC-213).
    let ts = |miners: u32, fresh: bool| {
        let mut r = rig_with(Config::one_shot(), miners);
        if fresh {
            // A fresh script a copy.
            let mut k = 1000;
            let mut out = Vec::new();
            r.submit(0, 64, 0);
            for _ in 0..1000 {
                let got = r.b.poll(r.now);
                if got.is_empty() && r.b.candidate().is_some_and(|c| c.transfers == 64) {
                    break;
                }
                for a in got {
                    k += 1;
                    r.b.set_miner_payout(a.miner, testkit::script(k));
                    out.push(a);
                }
                r.now += 100;
                for a in std::mem::take(&mut out) {
                    r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64));
                }
            }
            r
        } else {
            r.submit(0, 64, 0);
            r.run_until(r.now + 600_000);
            assert_eq!(r.b.candidate().unwrap().transfers, 64);
            r
        }
    };
    let one = ts(1, false);
    let many = ts(8, true);
    let (c1, cn) = (one.b.candidate().unwrap(), many.b.candidate().unwrap());
    let tree = |c: &bundler_core::Candidate| yugen_ref::bundle::Bundle::decode(&c.field).unwrap().tree;
    let (t1, tn) = (tree(&c1), tree(&cn));
    assert_eq!(t1.payees().len(), 1);
    // Every copy its own script (a miner given both members of a pair writes one script twice).
    let p = tn.payees().len();
    assert!(p >= 64 && p <= 84, "{p}");
    assert_eq!(c1.record_run.len(), 1);
    assert_eq!(cn.record_run.len(), p);
    assert!(statement::run_within_cap(&cn.record_run));
    // 21 nodes of four inputs: 10 bytes each, plus the table: 2 + 36 a script.
    assert_eq!(statement::tree_bytes(&t1), 21 * 10 + 2 + 36);
    assert_eq!(statement::tree_bytes(&tn), 21 * 10 + 2 + p as u64 * 36);
    assert_eq!((c1.run_bytes, cn.run_bytes), (44, p as u64 * 44));
    let (est_tree, est_run) = statement::est_tree_and_run_bytes(21, p as u64);
    assert!(est_tree >= statement::tree_bytes(&tn) && est_run >= cn.run_bytes);
    // CB-0: a run of more than RECORD_RUN_MAX outputs is refused.
    let big: Vec<(Vec<u8>, u64)> = (0..params::RECORD_RUN_MAX as u32 + 1).map(|i| (testkit::script(i), 1)).collect();
    assert!(!statement::run_within_cap(&big));
    assert!(statement::run_within_cap(&big[1..]));
}

#[test]
fn pull_serves_one_miner_in_priority_order() {
    let mut r = rig_with(c18(Config::default()), 0);
    let mut m = testkit::miner(5);
    m.push = false;
    m.slots = 3;
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 4, 0);
    r.submit(10, 4, 3);
    assert!(r.b.poll(r.now).is_empty(), "a pull-only miner is never pushed to");
    let got = r.b.pull(r.now, MinerId(5), 8, &|_, _| true);
    assert_eq!(got.len(), 3);
    // Only Internal tasks are ready (the pairs wait for them), class 3 first.
    assert!(got.iter().all(|a| matches!(a.kind, TaskKind::BInternal(_))));
    assert!(got[0].class == 3 && got[1].class == 3);
    for a in got.iter().take(2) {
        assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { .. }));
    }
    // The class-3 node's pair goes to the puller as both members, one digest.
    let pair = r.b.pull(r.now, MinerId(5), 8, &|_, _| true);
    assert_eq!(pair.len(), 2);
    let mut kinds: Vec<TaskKind> = pair.iter().map(|a| a.kind).collect();
    kinds.sort();
    assert_eq!(kinds, vec![TaskKind::A, TaskKind::BTop]);
    assert!(pair[0].statement == pair[1].statement && pair[0].desig == pair[1].desig && pair[0].class == 3);
    let mut bad = testkit::miner(6);
    bad.payout = vec![1, 2, 3];
    assert!(!r.b.register_miner(r.now, bad), "a payout that is not a record template is refused");
}

#[test]
fn latency_aware_placement() {
    let mk = |id, predicted_ms, rtt_ms, relay| MinerView { id: MinerId(id), predicted_ms, rtt_ms, relay, fresh: true, last_assigned_ms: id as u64, missed: 0 };
    let idle = [mk(1, 2000, 400, 0), mk(2, 2100, 50, 0), mk(3, 1900, 150, 1)];
    let crit = TaskView { kind: TaskKind::BTop, critical: true, depth: 4, class: 0, sibling_relay: Some(0) };
    // Proof time plus round trip: 2400, 2150, and 1900 + 2 x 150 = 2200 across relays.
    assert_eq!(LatencyAware.choose(&crit, &idle), Some(MinerId(2)));
    let crit_other = TaskView { sibling_relay: Some(1), ..crit };
    assert_eq!(LatencyAware.choose(&crit_other, &idle), Some(MinerId(3)));
    // A miner with no recent exchange gets no critical-path task while a fresh one is idle.
    let mut stale = idle;
    stale[1].fresh = false;
    assert_eq!(LatencyAware.choose(&crit, &stale), Some(MinerId(3)));
    // Level-0 work goes to whoever has been idle longest.
    let plain = TaskView { critical: false, depth: 0, ..crit };
    assert_eq!(LatencyAware.choose(&plain, &idle), Some(MinerId(1)));
}

// ------------------------------------------------------------ close and ship

#[test]
fn candidate_is_a_valid_bundle_with_its_record_run() {
    let mut r = rig_with(Config::one_shot(), 16);
    let ts = r.submit(0, 64, 1);
    r.run_until(r.now + 60_000);
    let c = r.b.candidate().unwrap();
    assert_eq!((c.transfers, c.live_transfers, c.fees, c.depth), (64, 64, 64 * fee(1), 2));
    // The reference decodes the field and recomputes the same bstmt (rules B1 to B4).
    let b = yugen_ref::bundle::Bundle::decode(&c.field).unwrap();
    let (views, stmt) = yugen_ref::bundle::bundle_views(&b, r.b.cfg.branch_id, r.b.cfg.network, r.b.chain.next(), 0).unwrap();
    assert_eq!(stmt, c.root);
    assert_eq!(views.len(), 64);
    // The proofs are the root's, for that statement, and the committed hashes are theirs.
    assert!(MockVerifier.verify_task(TaskKind::A, &c.root, &c.proof_a) && MockVerifier.verify_task(TaskKind::BTop, &c.root, &c.proof_b));
    assert_eq!(b.proof_hash, [yugen_ref::bundle::proof_hash(1, &c.proof_a), yugen_ref::bundle::proof_hash(2, &c.proof_b)]);
    // The record run pays at most the provers' pot, and a coinbase ending in it passes rule CB-1.
    let paid: u64 = c.record_run.iter().map(|x| x.1).sum();
    assert!(paid > 0 && paid <= c.fees * params::PROVER_PERMILLE / 1000);
    let mut outs = vec![(1u64, vec![0x51u8])];
    outs.extend(c.record_run.iter().map(|(s, v)| (*v, s.clone())));
    assert_eq!(safety::check_coinbase(&outs, &c.record_run), Ok(()));
    assert_eq!(c.run_bytes, c.record_run.iter().map(|(s, _)| 9 + s.len() as u64).sum::<u64>());
    // 0.5.1: every proof of the tree has its own record, so every prover is in the run, and the
    // run is the reference's for the decoded tree.
    let provers: std::collections::BTreeSet<Vec<u8>> = r.b.tasks.values().filter_map(|t| t.done_by).map(|m| r.b.miners[&m].info.payout.clone()).collect();
    let run: std::collections::BTreeSet<Vec<u8>> = c.record_run.iter().map(|x| x.0.clone()).collect();
    assert_eq!(run, provers);
    let applied: Vec<Option<(u64, u64)>> = (0..64).map(|_| Some((fee(1), params::BASE_FEE << 1))).collect();
    let pay = safety::bundle_pay(&b.tree, &applied);
    assert_eq!(pay.records.len(), 4 * (16 + 4 + 1), "four records a node of four");
    let owed = safety::block_owed(std::slice::from_ref(&pay));
    let values: Vec<u64> = owed.iter().map(|o| o.1).collect();
    assert_eq!(c.record_run, safety::record_run(&owed, &values));
    assert_eq!(r.b.stats.tasks_done_unpaid_on_chain, 0);
    for t in &ts {
        assert_eq!(r.b.status(&t.nf[0]), TransferStatus::InCandidate);
    }
    // Wallet proofs are dropped once a proven sub-bundle covers the transfer (TP-1 retention).
    assert!(r.b.mempool.entries.values().all(|e| e.proofs.is_none()));
    assert_eq!(r.b.mempool.proof_cache.len(), 64);
    // Our block includes it: every transfer is mined and the forest is empty of candidates.
    r.connect(0, &ts);
    assert!(r.b.candidate().is_none());
    assert_eq!(r.b.status(&ts[5].nf[0]), TransferStatus::Mined { height: TIP + 1 });
}

#[test]
fn one_bundle_a_block_within_w5() {
    let mut cfg = Config::one_shot();
    cfg.assumed_root_proof_bytes = Some((875_309, 713_602)); // section 16.2's root proofs
    let mut r = rig_with(cfg, 400);
    (r.a_ms, r.b_ms) = (5, 10);
    r.submit(0, 4_200, 0);
    r.run_until(r.now + 120_000);
    let c = r.b.candidate().unwrap();
    // A full 4,096 tree with a claimed TX_PQPKH record on every node and 400 distinct paid scripts
    // is over W5 (finding F-2), so the root holds fewer.
    assert!(c.transfers <= 4_096 && c.transfers >= 3_000, "{}", c.transfers);
    // N-D20: within the template budget, W5 less the coinbase reserve, as the node's mempool checks.
    let limit = params::BLOCK_WEIGHT_MAX - params::LEAF_RESERVE - statement::TEMPLATE_COINBASE_RESERVE;
    assert!(c.weight() <= limit, "{} > {limit}", c.weight());
    let tx = TxWeight { kind: TxKind::Bundle, bytes: c.bundle_bytes + c.run_bytes, proofs: vec![c.proof_bytes.0, c.proof_bytes.1] };
    assert_eq!(safety::check_block_weight(0, &[tx.clone()]), Ok(()));
    // Two bundles' root proofs alone exceed W5: a block holds one bundle.
    assert!(safety::check_block_weight(0, &[tx.clone(), tx]).is_err());
    assert!(yugen_ref::bundle::Bundle::decode(&c.field).is_ok());
    // What did not fit stays for the next tree.
    assert!(r.b.nodes.values().any(|n| n.state == NodeState::Proven && n.parent.is_none() && n.id != c.node));
}

#[test]
fn rolling_close_bounds_the_wait_of_a_proven_transfer() {
    // Cadence and gain off: only CAP_MAX_WAIT closes. A steady stream keeps the forest busy.
    let mut cfg = Config::default();
    cfg.cap_interval_ms = 10_000_000;
    cfg.cap_gain_permille = 1_000_000;
    cfg.idle_drain = false;
    let mut r = rig_with(cfg, 30);
    let mut proven_at: BTreeMap<NodeId, Ms> = BTreeMap::new();
    let mut capped_at: BTreeMap<NodeId, Ms> = BTreeMap::new();
    let mut seed = 0;
    for step in 0..120 {
        r.submit(seed, 3, 0);
        seed += 3;
        r.run_until(1_000 + (step + 1) * 1_000);
        let cand: Vec<Nf> = r.b.candidate().map(|c| c.leaves.iter().map(|l| l.0[0]).collect()).unwrap_or_default();
        for n in r.b.nodes.values().filter(|n| n.is_sub()) {
            if let Some(p) = n.proven_ms {
                proven_at.entry(n.id).or_insert(p);
                if cand.contains(&n.leaves[0].nf1) {
                    capped_at.entry(n.id).or_insert(r.now);
                }
            }
        }
    }
    assert!(r.b.stats.cap_triggers[CapTrigger::Latency as usize] >= 1);
    assert_eq!(r.b.stats.cap_triggers[CapTrigger::Cadence as usize] + r.b.stats.cap_triggers[CapTrigger::Gain as usize], 0);
    // A cap is issued no later than CAP_MAX_WAIT after the oldest uncapped sub-bundle was proven...
    assert!(r.b.stats.max_uncapped_wait_ms <= 45_000 + 1_000, "{}", r.b.stats.max_uncapped_wait_ms);
    // ...and the sub-bundle is under the candidate root one cap path later: at most three merge
    // levels of (two B proofs) here, plus the 1 s sampling step of this test.
    let path = 3 * 2 * r.b_ms + 1_000;
    let mut checked = 0;
    for (id, p) in &proven_at {
        if *p + 45_000 + path < r.now {
            let c = capped_at.get(id).unwrap_or_else(|| panic!("sub-bundle proven at {p} never reached a candidate"));
            assert!(*c <= *p + 45_000 + path, "proven {p}, in a candidate {c}");
            checked += 1;
        }
    }
    assert!(checked > 20, "{checked}");
}

#[test]
fn cadence_cap_grows_under_the_previous_root() {
    let mut cfg = Config::default();
    cfg.cap_recap = false;
    cfg.idle_drain = false;
    let mut r = rig_with(cfg, 30);
    let mut seed = 0;
    let mut roots: Vec<NodeId> = Vec::new();
    for step in 0..40 {
        r.submit(seed, 5, 0);
        seed += 5;
        r.run_until(1_000 + (step + 1) * 1_000);
        if let Some(c) = r.b.candidate_id() {
            if roots.last() != Some(&c) {
                roots.push(c);
            }
        }
    }
    assert!(r.b.stats.caps_planned >= 2);
    // TP-5 rule 3: a later cap root holds the previous candidate root as a child (somewhere below).
    fn under(b: &Bundler<MockVerifier>, root: NodeId, x: NodeId) -> bool {
        root == x || b.nodes[&root].kids.iter().any(|k| under(b, *k, x))
    }
    let caps: Vec<NodeId> = roots.iter().copied().filter(|id| r.b.nodes[id].merge_kind == Some(MergeKind::Cap)).collect();
    assert!(caps.len() >= 2);
    assert!(caps.windows(2).any(|w| under(&r.b, w[1], w[0])), "no cap grew under its predecessor");
    // Cap tasks are issued as critical-path work.
    assert!(r.issued.iter().any(|a| a.critical));
    assert!(r.issued.iter().filter(|a| a.critical).all(|a| r.b.nodes.get(&a.node).map_or(true, |n| n.is_cap())));
}

#[test]
fn relay_decision_is_rate_limited() {
    let mut r = rig(16);
    r.submit(0, 16, 0);
    r.run_until(r.now + 30_000);
    let first = r.b.relay_decision(r.now).expect("the first candidate is relayed at once");
    assert_eq!(first.transfers, 16);
    assert!(r.b.relay_decision(r.now).is_none(), "the same root is not relayed twice");
    // 3 more transfers (under 25 % more fees): not relayed until a block interval has passed.
    r.submit(100, 3, 0);
    r.run_until(r.now + 30_000);
    assert_eq!(r.b.candidate().unwrap().transfers, 19);
    assert!(r.b.relay_decision(r.now).is_none());
    // Growth by CAP_GAIN (25 %) is relayed at once.
    r.submit(200, 4, 0);
    r.run_until(r.now + 20_000);
    assert_eq!(r.b.relay_decision(r.now).unwrap().transfers, 23);
    r.submit(300, 1, 0);
    r.run_until(r.now + 30_000);
    assert!(r.b.relay_decision(r.now).is_none());
    r.run_until(r.now + 75_000);
    assert_eq!(r.b.relay_decision(r.now).unwrap().transfers, 24);
    assert_eq!(r.b.stats.relays, 3);
}

// ------------------------------------------------------------- liveness (TP-4)

fn sixteen(policy: LivenessPolicy) -> (Rig, Vec<yugen_ref::transfer::Transfer>) {
    let mut cfg = Config::one_shot();
    cfg.liveness = policy;
    let mut r = rig_with(cfg, 16);
    let ts = r.submit(0, 16, 0);
    r.run_until(r.now + 20_000);
    assert_eq!(r.b.candidate().unwrap().transfers, 16);
    (r, ts)
}

#[test]
fn tp4_a_node_survives_while_half_its_transfers_are_unapplied() {
    let (mut r, ts) = sixteen(LivenessPolicy::HalfUnapplied);
    let root = r.b.candidate_id().unwrap();
    let tasks = r.b.stats.tasks_created;
    // Another pool's block mines one of our transfers.
    r.connect(1, &ts[..1]);
    let c = r.b.candidate().unwrap();
    assert_eq!((c.node, c.transfers, c.live_transfers, c.fees), (root, 16, 15, 15 * fee(0)));
    assert_eq!(c.dead_weight_bytes, 232);
    assert_eq!(r.b.status(&ts[0].nf[0]), TransferStatus::Mined { height: TIP + 1 });
    // Pay is by applied transfers only: the pot is 600 permille of 15 fees.
    assert!(c.record_run.iter().map(|x| x.1).sum::<u64>() <= 15 * fee(0) * 600 / 1000);
    // Eight applied: exactly half are left, the node still lives. Nothing was proved again.
    r.connect(1, &ts[1..8]);
    assert_eq!(r.b.candidate().unwrap().live_transfers, 8);
    r.run_until(r.now + 20_000);
    assert_eq!(r.b.stats.tasks_created, tasks);
    assert_eq!(r.b.stats.transfers_rebundled, 0);
    // A ninth: under half. The root dies; its sub-bundles that are still at least half unapplied
    // come back as top-level nodes and keep their proofs.
    r.connect(1, &ts[8..9]);
    assert!(matches!(r.b.nodes[&root].state, NodeState::Dead(_)));
    let c = r.b.candidate().unwrap();
    assert!(c.node != root && c.live_transfers >= 2 && c.live_transfers * 2 >= c.transfers);
    assert_eq!(r.b.stats.nodes_killed_proven as usize, r.b.nodes.values().filter(|n| matches!(n.state, NodeState::Dead(_))).count());
}

#[test]
fn drop_on_overlap_kills_every_node_above_one_applied_transfer() {
    let (mut r, ts) = sixteen(LivenessPolicy::DeadOnAnyApplied);
    let root = r.b.candidate_id().unwrap();
    let leaf_sub = r.b.nodes.values().find(|n| n.is_sub() && n.leaves.iter().any(|l| l.nf1 == ts[0].nf[0])).unwrap().id;
    r.connect(1, &ts[..1]);
    assert!(matches!(r.b.nodes[&root].state, NodeState::Dead(_)) && matches!(r.b.nodes[&leaf_sub].state, NodeState::Dead(_)));
    // R3.1.4: the siblings survive; the dead sub-bundle's other three transfers are proved again.
    assert_eq!(r.b.nodes.values().filter(|n| n.state == NodeState::Proven).count(), 3);
    assert_eq!(r.b.stats.transfers_rebundled, 3);
    assert_eq!(r.b.stats.tasks_lost_to_overlap, 8);
    let before = r.b.stats.tasks_created;
    r.run_until(r.now + 40_000);
    assert!(r.b.stats.tasks_created > before);
    assert_eq!(r.b.candidate().unwrap().live_transfers, 15);
}

#[test]
fn mode_change_kills_every_node_and_drops_every_transfer() {
    let (mut r, ts) = sixteen(LivenessPolicy::HalfUnapplied);
    let mut b = testkit::block(TIP + 1, 0, vec![]);
    b.auth_mode = 1;
    r.b.block_connected(r.now, &b);
    assert!(r.b.candidate().is_none());
    assert_eq!(r.b.status(&ts[3].nf[0]), TransferStatus::Dropped(DropReason::ModeChange));
    assert!(r.b.nodes.values().all(|n| matches!(n.state, NodeState::Dead(_))));
}

#[test]
fn reorg_revives_cached_nodes_without_reproving() {
    let (mut r, ts) = sixteen(LivenessPolicy::HalfUnapplied);
    let root = r.b.candidate_id().unwrap();
    let (tasks, done) = (r.b.stats.tasks_created, r.b.stats.tasks_done);
    // A block mines all sixteen: the tree is dead, and cached.
    r.connect(1, &ts);
    assert!(r.b.candidate().is_none());
    assert!(matches!(r.b.nodes[&root].state, NodeState::Dead(_)));
    // The block is disconnected: the transfers return and the cached root is revived as it was.
    r.b.block_disconnected(r.now, TIP + 1);
    let c = r.b.candidate().unwrap();
    assert_eq!((c.node, c.live_transfers), (root, 16));
    assert_eq!(r.b.stats.nodes_revived, 1);
    assert_eq!(r.b.status(&ts[0].nf[0]), TransferStatus::InCandidate);
    r.run_until(r.now + 30_000);
    assert_eq!((r.b.stats.tasks_created, r.b.stats.tasks_done), (tasks, done), "a short reorg costs no re-proving");
    // The other branch's block applies nothing of ours: the candidate stands.
    r.connect(2, &[]);
    assert_eq!(r.b.candidate().unwrap().node, root);
    assert!(r.b.tasks.values().all(|t| t.state == TaskState::Done));
}

#[test]
fn a_lost_anchor_block_kills_nodes_and_drops_transfers() {
    let (mut r, ts) = sixteen(LivenessPolicy::HalfUnapplied);
    let anchor = yugen_ref::transfer::wallet_anchor(TIP);
    let mut h = TIP;
    while h >= anchor {
        r.b.block_disconnected(r.now, h);
        h -= 1;
    }
    assert!(r.b.candidate().is_none());
    assert_eq!(r.b.status(&ts[0].nf[0]), TransferStatus::Dropped(DropReason::AnchorLost));
    assert!(r.b.nodes.values().all(|n| n.state == NodeState::Dead(bundler_core::node::DeadReason::AnchorLost)));
}

#[test]
fn recap_keeps_the_root_growing_where_wrapping_stops_at_depth_five() {
    // A steady trickle: every cap wraps the previous root and adds a level (TP-5 rule 3). To the
    // letter, the root stops growing at depth 5; with re-cap (decision C-7) it keeps growing.
    let run = |recap: bool| {
        let mut cfg = Config::default();
        cfg.cap_recap = recap;
        let mut r = rig_with(cfg, 40);
        let mut seed = 0;
        for step in 0..90 {
            r.submit(seed, 4, 0);
            seed += 4;
            r.run_until(1_000 + (step + 1) * 2_000);
        }
        r.run_until(r.now + 30_000);
        let c = r.b.candidate().unwrap();
        assert!(c.depth <= 5);
        assert!(yugen_ref::bundle::Bundle::decode(&c.field).is_ok());
        (c.transfers, r.b.stats.caps_superseded)
    };
    let (wrapped, s0) = run(false);
    let (recapped, s1) = run(true);
    assert_eq!(s0, 0);
    assert!(s1 > 0, "a cap was dissolved and re-planned");
    assert_eq!(recapped, 360, "every transfer is under the one root");
    assert!(wrapped < recapped, "wrapping alone left transfers outside the root: {wrapped}");
}


// ------------------------------------------------------------------ early A (C-22)

#[test]
fn early_a_designates_the_pair_when_the_internals_are_issued() {
    let mut r = rig(4);
    assert!(r.b.cfg.early_a, "early A is the default");
    r.submit(0, 4, 0);
    let first = r.b.poll(r.now);
    // Both Internal tasks and, with idle slots left, the A task go out at once.
    let kinds: Vec<TaskKind> = first.iter().map(|a| a.kind).collect();
    assert_eq!(kinds, vec![TaskKind::BInternal(0), TaskKind::BInternal(1), TaskKind::A]);
    let (i0, i1, a) = (&first[0], &first[1], &first[2]);
    assert!(a.miner != i0.miner && a.miner != i1.miner);
    let node = r.b.nodes.values().next().unwrap();
    assert_eq!(node.desigs.len(), 1);
    let d = &node.desigs[0];
    let e = d.early.as_ref().unwrap();
    // The A statement is the pair digest over the four cells as issued: the Top miner is designated
    // now (an Internal prover), and its slot is held for the Top.
    assert_eq!(e.i, [i0.payout.clone(), i1.payout.clone()]);
    assert!(e.top_miner == i0.miner || e.top_miner == i1.miner);
    let mt = e.top_miner;
    let recs = statement::Records { a: a.payout.clone(), i: e.i.clone(), t: r.b.miners[&mt].info.payout.clone() };
    assert_eq!(a.statement, r.b.bind_records(a.node, recs).digest);
    assert_eq!((a.desig, d.t.clone()), (Some(0), r.b.miners[&mt].info.payout.clone()));
    assert_eq!(r.b.miners[&mt].reserved, 1);
    // The A proof verifies before the Internals; the node is not proven yet.
    assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { node_proven: false, .. }));
    assert!(r.b.poll(r.now).is_empty(), "the Top waits for the Internals; its miner takes nothing else");
    r.b.miner_released(r.now, mt, if mt == i0.miner { i0.task } else { i1.task });
    r.b.submit_proof(r.now, i0.task, i0.miner, testkit::prove(i0, 64));
    let idle_now = r.b.poll(r.now);
    assert!(idle_now.iter().all(|x| x.miner != mt), "the held miner is not given other work");
    r.b.submit_proof(r.now, i1.task, i1.miner, testkit::prove(i1, 64));
    // The Internals are in: the Top goes to its designated miner, held to the same digest.
    let top = r.b.poll(r.now);
    assert_eq!(top.len(), 1);
    let t = &top[0];
    assert_eq!((t.kind, t.miner, t.statement, t.desig), (TaskKind::BTop, mt, a.statement, Some(0)));
    assert_eq!(r.b.miners[&mt].reserved, 0);
    assert!(matches!(r.b.submit_proof(r.now, t.task, t.miner, testkit::prove(t, 64)), WorkResult::Accepted { node_proven: true, .. }));
    let n = r.b.nodes.values().next().unwrap();
    assert_eq!(n.bound.as_ref().unwrap().digest, a.statement);
    let s = &r.b.stats;
    assert_eq!((s.pairs_issued, s.early_a_pairs, s.reissue_voids, s.copies_issued, s.tasks_done_unpaid_on_chain), (1, 1, 0, 4, 0));
    // Every record names the miner whose proof is in it.
    for t in n.tasks.iter().map(|t| &r.b.tasks[t]) {
        let rec = n.bound.as_ref().unwrap().tree.records().into_iter().find(|x| x.0 == statement::slot(t.kind)).unwrap().1.to_vec();
        assert_eq!(rec, r.b.miners[&t.done_by.unwrap()].info.payout);
    }
}

#[test]
fn early_a_an_internal_reissue_voids_the_a_proof() {
    let mut r = rig(5);
    r.submit(0, 4, 0);
    let first = r.b.poll(r.now);
    let (i0, a) = (first[0].clone(), first.iter().find(|x| x.kind == TaskKind::A).unwrap().clone());
    let mt = r.b.nodes.values().next().unwrap().desigs[0].early.as_ref().unwrap().top_miner;
    assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)), WorkResult::Accepted { node_proven: false, .. }));
    let i1 = first[1].clone();
    assert!(matches!(r.b.submit_proof(r.now, i1.task, i1.miner, testkit::prove(&i1, 64)), WorkResult::Accepted { .. }));
    // Internal 0's lease runs out: it is reissued with another miner's cell, which voids the early
    // pair, its verified A proof with it, and frees the held Top miner.
    r.now = i0.deadline_ms;
    let again = r.b.poll(r.now);
    let re = again.iter().find(|x| x.task == i0.task).expect("the Internal goes out again");
    assert_ne!(re.payout, i0.payout);
    let s = &r.b.stats;
    assert_eq!((s.early_a_voids, s.reissue_voids, s.void_proofs, s.reassigned), (1, 1, 1, 1));
    assert_eq!(s.void_work, params::WORK_A[3]);
    let _ = mt;
    let held: u32 = r.b.nodes.values().flat_map(|n| n.desigs.iter()).filter(|d| !d.void && d.early.as_ref().is_some_and(|e| !e.top_issued)).count() as u32;
    assert_eq!(r.b.miners.values().map(|m| m.reserved).sum::<u32>(), held, "the voided pair's Top slot is free again");
    assert!(r.b.nodes.values().next().unwrap().desigs[0].void);
    assert_eq!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)), WorkResult::Refused(WorkRefusal::Expired));
    // The node still gets proven, every record bound to the proof in it.
    r.run_until(r.now + 30_000);
    let n = r.b.nodes.values().next().unwrap();
    assert_eq!(n.state, NodeState::Proven);
    assert_eq!(r.b.stats.tasks_done_unpaid_on_chain, 0);
    assert!(r.b.miners.values().all(|m| m.reserved == 0), "no slot stays held");
}

#[test]
fn early_a_no_task_issued_twice_except_counted_copies() {
    for (dup, silent) in [(1u8, vec![]), (1, vec![MinerId(3)]), (0, vec![MinerId(7), MinerId(11)])] {
        let mut cfg = Config::one_shot();
        cfg.spec_dup_copies = dup;
        let mut r = rig_with(cfg, 40);
        r.silent = silent.clone();
        r.submit(0, 256, 0);
        r.run_until(r.now + 180_000);
        assert_eq!(r.b.candidate().unwrap().transfers, 256);
        assert!(r.b.stats.early_a_pairs > 0);
        // A copy is plain (once a task), a speculative duplicate (counted), a reassignment of an
        // Internal (counted), or a member of a pair that was voided (counted) or lost.
        let void = |a: &Assignment| a.desig.is_some_and(|d| r.b.nodes.get(&a.node).is_some_and(|n| n.desigs[d as usize].void));
        let mut plain: BTreeMap<TaskId, u32> = BTreeMap::new();
        let mut voided = 0u64;
        for a in r.issued.iter().filter(|a| !a.speculative) {
            if void(a) {
                voided += 1;
            } else {
                *plain.entry(a.task).or_default() += 1;
            }
        }
        let reassigned = r.b.stats.reassigned as u32;
        let extra: u32 = plain.values().map(|c| c - 1).sum();
        assert!(plain.values().all(|c| *c >= 1));
        assert_eq!(extra, reassigned, "silent={silent:?}: a second plain copy only by a counted reassignment");
        let spec = r.issued.iter().filter(|a| a.speculative).count() as u64;
        assert_eq!(spec, r.b.stats.speculative_issued);
        // Every voided pair is counted: by a reissue (early-A cell changes included) or as a loser.
        let pairs_void: u64 = r.b.nodes.values().map(|n| n.desigs.iter().filter(|d| d.void && !d.speculative).count() as u64).sum();
        assert!(pairs_void <= r.b.stats.reissue_voids + r.b.stats.pairs_lost);
        assert!(voided <= 2 * pairs_void);
        assert!(r.b.stats.early_a_voids <= r.b.stats.reissue_voids);
        if silent.is_empty() && dup == 0 {
            assert_eq!(r.b.stats.reissue_voids, 0);
        }
        assert_eq!(r.b.stats.copies_issued, r.issued.len() as u64);
        assert_eq!(r.b.stats.tasks_done_unpaid_on_chain, 0);
        assert!(r.b.miners.values().all(|m| m.reserved == 0), "no slot stays held");
    }
}

// ------------------------------------------------------------------ C-24, slots per proof system

/// Decision C-24: one prover holding both members of a pair has, on each lease, its own time x 1.5
/// and the other member's predicted time, so it may prove them in either order. Off: only the A
/// lease covers the Top (the behaviour before C-24).
#[test]
fn a_one_prover_pair_has_both_leases_cover_both_members() {
    for both in [true, false] {
        let mut cfg = c18(Config::default());
        cfg.pair_lease_both = both;
        let (p, lease, handoff) = (cfg.predicted, cfg.lease_permille, cfg.handoff_ms);
        let mut r = rig_with(cfg, 0);
        assert!(r.b.register_miner(r.now, testkit::miner(1)));
        r.submit(0, 4, 0);
        // The Internals, one at a time on the one slot; then the only prover takes both members.
        let mut pair = r.b.poll(r.now);
        while pair.iter().all(|a| matches!(a.kind, TaskKind::BInternal(_))) {
            assert_eq!(pair.len(), 1);
            assert!(matches!(r.b.submit_proof(r.now, pair[0].task, pair[0].miner, testkit::prove(&pair[0], 64)), WorkResult::Accepted { .. }));
            r.b.miner_released(r.now, pair[0].miner, pair[0].task);
            pair = r.b.poll(r.now);
        }
        assert_eq!(pair.len(), 2, "the only prover takes both members");
        let dl = |k: TaskKind| pair.iter().find(|a| a.kind == k).unwrap().deadline_ms - r.now;
        assert_eq!(dl(TaskKind::A), p.a_ms * lease / 1000 + handoff + p.b_top_ms);
        assert_eq!(dl(TaskKind::BTop), p.b_top_ms * lease / 1000 + handoff + if both { p.a_ms } else { 0 });
    }
}

/// A miner's slots per proof system: with two slots of which one is System B's, one Internal goes
/// out at a time; without the limit, two.
#[test]
fn slots_per_proof_system_bound_the_tasks_in_flight() {
    for (slots_b, want) in [(1u8, 1usize), (u8::MAX, 2)] {
        let mut r = rig_with(c18(Config::default()), 0);
        let mut m = testkit::miner(1);
        (m.slots, m.slots_a, m.slots_b) = (2, 2, slots_b);
        assert!(r.b.register_miner(r.now, m));
        r.submit(0, 4, 0);
        let got = r.b.poll(r.now);
        assert!(got.len() == want && got.iter().all(|a| matches!(a.kind, TaskKind::BInternal(_))), "slots_b={slots_b}: {} tasks", got.len());
        // Both Internals proved (one after the other when System B has one slot); then the pair goes to
        // this miner at once: one A slot and one B slot are free.
        let mut all = got;
        while let Some(a) = all.pop() {
            assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64)), WorkResult::Accepted { .. }));
            r.b.miner_released(r.now, a.miner, a.task);
            let next = r.b.poll(r.now);
            if next.iter().any(|x| x.kind == TaskKind::A) {
                assert_eq!(next.len(), 2);
                assert_eq!(r.b.miners[&MinerId(1)].busy_a.len(), 1);
                break;
            }
            all.extend(next);
        }
    }
}

/// Decision C-27: a miner whose own average fell under the kind's prediction after fast proofs still
/// gets a lease of 1.5 x the prediction; the slower proof that follows finishes inside it.
#[test]
fn fast_early_proofs_do_not_shrink_a_lease_under_the_kind_prediction() {
    let cfg = c18(Config::default());
    let (p, lease, handoff) = (cfg.predicted, cfg.lease_permille, cfg.handoff_ms);
    let mut r = rig_with(cfg, 0);
    assert!(r.b.register_miner(r.now, testkit::miner(1)));
    for _ in 0..10 {
        r.b.miners.get_mut(&MinerId(1)).unwrap().observe(TaskKind::BInternal(0), p.b_internal_ms / 2);
    }
    let own = r.b.miners[&MinerId(1)].predicted(TaskKind::BInternal(0));
    assert!(own * lease / 1000 < p.b_internal_ms, "the average alone gives a lease under one predicted proof");
    r.submit(0, 4, 0);
    let got = r.b.poll(r.now);
    let a = got.iter().find(|a| matches!(a.kind, TaskKind::BInternal(_))).expect("an Internal");
    assert_eq!(a.deadline_ms - a.issued_ms, p.b_internal_ms * lease / 1000 + handoff);
    // The proof takes the predicted time plus a quarter: past the old lease, inside the new one.
    let t = a.issued_ms + p.b_internal_ms * 5 / 4;
    assert!(t > a.issued_ms + own * lease / 1000 + handoff);
    r.b.poll(t);
    assert_eq!(r.b.stats.leases_expired, 0);
    assert!(matches!(r.b.submit_proof(t, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { .. }));
}

/// M2 devnet shape: `sub_leaves_max` 2 turns four transfers of one class into two sub-bundles of two.
#[test]
fn sub_leaves_max_two_gives_two_subs_of_two() {
    let mut cfg = c18(Config::default());
    cfg.sub_leaves_max = 2;
    cfg.max_bundle_transfers = 4;
    let mut r = rig_with(cfg, 4);
    r.submit(100, 4, 0);
    r.b.poll(r.now);
    let mut sizes: Vec<usize> = r.b.nodes.values().filter(|n| n.is_sub()).map(|n| n.leaves.len()).collect();
    sizes.sort();
    assert_eq!(sizes, vec![2, 2]);
}

/// M2 devnet: one pull miner, early A on. An Internal cannot be proved before its records are
/// designated (C-28), and a pull miner is never in the push views, so the puller holding a node's
/// Internals takes the node's A at once and its Top when the Internals verify.
#[test]
fn a_lone_pull_miner_gets_its_early_pairs() {
    let mut cfg = Config::default();
    cfg.sub_leaves_max = 2;
    cfg.max_bundle_transfers = 4;
    let mut r = rig_with(cfg, 0);
    let mut m = testkit::miner(5);
    m.push = false;
    m.slots = 8;
    m.slots_a = 8;
    m.slots_b = 8;
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 4, 0);
    r.b.poll(r.now);
    let got = r.b.pull(r.now, MinerId(5), 16, &|_, _| true);
    let internals: Vec<_> = got.iter().filter(|a| matches!(a.kind, TaskKind::BInternal(_))).collect();
    let a_jobs: Vec<_> = got.iter().filter(|a| a.kind == TaskKind::A).collect();
    assert_eq!(internals.len(), 2, "{:?}", got.iter().map(|a| a.kind).collect::<Vec<_>>());
    assert_eq!(a_jobs.len(), 2, "each sub-bundle's A goes to the puller");
    assert!(a_jobs.iter().all(|a| a.desig.is_some()));
    for a in internals {
        assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { .. }));
    }
    let tops = r.b.pull(r.now, MinerId(5), 16, &|_, _| true);
    assert_eq!(tops.iter().filter(|a| a.kind == TaskKind::BTop && a.miner == MinerId(5)).count(), 2, "{:?}", tops.iter().map(|a| a.kind).collect::<Vec<_>>());
}

/// M2 devnet (walk failure "no task in 6 rounds"): a lone pull miner on a laptop proves a Top in
/// ~100 s (plan load, 30 s proving), the card-sized default leases (B Top 2.4 s x 1.5)
/// expire first, the Top is refused Expired, its pair is voided and reissued, and the walk spins.
/// The prediction is a bundlerd setting (`--predict-*-ms`); sized to the prover it is accepted.
#[test]
fn slow_lone_pull_miner_needs_predicted_times() {
    fn run(predicted: Option<TaskTimes>) -> Vec<WorkResult> {
        let mut cfg = Config::default();
        cfg.sub_leaves_max = 2;
        cfg.max_bundle_transfers = 4;
        if let Some(p) = predicted {
            cfg.predicted = p;
        }
        let mut r = rig_with(cfg, 0);
        let mut m = testkit::miner(5);
        m.push = false;
        m.slots = 8;
        m.slots_a = 8;
        m.slots_b = 8;
        assert!(r.b.register_miner(r.now, m));
        r.submit(0, 4, 0);
        r.b.poll(r.now);
        let got = r.b.pull(r.now, MinerId(5), 16, &|_, _| true);
        for a in got.iter().filter(|a| matches!(a.kind, TaskKind::BInternal(_))) {
            assert!(matches!(r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(a, 64)), WorkResult::Accepted { .. }));
        }
        let tops = r.b.pull(r.now, MinerId(5), 16, &|_, _| true);
        let top = tops.iter().find(|a| a.kind == TaskKind::BTop).expect("a Top").clone();
        // 100 s of proving; the prover reads its notices meanwhile (prover liveness: it is not silent).
        for _ in 0..10 {
            r.now += 10_000;
            r.b.miner_seen(r.now, MinerId(5), None);
            r.b.poll(r.now);
        }
        vec![r.b.submit_proof(r.now, top.task, top.miner, testkit::prove(&top, 64))]
    }
    assert!(matches!(run(None)[0], WorkResult::Refused(_)), "card-sized leases expire on a laptop");
    let slow = TaskTimes { a_ms: 300_000, b_internal_ms: 300_000, b_top_ms: 300_000 };
    assert!(matches!(run(Some(slow))[0], WorkResult::Accepted { .. }), "{:?}", run(Some(slow)));
}

/// B5 (spec §15.6): the node hashes the B proof exactly as `submitbundle` sends it. The bundle's
/// committed proof hashes must be over `submit_form` of the held proofs (M2 walk refusal
/// `bad-yugen-bundle-proof-hash`: the field hashed the prover's job wire, the RPC sent the node wire).
#[test]
fn committed_proof_hashes_match_what_submitbundle_sends() {
    let mut r = rig_with(Config::one_shot(), 4);
    r.submit(0, 4, 0);
    r.run_until(r.now + 120_000);
    let c = r.b.candidate().unwrap();
    let field = statement::decode_bundle(&c.field).unwrap();
    assert_eq!(field.proof_hash[0], statement::proof_hash(1, &c.proof_a));
    assert_eq!(field.proof_hash[1], statement::proof_hash(2, &bundler_core::b2proc::submit_form(&c.proof_b)));
}

/// M2 as the walk runs it: one pull miner taking ONE task per call, alternating a B-only and an
/// A-only client (`want`), proving each before the next call. Four leaves, subs of two: both subs
/// and their merge must be proven, giving a root of four.
#[test]
fn lone_miner_one_task_at_a_time_reaches_the_merge() {
    let mut cfg = Config::default();
    cfg.sub_leaves_max = 2;
    cfg.max_bundle_transfers = 4;
    let mut r = rig_with(cfg, 0);
    let mut m = testkit::miner(5);
    m.push = false;
    m.slots = 1;
    m.slots_a = 1;
    m.slots_b = 1;
    assert!(r.b.register_miner(r.now, m));
    r.submit(0, 4, 0);
    let mut log = vec![];
    let mut idle = 0;
    for round in 0..80 {
        r.now += 30_000;
        r.b.poll(r.now);
        if r.b.candidate().is_some_and(|c| c.transfers == 4) {
            return;
        }
        let sys_b = round % 2 == 0;
        let got = r.b.pull(r.now, MinerId(5), 1, &|k, _| (k == TaskKind::A) != sys_b);
        if got.is_empty() {
            idle += 1;
            assert!(idle < 8, "stalled: {log:?} ready {} nodes {}", r.b.ready_tasks(), r.b.nodes.len());
            continue;
        }
        idle = 0;
        for a in got {
            r.now += 5_000;
            let res = r.b.submit_proof(r.now, a.task, a.miner, testkit::prove(&a, 64));
            log.push((a.task, a.kind, format!("{res:?}").chars().take(30).collect::<String>()));
        }
    }
    panic!("no root of four: {log:?}");
}

/// S3 (§13.3.6): a deposit that would take the pool above `cap(next)` stays pending instead of
/// entering a bundle the beta5 node refuses; without pool data (an older node) every deposit goes in.
#[test]
fn deposits_stop_at_the_pool_cap() {
    for pool in [None, Some((900_000i64, 1_000_000i64))] {
        let mut r = rig(0);
        r.b.cfg.sub_wait_ms = 0;
        r.b.pool = pool;
        let ts = r.submit(1, 3, 0);
        // Turn them into deposits of 60,000 zat each (the mock verifier holds no record).
        for t in &ts {
            r.b.mempool
                .entries
                .get_mut(&t.nf[0])
                .unwrap()
                .transfer
                .value_balance = -60_000 - fee(0) as i64;
        }
        r.b.assemble(r.now + 1);
        let covered = ts
            .iter()
            .filter(|t| {
                matches!(
                    r.b.mempool.entries[&t.nf[0]].state,
                    bundler_core::mempool::EntryState::Covered(_)
                )
            })
            .count();
        // Each deposit raises B by 60,000: the room of 100,000 holds one of the three.
        assert_eq!(covered, if pool.is_some() { 1 } else { 3 }, "{pool:?}");
    }
}

/// N-D20 (ycash6 doc/yugen-node.md): `fits_block` is W5 less the node template's coinbase reserve, so
/// a bundle within 50,000 bytes of W5, which no template selects, is never offered.
#[test]
fn fits_block_keeps_the_template_coinbase_reserve() {
    let room = params::BLOCK_WEIGHT_MAX - params::LEAF_RESERVE - statement::TEMPLATE_COINBASE_RESERVE;
    let (pa, pb) = (1_500_000, room - 1_500_000 - 20_000);
    assert!(statement::fits_block(20_000, pa, pb));
    assert!(!statement::fits_block(20_001, pa, pb));
    // Within W5 itself, but not the reserve.
    assert!(!statement::fits_block(20_000 + statement::TEMPLATE_COINBASE_RESERVE, pa, pb));
}
