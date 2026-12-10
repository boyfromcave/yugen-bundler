//! Acceptance of the simulator: determinism, burst-time properties, and TP-4 against
//! drop-on-overlap. Every figure is simulated on mock proofs and SYNTHETIC task times (data/).
//! Run in release: `cargo test --release -p bundler-sim` (minutes in a debug build).

use bundler_core::{Config, LivenessPolicy};
use bundler_sim::*;

fn samples() -> Samples {
    Samples::parse(SYNTHETIC_DEFAULT).unwrap()
}

/// The files in data/ are exactly what the generator writes (`bundler-sim gen-samples`).
#[test]
fn the_shipped_records_are_the_generator_output() {
    for p in PROFILES.iter() {
        let path = format!("{}/data/synthetic-{}.samples", env!("CARGO_MANIFEST_DIR"), p.name);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), synthetic(p, 1), "{path}");
    }
    let s = samples();
    assert_eq!(s.pools.iter().map(|p| p.len()).collect::<Vec<_>>(), vec![8; 6]);
    for (i, w) in PROFILES[0].prove_s.iter().enumerate() {
        assert!((s.mean_prove(i) - w).abs() < 0.1 * w, "kind {i}: {}", s.mean_prove(i));
    }
}

/// A burst is no faster than its critical path, gets faster with more workers, and with
/// unlimited workers is near the critical path.
#[test]
fn a_burst_gets_faster_with_workers() {
    let s = samples();
    let walls: Vec<f64> = [50, 80, 120, 2000].iter().map(|w| burst(&s, 1500, *w, 0.5, 1.0, 1).unwrap()).collect();
    for w in walls.windows(2) {
        assert!(w[1] < w[0], "{walls:?}");
    }
    // Depth 6 of 2-to-1 B proofs plus A, at about 2 s each and 0.5 s hand-off: tens of seconds.
    assert!(walls[3] > 10.0 && walls[3] < 60.0, "{walls:?}");
    // The fewest workers under 60 s exist and lie between the extremes.
    let (need, worst) = workers_needed(&s, 1500, 0.5, 1.0, 60.0, 3).unwrap();
    assert!(need > 1 && need < 2000 && worst < 60.0, "{need} workers, {worst:.1} s");
}

fn steady(pools: usize, policy: LivenessPolicy, seed: u64) -> Report {
    let mut cfg = Config::default();
    cfg.liveness = policy;
    let p = Params { seed, pools, miners: 80, rate: 20.0, duration_s: 900.0, cfg, ..Params::default() };
    Sim::new(p, &samples()).run()
}

#[test]
fn a_run_is_repeatable_from_its_seed() {
    let (a, b) = (steady(2, LivenessPolicy::HalfUnapplied, 3), steady(2, LivenessPolicy::HalfUnapplied, 3));
    assert_eq!((a.confirmed, a.blocks, a.stats.clone()), (b.confirmed, b.blocks, b.stats));
    assert!(a.confirmed > 0 && a.blocks > 0);
    let c = steady(2, LivenessPolicy::HalfUnapplied, 4);
    assert_ne!(a.stats, c.stats);
    // One seed gives the same wallets and the same blocks whatever the miners do.
    let mut p = Params { seed: 3, pools: 2, miners: 50, rate: 20.0, duration_s: 900.0, ..Params::default() };
    p.cfg.liveness = LivenessPolicy::DeadOnAnyApplied;
    let d = Sim::new(p, &samples()).run();
    assert_eq!((a.submitted, a.blocks), (d.submitted, d.blocks));
}

#[test]
fn tp4_reproves_less_than_drop_on_overlap_with_two_pools() {
    let tp4 = steady(2, LivenessPolicy::HalfUnapplied, 1);
    let drop = steady(2, LivenessPolicy::DeadOnAnyApplied, 1);
    // The same wallets, blocks and winners (one seed). Under TP-4 fewer transfers go back to be
    // proved again and less finished proving is given up.
    assert!(tp4.stats.transfers_rebundled < drop.stats.transfers_rebundled, "{} vs {}", tp4.stats.transfers_rebundled, drop.stats.transfers_rebundled);
    assert!(tp4.stats.tasks_lost_to_overlap < drop.stats.tasks_lost_to_overlap, "{} vs {}", tp4.stats.tasks_lost_to_overlap, drop.stats.tasks_lost_to_overlap);
    // TP-4 pays for it in dead weight (a relayed root can carry some under either rule).
    assert!(tp4.dead_weight_bytes > 0);
    assert!(tp4.confirmed * 100 >= drop.confirmed * 95, "TP-4 confirms no fewer: {} vs {}", tp4.confirmed, drop.confirmed);
}

/// Decision C-23: every proof takes 4x its prediction (1.5x lease), yet the bundle completes, and
/// each task gets a bounded number of copies.
#[test]
fn a_bundle_completes_when_every_proof_takes_four_times_its_prediction() {
    let s = samples();
    let p = s.predicted(1.0);
    let quarter = bundler_core::TaskTimes { a_ms: p.a_ms / 4, b_internal_ms: p.b_internal_ms / 4, b_top_ms: p.b_top_ms / 4 };
    for early_a in [true, false] {
        let policy = Config { early_a, predicted: quarter, ..Config::default() };
        let r = burst_report(&s, 100, 40, 0.5, 1.0, 1, &policy);
        let wall = r.burst_wall_s.unwrap_or_else(|| panic!("early_a={early_a}: the bundle never completed"));
        assert!(wall < 600.0, "early_a={early_a}: {wall:.1} s");
        let st = &r.stats;
        // 1.5x, 3x, 6x: a 4x task times out at most twice before a copy fits, and a voided partner
        // is reissued once per timeout of its member; nothing is issued without bound. (Without growth the
        // run livelocks: reissues until the simulated hour ends, which takes too long to test.)
        assert!(st.copies_issued <= 4 * st.tasks_done, "early_a={early_a}: {} copies for {} tasks", st.copies_issued, st.tasks_done);
    }
}

fn file(name: &str) -> Samples {
    let path = format!("{}/data/{name}", env!("CARGO_MANIFEST_DIR"));
    Samples::parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// One burst of 1,500 on the `slow-a` records (System A 3.0 / 3.5 s), 87 one-slot workers.
fn burst_051(pair_lease_both: bool, top_first: bool, early_a: bool) -> Report {
    let s = file("synthetic-slow-a.samples");
    let mut cfg = Config::one_shot();
    cfg.early_a = early_a;
    cfg.predicted = s.predicted(1.0);
    cfg.pair_lease_both = pair_lease_both;
    // The lease of 5fb9d32 (pair_lease_both off) also had no C-27 floor.
    cfg.lease_kind_floor = pair_lease_both;
    cfg.spec_dup_copies = 0;
    let p = Params { seed: 1, miners: 87, cfg, burst: Some(1500), duration_s: 3600.0, top_first, ..Params::default() };
    Sim::new(p, &s).run()
}

/// Decision C-24: a one-slot prover holding both members of a pair
/// keeps both leases whichever member it proves first; every task is issued once. Before C-24 the
/// Top lease ran out when the A was proved first, and the pair was proved again.
#[test]
fn a_one_prover_pair_keeps_its_leases_in_either_order() {
    for early_a in [true, false] {
        for top_first in [true, false] {
            let r = burst_051(true, top_first, early_a);
            let st = &r.stats;
            assert!(r.burst_wall_s.is_some());
            assert_eq!((st.leases_expired, st.reissue_voids, st.void_ms), (0, 0, 0), "early_a={early_a} top_first={top_first}");
            assert_eq!(st.copies_issued, st.tasks_created, "early_a={early_a} top_first={top_first}");
        }
        // The lease of 5fb9d32 fits the order it was sized for (Top first) and not the other.
        assert_eq!(burst_051(false, true, early_a).stats.leases_expired, 0);
        let old = burst_051(false, false, early_a);
        assert!(old.stats.leases_expired > 100 && old.stats.void_ms > 1_000_000, "early_a={early_a}: {} expired, {} ms void", old.stats.leases_expired, old.stats.void_ms);
        assert!(old.burst_wall_s.unwrap() > burst_051(true, false, early_a).burst_wall_s.unwrap() + 10.0);
    }
}

/// Slots per proof system (open item 2, decision C-25): on the same records a card with two A
/// slots and one B slot beats one slot a card, and two slots of either system do no worse than
/// that. With its own slots nearly every A task goes out early.
#[test]
fn slots_per_proof_system() {
    let s = file("synthetic-a2-b1.samples");
    let run = |card: Card| {
        let pol = Config { predicted: s.predicted(1.0), ..Config::default() };
        let r = burst_report_card(&s, 1500, 60, 0.5, 1.0, 1, &pol, card);
        assert_eq!((r.stats.leases_expired, r.stats.copies_issued), (0, r.stats.tasks_created));
        (r.burst_wall_s.unwrap(), r.stats.early_a_pairs)
    };
    let (one, one_early) = run(Card::default());
    let (split, split_early) = run(Card { slots: 2, slots_a: Some(2), slots_b: Some(1) });
    let (two, _) = run(Card { slots: 2, slots_a: None, slots_b: None });
    assert!(split < one - 20.0 && two <= split + 1.0, "one slot {one:.1} s, two A / one B {split:.1} s, two of either {two:.1} s");
    // 502 jobs. One slot a card: B fills the slots and few A tasks go out early.
    assert!(split_early > 480 && one_early < 100, "early pairs: two A / one B {split_early}, one slot {one_early}");
}

/// Two slots on half the cards do the work of one slot a card on the same records (a task given
/// beyond a card's slots waits for a slot of that card, and takes the first that frees).
#[test]
fn two_slots_on_half_the_cards() {
    let s = file("synthetic-slow-a.samples");
    for early_a in [true, false] {
        let pol = Config { early_a, predicted: s.predicted(1.0), ..Config::default() };
        let one = burst_report_card(&s, 1500, 80, 0.5, 1.0, 1, &pol, Card::default()).burst_wall_s.unwrap();
        let two = burst_report_card(&s, 1500, 40, 0.5, 1.0, 1, &pol, Card { slots: 2, slots_a: None, slots_b: None }).burst_wall_s.unwrap();
        assert!((one - two).abs() < 0.03 * one, "early_a={early_a}: 80 x 1 slot {one:.1} s, 40 x 2 slots {two:.1} s");
    }
}

/// The roots a one-shot burst of `n` transfers ends with under spec 0.5.2's W5 (SIMULATED), largest
/// first. Derivation: W5's room for a bundle's transfers, tree field and run is
/// `W - LEAF_RESERVE - root proofs = 4,000,000 - 1,556,000 - 875,309 - 713,602 = 855,089` bytes
/// (limit 2,444,000; root proofs at §16.2's sizes, `yugen-ref` `vectors_bundle.rs` "capacity").
/// - At most 3,619 transfers fit one root with up to 40 payees (the spec vector's
///   `transfers_40_payees`; this sim has at most 40 miners, so at most 40 payees): a burst of
///   `n <= 3,619` ends as one root, the bundler's cap over what it has.
/// - The full tree of 4^6 = 4,096 transfers needs 963,924 bytes (`full_tree_unclaimed`) and no
///   longer fits (it did under 0.5.1's 2,597,000 limit), so a regular merge of four (always full
///   arity) stops at depth 4, 4^5 = 1,024 transfers. One-shot mode plans no cap, so a larger burst
///   ends as `ceil(n / 1,024)` roots: full ones of 1,024 and the remainder, unless the bundler caps
///   first (the test checks the W5 bound only above 3,619).
fn expected_roots(n: usize) -> (usize, Vec<usize>) {
    const PER_ROOT_40_PAYEES: usize = 3_619;
    const FULL_ARITY_ROOT: usize = 1_024;
    if n <= PER_ROOT_40_PAYEES {
        return (1, vec![n]);
    }
    let mut v = vec![FULL_ARITY_ROOT; n / FULL_ARITY_ROOT];
    if n % FULL_ARITY_ROOT > 0 {
        v.push(n % FULL_ARITY_ROOT);
    }
    (v.len(), v)
}

/// Autoscaling (contract §3.6, C-27, C-28): miners join and leave mid-bundle, 10 -> 40 -> 15; half
/// of those leaving go silent and lose their leases at expiry. The bundle completes every time;
/// silent miners cost expired leases, deregistering ones none. SIMULATED.
#[test]
fn miners_join_and_leave_mid_bundle_and_the_bundle_completes() {
    let s = samples();
    let policy = Config { predicted: s.predicted(1.0), ..Config::default() };
    for (n, sc) in [(100usize, [(0.0, 10usize), (5.0, 40), (12.0, 15)]), (1500, [(0.0, 10), (20.0, 40), (60.0, 15)]), (9500, [(0.0, 10), (60.0, 40), (240.0, 15)])] {
        let only10 = autoscale_report(&s, n, &sc[..1], 0, 1, &policy).burst_wall_s.unwrap();
        let graceful = autoscale_report(&s, n, &sc, 0, 1, &policy);
        let silent = autoscale_report(&s, n, &sc, 2, 1, &policy);
        for r in [&graceful, &silent] {
            let w = r.burst_wall_s.unwrap_or_else(|| panic!("n={n}: the bundle did not complete"));
            assert!(w > sc[2].0, "n={n}: the changes happen mid-bundle ({w:.1} s)");
            assert_eq!((r.miners_joined, r.miners_left + r.miners_silent), (30, 25));
            if n <= 3_619 {
                assert_eq!((r.roots, r.root_transfers.clone()), expected_roots(n), "n={n}");
            } else {
                // Above one root's capacity the split depends on the task times (with fast proofs
                // the bundler caps over what it has before the burst drains); W5 bounds every root.
                assert_eq!(r.root_transfers.iter().sum::<usize>(), n, "n={n}");
                assert!(r.roots >= n.div_ceil(3_619) && r.root_transfers.iter().all(|t| *t <= 3_619), "n={n}: {:?}", r.root_transfers);
            }
        }
        assert_eq!(graceful.stats.leases_expired, 0, "n={n}: a deregistered miner's leases are released at once");
        assert!(silent.miners_silent > 0 && silent.stats.leases_expired > 0, "n={n}");
        assert!(graceful.burst_wall_s.unwrap() < only10, "n={n}: joining miners shorten the bundle");
    }
}

/// Prover liveness (docs/task-protocol.md §3.7): 220 transfers cut at once for 4 provers of 8
/// slots (`card-b8`: System B at 8 s) with leases from run 11's measured medians (A 1.2 s, B
/// Internal 19.7 s, B Top 14.2 s); one prover goes silent mid-run. With the rule, at the default
/// 60 s deadline and at 20 s, its leases are released at the deadline, not at their end: every run
/// delivers within two block intervals of the cut (root proven plus run 11's 3.5 s root check and
/// `submitbundle`). Without it (`miner_silence_ms` 0) one of these runs does not. SIMULATED.
#[test]
fn a_vanished_prover_costs_at_most_its_silence_deadline() {
    let s = Samples::parse(&synthetic(PROFILES.iter().find(|p| p.name == "card-b8").unwrap(), 1)).unwrap();
    let policy = Config { predicted: bundler_core::TaskTimes { a_ms: 1_200, b_internal_ms: 19_700, b_top_ms: 14_200 }, ..Config::default() };
    assert_eq!(policy.miner_silence_ms, 60_000);
    let card = Card { slots: 8, slots_a: None, slots_b: None };
    const DELIVER_S: f64 = 3.5;
    let deadlines = [0, policy.miner_silence_ms, 20_000];
    let mut worst = [0.0f64; 3];
    let mut sum = [0.0f64; 3];
    for kill in [10.0, 30.0, 50.0] {
        for seed in 1..=5 {
            for (i, silence) in deadlines.into_iter().enumerate() {
                let p = Config { miner_silence_ms: silence, ..policy.clone() };
                let r = autoscale_report_card(&s, 220, &[(0.0, 4), (kill, 3)], 1, seed, &p, card);
                let w = r.burst_wall_s.unwrap_or_else(|| panic!("kill={kill} seed={seed} silence={silence}: no root")) + DELIVER_S;
                assert_eq!(r.miners_silent, 1);
                if silence > 0 {
                    assert!(w <= 150.0, "kill={kill} seed={seed} silence={silence}: delivered {w:.1} s after the cut");
                } else {
                    assert_eq!(r.stats.leases_released_silent, 0);
                }
                worst[i] = worst[i].max(w);
                sum[i] += w;
            }
        }
    }
    assert!(worst[0] > 150.0, "without the rule a run misses two block intervals ({:.1} s)", worst[0]);
    assert!(sum[1] < sum[0] && sum[2] < sum[1], "the rule shortens the mean: {:?}", sum.map(|x| x / 15.0));
}
