//! `bundler-sim <mode> key=value ...`. Every line printed is SIMULATED (mock proofs, sampled task times).
//!
//! - `burst n=1500 workers=79 handoff=0.5 factor=1 runs=20`: one bundle, all transfers at time 0.
//! - `needed n=1500 handoff=0.5 factor=1 target=60 runs=20`: the fewest workers under the target.
//! - every mode: `predict=samples|default` (leases from the samples' means, the default), `lease_growth=6`,
//!   `slots=1 slots_a= slots_b=` (a worker's tasks in flight, and the most of each proof system),
//!   `pair_lease=1` (C-24); `lease_floor=1` (C-27); `silence=30` (prover liveness, seconds; 0 = off); env `SIM_TOP_FIRST=1`: a one-slot miner holding a pair proves the Top first.
//! - `gen-samples profile=fast-a|slow-a|a2-b1|card-b8 seed=1`: print a synthetic samples file (data/).
//! - `stats n=1500 workers=87 runs=1`: one burst a seed with the bundler's counters.
//! - `dispatch n=220 provers=4 kill=30 orders=leaf,merge,captree,deadline seeds=1..5` (or `rate=20 secs=750`):
//!   the dispatch-order study (`docs/dispatch-order.md`, `src/dispatch.rs`), fast-testnet task times.
//! - `pull n=219 cards=4 kill=100 seeds=1..5 declare=- cap=3,1,2 ids=copy`: pull provers with card
//!   queues (`src/pull.rs`, docs/sim.md "Pull provers and card queues"); `cap=255,255,255 ids=task`
//!   is the bundler before the lease fix (no slot limit for a prover that declares none, notices
//!   naming a task and a miner only).
//! - `steady pools=2 miners=60 rate=20 duration=3600 seed=1 policy=tp4|drop recap=1 handoff=0.5 ...`.

use bundler_core::{Config, DispatchOrder, LivenessPolicy};
use bundler_sim::*;
use std::collections::BTreeMap;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_default();
    let kv: BTreeMap<String, String> = args.iter().skip(1).filter_map(|a| a.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect();
    if mode == "gen-samples" {
        // The synthetic records of data/ (`gen-samples profile=fast-a seed=1 > data/synthetic-fast-a.samples`).
        let name = kv.get("profile").map_or("fast-a", |v| v.as_str());
        let p = PROFILES.iter().find(|p| p.name == name).expect("profile: fast-a, slow-a, a2-b1 or card-b8");
        print!("{}", synthetic(p, kv.get("seed").map_or(1, |v| v.parse().expect("seed"))));
        return;
    }
    let f = |k: &str, d: f64| kv.get(k).map_or(d, |v| v.parse().expect(k));
    let samples = match kv.get("samples") {
        Some(p) => Samples::parse(&std::fs::read_to_string(p).expect("samples file")).expect("samples"),
        None => Samples::parse(SYNTHETIC_DEFAULT).unwrap(),
    };
    let (handoff, factor) = (f("handoff", 0.5), f("factor", 1.0));
    // A-task policy: early_a=1 (C-22, the default) or 0 (C-18, the pair after the Internals).
    let early_a = f("early_a", Config::default().early_a as u8 as f64) != 0.0;
    let mut policy = Config { early_a, ..Config::default() };
    policy.early_a_hold = f("hold", policy.early_a_hold as u8 as f64) != 0.0;
    policy.early_a_first = f("first", policy.early_a_first as u8 as f64) != 0.0;
    // Leases: predict=samples (the default) takes the predicted times from the samples' means;
    // predict=default keeps Config::default()'s (decision C-23).
    let from_samples = kv.get("predict").map_or(true, |v| v == "samples");
    if from_samples {
        policy.predicted = samples.predicted(factor);
    }
    // A deployment's own predictions (`--predict-*-ms` of yugen-bundlerd), in seconds: predict_a=,
    // predict_bi=, predict_bt= override the chosen ones (leases are 1.5x these, C-27).
    if let Some(x) = kv.get("predict_a") { policy.predicted.a_ms = (x.parse::<f64>().expect("predict_a") * 1000.0) as u64; }
    if let Some(x) = kv.get("predict_bi") { policy.predicted.b_internal_ms = (x.parse::<f64>().expect("predict_bi") * 1000.0) as u64; }
    if let Some(x) = kv.get("predict_bt") { policy.predicted.b_top_ms = (x.parse::<f64>().expect("predict_bt") * 1000.0) as u64; }
    policy.lease_growth_max = f("lease_growth", policy.lease_growth_max as f64) as u8;
    // C-24 (pair_lease=1, the default): both leases of a one-prover pair cover both members.
    policy.pair_lease_both = f("pair_lease", 1.0) != 0.0;
    // C-27 (lease_floor=1, the default): a lease is at least 1.5x the kind's prediction.
    policy.lease_kind_floor = f("lease_floor", 1.0) != 0.0;
    // Prover liveness: silence=30 (seconds, the default) releases a silent miner's leases at once;
    // silence=0 leaves them to expire.
    policy.miner_silence_ms = (f("silence", policy.miner_silence_ms as f64 / 1000.0) * 1000.0) as u64;
    // A worker's slots: slots= tasks in flight, slots_a= / slots_b= the most of each system among them.
    let card = Card { slots: f("slots", 1.0) as u8, slots_a: kv.get("slots_a").map(|v| v.parse().expect("slots_a")), slots_b: kv.get("slots_b").map(|v| v.parse().expect("slots_b")) };
    let cardtxt = format!("slots={} slots_a={} slots_b={}", card.slots, card.slots_a.map_or("-".into(), |x| x.to_string()), card.slots_b.map_or("-".into(), |x| x.to_string()));
    let seed0 = f("seed", 1.0) as u64;
    match mode.as_str() {
        // Autoscaling: `autoscale n=100,1500,9500 scale=0:10,10:40,40:15 runs=3` (seconds:miners;
        // leaving miners alternate between deregistering and going silent).
        "autoscale" => {
            let (runs, silent) = (f("runs", 1.0) as u64, f("silent_every", 2.0) as u64);
            let scale: Vec<(f64, usize)> = kv.get("scale").map_or("0:10,10:40,40:15", |s| s.as_str()).split(',').map(|x| {
                let (t, m) = x.split_once(':').expect("scale: seconds:miners");
                (t.parse().expect("seconds"), m.parse().expect("miners"))
            }).collect();
            let st = scale.iter().map(|(t, m)| format!("{t}:{m}")).collect::<Vec<_>>().join(",");
            for n in kv.get("n").map_or("1500", |s| s.as_str()).split(',') {
                let n: usize = n.parse().expect("n");
                for s in seed0..seed0 + runs {
                    let r = autoscale_report_card(&samples, n, &scale, silent, s, &policy, card);
                    let st2 = &r.stats;
                    println!("simulated autoscale n={n} scale={st} silent_every={silent} {cardtxt} silence_s={} seed={s} wall_s={} expired_leases={} released_silent={} miners_gone={} joined={} left={} silent={} copies_issued={} reassigned={} void_copies={} depth={} roots={}", policy.miner_silence_ms as f64 / 1000.0, r.burst_wall_s.map_or("none".into(), |w| format!("{w:.1}")), st2.leases_expired, st2.leases_released_silent, st2.miners_gone, r.miners_joined, r.miners_left, r.miners_silent, st2.copies_issued, st2.reassigned, st2.void_copies, r.max_depth, r.roots);
                }
            }
        }
        "burst" => {
            let (n, runs) = (f("n", 1500.0) as usize, f("runs", 20.0) as u64);
            for w in kv.get("workers").map_or("79", |s| s.as_str()).split(',') {
                let w: usize = w.parse().expect("workers");
                let mut v: Vec<f64> = (1..=runs).map(|s| burst_report_card(&samples, n, w, handoff, factor, seed0 + s - 1, &policy, card).burst_wall_s.unwrap_or(f64::INFINITY)).collect();
                v.sort_by(|a, b| a.total_cmp(b));
                println!("simulated burst early_a={} hold={} first={} {cardtxt} seed0={seed0} n={n} workers={w} handoff_s={handoff} b_factor={factor} runs={runs} wall_median_s={:.1} wall_max_s={:.1} under_60s={}", early_a as u8, policy.early_a_hold as u8, policy.early_a_first as u8, v[v.len() / 2], v[v.len() - 1], (v[v.len() - 1] < 60.0) as u8);
            }
        }
        // One burst a seed with the bundler's own counters: where the miner time went.
        "stats" => {
            let (n, runs) = (f("n", 1500.0) as usize, f("runs", 1.0) as u64);
            for w in kv.get("workers").map_or("79", |s| s.as_str()).split(',') {
                let w: usize = w.parse().expect("workers");
                for s in seed0..seed0 + runs {
                    let r = burst_report_card(&samples, n, w, handoff, factor, s, &policy, card);
                    let st = &r.stats;
                    println!("simulated stats early_a={} hold={} first={} {cardtxt} seed={s} n={n} workers={w} handoff_s={handoff} wall_s={:.1} tasks_created={} tasks_done={} copies_issued={} leases_expired={} reassigned={} late_accepted={} pairs={} early_a_pairs={} early_a_voids={} early_top_gone={} reissue_voids={} pairs_lost={} void_proofs={} void_copies={} void_miner_s={:.0} subs={} merges_regular={} merges_drain={} merges_cap={} depth={}", early_a as u8, policy.early_a_hold as u8, policy.early_a_first as u8, r.burst_wall_s.unwrap_or(f64::INFINITY), st.tasks_created, st.tasks_done, st.copies_issued, st.leases_expired, st.reassigned, st.late_accepted, st.pairs_issued, st.early_a_pairs, st.early_a_voids, st.early_top_gone, st.reissue_voids, st.pairs_lost, st.void_proofs, st.void_copies, st.void_ms as f64 / 1000.0, st.subs_built, st.merges_regular, st.merges_drain, st.merges_cap, r.max_depth);
                }
            }
        }
        "needed" => {
            let (n, runs, target) = (f("n", 1500.0) as usize, f("runs", 20.0) as u64, f("target", 60.0));
            match workers_needed_card(&samples, n, handoff, factor, target, seed0, runs, &policy, card) {
                Some((w, wall)) => println!("simulated needed early_a={} hold={} first={} {cardtxt} seed0={seed0} n={n} handoff_s={handoff} b_factor={factor} target_s={target} runs={runs} workers_needed={w} worst_wall_s={wall:.1}", early_a as u8, policy.early_a_hold as u8, policy.early_a_first as u8),
                None => println!("simulated needed early_a={} hold={} first={} seed0={seed0} n={n} handoff_s={handoff} b_factor={factor} target_s={target} runs={runs} workers_needed=none", early_a as u8, policy.early_a_hold as u8, policy.early_a_first as u8),
            }
        }
        "steady" => {
            let mut cfg = Config::default();
            if kv.get("policy").map(|s| s.as_str()) == Some("drop") {
                cfg.liveness = LivenessPolicy::DeadOnAnyApplied;
            }
            cfg.cap_recap = f("recap", 1.0) != 0.0;
            cfg.idle_drain = f("drain", 1.0) != 0.0;
            cfg.spec_dup_copies = f("dup", 1.0) as u8;
            cfg.early_a = early_a;
            cfg.early_a_hold = policy.early_a_hold;
            cfg.early_a_first = policy.early_a_first;
            cfg.predicted = policy.predicted;
            cfg.lease_growth_max = policy.lease_growth_max;
            cfg.pair_lease_both = policy.pair_lease_both;
            cfg.lease_kind_floor = policy.lease_kind_floor;
            cfg.cap_interval_ms = (f("cap_interval", 15.0) * 1000.0) as u64;
            cfg.cap_max_wait_ms = (f("cap_max_wait", 45.0) * 1000.0) as u64;
            cfg.cap_gain_permille = f("cap_gain", 250.0) as u64;
            cfg.sub_wait_ms = (f("sub_wait", 10.0) * 1000.0) as u64;
            let p = Params {
                seed: seed0,
                pools: f("pools", 1.0) as usize,
                miners: f("miners", 80.0) as usize,
                slots: card.slots,
                slots_a: card.slots_a,
                slots_b: card.slots_b,
                rate: f("rate", 20.0),
                duration_s: f("duration", 3600.0),
                block_mean_s: f("block", 75.0),
                handoff_s: handoff,
                ptx_latency_s: f("ptx_latency", 0.2),
                root_latency_s: f("root_latency", 2.0),
                b_factor: factor,
                cfg,
                rtt_ms: (f("rtt_min", 0.0) as u64, f("rtt_max", 0.0) as u64),
                payees: kv.get("payees").filter(|v| v.as_str() != "fresh").map(|v| v.parse().expect("payees")),
                fresh_payees: kv.get("payees").is_some_and(|v| v == "fresh"),
                drop_rate: f("drop", 0.0),
                ..Params::default()
            };
            let head = format!("simulated steady early_a={} hold={} first={} pools={} miners_a_pool={} rate={} duration_s={} seed={} policy={} recap={} handoff_s={} b_factor={}", early_a as u8, policy.early_a_hold as u8, policy.early_a_first as u8, p.pools, p.miners, p.rate, p.duration_s, p.seed, kv.get("policy").map_or("tp4", |s| s.as_str()), p.cfg.cap_recap as u8, handoff, factor);
            let r = Sim::new(p, &samples).run();
            println!("{head}");
            println!("simulated   blocks={} bundles_own={} bundles_foreign={} empty={} submitted={} confirmed={} backlog={} per_block_mean={:.0} per_block_max={} max_depth={}", r.blocks, r.bundles_own, r.bundles_foreign, r.empty_blocks, r.submitted, r.confirmed, r.backlog, r.per_block_mean, r.per_block_max, r.max_depth);
            for (c, s) in r.classes.iter().enumerate() {
                println!("simulated   class={c} submitted={} confirmed={} submit_to_confirm_mean_s={:.1} p50_s={:.1} p95_s={:.1}", s.submitted, s.confirmed, s.mean_s, s.p50_s, s.p95_s);
            }
            let st = &r.stats;
            println!("simulated   jobs={} subs={} merges_regular={} merges_cap={} merges_drain={} cap_overhead={:.1}% caps_planned={} triggers(cadence,gain,latency,full,deadline)={:?} max_uncapped_wait_s={:.1}", r.jobs, st.subs_built, st.merges_regular, st.merges_cap, st.merges_drain, 100.0 * r.cap_jobs as f64 / r.jobs.max(1) as f64, st.caps_planned, st.cap_triggers, st.max_uncapped_wait_ms as f64 / 1000.0);
            println!("simulated   tasks_done={} tasks_per_confirmed={:.2} tasks_mined={} lost_to_overlap={} transfers_rebundled={} nodes_killed_proven={} speculative={} reassigned={} unpaid_on_chain={} relays={}", st.tasks_done, st.tasks_done as f64 / r.confirmed.max(1) as f64, st.tasks_mined, st.tasks_lost_to_overlap, st.transfers_rebundled, st.nodes_killed_proven, st.speculative_issued, st.reassigned, st.tasks_done_unpaid_on_chain, st.relays);
            println!("simulated   pairs={} pairs_speculative={} reissue_voids={} pairs_lost={} void_proofs={} void_work_units={} void_copies={} void_miner_s={:.0} leases_expired={} drop={} early_a_pairs={} early_a_voids={} early_top_gone={}", st.pairs_issued, st.pairs_speculative, st.reissue_voids, st.pairs_lost, st.void_proofs, st.void_work, st.void_copies, st.void_ms as f64 / 1000.0, st.leases_expired, f("drop", 0.0), st.early_a_pairs, st.early_a_voids, st.early_top_gone);
            println!("simulated   payees={} max_bundle_transfers={} max_run_outputs={} mean_run_outputs={:.0} max_w5_bytes={} w5_limit={}", kv.get("payees").map_or("one-a-miner", |s| s.as_str()), r.max_bundle_transfers, r.max_run, r.run_outputs as f64 / (r.bundles_own + r.bundles_foreign).max(1) as f64, r.max_w5_bytes, yugen_ref::params::BLOCK_WEIGHT_MAX - yugen_ref::params::LEAF_RESERVE);
            println!("simulated   dead_weight_bytes={} of bundle_bytes={} ({:.2}%)", r.dead_weight_bytes, r.bundle_bytes, 100.0 * r.dead_weight_bytes as f64 / r.bundle_bytes.max(1) as f64);
        }
        "dispatch" => dispatch_mode(&kv),
        "pull" => pull_mode(&kv),
        _ => eprintln!("usage: bundler-sim burst|needed|steady key=value ... (see src/main.rs)"),
    }
}

/// `dispatch`: each order over the same seeds; one line an order, SIMULATED.
fn dispatch_mode(kv: &BTreeMap<String, String>) {
    use bundler_sim::dispatch::{run, Arrivals, DParams};
    let f = |k: &str, d: f64| kv.get(k).map_or(d, |v| v.parse().expect(k));
    let arrivals = match kv.get("rate") {
        Some(_) => Arrivals::Stream { rate: f("rate", 20.0), secs: f("secs", 750.0) },
        None => Arrivals::Burst(f("n", 220.0) as u64),
    };
    let (s0, s1) = kv.get("seeds").map_or((1, 5), |v| {
        let (a, b) = v.split_once("..").expect("seeds=a..b");
        (a.parse().expect("seed"), b.parse().expect("seed"))
    });
    for o in kv.get("orders").map_or("leaf,merge,captree,deadline", |s| s.as_str()).split(',') {
        let order = match o {
            "leaf" => DispatchOrder::LeafFirst,
            "merge" => DispatchOrder::MergeFirst,
            "captree" => DispatchOrder::CapTreeFirst,
            "deadline" => DispatchOrder::DeadlineAware,
            _ => panic!("orders: leaf, merge, captree, deadline"),
        };
        let (mut cut, mut idle, mut p50, mut worst, mut done, mut first, mut blocks) = (vec![], vec![], vec![], 0.0f64, vec![], vec![], vec![]);
        let (mut left, mut expired) = (0u64, 0u64);
        for seed in s0..=s1 {
            let p = DParams {
                seed,
                provers: f("provers", 4.0) as u32,
                arrivals,
                order,
                kill_at_ms: kv.get("kill").map(|v| (v.parse::<f64>().expect("kill") * 1000.0) as u64),
                blocks_max: f("blocks", 40.0) as u32,
                max_bundle: f("max_bundle", 1500.0) as usize,
                ..DParams::default()
            };
            let r = run(p);
            cut.extend(r.cut_to_deliver_ms.iter().map(|x| *x as f64 / 1000.0));
            idle.push(r.idle_share);
            p50.push(r.latency_p50_s);
            worst = worst.max(r.latency_max_s);
            done.push(r.done_s.unwrap_or(f64::INFINITY));
            first.push(r.per_block.iter().position(|x| *x > 0).map_or(-1.0, |i| (i + 1) as f64));
            left += r.submitted - r.mined;
            expired += r.leases_expired;
            if seed == s0 {
                blocks = r.per_block.clone();
            }
        }
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
        let max = |v: &[f64]| v.iter().cloned().fold(0.0, f64::max);
        println!(
            "simulated dispatch order={o} {} provers={} kill={} seeds={s0}..{s1} cut_to_deliver_mean_s={:.1} cut_to_deliver_max_s={:.1} idle_pct={:.1} latency_p50_mean_s={:.1} latency_max_s={:.1} done_mean_s={:.1} done_max_s={:.1} first_block_mean={:.1} left={left} leases_expired={expired} per_block_seed{s0}={blocks:?}",
            kv.get("rate").map_or(format!("n={}", f("n", 220.0)), |r| format!("rate={r} secs={}", f("secs", 750.0))),
            f("provers", 4.0),
            kv.get("kill").map_or("-", |s| s.as_str()),
            mean(&cut),
            max(&cut),
            100.0 * mean(&idle),
            mean(&p50),
            worst,
            mean(&done),
            max(&done),
            mean(&first),
        );
    }
}

/// `pull`: pull provers whose cards queue what they are leased; one line, SIMULATED.
fn pull_mode(kv: &BTreeMap<String, String>) {
    use bundler_sim::pull::{run, PParams};
    let f = |k: &str, d: f64| kv.get(k).map_or(d, |v| v.parse().expect(k));
    let (s0, s1) = kv.get("seeds").map_or((1, 5), |v| {
        let (a, b) = v.split_once("..").expect("seeds=a..b");
        (a.parse().expect("seed"), b.parse().expect("seed"))
    });
    let declared = kv.get("declare").filter(|v| v.as_str() != "-").map(|v| {
        let x: Vec<u8> = v.split(',').map(|y| y.parse().expect("declare=s,a,b")).collect();
        (x[0], x[1], x[2])
    });
    let mut base = PParams::default();
    let scale = f("bscale", 1.0);
    for t in [&mut base.times.b_internal0, &mut base.times.b_top0, &mut base.times.b_internal, &mut base.times.b_top] {
        t.0 *= scale;
        t.3 *= scale;
    }
    let (mut cut, mut exp, mut live, mut sil, mut copies, mut drops, mut wasted, mut held, mut left, mut roots) = (vec![], 0, 0, 0, 0, 0, 0, 0, 0, Vec::<String>::new());
    for seed in s0..=s1 {
        let mut p = PParams { seed, cards: f("cards", 4.0) as u32, n: f("n", 219.0) as u64, arrive_ms: (f("arrive", 20.0) * 1000.0) as u64, arrive_at_ms: (f("arrive_at", 25.0) * 1000.0) as u64, declared, kill_after_cut_ms: match kv.get("kill").map(|v| v.as_str()) { Some("-") => None, v => Some((v.unwrap_or("100").parse::<f64>().expect("kill") * 1000.0) as u64) }, k_b: f("k_b", 2.0) as usize, k_a: f("k_a", 1.0) as usize, b_gain: f("b_gain", 1.0), blocks_max: f("blocks", 60.0) as u32, ..base.clone() };
        p.cfg.miner_silence_ms = (f("silence", 60.0) * 1000.0) as u64;
        p.copy_ids = kv.get("ids").map_or(true, |v| v == "copy");
        if let Some(c) = kv.get("cap") {
            p.cfg.undeclared_slots = parse_cap(c);
        }
        let r = run(p);
        cut.extend(r.cut_to_deliver_ms.iter().map(|x| *x as f64 / 1000.0));
        roots.push(r.delivered.iter().zip(&r.cut_to_deliver_ms).map(|(n, t)| format!("{n}@{}", t / 1000)).collect::<Vec<_>>().join("+"));
        exp += r.leases_expired;
        live += r.expired_live;
        sil += r.released_silent;
        copies += r.copies_issued;
        drops += r.dropped;
        wasted += r.wasted_proofs;
        held = held.max(r.max_held);
        left += r.submitted - r.mined;
    }
    let runs = (s1 - s0 + 1) as f64;
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
    let max = |v: &[f64]| v.iter().cloned().fold(0.0, f64::max);
    println!(
        "simulated pull n={} cards={} kill={} declare={} cap={} ids={} bscale={scale} seeds={s0}..{s1} roots(transfers@cut_to_deliver_s)={} cut_to_deliver_mean_s={:.0} cut_to_deliver_max_s={:.0} expired_a_run={:.1} expired_live_a_run={:.1} released_silent_a_run={:.1} copies_a_run={:.0} dropped_a_run={:.1} wasted_proofs_a_run={:.1} max_leases_one_card={held} left={left}",
        f("n", 219.0),
        f("cards", 4.0),
        kv.get("kill").map_or("100", |s| s.as_str()),
        kv.get("declare").map_or("-", |s| s.as_str()),
        kv.get("cap").map_or("3,1,2", |s| s.as_str()),
        kv.get("ids").map_or("copy", |s| s.as_str()),
        roots.join(","),
        mean(&cut),
        max(&cut),
        exp as f64 / runs,
        live as f64 / runs,
        sil as f64 / runs,
        copies as f64 / runs,
        drops as f64 / runs,
        wasted as f64 / runs,
    );
}

fn parse_cap(v: &str) -> (u8, u8, u8) {
    let x: Vec<u8> = v.split(',').map(|y| y.parse().expect("cap=s,a,b")).collect();
    (x[0], x[1], x[2])
}
