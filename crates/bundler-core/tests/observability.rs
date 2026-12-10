//! Observability of prover liveness and transfer progress: the `liveness` and `timing` lines, the
//! per-block counters, the start-up line and `Bundler::stage` (contract §2.2 `stage`). Mock proofs.

use bundler_core::api::CoreApi;
use bundler_core::testkit::{self, Rig};
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Hash32};
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

/// Card-sized tasks under a 60 s silence deadline (as `autoscale.rs`'s liveness tests).
fn slow_rig(miners: u32) -> Rig {
    let mut cfg = Config::one_shot();
    cfg.predicted = TaskTimes { a_ms: 60_000, b_internal_ms: 60_000, b_top_ms: 60_000 };
    let mut b = Bundler::new(cfg, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let mut r = Rig::new(b, miners);
    r.a_ms = 40_000;
    r.b_ms = 40_000;
    r
}

fn held_by(r: &Rig, m: MinerId) -> usize {
    r.b.tasks.values().map(|t| t.leases.iter().filter(|l| l.miner == m && !l.expired && !l.released).count()).sum()
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split(' ').find_map(|w| w.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
}

#[test]
fn a_silence_release_logs_the_prover_its_silence_and_the_leases_released() {
    let mut r = slow_rig(20);
    let gone = MinerId(0);
    let mut log = r.b.drain_log();
    let id = timing::payout_id(&testkit::script(0));
    assert!(log.iter().any(|l| l == &format!("liveness new miner=0 payout_id={id} push=true")), "{log:?}");
    r.vanished = vec![gone];
    r.submit(0, 16, 0);
    let t0 = r.now;
    r.run_until(t0 + r.b.cfg.miner_silence_ms - 1_000);
    let held = held_by(&r, gone) as u64;
    assert!(held > 0);
    log = r.b.drain_log();
    r.run_until(t0 + r.b.cfg.miner_silence_ms + 2);
    log.extend(r.b.drain_log());
    let lines: Vec<&String> = log.iter().filter(|l| l.starts_with("liveness gone ")).collect();
    assert_eq!(lines.len(), 1, "{log:?}");
    let l = lines[0];
    assert_eq!(field(l, "miner"), Some("0"));
    assert_eq!(field(l, "payout_id"), Some(id.as_str()));
    assert!(field(l, "silent_ms").unwrap().parse::<u64>().unwrap() > r.b.cfg.miner_silence_ms);
    assert_eq!(field(l, "leases_released"), Some(held.to_string().as_str()));
    let kinds: u64 = field(l, "kinds").unwrap().split(',').map(|k| k.rsplit_once(':').unwrap().1.parse::<u64>().unwrap()).sum();
    assert_eq!(kinds, held, "{l}");
    assert!(r.b.stats.requeue_wakes >= held, "every released task re-queued: {:?}", r.b.stats);
    // The block line carries the block's counts.
    r.connect(0, &[]);
    let log = r.b.drain_log();
    let block = log.iter().find(|l| l.contains(" leases_released_silent=")).unwrap_or_else(|| panic!("{log:?}"));
    assert_eq!(field(block, "leases_released_silent"), Some(held.to_string().as_str()));
    assert_eq!(field(block, "miners_gone"), Some("1"));
    assert!(field(block, "requeue_wakes").unwrap().parse::<u64>().unwrap() >= held);
    assert_eq!(field(block, "leases_expired"), Some("0"));
    // Heard from again: one line.
    r.b.miner_seen(r.now, gone, None);
    let log = r.b.drain_log();
    let back = log.iter().find(|l| l.starts_with("liveness back miner=0 ")).unwrap_or_else(|| panic!("{log:?}"));
    assert!(field(back, "silent_ms").unwrap().parse::<u64>().unwrap() > r.b.cfg.miner_silence_ms, "{back}");
}

#[test]
fn expired_leases_and_proofs_name_their_prover() {
    let mut r = slow_rig(4);
    let idle = MinerId(0);
    r.silent = vec![idle];
    r.submit(0, 16, 0);
    let t0 = r.now;
    r.run_until(t0 + 1_000);
    let held = held_by(&r, idle) as u64;
    assert!(held > 0);
    let end = r.b.tasks.values().flat_map(|t| t.leases.iter()).filter(|l| l.miner == idle && !l.expired).map(|l| l.deadline_ms).max().unwrap();
    r.run_until(end + 1);
    let log = r.b.drain_log();
    let exp: Vec<&String> = log.iter().filter(|l| l.starts_with("timing lease_expired ")).collect();
    assert!(exp.iter().filter(|l| field(l, "miner") == Some("0")).count() as u64 >= held, "{log:?}");
    for l in &exp {
        assert!(field(l, "kind").is_some_and(|k| k.contains("/d")), "{l}");
        let (h, lease) = (field(l, "held_ms").unwrap().parse::<u64>().unwrap(), field(l, "lease_ms").unwrap().parse::<u64>().unwrap());
        assert!(h >= lease, "{l}");
    }
    let proofs: Vec<&String> = log.iter().filter(|l| l.starts_with("timing proof ")).collect();
    assert!(!proofs.is_empty());
    for l in proofs {
        let m: u32 = field(l, "miner").unwrap().parse().unwrap();
        assert!((1..4).contains(&m), "a proof from a prover that proves: {l}");
        assert!(field(l, "prove_ms").unwrap().parse::<u64>().is_ok(), "{l}");
    }
    r.connect(0, &[]);
    let log = r.b.drain_log();
    let block = log.iter().find(|l| l.contains(" leases_expired=")).unwrap();
    assert!(field(block, "leases_expired").unwrap().parse::<u64>().unwrap() >= held);
    assert_eq!(field(block, "miners_gone"), Some("0"));
}

#[test]
fn the_startup_line_names_the_effective_settings() {
    let cfg = Config { dispatch_order: DispatchOrder::DeadlineAware, miner_silence_ms: 20_000, predicted: TaskTimes { a_ms: 1, b_internal_ms: 2, b_top_ms: 3 }, ..Config::default() };
    let l = cfg.startup_line();
    for (k, v) in [("predict_a_ms", "1"), ("predict_b_internal_ms", "2"), ("predict_b_top_ms", "3"), ("dispatch_order", "deadline"), ("miner_silence_ms", "20000"), ("miner_gone_ms", "30000")] {
        assert_eq!(field(&l, k), Some(v), "{l}");
    }
}

#[test]
fn a_transfers_stage_runs_admitted_proving_cut_delivered() {
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let mut r = Rig::new(b, 8);
    assert_eq!(r.b.stage(&[9; 32]), None, "not held");
    let ts = r.submit(0, 6, 0);
    let nf = ts[5].nf[0];
    assert_eq!(r.b.stage(&nf), Some(TransferStage::Admitted));
    let t0 = r.now;
    // A sub-bundle is cut after `sub_wait_ms`; its proofs take longer than the step after it.
    r.run_until(t0 + r.b.cfg.sub_wait_ms + 1);
    assert_eq!(r.b.stage(&nf), Some(TransferStage::Proving), "in a sub-bundle, no cap yet");
    r.run_until(t0 + 600_000);
    let c = r.b.candidate().expect("a candidate");
    assert_eq!(c.transfers, 6);
    let cut = match r.b.stage(&nf) {
        Some(TransferStage::Cut { cut_at_ms }) => cut_at_ms,
        s => panic!("{s:?}"),
    };
    assert!(cut > t0 && cut <= r.now);
    assert!(r.b.bundle_delivered(r.now, &c.root));
    assert_eq!(r.b.stage(&nf), Some(TransferStage::Delivered { cut_at_ms: Some(cut) }));
}

#[test]
fn the_api_reports_the_stage_on_the_wire() {
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let t = testkit::transfer(1, 0, TIP, false);
    let api = CoreApi::new(b);
    assert_eq!(api.transfer_stage(&Hash32(t.nf[0])), None);
    api.with(|b, now| assert!(b.submit_transfer(now, testkit::submission(b, &t, 64), Source(0)).accepted()));
    assert_eq!(api.transfer_stage(&Hash32(t.nf[0])), Some(wire::TransferStage { stage: wire::Stage::Admitted, cut_at_ms: None }));
    let j = serde_json::to_value(wire::TransferStage { stage: wire::Stage::Cut, cut_at_ms: Some(5) }).unwrap();
    assert_eq!(j, serde_json::json!({"stage": "cut", "cut_at_ms": 5}));
    let j = serde_json::to_value(wire::TransferStage { stage: wire::Stage::Proving, cut_at_ms: None }).unwrap();
    assert_eq!(j, serde_json::json!({"stage": "proving"}));
}
