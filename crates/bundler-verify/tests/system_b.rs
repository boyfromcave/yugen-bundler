//! System B through `b2verify` (decision C-31) on the real 0.5.1 chain of `yugen-proof-b2`
//! (`target/v51b`, `bench/b2verify-20261124.sh`'s inputs). Heavy (5.25 GB a node call, 9.57 GB a
//! root call): ignored by default; run one at a time with
//! `YB2_DIR=<.../target/v51b> YB2_BIN=<.../target/release/b2verify> cargo test --release --test system_b -- --ignored --nocapture`.

use bundler_core::b2proc::{join, B2Config, B2Process, B2Reject};
use bundler_core::{MockVerifier, PendingProof, ProofVerifier, SplitPool, TaskKind, VerdictSource, B32, MinerId, TaskId};
use bundler_verify::RealVerifier;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn dir() -> PathBuf {
    PathBuf::from(std::env::var("YB2_DIR").expect("YB2_DIR"))
}

fn load(inout: &str, proof: &str) -> Vec<u8> {
    let d = dir();
    join(&std::fs::read(d.join(format!("{inout}.inout"))).unwrap(), &std::fs::read(d.join(format!("{proof}.proof"))).unwrap())
}

fn digest(w: &[u8]) -> B32 {
    w[4..36].try_into().unwrap()
}

fn proc_() -> B2Process {
    let work = std::env::temp_dir().join(format!("yb2-work-{}", std::process::id()));
    B2Process::new(B2Config { bin: std::env::var("YB2_BIN").expect("YB2_BIN").into(), plan: dir(), rate: 2, work, timeout: Duration::from_secs(600), max_running: 1, own_group: false, serve: std::env::var("YB2_SERVE").is_ok_and(|v| v == "1"), start_timeout: Duration::from_secs(600) }).unwrap()
}

#[test]
#[ignore = "heavy: real b2verify, 5-10 GB a call"]
fn real_chain_accepts_and_rejects() {
    let p = proc_();
    let t0 = Instant::now();
    let mut n = (0, 0);
    let mut check = |label: &str, r: Result<(), B2Reject>, want: bool| {
        println!("{label}: {r:?} ({:.0} s)", t0.elapsed().as_secs_f64());
        assert_eq!(r.is_ok(), want, "{label}");
        if want { n.0 += 1 } else { n.1 += 1 }
    };
    // (task kind, depth, file stem): the four kinds of the chain.
    let kinds = [(TaskKind::BInternal(0), 0u8, "v-i0L", "bad-i0L"), (TaskKind::BTop, 0, "v-t0", "bad-t0"), (TaskKind::BInternal(0), 1, "v-iL", "bad-iL"), (TaskKind::BTop, 1, "v-t", "bad-t")];
    for (k, depth, good, bad) in kinds {
        let s = good.trim_start_matches("v-");
        let w = load(good, good);
        let d = digest(&w);
        check(&format!("accept {s}"), p.verify_node(k, 0, depth, &d, &w), true);
        check(&format!("tampered proof {s}"), p.verify_node(k, 0, depth, &d, &load(good, bad)), false);
        let wb = load(bad, good);
        check(&format!("tampered words {s}"), p.verify_node(k, 0, depth, &digest(&wb), &wb), false);
        // The same proof as the other depth's kind (t0 vs t, i0 vs i).
        check(&format!("other depth {s}"), p.verify_node(k, 0, 1 - depth, &d, &w), false);
        // Internal vs top.
        let other = if matches!(k, TaskKind::BTop) { TaskKind::BInternal(1) } else { TaskKind::BTop };
        check(&format!("other kind {s}"), p.verify_node(other, 0, depth, &d, &w), false);
        // A wrong statement (top: refused on the words before spawning).
        check(&format!("wrong statement {s}"), p.verify_node(TaskKind::BTop, 0, depth, &[0; 32], &w), false);
        // Mode 1 against the mode-0 plan.
        if good == "v-t" {
            check("mode 1", p.verify_node(k, 1, depth, &d, &w), false);
        }
    }
    let w = load("v-t", "v-t");
    let d = digest(&w);
    check("root accept", p.verify_root(0, 1, &d, &w), true);
    check("root tampered proof", p.verify_root(0, 1, &d, &load("v-t", "bad-t")), false);
    let wb = load("bad-t", "v-t");
    check("root tampered words", p.verify_root(0, 1, &digest(&wb), &wb), false);
    check("root as t0", p.verify_root(0, 0, &d, &w), false);
    check("internal as root", { let wi = load("v-iL", "v-iL"); p.verify_root(0, 1, &digest(&wi), &wi) }, false);
    println!("accepted {}, rejected {}", n.0, n.1);

    // Through RealVerifier and the split pool (B on its own one-worker queue of 2).
    let v = Arc::new(RealVerifier { wallet: MockVerifier, a: None, b: Some(p) });
    assert!(!v.verify_task(TaskKind::BTop, &d, &w), "B without depth is refused");
    let pool = SplitPool::new(v, 1, 4, 1, 2);
    let job = |i: u64, proof: Vec<u8>| PendingProof { tid: TaskId(i), mid: MinerId(0), kind: TaskKind::BTop, statement: d, auth_mode: 0, depth: 1, proof };
    pool.try_submit(job(1, w.clone())).unwrap();
    pool.try_submit(job(2, load("v-t", "bad-t"))).unwrap();
    let mut got = vec![];
    while got.len() < 2 {
        got.extend(pool.b.wait(Duration::from_secs(600)).map(|v| (v.job.tid.0, v.ok)));
    }
    got.sort();
    assert_eq!(got, vec![(1, true), (2, false)]);
}
