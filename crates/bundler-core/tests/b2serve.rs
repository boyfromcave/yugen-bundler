//! The persistent System B verifier (`b2verify serve` workers, decision record 2026-12-08 V-2)
//! against stand-in serve loops in sh: one load for many checks, root checks on the same workers,
//! a reject keeps the worker, a death, a timeout or an out-of-protocol answer rejects and the
//! worker is replaced, start failures, workers at once. Serialized (one test at a time): the
//! timings are short.

use bundler_core::b2proc::*;
use bundler_core::TaskKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ONE: Mutex<()> = Mutex::new(());

fn one() -> std::sync::MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

fn script(name: &str, body: &str) -> (B2Process, PathBuf) {
    let dir = std::env::temp_dir().join(format!("b2serve-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("b2verify");
    std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = B2Config { bin, plan: dir.clone(), rate: 2, work: dir.join("work"), timeout: Duration::from_millis(800), max_running: 1, own_group: true, serve: true, start_timeout: Duration::from_secs(5) };
    (B2Process::new(cfg).unwrap(), dir)
}

fn wire(d: &[u8; 32]) -> Vec<u8> {
    let mut inout = d.to_vec();
    inout.extend_from_slice(&[7u8; 32]);
    join(&inout, b"proof-bytes")
}

const D: [u8; 32] = [0x11; 32];

/// A serve stand-in: logs each start, prints READY, then answers each job line by `answer`
/// (shell, `$op $kind $inout $proof` set; `$dir` the test directory).
fn serve_script(name: &str, answer: &str, max_running: usize) -> (B2Process, PathBuf) {
    let body = format!(
        "dir=$(dirname \"$0\"); echo start >> \"$dir/starts\"; echo READY; while read op kind inout proof digest; do {answer}; done"
    );
    let (p, dir) = script(name, &body);
    let cfg = B2Config { serve: true, max_running, timeout: Duration::from_millis(800), start_timeout: Duration::from_secs(5), ..p.cfg.clone() };
    (B2Process::new(cfg).unwrap(), dir)
}

fn starts(dir: &PathBuf) -> usize {
    std::fs::read_to_string(dir.join("starts")).map_or(0, |s| s.lines().count())
}

#[test]
fn serve_loads_once_and_answers_many() {
    let _one = one();
    let (p, dir) = serve_script("srv-ok", "echo \"$op $kind $inout $proof $digest\" >> \"$dir/jobs\"; echo \"ACCEPT $op x $proof\"", 1);
    for _ in 0..5 {
        assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()));
    }
    assert_eq!(p.verify_root(0, 1, &D, &wire(&D)), Ok(()), "root checks go to the same worker");
    assert_eq!(starts(&dir), 1, "one process for every check");
    assert_eq!(p.workers_started(), 1);
    let jobs = std::fs::read_to_string(dir.join("jobs")).unwrap();
    let l: Vec<&str> = jobs.lines().collect();
    assert_eq!(l.len(), 6);
    assert!(l[0].starts_with("node t ") && l[0].ends_with(&"11".repeat(32)), "{}", l[0]);
    assert!(l[5].starts_with("root t "), "{}", l[5]);
    assert_eq!(std::fs::read_dir(dir.join("work")).unwrap().count(), 0, "input files removed");
}

#[test]
fn serve_reject_keeps_the_worker() {
    let _one = one();
    let (p, dir) = serve_script("srv-rej", "echo \"REJECT $op x $proof: bad\"", 1);
    for _ in 0..3 {
        assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Exit(Some(1), _))));
    }
    assert_eq!(starts(&dir), 1);
}

#[test]
fn serve_never_passes_a_failure_and_restarts_the_worker() {
    let _one = one();
    // A worker that dies on its second job.
    let (p, dir) = serve_script("srv-die", "n=$((n+1)); if [ $n -eq 2 ]; then exit 3; fi; echo \"ACCEPT $op x $proof\"", 1);
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()));
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()), "a new worker serves the next check");
    assert_eq!(starts(&dir), 2);
    // Too slow: a timeout, the worker killed, a new one next time.
    let (p, dir) = serve_script("srv-slow", "if [ -e \"$dir/slow\" ]; then rm \"$dir/slow\"; sleep 5; fi; echo \"ACCEPT $op x $proof\"", 1);
    std::fs::write(dir.join("slow"), "").unwrap();
    let t = Instant::now();
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Timeout));
    assert!(t.elapsed() < Duration::from_secs(3));
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()));
    assert_eq!(starts(&dir), 2);
    // An ACCEPT for another proof file, or any other line, is not a pass.
    let (p, _) = serve_script("srv-other", "echo \"ACCEPT $op x /elsewhere.proof\"", 1);
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    let (p, _) = serve_script("srv-noise", "echo \"ACCEPT $op x $proof\"; echo \"ACCEPT $op x $proof\"", 1);
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()));
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))), "a stray line drops the worker");
    let (p, _) = serve_script("srv-garbage", "echo \"OK\"", 1);
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    // Another mode byte: the plan is mode 0.
    let (p, _) = serve_script("srv-mode", "echo \"ACCEPT $op x $proof\"", 1);
    assert!(matches!(p.verify_node(TaskKind::BTop, 1, 1, &D, &wire(&D)), Err(B2Reject::Exit(Some(2), _))));
}

#[test]
fn serve_start_failures_reject() {
    let _one = one();
    // An old b2verify without `serve`: usage error, exit 2, no READY.
    let (p, _) = script("srv-old", "echo usage >&2; exit 2");
    let p = B2Process::new(B2Config { serve: true, ..p.cfg.clone() }).unwrap();
    assert!(matches!(p.warm(1), Err(B2Reject::Worker(_))));
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    // No READY in time.
    let (p, _) = script("srv-mute", "sleep 5");
    let p = B2Process::new(B2Config { serve: true, start_timeout: Duration::from_millis(300), ..p.cfg.clone() }).unwrap();
    let t = Instant::now();
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    assert!(t.elapsed() < Duration::from_secs(3));
}

#[test]
fn serve_workers_run_at_once_up_to_max_running() {
    let _one = one();
    let answer = "mkdir -p \"$dir/run\"; f=\"$dir/run/$$\"; touch \"$f\"; ls \"$dir/run\" | wc -l >> \"$dir/seen\"; sleep 0.3; rm \"$f\"; echo \"ACCEPT $op x $proof\"";
    let (p, dir) = serve_script("srv-slots", answer, 2);
    let p = std::sync::Arc::new(p);
    p.warm(2).unwrap();
    assert_eq!(starts(&dir), 2, "warm starts both workers");
    let t = Instant::now();
    let hs: Vec<_> = (0..4).map(|_| { let p = p.clone(); std::thread::spawn(move || p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D))) }).collect();
    for h in hs {
        assert_eq!(h.join().unwrap(), Ok(()));
    }
    let seen: Vec<usize> = std::fs::read_to_string(dir.join("seen")).unwrap().lines().map(|l| l.trim().parse().unwrap()).collect();
    assert!(seen.len() == 4 && seen.iter().all(|&n| n <= 2), "{seen:?}");
    assert!(t.elapsed() < Duration::from_millis(1100), "{:?}", t.elapsed());
    assert_eq!(starts(&dir), 2, "no restarts");
}

#[test]
fn warm_never_starts_more_than_max_running() {
    let _one = one();
    // A check holds one worker (slow answer) while warm(2) runs: two alive in all, never three.
    let answer = "if [ -e \"$dir/slow\" ]; then rm \"$dir/slow\"; sleep 0.5; fi; echo \"ACCEPT $op x $proof\"";
    let (p, dir) = serve_script("srv-warm", answer, 2);
    let p = std::sync::Arc::new(p);
    std::fs::write(dir.join("slow"), "").unwrap();
    let busy = { let p = p.clone(); std::thread::spawn(move || p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D))) };
    std::thread::sleep(Duration::from_millis(150));
    p.warm(2).unwrap();
    assert_eq!(busy.join().unwrap(), Ok(()));
    p.warm(2).unwrap();
    for _ in 0..4 {
        assert_eq!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Ok(()));
    }
    assert_eq!(starts(&dir), 2);
}

#[test]
fn serve_a_stray_job_reject_drops_the_worker() {
    let _one = one();
    let (p, dir) = serve_script("srv-jobrej", "echo \"REJECT job: bad\"", 1);
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 1, &D, &wire(&D)), Err(B2Reject::Worker(_))));
    assert_eq!(starts(&dir), 2);
}
