//! The System B process verifier against stand-in binaries (shell scripts): accept, reject, crash,
//! timeout, wrong output, statement mismatch, malformed wire, the one-at-a-time slot. The real
//! b2verify runs are in `crates/bundler-verify/tests/system_b.rs` (heavy, ignored by default).

use bundler_core::b2proc::*;
use bundler_core::TaskKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn script(name: &str, body: &str) -> (B2Process, PathBuf) {
    let dir = std::env::temp_dir().join(format!("b2proc-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("b2verify");
    std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = B2Config { bin, plan: dir.clone(), rate: 2, work: dir.join("work"), timeout: Duration::from_secs(10), max_running: 1, own_group: true, serve: false, start_timeout: Duration::from_secs(5) };
    (B2Process::new(cfg).unwrap(), dir)
}

fn wire(d: &[u8; 32]) -> Vec<u8> {
    let mut inout = d.to_vec();
    inout.extend_from_slice(&[7u8; 32]);
    join(&inout, b"proof-bytes")
}

const D: [u8; 32] = [0x11; 32];

#[test]
fn accept_and_arguments() {
    // Echo the arguments into a log; accept.
    let (p, dir) = script("ok", "echo \"$@\" >> \"$(dirname \"$0\")/args\"; echo \"ACCEPT node x\"; exit 0");
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Ok(()));
    assert_eq!(p.verify_node(TaskKind::BInternal(1), 0, 2, &D, &wire(&D)), Ok(()));
    assert_eq!(p.verify_root(0, 1, &D, &wire(&D)), Ok(()));
    let args = std::fs::read_to_string(dir.join("args")).unwrap();
    let l: Vec<&str> = args.lines().collect();
    let hex = "11".repeat(32);
    assert!(l[0].starts_with("node ") && l[0].contains(" 2 0 t0 ") && l[0].ends_with(&hex), "{}", l[0]);
    // An Internal proof is held to its statement too (E with the prover's cell).
    assert!(l[1].contains(" 2 0 i ") && l[1].ends_with(&hex), "{}", l[1]);
    assert!(l[2].starts_with("root ") && l[2].contains(" t ") && l[2].ends_with(&hex), "{}", l[2]);
    // The input files are removed after each call.
    assert_eq!(std::fs::read_dir(dir.join("work")).unwrap().count(), 0);
}

#[test]
fn every_failure_rejects() {
    let (p, _) = script("rej", "echo \"REJECT node x: bad\"; exit 1");
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Exit(Some(1), _))));
    let (p, _) = script("crash", "kill -SEGV $$");
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Exit(None, _))));
    let (p, _) = script("usage", "echo \"ACCEPT but exit 2\"; exit 2");
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Exit(Some(2), _))));
    let (p, _) = script("noise", "echo \"ACCEPT a\"; echo \"ACCEPT b\"; exit 0");
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Exit(Some(0), _))));
    let (p, _) = script("silent", "exit 0");
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Exit(Some(0), _))));
    // The helper's timeout is generous (a loaded host runs a shell slowly); this case sets its own.
    let (p, _) = script("slow", "sleep 5; echo \"ACCEPT late\"");
    let p = B2Process::new(B2Config { timeout: Duration::from_millis(800), ..p.cfg.clone() }).unwrap();
    let t = Instant::now();
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Timeout));
    assert!(t.elapsed() < Duration::from_secs(3));
    let mut b = p.cfg.clone();
    b.bin = "/nonexistent/b2verify".into();
    let p = B2Process::new(b).unwrap();
    assert!(matches!(p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D)), Err(B2Reject::Spawn(_))));
}

#[test]
fn checks_before_spawning() {
    // A binary that would accept anything: these never reach it.
    let (p, _) = script("pre", "echo \"ACCEPT x\"");
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &[0x22; 32], &wire(&D)), Err(B2Reject::Statement));
    assert_eq!(p.verify_node(TaskKind::BInternal(0), 0, 0, &[0x22; 32], &wire(&D)), Err(B2Reject::Statement));
    assert_eq!(p.verify_node(TaskKind::BInternal(1), 0, 3, &[0x22; 32], &wire(&D)), Err(B2Reject::Statement));
    assert_eq!(p.verify_root(0, 0, &[0x22; 32], &wire(&D)), Err(B2Reject::Statement));
    assert_eq!(p.verify_node(TaskKind::A, 0, 0, &D, &wire(&D)), Err(B2Reject::NotB));
    let w = wire(&D);
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &D, &w[..w.len() - 11]), Err(B2Reject::Malformed));
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &D, b"proof-bytes"), Err(B2Reject::Malformed));
    let mut bad = w.clone();
    bad[0] = 33; // words not a multiple of 8
    assert_eq!(p.verify_node(TaskKind::BTop, 0, 0, &D, &bad), Err(B2Reject::Malformed));
}

#[test]
fn one_at_a_time() {
    let (p, dir) = script("slot", "d=$(dirname \"$0\"); if [ -e \"$d/busy\" ]; then echo overlap >> \"$d/overlap\"; fi; touch \"$d/busy\"; sleep 0.2; rm \"$d/busy\"; echo \"ACCEPT x\"");
    let p = std::sync::Arc::new(p);
    let hs: Vec<_> = (0..3).map(|_| { let p = p.clone(); std::thread::spawn(move || p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D))) }).collect();
    for h in hs {
        assert_eq!(h.join().unwrap(), Ok(()));
    }
    assert!(!dir.join("overlap").exists());
}

/// M2 devnet: a prover's B proofs may carry "YB2" 0x01 before `LE32(n bytes)`; the node wants `LE32(words)`.
#[test]
fn magic_framed_and_node_wire() {
    let inout = vec![7u8; 40];
    let proof = vec![9u8; 100];
    let plain = bundler_core::b2proc::join(&inout, &proof);
    let mut framed = bundler_core::b2proc::WIRE_MAGIC.to_vec();
    framed.extend_from_slice(&plain);
    let (i, p) = bundler_core::b2proc::split(&framed).expect("magic accepted");
    assert_eq!((i, p), (&inout[..], &proof[..]));
    let node = bundler_core::b2proc::node_wire(&framed).unwrap();
    assert_eq!(&node[..4], &5u32.to_le_bytes());
    assert_eq!(&node[4..44], &inout[..]);
    assert_eq!(&node[44..], &proof[..]);
}

/// B5: a magic-framed B proof is sent and hashed in the node's form, never as the job wire.
#[test]
fn submit_form_is_the_node_wire() {
    let plain = bundler_core::b2proc::join(&[7u8; 40], &[9u8; 100]);
    let mut framed = bundler_core::b2proc::WIRE_MAGIC.to_vec();
    framed.extend_from_slice(&plain);
    let node = bundler_core::b2proc::node_wire(&framed).unwrap();
    assert_eq!(bundler_core::b2proc::submit_form(&framed), node);
    assert_eq!(bundler_core::b2proc::submit_form(&plain), node);
    assert_ne!(bundler_core::statement::proof_hash(2, &framed), bundler_core::statement::proof_hash(2, &node));
    assert_eq!(bundler_core::b2proc::submit_form(b"opaque"), b"opaque".to_vec());
}

#[test]
fn several_at_once_up_to_max_running() {
    // Each call records how many ran beside it; four threads, two slots.
    let body = "d=$(dirname \"$0\"); mkdir -p \"$d/run\"; f=\"$d/run/$$\"; touch \"$f\"; ls \"$d/run\" | wc -l >> \"$d/seen\"; sleep 0.3; rm \"$f\"; echo \"ACCEPT x\"";
    let (p, dir) = script("slots2", body);
    let p = std::sync::Arc::new(B2Process::new(B2Config { max_running: 2, timeout: Duration::from_secs(5), ..p.cfg.clone() }).unwrap());
    let hs: Vec<_> = (0..4).map(|_| { let p = p.clone(); std::thread::spawn(move || p.verify_node(TaskKind::BTop, 0, 0, &D, &wire(&D))) }).collect();
    for h in hs {
        assert_eq!(h.join().unwrap(), Ok(()));
    }
    let seen: Vec<usize> = std::fs::read_to_string(dir.join("seen")).unwrap().lines().map(|l| l.trim().parse().unwrap()).collect();
    assert_eq!(seen.len(), 4);
    assert!(seen.iter().all(|&n| n <= 2), "never more than two at once: {seen:?}");
    // Two did run at once (a wall-clock bound would fail on a loaded host).
    assert!(seen.contains(&2), "two at once: {seen:?}");
}

#[test]
fn workers_follow_cores_and_memory() {
    const G: u64 = 1 << 30;
    assert_eq!(auto_workers(16, None), 1, "memory unknown: one");
    assert_eq!(auto_workers(16, Some(4 * G)), 1, "always at least one");
    assert_eq!(auto_workers(16, Some(ROOT_CALL_BYTES + 3 * NODE_CALL_BYTES)), 3, "memory bounds it");
    assert_eq!(auto_workers(4, Some(1024 * G)), 4, "cores bound it");
    assert_eq!(auto_workers(256, Some(4096 * G)), MAX_WORKERS);
    assert_eq!(auto_workers(0, Some(1024 * G)), 1);
    assert_eq!(auto_serve_workers(16, None), 1, "serve, memory unknown: one");
    assert_eq!(auto_serve_workers(16, Some(5 * G)), 1, "serve: always at least one");
    assert_eq!(auto_serve_workers(16, Some(3 * SERVE_WORKER_BYTES + G)), 3, "serve: 10 GB a worker, no root reserve");
    assert_eq!(auto_serve_workers(2, Some(1024 * G)), 2);
    let (cores, _) = host_capacity();
    assert!(cores >= 1);
}

