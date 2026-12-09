//! The intake and planner split (docs/arrival-path.md §3): records to the planner, proofs to the
//! blob store once, the lease path from records, the prover download from the store, backpressure.

use bundler_core::api::CoreApi;
use bundler_core::blob::{BlobStore, MemBlobStore};
use bundler_core::intake::{Intake, IntakeBusy, PLANNER};
use bundler_core::log::{EventLog, LogEvent, MemLog};
use bundler_core::statement;
use bundler_core::testkit;
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Bytes, Hash32};
use std::sync::Arc;
use std::time::Duration;
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn rig(n: u64, max_lag: u64, store_cap: u64) -> (Arc<CoreApi<MockVerifier>>, Arc<Intake>, Vec<Submission>) {
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let subs: Vec<_> = (0..n).map(|s| testkit::submission(&b, &testkit::transfer(s, 1, TIP, false), 5000 + s as usize)).collect();
    let mut i = Intake::new(Arc::new(MemBlobStore::new(store_cap)), Arc::new(MemLog::default()));
    i.max_lag = max_lag;
    i.gc_grace = Duration::ZERO;
    i.gc_every = Duration::ZERO;
    let i = Arc::new(i);
    (Arc::new(CoreApi::new(b).with_intake(i.clone())), i, subs)
}

#[test]
fn records_to_the_planner_proofs_to_the_store() {
    let (api, i, subs) = rig(16, 64, 1 << 30);
    for s in &subs {
        let r = api.admit(s.clone(), Source(2)).unwrap();
        assert_eq!(r.outcome, Admit::Accepted { replaced: None });
    }
    // The same transfer again: the planner's answer, its blobs already held (content-addressed).
    assert_eq!(api.admit(subs[0].clone(), Source(2)).unwrap().outcome, Admit::AlreadyHeld);
    let st = i.stats();
    assert_eq!(st.staged, 17);
    assert_eq!(st.planned, 17);
    assert_eq!(i.store.usage().blobs, 32);
    // The core holds no proof bytes, only keys.
    api.with(|b, _| {
        for (s, e) in subs.iter().zip(b.mempool.entries.values()) {
            let _ = s;
            match e.proofs.as_ref().unwrap() {
                HeldProofs::Stored(p) => assert!(i.store.contains(&p.a) && i.store.contains(&p.b)),
                HeldProofs::Inline(_) => panic!("proof bytes in the core"),
            }
        }
    });
    // Leasing reads no blob; the input list names each wallet proof by its SHA-256.
    let t = api.bundle_template(&wire::TemplateRequest { payout: Bytes(testkit::script(7)), max_tasks: Some(64), ..Default::default() }).unwrap();
    assert!(!t.tasks.is_empty());
    assert_eq!(i.stats().proof_bytes_read, 0);
    let task = t.tasks.iter().find(|t| t.inputs.iter().any(|x| x.name.starts_with("leaf"))).expect("a level-0 task");
    // The prover's download reads them from the store, checked against the reference it was given.
    let got = api.bundle_inputs(&task.task_id).unwrap();
    for (r, b) in task.inputs.iter().zip(&got.inputs) {
        assert_eq!(r.name, b.name);
        assert_eq!(r.bytes, b.data.0.len() as u64);
        assert_eq!(r.sha256, b.sha256);
        assert!(subs.iter().any(|s| s.proofs.a == b.data.0 || s.proofs.b == b.data.0));
    }
    assert!(i.stats().proof_bytes_read > 0);
    // Status by nf_1 as before.
    let nf1 = api.with(|b, _| *b.mempool.entries.keys().next().unwrap());
    assert!(matches!(api.transfer_status(&Hash32(nf1)).unwrap(), wire::TransferStatus::Pending { .. } | wire::TransferStatus::InBundleCandidate));
}

#[test]
fn dropped_transfers_lose_their_blobs() {
    let (api, i, subs) = rig(4, 64, 1 << 30);
    for s in &subs {
        api.admit(s.clone(), Source(2)).unwrap();
    }
    assert_eq!(api.sweep_blobs(true), 0);
    let nf1 = api.with(|b, _| *b.mempool.entries.keys().next().unwrap());
    api.with(|b, now| b.drop_transfer(now, &nf1, DropReason::Expired));
    assert_eq!(api.sweep_blobs(true), 2);
    assert_eq!(i.store.usage().blobs, 6);
    // An orphan (written, its record never handed on) goes too, once past the grace.
    i.store.put(&[1u8; 64]).unwrap();
    assert_eq!(api.sweep_blobs(true), 1);
}

#[test]
fn lagging_planner_or_full_store_is_busy_and_keeps_nothing() {
    // The planner lags at the bound: refused before any proof is stored.
    let (_api, i, subs) = rig(2, 0, 1 << 30);
    assert_eq!(i.stage(subs[0].clone(), Source(2)), Err(IntakeBusy::Lagging));
    assert_eq!(i.store.usage().blobs, 0);
    assert_eq!(i.log.head(), 0);
    // A full store: nothing appended.
    let (_api, i, subs) = rig(2, 8, 6000);
    assert_eq!(i.stage(subs[0].clone(), Source(2)), Err(IntakeBusy::StoreFull));
    assert_eq!(i.log.head(), 0);
}

#[test]
fn the_planner_consumes_the_log_at_least_once() {
    let (api, i, subs) = rig(3, 64, 1 << 30);
    for s in &subs {
        api.admit(s.clone(), Source(2)).unwrap();
    }
    assert_eq!(i.log.committed(PLANNER), 3);
    assert_eq!(i.log.lag(PLANNER), 0);
    // Redelivery (a consumer that crashed before its commit): applying the same events again
    // changes nothing (idempotent by nf_1).
    i.log.commit(PLANNER, 0).unwrap();
    assert_eq!(api.plan_records(), 3);
    assert_eq!(api.with(|b, _| b.mempool.entries.len()), 3);
    // The log holds records and keys, never proof bytes.
    for (_, e) in i.log.read(0, 10).unwrap() {
        let LogEvent::TransferAdmitted { record, .. } = e else { panic!() };
        assert!(record.transfer.len() < 4096);
        assert!(i.store.contains(&record.stored.a));
    }
}

#[test]
fn an_admitted_transfer_is_never_dropped_under_load() {
    // A queue of 4 and 32 submitters at once: each is answered by the planner or told busy; every
    // transfer the planner accepted is held.
    let (api, i, subs) = rig(32, 4, 1 << 30);
    let hs: Vec<_> = subs.into_iter().map(|s| { let api = api.clone(); std::thread::spawn(move || api.admit(s, Source(2))) }).collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    let accepted = rs.iter().filter(|r| matches!(r, Ok(x) if x.accepted())).count();
    let busy = rs.iter().filter(|r| r.is_err()).count();
    assert_eq!(accepted + busy, 32);
    assert_eq!(api.with(|b, _| b.mempool.entries.len()), accepted);
    assert_eq!(i.log.lag(PLANNER), 0);
    assert_eq!(i.stats().planned as usize, accepted);
}

#[test]
fn after_a_restart_unchecked_records_are_not_admitted_checked_ones_are() {
    use bundler_core::blob::DiskBlobStore;
    use bundler_core::log::DiskLog;
    let dir = std::env::temp_dir().join(format!("yb-intake-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mk = || {
        let mut b = Bundler::new(Config::one_shot(), MockVerifier);
        testkit::seed_chain(&mut b, TIP);
        b
    };
    let b = mk();
    let subs: Vec<_> = (0..2).map(|s| testkit::submission(&b, &testkit::transfer(s, 1, TIP, false), 5000)).collect();
    {
        // Staged, then the process stops before the planner takes them.
        let i = Intake::new(Arc::new(DiskBlobStore::open(dir.join("b"), 1 << 30).unwrap()), Arc::new(DiskLog::open(dir.join("l")).unwrap()));
        i.stage_with(subs[0].clone(), Source(2), false).unwrap();
        i.stage_with(subs[1].clone(), Source(2), true).unwrap();
    }
    let mut i = Intake::new(Arc::new(DiskBlobStore::open(dir.join("b"), 1 << 30).unwrap()), Arc::new(DiskLog::open(dir.join("l")).unwrap()));
    i.gc_grace = Duration::ZERO;
    let i = Arc::new(i);
    let api = CoreApi::new(mk()).with_intake(i.clone());
    assert_eq!((i.log.head(), i.log.committed(PLANNER)), (2, 0));
    assert_eq!(api.plan_records(), 2);
    // The checked record is admitted; the one whose System B check died with the process is not.
    let nf = |s: &Submission| statement::split_record(&s.transfer).unwrap().transfer.nf[0];
    assert!(api.with(|b, _| b.mempool.entries.contains_key(&nf(&subs[0])) && !b.mempool.entries.contains_key(&nf(&subs[1]))));
    assert!(api.with(|b, _| b.b_pending.is_empty()));
    // Its blobs went with the sweep that follows the planner step.
    api.sweep_blobs(true);
    assert_eq!(i.store.usage().blobs, 2);
    let _ = std::fs::remove_dir_all(&dir);
}
