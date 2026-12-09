//! The embedded event log (docs/arrival-path.md §3): order, durability, torn tails, offsets,
//! retention, versioned encodings.

use bundler_core::log::{DiskLog, EventLog, LogEvent, MemLog};
use bundler_core::{Source, StoredProofs, TransferRecord};
use yugen_ref::bundle::{DepositInput, Outpoint};

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("yb-log-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn events() -> Vec<LogEvent> {
    let record = TransferRecord {
        transfer: vec![7; 232],
        vout: Some(vec![1, 2, 3]),
        vin: vec![DepositInput { prevout: Outpoint { txid: [9; 32], index: 3 }, script_sig: vec![4; 70] }],
        proof_hash: [[1; 32], [2; 32]],
        stored: StoredProofs { a: [3; 32], b: [4; 32], len: [650_000, 760_000] },
    };
    vec![
        LogEvent::TransferAdmitted { record, b_unchecked: true, from: Source(2) },
        LogEvent::BVerdict { nf1: [5; 32], proof_b: [6; 32], pass: false },
        LogEvent::TransferDropped { nf1: [5; 32], reason: 6 },
        LogEvent::JobLeased { task: 1, miner: 2, deadline_ms: 3 },
        LogEvent::ProofReceived { task: 1, miner: 2, sha256: [6; 32] },
        LogEvent::ProofVerdict { task: 1, miner: 2, ok: true },
        LogEvent::CapPlanned { node: 9 },
        LogEvent::BundleDelivered { root: [7; 32] },
        LogEvent::BundleAnswered { root: [7; 32], accepted: true },
        LogEvent::BlockConnected { height: 100, hash: [8; 32] },
        LogEvent::BlockDisconnected { height: 100 },
    ]
}

#[test]
fn every_event_round_trips_and_unknown_versions_are_refused() {
    for e in events() {
        let b = e.encode();
        assert_eq!(LogEvent::decode(&b), Some(e));
        let mut v = b.clone();
        v[0] = 99;
        assert_eq!(LogEvent::decode(&v), None);
        assert_eq!(LogEvent::decode(&b[..b.len() - 1]), None);
    }
}

#[test]
fn ordered_append_read_commit_for_both_logs() {
    let dir = tmpdir("order");
    let logs: Vec<Box<dyn EventLog>> = vec![Box::new(DiskLog::open(&dir).unwrap()), Box::new(MemLog::default())];
    for l in logs {
        for (i, e) in events().iter().enumerate() {
            assert_eq!(l.append(e).unwrap(), i as u64);
        }
        let got = l.read(0, 100).unwrap();
        assert_eq!(got.iter().map(|x| x.1.clone()).collect::<Vec<_>>(), events());
        assert_eq!(l.read(4, 2).unwrap().iter().map(|x| x.0).collect::<Vec<_>>(), vec![4, 5]);
        assert_eq!(l.lag("planner"), 11);
        l.commit("planner", 7).unwrap();
        assert_eq!(l.committed("planner"), 7);
        assert_eq!(l.lag("planner"), 4);
        l.retain_from(5).unwrap();
        assert_eq!(l.read(0, 100).unwrap().first().map(|x| x.0), Some(5));
        assert_eq!(l.append(&events()[1]).unwrap(), 11);
    }
}

#[test]
fn disk_log_survives_reopen_and_cuts_a_torn_tail() {
    let dir = tmpdir("torn");
    {
        let l = DiskLog::open(&dir).unwrap();
        for e in events() {
            l.append(&e).unwrap();
        }
        l.commit("planner", 3).unwrap();
        l.retain_from(2).unwrap();
    }
    // A crash in the middle of a write: half a frame at the end.
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(dir.join("events")).unwrap().write_all(&[11, 0, 0, 0, 0, 0, 0, 0, 200, 0]).unwrap();
    let l = DiskLog::open(&dir).unwrap();
    assert_eq!(l.head(), 11);
    assert_eq!(l.committed("planner"), 3);
    let got = l.read(0, 100).unwrap();
    assert_eq!(got.len(), 9);
    assert_eq!(got[0].0, 2);
    assert_eq!(l.append(&events()[2]).unwrap(), 11);
    drop(l);
    // Everything retained away: the head survives in the offsets.
    let l = DiskLog::open(&dir).unwrap();
    l.retain_from(100).unwrap();
    drop(l);
    assert_eq!(DiskLog::open(&dir).unwrap().head(), 12);
}
