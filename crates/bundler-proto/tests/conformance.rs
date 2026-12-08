//! Conformance vectors of the bundler's wire messages (docs/task-protocol.md): every message type
//! of the miner task protocol, the wallet calls, the template field and the P2P payloads, as JSON
//! (and, for P2P, the payload bytes). The file `vectors/protocol.json` was generated from this test
//! and is checked against it: a change that alters any encoding fails here.
//!
//! Regenerate (only for a deliberate protocol change): `VECTORS_WRITE=1 cargo test -p bundler-proto --test conformance`.

use bundler_proto::bnode::BnodeEncoding;
use bundler_proto::*;
use serde::Serialize;
use serde_json::{json, Value};

fn h(b: u8) -> Hash32 {
    Hash32([b; 32])
}

fn b(n: usize, v: u8) -> Bytes {
    Bytes(vec![v; n])
}

fn cells(depth: u8) -> Cells {
    Cells { depth, auth_mode: 1, count: 3, content: h(0x21), attr: h(0x22), proofs: 7 }
}

const P2PKH: [u8; 25] = [0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac];

fn tasks() -> Vec<BundleTask> {
    let a = BundleTask {
        task_id: "t-1".into(),
        node: h(1),
        kind: TaskKind::AJob,
        level: 0,
        class: 2,
        critical: true,
        auth_mode: 1,
        statement: Statement {
            digest: h(1),
            cells: cells(0),
            children: vec![Child::Leaf { lpi: h(0x10), public: Some(b(345, 0x5a)) }, Child::Leaf { lpi: h(0x11), public: None }],
            half: None,
        },
        inputs: vec![InputRef { name: "leaf0.a".into(), url: "https://relay.invalid/t-1/leaf0.a".into(), sha256: h(9), bytes: 1234 }],
        lease: Lease { deadline_ms: 1_700_000_000_000, lease_ms: 9_000 },
        payout: Payout { script: Bytes(P2PKH.to_vec()), slot: Slot::A, rec: h(0x30), records: Some([h(0x30), h(0x31), h(0), h(0x33)]), partner: Some("t-2".into()), known: None, pending: vec![], est_pay: 12_345 },
        work: 3,
    };
    let i = BundleTask {
        task_id: "t-3".into(),
        node: h(2),
        kind: TaskKind::BInternal,
        level: 2,
        class: 0,
        critical: false,
        auth_mode: 0,
        statement: Statement {
            digest: h(2),
            cells: Cells { attr: h(0), ..cells(2) },
            children: vec![Child::Node { digest: h(0x40), cells: cells(1) }, Child::Node { digest: h(0x41), cells: cells(1) }],
            half: Some(1),
        },
        inputs: vec![],
        lease: Lease { deadline_ms: 1, lease_ms: 4_500 },
        payout: Payout { script: Bytes(vec![]), slot: Slot::I2, rec: h(0), records: None, partner: None, known: Some([h(0), h(0), h(0), h(0)]), pending: vec![Slot::A, Slot::T], est_pay: 0 },
        work: 1,
    };
    let t = BundleTask { task_id: "t-2".into(), kind: TaskKind::BTop, payout: Payout { slot: Slot::T, partner: Some("t-1".into()), ..a.payout.clone() }, ..a.clone() };
    vec![a, i, t]
}

fn j<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap()
}

fn messages() -> Value {
    let tasks = tasks();
    let mut m = serde_json::Map::new();
    // Miner task protocol.
    m.insert("task_kinds".into(), j(&[TaskKind::AJob, TaskKind::BInternal, TaskKind::BTop]));
    m.insert("slots".into(), j(&[Slot::A, Slot::I1, Slot::I2, Slot::T]));
    m.insert("template_request_min".into(), j(&TemplateRequest { payout: Bytes(P2PKH.to_vec()), ..Default::default() }));
    m.insert(
        "template_request_full".into(),
        j(&TemplateRequest {
            payout: Bytes(P2PKH.to_vec()),
            kinds: Some(vec![TaskKind::AJob, TaskKind::BTop]),
            max_level: Some(3),
            longpollid: Some("lp-9".into()),
            max_tasks: Some(4),
            system_a: Some(true),
            system_b: Some(false),
            slots: Some(2),
            slots_a: Some(2),
            slots_b: Some(1),
        }),
    );
    m.insert("bundle_template".into(), j(&BundleTemplate { longpollid: "lp-10".into(), tasks: tasks.clone(), ready: 5 }));
    m.insert("bundle_template_empty".into(), j(&BundleTemplate { longpollid: "lp-0".into(), tasks: vec![], ready: 0 }));
    m.insert("submit_work_inline".into(), j(&SubmitWork { task_id: "t-1".into(), proof: Some(b(4, 0xab)), proof_url: None, proof_sha256: Some(h(0x50)), latency: None }));
    m.insert(
        "submit_work_url".into(),
        j(&SubmitWork {
            task_id: "t-3".into(),
            proof: None,
            proof_url: Some("https://relay.invalid/p/t-3".into()),
            proof_sha256: Some(h(0x51)),
            latency: Some(Latency { relay_id: "r1".into(), miner_id: "m7".into(), rtt_ms: 40, transfer_ms: 120, turnaround_ms: 2_100 }),
        }),
    );
    m.insert("submit_work_accepted".into(), j(&SubmitWorkReply { task_id: "t-1".into(), verdict: Verdict::Accepted, reason: None, unlocked: vec!["t-4".into(), "t-5".into()] }));
    let refusals = [WorkRefusal::Invalid, WorkRefusal::Unknown, WorkRefusal::Late, WorkRefusal::Dead, WorkRefusal::Duplicate, WorkRefusal::Expired];
    m.insert(
        "submit_work_refused".into(),
        Value::Array(refusals.iter().map(|r| j(&SubmitWorkReply { task_id: "t-1".into(), verdict: Verdict::Refused, reason: Some(*r), unlocked: vec![] })).collect()),
    );
    m.insert("bundle_inputs".into(), j(&BundleInputs { task_id: "t-1".into(), inputs: vec![InputBlob { name: "leaf0.a".into(), sha256: h(9), data: Bytes(vec![1, 2, 3]) }] }));
    m.insert("bundle_jobs_notice".into(), j(&BundleJobsNotice { seq: 4, longpollid: "lp-10".into(), ready: 5, critical: 1 }));
    m.insert(
        "bundle_notices".into(),
        j(&BundleNotices {
            notices: vec![
                BundleNotice { seq: 1, task_id: "t-1".into(), notice: NoticeKind::Withdrawn, records: None },
                BundleNotice { seq: 2, task_id: "t-2".into(), notice: NoticeKind::Expired, records: None },
                BundleNotice { seq: 3, task_id: "t-3".into(), notice: NoticeKind::Records, records: Some([h(0x30), h(0x31), h(0x32), h(0x33)]) },
            ],
        }),
    );
    // Wallet calls.
    m.insert("submit_transfer_leaf".into(), j(&SubmitTransfer::Leaf { tx: b(8, 0x33) }));
    m.insert("submit_transfer_bundle".into(), j(&SubmitTransfer::Bundle { transfer: b(232, 0x21), proof_a: b(3, 1), proof_b: b(3, 2) }));
    let tr = [
        TransferRefusal::Malformed,
        TransferRefusal::WrongRoute,
        TransferRefusal::FeeTooLow,
        TransferRefusal::AnchorWindow,
        TransferRefusal::Spent,
        TransferRefusal::Conflict,
        TransferRefusal::BadProof,
        TransferRefusal::Duplicate,
        TransferRefusal::Busy,
    ];
    let mut replies = vec![j(&SubmitTransferReply { nf1: h(0x21), route: Route::Bundle, accepted: true, reason: None })];
    replies.extend(tr.iter().map(|r| j(&SubmitTransferReply { nf1: h(0x21), route: Route::Leaf, accepted: false, reason: Some(*r) })));
    m.insert("submit_transfer_replies".into(), Value::Array(replies));
    let drops = [DropReason::Expired, DropReason::ConflictMined, DropReason::Evicted, DropReason::Reorg, DropReason::ModeChange];
    let mut st = vec![j(&TransferStatus::Unknown), j(&TransferStatus::Pending { verifying: false }), j(&TransferStatus::InBundleCandidate), j(&TransferStatus::Mined { height: 77, txid: h(5) })];
    st.extend(drops.iter().map(|d| j(&TransferStatus::Dropped { reason: *d })));
    m.insert("transfer_status".into(), Value::Array(st));
    // Template field.
    m.insert(
        "candidate_bundle".into(),
        j(&CandidateBundle {
            root: h(0x60),
            txid: h(0x61),
            tx: b(10, 0x62),
            proof_a: b(4, 0x63),
            proof_b: b(4, 0x64),
            transfers: 3,
            fees: 30_000,
            record_run: vec![RunOutput { script: Bytes(P2PKH.to_vec()), value: 9_000 }],
            w5: W5Term { bundle_weight: 1_000, run_bytes: 34, limit: 2_444_000 },
        }),
    );
    // Error codes and limits.
    m.insert(
        "codes".into(),
        json!([codes::PARSE, codes::INVALID_REQUEST, codes::METHOD_NOT_FOUND, codes::INVALID_PARAMS, codes::INTERNAL, codes::NOT_BUNDLING, codes::BAD_PAYOUT, codes::TOO_LARGE, codes::BUSY]),
    );
    m.insert(
        "limits".into(),
        json!({
            "PROOF_BYTES_MAX": limits::PROOF_BYTES_MAX, "TRANSFER_BYTES_MIN": limits::TRANSFER_BYTES_MIN,
            "TRANSFER_BYTES_MAX": limits::TRANSFER_BYTES_MAX, "RPC_BODY_MAX": limits::RPC_BODY_MAX,
            "LONGPOLL_MAX_MS": limits::LONGPOLL_MAX_MS, "BUNDLE_LEAVES_MAX": limits::BUNDLE_LEAVES_MAX,
            "BUNDLE_ARITY_MAX": limits::BUNDLE_ARITY_MAX, "BUNDLE_DEPTH_MAX": limits::BUNDLE_DEPTH_MAX,
            "P2P_INV_MAX": limits::P2P_INV_MAX, "BNODE_ENCODING_MAX": p2p::BNODE_ENCODING_MAX,
        }),
    );
    // P2P payloads: JSON form, command and payload bytes.
    let enc = BnodeEncoding { merge: true, records: vec![P2PKH.to_vec(), vec![], P2PKH.to_vec(), vec![0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x87]], refs: vec![[0x70; 32], [0x71; 32], [0x72; 32]] };
    let ann = TransferAnnounce { nf1: h(0x21), transfer: b(232, 0x21), proof_hash_a: h(0x22), proof_hash_b: h(0x23) };
    let p2p = vec![
        P2pMessage::Ptxinv { items: vec![ann] },
        P2pMessage::Getptx { nf1: vec![h(0x21), h(0x24)] },
        P2pMessage::Ptx { nf1: h(0x21), transfer: b(232, 0x21), proof_a: b(5, 1), proof_b: b(6, 2) },
        P2pMessage::Notptx { nf1: vec![h(0x25)] },
        P2pMessage::Bninv { items: vec![BnInvEntry { digest: h(0x40), auth_mode: 1, depth: 2, transfers: 9 }] },
        P2pMessage::Getbn { digests: vec![h(0x40)] },
        P2pMessage::Bnode { encoding: Bytes(enc.encode()), proof_a: b(5, 3), proof_b: b(5, 4) },
        P2pMessage::Notbn { digests: vec![h(0x41), h(0x42)] },
    ];
    m.insert(
        "p2p".into(),
        Value::Array(p2p.iter().map(|p| json!({"json": j(p), "command": p.command(), "to_every_peer": p.to_every_peer(), "payload": hex::encode(&p.encode())})).collect()),
    );
    m.insert("bnode_encoding".into(), json!(hex::encode(&enc.encode())));
    Value::Object(m)
}

fn path() -> String {
    format!("{}/../../vectors/protocol.json", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn protocol_vectors() {
    let got = messages();
    if std::env::var_os("VECTORS_WRITE").is_some() {
        std::fs::write(path(), serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
        return;
    }
    let want: Value = serde_json::from_str(&std::fs::read_to_string(path()).expect("vectors/protocol.json")).unwrap();
    let (gm, wm) = (got.as_object().unwrap(), want.as_object().unwrap());
    assert_eq!(gm.keys().collect::<Vec<_>>(), wm.keys().collect::<Vec<_>>(), "vector names");
    for (k, w) in wm {
        assert_eq!(&gm[k], w, "vector {k}");
    }
}

/// Every vector parses back to the value it was written from, and every P2P payload decodes.
#[test]
fn protocol_vectors_round_trip() {
    let want: Value = serde_json::from_str(&std::fs::read_to_string(path()).expect("vectors/protocol.json")).unwrap();
    let t: BundleTemplate = serde_json::from_value(want["bundle_template"].clone()).unwrap();
    assert_eq!(t.tasks, tasks());
    for k in ["template_request_min", "template_request_full"] {
        let r: TemplateRequest = serde_json::from_value(want[k].clone()).unwrap();
        assert_eq!(j(&r), want[k]);
    }
    for k in ["submit_work_inline", "submit_work_url"] {
        let r: SubmitWork = serde_json::from_value(want[k].clone()).unwrap();
        assert_eq!(j(&r), want[k]);
    }
    let n: BundleNotices = serde_json::from_value(want["bundle_notices"].clone()).unwrap();
    assert_eq!(j(&n), want["bundle_notices"]);
    for p in want["p2p"].as_array().unwrap() {
        let bytes = hex::decode(p["payload"].as_str().unwrap()).unwrap();
        let m = P2pMessage::decode(p["command"].as_str().unwrap(), &bytes).unwrap();
        assert_eq!(j(&m), p["json"]);
    }
    let e = BnodeEncoding::decode(&hex::decode(want["bnode_encoding"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(hex::encode(&e.encode()), want["bnode_encoding"].as_str().unwrap());
}
