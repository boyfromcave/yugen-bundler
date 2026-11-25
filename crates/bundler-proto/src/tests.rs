use super::*;
use serde_json::{json, Value};

fn rt<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(v: &T) -> Value {
    let j = serde_json::to_value(v).unwrap();
    let back: T = serde_json::from_value(j.clone()).unwrap();
    assert_eq!(&back, v);
    j
}

fn h(b: u8) -> Hash32 {
    Hash32([b; 32])
}

pub fn sample_task() -> BundleTask {
    BundleTask {
        task_id: "t-7".into(),
        node: h(1),
        kind: TaskKind::BInternal,
        level: 1,
        class: 2,
        critical: false,
        auth_mode: 0,
        statement: Statement {
            digest: h(1),
            cells: Cells { depth: 1, auth_mode: 0, count: 4, content: h(2), attr: h(3), proofs: 17 },
            children: vec![
                Child::Node {
                    digest: h(4),
                    cells: Cells { depth: 0, auth_mode: 0, count: 4, content: h(5), attr: h(6), proofs: 5 },
                },
                Child::Leaf { lpi: h(7), public: Some(Bytes(vec![0xab; 345])) },
            ],
            half: Some(0),
        },
        inputs: vec![InputRef {
            name: "child0.b".into(),
            url: "https://relay.example/inputs/t-7/child0.b".into(),
            sha256: h(8),
            bytes: 770_000,
        }],
        lease: Lease { deadline_ms: 1_795_000_000_000, lease_ms: 9_000 },
        payout: Payout { script: Bytes(vec![0xa9, 0x14]), slot: Slot::I1, rec: h(3), records: None, partner: None, known: None, pending: vec![], est_pay: 1234 },
        work: 3,
    }
}

#[test]
fn hex_types() {
    assert_eq!(hex::decode("0aFf"), Some(vec![0x0a, 0xff]));
    assert_eq!(hex::decode("0"), None);
    assert_eq!(hex::decode("zz"), None);
    assert!(serde_json::from_value::<Hash32>(json!("00")).is_err());
    assert_eq!(serde_json::to_value(h(0xab)).unwrap(), json!("ab".repeat(32)));
}

#[test]
fn wallet_round_trip() {
    let j = rt(&SubmitTransfer::Bundle {
        transfer: Bytes(vec![1; 232]),
        proof_a: Bytes(vec![2; 10]),
        proof_b: Bytes(vec![3; 10]),
    });
    assert_eq!(j["route"], "bundle");
    let j = rt(&SubmitTransfer::Leaf { tx: Bytes(vec![4; 5]) });
    assert_eq!(j, json!({"route":"leaf","tx":"0404040404"}));
    assert!(serde_json::from_value::<SubmitTransfer>(json!({"route":"leaf","tx":"00","x":1})).is_err());
    let j = rt(&SubmitTransferReply { nf1: h(9), route: Route::Bundle, accepted: false, reason: Some(TransferRefusal::FeeTooLow) });
    assert_eq!(j["reason"], "fee-too-low");
    let j = rt(&TransferStatus::Mined { height: 10, txid: h(1) });
    assert_eq!(j["status"], "mined");
    assert_eq!(rt(&TransferStatus::InBundleCandidate)["status"], "in-bundle-candidate");
    assert_eq!(rt(&TransferStatus::Dropped { reason: DropReason::ConflictMined })["reason"], "conflict-mined");
}

#[test]
fn miner_round_trip() {
    let t = sample_task();
    let j = rt(&t);
    assert_eq!(j["kind"], "b_internal");
    assert!(j.get("tip").is_none(), "no chain tip in a task (TP-3)");
    assert!(j["statement"]["children"][1].get("lpi").is_some());
    assert_eq!(j["statement"]["children"][1]["public"].as_str().map(str::len), Some(690), "public: 345 bytes as hex");
    assert!(j["statement"]["children"][0].get("public").is_none());
    // Absent `public` still parses (revision 3 senders).
    let old: Child = serde_json::from_str(&format!("{{\"lpi\":\"{}\"}}", "07".repeat(32))).unwrap();
    assert!(matches!(old, Child::Leaf { public: None, .. }));
    rt(&BundleTemplate { longpollid: "lp-1".into(), tasks: vec![t], ready: 4 });
    rt(&TemplateRequest { payout: Bytes(vec![0]), kinds: Some(vec![TaskKind::AJob, TaskKind::BTop]), max_level: Some(2), longpollid: None, max_tasks: Some(2), ..Default::default() });
    rt(&TemplateRequest { payout: Bytes(vec![0]), slots: Some(2), slots_a: Some(2), slots_b: Some(1), system_a: Some(true), system_b: Some(false), ..Default::default() });
    rt(&BundleNotices { notices: vec![BundleNotice { seq: 3, task_id: "7.9".into(), notice: NoticeKind::Records, records: Some([h(1), h(2), h(3), h(4)]) }, BundleNotice { seq: 4, task_id: "7.9".into(), notice: NoticeKind::Expired, records: None }] });
    rt(&SubmitWork {
        task_id: "t".into(),
        proof: Some(Bytes(vec![1, 2])),
        proof_url: None,
        proof_sha256: None,
        latency: Some(Latency { relay_id: "r".into(), miner_id: "m".into(), rtt_ms: 40, transfer_ms: 120, turnaround_ms: 2900 }),
    });
    for r in [WorkRefusal::Invalid, WorkRefusal::Unknown, WorkRefusal::Late, WorkRefusal::Dead, WorkRefusal::Duplicate, WorkRefusal::Expired] {
        let j = rt(&SubmitWorkReply { task_id: "t".into(), verdict: Verdict::Refused, reason: Some(r), unlocked: vec![] });
        assert_eq!(j["reason"], format!("{r:?}"));
    }
    rt(&BundleInputs { task_id: "t".into(), inputs: vec![InputBlob { name: "a".into(), sha256: h(1), data: Bytes(vec![9]) }] });
    rt(&BundleJobsNotice { seq: 1, longpollid: "x".into(), ready: 3, critical: 1 });
}

#[test]
fn template_round_trip() {
    rt(&CandidateBundle {
        root: h(1),
        txid: h(2),
        tx: Bytes(vec![0; 4]),
        proof_a: Bytes(vec![1]),
        proof_b: Bytes(vec![2]),
        transfers: 12,
        fees: 5000,
        record_run: vec![RunOutput { script: Bytes(vec![0x76]), value: 7 }],
        w5: W5Term { bundle_weight: 1_600_000, run_bytes: 400, limit: 2_444_000 },
    });
}

fn all_messages() -> Vec<P2pMessage> {
    vec![
        P2pMessage::Ptxinv { items: vec![TransferAnnounce { nf1: h(1), transfer: Bytes(vec![7; 232]), proof_hash_a: h(2), proof_hash_b: h(3) }] },
        P2pMessage::Getptx { nf1: vec![h(1), h(2)] },
        P2pMessage::Ptx { nf1: h(1), transfer: Bytes(vec![7; 300]), proof_a: Bytes(vec![1; 70_000]), proof_b: Bytes(vec![2; 3]) },
        P2pMessage::Notptx { nf1: vec![] },
        P2pMessage::Bninv { items: vec![BnInvEntry { digest: h(4), auth_mode: 1, depth: 2, transfers: 64 }] },
        P2pMessage::Getbn { digests: vec![h(4)] },
        P2pMessage::Bnode { encoding: Bytes(bnode_example().encode()), proof_a: Bytes(vec![5; 9]), proof_b: Bytes(vec![6; 9]) },
        P2pMessage::Notbn { digests: vec![h(5)] },
    ]
}

fn p2pkh(b: u8) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &[b; 20], &[0x88, 0xac]].concat()
}

/// A sub-bundle of four with slots A, I1, I2, T: two payees, I2 unclaimed.
fn bnode_example() -> bnode::BnodeEncoding {
    bnode::BnodeEncoding { merge: false, records: vec![p2pkh(1), p2pkh(2), vec![], p2pkh(1)], refs: vec![[9; 32]; 4] }
}

#[test]
fn bnode_encoding_rules() {
    let e = bnode_example();
    let b = e.encode();
    // LE16(2), two 26-byte entries, kind, count, four records, four refs.
    assert_eq!(b.len(), 2 + 2 * 26 + 2 + 8 + 128);
    assert_eq!(&b[54..64], &[0, 4, 1, 0, 2, 0, 0, 0, 1, 0]);
    assert_eq!(bnode::BnodeEncoding::decode(&b).unwrap(), e);
    // Three inputs carry four records; two inputs three.
    let m = bnode::BnodeEncoding { merge: true, records: vec![vec![], vec![], vec![]], refs: vec![[1; 32]; 2] };
    assert_eq!(m.encode().len(), 2 + 2 + 6 + 64);
    assert_eq!(bnode::BnodeEncoding::decode(&m.encode()).unwrap(), m);
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut x = b.clone();
        f(&mut x);
        bnode::BnodeEncoding::decode(&x)
    };
    // Not first-use order: the first record names payee 2.
    assert_eq!(bad(&|x| x[56] = 2), Err(WireError::Invalid));
    // An index beyond the table.
    assert_eq!(bad(&|x| x[56] = 3), Err(WireError::Invalid));
    // An unused entry: payee 2 no longer named.
    assert_eq!(bad(&|x| x[58] = 1), Err(WireError::Invalid));
    // A merge of one, a sub-bundle of five.
    assert_eq!(bnode::BnodeEncoding::decode(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]), Err(WireError::Invalid));
    assert_eq!(bad(&|x| x[55] = 5), Err(WireError::Invalid));
    assert_eq!(bad(&|x| x.push(0)), Err(WireError::Trailing));
    assert!(b.len() <= bnode::BNODE_ENCODING_MAX);
    let worst = bnode::BnodeEncoding { merge: true, records: (0..4).map(|i| [&[0x20][..], &[i; 32], &[0x51, 0xc2]].concat()).collect(), refs: vec![[0; 32]; 4] };
    assert_eq!(worst.encode().len(), bnode::BNODE_ENCODING_MAX);
}

#[test]
fn p2p_round_trip_binary_and_json() {
    for m in all_messages() {
        let bytes = m.encode();
        assert_eq!(P2pMessage::decode(m.command(), &bytes).unwrap(), m, "{}", m.command());
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(P2pMessage::decode(m.command(), &long), Err(WireError::Trailing));
        if !bytes.is_empty() {
            assert!(P2pMessage::decode(m.command(), &bytes[..bytes.len() - 1]).is_err());
        }
        rt(&m);
    }
    assert!(all_messages()[0].to_every_peer() && !all_messages()[2].to_every_peer());
}

#[test]
fn p2p_rejections() {
    assert_eq!(P2pMessage::decode("bogus", &[]), Err(WireError::UnknownCommand));
    // CompactSize 3 written in three bytes is not canonical.
    assert_eq!(P2pMessage::decode("getbn", &[0xfd, 3, 0]), Err(WireError::NonCanonical));
    let mut many = Vec::new();
    p2p::put_cs(&mut many, (limits::P2P_INV_MAX + 1) as u64);
    assert_eq!(P2pMessage::decode("getbn", &many), Err(WireError::TooMany));
    // A short transfer in a ptx.
    let m = P2pMessage::Ptx { nf1: h(1), transfer: Bytes(vec![7; 231]), proof_a: Bytes(vec![]), proof_b: Bytes(vec![]) };
    assert_eq!(P2pMessage::decode("ptx", &m.encode()), Err(WireError::Truncated));
    // A proof over PROOF_BYTES_MAX.
    let mut w = Vec::new();
    p2p::put_cs(&mut w, (limits::PROOF_BYTES_MAX + 1) as u64);
    let mut enc = Vec::new();
    p2p::put_var(&mut enc, &bnode_example().encode());
    assert_eq!(P2pMessage::decode("bnode", &[&enc[..], &w].concat()), Err(WireError::TooLong));
    // A bnode whose encoding breaks the payee-table rules.
    let mut e = bnode_example().encode();
    e[56] = 2;
    let m = P2pMessage::Bnode { encoding: Bytes(e), proof_a: Bytes(vec![]), proof_b: Bytes(vec![]) };
    assert_eq!(P2pMessage::decode("bnode", &m.encode()), Err(WireError::Invalid));
}

#[test]
fn body_limit_covers_the_largest_submit() {
    let worst = SubmitTransfer::Bundle {
        transfer: Bytes(vec![0; limits::TRANSFER_BYTES_MAX]),
        proof_a: Bytes(vec![0; limits::PROOF_BYTES_MAX]),
        proof_b: Bytes(vec![0; limits::PROOF_BYTES_MAX]),
    };
    let body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":"submittransfer","params":[worst]})).unwrap();
    assert!(body.len() <= limits::RPC_BODY_MAX, "{} > {}", body.len(), limits::RPC_BODY_MAX);
}
