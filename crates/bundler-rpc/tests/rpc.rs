//! Drives every call of docs/contract.md through the HTTP server against the mock API, and the
//! JSON-RPC 1.0 positional shapes a client written for the node's RPC sends.

use bundler_proto::*;
use bundler_rpc::{mock::MockApi, serve, Config, Handle};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn h(b: u8) -> Hash32 {
    Hash32([b; 32])
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn task(id: &str, kind: TaskKind, level: u8, deadline_ms: u64) -> BundleTask {
    let cells = Cells { depth: level, auth_mode: 0, count: 4, content: h(2), attr: h(3), proofs: 5 };
    BundleTask {
        task_id: id.into(),
        node: h(1),
        kind,
        level,
        class: 1,
        critical: level >= 3,
        auth_mode: 0,
        statement: Statement { digest: h(1), cells, children: (0..4).map(|i| Child::Leaf { lpi: h(10 + i), public: None }).collect(), half: None },
        inputs: vec![InputRef { name: "leaf0.a".into(), url: format!("https://relay.invalid/{id}/leaf0.a"), sha256: h(9), bytes: 3 }],
        lease: Lease { deadline_ms, lease_ms: 9_000 },
        payout: Payout { script: Bytes(vec![]), slot: Slot::T, rec: h(3), records: Some([h(4), h(5), h(0), h(3)]), partner: Some("t-8".into()), known: None, pending: vec![], est_pay: 0 },
        work: 1,
    }
}

const P2PKH: &str = "76a914111111111111111111111111111111111111111188ac";

fn start(cfg: Config) -> (Arc<MockApi>, Handle) {
    let api = Arc::new(MockApi::new());
    let handle = serve("127.0.0.1:0", api.clone(), cfg).unwrap();
    (api, handle)
}

/// Raw HTTP POST; returns (status, body). `declared` overrides Content-Length.
fn post(addr: &str, body: &[u8], declared: Option<usize>, auth: Option<&str>) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(90))).unwrap();
    let mut head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", declared.unwrap_or(body.len()));
    if let Some(a) = auth {
        head.push_str(&format!("Authorization: Basic {}\r\n", bundler_rpc::base64(a.as_bytes())));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    if declared.is_none() {
        let _ = s.write_all(body);
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let at = text.find("\r\n\r\n").unwrap() + 4;
    (status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null))
}

fn call2(addr: &str, method: &str, params: Value) -> Value {
    let (_, v) = post(addr, json!({"jsonrpc":"2.0","id":7,"method":method,"params":params}).to_string().as_bytes(), None, None);
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["id"], 7);
    v
}

fn ok(v: Value) -> Value {
    assert!(v.get("error").is_none_or(Value::is_null), "error: {v}");
    v["result"].clone()
}

#[test]
fn wallet_calls() {
    let (api, hd) = start(Config::default());
    let a = hd.addr().to_string();
    let transfer = Bytes(vec![0x21; 232]);
    let req = SubmitTransfer::Bundle { transfer: transfer.clone(), proof_a: Bytes(vec![1; 1000]), proof_b: Bytes(vec![2; 1000]) };
    let r: SubmitTransferReply = serde_json::from_value(ok(call2(&a, "submittransfer", json!([req])))).unwrap();
    assert!(r.accepted && r.route == Route::Bundle && r.nf1 == h(0x21));
    // Named form, a duplicate.
    let r: SubmitTransferReply = serde_json::from_value(ok(call2(&a, "submittransfer", serde_json::to_value(&req).unwrap()))).unwrap();
    assert_eq!(r.reason, Some(TransferRefusal::Duplicate));
    // A bad proof is a refusal in the reply, not an RPC error.
    let bad = SubmitTransfer::Bundle { transfer: Bytes(vec![0x22; 232]), proof_a: Bytes(vec![0xff; 8]), proof_b: Bytes(vec![2; 8]) };
    let r: SubmitTransferReply = serde_json::from_value(ok(call2(&a, "submittransfer", json!([bad])))).unwrap();
    assert_eq!((r.accepted, r.reason), (false, Some(TransferRefusal::BadProof)));
    // Leaf route.
    let r: SubmitTransferReply = serde_json::from_value(ok(call2(&a, "submittransfer", json!([{"route":"leaf","tx":"33".repeat(400)}])))).unwrap();
    assert_eq!(r.route, Route::Leaf);
    // Out-of-range lengths are parameter errors.
    let short = json!([{"route":"bundle","transfer":"00".repeat(231),"proof_a":"01","proof_b":"02"}]);
    assert_eq!(call2(&a, "submittransfer", short)["error"]["code"], codes::INVALID_PARAMS);
    // Status.
    assert_eq!(ok(call2(&a, "gettransferstatus", json!([h(0x21).to_string()]))), json!({"status":"pending"}));
    // The optional progress fields sit beside `status` (contract §2.2), which keeps its value.
    api.set_stage(h(0x21), TransferStage { stage: Stage::Cut, cut_at_ms: Some(1234) });
    assert_eq!(ok(call2(&a, "gettransferstatus", json!([h(0x21).to_string()]))), json!({"status":"pending","stage":"cut","cut_at_ms":1234}));
    api.set_status(h(0x21), TransferStatus::InBundleCandidate);
    api.set_stage(h(0x21), TransferStage { stage: Stage::Proving, cut_at_ms: None });
    assert_eq!(ok(call2(&a, "gettransferstatus", json!([h(0x21).to_string()]))), json!({"status":"in-bundle-candidate","stage":"proving"}));
    api.set_status(h(0x21), TransferStatus::Mined { height: 77, txid: h(5) });
    // Not on a final answer.
    assert!(ok(call2(&a, "gettransferstatus", json!({"nf1": h(0x21).to_string()}))).get("stage").is_none());
    assert_eq!(ok(call2(&a, "gettransferstatus", json!({"nf1": h(0x21).to_string()})))["height"], 77);
    assert_eq!(ok(call2(&a, "gettransferstatus", json!([h(0x99).to_string()]))), json!({"status":"unknown"}));
    assert_eq!(call2(&a, "gettransferstatus", json!(["abcd"]))["error"]["code"], codes::INVALID_PARAMS);
    hd.shutdown();
}

#[test]
fn miner_calls_and_refusals() {
    let (api, hd) = start(Config::default());
    let a = hd.addr().to_string();
    let far = now_ms() + 60_000;
    api.add_task(task("t1", TaskKind::AJob, 0, far), vec![InputBlob { name: "leaf0.a".into(), sha256: h(9), data: Bytes(vec![1, 2, 3]) }]);
    api.add_task(task("t2", TaskKind::BTop, 3, far), vec![]);
    api.add_task(task("t3", TaskKind::BInternal, 1, 1), vec![]);
    api.add_task(task("t4", TaskKind::BInternal, 1, far), vec![]);
    // Filter by kind: only the B top task.
    let t: BundleTemplate = serde_json::from_value(ok(call2(&a, "getbundletemplate", json!([P2PKH, ["b_top"], null])))).unwrap();
    assert_eq!(t.tasks.len(), 1);
    assert_eq!(t.tasks[0].task_id, "t2");
    assert_eq!(t.tasks[0].payout.script.0.len(), 25, "the payout is written into the task");
    // Object form, two tasks.
    let t: BundleTemplate = serde_json::from_value(ok(call2(&a, "getbundletemplate", json!({"payout": P2PKH, "max_tasks": 3})))).unwrap();
    assert_eq!(t.tasks.iter().map(|t| t.task_id.as_str()).collect::<Vec<_>>(), ["t1", "t3", "t4"]);
    assert_eq!(t.ready, 0);
    // Bad payout.
    assert_eq!(call2(&a, "getbundletemplate", json!(["0011"]))["error"]["code"], codes::BAD_PAYOUT);
    // Inputs.
    let i: BundleInputs = serde_json::from_value(ok(call2(&a, "getbundleinputs", json!(["t1"])))).unwrap();
    assert_eq!(i.inputs[0].data.0, vec![1, 2, 3]);
    // Submits: one proof each, with the relay's latency.
    let lat = json!({"relay_id":"r1","miner_id":"m1","rtt_ms":35,"transfer_ms":210,"turnaround_ms":2950});
    let sub = |id: &str, proof: &str| ok(call2(&a, "submitbundlework", json!([{"task_id": id, "proof": proof, "latency": lat}])));
    assert_eq!(sub("t1", "0102"), json!({"task_id":"t1","verdict":"accepted","unlocked":[]}));
    assert_eq!(sub("t1", "0102")["reason"], "Duplicate");
    assert_eq!(sub("nope", "01")["reason"], "Unknown");
    assert_eq!(sub("t3", "01")["reason"], "Late");
    assert_eq!(sub("t4", "ff")["reason"], "Invalid");
    api.kill("t2");
    assert_eq!(sub("t2", "01")["reason"], "Dead");
    assert_eq!(api.submits()[0].latency.as_ref().unwrap().rtt_ms, 35);
    // By URL.
    assert_eq!(ok(call2(&a, "submitbundlework", json!({"task_id":"t4","proof_url":"https://relay.invalid/p","proof_sha256":h(1).to_string()})))["verdict"], "accepted");
    // Shape errors.
    assert_eq!(call2(&a, "submitbundlework", json!([{"task_id":"t4","proof_url":"https://x"}]))["error"]["code"], codes::INVALID_PARAMS);
    assert_eq!(call2(&a, "submitbundlework", json!([{"task_id":"t4"}]))["error"]["code"], codes::INVALID_PARAMS);
    assert_eq!(call2(&a, "submitbundlework", json!([{"task_id":"t4","proof":"01","extra":1}]))["error"]["code"], codes::INVALID_PARAMS);
    assert_eq!(call2(&a, "nosuch", json!([]))["error"]["code"], codes::METHOD_NOT_FOUND);
    hd.shutdown();
}

#[test]
fn candidate_bundle() {
    let (api, hd) = start(Config::default());
    let a = hd.addr().to_string();
    assert_eq!(ok(call2(&a, "getbundlecandidate", json!([]))), Value::Null);
    api.set_candidate(CandidateBundle {
        root: h(1), txid: h(2), tx: Bytes(vec![4; 10]), proof_a: Bytes(vec![1]), proof_b: Bytes(vec![2]),
        transfers: 16, fees: 9000,
        record_run: vec![RunOutput { script: Bytes(vec![0x76]), value: 100 }],
        w5: W5Term { bundle_weight: 1_588_911, run_bytes: 34, limit: 2_444_000 },
    });
    let c: CandidateBundle = serde_json::from_value(ok(call2(&a, "getbundlecandidate", json!([])))).unwrap();
    assert_eq!(c.transfers, 16);
    hd.shutdown();
}

#[test]
fn long_poll_wakes_and_times_out() {
    let (api, hd) = start(Config { longpoll_max: Duration::from_millis(600), ..Config::default() });
    let a = hd.addr().to_string();
    let t: BundleTemplate = serde_json::from_value(ok(call2(&a, "getbundletemplate", json!([P2PKH])))).unwrap();
    assert!(t.tasks.is_empty());
    let id = t.longpollid.clone();
    // Times out with nothing new.
    let start = Instant::now();
    let t2: BundleTemplate = serde_json::from_value(ok(call2(&a, "getbundletemplate", json!([P2PKH, null, null, {"longpollid": id}])))).unwrap();
    let held = start.elapsed();
    assert!(held >= Duration::from_millis(550) && held < Duration::from_secs(5), "{held:?}");
    assert!(t2.tasks.is_empty());
    // Wakes when a task arrives.
    let api2 = api.clone();
    let adder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        api2.add_task(task("w1", TaskKind::AJob, 0, now_ms() + 60_000), vec![]);
    });
    let start = Instant::now();
    let t3: BundleTemplate = serde_json::from_value(ok(call2(&a, "getbundletemplate", json!({"payout": P2PKH, "longpollid": id})))).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(150) && start.elapsed() < Duration::from_millis(590));
    assert_eq!(t3.tasks[0].task_id, "w1");
    assert_ne!(t3.longpollid, id);
    adder.join().unwrap();
    // A stale id returns at once.
    let start = Instant::now();
    ok(call2(&a, "getbundletemplate", json!([P2PKH, null, null, {"longpollid": "lp-old"}])));
    assert!(start.elapsed() < Duration::from_millis(300));
    hd.shutdown();
}

#[test]
fn body_limit_and_auth() {
    let (_api, hd) = start(Config { body_max: 4096, auth: Some("u:p".into()), ..Config::default() });
    let a = hd.addr().to_string();
    let small = json!({"jsonrpc":"2.0","id":1,"method":"getbundlecandidate","params":[]}).to_string();
    assert_eq!(post(&a, small.as_bytes(), None, None).0, 401);
    assert_eq!(post(&a, small.as_bytes(), None, Some("u:wrong")).0, 401);
    assert_eq!(post(&a, small.as_bytes(), None, Some("u:p")).0, 200);
    // Declared over the limit: refused before the body is read. On a credentialed listener the
    // read limit is the `submittransfers` cap (`batch_body_max`); a smaller body over `body_max`
    // is refused once its method is known (tests/batch.rs).
    let (st, v) = post(&a, b"", Some(40_000_000), Some("u:p"));
    assert_eq!((st, v["error"]["code"].clone()), (413, json!(codes::TOO_LARGE)));
    // Sent over the limit.
    let big = json!({"jsonrpc":"2.0","id":1,"method":"gettransferstatus","params":["00".repeat(3000)]}).to_string();
    assert_eq!(post(&a, big.as_bytes(), None, Some("u:p")).0, 413);
    // Batches are refused.
    assert_eq!(post(&a, b"[]", None, Some("u:p")).1["error"]["code"], codes::INVALID_REQUEST);
    assert_eq!(post(&a, b"{nope", None, Some("u:p")).1["error"]["code"], codes::PARSE);
    hd.shutdown();
}

#[test]
fn default_limit_takes_a_full_size_transfer() {
    let (_api, hd) = start(Config::default());
    let a = hd.addr().to_string();
    // A transfer with two proofs of about 1.38 MB together (design-transfer-pipeline §0), hex.
    let req = SubmitTransfer::Bundle { transfer: Bytes(vec![0x44; 232]), proof_a: Bytes(vec![1; 700_000]), proof_b: Bytes(vec![2; 690_000]) };
    let body = json!({"jsonrpc":"2.0","id":7,"method":"submittransfer","params":[req]}).to_string();
    assert!(body.len() > 2_700_000);
    let (st, v) = post(&a, body.as_bytes(), None, None);
    assert_eq!(st, 200);
    assert_eq!(v["result"]["accepted"], true);
    hd.shutdown();
}

/// A JSON-RPC 1.0 call (`"jsonrpc": "1.0"`, positional params), as a client written for the
/// node's RPC makes it: the result, or the error message.
fn call1(addr: &str, method: &str, params: Value) -> Result<Value, String> {
    let (_, v) = post(addr, json!({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).to_string().as_bytes(), None, None);
    match v.get("error") {
        Some(e) if !e.is_null() => Err(e["message"].as_str().unwrap_or_default().to_string()),
        _ => Ok(v["result"].clone()),
    }
}

/// JSON-RPC 1.0 envelope, positional params: the shapes a node-RPC client sends, and where the
/// contract refuses them.
#[test]
fn jsonrpc1_positional_shapes() {
    let (api, hd) = start(Config::default());
    let a = hd.addr().to_string();
    api.add_task(task("o1", TaskKind::AJob, 0, now_ms() + 60_000), vec![]);
    // [script_hex, null, null] -> a template.
    let v = call1(&a, "getbundletemplate", json!([P2PKH, Value::Null, Value::Null])).unwrap();
    assert_eq!(v["tasks"][0]["task_id"], "o1");
    // Kinds other than a_job, b_internal, b_top are refused.
    let e = call1(&a, "getbundletemplate", json!([P2PKH, ["sub"], 2])).unwrap_err();
    assert!(e.contains("kinds"), "{e}");
    // getbundleinputs [task_id] -> an object.
    let v = call1(&a, "getbundleinputs", json!(["o1"])).unwrap();
    assert!(v.is_object());
    // submitbundlework [task_id, proof_a_hex, proof_b_hex] -> refused: one proof a call.
    let e = call1(&a, "submitbundlework", json!(["o1", "0102", "0304"])).unwrap_err();
    assert!(e.contains("one proof"), "{e}");
    // The one-proof form through the same 1.0 envelope works.
    let v = call1(&a, "submitbundlework", json!([{"task_id":"o1","proof":"0102"}])).unwrap();
    assert_eq!(v["verdict"], "accepted");
    // cancelbundlework is not in the contract.
    assert!(call1(&a, "cancelbundlework", json!(["o1"])).unwrap_err().contains("unknown method"));
    hd.shutdown();
}
