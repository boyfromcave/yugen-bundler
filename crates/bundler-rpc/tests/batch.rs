//! `submittransfers` (contract §2.1a, decision record docs/batch-submit.md): credentialed listener
//! only, replies in item order, a bad item is its own error, the item and body caps.

use bundler_proto::*;
use bundler_rpc::{base64, mock::MockApi, serve, Config, Handle};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

const AUTH: &str = "user:pass";

fn start(cfg: Config) -> Handle {
    serve("127.0.0.1:0", Arc::new(MockApi::new()), cfg).unwrap()
}

fn creds() -> Config {
    Config { auth: Some(AUTH.into()), ..Default::default() }
}

fn post(addr: &str, body: &[u8], auth: Option<&str>) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let a = auth.map_or(String::new(), |a| format!("Authorization: Basic {}\r\n", base64(a.as_bytes())));
    let head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{a}\r\n", body.len());
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let at = text.find("\r\n\r\n").unwrap() + 4;
    (status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null))
}

fn call(addr: &str, method: &str, params: Value, auth: Option<&str>) -> (u16, Value) {
    post(addr, json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string().as_bytes(), auth)
}

fn leaf(b: u8) -> Value {
    json!({"route":"leaf","tx": format!("{b:02x}").repeat(400)})
}

#[test]
fn replies_in_item_order_mixed() {
    let hd = start(creds());
    let a = hd.addr().to_string();
    // accepted, refused (too short: the mock's malformed), a per-item error (empty tx), a
    // duplicate of the first, accepted.
    let items = json!([leaf(0x41), {"route":"leaf","tx":"00"}, {"route":"leaf","tx":""}, leaf(0x41), {"route":"deposit","tx": "42".repeat(400)}]);
    let (st, v) = call(&a, "submittransfers", items.clone(), Some(AUTH));
    assert_eq!(st, 200, "{v}");
    let r = v["result"].as_array().unwrap();
    assert_eq!(r.len(), 5);
    assert_eq!((r[0]["nf1"].as_str().unwrap(), &r[0]["accepted"]), (Hash32([0x41; 32]).to_string().as_str(), &json!(true)));
    assert!(r[0]["reason"].is_null());
    assert_eq!((&r[1]["accepted"], &r[1]["reason"]), (&json!(false), &json!("malformed")));
    assert_eq!(r[2]["error"]["code"], codes::INVALID_PARAMS);
    assert_eq!(r[3]["nf1"], r[0]["nf1"]);
    assert_eq!((r[4]["route"].as_str(), &r[4]["accepted"]), (Some("deposit"), &json!(true)));
    assert_eq!(r[4]["nf1"], Hash32([0x42; 32]).to_string());
    // The nested form `[[items]]` is the same call.
    let (_, v2) = call(&a, "submittransfers", json!([[leaf(0x43)]]), Some(AUTH));
    assert_eq!(v2["result"][0]["nf1"], Hash32([0x43; 32]).to_string());
    // Each reply is what `submittransfer` answers for the item alone.
    let (_, one) = call(&a, "submittransfer", json!([{"route":"leaf","tx":"00"}]), Some(AUTH));
    assert_eq!(one["result"], r[1]);
    hd.shutdown();
}

#[test]
fn item_cap() {
    let hd = start(Config { batch_max: 3, ..creds() });
    let a = hd.addr().to_string();
    let (_, v) = call(&a, "submittransfers", json!([leaf(1), leaf(2), leaf(3)]), Some(AUTH));
    assert_eq!(v["result"].as_array().unwrap().len(), 3);
    for items in [json!([leaf(1), leaf(2), leaf(3), leaf(4)]), json!([]), json!({"route":"leaf"})] {
        let (_, v) = call(&a, "submittransfers", items, Some(AUTH));
        assert_eq!(v["error"]["code"], codes::INVALID_PARAMS, "{v}");
    }
    hd.shutdown();
}

#[test]
fn body_cap_is_the_batch_cap_for_batches_only() {
    // A 4,000-byte single-call cap, a 20,000-byte batch cap.
    let hd = start(Config { body_max: 4_000, batch_body_max: 20_000, ..creds() });
    let a = hd.addr().to_string();
    let five: Vec<Value> = (1..=5).map(leaf).collect(); // about 4.1 KB
    let (st, v) = call(&a, "submittransfers", json!(five), Some(AUTH));
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["result"].as_array().unwrap().len(), 5);
    // The same size on any other method is over its cap.
    let big = json!({"route":"leaf","tx": "44".repeat(2_500)});
    let (st, v) = call(&a, "submittransfer", json!([big]), Some(AUTH));
    assert_eq!((st, &v["error"]["code"]), (413, &json!(codes::TOO_LARGE)));
    // Over the batch cap: 413 before the body is read.
    let many: Vec<Value> = (1..=30).map(leaf).collect();
    let (st, v) = call(&a, "submittransfers", json!(many), Some(AUTH));
    assert_eq!((st, &v["error"]["code"]), (413, &json!(codes::TOO_LARGE)));
    hd.shutdown();
}

#[test]
fn credential_required() {
    let hd = start(creds());
    let a = hd.addr().to_string();
    let (st, _) = call(&a, "submittransfers", json!([leaf(1)]), None);
    assert_eq!(st, 401);
    let (st, _) = call(&a, "submittransfers", json!([leaf(1)]), Some("user:wrong"));
    assert_eq!(st, 401);
    hd.shutdown();
    // A listener without --auth does not serve it at all.
    let hd = start(Config::default());
    let (_, v) = call(&hd.addr().to_string(), "submittransfers", json!([leaf(1)]), None);
    assert_eq!(v["error"]["code"], codes::METHOD_NOT_FOUND, "{v}");
    hd.shutdown();
}

#[test]
fn open_wallet_route_does_not_serve_it() {
    for cfg in [Config { rate: None, pending_per_client: 0, ..Config::wallet() }, Config { auth: Some(AUTH.into()), rate: None, pending_per_client: 0, ..Config::wallet() }] {
        let hd = start(cfg);
        let (st, v) = call(&hd.addr().to_string(), "submittransfers", json!([leaf(1)]), Some(AUTH));
        assert_eq!((st, &v["error"]["code"]), (200, &json!(codes::METHOD_NOT_FOUND)), "{v}");
        hd.shutdown();
    }
}

#[test]
fn client_splits_and_reports_every_item() {
    let hd = start(Config { batch_body_max: 20_000, ..creds() });
    let dir = std::env::temp_dir().join(format!("yb-batch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..100u8 {
        std::fs::write(dir.join(format!("{i:03}.json")), leaf(i + 1).to_string()).unwrap();
    }
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_yugen-submit-batch"))
        .args(["--addr", &hd.addr().to_string(), "--auth", AUTH, "--dir", dir.to_str().unwrap(), "--body-max", "20000", "--parallel", "4"])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 101);
    // Every item in file order, its own nf1, accepted; calls of at most 20,000 bytes (23 items).
    for (i, l) in lines[..100].iter().enumerate() {
        let f: Vec<&str> = l.split(' ').collect();
        assert_eq!((f[0], f[2], f[4]), (format!("{i:03}.json").as_str(), Hash32([i as u8 + 1; 32]).to_string().as_str(), "accepted"), "{l}");
    }
    assert!(lines[100].starts_with("summary: 100 items, 100 accepted, 0 refused, 0 errors, 5 calls (0 failed)"), "{}", lines[100]);
    hd.shutdown();
}

/// A bundler whose batch calls take 300 ms.
struct SlowBatches(MockApi);
impl BundlerApi for SlowBatches {
    fn submit_transfer(&self, r: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
        self.0.submit_transfer(r)
    }
    fn submit_transfers(&self, reqs: Vec<SubmitTransfer>) -> Vec<Result<SubmitTransferReply, ApiError>> {
        std::thread::sleep(Duration::from_millis(300));
        reqs.into_iter().map(|r| self.0.submit_transfer(r)).collect()
    }
    fn transfer_status(&self, n: &Hash32) -> Result<TransferStatus, ApiError> {
        self.0.transfer_status(n)
    }
    fn bundle_template(&self, r: &TemplateRequest) -> Result<BundleTemplate, ApiError> {
        self.0.bundle_template(r)
    }
    fn longpoll_id(&self) -> String {
        self.0.longpoll_id()
    }
    fn wait_tasks(&self, id: &str, t: Duration) -> bool {
        self.0.wait_tasks(id, t)
    }
    fn submit_work(&self, r: SubmitWork) -> Result<SubmitWorkReply, ApiError> {
        self.0.submit_work(r)
    }
    fn bundle_inputs(&self, id: &str) -> Result<BundleInputs, ApiError> {
        self.0.bundle_inputs(id)
    }
    fn candidate_bundle(&self) -> Result<Option<CandidateBundle>, ApiError> {
        self.0.candidate_bundle()
    }
}

#[test]
fn concurrent_calls_are_capped() {
    let hd = serve("127.0.0.1:0", Arc::new(SlowBatches(MockApi::new())), Config { batch_inflight: 2, ..creds() }).unwrap();
    let a = hd.addr().to_string();
    let hs: Vec<_> = (0..4u8)
        .map(|k| {
            let a = a.clone();
            std::thread::spawn(move || call(&a, "submittransfers", json!([leaf(0x50 + k)]), Some(AUTH)).0)
        })
        .collect();
    let mut st: Vec<u16> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    st.sort();
    assert_eq!(st, vec![200, 200, 503, 503]);
    // Freed once the calls are done; other methods are never counted.
    let (st, _) = call(&a, "submittransfers", json!([leaf(0x60)]), Some(AUTH));
    assert_eq!(st, 200);
    hd.shutdown();
}
