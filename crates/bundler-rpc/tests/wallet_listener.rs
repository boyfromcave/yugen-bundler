//! The open wallet listener (decision record docs/open-wallet-route.md): method allowlist, body
//! cap, per-client token bucket, per-client pending cap, the proxy's client address, in-flight cap.

use bundler_proto::*;
use bundler_rpc::{mock::MockApi, serve, Config, Handle, RateLimit};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn start(cfg: Config) -> (Arc<MockApi>, Handle) {
    let api = Arc::new(MockApi::new());
    let handle = serve("127.0.0.1:0", api.clone(), cfg).unwrap();
    (api, handle)
}

/// A wallet config with no rate limit unless a test sets one.
fn wallet() -> Config {
    Config { rate: None, pending_per_client: 0, ..Config::wallet() }
}

fn post_h(addr: &str, body: &[u8], extra: &str) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let head = format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n", body.len());
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let at = text.find("\r\n\r\n").unwrap() + 4;
    (status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null))
}

fn call(addr: &str, method: &str, params: Value, extra: &str) -> (u16, Value) {
    post_h(addr, json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string().as_bytes(), extra)
}

fn leaf(b: u8) -> Value {
    json!([{"route":"leaf","tx": format!("{:02x}", b).repeat(400)}])
}

#[test]
fn serves_only_wallet_methods_without_credentials() {
    let (_, hd) = start(wallet());
    let a = hd.addr().to_string();
    let (st, v) = call(&a, "submittransfer", leaf(0x31), "");
    assert_eq!(st, 200);
    assert_eq!(v["result"]["accepted"], true, "{v}");
    let (_, v) = call(&a, "gettransferstatus", json!([Hash32([0x31; 32]).to_string()]), "");
    assert_eq!(v["result"]["status"], "pending");
    for m in ["getbundletemplate", "submitbundlework", "getbundleinputs", "getbundlecandidate", "getbundlecandidates", "getbundlenotices", "leavebundlework"] {
        let (_, v) = call(&a, m, json!([]), "");
        assert_eq!(v["error"]["code"], codes::METHOD_NOT_FOUND, "{m}");
    }
    hd.shutdown();
}

#[test]
fn body_cap_is_one_transaction() {
    assert!(bundler_rpc::WALLET_BODY_MAX < limits::RPC_BODY_MAX);
    // An observed leaf (1.41 MB) fits, hex-encoded with its framing.
    assert!(2 * 1_410_000 + 1024 < bundler_rpc::WALLET_BODY_MAX);
    let (_, hd) = start(Config { body_max: 4096, ..wallet() });
    let a = hd.addr().to_string();
    let big = json!([{"route":"leaf","tx": "ab".repeat(4096)}]);
    let (st, v) = call(&a, "submittransfer", big, "");
    assert_eq!((st, v["error"]["code"].clone()), (413, json!(codes::TOO_LARGE)));
    hd.shutdown();
}

#[test]
fn token_bucket_per_client() {
    let rate = RateLimit { per_sec: 0.0, burst: 3.0, submit_cost: 1.0 };
    let (_, hd) = start(Config { rate: Some(rate), ..wallet() });
    let a = hd.addr().to_string();
    let st = |_| call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0;
    assert_eq!((0..4).map(st).collect::<Vec<_>>(), vec![200, 200, 200, 429]);
    let (_, v) = call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "");
    assert_eq!(v["error"]["code"], codes::BUSY);
    hd.shutdown();
}

#[test]
fn refill_and_submit_cost() {
    // Ten tokens, a submission costs ten: one submission, then status calls are refused too.
    let rate = RateLimit { per_sec: 20.0, burst: 10.0, submit_cost: 10.0 };
    let (_, hd) = start(Config { rate: Some(rate), ..wallet() });
    let a = hd.addr().to_string();
    assert_eq!(call(&a, "submittransfer", leaf(0x41), "").1["result"]["accepted"], true);
    assert_eq!(call(&a, "submittransfer", leaf(0x42), "").0, 429);
    // Refilled after half a second.
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(call(&a, "submittransfer", leaf(0x43), "").1["result"]["accepted"], true);
    hd.shutdown();
}

#[test]
fn pending_cap_per_client() {
    let (api, hd) = start(Config { pending_per_client: 2, ..wallet() });
    let a = hd.addr().to_string();
    assert_eq!(call(&a, "submittransfer", leaf(0x51), "").0, 200);
    assert_eq!(call(&a, "submittransfer", leaf(0x52), "").0, 200);
    // At the cap even a resubmission is refused before any work (it is already pending).
    let (st, v) = call(&a, "submittransfer", leaf(0x52), "");
    assert_eq!(st, 429, "{v}");
    let (st, v) = call(&a, "submittransfer", leaf(0x53), "");
    assert_eq!((st, v["error"]["message"].as_str()), (429, Some("too many pending transfers")));
    // One of them is mined: room for another.
    api.set_status(Hash32([0x51; 32]), TransferStatus::Mined { height: 9, txid: Hash32([0; 32]) });
    assert_eq!(call(&a, "submittransfer", leaf(0x53), "").0, 200);
    hd.shutdown();
}

#[test]
fn forwarded_client_address() {
    let rate = RateLimit { per_sec: 0.0, burst: 1.0, submit_cost: 1.0 };
    let (_, hd) = start(Config { rate: Some(rate), trust_forwarded: true, ..wallet() });
    let a = hd.addr().to_string();
    let q = |xff: &str| call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), xff).0;
    // The proxy's last entry is the client: a spoofed first entry does not make a new client.
    assert_eq!(q("X-Forwarded-For: 203.0.113.7\r\n"), 200);
    assert_eq!(q("X-Forwarded-For: 198.51.100.1, 203.0.113.7\r\n"), 429);
    assert_eq!(q("X-Forwarded-For: 203.0.113.8\r\n"), 200);
    // An IPv6 client is one /64.
    assert_eq!(q("X-Forwarded-For: 2001:db8::1\r\n"), 200);
    assert_eq!(q("X-Forwarded-For: 2001:db8::2\r\n"), 429);
    // No proxy header: refused.
    assert_eq!(q(""), 429);
    hd.shutdown();
}

#[test]
fn in_flight_cap() {
    let (_, hd) = start(Config { max_inflight: 1, ..wallet() });
    let a = hd.addr().to_string();
    // A client that announces a body and never sends it holds the only slot.
    let mut hold = TcpStream::connect(&a).unwrap();
    hold.write_all(format!("POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: 100000\r\n\r\n{{").as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut s = TcpStream::connect(&a).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = json!({"jsonrpc":"2.0","id":1,"method":"gettransferstatus","params":[Hash32([1; 32]).to_string()]}).to_string();
    s.write_all(format!("POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 503"), "{}", String::from_utf8_lossy(&buf));
    drop(hold);
    hd.shutdown();
}

#[test]
fn per_client_in_flight_and_body_deadline() {
    let (_, hd) = start(Config { per_client_inflight: 2, body_deadline: Some(Duration::from_millis(500)), ..wallet() });
    let a = hd.addr().to_string();
    let hold = |a: &str| {
        let mut s = TcpStream::connect(a).unwrap();
        s.write_all(format!("POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: 100000\r\n\r\n{{").as_bytes()).unwrap();
        s
    };
    // Two slow bodies hold this client's two slots; a third request is refused at once.
    let (h1, h2) = (hold(&a), hold(&a));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0, 429);
    drop((h1, h2));
    std::thread::sleep(Duration::from_millis(200));
    // A body sent too slowly is cut off at the deadline.
    let mut s = TcpStream::connect(&a).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    for _ in 0..4 {
        let _ = s.write_all(&[b' '; 20_000]);
        std::thread::sleep(Duration::from_millis(300));
    }
    let _ = s.write_all(&[b' '; 20_000]);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 408"), "{}", String::from_utf8_lossy(&buf));
    hd.shutdown();
}

#[test]
fn network_aggregate_limit() {
    // Client burst 1, network burst 8: nine addresses of one /24 get eight requests between them.
    let rate = RateLimit { per_sec: 0.0, burst: 1.0, submit_cost: 1.0 };
    let (_, hd) = start(Config { rate: Some(rate), trust_forwarded: true, ..wallet() });
    let a = hd.addr().to_string();
    let q = |ip: &str| call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), &format!("X-Forwarded-For: {ip}\r\n")).0;
    let got: Vec<u16> = (1..=9).map(|i| q(&format!("198.51.100.{i}"))).collect();
    assert_eq!(got, vec![200, 200, 200, 200, 200, 200, 200, 200, 429]);
    // Another network is not affected; nor is another /48 for IPv6.
    assert_eq!(q("203.0.113.1"), 200);
    let v6: Vec<u16> = (1..=9).map(|i| q(&format!("2001:db8:1:{i}::1"))).collect();
    assert_eq!(v6.last(), Some(&429));
    assert_eq!(q("2001:db8:2::1"), 200);
    hd.shutdown();
}

#[test]
fn refusal_costs_and_releases_the_pending_slot() {
    let rate = RateLimit { per_sec: 0.0, burst: 30.0, submit_cost: 10.0 };
    let (_, hd) = start(Config { rate: Some(rate), pending_per_client: 1, ..wallet() });
    let a = hd.addr().to_string();
    // A refused submission (too short for the mock: malformed) costs 10 + 10 tokens and frees its slot.
    let (st, v) = call(&a, "submittransfer", json!([{"route":"leaf","tx":"00"}]), "");
    assert_eq!((st, v["result"]["accepted"].clone()), (200, json!(false)));
    // The slot is free: a good one is taken (10 more tokens: 30 spent).
    assert_eq!(call(&a, "submittransfer", leaf(0x61), "").1["result"]["accepted"], true);
    // Nothing left.
    assert_eq!(call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0, 429);
    hd.shutdown();
}

#[test]
fn silent_after_headers_frees_the_slot() {
    // A socket read timeout: a client that sends its headers and then nothing is dropped, and the
    // only request slot is free again.
    let (_, hd) = start(Config { max_inflight: 1, read_timeout: Some(Duration::from_millis(400)), body_deadline: None, ..wallet() });
    let a = hd.addr().to_string();
    let mut silent = TcpStream::connect(&a).unwrap();
    silent.write_all(format!("POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: 1000\r\n\r\n").as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Held: the next request is turned away.
    let mut s = TcpStream::connect(&a).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 503"), "{}", String::from_utf8_lossy(&buf));
    // After the read timeout the slot is free, though the silent client never closed.
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0, 200);
    drop(silent);
    // A silent head (no blank line) is dropped the same way.
    let mut half = TcpStream::connect(&a).unwrap();
    half.write_all(b"POST / HTTP/1.1\r\nHost: x\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0, 200);
    drop(half);
    hd.shutdown();
}

#[test]
fn dripped_head_is_cut_at_the_total_deadline() {
    // Each byte arrives well inside the read timeout, but the whole head must arrive within it
    // from accept: a dripping client is cut off, and its in-flight slot is taken before the head,
    // so one address cannot open more than its share of such sockets.
    let (_, hd) = start(Config { max_inflight: 8, per_client_inflight: 1, read_timeout: Some(Duration::from_millis(600)), body_deadline: None, ..wallet() });
    let a = hd.addr().to_string();
    let mut drip = TcpStream::connect(&a).unwrap();
    drip.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // This address already holds its one slot: refused before its head is read.
    let mut s = TcpStream::connect(&a).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 429"), "{}", String::from_utf8_lossy(&buf));
    let started = std::time::Instant::now();
    let mut cut = false;
    for b in b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n".iter() {
        if drip.write_all(&[*b]).is_err() {
            cut = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let mut rest = Vec::new();
    let closed = matches!(drip.read_to_end(&mut rest), Ok(_)) && rest.is_empty();
    assert!(cut || closed, "the dripping client was cut off");
    assert!(started.elapsed() < Duration::from_secs(5));
    // The slot is free again.
    assert_eq!(call(&a, "gettransferstatus", json!([Hash32([1; 32]).to_string()]), "").0, 200);
    hd.shutdown();
}
