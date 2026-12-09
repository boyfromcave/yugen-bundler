//! The binary upload route (docs/arrival-path.md §5): raw transaction bytes, no hex, no JSON around
//! them; the same checks, answers and per-client limits as `submittransfer`; off by default.

use bundler_proto::*;
use bundler_rpc::{mock::MockApi, serve, Config, Handle, BINARY_BODY_MAX};
use serde_json::{json, Value};
use sha2::Digest;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn start(cfg: Config) -> (Arc<MockApi>, Handle) {
    let api = Arc::new(MockApi::new());
    let handle = serve("127.0.0.1:0", api.clone(), cfg).unwrap();
    (api, handle)
}

fn wallet() -> Config {
    Config { rate: None, pending_per_client: 0, binary_upload: true, ..Config::wallet() }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn send(addr: &str, path: &str, head_extra: &str, body: &[u8]) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n{head_extra}\r\n");
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let at = text.find("\r\n\r\n").unwrap() + 4;
    (status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null))
}

fn upload(addr: &str, route: &str, tx: &[u8]) -> (u16, Value) {
    let h = format!("Content-Length: {}\r\nX-Yugen-Sha256: {}\r\n", tx.len(), hexs(&sha2::Sha256::digest(tx)));
    send(addr, &format!("/v1/transfer/{route}"), &h, tx)
}

fn json_submit(addr: &str, tx: &[u8]) -> (u16, Value) {
    let body = json!({"jsonrpc":"2.0","id":1,"method":"submittransfer","params":[{"route":"leaf","tx": hexs(tx)}]}).to_string();
    send(addr, "/", &format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()), body.as_bytes())
}

#[test]
fn same_answers_as_the_json_route() {
    let (_, hd) = start(wallet());
    let a = hd.addr().to_string();
    let tx = vec![0x31u8; 400];
    let (st, v) = upload(&a, "leaf", &tx);
    assert_eq!(st, 200, "{v}");
    let (st2, w) = json_submit(&a, &tx);
    assert_eq!(st2, 200);
    // The first is admitted, the second (the same transaction) is the duplicate either way round.
    assert_eq!(v["result"]["accepted"], true);
    assert_eq!(v["result"]["nf1"], w["result"]["nf1"]);
    assert_eq!(w["result"]["reason"], "duplicate");
    let (_, v) = upload(&a, "leaf", &tx);
    assert_eq!(v["result"]["reason"], "duplicate");
    // Deposit route too; an unknown route is 404.
    assert_eq!(upload(&a, "deposit", &[0x32; 400]).0, 200);
    assert_eq!(upload(&a, "bundle", &[0x33; 400]).0, 404);
    hd.shutdown();
}

#[test]
fn off_by_default() {
    let (api, hd) = start(Config { rate: None, pending_per_client: 0, ..Config::wallet() });
    let a = hd.addr().to_string();
    let (st, _) = upload(&a, "leaf", &[0x31; 400]);
    // Read as a JSON-RPC body (not JSON): a parse error, nothing submitted.
    assert_eq!(st, 400);
    assert_eq!(api.transfer_status(&Hash32([0x31; 32])).unwrap(), TransferStatus::Unknown);
    hd.shutdown();
}

#[test]
fn refused_before_the_body_is_read_or_on_a_wrong_digest() {
    let (api, hd) = start(wallet());
    let a = hd.addr().to_string();
    // Too large: answered on the headers alone (no body sent).
    let (st, _) = send(&a, "/v1/transfer/leaf", &format!("Content-Length: {}\r\nX-Yugen-Sha256: {}\r\n", BINARY_BODY_MAX + 1, "00".repeat(32)), b"");
    assert_eq!(st, 413);
    // No digest header: refused before reading.
    let (st, _) = send(&a, "/v1/transfer/leaf", "Content-Length: 400\r\n", b"");
    assert_eq!(st, 400);
    // A digest that does not match: refused, nothing submitted.
    let tx = vec![0x41u8; 400];
    let (st, v) = send(&a, "/v1/transfer/leaf", &format!("Content-Length: 400\r\nX-Yugen-Sha256: {}\r\n", "11".repeat(32)), &tx);
    assert_eq!(st, 400, "{v}");
    assert_eq!(api.transfer_status(&Hash32([0x41; 32])).unwrap(), TransferStatus::Unknown);
    // The digest in upper case is accepted.
    let h = hexs(&sha2::Sha256::digest(&tx)).to_uppercase();
    assert_eq!(send(&a, "/v1/transfer/leaf", &format!("Content-Length: 400\r\nX-Yugen-Sha256: {h}\r\n"), &tx).0, 200);
    hd.shutdown();
}

#[test]
fn same_per_client_limits() {
    // One pending transfer per client, counted across both routes.
    let (_, hd) = start(Config { pending_per_client: 1, ..wallet() });
    let a = hd.addr().to_string();
    assert_eq!(upload(&a, "leaf", &[0x51; 400]).0, 200);
    assert_eq!(upload(&a, "leaf", &[0x52; 400]).0, 429);
    assert_eq!(json_submit(&a, &[0x53; 400]).0, 429);
    hd.shutdown();
    // The rate bucket charges the submit cost on both routes.
    let rate = bundler_rpc::RateLimit { per_sec: 0.0, burst: 10.0, submit_cost: 10.0 };
    let (_, hd) = start(Config { rate: Some(rate), ..wallet() });
    let a = hd.addr().to_string();
    assert_eq!(upload(&a, "leaf", &[0x61; 400]).0, 200);
    assert_eq!(upload(&a, "leaf", &[0x62; 400]).0, 429);
    hd.shutdown();
}
