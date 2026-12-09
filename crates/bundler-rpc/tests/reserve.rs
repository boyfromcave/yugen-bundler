//! Reserve-then-upload (docs/arrival-path.md §6): the record first, the cheap checks, a short-lived
//! reservation; then the upload, refused before it is read without a valid reservation, with the
//! wrong size or the wrong digest.

use bundler_proto::*;
use bundler_rpc::{mock::MockApi, serve, Config, Handle, RateLimit, ReserveConfig};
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

fn wallet(rc: ReserveConfig) -> Config {
    Config { rate: None, pending_per_client: 0, reserve: Some(rc), ..Config::wallet() }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Sends a head and up to `body` bytes; the server may answer before reading them.
fn send(addr: &str, path: &str, extra: &str, body: &[u8]) -> (u16, Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.write_all(format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n{extra}\r\n").as_bytes()).unwrap();
    let _ = s.write_all(body);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let at = text.find("\r\n\r\n").unwrap() + 4;
    (status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null))
}

/// A mock transaction: the record is its first 64 bytes, the "proofs" the rest.
fn tx(b: u8) -> Vec<u8> {
    vec![b; 400]
}

fn reserve(addr: &str, tx: &[u8]) -> (u16, Value) {
    let body = json!({"route": "leaf", "record": hexs(&tx[..64]), "proof_len": [100, 200], "size": tx.len(), "sha256": hexs(&sha2::Sha256::digest(tx))}).to_string();
    send(addr, "/v1/reserve", &format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()), body.as_bytes())
}

fn upload(addr: &str, path: &str, tx: &[u8]) -> (u16, Value) {
    send(addr, path, &format!("Content-Type: application/octet-stream\r\nContent-Length: {}\r\n", tx.len()), tx)
}

#[test]
fn reserve_then_upload_admits() {
    let (api, hd) = start(wallet(ReserveConfig::default()));
    let a = hd.addr().to_string();
    let t = tx(0x31);
    let (st, v) = reserve(&a, &t);
    assert_eq!(st, 200, "{v}");
    let r = &v["result"];
    assert_eq!(r["accepted"], true);
    assert_eq!(r["nf1"], Hash32([0x31; 32]).to_string());
    assert_eq!(api.transfer_status(&Hash32([0x31; 32])).unwrap(), TransferStatus::Unknown, "nothing admitted on a reservation");
    let (st, v) = upload(&a, r["upload"].as_str().unwrap(), &t);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["result"]["accepted"], true);
    assert!(v["result"]["reason"].is_null());
    // Used once.
    assert_eq!(upload(&a, r["upload"].as_str().unwrap(), &t).0, 404);
    // Held now: a new reservation for it is refused by the cheap checks.
    assert_eq!(reserve(&a, &t).1["result"]["reason"], "duplicate");
    hd.shutdown();
}

#[test]
fn cheap_check_refusals_and_one_reservation_per_nf1() {
    let (_, hd) = start(wallet(ReserveConfig { per_client: 4, ..Default::default() }));
    let a = hd.addr().to_string();
    let (_, v) = reserve(&a, &tx(0xfe));
    assert_eq!((v["result"]["accepted"].clone(), v["result"]["reason"].clone()), (json!(false), json!("fee-too-low")));
    let t = tx(0x41);
    assert_eq!(reserve(&a, &t).1["result"]["accepted"], true);
    // The same nf_1 again (a double spend or a second copy) while the first reservation lives.
    let mut other = t.clone();
    other[100] = 9;
    let body = json!({"route": "leaf", "record": hexs(&other[..64]), "proof_len": [100, 200], "size": other.len(), "sha256": hexs(&sha2::Sha256::digest(&other))}).to_string();
    let (_, v) = send(&a, "/v1/reserve", &format!("Content-Length: {}\r\n", body.len()), body.as_bytes());
    assert_eq!(v["result"]["reason"], "conflict");
    // A size that cannot hold the declared proofs.
    let body = json!({"route": "leaf", "record": hexs(&t[..64]), "proof_len": [1000, 2000], "size": 400, "sha256": hexs(&[0; 32])}).to_string();
    let (st, v) = send(&a, "/v1/reserve", &format!("Content-Length: {}\r\n", body.len()), body.as_bytes());
    assert_eq!(st, 400);
    assert!(v["error"].is_object());
    hd.shutdown();
}

#[test]
fn uploads_refused_before_reading() {
    let (api, hd) = start(wallet(ReserveConfig::default()));
    let a = hd.addr().to_string();
    // No reservation.
    assert_eq!(upload(&a, &format!("/v1/upload/{}", "00".repeat(16)), &tx(1)).0, 404);
    // The wrong size: refused on the headers, and the reservation is spent.
    let t = tx(0x51);
    let (_, v) = reserve(&a, &t);
    let path = v["result"]["upload"].as_str().unwrap().to_string();
    assert_eq!(send(&a, &path, "Content-Length: 399\r\n", b"").0, 400);
    assert_eq!(upload(&a, &path, &t).0, 404);
    // The wrong digest declared: refused on the headers.
    let (_, v) = reserve(&a, &t);
    let path = v["result"]["upload"].as_str().unwrap().to_string();
    assert_eq!(send(&a, &path, &format!("Content-Length: 400\r\nX-Yugen-Sha256: {}\r\n", "22".repeat(32)), b"").0, 400);
    // Other bytes of the reserved size: read, then refused on the digest, nothing submitted.
    let (_, v) = reserve(&a, &t);
    let path = v["result"]["upload"].as_str().unwrap().to_string();
    assert_eq!(upload(&a, &path, &tx(0x52)).0, 400);
    assert_eq!(api.transfer_status(&Hash32([0x52; 32])).unwrap(), TransferStatus::Unknown);
    hd.shutdown();
}

#[test]
fn reservations_expire_and_are_capped() {
    let (_, hd) = start(wallet(ReserveConfig { ttl: Duration::from_millis(100), max: 8, per_client: 2 }));
    let a = hd.addr().to_string();
    let p1 = reserve(&a, &tx(0x61)).1["result"]["upload"].as_str().unwrap().to_string();
    assert_eq!(reserve(&a, &tx(0x62)).1["result"]["accepted"], true);
    // A third from the same client: over its cap.
    assert_eq!(reserve(&a, &tx(0x63)).0, 429);
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(upload(&a, &p1, &tx(0x61)).0, 404, "expired");
    assert_eq!(reserve(&a, &tx(0x63)).1["result"]["accepted"], true);
    hd.shutdown();
    // Off by default: the paths are not served (read as JSON-RPC: a parse error).
    let (_, hd) = start(Config { rate: None, pending_per_client: 0, ..Config::wallet() });
    assert!(reserve(&hd.addr().to_string(), &tx(0x71)).1["result"]["reservation"].is_null());
    hd.shutdown();
}

#[test]
fn a_refused_reservation_costs_the_submit_cost() {
    let rate = RateLimit { per_sec: 0.0, burst: 11.0, submit_cost: 10.0 };
    let (_, hd) = start(Config { rate: Some(rate), ..wallet(ReserveConfig::default()) });
    let a = hd.addr().to_string();
    assert_eq!(reserve(&a, &tx(0xfe)).1["result"]["reason"], "fee-too-low");
    assert_eq!(reserve(&a, &tx(0x81)).0, 429);
    hd.shutdown();
}

#[test]
fn the_pending_cap_counts_reservations_and_bad_requests_are_400() {
    let (_, hd) = start(Config { pending_per_client: 1, ..wallet(ReserveConfig::default()) });
    let a = hd.addr().to_string();
    let p = reserve(&a, &tx(0x91)).1["result"]["upload"].as_str().unwrap().to_string();
    // One pending slot: taken by the live reservation.
    assert_eq!(reserve(&a, &tx(0x92)).0, 429);
    assert_eq!(upload(&a, &p, &tx(0x91)).0, 200);
    // Now held as a pending transfer: still no room.
    assert_eq!(reserve(&a, &tx(0x93)).0, 429);
    let body = json!({"route": "bundle"}).to_string();
    assert_eq!(send(&a, "/v1/reserve", &format!("Content-Length: {}\r\n", body.len()), body.as_bytes()).0, 400);
    let body = json!({"route": "leaf", "record": hexs(&[1; 64]), "proof_len": [u64::MAX, 2], "size": 400, "sha256": hexs(&[0; 32])}).to_string();
    assert_eq!(send(&a, "/v1/reserve", &format!("Content-Length: {}\r\n", body.len()), body.as_bytes()).0, 400);
    hd.shutdown();
}
