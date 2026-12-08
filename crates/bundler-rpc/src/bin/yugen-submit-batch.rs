//! Submits a directory of `{route, tx}` JSON files to a bundler's credentialed listener with
//! `submittransfers` (contract §2.1a), split into calls by item count and body size, several calls
//! at once; prints every item's reply and the timings.
//!
//!     yugen-submit-batch --addr 127.0.0.1:18240 --auth user:pass --dir <dir> \
//!         [--path /] [--batch 128] [--body-max 33554432] [--parallel 4] [--timeout-s 900]
//!
//! Files are read in name order (`*.json`, one `{"route": "leaf"|"deposit", "tx": "<hex>"}` each).
//! A call holds at most `--batch` items and `--body-max` bytes (the server's `--batch-max` and
//! `--batch-body-max`); `--parallel` calls are in flight at once, so every item reaches the bundler
//! together and its `--batch-checks` slots, not this client, set the pace. Output, one line an item:
//! `<file> <call> <nf1> <route> accepted|refused|error <reason> <call ms>`; then a summary line.
//! Exit status 0 when every call answered (whatever the items' verdicts), 1 otherwise.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// JSON framing a call adds around its items (envelope, commas), with room to spare.
const FRAME: usize = 256;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let num = |k: &str, d: usize| get(k).map_or(d, |v| v.parse().unwrap_or_else(|_| die(k)));
    let addr = get("--addr").unwrap_or_else(|| die("--addr host:port"));
    let dir = get("--dir").unwrap_or_else(|| die("--dir"));
    let auth = get("--auth");
    let path = get("--path").unwrap_or_else(|| "/".into());
    let batch = num("--batch", bundler_rpc::BATCH_MAX).max(1);
    let body_max = num("--body-max", bundler_rpc::BATCH_BODY_MAX);
    let parallel = num("--parallel", 4).max(1);
    let timeout = Duration::from_secs(num("--timeout-s", 900) as u64);

    let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap_or_else(|e| die(&e.to_string())).filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    let items: Vec<(String, String)> = files
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).unwrap_or_else(|e| die(&format!("{}: {e}", p.display())));
            let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| die(&format!("{}: {e}", p.display())));
            if v.get("route").is_none() || v.get("tx").is_none() {
                die(&format!("{}: expected {{route, tx}}", p.display()));
            }
            (p.file_name().unwrap().to_string_lossy().into_owned(), v.to_string())
        })
        .collect();
    if items.is_empty() {
        die("no *.json files");
    }
    let calls = split(&items, batch, body_max);
    eprintln!("{} items in {} calls (at most {batch} items, {body_max} bytes a call), {parallel} at once", items.len(), calls.len());

    let t0 = Instant::now();
    let queue = Arc::new(Mutex::new(calls.into_iter().enumerate()));
    let results = Arc::new(Mutex::new(Vec::new()));
    let threads: Vec<_> = (0..parallel)
        .map(|_| {
            let (queue, results, addr, path, auth) = (queue.clone(), results.clone(), addr.clone(), path.clone(), auth.clone());
            std::thread::spawn(move || loop {
                let Some((c, chunk)) = queue.lock().unwrap().next() else { break };
                let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":{c},\"method\":\"submittransfers\",\"params\":[{}]}}", chunk.iter().map(|(_, j)| j.as_str()).collect::<Vec<_>>().join(","));
                let start = t0.elapsed();
                let r = post(&addr, &path, auth.as_deref(), body.as_bytes(), timeout);
                results.lock().unwrap().push((c, chunk, start, t0.elapsed(), r));
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    let wall = t0.elapsed();

    let mut results = Arc::try_unwrap(results).ok().unwrap().into_inner().unwrap();
    results.sort_by_key(|r| r.0);
    let (mut ok, mut refused, mut errors, mut failed_calls) = (0, 0, 0, 0);
    for (c, chunk, start, end, r) in &results {
        let ms = (*end - *start).as_millis();
        let replies = match r {
            Ok((200, v)) if v["result"].is_array() => v["result"].as_array().unwrap().clone(),
            Ok((st, v)) => {
                failed_calls += 1;
                eprintln!("call {c}: HTTP {st} {}", v.get("error").unwrap_or(v));
                vec![json!({"error": {"message": format!("HTTP {st}")}}); chunk.len()]
            }
            Err(e) => {
                failed_calls += 1;
                eprintln!("call {c}: {e}");
                vec![json!({"error": {"message": e}}); chunk.len()]
            }
        };
        for ((file, _), rep) in chunk.iter().zip(replies.iter()) {
            let (verdict, reason) = if let Some(e) = rep.get("error") {
                errors += 1;
                ("error", e["message"].as_str().unwrap_or("").to_string())
            } else if rep["accepted"] == true {
                ok += 1;
                ("accepted", rep["reason"].as_str().unwrap_or("-").to_string())
            } else {
                refused += 1;
                ("refused", rep["reason"].as_str().unwrap_or("-").to_string())
            };
            println!("{file} {c} {} {} {verdict} {reason} {ms}", rep["nf1"].as_str().unwrap_or("-"), rep["route"].as_str().unwrap_or("-"));
        }
    }
    let n = items.len();
    println!("summary: {n} items, {ok} accepted, {refused} refused, {errors} errors, {} calls ({failed_calls} failed), {:.2} s, {:.2} items/s", results.len(), wall.as_secs_f64(), n as f64 / wall.as_secs_f64().max(1e-9));
    std::process::exit(if failed_calls == 0 { 0 } else { 1 });
}

/// Items into calls: at most `batch` items and `body_max` bytes each (an item alone over the cap
/// still gets a call of its own, which the server refuses with 413).
fn split(items: &[(String, String)], batch: usize, body_max: usize) -> Vec<Vec<(String, String)>> {
    let mut calls: Vec<Vec<(String, String)>> = Vec::new();
    let mut size = FRAME;
    for it in items {
        let len = it.1.len() + 1;
        match calls.last_mut() {
            Some(c) if c.len() < batch && size + len <= body_max => {
                c.push(it.clone());
                size += len;
            }
            _ => {
                calls.push(vec![it.clone()]);
                size = FRAME + len;
            }
        }
    }
    calls
}

/// One HTTP/1.1 POST, `Connection: close`; the status and the JSON body.
fn post(addr: &str, path: &str, auth: Option<&str>, body: &[u8], timeout: Duration) -> Result<(u16, Value), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let auth = auth.map_or(String::new(), |a| format!("Authorization: Basic {}\r\n", bundler_rpc::base64(a.as_bytes())));
    let head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{auth}\r\n", body.len());
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let status = text.split(' ').nth(1).and_then(|x| x.parse().ok()).ok_or("no HTTP status")?;
    let at = text.find("\r\n\r\n").ok_or("no HTTP body")? + 4;
    Ok((status, serde_json::from_str(&text[at..]).unwrap_or(Value::Null)))
}

fn die(m: &str) -> ! {
    eprintln!("yugen-submit-batch: {m}");
    std::process::exit(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_by_count_and_bytes() {
        let items: Vec<(String, String)> = (0..10).map(|i| (format!("{i}"), "x".repeat(99))).collect();
        assert_eq!(split(&items, 4, 1 << 20).iter().map(Vec::len).collect::<Vec<_>>(), vec![4, 4, 2]);
        // 100 bytes an item, frame 256: three fit under 600 bytes.
        assert_eq!(split(&items, 128, 600).iter().map(Vec::len).collect::<Vec<_>>(), vec![3, 3, 3, 1]);
        // An item alone over the cap still gets its call.
        assert_eq!(split(&items[..2], 128, 10).len(), 2);
    }
}
