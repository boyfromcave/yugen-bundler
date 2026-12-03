//! JSON-RPC over HTTP for the bundler contract (docs/contract.md §1). One request per HTTP POST;
//! JSON-RPC 2.0 replies to a `"jsonrpc": "2.0"` request, the node's 1.0 shape (`result`, `error`,
//! `id`) otherwise, so a client written for the node's RPC works unchanged.
//! HTTP is `tiny_http` (decision BR-1). Each request runs on its own thread, so a
//! long-poll holds only its own thread; `max_inflight` bounds them.

pub mod mock;

use bundler_proto::{codes, limits, ApiError, BundlerApi, Hash32, SubmitTransfer, SubmitWork, TaskKind, TemplateRequest};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The open wallet listener's request-body cap: one leaf or deposit transaction hex-encoded plus
/// JSON framing. A leaf is about 1.41 MB (2.82 MB of hex); 3.5 MiB leaves room for a deposit's
/// inputs and nothing more (decision record docs/open-wallet-route.md).
pub const WALLET_BODY_MAX: usize = 3_670_016;

/// The methods the open wallet listener serves; every other method is `-32601` there.
pub const WALLET_METHODS: [&str; 2] = ["submittransfer", "gettransferstatus"];

/// A per-client token bucket: `burst` tokens, refilled at `per_sec`. Every request costs one token
/// before its body is read; `submittransfer` costs `submit_cost` in all.
#[derive(Debug, Clone, Copy)]
pub struct RateLimit {
    pub per_sec: f64,
    pub burst: f64,
    pub submit_cost: f64,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self { per_sec: 2.0, burst: 30.0, submit_cost: 10.0 }
    }
}

/// Clients tracked by the rate limiter at most; beyond it idle buckets are dropped, then the
/// least recently used one (a flood of new addresses never locks out new clients).
pub const RATE_CLIENTS_MAX: usize = 65_536;
/// The aggregate bucket of a network (an IPv6 /48, an IPv4 /24) holds this many clients' worth of
/// tokens: many addresses of one network share it.
pub const AGGREGATE_FACTOR: f64 = 8.0;
/// A transfer counts toward its client's pending cap for this long at most.
pub const PENDING_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct Config {
    pub body_max: usize,
    pub longpoll_max: Duration,
    pub max_inflight: usize,
    /// `user:password` for HTTP basic auth; `None` accepts every caller (tests, local sockets).
    pub auth: Option<String>,
    /// Served methods; `None` serves all. The open wallet listener serves [`WALLET_METHODS`].
    pub methods: Option<Vec<String>>,
    /// Per-client rate limit (`None`: none).
    pub rate: Option<RateLimit>,
    /// Transfers one client may have pending (admitted, not yet mined or dropped) at once; 0: no cap.
    pub pending_per_client: usize,
    /// Key clients by the last `X-Forwarded-For` entry (set by the proxy in front) instead of the
    /// socket peer. Only for a listener that the proxy alone can reach.
    pub trust_forwarded: bool,
    /// Requests one client may have in flight at once (0: no cap); a client also has at most one
    /// `submittransfer` in flight, so it holds at most one node-check slot.
    pub per_client_inflight: usize,
    /// The whole request body must arrive within this (checked between reads; the proxy's own
    /// timeouts end a client that stops sending entirely).
    pub body_deadline: Option<Duration>,
}

impl Config {
    /// The open wallet listener (decision record docs/open-wallet-route.md): no credential,
    /// [`WALLET_METHODS`] only, one transaction per body, rate- and pending-limited per client.
    pub fn wallet() -> Self {
        Self {
            body_max: WALLET_BODY_MAX,
            longpoll_max: Duration::ZERO,
            max_inflight: 16,
            auth: None,
            methods: Some(WALLET_METHODS.iter().map(|m| m.to_string()).collect()),
            rate: Some(RateLimit::default()),
            pending_per_client: 4,
            trust_forwarded: false,
            per_client_inflight: 2,
            body_deadline: Some(Duration::from_secs(30)),
        }
    }
}

/// A client's pending transfers and the admissions it has in progress (reserved slots).
#[derive(Default)]
struct Pending {
    nfs: Vec<(Hash32, Instant)>,
    reserved: usize,
}

/// The per-client state of a listener: rate buckets (client and network), pending transfers,
/// requests in flight.
#[derive(Default)]
struct Guards {
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    nets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    pending: Mutex<HashMap<IpAddr, Pending>>,
    /// (requests, submissions) in flight per client.
    active: Mutex<HashMap<IpAddr, (usize, usize)>>,
}

/// The client key: an IPv6 address by its /64 (one host usually holds a whole /64).
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// The network a client belongs to for the aggregate limit: an IPv6 /48, an IPv4 /24.
fn net_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
    }
}

/// Refill, then take `cost` (or, with `force`, take it anyway down to minus `burst`: a penalty).
fn bucket(b: &mut HashMap<IpAddr, (f64, Instant)>, key: IpAddr, per_sec: f64, burst: f64, cost: f64, force: bool) -> bool {
    let now = Instant::now();
    if !b.contains_key(&key) && b.len() >= RATE_CLIENTS_MAX {
        b.retain(|_, (t, at)| (*t + now.duration_since(*at).as_secs_f64() * per_sec) < burst);
        if b.len() >= RATE_CLIENTS_MAX {
            // Still full: the least recently used bucket goes.
            if let Some(old) = b.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k) {
                b.remove(&old);
            }
        }
    }
    let (tokens, at) = b.entry(key).or_insert((burst, now));
    *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * per_sec).min(burst);
    *at = now;
    if force {
        *tokens = (*tokens - cost).max(-burst);
        return true;
    }
    if *tokens < cost {
        return false;
    }
    *tokens -= cost;
    true
}

/// Releases a client's in-flight count on drop.
struct Active<'a> {
    g: &'a Guards,
    ip: IpAddr,
    submit: bool,
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        let mut a = self.g.active.lock().unwrap();
        if let Some(e) = a.get_mut(&self.ip) {
            e.0 -= 1;
            if self.submit {
                e.1 -= 1;
            }
            if e.0 == 0 {
                a.remove(&self.ip);
            }
        }
    }
}

/// A reserved pending slot; released on drop unless filled.
struct Reserved<'a> {
    g: &'a Guards,
    ip: IpAddr,
}
impl Reserved<'_> {
    fn fill(self, nf1: Hash32) {
        let mut p = self.g.pending.lock().unwrap();
        let e = p.entry(self.ip).or_default();
        e.reserved -= 1;
        e.nfs.push((nf1, Instant::now()));
        drop(p);
        std::mem::forget(self);
    }
}
impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        let mut p = self.g.pending.lock().unwrap();
        if let Some(e) = p.get_mut(&self.ip) {
            e.reserved -= 1;
            if e.reserved == 0 && e.nfs.is_empty() {
                p.remove(&self.ip);
            }
        }
    }
}

impl Guards {
    /// Take `cost` tokens from the client's bucket and its network's; false when either has too few.
    fn take(&self, ip: IpAddr, r: &RateLimit, cost: f64) -> bool {
        // Peek the network first so a refused request does not drain the client's own bucket.
        let mut n = self.nets.lock().unwrap();
        let (ps, bs) = (r.per_sec * AGGREGATE_FACTOR, r.burst * AGGREGATE_FACTOR);
        if !bucket(&mut n, net_key(ip), ps, bs, 0.0, false) || n[&net_key(ip)].0 < cost {
            return false;
        }
        if !bucket(&mut self.buckets.lock().unwrap(), ip, r.per_sec, r.burst, cost, false) {
            return false;
        }
        bucket(&mut n, net_key(ip), ps, bs, cost, false)
    }

    /// A penalty: `cost` tokens taken whatever the balance (a refused submission).
    fn charge(&self, ip: IpAddr, r: &RateLimit, cost: f64) {
        bucket(&mut self.buckets.lock().unwrap(), ip, r.per_sec, r.burst, cost, true);
    }

    /// One more request in flight for the client (and, for a submission, one more submission); None
    /// over the cap: `max` requests, one submission.
    fn enter(&self, ip: IpAddr, max: usize, submit: bool) -> Option<Active<'_>> {
        let mut a = self.active.lock().unwrap();
        let e = a.entry(ip).or_insert((0, 0));
        if (max > 0 && e.0 >= max) || (submit && e.1 >= 1) {
            if e.0 == 0 {
                a.remove(&ip);
            }
            return None;
        }
        e.0 += 1;
        if submit {
            e.1 += 1;
        }
        Some(Active { g: self, ip, submit })
    }

    /// Reserves one pending slot under the cap, atomically: the status of the client's transfers is
    /// read with no lock held, then the check and the reservation happen under one lock.
    fn reserve(&self, ip: IpAddr, api: &dyn BundlerApi, cap: usize) -> Option<Reserved<'_>> {
        let snapshot: Vec<Hash32> = self.pending.lock().unwrap().get(&ip).map(|e| e.nfs.iter().map(|x| x.0).collect()).unwrap_or_default();
        let settled: Vec<Hash32> = snapshot
            .into_iter()
            .filter(|nf1| !matches!(api.transfer_status(nf1), Ok(bundler_proto::TransferStatus::Pending | bundler_proto::TransferStatus::InBundleCandidate)))
            .collect();
        let mut p = self.pending.lock().unwrap();
        let e = p.entry(ip).or_default();
        e.nfs.retain(|(nf1, at)| at.elapsed() < PENDING_TTL && !settled.contains(nf1));
        if e.nfs.len() + e.reserved >= cap {
            if e.nfs.is_empty() && e.reserved == 0 {
                p.remove(&ip);
            }
            return None;
        }
        e.reserved += 1;
        Some(Reserved { g: self, ip })
    }
}

fn limited(m: &str) -> ApiError {
    ApiError::new(codes::BUSY, m)
}

impl Default for Config {
    fn default() -> Self {
        Self {
            body_max: limits::RPC_BODY_MAX,
            longpoll_max: Duration::from_millis(limits::LONGPOLL_MAX_MS),
            max_inflight: 64,
            auth: None,
            methods: None,
            rate: None,
            pending_per_client: 0,
            trust_forwarded: false,
            per_client_inflight: 0,
            body_deadline: None,
        }
    }
}

pub struct Handle {
    server: Arc<tiny_http::Server>,
    addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    /// Stop accepting; requests in flight finish on their own threads.
    pub fn shutdown(mut self) {
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

pub fn serve(bind: &str, api: Arc<dyn BundlerApi>, cfg: Config) -> std::io::Result<Handle> {
    let server = Arc::new(tiny_http::Server::http(bind).map_err(|e| std::io::Error::other(e.to_string()))?);
    let addr = server.server_addr().to_ip().ok_or_else(|| std::io::Error::other("not an IP socket"))?;
    let inflight = Arc::new(AtomicUsize::new(0));
    let guards = Arc::new(Guards::default());
    let cfg = Arc::new(cfg);
    let s = server.clone();
    let thread = std::thread::spawn(move || {
        for req in s.incoming_requests() {
            if inflight.fetch_add(1, Ordering::SeqCst) >= cfg.max_inflight {
                inflight.fetch_sub(1, Ordering::SeqCst);
                let _ = req.respond(tiny_http::Response::from_string("busy").with_status_code(503));
                continue;
            }
            let (api, cfg, inflight, guards) = (api.clone(), cfg.clone(), inflight.clone(), guards.clone());
            std::thread::spawn(move || {
                handle(req, &*api, &cfg, &guards);
                inflight.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(Handle { server, addr, thread: Some(thread) })
}

fn respond(req: tiny_http::Request, status: u16, body: Value) {
    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    let _ = req.respond(tiny_http::Response::from_string(body.to_string()).with_status_code(status).with_header(header));
}

fn envelope(v2: bool, id: Value, r: Result<Value, ApiError>) -> Value {
    match (v2, r) {
        (true, Ok(v)) => json!({"jsonrpc": "2.0", "result": v, "id": id}),
        (true, Err(e)) => json!({"jsonrpc": "2.0", "error": {"code": e.code, "message": e.message}, "id": id}),
        (false, Ok(v)) => json!({"result": v, "error": null, "id": id}),
        (false, Err(e)) => json!({"result": null, "error": {"code": e.code, "message": e.message}, "id": id}),
    }
}

/// The client's address: the socket peer, or the proxy's last `X-Forwarded-For` entry.
fn client_of(req: &tiny_http::Request, cfg: &Config) -> Option<IpAddr> {
    if cfg.trust_forwarded {
        let xff = req.headers().iter().find(|h| h.field.equiv("X-Forwarded-For"))?;
        return xff.value.as_str().rsplit(',').next()?.trim().parse().ok().map(client_key);
    }
    req.remote_addr().map(|a| client_key(a.ip()))
}

fn handle(mut req: tiny_http::Request, api: &dyn BundlerApi, cfg: &Config, guards: &Guards) {
    if *req.method() != tiny_http::Method::Post {
        return respond(req, 405, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "POST only"))));
    }
    let client = client_of(&req, cfg);
    if let Some(r) = &cfg.rate {
        // One token before the body is read; a client the proxy did not name is refused.
        if !client.is_some_and(|ip| guards.take(ip, r, 1.0)) {
            return respond(req, 429, envelope(true, Value::Null, Err(limited("rate-limited"))));
        }
    }
    // At most `per_client_inflight` requests of one client at once: one client cannot hold every
    // request thread with slow bodies.
    let _active = match client {
        Some(ip) if cfg.per_client_inflight > 0 => match guards.enter(ip, cfg.per_client_inflight, false) {
            Some(a) => Some(a),
            None => return respond(req, 429, envelope(true, Value::Null, Err(limited("too many requests in flight")))),
        },
        _ => None,
    };
    if let Some(auth) = &cfg.auth {
        let want = format!("Basic {}", base64(auth.as_bytes()));
        let ok = req.headers().iter().any(|h| h.field.equiv("Authorization") && h.value.as_str() == want);
        if !ok {
            return respond(req, 401, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "unauthorized"))));
        }
    }
    if req.body_length().is_some_and(|n| n > cfg.body_max) {
        return respond(req, 413, envelope(true, Value::Null, Err(ApiError::new(codes::TOO_LARGE, "body too large"))));
    }
    let mut body = Vec::new();
    let started = Instant::now();
    let mut reader = req.as_reader().take(cfg.body_max as u64 + 1);
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if cfg.body_deadline.is_some_and(|d| started.elapsed() > d) {
            return respond(req, 408, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, "body too slow"))));
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return respond(req, 400, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, "read error")))),
        }
    }
    if body.len() > cfg.body_max {
        return respond(req, 413, envelope(true, Value::Null, Err(ApiError::new(codes::TOO_LARGE, "body too large"))));
    }
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return respond(req, 400, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, e.to_string())))),
    };
    let Value::Object(obj) = &msg else {
        return respond(req, 400, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "one request object per call; no batches"))));
    };
    let v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let params = obj.get("params").cloned().unwrap_or(Value::Array(vec![]));
    if cfg.methods.as_ref().is_some_and(|m| !m.iter().any(|x| x == method)) {
        let e = ApiError::new(codes::METHOD_NOT_FOUND, format!("unknown method {method}"));
        return respond(req, if v2 { 200 } else { 404 }, envelope(v2, id, Err(e)));
    }
    let mut submit_slot = None;
    let mut reserved = None;
    if method == "submittransfer" {
        if let (Some(r), Some(ip)) = (&cfg.rate, client) {
            if !guards.take(ip, r, (r.submit_cost - 1.0).max(0.0)) {
                return respond(req, 429, envelope(v2, id, Err(limited("rate-limited"))));
            }
        }
        if let (true, Some(ip)) = (cfg.per_client_inflight > 0, client) {
            // One submission of a client at a time: it holds at most one node-check slot.
            match guards.enter(ip, 0, true) {
                Some(a) => submit_slot = Some(a),
                None => return respond(req, 429, envelope(v2, id, Err(limited("a submission is already in flight")))),
            }
        }
        if let (n @ 1.., Some(ip)) = (cfg.pending_per_client, client) {
            match guards.reserve(ip, api, n) {
                Some(slot) => reserved = Some(slot),
                None => return respond(req, 429, envelope(v2, id, Err(limited("too many pending transfers")))),
            }
        }
    }
    let result = dispatch(api, cfg, method, params);
    if method == "submittransfer" {
        if let (Ok(r), Some(ip)) = (&result, client) {
            // A new admission fills the reserved slot; a duplicate or a refusal releases it.
            if r["accepted"] == true && r["reason"].is_null() {
                if let (Some(nf1), Some(slot)) = (r["nf1"].as_str().and_then(Hash32::parse), reserved.take()) {
                    slot.fill(nf1);
                }
            } else if r["accepted"] == false && r["reason"] != "busy" {
                // A refused submission costs its client again: refusals are the expensive kind.
                if let Some(rl) = &cfg.rate {
                    guards.charge(ip, rl, rl.submit_cost);
                }
            }
        }
    }
    drop(reserved);
    drop(submit_slot);
    let status = match &result {
        Err(e) if !v2 && e.code == codes::METHOD_NOT_FOUND => 404,
        Err(_) if !v2 => 500,
        _ => 200,
    };
    respond(req, status, envelope(v2, id, result));
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::new(codes::INVALID_PARAMS, m)
}

fn from<T: DeserializeOwned>(v: Value, what: &str) -> Result<T, ApiError> {
    serde_json::from_value(v).map_err(|e| bad(format!("{what}: {e}")))
}

/// Positional `[x]` or the object itself.
fn single(params: Value) -> Value {
    match params {
        Value::Array(mut a) if a.len() == 1 => a.pop().unwrap(),
        p => p,
    }
}

/// A single string argument, positional or named `key`.
fn string_arg(params: Value, key: &str) -> Result<String, ApiError> {
    match single(params) {
        Value::String(s) => Ok(s),
        Value::Object(o) => o.get(key).and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad(format!("missing {key}"))),
        _ => Err(bad(format!("expected {key}"))),
    }
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(|e| ApiError::new(codes::INTERNAL, e.to_string()))
}

pub fn template_request(params: Value) -> Result<TemplateRequest, ApiError> {
    match params {
        Value::Object(_) => from(params, "getbundletemplate"),
        Value::Array(a) => {
            let mut req = TemplateRequest {
                payout: from(a.first().cloned().ok_or_else(|| bad("missing payout"))?, "payout")?,
                ..Default::default()
            };
            if let Some(k) = a.get(1).filter(|v| !v.is_null()) {
                req.kinds = Some(from::<Vec<TaskKind>>(k.clone(), "kinds")?);
            }
            if let Some(m) = a.get(2).filter(|v| !v.is_null()) {
                req.max_level = Some(from(m.clone(), "max_level")?);
            }
            if let Some(Value::Object(o)) = a.get(3) {
                req.longpollid = o.get("longpollid").and_then(Value::as_str).map(str::to_string);
                req.max_tasks = o.get("max_tasks").and_then(Value::as_u64).map(|n| n as u32);
                let slot = |k: &str| -> Result<Option<u8>, ApiError> {
                    o.get(k).filter(|v| !v.is_null()).map(|v| v.as_u64().filter(|n| (1..=255).contains(n)).map(|n| n as u8).ok_or_else(|| bad(format!("{k}: 1 to 255")))).transpose()
                };
                (req.slots, req.slots_a, req.slots_b) = (slot("slots")?, slot("slots_a")?, slot("slots_b")?);
                req.system_a = o.get("system_a").and_then(Value::as_bool);
                req.system_b = o.get("system_b").and_then(Value::as_bool);
            }
            if a.len() > 4 {
                return Err(bad("too many parameters"));
            }
            Ok(req)
        }
        _ => Err(bad("expected [payout, kinds, max_level, options] or an object")),
    }
}

pub fn dispatch(api: &dyn BundlerApi, cfg: &Config, method: &str, params: Value) -> Result<Value, ApiError> {
    match method {
        "submittransfer" => {
            let req: SubmitTransfer = from(single(params), "submittransfer")?;
            check_transfer(&req)?;
            to_value(api.submit_transfer(req)?)
        }
        "gettransferstatus" => {
            let s = string_arg(params, "nf1")?;
            let nf1 = Hash32::parse(&s).ok_or_else(|| bad("nf1: expected 32 bytes of hex"))?;
            to_value(api.transfer_status(&nf1)?)
        }
        "getbundletemplate" => {
            let req = template_request(params)?;
            if let Some(id) = &req.longpollid {
                if *id == api.longpoll_id() {
                    api.wait_tasks(id, cfg.longpoll_max);
                }
            }
            to_value(api.bundle_template(&req)?)
        }
        "submitbundlework" => {
            let p = match params {
                Value::Array(a) if a.len() > 1 => {
                    return Err(bad("submitbundlework takes one proof per call: [{task_id, proof | proof_url, ...}] (O-6)"))
                }
                p => single(p),
            };
            let req: SubmitWork = from(p, "submitbundlework")?;
            match (&req.proof, &req.proof_url, &req.proof_sha256) {
                (Some(p), None, _) => {
                    if p.0.len() > limits::PROOF_BYTES_MAX {
                        return Err(bad("proof longer than PROOF_BYTES_MAX"));
                    }
                }
                (None, Some(_), Some(_)) => {}
                (None, Some(_), None) => return Err(bad("proof_url needs proof_sha256")),
                _ => return Err(bad("exactly one of proof and proof_url")),
            }
            to_value(api.submit_work(req)?)
        }
        "getbundleinputs" => to_value(api.bundle_inputs(&string_arg(params, "task_id")?)?),
        "getbundlecandidate" => to_value(api.candidate_bundle()?),
        "getbundlecandidates" => {
            let max = match single(params) {
                Value::Null => 16,
                v => v.as_u64().ok_or_else(|| bad("expected [max]"))? as usize,
            };
            to_value(api.candidate_bundles(max.min(256))?)
        }
        "getbundlenotices" => {
            let (payout, after) = match single(params) {
                Value::Object(o) => (o.get("payout").cloned(), o.get("after").cloned()),
                Value::Array(a) if a.len() == 2 => (a.first().cloned(), a.get(1).cloned()),
                Value::String(s) => (Some(Value::String(s)), None),
                _ => return Err(bad("expected [payout, after] or {payout, after}")),
            };
            let payout: bundler_proto::Bytes = from(payout.ok_or_else(|| bad("missing payout"))?, "payout")?;
            let after = after.map_or(Ok(0), |v| v.as_u64().ok_or_else(|| bad("after: an integer")))?;
            to_value(api.notices(&payout, after)?)
        }
        "leavebundlework" => {
            let payout: bundler_proto::Bytes = from(Value::String(string_arg(params, "payout")?), "payout")?;
            to_value(api.leave(&payout)?)
        }
        _ => Err(ApiError::new(codes::METHOD_NOT_FOUND, format!("unknown method {method}"))),
    }
}

fn check_transfer(req: &SubmitTransfer) -> Result<(), ApiError> {
    match req {
        SubmitTransfer::Leaf { tx } | SubmitTransfer::Deposit { tx } if tx.0.is_empty() => Err(bad("empty tx")),
        SubmitTransfer::Bundle { transfer, proof_a, proof_b } => {
            if transfer.0.len() < limits::TRANSFER_BYTES_MIN || transfer.0.len() > limits::TRANSFER_BYTES_MAX {
                return Err(bad("transfer length out of range"));
            }
            if proof_a.0.is_empty() || proof_b.0.is_empty() || proof_a.0.len() > limits::PROOF_BYTES_MAX || proof_b.0.len() > limits::PROOF_BYTES_MAX {
                return Err(bad("proof length out of range"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}
