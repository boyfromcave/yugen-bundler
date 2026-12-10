//! JSON-RPC over HTTP for the bundler contract (docs/contract.md §1). One request per HTTP POST;
//! JSON-RPC 2.0 replies to a `"jsonrpc": "2.0"` request, the node's 1.0 shape (`result`, `error`,
//! `id`) otherwise, so a client written for the node's RPC works unchanged.
//! HTTP is `tiny_http` (decision BR-1). Each request runs on its own thread, so a
//! long-poll holds only its own thread; `max_inflight` bounds them.

pub mod mock;

use bundler_proto::{codes, limits, ApiError, BundlerApi, Hash32, SubmitTransfer, SubmitWork, TaskKind, TemplateRequest, TransferStatus};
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

/// `submittransfers` items a call at most, by default (`--batch-max`).
pub const BATCH_MAX: usize = 128;

/// The request-body cap of a `submittransfers` call, by default (`--batch-body-max`): 32 MiB, about
/// eleven leaves of 1.41 MB (2.82 MB of hex each). A call holds its body, the parsed JSON and the
/// decoded bytes at once (about three times the body), so the cap bounds one call's memory near
/// 100 MB; a client splits a larger batch by bytes (decision record docs/batch-submit.md). Every
/// other method keeps `body_max`.
/// `submittransfers` calls in progress at once, by default (`--batch-inflight`); one more is
/// answered HTTP 503 `busy`. A call holds about four times its body while it runs.
pub const BATCH_INFLIGHT: usize = 4;

pub const BATCH_BODY_MAX: usize = 32 << 20;

/// The binary upload route's body cap (docs/arrival-path.md §5): one leaf or deposit transaction
/// as raw bytes. Both wallet proofs at their consensus maxima (719,116 + 817,736 bytes) plus the
/// record, envelope and a deposit's inputs fit in 1.75 MiB.
pub const BINARY_BODY_MAX: usize = 1_835_008;

/// The binary upload paths: `POST /v1/transfer/leaf` and `POST /v1/transfer/deposit`.
pub const BINARY_PATH: &str = "/v1/transfer/";

/// The header carrying the SHA-256 of a binary body (64 hex digits, either case).
pub const SHA256_HEADER: &str = "X-Yugen-Sha256";

/// Reserve-then-upload paths (docs/arrival-path.md §6).
pub const RESERVE_PATH: &str = "/v1/reserve";
pub const UPLOAD_PATH: &str = "/v1/upload/";
/// A reservation request's body cap: a record (about 2 KB, more with a deposit's inputs) in hex.
pub const RESERVE_BODY_MAX: usize = 64 * 1024;

/// Reserve-then-upload settings (docs/arrival-path.md §6).
#[derive(Debug, Clone, Copy)]
pub struct ReserveConfig {
    /// A reservation's life: the upload must start within it.
    pub ttl: Duration,
    /// Live reservations at most, across every client.
    pub max: usize,
    /// Live reservations of one client at most.
    pub per_client: usize,
}

impl Default for ReserveConfig {
    fn default() -> Self {
        Self { ttl: Duration::from_secs(60), max: 1024, per_client: 2 }
    }
}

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
    /// A socket read and write timeout. Set, the listener is served by this crate's own minimal
    /// HTTP/1.1 server (one request a connection, `Content-Length` bodies only), whose sockets carry
    /// it: a client that sends its headers and then nothing is dropped and its slot freed. `None`:
    /// `tiny_http`, which sets no socket timeouts.
    pub read_timeout: Option<Duration>,
    /// `submittransfers` items a call at most; 0: the method is not served. Served only with
    /// `auth` set (the credentialed listener), never on the open wallet listener.
    pub batch_max: usize,
    /// The body cap of a `submittransfers` call (other methods keep `body_max`).
    pub batch_body_max: usize,
    /// `submittransfers` calls in progress at once at most; more answer 503 `busy`.
    pub batch_inflight: usize,
    /// Serve the binary upload route (docs/arrival-path.md §5) beside JSON-RPC; off by default.
    pub binary_upload: bool,
    /// The binary route's body cap.
    pub binary_body_max: usize,
    /// Serve reserve-then-upload (docs/arrival-path.md §6); `None` (the default): not served.
    pub reserve: Option<ReserveConfig>,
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
            read_timeout: Some(Duration::from_secs(10)),
            batch_max: 0,
            batch_body_max: 0,
            batch_inflight: 0,
            binary_upload: false,
            binary_body_max: BINARY_BODY_MAX,
            reserve: None,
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
    reservations: Mutex<Reservations>,
    buckets: Mutex<Lru>,
    nets: Mutex<Lru>,
    /// Submissions in flight per network (IPv6 /48, IPv4 /24): one, so one network never holds
    /// more than one node-check slot.
    net_submits: Mutex<HashMap<IpAddr, usize>>,
    pending: Mutex<HashMap<IpAddr, Pending>>,
    /// (requests, submissions) in flight per client.
    active: Mutex<HashMap<IpAddr, (usize, usize)>>,
    /// `submittransfers` calls in progress.
    batches: AtomicUsize,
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

/// Rate buckets by key, least recently used out first when full: O(1) per request (a hash map
/// into a doubly linked list kept in a slab).
struct Lru {
    map: HashMap<IpAddr, usize>,
    slots: Vec<Slot>,
    head: usize,
    tail: usize,
    cap: usize,
}

struct Slot {
    key: IpAddr,
    val: (f64, Instant),
    prev: usize,
    next: usize,
}

const NIL: usize = usize::MAX;

impl Default for Lru {
    fn default() -> Self {
        Self::new(RATE_CLIENTS_MAX)
    }
}

impl Lru {
    fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), slots: Vec::new(), head: NIL, tail: NIL, cap: cap.max(1) }
    }
    fn unlink(&mut self, i: usize) {
        let (p, n) = (self.slots[i].prev, self.slots[i].next);
        if p == NIL { self.head = n } else { self.slots[p].next = n }
        if n == NIL { self.tail = p } else { self.slots[n].prev = p }
    }
    fn push_front(&mut self, i: usize) {
        self.slots[i].prev = NIL;
        self.slots[i].next = self.head;
        if self.head != NIL {
            self.slots[self.head].prev = i;
        }
        self.head = i;
        if self.tail == NIL {
            self.tail = i;
        }
    }
    /// The key's value, made most recent; a new key starts at `init`, taking the least recently
    /// used slot when the table is full.
    fn entry(&mut self, key: IpAddr, init: (f64, Instant)) -> &mut (f64, Instant) {
        let i = match self.map.get(&key) {
            Some(&i) => {
                self.unlink(i);
                i
            }
            None if self.slots.len() < self.cap => {
                self.slots.push(Slot { key, val: init, prev: NIL, next: NIL });
                self.map.insert(key, self.slots.len() - 1);
                self.slots.len() - 1
            }
            None => {
                let i = self.tail;
                self.unlink(i);
                self.map.remove(&self.slots[i].key);
                self.slots[i].key = key;
                self.slots[i].val = init;
                self.map.insert(key, i);
                i
            }
        };
        self.push_front(i);
        &mut self.slots[i].val
    }
    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Refill the key's bucket; then, when it holds `cost`, take it (or, with `force`, take it anyway,
/// down to minus `burst`: a penalty). Returns whether it held `cost`.
fn bucket(b: &mut Lru, key: IpAddr, per_sec: f64, burst: f64, cost: f64, take: bool, force: bool) -> bool {
    let now = Instant::now();
    let (tokens, at) = b.entry(key, (burst, now));
    *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * per_sec).min(burst);
    *at = now;
    if force {
        *tokens = (*tokens - cost).max(-burst);
        return true;
    }
    if *tokens < cost {
        return false;
    }
    if take {
        *tokens -= cost;
    }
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
        if self.submit {
            let mut ns = self.g.net_submits.lock().unwrap();
            if let Some(c) = ns.get_mut(&net_key(self.ip)) {
                *c -= 1;
                if *c == 0 {
                    ns.remove(&net_key(self.ip));
                }
            }
        }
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
    /// Take `cost` tokens from the client's bucket and its network's; false when either has too few
    /// (then neither is charged).
    fn take(&self, ip: IpAddr, r: &RateLimit, cost: f64) -> bool {
        let (ps, bs) = (r.per_sec * AGGREGATE_FACTOR, r.burst * AGGREGATE_FACTOR);
        let (mut n, mut b) = (self.nets.lock().unwrap(), self.buckets.lock().unwrap());
        if !bucket(&mut n, net_key(ip), ps, bs, cost, false, false) || !bucket(&mut b, ip, r.per_sec, r.burst, cost, false, false) {
            return false;
        }
        bucket(&mut n, net_key(ip), ps, bs, cost, true, false) && bucket(&mut b, ip, r.per_sec, r.burst, cost, true, false)
    }

    /// A penalty: `cost` tokens taken whatever the balance (a refused submission).
    fn charge(&self, ip: IpAddr, r: &RateLimit, cost: f64) {
        bucket(&mut self.buckets.lock().unwrap(), ip, r.per_sec, r.burst, cost, true, true);
    }

    /// One more request in flight for the client (and, for a submission, one more submission); None
    /// over the cap: `max` requests, one submission.
    fn enter(&self, ip: IpAddr, max: usize, submit: bool) -> Option<Active<'_>> {
        if submit {
            let mut ns = self.net_submits.lock().unwrap();
            let c = ns.entry(net_key(ip)).or_insert(0);
            if *c >= 1 {
                return None;
            }
            *c += 1;
        }
        let release_net = |g: &Guards| {
            let mut ns = g.net_submits.lock().unwrap();
            if let Some(c) = ns.get_mut(&net_key(ip)) {
                *c -= 1;
                if *c == 0 {
                    ns.remove(&net_key(ip));
                }
            }
        };
        let mut a = self.active.lock().unwrap();
        let e = a.entry(ip).or_insert((0, 0));
        if (max > 0 && e.0 >= max) || (submit && e.1 >= 1) {
            if e.0 == 0 {
                a.remove(&ip);
            }
            drop(a);
            if submit {
                release_net(self);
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
            .filter(|nf1| !matches!(api.transfer_status(nf1), Ok(bundler_proto::TransferStatus::Pending { .. } | bundler_proto::TransferStatus::InBundleCandidate)))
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
            read_timeout: None,
            batch_max: BATCH_MAX,
            batch_body_max: BATCH_BODY_MAX,
            batch_inflight: BATCH_INFLIGHT,
            binary_upload: false,
            binary_body_max: BINARY_BODY_MAX,
            reserve: None,
        }
    }
}

pub struct Handle {
    stop: Arc<dyn Fn() + Send + Sync>,
    addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    /// Stop accepting; requests in flight finish on their own threads.
    pub fn shutdown(mut self) {
        (self.stop)();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        (self.stop)();
    }
}

/// One HTTP request, from `tiny_http` or from this crate's own server.
trait HttpReq {
    fn is_post(&self) -> bool;
    /// The request target's path (no query).
    fn path(&self) -> String;
    fn header(&self, name: &str) -> Option<String>;
    fn remote(&self) -> Option<IpAddr>;
    fn body_len(&self) -> Option<usize>;
    fn reader(&mut self) -> &mut dyn Read;
    fn respond(self, status: u16, body: Value);
    /// Whether the client's in-flight slot was already taken (by its socket peer, before the head).
    fn counted(&self) -> bool {
        false
    }
}

impl HttpReq for tiny_http::Request {
    fn is_post(&self) -> bool {
        *self.method() == tiny_http::Method::Post
    }
    fn path(&self) -> String {
        self.url().split('?').next().unwrap_or("").to_string()
    }
    fn header(&self, name: &str) -> Option<String> {
        self.headers().iter().find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name)).map(|h| h.value.as_str().to_string())
    }
    fn remote(&self) -> Option<IpAddr> {
        self.remote_addr().map(|a| a.ip())
    }
    fn body_len(&self) -> Option<usize> {
        self.body_length()
    }
    fn reader(&mut self) -> &mut dyn Read {
        self.as_reader()
    }
    fn respond(self, status: u16, body: Value) {
        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
        let _ = tiny_http::Request::respond(self, tiny_http::Response::from_string(body.to_string()).with_status_code(status).with_header(header));
    }
}

pub fn serve(bind: &str, api: Arc<dyn BundlerApi>, cfg: Config) -> std::io::Result<Handle> {
    if cfg.read_timeout.is_some() {
        return serve_own(bind, api, cfg);
    }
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
    let srv = server.clone();
    Ok(Handle { stop: Arc::new(move || srv.unblock()), addr, thread: Some(thread) })
}

/// A request on this crate's own server: headers parsed, the body behind `Content-Length`.
struct OwnReq {
    post: bool,
    path: String,
    headers: Vec<(String, String)>,
    peer: Option<IpAddr>,
    len: Option<usize>,
    body: std::io::Take<std::io::BufReader<Deadline>>,
    out: std::net::TcpStream,
    counted: bool,
}

/// A socket reader with a total deadline: each read waits at most until `end` (a client that drips
/// its head a byte at a time is cut off there, not reset by every byte).
struct Deadline {
    s: std::net::TcpStream,
    end: std::rc::Rc<std::cell::Cell<Instant>>,
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.end.get().saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline"));
        }
        self.s.set_read_timeout(Some(left))?;
        self.s.read(buf)
    }
}

impl HttpReq for OwnReq {
    fn is_post(&self) -> bool {
        self.post
    }
    fn path(&self) -> String {
        self.path.clone()
    }
    fn header(&self, name: &str) -> Option<String> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
    }
    fn remote(&self) -> Option<IpAddr> {
        self.peer
    }
    fn body_len(&self) -> Option<usize> {
        self.len
    }
    fn reader(&mut self) -> &mut dyn Read {
        &mut self.body
    }
    fn respond(mut self, status: u16, body: Value) {
        write_reply(&mut self.out, status, &body.to_string());
    }
    fn counted(&self) -> bool {
        self.counted
    }
}

fn write_reply(out: &mut std::net::TcpStream, status: u16, body: &str) {
    use std::io::Write;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let _ = out.write_all(format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
    let _ = out.flush();
}

/// The longest request head (request line and headers) read.
const HEAD_MAX: u64 = 16 * 1024;

/// Reads the request head off `stream`; None on a timeout, a closed or malformed head.
/// A parsed request head: POST or not, the headers, the reader positioned at the body.
type Head = (bool, String, Vec<(String, String)>, std::io::BufReader<Deadline>);

/// Reads the request head before `end`.
fn read_head(stream: &std::net::TcpStream, end: std::rc::Rc<std::cell::Cell<Instant>>) -> Option<Head> {
    use std::io::BufRead;
    let mut r = std::io::BufReader::new(Deadline { s: stream.try_clone().ok()?, end });
    let mut head = (&mut r).take(HEAD_MAX);
    let mut line = String::new();
    head.read_line(&mut line).ok()?;
    let post = line.starts_with("POST ");
    if !line.ends_with('\n') {
        return None;
    }
    let path = line.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    loop {
        line.clear();
        if head.read_line(&mut line).ok()? == 0 || !line.ends_with('\n') {
            return None;
        }
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':')?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Some((post, path, headers, r))
}

/// This crate's own server: socket read and write timeouts, one request a connection.
fn serve_own(bind: &str, api: Arc<dyn BundlerApi>, cfg: Config) -> std::io::Result<Handle> {
    let listener = std::net::TcpListener::bind(bind)?;
    let addr = listener.local_addr()?;
    let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inflight = Arc::new(AtomicUsize::new(0));
    let guards = Arc::new(Guards::default());
    let cfg = Arc::new(cfg);
    let st = stopped.clone();
    let thread = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if st.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = conn else { continue };
            let _ = stream.set_read_timeout(cfg.read_timeout);
            let _ = stream.set_write_timeout(cfg.read_timeout);
            if inflight.fetch_add(1, Ordering::SeqCst) >= cfg.max_inflight {
                inflight.fetch_sub(1, Ordering::SeqCst);
                write_reply(&mut stream, 503, "\"busy\"");
                continue;
            }
            let (api, cfg, inflight, guards) = (api.clone(), cfg.clone(), inflight.clone(), guards.clone());
            std::thread::spawn(move || {
                let peer = stream.peer_addr().ok().map(|a| client_key(a.ip()));
                // Without a proxy in front the socket peer is the client: its in-flight slot is
                // taken before the head is read, so one address cannot hold many sockets in it.
                let pre = match peer {
                    Some(ip) if !cfg.trust_forwarded && cfg.per_client_inflight > 0 => match guards.enter(ip, cfg.per_client_inflight, false) {
                        Some(a) => Some(a),
                        None => {
                            write_reply(&mut stream, 429, "\"too many requests in flight\"");
                            inflight.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                    },
                    _ => None,
                };
                // The whole head within the read timeout from accept; then the body gets the body
                // deadline (or the read timeout again) from there.
                let rt = cfg.read_timeout.unwrap_or(Duration::from_secs(10));
                let end = std::rc::Rc::new(std::cell::Cell::new(Instant::now() + rt));
                if let Some((post, path, headers, r)) = read_head(&stream, end.clone()) {
                    end.set(Instant::now() + cfg.body_deadline.unwrap_or(rt).max(rt));
                    let len = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Length")).and_then(|(_, v)| v.parse::<usize>().ok());
                    match (len, stream.try_clone()) {
                        (None, Ok(mut out)) if post => write_reply(&mut out, 411, "\"Content-Length required\""),
                        (_, Ok(out)) => {
                            let body = r.take(len.unwrap_or(0) as u64);
                            handle(OwnReq { post, path, headers, peer, len, body, out, counted: pre.is_some() }, &*api, &cfg, &guards);
                        }
                        _ => {}
                    }
                }
                drop(pre);
                inflight.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let stop = Arc::new(move || {
        if !stopped.swap(true, Ordering::SeqCst) {
            let _ = std::net::TcpStream::connect(addr);
        }
    });
    Ok(Handle { stop, addr, thread: Some(thread) })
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
fn client_of<R: HttpReq>(req: &R, cfg: &Config) -> Option<IpAddr> {
    if cfg.trust_forwarded {
        let xff = req.header("X-Forwarded-For")?;
        return xff.rsplit(',').next()?.trim().parse().ok().map(client_key);
    }
    req.remote().map(client_key)
}

fn handle<R: HttpReq>(mut req: R, api: &dyn BundlerApi, cfg: &Config, guards: &Guards) {
    if !req.is_post() {
        return req.respond(405, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "POST only"))));
    }
    let client = client_of(&req, cfg);
    if let Some(r) = &cfg.rate {
        // One token before the body is read; a client the proxy did not name is refused.
        if !client.is_some_and(|ip| guards.take(ip, r, 1.0)) {
            return req.respond(429, envelope(true, Value::Null, Err(limited("rate-limited"))));
        }
    }
    // At most `per_client_inflight` requests of one client at once: one client cannot hold every
    // request thread with slow bodies.
    let _active = match client {
        Some(ip) if cfg.per_client_inflight > 0 && !req.counted() => match guards.enter(ip, cfg.per_client_inflight, false) {
            Some(a) => Some(a),
            None => return req.respond(429, envelope(true, Value::Null, Err(limited("too many requests in flight")))),
        },
        _ => None,
    };
    if let Some(auth) = &cfg.auth {
        let want = format!("Basic {}", base64(auth.as_bytes()));
        let ok = req.header("Authorization").is_some_and(|v| v == want);
        if !ok {
            return req.respond(401, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "unauthorized"))));
        }
    }
    if cfg.binary_upload && req.path().starts_with(BINARY_PATH) {
        return binary_upload(req, api, cfg, guards, client);
    }
    if let Some(rc) = &cfg.reserve {
        if req.path() == RESERVE_PATH {
            return reserve_route(req, api, cfg, rc, guards, client);
        }
        if req.path().starts_with(UPLOAD_PATH) {
            return upload_route(req, api, cfg, guards, client);
        }
    }
    // A credentialed listener reads up to the batch cap; a body over `body_max` must then be a
    // `submittransfers` call (checked once the method is known).
    let read_max = if batch_served(cfg) { cfg.body_max.max(cfg.batch_body_max) } else { cfg.body_max };
    if req.body_len().is_some_and(|n| n > read_max) {
        return req.respond(413, envelope(true, Value::Null, Err(ApiError::new(codes::TOO_LARGE, "body too large"))));
    }
    let mut body = Vec::new();
    let started = Instant::now();
    let mut reader = req.reader().take(read_max as u64 + 1);
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if cfg.body_deadline.is_some_and(|d| started.elapsed() > d) {
            return req.respond(408, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, "body too slow"))));
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return req.respond(400, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, "read error")))),
        }
    }
    if body.len() > read_max {
        return req.respond(413, envelope(true, Value::Null, Err(ApiError::new(codes::TOO_LARGE, "body too large"))));
    }
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return req.respond(400, envelope(true, Value::Null, Err(ApiError::new(codes::PARSE, e.to_string())))),
    };
    let Value::Object(obj) = &msg else {
        return req.respond(400, envelope(true, Value::Null, Err(ApiError::new(codes::INVALID_REQUEST, "one request object per call; no batches"))));
    };
    let v2 = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
    let params = obj.get("params").cloned().unwrap_or(Value::Array(vec![]));
    if cfg.methods.as_ref().is_some_and(|m| !m.iter().any(|x| x == method)) {
        let e = ApiError::new(codes::METHOD_NOT_FOUND, format!("unknown method {method}"));
        return req.respond(if v2 { 200 } else { 404 }, envelope(v2, id, Err(e)));
    }
    if body.len() > cfg.body_max && method != "submittransfers" {
        return req.respond(413, envelope(v2, id, Err(ApiError::new(codes::TOO_LARGE, "body too large"))));
    }
    let mut batch_slot = None;
    if method == "submittransfers" && batch_served(cfg) {
        if guards.batches.fetch_add(1, Ordering::SeqCst) >= cfg.batch_inflight.max(1) {
            guards.batches.fetch_sub(1, Ordering::SeqCst);
            return req.respond(503, envelope(v2, id, Err(ApiError::new(codes::INTERNAL, "busy: too many submittransfers calls in progress"))));
        }
        batch_slot = Some(BatchCall(&guards.batches));
    }
    drop(body);
    let result = if method == "submittransfer" {
        // The client key travels with the call (admit-first penalties are per client, docs/admit-first.md).
        match guarded_submit(api, cfg, guards, client, || bundler_proto::with_client(client, || dispatch(api, cfg, method, params))) {
            Ok(r) => r,
            Err(e) => return req.respond(429, envelope(v2, id, Err(e))),
        }
    } else {
        bundler_proto::with_client(client, || dispatch(api, cfg, method, params))
    };
    drop(batch_slot);
    let status = match &result {
        Err(e) if !v2 && e.code == codes::METHOD_NOT_FOUND => 404,
        Err(_) if !v2 => 500,
        _ => 200,
    };
    req.respond(status, envelope(v2, id, result));
}

/// The per-client limits a submission holds while it runs (every route).
struct SubmitHold<'a> {
    _slot: Option<Active<'a>>,
    reserved: Option<Reserved<'a>>,
}

/// The per-client limits of a submission (every route): the submit cost of the rate bucket, one
/// submission in flight per client and network, the pending cap. `Err`: refused by a limit (HTTP
/// 429). Taken before a binary body is read.
fn submit_limits<'a>(api: &dyn BundlerApi, cfg: &Config, guards: &'a Guards, client: Option<IpAddr>) -> Result<SubmitHold<'a>, ApiError> {
    let mut hold = SubmitHold { _slot: None, reserved: None };
    if let (Some(r), Some(ip)) = (&cfg.rate, client) {
        if !guards.take(ip, r, (r.submit_cost - 1.0).max(0.0)) {
            return Err(limited("rate-limited"));
        }
    }
    if let (true, Some(ip)) = (cfg.per_client_inflight > 0, client) {
        // One submission of a client at a time: it holds at most one node-check slot.
        match guards.enter(ip, 0, true) {
            Some(a) => hold._slot = Some(a),
            None => return Err(limited("a submission is already in flight")),
        }
    }
    if let (n @ 1.., Some(ip)) = (cfg.pending_per_client, client) {
        match guards.reserve(ip, api, n) {
            Some(slot) => hold.reserved = Some(slot),
            None => return Err(limited("too many pending transfers")),
        }
    }
    Ok(hold)
}

/// After a submission: a new admission fills the pending slot; a refusal costs the submit cost again.
fn submit_done(mut hold: SubmitHold<'_>, cfg: &Config, guards: &Guards, client: Option<IpAddr>, result: &Result<Value, ApiError>) {
    if let (Ok(r), Some(ip)) = (result, client) {
        if r["accepted"] == true && r["reason"].is_null() {
            if let (Some(nf1), Some(slot)) = (r["nf1"].as_str().and_then(Hash32::parse), hold.reserved.take()) {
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

/// [`submit_limits`], `run`, [`submit_done`].
fn guarded_submit(api: &dyn BundlerApi, cfg: &Config, guards: &Guards, client: Option<IpAddr>, run: impl FnOnce() -> Result<Value, ApiError>) -> Result<Result<Value, ApiError>, ApiError> {
    let hold = submit_limits(api, cfg, guards, client)?;
    let result = run();
    submit_done(hold, cfg, guards, client, &result);
    Ok(result)
}

/// Reads a body of exactly `len` bytes (`Content-Length`), within the body deadline.
fn read_exact_body<R: HttpReq>(req: &mut R, cfg: &Config, len: usize) -> Result<Vec<u8>, (u16, ApiError)> {
    // Grown as bytes arrive: a client that declares a length and sends nothing costs nothing.
    let mut body = Vec::with_capacity(len.min(64 * 1024));
    let started = Instant::now();
    let mut reader = req.reader().take(len as u64);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        if cfg.body_deadline.is_some_and(|d| started.elapsed() > d) {
            return Err((408, ApiError::new(codes::PARSE, "body too slow")));
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err((400, ApiError::new(codes::PARSE, "read error"))),
        }
    }
    if body.len() != len {
        return Err((400, ApiError::new(codes::PARSE, "body shorter than Content-Length")));
    }
    Ok(body)
}

/// A 64-hex-digit SHA-256 header value.
fn parse_sha256(v: &str) -> Option<[u8; 32]> {
    Hash32::parse(&v.to_ascii_lowercase()).map(|h| h.0)
}

/// The binary upload route (docs/arrival-path.md §5): `POST /v1/transfer/{leaf|deposit}`, the
/// transaction's raw bytes as the body, `Content-Length` and `X-Yugen-Sha256` required. Checked and
/// answered as `submittransfer` with the same transaction would be, under the same limits; the
/// reply is the same JSON-RPC 2.0 envelope with `id` null.
fn binary_upload<R: HttpReq>(req: R, api: &dyn BundlerApi, cfg: &Config, guards: &Guards, client: Option<IpAddr>) {
    let fail = |req: R, status: u16, e: ApiError| req.respond(status, envelope(true, Value::Null, Err(e)));
    let route = match req.path().trim_start_matches(BINARY_PATH) {
        "leaf" => "leaf",
        "deposit" => "deposit",
        _ => return fail(req, 404, ApiError::new(codes::METHOD_NOT_FOUND, "no such route")),
    };
    // Everything is decided before the body is read: its length and its digest are declared.
    let Some(len) = req.body_len() else { return fail(req, 411, ApiError::new(codes::INVALID_REQUEST, "Content-Length required")) };
    if len == 0 {
        return fail(req, 400, ApiError::new(codes::INVALID_REQUEST, "empty body"));
    }
    if len > cfg.binary_body_max {
        return fail(req, 413, ApiError::new(codes::TOO_LARGE, "body too large"));
    }
    let Some(want) = req.header(SHA256_HEADER).and_then(|v| parse_sha256(&v)) else {
        return fail(req, 400, ApiError::new(codes::INVALID_REQUEST, "X-Yugen-Sha256 required"));
    };
    let _ = submit_raw(req, api, cfg, guards, client, route == "leaf", len, want);
}

/// Takes the per-client limits, then reads exactly `len` bytes, checks them against `want`, and
/// submits them as a leaf or deposit transaction. Returns the answer it gave (None when it refused
/// before submitting).
#[allow(clippy::too_many_arguments)]
fn submit_raw<R: HttpReq>(mut req: R, api: &dyn BundlerApi, cfg: &Config, guards: &Guards, client: Option<IpAddr>, leaf: bool, len: usize, want: [u8; 32]) -> Option<Result<Value, ApiError>> {
    let fail = |req: R, status: u16, e: ApiError| req.respond(status, envelope(true, Value::Null, Err(e)));
    // The per-client limits first: a client over them never sends its body.
    let hold = match submit_limits(api, cfg, guards, client) {
        Ok(h) => h,
        Err(e) => {
            fail(req, 429, e);
            return None;
        }
    };
    let body = match read_exact_body(&mut req, cfg, len) {
        Ok(b) => b,
        Err((st, e)) => {
            fail(req, st, e);
            return None;
        }
    };
    if sha256_of(&body) != want {
        fail(req, 400, ApiError::new(codes::INVALID_PARAMS, "body does not match its digest"));
        return None;
    }
    let tx = bundler_proto::Bytes(body);
    let st = if leaf { SubmitTransfer::Leaf { tx } } else { SubmitTransfer::Deposit { tx } };
    let result = bundler_proto::with_client(client, || check_transfer(&st).and_then(|_| api.submit_transfer(st)).and_then(to_value));
    submit_done(hold, cfg, guards, client, &result);
    req.respond(200, envelope(true, Value::Null, result.clone()));
    Some(result)
}

/// A live reservation (docs/arrival-path.md §6).
struct Reservation {
    client: Option<IpAddr>,
    nf1: Hash32,
    leaf: bool,
    size: usize,
    sha256: [u8; 32],
    until: Instant,
}

#[derive(Default)]
struct Reservations {
    by_token: HashMap<[u8; 16], Reservation>,
}

impl Reservations {
    fn prune(&mut self) {
        let now = Instant::now();
        self.by_token.retain(|_, r| r.until > now);
    }
}

/// 16 unpredictable bytes: the operating system's random source where there is one, else the
/// standard library's random hash keys, a counter and the clock, through SHA-256.
fn token() -> [u8; 16] {
    use std::hash::{BuildHasher, Hasher};
    let mut os = [0u8; 16];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut os)).is_ok() {
        return os;
    }
    static N: AtomicUsize = AtomicUsize::new(0);
    let mut seed = Vec::new();
    for _ in 0..4 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(N.fetch_add(1, Ordering::Relaxed));
        seed.extend_from_slice(&h.finish().to_le_bytes());
    }
    seed.extend_from_slice(&std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()).to_le_bytes());
    sha256_of(&seed)[..16].try_into().unwrap()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// `POST /v1/reserve`: the record and the upload's size and digest; the cheap checks; a
/// short-lived reservation the upload must present.
fn reserve_route<R: HttpReq>(mut req: R, api: &dyn BundlerApi, cfg: &Config, rc: &ReserveConfig, guards: &Guards, client: Option<IpAddr>) {
    let fail = |req: R, status: u16, e: ApiError| req.respond(status, envelope(true, Value::Null, Err(e)));
    let Some(len) = req.body_len() else { return fail(req, 411, ApiError::new(codes::INVALID_REQUEST, "Content-Length required")) };
    if len > RESERVE_BODY_MAX {
        return fail(req, 413, ApiError::new(codes::TOO_LARGE, "body too large"));
    }
    let body = match read_exact_body(&mut req, cfg, len) {
        Ok(b) => b,
        Err((st, e)) => return fail(req, st, e),
    };
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return fail(req, 400, ApiError::new(codes::PARSE, e.to_string())),
    };
    let route = match v["route"].as_str() {
        Some("leaf") => bundler_proto::Route::Leaf,
        Some("deposit") => bundler_proto::Route::Deposit,
        _ => return fail(req, 400, bad("route: leaf or deposit")),
    };
    let record = v["record"].as_str().and_then(unhex);
    let lens: Option<Vec<u64>> = v["proof_len"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect());
    let size = v["size"].as_u64().map(|n| n as usize);
    let sha = v["sha256"].as_str().and_then(parse_sha256);
    let (Some(record), Some(lens), Some(size), Some(sha)) = (record, lens, size, sha) else {
        return fail(req, 400, bad("record, proof_len [a, b], size and sha256 required"));
    };
    let [la, lb] = lens[..] else { return fail(req, 400, bad("proof_len: two lengths")) };
    // The upload's size is bounded and must hold at least the record and both proofs.
    let least = la.checked_add(lb).and_then(|x| x.checked_add(record.len() as u64));
    if size == 0 || size > cfg.binary_body_max || least.is_none_or(|l| (size as u64) < l) {
        return fail(req, 400, bad("size out of range"));
    }
    let answer = |req: R, nf1: Hash32, reason: Option<bundler_proto::TransferRefusal>, extra: Value| {
        let mut r = json!({"nf1": nf1.to_string(), "route": route, "accepted": reason.is_none(), "reason": reason});
        if let (Value::Object(m), Value::Object(x)) = (&mut r, extra) {
            m.extend(x);
        }
        req.respond(200, envelope(true, Value::Null, Ok(r)))
    };
    // The client's and the listener's reservation caps, and the client's pending cap (its
    // pending transfers and live reservations together): checked here and again at the insert.
    let caps = |rs: &Reservations| -> Result<(), bool> {
        let mine = rs.by_token.values().filter(|r| r.client == client).count();
        if rs.by_token.len() >= rc.max {
            return Err(false);
        }
        let pending = match (cfg.pending_per_client, client) {
            (1.., Some(ip)) => guards.pending.lock().unwrap().get(&ip).map_or(0, |e| e.nfs.len() + e.reserved),
            _ => 0,
        };
        if mine >= rc.per_client.max(1) || (cfg.pending_per_client > 0 && mine + pending >= cfg.pending_per_client) {
            return Err(true);
        }
        Ok(())
    };
    let over = |req: R, client_cap: bool| {
        if client_cap {
            fail(req, 429, limited("too many reservations or pending transfers"))
        } else {
            answer(req, Hash32([0; 32]), Some(bundler_proto::TransferRefusal::Busy), json!({}))
        }
    };
    {
        let mut rs = guards.reservations.lock().unwrap();
        rs.prune();
        if let Err(c) = caps(&rs) {
            drop(rs);
            return over(req, c);
        }
    }
    let checked = bundler_proto::with_client(client, || api.reserve_check(route, &record, [la, lb]));
    let nf1 = match checked {
        Ok(n) => n,
        Err((nf1, why)) => {
            // A refusal costs the client the submit cost, as a refused submission does.
            if let (Some(rl), Some(ip)) = (&cfg.rate, client) {
                guards.charge(ip, rl, rl.submit_cost);
            }
            return answer(req, nf1.unwrap_or(Hash32([0; 32])), Some(why), json!({}));
        }
    };
    let mut rs = guards.reservations.lock().unwrap();
    rs.prune();
    if let Err(c) = caps(&rs) {
        drop(rs);
        return over(req, c);
    }
    // One live reservation per nf_1: a second one (a double spend, or the same transfer twice) waits.
    if rs.by_token.values().any(|r| r.nf1 == nf1) {
        drop(rs);
        return answer(req, nf1, Some(bundler_proto::TransferRefusal::Conflict), json!({}));
    }
    let t = token();
    rs.by_token.insert(t, Reservation { client, nf1, leaf: route == bundler_proto::Route::Leaf, size, sha256: sha, until: Instant::now() + rc.ttl });
    drop(rs);
    answer(req, nf1, None, json!({"reservation": hex_of(&t), "upload": format!("{UPLOAD_PATH}{}", hex_of(&t)), "expires_ms": rc.ttl.as_millis() as u64, "size": size}))
}

/// `POST /v1/upload/<reservation>`: the raw transaction. Refused before the body is read unless the
/// reservation is live, this client's, and `Content-Length` is the reserved size (and any
/// `X-Yugen-Sha256` the reserved digest). A reservation is used once, whatever the outcome.
fn upload_route<R: HttpReq>(req: R, api: &dyn BundlerApi, cfg: &Config, guards: &Guards, client: Option<IpAddr>) {
    let fail = |req: R, status: u16, e: ApiError| req.respond(status, envelope(true, Value::Null, Err(e)));
    let t: Option<[u8; 16]> = unhex(req.path().trim_start_matches(UPLOAD_PATH)).and_then(|b| b.try_into().ok());
    let res = t.and_then(|t| {
        let mut rs = guards.reservations.lock().unwrap();
        rs.prune();
        match rs.by_token.get(&t) {
            Some(r) if r.client == client => rs.by_token.remove(&t),
            _ => None,
        }
    });
    let Some(r) = res else { return fail(req, 404, ApiError::new(codes::INVALID_PARAMS, "no such reservation")) };
    if req.body_len() != Some(r.size) {
        return fail(req, 400, ApiError::new(codes::INVALID_PARAMS, "Content-Length is not the reserved size"));
    }
    if req.header(SHA256_HEADER).is_some_and(|v| parse_sha256(&v) != Some(r.sha256)) {
        return fail(req, 400, ApiError::new(codes::INVALID_PARAMS, "digest is not the reserved one"));
    }
    let got = submit_raw(req, api, cfg, guards, client, r.leaf, r.size, r.sha256);
    // An upload whose transfer is not the reserved one: charged as a refused submission.
    if let (Some(Ok(v)), Some(ip), Some(rl)) = (&got, client, &cfg.rate) {
        if v["nf1"].as_str().and_then(Hash32::parse) != Some(r.nf1) {
            guards.charge(ip, rl, rl.submit_cost);
        }
    }
}

fn sha256_of(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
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
        "submittransfers" => {
            if !batch_served(cfg) {
                return Err(ApiError::new(codes::METHOD_NOT_FOUND, "submittransfers: served only on the credentialed listener (--auth)"));
            }
            let items = match params {
                Value::Array(a) if a.len() == 1 && a[0].is_array() => a.into_iter().next().unwrap(),
                p => p,
            };
            let Value::Array(items) = items else { return Err(bad("expected [{route, tx}, ...]")) };
            if items.is_empty() || items.len() > cfg.batch_max {
                return Err(bad(format!("submittransfers: 1 to {} items", cfg.batch_max)));
            }
            // Each item is parsed and checked alone; a bad item is its own error, not the batch's.
            let parsed: Vec<Result<SubmitTransfer, ApiError>> = items
                .into_iter()
                .map(|v| from::<SubmitTransfer>(v, "submittransfers item").and_then(|r| check_transfer(&r).map(|_| r)))
                .collect();
            let good: Vec<SubmitTransfer> = parsed.iter().filter_map(|r| r.as_ref().ok().cloned()).collect();
            let mut replies = api.submit_transfers(good).into_iter();
            let out: Vec<Value> = parsed
                .into_iter()
                .map(|p| match p.and_then(|_| replies.next().unwrap_or_else(|| Err(ApiError::new(codes::INTERNAL, "missing reply")))) {
                    Ok(r) => to_value(r).unwrap_or(Value::Null),
                    Err(e) => json!({"error": {"code": e.code, "message": e.message}}),
                })
                .collect();
            Ok(Value::Array(out))
        }
        "gettransferstatus" => {
            let s = string_arg(params, "nf1")?;
            let nf1 = Hash32::parse(&s).ok_or_else(|| bad("nf1: expected 32 bytes of hex"))?;
            let st = api.transfer_status(&nf1)?;
            let held = matches!(st, TransferStatus::Pending { .. } | TransferStatus::InBundleCandidate);
            let mut v = to_value(st)?;
            // Optional progress fields (contract §2.2): added beside `status`, never in its place.
            if let (true, Some(s), Value::Object(o)) = (held, api.transfer_stage(&nf1), &mut v) {
                if let Ok(Value::Object(extra)) = serde_json::to_value(s) {
                    o.extend(extra);
                }
            }
            Ok(v)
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

/// `submittransfers` is served: a credentialed listener with batches enabled.
fn batch_served(cfg: &Config) -> bool {
    cfg.auth.is_some() && cfg.batch_max > 0 && cfg.methods.as_ref().is_none_or(|m| m.iter().any(|x| x == "submittransfers"))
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

/// A `submittransfers` call in progress; released on drop.
struct BatchCall<'a>(&'a AtomicUsize);
impl Drop for BatchCall<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod lru_tests {
    use super::*;
    #[test]
    fn full_table_drops_the_least_recent() {
        let mut l = Lru::new(3);
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let t = Instant::now();
        for n in 1..=3 {
            l.entry(ip(n), (n as f64, t));
        }
        l.entry(ip(1), (0.0, t)); // 1 is now the most recent; 2 the least
        l.entry(ip(4), (4.0, t));
        assert_eq!(l.len(), 3);
        assert!(!l.map.contains_key(&ip(2)));
        assert_eq!(l.entry(ip(1), (9.0, t)).0, 1.0, "kept its value");
        assert_eq!(l.entry(ip(3), (9.0, t)).0, 3.0);
    }

    #[test]
    fn one_submission_per_network() {
        let g = Guards::default();
        let (a, b, c) = (IpAddr::from([198, 51, 100, 1]), IpAddr::from([198, 51, 100, 2]), IpAddr::from([203, 0, 113, 1]));
        let first = g.enter(a, 0, true).expect("first submission");
        // Another client of the same /24 cannot take a second node-check slot meanwhile.
        assert!(g.enter(b, 0, true).is_none());
        // Its plain requests are not limited by this, nor is another network.
        assert!(g.enter(b, 2, false).is_some());
        assert!(g.enter(c, 0, true).is_some());
        drop(first);
        assert!(g.enter(b, 0, true).is_some(), "freed when the first ends");
        // IPv6: one /48.
        let v6 = |s: &str| s.parse::<IpAddr>().unwrap();
        let x = g.enter(client_key(v6("2001:db8:1:1::1")), 0, true).unwrap();
        assert!(g.enter(client_key(v6("2001:db8:1:2::1")), 0, true).is_none());
        drop(x);
    }
}
