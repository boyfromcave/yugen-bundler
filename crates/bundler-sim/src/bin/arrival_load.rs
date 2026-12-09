//! Arrival-path load test (docs/arrival-path.md §8): synthetic transfers of real size (System A
//! proof 650,000 bytes, System B 760,000) arrive at a fixed rate and are admitted, once with the
//! proofs held in the core (today) and once through the intake (blob store on disk, event log on
//! disk, the planner on records). Reports peak heap, bytes allocated per transfer in units of one
//! transfer ("copies"), and the time from arrival to the record reaching the planner.
//!
//!     cargo run --release -p bundler-sim --bin arrival_load -- [--secs 10] [--rates 20,60] [--threads 16] [--dir <tmp>]

use bundler_core::api::CoreApi;
use bundler_core::blob::DiskBlobStore;
use bundler_core::intake::Intake;
use bundler_core::log::DiskLog;
use bundler_core::{statement, testkit, Bundler, Config, MockVerifier, Source, Submission, System, WalletProofs};
use std::alloc::{GlobalAlloc, Layout, System as Sys};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { Sys.alloc(l) };
        if !p.is_null() {
            let now = LIVE.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
            TOTAL.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { Sys.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { Sys.realloc(p, l, n) };
        if !q.is_null() {
            if n > l.size() {
                let now = LIVE.fetch_add(n - l.size(), Ordering::Relaxed) + n - l.size();
                PEAK.fetch_max(now, Ordering::Relaxed);
                TOTAL.fetch_add(n - l.size(), Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(l.size() - n, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

const PROOF_A: usize = 650_000;
const PROOF_B: usize = 760_000;
const TIP: u32 = yugen_ref::params::ACTIVATION_HEIGHT + 300;

fn submission(b: &Mutex<Bundler<MockVerifier>>, seed: u64) -> Submission {
    let t = testkit::transfer(seed, 2, TIP, false);
    let lpi = {
        let b = b.lock().unwrap();
        let anchor = b.chain.resolve(t.anchor_slot).unwrap().clone();
        statement::leaf_public(&t, &[], &anchor, b.cfg.branch_id, b.cfg.network, b.chain.mode).1
    };
    Submission { transfer: t.encode(), vout: None, vin: vec![], proofs: WalletProofs { a: MockVerifier::wallet_proof(System::A, &lpi, PROOF_A), b: MockVerifier::wallet_proof(System::B, &lpi, PROOF_B) } }
}

struct Run {
    admitted: usize,
    busy: usize,
    achieved_rate: f64,
    peak_mb: f64,
    copies: f64,
    /// Admission call: p50, p99 (ms).
    admit_ms: (f64, f64),
    /// Arrival to the record reaching the planner: average, maximum (ms).
    to_planner_ms: (f64, f64),
    blob_mb: f64,
    /// Append to planner only (intake): average, maximum (ms).
    log_ms: Option<(f64, f64)>,
}

/// Heap bytes the synthetic upload's own construction allocates (the mock proofs and their scratch),
/// subtracted so `copies` counts what the bundler allocates beyond the received body's one copy.
fn gen_bytes() -> f64 {
    let mut w = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut w, TIP);
    let w = Mutex::new(w);
    let t0 = TOTAL.load(Ordering::SeqCst);
    let s = submission(&w, 7);
    let n = TOTAL.load(Ordering::SeqCst) - t0;
    drop(s);
    n as f64 - (PROOF_A + PROOF_B) as f64
}

fn run(rate: u64, secs: u64, threads: usize, dir: Option<&std::path::Path>) -> Run {
    let mut b = Bundler::new(Config { max_bundle_transfers: 4096, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    // The wallet's side builds transfers on its own chain view.
    let mut w = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut w, TIP);
    let mut api = CoreApi::new(b);
    let mut intake = None;
    if let Some(d) = dir {
        let _ = std::fs::remove_dir_all(d);
        let i = Arc::new(Intake::new(Arc::new(DiskBlobStore::open(d.join("blobs"), 64 << 30).unwrap()), Arc::new(DiskLog::open(d.join("log")).unwrap())));
        intake = Some(i.clone());
        api = api.with_intake(i);
    }
    let api = Arc::new(api);
    let w = Arc::new(Mutex::new(w));
    let n = rate * secs;
    let base_live = LIVE.load(Ordering::SeqCst);
    PEAK.store(base_live, Ordering::SeqCst);
    let total0 = TOTAL.load(Ordering::SeqCst);
    let lat: Arc<Mutex<Vec<f64>>> = Arc::default();
    let (admitted, busy) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let start = Instant::now();
    let next = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let (api, w, lat, admitted, busy, next) = (api.clone(), w.clone(), lat.clone(), admitted.clone(), busy.clone(), next.clone());
            std::thread::spawn(move || loop {
                let k = next.fetch_add(1, Ordering::SeqCst) as u64;
                if k >= n {
                    return;
                }
                let due = start + Duration::from_micros(k * 1_000_000 / rate);
                if let Some(d) = due.checked_duration_since(Instant::now()) {
                    std::thread::sleep(d);
                }
                // The upload's bytes as the listener holds them once read (the binary route's body).
                let s = submission(&w, 1_000_000 + k);
                let t0 = Instant::now();
                match api.admit(s, Source(2)) {
                    Ok(r) if r.accepted() => {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(r) => panic!("refused {r:?}"),
                    Err(_) => {
                        busy.fetch_add(1, Ordering::SeqCst);
                    }
                }
                lat.lock().unwrap().push(t0.elapsed().as_secs_f64() * 1000.0);
            })
        })
        .collect();
    for h in workers {
        h.join().unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(base_live);
    let total = TOTAL.load(Ordering::SeqCst) - total0;
    let mut l = lat.lock().unwrap().clone();
    l.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| l.get(((l.len() as f64 - 1.0) * p) as usize).copied().unwrap_or(0.0);
    let (to_planner, blob_mb) = match &intake {
        // Intake: the arrival's checks and blob writes, then from the append to the planner's
        // admission of the record; the whole is at most the admission call.
        Some(i) => {
            ((l.iter().sum::<f64>() / l.len().max(1) as f64, *l.last().unwrap_or(&0.0)), i.store.usage().bytes as f64 / 1e6)
        }
        // Today: the record (with its proofs) reaches the planner when admission returns.
        None => ((l.iter().sum::<f64>() / l.len().max(1) as f64, *l.last().unwrap_or(&0.0)), 0.0),
    };
    let log_ms = intake.as_ref().map(|i| { let st = i.stats(); (st.to_planner_us as f64 / st.planned.max(1) as f64 / 1000.0, st.to_planner_max_us as f64 / 1000.0) });
    let one = (PROOF_A + PROOF_B) as f64;
    let gen = gen_bytes();
    let r = Run { admit_ms: (pct(0.5), pct(0.99)), log_ms, admitted: admitted.load(Ordering::SeqCst), busy: busy.load(Ordering::SeqCst), achieved_rate: n as f64 / elapsed, peak_mb: peak as f64 / 1e6, copies: (total as f64 / n as f64 - gen) / one, to_planner_ms: to_planner, blob_mb };
    drop(api);
    if let Some(d) = dir {
        let _ = std::fs::remove_dir_all(d);
    }
    r
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str, d: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned()).unwrap_or_else(|| d.to_string());
    let secs: u64 = arg("--secs", "10").parse().unwrap();
    let threads: usize = arg("--threads", "16").parse().unwrap();
    let rates: Vec<u64> = arg("--rates", "20,60").split(',').map(|x| x.parse().unwrap()).collect();
    let dir = std::path::PathBuf::from(arg("--dir", &std::env::temp_dir().join("yb-arrival-load").to_string_lossy()));
    println!("transfer: System A {PROOF_A} + System B {PROOF_B} bytes of proofs; {secs} s per run; {threads} submitting threads (the wallet listener's default in-flight cap is 16)");
    println!("{:<7} {:>4} {:>8} {:>4} {:>8} {:>9} {:>6} {:>17} {:>20} {:>18} {:>8}", "path", "rate", "admitted", "busy", "achieved", "peak_heap", "copies", "admit_ms p50/p99", "to_planner_ms avg/max", "log_hop_ms avg/max", "blob_MB");
    for &rate in &rates {
        for (name, d) in [("inline", None), ("intake", Some(dir.as_path()))] {
            let r = run(rate, secs, threads, d);
            let hop = r.log_ms.map_or("-".to_string(), |(a, m)| format!("{a:.2}/{m:.2}"));
            println!(
                "{:<7} {:>4} {:>8} {:>4} {:>6.1}/s {:>7.0}MB {:>6.2} {:>8.1}/{:>8.1} {:>9.1}/{:>10.1} {:>18} {:>8.0}",
                name, rate, r.admitted, r.busy, r.achieved_rate, r.peak_mb, r.copies, r.admit_ms.0, r.admit_ms.1, r.to_planner_ms.0, r.to_planner_ms.1, hop, r.blob_mb
            );
        }
    }
    println!("copies: heap bytes the bundler allocated per transfer beyond the received body, in transfers. to_planner: arrival until the planner holds the record (inline: with its proofs). log_hop: append to planner.");
}
