//! The bundler as a sidecar beside ycashd (M2, decision C-32): leaf transfers from the node's
//! mempool and from wallets (`submittransfer` routes leaf and deposit, checked by the node), tasks to miners over the contract's JSON-RPC, finished bundles to the node by
//! `submitbundle` (several a block). System A verified in process; System B by `b2verify` in its
//! own process on its own queue (C-31).
//!
//!     yugen-bundlerd --node 127.0.0.1:18232 --node-auth user:pass --listen 127.0.0.1:18240 \
//!         [--auth user:pass] [--b2verify <bin> --b2plan <dir> [--b2rate 2] [--b2serve 1] [--b2timeout-s 60] [--b2start-timeout-s 600] [--b2queue 4] [--b2workers N]] \
//!         [--wallet-listen 0.0.0.0:18241 [--wallet-trust-forwarded] [--wallet-rate 2] [--wallet-burst 30] [--wallet-submit-cost 10] [--wallet-pending 4] [--wallet-inflight 16] [--wallet-body-max 3670016] [--wallet-check-timeout-s 60] [--wallet-binary] [--wallet-reserve [--reserve-ttl-s 60] [--reserve-max 1024] [--reserve-per-client 2]]] \
//!         [--no-deadline-cut] [--block-interval-ms 75000] [--deliver-margin-ms 10000] [--cap-flight-max 4] [--sub-wait-ms 10000] [--cap-max-wait-ms 45000] [--inline-deliver] [--dispatch-order leaf|deadline|merge|captree] [--miner-silence-ms 60000] [--undeclared-slots 3,1,2] \
//!         [--no-system-a] [--max-bundle 4] [--sub-leaves 4] [--network 0|1|2] [--per-block 4] [--activation-height 4096] [--interval-ms 1000] [--work <dir>] [--checks 2] \
//!         [--batch-checks 4] [--batch-check-timeout-s 60] [--batch-inflight 4] [--batch-max 128] [--batch-body-max 33554432] \
//!         [--blob-dir <dir> [--blob-max-bytes 8589934592] [--intake-max-lag 4096]] [--defer-b [--b-checks 2] [--b-timeout-s 30] [--b-pending-max 1024]] \
//!         [--admit-first [--proof-checks 2] [--verify-queue-max 4096] [--bad-proof-probation 4] [--bad-proof-ban 16] [--bad-proof-ban-total 64] [--bad-proof-window-s 600]] [--trust-forwarded]

use bundler_core::api::CoreApi;
use bundler_core::b2proc::{self, B2Config, B2Process};
use bundler_core::{Bundler, Config, MockVerifier, ProofVerifier, SplitPool};
use bundler_node::node::Ycashd;
use bundler_node::rpc::Client;
use bundler_node::serve::{NodeFed, NodeVerifiedWallet};
use bundler_node::sidecar::{self, Sidecar};
use bundler_verify::{RealVerifier, SystemA};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut o: HashMap<String, String> = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i].trim_start_matches("--").to_string();
        if k == "no-system-a" || k == "wallet-trust-forwarded" || k == "trust-forwarded" || k == "no-deadline-cut" || k == "inline-deliver" || k == "defer-b" || k == "wallet-binary" || k == "wallet-reserve" {
            o.insert(k, "1".into());
            i += 1;
        } else {
            o.insert(k, args.get(i + 1).cloned().unwrap_or_else(|| die("missing value")));
            i += 2;
        }
    }
    let get = |k: &str, d: &str| o.get(k).cloned().unwrap_or_else(|| d.to_string());
    let num = |k: &str, d: u64| get(k, &d.to_string()).parse::<u64>().unwrap_or_else(|_| die(k));
    let activation = num("activation-height", yugen_ref::params::ACTIVATION_HEIGHT as u64) as u32;
    let client = Client { addr: o.get("node").cloned().unwrap_or_else(|| die("--node")), auth: o.get("node-auth").cloned(), timeout: Duration::from_secs(60) };
    let node = Ycashd(client.clone(), activation);
    let courier_client = client.clone();
    let work = std::path::PathBuf::from(get("work", "target/bundlerd"));

    // System B proofs are verified this many at once (`--b2workers`). With `--b2serve 1` (the
    // default) each worker is a persistent `b2verify serve` process holding the plan and every
    // shape, about 9-10 GB each for its whole life (b2proc::SERVE_WORKER_BYTES); 0 or absent: as
    // many as the available memory holds at 10 GB each. With `--b2serve 0`, one process a call
    // (5.25 GB node, 9.57 GB root, only while it runs). Verdicts are released as each check
    // finishes (vpool, V-6).
    let serve = num("b2serve", 1) != 0;
    let (cores, mem) = b2proc::host_capacity();
    let b_workers = match num("b2workers", 0) as usize {
        0 if serve => b2proc::auto_serve_workers(cores, mem),
        0 => b2proc::auto_workers(cores, mem),
        n => n,
    };
    let a = if o.contains_key("no-system-a") { None } else { Some(SystemA::new().unwrap_or_else(|e| die(&e))) };
    let b = o.get("b2verify").map(|bin| {
        B2Process::new(B2Config {
            bin: bin.into(),
            plan: o.get("b2plan").cloned().unwrap_or_else(|| die("--b2plan")).into(),
            rate: num("b2rate", 2) as u32,
            work: work.join("b2"),
            // Per check: a serve worker answers in well under a second once loaded; a one-shot
            // call also loads the plan (15-17 s), so its default stays 600 s.
            timeout: Duration::from_secs(num("b2timeout-s", if serve { 60 } else { 600 })),
            max_running: b_workers,
            own_group: true,
            serve,
            start_timeout: Duration::from_secs(num("b2start-timeout-s", 600)),
        })
        .unwrap_or_else(|e| die(&e.to_string()))
    });
    if let Some(b) = &b {
        eprintln!("b2verify workers {b_workers}{} (cores {cores}, available memory {})", if serve { " persistent" } else { "" }, mem.map_or("unknown".into(), |m| format!("{} MiB", m >> 20)));
        // One serve worker up front: a b2verify without `serve`, or a bad plan, stops here
        // instead of rejecting every System B proof later.
        if let Err(e) = b.warm(1) {
            die(&format!("b2verify serve did not start ({e:?}); a b2verify with `serve` is needed, or pass --b2serve 0"));
        }
    }
    // One-shot: the root check is its own call, one at a time on the sidecar's loop. Serve: it goes
    // to the same persistent workers (they hold every shape), so the plan is never reloaded.
    let b_root = b.as_ref().filter(|_| !serve).map(|b| B2Config { max_running: 1, ..b.cfg.clone() });
    let v = Arc::new(NodeVerifiedWallet(RealVerifier { wallet: MockVerifier, a, b }));
    if serve && b_workers > 1 {
        // The other workers load in the background.
        let v = v.clone();
        std::thread::spawn(move || {
            if let Some(Err(e)) = v.0.b.as_ref().map(|b| b.warm(b_workers)) {
                eprintln!("b2verify serve warm-up: {e:?} (workers start on demand)");
            }
        });
    }
    let pool = Arc::new(SplitPool::new(v.clone() as Arc<dyn ProofVerifier + Send + Sync>, 2, 64, b_workers, (num("b2queue", 4) as usize).max(b_workers)));
    let cfg = Config {
        max_bundle_transfers: num("max-bundle", 4) as usize,
        // T-1 (decision record 2026-12-08): plan toward the next block deadline; off with
        // --no-deadline-cut (the cadence and gain triggers then close trees, as before).
        deadline_cut: !o.contains_key("no-deadline-cut"),
        block_interval_ms: Some(num("block-interval-ms", Config::default().block_interval_ms)).filter(|x| *x > 0).unwrap_or_else(|| die("--block-interval-ms")),
        deliver_margin_ms: num("deliver-margin-ms", Config::default().deliver_margin_ms),
        // --no-deadline-cut restores the previous planner: one cap in flight unless set.
        cap_flight_max: (num("cap-flight-max", if o.contains_key("no-deadline-cut") { 1 } else { 4 }) as usize).max(1),
        sub_wait_ms: num("sub-wait-ms", Config::default().sub_wait_ms),
        cap_max_wait_ms: num("cap-max-wait-ms", Config::default().cap_max_wait_ms),
        activation_height: activation,
        sub_leaves_max: num("sub-leaves", 4) as usize,
        // The order tasks go to provers in (docs/dispatch-order.md): `leaf`, the default, or
        // `deadline`, the record's recommendation pending the fast-testnet A/B on the pull path.
        dispatch_order: match get("dispatch-order", "leaf").as_str() {
            "deadline" => bundler_core::DispatchOrder::DeadlineAware,
            "leaf" => bundler_core::DispatchOrder::LeafFirst,
            "merge" => bundler_core::DispatchOrder::MergeFirst,
            "captree" => bundler_core::DispatchOrder::CapTreeFirst,
            _ => die("--dispatch-order: deadline, leaf, merge or captree"),
        },
        // The network byte the leaf statement binds (ycash6 `NetworkByte`: 0 main, 1 test, 2 regtest).
        network: num("network", 0) as u8,
        // Lease sizing: predicted proof times per kind (default: card times). A laptop prover
        // (M2 devnet) needs minutes, or every lease expires before its proof arrives.
        // Prover liveness (docs/task-protocol.md §3.7): a prover holding leases and silent this long
        // loses them at once; 0 turns the rule off.
        miner_silence_ms: num("miner-silence-ms", Config::default().miner_silence_ms),
        // The slots of a prover that declares none (docs/lease-sizing.md): `S,A,B` = slots, of those
        // System A, System B; 255,255,255 = as many as it asks for (the behaviour before).
        undeclared_slots: o.get("undeclared-slots").map_or(Config::default().undeclared_slots, |v| {
            let x: Vec<u8> = v.split(',').map(|y| y.trim().parse::<u8>().ok().filter(|n| *n > 0).unwrap_or_else(|| die("--undeclared-slots S,A,B (1 to 255 each)"))).collect();
            if x.len() != 3 {
                die("--undeclared-slots S,A,B");
            }
            (x[0], x[1], x[2])
        }),
        predicted: bundler_core::TaskTimes {
            a_ms: num("predict-a-ms", Config::default().predicted.a_ms),
            b_internal_ms: num("predict-b-internal-ms", Config::default().predicted.b_internal_ms),
            b_top_ms: num("predict-b-top-ms", Config::default().predicted.b_top_ms),
        },
        ..Config::default()
    };
    eprintln!("{}", cfg.startup_line());
    let core = Bundler::new(cfg, VerifierRef(v.clone()));
    let mut api = CoreApi::new(core).with_pool(pool);
    // The arrival path (docs/arrival-path.md §3): with --blob-dir, checked transfers' wallet proofs
    // are written once to a blob store there and the core holds records only. Off by default.
    if let Some(dir) = o.get("blob-dir") {
        let store = bundler_core::blob::DiskBlobStore::open(dir, num("blob-max-bytes", 8 << 30)).unwrap_or_else(|e| die(&format!("--blob-dir: {e}")));
        // The event log to the planner lives beside the blobs (embedded, append-only, synced).
        let log = bundler_core::log::DiskLog::open(std::path::Path::new(dir).join("log")).unwrap_or_else(|e| die(&format!("--blob-dir log: {e}")));
        let mut intake = bundler_core::intake::Intake::new(Arc::new(store), Arc::new(log));
        intake.max_lag = num("intake-max-lag", 4096).max(1);
        eprintln!("arrival path: blob store {dir}, {} bytes at most, intake busy at planner lag {}", num("blob-max-bytes", 8 << 30), intake.max_lag);
        api = api.with_intake(Arc::new(intake));
    }
    let api = Arc::new(api);
    // Wallets submit transfers and deposits here (`submittransfer`); the node checks each one
    // (`yugen_checktransfer`) on the server's threads, `--checks` at once (decision record
    // yugen-bundler-first rules 2 and 3).
    let mut fed = NodeFed::new(api.clone(), Ycashd(client, activation));
    fed.max_checks = (num("checks", bundler_node::serve::CHECKS_AT_ONCE as u64) as usize).max(1);
    // `submittransfers` batches (credentialed listener only, docs/batch-submit.md): their own
    // node-check slots, `--batch-checks` at once, never the wallet route's `--checks`.
    fed.batch_checks = (num("batch-checks", bundler_node::serve::BATCH_CHECKS_AT_ONCE as u64) as usize).max(1);
    // Keep `--batch-checks` below the node's -rpcthreads minus 3 (docs/batch-submit.md).
    fed.batch_check_timeout = Duration::from_secs(num("batch-check-timeout-s", bundler_node::serve::BATCH_CHECK_TIMEOUT.as_secs()));
    // Admit first, verify behind (docs/admit-first.md): the credentialed listener answers after the
    // node's cheap checks and verifies the wallet proofs in the background before a transfer may be
    // bundled. Needs --auth; the open wallet listener keeps the synchronous check.
    if o.contains_key("admit-first") {
        if o.get("auth").is_none() {
            die("--admit-first needs --auth (the credentialed listener)");
        }
        let d = bundler_node::serve::AdmitFirst::default();
        fed.admit_first = Some(bundler_node::serve::AdmitFirst {
            proof_checks: (num("proof-checks", d.proof_checks as u64) as usize).max(1),
            queue_max: num("verify-queue-max", d.queue_max as u64) as usize,
            probation: num("bad-proof-probation", d.probation as u64) as usize,
            ban: num("bad-proof-ban", d.ban as u64) as usize,
            ban_total: num("bad-proof-ban-total", d.ban_total as u64) as usize,
            window: Duration::from_secs(num("bad-proof-window-s", d.window.as_secs())),
            ..d
        });
    }
    // Deferred System B (docs/arrival-path.md §4): admitted on the cheap checks and System A, the
    // System B check behind, no delivery until it passes. Off by default.
    if o.contains_key("defer-b") {
        let d = bundler_node::serve::DeferB::default();
        fed.defer_b = Some(bundler_node::serve::DeferB {
            workers: (num("b-checks", d.workers as u64) as usize).max(1),
            timeout: Duration::from_secs(num("b-timeout-s", d.timeout.as_secs()).max(1)),
            max_pending: num("b-pending-max", d.max_pending as u64) as usize,
            ..d
        });
    }
    let fed = Arc::new(fed);
    fed.start_verifiers();
    let rpc_cfg = bundler_rpc::Config {
        auth: o.get("auth").cloned(),
        batch_max: num("batch-max", bundler_rpc::BATCH_MAX as u64) as usize,
        batch_body_max: num("batch-body-max", bundler_rpc::BATCH_BODY_MAX as u64) as usize,
        batch_inflight: (num("batch-inflight", bundler_rpc::BATCH_INFLIGHT as u64) as usize).max(1),
        // Behind a proxy: admit-first penalties key clients by the last X-Forwarded-For entry.
        trust_forwarded: o.contains_key("trust-forwarded"),
        ..Default::default()
    };
    if rpc_cfg.auth.is_none() {
        eprintln!("submittransfers not served: --listen has no --auth");
    }
    let _server = bundler_rpc::serve(&get("listen", "127.0.0.1:18240"), fed.clone(), rpc_cfg).unwrap_or_else(|e| die(&e.to_string()));
    // The open wallet listener (decision record docs/open-wallet-route.md): `submittransfer` and
    // `gettransferstatus` only, no credential, rate- and pending-limited per client; it shares the
    // node-check slots with the credentialed listener.
    let _wallet_server = o.get("wallet-listen").map(|bind| {
        let flt = |k: &str, d: f64| get(k, &d.to_string()).parse::<f64>().ok().filter(|x| x.is_finite() && *x >= 0.0).unwrap_or_else(|| die(k));
        let def = bundler_rpc::RateLimit::default();
        let w = bundler_rpc::Config::wallet();
        let cfg = bundler_rpc::Config {
            body_max: num("wallet-body-max", w.body_max as u64) as usize,
            max_inflight: (num("wallet-inflight", w.max_inflight as u64) as usize).max(1),
            pending_per_client: num("wallet-pending", w.pending_per_client as u64) as usize,
            rate: Some(bundler_rpc::RateLimit { per_sec: flt("wallet-rate", def.per_sec), burst: flt("wallet-burst", def.burst), submit_cost: flt("wallet-submit-cost", def.submit_cost) }),
            trust_forwarded: o.contains_key("wallet-trust-forwarded"),
            // The binary upload route beside JSON-RPC (docs/arrival-path.md §5); off by default.
            binary_upload: o.contains_key("wallet-binary"),
            // Reserve-then-upload (docs/arrival-path.md §6); off by default.
            reserve: o.contains_key("wallet-reserve").then(|| {
                let d = bundler_rpc::ReserveConfig::default();
                bundler_rpc::ReserveConfig {
                    ttl: Duration::from_secs(num("reserve-ttl-s", d.ttl.as_secs()).max(1)),
                    max: (num("reserve-max", d.max as u64) as usize).max(1),
                    per_client: (num("reserve-per-client", d.per_client as u64) as usize).max(1),
                }
            }),
            ..w
        };
        eprintln!("wallet listener {bind}: rate {}/s burst {} submit cost {}, {} pending per client, {} in flight", flt("wallet-rate", def.per_sec), flt("wallet-burst", def.burst), flt("wallet-submit-cost", def.submit_cost), cfg.pending_per_client, cfg.max_inflight);
        let wallet = bundler_node::serve::WalletFed(fed.clone(), Duration::from_secs(num("wallet-check-timeout-s", bundler_node::serve::WALLET_CHECK_TIMEOUT.as_secs())));
        bundler_rpc::serve(bind, Arc::new(wallet), cfg).unwrap_or_else(|e| die(&e.to_string()))
    });
    let mut sc = Sidecar::new(node, api.clone(), sidecar::Config { per_block_max: num("per-block", 4) as usize, activation_height: activation, min_transfers: num("min-deliver-transfers", 1) as u32, ..Default::default() });
    if let Some(cfg) = b_root {
        // The root's System B top proof gets the final `b2verify root` checks before it leaves.
        let p = B2Process::new(cfg).unwrap_or_else(|e| die(&e.to_string()));
        sc.root_check = Some(Box::new(move |c| p.verify_root(0, c.depth, &c.root, &c.proof_b).is_ok()));
    } else if serve && v.0.b.is_some() {
        let v = v.clone();
        sc.root_check = Some(Box::new(move |c| v.0.b.as_ref().is_some_and(|p| p.verify_root(0, c.depth, &c.root, &c.proof_b).is_ok())));
    }
    // Delivery off the step loop (root check and submitbundle on their own thread); --inline-deliver
    // keeps it on the loop. After the root check is set: the courier takes it.
    if !o.contains_key("inline-deliver") {
        sc.start_courier(Ycashd(courier_client, activation));
    }
    let mut last = (usize::MAX, 0, 0, 0);
    let mut last_v = 0usize;
    let every = Duration::from_millis(num("interval-ms", 1000));
    loop {
        match sc.step() {
            Ok(st) => {
                for (t, a) in &st.absorbed {
                    eprintln!("absorb {t} -> {a:?}");
                }
                let plan = api.with(|c, _| (c.nodes.len(), c.stats.subs_built, c.ready_tasks(), c.mempool.entries.len()));
                // Admit first: transfers waiting for their proof check, and the oldest one's age.
                let (vn, vold) = fed.verifying_stats();
                if plan != last || vn > 0 || last_v > 0 {
                    eprintln!("planner: nodes {} subs_built {} ready_tasks {} mempool {} verifying {} oldest_s {:.1}", plan.0, plan.1, plan.2, plan.3, vn, vold.as_secs_f64());
                    last = plan;
                    last_v = vn;
                }
                for l in &st.log {
                    eprintln!("{l}");
                }
                // The arrival path's lag per stage: planner (log events not yet committed) and the
                // deferred System B checks waiting.
                if let Some(i) = api.intake() {
                    let st = i.stats();
                    let lag = i.log.lag(bundler_core::intake::PLANNER);
                    if lag > 0 || fed.b_pending() > 0 || st.busy > 0 {
                        eprintln!("arrival: planner_lag {lag} b_pending {} staged {} busy {} to_planner_ms_avg {:.2} max {:.2} blobs {} blob_bytes {}", fed.b_pending(), st.staged, st.busy, st.to_planner_us as f64 / st.planned.max(1) as f64 / 1000.0, st.to_planner_max_us as f64 / 1000.0, i.store.usage().blobs, i.store.usage().bytes);
                    }
                } else if fed.b_pending() > 0 {
                    eprintln!("arrival: b_pending {}", fed.b_pending());
                }
                for (r, res) in &st.delivered {
                    eprintln!("bundle {} -> {:?}", r.iter().map(|b| format!("{b:02x}")).collect::<String>(), res);
                }
            }
            Err(e) => eprintln!("node: {e:?}"),
        }
        std::thread::sleep(every);
    }
}

/// The core and the pool share one verifier.
struct VerifierRef<V>(Arc<V>);
impl<V: ProofVerifier> ProofVerifier for VerifierRef<V> {
    fn verify_wallet(&self, s: bundler_core::System, p: &yugen_ref::statement::Public, l: &bundler_core::B32, b: &[u8]) -> bool {
        self.0.verify_wallet(s, p, l, b)
    }
    fn verify_task(&self, k: bundler_core::TaskKind, s: &bundler_core::B32, p: &[u8]) -> bool {
        self.0.verify_task(k, s, p)
    }
    fn verify_task_at(&self, k: bundler_core::TaskKind, m: u8, d: u8, s: &bundler_core::B32, p: &[u8]) -> bool {
        self.0.verify_task_at(k, m, d, s, p)
    }
    fn verify_task_in(&self, k: bundler_core::TaskKind, m: u8, s: &bundler_core::B32, p: &[u8]) -> bool {
        self.0.verify_task_in(k, m, s, p)
    }
}

impl<V: bundler_core::DepositCheck> bundler_core::DepositCheck for VerifierRef<V> {
    fn deposit_ok(&self, t: &yugen_ref::transfer::Transfer, vin: &[yugen_ref::bundle::DepositInput], vout: &[u8]) -> bool {
        self.0.deposit_ok(t, vin, vout)
    }
}

fn die(m: &str) -> ! {
    eprintln!("yugen-bundlerd: {m}");
    std::process::exit(2)
}
