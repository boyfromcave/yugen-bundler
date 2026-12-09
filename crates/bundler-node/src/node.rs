//! What the sidecar needs from `ycashd` (the node interface, section "B: bundler sidecar").

use crate::rpc::{Client, RpcError};
use bundler_core::B32;
use bundler_proto::CandidateBundle;
use serde_json::{json, Value};
use yugen_ref::transfer::Transfer;

/// A block as `yugen_getblockdata` reports it.
#[derive(Clone, Debug)]
pub struct NodeBlock {
    pub height: u32,
    /// Internal byte order (the order the transfer hash binds; the RPC prints it reversed).
    pub hash: B32,
    pub root_after: [u8; 48],
    pub transfers: Vec<Transfer>,
    /// The txid of each of `transfers` as the node prints it (a bundled transfer's is the bundle's); zero
    /// where the node gives none.
    pub txids: Vec<B32>,
    /// `bstmt` of every bundle the block holds (proposed field `bundles`; empty while absent).
    pub bundles: Vec<B32>,
    /// The exit registry root after the block (`reg_root`); `None` while the node does not report it,
    /// read then as the empty registry's root (what the node's own leaf checks use, ycash6 `RegRoot()`).
    pub reg_root: Option<[u8; 48]>,
}

/// The node's answer to `submitbundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleReply {
    pub accepted: bool,
    pub txid: Option<String>,
    pub reason: Option<String>,
}

pub trait NodeRpc {
    /// `(tip height, Yugen active for the next block)` from `yugen_getinfo`.
    fn info(&self) -> Result<(u32, bool), RpcError>;
    /// `(pool_balance_zat, pool_cap_next_zat)` from `yugen_getinfo`; `None` when the node has no such
    /// fields (an older node), and the bundler then selects every deposit.
    fn pool(&self) -> Result<Option<(i64, i64)>, RpcError> {
        Ok(None)
    }
    fn block(&self, height: u32) -> Result<NodeBlock, RpcError>;
    /// `getrawmempool` (txids, RPC order hex).
    fn mempool(&self) -> Result<Vec<String>, RpcError>;
    /// `getrawtransaction <txid> 0`; `None` when it left the mempool meanwhile.
    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>, RpcError>;
    /// [`Self::raw_tx`] for each of `txids`, answers in the same order. The default asks one at a
    /// time; [`Ycashd`] asks [`RAW_TX_AT_ONCE`] at once (a leaf is about 1.4 MB, so each answer is
    /// a large hex string and the sidecar's mempool pass was bound to the round trips).
    fn raw_txs(&self, txids: &[String]) -> Vec<Result<Option<Vec<u8>>, RpcError>> {
        txids.iter().map(|t| self.raw_tx(t)).collect()
    }
    /// `submitbundle {"tx", "proofs": [A, B]}` (the node interface, "N: M2", ycash6 `3c5c5736c`).
    fn submit_bundle(&self, b: &CandidateBundle) -> Result<BundleReply, RpcError>;
    /// `yugen_checktransfer [{"tx":hex,"route":"leaf"|"deposit"}]` (decision record
    /// yugen-bundler-first rule 3): the node's admission checks for a submitted transfer, without
    /// entering it in the mempool. `Ok(nf1)` when it passes; a refusal is `Err(RpcError::Node(code,
    /// reason))`. The default (an older node) refuses every submission as busy.
    fn check_transfer(&self, _tx: &[u8], _route: &str) -> Result<B32, RpcError> {
        Err(RpcError::Io("yugen_checktransfer not available".into()))
    }
    /// [`NodeRpc::check_transfer`] with its own deadline (the open wallet route's shorter one).
    fn check_transfer_within(&self, tx: &[u8], route: &str, _timeout: std::time::Duration) -> Result<B32, RpcError> {
        self.check_transfer(tx, route)
    }
    /// `yugen_checktransfer` with `"checks"`: `Cheap` (every check but the wallet proofs) or `Proofs`
    /// (the same, then the proofs on the node's persistent verifier pool), docs/admit-first.md.
    /// `Ok((nf1, echo))`: `echo` is the node's `"checks"` echo (`None`: an older node that ignores
    /// the field and runs every check). A proofs pass counts only with `Some(Proofs)`. The default
    /// runs [`NodeRpc::check_transfer`] (every check) and echoes nothing.
    fn check_transfer_mode(&self, tx: &[u8], route: &str, _checks: Checks) -> Result<(B32, Option<Checks>), RpcError> {
        self.check_transfer(tx, route).map(|nf1| (nf1, None))
    }
    /// [`NodeRpc::check_transfer_mode_within`] with the pass's binding (ycash6 `yugen_checktransfer`
    /// fields `txid`, `proof_sha256`, `anchor_height`, `reg_root`, `tip_height`, `tip_hash`), `None`
    /// when the node returned none. The default returns none.
    fn check_transfer_bound(&self, tx: &[u8], route: &str, checks: Checks, timeout: std::time::Duration) -> Result<(B32, Option<Checks>, Option<PassCtx>), RpcError> {
        self.check_transfer_mode_within(tx, route, checks, timeout).map(|(n, e)| (n, e, None))
    }
    /// [`NodeRpc::check_transfer_mode`] with its own deadline (a batch item's remaining time).
    fn check_transfer_mode_within(&self, tx: &[u8], route: &str, checks: Checks, _timeout: std::time::Duration) -> Result<(B32, Option<Checks>), RpcError> {
        self.check_transfer_mode(tx, route, checks)
    }
    /// `gettxout <txid> <n> true`: whether a deposit's input coin is still unspent, its spends in
    /// the mempool counted. `txid` in transaction (internal) byte order. The default: unspent.
    fn coin_unspent(&self, _txid: &[u8; 32], _index: u32) -> Result<bool, RpcError> {
        Ok(true)
    }
}

/// What a proof pass was bound to: the transaction, the bytes of each proof the call verified, and
/// the chain context it was checked in (docs/arrival-path.md §4). Two passes combine only when
/// [`PassCtx::binds`] holds and each one's proof digest is the digest of the bytes held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassCtx {
    /// As the node sends it (display order); compared, never interpreted.
    pub txid: B32,
    /// SHA-256 of the System A and System B proofs the call verified (`None`: not run).
    pub proof_sha256: [Option<B32>; 2],
    pub anchor_height: u32,
    pub reg_root: B32,
    pub tip_height: u32,
    pub tip_hash: B32,
}

impl PassCtx {
    /// Same transaction, anchor, registry root and tip.
    pub fn binds(&self, o: &PassCtx) -> bool {
        self.txid == o.txid && self.anchor_height == o.anchor_height && self.reg_root == o.reg_root && self.tip_height == o.tip_height && self.tip_hash == o.tip_hash
    }
    fn parse(v: &Value) -> Option<PassCtx> {
        let h = |x: &Value| hexv::<32>(x);
        Some(PassCtx {
            txid: h(&v["txid"])?,
            proof_sha256: [h(&v["proof_sha256"]["a"]), h(&v["proof_sha256"]["b"])],
            anchor_height: u32::try_from(v["anchor_height"].as_u64()?).ok()?,
            reg_root: h(&v["reg_root"])?,
            tip_height: u32::try_from(v["tip_height"].as_u64()?).ok()?,
            tip_hash: h(&v["tip_hash"])?,
        })
    }
}

/// What a `yugen_checktransfer` call runs (docs/admit-first.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checks {
    Cheap,
    Proofs,
    /// The cheap checks and the System A wallet proof only (deferred System B,
    /// docs/arrival-path.md §4). A node without the mode answers another echo (or none); the
    /// caller then falls back to `Proofs`.
    ProofA,
    /// The System B wallet proof only (the deferred check).
    ProofB,
}

/// The `"checks"` values of the node's split proof checks (ycash6 `yugen_checktransfer`, "proof-a"
/// and "proof-b"). The node answers `"systems"`, the proofs that call verified; a pass counts only
/// for the systems listed, never inferred from the mode sent.
pub const CHECK_MODE_A: &str = "proof-a";
pub const CHECK_MODE_B: &str = "proof-b";

/// A ycashd node over JSON-RPC, and Yugen's activation height on its network (anchors below it are invalid).
pub struct Ycashd(pub Client, pub u32);

/// `getrawtransaction` calls [`Ycashd`] makes at once for the sidecar's mempool pass: below the
/// node's `-rpcthreads 8` less the wallet route's and batches' check slots (docs/batch-submit.md).
pub const RAW_TX_AT_ONCE: usize = 2;

fn hexv<const N: usize>(v: &Value) -> Option<[u8; N]> {
    hex::decode(v.as_str()?).ok()?.try_into().ok()
}

fn bad(m: &str) -> RpcError {
    RpcError::Http(format!("unexpected reply: {m}"))
}

impl NodeRpc for Ycashd {
    fn raw_txs(&self, txids: &[String]) -> Vec<Result<Option<Vec<u8>>, RpcError>> {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let out: Vec<std::sync::Mutex<Option<Result<Option<Vec<u8>>, RpcError>>>> = txids.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..RAW_TX_AT_ONCE.min(txids.len()) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(t) = txids.get(i) else { return };
                    *out[i].lock().unwrap() = Some(self.raw_tx(t));
                });
            }
        });
        out.into_iter().map(|m| m.into_inner().unwrap().unwrap_or_else(|| Err(RpcError::Io("not fetched".into())))).collect()
    }

    fn info(&self) -> Result<(u32, bool), RpcError> {
        let v = self.0.call("yugen_getinfo", json!([]))?;
        Ok((v["tip_height"].as_u64().ok_or_else(|| bad("tip_height"))? as u32, v["active"].as_bool().unwrap_or(false)))
    }

    fn pool(&self) -> Result<Option<(i64, i64)>, RpcError> {
        let v = self.0.call("yugen_getinfo", json!([]))?;
        Ok(v["pool_balance_zat"].as_i64().zip(v["pool_cap_next_zat"].as_i64()))
    }

    fn block(&self, height: u32) -> Result<NodeBlock, RpcError> {
        let v = self.0.call("yugen_getblockdata", json!([height]))?;
        let mut hash: B32 = hexv(&v["hash"]).ok_or_else(|| bad("hash"))?;
        hash.reverse();
        let root_after = hexv(&v["root_after"]).unwrap_or([0; 48]);
        let (mut transfers, mut txids) = (vec![], vec![]);
        for t in v["transfers"].as_array().into_iter().flatten() {
            let b = hex::decode(t["transfer"].as_str().unwrap_or("")).map_err(|_| bad("transfer"))?;
            transfers.push(Transfer::decode(&b).map_err(|_| bad("transfer"))?);
            txids.push(hexv::<32>(&t["txid"]).unwrap_or([0; 32]));
        }
        // B-RPC-2 lists each bundle as an object with its `stmt`; a bare hex string is read too.
        let bundles = v["bundles"].as_array().into_iter().flatten().filter_map(|b| hexv::<32>(b).or_else(|| hexv::<32>(&b["stmt"]))).collect();
        let reg_root = hexv(&v["reg_root"]);
        Ok(NodeBlock { height, hash, root_after, transfers, txids, bundles, reg_root })
    }

    fn mempool(&self) -> Result<Vec<String>, RpcError> {
        let v = self.0.call("getrawmempool", json!([]))?;
        Ok(v.as_array().ok_or_else(|| bad("getrawmempool"))?.iter().filter_map(|x| x.as_str().map(String::from)).collect())
    }

    fn raw_tx(&self, txid: &str) -> Result<Option<Vec<u8>>, RpcError> {
        match self.0.call("getrawtransaction", json!([txid, 0])) {
            Ok(v) => Ok(v.as_str().and_then(|s| hex::decode(s).ok())),
            // -5: no such transaction (mined or evicted since getrawmempool).
            Err(RpcError::Node(-5, _)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn check_transfer(&self, tx: &[u8], route: &str) -> Result<B32, RpcError> {
        // The node verifies both wallet proofs (and a deposit's scripts) before it answers.
        let c = Client { timeout: self.0.timeout.max(CHECK_TRANSFER_TIMEOUT), ..self.0.clone() };
        let v = c.call("yugen_checktransfer", json!([{"tx": hex::encode(tx), "route": route}]))?;
        if v["ok"].as_bool() != Some(true) {
            return Err(RpcError::Node(0, v["reason"].as_str().unwrap_or("refused").to_string()));
        }
        hexv(&v["nf1"]).ok_or_else(|| bad("nf1"))
    }

    fn check_transfer_within(&self, tx: &[u8], route: &str, timeout: std::time::Duration) -> Result<B32, RpcError> {
        let c = Client { timeout, ..self.0.clone() };
        let v = c.call("yugen_checktransfer", json!([{"tx": hex::encode(tx), "route": route}]))?;
        if v["ok"].as_bool() != Some(true) {
            return Err(RpcError::Node(0, v["reason"].as_str().unwrap_or("refused").to_string()));
        }
        hexv(&v["nf1"]).ok_or_else(|| bad("nf1"))
    }

    fn check_transfer_mode(&self, tx: &[u8], route: &str, checks: Checks) -> Result<(B32, Option<Checks>), RpcError> {
        self.check_transfer_mode_within(tx, route, checks, self.0.timeout.max(CHECK_TRANSFER_TIMEOUT))
    }

    fn check_transfer_mode_within(&self, tx: &[u8], route: &str, checks: Checks, timeout: std::time::Duration) -> Result<(B32, Option<Checks>), RpcError> {
        self.check_transfer_bound(tx, route, checks, timeout).map(|(n, e, _)| (n, e))
    }

    fn check_transfer_bound(&self, tx: &[u8], route: &str, checks: Checks, timeout: std::time::Duration) -> Result<(B32, Option<Checks>, Option<PassCtx>), RpcError> {
        let mode = match checks {
            Checks::Cheap => "cheap",
            Checks::Proofs => "proofs",
            Checks::ProofA => CHECK_MODE_A,
            Checks::ProofB => CHECK_MODE_B,
        };
        let c = Client { timeout, ..self.0.clone() };
        let v = c.call("yugen_checktransfer", json!([{"tx": hex::encode(tx), "route": route, "checks": mode}]))?;
        if v["ok"].as_bool() != Some(true) {
            return Err(RpcError::Node(0, v["reason"].as_str().unwrap_or("refused").to_string()));
        }
        let nf1 = hexv(&v["nf1"]).ok_or_else(|| bad("nf1"))?;
        // What was verified: the node's `"systems"` when it sends them, its `"checks"` echo otherwise.
        let echo = match v["systems"].as_array() {
            Some(sys) => {
                let has = |x: &str| sys.iter().any(|s| s.as_str() == Some(x));
                match (has("a"), has("b")) {
                    (true, true) => Some(Checks::Proofs),
                    (true, false) => Some(Checks::ProofA),
                    (false, true) => Some(Checks::ProofB),
                    (false, false) => Some(Checks::Cheap),
                }
            }
            None => match v["checks"].as_str() {
                Some("cheap") => Some(Checks::Cheap),
                Some("proofs") => Some(Checks::Proofs),
                _ => None,
            },
        };
        Ok((nf1, echo, PassCtx::parse(&v)))
    }

    fn coin_unspent(&self, txid: &[u8; 32], index: u32) -> Result<bool, RpcError> {
        let mut be = *txid;
        be.reverse();
        Ok(!self.0.call("gettxout", json!([hex::encode(be), index, true]))?.is_null())
    }

    fn submit_bundle(&self, b: &CandidateBundle) -> Result<BundleReply, RpcError> {
        // The envelope (spec 0.5.4, rule B1a): expiry from the field's first anchor table entry at the next block.
        let (tip, _) = self.info()?;
        let expiry = crate::tx::bundle_expiry_at(&b.tx.0, tip + 1, self.1).ok_or_else(|| bad("bundle field: first anchor expired"))?;
        let tx = crate::tx::build(&b.tx.0, &[], &[], expiry);
        // The node counts words, the job wire counts bytes (and may carry a magic).
        let pb = bundler_core::b2proc::submit_form(&b.proof_b.0);
        // The node checks both proofs (b2verify) before it answers: a ~2 MB body on a loaded node.
        let c = Client { timeout: self.0.timeout.max(SUBMIT_BUNDLE_TIMEOUT), ..self.0.clone() };
        submit_reply(c.call("submitbundle", json!([{"tx": hex::encode(tx), "proofs": [hex::encode(&b.proof_a.0), hex::encode(&pb)]}])))
    }
}

/// Read/write timeout for `yugen_checktransfer` (both wallet proofs verified on a ~1.4 MB body).
pub const CHECK_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Read/write timeout for `submitbundle` (900 s): the node runs the full System B check on a ~2 MB
/// body before replying; a short timeout (EAGAIN) made the bundler retry a bundle already accepted.
pub const SUBMIT_BUNDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);

/// The node's answer to `submitbundle`. "transaction already in the mempool" (-27) is raised only
/// for the same transaction hash (ycash6 `rpc/yugen.cpp`, `mempool.exists(tx.GetHash())`), i.e. a
/// retry of a submission the node accepted: counted as accepted.
pub fn submit_reply(r: Result<Value, RpcError>) -> Result<BundleReply, RpcError> {
    match r {
        Ok(v) => Ok(BundleReply { accepted: true, txid: v["txid"].as_str().map(String::from), reason: None }),
        Err(RpcError::Node(-27, m)) if m.contains("already in the mempool") => {
            eprintln!("submitbundle: {m} (an earlier attempt was accepted); counted as accepted");
            Ok(BundleReply { accepted: true, txid: None, reason: Some(m) })
        }
        // A refusal is the node's answer (settles the root); transport errors retry.
        Err(RpcError::Node(_, m)) => Ok(BundleReply { accepted: false, txid: None, reason: Some(m) }),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod submit_tests {
    use super::*;

    #[test]
    fn already_in_mempool_is_accepted_and_timeout_fits_large_bodies() {
        let r = submit_reply(Err(RpcError::Node(-27, "transaction already in the mempool".into()))).unwrap();
        assert!(r.accepted);
        let r = submit_reply(Err(RpcError::Node(18, "bad-yugen-nullifier-in-mempool".into()))).unwrap();
        assert!(!r.accepted);
        assert!(submit_reply(Err(RpcError::Io("Resource temporarily unavailable (os error 35)".into()))).is_err());
        assert!(submit_reply(Ok(json!({"txid": "ab"}))).unwrap().accepted);
        assert!(SUBMIT_BUNDLE_TIMEOUT.as_secs() >= 600);
    }
}
