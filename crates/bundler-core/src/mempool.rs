//! The mempool of pending transfers (TP-1, TP-2): admission, the nullifier index and the conflict
//! rule, announcements against proof bodies, expiry, retention and status by `nf_1`.

use crate::chain::{AppliedTransfer, ChainState};
use crate::config::Config;
use crate::statement::{self, consts, AnchorInfo};
use crate::types::*;
use crate::verify::{DepositCheck, ProofVerifier};
use std::collections::{BTreeMap, VecDeque};
use yugen_ref::bundle::DepositInput;
use yugen_ref::transfer::{Transfer, FLAG_CANARY_ANY, FLAG_LEAFFEE};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletProofs {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
}

impl WalletProofs {
    pub fn bytes(&self) -> u64 {
        (self.a.len() + self.b.len()) as u64
    }
}

/// Wallet proofs held in the blob store (docs/arrival-path.md §3): their keys (SHA-256 of the
/// bytes) and lengths. The planner and the lease path read only these; a prover's input download
/// reads the bytes from the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredProofs {
    pub a: crate::blob::BlobKey,
    pub b: crate::blob::BlobKey,
    pub len: [u64; 2],
}

/// An entry's wallet proofs: in memory (every route as before), or in the blob store (the intake).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldProofs {
    Inline(WalletProofs),
    Stored(StoredProofs),
}

impl HeldProofs {
    /// The proofs' lengths, wherever they are held.
    pub fn bytes(&self) -> u64 {
        match self {
            HeldProofs::Inline(p) => p.bytes(),
            HeldProofs::Stored(s) => s.len[0] + s.len[1],
        }
    }
    /// Bytes this entry keeps in memory for its proofs.
    pub fn resident(&self) -> u64 {
        match self {
            HeldProofs::Inline(p) => p.bytes(),
            HeldProofs::Stored(_) => 0,
        }
    }
}

/// The small record an intake hands the planner (docs/arrival-path.md §3): everything the core
/// needs to admit, plan and lease a transfer, with its wallet proofs by key. The intake that made it
/// has checked the proofs (the node's `yugen_checktransfer`); the core does not check them again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferRecord {
    /// The transfer in the encoding of §7.1.
    pub transfer: Vec<u8>,
    pub vout: Option<Vec<u8>>,
    pub vin: Vec<DepositInput>,
    /// The statement digests of the two proofs (`statement::proof_hash`), computed at intake.
    pub proof_hash: [B32; 2],
    pub stored: StoredProofs,
}

/// Wallet proofs as admission receives them.
enum ProofsIn {
    Bytes(WalletProofs),
    /// Checked by the intake that stored them.
    Checked([B32; 2], StoredProofs),
}

impl ProofsIn {
    fn len(&self) -> [u64; 2] {
        match self {
            ProofsIn::Bytes(p) => [p.a.len() as u64, p.b.len() as u64],
            ProofsIn::Checked(_, s) => s.len,
        }
    }
}

/// A transfer as submitted: the pending-transfer object `ptx` (bundle route) or a leaf transfer
/// taken out of its transaction by the node.
#[derive(Clone, Debug)]
pub struct Submission {
    /// The transfer in the encoding of §7.1.
    pub transfer: Vec<u8>,
    /// The transparent output vector, iff flag `VB` (§15.1).
    pub vout: Option<Vec<u8>>,
    /// The transparent inputs of a deposit.
    pub vin: Vec<DepositInput>,
    pub proofs: WalletProofs,
}

/// The light part of TP-1: the transfer and its two proof hashes, relayed by every node.
#[derive(Clone, Debug)]
pub struct Announcement {
    pub transfer: Vec<u8>,
    pub proof_hash: [B32; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    /// A canary claim or another transfer that only the leaf route carries.
    WrongRoute,
    FeeTooLow,
    /// The anchor does not resolve for the next block, or the chain does not hold it.
    AnchorWindow,
    /// A nullifier is spent on chain.
    Spent,
    /// A nullifier is in flight in a transfer that this one does not out-pay (first seen wins).
    Conflict,
    BadProof,
    /// The host rule of §15.9 fails for a deposit.
    Deposit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Admitted; `replaced` names the transfer a fee bump evicted.
    Accepted { replaced: Option<Nf> },
    /// Already held (the same transfer): idempotent.
    AlreadyHeld,
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitResult {
    pub nf1: Option<Nf>,
    pub route: Option<Route>,
    pub outcome: Admit,
}

impl SubmitResult {
    pub fn accepted(&self) -> bool {
        !matches!(self.outcome, Admit::Refused(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryState {
    /// Nullifiers known, proofs not held.
    Announced,
    /// Held with verified proofs, in no live node.
    Pending,
    /// Under a live sub-bundle node.
    Covered(NodeId),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub nf1: Nf,
    pub transfer: Transfer,
    pub vout: Option<Vec<u8>>,
    pub vin: Vec<DepositInput>,
    pub route: Route,
    pub fee: u64,
    pub class: u8,
    pub anchor: AnchorInfo,
    pub lpi: B32,
    pub proof_hash: [B32; 2],
    /// Dropped once a proven live sub-bundle covers the transfer (TP-1 retention).
    pub proofs: Option<HeldProofs>,
    pub received_ms: Ms,
    pub received_height: u32,
    pub order_key: B32,
    pub state: EntryState,
    /// Bytes of the transfer's record in a bundle (§15.1).
    pub record_bytes: u64,
}

impl Entry {
    pub fn class_fee(&self) -> u64 {
        consts::BASE_FEE << self.class
    }
}

/// The mempool. Keys are `nf_1`; `by_nf` maps either nullifier to its transfer.
#[derive(Default)]
pub struct Mempool {
    pub entries: BTreeMap<Nf, Entry>,
    pub by_nf: BTreeMap<Nf, Nf>,
    /// Transfers a block applied, kept for the reorg cache: `(height, entry)`.
    pub mined: BTreeMap<Nf, (u32, Entry)>,
    /// The txid that applied each entry of `mined` (the bundle's for a bundled transfer).
    pub mined_txid: BTreeMap<Nf, B32>,
    /// Tombstones: `(reason, height)`.
    pub dropped: BTreeMap<Nf, (DropReason, u32)>,
    /// Nullifiers spent on chain since the cache horizon: nullifier -> height.
    pub spent: BTreeMap<Nf, u32>,
    /// Wallet proofs dropped from entries, kept for the reorg cache, oldest first.
    pub proof_cache: VecDeque<(u32, Nf, HeldProofs)>,
    pub proof_cache_bytes: u64,
    pub stats: MempoolStats,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MempoolStats {
    pub admitted: u64,
    pub refused: u64,
    pub replaced: u64,
    pub expired: u64,
    pub wallet_proofs_verified: u64,
    pub proofs_dropped: u64,
}

/// A submission's record part (its proofs travel separately).
struct SubmissionParts {
    transfer: Vec<u8>,
    vout: Option<Vec<u8>>,
    vin: Vec<DepositInput>,
}

/// What admission decided beyond the result, for the caller's events.
pub struct Admitted {
    pub result: SubmitResult,
    pub ban: bool,
}

impl Mempool {
    fn conflict(&self, t: &Transfer) -> Option<Nf> {
        t.nf.iter().find_map(|n| self.by_nf.get(n).copied())
    }

    /// The fee a transfer must pay for its own weight at the relay rate (plan §7): a bundle-only
    /// transfer weighs its bytes, a leaf transfer its bytes and both proofs.
    fn relay_fee(cfg: &Config, route: Route, bytes: u64, proofs: u64) -> u64 {
        let w = bytes + if route == Route::Leaf { proofs } else { 0 };
        (cfg.relay_rate * w).div_ceil(1000)
    }

    /// Decode, route, anchor and nullifier checks shared by a submission and an announcement.
    fn precheck(&self, cfg: &Config, chain: &ChainState, bytes: &[u8]) -> Result<(Transfer, Route, AnchorInfo), Refusal> {
        let t = Transfer::decode(bytes).map_err(|_| Refusal::Malformed)?;
        if t.flags() & FLAG_CANARY_ANY != 0 {
            return Err(Refusal::WrongRoute);
        }
        let route = if t.flags() & FLAG_LEAFFEE != 0 { Route::Leaf } else { Route::Bundle };
        let _ = cfg;
        let anchor = chain.resolve(t.anchor_slot).ok_or(Refusal::AnchorWindow)?.clone();
        if t.nf.iter().any(|n| self.spent.contains_key(n)) {
            return Err(Refusal::Spent);
        }
        Ok((t, route, anchor))
    }

    /// The cheap checks of a reservation (docs/arrival-path.md §6): every check of admission that
    /// needs no proof bytes, on the record and the declared proof lengths. Changes nothing.
    pub fn cheap_check(&self, cfg: &Config, chain: &ChainState, transfer: &[u8], vout: Option<&[u8]>, vin: &[DepositInput], len: [u64; 2]) -> Result<Nf, (Option<Nf>, Admit)> {
        let (t, route, _) = self.precheck(cfg, chain, transfer).map_err(|r| (None, Admit::Refused(r)))?;
        let nf1 = t.nf[0];
        let no = |r| Err((Some(nf1), Admit::Refused(r)));
        if vout.is_some() != (t.value_balance != 0) || vin.is_empty() != (t.value_balance >= 0) {
            return no(Refusal::Malformed);
        }
        if t.value_balance != 0 && !statement::record_ok(transfer, vout, vin) {
            return no(Refusal::Malformed);
        }
        if len[0] == 0 || len[1] == 0 || len[0] > consts::LEAF_PROOF_MAX_A || len[1] > consts::LEAF_PROOF_MAX_B {
            return no(Refusal::Malformed);
        }
        let record_bytes = transfer.len() as u64 + vout.map_or(0, |v| v.len() as u64) + vin.iter().map(|i| 36 + 9 + i.script_sig.len() as u64).sum::<u64>();
        let own_weight = Self::relay_fee(cfg, route, record_bytes, len[0] + len[1]);
        if t.fee() < own_weight {
            return no(Refusal::FeeTooLow);
        }
        if let Some(old) = self.conflict(&t) {
            let e = &self.entries[&old];
            if e.transfer == t {
                return Err((Some(nf1), Admit::AlreadyHeld));
            }
            let olds: Vec<Nf> = { let mut v: Vec<Nf> = t.nf.iter().filter_map(|n| self.by_nf.get(n).copied()).collect(); v.dedup(); v };
            let old_fees: u64 = olds.iter().map(|o| self.entries[o].fee).sum();
            if olds.len() > 1 || t.fee() < old_fees + own_weight {
                return no(Refusal::Conflict);
            }
        }
        Ok(nf1)
    }

    /// Admission (TP-1): decode, the fee check first, the conflict rule, then both wallet proofs.
    /// On a plain node (`node_bundle` false) the proofs are checked and not stored.
    pub fn submit<V: ProofVerifier + DepositCheck>(&mut self, cfg: &Config, chain: &ChainState, v: &V, now: Ms, s: Submission) -> Admitted {
        self.admit(cfg, chain, v, now, s.transfer, s.vout, s.vin, ProofsIn::Bytes(s.proofs))
    }

    /// Admission of an intake's record (docs/arrival-path.md §3): every check of [`Self::submit`]
    /// but the two wallet proofs, which the intake checked; the entry holds them by key.
    pub fn submit_record<V: ProofVerifier + DepositCheck>(&mut self, cfg: &Config, chain: &ChainState, v: &V, now: Ms, r: TransferRecord) -> Admitted {
        self.admit(cfg, chain, v, now, r.transfer, r.vout, r.vin, ProofsIn::Checked(r.proof_hash, r.stored))
    }

    #[allow(clippy::too_many_arguments)]
    fn admit<V: ProofVerifier + DepositCheck>(&mut self, cfg: &Config, chain: &ChainState, v: &V, now: Ms, transfer: Vec<u8>, vout: Option<Vec<u8>>, vin: Vec<DepositInput>, proofs: ProofsIn) -> Admitted {
        let s = SubmissionParts { transfer, vout, vin };
        let len = proofs.len();
        let refuse = |nf1, route, r| Admitted { result: SubmitResult { nf1, route, outcome: Admit::Refused(r) }, ban: r == Refusal::BadProof };
        let (t, route, anchor) = match self.precheck(cfg, chain, &s.transfer) {
            Ok(x) => x,
            Err(r) => {
                self.stats.refused += 1;
                return refuse(None, None, r);
            }
        };
        let nf1 = t.nf[0];
        let (r_nf, r_route) = (Some(nf1), Some(route));
        macro_rules! no {
            ($r:expr) => {{
                self.stats.refused += 1;
                return refuse(r_nf, r_route, $r);
            }};
        }
        // The record's shape: an output vector exactly with `VB`, inputs exactly for a deposit.
        if s.vout.is_some() != (t.value_balance != 0) || s.vin.is_empty() != (t.value_balance >= 0) {
            no!(Refusal::Malformed);
        }
        // Spec 0.5.4 (§15.1): the VB record exactly as the bundle decoder reads it, so no record that
        // B1 refuses enters a bundle (one bad record makes the whole bundle invalid).
        if t.value_balance != 0 && !statement::record_ok(&s.transfer, s.vout.as_deref(), &s.vin) {
            no!(Refusal::Malformed);
        }
        if len[0] > consts::LEAF_PROOF_MAX_A || len[1] > consts::LEAF_PROOF_MAX_B {
            no!(Refusal::Malformed);
        }
        // The fee check comes first: fee class and weight are public.
        let record_bytes = s.transfer.len() as u64 + s.vout.as_ref().map_or(0, |v| v.len() as u64) + s.vin.iter().map(|i| 36 + 9 + i.script_sig.len() as u64).sum::<u64>();
        let own_weight = Self::relay_fee(cfg, route, record_bytes, len[0] + len[1]);
        if t.fee() < own_weight {
            no!(Refusal::FeeTooLow);
        }
        // The conflict rule: first seen wins; a replacement pays the old fee plus its own weight.
        let mut replaced = None;
        if let Some(old) = self.conflict(&t) {
            let e = &self.entries[&old];
            if e.transfer == t {
                if e.state != EntryState::Announced {
                    return Admitted { result: SubmitResult { nf1: r_nf, route: r_route, outcome: Admit::AlreadyHeld }, ban: false };
                }
            } else {
                // Both nullifiers may sit in two different transfers: the bump must out-pay each.
                let olds: Vec<Nf> = { let mut v: Vec<Nf> = t.nf.iter().filter_map(|n| self.by_nf.get(n).copied()).collect(); v.dedup(); v };
                let old_fees: u64 = olds.iter().map(|o| self.entries[o].fee).sum();
                if olds.len() > 1 || t.fee() < old_fees + own_weight {
                    no!(Refusal::Conflict);
                }
                replaced = Some(old);
            }
        }
        let vout = s.vout.clone().unwrap_or_default();
        let (public, lpi) = statement::leaf_public(&t, &vout, &anchor, cfg.branch_id, cfg.network, chain.mode);
        if t.value_balance < 0 && !v.deposit_ok(&t, &s.vin, &vout) {
            no!(Refusal::Deposit);
        }
        // A first, then B only if A passes (the cheaper check first). An intake's record was
        // checked where its bytes were.
        if let ProofsIn::Bytes(p) = &proofs {
            self.stats.wallet_proofs_verified += 1;
            if !v.verify_wallet(System::A, &public, &lpi, &p.a) {
                no!(Refusal::BadProof);
            }
            self.stats.wallet_proofs_verified += 1;
            if !v.verify_wallet(System::B, &public, &lpi, &p.b) {
                no!(Refusal::BadProof);
            }
        }
        if let Some(old) = replaced {
            self.remove(&old, DropReason::Replaced, chain.tip);
            self.stats.replaced += 1;
        }
        let (proof_hash, held) = match proofs {
            ProofsIn::Bytes(p) => ([statement::proof_hash(1, &p.a), statement::proof_hash(2, &p.b)], HeldProofs::Inline(p)),
            ProofsIn::Checked(h, st) => (h, HeldProofs::Stored(st)),
        };
        let hold = cfg.node_bundle;
        let entry = Entry {
            nf1,
            fee: t.fee(),
            class: t.fee_class,
            vout: s.vout,
            vin: s.vin,
            route,
            anchor,
            lpi,
            proof_hash,
            proofs: hold.then_some(held),
            received_ms: now,
            received_height: chain.tip,
            order_key: statement::order_key(&cfg.order_salt, &nf1),
            state: if hold { EntryState::Pending } else { EntryState::Announced },
            record_bytes,
            transfer: t,
        };
        self.insert(entry);
        self.dropped.remove(&nf1);
        self.stats.admitted += 1;
        Admitted { result: SubmitResult { nf1: r_nf, route: r_route, outcome: Admit::Accepted { replaced } }, ban: false }
    }

    /// An announcement (TP-1): the nullifiers become known network-wide; no proof is held.
    pub fn announce(&mut self, cfg: &Config, chain: &ChainState, now: Ms, a: Announcement) -> SubmitResult {
        let (t, route, anchor) = match self.precheck(cfg, chain, &a.transfer) {
            Ok(x) => x,
            Err(r) => return SubmitResult { nf1: None, route: None, outcome: Admit::Refused(r) },
        };
        let nf1 = t.nf[0];
        if let Some(old) = self.conflict(&t) {
            let outcome = if self.entries[&old].transfer == t { Admit::AlreadyHeld } else { Admit::Refused(Refusal::Conflict) };
            return SubmitResult { nf1: Some(nf1), route: Some(route), outcome };
        }
        // The public inputs need the output vector, which an announcement does not carry: `lpi` is
        // computed when the body arrives.
        let entry = Entry {
            nf1,
            fee: t.fee(),
            class: t.fee_class,
            vout: None,
            vin: vec![],
            route,
            anchor,
            lpi: [0u8; 32],
            proof_hash: a.proof_hash,
            proofs: None,
            received_ms: now,
            received_height: chain.tip,
            order_key: statement::order_key(&cfg.order_salt, &nf1),
            state: EntryState::Announced,
            record_bytes: a.transfer.len() as u64,
            transfer: t,
        };
        self.insert(entry);
        SubmitResult { nf1: Some(nf1), route: Some(route), outcome: Admit::Accepted { replaced: None } }
    }

    fn insert(&mut self, e: Entry) {
        if let Some(old) = self.entries.remove(&e.nf1) {
            for n in old.transfer.nf {
                self.by_nf.remove(&n);
            }
        }
        for n in e.transfer.nf {
            self.by_nf.insert(n, e.nf1);
        }
        self.entries.insert(e.nf1, e);
    }

    /// Takes a transfer out with a tombstone. Returns the entry (its node, if any, is the caller's to mark).
    pub fn remove(&mut self, nf1: &Nf, why: DropReason, height: u32) -> Option<Entry> {
        let e = self.entries.remove(nf1)?;
        for n in e.transfer.nf {
            self.by_nf.remove(&n);
        }
        self.dropped.insert(*nf1, (why, height));
        Some(e)
    }

    /// A transfer is live while it is held and unapplied: what TP-4 counts.
    pub fn is_live(&self, nf1: &Nf) -> bool {
        self.entries.contains_key(nf1)
    }

    /// Drops an entry's wallet proofs into the reorg cache (TP-1 retention).
    pub fn drop_proofs(&mut self, cfg: &Config, nf1: &Nf, height: u32) {
        if let Some(p) = self.entries.get_mut(nf1).and_then(|e| e.proofs.take()) {
            self.stats.proofs_dropped += 1;
            self.proof_cache_bytes += p.bytes();
            self.proof_cache.push_back((height, *nf1, p));
            while self.proof_cache_bytes > cfg.reorg_cache_bytes {
                let Some((_, _, old)) = self.proof_cache.pop_front() else { break };
                self.proof_cache_bytes -= old.bytes();
            }
        }
    }

    /// Returns cached wallet proofs to an entry that needs them again. False if the cache let them go.
    pub fn restore_proofs(&mut self, nf1: &Nf) -> bool {
        let Some(e) = self.entries.get_mut(nf1) else { return false };
        if e.proofs.is_some() {
            return true;
        }
        if let Some(i) = self.proof_cache.iter().position(|x| &x.1 == nf1) {
            let (_, _, p) = self.proof_cache.remove(i).unwrap();
            self.proof_cache_bytes -= p.bytes();
            e.proofs = Some(p);
            return true;
        }
        false
    }

    /// A connected block: marks applied transfers mined, drops transfers whose nullifiers were
    /// spent otherwise, expires what cannot be mined in the next block, and trims the caches.
    /// Returns `(mined, dropped)` as `nf_1` lists.
    pub fn connect(&mut self, cfg: &Config, chain: &ChainState, applied: &[AppliedTransfer], spent_other: &[Nf]) -> (Vec<Nf>, Vec<(Nf, DropReason)>) {
        let h = chain.tip;
        let (mut mined, mut dropped) = (Vec::new(), Vec::new());
        for a in applied {
            let hit: Vec<Nf> = { let mut v: Vec<Nf> = a.nf.iter().filter_map(|n| self.by_nf.get(n).copied()).collect(); v.dedup(); v };
            for nf1 in hit {
                let same = { let e = &self.entries[&nf1]; e.transfer.nf == a.nf && e.transfer.cm == a.cm };
                if same {
                    let e = self.entries.remove(&nf1).unwrap();
                    for n in e.transfer.nf {
                        self.by_nf.remove(&n);
                    }
                    self.mined.insert(nf1, (h, e));
                    self.mined_txid.insert(nf1, a.txid);
                    mined.push(nf1);
                } else {
                    self.remove(&nf1, DropReason::NullifierSpent, h);
                    dropped.push((nf1, DropReason::NullifierSpent));
                }
            }
            for n in a.nf {
                self.spent.insert(n, h);
            }
        }
        for n in spent_other {
            self.spent.insert(*n, h);
            if let Some(nf1) = self.by_nf.get(n).copied() {
                self.remove(&nf1, DropReason::NullifierSpent, h);
                dropped.push((nf1, DropReason::NullifierSpent));
            }
        }
        let expired: Vec<Nf> = self.entries.values().filter(|e| chain.blocks_left(e.anchor.height) == 0).map(|e| e.nf1).collect();
        for nf1 in expired {
            self.remove(&nf1, DropReason::Expired, h);
            self.stats.expired += 1;
            dropped.push((nf1, DropReason::Expired));
        }
        let keep = h.saturating_sub(cfg.reorg_cache_blocks);
        self.mined.retain(|_, (mh, _)| *mh >= keep);
        let kept = &self.mined;
        self.mined_txid.retain(|k, _| kept.contains_key(k));
        self.dropped.retain(|_, (_, dh)| *dh >= keep);
        self.spent.retain(|_, sh| *sh >= keep);
        while self.proof_cache.front().is_some_and(|x| x.0 < keep) {
            let (_, _, p) = self.proof_cache.pop_front().unwrap();
            self.proof_cache_bytes -= p.bytes();
        }
        (mined, dropped)
    }

    /// A disconnected block at `height` (§8.4): transfers it applied return, unapplied; transfers
    /// anchored at `height` or above are dropped. Returns `(returned, dropped)`.
    pub fn disconnect(&mut self, height: u32) -> (Vec<Nf>, Vec<Nf>) {
        self.spent.retain(|_, h| *h < height);
        let back: Vec<Nf> = self.mined.iter().filter(|(_, (h, _))| *h >= height).map(|(k, _)| *k).collect();
        let mut returned = Vec::new();
        for nf1 in back {
            let (_, mut e) = self.mined.remove(&nf1).unwrap();
            self.mined_txid.remove(&nf1);
            if e.transfer.nf.iter().any(|n| self.by_nf.contains_key(n)) {
                continue; // a conflicting transfer took its place meanwhile: first seen stays
            }
            e.state = if e.proofs.is_some() { EntryState::Pending } else { EntryState::Announced };
            self.insert(e);
            returned.push(nf1);
        }
        let lost: Vec<Nf> = self.entries.values().filter(|e| e.anchor.height >= height).map(|e| e.nf1).collect();
        for nf1 in &lost {
            self.remove(nf1, DropReason::AnchorLost, height.saturating_sub(1));
        }
        (returned, lost)
    }
}
