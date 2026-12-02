//! The one module that touches the specification's reference crate for statements, pay and weight.
//!
//! Nothing here reimplements consensus: every digest, record cell, the pay rule, the record run and
//! the weight rule are calls into `yugen-ref` (specification 0.5.1, tag `spec-0.5.1`, `d25a89c`).
//!
//! # Records (0.5.1, SPEC-207, SPEC-208)
//!
//! Every proof of a record node has its own payout record, in slot `A` (System A's proof), `I1` and
//! `I2` (System B's Internal proofs; `I2` only for 3 or 4 inputs) or `T` (System B's Top proof). A
//! record cell is `H_host-rec(Hvar_host-script(script) || LE16(0))`, or zero when unclaimed, and the
//! node's `attr` cell is `H_node-recs(c_A || c_I1 || c_I2 || c_T)`. An Internal proof binds its own
//! cell in its B-private statement ([`internal_statement`]); the A and Top proofs are for the whole
//! list ([`Records`]), so their provers are designated together once the Internals are verified
//! (L2, §15.4 "Who knows the list when").

use crate::types::{Script, TaskKind, B32, B48};
use yugen_ref::bundle::{self, AnchorEntry, Bundle, DepositInput, Node, Record};
use yugen_ref::params;
use yugen_ref::safety::{self, BundlePay, TxKind, TxWeight};
use yugen_ref::statement::Public;
use yugen_ref::transfer::{self, Transfer, TxContext};

/// The record model in force, shown in status output and reports.
pub const RECORD_MODEL: &str = "spec 0.5.1: a record per proof (slots A, I1, I2, T), payee table";

/// The scripts of a node's record list by slot (empty = unclaimed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    pub a: Script,
    /// `I1`, `I2`.
    pub i: [Script; 2],
    pub t: Script,
}

impl Records {
    /// Every slot claimed by `s` (one prover for the whole node).
    pub fn all(s: &[u8]) -> Records {
        Records { a: s.to_vec(), i: [s.to_vec(), s.to_vec()], t: s.to_vec() }
    }
    /// The record list of a node of `inputs` inputs, in encoding order (§15.2): `A, I1, T` or `A, I1, I2, T`.
    pub fn list(&self, inputs: usize) -> Vec<Script> {
        if bundle::record_slots(inputs) == 3 {
            vec![self.a.clone(), self.i[0].clone(), self.t.clone()]
        } else {
            vec![self.a.clone(), self.i[0].clone(), self.i[1].clone(), self.t.clone()]
        }
    }
    /// From a record list of a decoded node.
    pub fn of(tree: &Node) -> Records {
        let mut r = Records::default();
        for (slot, s) in tree.records() {
            match slot {
                bundle::SLOT_A => r.a = s.to_vec(),
                bundle::SLOT_I1 => r.i[0] = s.to_vec(),
                bundle::SLOT_I2 => r.i[1] = s.to_vec(),
                _ => r.t = s.to_vec(),
            }
        }
        r
    }
}

/// The consensus slot of a task kind (§15.2).
pub fn slot(kind: TaskKind) -> u8 {
    match kind {
        TaskKind::A => bundle::SLOT_A,
        TaskKind::BInternal(0) => bundle::SLOT_I1,
        TaskKind::BInternal(_) => bundle::SLOT_I2,
        TaskKind::BTop => bundle::SLOT_T,
    }
}

/// The record cell of one proof (§15.3 since 0.5.1): zero when unclaimed.
pub fn rec_cell(script: &[u8]) -> B32 {
    bundle::rec_cell(script)
}

/// A payout script is one of the three templates of §15.2 (SPEC-203), and not empty.
pub fn payout_script_ok(s: &[u8]) -> bool {
    !s.is_empty() && bundle::payout_template_ok(s)
}

/// What the chain supplies for an anchor height (§7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorInfo {
    pub height: u32,
    pub anchor_root: B48,
    pub reg_root: B48,
    pub block_hash: B32,
}

/// A transfer's public inputs and leaf digest `lpi` as rule B3 computes them (§15.3).
pub fn leaf_public(t: &Transfer, vout: &[u8], a: &AnchorInfo, branch_id: u32, network: u8, mode: u8) -> (Public, B32) {
    let ctx = TxContext { branch_id, network, anchor_height: a.height, anchor_root: a.anchor_root, anchor_block_hash: a.block_hash, vout: vout.to_vec() };
    let th = transfer::transfer_hash(t, &ctx);
    let (vb_in, vb_out) = t.vb_split();
    let public = Public { anchor_root: a.anchor_root, nf: t.nf, cm: t.cm, fee: t.fee(), vb_in, vb_out, sig_digest: yugen_ref::falcon::sig_digest(&th), auth_mode: mode, reg_root: a.reg_root };
    let lpi = bundle::leaf_pi_digest(&public);
    (public, lpi)
}

/// A node with its record written and its digest computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    pub tree: Node,
    pub digest: B32,
}

/// A sub-bundle over `lpis` (1 to 4) with its record list.
pub fn bind_sub(lpis: &[B32], recs: &Records, mode: u8) -> Bound {
    assert!((1..=params::BUNDLE_LEAVES_MAX).contains(&lpis.len()));
    let tree = Node::Sub { count: lpis.len() as u8, recs: recs.list(lpis.len()) };
    let digest = bundle::node_digest(&tree, lpis, mode).0;
    Bound { tree, digest }
}

/// A merge over `kids` (2 to 4 bound children, in order) with its record list, `lpis` the leaf
/// digests under them in list order.
pub fn bind_merge(kids: Vec<Node>, lpis: &[B32], recs: &Records, mode: u8) -> Bound {
    assert!((2..=params::BUNDLE_ARITY_MAX).contains(&kids.len()), "a merge of one child carries no record and is never built");
    let tree = Node::Merge { recs: recs.list(kids.len()), kids };
    let (digest, n) = bundle::node_digest(&tree, lpis, mode);
    assert_eq!(n, lpis.len());
    Bound { tree, digest }
}

/// The six cells of a node (§15.3), for the wire contract and the Internal statements. The cells
/// are composed here from the reference crate's hashes; `tests/vectors.rs` checks that
/// `H_bundle-node` over them is the node's digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cells {
    pub depth: u8,
    pub auth_mode: u8,
    pub count: u16,
    pub content: B32,
    pub attr: B32,
    pub proofs: u32,
}

impl Cells {
    /// `depth (1) || LE16(count) || content || attr || LE32(proofs)`, 71 bytes: a child's cells as
    /// System B's Internal commitment absorbs them (`yugen-proof-b2` `bvirt.rs` `commit_cells`).
    fn int_bytes(&self) -> Vec<u8> {
        let mut o = vec![self.depth];
        o.extend_from_slice(&self.count.to_le_bytes());
        o.extend_from_slice(&self.content);
        o.extend_from_slice(&self.attr);
        o.extend_from_slice(&self.proofs.to_le_bytes());
        o
    }
}

/// The cells of a node whose record list is `tree`'s (`inputs` are the leaf digests of a
/// sub-bundle or the child digests of a merge, in order).
pub fn node_cells(tree: &Node, inputs: &[B32], mode: u8) -> Cells {
    let mut c = cells_open(tree, inputs, mode);
    c.attr = bundle::node_attr(tree);
    c
}

/// The cells without `attr` (zero): what is known of a node before its A and Top provers are
/// designated. `tree` gives the shape only.
pub fn cells_open(tree: &Node, inputs: &[B32], mode: u8) -> Cells {
    use yugen_ref::hash::{hvar, Dom};
    let dom = if matches!(tree, Node::Sub { .. }) { Dom::BundleList } else { Dom::BundleKids };
    Cells { depth: tree.depth(), auth_mode: mode, count: inputs.len() as u16, content: hvar(dom, &inputs.concat()), attr: [0; 32], proofs: tree.proofs() }
}

/// The four record cells of a node in slot order `A`, `I1`, `I2`, `T` (zero for an absent slot):
/// the inputs of its `attr` cell, which the A and Top tasks carry.
pub fn record_cells(tree: &Node) -> [B32; 4] {
    bundle::node_cells(tree)
}

/// `H_bundle-node` over six cells (§15.3), by the reference crate's framed hash.
pub fn cells_digest(c: &Cells) -> B32 {
    yugen_ref::hash::h(yugen_ref::hash::Dom::BundleNode, &[&[c.depth, c.auth_mode], &c.count.to_le_bytes(), &c.content, &c.attr, &c.proofs.to_le_bytes()])
}

/// The work weight `w_q` of the proof in `kind`'s slot of a node shaped as `tree` (§13.3.1, §13.3.3).
pub fn work(tree: &Node, kind: TaskKind) -> u64 {
    tree.work(slot(kind))
}

/// What an Internal proof's statement is over: the leaf digests (a sub-bundle's half) or the
/// child cells (a merge's half), one or two.
pub enum Half<'a> {
    Leaves(&'a [B32]),
    Children(&'a [Cells]),
}

/// The statement an Internal proof is held to: System B's commitment `E` with the prover's record
/// cell `c` (CHANGELOG 0.5.1 "For the circuit teams", System B item 1; BC-6 (a)):
/// `H_int(OVER_LEAVES || LE16(n_I) || lpi_1 || lpi_2 || c)` (99 bytes) or
/// `H_int(OVER_CELLS || LE16(k_I) || cells_1 || cells_2 || c)` (177 bytes), a position past the
/// count as zeros, `H_int` the framed hash of identifier `0xbf` (§3.1 framing, reserved by
/// SPEC-198). B-private, not a consensus value: the bodies follow `yugen-proof-b2` `bvirt.rs`
/// (`commit_leaves`, `commit_cells`) with the cell appended as 0.5.1 states. Adapted; to be
/// checked against System B's own vectors once its 0.5.1 Internal statements exist.
pub fn internal_statement(half: Half, cell: &B32) -> B32 {
    let mut body = Vec::with_capacity(177);
    match half {
        Half::Leaves(l) => {
            assert!((1..=2).contains(&l.len()));
            body.push(0u8);
            body.extend_from_slice(&(l.len() as u16).to_le_bytes());
            for j in 0..2 {
                body.extend_from_slice(l.get(j).unwrap_or(&[0u8; 32]));
            }
        }
        Half::Children(c) => {
            assert!((1..=2).contains(&c.len()));
            body.push(1u8);
            body.extend_from_slice(&(c.len() as u16).to_le_bytes());
            for j in 0..2 {
                body.extend_from_slice(&c.get(j).map_or(vec![0u8; 71], |x| x.int_bytes()));
            }
        }
    }
    body.extend_from_slice(cell);
    let mut o = [0u8; 32];
    yugen_ref::hash::shake256(&[&[0x59, 0x67, 0x00, 0xbf], &body], &mut o);
    o
}

/// Splits a transfer record of §15.1 (the transfer, then its output vector and inputs when it has a
/// value balance) with the reference decoder, by wrapping it in a one-transfer bundle.
pub fn split_record(record: &[u8]) -> Result<Record, bundle::BundleError> {
    if record.len() < 2 {
        return Err(bundle::BundleError::Truncated);
    }
    let mut b = vec![params::BUNDLE_VERSION, 1, record[1]];
    b.extend_from_slice(&[0u8; 128]);
    // An empty payee table, then a sub-bundle of one with three unclaimed records (§15.2, 0.5.1).
    b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    b.extend_from_slice(record);
    b.extend_from_slice(&[0u8; 64]);
    Ok(Bundle::decode(&b)?.records.remove(0))
}

/// `bstmt` of a whole tree (§15.3).
pub fn bstmt(tree: &Node, lpis: &[B32], mode: u8) -> B32 {
    bundle::bundle_statement(tree, lpis, mode)
}

/// The digest of every node of `tree` in preorder, for the vector tests.
pub fn digests_preorder(tree: &Node, lpis: &[B32], mode: u8) -> Vec<B32> {
    fn walk(n: &Node, lpis: &[B32], mode: u8, out: &mut Vec<B32>) -> usize {
        let (d, used) = bundle::node_digest(n, lpis, mode);
        out.push(d);
        if let Node::Merge { kids, .. } = n {
            let mut at = 0;
            for k in kids {
                at += walk(k, &lpis[at..], mode, out);
            }
        }
        used
    }
    let mut out = Vec::new();
    walk(tree, lpis, mode, &mut out);
    out
}

/// The split of a node's inputs between its two System B Internal proofs: the consensus slot table
/// (§15.2, `k_L = min(k, 2)`, `k_R = k - k_L`): 1 or 2 inputs make one
/// Internal proof, 3 or 4 make two.
pub fn half_range(count: usize, h: u8) -> Option<std::ops::Range<usize>> {
    let l = count.min(2);
    match h {
        0 => Some(0..l),
        1 if count > 2 => Some(l..count),
        _ => None,
    }
}

/// The order key inside a fee class: `SHAKE256(salt || nf_1)` (R3.1.1 rule 2, with a node-local salt).
pub fn order_key(salt: &[u8; 32], nf1: &B32) -> B32 {
    let mut o = [0u8; 32];
    yugen_ref::hash::shake256(&[b"yugen-bundler/order/v0", salt, nf1], &mut o);
    o
}

pub fn proof_hash(system: u8, proof: &[u8]) -> B32 {
    bundle::proof_hash(system, proof)
}

/// §13.3.3: the provers' pay. `applied[i]` is `(fee, class fee)` or `None` for a transfer that would be skipped.
pub fn pay(tree: &Node, applied: &[Option<(u64, u64)>]) -> BundlePay {
    safety::bundle_pay(tree, applied)
}

/// The record run a block with this one bundle owes (§13.3.12) and W5's coinbase term (§16.2,
/// SPEC-205), with the fee budget not binding (`p = x`, §13.3.3).
pub fn record_run(pay: &BundlePay) -> (Vec<(Script, u64)>, u64) {
    let owed = safety::block_owed(std::slice::from_ref(pay));
    let values: Vec<u64> = owed.iter().map(|o| o.1).collect();
    let term = safety::coinbase_weight(1, &owed, &values)[0];
    (safety::record_run(&owed, &values), term)
}

/// CB-0 (§13.3.12 since 0.5.1, SPEC-211): a run of at most `RECORD_RUN_MAX` outputs, checked
/// through the reference coinbase rule on the run alone.
pub fn run_within_cap(run: &[(Script, u64)]) -> bool {
    let outs: Vec<(u64, Vec<u8>)> = run.iter().map(|(s, v)| (*v, s.clone())).collect();
    safety::check_coinbase(&outs, run) != Err(safety::CoinbaseError::RecordsTooMany)
}

/// The pay (§13.3.3) of the proof in `kind`'s slot of the root of `tree`, were `tree` the whole
/// bundle and `applied` its applied transfers. Pay does not depend on whether the slot is
/// claimed, so `tree` may carry any record list.
pub fn est_pay(tree: &Node, applied: &[Option<(u64, u64)>], kind: TaskKind) -> u64 {
    let s = slot(kind);
    safety::bundle_pay(tree, applied).records.iter().take(tree.records().len()).find(|r| r.slot == s).map_or(0, |r| r.pay)
}

/// The tree field's bytes (§15.2 with the payee table, SPEC-213), by the reference encoder.
pub fn tree_bytes(tree: &Node) -> u64 {
    bundle::encode_tree(tree).len() as u64
}

/// An upper bound on the tree field and W5's coinbase term of a tree of `nodes` record nodes
/// whose records name at most `scripts` distinct payout scripts of at most 35 bytes (`TX_PQPKH`):
/// 10 bytes a node of 3 or 4 inputs, 36 bytes a table entry, 44 bytes of coinbase term a paid
/// script (§15.2, §16.2 "Records and capacity").
pub fn est_tree_and_run_bytes(nodes: u64, scripts: u64) -> (u64, u64) {
    (2 + nodes * 10 + scripts * 36, scripts * 44)
}

/// A transfer record of §15.1: the transfer, then `vout` iff flag `VB`, then `vin` iff a deposit.
pub fn encode_record(transfer: &[u8], vout: Option<&[u8]>, vin: &[DepositInput]) -> Vec<u8> {
    let mut o = transfer.to_vec();
    if let Some(v) = vout {
        o.extend_from_slice(v);
    }
    if !vin.is_empty() {
        bundle::write_compact(&mut o, vin.len() as u64);
        for i in vin {
            o.extend_from_slice(&i.prevout.txid);
            o.extend_from_slice(&i.prevout.index.to_le_bytes());
            bundle::write_compact(&mut o, i.script_sig.len() as u64);
            o.extend_from_slice(&i.script_sig);
        }
    }
    o
}

/// Spec 0.5.4 (§15.1): whether a transfer's VB record (its `vout` and `vin`) is exactly one a bundle
/// decoder reads back as given: compact sizes in shortest form, every value and running sum within
/// `MAX_MONEY`, a withdrawal's outputs summing to its value balance, a deposit's inputs non-empty
/// with no outpoint twice, nothing after them.
pub fn record_ok(transfer: &[u8], vout: Option<&[u8]>, vin: &[DepositInput]) -> bool {
    match split_record(&encode_record(transfer, vout, vin)) {
        Ok(r) => r.vout.as_deref() == vout && r.vin == vin && r.transfer.encode() == transfer,
        Err(_) => false,
    }
}

/// One transfer of a bundle with what its record needs.
#[derive(Clone, Debug)]
pub struct BundleLeaf {
    pub transfer: Transfer,
    pub vout: Option<Vec<u8>>,
    pub vin: Vec<DepositInput>,
    pub anchor: AnchorInfo,
}

/// The Yugen field of a bundle transaction (§15.1).
pub fn encode_bundle(tree: &Node, leaves: &[BundleLeaf], proof_hash: [B32; 2]) -> Vec<u8> {
    let mut anchors: Vec<&AnchorInfo> = Vec::new();
    for l in leaves {
        if !anchors.iter().any(|a| a.height == l.anchor.height) {
            anchors.push(&l.anchor);
        }
    }
    anchors.sort_by_key(|a| a.height);
    let b = Bundle {
        anchors: anchors.iter().map(|a| AnchorEntry { slot: transfer::anchor_slot(a.height), anchor_root: a.anchor_root, reg_root: a.reg_root, block_hash: a.block_hash }).collect(),
        tree: tree.clone(),
        records: leaves.iter().map(|l| Record { transfer: l.transfer.clone(), vout: l.vout.clone(), vin: l.vin.clone() }).collect(),
        proof_hash,
    };
    b.encode()
}

/// W1 to W5 for a block whose one heavy transaction is this bundle (§16.2), by the reference rule.
/// `bytes` includes W5's coinbase term.
/// The room a node's block template keeps free for the coinbase beside W5's bound (ycash6
/// `yugen::TEMPLATE_COINBASE_RESERVE`, doc/yugen-node.md N-D20; kogany
/// `yugen_mempool::TEMPLATE_COINBASE_RESERVE`). The node's mempool refuses a bundle over it
/// (`yugen-bundle-over-template-budget`), so the bundler builds within it.
pub const TEMPLATE_COINBASE_RESERVE: u64 = 50_000;

/// W1 to W5 for a lone bundle of `bytes` (its record run's term included), and the template
/// budget: W5's weight bound less [`TEMPLATE_COINBASE_RESERVE`] (N-D20).
pub fn fits_block(bytes: u64, proof_a: u64, proof_b: u64) -> bool {
    safety::check_block_weight(0, &[TxWeight { kind: TxKind::Bundle, bytes, proofs: vec![proof_a, proof_b] }]).is_ok()
        && bytes + proof_a + proof_b + TEMPLATE_COINBASE_RESERVE <= params::BLOCK_WEIGHT_MAX - params::LEAF_RESERVE
}

pub fn decode_bundle(b: &[u8]) -> Result<Bundle, bundle::BundleError> {
    Bundle::decode(b)
}

/// The fee constants the mempool reads.
pub mod consts {
    pub use yugen_ref::params::{ANCHOR_GRID, ANCHOR_WINDOW, BASE_FEE, BUNDLE_ARITY_MAX, BUNDLE_DEPTH_MAX, BUNDLE_LEAVES_MAX, LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_RESERVE};
}
