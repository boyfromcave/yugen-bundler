//! The Yugen leaf transaction (the node interface, W-TX / N-TX, accepted by the node agent): a v4
//! overwintered transaction under version group `0x59474e47` with no Sapling or Sprout parts,
//! followed by `compactsize transfer || compactsize proof_a || compactsize proof_b`.
//!
//! The envelope (spec 0.5.4: §7.9 rule 1a for a leaf, §15.1 rule B1a for a bundle): a bundle
//! transaction, and a leaf without a transparent input, has lock time 0 and expiry height
//! `h_a + ANCHOR_WINDOW`; for a bundle `h_a` is the height its first (lowest) anchor table entry
//! resolves to. [`build`] writes that envelope; [`leaf_expiry`] and [`bundle_expiry`] compute it.

use bundler_core::mempool::{Submission, WalletProofs};
use yugen_ref::bundle::{DepositInput, Outpoint};
use yugen_ref::transfer::{Transfer, FLAG_VB};

pub const YUGEN_VERSION_GROUP_ID: u32 = 0x59474e47;
/// Proof bound when parsing (the core applies `PROOF_BYTES_MAX` again).
const VAR_MAX: u64 = 8 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    Truncated,
    NotYugen,
    Shielded,
    Trailing,
    Transfer,
    /// A leaf deposit (`value_balance < 0`): its input signatures sign the leaf transaction's
    /// ZIP-243 digest, not `dep_sighash` (spec §15.5), so it cannot be a bundle record.
    LeafDeposit,
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TxError> {
        if self.0.len() < n {
            return Err(TxError::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, TxError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn cs(&mut self) -> Result<u64, TxError> {
        let b = self.take(1)?[0];
        Ok(match b {
            0xfd => u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64,
            0xfe => self.u32()? as u64,
            0xff => u64::from_le_bytes(self.take(8)?.try_into().unwrap()),
            x => x as u64,
        })
    }
    fn var(&mut self) -> Result<&'a [u8], TxError> {
        let n = self.cs()?;
        if n > VAR_MAX {
            return Err(TxError::Truncated);
        }
        self.take(n as usize)
    }
}

pub fn write_cs(o: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => o.push(n as u8),
        0xfd..=0xffff => {
            o.push(0xfd);
            o.extend_from_slice(&(n as u16).to_le_bytes())
        }
        0x1_0000..=0xffff_ffff => {
            o.push(0xfe);
            o.extend_from_slice(&(n as u32).to_le_bytes())
        }
        _ => {
            o.push(0xff);
            o.extend_from_slice(&n.to_le_bytes())
        }
    }
}

/// A parsed Yugen leaf transaction.
#[derive(Debug, Clone)]
pub struct LeafTx {
    pub transfer: Transfer,
    pub submission: Submission,
}

/// Parses a Yugen leaf transaction. `Err(NotYugen)` for any other transaction (the caller skips it),
/// `Err(LeafDeposit)` for a deposit (it stays a leaf: its scriptSigs sign the ZIP-243 digest).
pub fn parse(tx: &[u8]) -> Result<LeafTx, TxError> {
    let (p, _) = parse_any(tx)?;
    if p.transfer.value_balance < 0 {
        return Err(TxError::LeafDeposit);
    }
    Ok(p)
}

/// Parses a deposit submitted to the bundler (`submittransfer` route `deposit`, decision record
/// yugen-bundler-first rule 2): the leaf envelope whose input scriptSigs sign `dep_sighash` (spec
/// §15.5). The submission carries the record `transfer || vout || vin`. `Err(Transfer)` when the
/// transaction is not a deposit (`value_balance >= 0`) or has no input.
pub fn parse_deposit(tx: &[u8]) -> Result<LeafTx, TxError> {
    let (mut p, vin) = parse_any(tx)?;
    if p.transfer.value_balance >= 0 || vin.is_empty() {
        return Err(TxError::Transfer);
    }
    p.submission.vin = vin;
    Ok(p)
}

fn parse_any(tx: &[u8]) -> Result<(LeafTx, Vec<DepositInput>), TxError> {
    let mut r = Rd(tx);
    let header = r.u32()?;
    if header != (4 | 0x8000_0000) || r.u32()? != YUGEN_VERSION_GROUP_ID {
        return Err(TxError::NotYugen);
    }
    let n_vin = r.cs()?;
    let mut vin = Vec::new();
    for _ in 0..n_vin {
        let txid: [u8; 32] = r.take(32)?.try_into().unwrap();
        let index = r.u32()?;
        let script_sig = r.var()?.to_vec();
        r.take(4)?; // nSequence: not part of a record (§15.1)
        vin.push(DepositInput { prevout: Outpoint { txid, index }, script_sig });
    }
    let vout_start = tx.len() - r.0.len();
    let n_vout = r.cs()?;
    for _ in 0..n_vout {
        r.take(8)?;
        r.var()?;
    }
    let vout = tx[vout_start..tx.len() - r.0.len()].to_vec();
    r.take(4 + 4 + 8)?; // nLockTime, nExpiryHeight, valueBalance
    if r.cs()? != 0 || r.cs()? != 0 || r.cs()? != 0 {
        return Err(TxError::Shielded);
    }
    let tbytes = r.var()?.to_vec();
    let a = r.var()?.to_vec();
    let b = r.var()?.to_vec();
    if !r.0.is_empty() {
        return Err(TxError::Trailing);
    }
    let transfer = Transfer::decode(&tbytes).map_err(|_| TxError::Transfer)?;
    // A withdrawal's (or deposit's) outputs are its record's `vout`, byte for byte (the transfer hash
    // covers them, §7.3); a leaf without VB has no transparent part (§7.9 rule 1a).
    let vout = (transfer.flags() & FLAG_VB != 0).then_some(vout);
    if vout.is_none() && (n_vin != 0 || n_vout != 0) {
        return Err(TxError::Transfer);
    }
    Ok((LeafTx { transfer, submission: Submission { transfer: tbytes, vout, vin: vec![], proofs: WalletProofs { a, b } } }, vin))
}

/// Builds a leaf envelope with transparent parts: `vin` as (prevout, scriptSig) with sequence
/// 0xffffffff, `vout` the serialized output vector (with its count). Tests and tools.
pub fn build_with(vin: &[DepositInput], vout: &[u8], transfer: &[u8], proof_a: &[u8], proof_b: &[u8], expiry_height: u32) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&(4u32 | 0x8000_0000).to_le_bytes());
    o.extend_from_slice(&YUGEN_VERSION_GROUP_ID.to_le_bytes());
    write_cs(&mut o, vin.len() as u64);
    for i in vin {
        o.extend_from_slice(&i.prevout.txid);
        o.extend_from_slice(&i.prevout.index.to_le_bytes());
        write_cs(&mut o, i.script_sig.len() as u64);
        o.extend_from_slice(&i.script_sig);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    if vout.is_empty() {
        o.push(0);
    } else {
        o.extend_from_slice(vout);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&expiry_height.to_le_bytes());
    o.extend_from_slice(&[0; 8]);
    o.extend_from_slice(&[0, 0, 0]);
    for v in [transfer, proof_a, proof_b] {
        write_cs(&mut o, v.len() as u64);
        o.extend_from_slice(v);
    }
    o
}

/// The expiry height of a leaf transaction without a transparent input (§7.9 rule 1a):
/// `h_a + ANCHOR_WINDOW`, `h_a` the transfer's anchor height for a block at `next_height`.
pub fn leaf_expiry(transfer: &[u8], next_height: u32) -> Option<u32> {
    leaf_expiry_at(transfer, next_height, yugen_ref::params::ACTIVATION_HEIGHT)
}

/// [`leaf_expiry`] on a network whose Yugen activation height is `activation` (regtest, devnet).
pub fn leaf_expiry_at(transfer: &[u8], next_height: u32, activation: u32) -> Option<u32> {
    let slot = *transfer.get(1)?;
    bundler_core::chain::resolve_anchor_at(slot, next_height, activation).map(yugen_ref::transfer::expiry_height)
}

/// The expiry height of a bundle transaction (§15.1, rule B1a since 0.5.4): `h_a + ANCHOR_WINDOW`,
/// `h_a` the height the first anchor table entry of the field resolves to for a block at `next_height`.
/// `None` when the field is not a bundle or that entry has expired.
pub fn bundle_expiry(field: &[u8], next_height: u32) -> Option<u32> {
    bundle_expiry_at(field, next_height, yugen_ref::params::ACTIVATION_HEIGHT)
}

/// [`bundle_expiry`] on a network whose Yugen activation height is `activation` (regtest, devnet):
/// the reference's `resolve_anchor` fixes it at the mainnet value.
pub fn bundle_expiry_at(field: &[u8], next_height: u32, activation: u32) -> Option<u32> {
    if field.len() < 3 || field[0] != yugen_ref::params::BUNDLE_VERSION {
        return None;
    }
    bundler_core::chain::resolve_anchor_at(field[2], next_height, activation).map(yugen_ref::transfer::expiry_height)
}

/// Builds a Yugen transaction with no transparent parts of its own: a leaf without VB (tests and
/// tools), or, with both proofs empty, a bundle transaction whose field is the §15.1 bundle encoding
/// (node N-D4), whose transparent parts are its VB records'. The envelope of spec 0.5.4: lock time 0,
/// expiry height `expiry_height` ([`leaf_expiry`], [`bundle_expiry`]), Sapling value balance 0.
pub fn build(transfer: &[u8], proof_a: &[u8], proof_b: &[u8], expiry_height: u32) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&(4u32 | 0x8000_0000).to_le_bytes());
    o.extend_from_slice(&YUGEN_VERSION_GROUP_ID.to_le_bytes());
    o.extend_from_slice(&[0, 0]); // vin, vout
    o.extend_from_slice(&0u32.to_le_bytes()); // lock time
    o.extend_from_slice(&expiry_height.to_le_bytes());
    o.extend_from_slice(&[0; 8]); // Sapling value balance
    o.extend_from_slice(&[0, 0, 0]);
    for v in [transfer, proof_a, proof_b] {
        write_cs(&mut o, v.len() as u64);
        o.extend_from_slice(v);
    }
    o
}
