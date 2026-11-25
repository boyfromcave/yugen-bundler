//! The Yugen leaf transaction (the node interface, W-TX / N-TX, accepted by the node agent): a v4
//! overwintered transaction under version group `0x59474e47` with no Sapling or Sprout parts,
//! followed by `compactsize transfer || compactsize proof_a || compactsize proof_b`.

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

/// Parses a Yugen leaf transaction. `Err(NotYugen)` for any other transaction (the caller skips it).
pub fn parse(tx: &[u8]) -> Result<LeafTx, TxError> {
    let mut r = Rd(tx);
    let header = r.u32()?;
    if header != (4 | 0x8000_0000) || r.u32()? != YUGEN_VERSION_GROUP_ID {
        return Err(TxError::NotYugen);
    }
    let mut vin = Vec::new();
    for _ in 0..r.cs()? {
        let txid: [u8; 32] = r.take(32)?.try_into().unwrap();
        let index = r.u32()?;
        let script_sig = r.var()?.to_vec();
        r.take(4)?;
        vin.push(DepositInput { prevout: Outpoint { txid, index }, script_sig });
    }
    let vout_start = tx.len() - r.0.len();
    for _ in 0..r.cs()? {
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
    let vout = (transfer.flags() & FLAG_VB != 0).then_some(vout);
    // Inputs belong to the record only for a deposit (value_balance < 0, spec §15.1).
    let vin = if transfer.value_balance < 0 { vin } else { vec![] };
    Ok(LeafTx { transfer, submission: Submission { transfer: tbytes, vout, vin, proofs: WalletProofs { a, b } } })
}

/// Builds a Yugen transaction with no transparent parts: a leaf (tests and tools), or, with both
/// proofs empty, a bundle transaction whose field is the §15.1 bundle encoding (node N-D4).
pub fn build(transfer: &[u8], proof_a: &[u8], proof_b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&(4u32 | 0x8000_0000).to_le_bytes());
    o.extend_from_slice(&YUGEN_VERSION_GROUP_ID.to_le_bytes());
    o.extend_from_slice(&[0, 0]); // vin, vout
    o.extend_from_slice(&[0; 16]); // lock time, expiry, value balance
    o.extend_from_slice(&[0, 0, 0]);
    for v in [transfer, proof_a, proof_b] {
        write_cs(&mut o, v.len() as u64);
        o.extend_from_slice(v);
    }
    o
}
