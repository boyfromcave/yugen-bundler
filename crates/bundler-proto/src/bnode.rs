//! `bnode.encoding` (contract.md §5): one node of a bundle tree as a peer adopts it, in spec 0.5.1's
//! tree encoding (§15.2, SPEC-207, SPEC-213) restricted to the node itself: its own payee table,
//! its kind and input count, its record list of 2-byte payee indices (3 records for 1 or 2 inputs,
//! 4 for 3 or 4), then its inputs by reference: a merge's children by digest, a sub-bundle's leaves
//! by `nf_1`. The receiver resolves each reference to a node or transfer it holds, then recomputes
//! the record cells, `attr` and the digest from scripts (spec §15.3); the indices are only how the
//! scripts are written. A merge of one is never sent (it carries no record and is never built).
//!
//! ```text
//! encoding = LE16(P) || P x (script_len(1) || script) || kind(1) || count(1) || records || refs
//! records  = count <= 2 ? 3 x LE16(i) : 4 x LE16(i)      (A, I1, [I2,] T; 0 unclaimed, else 1..=P)
//! refs     = count x 32 bytes
//! ```
//! The table follows §15.2's rules: no empty or duplicate script, first-use order, every entry used.
//! Script templates are the node's to check (the proto crate does not link the reference crate);
//! only the lengths 23, 25 and 35 are checked here.

use crate::p2p::WireError;

/// 2 + 4 x (1 + 35) + 2 + 4 x 2 + 4 x 32.
pub const BNODE_ENCODING_MAX: usize = 2 + 4 * 36 + 2 + 8 + 4 * 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BnodeEncoding {
    /// `false`: a sub-bundle (refs are `nf_1`); `true`: a merge (refs are child digests).
    pub merge: bool,
    /// The record list by slot order, scripts resolved (empty = unclaimed).
    pub records: Vec<Vec<u8>>,
    pub refs: Vec<[u8; 32]>,
}

fn slots(count: usize) -> usize {
    if count <= 2 { 3 } else { 4 }
}

impl BnodeEncoding {
    pub fn encode(&self) -> Vec<u8> {
        let mut table: Vec<&Vec<u8>> = Vec::new();
        for s in &self.records {
            if !s.is_empty() && !table.contains(&s) {
                table.push(s);
            }
        }
        let mut o = (table.len() as u16).to_le_bytes().to_vec();
        for s in &table {
            o.push(s.len() as u8);
            o.extend_from_slice(s);
        }
        o.push(self.merge as u8);
        o.push(self.refs.len() as u8);
        for s in &self.records {
            let i = if s.is_empty() { 0 } else { table.iter().position(|x| *x == s).unwrap() as u16 + 1 };
            o.extend_from_slice(&i.to_le_bytes());
        }
        for r in &self.refs {
            o.extend_from_slice(r);
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<BnodeEncoding, WireError> {
        if b.len() > BNODE_ENCODING_MAX {
            return Err(WireError::TooLong);
        }
        let mut p = 0usize;
        let mut take = |n: usize| -> Result<&[u8], WireError> {
            let s = b.get(p..p + n).ok_or(WireError::Truncated)?;
            p += n;
            Ok(s)
        };
        let n = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
        if n > 4 {
            return Err(WireError::Invalid);
        }
        let mut table: Vec<Vec<u8>> = Vec::new();
        for _ in 0..n {
            let l = take(1)?[0] as usize;
            if ![23, 25, 35].contains(&l) {
                return Err(WireError::Invalid);
            }
            let s = take(l)?.to_vec();
            if table.contains(&s) {
                return Err(WireError::Invalid);
            }
            table.push(s);
        }
        let merge = match take(1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(WireError::Invalid),
        };
        let count = take(1)?[0] as usize;
        if !(1..=4).contains(&count) || (merge && count < 2) {
            return Err(WireError::Invalid);
        }
        let mut seen = 0usize;
        let mut records = Vec::new();
        for _ in 0..slots(count) {
            let i = u16::from_le_bytes(take(2)?.try_into().unwrap()) as usize;
            if i == 0 {
                records.push(vec![]);
                continue;
            }
            if i > table.len() || i > seen + 1 {
                return Err(WireError::Invalid);
            }
            seen = seen.max(i);
            records.push(table[i - 1].clone());
        }
        if seen != table.len() {
            return Err(WireError::Invalid);
        }
        let refs = (0..count).map(|_| take(32).map(|x| x.try_into().unwrap())).collect::<Result<Vec<[u8; 32]>, _>>()?;
        if p != b.len() {
            return Err(WireError::Trailing);
        }
        Ok(BnodeEncoding { merge, records, refs })
    }
}
