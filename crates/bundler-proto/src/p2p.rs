//! P2P messages (TP-1 and spec 0.5.0 Appendix B phase 2). Docs: contract.md §5.
//!
//! Payloads use the node's consensus primitives: CompactSize counts and lengths (shortest form
//! only), little-endian integers, raw 32-byte hashes. Every message is between peers; `ptxinv`,
//! `getptx`, `notptx` go to every peer, `ptx` and the four `bn*` messages only to peers that set
//! `NODE_BUNDLE`.

use crate::hex::{Bytes, Hash32};
use crate::limits::{P2P_INV_MAX, PROOF_BYTES_MAX, TRANSFER_BYTES_MAX, TRANSFER_BYTES_MIN};
use serde::{Deserialize, Serialize};

/// The light part of a pending transfer, relayed everywhere (TP-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferAnnounce {
    pub nf1: Hash32,
    /// Spec §7.1 encoding, 232 bytes or more.
    pub transfer: Bytes,
    /// `Hvar_proof(0x01 || proof_A)` and `Hvar_proof(0x02 || proof_B)` (spec §15.1).
    pub proof_hash_a: Hash32,
    pub proof_hash_b: Hash32,
}

/// One live proven node announced on the overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BnInvEntry {
    pub digest: Hash32,
    pub auth_mode: u8,
    pub depth: u8,
    pub transfers: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "lowercase")]
pub enum P2pMessage {
    Ptxinv { items: Vec<TransferAnnounce> },
    Getptx { nf1: Vec<Hash32> },
    Ptx { nf1: Hash32, transfer: Bytes, proof_a: Bytes, proof_b: Bytes },
    Notptx { nf1: Vec<Hash32> },
    Bninv { items: Vec<BnInvEntry> },
    Getbn { digests: Vec<Hash32> },
    /// `encoding`: [`crate::bnode::BnodeEncoding`]: the node per spec 0.5.1 §15.2 with its own
    /// payee table and record list, children by digest for a merge and leaves by `nf_1` for a
    /// sub-bundle.
    Bnode { encoding: Bytes, proof_a: Bytes, proof_b: Bytes },
    Notbn { digests: Vec<Hash32> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    UnknownCommand,
    Truncated,
    NonCanonical,
    TooMany,
    TooLong,
    Trailing,
    /// A field breaks its rule (`bnode.encoding`: a payee table or record list of spec 0.5.1 §15.2).
    Invalid,
}

/// Node-encoding upper bound in `bnode` (spec 0.5.1): a payee table of four `TX_PQPKH` scripts,
/// the node's kind and count, four records, four children by digest.
pub const BNODE_ENCODING_MAX: usize = crate::bnode::BNODE_ENCODING_MAX;

impl P2pMessage {
    pub fn command(&self) -> &'static str {
        match self {
            P2pMessage::Ptxinv { .. } => "ptxinv",
            P2pMessage::Getptx { .. } => "getptx",
            P2pMessage::Ptx { .. } => "ptx",
            P2pMessage::Notptx { .. } => "notptx",
            P2pMessage::Bninv { .. } => "bninv",
            P2pMessage::Getbn { .. } => "getbn",
            P2pMessage::Bnode { .. } => "bnode",
            P2pMessage::Notbn { .. } => "notbn",
        }
    }

    /// Whether the message may be sent to a peer without `NODE_BUNDLE`.
    pub fn to_every_peer(&self) -> bool {
        matches!(
            self,
            P2pMessage::Ptxinv { .. } | P2pMessage::Getptx { .. } | P2pMessage::Notptx { .. }
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        match self {
            P2pMessage::Ptxinv { items } => {
                put_cs(&mut w, items.len() as u64);
                for a in items {
                    w.extend_from_slice(&a.nf1.0);
                    put_var(&mut w, &a.transfer.0);
                    w.extend_from_slice(&a.proof_hash_a.0);
                    w.extend_from_slice(&a.proof_hash_b.0);
                }
            }
            P2pMessage::Getptx { nf1 }
            | P2pMessage::Notptx { nf1 }
            | P2pMessage::Getbn { digests: nf1 }
            | P2pMessage::Notbn { digests: nf1 } => put_hashes(&mut w, nf1),
            P2pMessage::Ptx { nf1, transfer, proof_a, proof_b } => {
                w.extend_from_slice(&nf1.0);
                put_var(&mut w, &transfer.0);
                put_var(&mut w, &proof_a.0);
                put_var(&mut w, &proof_b.0);
            }
            P2pMessage::Bninv { items } => {
                put_cs(&mut w, items.len() as u64);
                for e in items {
                    w.extend_from_slice(&e.digest.0);
                    w.push(e.auth_mode);
                    w.push(e.depth);
                    w.extend_from_slice(&e.transfers.to_le_bytes());
                }
            }
            P2pMessage::Bnode { encoding, proof_a, proof_b } => {
                put_var(&mut w, &encoding.0);
                put_var(&mut w, &proof_a.0);
                put_var(&mut w, &proof_b.0);
            }
        }
        w
    }

    pub fn decode(command: &str, payload: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader { b: payload, i: 0 };
        let m = match command {
            "ptxinv" => {
                let n = r.count()?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    let nf1 = r.hash()?;
                    let transfer = r.var(TRANSFER_BYTES_MAX)?;
                    if transfer.len() < TRANSFER_BYTES_MIN {
                        return Err(WireError::Truncated);
                    }
                    items.push(TransferAnnounce {
                        nf1,
                        transfer: Bytes(transfer),
                        proof_hash_a: r.hash()?,
                        proof_hash_b: r.hash()?,
                    });
                }
                P2pMessage::Ptxinv { items }
            }
            "getptx" => P2pMessage::Getptx { nf1: r.hashes()? },
            "notptx" => P2pMessage::Notptx { nf1: r.hashes()? },
            "getbn" => P2pMessage::Getbn { digests: r.hashes()? },
            "notbn" => P2pMessage::Notbn { digests: r.hashes()? },
            "ptx" => {
                let nf1 = r.hash()?;
                let transfer = r.var(TRANSFER_BYTES_MAX)?;
                if transfer.len() < TRANSFER_BYTES_MIN {
                    return Err(WireError::Truncated);
                }
                P2pMessage::Ptx {
                    nf1,
                    transfer: Bytes(transfer),
                    proof_a: Bytes(r.var(PROOF_BYTES_MAX)?),
                    proof_b: Bytes(r.var(PROOF_BYTES_MAX)?),
                }
            }
            "bninv" => {
                let n = r.count()?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    let digest = r.hash()?;
                    let auth_mode = r.byte()?;
                    let depth = r.byte()?;
                    let t = r.take(2)?;
                    items.push(BnInvEntry {
                        digest,
                        auth_mode,
                        depth,
                        transfers: u16::from_le_bytes([t[0], t[1]]),
                    });
                }
                P2pMessage::Bninv { items }
            }
            "bnode" => P2pMessage::Bnode {
                encoding: {
                    let e = r.var(BNODE_ENCODING_MAX)?;
                    crate::bnode::BnodeEncoding::decode(&e)?;
                    Bytes(e)
                },
                proof_a: Bytes(r.var(PROOF_BYTES_MAX)?),
                proof_b: Bytes(r.var(PROOF_BYTES_MAX)?),
            },
            _ => return Err(WireError::UnknownCommand),
        };
        if r.i != payload.len() {
            return Err(WireError::Trailing);
        }
        Ok(m)
    }
}

pub fn put_cs(w: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        w.push(n as u8);
    } else if n <= 0xffff {
        w.push(0xfd);
        w.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        w.push(0xfe);
        w.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        w.push(0xff);
        w.extend_from_slice(&n.to_le_bytes());
    }
}

pub fn put_var(w: &mut Vec<u8>, b: &[u8]) {
    put_cs(w, b.len() as u64);
    w.extend_from_slice(b);
}

fn put_hashes(w: &mut Vec<u8>, h: &[Hash32]) {
    put_cs(w, h.len() as u64);
    for x in h {
        w.extend_from_slice(&x.0);
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], WireError> {
        let s = self.b.get(self.i..self.i.checked_add(n).ok_or(WireError::Truncated)?);
        let s = s.ok_or(WireError::Truncated)?;
        self.i += n;
        Ok(s)
    }
    fn byte(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn hash(&mut self) -> Result<Hash32, WireError> {
        Ok(Hash32(self.take(32)?.try_into().unwrap()))
    }
    fn cs(&mut self) -> Result<u64, WireError> {
        let (v, min) = match self.byte()? {
            0xfd => {
                let t = self.take(2)?;
                (u16::from_le_bytes([t[0], t[1]]) as u64, 0xfd)
            }
            0xfe => (u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64, 0x1_0000),
            0xff => (u64::from_le_bytes(self.take(8)?.try_into().unwrap()), 0x1_0000_0000),
            x => (x as u64, 0),
        };
        if v < min {
            return Err(WireError::NonCanonical);
        }
        Ok(v)
    }
    fn count(&mut self) -> Result<usize, WireError> {
        let n = self.cs()?;
        if n > P2P_INV_MAX as u64 {
            return Err(WireError::TooMany);
        }
        Ok(n as usize)
    }
    fn var(&mut self, max: usize) -> Result<Vec<u8>, WireError> {
        let n = self.cs()?;
        if n > max as u64 {
            return Err(WireError::TooLong);
        }
        Ok(self.take(n as usize)?.to_vec())
    }
    fn hashes(&mut self) -> Result<Vec<Hash32>, WireError> {
        let n = self.count()?;
        (0..n).map(|_| self.hash()).collect()
    }
}
