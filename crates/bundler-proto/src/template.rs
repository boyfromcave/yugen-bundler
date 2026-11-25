//! Template side (TP-5, TP-6): the candidate bundle carried by `getblocktemplate`. Docs:
//! contract.md §4.

use crate::hex::{Bytes, Hash32};
use serde::{Deserialize, Serialize};

/// One output of the record run (spec 0.5.1 §13.3.3, §13.3.12): one output a distinct paid
/// script (`P_s` over every record of the bundle, first-paid order), at most `RECORD_RUN_MAX`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutput {
    pub script: Bytes,
    pub value: u64,
}

/// W5's bundle and coinbase terms (spec §16.2): `bundle_weight + run_bytes <= limit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct W5Term {
    pub bundle_weight: u64,
    pub run_bytes: u64,
    pub limit: u64,
}

/// The `bundle` field of `getblocktemplate` (and `getcoinbasetemplatefor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateBundle {
    /// The root node digest.
    pub root: Hash32,
    pub txid: Hash32,
    /// The bundle transaction, consensus serialization.
    pub tx: Bytes,
    /// Block data beside the transaction (spec §15.1).
    pub proof_a: Bytes,
    pub proof_b: Bytes,
    pub transfers: u32,
    pub fees: u64,
    pub record_run: Vec<RunOutput>,
    pub w5: W5Term,
}
