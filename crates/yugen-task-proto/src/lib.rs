//! Wire types of the Yugen miner task protocol (docs/task-protocol.md): what a prover receives
//! (`getbundletemplate`, `getbundleinputs`, notices) and sends back (`submitbundlework`,
//! `leavebundlework`), with the size limits and JSON-RPC error codes. Serde only: a prover links
//! this crate and nothing of the bundler.

pub mod hex;
pub mod limits;
pub mod miner;

pub use hex::{Bytes, Hash32};
pub use miner::*;

/// JSON-RPC error codes of the bundler's RPC (docs/task-protocol.md §2.3, contract.md §1.4).
pub mod codes {
    pub const PARSE: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL: i32 = -32603;
    /// The node is not bundling (no `-bundle`), or is starting up.
    pub const NOT_BUNDLING: i32 = -40;
    /// The payout script is not one of the record templates (spec §15.2).
    pub const BAD_PAYOUT: i32 = -41;
    /// The request body exceeds `RPC_BODY_MAX`.
    pub const TOO_LARGE: i32 = -42;
    /// The verifier queue for the proof's system is full; retry later (nothing changed).
    pub const BUSY: i32 = -43;
}
