//! The bundler as a sidecar beside `ycashd` (M2; decision C-32). Ruling 2: the
//! bundler runs as a service hosted with lightwalletd-dd, and `ycashd` gets bundles and RPCs only.
//!
//! - [`tx`]: the Yugen leaf transaction (the node interface, N-TX) split into the transfer record and its
//!   two wallet proofs.
//! - [`rpc`]: a small JSON-RPC 1.0 client over HTTP for `ycashd`.
//! - [`node`]: the [`node::NodeRpc`] calls the sidecar uses (`yugen_getinfo`, `yugen_getblockdata`,
//!   `getrawmempool`, `getrawtransaction`, and the proposed `submitbundle`), and `Ycashd`.
//! - [`sidecar`]: one step of the loop: follow the chain, absorb new leaf transfers, run the core,
//!   apply verdicts, deliver every new proven root (several a block, ruling 4).

pub mod node;
pub mod rpc;
pub mod serve;
pub mod sidecar;
pub mod tx;
