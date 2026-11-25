//! Size limits of the contract (docs/contract.md §1.3).

/// Spec 0.5.0 §2 constants table: the longest proof, 1.75 MiB.
pub const PROOF_BYTES_MAX: usize = 1_835_008;
/// Spec 0.5.0 §7.1: a transfer with no value balance and no package.
pub const TRANSFER_BYTES_MIN: usize = 232;
/// Node policy (this contract): the longest transfer encoding accepted by `submittransfer`.
/// Covers transparent outputs and inputs of a withdrawal or deposit (spec §15.1 transfer record).
pub const TRANSFER_BYTES_MAX: usize = 100_000;
/// The largest request body the RPC server reads: a bundle-only transfer with two proofs at
/// `PROOF_BYTES_MAX` each, hex-encoded (x2), plus the transfer and JSON framing.
pub const RPC_BODY_MAX: usize = 2 * (2 * PROOF_BYTES_MAX + TRANSFER_BYTES_MAX) + 64 * 1024;
/// Long-poll: the longest a `getbundletemplate` call with a current `longpollid` is held.
pub const LONGPOLL_MAX_MS: u64 = 60_000;
/// Spec 0.5.0 §15.2: `BUNDLE_LEAVES_MAX`, `BUNDLE_ARITY_MAX`, `BUNDLE_DEPTH_MAX`.
pub const BUNDLE_LEAVES_MAX: u8 = 4;
pub const BUNDLE_ARITY_MAX: u8 = 4;
pub const BUNDLE_DEPTH_MAX: u8 = 5;
/// P2P (this contract): most entries in one `bninv`, `getbn`, `notbn`, `ptxinv`, `getptx`, `notptx`.
pub const P2P_INV_MAX: usize = 1_000;
