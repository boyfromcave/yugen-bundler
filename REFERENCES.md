# References

Every outside source this repository's design or code uses, with how it is used. Labels:
**Published** (used as published), **Adapted** (changed for this use), **Original** (the Ycash
developers, 2026). Entries cited from memory say so.

## Specifications

| Source | Used for | Label |
|---|---|---|
| Yugen protocol specification 0.5.1 / 0.5.2 (`yugen-spec`, tag `spec-0.5.1` and the revision in `PINS`): §2, §7.1, §7.2, §7.9, §8, §13.3.1, §13.3.3, §13.3.12, §15.1 to §15.9, §16.1, §16.2, Appendix B, SPEC-207 to SPEC-213; reference crate `yugen-ref` | limits, decoding, `lpi`, node digests, cells, records per proof, payee table, pay, record run, W1 to W5, anchors, P2P names; called through `yugen-ref`, not reimplemented | Published (the Ycash developers' specification) |
| `yugen-proof-b2` `commit_leaves`, `commit_cells` | the System B Internal statement `E` (`statement::internal_statement`), with the record cell appended | Adapted |
| BIP 22, `getblocktemplate` long polling (from memory) | `longpollid` | Adapted |
| JSON-RPC 1.0 and 2.0 specifications (from memory) | envelope, error codes -32700 to -32603 | Published |
| Bitcoin P2P CompactSize and the inv/getdata pattern (from memory) | P2P payload encoding, announce then fetch | Adapted |
| RFC 2119, "Key words for use in RFCs to Indicate Requirement Levels", 1997 | docs/task-protocol.md | Published |

## Papers

| Source | Used for | Label |
|---|---|---|
| S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", 2008, §11 (from memory) | block arrivals as a Poisson process in the simulator | Published |
| T. C. Hu, "Parallel Sequencing and Assembly Line Problems", Operations Research 9(6), 1961 (not re-read) | longest remaining chain first, in the order of ready tasks | Adapted (to a tree with pairs) |
| R. L. Graham, "Bounds on Multiprocessing Timing Anomalies", SIAM J. Appl. Math. 17(2), 1969 (not re-read) | list scheduling of ready tasks to free provers | Adapted |
| D. A. Huffman, "A Method for the Construction of Minimum-Redundancy Codes", Proc. IRE 40(9), 1952; M. C. Golumbic, "Combinatorial Merging", IEEE Trans. Computers C-25(11), 1976 (from memory) | shallowest-first grouping of a cap; the least-depth property is not relied on beyond the tests | Adapted |
| R. Bellman, "On a routing problem", Quart. Appl. Math. 16, 1958 (not read) | the idea behind latency-aware placement | Adapted |
| B. Efron, "Bootstrap Methods: Another Look at the Jackknife", Annals of Statistics 7(1), 1979 (not re-read) | resampling whole task-time records in the simulator | Published |
| G. Steele, D. Lea, C. Flood, "Fast Splittable Pseudorandom Number Generators", OOPSLA 2014 (from memory) | SplitMix64, the simulator's and the sample generator's generator | Published |

## Libraries

`serde`, `serde_json`, `tiny_http` 0.12, `sha2` 0.10, `hex` (crates.io), under their own licences.

## Original (the Ycash developers, 2026)

Unreviewed unless stated. Support is the named tests.

| Name | Statement | Where | Support |
|---|---|---|---|
| Same-prover pair fallback | With no second idle A prover, the Top's prover takes both members of a pair, its A lease extended by the Top's predicted time | `bundler.rs` `choose_pair`, `issue_pair` | `tests/engine.rs` one-miner runs |
| One-prover pair leases cover both members | Each lease of a pair held by one prover also covers the other member's predicted time, so either proving order fits | `bundler.rs` `issue_pair` | `bundler-sim` `a_one_prover_pair_keeps_its_leases_in_either_order` |
| Held Top only on a prover still proving its Internal | Under `early_a_hold` the Top's prover must have the node's Internal in flight | `bundler.rs` `try_early_a` | `bundler-sim` tests |
| Slots per proof system | A prover's slots are capped per system beside the total | `node.rs` `Miner::room` | `tests/engine.rs` `slots_per_proof_system_bound_the_tasks_in_flight`; `bundler-sim` `slots_per_proof_system` |
| Payee-aware W5 estimate | Distinct scripts bounded by subtree sums and scripts seen | `bundler.rs` `est_fits` | `records_and_the_payee_table_in_the_weight` |
| `bnode.encoding` | One node with its own payee table, records by index, inputs by reference, at most 284 bytes | `bundler-proto/src/bnode.rs` | `bnode_encoding_rules`, `vectors/protocol.json` |
| Re-cap | When the previous root cannot be wrapped within depth 5, plan the cap over its non-cap descendants | `bundler.rs` `plan_cap` | `tests/engine.rs` |
| Cover hand-over | A dead node inside a live parent passes its transfers' cover to the parent | `bundler.rs` `kill` | `tests/engine.rs` |
| Lease notices, prepared cap, autoscaling | Withdrawal, expiry and records notices per prover; at most 2 leases beyond free slots; a leaving prover's leases released at once | `bundler.rs`; docs/task-protocol.md §3.4, §3.5 | `tests/autoscale.rs`; `bundler-sim` `miners_join_and_leave_mid_bundle_and_the_bundle_completes` |
| Several roots a block, node-fed | The sidecar absorbs node-verified leaf transfers and delivers up to `per_block_max` disjoint proven roots a block | `bundler-node`, `Bundler::candidates` | `bundler-node/tests/sidecar.rs` |
| Synthetic task-time profiles | Generated records from nominal times, for the simulator | `bundler-sim/src/samples.rs` `synthetic` | `the_shipped_records_are_the_generator_output` |
