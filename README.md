# yugen-bundler

The Yugen bundler: the service beside a Yugen node (`ycashd` 6.23, `upgrade/yugen`) that takes
users' shielded transfers, assembles bundle trees, hands proving tasks to provers, verifies what
comes back, and offers the best finished bundle to the block template.

The protocol a prover speaks is an open specification: [`docs/task-protocol.md`](docs/task-protocol.md),
with its types in the small crate `yugen-task-proto` and conformance vectors in `vectors/`. The
bundler's other sides (wallet, template, P2P) are in [`docs/contract.md`](docs/contract.md).

| Crate | Owns |
|---|---|
| `yugen-task-proto` | the miner task protocol's wire types, limits and error codes (serde only) |
| `bundler-proto` | the rest of the wire contract (wallet, template, P2P) and the `BundlerApi` trait; re-exports `yugen-task-proto` |
| `bundler-rpc` | the JSON-RPC server over `BundlerApi` |
| `bundler-core` | mempool, assembler, task DAG, leases, liveness, close and ship |
| `bundler-node` | the sidecar beside `ycashd`: leaf transfers from the node's mempool, bundles back by RPC |
| `bundler-sim` | seeded discrete-event simulation with mock proofs and synthetic task times ([`docs/sim.md`](docs/sim.md)) |
| `bundler-verify` | the real System A verifier and the out-of-process System B verifier, and the `yugen-bundlerd` daemon (its own workspace) |

## Building

The crates find the Yugen specification's reference crate and, for `bundler-verify`, proof system A
in sibling checkouts at the revisions in [`PINS`](PINS):

```text
<dir>/yugen-bundler   this repository
<dir>/yugen-spec      boyfromcave/yugen-spec
<dir>/yugen-falcon    boyfromcave/yugen-falcon   (yugen-spec's reference crate needs it)
<dir>/yugen-proof-a   boyfromcave/yugen-proof-a  (bundler-verify only)
```

```sh
scripts/deps.sh                 # clone the siblings at PINS (skips any that exist)
cargo test --release --workspace
cargo build --release --manifest-path crates/bundler-verify/Cargo.toml   # yugen-bundlerd
```

Comments cite design decisions by identifier (`TP-n`, `C-n`, `BR-n`, `D-n`); those records are the
Ycash developers' design notes and are not part of this repository.

## Licence

MIT, see [`LICENSE`](LICENSE). Sources: [`REFERENCES.md`](REFERENCES.md).
