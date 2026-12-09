# Planning toward the block deadline (T-1)

Decision record 2026-12-08, bundling throughput study, task T-1 and the `max_bundle` task.

## The problem

On the fast testnet a burst of 100 transfers was admitted in 3 to 9 s but reached the chain as
bundles of mostly 4 over 23 to 48 minutes. The sidecar offers every proven root that has no parent
(threshold 1). A sub-bundle of 4 is proven before the timers (`sub_wait_ms` 10 s, the cap cadence
15 to 45 s, one cap in flight) have planned a parent for it, so it is delivered alone. Once the
node accepts it, its records are reserved and it can never be merged again.

## What the node allows (ycash6 `upgrade/yugen`)

- A block may carry several bundles; they share one W5 budget, `BLOCK_WEIGHT_MAX - LEAF_RESERVE`,
  and the block byte bound (`src/miner.cpp:660-663`). With two root proofs of about 1.6 MB a bundle,
  in practice one large bundle fits a block.
- The miner chooses among mempool transactions, bundles included, by the ZIP-317 weighted selection
  of conventional-fee candidates (`src/miner.cpp:847-867`), then applies the Yugen bounds per
  transaction (`src/miner.cpp:646-675`).
- A bundle may supersede *leaf* transfers it carries (`src/main.cpp:2368-2375`,
  `src/yugen/state.cpp:1711-1713`, `BundleCoversLeaf`). It may not replace another pooled bundle:
  a larger bundle holding a nullifier of an accepted one is refused with
  `bad-yugen-nullifier-in-mempool` (`src/yugen/state.cpp:1713`).

So a small bundle delivered early cannot be grown later. A transfer cannot be mined before the next
block in any case, so the planner aims each tree at that block.

## The rule (`Config::deadline_cut`, on in `yugen-bundlerd` by default)

- **Deadline.** The next block is expected one `block_interval_ms` after the last block connected
  (`Bundler::deadline`); if that time has passed, it rolls forward by whole intervals.
- **Event-driven building.** Full groups are cut the moment they fill. A regular merge is built the
  moment four proven nodes of one depth exist, and a planned merge opens the moment its last child
  is proven and checked. `sub_wait_ms` still cuts a partly filled sub-bundle, as an upper bound only.
- **The cut.** At `deadline - cut_lead` (`Bundler::cut_lead`: one level of proofs for the
  sub-bundles plus one per merge level of the tree the pending transfers make, each level an
  Internal and a Top proof and two hand-offs, plus `deliver_margin_ms`), the remainder sub-bundles
  are cut and one cap tree is planned over every parentless node, the proven ones *and the ones
  still being proved*. Cap merges open only when their children are proven and checked: no parent
  is dispatched before its children are checked (record Q-1 stays open).
- **What is offered.** With the deadline cut on, a proven parentless node is offered for delivery
  only if it is a cap root, a tree that admits nothing more, or a node the last cut could not merge:
  every node when no cap could be planned (a lone transfer: threshold 1 is kept, it goes out for the
  next block) and a node too near its anchor's expiry. A node left over by a size limit waits for
  the next cut. A cap root is never wrapped again (it is on its way to the node). When a cut's cap
  dies before it is proven (a child died, a refusal), the cut is made again for the same deadline.
- **Replaced while on:** the cadence and gain cap triggers and the idle drain. The full-tree trigger
  stays, and the latency trigger stays as a backstop at `max(cap_max_wait_ms, 2 x block interval)`.

## More than one cap in flight

`cap_flight_max` (was a fixed 1; default 1 in `Config`, 4 in `yugen-bundlerd`) bounds the trigger
caps in flight, counted by cap tree root. The deadline cut makes one cap tree a deadline whatever
the count. Invariant relied on: a cap is planned only over parentless nodes and a node has exactly
one parent, so live trees never share a child or a transfer
(`tests/burst.rs`, `caps_in_flight_never_share_a_child_or_a_transfer`).

## Leases

A lease is the predicted time x 1.5, plus two round trips and the hand-off, doubled for each earlier
copy of the same task that timed out (at most `2^lease_growth_max`). The doubling is per task and
does not carry to other tasks. It did compound with verify load: a proof that had arrived but
waited in the verify queue past its lease expired the lease, voided its pair (so the valid proof was
then refused as expired) and doubled the next copy's lease, adding work to the queue that caused it.
A lease now stops running once its proof is admitted (`Lease::received`); the verdict releases or
voids it; a verdict that never comes still ends the lease `RECEIVED_BACKSTOP_MS` (600 s, the
b2verify timeout) past its deadline. This fix applies with the deadline cut off too.

## Delivery off the step loop

`Sidecar::start_courier` (on in `yugen-bundlerd`; `--inline-deliver` turns it off) runs the root
check and `submitbundle` on a thread of their own. Invariants kept: a root is marked delivered when
handed over, so it counts against the block's room and is never offered twice (a transport error
un-marks it for a retry); its records are reserved only when the node accepts it; a cap planned
over a root still in `submitbundle` dies on acceptance (`bundle_delivered`); answers are applied on
the step loop in order; a root still being delivered is never offered again; if the thread dies,
the sidecar says so and delivers on the step loop, with the root check taken back.

## Limits on a bundle's size

| Limit | Value | Where | Consensus? |
|---|---|---|---|
| `max_bundle_transfers` | `Config` 4,096; `yugen-bundlerd --max-bundle` default 4 | config | no: set `--max-bundle 1500` |
| Tree shape: leaves, arity, depth | 4, 4, 5: at most 4,096 transfers | `params.rs:299-301` | yes |
| `BUNDLE_TRANSFERS_MAX` | 16,384 | `params.rs:302` | yes, not binding |
| `MAX_TREE_PROOFS` | 20,000 | `params.rs:309` | yes, not binding (5,461) |
| `BUNDLE_ANCHORS_MAX` | 6 anchors a bundle | `params.rs:310` | yes; one height's window (96, grid 16) holds at most 6 anchors, `est_fits` already counts 6 |
| `RECORD_RUN_MAX` | 5,460 payee scripts | `params.rs:259` | yes, not binding |
| W5 weight and bytes | `BLOCK_WEIGHT_MAX - LEAF_RESERVE`, `BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE` | `params.rs:319-362`, `statement::fits_block` | yes; 1,500 transfers fit (`tests/burst.rs`) |
| `TEMPLATE_COINBASE_RESERVE` | 50,000 | `statement.rs:391` | node policy |
| Pool cap (deposits) | `cap(h)` | `cap_filter` | yes (S3), deposits only |
| `sub_leaves_max` | 4 | config | no |
| `per_block_max` | 4 roots a block | sidecar, `--per-block` | no: a count, not a size |
| `--batch-max` | 128 transfers a call | bundler-rpc | no: a call, not a bundle |

## Simulated bursts (`tests/burst.rs`, 40 miners, the sidecar's 4 roots a block)

| Burst | Before (bundles mined per block) | After |
|---|---|---|
| 100 at once, instant proofs | [100] | [100] |
| 100 over 10 s, instant proofs | [4,4,4,4], [68,16] | [100] |
| 100 over 10 s, 2 s proofs | [4,4,4,4], [84] | [100] |
| 1,500 at once, instant proofs | [1500] | [1500] |
| 1,500 over 74 s, instant proofs | [4,4,4,4], [346,100,100,100], [838] | [709], [791] |
| 20/s for 300 s, 2 s proofs, 80 miners | (not run) | [780], [1400], [1500], [1500], [820] |

## Operator settings

`yugen-bundlerd --max-bundle 1500` (the deployment's 112 caps a bundle at 112),
`--block-interval-ms` the network's target spacing (75000 on the fast testnet),
`--deliver-margin-ms` at least the measured root check plus `submitbundle` time,
`--predict-a-ms`, `--predict-b-internal-ms`, `--predict-b-top-ms` the cards' measured times (the cut
lead is computed from them), `--cap-flight-max 4` (the default; 1 with `--no-deadline-cut`).
`--no-deadline-cut` and `--inline-deliver` restore the previous planner and delivery.

## A margin over the block interval (run 8, 2026-12-09)

Run 8 set `--deliver-margin-ms 100000` over a 75 s interval. The cut lead (`cut_lead`, which adds the
margin) then exceeded the interval, so the cut for the next deadline was due the moment each block
arrived (`deadline_cut_due`: `now + lead >= d` held at once). It took whatever was proven then (1 or 2
transfers in the simulation, 24 and 44 on the testnet) and the rest waited for the next block's
arrival: every burst split across two blocks. The planner now aims at the first deadline a cut can
reach (`next_deadline`: one whose cut time is not before the last block) and cuts there; with a lead
under one interval nothing changes. A lone transfer is not held: its root needs the margin anyway,
so it reaches the same block as before.

Simulated (`tests/burst.rs`, 4 cards, check 30 ms, root check 0.2 s):

| Case | Before | After |
|---|---|---|
| 100 over 5 s, margin 100 s, `submitbundle` 100 s | [2], then nothing in 3 blocks | [100] (third block) |
| 104 at 1/s, margin 100 s, `submitbundle` 100 s | [1], -, -, [70], [33] | -, [33], -, [70], [1] |
| 100 over 5 s, margin 5 s, `submitbundle` 0.5 s, 1-2 s proofs | [100] | [100] |
| 100 at 1/s, margin 5 s, 1 s / 2 s proofs | [59],[41] / [53],[47] | same |
| 20/s for 225 s, margin 5 s, 2 s proofs, 80 cards | | [874],[1400],[1500],[726] |

With a 100 s `submitbundle` on one courier, roots queue behind each other; that, not the planner, is
the rest of run 8's spread. Deploy with the node fix and `--deliver-margin-ms 5000`.

## Timing lines

Always on, prefixed `timing`: `proof` (kind/depth, cap, grant to received, received to checked, wait
for a worker, check, verdict), `block=H proofs` (per kind summary: n, rejected, p50/max of each stage),
`cut` (trigger, deadline_in_ms, lead, frontier nodes, cap children, proving, levels, predicted
critical path and root time), `deliver` (root prefix, transfers, root check ms, submitbundle ms,
result), `absorb` (one line a pass: txs, chunks, fetch total and max chunk). At 1,500 transfers a
block: at most 64 proof lines plus cap-tree and rejected proofs, about 6 summary lines, 1-3 cuts,
up to 4 deliveries and up to 75 absorb passes: roughly 150-200 lines a block.
