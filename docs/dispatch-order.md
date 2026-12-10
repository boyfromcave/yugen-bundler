# The order proof tasks go to provers

Decision record 2026-12-09, `Config::dispatch_order`. Every figure below is SIMULATED (mock
proofs, `bundler-sim dispatch`, task times fitted to the fast testnet's measurements).

## The question

In what order should the bundler hand ready tasks to GPU provers? A bundle is a merge tree (arity
4, depth at most 5, four transfers a sub-bundle); each node is proved by two System B Internal
tasks, then a System A task and a System B Top task designated as a pair. The planner aims one cap
tree at each block deadline (75 s blocks, deliver margin 5 s, threshold 1; `docs/planner-deadline.md`).
The goal is the largest finished tree at each deadline, 1,500 transfers a block the target.

## The order before this record (`DispatchOrder::LeafFirst`)

One key orders both push placement (`Bundler::place`) and a prover's `getbundletemplate`
(`Bundler::pull_ahead`): `Bundler::priority`, `crates/bundler-core/src/bundler.rs` (at a32e4f32,
lines 1664-1683), smallest first:

1. **Cap merges in flight** (`critical`: a `Cap` or `Drain` merge, `Waiting` or `Open`): rank 0,
   longest predicted remaining chain to the cap root first (`remaining_ms`, set by `plan_cap`,
   lines 1414-1419, plus the task's own time: an Internal counts Internal + Top, a Top counts Top).
2. **Everything else**: rank 1, then **fee class** (highest first), then **leaf-first**: the
   estimated chain above the node, `2 x (5 - depth) + 2` for an Internal or A task and `+ 1` for a
   Top, larger first, so sub-bundles go before regular merges and an Internal before the Top of
   the same depth.
3. The task id breaks ties: older tasks first.

How the other features meet it:

- **Depth and cap membership.** Only the cap merges themselves are ahead. A node *under* a cap
  (a sub-bundle or a regular merge the cut took while it was still being proved, `plan_cap` with
  `with_flight`) is ordered as any other node: by class, then leaf-first. So a regular merge on the
  cut tree's critical path waits behind every sub-bundle, including ones that arrived after the cut.
- **System A vs B.** The key does not tell the systems apart except through the pair: an A task
  is ordered as an Internal of its node. Early A (C-22, on by default) designates the pair when the
  Internals go out; with `early_a_first` off (the default) a waiting A task only takes slots the
  ready tasks leave idle (`place`, lines 2256-2267). A pull prover takes both members when it has
  two free slots, else the partner goes to an idle push prover (`pull_ahead`, lines 2368-2384).
- **Lease re-queues.** An expired Internal returns to `ready` with its task id (`expire_leases`,
  lines 1691-1720), so it keeps its place in the order; an expired pair member voids its pair and
  is reissued through `refresh_pair`, again under its own task id. The lease grows (C-23); the order
  does not change.
- **Speculative duplicates** (D-5, depth 3 and above) are ordered by the same key, after every
  first copy.

No test pinned the order.

## Options

| Order | Rule | Label |
|---|---|---|
| (a) `LeafFirst` | as above | the order before |
| (b) `MergeFirst` | cap merges first as in (a); then class; then the node nearest its root first (deepest), a Top before an Internal | Adapted from a public prover worker pool that dispatches merge jobs ahead of leaf jobs so finished subtrees fold upward (starkware-libs/starknet-l1, `prover/crates/prover_node/src/worker_pool.rs:95-114` at commit 3de81e73); no code taken |
| (c0) `CapTreeFirst` | every task of a tree a cap in flight is planned over (the cap merges *and every node under them*) first, longest remaining chain first across all such trees; the rest leaf-first | critical-path-first list scheduling: Published, T. C. Hu, "Parallel Sequencing and Assembly Line Problems", Operations Research 9(6), 1961; its extension from cap merges to the whole cap tree is Original (the Ycash developers) |
| (c) `DeadlineAware` | as (c0), but the trees one after another: the tree whose root was planned first (the earliest deadline) first, longest chain to its root first inside it; the rest leaf-first | earliest deadline first: Published, C. L. Liu and J. W. Layland, "Scheduling Algorithms for Multiprogramming in a Hard-Real-Time Environment", JACM 20(1), 1973; the combination (EDF across cut trees, critical path inside one, leaf-first outside) is Original (the Ycash developers) |

(c0) is the rule the code suggests first (it extends `critical` to the cap's subtree); (c) adds the
deadline. Fee class stays a key in every order outside a cap tree; inside a cap tree the tree comes
first, since its transfers were selected by fee when it was planned.

## The simulation

`bundler-sim dispatch` (`crates/bundler-sim/src/dispatch.rs`): one pool as `yugen-bundlerd` runs it
(`deadline_cut` on, `cap_flight_max` 4, `max_bundle_transfers` 1,500, threshold 1, at most 4 roots
a block through one serial courier: root check 3 s plus `submitbundle` 0.5 s, deliver margin 5 s),
blocks every 75 s exactly, push provers with one slot each, every order on the same seeds. Task
times: System A uniform 12-17 s; System B Internal log-normal, median 19.7 s, sigma 0.2, clipped to
13-37 s; Top log-normal, median 14.2 s, sigma 0.15, clipped to 10-30 s; the bundler's check of a
proof log-normal, median 0.6 s; predicted times (leases, cut lead) the medians. A killed prover goes
silent: it keeps its leases until they run out. Arrivals: a burst 1 s after a block, or a Poisson
stream for 750 s (10 blocks). Runs take seconds (the largest about 30 s an order and seed).

Metrics: **cut to delivery** (a cap root's plan to the node's acceptance), **done** (first arrival
to the block that mined the last transfer), **idle** (prover time not proving, to that block),
**latency** (a transfer's submission to the block that mined it: the median of each seed's
median, and the worst over all seeds).

```
bundler-sim dispatch n=220 provers=4 seeds=1..10
bundler-sim dispatch n=220 provers=4 kill=30 seeds=1..10
bundler-sim dispatch n=1500 provers=40 seeds=1..5
bundler-sim dispatch n=1500 provers=80 seeds=1..5
bundler-sim dispatch n=1500 provers=80 kill=60 seeds=1..5
bundler-sim dispatch rate=4 secs=750 provers=80 seeds=1..5 blocks=40
bundler-sim dispatch rate=20 secs=750 provers=80 seeds=1..3 blocks=120
bundler-sim dispatch rate=20 secs=750 provers=450 seeds=1..3 blocks=60
```

## Numbers

Cut to delivery mean / max, done mean, idle, latency median / worst; seconds.

| Scenario | (a) LeafFirst | (b) MergeFirst | (c0) CapTreeFirst | (c) DeadlineAware |
|---|---|---|---|---|
| 220 burst, 4 provers | 1304 / 1331, 1349, 4.4 %, 1349 / 1349 | same as (a) | 1290 / 1319, 1349, 4.7 %, 1349 / 1349 | same as (c0) |
| 220 burst, 4 provers, one killed at 30 s | 1705 / 1758, 1732, 1.7 %, 1732 / 1799 | 1704 / 1758, 1732, 1.8 %, 1732 / 1799 | 1698 / 1745, 1732, 1.5 %, 1732 / 1799 | same as (c0) |
| 1,500 burst, 40 provers | 1004 / 1009, 1049, 16.2 %, 1049 / 1049 | 1014 / 1035, 1049, 16.1 %, 1049 / 1049 | 961 / 970, 1004, 11.2 %, 1004 / 1049 | same as (c0) |
| 1,500 burst, 80 provers | 586 / 593, 629, 29.7 %, 629 / 674 | 597 / 619, 644, 31.0 %, 644 / 674 | 547 / 559, 599, 26.0 %, 599 / 599 | same as (c0) |
| 1,500 burst, 80 provers, one killed at 60 s | 577 / 597, 614, 27.0 %, 614 / 674 | 572 / 577, 599, 25.5 %, 599 / 599 | 555 / 571, 599, 24.8 %, 599 / 599 | same as (c0) |
| 4/s for 750 s, 80 provers | 382 / 857, 1049, 15.7 %, 393 / 1034 | 238 / 303, 1049, 16.6 %, 335 / 406 | 318 / 586, 1049, 16.0 %, 402 / 706 | 239 / 309, 1049, 16.2 %, 336 / 406 |
| 20/s for 750 s, 80 provers (overload) | 2122 / 4403, 4499, 3.2 %, 2387 / 4495 | 1907 / 3740, 4499, 3.1 %, 2159 / 4116 | 4047 / 4499, 4549, 3.8 %, 4072 / 4574 | 1866 / 3714, 4499, 3.1 %, 2084 / 4116 |
| 20/s for 750 s, 450 provers | 280 / 393, 999, 21.2 %, 373 / 518 | 250 / 301, 1024, 23.4 %, 327 / 442 | 255 / 307, 1024, 23.4 %, 336 / 442 | 249 / 317, 1024, 23.4 %, 331 / 442 |

Transfers mined at each deadline, seed 1:

- 20/s, 450 provers. (a) `[0, 0, 65, 818, 1025, 1246, 0, 2967, 0, 1500, 0, 1497, 4500, 1450]`;
  (c) `[0, 65, 0, 818, 1025, 1246, 1478, 0, 2989, 0, 2997, 1500, 1500, 1450]`.
- 20/s, 80 provers. (a) bundles at blocks 3, 11, 16, 21, 27, ... (`65, 1025, 1246, 1478, 1489,
  1500 ...`); (c) at 4, 6, 10, 15, 21, ... (`65, 818, 1025, 1246, 1478 ...`): the 818-transfer
  tree that (a) never finishes on its own is delivered at block 6. (c0) delivers nothing until
  block 59, then 3,607, 6,000 and 5,461.
- 4/s, 80 provers. (c): `[0, 0, 65, 0, 399, 315, 315, 0, 313, 297, 310, 300, 270, 400]`.

What the table says:

- **A single burst** is one cut tree, so (c0) and (c) are the same order; they finish 4-5 % sooner
  than (a) at 40 and 80 provers (1,004 against 1,049 s; 599 against 629 s) and cut idle time by
  4-5 points, because the regular merges the cut took over are no longer held behind the leaves.
  At 4 provers the bundle is capacity-bound and every order lands in the same block. (b) is no
  better than (a) here, and worse at 80 provers (644 s).
- **A stream** has several trees in flight. Leaf-first starves the regular merges of earlier trees
  behind newer leaves: the worst latency at 4/s is 1,034 s under (a) and 406 s under (b) and (c),
  the median 393 against 336 s. In overload (20/s on 80 provers) (c) has the best median (2,084 s
  against 2,387 s) and worst case (4,116 against 4,495 s).
- **(c0) fails under load.** Longest chain first across trees puts the newest, deepest tree's
  leaves ahead of the older trees' last merges, so no tree finishes until arrivals stop.
- **(b) and (c)** are close on streams; (c) is ahead in bursts and in overload.

## Recommendation

**`DeadlineAware` (c)**, shipped behind the option, not as the default: `yugen-bundlerd
--dispatch-order deadline` turns it on; `LeafFirst` stays the default (`Config::default()`,
`--dispatch-order leaf`). In these runs it was never worse than (a) beyond noise: block-granular
delivery tied or earlier, idle tied or lower, worst latency 8-61 % lower wherever trees overlap. One
exception in the numbers: in the 450-prover stream the last transfer was mined one block later than
(a) in one of three seeds (done 1,024 against 999 s), while the median and worst latency were 11 %
and 15 % lower.

**Why not the default yet.** The simulator is about three times slower than the fast testnet on
the same load: the 220-transfer burst takes about 1,300 s here on four one-slot push provers, and
fast-testnet run 11 delivered it in 462 s on three real pull cards. The simulator's provers are not
the deployment's (push, one slot, no overlap of fetch and proving), and the pull path is exactly
where this record says the choice could reverse. So the default flips to `DeadlineAware` only after
one fast-testnet A/B on the pull path (`--dispatch-order leaf` against `deadline`, the same load)
shows it no slower to delivery or to the last transfer.

Pinned by `crates/bundler-core/tests/dispatch_order.rs`:

- the default is `LeafFirst`, and under it a regular merge in the cut's tree waits behind every
  sub-bundle, including one that arrived after the cut;
- `DeadlineAware`: inside the cut's tree the merge and the tree's sub-bundle go first (task ids
  break the tie), then the sub-bundle outside it; with two cap trees, the one planned first goes
  whole before the other (`CapTreeFirst` starts with the later, deeper tree); a cap that dies
  (its unproven sub-bundle's transfers mined elsewhere) leaves its merge ordered leaf-first;
- a higher fee class arriving after the cut: under `DeadlineAware` it waits behind the cut's tree
  (named and pinned as today's behaviour of the option); under `LeafFirst` it goes first;
- a task whose lease ran out goes out again before the tasks created after it, in every order;
- outside a cap tree every order's behaviour on the same forest.

The larger finding is not the order. With these task times a tree of 1,500 transfers is about 500
nodes, 2,000 tasks and about 32,000 prover-seconds; 1,500 transfers a 75 s block needs about 430
provers (the 450-prover stream sustains it), and 80 provers deliver about 300 a block. Below that
the cut tree takes every parentless node, proven or not, and its lead (`cut_lead`) assumes provers
without limit, so a capacity-bound backlog ships as one large late tree (220 on 4 provers: nothing
for 17 blocks, then 220). No dispatch order changes that; a cut sized to the provers' capacity is a
planner change, outside this record.

## What would reverse it

- The pending fast-testnet A/B on the pull path (`getbundletemplate`) showing (c) slower to
  delivery or to the last transfer than (a) for the same load: the simulator's provers are push
  provers, and a pull prover with one slot cannot take a pair by itself (`pull_ahead`). This is
  the condition the default waits on.
- A planner that cuts only what the provers can finish by the deadline: then the cut tree is the
  only tree, (c) and (c0) coincide, and the choice should be re-run.
- A fee policy that wants a higher fee class arriving after a cut to overtake the cut's tree: (c)
  puts the tree first whatever the newcomer's class (the newcomer cannot make that deadline anyway,
  but it can make the next one sooner under (a)).
- Task times with System A much slower than System B, or depth-dependent B times, that move the
  critical path from the Internal/Top chain to the A task (the key counts levels, not times).

## Limitations of the simulation

- Push provers, one slot each, no network round trips; the deployment's provers pull. The
  simulator is about 3x slower than the fast testnet on the 220 burst (about 1,300 s against 462 s
  in run 11 on three pull cards), so its absolute times are not the deployment's; only the
  comparison between orders on the same model is used here.
- Blocks exactly every 75 s; no competing pools, no reorganisations, one fee class.
- Task times are fitted distributions around the fast testnet's medians and maxima, not resampled
  records; System B is one distribution at every depth.
- A killed prover goes silent; deregistration and the prover-liveness work in progress are not
  modelled.
- 3 to 10 seeds a scenario; differences under one block (75 s) at the block-granular metrics are
  within noise.
