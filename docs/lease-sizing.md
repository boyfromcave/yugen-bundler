# Lease sizing and the prover's own queue

Status: in force from the lease fix after fast-testnet run 12 (2026-12). Every figure below marked
SIMULATED comes from `bundler-sim pull` (`crates/bundler-sim/src/pull.rs`, docs/sim.md).

## The rule

A lease starts when it is granted and is sized for one proof: `max(miner's average, predicted
time) x 1.5 x 2^(copies that ran out) + 2 rtt + hand-off` (C-23, C-27). It therefore holds only if
the prover starts the task about when it is granted. So the bundler leases a prover only what it can
start now:

- **Slots.** A prover is held to its slots (`slots`, `slots_a`, `slots_b`). One that declares none
  is taken for one card: one System A and two System B tasks at once
  (`Config::undeclared_slots`, `yugen-bundlerd --undeclared-slots 3,1,2`).
- **Ahead.** Beyond its slots it is announced at most `prepared_max` (2) tasks, so its next task is
  fetched while the current one proves. Each such lease also covers one predicted proof time for each
  task ahead of it beyond the slots, counted over all systems or over the task's own system,
  whichever is more (`Miner::waiting`); an early Top issued into a held slot, and an early A a
  pulling prover takes for a node whose Internals it holds (not bounded by its slots), are extended
  the same way.
- **The rest waits in the bundler**, in the dispatch order, where any prover with a free slot takes
  it. A task re-queued by an expiry, a silence release or a refusal is taken by the first free
  prover, not by one with a backlog.
- **A copy that ran out keeps its slot** until a copy of the task verifies (the task is done and
  every copy released) or its pair is voided, about one lease later: the card may still be proving
  it, and freeing the slot at once would lease the card past what it can start. A prover that
  dropped it is leased work again then (test
  `a_prover_whose_leases_ran_out_is_leased_again_once_the_tasks_are_done_elsewhere`).
- **A pair** (A and Top) goes to one pulling prover when its free slots and its room ahead make
  two; free slots alone are not required, or a reissued pair would wait for a nearly idle prover.

## Wire ids

Each copy has its own `task_id` (`task.prover.copy`). Before, an id named the task and the
prover only, so after a lease ran out and the task went back to the same prover, the `expired` or
`withdrawn` notice for the first copy named the second as well; a prover that drops what a notice
names dropped the new copy, and the bundler waited out the new copy's doubled lease.

## Why not the alternatives

| Option | Why not |
|---|---|
| Lease clock started by a "started" message from the prover | Needs a protocol message (none exists: notices go bundler to prover only); deployed provers cannot send it. Kept as the prover-side follow-up below. |
| Lease length that adds the prover's backlog | The backlog stays on the card: a task waits there although another card is free, the tail still waits for the slowest card, and the bundler would have to guess the card's concurrency anyway. |
| Never lease a task again to the prover whose copy ran out | Stalls a lone prover, and leaves the notice ambiguity for every other path (withdrawn pairs). |
| Larger predictions (run 12: A 20 s, B 25/24 s) | Measured: did not help. The wait in the card's queue grows with the burst, not with the proof. |

## What it changed (SIMULATED, 219 transfers over 20 s, 4 cards, one vanishing 100 s after the first cut, 10 seeds)

| | before | after |
|---|---:|---:|
| cut to delivery, the two large roots (88 and 109 transfers) | 313 to 1,489 s | 283 to 364 s |
| the same, no card vanishing | 305 to 2,624 s | 214 to 262 s |
| leases run out on cards still answering, a run | 143 | 0 |
| copies a prover dropped on a notice naming a later copy, a run | 135 | 0 |
| most leases one card held at once | 46 | 8 |

Card times are calibrated (System B Internal at depth 0 about 5 s alone, Top 4.5 s); with System B
30 % faster the large roots come at 145 to 172 s after the cut with no card vanishing, inside the
planner's 205 s.

## Prover side (not required)

A prover SHOULD declare its slots when it runs other than one A and two B at once, and MAY finish a
task it is proving after an `expired` notice (its proof counts if it verifies first). A
started-at message would let the bundler start the clock at the start; it is not needed while
provers are leased only what they can start.
