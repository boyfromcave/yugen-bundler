# bundler-sim

A seeded, deterministic discrete-event simulation of the bundler (`bundler-core`) with mock proofs.
Every figure it prints is SIMULATED.

| Part | Model |
|---|---|
| Wallets | transfers arrive as a Poisson process (`rate` a second), fee classes by `class_mix` |
| Chain | blocks as a Poisson process (`block_mean_s`, 75 s), competing blocks between pools |
| Pools | each runs a bundler; `pools`, `miners` a pool |
| Provers | a prover has `slots` tasks in flight, at most `slots_a` System A and `slots_b` System B; a slot is busy for fetch, prove and serialize |
| Task times | one whole record a task, drawn from the records of its kind (`a_sub`, `a_merge`, `b_internal0`, `b_top0`, `b_internal`, `b_top`) in a samples file |
| Hand-off | `handoff` seconds (0.5) after each verified output before its dependents see it (assumed) |
| Autoscaling | provers join and leave on a schedule; some go silent and lose their leases at the silence deadline (`silence`, default 60 s) or at expiry, whichever is first |
| Liveness | every prover still answering is heard from every `heartbeat_s` (0.5 s, as `oboro` reads its notices); a silent one is not |

## Task times

The shipped records in `crates/bundler-sim/data/` are **synthetic**: `bundler-sim gen-samples
profile=<name> seed=1` writes them from the nominal times of a profile (`samples.rs` `PROFILES`),
each record the nominal time times a factor uniform in [0.9, 1.1]. They are illustrative round
figures, not measurements of any prover; the test `the_shipped_records_are_the_generator_output`
checks the files against the generator.

| Profile | a_sub | a_merge | b_internal0 | b_top0 | b_internal | b_top | Use |
|---|---|---|---|---|---|---|---|
| `fast-a` | 1.0 | 1.0 | 1.8 | 1.9 | 2.0 | 2.0 | the default |
| `slow-a` | 3.0 | 3.5 | 1.25 | 1.4 | 1.5 | 1.6 | pair leases, slots |
| `a2-b1` | 4.5 | 5.0 | 1.25 | 1.4 | 1.5 | 1.6 | `slots=2 slots_a=2 slots_b=1` |
| `card-b8` | 1.2 | 1.5 | 8.0 | 5.8 | 8.0 | 5.8 | prover liveness, with run 11's predictions |

To simulate a real prover, write its measured records in the same line format
(`id= kind= count= fetch_s= prove_s= ser_s= verify_s=`) and pass `samples=<file>`.

## Prover liveness

`autoscale samples=crates/bundler-sim/data/synthetic-card-b8.samples predict_a=1.2 predict_bi=19.7
predict_bt=14.2 n=220 slots=8 scale=0:4,30:3 silent_every=1 runs=20 silence=60` (`silence=20`, and `silence=0`
for the rule off): four provers, one goes silent at 30 s. Test
`a_vanished_prover_costs_at_most_its_silence_deadline`.

## Pull provers and card queues

`pull` (`src/pull.rs`) runs the planner as `yugen-bundlerd` does (deadline cut, `cap_flight_max` 4,
60 s blocks, run 12's predictions A 20 s, B Internal 25 s, B Top 24 s) against provers that take
their work through `getbundletemplate` (`Bundler::pull_ahead`, as `CoreApi` calls it) and read their
notices. Its card model has a queue of its own, which the other modes lack: a task leased but not
started waits on the card while its lease runs.

| Part | Model |
|---|---|
| Card | one payout; System B on the card (`k_b` 2 at once), System A on the host (`k_a` 1); jobs of a lane share it (two at once each at half speed, times `b_gain`) |
| Client | each lane polls every 500 to 600 ms while it has fewer than `k + 1` jobs started or queued, for at most `2 - held` tasks; the other system's tasks go to the other lane; it declares no slots unless `declare=S,A,B` |
| Notices | read after each poll; an `expired` or `withdrawn` notice drops a held, not yet queued, task it names; a queued or running one is proved and submitted anyway |
| Job times | alone on the card: A 1.0 to 1.4 s (sub), 1.2 to 1.8 s (merge); B log-normal, Internal 5 s and Top 4.5 s at depth 0 (`bscale` multiplies every B time); the bundler's check 0.2 s (A), 0.9 s (B) |
| Arrivals | `n` transfers evenly over `arrive` s, from `arrive_at` s after a block (25 s: the cut comes during arrival, as in run 12) |
| A vanishing card | `kill=100`: the card holding the most leases stops calling 100 s after the first cut, as one destroyed mid-run |

`cap=255,255,255 ids=task` is the bundler before the lease fix (docs/lease-sizing.md); the
defaults are the fix. Calibration: `bscale=1` puts the simulated large roots of run 12 at 313 to
1,489 s after their cut with 161 expired leases a run, against 981 and 1,329 s and 105 measured.

```text
bundler-sim pull n=219 cards=4 kill=100 seeds=1..10 cap=255,255,255 ids=task   # before
bundler-sim pull n=219 cards=4 kill=100 seeds=1..10                            # after
bundler-sim pull n=1500 cards=40 seeds=1..3                                    # scale
```

Tests `crates/bundler-core/tests/lease_backlog.rs` hold the same properties over `CoreApi`.

## Modes

See the header of `crates/bundler-sim/src/main.rs`: `burst`, `needed`, `stats`, `steady`,
`autoscale`, `gen-samples`, `pull` (above), `dispatch` (the dispatch-order study, `src/dispatch.rs`,
`docs/dispatch-order.md`: its own model, fast-testnet task-time distributions instead of a samples file). Run the tests in release: `cargo test --release -p bundler-sim`.
