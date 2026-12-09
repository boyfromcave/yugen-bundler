# Persistent System B verifier and verdict release

System B node proofs (merge and internal) and the root's top proof are checked by `b2verify` from
`yugen-proof-b2`. Until this change each check started a new `b2verify node` or `b2verify root`
process, which loaded the plan (all shapes for a root check) before checking one proof: on the
fast testnet a check took 31-36 s with its queue wait, while cards prove a node in 1-2 s.

## Persistent workers (`--b2serve 1`, the default)

`yugen-bundlerd` keeps up to `--b2workers` long-lived `b2verify serve` processes
(`yugen-proof-b2` PR 1, `docs/b2verify.md` "Calls"). Each loads the plan and the root verifier
once, prints `READY`, then answers one job line at a time over a pipe. Node checks and the root
check at delivery go to the same workers, so the plan is never loaded again after start.

- **Memory per worker: about 9-10 GB for the worker's whole life** (8.9-9.0 GB physical
  footprint measured for `serve`, 9.57 GB peak footprint measured for the one-shot root call that
  loads the same shapes; budgeted at 10 GB). It holds every shape, since the root verifier serves
  every kind. The pool never runs more than `--b2workers` workers. With `--b2workers 0` or absent
  the bundler starts as many as the available memory holds at 10 GB each
  (`b2proc::SERVE_WORKER_BYTES`), at least one, at most 16; where the memory is unknown, one.
  Size the host for `b2workers x 10 GB` plus the bundler and System A.
- **Start:** one worker is started before the bundler serves; if it does not print `READY`
  within `--b2start-timeout-s` (default 600) the bundler stops with an error (a `b2verify`
  without `serve`, or a bad plan). The other workers load in the background.
- **Per-check timeout:** `--b2timeout-s` (default 60 with serve). A check that does not answer in
  time is a rejection; the worker is killed with its process group and replaced on the next
  check. That replacement loads the plan inside the next check's slot, so a check right after a
  worker died can take up to `--b2start-timeout-s` plus `--b2timeout-s`.
- **Root checks share the workers** with node checks: when every worker is busy (or one is being
  replaced), the delivery's root check waits for a free one.
- **Failures:** only an `ACCEPT` line naming the check's own proof file passes. A `REJECT` line
  rejects and keeps the worker. A worker that exits, closes its pipe, answers anything else or
  leaves a stray line (including a `REJECT job:` line: the bundler never sends a malformed job) is killed and replaced; its check is a rejection. A worker that panics answers
  `REJECT` and exits; it is replaced. A panic in the verifier pool's thread is a rejection too
  (`vpool`).
- **Mode:** a plan is for one mode byte and the workers hold a mode-0 plan; a proof of another
  mode is rejected, as the one-shot call refuses it.
- `--b2serve 0` restores one process a call (5.25 GB a node call and 9.57 GB a root call, only
  while it runs; `--b2timeout-s` then defaults to 600 and covers the plan load).

Measured on an arm64 Mac (niced, `RAYON_NUM_THREADS=3`, one process at a time, the real 0.5.1
chain of `yugen-proof-b2`):

| path | one-shot (before) | persistent (after) |
|---|---|---|
| B node check (`t`, `i`) | 16.4 s, 15.0 s | 21-29 ms (every kind) |
| root check at delivery | about 30 s (all shapes loaded per call; reported, not re-measured here) | 192 ms |
| worker start (once) | - | 29-33 s |

`crates/bundler-verify/tests/system_b.rs` runs the full accept/reject set through one worker with
`YB2_SERVE=1` (5 accepted, 25 rejected as expected, about 1 s after the load).

## Verdicts released as they finish

`VerifyPool` used to release verdicts in queue order, so one slow check held back every later
one. It now releases each verdict when its check finishes. One order is kept: verdicts for the
same task are released in the order their jobs were queued, so of two copies of a task the one
queued first is applied first, as before.

Why no other order matters: `Bundler::finish_proof` checks every verdict again against the task's
current state (a task that moved on refuses the proof as expired or duplicate), verdicts are keyed
by task and miner, and System A and System B verdicts already came from separate pools
(`SplitPool`), so the core never saw one global queue order. With one worker the release order is
the queue order.

## Leaf intake from the node's mempool

`Sidecar::absorb` hands each new leaf transaction of the node's mempool to the core. It does not
verify the wallet proofs again in `yugen-bundlerd`: the node verified them before admitting the
transaction (N-VERIFY), and the core's wallet verifier there is `NodeVerifiedWallet`, which passes
a non-empty proof; only the record checks run (shape, fee, conflict, statement). What it did one
at a time was fetching each transaction (`getrawtransaction`, about 1.4 MB a leaf). The fetches
now run `node::RAW_TX_AT_ONCE` (2) at once, outside the core lock, in chunks of eight (so a
backlog is never held in memory at once); a failed fetch ends the pass as before and the transaction is fetched again next step.

## Deploy

- A `b2verify` with `serve` (`yugen-proof-b2` PR 1) at `--b2verify`.
- Memory: `--b2workers` x 10 GB. Set `--b2workers` explicitly where `/proc/meminfo` is absent.
- Flags: `--b2serve` (default 1), `--b2timeout-s` (default 60 with serve), `--b2start-timeout-s`
  (default 600), `--b2workers`, `--b2queue` unchanged.
