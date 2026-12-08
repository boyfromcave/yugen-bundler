# Decision record: admit first, verify behind (2026-12-08)

## Problem

The lead architect's target (2026-12-08): 100 transactions admitted in under 5 s, so that 1,500 fit
a 75 s block. A bundler admits a leaf or deposit only after its node's `yugen_checktransfer`. Measured
on the fast testnet's 8-vCPU host: one check costs ~1.6 s wall / 1.5 CPU-s, of which the two wallet
proofs are almost all; the helper is started twice per check (`transferhash`, then `verify`) and each
start rebuilds the System A and B setups (~0.2-0.75 s). Everything else (parse, route, fee, anchor
window, nullifiers on chain and held, a deposit's inputs and scriptSigs and balance) is ~10 ms. The
node ran one check at a time (`-yugencheckrate`, a single "busy" slot).

## Decision

Three changes; test on the current host, scale only if needed.

1. **Admit first.** On the credentialed listener (`submittransfer` and `submittransfers` behind
   `--auth`) the bundler answers `accepted` after the node's cheap checks
   (`yugen_checktransfer {"checks": "cheap"}`) and puts the transfer in a **verifying** set outside
   the core. A background pool (`--proof-checks`, default 2) asks the node for the proofs
   (`{"checks": "proofs"}`). Only a transfer whose proofs pass is handed to the core, so a transfer
   that has not passed **never enters a sub-bundle** (the core is where candidate trees are built).
   A transfer whose proofs fail is dropped: `gettransferstatus` answers
   `{"status":"dropped","reason":"bad-proof"}`, the bytes join the refusal memo, and the credential
   is charged (below). While verifying, the status is `{"status":"pending","verifying":true}`: a
   wallet that reads only `status` sees `pending` as before.
2. **Parallel checks in the node** (ycash6 `doc/yugen-bundler-first.md`, "Admit first, verify
   behind"): `yugen_checktransfer` takes `"checks": "all" | "cheap" | "proofs"`. `all` is unchanged
   (the default, one at a time). `cheap` runs every check but the proofs under its own budget
   (`-yugencheckcheaprate`, many at once). `proofs` runs the cheap checks again and then the proofs on
   a pool of persistent verifiers outside `cs_main` (`-yugencheckworkers`, default 2).
3. **Persistent verifier.** `yugen-leafverify serve` builds both setups once and answers one request
   per stdin line with exactly the one-shot answer. The node runs `-yugencheckworkers` of them, only for
   `yugen_checktransfer "proofs"`. Block connection and mempool admission keep the one-shot `verify`
   (see "Not switched").

## Options considered

| Option | For | Against |
|---|---|---|
| A. Keep the synchronous check, more node slots | No new state in the bundler | Admission still waits ~1.6 s per transfer per slot; 100 in 5 s needs ~32 parallel full checks (each re-running setups): more than the host has |
| B. Persistent verifier only (no admit-first) | No new transfer state; each check drops to ~0.7 s | 100 x 0.7 s / 4 workers = 17.5 s, still over 5 s; admission stays bound to proof CPU |
| C. Admit first into the core, flag unverified leaves out of tree building | One set of transfer state | Touches the core's selection and tree code (bundler.rs) in many places; a missed check lets an unverified leaf into a tree |
| **D. Admit first into a verifying set outside the core (chosen)** | The core is unchanged and only ever sees verified transfers: "never in a sub-bundle" holds by construction; admission is the cheap checks (~10 ms) | A second place transfers live (status, duplicates and conflicts must look at both); the accepted reply is no longer a promise that the transfer will be bundled |
| E. The bundler verifies the wallet proofs itself (own verifier) | No node round trip for proofs | N-VERIFY: the node is the verifier of record; a second verifier build to keep in step with the consensus one |

## The two DoS cases

**Free bad proofs.** Admit-first answers before the expensive work, so a submitter can make the
bundler spend proof CPU on garbage without waiting for it. Bounds:
- The credentialed listener only. The open `/wallet` route keeps the synchronous check (decision
  below): anonymous callers cannot be charged, only rate-limited per IP.
- Per client within the credential: every bad-proof verdict counts against the submitting client,
  keyed `<credential>@<address>`, where the address is the client key the open route already uses
  (the socket peer, or with `--trust-forwarded` behind the proxy the last `X-Forwarded-For` entry;
  IPv6 by its /64). At `--bad-proof-probation` (default 4) within `--bad-proof-window-s` (600 s)
  that client loses admit-first: its submissions get the full synchronous check again, so a bad
  proof costs the sender the wait it costs today. At `--bad-proof-ban` (default 16) within the window
  it is refused (`busy`) until the window ends.
- **The shared-credential limit.** The listener has one credential (`--auth`), shared by every
  caller. Counted per credential alone, one bad client would put every honest caller on probation,
  then ban them for up to the window (600 s). Counting per address confines the penalty to the
  client that sent the bad proofs. Addresses are cheap to rotate, so a credential-wide total caps
  them: at `--bad-proof-ban-total` (default 64) verdicts within the window, across all addresses,
  the whole credential is banned as before. A credential holder rotating addresses therefore buys
  at most 64 free bad proofs per window, the same order as before; honest callers are hit only by
  that total. Behind a proxy, `--trust-forwarded` is required (else every caller is the proxy's one
  address and the limit is per credential again), and the listener must be reachable only by it.
- The verifying set is bounded (`--verify-queue-max`, default 4096): a full set answers `busy`.
- The node's proof pool is bounded by `-yugencheckworkers`; `busy` from it is retried, not a verdict.
- A pass counts only when the node's reply echoes `"checks": "proofs"`. A node that ignored the
  mode (or ran the cheap checks alone) has verified nothing: the answer is treated as `busy`,
  asked again, and dropped (`expired`) after the give-up time; it never reaches the core.

**Watching the verifying set.** The planner log line carries `verifying <n> oldest_s <age>`: how
many transfers are admitted and not yet verified, and how long the oldest has waited
(`NodeFed::verifying_stats`). It is printed every interval while the set is non-empty. An oldest age
near a block time (75 s) means the proof pool is the bottleneck (see "Capacity").

**A failed sub-bundle that does not name its bad leaf.** If an unverified leaf reached a sub-bundle,
the prover's failure (or the node's refusal of the bundle) would not say which leaf was bad, and the
whole tree would die with every honest transfer in it. Option D closes this by construction: the
core never holds an unverified transfer, so a tree is only ever built over node-verified proofs, as
today. (The node re-verifies at block connection with the one-shot helper regardless.)

## Open `/wallet` route

Keeps the synchronous `"all"` check (today's behaviour) on its `--checks` slots. Reason: its callers
are anonymous; admit-first there would give anyone free verifier work, bounded only by the per-IP
rate limit, and a bad-proof counter per IP is evaded by rotating addresses. The route already
answers `busy` and lets the wallet fall back. Reverse if wallets authenticate (e.g. a proof-of-work
or fee pre-payment) or if per-IP accounting proves enough in a public test.

## Status contract (contract §2.2)

- `{"status":"pending","verifying":true}`: accepted, proofs not yet verified. The extra field is
  optional (absent = false); ycashd's wallet reads only `status`.
- `{"status":"dropped","reason":"bad-proof"}`: a new drop reason. ycashd's wallet treats every
  `dropped` alike (resubmits, then falls back); the resubmission meets the refusal memo
  (`bad-proof`) without a node check.
- Transitions: (absent) → `pending`+`verifying` → `pending` → `in-bundle-candidate` → `mined`, or
  `pending`+`verifying` → `dropped` (`bad-proof`; `expired` when the anchor window passes or the
  node keeps refusing for a non-proof reason, e.g. `spent`/`conflict` meanwhile → `conflict-mined`).

## Not switched

Block connection (`ConnectBlock`) and mempool admission (`AcceptToMemoryPool`) keep the one-shot
`yugen-leafverify verify`. The server's verdicts are the same code, but a long-lived process is a new
failure mode (a stuck or poisoned worker) on the consensus path; it is not needed for the target,
which is admission. Switching them is a separate decision with its own review.

## Measured (this Mac, arm64, 8 performance cores, load ~6 from other work)

Real fast-testnet leaves (prebuilt verify requests):
- one-shot `verify`: 1.61 s per check;
- `serve`, 1 worker: 0.70 s per check; 4 workers: 0.19 s per check throughput (0.74 s latency);
  start-up (both setups) 0.72 s; `transferhash` on `serve` 5 ms.
- End to end, `crates/bundler-node/tests/admit_first.rs` `hundred_admitted_then_verified` (fake
  node, cheap check 10 ms, 8 at once): 100 admitted in 0.18 s; all verified in 18.1 s with a 700 ms
  fake proof on 4 workers, 19.3 s with the real `yugen-leafverify serve` x4 on the prebuilt requests
  (70.7 s with x1). Verification, not admission, now sets the pace: ~5.2 verified/s on 4 workers,
  so 1,500 a 75 s block needs ~20 workers' worth of cores (or the bundler sizes blocks to it).

## Capacity

One proof check takes ~1.5 CPU-s, so a worker is about two vCPU's worth of load once the node's own
work is counted. An 8-vCPU host runs about 4 workers, ~5 verified/s, ~375 transfers per 75 s block.
The 1,500-per-block target (1,500 / 75 s = 20 verified/s) needs about 32 vCPU (~16 workers on
`-yugencheckworkers` and `--proof-checks`), or the bundler sizes its blocks to what it verifies.

## What would reverse it

- Bad proofs from credential holders in practice (the probation counter or the credential total trips): drop admit-first for
  that listener, keep the persistent verifier (B), which alone halves the check time.
- The proof pool keeps the verifying set long (wallets see `verifying` for more than a block):
  raise `-yugencheckworkers` and `--proof-checks`, or verify in the bundler (E).
- A consensus-path reason to share the server with block connection: decide separately.
