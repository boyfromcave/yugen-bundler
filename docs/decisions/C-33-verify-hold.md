# C-33: a copy is held while its proof is verified

## Problem

A System B proof is verified by the bundler (`b2verify`) after the miner submits it. With the
verifier's queue and run time (22-32 s measured with four workers), the copy's lease
(`predicted x lease_permille + 2 rtt + handoff`, C-27/C-23) often ran out while the proof sat with
the verifier. The task was reissued, and when the verdict arrived `finish_proof` found another copy
ahead or the pair voided, so the proof was discarded: 35-65 % of finished B proofs in a live run.
Raising the predicted B time to 25 s helped only in part.

## Decision

When `admit_proof` hands a proof to the verifier, the copy's lease is held: its deadline becomes
`max(deadline, now + verify_hold_ms)` (default 900 s, the API's `verify_wait`) and the old deadline
is kept in `Lease::verifying`. While held, the copy is not expired and no speculative duplicate
(D-5) is issued for the task. The verdict ends the hold: valid is accepted, invalid releases the
task at once with the existing penalties (C-29). A proof the full queue hands back gets its old
deadline back (`proof_not_queued`). A verifier that never answers is bounded by the hold itself;
`b2timeout` returns an invalid verdict sooner.

## Options considered

| Option | For | Against |
|---|---|---|
| Hold the copy while verifying (chosen) | Fixes the cause; no wasted proving; one field and one config value | A slow or stuck verifier delays a reissue up to the hold (the queue is bounded, `b2timeout` caps a run) |
| Longer leases for B (raise `predict_b` / `lease_permille`) | No code | Measured: only partial; also slows the reissue of copies whose miner really vanished |
| Accept late verdicts even after a reissue | Keeps the proof | Two copies proved, the reissued one wasted; pairs already voided cannot be restored |
| Verify off the bundler (trust the miner until the block) | No wait | Breaks C-29 (no payout record for an unverified proof) |

## Trade-offs

A miner that submits garbage holds its task for the time the verifier needs to refuse it; the
existing invalid-proof penalties (`missed += 2`) make that costly to repeat, and the oversize check
still refuses at once. The hold applies to the submitting copy only; its pair partner's lease runs
as before.

## What would reverse it

Verification fast enough (well under the lease margin) that a proof never waits long, or a verifier
whose queue is unbounded or unreliable enough that holding copies stalls the tree more than
reissuing would.
