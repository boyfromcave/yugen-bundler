# Decision record: batch submission (`submittransfers`, 2026-12-08)

## Problem

A fast-testnet test sent 109 pre-built deposits one at a time through the open `/wallet` route:
680 s. The open route lets one client hold one submission in flight, and every submission waits
for the node's `yugen_checktransfer` (about 6 s) on one of `--checks` (2) slots. The case to test
is 100 transfers arriving at once and the bundler handling them; a harness must deliver that.

## Decision

A method `submittransfers [{route, tx}, ...]` on the **credentialed** listener only (contract
§2.1a). Each item gets the checks and the reply of `submittransfer`, in order. Node checks run on a
pool of their own, `--batch-checks` (default 4) at once across all batches, never the `--checks`
slots; a batch item waits for a slot rather than answering `busy` at once, but its wait and node
check together end at `--batch-check-timeout-s` (default 60 s, as the open route's
`--wallet-check-timeout-s`), after which it answers `busy`. Items with the same `nf1` in one call
get one node check: later ones answer as `submittransfer` does for a held transfer (`accepted`,
`duplicate`), or the first one's refusal. A panicking item answers an error and the rest of the
batch completes. At most `--batch-inflight` calls (default 4) run at once; one more is answered
HTTP 503 `busy`. Calls hold at most `--batch-max` items (128) and `--batch-body-max` bytes
(32 MiB); the client `yugen-submit-batch` splits by both and keeps several calls in flight.

## Options considered

| Option | For | Against |
|---|---|---|
| 1. Raise the open route's limits (`--checks`, per-client in-flight, rate, pending) | No new code | Every limit there is a DoS guard (docs/open-wallet-route.md); raising them for a test raises them for everyone, and node-check slots shared with anonymous clients are what an attacker spends |
| 2. A test-only unthrottled listener | Simple | A second unguarded surface that can leak into a deployment; tests something other than the code that runs |
| 3. A batch method on the credentialed listener (chosen) | Behind `--auth`, which already guards the prover and admin calls; its own check pool, so the open route's guards and slots are untouched; the same per-item code path as `submittransfer`; useful beyond tests (an exchange or faucet holding a credential) | New method and flags; a credential holder can keep the node busy with `--batch-checks` checks |

## Body cap

N × 3.5 MiB (one open-route body a transfer) at N = 128 would be 448 MiB a call. The cap is 32 MiB:
about eleven leaves of 1.41 MB (2.82 MB of hex). Body, parsed JSON and decoded bytes are live at
once (about 3×), so one call stays near 100 MB. The client splits by bytes; four calls in flight
deliver about 44 leaves at once, and the pool (4 checks) sets the pace, not the transport. A call
holds about four times its body while it runs, so `--batch-inflight` (4) bounds batch memory near
4 × 128 MiB. On the
credentialed listener a body over `RPC_BODY_MAX` is read up to the batch cap and then refused (413)
unless the method is `submittransfers`; the listener is behind `--auth`, which is checked first.

## Trade-offs

- A credential holder can occupy `--batch-checks` node checks at once; the node's own RPC work
  queue is the next bound. `--batch-checks` must stay below the node's `-rpcthreads` minus 3
  (the sidecar's polls, the open route's `--checks` and operator calls need the rest): the
  deployments run `-rpcthreads 8`, hence the default 4. Raise `-rpcthreads` before raising it.
- Items are admitted in the order their checks finish, not item order; only replies are ordered.
  Bundling order follows the core's fee and arrival rules, so this does not change selection.
- A batch item's slot wait and node check end at `--batch-check-timeout-s` (60 s), so a stuck
  node frees the pool; an item past it answers `busy` and can be sent again.

## With admit-first

Under admit-first (a transfer admitted on its structural checks and verified afterwards), the
batch pool becomes the background verify pool: each item is replied to at admission, and the
`--batch-checks` slots, the item deadline and the panic and duplicate handling apply to the
background node checks instead of the reply path. A transfer whose background check fails is
withdrawn as a refused one is today. `--batch-checks` keeps the same `-rpcthreads` bound, and
`--batch-inflight` still bounds the memory of calls being read and parsed.

## Measured (local, fake node)

`crates/bundler-node/tests/batch_submit.rs` `hundred_at_once_throughput`, `YB_CHECK_MS=600`:
100 transfers in 7.9 s with `--batch-checks` 8 (one at a time: 60 s). At the testnet's 6 s check,
the same ratio gives about 79 s for 100 transfers against 680 s for 109 observed.

## What would reverse it

- The node check gets cheap enough that the open route's 2 slots keep up: the method stays, the
  test harness can return to the open route.
- Credential holders abusing the pool: lower `--batch-checks`, or charge batch checks to the same
  slots as the open route (one shared pool, weighted).
- Wallets reaching bundlers only through lightwalletd (contract §2.4): lightwalletd would batch on
  the credentialed listener with this method.
