# The bundler contract

Revision 5 (2026-12-08: `submittransfers`, §2.1a). Revision 4 (2026-11-24: optional `public` on a leaf child, §3.2). Revision 3 (spec 0.5.1; revision 3 adds the miner registration fields, notices, leaving and the C-28 rules as built, §3.2, §3.6 to §3.9). The calls between wallets, pools, miners, peers and a bundling node. Types:
`crates/bundler-proto` (the miner task protocol: `crates/yugen-task-proto`, specified in `docs/task-protocol.md`); server: `crates/bundler-rpc`; design: the transfer pipeline (TP-1 to TP-6, 2026-11-23); specification 0.5.1 (tag `spec-0.5.1`, `d25a89c`) §15.1 to §15.4, §13.3.3, §13.3.12, Appendix B.
Revision 2 resolves every item revision 1 marked PENDING 0.5.1 (a payout record on every proof).

Provenance: the call names `getbundletemplate`, `submitbundlework`, `getbundleinputs`, `bninv`,
`getbn`, `bnode`, `notbn` and the service bit `NODE_BUNDLE` are **Published** in spec 0.5.0
Appendix B; `submittransfer`, `gettransferstatus`, the announcement relay and the streaming rules
are **Adapted** from TP-1 to TP-3; every field layout below is **Original (the Ycash developers,
2026)**, first in this repository, commit of this file.

## 1. Transport

### 1.1 Envelope
JSON-RPC over HTTP POST, one request object per call (no JSON-RPC batch arrays: `-32600`; many
transfers in one call is the method `submittransfers`, §2.1a). A request with
`"jsonrpc": "2.0"` gets a JSON-RPC 2.0 reply (`jsonrpc`, `result` or `error`, `id`, HTTP 200). Any
other request gets the node's 1.0 shape (`result`, `error`, `id`), HTTP 500 on error and 404 on an
unknown method, as the node's RPC does, so a client written for the node works unchanged.
Parameters are positional (as listed) or one named object.

### 1.2 Authentication
HTTP basic auth, as the node's RPC (cookie or `rpcuser`/`rpcpassword`). 401 without it.

### 1.3 Size limits (`bundler_proto::limits`)
| Limit | Value | Why |
|---|---|---|
| `PROOF_BYTES_MAX` | 1,835,008 | spec §2 |
| transfer length | 232 to 100,000 bytes | spec §7.1 minimum; maximum is node policy (outputs and inputs of §15.1 records) |
| request body `RPC_BODY_MAX` | 7,605,568 bytes | two proofs at `PROOF_BYTES_MAX` and the longest transfer, hex (x2), plus 64 KiB; a typical transfer (about 1.39 MB, 2.78 MB hex) fits with room |
| long-poll hold `LONGPOLL_MAX_MS` | 60,000 ms | |
| P2P inventory entries | 1,000 a message | |

A body over the limit is refused with HTTP 413 and error `-42` before it is read (declared
`Content-Length`) or as soon as it passes the limit (streamed).

### 1.4 Errors
`-32700` parse, `-32600` invalid request, `-32601` unknown method, `-32602` invalid params, `-32603`
internal, `-40` not bundling, `-41` payout script not a record template, `-42` body too large, `-43` verifier queue full (retry; C-31).
Refusals that are a normal outcome (a bad proof, a late submit) are **results**, not errors.

## 2. Wallet side (TP-2)

### 2.1 `submittransfer {route, ...}`
One call, three routes. Leaf: a transaction with `LEAFFEE`. Deposit: a deposit in the same leaf
envelope whose input scriptSigs sign `dep_sighash` (spec §15.5) instead of the ZIP-243 digest; it is
not valid as a leaf, only a carrier for the record `transfer || vout || vin`. Bundle: the transfer
and its two wallet proofs.

```json
{"jsonrpc":"2.0","id":1,"method":"submittransfer","params":[
  {"route":"bundle","transfer":"<232+ bytes hex>","proof_a":"<hex>","proof_b":"<hex>"}]}
{"jsonrpc":"2.0","id":1,"method":"submittransfer","params":[{"route":"leaf","tx":"<hex>"}]}
{"jsonrpc":"2.0","id":1,"method":"submittransfer","params":[{"route":"deposit","tx":"<hex>"}]}
```
Reply, keyed by `nf_1` (spec §15.9); `route` echoes the route taken (`leaf`, `deposit`, `bundle`):
```json
{"nf1":"21…21","route":"bundle","accepted":true}
{"nf1":"22…22","route":"bundle","accepted":false,"reason":"bad-proof"}
{"nf1":"23…23","route":"deposit","accepted":true}
```
`reason`: `malformed`, `wrong-route`, `fee-too-low`, `anchor-window`, `spent`, `conflict`,
`bad-proof`, `duplicate` (with `accepted: true`, the transfer is already held), `busy`. A length out
of range (§1.3) is error `-32602`.

**Node mode** (`yugen-bundlerd` beside ycashd; decision record yugen-bundler-first, ycash6
`doc/yugen-bundler-first.md`, rules 2 and 3). The sidecar serves routes `leaf` and `deposit`; route
`bundle` is error `-32602` (the sidecar has no wallet-proof verifier of its own). A deposit sent as
`leaf` is `wrong-route`. Before it admits a transfer the sidecar asks its node, which runs its
mempool admission checks (both wallet proofs; for a deposit each input unspent and its scriptSig
against `dep_sighash`, and the balance) without entering the transaction in its mempool:
```json
{"jsonrpc":"1.0","id":"yugen-bundler","method":"yugen_checktransfer","params":[{"tx":"<hex>","route":"leaf"}]}
→ {"result":{"ok":true,"nf1":"<64 hex>"},"error":null}
→ {"result":null,"error":{"code":-26,"message":"bad-proof: bad-yugen-proof-a"}}
```
A refusal's message is exactly `<code>` or `<code>: <detail>`; the code is the text before the
first `": "` (or the whole message), matched exactly, never as a substring. The closed set (shared
with ycash6 and kogany `yugen_checktransfer`), its error number and the `reason` it maps to:

| code | error | meaning | `reason` |
|---|---|---|---|
| `busy` | -25 | another check is running | `busy` |
| `not-active` | -26 | Yugen not active at the next block | `busy` |
| `node-fault` | -26 | the verifier helper or pool state failed (not a verdict) | `busy` |
| `malformed` | -26 | decode, structure, size, reserved flags, any other reason | `malformed` |
| `wrong-route` | -26 | `LEAFFEE`/route mismatch, not a deposit on route deposit | `wrong-route` |
| `fee-too-low` | -26 | fee below the class or admission rule | `fee-too-low` |
| `anchor-window` | -26 | anchor outside the window or expiring soon | `anchor-window` |
| `spent` | -26 | a nullifier spent on chain, or an input missing or spent | `spent` |
| `conflict` | -26 | conflicts with the mempool (nullifier or input) | `conflict` |
| `duplicate` | -27 | the transaction is already in the mempool | `conflict` |
| `bad-proof` | -26 | proof A or B does not verify | `bad-proof` |
| `deposit-unconfirmed` | -26 | a deposit input is not a confirmed coin (mempool-only): temporary, the wallet waits for the confirmation and submits again | `busy` |
| `deposit-coin` | -26 | a deposit input is coinbase or not P2PKH/`TX_PQPKH` | `malformed` |
| `deposit-script` | -26 | a deposit scriptSig fails under §15.5 `dep_sighash` | `malformed` |
| `deposit-balance` | -26 | inputs ≠ deposit + outputs (SPEC-220) | `malformed` |
| `capacity` | -26 | the pool's value cap is reached or its note tree is full: temporary, the wallet waits and submits again (no leaf fallback) | `capacity` |

An unknown code is `malformed`. Error numbers `-25`, `-28` (warming up) and `-10` (downloading
blocks) are `busy` whatever the message. Route deposit refuses an input that exists only in the
node's mempool (`deposit-unconfirmed`): the coin must be unspent in the confirmed UTXO set.
A transport error (node down, timeout) is `busy`, and so is a submission while `--checks` (default
2) node checks are already running: the wallet may try another bundler or fall back (rule 5). A
transfer already held answers `duplicate` without a node check.

### 2.1a `submittransfers [{route, tx}, ...]`
Many `submittransfer` items in one call, on the **credentialed listener only** (`--listen` with
`--auth`). A listener without `--auth` and the open wallet listener (§2.3a) answer `-32601`.
Parameters: the items positionally (`[{…}, {…}]`) or as one array (`[[{…}, {…}]]`); 1 to
`--batch-max` items (default 128), else `-32602`.
```json
{"jsonrpc":"2.0","id":1,"method":"submittransfers","params":[
  {"route":"leaf","tx":"<hex>"},{"route":"deposit","tx":"<hex>"},{"route":"leaf","tx":""}]}
```
The result is an array in item order. Each entry is what `submittransfer` answers for that item
alone (`{nf1, route, accepted, reason}`, the same checks, the same refusal memory and duplicate
answers), or `{"error": {code, message}}` where `submittransfer` would have answered an error
(here: the empty `tx`, `-32602`). One bad item never fails the others.
```json
[{"nf1":"21…21","route":"leaf","accepted":true},
 {"nf1":"22…22","route":"deposit","accepted":false,"reason":"bad-proof"},
 {"error":{"code":-32602,"message":"empty tx"}}]
```
Node checks (`yugen_checktransfer`) run `--batch-checks` at once (default 4; keep it below the
node's `-rpcthreads` minus 3), shared by every batch in flight and separate from the `--checks`
slots of `submittransfer`: a batch never takes the open wallet route's slots. A batch item waits
for a slot, but its wait and node check together end at `--batch-check-timeout-s` (default 60):
past it the item answers `busy`. Items with the same `nf1` in one call get one node check; later
ones answer `accepted`, `duplicate` (or the first one's refusal). An item whose check fails
internally answers `{"error": …}`; the others complete. At most `--batch-inflight` calls (default
4) are in progress at once; one more is answered HTTP 503 `busy`. Items are admitted as their
checks finish; only the replies are ordered. With `--admit-first`
the items' checks are the node's cheap ones (`yugen_checktransfer {"checks": "cheap"}`) and the
proofs follow in the background (`--proof-checks` at once, `{"checks": "proofs"}`): see §2.2 and
`docs/admit-first.md`. A credential whose submissions fail the proofs `--bad-proof-probation` times
(default 4) within `--bad-proof-window-s` (600) gets the full synchronous check again; at
`--bad-proof-ban` (16) it is answered `busy`.

Body cap: `--batch-body-max`, default 33,554,432 bytes (32 MiB, about eleven 1.41 MB leaves in
hex). A call holds its body, the parsed JSON and the decoded bytes at once, so the cap bounds one
call near 100 MB. Every other method keeps `RPC_BODY_MAX` (§1.3), refused with 413 once its method is
known; a declared `Content-Length` over the batch cap is refused before the body is read. Clients
split larger batches by bytes and send the calls together: `yugen-submit-batch` (crate
`bundler-rpc`) takes a directory of `{route, tx}` JSON files, splits by `--batch` and
`--body-max`, keeps `--parallel` calls in flight (default 4) and prints every item's reply and the
call times. Decision record: `docs/batch-submit.md`.

### 2.2 `gettransferstatus "nf1"`
```json
{"status":"pending"}
{"status":"in-bundle-candidate"}
{"status":"mined","height":3100950,"txid":"…"}
{"status":"dropped","reason":"expired"}      // expired | conflict-mined | evicted | reorg | mode-change | bad-proof
{"status":"unknown"}
```
**Admit first** (`yugen-bundlerd --admit-first`, credentialed listener only; decision record
`docs/admit-first.md`): a transfer accepted on the node's cheap checks and whose wallet proofs are
still being verified answers `{"status":"pending","verifying":true}`. The field is optional (absent
means false), so a wallet that reads only `status` sees `pending` as before. Only once the proofs pass
does the transfer enter the bundler's pool (and any sub-bundle); if they fail it answers
`{"status":"dropped","reason":"bad-proof"}` and its bytes are refused `bad-proof` from then on. The
open wallet listener (§2.3a) never admits first.

**Progress** (optional, diagnostic): a `pending` or `in-bundle-candidate` answer for a transfer the
bundler holds also carries `stage`, and `cut_at_ms` once it is cut:
`{"status":"pending","stage":"cut","cut_at_ms":1765280000000}`. `stage` is `admitted` (held, in no
node of the tree yet), `proving` (in a node of the tree, not under a planned cap), `cut` (under a
cap merge planned for a block deadline or by a cap trigger, or under an idle drain merge) or `delivered` (its root is in the
node's mempool, not mined yet). `cut_at_ms` is when the tree's topmost cap was planned (a tree reused by a later plan keeps
its first time), in the bundler's Unix
milliseconds. `status` is unchanged by them and remains the answer to act on; a wallet that reads
only `status` sees what it saw before. Neither field appears on `mined`, `dropped` or `unknown`, nor
while admit first is still verifying the transfer.

### 2.3 What it replaces
`sendrawtransaction` keeps taking leaf transactions (the wallet's fallback, decision record
yugen-bundler-first rule 5); a bundle-only transfer is not a transaction (spec §7.2, §7.9 rule 1)
and a `dep_sighash`-signed deposit is not a valid one: both go only through `submittransfer`.

### 2.3a The open wallet listener
`yugen-bundlerd --wallet-listen` serves `submittransfer` and `gettransferstatus` only, with no
credential, on its own port (the public proxy maps it to the path `/wallet`). Every other method
is `-32601` there, `submittransfers` included. A request refused by its per-client rate limit or pending-transfer cap is HTTP
429 with error code `-43` (`BUSY`, message `rate-limited` or `too many pending transfers`): the
wallet waits and retries, tries another bundler, or falls back (rule 5). A body over 3.5 MiB is
HTTP 413, `-42`. Decision record: `docs/open-wallet-route.md`.

### 2.4 lightwalletd
`proto/bundler_wallet.proto`: service `BundlerWallet`, `SubmitTransfer` and `GetTransferStatus`,
forwarding to the two RPCs above with bytes in place of hex. gRPC receive limit at least 4 MiB.
lightwalletd never bundles; a non-bundling node forwards on the overlay (§5).

## 3. Miner side (TP-3)

### 3.1 The unit of work
One task is one proof: a System A proof of a node (`a_job`), or one System B 2-to-1 proof
(`b_internal`, `b_top`). A node of 3 or 4 inputs is two `b_internal` tasks and one `b_top`; 1 or 2
inputs is one `b_internal` and one `b_top` (spec 0.5.1 §15.2 slot table). Each proof has its own
record: slot `A`, `I1`, `I2` or `T`. **Pairs (L2):** the `a_job` and `b_top` of a node share one
record list, so both are listed together, once every `b_internal` proof of the node verifies; a
reissue of either voids the other (the partner's submit is then refused `Expired`); a speculative
duplicate of a `b_top` is another (`a_job`, `b_top`) pair.
Source: the prover-market design §0a (2026-11-22).

### 3.2 `getbundletemplate "payout" [kinds] [max_level] [{longpollid, max_tasks, slots, slots_a, slots_b, system_a, system_b}]`
`payout`: the payout script (hex: empty, P2SH, P2PKH or `TX_PQPKH`, spec §15.2); the node writes it
into each task's record. `kinds`: any of `a_job`, `b_internal`, `b_top`. `max_level`: 0 to 5.
`longpollid`: if equal to the current id, the call is held until the ready set changes or 60 s pass
(BIP 22 style). `max_tasks`: tasks to lease in this reply (default 1). `slots`, `slots_a`,
`slots_b` (1 to 255), `system_a`, `system_b`: the miner's registration (§3.6), applied on every
call; an absent field keeps the registered value. A miner registers by its first call and is known
by its payout script.

```json
{"jsonrpc":"2.0","id":2,"method":"getbundletemplate","params":[
  "76a914…88ac", ["b_internal","b_top"], 5, {"longpollid":"lp-41","max_tasks":1}]}
```
Reply:
```json
{"longpollid":"lp-42","ready":17,"tasks":[{
  "task_id":"t-7", "node":"<D, 32 bytes>", "kind":"b_internal", "level":1, "class":2,
  "critical":false,
  "statement":{"digest":"…","cells":{"depth":1,"auth_mode":0,"count":4,"content":"…","attr":"…","proofs":17},
               "children":[{"digest":"…","cells":{…}},{"digest":"…","cells":{…}}], "half":0},
  "inputs":[{"name":"child0.b","url":"https://pool.example/inputs/t-7/child0.b","sha256":"…","bytes":770000}],
  "lease":{"deadline_ms":1795000009000,"lease_ms":9000},
  "payout":{"script":"76a914…88ac","slot":"i1","rec":"…","est_pay":1234},
  "work":41}]}
```
- **No chain tip.** A task carries no tip, and a new block cancels nothing by itself. A task ends
  only when its node is dead (TP-4) or its anchors leave the window; a submit then gets `Dead`.
- `children`: `{"lpi", "public"}` per leaf for a sub-bundle (`public`, revision 4, optional: the
  leaf's 345-byte public input `leaf_pi_bytes` as hex, which the miner checks as
  `H_leaf-pi(public) == lpi`; the bundler sends it for every leaf whose body it holds), `{"digest","cells"}` per child for a merge. The
  miner recomputes `rec`, the cells and `digest` before proving.
- `half` (`b_internal` only): 0 joins inputs 1 and 2, 1 joins 3 and 4.
- `statement.digest`: for `a_job` and `b_top`, the node digest `D` of the pair's record list; for
  `b_internal`, System B's Internal statement `E = H_int(OVER_LEAVES || LE16(n) || lpi_1 || lpi_2 ||
  c)` or `H_int(OVER_CELLS || LE16(k) || cells_1 || cells_2 || c)`, `c` this proof's cell (decision
  C-19; B-private). A `b_internal` task's `cells.attr` is zero: the list is not known yet. `node`
  equals `statement.digest`.
- `payout` is this proof's record: `script`; `slot` (`a`, `i1`, `i2`, `t`); `rec` its cell,
  `H_host-rec(Hvar_host-script(script) || LE16(0))` or zero; for `a_job` and `b_top`, `records`
  (the four cells `c_A, c_I1, c_I2, c_T`, whose `H_node-recs` is `cells.attr`) and `partner` (the
  other task of the pair); `est_pay`, the slot's pay by §13.3.3 if the node were mined as built.
  The `share` field of revision 1 is gone (spec 0.5.1).
- `work`: `w_q`, the slot's weight (§13.3.1: `WORK_A[k-1]`, `WORK_BI_*`, `WORK_BT_*`).
- `critical`: on the longest chain to a pending cap (TP-3 scheduling, §0b placement).
- `lease.deadline_ms`: Unix ms; after it the node may reassign (D-4).
- Input blobs are fetched over HTTPS and checked against `sha256` before use.
- `auth_mode`: the node's mode (§15.8), equal to `statement.cells.auth_mode`; the node's verifier
  checks the proof under it (`ProofVerifier::verify_task_in`).
- `inputs` by kind, each existing when the task is announced: `a_job`, the children's System A
  outputs (`leaf<i>.a`, a wallet proof; `child<i>.a`, a proven child's A proof), never an Internal
  proof, so an early A (C-22) names only inputs that exist; `b_internal`, its half's System B
  outputs (`leaf<i>.b`, `child<i>.b`); `b_top`, the verified Internal proofs (`internal<h>.b`), so a
  Top is issued only after they verify.
- `b_internal`: `payout.records` is absent (its statement does not open `attr`); `payout.known`
  carries the four cells as known at issue (its own cell always) and `payout.pending` the slots
  still zero there; a `records` notice (§3.8) carries all four when the pair is designated.

### 3.3 `submitbundlework {task_id, proof | proof_url+proof_sha256, latency}`
**One proof a call** (the low-memory decision O-6). The pool's relay fills
`latency` from its own measurement (prover-market §0b); the miner never does.
```json
{"jsonrpc":"2.0","id":3,"method":"submitbundlework","params":[{
  "task_id":"t-7","proof":"<hex, ≤ PROOF_BYTES_MAX bytes>",
  "latency":{"relay_id":"r1","miner_id":"m1","rtt_ms":35,"transfer_ms":210,"turnaround_ms":2950}}]}
```
or `"proof_url":"https://…","proof_sha256":"…"` in place of `proof`. Two or more positional
arguments are refused (`-32602`, "one proof per call").

Reply:
```json
{"task_id":"t-7","verdict":"accepted","unlocked":["t-9"]}
{"task_id":"t-7","verdict":"refused","reason":"Late","unlocked":[]}
```
| Reason | Meaning |
|---|---|
| `Invalid` | the proof does not verify, is oversize, or its SHA-256 differs (D-6) |
| `Unknown` | no such task at this node |
| `Late` | the lease ran out and the task is leased to another miner |
| `Dead` | the node it proves toward is dead (TP-4) |
| `Duplicate` | a proof for this task was already accepted (D-5 speculative duplicate, or a resend) |
| `Expired` | the task was withdrawn while its node lives (superseded, cancelled) |

`unlocked`: tasks made ready by this proof.

### 3.4 `getbundleinputs "task_id"`
The blobs a task's `inputs` name, inline (for a solo miner without the HTTPS side channel, and for
a pool's relay serving them):
```json
{"task_id":"t-7","inputs":[{"name":"child0.b","sha256":"…","data":"<hex>"}]}
```

### 3.5 Notification topic `bundlejobs`
Raised (ZMQ, as `hashblock`) when ready tasks appear:
`{"seq":12,"longpollid":"lp-42","ready":17,"critical":3}`.

### 3.6 Miner registration (`MinerInfo`, decision C-25)
| Field | Meaning | Default |
|---|---|---|
| `id`, `payout` | the miner and its payout script (§3.2 forms) | required |
| `system_a`, `system_b` | which proof systems it proves | both true for a pull miner |
| `slots` | tasks in flight at once | `u8::MAX` (255, no limit) for a pull miner registered by `getbundletemplate` |
| `slots_a` | of those, at most this many System A tasks | `u8::MAX` = no limit beyond `slots` |
| `slots_b` | at most this many System B tasks (a held Top, C-22, counts as B) | `u8::MAX` = no limit beyond `slots` |
| `relay`, `rtt_ms` | the miner's relay and its measured round trip (§0b) | 0, 0 for a pull miner |
| `push` | push placement (D-2); a pull-only miner is served by `pull` alone | false for a pull miner |

A card that proves two A jobs at once but one B node proof registers `slots` 2, `slots_a` 2,
`slots_b` 1. On the wire these are `getbundletemplate` options (§3.2); a miner that sends none is
registered with every limit at 255.

**Joining and leaving (autoscaling).** A miner joins with its first `getbundletemplate` and may
change its registration on any later call. It leaves with `leavebundlework "payout"` (reply `true`
if it was registered): every lease it holds is released at once, the tasks go to other miners, and
its later proofs are refused. A miner that stops answering loses every lease it holds at once when
it has not been heard from for `miner_silence_ms` (60 s; prover liveness, docs/task-protocol.md
§3.7): each is an `expired` notice, the task goes out again, and the release does not grow the next
lease. A lease that runs out on its own clock first (C-27 sizes it) is an `expired` notice too and
does grow the next one (C-23). A push miner not seen for `miner_gone_ms` (30 s) is offered no new
task. No other step
waits for a miner, so a bundle completes as long as some miner proves (simulated: `bundler-sim` test
`miners_join_and_leave_mid_bundle_and_the_bundle_completes`).

### 3.7 Announcements (decision C-28)
An announcement is a lease to one named miner, issued as soon as the node's inputs exist. It
carries the node id, `kind`, `auth_mode`, the ordered `inputs` (`name`, `url`, `sha256`, `bytes`)
and the four record cells `c_A, c_I1, c_I2, c_T`. The cells are fixed for the lease's life; a
change is a withdrawal and a new announcement. Withdrawal and expiry are by notice. A miner holds
at most 2 prepared jobs. The §3.2 task reply is today's form of it.

As built (decision C-30, commit `d23c1d8`; was "gaps against the code and C-22"):
1. **Withdrawal and expiry notices.** Every `CancelTask` (a void, a reissue, a cancelled node) is a
   `withdrawn` notice to the named miner, and every lease that runs out an `expired` notice
   (§3.8). Test: `bundler-core/tests/autoscale.rs`
   `every_withdrawal_and_every_lease_expiry_reaches_the_named_miner`,
   `notices_are_served_per_miner_over_the_api`.
2. **Cells of a `b_internal`.** Announced with what is known (`payout.known`, `payout.pending`,
   §3.2); when the pair is designated, a `records` notice with `c_A, c_I1, c_I2, c_T` goes to every
   live Internal copy of the node and to the prover of a verified one. The Internal statement binds
   only its own cell (C-19), so the miner may start it before the notice; the A and the Top are
   only ever announced with all four cells. Test:
   `internal_holders_get_the_four_cells_when_the_pair_is_designated`.
3. **Early A inputs (C-22).** An `a_job` names only the children's System A outputs (§3.2), which
   exist when the node's Internals are issued. Test:
   `no_a_announcement_names_an_input_that_does_not_exist` (sub-bundles and merges, early pairs).
4. **At most 2 prepared jobs.** `Config::prepared_max` (2): a copy leased beyond the miner's free
   slots is prepared; `getbundletemplate` (`Bundler::pull_ahead`) announces at most 2 ahead, each
   prepared lease extended by one predicted task time a place in line; push placement never
   exceeds 2 (the C-18 one-prover fallback checks it). Test: `a_third_prepared_job_waits`.
5. **Speculative copies (D-5)** are second leases to another miner: consistent, no task.

### 3.8 `getbundlenotices "payout" [after]`
The notices for the miner known by `payout` with `seq > after` (default 0), oldest first; the last
4,096 are kept a miner (an older one is still learnt at submit, from `Expired`). Also raised on the
ZMQ topic `bundlecancel`.
```json
{"notices":[
  {"seq":4,"task_id":"7.9","notice":"records","records":["…c_A","…c_I1","…c_I2","…c_T"]},
  {"seq":5,"task_id":"7.9","notice":"expired"},
  {"seq":6,"task_id":"8.9","notice":"withdrawn"}]}
```
`withdrawn`: stop, a proof is refused `Expired`. `expired`: the lease ran out and the task may go
to another miner; a proof that verifies first still counts (D-4). `records`: §3.7 item 2.

### 3.9 `leavebundlework "payout"`
Deregisters the miner (§3.6, joining and leaving). Reply `true` or `false` (not registered).

## 4. Template side (TP-5, TP-6)
`getblocktemplate` (and `getcoinbasetemplatefor`) gain a `bundle` field: the current candidate
root, or `null`. The server exposes the same object alone as `getbundlecandidate` (for pools that
build their own block, and tests).
```json
"bundle":{"root":"…","txid":"…","tx":"<bundle tx hex>","proof_a":"<hex>","proof_b":"<hex>",
  "transfers":1024,"fees":51200000,
  "record_run":[{"script":"76a914…88ac","value":81234}],
  "w5":{"bundle_weight":1588911,"run_bytes":12345,"limit":2444000}}
```
- `record_run`: the last coinbase outputs (§13.3.3, §13.3.12): one output a distinct paid script,
  `P_s` summed over every record of every node, in first-paid order (nodes in preorder, slots `A`,
  `I1`, `I2`, `T`); at most `RECORD_RUN_MAX` (5,460) outputs (CB-0); the node never offers a
  candidate whose run is longer.
- `w5`: `bundle_weight + run_bytes ≤ limit` (`W − LEAF_RESERVE`, spec §16.2; W5's coinbase term
  counts the run's outputs only).
- `getbundlecandidates [max]` (C-32): up to `max` (default 16, at most 256) disjoint proven roots
  for one block, the current candidate first, then by fees (ruling 4: several
  bundles a block). A sidecar bundler hands each to its node with `submitbundle` (the node's B-RPC-1).
- A better root raises the template long-poll; the pool sends a new Equihash job with
  `clean_jobs` false (TP-5 rule 1). The node relays the root as a mempool bundle at most once a
  block interval or on `CAP_GAIN` (TP-6).

### 4.1 System B proof bytes (C-31)
A System B task proof (`submitbundlework`) and a root's `proof_b` carry the proof's public words
: `LE32(n) || n bytes of public words || proof bytes` (the node's form, ycash6 `3c5c5736c`) (`n` a
multiple of 8, at least 32; words 0..4 are the node digest for a top proof). A bundler that verifies
System B out of process answers a full verifier queue with error `-43` (busy, nothing changed).

## 5. P2P (TP-1; spec Appendix B phase 2)
Payloads use CompactSize (shortest form only), little-endian integers and raw 32-byte hashes.

| Message | Peers | Payload |
|---|---|---|
| `ptxinv` | every peer | count, then per item `nf1(32) ‖ var(transfer) ‖ proof_hash_a(32) ‖ proof_hash_b(32)` |
| `getptx` | every peer | count, `nf1(32)` each |
| `ptx` | `NODE_BUNDLE` | `nf1(32) ‖ var(transfer) ‖ var(proof_a) ‖ var(proof_b)` |
| `notptx` | every peer | count, `nf1(32)` each |
| `bninv` | `NODE_BUNDLE` | count, then `digest(32) ‖ auth_mode(1) ‖ depth(1) ‖ LE16(transfers)` |
| `getbn` | `NODE_BUNDLE` | count, `digest(32)` each |
| `bnode` | `NODE_BUNDLE` | `var(encoding) ‖ var(proof_a) ‖ var(proof_b)` |
| `notbn` | `NODE_BUNDLE` | count, `digest(32)` each |

- The announcement is the light part (232-byte transfer and the two proof hashes,
  `Hvar_proof(0x01‖proof_A)`, `Hvar_proof(0x02‖proof_B)`, spec §15.1); proofs are fetched with
  `getptx` only by bundling nodes. A plain node forwards `ptx` to two or more `NODE_BUNDLE` peers
  without storing the proofs.
- Decoders refuse: a non-canonical CompactSize, more than 1,000 entries, a transfer under 232 or
  over 100,000 bytes, a proof over `PROOF_BYTES_MAX`, a node encoding over 388 bytes, trailing
  bytes.
- `bnode.encoding` (`bundler_proto::bnode`): `LE16(P) || P × (script_len || script) || kind(1) ||
  count(1) || records || refs`: the node's own payee table (at most 4 entries, no empty or
  duplicate script, first-use order, every entry used), 3 or 4 records of `LE16(i)` by the input
  count, then `count` references of 32 bytes (child digests for a merge, `nf_1` for a sub-bundle). At
  most 284 bytes; anything else is refused `Invalid`. The receiver recomputes cells and digest from
  scripts (§15.2: indices are not statement inputs).
- Receiver checks and anti-DoS are Appendix B's (cheapest first, token buckets, misbehaviour on a bad
  proof).

## 6. The `BundlerApi` trait
`bundler_proto::BundlerApi`: `submit_transfer`, `transfer_status`, `bundle_template`,
`longpoll_id`, `wait_tasks` (blocks; the server calls it on the request's own thread),
`submit_work`, `bundle_inputs`, `candidate_bundle`, `notices`, `leave` (the last two default to
"not served", so the mock and older servers answer `-32601`). `bundler-core` implements it;
`bundler_rpc::mock::MockApi` is the test double.

## 7. Open items
1. Resolved in revision 2: per-proof records (`payout`), `record_run` under 0.5.1 with CB-0,
   `bnode.encoding`'s records.
2. Resolved (2026-11-24): `b_internal` statement digest equals System B's `E`
   (`yugen-proof-b2` `verifier-lib` `bvirt::native`, test `internal_statement.rs`) and is compared
   by `b2verify` like a top's digest.
3. Proof hash input of `ptxinv` for leaf transfers (here: bundle route only; a leaf travels as a
   transaction).
4. HTTPS side channel paths (`inputs[].url`) are the pool's; the node writes its own base URL.
5. Resolved (C-30, `d23c1d8`): `slots`, `slots_a`, `slots_b`, `system_a`, `system_b` and
   `auth_mode` on the wire (§3.2, §3.6); the C-28 gaps (§3.7); notices and leaving (§3.8, §3.9).
6. Open: whether a `b_internal` miner must wait for the `records`
   notice before proving (§3.7 item 2; C-30 option table).
7. A burst above one root's capacity is several roots: under spec 0.5.2's W5 a root holds at
   most 3,619 transfers (40 payees) and a full-arity merge stops at 1,024 (`bundler-sim` checks the W5 bound on every root).
