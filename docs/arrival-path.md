# The arrival path: blob store, intake and planner, binary and reserved uploads

Status: stage 1, built behind settings that are off by default. A deploy with unchanged settings
behaves exactly as before. Design and rationale: the lead architect's decision record
"Transfer arrival path at 20 per second and beyond" (2026-12-08, approved for stage 1 on
2026-12-09).

## 1. Why

A Yugen transfer is about 1.42 MB, and 99.86 % of it is its two wallet proofs (System A about
650 KB, System B about 760 KB). The rest, about 1.9 KB, is the record that every later stage needs:
nullifiers, fee, anchor, commitments and the note package. Only two readers ever look at the
proofs: the intake check (the node's `yugen_checktransfer`) and the level-0 provers. The target is
1,500 transfers per 75 s block, 20 a second, with headroom.

Stage 1 makes the proofs travel and rest once, as raw bytes, and lets every other stage work from
the small record.

## 2. The blob store (`bundler-core/src/blob.rs`)

Proof bytes are held under the SHA-256 of their content, behind the trait `BlobStore`
(`put`, `get`, `contains`, `remove`, `list`, `usage`). Every implementation keeps four rules:

1. `put` is idempotent and atomic: a reader never sees part of a blob; a crash leaves the whole
   blob or nothing.
2. `get` returns bytes whose SHA-256 is the key, or nothing; never other bytes.
3. The store is bounded: a `put` past its capacity fails (`Full`) and stores nothing.
4. Removing an absent key is not an error.

The default, `DiskBlobStore`, keeps one file per blob, `<dir>/<first two hex digits>/<64 hex>`. A
write goes to a temporary file in the same directory, is synced, renamed into place, and the
directory is synced. Opening a directory removes temporary files a crash left and adopts the blobs
it finds. A read hashes the file; a file that does not match its key is removed and reported
(`Corrupt`), never served. `MemBlobStore` is the in-memory store for tests and the simulation.

Eviction is by reference, not by age alone: `blob::sweep` removes every blob that no held transfer
(and no entry of the reorg proof cache) points to, once it is older than a grace period that covers
a blob written by an intake and not yet handed to the planner. A transfer that is mined (and leaves
the reorg cache), expires, is replaced or is refused stops pointing at its blobs, so the next sweep
removes them. A crash between writing a blob and handing its record on leaves an orphan that the
same sweep removes.

Another implementation (a network store shared by several intakes) only has to keep the four rules;
nothing in the bundler names one.

## 3. Intake, event log and planner (`bundler-core/src/intake.rs`, `log.rs`, `api.rs`)

Switched on by `--blob-dir <dir>` (off by default: without it every transfer is admitted into the
core with its proofs in memory, as before).

### 3.1 The path of one transfer

1. **Intake.** The node checks the transfer as today (`yugen_checktransfer`). On a pass, the intake
   checks the planner's lag (§3.5), writes the two wallet proofs to the blob store (one blob each,
   keyed by SHA-256), computes their statement digests (`proof_hash`), drops the proof bytes and
   appends a `TransferAdmitted` event: the record (transfer encoding of §7.1, the output vector, a
   deposit's inputs), the two digests, the two blob keys and lengths, and the source. About 2 KB.
2. **Planner.** The core consumes the log from its committed offset (`CoreApi::plan_records`),
   admits each record with every check of `submittransfer` except the two proofs (the intake checked
   them: `Mempool::submit_record`), commits the offset and answers the submitter by the event's
   sequence number. The entry holds `HeldProofs::Stored` (keys and lengths), never bytes.
3. **Leasing.** `getbundletemplate` names a level-0 task's wallet-proof inputs by the blob key
   (which is the input's `sha256`) and length; the lease path reads no blob.
4. **Prover download.** `getbundleinputs` (and the HTTPS input channel behind it) reads each stored
   proof from the store off the core's lock, checked against its key.
5. **Eviction.** `CoreApi::sweep_blobs` (from `tick` and after each planner step, at most every
   10 s) removes every blob no held entry or reorg-cache entry points to, past a 120 s grace.

In one process the submitter runs the planner step itself right after its append, so the answer a
wallet gets is the core's own (accepted, duplicate, conflict, ...), exactly as today. If the
planner cannot answer (the log cannot be read), the wallet is told `busy`; the record is admitted
when it can be, and a resubmission is then `duplicate`. The core does not check the proofs of a
record again: the intake is used only after the node's check (the node-fed bundler).

A record the planner refuses leaves its blobs to the next sweep (blobs are keyed by content, so the
same bytes may belong to a later record); events the planner cannot decode (a later version) are skipped and logged.

### 3.2 Events (version 1)

Every event is immutable and starts with a version byte (`EVENT_VERSION` = 1) and a kind byte;
a reader refuses a version or kind it does not know. Proof bytes never appear; only keys.

| Kind | Event | Fields | Written in stage 1 |
|---|---|---|---|
| 1 | `TransferAdmitted` | record, proof digests, blob keys and lengths, `b_unchecked`, source | yes, by the intake |
| 2 | `BVerdict` | `nf1`, System B proof digest, pass | yes, by the System B checker (§4) |
| 3 | `TransferDropped` | `nf1`, reason | defined |
| 4 | `JobLeased` | task, miner, deadline | defined |
| 5 | `ProofReceived` | task, miner, SHA-256 | defined |
| 6 | `ProofVerdict` | task, miner, ok | defined |
| 7 | `CapPlanned` | node | defined |
| 8 | `BundleDelivered` | root | defined |
| 9 | `BundleAnswered` | root, accepted | defined |
| 10 | `BlockConnected` | height, hash | defined |
| 11 | `BlockDisconnected` | height | defined |

### 3.3 The log and its consumers

`EventLog` has four operations: ordered `append` (returns the sequence number), `read` from an
offset, `commit` of a consumer's next offset, and `retain_from` (retention). The default `DiskLog`
is an append-only file inside the bundler's directory: frames of `seq | len | 4 bytes of SHA-256 |
payload`, synced before `append` returns; on open a torn or damaged last frame is cut off (it was
never acknowledged); offsets are rewritten through a temporary file and a rename. No external
service; an adapter to an external broker implements the same four operations.

Delivery is at least once, so each consumer is idempotent:

- planner, `TransferAdmitted`: keyed by `nf_1`; the same record again is `AlreadyHeld`.
- planner, `BVerdict`: keyed by `nf_1` and the System B proof digest; a verdict on a transfer no
  longer pending, or on other bytes under the same `nf_1` (a fee replacement), changes nothing.
- (specified) proof verdicts by task id and miner, deliveries and answers by root, blocks by
  height and hash.

One planner step runs at a time (read, apply, commit under one lock).

### 3.4 Specified, not built in stage 1

- **Replay recovery.** The planner still holds its state in memory as before; on restart it does
  not yet rebuild from the log. Next task: write the remaining event kinds from the core, checkpoint
  at a mined block, replay from the checkpoint into a fresh core, and test kill-and-replay in the
  simulation by comparing states (no admitted transfer lost, no root delivered twice).
- **Retention** is interim: with no replay yet, the planner cuts the log to its committed offset
  every 4,096 events. With replay it moves to the checkpoint, after which a mined or expired
  transfer's events may go.
- **Restart today.** Records appended and not yet taken by the planner survive a restart and are
  admitted after it, except those whose System B check was still running (deferred System B): that
  check died with the process, so they are not admitted and their blobs are swept; the wallet
  resubmits. Transfers the planner already held are lost from memory on a restart, as before.
- **Separate intake processes.** What must still change: the answer to the wallet becomes
  "accepted, pending" (the planner's refusal is then read with `gettransferstatus`); the blob store
  and the log must be shared (a network store and a log adapter); the refused-bytes cache, the
  admit-first and deferred-System-B penalty counters and the per-client limits must be shared or
  partitioned by client; the input channel must serve blobs from the shared store; and the node
  check must be reachable from every intake (the node's `txfile` form needs a directory shared
  with the node).
- **Leases** stay a planner-owned work queue (deadlines, cancellation, reassignment), never log
  partitions.

### 3.5 Backpressure

The planner's lag is `head - committed("planner")`. An intake refuses a new transfer as `busy`
when the lag is at `--intake-max-lag` (4096) or the blob store is full (`--blob-max-bytes`,
8 GiB), before it stores anything. An event once appended is durable, so a transfer that was
accepted is never dropped by the hand-off while the process lives (restart: §3.4). The daemon's `arrival:` line reports `planner_lag`,
`b_pending`, `busy`, the time from append to planner (average and maximum) and the store's use.

## 4. Deferred System B (`--defer-b`)

Measured on real transfers, one core: System A about 22-35 ms, System B about 0.66-0.8 s. With
`--defer-b`, a transfer reaches the planner after the node's cheap checks and System A
(`yugen_checktransfer` `"checks": "proof-a"`), and System B (`"proof-b"`) runs on `--b-checks`
background threads. The node's answer lists the proofs it verified in `"systems"`; a pass counts
only for the systems listed, and a transfer is fully checked only with passes covering "a" and "b"
for the same bytes. A node that refuses the new values, or answers anything but `["a"]`, gets the
full check (`"proofs"` / `"all"`), as before. Off by default.

**Combining the two passes.** A transfer is fully checked only with an "a" pass and a "b" pass
that the node bound (fields `txid`, `proof_sha256` `{a, b}`, `anchor_height`, `reg_root`,
`tip_height`, `tip_hash`) and that agree on `txid`, `anchor_height`, `reg_root`, `tip_height` and
`tip_hash`, each naming in `proof_sha256` the SHA-256 of the proof bytes the bundler holds in its
blob store and will relay. One is never inferred from the other. A "proof-a" pass without the
fields, or naming other bytes, gets the full check before admission. A "proof-b" pass at another
tip re-runs "proof-a" at that tip; anything else that does not bind (a reorg at the same height,
other bytes under the same txid, missing fields) falls back to one combined "proofs" check, which
must name both held digests when it carries the fields. No combinable pass before the deadline:
evicted as a timeout. Tests: `bundler-node/tests/deferred_b.rs` (different tips, same height after
a reorg, other proof bytes under one txid, a node without the fields).

**Exact bytes.** The node checks the raw transaction (structural rules included, such as a
transparent output without a value balance, which the proofs do not cover: flipping an empty
`vout` byte leaves the transfer hash and both proofs valid). The record the intake logs (transfer,
`vout`, inputs) is parsed from exactly those bytes, and the proofs are stored under the SHA-256 of
their own bytes, so what is planned and bundled is what the node checked.

**Invariant.** No bundle is offered for delivery (`candidate`, `candidates`, `relay_decision`)
while any transfer in it lacks a passing System B verdict (`Bundler::b_pending`). Tested in
`bundler-core/tests/deferred_b.rs`. The transfer is planned and proved meanwhile: its level-0
jobs start beside the check.

**Verdicts** reach the planner as `BVerdict` events (or directly without an intake):
- pass: nothing changes; the transfer may be delivered.
- another refusal during the check (anchor out of the window, a nullifier spent meanwhile):
  evicted as below, without a strike and without refusing the bytes for good.
- fail (a `bad-proof` refusal): the transfer is
  evicted (`DropReason::BadProof`), every node holding it and every node above dies, their jobs are
  cancelled, the other transfers are planned again; the transaction's bytes are refused for good
  (the refused-bytes cache); the sender gets a bad-proof strike.
- no verdict within `--b-timeout-s`: never a pass, so the transfer is evicted the same way, but it
  is not a verdict on the proof: the bytes are not refused for good and the sender is not charged,
  so a slow or unreachable node never puts honest senders on probation. (Decision taken against
  the first brief, which charged timeouts too; both reviews flagged the outage case.)
- verdicts name the System B proof's digest, so a fee replacement under the same `nf_1` is never
  evicted by its predecessor's verdict; a replaced or dropped transfer leaves the pending set.

**What a prover does with a bad System B leaf.** A System A job is handed only `leaf{i}.a` and
is unaffected. A level-0 System B internal job verifies the leaf proofs in-circuit; with a bad one
its witness generation fails (`Unsatisfied`), so it cannot submit a proof. The task protocol has no
"bad input" message, so today the lease would expire and the prover be charged a missed lease.
With `--defer-b` the verdict (about 0.8 s) normally arrives long before a level-0 lease ends; the
eviction then cancels the task and the prover is not charged. If the verdict were later than the
lease, the prover would be charged: keep `--b-timeout-s` below the level-0 System B lease
(`--predict-b-internal-ms` sizes it). A "bad input" report from provers is an open protocol item.

**What a sender of bad System B proofs can cost.** Per upload: one System A check, one background
System B check, and the jobs started on its group before the verdict (at most the level-0 jobs of
one sub-bundle, which are cancelled at the verdict). Contained by: the bytes refused for good; the
strikes (probation after 4 within 10 minutes, so that client's next uploads get the full check
before admission; ban after 16, then `busy`; the credential-wide ban at 64); `--b-pending-max`
(1024) transfers awaiting a verdict at once, beyond which uploads are checked in full first; and
the listener's per-client rate, in-flight and pending limits, unchanged.

## 5. Wallet route: binary upload (`--wallet-binary`)

Beside JSON-RPC `submittransfer`, which keeps working unchanged, the wallet listener serves (when
switched on) a route that carries the transaction as raw bytes: no hex, no JSON around it. A
1.41 MB transfer is 1.41 MB on the wire instead of 2.83 MB.

Request:

```
POST /v1/transfer/leaf        (or /v1/transfer/deposit)
Content-Type: application/octet-stream
Content-Length: <n>                       required; 1 <= n <= 1,835,008
X-Yugen-Sha256: <64 hex digits>           required; SHA-256 of the body, either case

<n bytes: the transaction in consensus serialization, exactly the bytes whose hex goes in
 submittransfer's "tx" for the same route>
```

Before the body is read: the credential if the listener has one (`401`), the request token and
the per-client limits (`429`), the length (`411` none, `400` zero, `413` over the cap) and the
digest header (`400` missing or malformed). Then the body must arrive within the listener's body
deadline (`408`) and hash to the declared digest (`400`; nothing is submitted).

Answer: HTTP 200 with the JSON-RPC 2.0 envelope `submittransfer` would give, `id` null:

```
{"jsonrpc":"2.0","result":{"nf1":"<hex>","route":"leaf","accepted":true,"reason":null},"id":null}
```

`reason` takes the same values (`duplicate`, `busy`, `bad-proof`, `fee-too-low`, ...), and an
error is `{"jsonrpc":"2.0","error":{"code":...,"message":...},"id":null}`. The per-client limits are
the JSON route's, shared with it: one request token before anything is read, the submit cost, one
submission in flight per client and network, the pending cap (`429` with code `-32005` when one
is reached), and the refused-submission charge. Status is read as before with
`gettransferstatus`.

**Wallet side (ycash6 and yewd).** Take the transaction bytes the wallet already builds for
`submittransfer`; POST them to `/v1/transfer/<route>` with the two headers; read `result` exactly
as from `submittransfer`. A bundler that does not serve the route answers `400` (its body is not
JSON-RPC) or `404`: fall back to `submittransfer`.

## 6. Wallet route: reserve, then upload (`--wallet-reserve`)

The wallet first sends the small record; the bundler runs the cheap checks and answers with a
short-lived reservation; the wallet then uploads the transaction against it. A transfer that fails
the cheap checks costs the bundler about 4 KB in and no proof bytes, and a nullifier already held
or reserved gets no upload slot. Off by default; the JSON and binary routes are unchanged.

### 6.1 Reserve

```
POST /v1/reserve
Content-Type: application/json
Content-Length: <= 65,536

{"route": "leaf" | "deposit",
 "record": "<hex: transfer (§7.1 encoding) || vout (iff VB) || vin (deposit), as in a bundle record, §15.1>",
 "proof_len": [<System A proof bytes>, <System B proof bytes>],
 "size": <bytes of the transaction that will be uploaded>,
 "sha256": "<64 hex: SHA-256 of those bytes>"}
```

Checks, in order, none reading a proof:

1. The request itself. Answered with an HTTP error status and a JSON-RPC error envelope
   (`{"jsonrpc":"2.0","error":{"code":...,"message":...},"id":null}`), no `result`: `411` no
   length, `413` body over 64 KiB, `400` not JSON, `route` not `leaf` or `deposit`, a field
   missing or malformed, `proof_len` not two numbers, or `size` that is zero, over 1,835,008 or
   smaller than the record plus both proof lengths. Also `401` (credential) and `429` (request
   token) as on every request.
2. Caps. `429` with an error envelope when the client holds `--reserve-per-client` live
   reservations, or when its live reservations and pending transfers together reach the listener's
   pending cap. `--reserve-max` live reservations in all: `result` with `reason` `busy`.
3. Cheap checks, answered as `result` with `accepted: false` and `reason` (the `submittransfer`
   values, `nf1` filled in when the record decoded): a client banned for bad proofs or a planner
   lagging at its bound (`busy`); the record decodes and matches the route (`malformed`,
   `wrong-route`); its anchor is in the window (`anchor-window`); no nullifier is spent (`spent`);
   the declared proof lengths are within the consensus maxima (`malformed`); the fee pays for the
   declared weight (`fee-too-low`); no nullifier is held by another transfer it does not out-pay
   (`conflict`) or by itself (`duplicate`). A refusal here costs the client the submit cost of its
   rate bucket, as a refused submission does.
4. No live reservation holds the same `nf_1` (`conflict`); the caps of step 2 again.

A bundler without the cheap checks answers `wrong-route`.

Answer (HTTP 200, JSON-RPC 2.0 envelope, `id` null):

```
{"result": {"nf1": "<hex>", "route": "leaf", "accepted": true, "reason": null,
            "reservation": "<32 hex>", "upload": "/v1/upload/<32 hex>",
            "expires_ms": 60000, "size": <n>}, ...}
```

or `"accepted": false` with `reason` (the `submittransfer` values). Nothing is admitted by a
reservation; `gettransferstatus` says `unknown` until the upload.

### 6.2 Upload

```
POST /v1/upload/<reservation>
Content-Type: application/octet-stream
Content-Length: <exactly the reserved size>
X-Yugen-Sha256: <optional; if sent, must be the reserved digest>

<the transaction bytes, as for the binary route>
```

Refused before the body is read: an unknown or expired reservation, or one made by another client
(`404` in every case, so a token's existence is never revealed); the per-client limits of the
binary route (`429`); a `Content-Length` other than the reserved size, or a declared digest other than the
reserved one (`400`). A reservation is used once, whatever the outcome. The body must hash to the
reserved digest (`400`, nothing submitted). It is then submitted exactly as the binary route
submits (same checks, answers and per-client limits), and the answer is that route's. An upload
whose transfer is not the reserved `nf_1` is charged the submit cost.

**Wallet side (ycash6 and yewd).** Build the transaction as for `submittransfer`. Send the record
(the transfer encoding, plus the output vector and deposit inputs where present), the two proof
lengths, the transaction's size and SHA-256 to `/v1/reserve`. On `accepted`, POST the transaction
to the returned `upload` path within `expires_ms`; on a refusal, show it as a refused send without
uploading; on `busy` or `429`, retry later. Both steps happen behind one send action. A bundler that
does not serve the route answers `404` or a JSON-RPC error with no `reservation`: fall back to the
binary route or `submittransfer`.

### 6.3 What an attacker can still make the bundler spend

- Per reservation request: one token of its rate bucket, a body of at most 64 KiB, a record decode
  and the core's cheap checks (microseconds). A refused one costs it the submit cost.
- Per reservation granted: one of `--reserve-per-client` slots and one of `--reserve-max` for up to
  `--reserve-ttl-s`, and one `nf_1` blocked for others meanwhile. A client can squat at most
  `per_client` slots, and the listener's total bounds everyone; an `nf_1` blocked by a squatter
  belongs to a transfer whose record the squatter knows, which in practice is its own.
- Per upload with a valid reservation: reading at most the reserved size (1.75 MiB), one SHA-256,
  then the node's full check as on the other routes. **A well-formed record with bad proofs still
  costs one full proof verification** (or, with deferred System B, one System A check plus one
  background System B check and the level-0 jobs started before the verdict, §4). That is bounded
  by the same per-client limits and the bad-proof strikes, not removed.
- Open question (not implemented): a stamp (proof of work a phone can pay in about a second) or a
  fee bond on the reservation would make bad proofs cost the sender; it is a wallet protocol change,
  not consensus (decision record R-Q1).

## 7. Settings a deploy uses to switch each part on

| Part | Setting | Default |
|---|---|---|
| Blob store, intake, event log, planner on records | `--blob-dir <dir>` (`--blob-max-bytes`, `--intake-max-lag`) | off |
| Deferred System B | `--defer-b` (`--b-checks`, `--b-timeout-s`, `--b-pending-max`); node with ycash6 split checks | off |
| Binary upload route | `--wallet-binary` (on the wallet listener) | off |
| Reserve then upload | `--wallet-reserve` (`--reserve-ttl-s`, `--reserve-max`, `--reserve-per-client`) | off |

## 8. Load test (`bundler-sim`, `arrival_load`)

`cargo run --release -p bundler-sim --bin arrival_load -- --secs 15 --rates 20,60 --threads 16`
feeds synthetic transfers of real size (System A proof 650,000 bytes, System B 760,000; mock
proofs, so no proof verification time) at a fixed rate from 16 submitting threads, once with the
proofs held in the core (today) and once through the intake (disk blob store and disk event log).
A counting allocator measures the heap. Measured 2026-12-08 on a laptop (APFS, where a sync
is a full flush), 15 s per run:

| Path | Rate | Admitted | Peak heap | Bundler copies per transfer | Admission p50 / p99 | Arrival to planner avg / max | Log hop avg / max | Blobs on disk |
|---|---|---|---|---|---|---|---|---|
| inline (today) | 20/s | 300 | 425 MB | 1 resident + 1 transient | 1.7 / 3.5 ms | 1.9 / 3.8 ms | - | - |
| intake | 20/s | 300 | 4 MB | 0 resident + 1 transient | 30.9 / 58.4 ms | 33.2 / 100.6 ms | 4.7 / 30.3 ms | 423 MB |
| inline (today) | 60/s | 900 | 1,272 MB | 1 resident + 1 transient | 2.3 / 4.1 ms | 2.5 / 16.1 ms | - | - |
| intake | 60/s | 900 (59.4/s achieved) | 25 MB | 0 resident + 1 transient | 254 / 366 ms | 241 / 415 ms | 50 / 138 ms | 1,269 MB |

"Copies" counts heap bytes the bundler allocated per transfer beyond the received body, in units of
one transfer's proofs: the transient one is the mock verifier's comparison (inline) or hashing the
proofs for their digests (intake). Reading: the intake keeps the planner's heap flat (records only)
where today's path grows by 1.41 MB per held transfer; its cost is the synced writes of two blobs
and one log frame per transfer, about 30 ms at 20/s and enough at 60/s on this disk to need all 16
submitting threads (59.4/s achieved). Nothing was refused `busy` in any run. A server disk whose
sync is cheaper, or group commit of the log (one sync for several appends), would lower it; neither
is needed for 20/s. Node checks are not in these figures (§4 for their cost).
