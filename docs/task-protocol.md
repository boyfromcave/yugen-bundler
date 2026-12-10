# The Yugen miner task protocol

Version 1 (contract revision 4, specification 0.5.1 tree rules). Status: open specification.
Licence: MIT, as the rest of this repository.

This document specifies how a **prover** (a miner, or a pool's relay acting for its miners) obtains
proving tasks from a **bundler** (the service beside a Yugen node that assembles bundle trees),
returns proofs, and learns when a task it holds has changed. Anyone may write a prover against it;
nothing in it depends on a particular prover implementation.

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119.

The Rust types of every message are the crate `yugen-task-proto` (`crates/yugen-task-proto`), which
depends on `serde` only. The conformance vectors are `vectors/protocol.json` and
`vectors/rpc-params.json` (section 7). Where this document and the vectors disagree, the vectors
are normative for encodings and this document for behaviour. The wallet, block-template and P2P
sides of the bundler are in `docs/contract.md`.

## 1. Model

A bundle is a tree. Its leaves are users' transfers; each inner **node** has 1 to 4 inputs (leaves
for a sub-bundle at depth 0, proven children for a merge) and is proven by two proof systems
(specification §15.2):

| Task kind | Proof | Per node |
|---|---|---|
| `a_job` | one System A proof of the node | 1 |
| `b_internal` | one System B 2-to-1 proof over half the inputs (`half` 0: inputs 1-2, 1: inputs 3-4) | 1 for 1 or 2 inputs, 2 for 3 or 4 |
| `b_top` | the System B proof joining the node's Internal proofs | 1 |

One task is one proof. Every proof has its own payout record in the node's record list, in a slot
`a`, `i1`, `i2` or `t`. The `a_job` and `b_top` of a node form a **pair**: they share one record
list, are announced together once every `b_internal` of the node has verified (or, under early A,
once the Internals are issued), and a reissue of either voids the other.

Lifecycle of a task held by a prover:

```text
 leased (getbundletemplate) --prove--> submitted (submitbundlework) --> accepted | refused(reason)
    |                                                                         
    +-- notice "records"   : the four record cells are now known (b_internal only); keep proving
    +-- notice "expired"   : the lease ran out; the task may go to another prover; a proof that
    |                        verifies first still counts
    +-- notice "withdrawn" : stop; a proof will be refused Expired
```

A new block cancels nothing by itself. A task ends only when its node is dead (a conflicting
transfer was mined) or its anchors leave the window; a submit then gets `Dead`.

## 2. Transport

### 2.1 Envelope

JSON-RPC over HTTP POST, one request object per call (a batch is refused with `-32600`).

- A request with `"jsonrpc": "2.0"` gets a JSON-RPC 2.0 reply (`jsonrpc`, `result` or `error`,
  `id`), HTTP 200.
- Any other request (JSON-RPC 1.0, with or without `"jsonrpc": "1.0"`) gets the node RPC's 1.0
  shape (`result`, `error`, `id`): HTTP 500 on error, 404 on an unknown method.
- Parameters are positional (in the order listed below) or one named object.

### 2.2 Authentication

HTTP basic auth, as the node's RPC (cookie or `rpcuser`/`rpcpassword`). Without it: HTTP 401.

### 2.3 Errors and limits

| Code | Meaning |
|---|---|
| `-32700` / `-32600` / `-32601` / `-32602` / `-32603` | parse / invalid request / unknown method / invalid params / internal |
| `-40` | the node is not bundling, or is starting up |
| `-41` | the payout script is not a record template |
| `-42` | request body too large (HTTP 413), refused before or while it is read |
| `-43` | the verifier queue for the proof's system is full: retry later, nothing changed |

A refusal that is a normal outcome (a bad proof, a late submit) is a **result** with a reason, never
an error.

| Limit (`yugen_task_proto::limits`) | Value |
|---|---|
| `PROOF_BYTES_MAX` | 1,835,008 bytes |
| `RPC_BODY_MAX` | 7,605,568 bytes |
| `LONGPOLL_MAX_MS` | 60,000 ms |
| `BUNDLE_LEAVES_MAX`, `BUNDLE_ARITY_MAX`, `BUNDLE_DEPTH_MAX` | 4, 4, 5 |

### 2.4 Encodings

Byte strings are lowercase hex in JSON (input is accepted in either case); a 32-byte hash is 64 hex
characters. Integers are JSON numbers. Optional fields are omitted when absent, never `null`
(a decoder MUST accept their absence). Enumerations are lowercase strings as listed, except
`WorkRefusal`, whose values are capitalised (`Invalid`, `Unknown`, `Late`, `Dead`, `Duplicate`,
`Expired`).

## 3. Methods

### 3.1 `getbundletemplate "payout" [kinds] [max_level] [options]`

Leases ready tasks to the prover known by `payout`, and registers or updates it.

| Argument | Type | Meaning |
|---|---|---|
| `payout` | hex | the payout script the bundler writes into each task's record: empty (unclaimed), P2SH, P2PKH or `TX_PQPKH` (specification §15.2); else `-41` |
| `kinds` | array or null | any of `a_job`, `b_internal`, `b_top` (other strings: `-32602`) |
| `max_level` | 0..5 or null | the deepest tree level to accept |
| `options.longpollid` | string | if equal to the current id, the call is held until the ready set changes or `LONGPOLL_MAX_MS` pass; a bundler with prover liveness on (section 3.7) holds it at most a third of its silence deadline and then answers with no task and the same id |
| `options.max_tasks` | integer | tasks to lease in this reply (default 1) |
| `options.system_a`, `options.system_b` | bool | which proof systems the prover proves (default both) |
| `options.slots`, `slots_a`, `slots_b` | 1..255 | tasks the prover can start at once, and at most this many of each system (see below) |

Registration fields are applied on every call; an absent one keeps the registered value. A prover
holding more leases than free slots is given at most 2 prepared tasks ahead; the lease of each
covers one predicted proof time for each task leased ahead of it beyond its slots (of all systems,
or of its own system, whichever is more).

**Slots of a prover that declares none.** A prover that has never sent `slots`, `slots_a` or
`slots_b` is taken for one card that starts one System A and two System B tasks at once (`slots` 3,
`slots_a` 1, `slots_b` 2; `yugen-bundlerd --undeclared-slots S,A,B`, `255,255,255` for no limit).
A lease runs from its grant, so a task leased to a prover that cannot start it yet would spend its
lease in the prover's own queue; tasks beyond what a prover can start stay in the bundler's ready
set, where any prover with a free slot takes them (docs/lease-sizing.md). Once a prover sends any of
the three, it is held to what it sent and an absent one of the three is 255. A prover that runs more
(or fewer) proofs at once SHOULD declare its slots.

Reply `BundleTemplate`: `longpollid`, `tasks` (array of `BundleTask`, empty when none is ready),
`ready` (ready tasks left unleased). A `BundleTask`:

| Field | Meaning |
|---|---|
| `task_id` | the id of this lease: opaque to the prover; two copies of one task leased to one prover have different ids (`yugen-bundlerd` writes `task.prover.copy`, and accepts its earlier `task.prover` form in `submitbundlework` and `getbundleinputs`) |
| `node` | equals `statement.digest` |
| `kind`, `level`, `class`, `critical`, `auth_mode` | task kind; tree level (0 sub-bundle, 1-5 merges); fee class 0-3; on the critical path to a pending cap; the node's `auth_mode` |
| `statement` | `digest`, `cells` (`depth`, `auth_mode`, `count`, `content`, `attr`, `proofs`), `children`, `half` (`b_internal` only) |
| `inputs` | blobs (`name`, `url`, `sha256`, `bytes`) to fetch over HTTPS or with `getbundleinputs` |
| `lease` | `deadline_ms` (Unix ms; after it the task may be reassigned), `lease_ms` |
| `payout` | this proof's record: `script`, `slot`, `rec`, `est_pay`; `records` and `partner` for `a_job`/`b_top`; `known` and `pending` for `b_internal` |
| `work` | `w_q`, the proof's weight (specification §13.3.1) |

A prover MUST, before proving:

1. check every input blob against its `sha256`;
2. for a leaf child that carries `public` (the leaf's 345-byte public input), check
   `H_leaf-pi(public) == lpi`;
3. recompute `rec` from `script`, and for `a_job`/`b_top` check `H_node-recs(records) == cells.attr`;
4. recompute `statement.digest` from the cells and children (specification §15.3): for `a_job` and
   `b_top` the node digest `D`; for `b_internal` System B's Internal statement `E` with this proof's
   own record cell (its `cells.attr` is zero, as the record list is not yet known).

`children` holds `{"lpi", "public"?}` per leaf for a sub-bundle and `{"digest", "cells"}` per child
for a merge. Inputs by kind: `a_job` names the children's System A outputs (`leaf<i>.a`,
`child<i>.a`); `b_internal` its half's System B outputs (`leaf<i>.b`, `child<i>.b`); `b_top` the
verified Internal proofs (`internal<h>.b`).

### 3.2 `getbundleinputs "task_id"`

The blobs a task's `inputs` name, inline: `{"task_id", "inputs": [{"name", "sha256", "data"}]}`.
For a prover without the HTTPS side channel, and for a relay serving its miners.

### 3.3 `submitbundlework {task_id, proof | proof_url + proof_sha256, latency?}`

One proof a call. Exactly one of `proof` (inline hex, at most `PROOF_BYTES_MAX` bytes) and
`proof_url` is set; `proof_sha256` is required with `proof_url` and checked when given with
`proof`. `latency` (`relay_id`, `miner_id`, `rtt_ms`, `transfer_ms`, `turnaround_ms`) is filled by a
pool's relay from its own measurement, never by the miner. Unknown fields are refused. Two or more
positional arguments are refused (`-32602`, "one proof per call").

Reply `SubmitWorkReply`: `task_id`, `verdict` (`accepted` or `refused`), `reason` when refused,
`unlocked` (tasks made ready by this proof).

| Reason | Meaning |
|---|---|
| `Invalid` | the proof does not verify, is oversize, or its SHA-256 differs |
| `Unknown` | no such task |
| `Late` | the lease ran out and the task is leased to another prover |
| `Dead` | the node it proves toward is dead |
| `Duplicate` | a proof for this task was already accepted |
| `Expired` | the task was withdrawn while its node lives (superseded, cancelled, or the partner reissued) |

### 3.4 `getbundlenotices "payout" [after]`

The notices for the prover known by `payout` with `seq > after` (default 0), oldest first; the last
4,096 are kept per prover. A notice names one lease by its `task_id`: an `expired` or `withdrawn`
notice about an earlier copy of a task never names a later copy of it leased to the same prover, so
a prover MAY drop exactly the lease a notice names. Reply `{"notices": [BundleNotice]}`; a notice is `seq`, `task_id`,
`notice` (`withdrawn`, `expired`, `records`) and, for `records`, the four cells
`c_A, c_I1, c_I2, c_T`. The same notices MAY be published on the ZMQ topic `bundlecancel`.

### 3.5 `leavebundlework "payout"`

Deregisters the prover: every lease it holds is released at once and its later proofs are refused.
Reply `true`, or `false` if it was not registered. A prover that stops answering without leaving
loses its leases at its silence deadline (section 3.7), or when they run out if that comes first.

### 3.6 Notification `bundlejobs`

Raised (ZMQ, as `hashblock`) when ready tasks appear: `BundleJobsNotice` `{"seq", "longpollid",
"ready", "critical"}`. A prover MAY long-poll `getbundletemplate` instead.

### 3.7 Prover liveness

**Requirement: while a prover holds leases, it makes some call that names it at least once per
silence deadline (default 60 s).** These calls count: `getbundletemplate` (by `payout`, on its
reply), `getbundlenotices` (by `payout`), `submitbundlework` (by the prover in `task_id`) and
`getbundleinputs` (by the prover in `task_id`, only for a task that prover was leased).

A prover silent for longer than the deadline is treated as gone:

- every lease it holds is released at once, except one whose proof has arrived and waits for its
  verdict; the tasks are queued again and the long-polls woken. For each released lease the prover
  gets an `expired` notice (section 3.4) when it next reads its notices: it MAY finish that task,
  and its proof counts if it verifies first;
- a lease released this way does not count toward its task's lease doubling (a copy that ran out
  on its own clock does), and the release is not counted against the prover's placement rank;
- its card slots stay taken: a slot frees when that task's proof arrives or the released lease's
  original end passes, so a prover that was only cut off briefly is not given a full new set of
  tasks on top of the ones its card is still proving. A prover that drops a task on its `expired`
  notice is therefore offered that much less until the released lease's original end;
- it is offered no task until it is heard from again; any call brings it back with its
  registration.

A proof it sends after the release is judged as one after expiry (D-4): first valid wins. A
`b_internal` proof that verifies first counts and its record is the node's, paid once; a later
copy's proof is `Duplicate`; an `a_job` or `b_top` whose pair was voided by the release is refused
`Expired`. Going silent gains a prover nothing: its proof would win the same way had it stayed in
touch, and the release only gives it a competitor.

Being heard from never extends a lease: a lease runs out at its deadline whatever the prover sends.
The rule needs nothing new on the wire.

**Choosing the deadline.** The long-poll is held at most a third of the deadline (20 s at the
default; section 3.1). The deployed `oboro` client reads its notices every 0.5 s from one polling
thread, with a 60 s RPC read timeout, so a stalled tunnel can keep a live prover silent for up to
60 s. Hence the 60 s default. Once prover clients put a short timeout (a few seconds) on
`getbundlenotices`, a 20 s deadline is appropriate and returns a vanished prover's work sooner. A
prover client that makes no call for longer than the deadline while it proves loses its pairs; the
operator turns the rule off with `--miner-silence-ms 0`.

`yugen-bundlerd --miner-silence-ms N` sets the deadline (default 60,000 ms).

**What the operator sees.** The daemon prints one `config` line at start-up with the effective
`predict_a_ms`, `predict_b_internal_ms`, `predict_b_top_ms`, `dispatch_order`, `miner_silence_ms`,
`miner_gone_ms`, `lease_permille` and `deadline_cut`. A prover is named in the log by `miner`, the
bundler's number for it, and `payout_id`, the first 4 bytes of the SHA-256 of its payout script in
hex; the `liveness new` line, once per prover number (a prover pulling by
`payout` keeps its number while the daemon runs), ties the two together. The liveness lines:

```
liveness new miner=1073741825 payout_id=1a2b3c4d push=false
liveness gone miner=1073741825 payout_id=1a2b3c4d silent_ms=60412 leases_released=3 kinds=a/d0:1,b-int/d0:2
liveness back miner=1073741825 silent_ms=81230
timing lease_expired miner=1073741826 kind=b-top/d1 held_ms=5401 lease_ms=5400
timing proof miner=1073741826 kind=b-int/d1 prove_ms=2210 recv_to_checked_ms=40 worker_wait_ms=0 check_ms=38 verdict=accept
timing block=3101000 leases_expired=1 leases_released_silent=3 miners_gone=1 requeue_wakes=9 lines_dropped_undrained=0
```

`liveness gone` is one line per prover found silent past the deadline (`leases_released=0` for an
idle one); `kinds` counts the released leases by kind and depth. `miner_gone_ms` (default 30 s)
only stops new work to a push prover unseen that long; it marks nothing and has no line of its
own. Re-queues (each a long-poll wake) are counted in the block line, not logged one by one. The
block line comes once per connected block when any of its counts is not zero; `miners_gone` counts
provers that held leases. The same totals since start are in the core's `Stats` (`leases_expired`,
`leases_released_silent`, `miners_gone`, `requeue_wakes`). `timing proof` lines are sampled (at most
64 a block beyond cap nodes and rejections, `timing.rs`), `timing lease_expired` lines are capped
with the rejections at 128 a block; the block line counts every one. `liveness` lines are not
capped per block (one per state change of a prover); like every line they fall under the
10,000-line undrained bound.

## 4. Proof bytes

### 4.1 System A

The System A proof bytes as the proof system writes them (yugen-proof-a), verified against
`statement.digest`.

### 4.2 System B

A System B task proof carries its public words:

```text
LE32(n) || n bytes of public words || proof bytes      n a multiple of 8, at least 32, at most 65,536
```

Words 0..4 of a top proof are the node digest. A prover MAY prefix this with the 4-byte magic
`"YB2" 0x01`; the bundler accepts both and always forwards and hashes the node's form
`LE32(word count) || words || proof`.

## 5. Prover obligations, summary

- Prove only tasks it has leased, one `submitbundlework` per proof.
- Verify inputs and recompute the statement before proving (section 3.1).
- Stop a task on `withdrawn`; it MAY finish one on `expired`.
- Call `leavebundlework` before going away, so its leases go to others at once.
- While holding leases, make a call (section 3.7) at least once per silence deadline (default
  60 s), for example `getbundlenotices` every few seconds with a short timeout; a prover silent
  past the deadline loses its leases.

## 6. Versioning

A change to any encoding in `vectors/` is a new protocol version and is listed here. Fields may be
added as optional fields; a decoder MUST ignore unknown fields in replies (requests to the bundler
are strict where stated).

| Version | Change |
|---|---|
| 1 | this document (contract revision 4: optional `public` on a leaf child) |

## 7. Conformance

`vectors/protocol.json` holds, by name, the JSON of every message of section 3 (several shapes of
each: minimal, full, every refusal and notice kind) together with the wallet, template and P2P
messages of `docs/contract.md`, the error codes and the limits. `vectors/rpc-params.json` holds the
positional and named `getbundletemplate` argument forms and how the bundler reads each (the request
it builds, or the error code). An implementation conforms when it encodes each value as given and
decodes each back to the same value. The tests `crates/bundler-proto/tests/conformance.rs` and
`crates/bundler-rpc/tests/conformance.rs` check this crate against them.
