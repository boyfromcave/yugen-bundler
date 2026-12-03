# Decision record: the open wallet route (beta6, 2026-12-03)

## Decision

Ycash community members submit Yugen transfers and deposits to a public bundler without a
credential (lead architect's ruling, 2026-12-03). `yugen-bundlerd --wallet-listen <addr>` opens a
second HTTP listener that serves only `submittransfer` (routes `leaf` and `deposit`) and
`gettransferstatus`, with no credential. The prover and admin methods stay on `--listen`, behind
`--auth`. Both listeners share one `NodeFed`, so the node-check slots (`--checks`, default 2) are
shared too. The proxy routes a separate path (`/wallet`) to the wallet port; it cannot split one
port by JSON method.

## Guards (each with a test)

| Guard | Default | Where | Test |
|---|---|---|---|
| Method allowlist | `submittransfer`, `gettransferstatus`; anything else `-32601` | rpc `Config::methods` | `serves_only_wallet_methods_without_credentials` |
| Body cap | 3.5 MiB (`--wallet-body-max`): one leaf, 1.41 MB = 2.82 MB of hex, plus a deposit's inputs; HTTP 413 beyond | rpc `WALLET_BODY_MAX` | `body_cap_is_one_transaction` |
| Per-client token bucket | 2 tokens/s, burst 30; every request 1 token before its body is read, `submittransfer` 10 in all (one submission per 5 s sustained, 3 at once); HTTP 429, code `-43` | rpc `RateLimit` | `token_bucket_per_client`, `refill_and_submit_cost` |
| Client identity | socket peer; behind the proxy (`--wallet-trust-forwarded`) the last `X-Forwarded-For` entry, which the proxy sets; IPv6 keyed by /64; no header is refused; at most 65,536 clients tracked | rpc `client_of` | `forwarded_client_address` |
| Pending transfers per client | 4 (`--wallet-pending`) admitted and not yet mined or dropped (1 h at most); HTTP 429 | rpc `Guards::pending` | `pending_cap_per_client` |
| Global in-flight cap | 16 requests (`--wallet-inflight`); HTTP 503 beyond | rpc `max_inflight` | `in_flight_cap` |
| Node checks at once | 2 (`--checks`), shared; `busy` beyond without a node call | `NodeFed` (PR #2) | `transport_error_is_busy_and_checks_are_bounded` |
| Structural checks first | the transaction is parsed (`tx::parse`, `tx::parse_deposit`) before any node call; malformed bytes never reach the node | `NodeFed` | `malformed_bytes_never_reach_the_node` |
| Known transfer | a held `nf_1` answers `duplicate` without a node check (PR #2); bytes the node refused for good (`bad-proof`, `malformed`, `wrong-route`) answer the same for 10 min without a node check (keyed hash, 4,096 entries) | `NodeFed` | `leaf_accepted_after_node_check`, `final_refusal_is_remembered_without_a_second_node_check` |
| Timeouts | the proxy's: request-body read 30 s, header read 10 s; the node check keeps its 300 s (a slot, not a client, waits) | proxy, `CHECK_TRANSFER_TIMEOUT` | proxy config |
| No amplification | replies are small fixed-shape JSON; one request makes at most one node call; nothing is forwarded or relayed for an unchecked transfer | by construction | |
| Proxy rate limit | per client IP at the proxy too (ycash-infra) | ycash-infra | module test |

## Review fixes (2026-12-03)

| Item | Change | Test |
|---|---|---|
| B1 slowloris | at most 2 requests in flight per client (`per_client_inflight`), 429 beyond; the body must arrive within 30 s, checked between reads (408) | `per_client_in_flight_and_body_deadline` |
| B2 rate table | a full table drops idle buckets, then the least recently used one (new clients are never locked out); every request also spends from its network's bucket (IPv6 /48, IPv4 /24, 8 clients' worth) | `network_aggregate_limit` |
| B3 check fairness | one `submittransfer` in flight per client, so one client holds at most one node-check slot; a refused submission costs `submit_cost` again; the refusal memo is keyed by `nf_1` and the SHAKE256 of the bytes (a bad transaction with someone else's `nf_1` never answers for theirs) and evicts least recently refused | `refusal_costs_and_releases_the_pending_slot`, `same_nf1_other_bytes_is_checked_again` |
| B4 | `deposit-unconfirmed` maps to `busy` (temporary), not `spent` | `node_refusal_is_mapped` |
| B5 pending race | a pending slot is reserved atomically (statuses read with no lock held, then check-and-reserve under one lock) and filled or released after the call | `pending_cap_per_client`, `refusal_costs_and_releases_the_pending_slot` |
| B6 spent deposit input | the sidecar checks held deposits' input coins (`gettxout … true`) on every block and every 15 steps; a spent one is dropped and every node holding it (and above it) dies (`DeadReason::Invalid`), the other transfers are bundled again | `deposit_with_a_spent_input_leaves_the_candidate` |

**Socket timeouts (review B, 2026-12-03).** `tiny_http` sets no socket timeouts, so the wallet
listener (`Config::read_timeout`, 10 s) is served by this crate's own minimal HTTP/1.1 server: one
request a connection, `Content-Length` bodies only, every socket with a 10 s read and write
timeout and the whole head due within 10 s of accept (a client dripping its head is cut off,
`dripped_head_is_cut_at_the_total_deadline`); without a proxy the socket peer's in-flight slot is
taken before the head is read. A client that sends its headers (or half of them) and then nothing is dropped and its
slot freed (`silent_after_headers_frees_the_slot`); the 30 s body deadline bounds a slow drip. The
proxy's `read_body` (ycash-infra #87, 300 s) is a second bound, no longer the only one.

**Node-check slots per network.** Besides one submission per client, a network (IPv6 /48, IPv4 /24)
has one submission in flight at a time, so two clients of one network never hold both slots
(`one_submission_per_network`). On the wallet listener the node check is cut off at 60 s
(`--wallet-check-timeout-s`, `WalletFed`) instead of the credentialed path's 300 s.

**Rate table.** An O(1) LRU (hash map into a slab-backed list): a full table replaces its least
recently used bucket, with no scan (`full_table_drops_the_least_recent`).

A node check still runs to its end when its client disconnects (the node call is blocking); the
one-submission-per-client rule bounds what that costs.

## Options considered

1. **Open the existing listener without auth.** Rejected: exposes `getbundletemplate`,
   `submitbundlework` and the miner payout calls to anyone.
2. **Auth by method inside one listener** (credential required except for wallet methods).
   Workable, but the proxy cannot rate-limit or size-cap the wallet traffic apart from the
   provers' 7.6 MB proof uploads, and a mistake in the method check opens the admin calls.
3. **A second listener (chosen).** The proxy routes a path to it with its own limits; the
   bundler applies its own limits again, so a misconfigured proxy is not the only guard.
4. **Proof of work or a fee per submission.** Rejected for now: the transfer already pays its
   fee on chain, and the node check is the costly step, bounded by the check slots.

## Trade-offs

- `tiny_http` sets no socket timeouts; a slow client holds a request thread until the proxy
  times it out. The listener binds where only the proxy reaches it, and the in-flight cap bounds
  the threads.
- Wallets behind one NAT share one bucket and one pending cap. The defaults allow a few
  wallets' normal use; an exchange or faucet should run its own bundler or use the
  credentialed listener.
- A real leaf with proofs at `PROOF_BYTES_MAX` each would not fit 3.5 MiB; no such leaf exists
  at spec 0.5.5 (observed 1.41 MB). `--wallet-body-max` raises it.
- The 10-minute refusal memory could, on a 64-bit keyed-hash collision, refuse one good
  transaction for 10 minutes; the wallet's leaf fallback still works.

## What would reverse it

- Abuse that the per-IP guards cannot hold (many addresses): move the wallet route behind a
  token issued per wallet, or add a proof of work to `submittransfer`.
- Wallets reaching the bundler only through lightwalletd (`BundlerWallet`, contract §2.4): the
  public wallet route could close again and lightwalletd would hold the credential.
- Proof sizes growing past the body cap: raise `WALLET_BODY_MAX` with the spec.
