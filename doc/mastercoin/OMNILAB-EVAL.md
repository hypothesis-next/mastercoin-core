# OmniBOLT evaluation, and two tracks that do not need it

Evaluation for the Mastercoin layer work, December 2026. Companion to
[DESIGN.md](DESIGN.md) and [LAYER-NOTE.md](LAYER-NOTE.md) (PR #12). All
in-tree claims are against `maintained` at the head this branch is based on
(`53dded5fd`, which includes PR #13: the `999999` activation sentinels on
mainnet are now `INT_MAX` / `NEVER_ACTIVATED_BLOCK`). Sizes and fees use the
same serialization model as `contrib/mastercoin/size.py` on the PR #12
branch; figures that come from that model are marked *modeled*, figures
split across an assumed number of transfers are marked *estimate*, and
anything not verified from a primary source is marked as such.

**Headline.** OmniBOLT is the only candidate that is already written
against Omni, and its channel design is cleverly conservative (2-of-2 P2SH,
Class C payloads, no SegWit). It is still not adoptable, for two independent
reasons, either of which is sufficient:

1. **Its commitment transactions need Omni type 7 (Send-to-Many), which is
   not active on mainnet** — on `maintained` or on upstream v0.12.0.1 rules
   (`MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK`,
   `src/omnicore/rules.cpp:262`). A channel whose commitment transaction
   has two or three Omni outputs cannot settle on mainnet today. OBD's own
   README says the same thing in other words: "OBD is still in an early
   stage, and `sendToMany` in omnicore is still under development. We do
   not recommend running it on mainnet with real money just yet."
2. **The only implementation is a fork of LND v0.14.2, frozen in August
   2023.** Upstream LND is at v0.21.x. Carrying the fork means owning seven
   release lines of Lightning security and correctness fixes, forever,
   with no upstream for the Omni-specific half.

The recommendation in §1.6 is therefore **adapt the design study, reject
the codebase**: keep PR #12's direction (RGB handoff, shielded federation
pool), keep OmniBOLT as the regtest reference for what an Omni channel
protocol has to solve, and ship the two zero-consensus tracks in §2, which
capture most of the practical "tx friction" win without any channel layer.

---

## 1. OmniBOLT vs the PR #12 candidates

OmniBOLT sources: the spec repo
(<https://github.com/omnilaboratory/OmniBOLT-spec>), the daemon
(<https://github.com/omnilaboratory/obd>), and the LND fork
(`omnilaboratory/lnd`, branch `obd`). Chapter references are to
OmniBOLT-03 (RSMC and OmniLayer Transactions) unless noted.

How an OmniBOLT channel works, in one paragraph, because everything below
depends on it: two parties create a **2-of-2 P2SH** address. The funding
transaction is an ordinary Omni Class C **type 0** (simple send) that moves
the asset to that P2SH address. Every later channel transaction —
commitment (RSMC), HTLC success/timeout, breach remedy — is *also* an Omni
Class C transaction spending the P2SH output, carrying a type 0 payload
when it pays one Omni output and a **type 7 (Send-to-Many) payload when it
constructs two or three Omni outputs**, which is the normal RSMC and HTLC
case (OmniBOLT-03, "payload" section). No SegWit is used anywhere: the
channel predates and deliberately avoids witness inputs, which matters for
§1.1.

### 1.1 Mainnet consensus prerequisites

| System | Needs from Bitcoin mainnet | Needs from Omni mainnet | Blocker on `maintained` today? |
| --- | --- | --- | --- |
| OmniBOLT / OBD | P2SH (active since 322,000; `rules.cpp:242`). No SegWit, no Taproot. Class C OP_RETURN ≤ 83 bytes incl. marker (the spec enforces the same 83; `src/script/standard.h:39`) | Type 0 sends (active, `rules.cpp:251`); **type 7 Send-to-Many for commitment/HTLC transactions** | **Yes — type 7.** `MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet (`rules.cpp:262`) |
| RGB | One ordinary Bitcoin tx per seal spend; tapret needs a Taproot output, opret needs OP_RETURN | None for the protocol; a Mastercoin bridge additionally needs ordinary Omni sends for pegs | Taproot *outputs as Omni carriers* are irrelevant here — RGB seals are plain Bitcoin UTXOs, so no Omni witness gate applies. No blocker |
| Taproot Assets | Taproot outputs; Lightning for channel transfers | None; pegs are ordinary Omni sends | No blocker |
| Ark | One shared round tx; covenants would help, not required (per PR #12's reading of Optech) | None; pegs are ordinary Omni sends | No blocker |
| Shielded federation pool (PR #12) | Only the peg transactions | Ordinary Omni sends for peg-in/peg-out | No blocker. The L1-published variant *would* be blocked by the 83-byte relay limit for its 610-byte envelope, which is one reason PR #12 rejects per-transfer publication |

The asymmetry is the story: every PR #12 candidate needs **nothing** from
Omni consensus, because each treats Omni as the settlement ledger and does
its own work elsewhere. OmniBOLT is the only design whose *transfer
mechanism itself* is an Omni transaction type — and it picked the one
transfer type that has never activated. Activating type 7 to unblock it is
a consensus decision this evaluation does not make and §3 shows is not
needed for regtest work.

### 1.2 Privacy model

- **OmniBOLT:** Lightning-style privacy. A payment inside a channel is
  off-chain; intermediaries see HTLC hashes and amounts on their hops
  (OBD routes asset HTLCs hop by hop, like BOLT 4). But the privacy is
  weaker than the PR #12 bar in two ways. First, channel open and close
  are public Omni transactions naming the asset, the P2SH address, and —
  in every commitment transaction that ever hits the chain — the full
  split of the channel balance across outputs, because the type 7 payload
  is plaintext in an OP_RETURN. A force-close publishes the state it
  settles. Second, there is no anonymity set: a channel is a two-party
  relationship with a public funding transaction at one end.
- **RGB:** no asset payload in the anchor transaction (tapret, per the
  v0.12 note cited in DESIGN.md); the receiver sees the consignment
  history. Checked-by-absence, not a proof — LAYER-NOTE's distinction.
- **Taproot Assets:** asset graph lives in off-chain proofs; amounts are
  not hidden in current docs (confidential transfers are future work, per
  the overview DESIGN.md cites); a universe operator sees uploaded proofs.
- **Ark:** the operator co-signs and sees every payment; fails the
  PR #12 bar for that reason alone.
- **Shielded federation pool:** the only entry that *proves*
  unlinkability inside the pool's anonymity set (nullifier + ZK statement,
  per LAYER-NOTE); operators see the log they keep; pegs are public.

OmniBOLT sits between Ark and RGB on this axis: better than Ark (no
operator is a party to a routed payment), worse than RGB (its on-chain
footprint, when it appears, is fully legible Omni state, and its
off-chain privacy is the ordinary Lightning kind, not a statement about a
set).

### 1.3 Trust model

- **OmniBOLT:** non-custodial in the Lightning sense — either party can
  unilaterally broadcast the latest commitment transaction, and the RSMC
  revocation mechanism punishes broadcasting a revoked one. That is a
  genuinely stronger exit than PR #12's pooled bridge (DESIGN.md: "users
  cannot force a peg-out" of the pooled design). The caveats: the exit
  transaction is a type 7 Omni transaction, so the exit exists only where
  type 7 is valid (regtest today); the counterparty learns the channel's
  full history of balances if states are disputed; and the security of
  the exit depends on the frozen LND fork's watchtower/tower support and
  on the user (or a tower) watching the chain within the revocation
  window — in software that has had no maintenance since 2023 (§1.5).
- **RGB:** trust is in the seal and the counterparty's proof; no operator.
- **Taproot Assets:** trust in proof lineage; a pocket-universe federation
  holds the on-chain key, not asset keys.
- **Ark:** trust the operator not to collude until the next round; exit is
  pre-signed and documented.
- **Shielded federation pool:** trust the federation threshold for custody
  of the reserve and for peg-out liveness; the transfer privacy does not
  depend on them.

### 1.4 BTC dust / funding floor

Minimum BTC an end user must hold or lock, beyond the asset itself.
Omni figures use `OmniGetDustThreshold` = 3 × Core's dust threshold
(`src/omnicore/script.cpp:30-34`); at the 3,000 sat/kvB relay rate
`omnicored` runs with, size.py's table gives 1,620 sat for a P2SH-P2WPKH
output and 1,638 sat for P2PKH. Plain-Bitcoin figures use Core dust
without the ×3.

| System | Floor (estimate, basis stated) |
| --- | --- |
| OmniBOLT | The funding output to the 2-of-2 P2SH address must carry at least the Omni dust threshold for that output (×3 rule; ≈1.6k sat at 3,000 sat/kvB for a P2SH output, modeled with size.py's P2SH row), **plus** a BTC fee reserve on the channel for commitment and HTLC transactions: the modeled commitment transaction is 372 vB (§1.7), so ≈7.4k sat of reserve at 20 sat/vB, per channel, locked for the channel's life. Real channels also keep an LND-style channel reserve (1% of capacity in upstream LND policy; *not verified* for the obd fork — treat as an estimate) |
| RGB | One Bitcoin UTXO to seal to, at plain dust (≈330 sat for P2TR at 1,000 sat/kvB, size.py dust table), plus the sender's share of anchor fees. No reserve |
| Taproot Assets | A Bitcoin UTXO anchoring the asset output (plain dust, as RGB) for on-chain transfers; Lightning use adds ordinary LN channel funding policy. No Omni dust, because the anchor output is not an Omni reference output |
| Ark | A VTXO in a round; minimum VTXO size is operator policy, *not a published protocol constant* (unverified). Unilateral exit later costs the branch+leaf transactions |
| Shielded federation pool | Peg-in is an Omni simple send: the reference output must carry Omni dust (×3; 1,620 sat for P2SH-P2WPKH at 3,000 sat/kvB) and the transaction pays its own fee (197 vB modeled). In-pool transfers need no BTC at all |

### 1.5 Maintenance cost of the Aug 2023 LND fork

Measured facts, all from the fork itself:

- `omnilaboratory/lnd` branch `obd`, `build/version.go`: **LND v0.14.2**
  (March 2022). Last commit on the branch: **2023-08-14** ("add ethereum
  api"). The `obd` wrapper repo's last commit is 2023-07-24. The spec
  repo is likewise dormant. There is no other maintainer: the Omni
  payload/channel code exists only in this fork.
- Upstream LND is at **v0.21.x** (v0.21.8, November 2026). The fork is
  therefore seven release lines behind: 0.15 (which contained the
  emergency fixes for the October 2022 btcd wire-parsing incident), 0.16,
  0.17, 0.18, 0.19 (which contained fixes for the 2025 vulnerability
  disclosures), 0.20, 0.21. It also pins a February 2023 btcd pre-release
  (`v0.23.5-0.20230228185050`, from the fork's `go.mod`).
- What adopting it would actually cost:
  - **Backport burden, unbounded.** Every upstream security fix in the
    channel state machine, HTLC switch, peer handling, and wallet must
    be located, understood, and re-applied by hand to a tree whose
    channel code is *deliberately different* (asset-aware HTLCs,
    Omni-typed commitment transactions). This is the worst possible fork
    shape: the divergence is exactly in the code that gets the fixes.
  - **No free rebase.** Rebasing the Omni patches onto a current LND is
    a re-implementation project, not a merge: commitment transaction
    construction, the wallet interface, and the chain backend have all
    been restructured upstream since 0.14 (SQL migrations, taproot
    channels, the sweeper). Whoever does it owns a Lightning node
    thereafter.
  - **Toolchain rot.** The tree builds with 2023-era Go and btcd; the
    DebuggingTool GUI/JS SDK in the same org was last touched in August
    2022. Nothing in the stack has a living upstream *or* a living
    downstream maintainer.
  - **Interop ceiling.** A 0.14.2-era node cannot open taproot channels,
    does not speak the current feature-bit set, and will progressively
    fail to peer with the maintained Lightning network — for the BTC side
    of its own atomic swaps.

  Estimate, labelled as such: keeping this fork safe on mainnet is a
  continuing fraction of a Lightning-core engineer, indefinitely, and the
  first year includes a security audit of a four-year-old channel
  implementation. That is a larger standing cost than the entire rest of
  the Mastercoin layer program in PR #12.

### 1.6 Recommendation

**Reject OmniBOLT/OBD as the channel layer. Adapt two of its ideas.**

- Do not adopt the codebase, and do not schedule work that depends on
  reviving it. The type 7 mainnet blocker (§1.1) means it cannot run
  where the assets are; the fork's age (§1.5) means it should not run
  where the money is. Either reason stands alone.
- Keep PR #12's recommendation unchanged: RGB for the private handoff,
  the shielded statement in a small federation for provable privacy.
  OmniBOLT does not beat RGB on privacy (§1.2) and loses to it on
  maintenance by an unbounded margin.
- Adapt: (a) OmniBOLT's *channel exit shape* — a pre-signed,
  counterparty-revocable settlement back to Omni — is the same idea as
  DESIGN.md's "stronger exit, later" (per-deposit pre-signed Omni
  refund). OmniBOLT-03 is the worked example to mine when that phase is
  designed, including its mistake: it built the exit on a transaction
  type that was not active. Any Mastercoin pre-signed refund must use
  type 0 only. (b) OmniBOLT's *backend split* — light nodes talking to a
  whitelisted Omni RPC proxy — is worth shipping independently; that is
  Track 2(a) in §2, hardened.
- Use OBD on regtest as the reference implementation for §3's matrix:
  it is the only place the type 7 channel flow can legally run today.

### 1.7 Fee table

One end-user transfer, per system. Same serialization model as
`contrib/mastercoin/size.py` (72-byte signatures, BIP141 vsize). Rates:
2, 10, 20, 50 sat/vB. Fees are vB × rate, in satoshis, per transfer.

Assumptions, all explicit:

- **Omni Class C simple send (baseline):** size.py's modeled transaction,
  one P2SH-P2WPKH input, OP_RETURN + reference + change: **197 vB**. This
  is the cost every layer has to beat, and the peg cost for the pool.
- **OmniBOLT:** an in-channel payment is off-chain: **0 vB marginal**.
  The on-chain footprint is Omni-shaped, not Lightning-shaped, and is
  modeled with size.py's primitives: the funding transaction *is* a
  Class C simple send to the P2SH address = **197 vB**; the settlement
  transaction spends the 2-of-2 P2SH output (scriptSig ≈ 219 bytes: two
  signatures plus the redeem script) and carries a type 7 payload with
  two Omni outputs = **372 vB** (three outputs: 413 vB). Amortized over
  an *assumed* 100 payments per channel lifetime: (197 + 372) / 100 =
  **5.69 vB per transfer**. At 10 payments per channel it is 56.9 vB; at
  1,000 it is 0.57 vB. A force-close puts the 372 vB commitment
  transaction, plus any HTLC success/timeout transactions, on chain
  unamortized. *Modeled, not measured OBD transactions* — and, per §1.1,
  hypothetical on mainnet while type 7 is inactive.
- **RGB:** size.py's tapret anchor, one P2TR 1-in-2-out = **154 vB**,
  split across an *assumed* 100 transfers = **1.54 vB** (PR #12's
  estimate, extended to all four rates with the same model).
- **Taproot Assets:** LAYER-NOTE's estimate under the same 100-way
  anchor split: **1.54 vB**. A lone asset transaction was not measured
  there or here.
- **Ark:** LAYER-NOTE found no measured round size; its floor estimate
  under the same split is **1.54 vB**, and a real round is larger.
  Shown for shape, marked as a floor.
- **Shielded federation pool:** an in-pool transfer creates no Bitcoin
  transaction: **0 vB**. Entry and exit are Omni simple sends at the
  baseline row's cost each way (197 vB at today's mainnet input types;
  size.py's session model spreads pegs across a session).

| System | vB / transfer | 2 sat/vB | 10 sat/vB | 20 sat/vB | 50 sat/vB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Omni Class C simple send (baseline, on-chain) | 197 | 394 | 1,970 | 3,940 | 9,850 |
| OmniBOLT, amortized /100 (modeled, estimate) | 5.69 | 11.38 | 56.9 | 113.8 | 284.5 |
| RGB tapret anchor /100 (estimate) | 1.54 | 3.08 | 15.4 | 30.8 | 77 |
| Taproot Assets anchor /100 (estimate) | 1.54 | 3.08 | 15.4 | 30.8 | 77 |
| Ark round /100 (floor estimate, unmeasured) | 1.54 | 3.08 | 15.4 | 30.8 | 77 |
| Shielded pool, in-pool transfer | 0 | 0 | 0 | 0 | 0 |

Read the table with its caveats: the three 1.54 vB rows share one
*assumption* (a 154 vB anchor serving 100 transfers), not a measurement;
the OmniBOLT row assumes a cooperative channel that lives for 100
payments; and the pool's 0 is real only inside a session whose pegs were
paid at the baseline row. On headline numbers the systems are within
noise of each other at high sharing factors — which is exactly why the
decision in §1.6 rests on consensus prerequisites and maintenance, not
on fees.

---

## 2. Track 2 — zero mainnet consensus changes, shippable today

Both specs below run against `maintained` as it is. Neither touches
`src/omnicore/`.

### 2(a) Hardened read+broadcast RPC/ZMQ proxy

**Model.** `omnilaboratory/omnicore-proxy`, file
`whitelist_proxy/whitelist_proxy.go` (read in full for this evaluation;
223 lines). What it does today: a Go HTTP server that accepts a JSON-RPC
request, checks the method against a fixed map plus two prefix rules
(anything starting `omni_get` or `omni_list`), and forwards it to one
backend `omnicored` using a single built-in basic-auth credential,
retrying up to 10 times with backoff. Whitelisted broadcast:
`sendrawtransaction`. Whitelisted reads include the chain reads OBD needs
(`getblock`, `getblockhash`, `getblockheader`, `getrawtransaction`,
`gettxout`, `getbestblockhash`, …) and four named Omni reads, extended by
the prefix rules. Request bodies are capped at 4 MB
(`http.MaxBytesReader`). That cap and the method check are the whole
security model.

**Gaps in the current proxy, and what the hardened version must close:**

1. **No client authentication at all.** The handler never inspects the
   caller's credentials; anyone who can reach the port can use every
   whitelisted method, including `sendrawtransaction`. The only
   credential in the program is the *upstream* one, and its flag defaults
   are `test`/`test`. → Hardened: per-client API keys (hashed at rest,
   constant-time compare) or mTLS client certificates; distinct key
   classes for *read* and *broadcast*; no default credentials — refuse
   to start without configured keys; upstream credential in a file or
   environment, never a flag with a default.
2. **No TLS.** `http.ListenAndServe` on plain HTTP, and the upstream call
   uses `http.DefaultClient` to an `http://` backend. RPC traffic —
   including the upstream basic-auth header — is cleartext on both hops.
   → Hardened: TLS 1.2+ termination at the proxy (or a documented
   reverse-proxy requirement), HSTS not applicable (API), TLS or a
   loopback/Unix-socket hop to the backend; backend `rpcauth` with a
   dedicated, least-privilege user.
3. **No rate limiting, anywhere.** `sendrawtransaction` is open to the
   world with no quota: anyone can relay spam through the operator's
   node and bandwidth, and can probe the node's mempool policy at line
   rate. Reads are likewise unthrottled (a `omni_listtransactions` scan
   is a cheap DoS against the backend's wallet/index). → Hardened:
   token-bucket limits per key and per source IP (suggested starting
   points, config-exposed: reads 600/min/key, broadcast 30/min/key and
   5/min/IP for unauthenticated-tier if one exists); a separate, stricter
   bucket for `sendrawtransaction` with a minimum-fee sanity check
   (decode the transaction, estimate vsize locally, reject if its fee
   rate is below the backend's `minrelaytxfee` — the proxy can ask the
   backend once and cache); global concurrency cap and per-request
   deadline so slow backends cannot accumulate handlers (the current
   code's 10-retry backoff, with no client timeout, makes this worse:
   one stuck request can occupy a handler for minutes, and retries of a
   broadcast are sloppy even if re-sending identical bytes is mostly
   idempotent).
4. **Prefix allowlist is not an allowlist.** `strings.HasPrefix(method,
   "omni_get")` admits every current *and future* `omni_get*` method —
   including wallet-sensitive ones such as `omni_getwalletbalances` and
   `omni_getallbalancesforaddress` against the *backend operator's own
   wallet*, and `gettransaction` (a wallet RPC in Core) is whitelisted
   outright. → Hardened: exact-match allowlist, enumerated below;
   wallet-scoped methods are never proxied; the backend node runs with
   its wallet disabled or empty, as defence in depth.
5. **No ZMQ story.** `whitelist_proxy.go` contains no ZMQ at all, yet
   OBD's documented configuration points `zmqpubrawblock` and
   `zmqpubrawtx` at the proxy host — in the OmniLAB deployment some other
   component re-publishes them, unauthenticated (ZMQ has no auth in this
   stack), and `maintained` itself ships no Omni-specific ZMQ topics
   (nothing under `src/omnicore/` publishes ZMQ; consumers use the Core
   base's raw block/tx topics and decode Omni themselves). → Hardened:
   the proxy host runs a separate, read-only ZMQ re-publisher bound to
   the same client-auth boundary as far as ZMQ allows (CURVE if clients
   support it, otherwise a private network segment / WireGuard only —
   never a public port), republishing only `rawblock` and `rawtx`
   topics, with per-topic rate caps and a slow-consumer drop policy.
6. **Smaller items.** Batch JSON-RPC arrays fail to parse (single-object
   unmarshal) — specify: reject batches explicitly rather than by
   accident. No request logging discipline (upstream errors are returned
   as bare 500s — keep that, it leaks nothing, but log method + key id +
   latency server-side). No health/ready endpoint separation. No
   response-size cap (a `getblock` verbosity-2 response is megabytes;
   cap or stream with a limit).

**Hardened proxy — concrete spec (original design baseline; see implementation status below).**

> **Implementation status (19 Dec 2026).** This section is the original design
> baseline. The maintained implemented allowlists live in
> [`rust/crates/mastercoin-proxy/src/allowlist.rs`](../../rust/crates/mastercoin-proxy/src/allowlist.rs):
> `READ_ALLOWLIST` has 43 exact-match methods (including `estimatesmartfee` and
> the later NFT, MetaDEx/DEx, DAC-voting, MCQR-recovery, and crowdsale/grant
> reads), and `BROADCAST_ALLOWLIST` is `["sendrawtransaction"]` only;
> `omni_sendrawtx` is explicitly rejected (covered by the forbidden-method test
> in `allowlist.rs`). Where the baseline text below differs, `allowlist.rs` is
> authoritative.

- *Shape:* one Go (or Rust) process, three listeners: `:8332` JSON-RPC
  over HTTPS (read+broadcast, key-authed), an optional read-only HTTPS
  port with its own cheaper keys, and the ZMQ re-publisher on a private
  interface. Backend: one `omnicored` (`maintained`), wallet disabled,
  `txindex=1`, RPC bound to loopback.
- *Read allowlist (exact match):* `getblockchaininfo`, `getnetworkinfo`,
  `getbestblockhash`, `getblockhash`, `getblockheader`, `getblock`,
  `getrawtransaction`, `gettxout`, `getmempoolinfo`, `estimatesmartfee`
  (note: this baseline list added `estimatesmartfee`; its absence from the
  original stock proxy whitelist is why §3 lists fee estimation as broken
  through the stock proxy),
  `omni_getinfo`, `omni_getproperty`, `omni_listproperties`,
  `omni_getbalance`, `omni_getallbalancesforaddress`,
  `omni_getallbalancesforid`, `omni_gettransaction`, `omni_getpayload`,
  `omni_listtransactions`, `omni_listblocktransactions`,
  `omni_listblockstransactions`, `omni_getactivations`,
  `omni_getcurrentconsensushash`.
- *Broadcast allowlist (baseline design; implemented narrower):*
  `sendrawtransaction`, and `omni_sendrawtx` (rpctx.cpp:161) for callers
  who build Omni transactions with the createrawtx family against their
  own node and only need relay. Nothing else that moves funds is ever
  proxied: all `omni_send*` wallet RPCs stay backend-local. The implemented
  proxy allowlists only `sendrawtransaction`; `omni_sendrawtx` is explicitly
  rejected (`allowlist.rs`).
- *Config sketch:*

  ```yaml
  listen: 0.0.0.0:8332
  tls: { cert: /etc/omniproxy/tls.crt, key: /etc/omniproxy/tls.key }
  backend: { url: http://127.0.0.1:8332, rpc_auth_file: /etc/omniproxy/backend.rpcauth }
  keys:
    - id: obd-node-1
      hash: "<sha256 of key>"
      classes: [read, broadcast]
      rate: { read_per_min: 600, broadcast_per_min: 30 }
  limits: { request_bytes: 1048576, response_bytes: 8388608, deadline_ms: 10000, max_inflight: 64 }
  broadcast: { min_fee_rate_sat_vb: 1, max_tx_bytes: 100000 }
  zmq: { bind: wg0, topics: [rawblock, rawtx], max_msg_per_sec: 200 }
  ```

  (Request cap tightened from the stock 4 MB to 1 MB: the largest
  legitimate request is a `sendrawtransaction` of a ≤100 kvB transaction,
  hex-encoded ≈ 200 kB.)
- *Failure behavior:* unknown method → JSON-RPC error -32601, not 500;
  over quota → 429 with `Retry-After`; oversized → 413 (keep the stock
  behavior); backend down → 502 after one attempt for reads, **zero
  retries for broadcast** (the caller owns retry semantics); malformed
  JSON → -32700. All errors logged with key id, never with key material
  or full transaction hex above debug level.

### 2(b) Offline Class C tx-builder with P2SH-SegWit inputs and `omni_funded_send`

**What exists today.**

- *Payload construction, offline:* OBD's Go `omnicore` package ports the
  payload creators (`OmniCreatePayloadSimpleSend` and the type 7
  equivalent are quoted in OmniBOLT-03 from
  `obd/omnicore/rpcpayload.go`), and OmniJ (Java) ships a maintained-shape
  equivalent: `ClassCEncoder` builds the OP_RETURN output and assembles a
  transaction with a reference output
  (<https://www.omnilayer.org/OmniJ/apidoc/foundation/omni/tx/ClassCEncoder.html>).
  OmniLAB's DebuggingTool is *not* this: it is a Lightning/OBD debugging
  GUI with a JS SDK, last committed August 2022 — useful for channels,
  not a general Omni tx builder.
- *Assembly against a node:* `maintained` itself has the full raw-tx
  family — `omni_createpayload_*`, then `omni_createrawtx_input`,
  `omni_createrawtx_opreturn`, `omni_createrawtx_reference`,
  `omni_createrawtx_change`, `omni_createrawtx_multisig`
  (all in `src/omnicore/rpcrawtx.cpp`) — the documented flow in the
  upstream wiki ("Use the raw transaction API to create a Simple Send
  transaction",
  <https://github.com/OmniLayer/omnicore/wiki/Use-the-raw-transaction-API-to-create-a-Simple-Send-transaction>).
  These run on any node, including one with no wallet and no funds, so
  "online assembly, offline signing" needs no new code.
- *The funded-send shortcut:* `omni_funded_send`
  (`src/omnicore/rpctx.cpp:64`) builds and sends a simple send where the
  token sender's own BTC is consumed first and a separate **fee address**
  tops up and receives change. It is a wallet RPC: it signs with the
  node's keys. It cannot be used by a truly offline signer — its role in
  this workflow is the *online* variant (below).

**What is missing.** A single maintained tool that does payload +
assembly + signing in one offline place, with Omni's dust rules built
in. Everything else is composition of the pieces above. The workflow
below is the spec for that composition; steps 1–4 are offline, step 5 is
the only network step, through the §2(a) proxy.

**Workflow (offline-first variant).**

1. *Fetch UTXO snapshot (online, read-only, via §2(a) proxy):*
   `listunspent` equivalent for the sender and fee addresses — through
   the proxy this is `gettxout` per candidate outpoint, or a read key
   with `omni_getallbalancesforaddress` + the caller's own indexer.
   Record: outpoints, amounts, and the Omni balance
   (`omni_getbalance`).
2. *Build the payload (offline):* Class C simple send = marker `omni` +
   version(2) + type(2) + property(4) + amount(8) = 20 bytes of data,
   OP_RETURN output 31 bytes (size.py). Use the OmniJ encoder or a port
   of `src/omnicore/createpayload.cpp`'s `CreatePayload_SimpleSend`;
   verify against `omni_createpayload_simplesend` on any node when
   available (the payload for property 2, amount 0.1 is the wiki's test
   vector `00000000000000020000000000989680`).
3. *Assemble the unsigned transaction (offline):*
   - Inputs: the sender's P2SH-P2WPKH (`3...`) UTXOs. Why this input
     type: on `maintained` mainnet, witness inputs are never valid for
     Omni (`WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK`, rules.cpp:246,
     with the comment at rules.cpp:245), but a P2SH-P2WPKH input is a
     *P2SH* input as far as Omni's input-type check is concerned, so
     wrapped SegWit is the cheapest mainnet-legal input (197 vB modeled,
     vs 257 vB P2PKH). If the sender's BTC is short, add fee-address
     inputs — this is exactly `omni_funded_send`'s funding rule,
     reimplemented offline: sender inputs first, fee inputs for the
     remainder, change to the fee address.
   - Outputs, in order: OP_RETURN payload output (0 sat); reference
     output to the recipient at the Omni dust amount (step 4); change.
   - Fee: vsize from size.py's model for the chosen input set, at the
     builder's target rate, with the §2(a) proxy's minimum as a floor.
4. *Dust discipline (from the maintained tree, not folklore):* every
   non-OP_RETURN output the Omni parser must see — reference output, and
   each recipient output in a multi-output build — must carry at least
   `OmniGetDustThreshold(scriptPubKey)` = 3 × `GetDustThreshold(...)`
   (`src/omnicore/script.cpp:30-34`). The wallet builder uses exactly
   this as the default reference amount when none is given
   (`src/omnicore/wallettxbuilder.cpp:98-99`). At the node's 3,000
   sat/kvB relay setting that is 1,620 sat for a P2SH-P2WPKH output
   (size.py dust table). An output below threshold is not "cheap", it is
   non-standard and unrelayable.
5. *Sign (offline):* BIP143 signing for the P2SH-P2WPKH inputs
   (scriptCode = the P2WPKH script), legacy sighash for any P2PKH fee
   inputs. The signer never sees a network.
6. *Broadcast (the only online step):* `sendrawtransaction` through the
   §2(a) proxy with a broadcast-class key — or, on the signer's own node,
   `omni_sendrawtx` (rpctx.cpp:161), which additionally sanity-parses
   the Omni payload before relay. Confirm with `omni_gettransaction`.

**Online variant.** Where the keys already live on a node, skip steps
2–5: `omni_funded_send(from, to, property, amount, feeAddress)`
(rpctx.cpp:64-82) does the whole thing in one call, with the same
funding rule (sender's BTC first, fee address tops up and takes change).
The offline workflow exists for keys that must *not* live on a node;
the two must produce byte-identical dust and output ordering so a
transaction built either way parses identically.

**Deliverable shape:** a small CLI (`mastercoin-tx build-send`) wrapping
steps 2–4 with the payload encoders ported from `createpayload.cpp`
semantics and tested against the node's `omni_createpayload_*` outputs
as golden vectors, plus a `--funded-by` flag implementing the
funded-send input rule. No consensus code, no new RPCs.

---

## 3. Track 3 — regtest feasibility of OBD against `maintained`

Method: the left column is what OBD/OmniBOLT actually requires, taken
from OmniBOLT-03, the OBD README, and OBD's own RPC client code
(`experimental/tracker/rpc/omniclient.go` in `omnilaboratory/obd`,
inspected directly). The middle columns are verified from the
`maintained` tree in this branch: RPC existence from
`src/omnicore/rpc*.cpp`, activations from `src/omnicore/rules.cpp`
(mainnet constructor from line 227, testnet from 278, regtest from 328).
No node was built or run for this section; it is a source-verified
matrix, as specified for this track.

### 3.1 RPCs OBD expects

| RPC | Used by | On `maintained`? | Notes |
| --- | --- | --- | --- |
| `getblockchaininfo`, `getbestblockhash`, `getblockhash`, `getblock`, `getblockheader`, `getrawtransaction`, `gettxout` | LND chain backend (btcd-style) via proxy | Yes (Core base) | All in the stock proxy whitelist |
| `sendrawtransaction` | Chain backend broadcast | Yes | Whitelisted by the stock proxy — see §2(a) for why that is a problem unhardened |
| `estimatesmartfee` | LND fee estimation | Yes (Core base) | **Not in the stock proxy whitelist** → fee estimation through the stock proxy fails/falls back; fixed in §2(a)'s allowlist |
| ZMQ `zmqpubrawblock`, `zmqpubrawtx` | OBD start config (`--omnicoreproxy.zmqpubrawblock=…`) | Yes (Core base topics) | `whitelist_proxy.go` has **no ZMQ component**; the OmniLAB deployment serves these from something else, unauthenticated |
| `omni_getinfo` | Tracker client | Yes (`rpc.cpp`) | Prefix-allowed by stock proxy |
| `omni_getbalance`, `omni_getallbalancesforaddress` | Node + tracker | Yes | Prefix-allowed (`omni_get*`) |
| `omni_listproperties`, `omni_getproperty` | Node + tracker | Yes | |
| `omni_gettransaction`, `omni_listtransactions` | Tracker | Yes | |
| `omni_createpayload_simplesend` | Tracker (payload building) | Yes (`rpcpayload.cpp`) | OBD also carries its own Go port; either path works |
| `omni_createrawtx_opreturn`, `omni_createrawtx_reference`, `omni_createrawtx_change` | Tracker (raw assembly) | Yes (`rpcrawtx.cpp`) | |
| `omni_send` | Tracker (wallet send) | Yes (`rpctx.cpp:213`) | Wallet RPC — only against OBD's own node, never through a public proxy |
| `omni_sendissuancefixed`, `omni_sendissuancemanaged`, `omni_sendgrant`, `omni_sendrevoke` | Tracker (test-asset issuance; OBD's regtest flow issues asset id 2147483651 per its README) | Yes (`rpctx.cpp`) | Regtest activations for issuance are all 0 (below) |

RPC verdict: **all 25 RPCs OBD calls (16 `omni_*` + 9 chain) exist on
`maintained`.** The two integration breaks are at the proxy layer, not
the node: missing `estimatesmartfee` and missing ZMQ in
`whitelist_proxy.go`.

### 3.2 Transaction types and activations

| Requirement | Mainnet (`rules.cpp`) | Regtest (`rules.cpp`) | Verdict |
| --- | --- | --- | --- |
| Type 0 simple send (`omnicore.h:54`), funding + single-output settlements | `MSC_SEND_BLOCK = 249498` (line 251) — active | `= 0` (line 350) | Works both |
| **Type 7 Send-to-Many (`omnicore.h:59`), commitment + HTLC transactions with 2–3 outputs (OmniBOLT-03)** | `MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK` (line 262) | `= 0` (line 362) | **Works on regtest; impossible on mainnet** |
| Type 50/51 issuance (fixed/variable), for test assets | `MSC_SP_BLOCK = 297110` (line 252) — active | `= 0` (line 352) | Works both |
| Types 55/56 grant/revoke (managed issuance) | under `MSC_MANUALSP_BLOCK = 323230` — active | `= 0` | Works both |
| 2-of-2 **P2SH** channel funding output | `SCRIPTHASH_BLOCK = 322000` (line 242) — active | `= 0` | Works both |
| Class C OP_RETURN ≤ 83 bytes incl. marker | `MAX_OP_RETURN_RELAY = 83` (`src/script/standard.h:39`); OmniBOLT-03 enforces the same 83 in its own encoder | Same (relay policy, all networks) | Works both; a type 7 payload for 3 outputs is 40 bytes of data incl. marker (size.py's `send_to_many_data_len(3)`), comfortably inside |
| Witness inputs/outputs | `WITNESS_V0/V1_BLOCK = NEVER_ACTIVATED_BLOCK` (lines 246-247) | `= 0` (lines 346-347) | **Not a blocker:** OmniBOLT uses P2SH throughout, by design. (It *is* why OBD cannot use P2WSH channels against Omni — and why §2(b) specifies wrapped, not native, SegWit) |
| Types 40 (bet) / STO v1 | n/a to OBD | `MSC_BET_BLOCK` and `MSC_STOV1_BLOCK = NEVER_ACTIVATED_BLOCK` **even on regtest** (lines 357-358) | Not required by OBD; noted because "regtest = everything on" is false on this tree |

### 3.3 Track 3 verdict

- **Works on regtest: the complete OBD flow.** Issuance of a test asset,
  P2SH channel funding via type 0, RSMC/HTLC commitment transactions via
  type 7, breach remedy, and the tracker RPC set — every prerequisite is
  present and active under regtest parameters. This matches OBD's own
  positioning: its quick start, its Polar/Docker tooling, and its faucet
  are all regtest/testnet (testnet parameters also set
  `MSC_SEND_TO_MANY_BLOCK = 0`, line 312).
- **Breaks on mainnet at exactly one consensus gate:** type 7. It is not
  a long list of incompatibilities; it is one line,
  `rules.cpp:262`. That precision cuts both ways — it makes the regtest
  demo fully representative, and it makes the mainnet conversation
  exactly one activation decision, which belongs to the Omni
  maintainers' process and is **not** recommended by this evaluation on
  OmniBOLT's behalf (§1.6: the implementation that would use it is not
  safe to run).
- **Breaks at the proxy layer regardless of network:** fee estimation
  (`estimatesmartfee` absent from the whitelist) and ZMQ notification
  delivery (no ZMQ in `whitelist_proxy.go`, while OBD's chain backend is
  configured to consume `zmqpubrawblock`/`zmqpubrawtx` from the proxy
  host). Anyone reproducing the OmniLAB regtest setup against the stock
  proxy will hit these two first; §2(a)'s spec closes both.

---

## Sources and verification notes

In-tree (this branch, `maintained` @ `53dded5fd`): `src/omnicore/rules.cpp`
(lines cited inline), `src/omnicore/omnicore.h:54,59`,
`src/omnicore/script.cpp:30-34`, `src/omnicore/wallettxbuilder.cpp:98-99`,
`src/omnicore/rpctx.cpp:64,161,213`, `src/omnicore/rpc.cpp`,
`src/omnicore/rpcpayload.cpp`, `src/omnicore/rpcrawtx.cpp`,
`src/script/standard.h:39`. PR #12 branch
(`cursor/mastercoin-layer-design-e10b`): `doc/mastercoin/{DESIGN,LAYER-NOTE,FEES}.md`,
`contrib/mastercoin/size.py` (executed; its tables are the source of the
197 vB baseline and the dust figures).

External, inspected directly: `omnilaboratory/OmniBOLT-spec`
(OmniBOLT-03 in full), `omnilaboratory/obd` (README; `experimental/tracker/rpc/omniclient.go`),
`omnilaboratory/lnd` branch `obd` (`build/version.go` = 0.14.2;
`go.mod` btcd pin; last commits 2023-08), `omnilaboratory/omnicore-proxy`
(`whitelist_proxy/whitelist_proxy.go` in full),
`omnilaboratory/DebuggingTool` (last commit 2022-08-14). Upstream LND
v0.21.x currency: Lightning Labs release posts (v0.20 launch,
<https://lightning.engineering/posts/2025-12-03-lnd-0.20-launch/>;
v0.21.8 notes, November 2026). RGB / Taproot Assets / Ark behaviour is
taken from PR #12's documents and their cited sources (RGB v0.12 note,
Taproot Assets overview/FAQ, Bitcoin Optech's Ark topic) rather than
re-derived.

Not verified, and marked where used: OBD's channel-reserve policy
(upstream LND's 1% assumed, §1.4); Ark minimum VTXO sizes (operator
policy, §1.4); all amortized fee rows are model outputs under stated
sharing assumptions, not measurements of live transactions on any of
these systems.
