# Rate-limited addresses — design spec sketch

> **SUPERSEDED** by [design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md):
> the Stage 1 implementation-ready L1 design for `FEATURE_RATELIMIT = 24`,
> Types `12` and `14`. This file is kept as prior-art history only.

**Status:** Design sketch only. No implementation. This document codifies
WHITEPAPER-AUDIT.md item 3 (rate-limited addresses, **MISSING — never
implemented**) so an implementation job can be written against it.

**Scope note:** Pegged currencies are out of scope here and everywhere in
this revival round; they are undecided in issue #38.

## Where the design stands today

The registry placeholder is all that exists:

- `MSC_TYPE_RATELIMITED_MARK = 12` in the `TransactionType` enum
  (`src/omnicore/omnicore.h`) and a display string, `"Rate-Limiting"`, in
  `mastercore::strTransactionType` (`src/omnicore/tx.cpp`).
- The Omni Protocol Specification's companion type **14 (Remove Rate
  Limitation)** has **no enum entry at all** — adding
  `MSC_TYPE_RATELIMITED_REMOVE = 14` is part of this design, not an
  existing fact.
- There is no `interpret_` function for either type in
  `CMPTransaction::interpret_Transaction()` (`src/omnicore/tx.cpp`), no
  consensus-table row in `src/omnicore/rules.cpp`, and no RPC in
  `src/omnicore/rpctx.cpp`. A rate-limit transaction sent today is not
  interpreted.

The mechanism itself needs no new cryptography and no new state machine
family: it is a **parser state rule** layered on state the parser already
maintains — per-address, per-property balances and history in
`mastercore::mp_tally_map` (`CMPTally`, `src/omnicore/tally.h`,
`update_tally_map` in `src/omnicore/omnicore.cpp`).

## 1. The mark transaction (type 12)

A mark is sent **by the address it limits** (self-limitation only in v1;
see §7 for the guardian variant). Only the holder of the address's key can
reduce their own future spending rate — that is the entire security model,
and it is what makes the feature safe to offer: nobody can rate-limit
someone else's address.

Payload sketch (packet version 0, following the field style of the other
`createpayload_*` constructors in `src/omnicore/createpayload.cpp`):

| Field | Type | Meaning |
| --- | --- | --- |
| transaction type | uint16 | 12 (`MSC_TYPE_RATELIMITED_MARK`) |
| property id | uint32 | The property the limit applies to. `0` (BTC) is out of scope — the layer cannot gate Bitcoin spends. One mark covers one property; an address limits several properties with several marks. |
| cap | uint64 | Maximum amount (in the property's smallest unit) that may leave the address inside the window. `0` is invalid (a full freeze is a different, already-existing concept — property freezing, types 185/186 — and must not be smuggled in here). |
| window | uint32 | Window length in blocks. Bounds: see OPEN-2. |

Semantics:

- A mark takes effect in the block it is confirmed in.
- A second mark for the same (address, property) **replaces** the first,
  but only towards *tightening or equal* parameters while a removal is not
  pending (see §3): raising the cap or shortening the window is a form of
  removal and must go through the announce + delay flow. Lowering the cap
  or lengthening the window takes effect immediately — tightening is
  always safe to apply at once.
- The mark is per (address, property), never global per address: a user
  may want MSC uncapped and a volatile crowdsale token capped.

## 2. Rolling-window accounting

### 2.1 What counts as a spend

A spend is any consensus-level debit of the marked property from the
marked address, judged at the point the existing interpreters already
debit `BALANCE` via `update_tally_map`:

| Action | Counts? | Notes |
| --- | --- | --- |
| Simple Send (type 0) | **Yes** | The core case. |
| Send All (type 4) | **Yes** | Counts the marked property's amount; other properties in the same Send All are judged against their own marks. |
| Send To Owners (type 3), Send To Many (type 7), non-fungible sends (type 5) | **Yes** | Any transfer out is a transfer out. |
| DEx sell offer (type 20) / MetaDEx trade (types 25–28) | **Yes, at reserve time** | Moving funds into `SELLOFFER_RESERVE` / `METADEX_RESERVE` (`TallyType` in `tally.h`) removes them from the owner's free control exactly like a send; count the reserved amount when the offer/trade is placed. Cancelling an offer returns funds to `BALANCE` but does **not** refund window budget (otherwise place/cancel cycles launder the window). A completed trade is not double-counted: the reserve debit is the spend. |
| DEx accept (type 22) BTC payment leg | **Yes** for the token leg if the accepting address is marked for that property | The BTC leg is out of scope (property 0). |
| Grant / revoke (types 55/56), crowdsale purchases | **Yes** when they debit the marked address's balance of the marked property | Issuer operations are not exempt; an issuer who wants exemption does not mark the issuing address. |
| Change (Bitcoin UTXO change, reference/dust outputs) | **No** | Change is a Bitcoin-layer concept; Omni balances are account-style per address. There is no Omni "change output" to count. What looks like change at the BTC layer does not move Omni balances and must not consume budget. |
| Incoming transfers | **No** | Receipts never consume budget and never increase it. The cap is on outflow only. |
| Fees taken in the marked property (e.g. crowdsale/transfer fees debited by protocol logic) | **No** | Protocol-forced debits the owner did not initiate must not eat the owner's voluntary-spend budget; counting them would let a third party grief a marked address's budget by triggering fees. OPEN-4 records the alternative. |

### 2.2 The window

- The window is a **rolling window over blocks**: at any block `H`, the
  sum of counted spends with confirmation height in `(H - window, H]`
  must be `<= cap`.
- A transaction whose counted spend would push the rolling sum over the
  cap is **invalid** (not partially applied): the Omni transaction is
  ignored by the parser, exactly as other consensus-invalid Omni
  transactions are, and the Bitcoin transaction carrying it remains a
  plain BTC transfer. Partial fills are rejected as a design: they would
  make the applied amount depend on window state in a way wallets cannot
  predict when constructing the transaction.
- Accounting state: the parser must retain, per (address, property), the
  counted spends still inside the longest live window. The natural home
  is alongside the tally state, persisted with the existing state files
  (`src/omnicore/persistence.cpp`) and covered by the existing
  reorg/state-store cadence (`STORE_EVERY_N_BLOCK` in `omnicore.h`).
  Because windows are bounded (OPEN-2), the retained history is bounded
  too; entries older than the window are pruned at block processing.
- Reorgs: window accounting is derived state, rebuilt on reparse like
  every other tally; no special reorg rule beyond the existing
  state-store/rollback machinery.

## 3. Removal: announce + delayed effect (type 14)

Removal is the dangerous direction. A thief who steals a key for a
rate-limited address is slowed by the cap — **unless** they can remove
the limit and drain in the same move. So removal is never immediate:

1. **Announce.** The address sends type 14 (`MSC_TYPE_RATELIMITED_REMOVE`,
   new enum), naming the property. The announcement is recorded with its
   confirmation height. The limit stays fully in force.
2. **Delay.** The removal takes effect only at height
   `announce_height + REMOVAL_DELAY` (OPEN-1). During the delay the owner
   — watching their own address, as savings-wallet designs assume — can
   cancel the pending removal with a fresh mark (any mark for that
   (address, property) cancels a pending removal) or, in the
   savings-family design, escalate to a guardian (see §4).
3. **Effect.** At the delay height, if not cancelled, the mark is deleted
   and the address is un-limited for that property from that block on.
   Window history is discarded with the mark.

Rules that keep the delay meaningful:

- Re-announcing removal while one is pending does **not** restart or
  extend the clock (first announcement wins); otherwise an attacker and
  owner racing announcements create ambiguous state.
- A mark transaction that *loosens* (higher cap / shorter window) is
  treated as a removal + re-mark: it follows the same announce + delay
  path, and the loosened parameters apply only when the delay expires.
- There is no expedited removal, no authority override, and no
  alert/activation-sender shortcut. The activation senders
  (`src/omnicore/activation.cpp`) govern features, not individual
  addresses.

## 4. Interaction with the savings / reversible-send design

Rate limits and savings wallets are one wallet-safety family
(WHITEPAPER-AUDIT items 2 and 3). The commerce-primitives spec covering
savings/reversible sends had not landed when this sketch was written, so
this section pins the interaction against WHITEPAPER-AUDIT item 2
(`MSC_TYPE_SAVINGS_MARK = 10`, `MSC_TYPE_SAVINGS_COMPROMISED = 11`, enum
only) and is written to be reconciled with that spec when it lands:

- **Independent marks, cumulative effect.** An address may be both
  savings-marked and rate-limited, for the same or different properties.
  A spend must satisfy *both*: inside the rate cap/window *and* subject
  to the savings reversal window.
- **Compromised flow dominates.** A type 11 (savings compromised)
  declaration should also cancel any pending rate-limit removal for that
  address: "my key is compromised" is precisely the state in which a
  pending removal is presumed to be the thief's. This costs the honest
  owner one extra delay cycle and closes the obvious combined attack.
- **Guardians do not get a rate-limit shortcut.** Whatever guardian /
  recovery path the savings design adopts, it inherits the removal delay
  for loosening a rate limit; a guardian who could instantly un-limit
  would be a second key with strictly more power than the owner's.

## 5. RPC surface (sketch)

Following the `omni_send*` / `omni_get*` naming and the raw-transaction
split in `src/omnicore/rpctx.cpp` and `src/omnicore/rpcrawtx.cpp`:

- `omni_sendratelimitmark(fromaddress, propertyid, cap, windowblocks)`
  — wallet-built type 12, plus `omni_createpayload_ratelimitmark(...)`
  and `omni_createrawtx_ratelimitmark(...)` raw variants.
- `omni_sendratelimitremove(fromaddress, propertyid)` — type 14
  (announce; the response should state the height at which the removal
  takes effect).
- `omni_getratelimit(address, propertyid)` — mark parameters, amount
  spent in the current window, remaining budget, and any pending removal
  with its effective height. Read-only; safe to expose like
  `omni_getbalance`.

## 6. Activation path

Rate limiting is a **new feature**, so it needs a new feature id and
consensus gate, following the existing machinery rather than inventing
one:

- Add consensus-table rows in `rules.cpp` for types 12 and 14 gated by a
  new `MSC_RATELIMIT_BLOCK` parameter, defaulting to
  `NEVER_ACTIVATED_BLOCK` on **all** networks (mainnet, testnet,
  regtest) at first — mirroring how `MSC_BET_BLOCK` ships
  never-activated everywhere (rules.cpp) — then enable on regtest first
  via a real height so functional tests can exercise it.
- Add a `FEATURE_*` id for rate limiting alongside `FEATURE_BETTING`
  etc. in `rules.h`, with the `activation.cpp` switch arms
  (`ActivateFeature` / `DeactivateFeature` / feature description) that
  every existing feature has, so the feature can later be scheduled by a
  type 65534 activation transaction from the authorized senders.
- Deactivation semantics to specify at implementation time: deactivating
  the feature must not silently drop live marks; the sketch position is
  that existing marks remain enforced (they are user-protective state)
  while new marks/removals stop being accepted. Flagged here so the
  implementation job decides it explicitly rather than by accident.

## 7. Edge cases

- **Self-send** (address sends the marked property to itself): counts as
  a spend. Exempting it would let an attacker churn window semantics;
  counting it is the conservative, predictable rule. (It also cannot be
  used to *reset* the window — receipts don't restore budget, §2.1.)
- **Spend exactly at the cap:** valid (`<= cap`). One unit over: invalid.
- **Multiple inputs / multiple Omni transactions in one BTC
  transaction:** each Omni transaction is judged in order against the
  window state as updated by the earlier ones in the same block.
- **Mark and spend in the same block:** block order decides; a spend
  confirmed before the mark in the same block is not retroactively
  judged.
- **Property with divisible vs indivisible units:** cap is always in the
  property's smallest representable unit, as elsewhere in the tally code.
- **Frozen property / frozen address** (types 71/72/185/186): freezing
  and rate limiting are orthogonal; a frozen address already cannot
  spend, and unfreezing does not clear a rate mark.
- **Address reuse across ecosystems** (main/test ecosystem properties):
  marks are per property id, so ecosystems are naturally separated.
- **Very large windows:** retained-history growth is bounded by the
  window bound (OPEN-2) and by the fact that only *counted spends*, not
  all transactions, are retained.
- **The address is a multisig (P2SH) address:** nothing special — the
  mark is judged by sender address, as with activation/alert gating;
  the Bitcoin script enforces who can actually spend.

## 8. Open decisions (Antony's — not decided here)

- **OPEN-1: Removal delay.** Options: 144 blocks (~1 day), 1008 blocks
  (~1 week), or a mark-time parameter chosen by the owner within bounds.
  Longer is safer against theft, worse when the owner legitimately wants
  out. *Not decided.*
- **OPEN-2: Window bounds.** Minimum and maximum window lengths (sketch
  range for discussion: 6 to 52560 blocks) and whether a maximum cap per
  property should exist at all. *Not decided.*
- **OPEN-3: Per-property only, or an optional all-properties mark**
  (property id sentinel covering every property the address holds)?
  Per-property is the v1 sketch above; the sentinel is a convenience
  with messier accounting. *Not decided.*
- **OPEN-4: Protocol fees.** Count protocol-forced debits against the
  budget (simpler accounting) or not (the anti-griefing position taken
  in §2.1)? *Not decided.*
- **OPEN-5: Guardian-marked addresses.** May a savings guardian impose a
  rate limit on the guarded address (defensive marking by a second key),
  or is marking strictly self-only as sketched in §1? *Not decided.*

## 9. Implementation outline (for the follow-up job, not this one)

1. `omnicore.h`: add `MSC_TYPE_RATELIMITED_REMOVE = 14`.
2. `createpayload.cpp` / `createtx.cpp`: payload constructors for types
   12 and 14.
3. `tx.cpp`: `interpret_RateLimitMark` / `interpret_RateLimitRemove`
   arms in `interpret_Transaction()`, following the existing interpreter
   pattern (parse, validate, apply to tally-adjacent state); the
   spend-path check hooks where interpreters debit `BALANCE`.
4. `rules.cpp` / `rules.h` / `activation.cpp`: consensus rows, the
   `MSC_RATELIMIT_BLOCK` parameter, and the new `FEATURE_*` id.
5. `rpctx.cpp` / `rpcrawtx.cpp`: the §5 RPCs.
6. Functional tests in the style of `test/functional/omni_*.py`:
   mark → spend to cap → over-cap invalid → removal announced → spend
   still limited during delay → removal effective after delay.
