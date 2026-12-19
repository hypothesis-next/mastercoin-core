# Bets and CFDs — design spec sketch

> **SUPERSEDED** by [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md):
> bets/CFDs are L2-only Adaptor-Signature DLCs; L1 Type 40
> (`FEATURE_BETTING`, `MSC_BET_BLOCK`) is permanently retired. This file is
> kept as historical context only.

**Status:** Design sketch only. No implementation. This document codifies
WHITEPAPER-AUDIT.md item 7 (bets / CFDs & prediction markets, **MISSING —
stub, never-activated**) so an implementation job can be written against
it.

**Scope note:** Pegged currencies are out of scope; they are undecided in
issue #38 and nothing here depends on them.

## Where the design stands today

Unlike rate limits (audit item 3), betting already has activation
plumbing reserved:

- `MSC_TYPE_OFFER_ACCEPT_A_BET = 40` in the `TransactionType` enum
  (`src/omnicore/omnicore.h`).
- A consensus-table row for type 40 gated by `MSC_BET_BLOCK`
  (`src/omnicore/rules.cpp`), and a `FEATURE_BETTING` feature id with
  full `ActivateFeature` / `DeactivateFeature` / description arms in
  `rules.cpp` (feature name: "Bet transactions").
- But `MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK` on **every** network —
  mainnet, testnet and regtest (rules.cpp) — so the type cannot even be
  exercised in tests today.
- There is no interpreter arm for type 40 in
  `CMPTransaction::interpret_Transaction()` (`src/omnicore/tx.cpp`), no
  bet state, and no RPC. The whitepaper's bet/CFD market was never
  built; only the activation slot was reserved.

The mechanism sketched here is the one the whitepaper describes and the
one the codebase's existing patterns support: **an escrow pattern in
which both counterparties lock margin into protocol-held reserve state,
and a data feed acts as the settling third party** — the feed publishes
the outcome, and consensus applies a payout formula. No new trusted
party is introduced: the feed is trusted exactly for the fact it
publishes, and both sides opt into that trust when they accept the bet.

## 1. Roles and lifecycle

- **Maker:** creates a bet offer (type 40 in its offer role; see §6 on
  the type registry) naming the feed, the settlement condition, the
  settlement block, and their side's terms, and locks their margin.
- **Taker:** accepts the offer on the stated terms and locks matching
  margin. The bet is live when the taker's acceptance confirms.
- **Feed:** the referenced data feed (§4) publishes the settling value.
  The feed operator never holds funds; margin sits in protocol reserve
  state (see §2), not at any address the feed controls.
- **Settlement:** at/after the settlement block, once the feed value for
  the settlement point is on record, any participant (or either
  counterparty) triggers settlement with a settle transaction; consensus
  computes the payout from the recorded value and the formula in §3 and
  releases the reserves. Settlement is deterministic from chain state —
  the trigger transaction carries no discretion.
- **Timeout:** if no feed value is on record by the deadline in §5, the
  bet unwinds by refund.

Bet states: `OFFERED → LIVE → SETTLED` or `LIVE → REFUNDED`; an
unaccepted offer can be cancelled by the maker, releasing their margin
in full (cancellation follows the MetaDEx cancel pattern,
`interpret_MetaDExCancel*` in `tx.cpp`).

## 2. Margin and escrow mechanics

- On offer and on acceptance, each side's stake is moved from `BALANCE`
  into a new reserve tally type (working name `BET_RESERVE`, added to
  the `TallyType` enum in `src/omnicore/tally.h` alongside
  `SELLOFFER_RESERVE`, `ACCEPT_RESERVE` and `METADEX_RESERVE`). This is
  the escrow: funds in a reserve tally are not spendable, not
  transferable, and are released only by the settlement/refund paths in
  consensus code — the same pattern the DEx already uses for accepted
  offers (`interpret_AcceptOfferBTC`, `tx.cpp`), extended from BTC-trade
  escrow to a two-sided token escrow.
- Both sides stake in the **same property** (the bet's settlement
  property). Cross-property bets are out of scope for v1.
- Bet state (parties, feed reference, condition, stakes, settlement
  block, state) is protocol state, persisted with the other trade state
  (the natural neighbours are `src/omnicore/dbtradelist.cpp` /
  `mdex.cpp` state and the `persistence.cpp` state files) and rebuilt
  deterministically on reparse.
- A bet is identified by the transaction id of its offer; acceptance,
  settlement and refund transactions reference that id, following how
  DEx accepts reference offers today.

## 3. Bet terms and payout

### 3.1 The simple bet

Offer parameters:

| Field | Meaning |
| --- | --- |
| settlement property id | Property both sides stake in. |
| maker stake | Amount the maker locks (smallest units). |
| taker stake | Amount the taker must lock to accept. Stakes need not be equal — the ratio *is* the odds. |
| feed reference | Identifies the feed and the series within it (§4). |
| condition | A threshold comparison over the feed value at the settlement point: `value >= threshold` (maker wins) or `value < threshold` (taker wins) — a binary outcome. Richer condition grammars are out of scope for v1. |
| threshold | The comparison value, in the feed's published units (§4). |
| settlement block | The block whose feed value settles the bet (the first feed publication at or after this height; see §4). |

Payout on settlement (winner-takes-the-pot, the whitepaper formula):

- If the condition holds, the maker receives `maker stake + taker stake`
  (minus any fee, §7); otherwise the taker receives the whole pot.
- There is no partial payout in the simple bet: the outcome is binary
  and the pot is indivisible between the two outcomes.

### 3.2 The CFD variant

A contract for difference is the same escrow with a **continuous**
payout instead of a binary one:

- Terms add: a **reference value** (the feed value at bet start, taken
  from the feed's publication at acceptance), a **notional exposure**
  and a **leverage factor** (bounded by OPEN-3), from which each side's
  required margin is derived.
- At settlement, let `move = (settle_value - reference_value) /
  reference_value`. The long side's profit is `notional * move`, capped
  at the short side's locked margin; the short side's profit is the
  mirror image. Payouts release reserves accordingly: each side gets
  back its own margin plus its profit (or minus its loss).
- **Liquidation band:** if, at any feed publication *before* the
  settlement block, the running loss of either side reaches its locked
  margin (i.e. the position would owe more than it locked), the CFD is
  liquidated at that publication: the exhausted side's margin goes to
  the other side and the contract closes early. This check is applied
  by consensus when feed publications are processed, not by either
  party's action — neither side can dodge liquidation by inaction, and
  neither can force it early.
- Integer arithmetic only, in the feed's published units and the
  property's smallest units, with the rounding rule (round against the
  winning side, i.e. the pot never pays out more than was locked) fixed
  in the implementation spec. No floating point anywhere in settlement,
  mirroring the existing MetaDEx price-math discipline.

## 4. Minimal feed semantics required (the feeds dependency)

Data feeds as a system are only **PARTIAL** (WHITEPAPER-AUDIT item 8):
AnyData (type 200, `interpret_AnyData` in `tx.cpp`, mainnet-activated
from block 0) can carry arbitrary payloads, but there are no feed
semantics — spec types 30/31 (Register a Data Stream / Publish Data)
were never implemented, and type 31 was repurposed as
`MSC_TYPE_NOTIFICATION`.

This design does **not** assume a full feeds system. It requires exactly
the following minimal semantics, which a feeds design must provide (or
which the bets implementation must provide narrowly for itself, marked
OPEN-5):

- **F1 — Named, owned series.** A feed is identified by (publisher
  address, series identifier). Only the publisher address can publish
  values for its series. (Registration may be a first-publication claim
  or an explicit registration transaction; the bets design does not
  care which, but the identity rule is not optional.)
- **F2 — Timestamped-by-height values.** A publication records an
  integer value (with a fixed, series-declared scale) effective at its
  confirmation height. Settlement reads "the first publication at or
  after the settlement block" (or the last one at or before it — the
  choice must be one rule, stated here as: **first at or after**).
- **F3 — Immutability.** A publication, once confirmed, cannot be
  edited or retracted. A publisher who wants to correct a value
  publishes a new one; settlement uses the F2 rule, so corrections
  after the settlement point do not rewrite settled bets.
- **F4 — Liveness bound.** Publications are expected at a series-
  declared cadence; §5's refund path is defined in terms of a missed
  settlement, so the bets layer needs no liveness guarantee from the
  feed beyond what the timeout already handles.
- **Not required:** no feed registration fees, no feed reputation or
  staking, no multi-publisher aggregation/median, no feed discovery
  RPCs. Those belong to a feeds design proper (audit item 8), not to
  the minimum bets need.

Until F1–F3 exist in some form, bets cannot activate: a bet whose
settling value anyone can publish, or whose publisher can rewrite
history, is not an escrow with a third-party settler — it is a gift
mechanism for the publisher.

## 5. Timeout / no-settlement refund

- If no qualifying feed publication (per F2) exists by
  `settlement block + REFUND_WINDOW` (OPEN-2), either counterparty may
  send a refund transaction; consensus returns each side's full locked
  margin to its `BALANCE` (minus no fee — §7) and closes the bet as
  `REFUNDED`.
- If a qualifying publication exists, the refund path is closed:
  settlement is the only exit. Neither side can use the timeout to
  escape a bet whose outcome is already determined but not yet settled.
- An offer that is never accepted expires after the same style of
  window from its offer block (maker may cancel earlier, §1); expiry
  releases the maker's margin automatically on the cancel/expiry
  transaction.

## 6. Type registry note

Type 40 (`MSC_TYPE_OFFER_ACCEPT_A_BET`) is a single registry entry whose
spec name covers "offer/accept a bet". This sketch needs four lifecycle
actions (offer, accept, settle, refund/cancel). Two ways to map them,
to be settled in the implementation spec (OPEN-4):

- **(a) Sub-actions of type 40:** one transaction type, an action field
  discriminating offer / accept / settle / refund — fewest registry
  changes, follows the single-type style of the MetaDEx cancels less
  closely.
- **(b) Sibling types:** allocate further types from the spec's free
  registry space for accept / settle / refund, each with its own
  consensus-table row under the same `MSC_BET_BLOCK` gate — closer to
  how DEx separates offer (20) from accept (22).

Either way, all bet transactions share the one activation gate:
`FEATURE_BETTING` / `MSC_BET_BLOCK`, which already exists (§0). The
activation work is therefore: set real heights per network (regtest
first, then testnet; mainnet only by a later, separate decision), not
new machinery. Deactivation via `FEATURE_BETTING` must specify what
happens to live bets; the sketch position is that deactivation stops
new offers/acceptances but live bets still settle or refund to
completion — escrowed funds are never stranded by a feature switch.

## 7. Fees

- **Bitcoin transaction fees:** paid by whoever sends each lifecycle
  transaction, as everywhere else in the layer. Unremarkable.
- **Protocol fee on settlement:** the sketch takes **no protocol fee**
  in v1. The layer's fee machinery is itself never-activated on mainnet
  (`FEES_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`, rules.cpp) and the fee
  cache exists (`src/omnicore/dbfees.cpp`), so a settlement fee is
  *possible* later, but coupling bets to a second never-activated
  feature would block both. If a fee is adopted later it must be taken
  from the winner's payout only, at a rate fixed in the offer terms so
  both sides price it in before accepting. OPEN-6.
- **Feed compensation:** none in-protocol. If a feed charges, it does so
  off-protocol; the bets layer neither collects nor verifies it.
- **Refunds are fee-free** at the protocol level (§5): a counterparty
  whose feed failed to publish should not pay a protocol fee for the
  privilege of getting their own margin back.

## 8. RPC surface (sketch)

Following `omni_send*` / `omni_get*` conventions in
`src/omnicore/rpctx.cpp`, with raw-payload counterparts in
`rpcrawtx.cpp` / `createpayload.cpp`:

- `omni_sendbetoffer(fromaddress, feed..., condition, threshold,
  settlementblock, makerstake, takerstake, propertyid)`
- `omni_sendbetaccept(fromaddress, bettxid)` — locks the taker stake
  stated in the offer.
- `omni_sendbetsettle(bettxid)` / `omni_sendbetrefund(bettxid)` —
  callable by either counterparty (settle: by anyone; the payout is
  determined by state, not by the caller).
- `omni_getbet(bettxid)` — parties, terms, state, locked amounts, and
  (once settled) the settling feed value and payout.
- `omni_listbets(address)` — open offers and live bets involving an
  address.

## 9. Edge cases

- **Feed publishes exactly at the threshold:** the condition is
  `>=` as stated in the offer; ties go to the side the condition names.
  No ambiguity is left to implementation.
- **Feed never registered / wrong publisher:** a publication from any
  address other than the feed's publisher is not a publication (F1) and
  does not settle or block refund.
- **Settlement attempted before the settlement block:** invalid; the
  settle transaction is ignored.
- **Both settle and refund in the same block:** block order decides,
  but the §5 rule (refund closed once a qualifying publication exists)
  means a refund after the settling publication is invalid regardless
  of order within the block.
- **Reorg across the settlement point:** bet state is derived state;
  settlement is recomputed on reparse from the same F2 rule, so a reorg
  that changes which publication is "first at or after" changes the
  outcome deterministically — the same exposure every Omni feature has
  to reorgs, not a new one.
- **Dust / indivisible properties:** stakes are in smallest units;
  CFD payout rounding (§3.2) guarantees the pot is conserved exactly.
- **One party is a rate-limited address** (RATE-LIMITED-ADDRESSES.md):
  locking margin is a reserve move of the kind that spec counts as a
  spend at reserve time; a marked address whose window budget is
  exhausted cannot enter a bet until budget frees. The two features
  compose without special-casing.
- **Maker == taker (self-acceptance):** invalid. A bet against oneself
  is a fee-free transfer loophole and a state-spam vector.

## 10. Open decisions (Antony's — not decided here)

- **OPEN-1: Binary bets only in v1, or CFDs in v1 too?** This sketch
  specifies both; shipping binary first and CFDs second is the lower-
  risk path. *Not decided.*
- **OPEN-2: Refund window length** after the settlement block
  (discussion range: 144–4032 blocks). *Not decided.*
- **OPEN-3: CFD leverage cap** (discussion range: 1×–10×) and whether
  leverage is a per-bet term or a protocol constant. *Not decided.*
- **OPEN-4: Type mapping** — sub-actions of type 40 vs sibling types
  (§6). *Not decided.*
- **OPEN-5: Feeds dependency** — wait for a feeds design (audit item 8)
  to supply F1–F3, or build the minimal F1–F3 semantics inside the bets
  implementation and let a later feeds design generalize them?
  *Not decided.*
- **OPEN-6: Protocol settlement fee** — none in v1 per §7; whether a
  later fee (and its rate/range) is wanted at all. *Not decided.*

## 11. Implementation outline (for the follow-up job, not this one)

1. `tally.h`: add the `BET_RESERVE` tally type.
2. `tx.cpp`: interpreter arm(s) for type 40 (and any sibling types per
   OPEN-4) in `interpret_Transaction()`, following the DEx/MetaDEx
   interpreter and reserve patterns.
3. Bet state store alongside `dbtradelist` / `mdex` state, wired into
   `persistence.cpp`.
4. Minimal feed semantics F1–F3 (per OPEN-5).
5. `rules.cpp`: set per-network `MSC_BET_BLOCK` heights (regtest
   first); no new feature machinery is needed — `FEATURE_BETTING`
   already exists.
6. `rpctx.cpp` / `rpcrawtx.cpp` / `createpayload.cpp`: the §8 RPCs and
   payload constructors.
7. Functional tests in the style of `test/functional/omni_*.py`:
   offer → accept → feed publishes → settle pays by formula; timeout
   refund; CFD liquidation at the margin band.
