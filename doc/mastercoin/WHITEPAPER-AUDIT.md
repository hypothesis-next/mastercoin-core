# Mastercoin Whitepaper Audit — promised features vs the maintained tree

**Job:** 20261211-1310-muse-mastercoin-whitepaper-audit (REVIVAL-ROADMAP.md Phase 3, item 8)
**Tree audited:** voantony/mastercoin-core, branch `maintained` @ **abb7cace4157515efb04b1caf79eb47680225e73**
(one docs commit past ef52afb226, the head named in the roadmap; the added commit touches only the README, no code)
**Date:** 2026-12-11
**Method:** source audit of `src/omnicore/` (transaction interpreters in `tx.cpp`, type registry in
`omnicore.h`, consensus activation table in `rules.cpp`), the RPC surface in `rpctx.cpp`, and the
functional tests in `test/functional/omni_*.py`. No code was modified.

## Sources for the promised feature list

1. J.R. Willett, *The Second Bitcoin Whitepaper* (Jan 2012; v2 July 2013) — user currencies,
   distributed exchange, savings wallets with guardian reversal, rate-limited addresses,
   price feeds, bets, distributed e-commerce, shares in distributed autonomous corporations.
2. *Omni Protocol Specification* v0.5 (OmniLayer/spec, formerly the Mastercoin spec) — the
   transaction-type registry: valid types 0, 3, 20, 21, 22, 50, 51, 52, 53, 54, 55, 56, 70, and
   "to be added in future releases": 2 (Restricted Send), 10/11 (Savings), 12/14 (Rate-Limited),
   30/31 (Data Streams), 32/33 (Address Lists), 40 (Bets), 60–63 (E-commerce listings/purchases),
   100 (Child Currency).

## Summary

| # | Promised feature | Status | Activation | Evidence |
|---|---|---|---|---|
| 1 | Distributed exchange (DEx + MetaDEx) | **EXISTS** | Mainnet | rules.cpp:251,255; tx.cpp:410,445,465 |
| 2 | Savings / reversible sends | **MISSING** | Never implemented | omnicore.h:60-61 (enum only) |
| 3 | Rate-limited addresses | **MISSING** | Never implemented | omnicore.h (type 12 enum only) |
| 4 | User currencies | **EXISTS** | Mainnet | rules.cpp:252,253; tx.cpp:567,691 |
| 5 | Pegged currencies | **MISSING** | Never implemented | no `pegged` code anywhere in src/omnicore |
| 6 | Smart property & crowdsales | **EXISTS** | Mainnet | rules.cpp:252; tx.cpp:615,675 |
| 7 | Bets / CFDs & prediction markets | **MISSING** | Never-activated (all networks) | rules.cpp:80,257; omnicore.h:71 |
| 8 | Data feeds / oracles | **PARTIAL** | AnyData mainnet; feed semantics absent | tx.cpp:998; rules.cpp:259 |
| 9 | Distributed e-commerce | **MISSING** | Never implemented | spec types 60–63 have no enum entries |
| 10 | DAC / voting shares | **PARTIAL** | STO mainnet; no voting | tx.cpp:291; rules.cpp:254 |

**Counts (the ten rows above): EXISTS 3, PARTIAL 2, MISSING 5.**
Antony's prior is largely right for the trading/issuance core: the exchange, currency creation and
crowdsale machinery the whitepaper promised was built and ran on mainnet for years. The entire
"wallet safety + markets" half of the paper — savings, rate limits, bets, feeds, e-commerce — was
never built beyond registry placeholders.

## Per-feature findings

### 1. Distributed exchange (metadex) — EXISTS, mainnet-activated
Two generations, both live on mainnet. (a) The original DEx: sell offers for BTC (type 20) and
accepts (type 22) — `interpret_TradeOffer` (src/omnicore/tx.cpp:410), `interpret_AcceptOfferBTC`
(tx.cpp:445), gated by `MSC_DEX_BLOCK = 290630` (src/omnicore/rules.cpp:251); RPC
`omni_senddexaccept` (src/omnicore/rpctx.cpp:710). (b) MetaDEx: token-for-token trades (types
25–28) — `interpret_MetaDExTrade` (tx.cpp:465) plus cancel-by-price/pair/ecosystem (tx.cpp:493,521,545),
gated by `MSC_METADEX_BLOCK = 400000` (rules.cpp:255); RPC `omni_sendtrade` (rpctx.cpp:1505);
functional tests `test/functional/omni_metadexphase3.py`, `omni_metadexprices.py`,
`omni_dexversionsspec.py`, `omni_freedexspec.py`. Note: the "free DEx" fee feature
(`FREEDEX_FEATURE_BLOCK`, rules.cpp:271) is never-activated on mainnet — the exchange exists, the
fee variant does not.

### 2. Savings / reversible sends — MISSING (never implemented)
The whitepaper's guardian-reversible savings addresses exist only as registry names:
`MSC_TYPE_SAVINGS_MARK = 10` and `MSC_TYPE_SAVINGS_COMPROMISED = 11` (src/omnicore/omnicore.h:60-61)
and display strings in tx.cpp:51-52. There is no `interpret_` function, no consensus-rule entry in
rules.cpp, no logic, and no RPC. A savings-marked transaction would not be interpreted at all.
Nothing to activate — this is greenfield work if the revival wants it.

### 3. Rate-limited addresses — MISSING (never implemented)
Same pattern: `MSC_TYPE_RATELIMITED_MARK = 12` (omnicore.h) and a display string (tx.cpp:53) only.
The spec's companion type 14 (Remove Rate Limitation) does not even have an enum entry. No
interpreter, no consensus entry, no RPC. Never built.

### 4. User currencies — EXISTS, mainnet-activated
Anyone-can-issue currencies are the protocol's core: fixed-supply creation (type 50,
`interpret_CreatePropertyFixed`, tx.cpp:567) and managed creation with grant/revoke (types 54–56,
`interpret_CreatePropertyManaged`, tx.cpp:691), gated by `MSC_SP_BLOCK = 297110` and
`MSC_MANUALSP_BLOCK = 323230` (rules.cpp:252-253); RPC `omni_sendissuancefixed` (rpctx.cpp:1137)
and `omni_sendissuancemanaged`. Issuer tooling around it also exists: change issuer (type 70),
freezing (types 71/72/185/186), delegates (types 73/74 — but see §11: delegated issuance is
never-activated on mainnet).

### 5. Pegged currencies — MISSING (as a protocol feature)
The 2012 paper's currency-stabilization/peg machinery was never implemented: the string `pegged`
appears nowhere in `src/omnicore/`. In practice pegged assets exist as ordinary managed
properties whose issuer maintains the peg off-chain (USDT was property #31) — that is an issuer
convention, not protocol support. Any revival peg design starts from zero.

### 6. Smart property & crowdsales — EXISTS, mainnet-activated
Variable-supply crowdsale creation (type 51, `interpret_CreatePropertyVariable`, tx.cpp:615) and
manual close (type 53, `interpret_CloseCrowdsale`, tx.cpp:675), gated by `MSC_SP_BLOCK = 297110`
(rules.cpp:252); RPC `omni_sendissuancecrowdsale` (rpctx.cpp:1060). This is the mechanism the
original Exodus sale pioneered and MaidSafe's 2014 sale ran on.

### 7. Bets / CFDs & prediction markets — MISSING (stub, never-activated)
`MSC_TYPE_OFFER_ACCEPT_A_BET = 40` (omnicore.h:71) has a consensus-table row (rules.cpp:80) but
`MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet (rules.cpp:257) — and, unlike most gated
features, also on testnet and regtest (rules.cpp:307,358), so it cannot even be exercised in
tests. There is no interpreter, no bet logic and no RPC. The whitepaper's bet/CFD market was
never built; only the activation plumbing reserves its slot.

*(Follow-up design spec: L1 `FEATURE_BETTING` / Type 40 is permanently retired on L1; non-custodial
hedging, parametric insurance, and conditional contracts are instead specified on L2 via
adaptor-signature DLCs and shielded oracle settlement in
[L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md).)*

### 8. Data feeds / oracles — PARTIAL
The spec's data-stream types (30 Register a Data Stream, 31 Publish Data) were never implemented;
type 31 was repurposed as `MSC_TYPE_NOTIFICATION` (omnicore.h). What exists is generic data
publishing: AnyData (type 200, `interpret_AnyData`, tx.cpp:998), mainnet-activated from block 0
(`MSC_ANYDATA_BLOCK = 0`, rules.cpp:259), plus NonFungibleData (type 201, regtest-only). AnyData
can carry feed payloads, but there are no feed semantics — no stream registration, no publisher
identity rules, no consumption by bets/contracts (which themselves don't exist, §7). Data
publishing: exists. Oracle/feed system: missing.

### 9. Distributed e-commerce — MISSING (never implemented)
Spec types 60–63 (List Something for Sale, Initiate a Purchase, Respond to a Buyer Offer,
Release Funds and Leave Feedback) have no enum entries in omnicore.h, no interpreters, no
consensus rows, no RPC. Nothing was ever built.

### 10. DAC / voting shares — PARTIAL
There is no voting or governance mechanism anywhere in src/omnicore. What exists is the
distribution half of the DAC idea: Send To Owners (type 3, `interpret_SendToOwners`, tx.cpp:291),
mainnet-activated at `MSC_STO_BLOCK = 342650` (rules.cpp:254), pays a property's holders pro-rata
— dividend-style distribution to shareholders works. Governance (proposals, votes, tallying) does
not exist; the STO v1 variant is additionally never-activated on mainnet (`MSC_STOV1_BLOCK`,
rules.cpp:258), though enabled on regtest.

*(Follow-up design spec: [DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md) specifies both zero-consensus
Tier 1 snapshot voting via `AnyData` Type 200 + gasless off-chain ballots and optional Tier 2
binding L1 execution behind `FEATURE_VOTING = 25` at `NEVER_ACTIVATED_BLOCK`.)*

## Bonus: implemented but never mainnet-activated (the revival's low-hanging fruit)

These are fully coded in the maintained tree and blocked only by a `NEVER_ACTIVATED_BLOCK`
(`std::numeric_limits<int>::max()`, rules.cpp:222) mainnet entry — they run on regtest today:

| Feature | Evidence | Mainnet gate |
|---|---|---|
| Send To Many (type 7) | `interpret_SendToMany` tx.cpp:363; functional test exists on the policy-adoptions line | rules.cpp:262 |
| Non-fungible tokens (types 5, 201) | `interpret_SendNonFungible` tx.cpp:341; test/functional/omni_nonfungibletokens.py | rules.cpp:260 |
| Delegated issuance (types 73, 74) | `interpret_AddDelegate` tx.cpp:966; test/functional/omni_delegation.py | rules.cpp:261 |

Also fully implemented and mainnet-live beyond the whitepaper list: Simple Send (type 0,
block 249498), Send All (type 4, block 395000), property freezing, and the alert/activation
system itself (types 65533–65535).

Registry-only placeholders (enum + display name, nothing else): Restricted Send (type 2,
omnicore.h; tx.cpp:46), Automatic Dispensary (type 15; tx.cpp:54). Spec-promised with not even a
placeholder: address lists (types 32/33), child currencies (type 100).

## The three features closest to shippable

1. **Send To Many** — complete interpreter and consensus row; only the mainnet activation block
   stands between the tree and shipping. (Its RPC limit bug is separately owned by job
   20261211-1045 on the policy-adoptions line.)
2. **Non-fungible tokens** — complete implementation with a functional test suite; mainnet
   activation is the only gate.
3. **Delegated issuance** — complete implementation with functional tests (`omni_delegation.py`);
   mainnet activation is the only gate.

Everything in the MISSING rows (savings, rate limits, pegs, bets, feeds-as-a-system, e-commerce,
voting) is design-and-build work, not activation work — budget accordingly in the roadmap.

## What was not verified

No build or test run was performed for this audit (docs-only job): statuses rest on the presence
of interpreters, consensus rows and RPC handlers in the tree at the audited head, plus the
functional-test files' presence — not on executing them. Activation heights are quoted from the
mainnet parameter block of rules.cpp (lines 249–271); testnet/regtest values differ and are cited
only where they change the verdict (bets, §7).
