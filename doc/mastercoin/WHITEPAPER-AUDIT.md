# Mastercoin Whitepaper Audit — promised features vs `main`

- **Baseline L1 audit:** `2026-12-11` (`20261211-1310-muse-mastercoin-whitepaper-audit`, [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) Phase 3) against `src/omnicore/` @ `abb7cace4157515efb04b1caf79eb47680225e73` (line-number citations in the baseline findings below refer to that snapshot).
- **Updated against `main`:** `2026-12-13` — cross-referenced with the canonical v2 specification ([MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §4) and all Phase 2/3 implementations and design specs merged on `main`.
- **Method:** source audit of `src/omnicore/` (`tx.cpp`, `omnicore.h`, `rules.{h,cpp}`, `rpctx.cpp`), `test/functional/omni_*.py`, the 11-crate `std`-only Rust workspace under `rust/crates/`, and the normative protocol specifications in `doc/mastercoin/`.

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

| # | Promised feature | L1 Baseline (`v0.12.0.1`) | Layer Placement | Current Status on `main` (13 Dec 2026) | Implementation / Normative Spec |
|---|---|---|---|---|---|
| 1 | Distributed exchange (DEx + MetaDEx) | **EXISTS** (Mainnet) | Dual (L1 + L2) | **LIVE (L1) + BUILT (L2)** | `src/omnicore/{dex,mdex}.cpp`; gasless swaps in `mastercoin-sponsor`; cross-chain/blinded swaps in `mastercoin-swap` & `mastercoin-shielded` |
| 2 | Savings / reversible sends | **MISSING** (enum only) | Dual (L1 + L2) | **SPECIFIED (L1) + PoC BUILT (L2)** | L1 `FEATURE_SAVINGS = 23`, Types `10/11`, `0 v1` ([design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md)); L2 [`vault.py`](../../contrib/mastercoin/poc/vault.py) |
| 3 | Rate-limited addresses | **MISSING** (type 12 enum) | Dual (L1 + L2) | **SPECIFIED (L1) + PoC BUILT (L2)** | L1 `FEATURE_RATELIMIT = 24`, Types `12/14` ([design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md)); L2 [`vault.py`](../../contrib/mastercoin/poc/vault.py) |
| 4 | User currencies | **EXISTS** (Mainnet) | L1 (+ L2 circulation) | **LIVE (L1) + BUILT (`mastercoin-issuer`)** | L1 Types `50`, `54–56`, `70–74`, `185–186`; CLI & compliance desk in `mastercoin-issuer` |
| 5 | Pegged currencies | **MISSING** | L1 (+ L2 circulation) | **BUILT (gated)** (PR #79 merged 15 Dec 2026) | `FEATURE_PEGGED = 22`, Types `57–62` bonded redemption fund ([PEG-DESIGN.md](PEG-DESIGN.md), [PEG-REDTEAM.md](PEG-REDTEAM.md)) |
| 6 | Smart property & crowdsales | **EXISTS** (Mainnet) | L1 | **LIVE** (Mainnet) | L1 Types `51`, `53` (`MSC_SP_BLOCK = 297110`) + Type `3` STO dividends (`342650`) |
| 7 | Bets / CFDs & prediction markets | **MISSING** (stub) | **L2 Only** (L1 retired) | **BUILT (Mode A1 L2 DLCs)** | L1 Type `40` permanently retired ([FEATURE-GATES.md](FEATURE-GATES.md)); Mode A1 `P2SH-P2WSH` ECDSA adaptor DLCs built in `mastercoin-tx::crypto` + `mastercoin-escrow::dlc` (#235); shielded settlement specified ([L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)) |
| 8 | Data feeds / oracles | **PARTIAL** (`AnyData` only) | Dual (L1 + L2) | **LIVE (`AnyData`) + BUILT (L2 Quorums)** | L1 Type `200` + Peg Types `61/62` ([PEG-DESIGN.md](PEG-DESIGN.md) §8) + L2 `t`-of-`n` Schnorr oracle announcements, attestations & equivocation key extraction built in `mastercoin-escrow::dlc` (#235) |
| 9 | Distributed e-commerce | **MISSING** | **L2 Only** | **BUILT & E2E-VERIFIED** | Non-custodial 2-of-3 escrow, `nLockTime` refunds, Private WoT & `MSC` bonds (`mastercoin-escrow`, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)) |
| 10 | DAC / voting shares | **PARTIAL** (STO only) | Dual (L1 + L2) | **LIVE (STO) + BUILT (Tier 1 Voting)** | Tier 1 `AnyData` (`MCVT` v1) built in `mastercoin-wire` + `mastercoin-indexer` (`omni_listproposals`/`omni_getproposal`) + `mastercoin-proxy` (PR #231), plus `mastercoin-tx` offline builders & `mastercoin-mcp` read tools (PR #233); optional Tier 2 `FEATURE_VOTING = 25`, Types `80–82` ([DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md)) |

- **11 Dec 2026 `v0.12.0.1` L1 Baseline Counts:** `EXISTS 3, PARTIAL 2, MISSING 5` — the trading, currency creation, and crowdsale core ran on mainnet for years, while the wallet-safety, pegged-asset, contract, oracle, e-commerce, and voting half remained unbuilt beyond registry placeholders.
- **13 Dec 2026 `main` Status (`10/10` Accounted For):** All ten whitepaper capabilities are now **live on mainnet**, **built & regtest-E2E-verified in `rust/`**, or **specified to wire-format precision** across L1 and L2 (see [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) for the complete architecture, including post-whitepaper Hybrid-PQ Shielded Privacy, Quantum-Safe Bitcoin `QSB`, pair-agnostic multi-chain atomic swaps, gasless sponsorship, and 0-Download Light Mode).

## Per-feature findings

### 1. Distributed exchange (metadex) — EXISTS (mainnet L1) + BUILT (L2 swaps & gasless relay)
Two L1 generations, both live on mainnet. (a) The original DEx: sell offers for BTC (type 20) and
accepts (type 22) — `interpret_TradeOffer` (src/omnicore/tx.cpp:410), `interpret_AcceptOfferBTC`
(tx.cpp:445), gated by `MSC_DEX_BLOCK = 290630` (src/omnicore/rules.cpp:251); RPC
`omni_senddexaccept` (src/omnicore/rpctx.cpp:710). (b) MetaDEx: token-for-token trades (types
25–28) — `interpret_MetaDExTrade` (tx.cpp:465) plus cancel-by-price/pair/ecosystem (tx.cpp:493,521,545),
gated by `MSC_METADEX_BLOCK = 400000` (rules.cpp:255); RPC `omni_sendtrade` (rpctx.cpp:1505);
functional tests `test/functional/omni_metadexphase3.py`, `omni_metadexprices.py`,
`omni_dexversionsspec.py`, `omni_freedexspec.py`. Note: the "free DEx" feature allowing any token
on the BTC DEx (`FEATURE_FREEDEX`) is active on mainnet: it was activated by an on-chain feature activation
and has been live since block 627250. `FREEDEX_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` in the mainnet constructor
(rules.cpp:279) is only the pre-activation default.

*(Current status on `main`: Extended on L2 with a live 128-bit MetaDEx quote simulator and 2-phase
gasless Type 25 swap relay in `mastercoin-sponsor` + `mastercoin-desktop`, pair-agnostic
cross-chain atomic swaps in `mastercoin-swap` (`SwapLeg`), and blinded shielded swaps in
`mastercoin-shielded`.)*

### 2. Savings / reversible sends — Baseline MISSING -> SPECIFIED (L1) + PoC BUILT (L2)
In `v0.12.0.1`, guardian-reversible savings addresses existed only as registry names:
`MSC_TYPE_SAVINGS_MARK = 10` and `MSC_TYPE_SAVINGS_COMPROMISED = 11` (src/omnicore/omnicore.h:60-61)
and display strings in tx.cpp:51-52, with no `interpret_` function, consensus row, or RPC.

*(Current status on `main`: Fully specified for L1 in
[design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md) behind `FEATURE_SAVINGS = 23` at
`NEVER_ACTIVATED_BLOCK` — covering `SAVINGS_RESERVE` pending buckets, Type 10 mark/tighten/delayed-loosen,
Type 11 single clawback / full compromised sweep / guardian early-finalize, and Type 0 v1 per-send
reversible transfers — alongside an L2 Shielded Guardian Vault PoC in
[`contrib/mastercoin/poc/vault.py`](../../contrib/mastercoin/poc/vault.py).)*

### 3. Rate-limited addresses — Baseline MISSING -> SPECIFIED (L1) + PoC BUILT (L2)
In `v0.12.0.1`, `MSC_TYPE_RATELIMITED_MARK = 12` (omnicore.h) had only a display string (tx.cpp:53),
and companion type 14 (Remove Rate Limitation) had no enum entry, interpreter, or RPC.

*(Current status on `main`: Fully specified for L1 in
[design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md) behind `FEATURE_RATELIMIT = 24`
at `NEVER_ACTIVATED_BLOCK` — enforcing per-`(address, property)` rolling-window `(H - W, H]` outflow
caps via Type 12 and delayed removal via Type 14, composable with `FEATURE_SAVINGS` — alongside L2
shielded spend caps in [`contrib/mastercoin/poc/vault.py`](../../contrib/mastercoin/poc/vault.py).)*

### 4. User currencies — EXISTS (mainnet L1) + BUILT (`mastercoin-issuer` & L2 circulation)
Anyone-can-issue currencies are the protocol's core: fixed-supply creation (type 50,
`interpret_CreatePropertyFixed`, tx.cpp:567) and managed creation with grant/revoke (types 54–56,
`interpret_CreatePropertyManaged`, tx.cpp:691), gated by `MSC_SP_BLOCK = 297110` and
`MSC_MANUALSP_BLOCK = 323230` (rules.cpp:252-253); RPC `omni_sendissuancefixed` (rpctx.cpp:1137)
and `omni_sendissuancemanaged`. Issuer tooling around it also exists: change issuer (type 70),
freezing (types 71/72/185/186), delegates (types 73/74 — delegated issuance is active on mainnet: it was activated by an on-chain
feature activation and has been live since block 702250). `MSC_DELEGATED_ISSUANCE_BLOCK = NEVER_ACTIVATED_BLOCK`
in the mainnet constructor is only the pre-activation default.

*(Current status on `main`: Paired with `mastercoin-issuer` (`rust/crates/mastercoin-issuer`) for
non-custodial CLI issuance, grant/revoke, freeze/unfreeze, and compliance reporting, plus private
L2 circulation in `mastercoin-shielded` with auditor view-key disclosure and programmable,
time-boxed disclosure rules specified in [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) §2.4.)*

### 5. Pegged currencies — Baseline MISSING -> BUILT, gated (L1 Bonded Redemption Fund, PR #79 merged 15 Dec 2026)
In `v0.12.0.1`, the 2012 paper's currency-stabilization/peg machinery was unimplemented: the string
`pegged` appeared nowhere in `src/omnicore/`, and pegged assets existed only as ordinary off-chain
managed properties (e.g. USDT, property `#31`).

*(Current status on `main`: Specified in [PEG-DESIGN.md](PEG-DESIGN.md) — red-teamed in
[PEG-REDTEAM.md](PEG-REDTEAM.md) and surveyed in [PEG-PRIOR-ART.md](PEG-PRIOR-ART.md) — behind
`FEATURE_PEGGED = 22` (`PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK`) using Types `57–62`
(bonded redemption fund with pro-rata failure rule: Phase A in-kind backing, Phase B `t`-of-`n`
oracle-priced backing). C++ implementation is merged in PR #79 (issue #38, 15 Dec 2026) and parked at
`NEVER_ACTIVATED_BLOCK` on mainnet, and read-only
`omni_getpegstatus` support is wired into `mastercoin-proxy`, `mastercoin-desktop`, and
`mastercoin-mcp`.)*

### 6. Smart property & crowdsales — EXISTS, mainnet-activated
Variable-supply crowdsale creation (type 51, `interpret_CreatePropertyVariable`, tx.cpp:615) and
manual close (type 53, `interpret_CloseCrowdsale`, tx.cpp:675), gated by `MSC_SP_BLOCK = 297110`
(rules.cpp:252); RPC `omni_sendissuancecrowdsale` (rpctx.cpp:1060). This is the mechanism the
original Exodus sale pioneered and MaidSafe's 2014 sale ran on.

### 7. Bets / CFDs & prediction markets — Baseline MISSING -> L1 RETIRED, BUILT (Mode A1 L2 DLCs)
`MSC_TYPE_OFFER_ACCEPT_A_BET = 40` (omnicore.h:71) has a consensus-table row (rules.cpp:80) with
`MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK` across mainnet, testnet, and regtest (rules.cpp:257,307,357)
and no interpreter, bet logic, or RPC.

*(Current status on `main`: L1 `FEATURE_BETTING` / Type 40 is permanently retired in
[FEATURE-GATES.md](FEATURE-GATES.md) to keep global oracle and margin-liquidation state out of
Bitcoin L1 consensus. **Mode A1** oracle-blind Adaptor-Signature Discreet Log Contracts
(`2-of-2` BIP-67 `P2SH-P2WSH` + multiplicative secp256k1 ECDSA adaptor signatures with
Chaum-Pedersen DLEQ, abort-proof `nLockTime` refunds, and txid-invariant chained split-payout CETs)
are **built & E2E-verified on regtest** in `mastercoin-tx::crypto`, `mastercoin-escrow::dlc`, the
`mastercoin-dlc` CLI, and `contrib/mastercoin/tools/regtest_dlc_e2e.py` (#235 / PR #237, #270;
spec #215 in [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)). Post-Taproot `P2TR`
Schnorr DLCs, numeric price-curve CETs, and `mastercoin-shielded` conditional settlement remain
specified for follow-up phases.)*

### 8. Data feeds / oracles — Baseline PARTIAL -> LIVE (`AnyData`) + BUILT (L2 Quorums)
The old v0.5 data-stream types (30 Register a Data Stream, 31 Publish Data) were never implemented;
type 31 was repurposed as `MSC_TYPE_NOTIFICATION` (omnicore.h). Generic data publishing is live on
mainnet from block 0 via `AnyData` (type 200, `interpret_AnyData`, `MSC_ANYDATA_BLOCK = 0`), plus
`NonFungibleData` (type 201, regtest-only), without built-in feed or oracle quorum semantics.

*(Current status on `main`: Oracle semantics are architected across both layers without a single
centralized feed registry: on **L2**, `t`-of-`n` Schnorr oracle announcements
(`Mastercoin:DLC:Outcome:v1`), anticipated outcome points, quorum attestation aggregation, and
automatic cryptographic private-key extraction on equivocation are **built & E2E-verified** in
`mastercoin-tx::crypto`, `mastercoin-escrow::dlc`, `mastercoin-dlc`, and
`contrib/mastercoin/tools/regtest_dlc_e2e.py` (#235 / PR #237, #270;
[L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md) §3.1, §5), alongside opt-in verifiable
`MSC` (`#1`) oracle bonds; on **L1**, `FEATURE_PEGGED` Types `61` (price attestation heartbeat) and
`62` (timelocked oracle-set rotation) remain specified for Phase B pegs in
[PEG-DESIGN.md](PEG-DESIGN.md) §8.)*

### 9. Distributed e-commerce — Baseline MISSING -> BUILT & E2E-VERIFIED on L2
Legacy spec types 60–63 (List Something for Sale, Initiate a Purchase, Respond to a Buyer Offer,
Release Funds and Leave Feedback) have no enum entries, interpreters, consensus rows, or RPCs in
`src/omnicore/`.

*(Current status on `main`: Deliberately placed on **L2 Only** so product listings and customer
invoices never bloat Bitcoin L1 or expose merchant/buyer graphs. Built in `std`-only Rust and
covered by workspace integration tests (`cargo test`, incl. `wot_cli_e2e.rs`), Qt GUI tests, and
live regtest E2E (`contrib/mastercoin/tools/regtest_rust_e2e.py`):
`mastercoin-escrow` (2-of-3 / 3-of-5 BIP-67 multisig escrow, partial-split dispute rulings,
pre-signed `nLockTime` buyer refunds, encrypted sessions, Private Web-of-Trust `wot.rs` & passport
bundles, and live `MSC` `#1` arbitrator bond verification), `mastercoin-sponsor` (gasless token
payments & live operator bond attestation), `mastercoin-desktop`, and the **Mastercoin-Qt Commerce**
tab (`Alt+9`). Specified in [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md).)*

### 10. DAC / voting shares — Baseline PARTIAL -> LIVE (STO) + BUILT (Tier 1 Voting)
On mainnet today, the dividend half of the DAC vision works via `Send To Owners` (type 3,
`interpret_SendToOwners`, `MSC_STO_BLOCK = 342650`), paying a property's holders pro-rata (with
cross-property STO v1 gated by `MSC_STOV1_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet). Native voting
was absent in `v0.12.0.1`.

*(Current status on `main`: **Tier 1** zero-consensus snapshot voting from
[DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md) §3 is **built & unit/RPC-tested on `main`**:
`MCVT` v1 `AnyData` Type 200 wire codec & `Mastercoin:DACVote:v1` off-chain ballot digest in
`mastercoin-wire`, deterministic reorg-safe 128-bit snapshot tallying and `omni_listproposals` /
`omni_getproposal` RPCs in `mastercoin-indexer`, and read allowlist entries in `mastercoin-proxy`
(PR #231), paired with offline Class C transaction builders in `mastercoin-tx` and read-only MCP
tools in `mastercoin-mcp` (PR #233). Optional **Tier 2** binding L1 property-governance execution
remains specified behind `FEATURE_VOTING = 25` (`NEVER_ACTIVATED_BLOCK`) using Types `80–82`.)*

## Bonus: implemented in `src/omnicore/` and parked at `NEVER_ACTIVATED_BLOCK` on mainnet

These L1 features are already coded in `src/omnicore/` and active on regtest today, awaiting Phase 3
mainnet activation heights ([REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) §10, [FEATURE-GATES.md](FEATURE-GATES.md)):

| Feature | Evidence | Mainnet gate |
|---|---|---|
| Send To Many (type 7) | `interpret_SendToMany` in `src/omnicore/tx.cpp`; [`test/functional/omni_sendtomany_limit.py`](../../test/functional/omni_sendtomany_limit.py) merged on `main` | `MSC_SEND_TO_MANY_BLOCK` (sequenced behind `AUTHORITY_ROTATION_BLOCK` & `FEATURE_AMOUNTBOUNDS`) |
| Non-fungible tokens (types 5, 201) | `interpret_SendNonFungible` in `src/omnicore/tx.cpp`; [`test/functional/omni_nonfungibletokens.py`](../../test/functional/omni_nonfungibletokens.py); read-only RPCs wired in `mastercoin-proxy` / `mastercoin-desktop` / `mastercoin-mcp` | `MSC_NONFUNGIBLE_BLOCK`, `NONFUNGIBLETOKEN_ISSUER_DATA`, `MSC_NFT_BLOCK` |
| Delegated issuance (types 73, 74) | `interpret_AddDelegate` in `src/omnicore/tx.cpp`; [`test/functional/omni_delegation.py`](../../test/functional/omni_delegation.py) | `MSC_DELEGATED_ISSUANCE_BLOCK` |

Also fully implemented and mainnet-live beyond the whitepaper list: Simple Send (type 0,
block 249498), Send All (type 4, block 395000), property freezing (types 71/72/185/186), and the
alert/activation system itself (types 65533–65535).

Registry-only historical placeholders (enum + display name, no active spec): Restricted Send (type 2),
Automatic Dispensary (type 15), Notification (type 31), Promote Property (type 52). Spec v0.5 items
never assigned enum entries: address lists (types 32/33), child currencies (type 100).

## Execution summary against the baseline

1. **Ready for Phase 3 L1 activation (already implemented & tested in `src/omnicore/`):**
   - **Send To Many (Type 7)** — Class C size-limit fix (PR #28), `omni_sendtomany_limit.py`, and
     `FEATURE_AMOUNTBOUNDS` (`21`) are all merged on `main`; sequenced behind authority rotation and
     `FEATURE_AMOUNTBOUNDS`.
   - **Pegged currencies (§5, Types 57–62)** — C++ implementation merged in PR #79
     (15 Dec 2026); parked at `NEVER_ACTIVATED_BLOCK` on mainnet.
   - **Non-fungible tokens (Types 5, 201)** — complete interpreters and functional tests on `main`;
     already active on mainnet since block 711500 by an on-chain feature activation (November 2021;
     activation tx `8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12`, confirmed in
     block 708460). `MSC_NONFUNGIBLE_BLOCK = NEVER_ACTIVATED_BLOCK` in the mainnet constructor is
     only the pre-activation default. (The companion `FEATURE_NFTS`/`MSC_NFT_BLOCK` and
     `FEATURE_NONFUNGIBLE_ISSUER` gates remain gated.)
   - **Delegated issuance (Types 73, 74)** — complete interpreters and functional tests on `main`;
     already active on mainnet since block 702250 by an on-chain feature activation (September 2021).
2. **Shipped without L1 consensus changes:**
   - **Distributed e-commerce (§9)** is built and E2E-tested in `mastercoin-escrow` +
     `mastercoin-sponsor` + `mastercoin-desktop` + `Mastercoin-Qt`.
   - **Tier 1 DAC snapshot voting (§10)** is built and tested in `mastercoin-wire` +
     `mastercoin-indexer` + `mastercoin-proxy` (PR #231) and `mastercoin-tx` + `mastercoin-mcp`
     (PR #233), using mainnet-live `AnyData` Type 200 (`MCVT` v1).
   - **Mode A1 L2 conditional contracts / DLCs (§7) & `t`-of-`n` Schnorr oracle quorums (§8)** are
     built and tested in `mastercoin-tx::crypto` + `mastercoin-escrow::dlc` (#235), using
     `2-of-2` BIP-67 `P2SH-P2WSH` + ECDSA adaptor signatures (Chaum-Pedersen DLEQ) and automatic
     oracle equivocation key extraction.
3. **Specified and ready for staged implementation:**
   - **Savings / reversible sends (§2)**, **Rate-limited
     addresses (§3)**, **Shielded DLC settlement & numeric price-curve CETs (§7)**, **L1 peg
     oracle quorums (§8)**, and **Tier 2 binding DAC voting (§10)** all have complete
     specifications in `doc/mastercoin/` and are indexed in [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md).
