# TradeLayer evaluation for the Mastercoin revival

Evaluation for the Mastercoin layer work, December 2026. Companion to
[OMNILAB-EVAL.md](OMNILAB-EVAL.md) and
[REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md). Evaluation only: no TradeLayer
code is copied into this tree by this document, and nothing here is a
merge or activation decision.

**Sources, verified at the stated heads on 2026-12-11:**

1. `patrickdugan/TradeLayer-Rust` @
   `1509b47fbde966cdc7c0e16d3c7f59bf71c6c402` — LICENSE file in-tree is
   the **MIT License, © 2026 Patrick Dugan** (read from the tree, not
   from the GitHub sidebar). 745 files under `src/`, 308 test files
   under `tests/` at that head.
2. `BlockPo/BlockPo-to-Tradelayer` @
   `d3a778ae5bf540baca2a5bd7c3029ea800786cbf` — GitHub reports the
   license as Other / NOASSERTION, and reading the in-tree LICENSE
   shows why: it is the **Token Source License (TSL), Silver Spoon
   Edition, © 2019 Patrick Dugan** — a custom, non-standard license
   with GPL-style copyleft, a conditional patent license, and a
   "hard spoon" condition requiring forks to credit the original
   project's token holders. It is **not** MIT, GPL, or any OSI-approved
   license. Consequence: this repo is **design-reference-only** for
   Mastercoin. No code may be lifted from it, and even its designs
   should be reimplemented from the written descriptions, not ported.
3. `docs.tradelayer.org` (Introduction, Vision, OP_Return Layer, Trade
   Types, Derivatives, Tokenomics, Cross-Chain pages) and
   `tradelayer.org`, read 2026-12-11.

**Headline.** TradeLayer is the closest living relative of the
whitepaper features Roadmap Phase 3 wants to complete (data feeds,
pegged currencies, bets/CFDs), and its Rust rebuild is the single most
useful external artifact for the revival: MIT-licensed, zero-dependency,
source-tested against the legacy JavaScript, and written with explicit
trust boundaries. But the Rust crate's own README states its limits in
the first paragraph, and this evaluation quotes them rather than
overselling: *"This repository cannot process real funds, accept
network transactions, validate chain consensus, or handle wallet
keys."* Everything in §1 is a local, offline prototype. The C++ repo
(§2) is a 2018–2020 Litecoin/OmniCore-lite fork whose designs are
valuable and whose code is unusable here for license reasons. The spec
layer (§3) is the most directly portable part: formulas and series
conventions that Phase 3 can adopt as *specifications* regardless of
either codebase.

---

## 1. TradeLayer-Rust: component inventory

All maturity claims are from the repo's own README/docs at the pinned
head; "source-tested" is the repo's term for components ported from the
legacy JavaScript with offline source oracles (archived, hash-pinned JS
run without npm). No component below has live-chain validation unless
stated.

| Component | What it does | Maturity / test evidence (repo's own account) | Stated trust boundary |
| --- | --- | --- | --- |
| Finite decimal engine (`decimal.rs`) | Exact decimal arithmetic for prices/amounts; underpins IOU bucket/claim port | Source-tested; dedicated `tests/decimal.rs` + `decimal_adversarial.rs` | Local arithmetic only; no consensus role |
| Options helpers (`options.rs`, nine helpers) | Options pricing/lifecycle helpers on the decimal engine | Source-tested, per README §"Supporting compatibility" | Settlement/persistence requirements remain open (README) |
| Contract catalog (`contract_registry.rs`, economic source catalog) | Contract definitions, series metadata | Source-tested definitions/calculations; snapshot tests (`economic_source_catalog_oracle_snapshot.rs`) | Definitions only; no live contract execution |
| Oracle history (`oracle.rs`, `economic_state_oracle.rs`, `dlc_oracle_bridge.rs`) | Oracle quote history, exact 1e-4 quote units in the registry port | Source-tested; `tests/oracle.rs`, oracle snapshot tests | Actors/heights must come from a future authenticated chain adapter; no signature verification |
| AMM lifecycle (`amm.rs`, `economic_amm_impl.rs`) | Pool lifecycle, quotes, buyer-of-last-resort mechanics | Source-tested local state; `tests/amm.rs`, `economic_amm.rs` | "Historical matching/clearing admission remains open" (README) |
| Margin positions (`margin_map.rs`) | Cross-margin position map, liquidation ordering helpers | Source-tested local lifecycle; `tests/margin_map*.rs` | Local state only; separate state owners "still required" to integrate (README) |
| Vesting journals (`vesting.rs`) | Vesting-token journal/lifecycle | Source-tested local lifecycle | Local only; tokenomics are TradeLayer's, not Mastercoin's |
| Spot exchange, types 5/6 (`spot`, `spot_chain`) | Queued token-for-token orders, deterministic same-block ordering, simulated escrow, atomic two-asset fills, cancellation | Stage 19/20: 8 independent Node BigInt reference scenarios; `cargo test --test spot_exchange / spot_chain` | "Must not be connected to real funds"; type 3 and unauthenticated inputs default-deny |
| Registry transitions (`registry.rs`) | Bounded transitions for legacy types **0, 7, 8, 9, 13, 14, 15**: activations, whitelists/admin rotation, attestations, oracle lifecycle; monotonic heights, checked IDs, replay protection, atomic batches | `cargo test --test registry_transitions`; unified `execution` module composes tx 0,1,2,7–9,11–15 under one replay set ("simulation-grade") | Does not verify signatures, UTXO ownership, or PoW; does not yet persist or compose with the balance ledger (README) |
| Checkpoint / journal formats | Versioned binary checkpoint formats **TLUC/TLPS/TLRG** (unified), **TLSC/TLSP** (spot), **TLJP/TLJC** (per-chain joint, Stage 22), plus a syncing disk journal with torn-tail recovery | Canonical re-encoding checks, CRC32 for accident detection; checkpoint fence/snapshot tests | A non-genesis checkpoint anchor "remains untrusted until independently verified"; CRC is accident detection, not authentication |
| Supply-chain admission gate | CI/local gate enforcing the zero-third-party-crate baseline: builds refuse network resolution/lockfile updates; adversarial policy tests | `scripts/check_rust_supply_chain.py` + `tests/test_rust_supply_chain.py`; new deps need an explicit reviewed policy revision | Process control, not code; "no crate has been admitted yet" |
| Wire v1 + legacy wire analysis | Legacy `wire` = read-only diagnostic parser for historical `tl` ASCII payloads; `wire_v1` = proposed binary `TLR` + version + type-byte envelope (type-2 sends / send-all implemented); byte-level test vectors generated by Node scripts | Vector generators run with `--check`; legacy vectors reconstruct pinned historical JS expressions | **Wire v1 "is not activated on any chain"**; decoders return typed syntax only — no validity, activation, or money semantics |
| Ledger (`ledger.rs`) | Fixed/managed property supply, exact balances, checked `u128` atomic units, atomic ordered batches, replay IDs | Integration tests + `ledger_invariants.rs` | No signing, chain authentication, persistence, or live consensus integration |
| zkTL metadata verifier (`zk_batch`) | Verifies JSON SHA-256 metadata commitments from zkTL's 26-receipt checkpoint; inventories all 36 historical tx types | Fixture-derived checks of receipt hashes, transition roots, state-root chaining | "Metadata consistency does not verify any Cairo/STWO proof or economic transition" |
| Litecoin replay collector | Stdlib-only Python collector + Rust re-derivation from a local unpruned Litecoin node | Synthetic counts only | **"No node-backed Litecoin data has been collected yet"** (README, Stage 23) |

The repo's discipline is the point: one protocol rule ported at a
time, legacy JS treated as historical evidence rather than spec,
checked integer units everywhere, unsupported transactions rejected
explicitly, and every stage labelled with what it does *not* prove.

## 2. BlockPo-to-Tradelayer (C++): design inventory — reference only

TradeLayer v0.2.0, an OmniCore-lite fork on Litecoin Core v0.16.3
(README). The TradeLayer logic lives in `src/tradelayer/`
(`dex.cpp`, `mdex.cpp`, `tradelayer.cpp`,
`operators_algo_clearing.cpp`, `insurancefund.cpp`, `register.cpp`,
`createpayload.cpp`, …) with shell-script functional tests in-tree.
License: TSL Silver Spoon (see Sources) — **no code lifts, design
reading only**.

- **Contract DEx / `x_Trade`.** Futures DEX (ALL/dUSD, LTC/ALL weekly
  and monthly at v0.2.0; oracle contracts and perpetuals added in the
  0.2.x notes). Most development is in the `x_Trade` matching function:
  bidirectional order-book search, balance/amount-for-sale updates,
  buyer/seller status after each trade.
- **Pegged currency via hedge positions.** A futures hedge position
  backs a newly issued token whose value is the stable equivalent of
  the hedge — the direct ancestor of the synthetic-dollar construction
  in §3.
- **Graph/FIFO settlement algorithm.** Matched trades become edges in
  a graph built from `recordMatchedTrade`; FIFO matching over position
  openers/increasers, ghost nodes for still-open contracts, and a
  piecewise exit-price function solved so global long/short PNL nets
  to zero. The 0.2.x revision moved to periodic whole-graph settlement,
  which is also when the funding/interest function is applied.
- **Incremental-liquidation margin model.** Positions are liquidated
  incrementally below a cross-margined maintenance threshold, tuned to
  make large leveraged positions shrink before insolvency; unrealized
  and pre-settlement profits cannot offset losses in other assets (no
  portfolio margining).
- **Insurance caches / fund.** Fees and insurance caches backstop
  contracts whose settlement would otherwise be insolvent
  (`insurancefund.cpp` in-tree); the docs add that the AMM earns half
  of liquidation fees with the other half going to insurance funds.
- **Trade channels.** Multisig channels with a commit/withdrawal
  block-height nonce scheme for off-chain bilateral execution
  ("coming soon in 0.2.x" in the README — i.e. designed, not shipped,
  at this head; demo JS under `src/tradelayer-web/TradeChannels.js`).
- **Identity / attestation module.** Third-party registrars emit
  attestations; whitelists of registrars gate who may trade, use an
  oracle contract, or hold an issued security/bank token
  (`register.cpp`; attestation payload types in `createpayload.cpp`).
- **Also present, not adopted here:** Node Reward and Founder/Vesting
  rewards (ALL token emission schedules), Liquidity Reward inflation,
  and the MetaDEx port — Mastercoin already has its own MetaDEx
  consensus and a fixed MSC supply history.

## 3. Spec layer (docs.tradelayer.org / tradelayer.org)

Specifications, independent of either codebase:

- **Oracle lifecycle.** Oracles are first-class protocol actors:
  the Rust registry port (§1) covers the oracle lifecycle among types
  0, 7, 8, 9, 13, 14, 15, and the C++ design pays oracles revenue for
  consistently publishing a feed that contracts actually use. The docs
  treat oracle values (average oracle value / underlying index) as the
  settlement reference for derivatives.
- **Contract series.** The perpetual swap is the base instrument and
  *is* the contract series: each series gets a `contractId` for the
  perp; futures are generated from the series parameters — every N
  blocks a future expiring Y intervals out is live, and on expiry a
  new one is generated; a futures `contractId` is
  `<perpId>-<expiry blockheight>`. Suggested N: 4032 (weekly, LTC),
  17280 (monthly), 52560 (quarterly, avoids calendar slip). Options
  (later activation) extend the scheme: `n-expiry-P/C-strike`, strikes
  rounded to 1% (2.5% beyond one month), European or American
  (American delivers into the nearest live future).
- **Mint/redeem synthetics.** Synthetic minting is a hedge identity,
  not a loan: token + (−1× token/BTC native perp) = synthetic BTC;
  synthetic BTC + (−1× BTC/USD perp) = synthetic USD (USDB)
  (tradelayer.org). The C++ pegged currency (§2) is the same
  construction in issued-token form.
- **Perpetual funding formula.** No built-in interest-rate term.
  Funding = VWAP-vs-oracle divergence **with a ±5 bps clamp**: a
  divergence inside ±5 bps is ignored (0 funding); above it, longs pay
  the divergence minus 5 bps; below −5 bps, funding is the discount
  plus 5 bps. **Settles hourly.** The clamp deliberately lets the
  contract swing in a 10 bps band around the index.
- **Per-collateral cross-margin.** Automatic cross-margin *within a
  single collateral property* — perps, futures and options on the same
  collateral offset each other with block-by-block settlement.
  Universal portfolio margin across different collaterals is
  explicitly rejected in the docs as a systemic-risk source.
- **Fees / channels context.** Protocol fee 0.5 bps total (docs,
  repeated on every page); most trades are expected in multisig
  channels and batch-settled hourly by the graph algorithm, which is
  why the on-chain orderbook is only a liquidity backstop and an AMM
  quotes as buyer of last resort for liquidations.

## 4. Mapping to the REVIVAL-ROADMAP

Verdicts: **LIFT** = code may be taken (license-clean, MIT Rust) into
Mastercoin's Rust-first layers, subject to the component's own trust
boundaries; **REIMPLEMENT** = adopt the design/spec, write our own;
**REFERENCE** = read for context, do not build on; **SKIP** = do not
adopt.

| # | Component / design | Roadmap item served | Verdict | Reason (one line) |
| --- | --- | --- | --- | --- |
| 1 | Finite decimal engine (Rust) | Phase 3 (item 8/9 math), Rust-first policy | LIFT | MIT, zero-dep, adversarially tested exact arithmetic |
| 2 | Options helpers (Rust) | Phase 3 bets/CFDs (item 9) | LIFT | MIT and source-tested; options are a later Phase 3 activation, so lift when scheduled, not now |
| 3 | Contract catalog (Rust) | Phase 3 contract series (item 9) | LIFT | MIT definitions layer; no live execution claimed |
| 4 | Oracle history (Rust) | Phase 3 data feeds (item 8) | LIFT | MIT; matches the whitepaper data-feed gap directly |
| 5 | AMM lifecycle (Rust) | Phase 5 DEX (item 12) | REIMPLEMENT | Design is useful but matching/clearing admission is open in the source itself |
| 6 | Margin positions (Rust) | Phase 3 CFDs (item 9) | LIFT | MIT, source-tested local lifecycle; integration owner still to be built by us |
| 7 | Vesting journals (Rust) | — | REFERENCE | Competent code for TradeLayer tokenomics that Mastercoin does not have |
| 8 | Spot exchange types 5/6 (Rust) | Phase 5 DEX (item 12a) | LIFT | MIT with independent reference scenarios; research subset only, default-deny edges suit our activation discipline |
| 9 | Registry transitions 0,7,8,9,13,14,15 (Rust) | Rust L1 indexer (post-Stage-0 trigger); Phase 5 issuer tooling (item 11) | LIFT | MIT; whitelists/attestations/oracle lifecycle are exactly the issuer-tooling surface |
| 10 | Checkpoint/journal formats (Rust) | Rust L1 indexer differential harness | LIFT | MIT; versioned formats + replay IDs fit the `omni_getcurrentconsensushash` oracle plan |
| 11 | Supply-chain gate (Rust) | Rust-first policy (all phases) | LIFT | A process, not code: adopt the zero-dep gate for the `rust/` workspace as-is |
| 12 | Wire v1 + legacy wire analysis/vectors (Rust) | Track 2b (item 6); Rust indexer | LIFT | MIT; the legacy analysis is evidence, and v1 is a clean starting point — but it is *not* activated upstream, so adopting it is our own design decision |
| 13 | Ledger, checked `u128` (Rust) | Rust L1 indexer | LIFT | MIT; invariants tested, boundaries explicit |
| 14 | zkTL metadata verifier (Rust) | — | REFERENCE | Verifies metadata consistency only; type 34 is blocked by the legacy/zkTL collision (§5) |
| 15 | Litecoin replay collector (Rust) | Phase 0 Stage 0 replay method (item 2) | REFERENCE | Method reference only — no node-backed data collected upstream, and our chain is Bitcoin |
| 16 | Contract DEx / `x_Trade` (C++) | Phase 3 bets/CFDs (item 9) | REIMPLEMENT | TSL license bars lifting; the matching design is the reference |
| 17 | Pegged currency via hedge (C++) | Phase 3 pegged currencies (item 8/9); Phase 5 stablecoin pilot (item 11) | REIMPLEMENT | The core Phase 3 construction; design only (TSL) |
| 18 | Graph/FIFO settlement (C++) | Phase 3 (item 9) | REIMPLEMENT | Periodic whole-graph settlement is the credible model; code is TSL |
| 19 | Incremental-liquidation margin (C++) | Phase 3 (item 9) | REIMPLEMENT | Pairs with #6; the threshold model is a design, not portable code |
| 20 | Insurance caches/fund (C++) | Phase 3 (item 9) | REIMPLEMENT | Necessary backstop for any CFD launch; design only (TSL) |
| 21 | Trade channels (C++) | Phase 4 (item 10) | REFERENCE | Phase 4 already chose the shielded-pool/RGB direction in OMNILAB-EVAL; channels stay a design study, and were unshipped at this head |
| 22 | Identity/attestation module (C++) | Phase 5 issuer tooling (item 11) | REIMPLEMENT | Registrar/whitelist design maps to issuer compliance tooling; Rust registry (#9) already covers the transition layer under MIT |
| 23 | Node/Founder/Liquidity rewards (C++) | — | SKIP | Emission schedules for a token Mastercoin does not issue |
| 24 | MetaDEx port (C++) | — | SKIP | Mastercoin's own MetaDEx consensus already exists in-tree |
| 25 | Oracle lifecycle txs (spec) | Phase 3 data feeds (item 8) | REIMPLEMENT | Spec-level adoption; our activation, our types |
| 26 | Contract series / futures generation (spec) | Phase 3 (item 9) | REIMPLEMENT | The `<perpId>-<expiry height>` convention is adoptable as spec verbatim |
| 27 | Mint/redeem synthetic identity (spec) | Phase 3 pegged (item 9); Phase 5 pilot (item 11) | REIMPLEMENT | Hedge-identity minting is the Phase 5 stablecoin thesis in miniature |
| 28 | Perp funding formula, ±5 bps clamp, hourly (spec) | Phase 3 (item 9) | REIMPLEMENT | A complete, parameterised formula; adopt as spec, tune on regtest |
| 29 | Per-collateral cross-margin (spec) | Phase 3 (item 9) | REIMPLEMENT | The docs' rejection of universal portfolio margin matches our risk posture |

**Verdict counts: LIFT 11 · REIMPLEMENT 12 · REFERENCE 4 · SKIP 2
(29 rows).**

## 5. Risks

- **Prototype maturity (Rust).** The crate is a staged, offline
  research prototype by its own declaration: no real funds, no network
  transactions, no consensus validation, no wallet keys, no real
  `TrustedChainAdapter`, state owners not yet integrated into one.
  Every LIFT above is a lift of *components into our own harness*,
  behind our Stage 0 differential-testing gate — none of it shortens
  the road to a live activation by itself.
- **Prototype maturity (C++).** v0.2.0 is a 2018–2020 Litecoin fork
  that never launched its full 0.2.x design (trade channels were
  "coming soon" at this head). Its settlement/margin designs were
  never exercised by a live market at scale.
- **Type-34 legacy/zkTL collision.** `src/protocol.rs` in
  TradeLayer-Rust inventories all 36 historical transaction types and
  records type **34 as an unresolved collision** between the legacy
  assignment and zkTL's use of it; the registry port keeps type 34
  blocked for this reason. Any Mastercoin type allocation work
  (Phase 3 activations) must treat historical type numbers as a
  contested registry, not free space — the same lesson as our own
  type 7 history in OMNILAB-EVAL.
- **Legacy JS sell-price unit inversion.** The Stage 19 spot work
  found the legacy JavaScript **inverts the sell price's units**
  relative to the buy side; the Rust model proposes a consistent
  integer quote/base convention and labels it a migration design
  change. Anything ported from legacy TradeLayer behaviour — code or
  test vectors — must be checked for this inversion before use.
- **License asymmetry.** The two repos look like one project and are
  opposites legally: the Rust rebuild is MIT (© 2026 Patrick Dugan,
  verified in-tree) and liftable; the C++ original is the custom
  Token Source License (Silver Spoon Edition, © 2019), which GitHub
  can only report as NOASSERTION and whose hard-spoon/patent
  conditions are incompatible with Mastercoin's MIT lineage. Any
  future TradeLayer source must be license-checked file-by-file
  before it is even read for implementation, and the JS reference
  implementation the Rust repo ports from was **not** license-verified
  in this evaluation — treat it as unlicensed until checked.
- **Spec drift.** The docs describe the protocol as designed,
  including pieces (options, channels, cross-chain) that no shipped
  implementation fully implements; §3 items are specifications to
  reimplement and test, not descriptions of running code.

---

*Method note: repo claims were verified against the trees at the
pinned heads (licenses read in-tree; module/test inventories from the
trees; maturity and trust-boundary language quoted from the Rust
repo's README). Docs claims are from the pages listed in Sources.
Nothing was copied from either TradeLayer repo into this tree.*
