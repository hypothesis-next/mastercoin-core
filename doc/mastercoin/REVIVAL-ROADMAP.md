# Mastercoin Revival Roadmap

Sequenced plan adopted 11 Dec 2026 (Antony Vo). Each item names its owner
workstream and its gate. The base line is `maintained` (Bitcoin Core 24.1,
v0.12.0.1 consensus rules); the stable v0.12.0.1 line is
`muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` @ 4c2d24bb.

## Why: the value proposition

There is no MSC economy today: OMNI sits with its original holders, the
built-in exchange is empty, and the first era's issuers have left. This
roadmap exists to change that, on one thesis.

What killed the first era was friction. Every protocol action is a
Bitcoin transaction, and when L1 fees spiked (2017, the inscription era)
moving a token here cost dollars while the same transfer elsewhere cost
cents; issuers did the arithmetic and left. The design answer is to
touch the expensive layer only where one fee is amortized over many
actions: issuance and settlement stay on L1 (rare, large events), and
circulation moves to L2 rails that net back to Bitcoin occasionally
(Phase 5; designed, not yet built). An earlier draft of this section
also claimed batched distribution into single transactions carrying
many recipients; that claim is withdrawn — Send-to-Many is
never-activated, and Class C encoding caps it at ~7 recipients per
transaction regardless. The L2 leg is stated plainly, because the
earlier draft's "Lightning-class" framing misstated it: the Phase 4
pool is 2-of-3 federated custody. Pre-signed nLockTime exits protect
un-admitted peg-ins only; once value circulates in-pool, balances rely
on the federation, checked by zero-knowledge solvency proofs on every
transfer and L1 anti-equivocation anchors. The fee environment also
helps: the mempool has sat near minimum relay fees for much of the past
year, so the miner fee on a plain L1 token send is cents again — but
the miner fee is not the whole cost. Every Omni reference output locks
~1,620–1,638 sat of 3× dust, SegWit and Taproot addresses are
consensus-rejected on mainnet today, and P2SH spends measure ~400 vB.
The 3× dust multiplier is a 2014 safety margin, not a necessity; it is
on the fee agenda for review under the principle that this protocol
carries no artificial friction.

The offer, to a person or a community: issue your own asset on Bitcoin
with one transaction — no new chain, no custodian, no listing committee;
settle it on the built-in MetaDEx, which nobody can delist you from
because there is no list — L1 and the MetaDEx are the sovereign reserve
ledger and settlement court, while retail onboarding and everyday
trading happen inside L2 (a 10-minute-block order book was empty in
2015–16 at sub-cent fees too; features were part of the problem, and
this design says so); trade safely with strangers (the
convention-variant 2-of-3 escrow works on mainnet today, with dispute
rulings that can split a settlement — partial refunds included;
reversible sends and rate-limited addresses are designed, not built,
Phase 3); transact privately by default in the Phase 4 shielded layer —
sender, receiver, amount, and asset graph hidden, protected against
harvest-now-decrypt-later by hybrid post-quantum ML-KEM-768 + X25519
envelopes — while issuers and treasurers can export read-only view
keys to an auditor and anchor solvency and bonded-redemption reserves
on Bitcoin L1; and hold OMNI, whose demand in this design comes from
supply-side sinks, not from a tax on anyone's trades: it is the
eligible bond collateral for consensus pegs (PEG-DESIGN §4.2), it is
burned by the live mainnet Send-To-Owners v0 distribution mechanism,
and it is the bond federation operators and escrow agents post. An
earlier draft of this section promised that protocol fees distribute
to OMNI holders pro rata; that was wrong twice over — FEATURE_FEES was
never activated on mainnet, and it stays off by principle: the
maintainer has decided this protocol will not tax trades to pay
holders. No unnecessary tax, no artificial friction. Private
stablecoins are the expected leading edge (Phase 5): a community's own
dollar, settled on Bitcoin, transacting internally at near-zero
marginal cost.

An economy starts with one issuer, one real asset, one community —
then the second. No airdrops, no listing chase, no price talk. The full
argument, and the standing invitation to push back on it, lives in
issue #70.

## Phase 0 — Credible base (in progress)

1. **Ship the 24.1 line properly.** Guix reproducible builds (5 targets),
   unsigned binaries + GPG-signed SHA256SUMS (key in SECURITY.md).
   Gate: CI green on pushes to `maintained`. Owner: Muse workstream 4/6.
2. **Stage 0 replay proof.** MacBook mainnet replay of `maintained`
   capturing `omni_getconsensushash` values as the consensus oracle.
   Gate: replay completes; hashes published with the release notes.
   Owner: Muse (Mac lane). In progress — reached block 577,372 on
   11 Dec 2026; the node then died on the GetCoin/txindex reparse bug
   (see Known issues) and is completing a full `-reindex` before
   resuming to tip.
3. **Core 32.1 port.** Branch `port/core-v32.1` (Stage 1 CMake landed,
   de927bbe). Stages gated on the port plan: green builds, full suites,
   scripted regtest scenario matching the Stage 0 baseline, zero diff in
   rules.cpp activations. Owner: Muse workstream 3.

**Known issues.** GetCoin txindex fallback: an Omni reparse after
`-startclean` cannot fetch long-spent inputs (the fallback in
`src/omnicore/omnicore.cpp` consults Omni_TXDB only, never Bitcoin
Core's `g_txindex`) and aborts at the block-250,000 checkpoint; fix in
progress (Fast Lane job 20261211-1859); workaround is a full Bitcoin
`-reindex`.

## Phase 1 — Retire the dead-feature overhang (complete)

4. **Sentinel cleanup & formal disposition registry, finished.** PR #13
   replaced the block-999999 placeholders with `NEVER_ACTIVATED_BLOCK`
   (`INT_MAX`) on `maintained`. All 15 mainnet `NEVER_ACTIVATED_BLOCK`
   gates now carry an explicit disposition enforced by
   `contrib/mastercoin/tools/feature_gate_inventory.py --check
   doc/mastercoin/FEATURE-GATES.md`:
   - **Retired (2):** `FEATURE_BETTING` (`MSC_BET_BLOCK`, ID 3 —
     abandoned 2014 stub) and `FEATURE_FEES` (`FEES_FEATURE_BLOCK`,
     ID 9 — permanently off on mainnet by principle: no trade tax).
   - **Planned (13):** `AUTHORITY_ROTATION_BLOCK`, `QSB_BLOCK`,
     `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, `FEATURE_NONFUNGIBLE` (16),
     `FEATURE_DELEGATEDISSUANCE` (17), `FEATURE_NONFUNGIBLE_ISSUER`
     (18), `FEATURE_NFTS` (20), `FEATURE_AMOUNTBOUNDS` (21),
     `FEATURE_SEND_TO_MANY` (19 — public disclosure complete; gated on
     `FEATURE_AMOUNTBOUNDS` and authority rotation), `FEATURE_STOV1`
     (10), `FEATURE_FREEZENOTICE` (14), and `FEATURE_FREEDEX` (15).
   Gate passed: zero unowned activation placeholders remain.

## Phase 2 — Transaction friction (no consensus changes)

5. **Track 2a — hardened RPC/ZMQ proxy.** Build the hardened
   read+broadcast proxy specified in OMNILAB-EVAL.md §2(a) (closes the
   stock whitelist_proxy gaps: no client auth, no TLS, no rate limits,
   prefix allowlist). Implemented in zero-dependency Rust as
   `rust/crates/mastercoin-proxy`. Gate: spec conformance +
   rate-limit/auth/zero-retry-broadcast tests.
6. **Track 2b — offline Class C tx builder.** Implement the offline
   builder workflow in OMNILAB-EVAL.md §2(b): payload construction,
   P2SH-SegWit (`3...`) assembly, offline signing, proxy broadcast.
   Implemented in zero-dependency Rust as `rust/crates/mastercoin-wire` +
   `rust/crates/mastercoin-tx`. Gate: golden-vector parity with
   `create_payload_tests.cpp` / `script_dust_tests.cpp` and regtest
   end-to-end against `maintained` (Track 3 matrix in OMNILAB-EVAL.md §3
   is the test surface).
7. **Wallet fee ergonomics.** Fee estimation that understands Class C
   sizing (model in `contrib/mastercoin/size.py`, ported to
   `mastercoin-wire::vsize`), and funded-send as a first-class wallet
   flow. Owner: Muse. Gate: functional tests on regtest.

## Phase 3 — The whitepaper, completed

Real mainnet activation broadcasts wait on the re-issued
feature-activation authority (see `doc/mastercoin/authority-rotation.md`).

8. **Whitepaper feature audit.** Inventory what the original Mastercoin
   whitepaper promised against what already exists in the tree (much may
   already be implemented): savings/reversible sends, rate-limited
   addresses, data feeds, pegged currencies, bets/CFDs. Audit complete
   11 Dec 2026 (3 exists / 2 partial / 5 missing); publication pending
   merge of `doc/mastercoin/WHITEPAPER-AUDIT.md` from branch
   `muse/20261211-1310-whitepaper-audit`. Owner: Muse (tree audit).
   Gate: audit table published; each feature marked
   exists / partial / missing with file references.
9. **Ship NFTs (transaction types 5/201), delegated issuance (types
   73/74), and Send-to-Many (type 7, gated on `FEATURE_AMOUNTBOUNDS`).**
   Behind clean, dated activations on their own feature branches — never
   directly on `maintained`. Public disclosure for Send-to-Many is
   complete; mainnet activation follows `AUTHORITY_ROTATION_BLOCK` and
   `FEATURE_AMOUNTBOUNDS`. Gate: per-feature design + activation review
   by Antony.

## Phase 4 — Privacy layer

10. **Private, cheap layer (PR #12 direction).** Peg in by an ordinary
    Omni send, move the claim off-chain, peg out for settlement.
    OMNILAB-EVAL.md §1 verdict: the OmniBOLT codebase is rejected (its
    settlement is type 7, never activated on mainnet; its LND fork is
    frozen at v0.14.2 since Aug 2023). Implemented as the Privacy
    Foundation PoC on `maintained` (PRIVACY-FOUNDATION.md Milestones
    1–8; M4.1 wiring merged via PR #23, 48-byte pool-bound L1 anchors);
    the shielded federation pool is the shipped design. Gate:
    production-hardening review before any real-funds use.

## Phase 5 — Issuers and exchange

11. **Issuer tooling — pilot target: a private stablecoin on Mastercoin,
    settled on the Bitcoin network (named target, Antony, 11 Dec 2026).**
    The Track 2a proxy is the backend; add the operational layer for
    managed-property issuers (fee handling, freezing workflows,
    reporting). The pilot thesis: issuers are moving toward privacy as a
    feature (Circle's USDCx on Aleo is the proof of appetite), and
    Mastercoin is the only stack that pairs a decade-live managed-property
    issuance layer (grant/revoke, freezing) with a shielded transfer
    layer that is private by default yet auditable by the issuer
    (auditor view-key export, Phase 4) — private for users, auditable
    for the issuer's compliance desk, settled on Bitcoin. Gate: one
    issuer pilot, structured as a private stablecoin issuance.
12. **DEX, in evidence order.** (a) Metadex UX on existing consensus;
    (b) atomic swaps (no activation needed) — **BTC ↔ XMR cross-chain
    adaptor swaps** (cryptographic core in PR #26, `poc/xmr_swap.py`).
    Delivered: cryptographic core (PR #26, `poc/xmr_swap.py`); Rust
    port with byte-for-byte Python parity (PR #31,
    `poc-rs/src/xmr_swap.rs`); direct Bitcoin L1 P2WSH lock script
    binding the same adaptor secret, 144-block CSV refund (PR #32,
    `poc-rs/src/btc_lock.rs`) — the L1 route was chosen over the 2-of-3
    peg bridge. Remaining (**Owner: Muse**):
    - **Monero `monero-wallet-rpc` integration** (2-party Ed25519 lock
      output `S_lock = S_maker + T_ed`, confirmation verification, and
      secret `t` extraction from confirmed Monero spend) against a
      stagenet node on the Lenovo (Stage C, in progress);
    - **Live orchestration** and the end-to-end Signet ↔ Stagenet
      acceptance run with abort/refund proof (Stage D), gated on the
      M8 security audit (Fast Lane job 20261211-1757).
    Gate: end-to-end Signet ↔ Stagenet atomic swap + abort/refund proof.
    (c) external venue routes (e.g. Hyperliquid) — DEFERRED by Antony
    (Q5-A, 11 Dec 2026) until Phase 2 and Steps 12a/12b have shipped;
    do not let a bridged listing lock the architecture by sunk cost.

## Rust-first architecture policy (adopted 11 Dec 2026)

- **L1 consensus anchor stays C++ through Phase 0:** `src/omnicore/`
  remains the reference L1 engine while 24.1 ships, Stage 0 mainnet
  replay completes, and `port/core-v32.1` lands.
- **All new Mastercoin layers are Rust-first:** Zero-dependency Cargo
  workspace under `rust/` (`mastercoin-wire`, `mastercoin-tx`,
  `mastercoin-proxy`) plus `contrib/mastercoin/poc-rs`
  (`mastercoin-shielded`).
- **Post-Stage-0 trigger for standalone Rust L1 indexer:** Once the
  Stage 0 `omni_getconsensushash` checkpoint oracle is published, use it
  as an automated differential-test harness to build a standalone Rust
  Omni indexer (talking to unmodified `bitcoind` via RPC/ZMQ, reusing
  `mastercoin-wire`), retiring the perpetual Bitcoin Core fork tax.

## Standing gates

- Nothing merges to `maintained` without verification on its current
  head. Merges touching `src/`, consensus, or CI/release configuration
  require Antony's tap; PRs confined to `contrib/mastercoin/` with zero
  `src/` changes may merge on green suites without a per-merge tap
  (rule adopted 11 Dec 2026). Consensus-touching work only on feature
  branches. No public disclosure material outside the coordinated
  process.
