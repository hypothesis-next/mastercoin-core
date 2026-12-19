# Pinned GitHub Discussions Post — Start Here / RFC on the Mastercoin v2 Specification

> **Status note (16 Dec 2026):** the 2-of-3 federation shielded pool described here is **signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved direction is a consensus-enforced pool that every Mastercoin node verifies, held by protocol rules rather than keys (design only, not built, off until an approved activation height): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

> **Posting note for maintainer (`@voantony`):**  
> - **Destination:** `https://github.com/mastercoin-MSC/mastercoin-core/discussions`  
> - **Suggested Category:** `Announcements` (or `General`), then click **Pin discussion**.  
> - **Suggested Title:** `Start Here: Mastercoin v2 Protocol Specification (RFC) & Call for Reviewers / Contributors`  
> - Everything below the horizontal rule is ready to paste verbatim as the Discussion body.

---

Welcome to **Mastercoin Core** (`mastercoin-MSC/mastercoin-core`).

Mastercoin invented user-issued tokens, crowdsales, and decentralized token orderbooks on Bitcoin in 2013 (`GENESIS_BLOCK = 249498`), later branded Omni Layer. This repository is the maintained forward implementation of the protocol: **the same Bitcoin chain, the same property IDs, and Omni Core `v0.12.0.1`-compatible mainnet L1 consensus rules**, paired with a modern, zero-dependency (`std`-only) Rust L2 privacy, cross-chain atomic-swap, and commerce stack.

We have just published the canonical **Mastercoin v2 Protocol Specification** and opened the repository for public protocol review and outside contributors:

- **Canonical v2 Specification:** [`doc/mastercoin/MASTERCOIN-SPEC.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/MASTERCOIN-SPEC.md)
- **Subsystem Spec Index:** [`doc/mastercoin/README.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/README.md)
- **Sequenced Roadmap:** [`doc/mastercoin/REVIVAL-ROADMAP.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/REVIVAL-ROADMAP.md)
- **Feature-Gate Disposition Registry:** [`doc/mastercoin/FEATURE-GATES.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/FEATURE-GATES.md) (the generated inventory currently parses 33 gates; `src/omnicore/rules.h` carries 34 gate fields because the parser misses `PEGGED_FEATURE_BLOCK` until the F-1 parser fix lands — see [`FEATURE-GATE-PARSER-FIX-SPEC.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md))
- **2013 Whitepaper 10/10 Audit:** [`doc/mastercoin/WHITEPAPER-AUDIT.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/WHITEPAPER-AUDIT.md)

---

## 1. The Architectural Thesis (In Two Laws)

1. **Mainnet L1 Consensus Compatibility Is Absolute.** Nothing on `main` alters `v0.12.0.1` parsing, validation, or state behavior on existing blocks. Every new L1 consensus capability ships parked at `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) until verified against the Stage 0 mainnet replay oracle and scheduled at an explicit activation height.
2. **Touch L1 for Sovereignty; Use L2 for Privacy, Speed, and Bilateral Logic.** Forcing every retail transfer, order update, and conditional contract onto Bitcoin L1 in the clear priced users out during fee spikes and exposed every balance. Mastercoin v2 splits capabilities strictly across three placements (`MASTERCOIN-SPEC.md` §1.2):
   - **L1 Only (Global Canonical State):** Token issuance/crowdsales/NFTs, protocol-level bonded pegged currencies (`FEATURE_PEGGED = 22`), and Quantum-Safe Bitcoin (`QSB`) UTXO spend authorization.
   - **L2 Only (Private, Bilateral, High-Frequency):** Hybrid-PQ shielded transfers (`mastercoin-shielded`), non-custodial 2-of-3/3-of-5 multisig e-commerce escrow & Private Web-of-Trust (`mastercoin-escrow`), oracle-blind Adaptor-Signature DLC conditional contracts (superseding retired L1 Type `40` `FEATURE_BETTING`), and 2-phase gasless PSBT fee sponsorship (`mastercoin-sponsor`).
   - **Dual (L1 Public Treasuries + L2 Private Users):** Transfers/batch payouts, orderbooks + pair-agnostic cross-chain atomic swaps (`mastercoin-swap`), guardian-reversible savings & rate-limited wallets, DAC snapshot/ZK voting, and oracle feeds.

On economics (`MASTERCOIN-SPEC.md` §2): `MSC` (`#1`) has fixed 2013 Exodus supply, zero inflation, and **zero protocol trade tax** (`FEATURE_FEES = 9` was never activated on mainnet and is permanently retired). Nobody needs `MSC` to send, issue, run crowdsales, trade on the MetaDEx, shield or swap Mastercoin assets (every transaction still pays ordinary Bitcoin miner fees), and retail stablecoin users need not even hold `BTC` (via `mastercoin-sponsor`). `MSC` has three specific uses, none of them a toll on using the protocol: (1) one eligible bond asset for pegged-currency issuers (any eligible fixed-supply property qualifies; `MSC` is a natural choice because its supply is fixed, not a requirement; gated on mainnet), (2) the live mainnet `Send-To-Owners` burn (`1 willet` per recipient, paid in `MSC`), the one place a sender must hold `MSC`, and (3) opt-in operator/arbitrator/sponsor bonds (never a gate; no on-chain slashing yet). The legacy BTC-for-asset DEx (Type 20) is not an `MSC` use: `FEATURE_FREEDEX` was activated on mainnet by an on-chain feature activation and has been active since block `627250` (April 2020), so any Mastercoin asset can be offered for BTC there (the MetaDEx also trades any pair).

---

## 2. Honest Maturity Snapshot (What Is Live, Built, Draft, and Unproven)

We want reviewers looking at real code and honest boundaries — not vaporware claims:

- **Live on Bitcoin Mainnet today:** Core L1 issuance (`50–56`, `70–72`, `185–186`), crowdsales, `Send-To-Owners` dividends (`3`), `DEx`/`MetaDEx` (`20/22`, `25–28`), and `AnyData` (`200`); plus L2 convention-variant 2-of-3 multisig escrow (`mastercoin-escrow`), offline Class C/Taproot transaction signing (`mastercoin-tx`), gasless fee sponsorship (`mastercoin-sponsor`), RPC firewall (`mastercoin-proxy`), and Tier 1 zero-consensus `AnyData` (`MCVT` v1) DAC snapshot voting (`mastercoin-indexer`, `mastercoin-tx`).
- **Upstream L1 Hardening & Public Disclosures Merged on `main`:**
  - Replaced all 12 mainnet block-`999999` (~late April 2027) unactivated feature sentinels with `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) so unactivated or deactivated features cannot silently turn on at block `999,999` ([`OmniLayer/omnicore#1330`](https://github.com/OmniLayer/omnicore/issues/1330), upstream PR [`#1331`](https://github.com/OmniLayer/omnicore/pull/1331)).
  - Fixed three `SendToMany` consensus/crash bugs (zero-amount assertion abort reachable via Test Ecosystem bypass, `> INT64_MAX` sign-flip, and multi-entry `uint64_t` wraparound) plus silent Class B fallback past the Class C payload cap ([`OmniLayer/omnicore#1340`](https://github.com/OmniLayer/omnicore/pull/1340), [`#1341`](https://github.com/OmniLayer/omnicore/pull/1341)).
- **Built & Tested in CI on `main`, Gated / Awaiting Audit or Live Pilot:**
  - **12-crate `std`-only Rust workspace (`rust/crates/`, zero `crates.io` dependencies):** `mastercoin-wire`, `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-escrow` (incl. Mode A1 `P2SH-P2WSH` ECDSA adaptor DLCs & `t`-of-`n` Schnorr oracle quorums), `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-shielded`, `mastercoin-swap`, `mastercoin-desktop`, `mastercoin-mcp`, and `mastercoin-mobile-ffi`.
  - **Hybrid-PQ Shielded Layer (`mastercoin-shielded`):** `ML-KEM-768 + X25519` note encryption, 64-bit Bulletproofs, Triptych linkable rings, `msc1...` PQ subaddresses, programmable time-boxed disclosure rules, and 48-byte `"MSC1"` L1 anchors. *Custody note:* pre-signed `nLockTime` exits protect un-admitted peg-ins; in-pool balances rely on a 2-of-3 operator quorum verified by per-transfer ZK solvency proofs (awaiting external cryptography audit & testnet pilot before real-funds use).
  - **Pair-Agnostic Cross-Chain Atomic Swaps (`mastercoin-swap`):** BIP-340 Schnorr adaptors and hardened 128-round constant-time `secp256k1 ↔ ed25519` DLEQ proofs for `BTC/MSC ↔ XMR` (live Signet ↔ Stagenet execution & crash-safe journal open in PR [#232](https://github.com/mastercoin-MSC/mastercoin-core/pull/232) / [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30)).
  - **Quantum-Safe Bitcoin (`QSB_BLOCK`, `QSB_ID_V2_BLOCK`):** Hash-based bare-script spend authorization, `qs1`/`qsb1` addressing, encrypted `wallet.dat` persistence, and public-only GPU grinding — parked at `NEVER_ACTIVATED_BLOCK` on mainnet pending security audit ([#118](https://github.com/mastercoin-MSC/mastercoin-core/issues/118)) and the Signet QSB milestone ([#65](https://github.com/mastercoin-MSC/mastercoin-core/issues/65)).
- **Specified / Draft (Design Complete, Implementation In Progress or Gated):**
  - **Protocol-Level Bonded Pegged Currencies (`FEATURE_PEGGED = 22`, Types `57–62`):** Specified in [`PEG-DESIGN.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/PEG-DESIGN.md) and red-teamed in [`PEG-REDTEAM.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/PEG-REDTEAM.md); C++ implementation is **merged** in [PR #79](https://github.com/mastercoin-MSC/mastercoin-core/pull/79) (15 Dec 2026) and parked at `NEVER_ACTIVATED_BLOCK` on mainnet ([#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)).
  - **L1 Guardian-Reversible Savings & Rate-Limited Addresses (`FEATURE_SAVINGS = 23`, `FEATURE_RATELIMIT = 24`):** Specified in [`design/REVERSIBLE-SENDS.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/design/REVERSIBLE-SENDS.md) and [`design/RATE-LIMITED-ADDRESSES.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md) (L2 vault PoC in `contrib/mastercoin/poc/vault.py`).
  - **BitVM `1-of-N` Bridge & Challenger Watchers:** Specified in [`BITVM-BRIDGE.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/BITVM-BRIDGE.md) and [`BITVM-WATCHER-DESIGN.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/doc/mastercoin/BITVM-WATCHER-DESIGN.md) ([#59](https://github.com/mastercoin-MSC/mastercoin-core/issues/59)).
- **Not Proven Yet (Pre-Release Gates):**
  - **Stage 0 full mainnet replay** comparing `main` against `v0.12.0.1` (full reparse reached chain tip on 17 Dec 2026 with zero mismatches against the embedded checkpoints; `omni_getcurrentconsensushash` checkpoint publication held pending the consensus-hash cross-check).
  - **Independent second-builder Guix verification** ([#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211)) before cutting the first tagged release.

---

## 3. Specific RFC Questions for Protocol & Security Reviewers

Reply directly in this Discussion (or on the linked issues) — critical pushback and failure-mode analysis are especially valued:

1. **L1 vs. L2 Layer Placement (`MASTERCOIN-SPEC.md` §1.2):** Are there edge cases where our boundary (e.g., retiring L1 Type `40` betting in favor of L2 adaptor-signature DLCs, while keeping bonded peg redemption on L1) creates composability or censorship-resistance gaps?
2. **Bonded Pegged Currencies (`PEG-DESIGN.md`, #38, merged PR #79):** Try to break the pro-rata failure rule, Phase A in-kind vs. Phase B `t`-of-`n` oracle-priced reserve math, `STALE_EXIT` windfall/liveness rules, and epoch settlement boundaries.
3. **Hybrid-PQ Shielded Pool & Programmable Disclosure (`PRIVACY-FOUNDATION.md`, `PRIVACY-HARDENING-AUDIT.md`):** Scrutinize the pure-Rust `ML-KEM-768 + X25519` + Triptych + 64-bit Bulletproofs implementation, decoy sampling, time-boxed auditor disclosure rules, and 2-of-3 quorum threat model.
4. **Cross-Chain `SwapLeg` & L2 DLC Cryptography (`M8-SECURITY-AUDIT.md`, `L2-CONDITIONAL-CONTRACTS.md`, #30):** Review the constant-time 128-round `secp256k1 ↔ ed25519` cross-curve DLEQ proof, adaptor secret extraction, and asymmetric refund timelock invariants.
5. **BitVM Watcher Economics & QSB Spend Rules (`BITVM-WATCHER-DESIGN.md` #59, `QSB-ADOPTION.md` #118, #35):** Critique challenger bond/fee sustainability during quiet periods, graceful operator exit, QSB Class C sender rules, and whether Mastercoin should ever allow Taproot witness-envelope embedding ([#35](https://github.com/mastercoin-MSC/mastercoin-core/issues/35)).

---

## 4. How to Contribute Today

You do not need to ask permission or compile 10-year-old C++ dependencies to get started:

- **2-Second Offline Rust Quickstart:**  
  `cargo test --release --manifest-path rust/Cargo.toml`  
  *(Zero `crates.io` dependencies — works offline out of the box.)*
- **Pick up a Starter Task:** Browse [`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue) and [`CONTRIBUTING.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/CONTRIBUTING.md).
- **Attest Reproducible Guix Binaries:** Run a second-builder Guix verification and post your `SHA256SUMS` diff on [#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211).
- **Security Issues:** Please never post exploitable vulnerabilities publicly — use [`SECURITY.md`](https://github.com/mastercoin-MSC/mastercoin-core/blob/main/SECURITY.md) (`antonyvo [at] mastercoin.org` or GitHub private vulnerability reporting).
