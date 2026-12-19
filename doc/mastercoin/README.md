# Mastercoin Protocol & Architecture Documentation

Start here: **[MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md)** — the canonical end-to-end **Mastercoin v2 Protocol Specification** (L1/L2/Dual layer placement matrix, `MSC` `#1` economic model, canonical feature-gate & transaction-type registries, 10/10 completion of J.R. Willett's 2012/2013 whitepaper, and the modern post-whitepaper stack).

---

## 1. Overview, Roadmap & Registries

- **[MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md)** — Canonical Mastercoin v2 Protocol Specification, including the §1.3 terminology block (`MSC` = property `#1`; "Mastercoin-layer asset" = any property issued on the layer).
- **[DISCUSSIONS-RFC-V2-SPEC.md](DISCUSSIONS-RFC-V2-SPEC.md)** — Pinned GitHub Discussions "Start Here / RFC on the v2 Spec" overview and review prompts.
- **[REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md)** — Sequenced Phase 0–5 execution plan, `MSC` value-proposition thesis, and standing merge/activation gates.
- **[WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md)** — Source audit of all 10 capabilities promised in *The Second Bitcoin Whitepaper* against `src/omnicore/`, with links to every shipped or specified completion.
- **[COHESION-AUDIT.md](COHESION-AUDIT.md)** — Codebase consistency and cohesion audit (issue #384): seven-dimension review with reproducible checks, file/line evidence and severity ratings.
- **[FEATURE-GATES.md](FEATURE-GATES.md)** — Machine-verified inventory of the `src/omnicore/rules.{h,cpp}` activation gates. The generated table currently parses 33 gates (19 active on mainnet, 12 planned, 2 retired), while `src/omnicore/rules.h` carries 34 gate fields: the parser misses brace-initialized `PEGGED_FEATURE_BLOCK` (`FEATURE_PEGGED`) until the F-1 parser fix lands (`python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md`).
- **[FEATURE-GATE-PARSER-FIX-SPEC.md](FEATURE-GATE-PARSER-FIX-SPEC.md)** — F-1 fix specification for the feature-gate inventory parser (parse brace-initialized `PEGGED_FEATURE_BLOCK`, add the `FEATURE_PEGGED` row, fail on a `FEATURE_*` constant with no parsed gate). Not yet implemented.
- **[OPERATOR-CONFIG.md](OPERATOR-CONFIG.md)** — Machine-verified inventory of all 13 C++ `-omni*` daemon flags and 72 Rust service configuration fields with `secret`/`public` sensitivity and MCP redaction parity (`python3 contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md --require-mcp-redaction`).
- **[authority-rotation.md](authority-rotation.md)** — Height-gated steward key rotation (`AUTHORITY_ROTATION_BLOCK`) for feature activations, deactivations, and alerts.
- **[COST-MODEL.md](COST-MODEL.md)** — What a transfer costs and why: one compact Bitcoin fee vs Ethereum L1 gas-metered execution, with the congestion, L2 and no-general-computation caveats attached. Sizes from [FEES.md](FEES.md).
- **[ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md)** — Short issuer quick-start: get test coins, issue a token, send it, and check balances on signet (or regtest).

## 2. L1 Protocol Extensions & Whitepaper Completions

All new L1 consensus features ship parked at `NEVER_ACTIVATED_BLOCK` on mainnet until Stage 0 replay verification and an explicit activation height decision:

- **[PEG-DESIGN.md](PEG-DESIGN.md)** — Protocol-level pegged currencies (`FEATURE_PEGGED = 22`, Types `57–62`): bonded redemption fund with pro-rata failure rule (Phase A in-kind, Phase B oracle-priced). Companion reviews: [PEG-REDTEAM.md](PEG-REDTEAM.md), [PEG-PRIOR-ART.md](PEG-PRIOR-ART.md).
- **[design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md)** — Consensus Savings Addresses & Guardian-Reversible Sends (`FEATURE_SAVINGS = 23`, Types `10`, `11`, and `0 v1`).
- **[design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md)** — Rolling-window Rate-Limited Addresses (`FEATURE_RATELIMIT = 24`, Types `12` and `14`; supersedes initial sketch [RATE-LIMITED-ADDRESSES.md](RATE-LIMITED-ADDRESSES.md)).
- **[DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md)** — DAC / token-holder voting: Tier 1 zero-consensus `AnyData` (`MCVT` v1) + gasless signed ballots + L2 ZK-nullifier path, and optional Tier 2 binding execution (`FEATURE_VOTING = 25`, Types `80–82`).

## 3. L2 Privacy, Post-Quantum & Desktop UX

- **[PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md)** — Hybrid Post-Quantum Shielded Layer (`mastercoin-shielded`: `ML-KEM-768 + X25519`, 64-bit Bulletproofs, Triptych rings, `msc1...` PQ subaddresses, programmable time-boxed disclosure rules, and 48-byte `"MSC1"` L1 anchors).
- **[PRIVACY-HARDENING-AUDIT.md](PRIVACY-HARDENING-AUDIT.md)** — Adversarial cryptography and operator-quorum audit checklist for `mastercoin-shielded`.
- **[PRIVACY-OPERATOR-VISIBILITY.md](PRIVACY-OPERATOR-VISIBILITY.md)** — Audit of what shielded-pool, checkpoint-signer and bridge-operator roles learn, with a minimisation design.
- **[PRIVACY-EDGE-CORRELATION.md](PRIVACY-EDGE-CORRELATION.md)** — Draft spec for mitigations to peg-in/peg-out amount and timing edge correlation (denomination buckets, withdrawal queueing, decoys).
- **[MEMBERSHIP-PROOF-UPGRADE-SPEC.md](MEMBERSHIP-PROOF-UPGRADE-SPEC.md)** — Draft spec moving shielded membership proofs from Triptych sampled rings to full-set membership.
- **[design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md)** — Design only, not built: consensus-enforced shielded pool for Mastercoin-native assets (shield, transfer and unshield verified by every node, per-property turnstile, per-block verification cap), off until an approved activation height. Marks the 2-of-3 federation pool signet/prototype-only.
- **[design/FORCE-EXIT.md](design/FORCE-EXIT.md)** — Design only, not built: complete design for the shielded BTC / federation pool force-exit (issue #306), including the pre-signed-exit family evaluation and BitVM claim-track assessment. Evidence report: [evidence/306-SUPERSESSION-DRILL.md](evidence/306-SUPERSESSION-DRILL.md) (drill written; not run live in that session).
- **[QSB-ADOPTION.md](QSB-ADOPTION.md)** — Quantum-Safe Bitcoin (`QSB_BLOCK`, `QSB_ID_V2_BLOCK`) bare-script spend authorization, `qs1`/`qsb1` addressing, and multi-GPU grinding. Runbooks: [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md), [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md).
- **[QSB-MAINNET-RUN.md](QSB-MAINNET-RUN.md)** — QSB mainnet run plan (#65): preparation only, no spend, gated on the signet rehearsal and maintainer go.
- **[QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md)** — QSB grind-cost reduction and v2 profile fit analysis (Fireblocks PQB and Espresso PQSB).
- **[BDK-INTEGRATION.md](BDK-INTEGRATION.md)** — Building L1 Class C Mastercoin transactions with BDK (`bdk_wallet`) using `TxOrdering::Custom`, with caveats for sender selection and Send-To-Many.
- **[PQB-USE-CASE.md](PQB-USE-CASE.md)** — PQB (David Johnston; implemented by Bernardo Johnston) as a business use-case of the QSB quantum-safe layer: outsourced GPU grinding for quantum-safe vault spends, paid in Grind Credits, a Mastercoin-layer asset.
- **[PQB-PROVIDER-GUIDE.md](PQB-PROVIDER-GUIDE.md)** — PQB provider guide: receiving grind packets, running the search, returning verifiable hits.
- **[PQB-VAULT-OWNER-GUIDE.md](PQB-VAULT-OWNER-GUIDE.md)** — PQB vault-owner guide: creating and funding a vault, exporting packets, verifying hits, assembling the witness and broadcasting.
- **[REMOTE-PROVING-AND-GRINDING.md](REMOTE-PROVING-AND-GRINDING.md)** — design notes (issue #287): remote proving for light clients, shield-then-grind, and the Grind Credits decision record; two safety guardrails recorded, nothing built yet.
- **[HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md)** — Post-algebraic / hash-only survival architecture (Tier 0–3 threat model assuming ECC, RSA, *and* structured lattices could fail), `WOTS+-SHA256` / `HashMerkle` signatures, `MCQR` L1 emergency recovery bindings, PSK-mixed envelopes, and `mastercoin-tx` quantum-hygiene guardrails.
- **[DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md)** — User & operator guide for **Mastercoin-Qt** (Quantum, Shielded, Commerce, and 0-Download Light Mode) and `mastercoin-desktop`.
- **[MOBILE-WALLET-DESIGN.md](MOBILE-WALLET-DESIGN.md)** — First-party iOS/Android mobile wallet design (Flutter + Rust FFI, hybrid-PQ shielded and QSB support, zero-sync light mode).
- **Early L2 exploration notes:** [DESIGN.md](DESIGN.md), [LAYER-NOTE.md](LAYER-NOTE.md), [FEES.md](FEES.md) (`contrib/mastercoin/size.py`), and [POC-MEASUREMENTS.md](POC-MEASUREMENTS.md).

## 4. Non-Custodial Commerce, Conditional Contracts, Swaps & Bridges

- **[COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)** — Non-custodial 2-of-3 / 3-of-5 BIP-67 multisig escrow (`mastercoin-escrow`), partial-split rulings, `nLockTime` refunds, Private Web-of-Trust (`wot.rs`), gasless sponsorship (`mastercoin-sponsor`), and `MSC` (`#1`) operator bonds.
- **[L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)** — Oracle-blind L2 Adaptor-Signature Discreet Log Contracts (DLCs) & shielded conditional settlement superseding retired L1 Type 40 (`FEATURE_BETTING`). Historical L1 evaluation: [BETS-CFDS.md](BETS-CFDS.md).
- **[M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md)** — Cryptographic security audit of `mastercoin-swap` (`SwapLeg` pair-agnostic atomic swaps, BIP-340 Schnorr adaptors, and 128-round `secp256k1 ↔ ed25519` cross-curve DLEQ proofs for `BTC/MSC ↔ XMR` and additional chains).
- **[BITVM-BRIDGE.md](BITVM-BRIDGE.md)** & **[BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md)** — `1-of-N` trust-minimized BitVM bridge verification and bonded challenger watcher economics.
- **[design/BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md)** — Design only, not built: batched settlement on Bitcoin (issue #381), L1 footprint, correctness mechanisms, and composition with the shielded pool, sponsor model and BitVM watcher.

## 5. Ecosystem Evaluations, Operations & Build Verification

- **Prior-art evaluations:** [OMNILAB-EVAL.md](OMNILAB-EVAL.md) (OmniLab / OmniBOLT evaluation), [TRADELAYER-EVAL.md](TRADELAYER-EVAL.md), [DUCTOR-ADOPTION.md](DUCTOR-ADOPTION.md).
- **[INDEXER-WITH-ELECTRS.md](INDEXER-WITH-ELECTRS.md)** — Wallet developer guide: running `mastercoin-indexer` as a companion server next to electrs (one Bitcoin node feeds both; the wallet queries electrs for BTC data and the indexer for Mastercoin balances and transaction details), with setup flags, RPC calls, reorg behaviour and current gaps.
- **Operations, fuzzing & releases:** [reproducible-build.md](reproducible-build.md) (Guix deterministic builds), [RELEASE-READINESS.md](RELEASE-READINESS.md) (first-release checklist and doc gaps; releases and tags need maintainer approval), [QT5-HOMEBREW-PLAN.md](QT5-HOMEBREW-PLAN.md) (Qt 5/Homebrew transition plan), [design/FAST-SYNC-STATE-SNAPSHOT.md](design/FAST-SYNC-STATE-SNAPSHOT.md) (fast fresh sync and verified state snapshot design, issue #425), [fuzzing-omni.md](fuzzing-omni.md) (C++ libFuzzer & differential fuzzing), [state-backup.md](state-backup.md) (Omni state DB backup/restore), and [assets/README.md](assets/README.md) (official brand assets).
- **[FIRST-PR.md](FIRST-PR.md)** — Contributor quickstart: open a first PR in 30 minutes using the `std`-only Rust workspace.
- **[SECURITY-REVIEW-CHECKLIST.md](SECURITY-REVIEW-CHECKLIST.md)** — Contributor security review checklist: attack tests, the 12 Omni pitfalls, and PR-description rules.

## 6. Review, QA & Retrospective Records

- **[rereview/516-QA-PACK.md](rereview/516-QA-PACK.md)** — QA evidence pack for PR #516 (main Linux CI failure diagnosis/fix).
- **[rereview/CODE-WAVE-20261214.md](rereview/CODE-WAVE-20261214.md)** — Independent re-review of ordinary-code PRs merged 14–17 Dec 2026.
- **[rereview/DOCS-WAVE-20261214.md](rereview/DOCS-WAVE-20261214.md)** — Independent re-review of documentation-heavy PRs merged 14–18 Dec 2026.
- **[rereview/RETRO-AUDIT-20261218-MERGES.md](rereview/RETRO-AUDIT-20261218-MERGES.md)** — Retro-audit of PRs merged after the 18 Dec 2026 code-wave close.
- **[rereview/RETRO-AUDIT-20261219-MERGES.md](rereview/RETRO-AUDIT-20261219-MERGES.md)** — Retro-audit of PRs merged into `main` on 19 Dec 2026.
- **[rereview/SETTLEMENT-340-FIX-AUDIT.md](rereview/SETTLEMENT-340-FIX-AUDIT.md)** — Independent audit of the PR #340 shielded-v3 settlement fix.
- **[rereview/VERDICT-446.md](rereview/VERDICT-446.md)**, **[rereview/VERDICT-447.md](rereview/VERDICT-447.md)**, **[rereview/VERDICT-459.md](rereview/VERDICT-459.md)** — Independent verdicts on PRs #446, #447, and #459.
- **[rereview/REVERDICT-446-447.md](rereview/REVERDICT-446-447.md)**, **[rereview/REVERDICT2-446-447.md](rereview/REVERDICT2-446-447.md)** — Delta re-verdicts on corrected PR #446 / #447 heads.
- **[rereview/REVERDICT-459.md](rereview/REVERDICT-459.md)** — Delta re-verdict on PR #459.
