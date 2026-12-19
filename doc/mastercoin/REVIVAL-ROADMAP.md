# Mastercoin Revival Roadmap

> **Status note (16 Dec 2026):** the 2-of-3 federation shielded pool described here is **signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved direction is a consensus-enforced pool that every Mastercoin node verifies, held by protocol rules rather than keys (design only, not built, off until an approved activation height): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

**Architecture:** [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) — the v2 protocol
specification this plan sequences the delivery of.

Sequenced plan adopted 11 Dec 2026 (the maintainers), reassessed 13 Dec 2026
against the live `main` tree. Each item names its status and its
gate. The base line is `main` (Bitcoin Core 24.1, v0.12.0.1
consensus rules); the stable v0.12.0.1 reference is
`muse/20261210-2325-se-muse-omnicore-maintained-branch-stable` @ `4c2d24bb`.

Stewardship: as of December 2026 the `mastercoin-MSC` organization is
under active stewardship again — org ownership sits with the
maintainers doing the work, the upstream Omni Core maintainer is
reviewing the new work and in discussion about consolidating the two
trees, and the org's historical owners are engaged in that discussion.

## Why: the value proposition

There is no MSC economy today: MSC sits with its original holders, the
built-in exchange is empty, and the first era's issuers have left. This
roadmap exists to change that, on one thesis.

What killed the first era was friction. Every protocol action is a
Bitcoin transaction, and when L1 fees spiked (2017, the inscription era)
moving a token here cost dollars while the same transfer elsewhere cost
cents; issuers did the arithmetic and left. The design answer is to
touch the expensive layer only where one fee is amortized over many
actions: issuance and settlement stay on L1 (rare, large events), and
everyday circulation moves to L2 rails that net back to Bitcoin
occasionally (Phase 4/5; core shielded federation built on `main`,
pending external audit and testnet pilot). On L1, Send-to-Many (type 7)
is planned for Phase 3 (gated on `FEATURE_AMOUNTBOUNDS` and authority
rotation after completed public disclosure) for modest batch payouts,
though Class C encoding still caps it at ~7 recipients per transaction
so high-volume circulation belongs on L2. The L2 leg is stated plainly,
because an earlier draft's "Lightning-class" framing misstated it: the
Phase 4 pool is 2-of-3 federated custody. Pre-signed `nLockTime` exits
protect un-admitted peg-ins only; once value circulates in-pool,
balances rely on the federation, checked by zero-knowledge solvency
proofs on every transfer and L1 anti-equivocation anchors. The fee
environment also helps: the mempool has sat near minimum relay fees for
much of the past year, so the miner fee on a plain L1 token send is
cents again — but the miner fee is not the whole cost. Every Omni
reference output locks ~1,620–1,638 sat of 3× dust, SegWit and Taproot
addresses are consensus-rejected on mainnet today, and P2SH spends
measure ~400 vB. The 3× dust multiplier is a 2014 safety margin, not a
necessity; it is on the Phase 3 fee agenda under the principle that this
protocol carries no artificial friction.

The offer, to a person or a community: issue your own asset on Bitcoin
with one transaction — no new chain, no custodian, no listing committee;
settle it on the built-in MetaDEx, which nobody can delist you from
because there is no list — L1 and the MetaDEx are the sovereign reserve
ledger and settlement court, while retail onboarding and everyday
trading happen inside L2 (a 10-minute-block order book was empty in
2015–16 at sub-cent fees too; features were part of the problem, and
this design says so); trade safely with strangers (the
convention-variant 2-of-3 escrow works on mainnet today via
`mastercoin-escrow`, with dispute rulings that can split a settlement —
partial refunds included; reversible sends and rate-limited addresses
are specified in PR #95 for Phase 3); transact privately by default in
the Phase 4 shielded layer — sender, receiver, amount, and asset graph
hidden, protected against harvest-now-decrypt-later by hybrid
post-quantum ML-KEM-768 + X25519 envelopes — while issuers and
treasurers enforce selective compliance through rule-gated, revocable,
time-boxed programmable disclosure capabilities (superseding permanent
static view keys; `PRIVACY-FOUNDATION.md` §2.4, issue #307) and anchor
solvency, Guix-backed operator attestation receipts, and bonded-redemption
reserves on Bitcoin L1. MSC itself is not a toll on any of this:
nobody needs MSC to send, issue, run a crowdsale, trade on the
MetaDEx, shield, or swap Mastercoin assets, and every transaction pays
ordinary Bitcoin miner fees. MSC has three specific uses, each with its
status stated plainly:

1. **An undilutable bond option for consensus pegs.** An issuer of a
   pegged asset posts a bond in any eligible property
   (`doc/mastercoin/PEG-DESIGN.md` §4.2: "no bond asset is blessed"): a
   fixed-supply property, MSC and TMSC included, or a managed property
   whose issuer and delegate are not the peg's issuer. MSC is a natural
   choice because its supply is fixed and an issuer cannot print more
   of it, but it is not required. Status: merged in PR #79 (15 Dec
   2026), built and parked at `NEVER_ACTIVATED_BLOCK` on mainnet.
2. **The Send-To-Owners burn.** Send-To-Owners distributions burn
   MSC: one transaction that pays every holder of a property their
   pro-rata share, charging the sender 0.00000001 MSC per recipient
   (priced per recipient, because that one transaction makes the
   network update that many balances), a fee the live v0 rules credit
   to no one. Status: live on mainnet since block 342650. It is the
   one remaining case where a sender must hold MSC. Discussion #315
   proposes replacing the burn with a Bitcoin
   miner-fee floor, and the maintainer ruled on 18 Dec 2026 that the
   change ships with the STOV1 activation; until that consensus
   change ships and activates, the v0 burn remains a live MSC
   requirement.
3. **Opt-in operator and escrow-agent bonds.** Escrow agents, gasless
   sponsors and oracles of the commerce layer may post MSC bonds as a
   reputational signal, and wallets size a recommended maximum trade
   as a fraction of the bond. Bonds are opt-in and never a gate:
   unbonded operators may still operate. Status: verification is built
   in `mastercoin-escrow` and `mastercoin-sponsor`; there is no on-chain
   slashing yet; bonds for the Phase 4 shielded-pool operators are
   documented design only.
The legacy BTC-for-asset DEx (Type 20) is not an MSC use: any
Mastercoin asset can be offered for BTC on it. `FEATURE_FREEDEX` (15) was
activated on mainnet by an on-chain feature activation and has been
active since block 627250 (April 2020); the `NEVER_ACTIVATED_BLOCK`
value in the mainnet constructor in `rules.cpp` is only the
pre-activation default. The MetaDEx also trades any pair (since block
438500), and shielded Mastercoin assets are not affected.

MSC's fixed supply (~619k units, concentrated among 2013–2015 early
holders) is what makes it a natural bond asset (use 1) and gives the
operator bonds in use 3 a curated anti-Sybil bootstrap: early operators
either acquire MSC OTC from existing holders or are co-bonded /
underwritten by an existing holder who locks MSC at a dedicated (or
explicitly share-capped) `bond_address` with a cryptographic bond-key delegation
signature and a signed `WotAttestation` (`AttestationKind::Vouch`)
endorsing the operator's `AgentCard` / `IdentityCard`
(`MASTERCOIN-SPEC.md` §2, `COMMERCE-PRIMITIVES.md` §1.5). Three
limits remain explicit: (a) because MSC is a fungible bearer asset once
transferred, supply scarcity is a bootstrap filter, not an ongoing Web
of Trust — persistent reputation comes from the explicit cryptographic
WoT; (b) bond protection is bounded by realistic clearing liquidity and
conservative bond caps (current L1 has no consensus slashing, and
self-asserted `bond_address` claims without a bond-key signature are
never credited); and
(c) OG underwriting is strictly an opt-in market signal, never a
permissioned gate. Liquidity for MSC is thin. The status is stated plainly: the burn
and the legacy DEx pair run today; the peg bond option is built and
gated; operator bonds are opt-in, with no on-chain slashing yet.
Optionality is the maintainer's stated policy direction going
forward (Discussion #315; the burn's removal decided 18 Dec 2026,
shipping with the STOV1 activation): no new MSC use
should be a requirement the protocol imposes. That is a forward
policy, not a description of the live rules today — the
Send-To-Owners burn (use 2) remains a live MSC requirement until
the Discussion #315 consensus change ships and activates. Beyond
the options the protocol offers no functional reason to buy MSC.

On distribution: the protocol takes no position on MSC's price and
promises nothing to holders. If MSC is to matter beyond provenance,
it will be because it circulated — held and used by many people for
their own reasons — the way Bitcoin itself first became real by
being spent. Any distribution by the project's stewards would be a
gift in the plain sense: no toll, no pitch, no promised return. It is the original 2013 asset with a
fixed supply; holding it is a matter of preference, not necessity,
once that change is live.
An earlier draft of this
section promised that protocol fees distribute to MSC holders pro rata;
that was wrong twice over — `FEATURE_FEES` was never activated on
mainnet, and it is permanently retired on mainnet by principle: the
maintainer has decided this protocol will not tax trades to pay
holders. No unnecessary tax, no artificial friction. Private
stablecoins are the expected leading edge (Phase 5): a community's own
dollar, settled on Bitcoin, transacting internally at near-zero
marginal cost.

An economy starts with one issuer, one real asset, one community —
then the second. No airdrops, no listing chase, no price talk. The full
argument, and the standing invitation to push back on it, lives in
issue #70.

## Phase 0 — Credible 24.1 base & consensus oracle (in progress)

1. **Ship the 24.1 line properly.** Guix reproducible builds (issue #62)
   plus cross-platform release bundles (Linux, macOS, Windows — PR #119)
   publishing unsigned binaries and GPG-signed `SHA256SUMS` (key in
   `SECURITY.md`). Gate: green CI on `main` + verifiable release
   artifacts. (Status, 18 Dec 2026: the bundle machinery merged in
   PR #119 and issue #62 is closed; the first signed release has not
   yet been cut, so this gate remains open.)
2. **Stage 0 mainnet replay proof.** Mainnet replay of `main`
   capturing `omni_getcurrentconsensushash` checkpoints as the authoritative
   consensus oracle against v0.12.0.1. Gate: replay reaches tip;
   consensus hashes published with the release notes. (Status,
   18 Dec 2026: a full reparse to tip completed on 17 Dec 2026 with
   zero mismatches against the embedded checkpoints
   (design/FAST-SYNC-STATE-SNAPSHOT.md §2). Oracle publication is
   held pending a consensus-hash cross-check (issue #449); that
   cross-check is in motion (issue #425). The oracle is published
   only once the cross-check completes.)

*(Note: `port/core-v32.1`, whose Stage 1 CMake baseline landed at
`de927bbe`, is tracked as a secondary C++ maintenance line rather than a
Phase 0 release gate. Once the Stage 0 consensus-hash oracle lands, the
standalone Rust L1 indexer in Phase 5 is the primary exit from the
perpetual Bitcoin Core fork tax.)*

## Phase 1 — Retire the dead-feature overhang (complete)

3. **Sentinel cleanup & formal disposition registry — DONE.** PR #13
   replaced the block-999999 placeholders with `NEVER_ACTIVATED_BLOCK`
   (`INT_MAX`) on `maintained`. PR #124 established the enforced
   disposition registry in
   `contrib/mastercoin/tools/feature_gate_inventory.py --check
   doc/mastercoin/FEATURE-GATES.md` covering all 33 gates in the
   generated registry (19 active, 12 planned, 2 retired,
   0 undecided/unparsed). One recorded gap: the inventory parser
   misses `PEGGED_FEATURE_BLOCK` (FEATURE-GATE-PARSER-FIX-SPEC.md),
   so `src/omnicore/rules.h` carries 34 gate fields (13 planned)
   until the F-1 parser fix lands;
   `FEATURE_SAVINGS`, `FEATURE_RATELIMIT` and `FEATURE_VOTING` are
   spec-only and carry no gate constant yet:
   - **Retired (2):** `FEATURE_BETTING` (`MSC_BET_BLOCK`, ID 3 —
     abandoned 2014 stub) and `FEATURE_FEES` (`FEES_FEATURE_BLOCK`,
     ID 9 — permanently off on mainnet by principle: no trade tax).
     Mainnet `ActivateFeature()` refusal merged in PR #125
     (13 Dec 2026; `#123` closed).
   - **Planned (12):** `AUTHORITY_ROTATION_BLOCK`, `QSB_BLOCK`,
     `QSB_ID_V2_BLOCK`, `WITNESS_V0_BLOCK`, `WITNESS_V1_BLOCK`, `FEATURE_NONFUNGIBLE` (16),
     `FEATURE_NONFUNGIBLE_ISSUER` (18), `FEATURE_NFTS` (20),
     `FEATURE_AMOUNTBOUNDS` (21), `FEATURE_SEND_TO_MANY` (19 — public
     disclosure complete; gated on `FEATURE_AMOUNTBOUNDS` and authority
     rotation), `FEATURE_STOV1` (10), and `FEATURE_FREEZENOTICE` (14).
   - **Corrected Dec 2026:** `FEATURE_FREEDEX` (15) is active on mainnet
     (on-chain feature activation, block 627250) and
     `FEATURE_DELEGATEDISSUANCE` (17) is active on mainnet (on-chain
     feature activation, block 702250); the original inventory listed
     both as planned because `rules.cpp` only holds the pre-activation
     default.
   Gate passed on the generated registry: zero unowned activation
   placeholders remain in it, with the parser gap above named rather
   than hidden.

## Phase 2 — Non-custodial Rust & commerce rails (complete)

Zero consensus changes; all components are `std`-only Rust crates under
`rust/crates/` hardened by independent adversarial QA (PR #113) and
verified end-to-end against live `omnicored -regtest` via
`contrib/mastercoin/tools/regtest_rust_e2e.py` (9/9 stages):

4. **Hardened RPC/ZMQ proxy — DONE (`mastercoin-proxy`).** Implements
   `doc/mastercoin/OMNILAB-EVAL.md` §2(a): constant-time client auth,
   exact JSON-RPC allowlist, canonical JSON-RPC re-encoding, rate
   limits, connection caps, and zero-retry broadcast validation.
5. **Offline Class C tx builder & fee sizing — DONE (`mastercoin-wire`,
   `mastercoin-tx`).** Implements `OMNILAB-EVAL.md` §2(b): payload
   codec with golden-vector parity against `create_payload_tests.cpp`
   and `script_dust_tests.cpp`, P2PKH + P2SH-SegWit (`3...`) offline
   signing, Class C vsize modeling, and `--fee-utxo` sponsored sends.
6. **Commerce, issuer & desktop UX rails — DONE (`mastercoin-escrow`,
   `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-desktop`,
   `Mastercoin-Qt` Shielded/Commerce tabs).** Non-custodial 2-of-3
   escrow with dispute splits, 2-phase gasless fee sponsorship + live
   128-bit MetaDEx quote/swap relay, managed-property issuer CLI &
   compliance reporting, standalone desktop shell, and Qt UI tabs.
7. **Fuzzing & continuous adversarial QA — DONE (ongoing).** Omni
   libFuzzer targets (`src/test/fuzz/omni_{payload,script,parse_tx}.cpp`),
   seed corpus generator (`contrib/mastercoin/tools/gen_omni_fuzz_corpus.py`),
   and C++ parser/fuzz hardening (PR #117).

## Phase 3 — L1 protocol upgrades & whitepaper completion (in progress)

Every mainnet L1 consensus change ships behind a `NEVER_ACTIVATED_BLOCK`
gate on its own feature branch, verified against the Stage 0 consensus
oracle, and never activates on mainnet without a separate, explicit
maintainer height decision. Activation sequence:

8. **Steward authority rotation & `FEATURE_AMOUNTBOUNDS` (prerequisite).**
   Replace the placeholder steward multisigs and schedule
   `AUTHORITY_ROTATION_BLOCK` (`doc/mastercoin/authority-rotation.md`),
   then activate `FEATURE_AMOUNTBOUNDS` (ID 21) to close signed 64-bit
   range hazards in DEx sell offers and Send-to-Many prior to new L1
   feature activations. (Status, 18 Dec 2026: not yet executed — the
   rotation and the activation remain open, and Send-to-Many waits
   behind both.)
9. **Quantum-Safe Bitcoin (QSB) spend authorization (issues #41, #65).**
   Core QSB recognition, Bech32 addressing (`qs1`/`qst1`/`qsrt1`), and
   wallet/pregen/RPC tooling are landed on `maintained` (PRs #108,
   #110), and the full-script `QSBHash` security hardening has since
   landed (PR #97). Mastercoin-Qt QSB extensions — 2-helper spends
   with fail-closed Class C sender handling — merged 13 Dec 2026
   (PR #143), as did durable encrypted `wallet.dat` persistence for
   QSB key material (PR #150); `QSB_BLOCK` remains
   `NEVER_ACTIVATED_BLOCK` on mainnet.
   Gate: complete the pre-mainnet security & consensus audit
   remediation (issue #118) and execute the first on-chain QSB
   milestone (#65). A gated Class C sender rule is a separate open
   proposal (issue #162), deliberately not part of this gate.
10. **L1 fee friction & approved feature activations.**
    - Native SegWit (`WITNESS_V0_BLOCK`), Taproot (`WITNESS_V1_BLOCK`),
      and 3× dust multiplier review to cut L1 lockup and vsize costs.
    - Approved feature activations behind dated heights: NFTs
      (`FEATURE_NONFUNGIBLE` [16], `FEATURE_NONFUNGIBLE_ISSUER` [18],
      `FEATURE_NFTS` [20]) and Send-to-Many (`FEATURE_SEND_TO_MANY` [19],
      gated on `FEATURE_AMOUNTBOUNDS`).
11. **Whitepaper completions.** Whitepaper gap audit published in
    `doc/mastercoin/WHITEPAPER-AUDIT.md` (3 exists / 2 partial / 5
    missing). Active design & implementation tracks:
    - **Protocol-level pegged currencies (`FEATURE_PEGGED`, issue #38,
      PR #79, merged 15 Dec 2026; gated):** reserve accounting, 128-bit math, Types 57–62,
      epoch settlement, and RPCs.
    - **Reversible sends & rate-limited addresses (PR #95, specs merged
      13 Dec 2026; not yet implemented):**
      L1 guardian-reversible savings and rate-limited wallet safety.
      Implementation is currently parked.
    - **Cross-property STO v1 (`FEATURE_STOV1` [10]), freeze notice
      (`FEATURE_FREEZENOTICE` [14]).** (FreeDEx, `FEATURE_FREEDEX` [15], is
      already active on mainnet since block 627250.)

## Phase 4 — Shielded federation & privacy assurance (core built — audit & pilot remaining)

12. **Private, cheap L2 circulation (`mastercoin-shielded`).** Peg in
    via an ordinary Omni send (`shield`), circulate off-chain with hidden
    sender, receiver, amount, and asset graph (Triptych ring proofs +
    64-bit Bulletproofs + ML-KEM-768/X25519 hybrid PQ envelopes +
    programmable, revocable, time-boxed disclosure rules superseding
    static view keys), and peg out (`unshield`) while anchoring 48-byte
    pool-bound state roots and Guix-backed operator attestation receipts
    on Bitcoin L1 (`PRIVACY-FOUNDATION.md` §2.4, issue #307). Force-exit
    is a named invariant with its limit stated plainly: pre-signed
    `nLockTime` exits cover un-admitted peg-ins only and degrade after
    the first in-pool transfer (mitigated by operator deposit sweeps
    before refund maturity). `OMNILAB-EVAL.md` §1 rejected OmniBOLT
    (frozen LND v0.14.2); the shielded federation pool is the shipped
    architecture.
    - **Built on `maintained`:** `ShieldedPoolServer`,
      `ShieldedWalletServer`, 2-of-3 operator quorum, encrypted wallet
      store, SOCKS5/Tor transport, shuffled epoch batching, recency-
      weighted decoy sampling, peg-out decorrelation, L1 bridge watcher,
      and adversarial fuzz harness (PRs #101, #104, #112, #115).
    - **Remaining gate:** external/adversarial cryptography & operator
      security audit (`doc/mastercoin/PRIVACY-HARDENING-AUDIT.md`) +
      live testnet/signet multi-operator pilot before any real-funds use.

## Phase 5 — Real economy & L1 independence (in progress)

13. **First private stablecoin issuer pilot.** `mastercoin-issuer`
    (managed issuance, mint/revoke, freeze/unfreeze, compliance
    reporting) and `mastercoin-proxy` are built and regtest-verified.
    The pilot thesis: pair Mastercoin's decade-live managed-property L1
    with the Phase 4 shielded layer so retail users get default privacy
    while the issuer's compliance desk uses programmable, time-boxed
    disclosure rules (issue #307), settled on Bitcoin. Gate: one live
    issuer pilot.
14. **DEX & trustless atomic swaps (issue #30).**
    - **(a) MetaDEx UX:** live 128-bit quote simulator and gasless Type
      25 swap flow shipped in `mastercoin-sponsor` + `mastercoin-desktop`.
    - **(b) BTC/MSC ↔ XMR adaptor swaps (`mastercoin-swap`):**
      cross-curve DLEQ, Taproot/P2WSH adaptor scripts, hardened 128-
      round CT proofs, and Monero RPC integration merged on `maintained`
      (PRs #74, #76, #98, #103; audit in
      `doc/mastercoin/M8-SECURITY-AUDIT.md`).
      **Remaining gate:** live Signet ↔ Stagenet end-to-end atomic swap
      + abort/refund acceptance run (issue #30).
    - **(c) External venue routes (e.g. Hyperliquid):** deferred until
      Steps 13 and 14(b) ship; do not let a bridged listing lock the
      architecture by sunk cost.
15. **Standalone Rust L1 indexer (retiring the C++ Bitcoin Core fork
    tax).** Once the Stage 0 `omni_getcurrentconsensushash` mainnet oracle is
    published, build a standalone `std`-only Rust Omni indexer talking
    to unmodified upstream `bitcoind` via RPC/ZMQ (reusing
    `mastercoin-wire`), differentially verified block-for-block against
    the Stage 0 consensus-hash oracle.

## Rust-first architecture policy (adopted 11 Dec 2026)

- **L1 consensus anchor stays C++ through Stage 0 & Phase 3:**
  `src/omnicore/` remains the reference L1 engine while 24.1 ships and
  Stage 0 mainnet replay completes.
- **All new Mastercoin layers are `std`-only Rust:** Zero external
  `crates.io` dependencies across the 12 workspace crates under
  `rust/crates/` (`mastercoin-wire`, `mastercoin-tx`,
  `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-issuer`,
  `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-shielded`,
  `mastercoin-swap`, `mastercoin-desktop`, `mastercoin-mcp`,
  `mastercoin-mobile-ffi`) plus `contrib/mastercoin/poc-rs/`.

## Standing gates

- Aligned with `AGENTS.md` and `CONTRIBUTING.md`: nothing merges to
  `main` without verification on its current head.
- `rust/`, `contrib/`, docs, and test PRs merge on green CI +
  independent fresh-context adversarial QA (rebasing onto
  `origin/main` if concurrent PRs touched the same crate).
- Any PR touching `src/`, consensus, or CI/release configuration waits
  for explicit maintainer review and approval (`@voantony`).
- Consensus-touching work lives on feature branches behind
  `NEVER_ACTIVATED_BLOCK` until a separate, explicit activation decision.
