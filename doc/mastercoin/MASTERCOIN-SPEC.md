# Mastercoin v2 Protocol Specification

**Status:** Canonical Architecture & Protocol Specification (`main` — Bitcoin Core 24.1, Omni `v0.12.0.1` mainnet consensus rules, plus the `std`-only Rust L2 & commerce stack).  
**Tracking issue:** #217  
**Documentation index:** [README.md](README.md) · **Sequenced execution plan:** [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) · **10-point whitepaper audit:** [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md)

---

## 1. Executive Summary & Architectural Thesis

Mastercoin (later branded Omni Layer) invented user-issued tokens, crowdsales, and decentralized token trading on Bitcoin in 2013 (`GENESIS_BLOCK = 249498`). **Mastercoin Core** is the forward implementation of that protocol: **the same Bitcoin chain, the same property IDs, and 100% byte-for-byte compatible `v0.12.0.1` mainnet L1 consensus**, paired with a modern, private-by-default, post-quantum, zero-dependency (`std`-only) Rust L2 and commerce stack.

### 1.1 The Two Design Laws

1. **Mainnet L1 Consensus Compatibility Is Absolute:** Nothing on `main` alters `v0.12.0.1` parsing, validation, or state hashes on mainnet. Every new L1 consensus capability ships parked at `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) until verified against the Stage 0 mainnet replay oracle and activated at a separate, explicit maintainer block height.
2. **Touch L1 for Sovereignty; Use L2 for Privacy, Speed, and Bilateral Logic:** What stalled the first Mastercoin era was forcing every retail transfer, order update, and proposed market action onto an individual Bitcoin L1 transaction in the clear. Mastercoin v2 separates concerns strictly across **L1-only**, **L2-only**, and **Dual (L1 + L2)** primitives.

### 1.2 Layer Placement Matrix (L1-Only vs. L2-Only vs. Dual L1 + L2)

| Placement | Rule of Thumb | Capabilities |
|---|---|---|
| **L1 Only** *(Global Canonical State)* | Anything changing **global token supply** or **Bitcoin UTXO spend authorization** where every node on Earth must agree. | • **Token Issuance, Crowdsales & Supply Rules** (Types `50–56`, `70–74`, `185–186`, NFTs `5/201`)<br>• **Protocol-Level Pegged Currencies / Bonded Redemption Funds** (`FEATURE_PEGGED = 22`, Types `57–62`, [PEG-DESIGN.md](PEG-DESIGN.md))<br>• **Quantum-Safe Bitcoin (QSB) L1 UTXO Spend Authorization** (`QSB_BLOCK`, `QSB_ID_V2_BLOCK`, [QSB-ADOPTION.md](QSB-ADOPTION.md)) |
| **L2 Only** *(Private, Bilateral, or High-Frequency)* | Anything where global L1 execution would bloat every node, leak business/user privacy, or add consensus attack surface. | • **Hybrid-PQ Shielded Private Circulation & Subaddresses, federation pool** (`mastercoin-shielded`, [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md); signet/prototype-only, see the note under this table)<br>• **Distributed E-Commerce, Encrypted Invoices & 2-of-3 Escrow** (`mastercoin-escrow`, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md))<br>• **Conditional Contracts, Prediction Markets & CFDs** (Adaptor-Signature DLCs & Shielded Notes, [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md))<br>• **Gasless Fee Sponsorship & Atomic PSBT Relay** (`mastercoin-sponsor`) |
| **Dual (L1 + L2)** *(Public Treasuries + Private Daily Users)* | Anything involving **moving, swapping, governing, or protecting balances**, because public issuers/treasuries hold transparent L1 tallies while everyday users hold shielded L2 notes. | • **Transfers & Batch Payouts:** L1 Simple Send / Send-To-Many (`7`) / STO Dividends (`3`) **+** L2 2-in-2-out Shielded Transfers<br>• **Exchange & Atomic Swaps:** L1 Public Limit Orderbooks (`DEx` `20/22` + `MetaDEx` `25–28`) **+** L2 Pair-Agnostic Cross-Chain Atomic Swaps (`mastercoin-swap`) & Blinded Shielded Swaps<br>• **Wallet Safety (Savings Vaults & Rate Limits):** L1 Consensus Savings (`10/11`, `0 v1`) & Rate Limits (`12/14`) **+** L2 Shielded Guardian Vaults (`contrib/mastercoin/poc/vault.py`)<br>• **DAC / Token-Holder Voting:** L1 `AnyData` (`MCVT`) Snapshot Ballots & Optional Tier 2 Execution (`80–82`) **+** L2 Shielded ZK-Nullifier Ballots ([DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md))<br>• **Oracles / Data Feeds:** L1 `AnyData` (`200`) Public Anchors & `FEATURE_PEGGED` (`61/62`) Heartbeats **+** L2 Signed Schnorr DLC Attestations |

> **Shielded pool status (18 Dec 2026).** The 2-of-3 federation shielded pool is **signet/prototype-only**: its in-pool state is held and updated by the operator quorum, and after the first in-pool transfer exit depends on that quorum ([PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) §2.4.4, #306). It is not a mainnet path. The approved direction for Mastercoin-native assets is a **consensus-enforced shielded pool**, where every Mastercoin node verifies shield, in-pool transfer and unshield, so the pooled tokens are held by protocol rules rather than keys. Shield, transfer and unshield would be **L1 / Dual** entries, while proving stays client-side. The consensus-enforced pool itself remains a design only: not built, not activated. Its exit for Mastercoin-native assets is the ordinary unshield. Separately, the shielded BTC / federation pool's force-exit — holder-only exit from pre-positioned vaults (issue #306) — is designed and in draft PR #416 (unmerged, not on `main`) under adversarial review. Neither is a mainnet path today, and no activation height is set for either ([design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md)).

### 1.3 Terminology: layer, MSC, and Mastercoin-layer assets

These words are not interchangeable:

- **Mastercoin layer** — the Omni `v0.12.0.1`-compatible L1 protocol plus the `std`-only Rust L2 and commerce stack built on Bitcoin in this repository.
- **`MSC`** — the base token of the Mastercoin layer (property `#1`; `TMSC` is property `#2` on test networks), the layer's own money. It is not a generic name for every property.
- **Mastercoin-layer asset** — any property issued on the layer under its own rules (for example `MSC`, a user-issued token, a pegged currency, or shielded BTC / Grind Credits as described in [PQB-USE-CASE.md](PQB-USE-CASE.md)). `MSC` is one of these, the first and native one.
- **Mastercoin asset / Mastercoin token** — older shorthand used in some documents; read as "Mastercoin-layer asset" unless the text explicitly means `MSC` (property `#1`).
- **Quantum BTC (QSB)** — a Bitcoin-layer UTXO under hash-based spend authorization, not a Mastercoin-layer property; the Mastercoin layer recognizes and parses it (see [QSB-ADOPTION.md](QSB-ADOPTION.md)).

See [PQB-USE-CASE.md](PQB-USE-CASE.md) §3 for the settled asset-type definition.

---

## 2. Monetary & Economic Model (`MSC` `#1`)

Mastercoin (`MSC`, property `#1`; `TMSC`, property `#2`) preserves its fixed 2013 Exodus issuance rules (`GENESIS_BLOCK = 249498`, `LAST_EXODUS_BLOCK = 255365`, `exodusDeadline = 1377993600`, `exodusReward = 100` MSC/BTC plus `10%`/week early-bird bonus, divisible to `10^8` base units / **willets**):

1. **Zero Inflation & Zero Emission Curve:** No new `MSC` (`#1`) can ever be minted.
2. **Zero Protocol Trade Tax:** `FEATURE_FEES = 9` (`FEES_FEATURE_BLOCK`) was never activated on mainnet and is **permanently retired** ([REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md), [FEATURE-GATES.md](FEATURE-GATES.md)). Mastercoin imposes no protocol tax on user trades.
3. **Zero Retail MSC Toll:** Everyday users sending `$5` of a stablecoin or community currency never need to hold `MSC` — and via `mastercoin-sponsor`, do not even need to hold `BTC` beforehand. Nobody needs `MSC` to send, issue, run crowdsales, trade on the MetaDEx, shield, or swap Mastercoin assets; every transaction still pays ordinary Bitcoin miner fees. The one case where a sender must hold `MSC` today is paying the Send-To-Owners burn in item 4. That case is proposed for removal in Discussion #315, which would replace the burn with a Bitcoin miner-fee floor; the maintainer ruled on 18 Dec 2026 that the change ships with the STOV1 activation, so STOV1's fee is the miner-fee floor and the burn ends at that activation. Until that consensus change ships and activates, the burn remains a live requirement, and it is the only one. Optionality is the maintainer's stated policy direction going forward (Discussion #315): every other `MSC` use in item 4 is an option, not a requirement today, and no new use should become one.

**On distribution.** The protocol takes no position on `MSC`'s price and promises nothing to holders. If `MSC` is to matter beyond provenance, it will be because it circulated — held and used by many people for their own reasons — the way Bitcoin itself first became real by being spent. Any distribution by the project's stewards would be a gift in the plain sense: no toll, no pitch, no promised return.
4. **What `MSC` Is Used For** (`MSC` is the native asset, property `#1`; it has a few specific jobs and is **not a toll on using the protocol** — every job below is optional except the live Send-To-Owners burn, whose removal is decided under Discussion #315 and ships with the STOV1 activation):
   - **An undilutable collateral option for pegged-currency bonds ([PEG-DESIGN.md](PEG-DESIGN.md) §4.2):** The issuer of a protocol-pegged currency (`FEATURE_PEGGED = 22`) posts a bond in any *eligible* property: a fixed-supply property (`MSC`/`TMSC` included), or a managed property whose issuer and delegate are not the peg issuer. Self-bonding, recursive pegs and freezing-enabled properties are barred (`src/omnicore/tx.cpp` `logicMath_CreatePropertyManaged` bond checks, `isNativeOmniBond`); Phase A also requires the bond and the peg to share divisibility. `MSC` is a natural choice because its supply is fixed and no issuer can print more of it, but it is **not required**: no bond asset is blessed ([PEG-DESIGN.md](PEG-DESIGN.md) §1). Status: C++ merged in PR #79 (15 Dec 2026) and parked at `NEVER_ACTIVATED_BLOCK` on mainnet.
   - **Send-To-Owners Anti-Spam Burn (`MSC_TYPE_SEND_TO_OWNERS = 3`):** Live on mainnet since block `342650` (`MSC_STO_BLOCK`). A pro-rata dividend distribution (v0) burns `0.00000001 MSC` (`1 willet`) per recipient, paid by the sender in `MSC` (`TMSC` for test-ecosystem properties) whichever property is distributed, and credited to no one (`TRANSFER_FEE_PER_OWNER` in `src/omnicore/sto.h`; `logicMath_SendToOwners` in `tx.cpp`). It prices the O(recipients) ledger update; it is an anti-spam cost, not revenue for anyone.
   - **Opt-In Operator, Arbitrator, Oracle & Sponsor Bonds (`mastercoin-escrow`, `mastercoin-sponsor`):** Arbitrators, gasless sponsors and DLC oracles may post a verifiable on-chain `MSC` (`#1`) bond (`/api/v1/operator/bond`) as a reputational signal; wallets size a recommended maximum trade as a fraction of it. Bonds are **opt-in and never a gate**: unbonded operators may still operate ([COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5, issue #175). There is **no on-chain slashing yet**, and exchange liquidity for `MSC` is thin. Shielded-pool operator bonds are documented design only (not built).
   - **Not an `MSC` use: the legacy BTC-for-asset DEx (Type 20) is open to every Mastercoin asset.** `FEATURE_FREEDEX` (15) was activated on mainnet by an on-chain feature activation and has been active since block `627250` (April 2020), so any property, not just `MSC`/`TMSC`, can be offered for BTC on the original DEx (check in `logicMath_TradeOffer`, `tx.cpp`). The `NEVER_ACTIVATED_BLOCK` value of `FREEDEX_FEATURE_BLOCK` in the mainnet constructor in `rules.cpp` is only the pre-activation default: the activation is applied at runtime by `ActivateFeature()` and replayed from the chain. The MetaDEx also trades any pair (since block `438500`, `FEATURE_TRADEALLPAIRS`), and shielded Mastercoin assets are not affected.
   - **Not a toll:** none of the above taxes or gates sending, issuing, crowdsales, MetaDEx trading, shielding or swaps. There is zero protocol trade tax (`FEATURE_FEES` is never activated and retired, item 2).
   - **Proposed, not shipped:** [Discussion #315](https://github.com/mastercoin-MSC/mastercoin-core/discussions/315) settles on removing the one remaining `MSC` requirement by dropping the STO per-recipient burn and replacing it with a BTC miner-fee floor: an STO is valid only if its miner fee is at least `1 sat/vB × (vsize + a fixed per-STO term + a per-recipient term × recipients)`, anchored at Bitcoin Core's 1 sat/vB minimum relay fee rather than the transaction's own fee rate. Paying the anti-spam cost in `MSC` is **deprecated** and is not offered as an alternative route; it will be revisited only if a real use case the floor can't serve appears (see #315). The two term values will be set from a regtest benchmark before this ships as a consensus change behind a new height-gated feature; until then, the live rule above applies.
5. **Bootstrap Distribution, OG Underwriting & Explicit-WoT Boundary:** Because `MSC` (`#1`) has a fixed 2013 Exodus supply (~619k units) concentrated among early holders with thin exchange liquidity, early operator bonding naturally exhibits a **curated anti-Sybil bootstrap**: new operators acquire bond collateral OTC from existing holders — or are **co-bonded / underwritten** by an existing holder who locks `MSC` alongside a signed Web of Trust vouch (`WotAttestation` with `AttestationKind::Vouch` endorsing the operator's `AgentCard` / `IdentityCard`, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5, §1.7) so the underwriter's own censorship-resistant stake is on the line. Four structural limits and verification rules are stated explicitly:
   - *Cryptographic bond-key attribution & anti-double-counting:* Wallets and verifiers MUST NOT credit an `AgentCard` / `IdentityCard` `bond_address` toward `max_trade ≤ α · bond` from L1 balance queries (`/api/v1/operator/bond`) alone — doing so would allow a 0-`MSC` Sybil to point `bond_address` at an unrelated dormant whale address, or allow one `bond_address` holding `B` `MSC` to over-leverage `N` operators for `N × (α · B)` exposure. Credit requires a cryptographic bond-ownership / delegation signature from the key(s) controlling `bond_address` committing to the operator's `subject_pubkey`, plus either a dedicated 1-to-1 `bond_address` per operator or explicit allocation shares (`∑ share_i ≤ 100%`).
   - *Bearer fungibility vs. ongoing WoT:* Once transferred, `MSC` is a fungible bearer asset and can be resold to any party. Supply scarcity acts as a bootstrap filter and Sybil cost, **not** a persistent Web of Trust; ongoing operator reputation must be enforced by the explicit cryptographic WoT (`WotAttestation` vouches/revocations and `BlindedTradeProof` / `TradeReceipt` history in `mastercoin-escrow`).
   - *Clearing liquidity & bond sizing:* A bond only backs user exposure up to its realistic clearing value (and current L1 has no consensus slashing — [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5). Wallet UIs must size exposure via conservative bond caps (`max_trade ≤ α · bond`) rather than treating thin-market scarcity as unlimited insurance.
   - *Permissionless boundary:* OG-underwritten bonding is strictly an **opt-in market signal**, never a protocol-level gate, whitelist, or cartel requirement on token issuance or network participation.

---

## 3. Canonical L1 Protocol Registries

Every consensus constant and design reservation across `src/omnicore/rules.h`, `src/omnicore/rules.cpp`, `src/omnicore/omnicore.h`, and `doc/mastercoin/` is reconciled below so no feature branch ever collides on IDs or wire prefixes.

### 3.1 Consensus Feature Gate Registry (`FEATURE_*` & Height Gates)

*(IDs `11–13` are historically unassigned in upstream `src/omnicore/rules.h`.)*

| ID | Identifier / Parameter | Mainnet Height | Disposition | Specification / Source |
|---|---|---|---|---|
| `1` | `FEATURE_CLASS_C` (`NULLDATA_BLOCK`) | `395000` | **LIVE** | `OP_RETURN` Class C encoding (`src/omnicore/rules.h:23`) |
| `2` | `FEATURE_METADEX` (`MSC_METADEX_BLOCK`) | `400000` | **LIVE** | Token-for-token MetaDEx (`rules.h:25`) |
| `3` | `FEATURE_BETTING` (`MSC_BET_BLOCK`) | `NEVER` | **RETIRED** | Permanently retired on L1; superseded on L2 by [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md) |
| `4` | `FEATURE_GRANTEFFECTS` | `394500` | **LIVE** | Disable crowdsale trigger on grant (`rules.h:29`) |
| `5` | `FEATURE_DEXMATH` | `395000` | **LIVE** | Integer DEx math & no over-offers (`rules.h:31`) |
| `6` | `FEATURE_SENDALL` (`MSC_SEND_ALL_BLOCK`) | `395000` | **LIVE** | Type 4 Send All (`rules.h:33`) |
| `7` | `FEATURE_SPCROWDCROSSOVER` | `395000` | **LIVE** | Ecosystem isolation in crowdsales (`rules.h:35`) |
| `8` | `FEATURE_TRADEALLPAIRS` | `438500` | **LIVE** | Non-MSC pairs on MetaDEx (`rules.h:37`) |
| `9` | `FEATURE_FEES` (`FEES_FEATURE_BLOCK`) | `NEVER` | **RETIRED** | Permanently retired: zero protocol trade tax ([FEATURE-GATES.md](FEATURE-GATES.md)) |
| `10` | `FEATURE_STOV1` (`MSC_STOV1_BLOCK`) | `NEVER` | **BUILT (Gated)** | Cross-property Send-To-Owners v1 (`rules.h:41`) |
| `14` | `FEATURE_FREEZENOTICE` | `NEVER` | **BUILT (Gated)** | 4,096-block freeze notice period (`rules.h:43`) |
| `15` | `FEATURE_FREEDEX` | `627250` | **LIVE** | Any Mastercoin asset, not just `MSC`/`TMSC`, can be offered for BTC on the legacy Type 20 DEx. Activated on mainnet by an on-chain feature activation; the `NEVER_ACTIVATED_BLOCK` default in `rules.cpp` is only the pre-activation default (`rules.h:45`; the MetaDEx also trades any pair) |
| `16` | `FEATURE_NONFUNGIBLE` (`MSC_NONFUNGIBLE_BLOCK`) | `711500` | **LIVE** | Non-fungible token ranges. Activated on mainnet by an on-chain feature activation at block `711500` (November 2021; activation tx `8662a331ac3244d196efbcc5571cd9b508e0696296886b3e9b2caf56b2b27c12`, confirmed in block 708460); the `NEVER_ACTIVATED_BLOCK` default in `rules.cpp` is only the pre-activation default (`rules.h:47`) |
| `17` | `FEATURE_DELEGATEDISSUANCE` | `702250` | **LIVE** | Types 73/74 minting delegates. Activated on mainnet by an on-chain feature activation at block `702250` (September 2021); the `NEVER_ACTIVATED_BLOCK` default in `rules.cpp` is only the pre-activation default (`rules.h:49`) |
| `18` | `FEATURE_NONFUNGIBLE_ISSUER` | `NEVER` | **BUILT (Gated)** | Restrict NFT issuer-data updates to issuer (`rules.h:51`) |
| `19` | `FEATURE_SEND_TO_MANY` (`MSC_SEND_TO_MANY_BLOCK`) | `NEVER` | **BUILT (Gated)** | Type 7 batched sends; gated on `FEATURE_AMOUNTBOUNDS` (`rules.h:53`) |
| `20` | `FEATURE_NFTS` (`MSC_NFT_BLOCK`) | `NEVER` | **BUILT (Gated)** | Companion NFT activation gate (`rules.h:55`, Regtest active) |
| `21` | `FEATURE_AMOUNTBOUNDS` | `NEVER` | **BUILT (Gated)** | Reject `> INT64_MAX` amounts in DEx & STM (`rules.h:57`) |
| `22` | `FEATURE_PEGGED` (`PEGGED_FEATURE_BLOCK`) | `NEVER` | **BUILT (Gated)** | Bonded redemption pegged currencies ([PEG-DESIGN.md](PEG-DESIGN.md), C++ merged in PR #79, gated) |
| `23` | `FEATURE_SAVINGS` (`MSC_SAVINGS_BLOCK`) | `NEVER` | **SPECIFIED** | L1 Savings & Reversible Sends ([design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md)) |
| `24` | `FEATURE_RATELIMIT` (`MSC_RATELIMIT_BLOCK`) | `NEVER` | **SPECIFIED** | L1 Rolling-Window Rate-Limited Addresses ([design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md)) |
| `25` | `FEATURE_VOTING` (`MSC_VOTING_BLOCK`) | `NEVER` | **SPECIFIED** | Optional Tier 2 binding DAC governance ([DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md)) |
| — | `WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK` | `NEVER` | **BUILT (Gated)** | Native SegWit (`bc1q`) & Taproot (`bc1p`) L1 senders/recipients (`rules.cpp:243-244`) |
| — | `QSB_BLOCK` / `QSB_ID_V2_BLOCK` | `NEVER` | **BUILT (Gated)** | `QSB_BLOCK`: Quantum-Safe Bitcoin spend authorization & 2-helper Class C sender rule; `QSB_ID_V2_BLOCK`: full-script `QSBHash` v2 destination identity ([QSB-ADOPTION.md](QSB-ADOPTION.md)) |
| — | `AUTHORITY_ROTATION_BLOCK` | `NEVER` | **BUILT (Gated)** | Steward activation/alert multisig rotation ([authority-rotation.md](authority-rotation.md)) |

### 3.2 Transaction Type Registry (`0..65535`)

| Type(s) | Constant / Name | Status | Layer / Notes |
|---|---|---|---|
| `0` (`v0`) | `MSC_TYPE_SIMPLE_SEND` | **LIVE** (`249498`) | Single-recipient transfer (`tx.cpp`) |
| `0` (`v1`) | `MSC_TYPE_SIMPLE_SEND` (`MP_TX_PKT_V1`) | **SPECIFIED** | Per-send reversible Simple Send with `window_blocks` (`FEATURE_SAVINGS = 23`) |
| `3` (`v0`/`v1`) | `MSC_TYPE_SEND_TO_OWNERS` | **LIVE** (`v0`: `342650`) | Pro-rata holder distribution (`v1` cross-property gated by `FEATURE_STOV1 = 10`) |
| `4` | `MSC_TYPE_SEND_ALL` | **LIVE** (`395000`) | Sweep all unlocked property balances to recipient |
| `5`, `201` | `MSC_TYPE_SEND_NONFUNGIBLE`, `NONFUNGIBLE_DATA` | **BUILT (Gated)** | Unique token range transfers & metadata (`FEATURE_NONFUNGIBLE = 16`, `FEATURE_NFTS = 20`) |
| `7` | `MSC_TYPE_SEND_TO_MANY` | **BUILT (Gated)** | Multi-output batch transfer (`FEATURE_SEND_TO_MANY = 19`) |
| `10`, `11` | `MSC_TYPE_SAVINGS_MARK`, `SAVINGS_COMPROMISED` | **SPECIFIED** | Savings mark, single clawback, full sweep, early finalize (`FEATURE_SAVINGS = 23`) |
| `12`, `14` | `MSC_TYPE_RATELIMITED_MARK`, `RATELIMITED_REMOVE` | **SPECIFIED** | Rolling-window `(address, property)` outflow cap & delayed removal (`FEATURE_RATELIMIT = 24`) |
| `20`, `22` | `MSC_TYPE_TRADE_OFFER`, `ACCEPT_OFFER_BTC` | **LIVE** (`290630`) | L1 DEx token-for-BTC orderbook |
| `25–28` | `MSC_TYPE_METADEX_TRADE` & Cancels | **LIVE** (`400000`) | L1 MetaDEx token-for-token limit orderbook |
| `40` | `MSC_TYPE_OFFER_ACCEPT_A_BET` | **RETIRED** | Permanently retired stub; replaced on L2 by [L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md) |
| `50`, `51`, `53` | `CREATE_PROPERTY_FIXED`, `VARIABLE`, `CLOSE_CROWDSALE` | **LIVE** (`297110`) | Fixed-supply issuance & crowdsales |
| `54`, `55`, `56` | `CREATE_PROPERTY_MANUAL`, `GRANT`, `REVOKE` | **LIVE** (`323230`) | Managed-supply issuance, minting, and burning |
| `57–62` | Bond deposit/issue/redeem/withdraw & Phase B oracle (`61/62`) | **BUILT (Gated)** | Protocol-level pegged currencies (`FEATURE_PEGGED = 22`, [PEG-DESIGN.md](PEG-DESIGN.md)) |
| `70–72`, `185–186` | `CHANGE_ISSUER`, `ENABLE/DISABLE_FREEZING`, `FREEZE/UNFREEZE` | **LIVE** (`323230`) | Managed issuer rotation and compliance freezing |
| `73`, `74` | `MSC_TYPE_ADD_DELEGATE`, `REMOVE_DELEGATE` | **LIVE** (`702250`) | Delegated managed minting (`FEATURE_DELEGATEDISSUANCE = 17`) |
| `80–82` | `PROPOSAL_CREATE`, `PROPOSAL_VOTE`, `PROPOSAL_EXECUTE` | **SPECIFIED** | Optional Tier 2 binding DAC governance (`FEATURE_VOTING = 25`, [DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md)) |
| `200` | `MSC_TYPE_ANYDATA` | **LIVE** (`0`) | Generic up-to-72-byte Class C data payload (`tx.cpp:1031`) |
| `65533–65535` | `DEACTIVATION`, `ACTIVATION`, `ALERT` | **LIVE** (`0`) | Protocol administration messages ([authority-rotation.md](authority-rotation.md)) |

*(Legacy enum placeholders `2` Restricted Send, `15` Automatic Dispensary, `31` Notification, and `52` Promote Property remain inactive historical identifiers in `omnicore.h`.)*

### 3.3 L1 `OP_RETURN` & `AnyData` Wire Prefixes

| Carrier | Magic Bytes | Total Push Size | Purpose & Specification |
|---|---|---|---|
| Bitcoin `OP_RETURN` (Omni Class C) | `"omni"` (`0x6F6D6E69`) | `<= 80` B (`83` B `scriptPubKey`) | All L1 Mastercoin Class C packets (`4` B `"omni"` + `4` B ver/type + `<= 72` B body) |
| `AnyData` (`MSC_TYPE_ANYDATA = 200`) | `"MCVT"` (`0x4D435654`) | `58` B (`CREATE`) / `39` B (`VOTE`) inside `72` B `AnyData` | Tier 1 Zero-Consensus DAC Snapshot Voting ([DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md) §3.1) |
| Raw Bitcoin `OP_RETURN` (non-`"omni"`) | `"MSC1"` (`0x4D534331`) | `48` B (`50` B `scriptPubKey`) | Shielded Pool L1 state-root anchor: `"MSC1" (4B) \|\| pool_tag (8B) \|\| epoch_u32_be (4B) \|\| state_root (32B)` ([PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md)) |

### 3.4 Mandatory Class C Reference Output Rule (`src/omnicore/omnicore.cpp`)

Every L1 Class C transaction builder, PSBT fee sponsor, escrow release, swap leg, and DLC CET **must** obey `omnicored`'s recipient selection rule: `omnicored` selects the **highest-`vout`** spendable non-`OP_RETURN` output as the token recipient and **explicitly skips `ExodusAddress`** (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`). Any BTC fee change or multi-leg continuation output **must** be placed at a strictly lower `vout` than the intended recipient reference output.

---

## 4. Part I — The 2012/2013 Whitepaper Vision (10/10 Completed Across L1 & L2)

Every capability promised in J.R. Willett's *The Second Bitcoin Whitepaper* (audit baseline in [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md)) is now live on mainnet, built in the workspace, or specified to wire-format precision:

| # | Whitepaper Capability | Layer | Current Status | Implementation / Normative Spec |
|---|---|---|---|---|
| **1** | **Distributed Exchange (`DEx` + `MetaDEx`)** | Dual (L1 + L2) | **LIVE** (L1) + **BUILT** (L2) | L1 `src/omnicore/dex.cpp`, `mdex.cpp`; gasless 128-bit MetaDEx quote/swap in `mastercoin-sponsor`; blinded/atomic swaps in `mastercoin-swap` & `mastercoin-shielded` |
| **2** | **Savings / Guardian-Reversible Sends** | Dual (L1 + L2) | **SPECIFIED** (L1) + **PoC BUILT** (L2) | L1 Types `10/11` & `0 v1` ([design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md)); L2 Shielded Guardian Vaults (`contrib/mastercoin/poc/vault.py`) |
| **3** | **Rate-Limited Addresses** | Dual (L1 + L2) | **SPECIFIED** (L1) + **PoC BUILT** (L2) | L1 Types `12/14` rolling-window caps ([design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md)); L2 per-epoch vault limits (`vault.py`) |
| **4** | **User Currencies & Managed Tokens** | L1 (+ L2 circulation) | **LIVE** (L1) + **BUILT** (`mastercoin-issuer`) | L1 Types `50`, `54–56`, `70–74`, `185–186`; non-custodial CLI & compliance desk in `mastercoin-issuer` |
| **5** | **Protocol-Level Pegged Currencies** | L1 (+ L2 circulation) | **BUILT (Gated)** (PR #79 merged 15 Dec 2026) | Bonded redemption fund with pro-rata failure rule, Phase A in-kind & Phase B oracle-priced (`FEATURE_PEGGED = 22`, Types `57–62`, [PEG-DESIGN.md](PEG-DESIGN.md), [PEG-REDTEAM.md](PEG-REDTEAM.md)) |
| **6** | **Smart Property & Crowdsales** | L1 | **LIVE** (`297110`) | Variable-supply crowdsales (Types `51`, `53`) & pro-rata `Send To Owners` dividends (Type `3`, block `342650`) |
| **7** | **Conditional Contracts, Bets & CFDs** | **L2 Only** | **SPECIFIED** (L1 Type 40 retired) | Oracle-blind Adaptor-Signature DLCs (`P2SH-P2WSH` ECDSA on mainnet `v0.12.0.1` today; `P2TR` BIP-340 Schnorr post-Taproot) + Shielded conditional settlement ([L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md)) |
| **8** | **Data Feeds / Oracles** | Dual (L1 + L2) | **LIVE** (`AnyData`) + **SPECIFIED** (Quorums) | L1 `AnyData` Type `200` anchors + `FEATURE_PEGGED` Types `61/62` `t`-of-`n` price heartbeats ([PEG-DESIGN.md](PEG-DESIGN.md) §8) + L2 equivocation-slashing Schnorr DLC announcements ([L2-CONDITIONAL-CONTRACTS.md](L2-CONDITIONAL-CONTRACTS.md) §3.1, §5) |
| **9** | **Distributed E-Commerce & Escrow** | **L2 Only** | **BUILT & E2E-VERIFIED** | 2-of-3 / 3-of-5 BIP-67 multisig escrow with partial-split dispute rulings, pre-signed `nLockTime` buyer refunds, encrypted sessions, Private Web-of-Trust (`wot.rs`), and `MSC` (`#1`) arbitrator bonds (`mastercoin-escrow`, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md)) |
| **10** | **DAC / Voting Shares** | Dual (L1 + L2) | **LIVE** (STO) + **SPECIFIED** (Voting) | Live Type `3` dividends + Tier 1 zero-consensus `AnyData` (`MCVT`) & gasless signed ballots + L2 ZK-nullifier path + optional Tier 2 binding execution (`FEATURE_VOTING = 25`, Types `80–82`, [DAC-VOTING-DESIGN.md](DAC-VOTING-DESIGN.md)) |

---

## 5. Part II — Beyond the Whitepaper: The Modern Mastercoin v2 Stack

Mastercoin v2 extends far beyond the 2013 paper to solve threats and UX barriers that did not exist in 2013: chain surveillance, harvest-now-decrypt-later quantum adversaries, scriptless cross-chain settlement, BTC gas friction, 600 GB initial block downloads, and external dependency supply-chain risk.

### 5.1 Hybrid Post-Quantum Shielded Privacy & PQ Subaddresses (`mastercoin-shielded`)

Normative specifications: [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md), [PRIVACY-HARDENING-AUDIT.md](PRIVACY-HARDENING-AUDIT.md), [DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md).

- **Cryptographic Stack (`std`-only Rust):**
  - **Confidential Amounts & Asset Graph:** Pedersen value commitments paired with 64-bit Bulletproof range proofs (`shielded_v2.rs`) hiding values and property IDs inside a unified multi-asset anonymity pool.
  - **Sender Anonymity:** Triptych logarithmic-size linkable ring proofs (`triptych.rs`) with recency-weighted decoy sampling and shuffled epoch batching over Tor/SOCKS5 (`ShieldedPoolServer`, 2-of-3 operator quorum).
  - **Harvest-Now-Decrypt-Later Post-Quantum Envelopes:** Hybrid **NIST FIPS 203 `ML-KEM-768` + `X25519`** note encryption (`pq_kem.rs`) so recorded ciphertexts remain confidential even against a future cryptographically relevant quantum computer (CRQC).
  - **Monero-Style PQ Unified Subaddresses (`msc1...`):** JSON-free, checksummed Bech32m unified subaddresses (`subaddress.rs`, `SHIELDED_SUBADDR_HRP = "msc"`) allowing users and merchants to issue unlinkable per-counterparty/per-invoice receiving addresses from a single `MCW1` encrypted wallet seed (`Mastercoin-Qt` Shielded tab `Alt+8` & `mastercoin-desktop`).
- **Programmable, Time-Boxed Compliance Disclosure:** Supersedes permanent static view keys with scoped, revocable, time-boxed disclosure capabilities (`PRIVACY-FOUNDATION.md` §2.4) so regulated stablecoin issuers and corporate treasurers can satisfy lawful audits without exposing global user history.
- **L1 Anchoring & Honest Custody Boundary:** Every epoch anchors a 48-byte `"MSC1"` commitment on Bitcoin L1 (`wal.rs`) alongside Guix-backed operator attestation receipts. Pre-signed `nLockTime` unilateral L1 exits protect un-admitted peg-ins; once funds circulate in-pool, safety relies on the 2-of-3 operator quorum verified by per-transfer ZK solvency proofs (with BitVM §5.6 providing the trust-minimized upgrade path).
- **Status and direction (18 Dec 2026):** the federation pool above is **signet/prototype-only** and not a mainnet path. For Mastercoin-native assets the approved direction is the consensus-enforced pool in [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md) (design only, not built). The shielded BTC / federation pool's force-exit (issue #306) is designed and in draft PR #416 (unmerged, not on `main`) under adversarial review; it is not a mainnet path, and the consensus-enforced pool's exit remains the ordinary unshield. Known gap: the production Rust bridge broadcasts peg-outs with `sendtoaddress` / `omni_send` from the bridge node's own wallet (`rust/crates/mastercoin-shielded/src/l1_bridge.rs`, lines 218-231 and 734, 785); no 2-of-3 peg-out signing was found in that crate.

### 5.2 Quantum-Safe Bitcoin (QSB) L1 Spend Authorization (`src/omnicore/`, `Mastercoin-Qt`)

Normative specifications: [QSB-ADOPTION.md](QSB-ADOPTION.md), [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md), [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md).

- **Threat Addressed:** Standard Bitcoin ECDSA/Schnorr reveals the raw elliptic-curve public key on spend (or at rest in P2TR/reused P2PKH), allowing a sufficiently fast quantum attacker to derive the private key via Shor's algorithm and hijack an in-flight transaction or exposed balance.
- **Mechanism:** Hash-based bare-script post-quantum spend authorization (`QSB_BLOCK`), with `QSB_ID_V2_BLOCK` gating the full-script `QSBHash` v2 Omni destination identity (`ExtractOmniDestination`).
- **Shipped Tooling (`main`, gated at `NEVER_ACTIVATED_BLOCK` on mainnet):**
  - Bech32 QSB addresses (`qs1` / `qst1` / `qsrt1`) and JSON-free `qsb1...` payment codes.
  - Durable AES-256-CBC encrypted `wallet.dat` persistence (SQLite & BDB) and dedicated **Mastercoin-Qt Quantum (QSB)** tab (`Alt+0`).
  - **2-helper Config A Class C spend flow** preserving deterministic Mastercoin sender attribution under `QSB_BLOCK`.
  - **Public-only Multi-GPU Fleet Grinder (`contrib/mastercoin/qsb/`):** Exports public-only grind bundles (zero private key exposure) with sharded multi-GPU partitioning and crash-proof Colab/CLI checkpoint resume.
- **Status (18 Dec 2026):** the public-signet rehearsal is in progress — Stage 1 pinning is solved and the remaining grind stages are running. The mainnet run plan is approved as a plan (PR #390) but no mainnet spend is authorized; only a mainnet transaction passes issue #65.

### 5.3 Pair-Agnostic Cross-Chain Atomic Swaps (`mastercoin-swap`)

Normative audit & design: [M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md), [`mastercoin-swap`](../../rust/crates/mastercoin-swap/src/lib.rs) (Issue #30).

`mastercoin-swap` is architected around a **pair-agnostic [`SwapLeg`](../../rust/crates/mastercoin-swap/src/swap_leg.rs) trait** and `SwapSession` state machine — enabling trustless, non-custodial cross-chain settlement with **zero wrapped tokens and zero custodial bridges**:

1. **Flagship Target — Monero (`XMR`, `monero_leg.rs`):**
   - Solves the hardest cryptographic case in cross-chain swaps (Monero has **no scripting language** and uses **Ed25519**, while Bitcoin/Mastercoin uses **secp256k1**).
   - Uses constant-time **BIP-340 Schnorr adaptor signatures** (`secp340.rs`), a hardened 128-round constant-time **`secp256k1 ↔ ed25519` cross-curve DLEQ proof** (`dleq.rs`), `BitcoinTaprootLeg` (`taproot_leg.rs`: P2TR key-path adaptor claim + CSV Tapscript refund), `omni_leg.rs` (Mastercoin token locks), and a zero-dependency `monero-wallet-rpc` client.
2. **Multi-Chain Extensibility Across Major Ecosystems (`SwapLeg` Adapters):**
   Because solving `BTC/MSC ↔ XMR` already built both same-curve `secp256k1` adaptor signatures and cross-curve `secp256k1 ↔ ed25519` DLEQ proofs, supporting additional chains requires only implementing `SwapLeg` for each target rail:
   - **Bitcoin, Lightning Network (PTLCs), & secp256k1 UTXO Chains (`LTC`, `BCH`, `DOGE`, transparent `ZEC`):** Direct same-curve `secp256k1` BIP-340 / ECDSA adaptor signatures + `OP_CHECKSEQUENCEVERIFY` / `OP_CHECKLOCKTIMEVERIFY` refunds (no cross-curve DLEQ needed).
   - **EVM Chains & Tokens (`ETH`, Arbitrum/Base/Optimism L2s, ERC-20 stablecoins):** Deterministic `secp256k1` adaptor escrow smart contract (or SHA-256 HTLC fallback) implementing `SwapLeg` — letting users bridge liquidity directly between EVM stablecoins/ETH and Bitcoin-settled Mastercoin assets without a multisig bridge.
   - **Ed25519 Smart-Contract Chains (`Solana`, etc.):** Directly reuses the audited `secp256k1 ↔ ed25519` cross-curve DLEQ proof (`dleq.rs`) paired with native on-chain program timelock refunds (simpler than Monero because on-chain timelock refunds eliminate Asymmetric Monero lock coordination).
   - **Shielded-to-External & Shielded-to-Shielded Swaps:** Composes `mastercoin-swap` adaptor secrets with `mastercoin-shielded` conditional notes so users can swap directly into or out of private L2 balances.

### 5.4 Gasless Fee Sponsorship & Instant MetaDEx Relay (`mastercoin-sponsor`)

- **2-Phase Non-Custodial PSBT Fee Sponsorship:** A user holding tokens (e.g. a stablecoin on Mastercoin) but **0 BTC** constructs a partial transaction paying a micro-reimbursement in tokens to a bonded sponsor; `mastercoin-sponsor` attaches a BTC `--fee-utxo` (`mastercoin-tx`), verifies exact Class C output ordering and minimum fee-rate bounds, and broadcasts atomically. Neither party can steal the other's inputs.
- **Live 128-Bit MetaDEx Quote Simulator & Gasless Swaps:** Simulates exact `u128` cross-orderbook fills against live L1 `MetaDEx` depth and sponsors Type 25 swap transactions in one click (`mastercoin-desktop` & `Mastercoin-Qt` Commerce tab `Alt+9`).

### 5.5 0-Download Light Mode & Hardened Edge Stack (`Mastercoin-Qt -light`, `mastercoin-desktop`, `mastercoin-proxy`)

Normative guide: [DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md), [OMNILAB-EVAL.md](OMNILAB-EVAL.md) §2.

- **Instant Onboarding (`0 GB` Sync):** Both **`mastercoin-qt -light`** (native Qt sidebar toggle) and **`mastercoin-desktop`** connect over HTTPS/Tor to a user-chosen or community **`mastercoin-proxy`** endpoint, rendering balances, shielded notes, MetaDEx quotes, NFTs, pegs, and escrow sessions immediately while **all private keys and transaction signing stay 100% local and offline** (`mastercoin-tx`).
- **Hardened RPC Firewall (`mastercoin-proxy`):** Constant-time bearer authentication, strict read/broadcast JSON-RPC allowlist, canonical JSON re-encoding (blocking parser-differential injection), per-IP rate limiting, and zero-retry broadcast safety. Users can switch from Light Mode to their own local `mastercoind` full node at any time with one click.

### 5.6 BitVM Trust-Minimized Bridge & Challenger Watchers

Normative specifications: [BITVM-BRIDGE.md](BITVM-BRIDGE.md), [BITVM-WATCHER-DESIGN.md](BITVM-WATCHER-DESIGN.md) (Issue #59).

- **Upgrade Path from 2-of-3 Federation to `1-of-N` Optimistic Verification:** Replaces honest-majority bridge custody with a BitVM2-style optimistic peg-out challenge graph on Bitcoin L1. Any single honest watcher holding an operator's L1 `"MSC1"` state-root commitment and ZK solvency transcript can slash an invalid peg-out claim on Bitcoin L1, backed by bonded challenger liveness incentives and graceful operator exit rules.
- **Status (18 Dec 2026):** evaluated as a claim layer for the shielded BTC / federation pool's force-exit (issue #306); verdict **DEFER** — recorded in draft PR #416's design record (`FORCE-EXIT.md` §10.8), not on `main`; four pieces are missing, including state-root authentication for the light variant. The stock-Script force-exit design does not depend on it.

### 5.7 Zero-Dependency (`std`-Only) Rust Workspace & Standalone L1 Indexer (`rust/`)

To eliminate external `crates.io` supply-chain attacks and ensure reproducible offline/sandboxed builds everywhere, the entire modern Mastercoin stack is implemented across **12 pure-Rust (`std`-only) workspace crates** (`rust/Cargo.toml`):

| Crate | Role |
|---|---|
| `mastercoin-wire` | Canonical Class C packet codec, Base58Check/Bech32/Bech32m, SHA-256/RIPEMD-160/HMAC, Bitcoin tx serializer, and C++ golden-vector parity tests |
| `mastercoin-tx` | Offline P2PKH, P2SH-P2WPKH (`3...`), and Taproot (`bc1p`, BIP-340/341/350) signer, Class C vsize estimator, and `--fee-utxo` PSBT builder |
| `mastercoin-proxy` | Hardened constant-time authenticated JSON-RPC firewall & Light Mode gateway |
| `mastercoin-indexer` | Standalone `std`-only Rust L1 consensus indexer & read-only `omni_*` RPC server (`serve`) — primary Phase 5 exit from the C++ Bitcoin Core fork tax |
| `mastercoin-shielded` | Hybrid-PQ (`ML-KEM-768 + X25519`) + Triptych + 64-bit Bulletproofs L2 pool server, wallet server, Tor client, and `"MSC1"` L1 WAL |
| `mastercoin-swap` | Pair-agnostic `SwapLeg` cross-chain atomic swap engine (`secp340`, `secp256k1 ↔ ed25519` `dleq`, `taproot_leg`, `omni_leg`, `monero_leg`) |
| `mastercoin-escrow` | Non-custodial 2-of-3 / 3-of-5 BIP-67 multisig escrow, partial-split rulings, `nLockTime` refunds, Private Web-of-Trust (`wot.rs`), and `MSC` (`#1`) bond verifier |
| `mastercoin-sponsor` | 2-phase gasless fee sponsorship server, live 128-bit MetaDEx quote/swap relay, and `/api/v1/operator/bond` attestation endpoint |
| `mastercoin-issuer` | Non-custodial managed-property lifecycle CLI (issuance, grant/revoke, freeze/unfreeze, programmable compliance reporting) |
| `mastercoin-desktop` | Standalone local desktop UI & HTTP controller unifying L1, Light Mode, Shielded wallet, Escrow/WoT passports, Sponsor swaps, Pegs, and NFTs |
| `mastercoin-mcp` | Model Context Protocol (MCP) JSON-RPC stdio server exposing deterministic read-only Mastercoin L1, Commerce, Bond, Peg, and NFT tools to AI agents |
| `mastercoin-mobile-ffi` | Zero-dependency `std`-only Rust C-ABI core (`include/mastercoin_mobile.h`) for Mastercoin Mobile (iOS / Android / Flutter `dart:ffi`), wrapping the workspace's wire, transaction, shielded, and escrow primitives |

---

## 6. Verification, Reproducibility & Security Posture

1. **Stage 0 Mainnet Consensus Oracle:** Full mainnet replay of `main` against `v0.12.0.1` capturing `omni_getcurrentconsensushash` checkpoints ([REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) Phase 0). `mastercoin-indexer` is differentially tested against `omnicored` state hashes. (Status, 18 Dec 2026: a full reparse to tip completed on 17 Dec 2026 with zero mismatches against the embedded checkpoints ([design/FAST-SYNC-STATE-SNAPSHOT.md](design/FAST-SYNC-STATE-SNAPSHOT.md) §2). Oracle publication is held pending a consensus-hash cross-check (issue #449); that cross-check is in motion (issue #425).)
2. **Continuous Fuzzing & Differential Suites:** C++ libFuzzer targets (`src/test/fuzz/omni_{payload_parse,script_parse,parse_tx}.cpp`, [fuzzing-omni.md](fuzzing-omni.md)) + Rust adversarial fuzz/property tests across `mastercoin-wire`, `mastercoin-shielded`, and `mastercoin-swap`.
3. **Full-Stack Live Non-Custodial Regtest E2E:** `contrib/mastercoin/tools/regtest_rust_e2e.py` exercises `omnicored` + `mastercoin-proxy` + `mastercoin-issuer` + `mastercoin-tx` (incl. Taproot `bcrt1p`) + `mastercoin-sponsor` (gasless send, live MetaDEx swap, live `MSC` `#1` operator bond check) + `mastercoin-indexer` end-to-end in ~10 seconds.
4. **Reproducible Builds:** Guix deterministic build pipeline and independent builder attestation ([reproducible-build.md](reproducible-build.md), issues #62, #211).
