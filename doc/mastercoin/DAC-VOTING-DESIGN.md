# DAC / Token-Holder Voting on Mastercoin

**Status:** Design specification — no implementation, no consensus activation decision, and no `src/` changes in this document. Decisions marked **OPEN** require maintainer sign-off before any Tier 2 consensus implementation begins.  
**Tracking issue:** #213  
**Companion:** [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) (§10, DAC / voting shares), [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md), [PEG-DESIGN.md](PEG-DESIGN.md), [design/REVERSIBLE-SENDS.md](design/REVERSIBLE-SENDS.md), [design/RATE-LIMITED-ADDRESSES.md](design/RATE-LIMITED-ADDRESSES.md).

---

## 1. Motivation & Scope

J.R. Willett's 2012/2013 *Second Bitcoin Whitepaper* envisioned **Distributed Autonomous Corporations (DACs)** issuing equity/membership shares on Bitcoin with two complementary primitives:

1. **Pro-rata dividend distribution** — already **live on mainnet** since `MSC_STO_BLOCK = 342650` via `Send To Owners` (`MSC_TYPE_SEND_TO_OWNERS = 3`, `src/omnicore/tx.cpp`).
2. **Token-holder voting** — never implemented in Omni Core v0.12.0.1 (`WHITEPAPER-AUDIT.md` §10).

This document completes §10 with a clean, two-tier architecture grounded in the existing Mastercoin Core codebase:

- **Tier 1 — Zero-Consensus Snapshot Voting (Mainnet-Live Today):** Uses existing `MSC_TYPE_ANYDATA = 200` (active on mainnet from block 0, `MSC_ANYDATA_BLOCK = 0`) plus optional gasless off-chain signed ballots, deterministically tallied by `mastercoin-indexer` (and any conforming wallet/explorer). **Zero L1 consensus changes, zero activation wait, zero MSC toll on retail voters.**
- **Tier 2 — Optional Consensus-Binding DAC Execution (Future L1 Activation):** Reserves `FEATURE_VOTING = 25` (`NEVER_ACTIVATED_BLOCK` on mainnet) and unused transaction types `80–82` for DACs that want passing shareholder votes to **directly execute L1 property-management actions** (`ChangeIssuer`, `AddDelegate`, `RemoveDelegate`, `Grant`, `CloseCrowdsale`, `EnableFreezing`, `DisableFreezing`) after a mandatory minority-exit timelock.

### Explicit Non-Goal: No L1 Protocol Coin-Voting

This specification is strictly for **per-property DAC / issuer / cooperative shareholder governance** (e.g., a community currency, fund, or company property `#N`). It does **not** introduce plutocratic coin-voting over Bitcoin or Mastercoin L1 consensus rules. L1 consensus upgrades remain conservative, opt-in, and governed by code review, deterministic verification, and explicit network activation heights.

---

## 2. Grounding in the Actual Tree

Every mechanism below maps directly onto existing Mastercoin Core primitives:

1. **Per-address balances (`mp_tally_map` / `mastercoin-indexer`):** Omni balances are keyed by `(address, property_id)` and deterministic at every Bitcoin block height `H`. Snapshot-weighted voting at a fixed `snapshot_height` requires no new balance model.
2. **Dividends already work (`MSC_TYPE_SEND_TO_OWNERS = 3`):** A DAC can distribute revenue pro-rata to shareholders on mainnet today via Type 3 STO (or cross-property once `FEATURE_STOV1` activates).
3. **Generic on-chain anchoring is already live (`MSC_TYPE_ANYDATA = 200`):** `MSC_ANYDATA_BLOCK = 0` on mainnet, testnet, and regtest (`src/omnicore/rules.cpp`). Class C `OP_RETURN` payloads fit up to 80 bytes (4-byte `"omni"` marker + 4-byte version/type header + up to **72 bytes** of data) — more than enough for compact proposal commitments and on-chain ballots.
4. **Reserved IDs & zero collisions:**
   - `src/omnicore/rules.h` defines `FEATURE_CLASS_C = 1` through `FEATURE_AMOUNTBOUNDS = 21`.
   - Design specs reserve `FEATURE_PEGGED = 22` (`PEG-DESIGN.md`), `FEATURE_SAVINGS = 23` (`design/REVERSIBLE-SENDS.md`), and `FEATURE_RATELIMIT = 24` (`design/RATE-LIMITED-ADDRESSES.md`).
   - Tier 2 voting therefore reserves **`FEATURE_VOTING = 25`**.
   - Transaction types `80–82` are completely unused in `src/omnicore/omnicore.h` (existing ranges: `0–28`, `31`, `40`, `50–56`, `57–62` [pegs], `70–74`, `185–186`, `200–201`, `65533–65535`).
5. **Gasless UX (`mastercoin-sponsor`) & Privacy (`mastercoin-shielded`):** Tier 1 supports gasless off-chain signed ballots (so retail shareholders need **0 BTC and 0 MSC** to vote) and defines a clear privacy path for shielded pool holders (§6).

---

## 3. Tier 1 — Zero-Consensus Snapshot Voting (Mainnet-Ready Today)

Tier 1 requires **no consensus changes** and works on Bitcoin mainnet immediately via two standardized message formats:

1. **On-chain `AnyData` (Type 200) proposals & ballots** — censorship-resistant, permanently anchored on Bitcoin L1, automatically indexed by `mastercoin-indexer`.
2. **Off-chain signed ballots (gasless)** — zero BTC fee, relayed via `mastercoin-sponsor` or a `mastercoin-wot` Tor mirror, verifiable by any client against the L1 `snapshot_height` state.

### 3.1 Compact `AnyData` (Type 200) Wire Format (`MCVT` v1)

All Tier 1 `AnyData` payloads begin with the 4-byte magic `0x4D 0x43 0x56 0x54` (`"MCVT"`), 1-byte protocol version (`0x01`), and 1-byte sub-opcode:

#### Sub-opcode `0x01` — `PROPOSAL_CREATE` (58 bytes inside `AnyData`, fits comfortably in 72-byte Class C limit)

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| 0 | 4 | bytes | `magic` | `"MCVT"` (`0x4D435654`) |
| 4 | 1 | `u8` | `version` | `1` |
| 5 | 1 | `u8` | `opcode` | `0x01` (`PROPOSAL_CREATE`) |
| 6 | 4 | `u32` BE | `property_id` | Target Omni property ID (`>= 1`) |
| 10 | 4 | `u32` BE | `snapshot_height` | Bitcoin block height used to compute voting weight (`<= proposal_block`) |
| 14 | 4 | `u32` BE | `close_height` | Final Bitcoin block height (inclusive) accepting votes (`> proposal_block`) |
| 18 | 1 | `u8` | `options_count` | Number of non-abstain ballot choices (`2..=16`; ballot index `0 = Abstain`, `1..=options_count` = Option 1 / Yes, Option 2 / No, …) |
| 19 | 2 | `u16` BE | `quorum_bps` | Minimum participating weight in basis points of eligible supply (`0..=10000`) |
| 21 | 2 | `u16` BE | `threshold_bps` | Winning threshold in basis points of non-abstain votes (`5001..=10000`, e.g., `5001` = simple majority, `6667` = 2/3 supermajority) |
| 23 | 1 | `u8` | `flags` | Bit `0`: `1` = allow off-chain signed ballots; Bit `1`: `1` = include `METADEX_RESERVE` + `SELLOFFER_RESERVE` in snapshot weight; Bits `2..7`: reserved (`0`) |
| 24 | 32 | bytes | `proposal_hash` | `SHA-256` of canonical UTF-8 JSON proposal document (title, body, options labels, optional execution payload) |
| 56 | 2 | `u16` BE | `min_proposer_bps` | Informational minimum share filter hint (`0..=10000`) |

- **`proposal_id`:** Canonical 32-byte `txid` of the confirmed `PROPOSAL_CREATE` transaction (displayed as 64 lowercase hex chars).
- **Validity rules for indexers:**
  - `property_id` must exist at `snapshot_height`.
  - `snapshot_height <= proposal_block` (strictly past or current block — **never** a future block, preventing post-proposal flash-borrowing).
  - `proposal_block < close_height <= proposal_block + MAX_VOTE_WINDOW` (recommended `MAX_VOTE_WINDOW = 4320`, ~30 days).
  - `2 <= options_count <= 16`, `quorum_bps <= 10000`, `5001 <= threshold_bps <= 10000`.

#### Sub-opcode `0x02` — `PROPOSAL_VOTE` (39 bytes inside `AnyData`)

| Offset | Size | Type | Field | Description |
|---|---|---|---|---|
| 0 | 4 | bytes | `magic` | `"MCVT"` (`0x4D435654`) |
| 4 | 1 | `u8` | `version` | `1` |
| 5 | 1 | `u8` | `opcode` | `0x02` (`PROPOSAL_VOTE`) |
| 6 | 32 | bytes | `proposal_id` | 32-byte raw txid of the target `PROPOSAL_CREATE` tx |
| 38 | 1 | `u8` | `choice` | Ballot choice index (`0..=options_count`, where `0 = Abstain` and `1..=options_count` select an active option) |

- **Voter address:** Canonical Omni sender address of the transaction (`strSender`).
- **Vote replacement:** If the same address casts multiple valid votes before `close_height`, the **latest confirmed on-chain vote** (highest `(block_height, tx_index)`) supersedes earlier votes. An on-chain vote always supersedes an off-chain signed ballot from the same address.

### 3.2 Gasless Off-Chain Signed Ballots (Zero BTC / Zero MSC UX)

When `flags & 0x01 != 0`, shareholders can vote with **zero L1 fee** by signing a deterministic, length-prefixed domain-separated digest with their Bitcoin key (secp256k1 ECDSA/Schnorr or BIP-322):

```text
ballot_digest = SHA256(
    "Mastercoin:DACVote:v1" ||
    len_u8(network_tag) || network_tag ||          // "mainnet" | "testnet" | "signet" | "regtest"
    proposal_id (32B) ||
    len_u8(voter_address_utf8) || voter_address_utf8 ||
    choice (u8) ||
    nonce (u64 BE)
)
```

- Higher `nonce` from the same `voter_address` replaces lower `nonce` off-chain ballots prior to `close_height`.
- Off-chain ballots carry **zero censorship resistance** on their own (a hostile relay could drop them); any voter who suspects relay censorship can always fall back to casting an on-chain `AnyData` `PROPOSAL_VOTE` directly on Bitcoin L1 before `close_height`.

### 3.3 Deterministic Tallying Rules (`mastercoin-indexer`)

At `close_height` (or live during the voting window for interim results):

1. **Eligible weight of address `A`:**
   - Look up `A`'s balance of `property_id` at `snapshot_height`.
   - **Frozen addresses are excluded** (`weight = 0` if `(A, property_id)` is frozen at `snapshot_height`).
   - If `flags & 0x02 == 0` (default): `weight(A) = available_balance(A, property_id, snapshot_height)`.
   - If `flags & 0x02 != 0`: `weight(A) = available + metadex_reserve + selloffer_reserve` at `snapshot_height`.
   - `eligible_supply` = sum of `weight(A)` over all non-frozen addresses at `snapshot_height` (excluding unspendable burn/Exodus balances where applicable).
2. **Quorum check (128-bit integer arithmetic, zero floating point):**
   - `participating_weight = sum(weight(A))` across all valid voters (including `choice == 0` Abstain).
   - Quorum passes iff:
     ```text
     (participating_weight as u128) * 10_000 >= (eligible_supply as u128) * (quorum_bps as u128)
     ```
3. **Winning choice check:**
   - Let `non_abstain_weight = sum(weight(A))` for all voters with `choice != 0`.
   - A non-abstain choice `c` passes iff `non_abstain_weight > 0` and:
     ```text
     (weight_for[c] as u128) * 10_000 >= (non_abstain_weight as u128) * (threshold_bps as u128)
     ```
   - Ties or sub-threshold pluralities fail (`status = "REJECTED_THRESHOLD"`).

### 3.4 Indexer RPC Surface (`mastercoin-indexer serve`)

Tier 1 adds two read-only RPCs to `mastercoin-indexer` (zero consensus changes):
- `omni_listproposals [property_id]` — lists indexed `MCVT` proposals and their live status (`ACTIVE`, `PASSED`, `REJECTED_QUORUM`, `REJECTED_THRESHOLD`).
- `omni_getproposal <proposal_id>` — returns proposal metadata, snapshot height, `eligible_supply`, per-option vote totals, quorum/threshold status, and voter count.

---

## 4. Tier 2 — Optional Consensus-Binding DAC Execution (`FEATURE_VOTING = 25`)

Tier 1 is sufficient for advisory polls, shareholder resolutions, and multisig-executed DAC treasuries (matching Snapshot + Safe in practice). **Tier 2** is an optional future L1 consensus upgrade — gated behind `FEATURE_VOTING = 25` at `NEVER_ACTIVATED_BLOCK` on mainnet — for DACs that want passing votes to **directly execute L1 property-management transitions without trusting a single issuer key**.

### 4.1 Opt-In Governance Mode per Property

Existing properties are **100% unaffected** unless their issuer explicitly opts in by transferring issuer authority to a deterministic **DAC Governance Controller** (or enabling governance on a managed property). No property can ever be forced into Tier 2 governance retroactively.

### 4.2 Reserved Consensus Transaction Types (`80–82`)

| Type | Enum Name | Purpose |
|---|---|---|
| `80` | `MSC_TYPE_PROPOSAL_CREATE` | Creates a consensus-tracked proposal with an encoded executable L1 action, `snapshot_height`, `close_height`, and `exec_delay` (`>= VOTING_MIN_TIMELOCK`). |
| `81` | `MSC_TYPE_PROPOSAL_VOTE` | Casts or updates an on-chain ballot for `proposal_id` (off-chain ballots are never consensus-binding in Tier 2). |
| `82` | `MSC_TYPE_PROPOSAL_EXECUTE` | Permissionless trigger callable by any address at `height >= close_height + exec_delay` (and `<= close_height + exec_delay + VOTING_EXEC_GRACE`) to execute a passed proposal's bound L1 action. |

### 4.3 Bound Executable Actions (Allowlist)

A Tier 2 proposal may bind to **at most one** of the following existing L1 property-management actions on `property_id`:

1. `ChangeIssuer` (Type 70) — rotate property issuer to a new address/multisig.
2. `AddDelegate` / `RemoveDelegate` (Types 73, 74) — appoint or revoke a minting delegate.
3. `Grant` (Type 55) — mint managed tokens to a specified recipient (e.g., approved DAC budget grant).
4. `CloseCrowdsale` (Type 53) — terminate an active crowdsale.
5. `EnableFreezing` / `DisableFreezing` (Types 71, 72).
6. `GovernanceConfigUpdate` — adjust the property's `quorum_bps`, `threshold_bps`, `min_proposer_bps`, or `exec_delay` (requires supermajority `>= 6667 bps`).

*(Arbitrary spends of third-party users' balances are **never** allowed — governance controls only property-issuer authority, never individual holders' tokens.)*

### 4.4 Mandatory Minority-Exit Timelock

Between `close_height` and execution (`close_height + exec_delay`, with mainnet floor `VOTING_MIN_TIMELOCK = 288` blocks / ~2 days):
- Every holder sees the exact passing result on-chain before it takes effect.
- Dissenting minority holders can exit via MetaDEx, atomic swap, or redemption **before** a hostile issuer rotation or mint executes.

### 4.5 Activation Parameters (`src/omnicore/rules.h` / `rules.cpp`)

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| `FEATURE_VOTING` | `25` | `25` | `25` |
| `MSC_VOTING_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `0` |
| `VOTING_MIN_WINDOW` | `144` (~1 day) | `6` | `1` |
| `VOTING_MAX_WINDOW` | `4320` (~30 days) | `4320` | `4320` |
| `VOTING_MIN_TIMELOCK` | `288` (~2 days) | `6` | `1` |
| `VOTING_EXEC_GRACE` | `1008` (~7 days) | `1008` | `1008` |

---

## 5. Threat Model & Adversarial Defenses

| Attack Vector | Mitigation |
|---|---|
| **Flash-borrow / double-voting** (vote from address A, send tokens to B, vote again) | Voting weight is fixed strictly at `snapshot_height <= proposal_block`. Moving tokens after `snapshot_height` yields **zero** additional voting weight. |
| **Sybil / dust-splitting** (splitting 1 token across 10,000 addresses) | Voting weight is strictly linear in `willets` held at `snapshot_height`; address count has zero effect on tally. |
| **Proposal spam / state bloat** | Tier 1 proposals require a confirmed Bitcoin tx fee and are pruned/filtered by indexers using `min_proposer_bps`. Tier 2 enforces a consensus `min_proposer_bps` balance check at `proposal_block` (default `>= 100 bps` = 1% of supply, configurable per property) and caps concurrent active proposals per property (`MAX_ACTIVE_PROPOSALS_PER_PROPERTY = 8`). |
| **51% governance ambush / hostile mint** | Mandatory `exec_delay` timelock (`>= 288` blocks on mainnet) after `close_height` gives minority holders time to exit before execution. |
| **Frozen-account manipulation** | Addresses frozen at `snapshot_height` have `0` voting weight and are excluded from `eligible_supply`. |
| **Reorg safety** | All Tier 1 (`mastercoin-indexer`) and Tier 2 consensus tallies derive strictly from block-height-indexed state and roll back cleanly on chain reorgs. |
| **Zero MSC friction / zero trade tax** | Voting never imposes a mandatory MSC toll or trade tax; non-MSC DACs govern purely with their own property tokens. |

---

## 6. Privacy Path for Shielded Holders (`mastercoin-shielded`)

A DAC whose tokens circulate in the Phase 4 shielded pool (`mastercoin-shielded`) faces a known tension: **all shielded pool tokens sit in a single L1 pool custody address**, so naive L1 snapshot voting would either exclude shielded holders or force them to unshield (breaking privacy) before `snapshot_height`.

Two progressive paths address this honestly:

1. **Near-term (Transparent Governance / Shielded Circulation):** Holders who want to vote unshield before `snapshot_height` (or delegate to a transparent governance address) while day-to-day commerce remains shielded. Clearly disclosed in wallet UIs so users never assume shielded notes vote automatically.
2. **Future ZK Ballot Extension (Tier 1b, Zero L1 Consensus Changes):**
   - Proposal anchors both `snapshot_height` (L1) and the latest L1-anchored **shielded pool state root** (`PRIVACY-FOUNDATION.md` §2.4) at or before `snapshot_height`.
   - A shielded note holder publishes a **proposal-scoped nullifier** `nf_vote = H("Mastercoin:ShieldedVote:v1" || proposal_id || note_secret)` plus a zero-knowledge proof of membership in the anchored pool root proving `asset_id == property_id` and committing to `(choice, note_value)` — preventing double-voting without revealing which note or L1 address voted!
   - *(Requires a dedicated ZK ballot circuit and independent cryptographic audit; explicitly out of scope for Tier 1 v1.)*

---

## 7. Open Design Decisions for Maintainer Sign-Off

| ID | Question | Options | Recommended Default |
|---|---|---|---|
| **OPEN-1** | Ship **Tier 1** (`AnyData` `MCVT` + `mastercoin-indexer` tallying + gasless off-chain ballots) first, or bundle Tier 2 consensus (`FEATURE_VOTING = 25`) immediately? | **(A)** Ship Tier 1 in Rust (`mastercoin-indexer` + `mastercoin-sponsor`) first — mainnet-usable immediately with zero consensus risk; stage Tier 2 only if a real DAC demands binding L1 execution. **(B)** Build Tier 2 C++ consensus first. | **(A)** Tier 1 first — zero consensus risk, immediate mainnet utility, and proves real DAC demand before adding L1 consensus state. |
| **OPEN-2** | Should `METADEX_RESERVE` and `SELLOFFER_RESERVE` count toward voting weight by default? | **(A)** Available `BALANCE` only by default (opt-in via `flags & 0x02` for resting orderbook reserves). **(B)** Always include orderbook reserves. | **(A)** `BALANCE` only by default — prevents resting limit orders far from market price from distorting governance while allowing DACs to opt in via `flags`. |
| **OPEN-3** | Minimum proposer threshold `min_proposer_bps` for Tier 2 consensus proposals? | **(A)** `100 bps` (1% of eligible supply, configurable `10..=2000 bps` per property). **(B)** Fixed `500 bps` (5%). | **(A)** `100 bps` default, configurable per property — stops dust spam while keeping smaller shareholders able to propose. |
| **OPEN-4** | Should Tier 1 `mastercoin-indexer` verify off-chain signed ballots via a dedicated relay/mirror endpoint (e.g., `mastercoin-sponsor` / `mastercoin-wot`), or keep `mastercoin-indexer` strictly L1-only? | **(A)** Keep `mastercoin-indexer` strictly L1-only (indexing `AnyData` `MCVT` txs deterministically) and aggregate off-chain signed ballots in `mastercoin-sponsor` / `mastercoin-desktop`. **(B)** Ingest off-chain ballots directly in `mastercoin-indexer`. | **(A)** Keep `mastercoin-indexer` 100% deterministic from Bitcoin L1 blocks; aggregate gasless off-chain ballots at the commerce/desktop layer. |
