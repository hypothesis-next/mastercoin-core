# Reversible Sends and Savings Addresses — L1 Protocol Design

**Status:** Design specification (Stage 1 — docs only, no `src/` changes, no mainnet or testnet activation).  
**Target branch for implementation (Stage 2):** `feature/reversible-sends` (cut from `maintained`, Bitcoin Core 24.1 / Omni Core v0.12.0.1 consensus line).  
**Companion specification:** [RATE-LIMITED-ADDRESSES.md](RATE-LIMITED-ADDRESSES.md)  
**Prior art reconciled:**
- J.R. Willett, *The Second Bitcoin Whitepaper* (2012 / v2 2013) — Savings Addresses & Guardian recovery
- Omni Protocol Specification v0.5/v0.6 — reserved types `10` (`MSC_TYPE_SAVINGS_MARK`) and `11` (`MSC_TYPE_SAVINGS_COMPROMISED`)
- [../WHITEPAPER-AUDIT.md](../WHITEPAPER-AUDIT.md) (§2: Savings / reversible sends — MISSING, enum placeholders only)
- [../COMMERCE-PRIMITIVES.md](../COMMERCE-PRIMITIVES.md) (PR #42, §2: Reversible sends state machine, wallet display, escrow composition, and forks 2a–2c)
- [../RATE-LIMITED-ADDRESSES.md](../RATE-LIMITED-ADDRESSES.md) (PR #45, §4: Savings-family interaction)
- [`contrib/mastercoin/poc/vault.py`](../../../contrib/mastercoin/poc/vault.py) (PR #17: Milestone 3 Savings/Guardian Vaults PoC in the shielded privacy layer)

---

## 1. Executive Summary

This specification defines consensus-enforced **Savings Addresses and Reversible Sends** for Mastercoin Core (`src/omnicore/`), closing item #2 of `WHITEPAPER-AUDIT.md`.

An address owner marks an address `S` as a **Savings Address** using the already-reserved transaction type **10 (`MSC_TYPE_SAVINGS_MARK`)**, binding `S` to a reversal window `W` (in blocks) and an optional **guardian address** `G` (or self-guardian `G == S` for sender-only reversible sends). While marked:

1. Outbound **Simple Sends (Type 0)** from `S` do not credit recipient `R` immediately. Instead, tokens move from `S`'s spendable `BALANCE` into a new `SAVINGS_RESERVE` tally bucket on `S`, creating a `PendingReversibleSend` record expiring at `expiry_block = created_block + W`.
2. During the half-open reversal window `[created_block, expiry_block)`:
   - Either `S` or `G` may issue **Type 11 (`MSC_TYPE_SAVINGS_COMPROMISED`, subaction 1 — Clawback)** to cancel a specific pending send and return its tokens strictly to `S`'s `BALANCE`.
   - `G` (when `G != S`, or `S` when `G == S`) may issue **Type 11 (subaction 3 — Early Finalize)** to waive the remaining window and deliver the pending send to `R` immediately.
   - `G` (when `G != S`) may issue **Type 11 (subaction 2 — Compromised Sweep)** to cancel all pending sends from `S`, cancel any pending savings-mark loosening or rate-limit removal on `S`, permanently mark `S` as `COMPROMISED`, and sweep all non-frozen `BALANCE` + recovered `SAVINGS_RESERVE` on `S` to a fresh recovery address `R_recovery`.
3. At the start of block `expiry_block` (in `COmniValidationInterface::BeginProcessTx`), any uncancelled pending send finalizes automatically and deterministically, moving tokens from `S`'s `SAVINGS_RESERVE` to `R`'s `BALANCE`.
4. Non-conforming outbound value-transfer types (DEx/MetaDEx creation, Send All, Send To Owners, Unique/NFT Send, Revoke) are **rejected** from a savings-marked address so a compromised key cannot bypass the reversal window.
5. Loosening the window, changing the guardian, or removing a savings mark requires a **delayed change** of at least `max(W_old, SAVINGS_CHANGE_MIN_DELAY)` blocks, cancellable by `S` or `G`.
6. Optionally (see §12, OPEN-1), **Simple Send v1 (`type = 0, version = 1`)** allows an *unmarked* address (such as a 2-of-3 multisig escrow address from `COMMERCE-PRIMITIVES.md` §2.5) to emit a one-off self-reversible send with an explicit `window_blocks` field, reusing the exact same pending-send engine and `SAVINGS_RESERVE` bucket with zero new transaction type numbers.

The feature is gated by a new consensus feature ID **`FEATURE_SAVINGS = 23`** (`MSC_SAVINGS_BLOCK`), set to **`NEVER_ACTIVATED_BLOCK`** (`std::numeric_limits<int>::max()`) on **mainnet and testnet**, and enabled (`0`) **only on regtest**. Mainnet replay consensus hashes are byte-for-byte unchanged while inactive.

---

## 2. Reconciliation with Prior Sketches and PoC

| Prior Source | What Is Kept | What Is Changed | Why |
|---|---|---|---|
| **Original Whitepaper & `omnicore.h:60-61`** | Reserved type IDs `MSC_TYPE_SAVINGS_MARK = 10` and `MSC_TYPE_SAVINGS_COMPROMISED = 11`; address-level savings mark with guardian key; rejection of non-conforming outbound tx types from savings addresses. | Window is measured in **blocks** (not wall-clock days); Type 10 and Type 11 carry explicit 1-byte `subaction` fields (mirroring `MSC_TYPE_TRADE_OFFER` type 20) to support tighten/loosen/cancel and single-clawback/full-sweep/early-finalize cleanly without consuming extra type IDs. | Block heights are deterministic in L1 consensus (wall-clock timestamps can skew by up to 2 hours); subactions avoid proliferating unreserved type numbers while covering every lifecycle transition. |
| **PR #42 (`COMMERCE-PRIMITIVES.md` §2)** | Three-state machine (`PENDING_REVERSIBLE -> REVERSED | FINAL`); pending tokens excluded from both `S`'s and `R`'s spendable `BALANCE` (no post-hoc debit); automatic expiry at block `h + W`; mandatory honest wallet display (`"reversible until block N"`); escrow release composition (§2.5). | **1. Unilateral recipient acceptance (§2.3) is REMOVED and replaced by Guardian/Self Early Finalize (Type 11 subaction 3).** **2. Fork 2a resolved to protocol consensus types** (not multisig approximation). **3. Fork 2c unified:** guardian mode (`G != S`) and sender-only mode (`G == S`) are both expressed by Type 10 (and optional Type 0 v1 for unmarked addresses). | **Critical security fix:** allowing recipient `R` to unilaterally finalize a pending send destroys theft protection — a thief who steals `S`'s key sends to their own address `R` and immediately accepts in the next block, reducing the protection window to zero. Only the reversal-rights holder (`G` in guardian mode, or `S` in self-only mode) can safely waive the window early. |
| **PR #17 (`contrib/mastercoin/poc/vault.py`)** | Core guardian recovery invariant: `guardian_clawback` cancels all unfinalized pending withdrawals, freezes/retires the compromised vault, and sweeps `remaining + pending` atomically to a fresh recovery address; pending amounts are deducted from available balance at initiation. | **1. L1 transparent balances instead of shielded Pedersen/PQ notes.** **2. Automatic block-boundary finalization** (no separate finalize tx required on L1). **3. Decoupled from rate limiting** (Savings = Types 10/11 under `FEATURE_SAVINGS`; Rate-Limiting = Types 12/14 under `FEATURE_RATELIMIT`, composable on the same address). | L1 Omni balances are transparent per-address tallies; automatic expiry matches Omni's existing `eraseExpiredAccepts` / `eraseExpiredCrowdsale` block hooks and avoids forcing recipients to pay an extra Bitcoin transaction fee to claim expired sends. Decoupling keeps each feature independently reviewable and activatable. |
| **PR #45 (`RATE-LIMITED-ADDRESSES.md` §4)** | Independent, composable marks on the same address; Type 11 Compromised cancels any pending Type 14 rate-limit removal; guardians get no Type 14 shortcut on uncompromised addresses. | Clarifies that an emergency Type 11 `COMPROMISED_SWEEP` (full evacuation + permanent retirement of `S`) bypasses `S`'s rate limit (see §7.9 and OPEN-4). | If `COMPROMISED_SWEEP` were capped by `S`'s rate limit, a thief who steals `S`'s key could exhaust `S`'s rate-limit window first and trap the remaining balance against guardian rescue. |

---

## 3. Transaction Type Registry Audit

Verified against `src/omnicore/omnicore.h:53-91`, `src/omnicore/rules.cpp:38-86`, `doc/mastercoin/PEG-DESIGN.md`, and `doc/mastercoin/BETS-CFDS.md`:

| Type ID | Enum Constant | Status in `maintained` | Role in This Design |
|---|---|---|---|
| `10` | `MSC_TYPE_SAVINGS_MARK` | Enum exists (`omnicore.h:60`); display string `"Savings"` (`tx.cpp:51`); no parser, interpreter, or rules row. | Mark address `S` as a Savings Address, tighten parameters, request delayed loosening/removal, or cancel a pending change. |
| `11` | `MSC_TYPE_SAVINGS_COMPROMISED` | Enum exists (`omnicore.h:61`); display string `"Savings COMPROMISED"` (`tx.cpp:52`); no parser, interpreter, or rules row. | Claw back a single pending send (`subaction = 1`), declare full compromise and sweep `S` (`subaction = 2`), or early-finalize a pending send (`subaction = 3`). |
| `0` (v1) | `MSC_TYPE_SIMPLE_SEND` (`MP_TX_PKT_V1`) | `version = 0` (`MP_TX_PKT_V0`) active on mainnet since block `249498`; `version = 1` is currently unpermitted in `rules.cpp:45`. | **Optional (OPEN-1):** Per-send reversible Simple Send with explicit `window_blocks` from any address (including unmarked escrow addresses), gated by `MSC_SAVINGS_BLOCK`. |

No collision exists with existing types (`0, 2, 3, 4, 5, 12, 15, 20, 22, 25–28, 31, 40, 50–56, 70–74, 185–186, 200–201, 65533–65535`), rate-limit removal (`14`), pegged-currency types (`57–62` in `PEG-DESIGN.md`), or e-commerce placeholders (`60–63`).

Error code namespace reserved in `src/omnicore/omnicore.h` and mapped in `src/omnicore/errors.h`:
- `#define PKT_ERROR_SAVINGS (-88000)` (leaving `-87000` free for `PEG-DESIGN.md`).

---

## 4. Payload Wire Layouts and Validation Rules

All multi-byte integers are **big-endian** (`SwapByteOrder16/32/64`), matching `src/omnicore/createpayload.cpp` and `src/omnicore/tx.cpp`. All payloads fit comfortably within standard Class C `OP_RETURN` (`MAX_OP_RETURN_RELAY = 83` bytes, i.e. 76 payload bytes after the 4-byte `"omni"` marker and pushdata framing) as well as Class B multisig encoding.

### 4.1 Type 10 — `MSC_TYPE_SAVINGS_MARK` (`version = 0`)

Fixed size: **10 bytes** (`pkt_size == 10` enforced strictly in `interpret_SavingsMark()` to prevent trailing-byte malleability).

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `0` (`MP_TX_PKT_V0`) |
| `2..3` | 2 | `type` | `uint16` BE | `10` (`MSC_TYPE_SAVINGS_MARK`) |
| `4` | 1 | `subaction` | `uint8` | `1` = `SET_OR_TIGHTEN`, `2` = `REQUEST_CHANGE_OR_REMOVE`, `3` = `CANCEL_PENDING_CHANGE` |
| `5..8` | 4 | `window_blocks` | `uint32` BE | Reversal window in blocks (`0` = remove mark, valid only for `subaction = 2`; ignored/must be `0` for `subaction = 3`) |
| `9` | 1 | `flags` | `uint8` | Reserved bitmask. Must be `0` in v0 (reject non-zero flags so future versions can assign semantics cleanly). |

**Address resolution (via standard Bitcoin reference output, `tx.receiver`):**
- `subaction = 1 (SET_OR_TIGHTEN)`:
  - Target savings address is `sender` (`S`).
  - Guardian address `G` is `receiver` if a valid reference output exists; if `receiver.empty()`, `G = sender` (self-reversible mode).
  - `S` must **not** be marked `COMPROMISED`.
  - `G` must **not** be marked `COMPROMISED`.
  - `window_blocks` must satisfy `params.SAVINGS_MIN_WINDOW <= window_blocks <= params.SAVINGS_MAX_WINDOW`.
  - **If `S` has no existing mark:** Creates mark `{ guardian = G, window_blocks = W, compromised = false }` immediately in the current block.
  - **If `S` already has an active mark:** Allowed **only if tightening or equal**:
    - `G == existing.guardian` (changing guardian is a loosening/authority change and MUST use `subaction = 2`), AND
    - `window_blocks >= existing.window_blocks`.
    - Effect: updates `window_blocks` immediately AND **cancels any pending change/removal** on `S`.
  - If `G != existing.guardian` or `window_blocks < existing.window_blocks`: rejected (`PKT_ERROR_SAVINGS -31`, must use `subaction = 2`).
- `subaction = 2 (REQUEST_CHANGE_OR_REMOVE)`:
  - Target savings address is `sender` (`S`).
  - `S` must have an active, non-compromised savings mark AND must **not** already have a pending change/removal (first-announcement-wins; prevents clock-reset races).
  - If `window_blocks == 0`: schedules **removal** of the savings mark (`receiver` ignored).
  - If `window_blocks > 0`: `window_blocks` must be in `[SAVINGS_MIN_WINDOW, SAVINGS_MAX_WINDOW]`; `new_guardian = receiver.empty() ? sender : receiver` (must not be `COMPROMISED`); at least one of `(new_guardian != existing.guardian)` or `(window_blocks < existing.window_blocks)` must hold (otherwise use `subaction = 1`).
  - Schedules `pending_change` with:
    `effective_block = block + std::max(existing.window_blocks, params.SAVINGS_CHANGE_MIN_DELAY)`.
    *(Guarantee: `G` always has at least the full existing reversal window `W_old` to detect an unauthorized removal/guardian-swap attempt and trigger Type 11 `COMPROMISED_SWEEP`.)*
- `subaction = 3 (CANCEL_PENDING_CHANGE)`:
  - `window_blocks` must be `0`, `flags` must be `0`.
  - Target resolution: if `!receiver.empty() && receiver != sender`, target is `S = receiver` and caller `sender` MUST equal `mark[S].guardian`; otherwise target is `S = sender`.
  - `S` must have an active, non-compromised mark with a pending change.
  - Effect: clears `pending_change` immediately; existing mark remains in full force.

**Note on strict payload length:** New parsers in this feature should check exact payload length (`pkt_size == 10` for Type 10) rather than `pkt_size >= 10` so trailing garbage bytes cannot create malleable duplicate encodings.

### 4.2 Type 11 — `MSC_TYPE_SAVINGS_COMPROMISED` (`version = 0`)

Discriminated by `subaction` at byte 4:

#### Subaction 1 (`CLAWBACK_SEND`) and Subaction 3 (`EARLY_FINALIZE`) — Fixed **37 bytes**

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `0` (`MP_TX_PKT_V0`) |
| `2..3` | 2 | `type` | `uint16` BE | `11` (`MSC_TYPE_SAVINGS_COMPROMISED`) |
| `4` | 1 | `subaction` | `uint8` | `1` = `CLAWBACK_SEND`, `3` = `EARLY_FINALIZE` |
| `5..36` | 32 | `target_txid` | `uint256` | 32-byte transaction hash in standard Bitcoin internal byte order (matching `COutPoint::hash` and `uint256::begin()..end()`). RPC helpers (`omni_createpayload_savingsclawback`, `omni_createpayload_savingsfinalize`) accept standard display hex strings and convert via `uint256S()`. |

Validation & effects:
- `target_txid` must exist in `mapPendingReversibleSends` and `block < pending.expiry_block`.
- `sender` must NOT be marked `COMPROMISED`.
- **`subaction = 1 (CLAWBACK_SEND)`:**
  - Authorization: `sender == pending.sender || sender == pending.guardian`.
  - Reference output is ignored; funds NEVER redirect on subaction 1.
  - Effect:
    - `update_tally_map(pending.sender, pending.property, -pending.amount, SAVINGS_RESERVE)`
    - `update_tally_map(pending.sender, pending.property, +pending.amount, BALANCE)`
    - Remove `target_txid` from `mapPendingReversibleSends`.
    - `pending.sender` remains active (not marked `COMPROMISED`).
    - Note: Succeeds even if `isAddressFrozen(pending.sender, pending.property)` is true (it is a credit back to `pending.sender`'s frozen `BALANCE`, not a debit from `BALANCE`, so `omnicore.cpp:495`'s assertion is satisfied and frozen tokens stay locked on `pending.sender`).
- **`subaction = 3 (EARLY_FINALIZE)`:**
  - Authorization: **`sender == pending.guardian` ONLY**. (In guardian mode `G != S`, `S` CANNOT early-finalize; in self-reversible mode `G == S`, `S` IS `pending.guardian` and may early-finalize. Recipient `R` can **NEVER** early-finalize unless `R == pending.guardian`.)
  - Freeze check: reject if `isAddressFrozen(pending.sender, pending.property)` (cannot bypass an issuer freeze).
  - Effect:
    - `update_tally_map(pending.sender, pending.property, -pending.amount, SAVINGS_RESERVE)`
    - `update_tally_map(pending.receiver, pending.property, +pending.amount, BALANCE)`
    - Remove `target_txid` from `mapPendingReversibleSends`.

#### Subaction 2 (`COMPROMISED_SWEEP`) — **26 bytes** (20-byte hash) or **38 bytes** (32-byte hash)

Uses the exact virtual-reference address encoding already established in `createpayload.cpp:37-90` (`AddressToBytes`) and `tx.cpp:856-883` (`interpret_FreezeTokens`):

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `0` (`MP_TX_PKT_V0`) |
| `2..3` | 2 | `type` | `uint16` BE | `11` (`MSC_TYPE_SAVINGS_COMPROMISED`) |
| `4` | 1 | `subaction` | `uint8` | `2` = `COMPROMISED_SWEEP` |
| `5` | 1 | `address_version` | `uint8` | Base58 prefix (P2PKH / P2SH), `WITNESS_V0_BYTE` (`0xFF`), or `WITNESS_V1_BYTE` (`0xFE`) |
| `6..25` or `6..37` | 20 or 32 | `target_hash` | `bytes` | Hash160 (20B for P2PKH, P2SH, P2WPKH) or 32B witness program (P2WSH, P2TR) of the compromised savings address `S`. Subject to `WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK` activation gates exactly as in `tx.cpp:860-882`. *(Note: if QSB bare-script addresses are later supported as savings addresses, a `version = 1` or dedicated tag will be needed since `AddressToBytes` currently encodes Base58 and Bech32/Bech32m only.)* |

**Recovery destination:** `R_recovery = receiver.empty() ? sender : receiver` (standard Bitcoin reference output).

Validation & effects:
1. Decoded `target_address` (`S`) must be a valid destination and must have an entry in `mapSavingsMarks`. If `mark[S].compromised` is already `true`, a follow-up sweep by `G` is permitted only if `S` holds non-zero sweepable `BALANCE` (preventing late deposits or expired pre-mark DEx reserves from being permanently stranded).
2. Authorization: **`sender == mark[S].guardian` AND `mark[S].guardian != S`**. *(Rationale: in self-guardian mode `G == S`, a thief who steals `S` IS `S`; instant sweep to an arbitrary recovery address would let the thief bypass `W`! Self-reversible addresses use `subaction = 1` to claw back to `S` itself; full emergency sweep requires a distinct guardian key `G != S`.)*
3. `sender` (`G`) must NOT be marked `COMPROMISED`.
4. `R_recovery` must NOT equal `S` and must NOT be marked `COMPROMISED`.
5. **Atomic execution:**
   a. **Cancel all pending reversible sends** where `pending.sender == S`: for each (in deterministic `txid` order), move `pending.amount` from `SAVINGS_RESERVE` back to `S`'s `BALANCE`, and erase from `mapPendingReversibleSends`.
   b. **Cancel any pending savings-mark change** on `S`.
   c. **Cross-feature hook (when `FEATURE_RATELIMIT` is active):** Cancel any pending Type 14 removal or Type 12 loosening on `S` across all properties (reconciling `RATE-LIMITED-ADDRESSES.md` §4).
   d. **Sweep balances from `S` to `R_recovery`:** Iterate `CMPTally` for `S` across all properties (in sorted `propertyId` order):
      - Skip any property where `isAddressFrozen(S, propertyId)` is true (preserves issuer freeze and upholds `assert(!isAddressFrozen(who, propertyId))` at `omnicore.cpp:496`).
      - Skip non-fungible properties (`isPropertyNonFungible(propertyId)`) in v1 (see OPEN-5): avoids a full range-table scan on `pDbNFT` inside a single consensus transaction; NFTs are already blocked from leaving `S` by Type 5 rejection.
      - For each non-frozen fungible property with `avail = tally.getMoney(propertyId, BALANCE) > 0`:
        - `update_tally_map(S, propertyId, -avail, BALANCE)`
        - `update_tally_map(R_recovery, propertyId, +avail, BALANCE)`
      - Note: Any tokens sitting in `SELLOFFER_RESERVE`, `ACCEPT_RESERVE`, or `METADEX_RESERVE` (from orders opened *before* `S` was marked) remain in those reserves; `S` is marked `COMPROMISED` so once cancelled/expired back to `BALANCE` they cannot be stolen, and `G` may issue a subsequent sweep if desired (see below!).
   e. **Mark `S` as `COMPROMISED` (`mark[S].compromised = true`)**:
      - Permanently blocks all future outbound sends and Type 10 modifications from `S`.
      - Because `G` retains sweep authority over a `COMPROMISED` address whenever `S` holds non-zero sweepable `BALANCE` (step 1), late deposits or expired pre-mark DEx/MetaDEx reserves arriving at `S` after retirement can still be recovered by `G`.

### 4.3 Optional: Type 0 v1 — `MSC_TYPE_SIMPLE_SEND` (`version = 1`) *(OPEN-1)*

Fixed size: **20 bytes** (`pkt_size == 20`):

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `1` (`MP_TX_PKT_V1`) |
| `2..3` | 2 | `type` | `uint16` BE | `0` (`MSC_TYPE_SIMPLE_SEND`) |
| `4..7` | 4 | `property` | `uint32` BE | Existing non-NFT property ID (`IsPropertyIdValid(property)`) |
| `8..15` | 8 | `amount` | `uint64` BE | `1 <= amount <= MAX_INT_8_BYTES` |
| `16..19` | 4 | `window_blocks` | `uint32` BE | `params.SAVINGS_MIN_WINDOW <= window_blocks <= params.SAVINGS_MAX_WINDOW` |

Semantics:
- Gated by `{ MSC_TYPE_SIMPLE_SEND, MP_TX_PKT_V1, false, MSC_SAVINGS_BLOCK }` in `rules.cpp`.
- If `sender` is **not** savings-marked: creates `PendingReversibleSend` with `guardian = sender` (self-reversible) and `expiry_block = block + window_blocks`.
- If `sender` **is** savings-marked: uses `guardian = mark[sender].guardian` and `expiry_block = block + std::max(mark[sender].window_blocks, window_blocks)` (can extend the window on a specific send, never shorten it).
- Does **not** trigger `logicHelper_CrowdsaleParticipation()`.
- If `receiver == sender` (self-send, including omitted reference output): rejected (`PKT_ERROR_SAVINGS -35`) — reversible send to self is meaningless and would waste pending-send slots.

### 4.4 Proposed Error Codes (`src/omnicore/errors.h`)

| Code | Meaning |
|---|---|
| `PKT_ERROR_SAVINGS -22` | Transaction type or version not permitted (`FEATURE_SAVINGS` inactive) |
| `PKT_ERROR_SAVINGS -23` | Invalid subaction or non-zero reserved flags |
| `PKT_ERROR_SAVINGS -24` | `window_blocks` out of consensus range `[SAVINGS_MIN_WINDOW, SAVINGS_MAX_WINDOW]` |
| `PKT_ERROR_SAVINGS -25` | Address is marked `COMPROMISED` |
| `PKT_ERROR_SAVINGS -26` | Sender is not authorized (not owner or designated guardian) |
| `PKT_ERROR_SAVINGS -27` | Target address is not a savings address (or guardian equals self on sweep) |
| `PKT_ERROR_SAVINGS -28` | Pending reversible send `target_txid` not found or already expired |
| `PKT_ERROR_SAVINGS -29` | Outbound transaction type not permitted from a savings-marked address |
| `PKT_ERROR_SAVINGS -30` | Pending savings-mark change already exists (or no pending change to cancel) |
| `PKT_ERROR_SAVINGS -31` | Loosening or guardian change requires `subaction = 2` (delayed request) |
| `PKT_ERROR_SAVINGS -32` | Maximum concurrent pending sends per address exceeded (`MAX_PENDING_SENDS_PER_ADDRESS`) |
| `PKT_ERROR_SAVINGS -33` | Invalid recovery destination (matches compromised address or itself compromised) |
| `PKT_ERROR_SAVINGS -34` | Early finalization blocked because sender is frozen for property |
| `PKT_ERROR_SAVINGS -35` | Self-send not permitted for reversible sends |

---

## 5. State Model, Persistence, and Reorg Handling

### 5.1 Tally Extension (`src/omnicore/tally.h`, `tally.cpp`, `omnicore.cpp`)

Add one new reserve bucket to `enum TallyType` (`src/omnicore/tally.h:8-15`):

```cpp
enum TallyType {
    BALANCE = 0,
    SELLOFFER_RESERVE = 1,
    ACCEPT_RESERVE = 2,
    PENDING = 3,
    METADEX_RESERVE = 4,
    SAVINGS_RESERVE = 5,
    TALLY_TYPE_COUNT
};
```

*(Coordination note: `PEG-DESIGN.md` §6.2 also proposes appending reserve types `BOND_RESERVE` and `REDEEM_RESERVE`. Whichever branch merges second appends after the earlier enum value and adjusts `DB_VERSION` and `persistence.cpp` accordingly.)*

Invariants on `SAVINGS_RESERVE`:
- **Total supply conservation:** `mastercore::getTotalTokens()` (`src/omnicore/omnicore.cpp:454`) already loops `for (int ttype = BALANCE; ttype < TALLY_TYPE_COUNT; ++ttype) if (ttype != PENDING)`, so tokens in `SAVINGS_RESERVE` are automatically counted in total property supply.
- **Spendable balance exclusion:** `CMPTally::getMoneyAvailable()` (`tally.cpp:127`) and `GetAvailableTokenBalance()` (`omnicore.cpp:292`) read `BALANCE` (plus negative `PENDING`) only — neither `S` nor `R` can spend `SAVINGS_RESERVE`.
- **Reserved balance reporting:** `CMPTally::getMoneyReserved()` (`tally.cpp:152`) and `GetReservedTokenBalance()` (`omnicore.cpp:304`) include `SAVINGS_RESERVE`, and RPCs expose `savings_outgoing_pending` / `savings_incoming_pending` explicitly (§9).
- **STO / Fee distribution (`src/omnicore/sto.cpp:50-54`):** Add `tokens += tally.getMoney(property, SAVINGS_RESERVE);` in `STO_GetReceivers()`. While a send is pending, `S` remains the owner of record for STO distributions (matching `SELLOFFER_RESERVE` and `METADEX_RESERVE`); `R` begins accruing STO distributions only upon finalization. When `FEATURE_SAVINGS` is inactive, `SAVINGS_RESERVE` is `0` everywhere so STO calculations are unchanged.

### 5.2 In-Memory State Structures (New Module: `src/omnicore/savings.h` / `savings.cpp`)

All state is guarded by `cs_tally`:

```cpp
struct PendingSavingsChange {
    bool is_removal{false};        // true -> delete mark; false -> apply new_guardian & new_window
    std::string new_guardian;      // ignored when is_removal == true
    uint32_t new_window{0};
    int announced_block{0};
    int effective_block{0};
};

struct SavingsMark {
    std::string guardian;          // == address for self-reversible mode
    uint32_t window_blocks{0};
    int marked_block{0};
    bool compromised{false};
    std::optional<PendingSavingsChange> pending_change;
};

struct PendingReversibleSend {
    uint256 txid;
    std::string sender;
    std::string receiver;
    std::string guardian;          // snapshotted at creation time (from mark[sender].guardian or sender)
    uint32_t property_id{0};
    int64_t amount{0};
    int created_block{0};
    unsigned int created_tx_idx{0};
    int expiry_block{0};           // created_block + effective_window
};

// Primary maps (deterministic iteration via std::map):
extern std::map<std::string, SavingsMark> mapSavingsMarks;
extern std::map<uint256, PendingReversibleSend> mapPendingReversibleSends;
```

**Why snapshot `guardian` on `PendingReversibleSend`?**  
If `S` completes a delayed guardian rotation (`G1 -> G2`) while a pending send created under `G1` is still in flight, snapshotting `guardian` (or updating on rotation — snapshotting is simpler, and `G1` had the entire `W_old` delay to object before rotation took effect) keeps every pending send self-contained even if `S` later removes its savings mark or originated the send via Type 0 v1 while unmarked.

**Sum invariant (asserted in debug/tests and verified on snapshot restore):**  
For every `(address, property_id)`:
$$\sum_{\substack{p \in \text{mapPendingReversibleSends} \\ p.\text{sender} = \text{address},\; p.\text{property\_id} = \text{property\_id}}} p.\text{amount} \;=\; \text{GetTokenBalance}(\text{address}, \text{property\_id}, \text{SAVINGS\_RESERVE}).$$

### 5.3 Block-Boundary Processing (`src/omnicore/validationinterface.cpp`)

In `COmniValidationInterface::BeginProcessTx(const CBlockIndex* pindex)` (`validationinterface.cpp:310-321`), immediately after `CheckLiveActivations(pindex->nHeight)` and `eraseExpiredCrowdsale(pindex)`:

```cpp
ProcessSavingsBlockBegin(pindex->nHeight);
```

`ProcessSavingsBlockBegin(int nBlock)` executes two deterministic passes under `LOCK(cs_tally)`:
1. **Finalize expired pending sends (`expiry_block <= nBlock`):**
   - Collect all `PendingReversibleSend` entries with `expiry_block <= nBlock`, ordered by `(created_block, created_tx_idx, txid)`.
   - For each entry `p`:
     - Debit `p.sender`'s `SAVINGS_RESERVE` by `p.amount`.
     - If `isAddressFrozen(p.sender, p.property_id)` (issuer froze `p.sender` during the window): credit `p.amount` back to `p.sender`'s `BALANCE` (auto-returned and frozen).
     - Else: credit `p.amount` to `p.receiver`'s `BALANCE` (finalized!).
     - Erase `p.txid` from `mapPendingReversibleSends`.
2. **Apply matured savings-mark changes (`pending_change->effective_block <= nBlock`):**
   - Iterate `mapSavingsMarks` (sorted by address):
     - Skip if `mark.compromised`.
     - If `mark.pending_change` has `effective_block <= nBlock`:
       - If `is_removal`: erase `address` from `mapSavingsMarks` (any already in-flight pending sends remain in `mapPendingReversibleSends` and finish normally under their snapshotted `guardian` and `expiry_block`).
       - Else: set `mark.guardian = new_guardian`, `mark.window_blocks = new_window`, reset `mark.pending_change`.

**No work when inactive:** When both maps are empty (mainnet/testnet with `FEATURE_SAVINGS` inactive), `ProcessSavingsBlockBegin` is an O(1) empty-map check.

### 5.4 Persistence and Reorg Rollback (`src/omnicore/persistence.cpp`, `omnicore.cpp`, `validationinterface.cpp`)

- **Snapshot files (`MP_persist/`):**
  1. Extend `FILETYPE_BALANCES` (`write_msc_balances` / `input_msc_balances_string`, `persistence.cpp:76,194`) to write/read the 5th column `savingsReserved` (accepting 4-column legacy lines only if migrating, or cleanly bumping `DB_VERSION` in `omnicore.h:38` from `9` to `10` so old snapshots trigger one clean reparse, which is Omni Core's documented mechanism).
  2. Add `FILETYPE_SAVINGS` (`"savings"`) to `enum FILETYPES` and `statePrefix[]` (`persistence.cpp:46-63`), writing two record prefixes into `savings-<blockhash>.dat` with double-SHA256 integrity hash (`!<hash>`):
     - `M|address|guardian|window|markedBlock|compromised|hasPending|isRemoval|newGuardian|newWindow|announcedBlock|effectiveBlock`
     - `P|txid|sender|receiver|guardian|propertyId|amount|createdBlock|createdTxIdx|expiryBlock`
  3. On `RestoreInMemoryState(..., FILETYPE_SAVINGS, ...)`, clear `mapSavingsMarks` and `mapPendingReversibleSends`, reload all `M|` and `P|` records, and verify the `SAVINGS_RESERVE` sum invariant after both `FILETYPE_BALANCES` and `FILETYPE_SAVINGS` load.
- **Clear & Reorg:**
  - Add `ClearSavingsState()` to `clear_all_state()` (`omnicore.cpp:1349-1379`).
  - Because all savings state is snapshotted in `MP_persist/savings-<blockhash>.dat`, `COmniValidationInterface::RewindDBsState()` (`validationinterface.cpp:158-211`) automatically rolls back reorgs to the latest snapshot `<= nHeight` and replays subsequent blocks — **no full-genesis rescan hack** (unlike `CheckForFreezeTxs`) is required!
- **No new LevelDB database required for consensus state:** Optional historical query indexing (e.g., recording finalization/clawback status for `omni_gettransaction`) can store a compact record in `CMPTxList` or a small auxiliary index DB (`OMNI_savingsdb`) rolled back in `RewindDBsState`, while all consensus-critical live state stays in `mapSavingsMarks` + `mapPendingReversibleSends` + `MP_persist`.

---

## 6. Consensus-Hash Impact (`src/omnicore/consensushash.cpp`)

**Hard requirement:** Mainnet replay consensus hashes (including all hardcoded checkpoints in `CMainConsensusParams::GetCheckpoints()`, `rules.cpp:114-179`) MUST remain **bit-for-bit identical** while `FEATURE_SAVINGS` is inactive.

How this is guaranteed:
1. **Stage 1 (`GenerateConsensusString(const CMPTally&, ...)`, `consensushash.cpp:44-56`) is NOT modified.** It continues hashing `address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve` exclusively for non-zero legacy buckets.
2. **Add Stage 7 — Savings State** at the end of `GetConsensusHash()` (`consensushash.cpp:264`, right before `hasher.Finalize(...)`):
   - **7a. Active Savings Marks** (sorted lexicographically by `address`, natural order of `std::map`):
     `"SAVINGS_MARK|%s|%s|%u|%d|%d|%d|%d|%s|%u|%d"`
     (`address|guardian|window_blocks|marked_block|compromised|has_pending|is_removal|new_guardian|new_window|effective_block`)
   - **7b. Pending Reversible Sends** (sorted ascending by `arith_uint256(txid)` — matching Stage 2/4 txid sort):
     `"SAVINGS_PENDING|%s|%s|%s|%s|%u|%d|%d|%u|%d"`
     (`txid|sender|receiver|guardian|property_id|amount|created_block|created_tx_idx|expiry_block`)
   - *(Note: Because the sum of `PendingReversibleSend.amount` per `(sender, property_id)` equals `SAVINGS_RESERVE` by invariant §5.2, Stage 7b strictly commits to every non-zero `SAVINGS_RESERVE` balance as well as every pending send's recipient, guardian, and expiry.)*
3. **Zero-byte inactivity proof:** When `mapSavingsMarks.empty() && mapPendingReversibleSends.empty()` (guaranteed whenever `FEATURE_SAVINGS` has never activated), Stage 7 invokes `hasher.Write` **zero times**. `GetConsensusHash()` produces the exact same SHA-256 digest as `maintained` on every block.
4. **GetBalancesHash(propertyId) (`consensushash.cpp:306`):** Append Stage 7b entries matching `property_id == hashPropertyId` only when non-empty; unchanged when inactive.

---

## 7. Interaction Matrix with Existing Transaction Types

| Existing Type | When Sender `S` Is Savings-Marked | When Receiver `R` Is Savings-Marked | Notes |
|---|---|---|---|
| **Simple Send (Type 0, v0)** | **Intercepted → `PENDING_REVERSIBLE`.** Debits `BALANCE` → `SAVINGS_RESERVE`; creates `PendingReversibleSend` with `expiry = block + mark[S].window_blocks`. Crowdsale participation suppressed (§7.1). Self-send rejected. | **Allowed normally.** Credits `R`'s `BALANCE` immediately (deposits into a savings address are never delayed). | Core whitepaper behavior: standard Type 0 wallets work out-of-the-box for savings outflows. |
| **Simple Send (Type 0, v1, optional)** | **Intercepted → `PENDING_REVERSIBLE`** with `window = max(mark[S].window_blocks, tx.window_blocks)`. | **Allowed** (becomes pending under sender's window; upon expiry credits `R`'s `BALANCE`). | Enables one-off reversible sends from unmarked addresses too. |
| **Send To Owners (Type 3, v0/v1)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`). | **Allowed.** `R` receives STO distribution into `BALANCE`; `S`'s `SAVINGS_RESERVE` counts toward `S`'s holder share in `STO_GetReceivers`. | Prevents key thief from draining or fee-burning a savings address via STO. |
| **Send All (Type 4)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`). | **Allowed.** Credits `R`'s `BALANCE`. | Prevents single-tx multi-property bypass and pending-table explosion; guardian uses Type 11 `COMPROMISED_SWEEP` for emergency all-property sweep. |
| **Unique / NFT Send (Type 5)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`). | **Allowed.** | Prevents irreversible NFT exfiltration from a savings address. |
| **DEx Sell Offer (Type 20)** | **NEW/UPDATE (`subaction 1,2`): REJECTED.** **CANCEL (`subaction 3`): ALLOWED.** | N/A | Prevents key thief from selling savings tokens for 1 satoshi BTC; still allows cancelling offers opened prior to marking. |
| **DEx Accept (Type 22) & BTC Payment** | **ALLOWED** (incoming tokens only; does not debit Omni tokens from `S`). | **Allowed** (if `S` had a pre-mark sell offer, existing `ACCEPT_RESERVE` settles normally; `S` cannot open new sell offers). | Consistent with vault semantics. |
| **MetaDEx Trade (Type 25)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`). | Resting orders opened *before* marking can still be matched; received tokens credit `BALANCE`. | Prevents key thief from dumping savings tokens on MetaDEx. |
| **MetaDEx Cancel (Types 26, 27, 28)** | **ALLOWED.** Returns `METADEX_RESERVE` to `S`'s `BALANCE`. | N/A | Strictly increases safety; lets user unwind pre-mark orders into the vault. |
| **Create Property (Types 50, 51, 54) / Close Crowdsale (53)** | **ALLOWED** (no token outflow), except Type 51 crowdsale participation cannot be triggered by a reversible send. | N/A | — |
| **Grant Tokens (Type 55)** | **ALLOWED** (mints tokens; no outflow from `S`). | **Allowed.** | — |
| **Revoke Tokens (Type 56)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`). | N/A | Prevents key thief from burning an issuer's tokens held at a savings address. |
| **Change Issuer (70), Enable/Disable Freezing (71/72), Add/Remove Delegate (73/74)** | **REJECTED** (`PKT_ERROR_SAVINGS -29`) for Type 70 and Type 73; Types 71, 72, 74 allowed. | **Allowed** as new issuer/delegate target. | Rejecting Type 70 and Type 73 from savings-marked addresses ensures a stolen savings key cannot transfer issuer or delegate authority instantaneously; administrative issuer keys should remain separate from savings vaults. |
| **Freeze / Unfreeze Tokens (Types 185, 186)** | If `S` is frozen for property `P`: new sends rejected (`tx.cpp:1135`), `EARLY_FINALIZE` rejected, pending sends expiring while `S` is frozen auto-return to `S`'s frozen `BALANCE`, and `COMPROMISED_SWEEP` skips frozen properties (never violating `omnicore.cpp:496`). | Freezing `R` does not block incoming finalized sends (consistent with Omni's existing freeze rules, which block spending only). | Preserves issuer compliance guarantees and eliminates assertion hazards. |
| **AnyData (Type 200), NFT Data (Type 201)** | **ALLOWED** (no token outflow). | **Allowed.** | — |
| **Rate-Limited Addresses (Types 12, 14)** | **Composable.** Both marks apply cumulatively: Type 0 send from `S` must pass rate-limit check at initiation block `h`, enters `SAVINGS_RESERVE` for `W` blocks; clawback does NOT refund rate-limit budget; Type 11 `COMPROMISED_SWEEP` cancels any pending Type 14 removal / Type 12 loosening and evacuates `S` (OPEN-4). | Independent. | Reconciled with [RATE-LIMITED-ADDRESSES.md](RATE-LIMITED-ADDRESSES.md) §7. |

### 7.1 Crowdsale Participation Suppression

In `CMPTransaction::logicMath_SimpleSend()` (`tx.cpp:1360`), `logicHelper_CrowdsaleParticipation()` is normally invoked after moving tokens. When a Simple Send enters `SAVINGS_RESERVE` (reversible):
- **`logicHelper_CrowdsaleParticipation()` MUST NOT be called** (neither at initiation nor at expiry).
- Why: Crowdsales have deadlines, early-bird bonuses, and supply caps (`close_crowdsale`). Minting crowdsale tokens at initiation would be impossible to unwind cleanly on clawback; minting at expiry `h + W` would let a user place a free option on a crowdsale (claw back if the crowdsale underperforms before `h + W`). Users participating in crowdsales must first withdraw from their savings address to a normal hot address.

---

## 8. Threat Model, Attack Analysis, and Edge Cases

1. **Key Theft on Hot Savings Key (`S`) with Cold Guardian (`G != S`):**
   - Thief tries to send via Type 0 → trapped in `SAVINGS_RESERVE` for `W` blocks. Thief cannot call `EARLY_FINALIZE` (requires `G`). Recipient `R` (the thief) cannot accept early (no unilateral recipient acceptance).
   - Thief tries to bypass via Send All / DEx / MetaDEx / STO / Revoke → rejected.
   - Thief tries to remove savings mark or swap guardian via Type 10 `subaction = 2` → delayed by `max(W_old, SAVINGS_CHANGE_MIN_DELAY)` blocks; `G` sees it and calls Type 10 `subaction = 3` (cancel) or Type 11 `subaction = 2` (`COMPROMISED_SWEEP`).
   - Thief tries to call Type 11 `subaction = 2` (`COMPROMISED_SWEEP`) → rejected (requires `sender == G && G != S`).
   - Thief tries to spam Type 11 `subaction = 1` (`CLAWBACK_SEND`) → only returns funds back to `S`, achieving nothing.
   - **Residual risk (honest disclosure):** If `G` is offline for more than `W` blocks and misses the theft, the send finalizes at `h + W`. Users must choose `W` longer than their guardian monitoring interval (e.g., 144 blocks / ~1 day for daily watchtower checks, 1008 blocks / ~1 week for weekly cold-storage checks).

2. **Compromised Guardian Key (`G`):**
   - **Honest disclosure:** Because `G` can invoke `COMPROMISED_SWEEP` to sweep `S` to any recovery address, **`G` is a full custody-level key** — it MUST be held colder than `S` (e.g., hardware wallet, air-gapped key, or 2-of-3 multisig P2SH address). A compromised `G` can steal `S`'s funds immediately.
   - Mitigation in wallet UX: Recommend P2SH multisig (e.g., 2-of-3) as `G`, and warn users explicitly when setting a single-key `G`.

3. **Malicious Sender Abuse in Commerce (Clawback Griefing):**
   - A sender `S` can legally claw back a pending reversible send during `[h, h + W)` even after receiving off-chain goods.
   - **Rule (kept from PR #42 §2.2 & §2.4):** A `PENDING_REVERSIBLE` send is **NOT payment**. Merchants and wallets MUST NOT treat it as received/spendable balance until `block >= expiry_block` (or `EARLY_FINALIZE`). For untrusted counterparties, use 2-of-3 multisig escrow (`COMMERCE-PRIMITIVES.md` §1), not reversible sends.

4. **Same-Block Ordering Races:**
   - Send at `(h, idx=2)`, Clawback or Compromise-Sweep at `(h, idx=5)`: processed sequentially; `idx=5` cancels `idx=2` cleanly.
   - Compromise-Sweep at `(h, idx=2)`, Thief send at `(h, idx=5)`: `S` is already `COMPROMISED` at `idx=2`; `idx=5` is rejected.
   - Expiry at block `h + W` vs Clawback in block `h + W`: Finalization runs in `BeginProcessTx(h + W)` *before* transactions in block `h + W`. Thus clawback in block `h + W` is deterministically rejected (`target_txid` already finalized) — the reversal window is strictly `[h, h + W)`.

5. **Guardian Chains and Cycles (`A -> B -> A` or `A -> B -> C`):**
   - `A` sets guardian `B`, `B` sets guardian `A`: completely well-defined! Type 11 `COMPROMISED_SWEEP` is not an outbound balance spend of the caller (`B`), so `B` can sweep `A` to a fresh address `R_recovery` without being blocked by `B`'s own savings mark. If `A` is swept and marked `COMPROMISED`, `A` can no longer act as guardian for `B` (`sender` compromised check); `B` should then initiate a delayed guardian rotation (Type 10 `subaction = 2`) to replace `A`.

6. **Pending-Table DoS / Memory Growth:**
   - Every pending send costs a confirmed L1 Bitcoin transaction fee.
   - Additionally, enforce `MAX_PENDING_SENDS_PER_ADDRESS = 256` (consensus constant): if `S` already has 256 active entries in `mapPendingReversibleSends`, further reversible sends from `S` are rejected (`PKT_ERROR_SAVINGS -32`) until some expire or are clawed back. This bounds `COMPROMISED_SWEEP` loop cost to O(256) per transaction.

7. **Chain Reorganizations:**
   - A reorg across `expiry_block` or across a `CLAWBACK_SEND` / `COMPROMISED_SWEEP` rewinds to the last `MP_persist` snapshot and replays the new active chain deterministically. Because `BeginProcessTx` is purely a function of block height and state, replayed state converges identically on all nodes.
   - Wallets should apply normal Bitcoin confirmation depth (e.g., 6 blocks past `expiry_block`) before treating high-value finalized sends as reorg-proof.

8. **Dust / Zero-Amount / Overflow Checks:**
   - Type 0 (`amount == 0 || amount > MAX_INT_8_BYTES`) is already rejected before savings interception.
   - `created_block + window_blocks`: use 64-bit arithmetic (`int64_t`) and ensure `SAVINGS_MAX_WINDOW <= 52560` so `expiry_block` can never overflow 32-bit `int`.

---

## 9. RPC Surface and Honest Wallet Display

Following `src/omnicore/rpcpayload.cpp`, `rpctx.cpp`, `rpc.cpp`, and `rpctxobject.cpp`:

### 9.1 Payload Constructors (`rpcpayload.cpp`)

| RPC | Arguments | Returns |
|---|---|---|
| `omni_createpayload_savingsmark` | `subaction` (1/2/3), `windowblocks` (num), `[flags=0]` | Hex payload (Type 10, 10 bytes) |
| `omni_createpayload_savingsclawback` | `targettxid` (hex) | Hex payload (Type 11 subaction 1, 37 bytes) |
| `omni_createpayload_savingscompromised` | `targetaddress` (str) | Hex payload (Type 11 subaction 2, 26 or 38 bytes) |
| `omni_createpayload_savingsfinalize` | `targettxid` (hex) | Hex payload (Type 11 subaction 3, 37 bytes) |
| `omni_createpayload_reversiblesend` *(if OPEN-1 adopted)* | `propertyid`, `amount`, `windowblocks` | Hex payload (Type 0 v1, 20 bytes) |

### 9.2 Wallet Send RPCs (`rpctx.cpp`)

| RPC | Arguments | Notes |
|---|---|---|
| `omni_sendsavingsmark` | `fromaddress`, `guardianaddress` (`""` for self), `windowblocks`, `[subaction=1]`, `[redeemaddress]` | Builds and broadcasts Type 10; checks `IsFeatureActivated(FEATURE_SAVINGS, GetHeight())`. |
| `omni_sendsavingsclawback` | `fromaddress`, `targettxid`, `[redeemaddress]` | Builds and broadcasts Type 11 subaction 1. |
| `omni_sendsavingscompromised` | `guardianaddress`, `targetaddress`, `recoveryaddress`, `[redeemaddress]` | Builds and broadcasts Type 11 subaction 2 with `recoveryaddress` as reference output. |
| `omni_sendsavingsfinalize` | `guardianaddress`, `targettxid`, `[redeemaddress]` | Builds and broadcasts Type 11 subaction 3. |
| `omni_sendreversible` *(if OPEN-1 adopted)* | `fromaddress`, `toaddress`, `propertyid`, `amount`, `windowblocks`, `[redeemaddress]`, `[referenceamount]` | Builds and broadcasts Type 0 v1. |

### 9.3 Read-Only Query RPCs (`rpc.cpp`) & Balance/Tx Extensions

| RPC | Arguments | Returns |
|---|---|---|
| `omni_getsavingsinfo` | `address` | `{ "marked": bool, "guardian": str, "windowblocks": int, "markedblock": int, "compromised": bool, "pendingchange": { ... } | null, "pendingoutgoingcount": int }` |
| `omni_listpendingsavings` | `[address]`, `[propertyid]` | Array of active `PendingReversibleSend` objects: `{ "txid", "sender", "receiver", "guardian", "propertyid", "amount", "createdblock", "expiryblock", "blocksremaining", "status": "reversible" }` |
| `omni_getbalance` *(extended)* | `address`, `propertyid` | Keeps `balance`, `reserved`, `frozen` semantics **unchanged** for existing callers; when `FEATURE_SAVINGS` is active (or non-zero), adds `"savings_reserved"` (outgoing reversible from `address`) and `"savings_incoming_pending"` (incoming reversible to `address` — **never** added to `"balance"`!). |
| `omni_gettransaction` / `omni_decodetransaction` *(extended)* | `txid` / `rawtx` | Decodes Types 10, 11 (and Type 0 v1); for reversible Type 0 sends includes `"reversible": true`, `"expiryblock": N`, and `"reversible_status": "pending" | "finalized" | "clawed_back" | "swept"`. |

### 9.4 Mandatory Honest Wallet Display Rule (Kept from PR #42 §2.4)

Any conforming GUI (`omnicore-qt` / Mastercoin-Qt) or downstream wallet consuming these RPCs MUST:
- Display incoming pending reversible sends separately as **"Reversible until block N (~estimate)"**, never inside spendable `balance`.
- Display outgoing pending reversible sends separately as reserved/reversible with clawback availability until `expiry_block`.

---

## 10. Activation and Emergency Deactivation (`src/omnicore/rules.h`, `rules.cpp`)

### 10.1 Feature ID and Per-Network Parameters

In `src/omnicore/rules.h`:
- `const uint16_t FEATURE_SAVINGS = 23;` *(Next unused ID after `FEATURE_AMOUNTBOUNDS = 21` in `maintained` and `FEATURE_PEGGED = 22` reserved by `PEG-DESIGN.md`.)*
- New fields on `CConsensusParams`:
  - `int MSC_SAVINGS_BLOCK;`
  - `uint32_t SAVINGS_MIN_WINDOW;`
  - `uint32_t SAVINGS_MAX_WINDOW;`
  - `uint32_t SAVINGS_CHANGE_MIN_DELAY;`

Per-network defaults in `src/omnicore/rules.cpp` (mirroring `MSC_NFT_BLOCK` at `rules.cpp:266,321,376`):

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| `MSC_SAVINGS_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `0` |
| `SAVINGS_MIN_WINDOW` | `6` (~1 hour) | `6` | `1` |
| `SAVINGS_MAX_WINDOW` | `4320` (~30 days; OPEN-2) | `4320` | `4320` |
| `SAVINGS_CHANGE_MIN_DELAY` | `144` (~1 day; OPEN-3) | `144` | `5` |

Consensus table entries in `CConsensusParams::GetRestrictions()` (`rules.cpp:36-89`):
```cpp
{ MSC_TYPE_SAVINGS_MARK,        MP_TX_PKT_V0, true,  MSC_SAVINGS_BLOCK },
{ MSC_TYPE_SAVINGS_COMPROMISED, MP_TX_PKT_V0, true,  MSC_SAVINGS_BLOCK },
// If OPEN-1 adopted:
{ MSC_TYPE_SIMPLE_SEND,         MP_TX_PKT_V1, false, MSC_SAVINGS_BLOCK },
```

Wire `FEATURE_SAVINGS` into `ActivateFeature`, `DeactivateFeature`, `GetFeatureName` (`"Savings addresses and reversible sends"`), and `IsFeatureActivated` in `src/omnicore/rules.cpp`, and regenerate `doc/mastercoin/FEATURE-GATES.md` via `contrib/mastercoin/tools/feature_gate_inventory.py --markdown`.

### 10.2 Emergency Deactivation Semantics (Type 65533)

If authorized stewards broadcast an emergency deactivation (`OMNICORE_MESSAGE_TYPE_DEACTIVATION`) for `FEATURE_SAVINGS`:
- `MutableConsensusParams().MSC_SAVINGS_BLOCK = NEVER_ACTIVATED_BLOCK` (rejects new Type 10 marks, Type 11 actions, and Type 0 v1 sends).
- **Critical safety invariant — tokens in `SAVINGS_RESERVE` MUST NOT be bricked:**
  - `Savings_SHUTDOWN()` (invoked from `logicMath_Deactivation()` at `tx.cpp:3121`, directly mirroring `MetaDEx_SHUTDOWN()`):
    - Returns every active `PendingReversibleSend` from `SAVINGS_RESERVE` back to `pending.sender`'s `BALANCE`, clears `mapPendingReversibleSends`, and clears `mapSavingsMarks` (or see OPEN-6: alternatively, let already-pending sends finish expiring while rejecting new marks).
    - **Recommended default:** `Savings_SHUTDOWN()` returns `SAVINGS_RESERVE` to `sender`'s `BALANCE` immediately (matching `MetaDEx_SHUTDOWN()`, guaranteed safe if deactivation was triggered by a bug in the savings state machine, and never sends funds to an unintended party).

---

## 11. Stage 2 Verification Plan (for Follow-Up Implementation)

When implemented on `feature/reversible-sends`:
1. **Boost unit tests (`src/omnicore/test/savings_tests.cpp`):**
   - Payload round-trip & malformed/truncated/trailing-byte rejection for Types 10, 11 (subactions 1, 2, 3), and Type 0 v1.
   - Boundary checks: `window == 0`, `MIN - 1`, `MIN`, `MAX`, `MAX + 1`, `MAX_PENDING_SENDS_PER_ADDRESS`.
   - `SAVINGS_RESERVE` supply conservation (`getTotalTokens`) and `GetConsensusHash()` invariance when inactive.
   - Freeze interaction (`isAddressFrozen` at send, expiry, early-finalize, and sweep — verifying `omnicore.cpp:496` assert never fires).
2. **libFuzzer target (`src/test/fuzz/`):**
   - Fuzz parser coverage for `interpret_SavingsMark` and `interpret_SavingsCompromised` (including `AddressToBytes` / witness-program length edges).
3. **Regtest functional test (`test/functional/omni_savings_reversible.py`):**
   - Mark savings address (`G != S` and `G == S`) → Type 0 enters `SAVINGS_RESERVE` → recipient `omni_getbalance` excludes pending amount → clawback before `h + W` returns to `S` → non-clawed-back send finalizes automatically at `h + W` → clawback at `h + W` rejected → `EARLY_FINALIZE` succeeds for `G`, rejected for `S` (when `G != S`) and `R` → non-conforming sends (Send All, DEx, MetaDEx, STO) rejected from savings address → delayed loosening/removal cancelled by `G`, then allowed to mature → `COMPROMISED_SWEEP` cancels all pending sends, sweeps all non-frozen balances to `R_recovery`, retires `S` → reorg rollback across `h + W` and across `COMPROMISED_SWEEP` matches fresh reparse consensus hash.
4. **Mainnet replay invariance check:**
   - Full existing Boost + functional suites pass with zero regressions vs `maintained`, and `GetConsensusHash()` is unchanged on mainnet replay (feature inactive).

---

## 12. Open Design Decisions for Maintainer Sign-Off

| ID | Question | Options | Recommended Default |
|---|---|---|---|
| **OPEN-1** | Include one-off **Simple Send v1 (`type = 0, version = 1`)** alongside Types 10 & 11 so unmarked addresses (e.g., 2-of-3 escrow releases from `COMMERCE-PRIMITIVES.md` §2.5) can make a single reversible send? | **(A)** Include Type 0 v1 (shares the exact same pending-send engine, ~25 LOC). **(B)** Types 10 & 11 only (address-level savings marks only). | **(A)** Include Type 0 v1 — zero new type numbers consumed and completes the PR #42 escrow-release composition cleanly. |
| **OPEN-2** | Maximum reversal window `SAVINGS_MAX_WINDOW` on mainnet/testnet? | **(A)** `4320` blocks (~30 days). **(B)** `12960` blocks (~90 days). **(C)** `52560` blocks (~1 year). | **(A)** `4320` blocks (~30 days) — ample for cold-storage guardian response while strictly bounding long-lived pending state. |
| **OPEN-3** | Minimum delay floor `SAVINGS_CHANGE_MIN_DELAY` when loosening/removing a savings mark or rotating guardian? | **(A)** `max(W_old, 144)` (~1 day floor). **(B)** `W_old` alone (no floor above `SAVINGS_MIN_WINDOW`). **(C)** `max(W_old, 1008)` (~1 week floor). | **(A)** `max(W_old, 144)` — prevents a short-window savings address (e.g. `W = 6`) from having its guardian swapped in 1 hour while matching a 1-day monitoring cadence. |
| **OPEN-4** | When an address has **both** a Savings Mark (with guardian `G != S`) and a Rate Limit (Type 12), should `COMPROMISED_SWEEP` bypass the rate limit? | **(A)** Yes — emergency full evacuation bypasses rate limit (matching `contrib/mastercoin/poc/vault.py`). **(B)** No — even sweep obeys the rate limit. | **(A)** Yes — otherwise a key thief can exhaust the rate-limit window first to trap the remaining funds against guardian recovery. Guardians still get **zero** shortcut to lift/loosen rate limits on uncompromised addresses. |
| **OPEN-5** | Should `COMPROMISED_SWEEP` also sweep non-fungible tokens (property type 5) held by `S`, or skip NFTs in v1? | **(A)** Skip NFTs in v1 (fungible properties only; document that savings vaults are for fungible assets). **(B)** Sweep NFTs by iterating `pDbNFT` ownership ranges for `S`. | **(A)** Skip NFTs in v1 — avoids expensive range-table scans inside a single consensus tx; NFTs are already blocked from leaving a savings address via Type 5 rejection. |
| **OPEN-6** | On emergency deactivation (`FEATURE_SAVINGS`, Type 65533), what happens to in-flight `SAVINGS_RESERVE` sends? | **(A)** `Savings_SHUTDOWN()` immediately returns `SAVINGS_RESERVE` to `S`'s `BALANCE` (mirroring `MetaDEx_SHUTDOWN()`). **(B)** Reject new marks/sends, let existing pending sends finish expiring naturally. | **(A)** `Savings_SHUTDOWN()` — simplest, safest recovery if deactivation was triggered by a consensus bug in the savings state machine. |
