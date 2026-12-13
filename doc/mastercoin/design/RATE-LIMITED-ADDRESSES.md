# Rate-Limited Addresses — L1 Protocol Design

**Status:** Design specification (Stage 1 — docs only, no `src/` changes, no mainnet or testnet activation). All §12 design questions were **decided by Antony Vo on 2026-12-13** (the A12 decisions); the spec text below reflects those decisions.  
**Target branch for implementation (Stage 2):** `feature/rate-limited-addresses` (cut from `maintained`, Bitcoin Core 24.1 / Omni Core v0.12.0.1 consensus line).  
**Companion specification:** [REVERSIBLE-SENDS.md](REVERSIBLE-SENDS.md)  
**Prior art reconciled:**
- J.R. Willett, *The Second Bitcoin Whitepaper* (2012 / v2 2013) — Rate-Limited Addresses
- Omni Protocol Specification v0.5/v0.6 — reserved types `12` (`MSC_TYPE_RATELIMITED_MARK`) and `14` (Remove Rate Limitation)
- [../WHITEPAPER-AUDIT.md](../WHITEPAPER-AUDIT.md) (§3: Rate-limited addresses — MISSING, type 12 enum only)
- [../RATE-LIMITED-ADDRESSES.md](../RATE-LIMITED-ADDRESSES.md) (PR #45: initial design sketch for types 12 and 14, rolling-window accounting, delayed removal, savings-family interaction, and OPEN-1..OPEN-5)
- [`contrib/mastercoin/poc/vault.py`](../../../contrib/mastercoin/poc/vault.py) (PR #17: Milestone 3 Savings/Guardian Vaults PoC enforcing per-epoch `epoch_limit` in the shielded layer)

---

## 1. Executive Summary

This specification elevates the PR #45 sketch (`doc/mastercoin/RATE-LIMITED-ADDRESSES.md`) into a complete, implementation-ready L1 protocol design for **Rate-Limited Addresses** in Mastercoin Core (`src/omnicore/`), closing item #3 of `WHITEPAPER-AUDIT.md`.

An address owner self-limits outbound spending of a specific Omni property `P` from address `S` using transaction type **12 (`MSC_TYPE_RATELIMITED_MARK`)**, specifying a maximum outflow `cap` (in base units) over a rolling block window `window_blocks`:

1. **Immediate tightening, delayed loosening/removal:** Setting a new mark or tightening an existing mark (`cap_new <= cap_old` and `window_new >= window_old`) takes effect immediately in the confirming block and cancels any pending removal/loosening. Loosening a mark via Type 12 (`cap_new > cap_old` or `window_new < window_old`) or requesting full removal via **Type 14 (`MSC_TYPE_RATELIMITED_REMOVE`)** takes effect only after the mark's own per-mark `removal_delay` blocks (decided — §12, OPEN-1), at the start of `effective_block` (in `COmniValidationInterface::BeginProcessTx`).
2. **Rolling-window enforcement:** At any block `H`, every consensus-level outbound debit of property `P` from `S` is checked *before* state mutation against the rolling sum of counted debits in `(H - window_blocks, H]`. Any transaction that would push the rolling sum strictly above `cap` is consensus-invalid (never partially applied) and ignored by the Omni parser.
3. **Zero new cryptography, zero tally-bucket changes:** Rate limiting introduces no new `TallyType` and requires no changes to Bitcoin script validation. It is a deterministic parser-state rule persisted in `MP_persist/ratelimits-<blockhash>.dat` and committed to `GetConsensusHash()` only when non-empty.
4. **Regtest-only activation:** Gated by **`FEATURE_RATELIMIT = 24`** (`MSC_RATELIMIT_BLOCK`), set to **`NEVER_ACTIVATED_BLOCK`** (`std::numeric_limits<int>::max()`) on **mainnet and testnet**, and enabled (`0`) **only on regtest**. Mainnet replay consensus hashes are byte-for-byte unchanged while inactive.

---

## 2. Reconciliation with Prior Sketches and PoC

| Prior Source | What Is Kept | What Is Changed | Why |
|---|---|---|---|
| **PR #45 (`doc/mastercoin/RATE-LIMITED-ADDRESSES.md`)** | Type IDs `MSC_TYPE_RATELIMITED_MARK = 12` (existing enum) and `MSC_TYPE_RATELIMITED_REMOVE = 14` (new enum); per-`(address, property)` self-limitation; rolling window `(H - window, H]`; reject-not-partial-fill; immediate tightening + delayed loosening/removal with first-announcement-wins; no budget refund on DEx/MetaDEx cancel; self-send counts as spend; Type 11 Compromised cancels pending removal. | **1. DEx Accept (Type 22) corrected:** does **not** debit any Omni token `BALANCE` (`dex.cpp:366,587-588`); removed from counted-debit set. **2. Pre-mutation check hooks specified for `DEx_offerUpdate` (`dex.cpp:300`) and `MetaDEx_ADD` (`mdex.cpp:484`)** so rejected updates never destroy existing offers or partially match resting orders. **3. STO `transferFee` (`tx.cpp:1458`) counted** against `feeProperty` (while MetaDEx 0.05% fee is deducted from receipts, never from `BALANCE`). **4. Send All (Type 4) specified as atomic all-or-nothing pre-pass** (reconciling PR #45 §2.1 & §2.2). **5. Activation staging updated:** `NEVER_ACTIVATED_BLOCK` on mainnet and testnet, `0` on regtest (mirroring `MSC_NFT_BLOCK`). **6. Deactivation semantics fixed** so emergency deactivation cannot permanently lock existing rate-limited addresses out of Type 14 removal! **7. Block-aggregated `spent_by_block` map** replaces per-tx spend lists. | Direct source audit of `src/omnicore/dex.cpp`, `mdex.cpp`, `tx.cpp`, `rules.cpp`, and `persistence.cpp` revealed mutation-order hazards (`DEx_offerUpdate`, `MetaDEx_ADD`), a factual discrepancy in Type 22's debit direction, an STO fee-burn bypass vector, and a permanent-lockout hazard if deactivation rejects Type 14 while continuing to enforce existing marks. |
| **PR #17 (`contrib/mastercoin/poc/vault.py`)** | Per-property outflow cap enforcement before balance mutation; decoupled safety check that rejects over-cap outflows atomically. | **1. Rolling block window** instead of discrete fixed epochs (`withdrawn_by_epoch`). **2. Independent from Savings/Guardian marks** at L1 (composable via `FEATURE_SAVINGS` + `FEATURE_RATELIMIT`, rather than bundled into a single vault object). **3. Transparent L1 balances** instead of shielded Pedersen/PQ notes. | Fixed epochs suffer from boundary-doubling attacks (spending `cap` at the last block of epoch `k` and `cap` again at the first block of epoch `k+1`, moving `2 * cap` in 2 blocks). A rolling window `(H - W, H]` eliminates boundary doubling completely. |
| **Original Whitepaper & `omnicore.h:62`** | Reserved `MSC_TYPE_RATELIMITED_MARK = 12` (`omnicore.h:62`, `"Rate-Limiting"` at `tx.cpp:53`) and companion Type `14` from Omni Spec v0.5. | Per-property cap & block-based rolling window with delayed removal (Type 14). | Different tokens on the same address have different numeric scales (e.g. divisible OMNI vs indivisible SPTs), so per-property caps are essential. |
| **[REVERSIBLE-SENDS.md](REVERSIBLE-SENDS.md)** | Cumulative enforcement when an address carries both marks; reversible sends count against the rate limit at initiation (not expiry); clawback does not refund budget; Type 11 `COMPROMISED_SWEEP` cancels pending Type 14 removals. | Explicit reconciliation on emergency `COMPROMISED_SWEEP` bypassing `S`'s rate limit only during full vault retirement (decided — OPEN-4 in both docs). | Prevents a key thief from exhausting `S`'s rate-limit budget first to trap remaining funds against guardian rescue. |

---

## 3. Transaction Type Registry Audit

Verified against `src/omnicore/omnicore.h:53-91`, `src/omnicore/rules.cpp:38-86`, `doc/mastercoin/PEG-DESIGN.md`, and `doc/mastercoin/BETS-CFDS.md`:

| Type ID | Enum Constant | Status in `maintained` | Role in This Design |
|---|---|---|---|
| `12` | `MSC_TYPE_RATELIMITED_MARK` | Enum exists (`omnicore.h:62`); display string `"Rate-Limiting"` (`tx.cpp:53`); no parser, interpreter, or rules row. | Set a new rate limit, tighten an existing rate limit (immediate + cancels pending removal/loosening), or announce a delayed loosening. |
| `14` | `MSC_TYPE_RATELIMITED_REMOVE` | **Missing from `omnicore.h`** (reserved in Omni Protocol Specification v0.5 as "Remove Rate Limitation"). To be added to `omnicore.h` with display string `"Remove Rate-Limiting"` in `tx.cpp`. | Announce delayed removal of an active rate-limit mark for `(sender, property)`. |

No collision exists with any existing or proposed transaction type (`10–11` Savings, `15` Automatic Dispensary, `57–62` Pegged Currencies, `60–63` E-commerce).

Error code namespace reserved in `src/omnicore/omnicore.h` and mapped in `src/omnicore/errors.h`:
- `#define PKT_ERROR_RATELIMIT (-89000)` (distinct from `-87000` Pegged and `-88000` Savings).

---

## 4. Payload Wire Layouts and Validation Rules

All multi-byte integers are **big-endian** (`SwapByteOrder16/32/64`), matching `src/omnicore/createpayload.cpp`. Both payloads are tiny fixed-size binary packets that fit easily in standard Class C `OP_RETURN` and single-packet Class B multisig encodings. Exact packet sizes are enforced (`pkt_size == 24` and `pkt_size == 8`) to prevent trailing-byte malleability.

### 4.1 Type 12 — `MSC_TYPE_RATELIMITED_MARK` (`version = 0`)

Fixed size: **24 bytes** (`pkt_size == 24`):

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `0` (`MP_TX_PKT_V0`) |
| `2..3` | 2 | `type` | `uint16` BE | `12` (`MSC_TYPE_RATELIMITED_MARK`) |
| `4..7` | 4 | `property` | `uint32` BE | Valid existing Omni property (`IsPropertyIdValid(property)`). `0` (`OMNI_PROPERTY_BTC`) is rejected (`allowWildcard = false` in `rules.cpp`). |
| `8..15` | 8 | `cap` | `uint64` BE | Maximum cumulative outflow (in smallest representable unit of `property`) over `window_blocks`. Must satisfy `1 <= cap <= MAX_INT_8_BYTES` (`9223372036854775807`). `0` is rejected (full freezes belong to issuer freezing Types 185/186). |
| `16..19` | 4 | `window_blocks` | `uint32` BE | Rolling window length in blocks. Must satisfy `params.RATELIMIT_MIN_WINDOW <= window_blocks <= params.RATELIMIT_MAX_WINDOW`. |
| `20..23` | 4 | `removal_delay` | `uint32` BE | Per-mark removal/loosening delay in blocks, chosen by the owner at mark creation (decided — §12, OPEN-1). Must satisfy `params.RATELIMIT_REMOVAL_DELAY_MIN <= removal_delay <= params.RATELIMIT_REMOVAL_DELAY_MAX` (`[144, 4320]` on mainnet/testnet; regtest relaxes the lower bound so small values, e.g. `5`, are permitted). Wallet default when the user does not choose: `1008` (~1 week). |

Reference output (`tx.receiver`): ignored in v0 (self-limitation only: `sender` limits itself).

Validation & state transition rules:
1. Check `IsTransactionTypeAllowed(block, property, type, version)` (`PKT_ERROR_RATELIMIT -22`).
2. Check `IsPropertyIdValid(property)` (`PKT_ERROR_RATELIMIT -24`).
3. Check `1 <= cap <= MAX_INT_8_BYTES` (`PKT_ERROR_RATELIMIT -23`).
4. Check `params.RATELIMIT_MIN_WINDOW <= window_blocks <= params.RATELIMIT_MAX_WINDOW` (`PKT_ERROR_RATELIMIT -25`).
5. Check `params.RATELIMIT_REMOVAL_DELAY_MIN <= removal_delay <= params.RATELIMIT_REMOVAL_DELAY_MAX` (`PKT_ERROR_RATELIMIT -25`).
6. **If `(sender, property)` has NO active mark:**
   - Insert `RateLimitMark { cap, window_blocks, removal_delay, marked_block = block, pending_change = nullopt, spent_by_block = {} }`. Takes effect immediately for all subsequent transactions in the same block and future blocks.
7. **If `(sender, property)` HAS an active mark `(cap_old, win_old)`:**
   - **Tighten or Re-affirm (`cap <= cap_old && window_blocks >= win_old`):**
     - Apply `cap` and `window_blocks` **immediately**.
     - Clear any `pending_change` (this is the canonical way for an owner to cancel an unauthorized Type 14 removal or loosening announcement!).
     - Retain existing `spent_by_block` entries (pruning any entries with `entry_block <= block - window_blocks`).
     - *Determinism note on increasing `window_blocks`:* Previously pruned entries older than `block - win_old` are not resurrected from chain history; only retained live entries carry forward. Because pruning is deterministic across all nodes (§5.2), every node maintains the exact same `spent_by_block` map.
   - **Loosen (`cap > cap_old || window_blocks < win_old`):**
     - If `mark.pending_change.has_value()`: **REJECT** (`PKT_ERROR_RATELIMIT -26`, first-announcement-wins — prevents clock-reset or parameter-overwrite races; owner must first cancel with a re-affirming Type 12 mark).
     - Schedule `mark.pending_change = PendingRateLimitChange { is_removal = false, new_cap = cap, new_window = window_blocks, new_removal_delay = removal_delay, announced_block = block, effective_block = block + mark.removal_delay }` (the mark's **current** delay governs).
     - Existing `(cap_old, win_old)` remains fully enforced until `effective_block`.
   - **Changing `removal_delay` itself (decided safety rule, OPEN-1):**
     - **Lengthening** (`removal_delay > mark.removal_delay`) takes effect **immediately**, like a tightening.
     - **Shortening** (`removal_delay < mark.removal_delay`) is itself a loosening: it is scheduled through `pending_change` and takes effect only after the **current** `removal_delay` has elapsed — so a key thief cannot shorten the delay and then strip the limit. If the same Type 12 also loosens `cap`/`window_blocks`, all changes share the one `pending_change` and the current delay.

*(Note on `interpretPacket()` freeze check at `tx.cpp:1135`: Because `isAddressFrozen(sender, property)` rejects all transactions from a frozen address for `property` before dispatch, a frozen address cannot add or modify a rate limit on its frozen property until unfrozen. That is safe and consistent with all other Omni transaction types.)*

### 4.2 Type 14 — `MSC_TYPE_RATELIMITED_REMOVE` (`version = 0`)

Fixed size: **8 bytes** (`pkt_size == 8`):

| Byte Offset | Size | Field | Type | Description |
|---|---|---|---|---|
| `0..1` | 2 | `version` | `uint16` BE | `0` (`MP_TX_PKT_V0`) |
| `2..3` | 2 | `type` | `uint16` BE | `14` (`MSC_TYPE_RATELIMITED_REMOVE`) |
| `4..7` | 4 | `property` | `uint32` BE | Existing Omni property for which `sender` currently holds an active rate-limit mark. |

Reference output (`tx.receiver`): ignored.

Validation & state transition rules:
1. Check `IsTransactionTypeAllowed(block, property, type, version)` (`PKT_ERROR_RATELIMIT -22`).
2. Check `(sender, property)` exists in `mapRateLimits` (`PKT_ERROR_RATELIMIT -27`, no active rate limit).
3. Check `!mark.pending_change.has_value()` (`PKT_ERROR_RATELIMIT -26`, pending removal/loosening already exists; first announcement wins).
4. Schedule `mark.pending_change = PendingRateLimitChange { is_removal = true, new_cap = 0, new_window = 0, new_removal_delay = mark.removal_delay, announced_block = block, effective_block = block + mark.removal_delay }`.
5. Current `(cap, window_blocks)` remains fully enforced during `[block, effective_block)`.

### 4.3 Proposed Error Codes (`src/omnicore/errors.h`)

| Code | Meaning |
|---|---|
| `PKT_ERROR_RATELIMIT -22` | Transaction type or version not permitted (`FEATURE_RATELIMIT` inactive) |
| `PKT_ERROR_RATELIMIT -23` | Rate-limit cap out of range or zero (`1 .. MAX_INT_8_BYTES`) |
| `PKT_ERROR_RATELIMIT -24` | Property does not exist |
| `PKT_ERROR_RATELIMIT -25` | `window_blocks` out of consensus range `[RATELIMIT_MIN_WINDOW, RATELIMIT_MAX_WINDOW]`, or `removal_delay` out of consensus range `[RATELIMIT_REMOVAL_DELAY_MIN, RATELIMIT_REMOVAL_DELAY_MAX]` |
| `PKT_ERROR_RATELIMIT -26` | A pending rate-limit removal or loosening is already scheduled for this address and property |
| `PKT_ERROR_RATELIMIT -27` | Address has no active rate limit for this property |
| `PKT_ERROR_RATELIMIT -28` | Outbound spend exceeds address rate limit for property in rolling window |

---

## 5. State Model, Rolling-Window Accounting, Persistence, and Reorg Handling

### 5.1 In-Memory State Structures (New Module: `src/omnicore/ratelimit.h` / `ratelimit.cpp`)

No changes to `CMPTally` or `TallyType` are required. All rate-limit state lives in a single deterministic map guarded by `cs_tally`:

```cpp
struct PendingRateLimitChange {
    bool is_removal{false};       // true -> delete mark; false -> apply new_cap & new_window
    int64_t new_cap{0};
    uint32_t new_window{0};
    uint32_t new_removal_delay{0};
    int announced_block{0};
    int effective_block{0};
};

struct RateLimitMark {
    int64_t cap{0};               // 1 .. MAX_INT_8_BYTES
    uint32_t window_blocks{0};    // [RATELIMIT_MIN_WINDOW, RATELIMIT_MAX_WINDOW]
    uint32_t removal_delay{0};    // per-mark, [RATELIMIT_REMOVAL_DELAY_MIN, RATELIMIT_REMOVAL_DELAY_MAX]
    int marked_block{0};
    std::optional<PendingRateLimitChange> pending_change;
    // Block-aggregated counted spends within the active rolling window:
    // key = confirmation block height, value = cumulative counted spend in that block (> 0)
    std::map<int, int64_t> spent_by_block;
};

using RateLimitKey = std::pair<std::string, uint32_t>; // (address, propertyId)
extern std::map<RateLimitKey, RateLimitMark> mapRateLimits;
```

**Why `spent_by_block` (block-aggregated) instead of per-tx lists?**
- An address executing 100 small spends in one block adds **1** map entry (not 100).
- Total entries per `(address, property)` are strictly bounded by `window_blocks` (and in practice by the number of distinct blocks in which the address spent during the window).
- Serialization, pruning, and consensus hashing are compact and O(active spend blocks).

### 5.2 Core Helper API (`ratelimit.cpp`)

Every outbound spend interpreter uses a strict **check-before-mutate, record-after-success** contract:

1. **`PruneWindow(RateLimitMark& mark, int nBlock)`:**
   - Cutoff height: `int64_t cutoff = static_cast<int64_t>(nBlock) - static_cast<int64_t>(mark.window_blocks);`
   - Erase all entries in `mark.spent_by_block` with `entry.first <= cutoff`.
   - Active window is strictly `(nBlock - window_blocks, nBlock]`.
2. **`CheckRateLimit(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock)`:**
   - Fast path: if `mapRateLimits.empty()` or `!IsFeatureActivated(FEATURE_RATELIMIT, nBlock)`, return `true` immediately.
   - Look up `(address, propertyId)` in `mapRateLimits`. If absent, return `true`.
   - Compute rolling sum over all entries with `entry.first > static_cast<int64_t>(nBlock) - static_cast<int64_t>(mark.window_blocks)` (read-only; safe to call during pre-pass checks without mutating state!).
   - Overflow-safe check:
     ```cpp
     if (amount < 0 || amount > mark.cap || window_spent > mark.cap - amount) {
         return false;
     }
     return true;
     ```
3. **`RecordRateLimitSpend(const std::string& address, uint32_t propertyId, int64_t amount, int nBlock)`:**
   - Called **only after** `CheckRateLimit` passed and the balance debit succeeded.
   - Prunes entries `<= nBlock - window_blocks`, then adds `amount` to `mark.spent_by_block[nBlock]` (asserting `window_spent + amount <= mark.cap`).

**Exact window boundary verification:**  
Suppose `cap = 100`, `window_blocks = 6`.
- Block `100`: spend `100` → `spent_by_block = {100: 100}`. Sum in `(94, 100]` is `100` (`<= 100`, valid).
- Block `100` (second tx) through Block `105`: cutoff is `<= 99`, so block `100` remains in `(H - 6, H]`. Remaining budget = `0`; any positive spend is rejected.
- Block `106`: cutoff is `106 - 6 = 100`. Entry `100 <= 100` is pruned. Rolling sum in `(100, 106]` is `0`; remaining budget = `100`.

### 5.3 Block-Boundary Processing (`src/omnicore/validationinterface.cpp`)

In `COmniValidationInterface::BeginProcessTx(const CBlockIndex* pindex)` (`validationinterface.cpp:310-321`), call:

```cpp
ProcessRateLimitBlockBegin(pindex->nHeight);
```

`ProcessRateLimitBlockBegin(int nBlock)` runs under `LOCK(cs_tally)`:
- Fast path: if `mapRateLimits.empty()`, return immediately.
- Iterate `mapRateLimits` in deterministic key order:
  1. If `mark.pending_change` has `effective_block <= nBlock`:
     - If `is_removal`: erase entry from `mapRateLimits` (discarding `spent_by_block`) and continue.
     - Else (matured loosening): set `mark.cap = new_cap`, `mark.window_blocks = new_window`, `mark.removal_delay = new_removal_delay`, reset `mark.pending_change`.
  2. Call `PruneWindow(mark, nBlock)` so expired spend buckets are deterministically pruned at block boundaries (ensuring `GetConsensusHash()` and persistence snapshots never depend on whether an address happened to transact again!).

*(Deterministic pruning in `BeginProcessTx` is essential: without it, two nodes comparing state or `GetConsensusHash()` after a quiet block could differ if one pruned lazily during an RPC query and the other did not.)*

### 5.4 Persistence and Reorg Rollback (`src/omnicore/persistence.cpp`, `omnicore.cpp`, `validationinterface.cpp`)

- **Snapshot file (`MP_persist/`):**
  - Add `FILETYPE_RATELIMITS` (`"ratelimits"`) to `enum FILETYPES` and `statePrefix[]` (`persistence.cpp:46-63`).
  - Bump `DB_VERSION` in `src/omnicore/omnicore.h:38` (e.g., `9 -> 10` or coordinated with Savings).
  - Line format in `ratelimits-<blockhash>.dat` (written in deterministic `std::map` key order, sealed with `!<double-sha256>`):
    `address|propertyId|cap|windowBlocks|removalDelay|markedBlock|hasPending|isRemoval|newCap|newWindow|newRemovalDelay|announcedBlock|effectiveBlock|b1:a1,b2:a2,...`
  - On `RestoreInMemoryState(..., FILETYPE_RATELIMITS, true)`: clear `mapRateLimits`, parse and validate every line (`cap >= 1`, `windowBlocks >= 1`, non-empty address, monotonic `spent_by_block` sums `<= cap`).
- **Clear & Reorg:**
  - Add `ClearRateLimitState()` to `clear_all_state()` (`omnicore.cpp:1349-1379`).
  - Reorgs roll back via `COmniValidationInterface::RewindDBsState()` (`validationinterface.cpp:158-211`) to the last `MP_persist` snapshot `<= nHeight` and replay forward — **no full-genesis rescan** required.

---

## 6. Consensus-Hash Impact (`src/omnicore/consensushash.cpp`)

**Hard requirement:** Mainnet replay consensus hashes (and all checkpoints in `CMainConsensusParams::GetCheckpoints()`, `rules.cpp:114-179`) MUST remain **bit-for-bit identical** while `FEATURE_RATELIMIT` is inactive.

How this is guaranteed:
1. **Stages 1–6 of `GetConsensusHash()` (`consensushash.cpp:145-264`) are untouched.**
2. **Add Stage 8 — Rate-Limit State** (after Stage 7 Savings State, before `hasher.Finalize(...)`):
   - Iterate `mapRateLimits` in its deterministic sorted `(address, propertyId)` order.
   - For each active entry, construct:
     `"RATELIMIT|%s|%u|%d|%u|%u|%d|%d|%d|%d|%u|%u|%d|%s"`
     (`address|propertyId|cap|windowBlocks|removalDelay|markedBlock|hasPending|isRemoval|newCap|newWindow|newRemovalDelay|effectiveBlock|b1:a1,b2:a2,...`)
     where `b1:a1,b2:a2,...` are the pruned `spent_by_block` entries in ascending block order (empty string if none).
   - Write to `hasher`.
3. **Zero-byte inactivity proof:** Whenever `mapRateLimits.empty()` (guaranteed on mainnet/testnet while `MSC_RATELIMIT_BLOCK == NEVER_ACTIVATED_BLOCK`), Stage 8 writes **0 bytes** to `CSHA256 hasher`. Mainnet consensus hashes are byte-for-byte identical to `maintained`.

---

## 7. Interaction Matrix with Existing Transaction Types

Every `BALANCE`-debiting call site in `src/omnicore/` was audited directly (`tx.cpp`, `dex.cpp`, `mdex.cpp`, `omnicore.cpp`, `dbfees.cpp`, `sp.cpp`).

| Transaction Type | Counts Against Rate Limit? | Exact Hook & Atomicity Rule |
|---|---|---|
| **Simple Send (Type 0, v0 & v1)** (`tx.cpp:1315`) | **Yes** | Check `CheckRateLimit(sender, property, nValue, block)` after balance check and before debiting `BALANCE`. Record `nValue` upon debit (including when routed into `SAVINGS_RESERVE` under `FEATURE_SAVINGS`). |
| **Send To Owners (Type 3, v0 & v1)** (`tx.cpp:1366`) | **Yes** (distribution amount + STO `transferFee` — see §7.1; decided, OPEN-4) | Check after computing `receiversSet` and `transferFee`, **before** `tx.cpp:1458`: if `property == feeProperty`, check `nValue + transferFee` against `(sender, property)`; else check `nValue` against `(sender, property)` AND `transferFee` against `(sender, feeProperty)`. Record after success. |
| **Send All (Type 4)** (`tx.cpp:1498`) | **Yes** (atomic all-or-nothing — see §7.2) | Run a read-only pre-pass over every eligible (non-frozen, non-NFT if `FEATURE_NONFUNGIBLE_ISSUER`) property with `moneyAvailable > 0` in `ecosystem`. If **any** property fails `CheckRateLimit(sender, propertyId, moneyAvailable, block)`, reject the entire Type 4 tx (`PKT_ERROR_RATELIMIT -28`) before moving any tokens! Otherwise execute moves and record each debited property. |
| **Unique / NFT Send (Type 5)** (`tx.cpp:1571`) | **Yes** (by token count `amount = end - start + 1`) | Check `CheckRateLimit(sender, property, amount, block)` after ownership check (`tx.cpp:1625`) and before `tx.cpp:1641`. Record `amount` on success. |
| **DEx Sell Offer (Type 20)** (`tx.cpp:1748`, `dex.cpp:190,300`) | **Yes, at reserve time (`NEW` / `UPDATE`)**; **No refund on `CANCEL`** | **Critical mutation-order rule (§7.3):** Check *before* `update_tally_map` in `DEx_offerCreate` (on post-amendment `amountOffered` if `!FEATURE_DEXMATH`) and *before* `DEx_offerDestroy` in `DEx_offerUpdate`! On `UPDATE`, check/record only the net increase `max(0, newAmount - oldReserved)` (or full `newAmount` — see §7.3). `CANCEL` (`subaction = 3`) and expired accepts returning funds to `BALANCE` **never** refund window budget. |
| **DEx Accept (Type 22) & BTC Payment** (`dex.cpp:366,587`) | **No** | **Correction vs PR #45 §2.1:** Buyer spends BTC (property 0) and *receives* tokens into `BALANCE`. Seller's tokens moved `BALANCE -> SELLOFFER_RESERVE` at Type 20 (already counted); Type 22 merely moves `SELLOFFER_RESERVE -> ACCEPT_RESERVE`, and BTC payment moves `ACCEPT_RESERVE -> buyer BALANCE`. Neither side debits Omni `BALANCE`. |
| **MetaDEx Trade (Type 25)** (`tx.cpp:1936`, `mdex.cpp:484`) | **Yes, upfront for full `amountForSale`** | **Critical mutation-order rule (§7.4):** Because `MetaDEx_ADD` invokes `x_Trade` incrementally (`mdex.cpp:282`) before reserving the remainder (`mdex.cpp:507`), check `CheckRateLimit(sender, property, nValue, block)` **upfront in `logicMath_MetaDExTrade` before calling `MetaDEx_ADD`**! Record `nValue` when `MetaDEx_ADD` returns `0`. Resting orders matched later debit `METADEX_RESERVE` (already counted at placement; no double-count). |
| **MetaDEx Cancel (Types 26, 27, 28)** (`mdex.cpp:519+`) | **No (and no refund)** | Returns `METADEX_RESERVE` to `BALANCE`; never refunds window budget (prevents place/cancel window laundering). |
| **Crowdsale Participation** (`tx.cpp:1236`) | **Via initiating Simple Send (Type 0)** | Participation is triggered by a Type 0 Simple Send, which is already rate-limited on the invested property. Newly minted crowdsale tokens are incoming credits and do not consume budget. |
| **Create Property (50, 51, 54), Close Crowdsale (53), Grant (55)** | **No** | Mints or configures supply; never debits `sender`'s `BALANCE`. |
| **Revoke Tokens (Type 56)** (`tx.cpp:2530`) | **Yes** | Debits `sender`'s `BALANCE` (`tx.cpp:2578`). Check `CheckRateLimit(sender, property, nValue, block)` before debit; an issuer who wants unrestricted revokes does not rate-limit the issuing address. |
| **Freezing (Types 71, 72, 185, 186)** | **Orthogonal** | Frozen addresses cannot spend (`tx.cpp:1135`); freezing/unfreezing does not alter or clear a rate-limit mark or its rolling-window history. |
| **Change Issuer (70), Delegates (73, 74), AnyData (200), NFT Data (201)** | **No** | No balance debit. |
| **All other active or future outbound balance-debiting interpreters** | **Yes** | Any consensus interpreter that debits `sender`'s `BALANCE` for an Omni property must invoke `CheckRateLimit` before mutation and `RecordRateLimitSpend` upon success. |
| **Savings / Reversible Sends (Types 10, 11)** | **Composable** | Reversible send counts against rate limit at initiation block `h` (moving `BALANCE -> SAVINGS_RESERVE`); clawback does **not** refund budget; Type 11 `COMPROMISED_SWEEP` cancels any pending Type 14 removal / Type 12 loosening on `S` and (per Decision OPEN-4 in `REVERSIBLE-SENDS.md`) evacuates `S` without being trapped by `S`'s own rate limit. |

### 7.1 Protocol Fees and STO Fee-Burn Griefing

In Omni Core v0.12.0.1, there are two distinct protocol fees:
1. **MetaDEx non-Omni pair fee (`FEATURE_FEES`, `mdex.cpp:266-287`):** Deducted from the *received* amount (`buyer_amountGotAfterFee`), never as an extra debit from `BALANCE`. It therefore never consumes rate-limit budget regardless of policy.
2. **Send To Owners per-owner fee (`tx.cpp:1424-1458`):** Explicitly debited from `sender`'s `BALANCE` of OMNI (main eco) or TOMNI (test eco), initiated voluntarily by `sender`.
   - **Decided rule (Antony, 2026-12-13; resolving PR #45 OPEN-4):** Count `transferFee` against `(sender, feeProperty)`. Why: otherwise a thief who steals the key of a rate-limited OMNI address could execute a 1-satoshi STO of an un-limited dust token to 100,000 holders and burn the victim's entire OMNI balance as STO fees! Because STO is always sender-initiated, third parties cannot trigger this fee against a victim's budget.

### 7.2 Send All (Type 4) Atomicity

`logicMath_SendAll` (`tx.cpp:1528-1558`) transfers every eligible property in `ecosystem`. Doing a read-only pre-pass (`CheckRateLimit` on every eligible property with `moneyAvailable > 0`) before any `update_tally_map` guarantees all-or-nothing atomicity: if any property in the ecosystem would breach its cap, the entire Type 4 transaction is rejected with `PKT_ERROR_RATELIMIT -28` and zero balances move. (Alternative: skip over-cap properties like `isAddressFrozen` at `tx.cpp:1538` — less predictable for wallets, not recommended.)

### 7.3 DEx Offer Update (`DEx_offerUpdate`) & Legacy Over-Offers

Look at `src/omnicore/dex.cpp:300-315`: `DEx_offerUpdate` destroys the old sell offer (`SELLOFFER_RESERVE -> BALANCE`) and then calls `DEx_offerCreate` (`BALANCE -> SELLOFFER_RESERVE`).
- **Pre-mutation guard:** Before calling `DEx_offerDestroy`, compute the effective new offered amount `effectiveNew`:
  - If `IsFeatureActivated(FEATURE_DEXMATH, block)`: `effectiveNew = amountOffered` (will fail with insufficient balance if `> balance + oldReserved`).
  - Else (note: `DEXMATH_FEATURE_BLOCK == NEVER_ACTIVATED_BLOCK` on regtest, `rules.cpp:379`!): `effectiveNew = std::min(amountOffered, balance + oldReserved)`.
- Compute net new outflow `delta = (effectiveNew > oldReserved) ? (effectiveNew - oldReserved) : 0`.
  - Checking and recording `delta` (only the *additional* tokens newly moving out of `BALANCE` into `SELLOFFER_RESERVE`) lets a seller re-price or shrink an existing sell offer without re-paying window budget for tokens already counted, while making budget laundering impossible (shrinking returns tokens to `BALANCE` with `0` refund; re-expanding pays `delta` again!).
  - If `delta > 0` and `!CheckRateLimit(addressSeller, propertyId, delta, block)`: abort `DEx_offerUpdate` with `PKT_ERROR_RATELIMIT -28` **without destroying the existing offer**!

### 7.4 MetaDEx Trade (`MetaDEx_ADD`)

In `logicMath_MetaDExTrade` (`tx.cpp:1936+`), check `CheckRateLimit(sender, property, nValue, block)` **before** invoking `MetaDEx_ADD()`. If `MetaDEx_ADD()` returns `0`, record `nValue` as spent at `block`. (Note: in `MetaDEx_ADD`, any part of `nValue` not immediately filled by `x_Trade` is moved to `METADEX_RESERVE`, so `nValue` is the exact amount leaving `BALANCE`.)

---

## 8. Threat Model, Attack Analysis, and Edge Cases

1. **Key Theft on a Rate-Limited Address:**
   - Thief tries to drain immediately → capped at `cap` over `window_blocks`.
   - Thief tries Type 14 removal or Type 12 loosening → delayed by the mark's own `removal_delay` blocks; monitoring wallet alerts owner, who cancels the removal via a re-affirming Type 12 mark (`cap <= cap_old, window >= win_old`) or escalates to a Savings Guardian (if also savings-marked).
   - Thief tries to split across 100 transactions in the same block or across consecutive blocks → `spent_by_block` sums every debit across `(H - W, H]`; rejected as soon as cumulative spend exceeds `cap`.
   - Thief tries boundary doubling (spend `cap` at block `W`, spend `cap` at block `W+1`) → defeated by **rolling** window `(H - W, H]` (unlike fixed epochs).
   - Thief tries DEx/MetaDEx place-and-cancel laundering → cancels never refund budget.
   - Thief tries self-send (`S -> S`) to reset/confuse window → self-sends count as spends and receipts never restore budget.
   - Thief tries STO fee-burn bypass → STO `transferFee` counts against `feeProperty` (§7.1).
   - **Honest residual disclosure:** If the thief has `S`'s private key and the address is *only* rate-limited (no distinct Savings Guardian), the thief can still drain up to `cap` per `window_blocks` until the owner moves funds out or rotates keys, and can compete with the owner by cancelling/re-announcing. For high-value custody where full key-theft halt is required, compose Rate-Limiting with a Savings Guardian (`REVERSIBLE-SENDS.md`).

2. **Announcement-Race / Clock-Reset Attack:**
   - Enforced by **first-announcement-wins**: while `pending_change` is set, any further Type 14 or loosening Type 12 is rejected (`PKT_ERROR_RATELIMIT -26`). Only a tightening/re-affirming Type 12 (or guardian Type 11 `COMPROMISED_SWEEP`) cancels `pending_change`.

3. **Same-Block Ordering:**
   - Transactions in block `H` execute strictly in block order (`tx_idx = 0, 1, 2, ...`):
     - Spend at `idx=2`, Type 12 mark at `idx=5`: `idx=2` is not retroactively judged; the mark applies from `idx=5` onward.
     - Type 12 mark at `idx=2`, spend at `idx=5`: `idx=5` is judged against the new mark immediately.
     - Multiple spends in block `H`: each sees the cumulative `spent_by_block[H]` updated by earlier spends in block `H`.

4. **Integer Overflow & Extreme Caps:**
   - `cap` is validated `1 <= cap <= MAX_INT_8_BYTES`.
   - Rolling-window sum is strictly bounded by `cap` (every accepted spend maintains `window_spent + amount <= cap <= INT64_MAX`), and checks use subtraction `window_spent > mark.cap - amount` so signed 64-bit addition can **never** overflow.

5. **State Bloat / Pruning Cost:**
   - Every mark requires a confirmed Bitcoin transaction fee, and `spent_by_block` is strictly bounded to at most `RATELIMIT_MAX_WINDOW` entries per `(address, property)`, pruned deterministically in `BeginProcessTx`.
   - Pruning in `BeginProcessTx` iterates `mapRateLimits` once per block, popping from the front of `spent_by_block` (`while (!m.empty() && m.begin()->first <= cutoff) m.erase(m.begin())`) — amortized O(1) per spend event!

6. **Address Types (P2PKH, P2SH Multisig, SegWit, Taproot, QSB):**
   - Rate-limit keys are canonical Omni sender address strings (`std::string`), identical to `mp_tally_map` and `setFrozenAddresses`. Works transparently for P2PKH, P2SH 2-of-3/3-of-5 multisig, and any script type activated by `IsAllowedInputType`.

7. **Divisible vs Indivisible & Ecosystem Separation:**
   - `cap` is always in base units (`10^-8` for divisible properties, `1` for indivisible/NFT properties), matching `CMPTally`.
   - Main ecosystem (`1 .. 2^31-1`) and test ecosystem (`2^31+3 ..`) have disjoint `propertyId` spaces, so marks never collide across ecosystems.

---

## 9. RPC Surface

Following `src/omnicore/rpcpayload.cpp`, `rpctx.cpp`, `rpc.cpp`, and `rpctxobject.cpp`:

### 9.1 Payload Constructors (`rpcpayload.cpp`)

| RPC | Arguments | Returns |
|---|---|---|
| `omni_createpayload_ratelimitmark` | `propertyid` (num), `cap` (str, formatted per divisibility), `windowblocks` (num), `removaldelay` (num) | Hex payload (Type 12, 24 bytes) |
| `omni_createpayload_ratelimitremove` | `propertyid` (num) | Hex payload (Type 14, 8 bytes) |

### 9.2 Wallet Send RPCs (`rpctx.cpp`)

| RPC | Arguments | Notes |
|---|---|---|
| `omni_sendratelimitmark` | `fromaddress`, `propertyid`, `cap`, `windowblocks`, `[removaldelay=1008]`, `[redeemaddress]` | Builds and broadcasts Type 12; verifies `IsFeatureActivated(FEATURE_RATELIMIT, GetHeight())` and property existence. `removaldelay` defaults to the wallet default `1008` when the user does not choose one. |
| `omni_sendratelimitremove` | `fromaddress`, `propertyid`, `[redeemaddress]` | Builds and broadcasts Type 14; checks active mark exists and no pending removal is already queued. |

### 9.3 Wallet Notes (NFT Warning and Protect-All-Holdings)

- **Warn before marking an address that holds NFTs.** NFT (Type 5) sends count against a mark by token count, and a mark placed without considering NFT holdings can surprise the user; wallets MUST warn before a Type 12 mark is broadcast from an address holding NFTs (and, per [REVERSIBLE-SENDS.md](REVERSIBLE-SENDS.md) §9.4, before a `COMPROMISED_SWEEP` of an address holding NFTs, since sweeps skip NFTs in v1).
- **Offer a "protect all holdings" action.** Because marks are per-property only (decided — OPEN-3), the wallet SHOULD offer one action that creates a per-token (per-property) Type 12 limit for every property the address holds, instead of making the user place each mark by hand.

### 9.4 Read-Only Query RPCs (`rpc.cpp`) & Tx Decoding (`rpctxobject.cpp`)

| RPC | Arguments | Returns |
|---|---|---|
| `omni_getratelimit` | `address`, `propertyid` | `{ "limited": bool, "propertyid": int, "divisible": bool, "cap": str, "windowblocks": int, "removaldelay": int, "markedblock": int, "spent_in_window": str, "remaining_budget": str, "next_budget_release_block": int | null, "pending_change": { "type": "remove" | "loosen", "new_cap": str | null, "new_windowblocks": int | null, "announced_block": int, "effective_block": int, "blocks_remaining": int } | null }` |
| `omni_listratelimits` | `[address]` | Array of `omni_getratelimit` objects for `address` (or all wallet addresses / all active marks if omitted). |
| `omni_gettransaction` / `omni_decodetransaction` *(extended)* | `txid` / `rawtx` | Decodes Types 12 and 14 (`propertyid`, `cap`, `windowblocks`, `effect`: `"set" | "tighten" | "schedule_loosen" | "schedule_remove"`, `effectiveblock` when delayed). |

---

## 10. Activation and Emergency Deactivation (`src/omnicore/rules.h`, `rules.cpp`)

### 10.1 Feature ID and Per-Network Parameters

In `src/omnicore/rules.h`:
- `const uint16_t FEATURE_RATELIMIT = 24;` *(Next unused ID after `FEATURE_AMOUNTBOUNDS = 21`, `FEATURE_PEGGED = 22` in `PEG-DESIGN.md`, and `FEATURE_SAVINGS = 23` in `REVERSIBLE-SENDS.md`.)*
- New fields on `CConsensusParams`:
  - `int MSC_RATELIMIT_BLOCK;`
  - `uint32_t RATELIMIT_MIN_WINDOW;`
  - `uint32_t RATELIMIT_MAX_WINDOW;`
  - `uint32_t RATELIMIT_REMOVAL_DELAY_MIN;`
  - `uint32_t RATELIMIT_REMOVAL_DELAY_MAX;`

Per-network defaults in `src/omnicore/rules.cpp` (mirroring `MSC_NFT_BLOCK` at `rules.cpp:266,321,376`):

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| `MSC_RATELIMIT_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `NEVER_ACTIVATED_BLOCK` | `0` |
| `RATELIMIT_MIN_WINDOW` | `6` (~1 hour; decided — OPEN-2) | `6` | `1` |
| `RATELIMIT_MAX_WINDOW` | `52560` (~1 year; decided — OPEN-2) | `52560` | `52560` |
| `RATELIMIT_REMOVAL_DELAY_MIN` | `144` (~1 day; decided — OPEN-1) | `144` | `1` (small values, e.g. `5`, permitted on regtest) |
| `RATELIMIT_REMOVAL_DELAY_MAX` | `4320` (~30 days; decided — OPEN-1) | `4320` | `4320` |

Consensus table entries in `CConsensusParams::GetRestrictions()` (`rules.cpp:36-89`):
```cpp
{ MSC_TYPE_RATELIMITED_MARK,   MP_TX_PKT_V0, false, MSC_RATELIMIT_BLOCK },
{ MSC_TYPE_RATELIMITED_REMOVE, MP_TX_PKT_V0, false, MSC_RATELIMIT_BLOCK },
```

Wire `FEATURE_RATELIMIT` into `ActivateFeature`, `DeactivateFeature`, `GetFeatureName` (`"Rate-limited addresses"`), and `IsFeatureActivated` in `src/omnicore/rules.cpp`, and regenerate `doc/mastercoin/FEATURE-GATES.md` via `contrib/mastercoin/tools/feature_gate_inventory.py --markdown`.

### 10.2 Emergency Deactivation Semantics (Resolving PR #45 §6 Hazard)

PR #45 §6 noted that deactivation semantics must be decided explicitly. A critical hazard exists if deactivation naively sets `MSC_RATELIMIT_BLOCK = NEVER_ACTIVATED_BLOCK` while continuing to enforce existing marks: **Type 14 (`MSC_TYPE_RATELIMITED_REMOVE`) would also be rejected, permanently locking every rate-limited address into its mark forever!**

Decided (OPEN-5): **Option A** — `RateLimit_SHUTDOWN()` clears marks immediately. The two options considered were:
- **Option A (Recommended — Emergency Shutoff, mirroring `MetaDEx_SHUTDOWN()` at `tx.cpp:3121`):** On `DeactivateFeature(FEATURE_RATELIMIT, block)`, `RateLimit_SHUTDOWN()` clears `mapRateLimits` and stops enforcing rate limits immediately (`CheckRateLimit` already checks `IsFeatureActivated(FEATURE_RATELIMIT, block)`). Rationale: Type 65533 deactivation exists strictly for emergency exploit mitigation (`rules.cpp:647`); clearing parser-only restrictions guarantees zero stranded funds and immediate recovery from any accounting bug.
- **Option B (Graceful Wind-Down):** Stop accepting new Type 12 marks, continue enforcing existing marks, AND explicitly exempt Type 14 removal (and matured pending removals in `BeginProcessTx`) from the deactivation gate so existing users can still wind down cleanly. (More complex; higher risk if the bug being mitigated is inside the rate-limit accounting code itself.)

---

## 11. Stage 2 Verification Plan (for Follow-Up Implementation)

When implemented on `feature/rate-limited-addresses`:
1. **Boost unit tests (`src/omnicore/test/ratelimit_tests.cpp`):**
   - Payload round-trip and malformed/truncated/trailing-byte rejection for Types 12 and 14.
   - Exact rolling-window boundary math `(H - W, H]`, multi-tx same-block accumulation, overflow safety at `cap = MAX_INT_8_BYTES`.
   - Tightening (immediate + cancels pending removal), loosening (delayed), first-announcement-wins rejection, and `spent_by_block` deterministic pruning.
   - `DEx_offerUpdate` rejection preserves existing sell offer; `MetaDEx_ADD` rejection leaves resting order book untouched; `SendAll` all-or-nothing rejection leaves all balances untouched.
   - `GetConsensusHash()` invariance when inactive.
2. **libFuzzer target (`src/test/fuzz/`):**
   - Fuzz parser coverage for `interpret_RateLimitMark` and `interpret_RateLimitRemove`.
3. **Regtest functional test (`test/functional/omni_ratelimit.py`):**
   - Mark `(addr, prop, cap=100, window=6)` → spend 60 (valid) → spend 40 (valid, exact cap) → spend 1 (invalid, ignored) → advance 5 blocks (still rejected) → advance 1 more block (window rolls off, spend 100 valid again) → self-send consumes budget → DEx sell offer consumes budget, DEx cancel does not refund, rejected DEx update preserves existing offer → MetaDEx trade consumes budget upfront → Send All atomic reject when one property exceeds cap → tighten cap immediately → announce Type 14 removal → spend still capped during delay → re-announce rejected → cancel removal with re-affirming Type 12 → re-announce removal and mine the mark's `removal_delay` blocks → mark removed, unlimited spend succeeds → reorg across removal height restores mark and matches fresh reparse consensus hash.
4. **Mainnet replay invariance check:**
   - Full existing Boost + functional suites pass with zero regressions vs `maintained`, and `GetConsensusHash()` is unchanged on mainnet replay (feature inactive).

---

## 12. Design Decisions — Decided (Antony Vo, 2026-12-13)

All twelve A12 open questions across this spec and [REVERSIBLE-SENDS.md](REVERSIBLE-SENDS.md) were decided by Antony Vo on 2026-12-13 (the OPEN-1..OPEN-6 below were reconciled from PR #45 §8 OPEN-1..OPEN-5). The former open items are recorded here as decisions, and the spec text above has been made consistent with them.

| ID | Question | Decision (Antony, 2026-12-13) |
|---|---|---|
| **OPEN-1** | Removal delay on mainnet/testnet (fixed consensus constant or chosen per mark at Type 12 creation)? | **Decided: per-mark removal delay.** The owner sets it in the mark, bounded to `[144, 4320]` on mainnet/testnet (regtest may use a small value, e.g. `5`); wallet default `1008`. Safety rule: lengthening a mark's removal delay takes effect immediately; shortening it is itself subject to the current removal delay (so a key thief can't shorten it and strip the limit). (This adopts option (C) over the draft's recommended fixed constant; Type 12 grows to 24 bytes.) |
| **OPEN-2** | Rolling window bounds `[RATELIMIT_MIN_WINDOW, RATELIMIT_MAX_WINDOW]` on mainnet/testnet? | **Decided: window bounds `[6, 52560]`** (`[1, 52560]` on regtest). |
| **OPEN-3** | Per-property marks only (v0), or also support an all-properties wildcard mark (`property = 0`)? | **Decided: per-property only** (`allowWildcard = false`). |
| **OPEN-4** | Count Send To Owners `transferFee` (`tx.cpp:1458`) against `(sender, feeProperty)`? | **Decided: yes** — STO `transferFee` counts against `feeProperty`. |
| **OPEN-5** | Emergency deactivation (`FEATURE_RATELIMIT`, Type 65533) behavior for existing marks? | **Decided: `RateLimit_SHUTDOWN()` clears marks immediately.** |
| **OPEN-6** | Guardian-imposed rate limiting (PR #45 OPEN-5): may a Savings Guardian impose a Type 12 mark on a guarded address? | **Decided: self-limitation only in v0.** |
