# QSB Grind-Cost Reduction & v2 Profile Fit Analysis (PQB & PQSB)

Status: Config A 8-way recovery active in tree; v2 profiles (`PQB` and `P2SH-P2WSH` Distance Puzzle) evaluated for post-Milestone #65 roadmap.
Related: `doc/mastercoin/QSB-ADOPTION.md`, `doc/mastercoin/QSB-SIGNET-MILESTONE-65.md`, issues #41 and #65.

## Attribution

> Config A QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented by Bernardo, based on Config A from *Quantum-Safe Bitcoin Transactions Without Softforks* by Avihu Levy (StarkWare, April 2026), MIT licence.
> External v2 constructions evaluated below: *Post-Quantum Bitcoin (PQB)* by Oren Yomtov (Fireblocks, December 2026, `fireblocks-labs/pqb`, MIT licence) and *Practical Quantum Safe Bitcoin (PQSB)* by Espresso Systems (Ben Fisch, Benedikt Bünz, and "gets", December 2026, `EspressoSystems/PQSB`).

---

## 1. Executive Summary

Baseline QSB Config A (`n = 150`, `R1 = 8 + 1b`, `R2 = 7 + 2b`, SHA-256 BIP 66 low-S DER puzzle) requires three sequential hash searches (Pinning, Round 1, Round 2) of ~2^44.2–2^46.4 evaluations (~2–4 hours on an 8× RTX 4090 pod, or ~\$50–\$66 on rented cloud GPUs).

Effort and cost drop across four orthogonal layers:

1. **Config A 8-Way Recovery (~3×–4× immediate speedup, zero script format change — shipped):** Selecting dual-on-curve 1-byte `r ∈ {2, 4, 6}` for `pin_sig`, `sig_r1`, and `sig_r2` ensures *both* `x = r` and `x = r + N` lie on `secp256k1` (`recid` 0..3 all valid), and testing both 33-byte compressed (`0x02`/`0x03`) and 65-byte uncompressed (`0x04`) `SigVersion::BASE` `key_nonce` encodings yields **8 puzzle tries per sighash** with **zero extra EC scalar multiplications** (up from 2.67 average tries previously).
2. **Shielded-Pool Amortization & Multi-Fee Offline Pre-Grinding (0 GPU per payment):** Pegging a QSB UTXO into `mastercoin-shielded-pool` (`msc1...`) amortizes one L1 grind across unlimited `< 1 s`, `0 GPU`, `0 L1 vB` Hybrid-PQ (`ML-KEM-768 + X25519 + Triptych + Bulletproofs`) transfers (in the federation pool, which is signet/prototype-only; see [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md)). Conversely, adding a Config A CPFP anchor output is **rejected** due to `SIGHASH_SINGLE` helper-input expansion and Omni Class C recipient misrouting hazards (§3).
3. **Fireblocks PQB Vault Profile (~20× cheaper — ~\$3 GPU grind, 52% smaller lock script, NIST Level 1 128-bit):** Commits to a private signature menu yielding up to **192 puzzle tries per EC operation** and shares one depth-2 `HASH160` commitment table across both rounds (4,696 B bare script vs. ~9,783 B).
4. **Espresso PQSB-SegWit wrapped in `P2SH-P2WSH` (1,000×+ cheaper — laptop seconds, standard mempool relay, zero Omni consensus fork):** Replaces the DER EC-recovery puzzle with a pure-hash **Distance Puzzle** (~2^27.5–2^39 trials, 0.03 s – 147 s on 1 GPU / seconds-to-minutes on a laptop). Crucially, wrapping the ≤ 3,600 B witness script inside **`P2SH-P2WSH` (`3...`)** satisfies **both** Bitcoin Core default mempool relay (`-acceptnonstdtxn=0`) **and** unmodified Omni Core v0.12.0.1 mainnet consensus (`SCRIPTHASH_BLOCK = 322000`, `FIRST_VIN_IS_SENDER` at `vin[0]`) without waiting for `QSB_BLOCK` or `WITNESS_V0_BLOCK` (§4.3).

---

## 2. Tier 1: Config A 8-Way Nonce Recovery (Shipped, Zero Consensus Change)

### 2.1 Why Baseline Config A Wasted 67% of Potential Puzzle Checks

For a fixed sighash $z$ and hardcoded 9-byte minimal-DER signature $(r, s)$ with $1 \le r \le 127$:

1. **Missing `r + N` points (`recid` 2 and 3):** Because $r < P - N \approx 2^{128.36}$, $x_1 = r + N < P$ is always in-range as a candidate curve x-coordinate satisfying $x_1 \bmod N = r$. However, `QSBScriptAssembler::GenerateMaterial` previously chose `r = 1` (`pin_sig`), `r = 2` (`sig_r1`), and `r = 3` (`sig_r2`). On `secp256k1`, $x^3 + 7 \bmod P$ is a quadratic non-residue at $1 + N$ and $3 + N$, so `recid` 2 and 3 deterministically failed in Pinning and Round 2 (`2 + 4 + 2 = 8` points across 3 stages instead of `12`).
   - **Fix (`src/omnicore/qsb/qsb_script_assembler.cpp`):** `GenerateMaterial` now selects `DUAL_ON_CURVE_R = {2, 4, 6}`, the smallest three 1-byte `r` values for which **both** $r$ and $r + N$ are quadratic residues modulo $P$. All four recovery IDs (`recid` 0..3) now succeed across all three stages (40% fewer expected evaluations across a 3-stage grind, while already-persisted `wallet.dat` outputs retain full backward compatibility).
2. **Compressed-only `key_nonce` hashing:** `QSBSpendBuilder::RecoverQSBPubkey` and `qsb_signet_grind.py` previously hashed only the 33-byte compressed encoding (`0x02`/`0x03 || X`). Because Config A executes as a legacy bare script (`SigVersion::BASE`), `SCRIPT_VERIFY_WITNESS_PUBKEYTYPE` does **not** apply; `OP_CHECKSIGVERIFY` and `OP_CHECKMULTISIG(VERIFY)` accept **both** 33-byte compressed and 65-byte uncompressed (`0x04 || X || Y`) public keys under `SCRIPT_VERIFY_STRICTENC | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S` (everything in `STANDARD_SCRIPT_VERIFY_FLAGS` except the two policy-only flags `SCRIPT_VERIFY_CLEANSTACK` and `SCRIPT_VERIFY_CONST_SCRIPTCODE` that all `FindAndDelete`-based bare QSB scripts bypass via direct block inclusion).
   - **Fix (`qsb_spend_builder.cpp`, `qsb_local_verifier.cpp`, `qsb_signet_grind.py`):** Each recovered point $(X, Y)$ is checked in compressed (33 B) and uncompressed (65 B) form before moving to the next sighash. Because $(X, Y)$ is already recovered in affine coordinates, testing the 65-byte encoding requires **zero additional EC scalar multiplications** (only one 2-block SHA-256) and adds at most +32 bytes to `scriptSig` on stages where an uncompressed candidate wins (identical 1-slot stack depth in `QSBStackModel`).

### 2.2 CUDA Solver Follow-Up (Once PR #236 Lands)

`qsb_signet_grind.py prepare` now exports `r_plus_n_on_curve`, `u2R_n_x`, `u2R_n_y`, and `allow_uncompressed_key_nonce` inside `gpu_ec_constants` (passing `qsb_cloud_gpu.py audit` with zero secrets). Once PR #236 (`contrib/mastercoin/qsb/qsb_grinder.cu`) merges:
- Expand `eval_sighash_batch` from `2 * EC_BATCH` (`Z ± P_r`) to `4 * EC_BATCH` (`Z ± P_r` and `Z ± P_{r+N}` when `r_plus_n_on_curve` is true), reusing the single `Z = (-z * r^-1) * G` table multiplication and single Montgomery batch `fe_inv`.
- After affine recovery of `(ax, ay)`, run `sha256_65` (or `ripemd160_65`) on `0x04 || ax || ay` whenever `sha256_33` misses.
- Net effect on `qsb_grinder.cu`: **8 puzzle checks per `k * G` scalar multiplication instead of 2 (~4× GPU kernel speedup)**.

---

## 3. Why Config A Rejects Extra CPFP Anchor Outputs (and Safe Pre-Grind Alternatives)

We evaluated adding an extra spendable CPFP anchor output to Config A spends so cold vaults could pre-grind an escape transaction offline at a low fee rate and bump fees at broadcast time. **We reject adding a CPFP output to Config A** for three protocol reasons:

1. **`SIGHASH_SINGLE` `z = 1` helper-input penalty:** Config A dummy signatures rely on `qsb_idx >= tx.vout.size()` (`src/omnicore/qsb/qsb_spend_builder.cpp`). Adding 1 CPFP output increases `tx.vout.size()`, forcing **another classical helper input** before `vin[qsb_idx]`. Every classical helper input exposes an unhashed ECDSA public key at broadcast time; a Shor-capable mempool adversary can double-spend the classical helper UTXO to invalidate the entire pre-ground QSB transaction.
2. **Omni Class C recipient misrouting hazard:** `omnicored` attributes the Class C token recipient to the **highest-`vout`** non-Exodus spendable output (`src/omnicore/omnicore.cpp`). A trailing CPFP anchor output would silently receive the Omni tokens instead of the intended recipient; placing the anchor *before* the recipient requires 3 classical helper inputs (`vin[0..2]`, `qsb_idx = 3 >= 3`).
3. **No TRUC / Pay-to-Anchor (`P2A`) on Core 24.1:** Ephemeral zero-value `P2A` anchors with v3/TRUC package relay were introduced upstream in Bitcoin Core 28.0 and do not exist on the Core 24.1 line (and bare ~9.78 KB scripts bypass public mempool relay on mainnet via direct miner submission regardless).

**Safe zero-cost pre-grind patterns instead:**
- **Multi-fee-tier 1-output pre-grinding:** For a cold vault whose emergency destination is fixed (e.g., a pre-created `qs1...` cold rotation script or hardware-segregated vault), pre-grind 2–3 signed 1-output raw transactions at distinct fee tiers (normal / high / urgent) on an idle local GPU at \$0 cost and store the signed hex offline for 0-second broadcast.
- **1-output peg-in to `mastercoin-shielded-pool`:** Spend the QSB UTXO in a clean 1-output transaction to a bridge deposit script (`SIGNET-QSB-PRIVACY-PLAYBOOK.md` Part 3): the destination output itself can perform CPFP if needed, and once inside the pool all subsequent `msc1...` transfers cost **0 GPU and 0 L1 vB** (federation pool, signet/prototype-only).

---

## 4. Tier 3: Next-Gen No-Soft-Fork Constructions (Post-Milestone #65 Fit Analysis)

### 4.1 Side-by-Side Comparison

| Dimension | **QSB Config A (8-way, §2)** | **Fireblocks PQB** (`fireblocks-labs/pqb`) | **Espresso PQSB-Legacy** (`EspressoSystems/PQSB`) | **Espresso PQSB-SegWit (`P2WSH` / `P2SH-P2WSH`)** |
| --- | --- | --- | --- | --- |
| **Mainnet Proof** | Block 964,199 (Aug 2026, Config A) | Block 975,838 (Nov/Dec 2026) | Block 978,560 (Dec 2026) | Blocks 978,456 / 978,542 / 978,653 (Dec 2026) |
| **Puzzle Mechanism** | `SHA256(key_nonce)` valid BIP 66 DER (~8 tries / EC op) | Private signature menu (~**192 tries / EC op**) + depth-2 shared `HASH160` table | Pure-hash **Distance Puzzle** over committed scalars | Pure-hash **Distance Puzzle** + multi-position permutation pins |
| **Expected Grind Work** | ~3 × 2^42.7 EC ops | ~8 RTX 4090-hours (**~20× < baseline QSB**) | **~2^28.7 hash/subset trials** (124b) / ~2^35.2 (132b) | **~2^27.5** (80b) to **~2^42.6** (91b) hash trials |
| **Observed Grind Cost / Time** | ~\$17–\$22 cloud GPU (~45–90m on 8× 4090) | **~\$3 cloud GPU** (~10–30m on multi-GPU pod) | **0.76 s on 1× RTX 5090 / 17.1 s on Apple M3** (\$0 cloud) | **0.03 s – 147 s on 1× RTX 5090** (1.3 s – 6m on M3) |
| **Locking Script Size** | ~9,783 B (bare) | **4,696 B** (bare, **52% smaller** lock fee & dust) | ~9,987 B (bare) | **1,985 – 2,526 B witnessScript** (23 B `P2SH` or 34 B `P2WSH` output!) |
| **Spend Size** | ~1,400–3,500 B | ~1,508 vB | ~1,749 vB | **~1,064 – 1,182 vB** |
| **Security (At Rest / In Flight)** | 160b hash / ~118b classical (~59b Grover) | 160b hash / **128b classical (64b Grover, NIST L1)** + **hybrid ECDSA** | ~150b hash / ~124–140b classical | 160b (`P2SH`) or 256b (`P2WSH`) at rest / **80–96b classical in flight** |
| **Classical Helper `vin[0]` Needed?** | **Yes** (`SIGHASH_SINGLE` `z = 1` shift) | **No** (arbitrary tx shape + hybrid ECDSA) | No | **No** (BIP 143 SegWit v0 sighash; PQ input at `vin[0]`) |
| **Default Bitcoin Mempool Relay?** | No (Slipstream / `-acceptnonstdtxn=1`) | No (Slipstream / `-acceptnonstdtxn=1`) | No (Slipstream / `-acceptnonstdtxn=1`) | **Yes (`P2WSH` ≤ 3,600 B, ≤ 201 ops, cleanstack)** |
| **Omni Mainnet v0.12.0.1 Consensus** | Needs `QSB_BLOCK` (`TX_QSB_BARE` + Issue #162 sender rule) | Needs `QSB_BLOCK` (`TX_QSB_BARE` template update) | Needs `QSB_BLOCK` | **`P2SH-P2WSH` works TODAY** (`SCRIPTHASH_BLOCK = 322000`, `vin[0]` sender!) |
| **Licence & Audit Status** | MIT; audited in #118/#126 | **MIT**; unaudited research code | Public repo (**no licence file yet**); unaudited | Public repo (**no licence file yet**); unaudited |

### 4.2 Fit Assessment: Fireblocks PQB ("Vault Profile" Candidate)

PQB is strictly superior to Config A for **high-value bare-script vaults** once audited:
- **32× more puzzle checks per EC recovery (up to 192 vs. 6–8):** The locking script commits to a secret menu of signatures known only to the vault owner, slashing GPU rental to ~\$3 while raising forgery resistance to full **NIST Category 1** ($2^{128}$ classical / $2^{64}$ Grover).
- **Half the L1 locking footprint (4,696 B vs. ~9,783 B):** Opening a single table of 153 `HASH160` secrets at two hash-chain depths serves both digest rounds, halving funding fees and lowering the bare-output dust floor from ~29,826 sat to ~15,000 sat.
- **Eliminates `SIGHASH_SINGLE` `z = 1` helper UTXOs:** Removing the `qsb_idx >= tx.vout.size()` constraint lets the PQB input sit directly at `vin[0]`, making it compatible with standard Omni `FIRST_VIN_IS_SENDER` semantics (once `TX_QSB_BARE` template recognition is widened from `5,000–10,000` bytes to `4,500–10,000` bytes behind `QSB_BLOCK`) and closing the classical `helper0` mempool double-spend vector.
- **Hybrid ECDSA defense-in-depth:** Requiring a standard ECDSA check alongside the hash proof guarantees a PQB output is never weaker than standard Bitcoin against a classical attacker even if a hash-script implementation bug were discovered.

### 4.3 Fit Assessment: `P2SH-P2WSH` Distance-Puzzle ("Standard-Relay Operational Profile" Candidate)

Inspecting `src/omnicore/rules.cpp` uncovers a major architectural advantage for Mastercoin Core:
- On `main`, `WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK` (native `bc1q...` `P2WSH` is not yet enabled for Omni token attribution on mainnet), **but `SCRIPTHASH_BLOCK = 322000` (`P2SH`, `3...`) is active on mainnet**.
- Wrapping a ≤ 3,600-byte SegWit v0 Distance-Puzzle witness script inside **`P2SH-P2WSH`** produces:
  - A standard 23-byte `TxoutType::SCRIPTHASH` (`3...`) funding output (~99–150 sat funding cost vs. ~30,000 sat bare script!).
  - A 35-byte `scriptSig` push (`<0x0020 || SHA256(witnessScript)>`, well under the 520-byte P2SH push cap) with the ~2.5 KB script and ≤ 44 witness items in `scriptWitness`.
  - **100% standard Bitcoin Core mempool propagation** (no MARA Slipstream, no `-acceptnonstdtxn=1`).
  - **Direct `vin[0]` Omni Class C sender attribution on unmodified v0.12.0.1 mainnet** (`FIRST_VIN_IS_SENDER` + `IsAllowedInputType(TxoutType::SCRIPTHASH)`).

**Critical Mastercoin Design Constraint (Single-`OP_RETURN` Rule):**
- Upstream `PQSB-SegWit` places its 32-byte grind nonce in a zero-value `OP_RETURN` output. However, Bitcoin Core's `IsStandardTx` (`src/policy/policy.cpp`) rejects transactions with **more than one `OP_RETURN` output (`nDataOut > 1`)**.
- Because an Omni Class C transaction already consumes the single standard `OP_RETURN` slot (`OP_RETURN "omni" || payload`), a Mastercoin `P2SH-P2WSH` Distance-Puzzle spend **must not emit a second `OP_RETURN`**. Instead, the solver must grind `(tx.nLockTime, tx.vin[0].nSequence)` (with BIP 68 relative locktime disabled via bit 31 on `nSequence`, providing ~62 bits of standard-relay nonce space — far exceeding the $2^{27.5}$ to $2^{42.6}$ trials required).
- **Licencing & In-Flight Tradeoff:** Upstream `EspressoSystems/PQSB` currently carries no open-source licence file (unlike MIT-licenced `avihu28/Quantum-Safe-Bitcoin-Transactions` and `fireblocks-labs/pqb`), and `P2WSH`'s 3,600-byte witness script ceiling bounds in-flight mempool forgery work to ~80–96 classical bits (~1 week to ~5 years of total Bitcoin network hashpower opportunity cost during the ~10-minute confirmation window, vs. 128 bits in PQB). Any Mastercoin implementation must therefore be a **clean-room MIT implementation from the published cryptographic specification** (or wait for upstream MIT licencing + audit) and position `P2SH-P2WSH` for **operational / medium-value standard-relay spends** while reserving **PQB / Shielded Pool** for high-value treasury vaults.

---

## 5. Recommended Post-Milestone #65 Roadmap

1. **Now (Signet Milestone #65):** Ship the Config A 8-way recovery (`DUAL_ON_CURVE_R` + uncompressed `key_nonce` in C++ and Python), merge PR #236 (`qsb_grinder.cu`), and add the ~40-line 8-way extension to `qsb_grinder.cu` for a ~4× GPU throughput boost on the live Signet spend.
2. **Next (Non-Consensus Wallet & Rust Tooling — `P2SH-P2WSH` Prototype on Regtest/Signet):** Build a clean-room `std`-only Rust prototype under `rust/` (using `(nLockTime, nSequence)` nonces so `nDataOut <= 1` holds with Omni Class C `OP_RETURN`) to validate sub-minute CPU/laptop grinding + standard mempool relay (`-acceptnonstdtxn=0`) + unmodified v0.12.0.1 `P2SH` sender attribution.
3. **Future (`QSB_BLOCK`-Gated Vault Upgrade — `Config_PQB`):** Once `fireblocks-labs/pqb` (MIT) undergoes independent security review, add `"Config_PQB"` (4,696 B script, 192-try signature menu, hybrid ECDSA, `vin[0]` layout) behind `QSB_BLOCK` as the high-value NIST Level 1 cold-vault profile.
