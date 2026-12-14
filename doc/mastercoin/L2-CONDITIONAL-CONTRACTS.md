# L2 Non-Custodial Conditional Contracts (DLCs & Shielded Oracle Settlement)

**Status:** Design specification — zero L1 consensus changes (`FEATURE_BETTING` / Type 40 remains permanently retired on L1). Decisions marked **OPEN** require maintainer sign-off before implementation.  
**Tracking issue:** #215  
**Companion:** [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) (§7, Bets / CFDs), [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md), [M8-SECURITY-AUDIT.md](M8-SECURITY-AUDIT.md), [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md).

---

## 1. Why L2 Supersedes L1 Type 40 (`FEATURE_BETTING`)

J.R. Willett's 2012/2013 whitepaper included on-chain bets / Contracts for Difference (CFDs) via `MSC_TYPE_OFFER_ACCEPT_A_BET = 40`. In Phase 1 (PR #125), `FEATURE_BETTING` was **deliberately retired on L1** because embedding a global oracle feed, margin engine, and liquidation state machine into Bitcoin L1 consensus creates severe consensus attack surface, state bloat, and zero privacy.

Moving conditional contracts to **L2 (client-side Discreet Log Contracts + Shielded Pool settlement)** strictly dominates L1 Type 40 on every axis:

| Dimension | Legacy L1 Type 40 (Retired) | L2 Adaptor-Signature DLCs / Shielded (This Spec) |
|---|---|---|
| **L1 consensus changes** | New consensus type, global oracle, liquidation engine | **Zero** — uses standard 2-of-2 / 2-of-3 spends or `mastercoin-shielded` |
| **Oracle privacy** | Oracle sees every contract and participant on-chain | **Oracle-blind:** Oracle publishes a generic signed outcome; never knows who contracted or for how much |
| **Chain privacy** | Every bet, counterparty, and payout exposed publicly | **Looks like an ordinary spend** on L1 (or **0 vB / hidden amounts** in `mastercoin-shielded`) |
| **Oracle choice** | Hardcoded / consensus-level oracle | **Counterparty-chosen `t`-of-`n` Schnorr oracle quorum** |
| **Equivocation defense** | Manual social dispute | **Cryptographic:** Signing two conflicting outcomes for the same nonce leaks `sk_oracle` immediately |
| **Protocol operator / custody** | Global L1 betting registry | **None** — pure peer-to-peer cryptography between consenting counterparties |

### Primary Commerce Use Cases

1. **Merchant & Treasury Hedging:** A merchant receiving volatile assets (BTC or MSC) locks a short-term non-custodial USD/EUR price-band hedge with a liquidity provider without trusting a centralized exchange.
2. **Parametric Insurance:** Automated weather, flight-delay, uptime, or hashrate-drop payouts settled directly from a `t`-of-`n` oracle quorum with zero insurer custody.
3. **Peer-to-Peer Event & Prediction Contracts:** Bilateral conditional payouts with zero platform custody, zero trade tax, and zero L1 consensus bloat.

---

## 2. Reusing & Extending Existing Audited Primitives

Most building blocks already exist in this repository (`std`-only Rust, zero external `crates.io` dependencies), with one targeted addition required for pre-Taproot Omni mainnet tokens:

1. **secp256k1 Adaptor Signatures (`mastercoin-swap` + ECDSA extension):**
   - **Shipped & audited today:** `mastercoin-swap::secp340` (`doc/mastercoin/M8-SECURITY-AUDIT.md`) implements constant-time **BIP-340 Schnorr adaptor signatures** (`s = s_hat ± t mod n`), directly usable today for **BTC-collateralized Taproot (`P2TR`) DLCs on Bitcoin mainnet** and for **Mastercoin token DLCs on Testnet/Regtest (and Mainnet post-`WITNESS_V1_BLOCK`)**.
   - **Targeted addition for Omni Mainnet `v0.12.0.1` today:** Because `WITNESS_V0_BLOCK` and `WITNESS_V1_BLOCK` remain `NEVER_ACTIVATED_BLOCK` on Omni mainnet `v0.12.0.1` while `TxoutType::SCRIPTHASH` (`SCRIPTHASH_BLOCK = 322000`) is active, Mastercoin token DLCs on mainnet today require adding **secp256k1 ECDSA adaptor signatures** (multiplicative nonce `R' = k * S_i` with DLEQ proof `(G, k * G, S_i, R')` and decryption `s = s' * s_i^(-1) mod n`) over **`2-of-2` BIP-67 `P2SH-P2WSH` (`3...`)**.
2. **Non-Custodial Multisig & `nLockTime` Refunds (`mastercoin-escrow`):** Extends `EscrowTopology` (`2-of-3` / `3-of-5` today) with a **`2-of-2` BIP-67 `P2SH-P2WSH` / `P2TR` Tapscript (`OP_CHECKSIGADD`)** variant, reusing ephemeral per-contract keys (`PrivateEscrowSession`) and pre-signed `nLockTime` timeout refunds (`COMMERCE-PRIMITIVES.md` §1.6.1).
3. **Opt-In Oracle Reputation & MSC (`#1`) Bonds (`mastercoin-escrow` + `mastercoin-sponsor`):** Independent oracles can publish signed `IdentityCard`s in the Private Web of Trust (`wot.rs`) and optionally advertise a live verifiable MSC (`#1`) operator bond (`/api/v1/operator/bond`) — zero friction for unbonded oracles, transparent skin-in-the-game signal for bonded ones.
4. **Private L2 Circulation (`mastercoin-shielded`):** 0 vB off-chain settlement with hidden sender, receiver, amount, and asset ID.

---

## 3. Mechanism A — Mastercoin Adaptor-Signature DLCs (L1-Anchored, Oracle-Blind)

Supports any Mastercoin property `#N` (MSC `#1`, USDT `#31`, or community stablecoins) with **zero L1 consensus changes** in two script modes:
- **Mode A1 (Omni Mainnet `v0.12.0.1` Today):** `2-of-2` BIP-67 **`P2SH-P2WSH` (`3...`)** + **ECDSA adaptor signatures**. Wrapped SegWit (`P2SH-P2WSH`) is accepted by Omni mainnet `v0.12.0.1` as `TxoutType::SCRIPTHASH` (`SCRIPTHASH_BLOCK = 322000`) **and** keeps witness signatures out of `txid`, preventing `scriptSig` txid malleability on chained multi-leg Type 0 `SimpleSend` CETs (which would otherwise break on bare legacy `P2SH` because adaptor-decrypted signatures are unknown at setup time).
- **Mode A2 (BTC Mainnet Today / Mastercoin Tokens Post-`WITNESS_V1_BLOCK` & Regtest/Testnet Today):** `2-of-2` **`P2TR` Tapscript (`OP_CHECKSIGADD`)** (or future MuSig2 key-path) + `mastercoin-swap::secp340` **BIP-340 Schnorr adaptor signatures**.

### 3.1 Oracle Announcement (Off-Chain, Reusable Across Infinite Contracts)

An independent oracle with full-point secp256k1 public key `P_O = sk_O * G` announces an upcoming event `event_id` (e.g., `"BTCUSD-2026-12-31T00:00Z"`) by publishing:
- Unique one-time Schnorr nonce commitment `R_O = r_O * G` (fresh CSPRNG `r_O` per event — **never reused**).
- Set of mutually exclusive outcome labels `O = {o_1, o_2, ..., o_k}` (or numeric digit decomposition for continuous price ranges).
- Maturity timestamp / Bitcoin block height `H_mature`.

For any outcome `o_i`, anyone can deterministically compute the **Anticipated Outcome Point** (without contacting the oracle!):

```text
e_i = H_tag(
    "Mastercoin:DLC:Outcome:v1",
    R_O (33B) || P_O (33B) || len_u16_be(event_id) || event_id || len_u16_be(o_i) || o_i
)
S_i = R_O + e_i * P_O
```

### 3.2 Contract Setup & Mandatory Omni Invariants (Before Any Funds Move)

1. **Ephemeral 2-of-2 Funding Address:** Alice and Bob derive a fresh unlinkable `2-of-2` `P2SH-P2WSH` (`3...`, Mode A1) or `P2TR` (`bc1p...`, Mode A2) funding address `F` to hold `collateral_A + collateral_B` of property `P`.
2. **Abort-Proof Per-Party & Combined `nLockTime` Timeout Refunds:**
   - Because Mastercoin derives a single `strSender` from `vin[0]`, Alice and Bob fund `F` via two distinct transactions (`Tx_fund_A`, `Tx_fund_B`).
   - Before **either** funding tx is broadcast, Alice and Bob co-sign:
     1. **Independent single-UTXO refund legs** (`Refund_A` spending `Tx_fund_A`'s outpoint at `F` back to Alice, and `Refund_B` spending `Tx_fund_B`'s outpoint at `F` back to Bob), preventing counterparty funding-abort lockup if one party broadcasts their funding tx and the other disappears; and
     2. **Combined timeout refunds** (or chained Type 0 refund legs; single-tx Type 7 `SendToMany` once activated) returning `collateral_A` to Alice and `collateral_B` to Bob if both funded and the oracle fails to attest.
   - Every refund transaction sets `nLockTime = H_refund` (`H_mature + REFUND_GRACE`, e.g., `+144` blocks) and **`vin[*].nSequence = 0xFFFF_FFFE` (`< 0xFFFF_FFFF`)** so Bitcoin consensus enforces `H_refund`.
3. **Adaptor-Encrypted Contract Execution Transactions (CETs):**
   - For each outcome `o_i` (or payout bucket `b_j`), Alice and Bob construct the Mastercoin Class C payout transaction(s) `CET_i` spending both funded UTXOs at `F` and distributing `payout_A(i)` to Alice and `payout_B(i)` to Bob (winner-take-all = single Type 0 `SimpleSend`; split payout = two chained `P2SH-P2WSH` Type 0 `SimpleSend` legs on mainnet `v0.12.0.1` today, or single-tx Type 7 `SendToMany` once activated).
   - **Mandatory Class C Reference Output Rule (`src/omnicore/omnicore.cpp`):** In every CET leg and every refund leg, that leg's **recipient reference output MUST sit at the highest non-Exodus `vout`**; any continuation output back to `F` (for `CET_leg1 -> CET_leg2`) or BTC fee change **must** sit at a strictly lower `vout` so `omnicored` never misroutes tokens.
   - Alice sends Bob an **adaptor signature** `sig_A_hat(i)` on `CET_i` encrypted under `S_i` (or `t`-of-`n` sum `S_quorum = sum(S_{m,i})` across a threshold oracle quorum); Bob sends Alice `sig_B_hat(i)` encrypted under `S_i`.
   - Both verify every adaptor signature (and ECDSA DLEQ proof in Mode A1) **before** broadcasting `Tx_fund_A` or `Tx_fund_B`.
4. **Funding:** Alice and Bob broadcast `Tx_fund_A` and `Tx_fund_B` to `F` (ordinary Mastercoin sends; can be sponsored gaslessly via `mastercoin-sponsor`).

### 3.3 Settlement (Cooperative or Unilateral)

- **Best Case (Cooperative Close — Optimal Privacy & Minimal Fees):** Once the oracle attests `s_i = r_O + e_i * sk_O` (verifiable via `s_i * G == S_i`), Alice and Bob simply co-sign a plain mutual close transaction paying the winning split. Neither CET nor oracle involvement ever appears on-chain.
- **Unilateral Settlement (Zero Counterparty Cooperation Needed):** If the loser goes offline, the winner decrypts the counterparty's adaptor signature using `s_i`:
  ```text
  sig_counterparty = adapt_decrypt(sig_hat(i), s_i)
  ```
  combines it with their own signature, and broadcasts `CET_i` directly to Bitcoin L1.
- **Oracle Disappearance or Counterparty Funding Abort:** After `H_refund`, either party broadcasts their pre-signed `nLockTime` refund transaction(s) and recovers 100% of their original collateral.

### 3.4 Numeric Price Ranges (Compact Digit Decomposition)

For continuous price feeds (e.g., BTC/USD hedging or CFDs), the oracle commits to `d` base-2 (or base-16) digit nonces `R_0, ..., R_{d-1}` so `2^d` price points require only `O(d)` oracle signatures and a compact set of payout-interval CETs (linear/piecewise payout curves bounded strictly by `[0, collateral_A + collateral_B]` — **zero negative-balance liquidation risk**, fully collateralized by construction!).

---

## 4. Mechanism B — Shielded Pool Conditional Settlement (`mastercoin-shielded`)

For fast, high-frequency, or fully private conditional contracts (0 vB on Bitcoin L1):

1. Alice and Bob each hold shielded notes of property `P` inside `mastercoin-shielded`.
2. They lock their collateral notes into a **2-of-2 conditional shielded note** (or 2-of-3 oracle-assisted shielded escrow) committed inside the pool's shuffled epoch batch.
3. Payout CETs are shielded transfers encrypted under the same Schnorr outcome point `S_i` (or `t`-of-`n` oracle quorum).
4. Settlement executes inside the pool in `<1s` with **hidden amounts, hidden asset ID, and hidden counterparties**. Per `PRIVACY-FOUNDATION.md` §2.4.4 & §3.4, unilateral L1 `nLockTime` force-exits cover un-admitted L1 peg-ins only; once collateral circulates inside the pool, oracle-timeout recovery (`refund_on_timeout` at `H_refund`) executes as an in-pool state transition under the 2-of-3 pool federation quorum and ZK solvency proofs.

---

## 5. Oracle Security, Quorum & Equivocation Slash

1. **`t`-of-`n` Threshold Oracle Quorums:** Counterparties can combine any `t`-of-`n` independent oracles (e.g., 2-of-3 or 3-of-5) by summing anticipated outcome points `S_subset = sum_{j in subset} S_{j,i}` for each `t`-subset, eliminating single-oracle liveness or collusion risk.
2. **Automatic Equivocation Key Extraction (Cryptographic Deterrent):**
   - If a dishonest oracle signs **two different outcomes** `o_1 != o_2` for the same event nonce `R_O`:
     ```text
     s_1 = r_O + e_1 * sk_O
     s_2 = r_O + e_2 * sk_O
     sk_O = (s_1 - s_2) * (e_1 - e_2)^(-1) mod n
     ```
   - Anyone observing both attestations instantly recovers `sk_O`, proving fraud cryptographically and permanently burning the oracle's Private Web-of-Trust reputation (`WotRole::Arbiter` / oracle revocation) and any linked reputation/bond standing.
3. **Opt-In MSC (`#1`) Oracle Bond:** Oracles may optionally link a verifiable L1 MSC (`#1`) `bond_address` on their `IdentityCard` (self-bonded or co-bonded/underwritten by an existing MSC holder via a `WotAttestation` vouch + cryptographic bond-key ownership/delegation signature committing to `identity_pubkey` with dedicated 1-to-1 or `∑ share_i ≤ 100%` capacity; see [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §2 & [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5) so counterparties can verify both the delegation signature and the live balance via `/api/v1/operator/bond` (preventing whale-address spoofing and 1-to-`N` double-counting while preserving zero friction for unbonded oracles and non-slashing disclosure).

---

## 6. Open Design Decisions for Maintainer Sign-Off

| ID | Question | Options | Recommended Default |
|---|---|---|---|
| **OPEN-1** | Crate placement for L2 DLC implementation (`std`-only Rust)? | **(A)** New module `dlc` inside `mastercoin-escrow` (reusing BIP-67 multisig, `nLockTime` refunds, and `IdentityCard`/WOT) importing adaptor primitives from `mastercoin-swap` (or shared in `mastercoin-tx`). **(B)** Standalone `mastercoin-dlc` crate. | **(A)** Shared adaptor helper + `mastercoin-escrow::dlc` module — minimizes workspace sprawl and shares escrow/WOT/bond infrastructure directly. |
| **OPEN-2** | Start with binary/enumerated outcomes (`o_1..o_k`, e.g. parametric insurance & event contracts) before adding numeric digit-decomposition price curves? | **(A)** Binary/enumerated outcomes first (simple, tiny CET count, fast to audit), then base-2/base-16 numeric range CETs in v2. **(B)** Full numeric range curves in v1. | **(A)** Binary/enumerated first — cleanest audit boundary and proves end-to-end adaptor settlement on regtest immediately. |
| **OPEN-3** | Default `t`-of-`n` oracle quorum recommendation in wallet UX? | **(A)** Recommend `2-of-3` independent oracles by default (allow `1-of-1` with explicit single-oracle warning). **(B)** Allow `1-of-1` silently. | **(A)** Recommend `2-of-3` with clear warning on `1-of-1` — prevents single-oracle disappearance or collusion. |
