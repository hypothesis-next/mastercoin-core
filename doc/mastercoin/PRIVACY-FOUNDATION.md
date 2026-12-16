# Mastercoin Privacy Foundation & Whitepaper Feature Architecture

> **Status note (16 Dec 2026):** the 2-of-3 federation shielded pool described here is **signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved direction is a consensus-enforced pool that every Mastercoin node verifies, held by protocol rules rather than keys (design only, not built, off until an approved activation height): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

This document reviews PR #12 (`cursor/mastercoin-layer-design-e10b`) and PR #15
(`prototype/mastercoin-shielded-poc`), specifies the hardened **Privacy Foundation v2**
implemented on top of PR #15, and defines how the original Mastercoin whitepaper
features layer cleanly on top while keeping Bitcoin/Omni L1 strictly consensus-compatible
(standard Type-0 SimpleSend and `OP_RETURN` anchors only; no Type 7 Send-to-Many or
unactivated consensus features).

---

## 1. Review of PR #12 & PR #15: Solid vs. Needs Hardening

### What Is Solid
- **Zero-consensus L1 boundary**: All shielded logic lives outside `src/`. Peg-in,
  peg-out, and unilateral refunds use standard Omni Class C Type-0 SimpleSend against a
  2-of-3 P2SH multisig (~400–401 vB measured on regtest `omnicored`).
- **Zero-trusted-setup cryptography**: Pedersen commitments (`C = v*H + r*G`), linkable
  1-of-N ring spend proofs (membership + re-randomized value + spend auth + deterministic
  key-image nullifier `I = sk * H_p(P)` for the v1 linear proof; Triptych anonymity sets
  use the Triptych linking tag as nullifier instead — see §2.2), Schnorr balance conservation, ChaCha20-Poly1305
  stealth envelopes with read-only incoming auditor view keys (`(spend_pk, view_sk)`),
  and a pure-Rust 64-bit Bulletproofs IPA implementation (`688 B` vs. `5,162 B` for 40-bit AOS).
- **Dual-implementation auditability**: Independent Python and Rust implementations
  replay the exact same binary pool transcript to the identical `state_root`.
- **Compliance & liveness proofs**: Issuer freeze enforcement at peg-out without freezing
  the bridge reserve address; per-deposit `nLockTime` pre-signed Omni refunds proven to
  recover funds unilaterally under 2-of-3 operator halt.

### What Needs Hardening for the Real Foundation

| Area | PR #15 Prototype State | Hardening Required |
| --- | --- | --- |
| **Range proofs & precision** | `ShieldedTransfer` still uses 40-bit AOS (`2^40 - 1` ≈ 10,995.11 divisible tokens; ~12 KB/tx). `bulletproofs.rs` is standalone. | **Wire 64-bit Bulletproofs into `ShieldedTransferV2`** (full `u64` Omni precision, ~2.7 KB/tx, ~4.5× smaller). |
| **Input arity** | Single input only (`c_in_blinded`, `nullifier`). Fragmented notes cannot be consolidated. | **Multi-input `ShieldedTransferV2`** (`inputs: Vec<ShieldedInputV2>`, distinct-nullifier check, single aggregated balance proof). |
| **Asset model** | Single `property_id` per pool; single generator `H`; `tx.digest()` does not bind `pool_id`. | **Multi-asset Confidential Commitments** (`H_asset = HashToCurve("Mastercoin:AssetGen:v1", asset_id)`) + `pool_id` domain binding to prevent cross-pool replay and enable atomic multi-asset swaps. |
| **Ring scaling** | O(N) ring over full note prefix `[0..ring_size)`. | M1: fixed-size decoy index sets / CLSAG in M2; Merkle/accumulator membership in M3. |
| **State persistence & root** | In-memory Python lists/sets; O(N) full-rehash `compute_state_root()`. | **Durable append-only transcript WAL** with startup replay verification (M1); incremental Merkle tree (M2). |
| **L1 anti-equivocation** | Off-chain operator Schnorr attestations only. | **48-byte pool-bound L1 `OP_RETURN` checkpoint** (`"MSC1" \|\| pool_tag_8 \|\| epoch_u32 \|\| state_root_32`, well within `MAX_OP_RETURN_RELAY = 83` B; §2.3). |
| **Key custody & constant-time** | Single process holds all 3 operator WIFs; `poc-rs/src/secp256k1.rs` scalar multiplication was variable-time. | Split operators into independent signing daemons (M3); constant-time scalar multiplication across all secret-bearing prover paths in `secp256k1.rs` (M4.1, with the honestly enumerated remainder in the Milestone 4.1 entry below). |
| **Client proving UX** | Python proves in ~1.15s (AOS); Bulletproofs in Python would be prohibitive. | **Native Rust `prove-v2` / `verify-v2` CLI** (~100–250 ms prove, ~55 ms verify) invoked by wallets and proxy daemons. |

---

## 2. Privacy Foundation v2 Specification (Milestone 1)

### 2.1 Confidential Asset Generators
Each Omni property `asset_id: u32` has an independent, verifiable nothing-up-my-sleeve
Pedersen value generator:
```
H_asset = HashToCurve("Mastercoin:AssetGen:v1", be32(asset_id))
C(v, r, asset_id) = v * H_asset + r * G
```
Because the discrete logarithm between `H_a` and `H_b` (`a != b`) is unknown, any
valid balance proof:
```
sum_i(C_in'[i]) - sum_j(C_out[j]) - sum_k(exit_amount[k] * H_{exit_asset[k]}) = dr * G
```
mathematically enforces **per-asset value conservation** across arbitrarily many inputs,
outputs, and assets in a single transaction.

### 2.2 `ShieldedTransferV2` Wire Statement
- `version: u8 = 2`
- `pool_id: [u8; 32]` — binds the transaction to a specific federation/network instance
  (prevents cross-pool or testnet/mainnet replay).
- `inputs: Vec<ShieldedInputV2>` — each input provides `(ring_size, c_in_blinded, nullifier, ring_proof)`.
  The per-input proof blob is length-prefixed and kind-tagged (`0` = linear, `1` = Triptych):
  **Triptych** (Groth–Kohlweiss, $O(\log N)$) is used whenever the anonymity set is a
  power of two ≥ 2, and the nullifier is then the Triptych linking tag `J = sk⁻¹ · U`;
  any other ring size falls back to the v1 linear ring proof with nullifier
  `I = sk * H_p(P)`. All nullifiers within a transfer must be pairwise distinct and
  absent from the spent set.
- `outputs: Vec<ShieldedOutputV2>` — each output provides `(commitment, asset_tag, note_pk, envelope_bytes, bulletproof_64)`.
  `bulletproof_64` is a 688-byte 64-bit IPA range proof over base `asset_tag` (which is
  `H_asset` in M1, and generalizes seamlessly to blinded `H_asset + r_a*G` + surjection
  proofs for hidden-asset mode in M2).
- `exits: Vec<ShieldedExitV2>` — `(asset_id, amount, exit_address)` for peg-out burns.
- `balance_proof: SchnorrProof` — proves knowledge of `dr` over the aggregated balance point.

### 2.3 L1 `OP_RETURN` State-Root Checkpoints
To prevent silent federation rollback or equivocation without changing Omni consensus or
relay policy (`MAX_OP_RETURN_RELAY = 83` bytes):
```
Payload (48 bytes):  b"MSC1" (4 B) || pool_tag (8 B) || epoch (u32 BE, 4 B) || state_root (32 B)
pool_tag = SHA256("Mastercoin:CheckpointPoolTag:v1" || pool_id)[:8]
```
The legacy 40-byte payload (`b"MSC1" || epoch || state_root`, no pool binding) still
parses, with `pool_tag = None`. Operators sign the checkpoint context
`b"Mastercoin:Checkpoint:v2" || pool_id || be32(epoch) || state_root`
(`PoolCheckpoint.signing_context`) with their quorum attestation keys under the Schnorr
domain `"Mastercoin:Balance:v1"`, and any party (operator or watchtower) anchors the
48-byte `OP_RETURN` on Bitcoin L1. `L1AnchorVerifier` keys anchors by `(pool_tag, epoch)`
— equivocation is detected per pool, so two pools anchoring at the same epoch no longer
collide — and can ingest anchors by scanning the chain itself over JSON-RPC
(`scan_rpc` / `scan_new_blocks`); the Qt wallet proxy refreshes its anchor set by
scanning before verifying. Clients verify `GET /checkpoint` (v1 pool) or
`GET /v2/checkpoint` (when a v2 pool is attached to `FederationHTTPServer`, which then
also serves `GET /v2/status` and `POST /v2/transfer`) against L1 `OP_RETURN` history and
can download the full binary log from `GET /transcript` for independent Rust replay.
The pool state root itself commits to the incremental Merkle note tree
(`m2.IncrementalMerkleTree`) plus a Merkle root over the sorted nullifier set, rather
than a linear hash over all notes.

### 2.4 Pool Design Amendments: Disclosure, Interface, Attestations & Force-Exit (Issue #307)

The four architectural patterns below are adopted into the shielded pool design with
**zero TEE/enclave dependency** and **zero L1 consensus changes** (all mechanics stay
on Mastercoin's unmodified Type-0 SimpleSend pegs, `OP_RETURN` anchors, and
`ShieldedTransferV2`/M2 zero-knowledge proofs):

#### 2.4.1 Programmable Disclosure Rules (Superseding Static View Keys)
Static auditor view keys `(spend_pk, x25519_sk, mlkem768_dk)` are permanent, unbounded
read-only grants. For production Pillar #5 compliance, selective disclosure is
expressed as **rule-gated, revocable, time-boxed capabilities authorized per request**:
- **Policy as data (`DisclosurePolicy`):**
  `(grant_id, pool_id, grantor_pk, grantee_pk, asset_scope, scope_predicate, issued_epoch, expiry_epoch, revocation_epoch, grantor_sig)`.
  `scope_predicate` bounds disclosure to explicit predicates (specific note commitment
  set, epoch window, threshold trigger, or `unshield`-only audit), rather than blanket
  lifetime history access.
- **Expires by default:** `expiry_epoch` is mandatory and finite; expired capabilities
  are rejected automatically by the pool without requiring an active revocation message.
- **Per-request enforcement & early revocation:** Every disclosure request is checked
  against active policy data by the pool state machine. The grantor (or designated
  compliance authority for managed properties) can revoke a capability before
  `expiry_epoch` by appending a signed revocation record to the pool transcript.
- **PoC compatibility:** The existing static incoming view-key export
  (`GET /wallet/audit-key`) remains in the prototype for backwards compatibility until
  the capability engine replaces it.

#### 2.4.2 Conceptual `shield` / `unshield` Interface Semantics
Wallet and application developers target one uniform confidential-asset interface
(cToken shape) while all underlying settlement remains Mastercoin's federation
peg-in/peg-out and `ShieldedTransferV2`/M2 proofs:
- **`shield(asset_id, amount, recipient_pq_addr)`** — public L1 Omni asset →
  confidential pool note. Maps to a standard L1 Type-0 SimpleSend peg-in to the
  federation's 2-of-3 P2SH reserve and mints a Pedersen-committed note encrypted under
  an `env_version = 2` Hybrid PQ envelope.
- **`unshield(spend_proof, asset_id, amount, l1_dest, disclosure_cap?)`** —
  confidential pool note → public L1 Omni asset. Maps to a verified exit burn in
  `ShieldedTransferV2` plus federation L1 peg-out, gated by issuer freeze rules and any
  active `DisclosurePolicy` capability required for the property or request.
- **`approve_encrypted(spender_pk, allowance_commitment, expiry_epoch)` /
  `transfer_from_encrypted(...)`** — encrypted spending allowances. The allowance is a
  Pedersen commitment `C_allow = a * H_asset + r_a * G` with a 64-bit Bulletproof
  proving `a >= 0` and spend deductions proving remaining allowance non-negativity,
  enabling delegated wallets, vaults, DEX relays, and escrow agents to act within
  bounded confidential limits without revealing plaintext balances.

#### 2.4.3 Operator Attestation Receipts (Guix-Backed, Enclave-Free)
Federation signers and BitVM watchers publish verifiable **Operator Attestation
Receipts** as first-class records in the pool accounting trail, giving clients
cryptographic evidence of the exact software state running on each operator without
relying on hardware enclaves:
```
OperatorAttestationReceipt:
  (operator_id, pool_id, epoch, git_commit, guix_manifest_hash,
   binary_sha256, guix_attestation_ref, config_hash, operator_sig)
```
- `binary_sha256` and `guix_attestation_ref` bind the running operator binary to
  independently reproducible Guix builds (`doc/mastercoin/reproducible-build.md`,
  issue #62).
- Receipts are appended to the durable pool transcript and anchored alongside epoch
  `MSC1` state-root checkpoints (mirroring BitVM watcher witness records), so any
  auditor or wallet can verify which audited commit and reproducible binary produced
  each signed epoch.

#### 2.4.4 Force-Exit Invariant (Explicit Guarantee & Disclosed Limits)
The shielded pool adopts an explicit **Force-Exit Invariant** with its boundary
conditions stated upfront rather than implied:
1. **Un-admitted / pre-transfer peg-ins (unilateral L1 exit):** Before a depositor's
   L1 peg-in is admitted and circulated inside the pool, the depositor holds a
   pre-signed, `nLockTime`-gated L1 Omni Type-0 SimpleSend refund transaction capable
   of recovering the deposited property unilaterally if a 2-of-3 operator quorum halts.
2. **Circulated in-pool balances (disclosed limit):** Pre-signed `nLockTime` refunds
   **degrade after the first in-pool transfer**. Once a deposit's backing UTXO is
   co-mingled or swept to serve other peg-outs and notes circulate off-chain, no
   unilateral `nLockTime` transaction covers the post-transfer shielded balance;
   liveness for circulated funds relies on the 2-of-3 federation quorum, constrained
   by ZK solvency proofs (value conservation + Bulletproofs) and L1 `OP_RETURN`
   anti-equivocation anchors.
3. **Operator-sweep mitigation:** To prevent a depositor from both spending a credited
   note in-pool and later broadcasting a matured pre-signed refund on L1, the
   federation enforces a strict admission/sweep schedule: a peg-in UTXO is swept into
   the rotating federation reserve strictly before its `nLockTime` height (invalidating
   the stale refund), and operators halt new admissions if sweep confirmation lags
   behind the safety window. Reducing post-transfer federation custody further is the
   explicit role of BitVM optimistic bridge exits (`BITVM-BRIDGE.md`,
   `BITVM-WATCHER-DESIGN.md`), not of `nLockTime` refunds.

---

## 3. Layering Original Mastercoin Whitepaper Features

All four flagship features from J.R. Willett's original Mastercoin whitepaper layer
directly on top of the v2 Note + Nullifier + Multi-Asset + Multi-Input foundation with
**zero L1 consensus changes**:

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Whitepaper Application Layer (off-chain / shielded pool transitions)   │
│  ┌────────────────┐ ┌────────────────┐ ┌──────────────┐ ┌────────────┐  │
│  │ Savings / Rate │ │ Smart          │ │ Atomic       │ │ Bets /     │  │
│  │ Limited Vaults │ │ Properties     │ │ Shielded DEX │ │ CFDs (DLC) │  │
│  └───────┬────────┘ └───────┬────────┘ └──────┬───────┘ └─────┬──────┘  │
├──────────┴──────────────────┴─────────────────┴───────────────┴─────────┤
│  Mastercoin Privacy Foundation v2                                       │
│  • Multi-Input ShieldedTransferV2 + 64-bit Bulletproofs (688 B/out)     │
│  • Confidential Asset Generators H_asset + Stealth Envelopes / ViewKey  │
│  • Durable Transcript WAL + Quorum Attestations + 48-byte L1 Anchors    │
├─────────────────────────────────────────────────────────────────────────┤
│  Unmodified Omni Core / Bitcoin L1                                      │
│  • Standard Type-0 SimpleSend pegs (2-of-3 P2SH)                        │
│  • Per-deposit nLockTime pre-signed Omni refunds (unilateral exit)      │
│  • 48-byte OP_RETURN state-root checkpoints (<= 83 B relay limit)       │
└─────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Savings / Rate-Limited Wallets (Guardian Vaults)
- **Whitepaper goal**: Protect cold/savings holdings with a per-epoch withdrawal limit
  and a Guardian key that can freeze/recover funds if the spending key is compromised.
- **Shielded design**: Add a **Vault Policy Predicate** to note spending:
  - Spending a Vault note enters a **Pending-Exit Note** locked until `unlock_epoch = current_epoch + D`
    (with an optional per-epoch withdrawal cap).
  - Before `unlock_epoch`, `guardian_pk` can co-sign a **Clawback Transfer** redirecting
    the pending-exit note to a fresh recovery stealth address.
  - After `unlock_epoch`, the owner's normal stealth spend key completes the withdrawal.
  - All amounts remain Pedersen-committed; only the epoch lock / guardian authorization
    is verified by the pool state machine.
  - **As built (M4.1)**: with a pool attached (`SavingsVaultEngine.attach_pool`),
    `create_vault` pegs the deposit in as a real escrow note, and withdrawal
    finalization and guardian clawback settle through `ShieldedTransferV2` — the pool
    consumes the escrow note's nullifier, and the Rust verifier checks value
    conservation plus a 64-bit Bulletproof range proof on every output, so the settled
    amount is cryptographically tied to the escrowed balance. The per-epoch cap itself
    remains an **initiation-time policy check** at withdrawal initiation; it is not
    itself range-proven. With no pool attached, the engine keeps its standalone
    Milestone 3 plaintext state-machine behaviour.

### 3.2 Smart Properties (User-Issued Tokens)
- **Whitepaper goal**: Fixed-supply and managed-supply user currencies with issuer grant,
  revoke, and freeze controls.
- **Shielded design**:
  - **L1-bridged Omni properties**: Any existing Omni property pegs into the unified
    multi-asset shielded pool under `H_{property_id}` via standard Type-0 SimpleSend.
  - **Managed issuance & compliance**: Issuer `issuer_pk` can mint/burn within the pool's
    public supply ledger (`pegged_in / minted / burned`), while L1 `omni_sendfreeze`
    enforcement blocks frozen peg-out destinations without freezing the bridge reserve.
  - **Selective disclosure**: Incoming auditor view keys `(spend_pk, view_sk)` remain
    per-user and read-only.

### 3.3 Distributed Exchange (Atomic Shielded DEX)
- **Whitepaper goal**: Trustless exchange between MSC/BTC and Smart Properties.
- **Shielded design**: **Atomic Multi-Asset Shielded Swaps** directly using `ShieldedTransferV2`:
  - Maker holds Asset A (`v_A * H_A + r_1 * G`) and wants Asset B (`v_B * H_B`).
  - Taker holds Asset B (`v_B * H_B + r_3 * G`) and wants Asset A (`v_A * H_A`).
  - Both construct a **single 2-input, 2+ output `ShieldedTransferV2`**:
    - Input 0 (Maker): spends `v_A` of Asset A.
    - Input 1 (Taker): spends `v_B` of Asset B.
    - Output 0 (to Maker): `v_B` of Asset B (plus optional Asset A change).
    - Output 1 (to Taker): `v_A` of Asset A (plus optional Asset B change).
  - Because `sum(C_in') - sum(C_out) = (r_in - r_out) * G`, the federation verifies
    **atomic settlement** across both assets in one ~3 KB transaction at 0 vB on L1,
    with zero counterparty risk and hidden amounts/identities.
  - Order discovery runs on a separate off-chain Intent/RFQ relay; the federation only
    sees and settles matched atomic transfers.

### 3.4 Bets / Contracts for Difference (Oracle-Attested CFDs)
- **Whitepaper goal**: Price-backed currencies and peer-to-peer bets/CFDs settled by a
  data feed / oracle.
- **Shielded design**: **DLC-Style Conditional Escrow Notes**:
  - **Open**: Long and Short submit a 2-input `ShieldedTransferV2` locking collateral
    into a **Contract Note** whose `contract_hash` commits to `(oracle_pk, contract_id, expiry_epoch, payout_curve_hash, long_view_pk, short_view_pk)`
    under the domain tag `Mastercoin:CFDContract:v2` (strike and collaterals are bound
    through `payout_curve_hash`).
  - **Settle**: After `expiry_epoch`, the Oracle signs `sig_oracle = SchnorrSign(oracle_sk, "Mastercoin:OraclePrice:v1" || contract_id || price_e8)`.
    Either party (or a watchtower) submits a settlement transfer providing `sig_oracle`
    and proving `payout_long + payout_short == collateral` under the committed curve,
    minting fresh shielded stealth notes to Long and Short.
  - **Timeout / Cancel**: A mutual cooperative close — both parties sign
    `close_auth_context = "Mastercoin:CFDCoopClose:v1" || contract_hash || be64(epoch)` —
    unwinds the contract at any epoch, refunding each party exactly their locked
    collateral; the expiry timeout refund (`refund_on_timeout`) remains available if
    the oracle disappears.

---

## 4. Post-Quantum Readiness (Day-One Design)

Mastercoin's privacy layer separates **confidentiality** (which is vulnerable *today* to
"harvest now, decrypt later" attacks) from **soundness & spend authorization** (which
only faces a threat once a cryptographically relevant quantum computer, CRQC, exists).

### 4.1 Immediate Protection: Hybrid PQ Note Envelopes (`env_version = 2`)
All v2 note & memo envelopes wrap the ChaCha20-Poly1305 AEAD key and stealth address
tweak in a **Hybrid PQ KEM combining FIPS 203 ML-KEM-768 + X25519**
([`poc/pq_kem.py`](../../contrib/mastercoin/poc/pq_kem.py)):
```
ss_hybrid = SHA3-256("Mastercoin:HybridKEM:X25519-MLKEM768:v1"
                     || ss_mlkem768 || ss_x25519
                     || ct_mlkem768 || eph_x25519_pk || recipient_x25519_pk)
tweak     = HashScalar("Mastercoin:StealthTweak:v2", ss_hybrid)
```
- **Wire format (block-padded; 1,229 bytes for a one-block memo)**:
  `env_version (1 B = 2) || eph_x25519_pk (32 B) || mlkem768_ct (1,088 B) || nonce (12 B) || padded_aead_ct (N × 80 B + 16 B tag)`.
  The plaintext is zero-padded to a whole number of 80-byte blocks, so the memo length
  is bounded only by its u16 length field (65,535 B) — the earlier fixed 80-byte
  plaintext silently capped memos at 34 B. Envelope length reveals only the memo's
  80-byte block count, never its exact size, and short memos still produce exactly the
  legacy 1,229-byte envelope. Peg-in (`mint_pegin`) mints an `env_version = 2`
  `HybridPQEnvelope` whenever the recipient is a `HybridShieldedAddress`; classical
  `ShieldedAddress` recipients still get `env_version = 1` envelopes.
- **Security property**: Recorded L2 traffic remains confidential unless *both* X25519
  and ML-KEM-768 are broken. Legacy read-only auditor view keys
  `(spend_pk, x25519_sk, mlkem768_dk)` continue to work in the PoC without exposing
  `spend_sk` (with `GET /wallet/audit-key` returning `mlkem768_dk` hex), while the
  production disclosure model replaces permanent static grants with rule-gated,
  revocable, time-boxed capabilities (§2.4.1).
- **X-Wing (`draft-connolly-cfrg-xwing-kem`) interop verification**: The underlying
  FIPS 203 ML-KEM-768, RFC 7748 X25519, SHA3-256, and SHAKE256 primitives in
  `contrib/mastercoin/poc-rs/src/pq_kem.rs` are verified byte-for-byte against the
  official `draft-connolly-cfrg-xwing-kem` known-answer test vectors in
  `contrib/mastercoin/poc-rs/src/xwing_vectors.rs` (issue #307). Mastercoin's
  `env_version = 2` combiner (`Mastercoin:HybridKEM:X25519-MLKEM768:v1`) intentionally
  differs from standard X-Wing in three documented ways — prefix vs. suffix domain
  label (`\.//^\`), explicit inclusion of `mlkem768_ct` in the SHA3-256 combiner input,
  and domain-separated SHA3-256 seed derivation vs. X-Wing's `SHAKE256(sk, 96)` — and
  both the standard X-Wing KATs and the Mastercoin v1 golden vectors are pinned in the
  test suite.

### 4.2 Upgradable Soundness & Spend Auth (`v1/v2 -> v3` In-Pool Migration)
The shielded wire format and note records are explicitly versioned so v1/v2 ship fast
today with compact elliptic-curve proofs (64-bit Bulletproofs + Triptych/ring) while
reserving a clean upgrade path to post-quantum soundness and spend authorization:

| Format Version | Note Encryption | Range / Balance ZK | Membership / Spend Auth | Status |
| --- | --- | --- | --- | --- |
| **v1** (`poc/crypto.py`) | Classical ECDH (96 B) | 40-bit AOS | Linear 1-of-N ring | PoC baseline |
| **v2** (`shielded_v2.rs`, `v2.py`) | **Hybrid ML-KEM-768 + X25519 (1,229 B, block-padded)** | **64-bit Bulletproofs + Confidential Assets** | Multi-input; Triptych $O(\log N)$ for power-of-two anonymity sets ≥ 2, linear ring otherwise | **Active foundation** |
| **v3** *(reserved)* | Hybrid ML-KEM-768 + X25519 | **Hash-based ZK (STARKs)** | **PQ spend auth (ML-DSA / SLH-DSA)** + Poseidon/SHA-3 Merkle | **Pre-CRQC migration target** |

**In-pool migration path (`MIGRATE_V2_TO_V3`)**: Before a CRQC arrives, users spend
their v2 notes inside the pool (proving classical v2 ring/Triptych + Bulletproofs) and
mint v3 PQ-spend-authenticated notes in a single L2 transition—without pegging out to
L1 or exposing balances. Once the migration window closes, the federation freezes legacy
v1/v2 spends so a future CRQC cannot forge classical discrete-log proofs.

### 4.3 L1 Constraint & Bridge Key Hygiene
Bitcoin and Omni Core L1 remain classical ECDSA (`secp256k1`) until Bitcoin itself
soft-forks post-quantum signatures. To minimize L1 quantum exposure on the bridge:
- **Avoid L1 public-key exposure before spend**: P2SH (`2-of-3`) hashes the redeem
  script until first spend; rotating bridge escrow addresses per epoch/deposit avoids
  long-lived revealed public keys on-chain.
- **Minimize key reuse**: Peg-out batching and per-deposit `nLockTime` escrows should
  use fresh change/escrow keys so L1 exposure is strictly bounded to mempool/confirmation
  windows.

---

## 5. Implementation Milestones

- **Milestone 1 (this branch, `feat/mastercoin-privacy-v2`)**:
  - Rebased onto PR #15 (`e827c47c0`: Triptych $O(\log N)$ anonymity sets, shuffled
    epoch batching, and L1 peg-out decorrelation).
  - Wired 64-bit Bulletproofs (`688 B/output`) into `ShieldedTransferV2` in Rust & Python.
  - Added multi-input spends + Confidential Asset generators `H_asset` + `pool_id` binding.
  - Added **FIPS 203 ML-KEM-768 + X25519 Hybrid PQ Envelopes** (`env_version = 2`, 1,229 B
    at M1; block-padded since M4.1 — see §4.1) with PQ read-only auditor view keys.
  - Added native Rust `prove-v2` / `verify-v2` / `bench-v2-multi` / `asset-gen` CLI subcommands.
  - Added the L1 `OP_RETURN` checkpoint codec (40-byte payload at M1; extended to the
    48-byte pool-bound format in M4.1 — see §2.3), durable WAL replay, and
    `GET /checkpoint` + `GET /transcript` HTTP endpoints.
- **Milestone 2 (merged to `main` / `maintained`)**:
  - $O(1)$ decoy rings (`shielded_m2.rs`), Blinded Confidential Asset tags + 1-of-K
    Asset Surjection Proofs (`surjection.rs`), depth-32 incremental Merkle note tree
    (`merkle.rs`, `m2.py`), and multi-asset L1 peg-out decorrelation (`MultiAssetPegoutBatcher`).
- **Milestone 3 (merged to `main` / `maintained`)**:
  - **Savings / Rate-Limited Guardian Vaults** (`poc/vault.py`): per-epoch withdrawal
    caps, timelocked pending exits, and Guardian clawback sweeping to fresh Hybrid PQ
    (`ML-KEM-768 + X25519`) recovery stealth addresses.
  - **Oracle-Attested Bets / CFDs** (`poc/cfd.py`): DLC-style conditional escrow notes
    with Schnorr oracle price attestations, conserved linear payout curves settling into
    Hybrid PQ stealth notes, and oracle-offline timeout refunds.
  - **Split Multi-Process Federation Operator Signers** (`poc/operator_node.py`):
    isolated per-operator HTTP signer daemons (`OperatorSignerServer`) + M-of-N
    `QuorumCoordinator` tolerating 1-of-3 halt and refusing quorum on 2-of-3 halt.
- **Milestone 4 (merged to `main` / `maintained`)**:
  - **Constant-Time Secret Scalar Multiplication** (`poc-rs/src/secp256k1.rs`): branchless
    fixed-256-bit `mul_g_ct` & `scalar_mul_ct` wired into secret blinding and nullifier
    derivation paths (coverage completed in M4.1 below).
  - **Live L1 `OP_RETURN` Checkpoint Anchoring & Anti-Equivocation** (`poc/l1_anchor.py`):
    Bitcoin `OP_RETURN` script carrying the MSC1 checkpoint payload (40-byte payload at
    M4; 48-byte pool-bound payload since M4.1, §2.3), Signet/Regtest JSON-RPC
    broadcaster, and `L1AnchorVerifier` detecting conflicting roots for the same
    `(pool_tag, epoch)` (`EquivocationError`).
  - **Mastercoin-Qt Local Shielded Wallet Proxy** (`poc/qt_proxy.py`): localhost-only,
    Bearer-authenticated JSON daemon exposing Hybrid PQ addresses, read-only PQ auditor
    keys, Savings/Guardian Vault UX, and L1 + quorum checkpoint verification with zero
    `src/qt/` consensus changes.
- **Milestone 4.1 (merged to `maintained`, PR #23)** — wired the code to this document:
  - **Triptych wired into v2/M2 transfers**: kind-tagged per-input proofs; Triptych for
    power-of-two anonymity sets ≥ 2 with the linking tag as nullifier, v1 linear ring
    proof otherwise (§2.2). Pool state roots now commit to the incremental Merkle note
    tree plus a nullifier-set Merkle root (§2.3), and M2 gained a Python pool consumer
    (`poc/m2_pool.py`).
  - **Constant-time coverage completed** (`poc-rs/src/secp256k1.rs`): the fixed-sequence
    Montgomery ladder (`mul_g_ct` / `mul_h_ct` / `scalar_mul_ct`) now covers every
    secret-bearing prover path — Pedersen value/blinding commitments, v1 and Triptych
    nullifier derivation, ring-spend / Schnorr / surjection prover nonces and secrets,
    Bulletproof prover commitments and secret-vector MSMs (including the IPA rounds),
    Triptych bit-commitments, polynomial sums and masks, and v2/M2 transfer deltas and
    output blindings. Verifier paths use public data only and remain variable-time.
    **What remains variable-time, honestly**: Fe/Scalar limb-level reduction and
    inversion; Jacobian exceptional-case branches (infinity, equal points);
    hash-to-curve try-and-increment; the `prove_range` secret-bit branch (its nonces
    are constant-time); RNG rejection sampling; and the Python implementation
    (`poc/crypto.py`), which has **no constant-time guarantees at all** (CPython big-int
    arithmetic is inherently variable-time).
  - **PQ envelopes**: peg-in to a `HybridShieldedAddress` mints `env_version = 2`
    envelopes; 80-byte block padding removes the 34-byte memo cap (§4.1);
    `GET /wallet/audit-key` returns the actual `mlkem768_dk` hex.
  - **Vault & CFD settlement through the pool** (§3.1, §3.4): pool-attached vault
    finalization/clawback consume the escrow nullifier via `ShieldedTransferV2`; CFD
    `contract_hash` commits under `Mastercoin:CFDContract:v2`, and cooperative close
    was added alongside the timeout refund. The Qt proxy gained the routes
    `POST /wallet/vault/finalize`, `POST /wallet/vault/clawback`,
    `POST /wallet/cfd/open`, `POST /wallet/cfd/settle`, `POST /wallet/cfd/close`,
    `POST /wallet/epoch/advance`, `GET /wallet/cfds`, and
    `POST /wallet/checkpoint/scan`.
  - **L1 anchoring**: 48-byte pool-bound payload, verifier keyed by `(pool_tag, epoch)`
    with RPC block scanning (`scan_rpc` / `scan_new_blocks`); the checkpoint signing
    context was unified to the actual v2 bytes (§2.3) across code and docstrings, and
    `FederationHTTPServer` serves the v2 endpoints (`GET /v2/status`,
    `GET /v2/checkpoint`, `POST /v2/transfer`) when a v2 pool is attached. The Rust
    `wal.rs` MSC1 codec was aligned to the same 48-byte format.
- **Milestone 5 (merged to `main` / `maintained`)**:
  - **Rust M2 Wire Codec & CLI (`prove-m2`, `verify-m2`, `merkle-root`)** (`poc-rs/src/shielded_m2.rs`, `main.rs`):
    full binary serialization/deserialization for Blinded Confidential Asset transfers,
    caller-supplied `(r_a, r_v)` blindings for exact Hybrid PQ envelope parity, and
    cross-implementation depth-32 Merkle root verification (Rust == Python byte-for-byte).
  - **Shielded DEX Intent/RFQ Matching Relay** (`poc/dex_relay.py`): matches
    complementary Maker/Taker swap intents (MSC ↔ USDT ↔ Smart Properties) and settles
    them atomically in a single **Blinded M2 transfer** with $O(1)$ decoy rings,
    1-of-K Asset Surjection Proofs (hiding both amounts and asset IDs), 64-bit
    Bulletproofs, and Hybrid PQ envelopes (1,229 B for one-block memos) that chain cleanly into subsequent spends.
- **Milestone 6 (merged to `main` / `maintained`, PR #20)**:
  - **Fixed & Managed Smart Properties + Issuer Compliance** (`poc/smart_property.py`):
    completes all four original Mastercoin whitepaper pillars — fixed-supply genesis
    Hybrid PQ minting, Schnorr-authenticated managed Grant/Revoke with auditable supply
    caps, issuer Freeze/Unfreeze at peg-out without freezing the bridge reserve, and
    read-only Hybrid PQ auditor selective disclosure.
  - Extended `.github/workflows/shielded-ci.yml` with `bench-m2` and full M1–M6 discovery.
- **Milestone 8 (PR #26, `feat/mastercoin-m8-xmr-btc-adaptor-swap`) — Trustless XMR ↔ Mastercoin L2 Cross-Curve Adaptor Swaps**:
  - **Phase A Cryptographic Core (`poc/xmr_swap.py`, `test_m8_xmr_swap.py`)**: pure-Python
    RFC 8032 Ed25519 arithmetic, zero modular-wrap `secp256k1 ↔ Ed25519` Cross-Curve DLEQ
    proofs, secp256k1 Schnorr adaptor signatures, and `XMRMastercoinSwapEngine` settling
    any L2 Confidential Asset (BTC/USDT/MSC/Smart Properties) into a Blinded + Hybrid PQ
    stealth note with zero Monero multisig custody and zero forced MSC fees.
  - **Next: Live Bitcoin Signet ↔ Monero Stagenet Execution (Owner: Muse)**:
    1. **BTC L2 peg-in bridge** (2-of-3 P2SH BTC peg + `nLockTime` unilateral refund) or
       direct Bitcoin L1 Taproot/P2WSH lock script;
    2. **Monero `monero-wallet-rpc` wiring** (2-party lock output $S_{\text{lock}} = S_{\text{maker}} + T_{\text{ed}}$,
       confirmation monitoring, and secret $t$ extraction from confirmed Monero spends);
    3. **Rust port** of `xmr_swap.py` into `rust/crates/` / `poc-rs` (constant-time
       Ed25519 + secp256k1 DLEQ/adaptor) + DEX relay swap negotiation;
    4. **Phase B (later)**: bridged $H_{\text{XMR}}$ Confidential Asset inside the shielded
       pool for instant sub-second XMR ↔ BTC ↔ USDT ↔ MSC swaps, Guardian Vaults, and CFDs.
- **PQ-Safe Monero-Style Shielded Subaddresses (`rust/crates/mastercoin-shielded/src/subaddress.rs`)**:
  - **Off-chain unlinkability + `O(1)` scanning + FIPS 203 ML-KEM-768**: eliminates off-chain
    address correlation when sharing receiving addresses across counterparties, invoices, or
    Private Commerce storefronts while keeping a single parent seed, single total balance,
    and single read-only `SubaddressViewKey`.
  - **Deterministic key hierarchy per `(major: u32, minor: u32)`**:
    - `m_i = H("Mastercoin:SubaddrTweak:v1", view_sk, major, minor)`
    - `D_i = spend_pk + m_i * G` (diversified secp256k1 spend key; secret `spend_sk + m_i`)
    - `C_i = view_sk * D_i` (Monero-style diversified view pubkey on prime-order secp256k1)
    - `(mlkem768_ek_i, mlkem768_dk_i) = ML-KEM-768.KeyGen(PRF(view_prf_key, major, minor))`
  - **Universal `msc1...` v2 address format**: `version(0x02) || D_i(33) || C_i(33) || mlkem768_ek_i(1184) || cksum(4)` encoded in Bech32 alphabet under HRP `msc1`.
  - **Envelope v3 (`0x03`)**: `0x03 || R(33 = r * D_i) || masked_key_id(8) || mlkem_ct(1088) || mac(32) || ct(80B-padded)`. Receivers compute `S_classical = view_sk * R` in **1 scalar mul (`O(1)`)**, unmask `key_id(D_i)`, and skip ML-KEM-768 decapsulation completely on non-owned outputs; owned outputs run **1 lazy ML-KEM-768 decapsulation**, auto-expand the account gap limit, and derive `note_sk = spend_sk + m_i + stealth_tweak` directly spendable in Triptych + Bulletproofs + Surjection `ShieldedPool` transfers.
  - **PQ security boundary**: note payload confidentiality (`asset_id`, `amount`, `total_blinding`, `memo`) and stealth `note_pk` derivation are protected against harvest-now-decrypt-later (HNDL) adversaries by FIPS 203 ML-KEM-768; the `O(1)` lookup shortcut (`C_i = view_sk * D_i` and `masked_key_id`) relies on classical secp256k1 hardness (a future CRQC that also obtained a public subaddress could recover `view_sk` to link recipient metadata tags, while still unable to decrypt any payload).
  - **CLI**: `mastercoin-shielded-wallet subaddress` and `mastercoin-shielded-wallet subaddress-verify`.
- **Zero-Knowledge Shielded Adaptor Swaps & Non-Custodial 2-Party In-Pool DEX (`mastercoin-shielded::swap_lock` + `mastercoin-swap::shielded_leg`)**:
  - **All shielded assets supported (`sBTC = 0`, `sMSC = 1`, `sUSDT = 31`, Smart Properties `#N`) with zero plaintext leakage**: unlike the Milestone 8 Python PoC (`XMRSwapSpec`), `ShieldedAdaptorLockM2` (`POST /v2/swap/lock`, `/v2/swap/claim`, `/v2/swap/refund`, `GET /v2/swap/<id>`) binds `T_secp = t * G` directly into a `Mastercoin:Balance:v1` Schnorr adaptor pre-signature (`AdaptorBalancePreSig`) over a full M2 transfer (Triptych decoy rings + 64-bit Bulletproofs + 1-of-K Blinded Asset Surjection + Hybrid-PQ `msc1...` primary or Envelope v3 subaddress outputs), leaking neither `asset_id` nor `amount` to the pool.
  - **Zero-trust Taker verification & disjoint timelocks**: Taker independently verifies all M2 ZK proofs and decrypts their Hybrid-PQ `msc1...` output envelope to check `C_out == amount * H_{asset_id} + blinding * G` before locking XMR/BTC/Omni/LTC; `POST /v2/swap/lock` immediately reserves Maker's canonical Triptych nullifiers in the durable WAL (`WAL_REC_SWAP_LOCK..WAL_REC_EPOCH_ADVANCE`), and `claim` (`epoch < refund_epoch`) vs. `refund` (`epoch >= refund_epoch`) occupy strictly disjoint epoch windows.
  - **All pair combinations (`SwapSession` + `MakerSwapServer` + `mastercoin-swap` CLI)**:
    1. Raw L1 BTC ↔ XMR (`BitcoinTaprootLeg` ↔ `MoneroAdapterLeg`)
    2. L1 Mastercoin / Omni Token (`MSC`, `USDT`, Smart Properties) ↔ XMR (`OmniPropertyLeg` ↔ `MoneroAdapterLeg`, `--omni-property-id`)
    3. Any Shielded Asset (`sBTC = 0`, `sMSC = 1`, `sUSDT = 31`, Smart Properties) ↔ XMR (`ShieldedPoolLeg` ↔ `MoneroAdapterLeg`, `--shielded-pool --shielded-asset-id`)
    4. Cross-layer submarine swaps (`BitcoinTaprootLeg` / `OmniPropertyLeg` / `UtxoTaprootLeg` `LTC` ↔ `ShieldedPoolLeg`) breaking L1 peg-in/peg-out linkability
    5. Non-custodial 2-party in-pool Shielded ↔ Shielded atomic DEX swaps (`execute_2party_shielded_dex_swap` / `mastercoin-swap shielded-dex-swap`: 2-round Schnorr balance aggregation + independent Triptych proofs where neither wallet reveals `note_sk` or blindings).


