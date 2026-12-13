# Phase 4 — Privacy Layer Production-Hardening Security Audit

**Scope:** Mastercoin Privacy Foundation PoC — `contrib/mastercoin/poc-rs/src/`
(`secp256k1.rs`, `shielded.rs`, `shielded_v2.rs`, `shielded_m2.rs`, `triptych.rs`,
`surjection.rs`, `bulletproofs.rs`, `wal.rs`, `pq_kem.rs`) and its Python
orchestration layer (`contrib/mastercoin/poc/`).

**Base:** `maintained` @ `9419824c0` · **Branch:** `feat/phase4-privacy-hardening`
**Roadmap Gate:** `doc/mastercoin/REVIVAL-ROADMAP.md` §Phase 4 (*"Gate:
production-hardening review before any real-funds use."*).
**Method:** Adversarial code review + regression test probes executed directly
against the Rust and Python test suites.

---

## Executive Verdict

The core zero-knowledge constructions (64-bit Bulletproofs IPA, Triptych
$O(\log N)$ ring proofs, 1-of-K Asset Surjection Proofs, Confidential Asset
generators `H_asset`, Hybrid `ML-KEM-768 + X25519` envelopes, and 48-byte
pool-bound `MSC1` checkpoints) are cryptographically sound in isolation.

However, the audit uncovered **one critical protocol-composition vulnerability**
(dual-nullifier double-spend between Triptych and Linear input proofs), **two
high-severity wire-parser hardening bugs** (unbounded `Vec::with_capacity` OOM
allocation bombs and trailing-byte malleability), and **three medium/low
operational hardening gaps** (WAL torn-tail append corruption, plaintext `Debug`
secret leakage, and compiler hygiene).

- **Fixed in this PR:** `P4-F1`, `P4-F2`, `P4-F3` (canonical proof-kind enforcement),
  `P4-F4`, `P4-F5`, `P4-F6` — all pinned with adversarial regression tests.
- **Remaining Pre-Real-Funds Architectural Gates (NOT safe for real funds until closed):**
  `P4-F7` (retire `INPUT_PROOF_KIND_LINEAR` completely in favor of single-nullifier
  Triptych-only fixed rings), `P4-F8` (retire CPython from secret-handling paths and
  graduate to `rust/crates/mastercoin-shielded` with constant-time field/Jacobian
  arithmetic and secret zeroization), and `P4-F9` (L1 reorg-safe `MSC1` anchor
  verification).

---

## Findings Summary

| ID | Severity | Area | Summary | Status |
|---|---|---|---|---|
| **P4-F3** | **Critical** | `shielded_v2.rs`, `shielded_m2.rs` | `InputProofV2::Linear` accepted on power-of-two rings alongside `Triptych`, allowing dual-nullifier (`I = sk·H_p(P)` vs `J = sk⁻¹·U`) double-spends of the same note | **Mitigated in this PR** (canonical proof-kind enforced); full retirement tracked in `P4-F7` |
| **P4-F1** | **High** | `shielded.rs`, `shielded_v2.rs`, `shielded_m2.rs` | Unbounded `Vec::with_capacity` from untrusted `u16`/`u32` lengths + unchecked `pos + n` addition in `Cursor::read_exact` (OOM abort / DoS) | **Fixed in this PR** |
| **P4-F2** | **High** | `shielded.rs`, `shielded_v2.rs`, `shielded_m2.rs` | Deserializers never verify `cur.pos == data.len()`, permitting trailing-byte wire malleability | **Fixed in this PR** |
| **P4-F4** | **Medium** | `wal.rs` | Appending after a crash-induced torn tail without truncating permanently corrupts the WAL; `payload.len() as u32` lacks upper-bound check | **Fixed in this PR** (`recover_wal_truncate` + `MAX_WAL_RECORD_LEN`) |
| **P4-F5** | **Medium** | `shielded_v2.rs`, `shielded_m2.rs` | Secret-bearing witness structs (`InputWitnessV2`, `OutputSpecV2`, `DecoyInputWitnessM2`, `BlindedOutputSpecM2`) derive plaintext `Debug` | **Fixed in this PR** (redacted `Debug`) |
| **P4-F6** | **Low** | `poc-rs/src/*` | 7 compiler warnings in `poc-rs` test/release builds | **Fixed in this PR** (0 warnings) |
| **P4-F7** | **Critical (Gate)** | `shielded_v2.rs`, `shielded_m2.rs`, `triptych.rs`, `v2.py`, `m2_pool.py` | Cross-ring-size dual-nullifier attack + Triptych weak Fiat-Shamir: unconditionally retired `InputProofV2::Linear` on **both** `verify_transfer_v2` (with deterministic NUMS padding for non-power-of-two prefix rings) and `verify_transfer_m2`; bound full ring `(C_i, P_i)` points into `Mastercoin:Triptych:x:v2` and into `ShieldedTransferM2::digest` / `ShieldedTransferV2::digest` | **Closed** |
| **P4-F8** | **High (Gate)** | `rust/crates/mastercoin-shielded` | Graduated audited shielded engine into zero-dependency workspace crate `rust/crates/mastercoin-shielded` with volatile `Drop` zeroization (`zeroize.rs`), branchless constant-time `Fe`/`JacPoint::add_ct`/`double_ct`, and production Rust `OperatorSignerServer` + `QuorumCoordinator` retiring CPython from live secret paths | **Closed** |
| **P4-F9** | **Medium (Gate)** | `l1_anchor.py` | `L1AnchorVerifier` tracks active-chain `block_hashes`, rolls back orphaned blocks via `rollback_to_height` in `scan_new_blocks`, and enforces `min_confirmations` finality depth | **Closed** |

---

## Detailed Findings & Remediations

### P4-F3 & P4-F7 — Critical — Dual-Nullifier Double-Spend via `InputProofV2` Kind Switching
- **Location:** `shielded_v2.rs:557–563`, `shielded_m2.rs:470–647`, `m2_pool.py:53`.
- **Root Cause:** `InputProofV2` supported two membership proofs with **different nullifier formulas**:
  - `Triptych`: `J = sk⁻¹ · U`
  - `Linear`: `I = sk · H_p(P)`
  During verification, `InputProofV2::Linear(rp)` was accepted alongside `Triptych`, allowing a malicious prover to spend the same note twice (either on the same ring size, `P4-F3`, or across power-of-two vs non-power-of-two ring sizes, `P4-F7`).
- **Fix (CLOSED):**
  - `prove_transfer_v2` and `verify_transfer_v2` **unconditionally retire `InputProofV2::Linear`** (deterministic nothing-up-my-sleeve padding to the next power of two ≥ 2 handles non-power-of-two prefix rings under Triptych), and `MultiAssetShieldedPool.submit_transfer_v2` enforces `INPUT_PROOF_KIND_TRIPTYCH` on the Python boundary too.
  - `prove_transfer_m2` and `verify_transfer_m2` **unconditionally retire `InputProofV2::Linear`** and mandate power-of-two decoy rings ≥ 2 (`ShieldedPoolM2` enforces the same invariant on construction), guaranteeing a single canonical nullifier `J = sk⁻¹ · U` across all v2 and M2 spends.
  - `triptych.rs` hashes every ring point `(C_i, P_i)` into the Fiat-Shamir challenge (`Mastercoin:Triptych:x:v2`), and both `ShieldedTransferM2::digest` and `ShieldedTransferV2::digest` bind all referenced ring note commitments and pubkeys `(C_i, P_i)`, closing rogue-note weak-Fiat-Shamir forgeries.

### P4-F1 — High — Unbounded `Vec::with_capacity` OOM Bombs & `Cursor::read_exact` Overflow
- **Location:** `shielded.rs:80,133,159`, `shielded_v2.rs:159,309,326,334,637`, `shielded_m2.rs:94,214,217,234,256,307`.
- **Fix (CLOSED):** `Cursor::read_exact` uses `saturating_sub`; explicit DoS bounds (`MAX_WIRE_INPUTS = 256`, `MAX_WIRE_OUTPUTS = 256`, `MAX_WIRE_EXITS = 256`, `MAX_WIRE_RING_SIZE = 65_536`, `MAX_WIRE_ENVELOPE_BYTES = 131_072`, `MAX_WIRE_RANGE_BITS = 64`) and remaining-byte capacity caps enforced before allocation.

### P4-F2 — High — Trailing-Byte Wire Malleability
- **Fix (CLOSED):** Added `Cursor::finish()` enforcing exact buffer consumption (`cur.pos == data.len()`) on all wire deserializers.

### P4-F4 — Medium — WAL Torn-Tail Append Corruption & Length Truncation
- **Fix (CLOSED):** Added `MAX_WAL_RECORD_LEN = 16 * 1024 * 1024` check in `append_wal_record` and `recover_wal_truncate(path)` which replays valid frames, truncates any torn tail via `set_len` + `sync_all()`, and allows safe subsequent appends.

### P4-F5 — Medium — Plaintext Secret Leakage via Derived `Debug`
- **Fix (CLOSED):** Implemented manual redacted `fmt::Debug` (`[redacted]`) for `InputWitnessV2`, `OutputSpecV2`, `DecoyInputWitnessM2`, and `BlindedOutputSpecM2`.

### P4-F6 — Low — Compiler Warnings in `poc-rs`
- **Fix (CLOSED):** Cleared all 7 warnings in `poc-rs` (**0 warnings**).

### P4-F8 — High — Graduation to `rust/crates/mastercoin-shielded`, CT Field/Jacobian, Zeroization & Rust Operator Daemon
- **Location:** `rust/crates/mastercoin-shielded/`.
- **Fix (CLOSED):**
  - Graduated the audited shielded engine into the main zero-dependency Rust workspace (`rust/crates/mastercoin-shielded`).
  - Added volatile memory scrubbing (`zeroize.rs`: `zeroize_bytes`, `zeroize_u64s`, `SecretBytes`, `SecretScalar` with `Drop` wiping + `compiler_fence(Ordering::SeqCst)` + `ct_eq_bytes`).
  - Hardened `secp256k1.rs` with branchless constant-time `Fe::add`/`sub`/`neg` and branchless complete `JacPoint::add_ct`/`double_ct` wired into `mul_g_ct` and `scalar_mul_ct`.
  - Replaced CPython operator secret handling with production Rust `OperatorSignerServer`, `QuorumCoordinator`, and `mastercoin-shielded-operator` binary.

### P4-F9 — Medium — Bitcoin L1 Reorg Safety in `L1AnchorVerifier`
- **Location:** `contrib/mastercoin/poc/l1_anchor.py`.
- **Fix (CLOSED):** Added `block_hash` tracking per height, `rollback_to_height(height)` pruning orphaned anchors, automatic fork-point rewind in `scan_new_blocks`, and `min_confirmations` finality checks in `verify_checkpoint_matches_l1` (pinned by `test_p4_f9_reorg_rollback_and_finality_depth`).

---

## Phase 4 Production-Hardening Gate Status

**All 9 audit findings (`P4-F1`–`P4-F9`) are CLOSED** and pinned with adversarial regression tests across `rust/crates/mastercoin-shielded`, `contrib/mastercoin/poc-rs`, and `contrib/mastercoin/poc`.
