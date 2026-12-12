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
| **P4-F7** | **Critical (Gate)** | Protocol / Pool | Cross-ring-size dual-nullifier attack: a note spent once in a power-of-two ring (`J`) and once in a non-power-of-two ring (`I`) still yields two distinct nullifiers until `Linear` is retired | **Open Gate** (required before real funds) |
| **P4-F8** | **High (Gate)** | Custody / CT | CPython operator/wallet daemons have no constant-time guarantees; `secp256k1.rs` Fe/Scalar reduction, inversion, Jacobian exceptional branches, and secret zeroization remain PoC-grade | **Open Gate** (graduate to `rust/crates/mastercoin-shielded`) |
| **P4-F9** | **Medium (Gate)** | L1 Anchoring | `L1AnchorVerifier` must distinguish Bitcoin L1 chain reorganizations from operator equivocation | **Open Gate** (required before real funds) |

---

## Detailed Findings & Remediations

### P4-F3 — Critical — Dual-Nullifier Double-Spend via `InputProofV2` Kind Switching
- **Location:** `shielded_v2.rs:557–563`, `shielded_m2.rs:582–588`.
- **Root Cause:** `InputProofV2` supports two membership proofs with **different nullifier formulas**:
  - `Triptych`: `J = sk⁻¹ · U`
  - `Linear`: `I = sk · H_p(P)`
  During verification, `InputProofV2::Linear(rp)` was accepted unconditionally even when `triptych_depth(ring.len()).is_some()`. A malicious prover owning a note in a standard 16-note M2 decoy ring could spend the note once with `Triptych` (recording `J`) and a second time with `Linear` (recording `I ≠ J`), bypassing the spent-nullifier set.
- **Immediate Fix (this PR):** `verify_transfer_v2` and `verify_transfer_m2` now reject `InputProofV2::Linear` whenever `triptych_depth(ring.len()).is_some()`, enforcing canonical proof-kind selection per ring size.
- **Remaining Architectural Gate (`P4-F7`):** Because `ShieldedTransferV2` allows arbitrary prefix `ring_size` (and `ShieldedTransferM2` allows arbitrary decoy ring sizes), an attacker could still spend once with `ring_size = 16` (`Triptych`, nullifier `J`) and once with `ring_size = 15` (`Linear`, nullifier `I`). **Before any real-funds deployment**, the pool must enforce a **single nullifier derivation** across all spends by retiring `INPUT_PROOF_KIND_LINEAR` and requiring fixed power-of-two Triptych rings (e.g., `ring_size == 16` or `32`).

### P4-F1 — High — Unbounded `Vec::with_capacity` OOM Bombs & `Cursor::read_exact` Overflow
- **Location:** `shielded.rs:80,133,159`, `shielded_v2.rs:159,309,326,334,637`, `shielded_m2.rs:94,214,217,234,256,307`.
- **Root Cause:** Wire deserializers read attacker-controlled `u16`/`u32` counts (e.g. `RingProof::deserialize` reading `n: u32`) and passed them directly to `Vec::with_capacity(n)`. A 36-byte input with `n = 0xFFFF_FFFF` triggered a ~256 GB allocation abort. `Cursor::read_exact` also computed `self.pos + n > self.data.len()` without checked/saturating arithmetic.
- **Fix (this PR):**
  - `Cursor::read_exact` now uses `self.data.len().saturating_sub(self.pos) < n`.
  - Enforced explicit DoS bounds (`MAX_WIRE_INPUTS = 256`, `MAX_WIRE_OUTPUTS = 256`, `MAX_WIRE_EXITS = 256`, `MAX_WIRE_RING_SIZE = 65_536`, `MAX_WIRE_ENVELOPE_BYTES = 131_072`, `MAX_WIRE_RANGE_BITS = 64`) and capped `Vec::with_capacity` against remaining input bytes before reading.

### P4-F2 — High — Trailing-Byte Wire Malleability
- **Location:** `RangeProof::deserialize`, `RingProof::deserialize`, `SchnorrProof::deserialize`, `ShieldedOutputV2::deserialize`, `ShieldedTransferV2::deserialize`, `ShieldedTransferM2::deserialize`.
- **Root Cause:** Deserializers returned `Ok(...)` without verifying `cur.pos == data.len()`. Appending arbitrary trailing bytes produced a distinct byte string that deserialized to an identical transfer.
- **Fix (this PR):** Added `Cursor::finish()` enforcing exact buffer consumption (`cur.pos == data.len()`) on all wire deserializers.

### P4-F4 — Medium — WAL Torn-Tail Append Corruption & Length Truncation
- **Location:** `wal.rs:77–130`.
- **Root Cause:** `replay_wal` detected incomplete trailing crash frames and returned `truncated_tail_bytes`, but provided no truncation helper before resuming `append_wal_record`. Appending after a torn tail left corrupt bytes mid-file, breaking subsequent replays. `payload.len() as u32` also lacked an upper bound.
- **Fix (this PR):** Added `MAX_WAL_RECORD_LEN = 16 * 1024 * 1024` check in `append_wal_record` and added `recover_wal_truncate(path)` which replays valid frames, truncates any torn tail via `set_len(valid_end)` + `sync_all()`, and allows safe subsequent appends.

### P4-F5 — Medium — Plaintext Secret Leakage via Derived `Debug`
- **Location:** `shielded_v2.rs:125,136`, `shielded_m2.rs:61,71`.
- **Root Cause:** `InputWitnessV2`, `OutputSpecV2`, `DecoyInputWitnessM2`, and `BlindedOutputSpecM2` derived `Debug`, printing raw `note_sk`, `blinding`, `r_a`, and `r_v` scalars.
- **Fix (this PR):** Implemented manual redacted `fmt::Debug` for all four witness structs (printing `[redacted]` for secret scalars), matching `xmr_swap.rs`.

### P4-F6 — Low — Compiler Warnings in `poc-rs`
- **Fix (this PR):** Removed unused imports, redundant `mut` bindings, and dead-code warnings so `poc-rs` compiles cleanly with 0 warnings.

---

## Remaining Gate Checklist Before Real-Funds Use

To move Phase 4 from **PoC** to **Production Real-Funds Ready**:
1. **[P4-F7] Single-Nullifier Triptych-Only Pool:** Retire `INPUT_PROOF_KIND_LINEAR` and mandate fixed power-of-two decoy rings (e.g., 16 or 32) so every note has exactly one canonical nullifier `J = sk⁻¹ · U`.
2. **[P4-F8] Rust Production Crate (`rust/crates/mastercoin-shielded`):** Graduate the audited Rust engine out of `contrib/mastercoin/poc-rs` into the main `rust/` workspace, replace CPython operator/wallet secret handling with Rust daemons, implement constant-time field reduction/inversion + complete Jacobian addition, and add explicit secret zeroization (`Drop`).
3. **[P4-F9] Reorg-Safe L1 Anchoring:** Make `L1AnchorVerifier` reorg-aware (confirmations depth + rollback on orphaned blocks) before mainnet `MSC1` anchoring.
