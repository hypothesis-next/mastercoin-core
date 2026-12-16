# Mastercoin Shielded Layer — Proof of Concept Measurements

> **Status:** Experimental prototype on regtest (`prototype/mastercoin-shielded-poc`).
> **Not for mainnet use.** No consensus, wallet, or key-handling code in `src/` was modified.
>
> **Status note (16 Dec 2026):** the 2-of-3 federation shielded pool described here is **signet/prototype-only** and is not a mainnet path. For Mastercoin-native assets, the approved direction is a consensus-enforced pool that every Mastercoin node verifies, held by protocol rules rather than keys (design only, not built, off until an approved activation height): [design/SHIELDED-CONSENSUS-POOL.md](design/SHIELDED-CONSENSUS-POOL.md).

This document records empirical measurements from running the "Smallest proof of concept" specified in `doc/mastercoin/LAYER-NOTE.md` (PR #12) against a compiled `omnicored` binary on `regtest`, including a second independent implementation in Rust (`contrib/mastercoin/poc-rs`) that cross-verifies every proof and replays the pool transcript to the same state root.

## Components Built

All prototype code lives outside `src/` under `contrib/mastercoin/`:

- `contrib/mastercoin/poc/crypto.py` — Zero-trusted-setup shielded pool statement over `secp256k1` (Python):
  - Pedersen value commitments (`C = v*H + r*G`)
  - 40-bit AOS 1-of-2 ring range proofs (`0 <= v < 2^40`)
  - 1-of-N linkable ring spend proof simultaneously proving membership in the note list, re-randomized value commitment (`C_in' - C_k = delta*G`), spend authorization (`P_k = sk_k*G`), and deterministic key-image nullifier (`I = sk_k * H_p(P_k)`)
  - Schnorr value-conservation proof (`C_in' - (sum(C_out) + v_exit*H) = dr*G`)
  - Stealth one-time note keys + ChaCha20-Poly1305 encrypted note envelopes with read-only incoming auditor view keys
- `contrib/mastercoin/poc-rs/` — **Zero-dependency Rust implementation** (`mastercoin-shielded`) implementing the exact same `secp256k1`, SHA-256, Pedersen/range/ring/Schnorr wire format and stateless pool transcript replayer (`replay-pool`, `bench`, `generator-h`).
- `contrib/mastercoin/poc/bridge.py` — 3-operator 2-of-3 P2SH Omni multisig bridge, federation pool state machine, issuer freeze enforcement, timelocked per-deposit pre-signed Omni refund builder, binary transcript export, and Python stateless replayer.
- `contrib/mastercoin/poc/wallet.py` — Seed-derived wallet (`ShieldedWallet`) with online incremental scan and offline full-history rescan, plus read-only `AuditorScanner`.
- `contrib/mastercoin/poc/run_poc.py` & `test_poc.py` — Automated regtest runner and unit tests.

## How to Reproduce

```bash
# 1. Build and test the zero-dependency Rust prover/verifier
(cd contrib/mastercoin/poc-rs && cargo test --release && cargo build --release)

# 2. Run Python unit tests
python3 -m unittest contrib/mastercoin/poc/test_poc.py -v

# 3. Run full regtest PoC (automatically invokes Rust cross-verification if built)
python3 -m contrib.mastercoin.poc.run_poc --omnicored ./src/omnicored
```

## Measured Results vs. `LAYER-NOTE.md` Hypotheses

### 1. Virtual Size (vB) and Fees

| Operation | Hypothesis (`LAYER-NOTE.md`) | Measured (regtest `omnicored`) | 2 sat/vB | 20 sat/vB | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| Peg-in (Omni Simple Send -> 2-of-3 P2SH) | 172 vB (P2WPKH) | **401 vB** | 802 sat | 8,020 sat | Legacy P2PKH (2 inputs: grant dust + funding, 3 outputs). Witness inputs remain disabled on `maintained` mainnet. |
| In-pool shielded transfer (x10) | 0 vB | **0 vB** | 0 sat | 0 sat | Unpublished federation state transition; no Bitcoin tx created. |
| Peg-out (2-of-3 P2SH -> Bob P2PKH) | 172 vB (P2WPKH) | **400 vB** | 800 sat | 8,000 sat | 1 P2SH 2-of-3 multisig input + `OP_RETURN` + reference + bridge change. |
| Pre-signed timelocked refund (2-of-3 P2SH -> Alice P2PKH) | — | **400 vB** | 800 sat | 8,000 sat | `nLockTime`-locked Omni simple send, broadcast unilaterally with 2 of 3 operators halted. |
| 610-byte `OP_RETURN` carrier tx | 736 vB (P2TR) | **816 vB** (P2PKH) | 1,632 sat | 16,320 sat | +80 vB over P2TR hypothesis due to P2PKH input/change. **Rejected** by `omnicored` default mempool policy (`scriptpubkey`, `MAX_OP_RETURN_RELAY = 83`). |

**Key takeaway:** Using legacy P2PKH/P2SH (required while witness inputs are unactivated on mainnet) makes each peg ~2.3x larger than the 172 vB P2WPKH estimate (~400 vB each way). Amortizing across 10 in-pool transfers at 0 vB each brings the session average to **80.1 vB/transfer** (vs. ~257–401 vB per direct on-chain Omni send).

### 2. Python vs. Rust Performance & Cross-Implementation Replay

| Metric | Python (`poc/crypto.py`) | Rust (`poc-rs`, release) | Speedup |
| --- | ---: | ---: | ---: |
| Prove time (ring size N=19) | 1,146.9 ms | **49.3 ms** | **~23.3x** |
| Verify time (ring size N=19) | 1,366.4 ms | **55.1 ms** | **~24.8x** |
| Full pool replay (11 proofs, 21 notes, 11 nullifiers) | ~13,000 ms | **520.6 ms** | **~25x** |
| Serialized proof size (N=1 -> N=19) | 10,966 B -> 12,127 B | 12,079 B (N=19) | Wire-identical |
| Pedersen generator `H` | `02ef0e4f...836d7a268` | `02ef0e4f...836d7a268` | Exact match |
| Replayed final `state_root` | `32a58f90...fa760b0` | `32a58f90...fa760b0` | **Exact match** |

Additional wallet/pool measurements:
- **Online receiver latency (submit -> spendable, Python, tx 1..8):** 1,052 ms – 1,803 ms.
- **Offline receiver catch-up (full rescan from genesis, 21 notes):** 202.4 ms.
- **Double-spend replay check:** Rejected (`Double-spend rejected: nullifier already spent`).
- **Auditor view key:** Decrypted all 10 incoming notes to Bob (`28.50000000` total received) without holding `spend_sk`.

### 3. Issuer Freeze Enforcement (Without Freezing the Bridge)

- Issuer enabled freezing (`omni_sendenablefreezing`) and froze a target address on-chain (`omni_sendfreeze`, `valid: true`).
- When Alice attempted a peg-out to that frozen address, the bridge checked on-chain Omni freeze state and refused the peg-out (`Peg-out refused: destination Omni address ... is frozen by issuer`).
- The 2-of-3 bridge reserve address itself remained unfrozen.

### 4. Failure Mode: 2-of-3 Operator Halt & Unilateral Pre-Signed Refund

With `op2` and `op3` halted (`1/3` operators online, quorum = `2`):

1. **Pooled bridge peg-out:** Failed (`Peg-out signing incomplete: 1/2 operators signed; 2-of-3 bridge reserve cannot move`). Pooled reserve stayed untouched (`reserve_moved: false`).
2. **Pre-signed timelocked refund (before `nLockTime`):** Rejected by `omnicored` with `non-final`.
3. **Pre-signed timelocked refund (after `nLockTime`, operators still halted):** Accepted and confirmed by `omnicored` (`400 vB`) with **zero operator cooperation**, returning `10.00000000` test tokens directly to Alice's Omni address.

This directly answers the failure test in `LAYER-NOTE.md`: a pooled 2-of-3 bridge freezes on operator halt, whereas a per-deposit `nLockTime` pre-signed Omni simple send is accepted by unmodified Omni Core and recovers funds unilaterally once the timelock matures.

### 5. Live Rust Verifier & Hardened HTTP Federation Daemon

- `contrib/mastercoin/poc/bridge.py` auto-discovers `poc-rs/target/release/mastercoin-shielded` and invokes `verify-tx` for live proof verification (~55 ms/tx vs. ~1,250 ms/tx in Python).
- `contrib/mastercoin/poc/server.py` wraps `FederationPool` in a localhost HTTP JSON API (`GET /status`, `GET /notes?since=`, `POST /transfer`, `POST /pegout`) with Bearer-token client authentication (no default credentials) and per-client token-bucket rate limiting.
- Verified end-to-end in `contrib/mastercoin/poc/test_http_daemon.py` (401 on bad token, remote Alice/Bob wallet sync, live Rust verification, and remote read-only auditor view-key decryption).

### 6. Pure-Rust 64-Bit Bulletproofs Range Proof (`poc-rs/src/bulletproofs.rs`)

Implemented a zero-dependency 64-bit Bulletproofs single-value range proof (6 IPA halving rounds, Bünz et al. 2018) over `secp256k1` (`mastercoin-shielded bench-bp`):

| Range Proof | Range | Single Output Size | Two Outputs Size | Rust Prove | Rust Verify | Trusted Setup |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 40-bit AOS 1-of-2 bit-decomposition | `2^40 - 1` | 5,162 B | 10,324 B | ~20 ms | ~22 ms | None |
| **64-bit Bulletproofs (IPA)** | **`2^64 - 1`** | **688 B** | **1,376 B** | **114.1 ms** | **21.7 ms** | **None** |

Bulletproofs cuts range-proof size by **7.5x** while upgrading from 40-bit to full 64-bit range with zero trusted setup and 21.7 ms verification.

### 7. Privacy Hardening: Fixed-Arity Bulletproofs v2 & Shuffled Epoch Batching

- **Fixed 2-output arity + fixed 96-byte envelopes (`ShieldedTransferV2`, `mastercoin-shielded bench-v2 19`):**
  - Every in-pool transfer emits exactly 2 outputs (zero-value dummy stealth note to self when there is no change) with fixed-size 96-byte encrypted envelopes and 688-byte 64-bit Bulletproofs.
  - Measured at ring size `N = 19`: **3,087 bytes** total transfer size (down **~3.9x** from 12,079 B in v1), **247.2 ms prove**, **59.2 ms verify**, `uniform_size_with_dummy_padding: true`.
- **Shuffled epoch batching (`stage_transfer` / `flush_epoch`, `POST /epoch/submit` & `POST /epoch/flush`):**
  - Transfers are verified and staged in an epoch buffer (rejecting intra-epoch double-spends before flush).
  - On epoch flush, both transfer order and all output notes across the batch are cryptographically shuffled (`secrets.SystemRandom`) before committing to the note list, breaking submission-order and timing correlation.
  - Verified in `contrib/mastercoin/poc/test_http_daemon.py` (fixed 2-output sweep + reverse transfer in the same epoch, intra-epoch double-spend rejection, shuffled 4-note commit, exact balance conservation).

### 8. `O(log N)` Anonymity Set (Triptych) & L1 Peg-Out Decorrelation

- **Zero-dependency Triptych `O(log N)` linkable membership proof (`poc-rs/src/triptych.rs`):**
  Proves spend authorization (`P_l = sk*G`), deterministic linking tag (`U = sk*J`), and value-commitment tie (`C_in' - C_l = delta*G`) at the same secret leaf `l` in `(4 + 3*log2(N))` points + `(4 + log2(N))` scalars, with zero trusted setup:

| Anonymity Set `N` (`2^d`) | Triptych Proof | Linear Ring (`O(N)`) | Compression | Rust Prove | Rust Verify | Est. Full V3 Tx (Triptych + 2x BP64) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 (`d=6`) | **1,047 B** | 4,132 B | **3.95x** | 85.3 ms | 24.7 ms | **2,882 B** |
| 256 (`d=8`) | **1,309 B** | 16,420 B | **12.54x** | 375.0 ms | 84.2 ms | **3,144 B** |
| 1,024 (`d=10`) | **1,571 B** | 65,572 B | **41.74x** | 1,781.9 ms | 319.3 ms | **3,406 B** |

- **L1 Peg-Out Decorrelation (`stage_pegout` / `flush_pegout_round`, `POST /pegout/stage` & `POST /pegout/flush`):**
  - Enforces standard fixed exit denominations (`1`, `5`, `10`, `50` tokens) so unique peg-out amounts cannot be matched to peg-ins on Bitcoin L1 (non-standard amounts rejected with HTTP `400`).
  - Enforces minimum batch size (`min_batch_size >= 2`) and cryptographically shuffles exit order across each round before broadcasting.
  - Verified in `contrib/mastercoin/poc/test_http_daemon.py::test_l1_pegout_decorrelation_and_batch_round`.

## Known Prototype Limitations & Next Steps

1. **Post-Quantum migration path:** The current PoC relies on `secp256k1` ECDLP (not quantum-safe against Shor's algorithm, though SHA-256 and ChaCha20-Poly1305 retain ~128-bit PQ security and Pedersen commitments are information-theoretically hiding). Stopping Harvest-Now-Decrypt-Later requires Hybrid ML-KEM-768 + ECDH note envelopes; full PQ soundness requires a transparent hash-based zk-STARK over a hash Merkle tree.
2. **Signet / Testnet:** `run_poc.py` runs against a local `regtest` `omnicored`; running against signet/testnet requires only RPC credentials and funded test addresses.



