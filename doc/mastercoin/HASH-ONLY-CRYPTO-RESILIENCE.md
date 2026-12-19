# Post-Algebraic & Hash-Only Cryptographic Resilience

**Status:** Normative Threat Model, Migration Playbook & PR-1 Implementation Specification (`main` — issue #271).  
**Companion specs:** [QSB-ADOPTION.md](QSB-ADOPTION.md), [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md), [DESKTOP-AND-QUANTUM-GUIDE.md](DESKTOP-AND-QUANTUM-GUIDE.md).

---

## 1. Threat Hierarchy: Beyond ECC, RSA, and Structured Lattices

Most post-quantum roadmaps assume only Shor's algorithm against elliptic-curve (`secp256k1`, `Ed25519`, `X25519`) and integer-factorization (`RSA`) groups while trusting structured module-lattice problems (`ML-KEM`, `ML-DSA`) indefinitely. Mastercoin Core adopts a stricter **four-tier cryptographic survival model**:

| Tier | Adversary Capability | Broken Assumptions | Surviving Primitives |
| --- | --- | --- | --- |
| **Tier 0** *(Today)* | Classical polynomial-time compute | Weak PRNGs, nonce reuse, timing leaks | `secp256k1`, `X25519`, `ML-KEM-768`, `SHA-256`, `SHA-3`/`SHAKE256`, `RIPEMD-160` |
| **Tier 1** *(Slow ECC Break — hours/days per key)* | Early CRQC or sub-exponential ECC advance | Exposed raw ECC public keys at rest (`P2TR`, reused `P2PKH`/`P2SH`, static stealth keys) | Single-use `HASH160`/`SHA-256` UTXOs (`10`-min mempool window < break time), `QSB`, `ML-KEM-768`, symmetric hashes |
| **Tier 2** *(Fast ECC Break — seconds/minutes per key)* | Mature Shor CRQC | **All** ECDSA/Schnorr signatures (including in-flight mempool spends) and **Pedersen commitment computational binding** (`log_G(H)`) | `QSB` (`HORS`), `ML-KEM-768`, `SLH-DSA`/WOTS+-Merkle, STARKs, symmetric hashes, Pedersen *hiding* (unconditional) |
| **Tier 3** *(Post-Algebraic — ECC + RSA + Lattice Failure)* | Simultaneous CRQC + algebraic lattice cryptanalysis | `secp256k1`, `Ed25519`, `X25519`, `RSA`, **and** `ML-KEM` / `ML-DSA` | **Cryptographic hashes & symmetric primitives only:** `SHA-256`, `HMAC-SHA256`, `SHA-3`/`SHAKE256`, `RIPEMD-160`, `QSB`, `WOTS+`/`SLH-DSA`, STARKs, PSK-mixed envelopes |

**Core design principle:** Unstructured cryptographic hash functions (`SHA-256`, `SHA-3`/`SHAKE256`) possess no hidden abelian group or module-lattice ring structure. Even against a fault-tolerant quantum computer, Grover's search yields at most a quadratic $\sqrt{N}$ speedup — leaving 256-bit preimage and MAC keys at **128-bit post-quantum security** and 256-bit collision resistance against classical/BHT bounds well above operational thresholds.

---

## 2. Honest Layer-by-Layer Survival Audit

| Component | Tier 1 (Slow ECC Break) | Tier 2 (Fast ECC Break) | Tier 3 (ECC + Lattice Break) | Required Action / Mitigation |
| --- | --- | --- | --- | --- |
| **Taproot (`P2TR`, `bc1p...`) & reused L1 addresses** | **BROKEN at rest** (raw 32B/33B pubkey sits on-chain) | **BROKEN** | **BROKEN** | Enforce **Strict At-Rest Quantum Hygiene** (`mastercoin-tx --quantum-safe-hygiene`): never park funds in `P2TR` or reuse a spent `vin` address as `change`. |
| **Fresh single-use `P2PKH` / `P2SH` / `P2WPKH` / `P2WSH`** | **SAFE at rest** (`HASH160` / `SHA-256` hides pubkey until spend) | **VULNERABLE in mempool** (pubkey revealed in `scriptSig`/witness) | **VULNERABLE in mempool** | Rotate addresses on every spend today; migrate long-term reserves to `QSB` (`qs1...`) or pre-bind `MCQR` hash-only recovery roots (§3.2). |
| **L1 QSB (`src/omnicore/qsb/`, `qs1...`)** | **SAFE** | **SAFE** | **SAFE (100% hash-based)** | Complete #65 Signet milestone & #118 audit so `QSB_BLOCK` is ready for mainnet activation without delay. |
| **`mastercoin-shielded` note confidentiality (retroactive HNDL)** | **SAFE** (`ML-KEM-768 + X25519`) | **SAFE** (`ML-KEM-768` survives Shor) | **DEGRADES without PSK** (if `ML-KEM-768` also falls) | Mix optional 256-bit symmetric Pre-Shared Key (`psk`) into envelope KDF (`derive_psk_hybrid_key`, §4.1) so peer/co-op traffic remains `HMAC-SHA256` / `SHAKE256`-hard under Tier 3. |
| **`mastercoin-shielded` Pedersen hiding (`C = v*H + r*G`)** | **SAFE** | **SAFE (Unconditional)** | **SAFE (Unconditional)** | Information-theoretically hiding: every candidate value $v'$ has an opening $r'$ for the same point $C$. |
| **`mastercoin-shielded` soundness (Bulletproofs / Triptych binding)** | **SAFE** unless discrete log solved live during epoch | **BROKEN** (knowing $\log_G(H_{\text{asset}})$ forges in-pool supply) | **BROKEN** | Capped at L1 reserve boundary (`src/omnicore/tally.cpp` + issuer `Type 185` freeze). Upgrade pool soundness to **hash-only `shielded v3`** (`SLH-DSA`/WOTS+ + hash commitments + STARKs, §4.2). |
| **L2 Multisig Escrow, Mode A1 DLCs & Adaptor Swaps** | **SAFE at rest** in `P2SH-P2WSH` (`SHA-256` script hash); **Taproot swaps exposed while locked** | **BROKEN** (ECDSA/Schnorr forgery) | **BROKEN** | ENFORCED in `mastercoin-escrow::funding_policy`: escrow/DLC long-lived lock funding must stay in `P2SH-P2WSH` (`3...`); `P2TR` funding is hard-rejected (Tier-1 raw-key-at-rest exposure) unless the loud override flag `--allow-taproot-funding-i-understand-the-quantum-exposure` is explicitly passed; transition long-lived locks to hash-locked / QSB / covenant scripts as L1 activates them. |

---

## 3. L1 & Commerce Protections Shipped on `main` (`mastercoin-wire`, `mastercoin-tx`, `mastercoin-issuer`, `mastercoin-indexer`, `mastercoin-proxy`, `mastercoin-escrow`, `mastercoin-sponsor`)

### 3.1 Strict At-Rest Quantum Hygiene (`mastercoin-tx`, `mastercoin-issuer` & `mastercoin-sponsor`)

Before any L1 consensus change activates on mainnet, wallet, holder, managed-property issuer, and gasless fee-sponsor transaction builders can eliminate **100% of Tier-1 at-rest ECC exposure** by enforcing two deterministic rules (`QuantumHygienePolicy::StrictAtRest`, `--quantum-safe-hygiene` on `mastercoin-tx`, `mastercoin-issuer`, and `mastercoin-sponsor`):

1. **Reject Raw-Pubkey-At-Rest (`P2TR`) Outputs & Inputs:** Taproot (`OP_1 <32-byte x-only pubkey>`) publishes the spendable elliptic-curve point directly in `scriptPubKey` at funding time, giving an attacker unlimited offline time to run Shor's algorithm before the owner ever spends. Under `StrictAtRest`, outputs must commit via `HASH160` (`P2PKH`, `P2SH`, `P2WPKH`), `SHA-256` (`P2WSH`), or `QSB` (`qs1...`).
2. **Reject Sender-to-Change Address Reuse & Rotate Issuer Authority:** Spending an input reveals its raw `secp256k1` public key on-chain forever. Sending BTC change or Mastercoin reference outputs back to any input's address turns a hashed-at-rest address into a permanently exposed-key address. `StrictAtRest` hard-rejects transactions whose `change_address` or recipient `scriptPubKey` matches any input address; managed-property / stablecoin co-op issuers rotate single-use authority to a fresh hashed-at-rest address via `mastercoin-issuer change-issuer --property <id> --new-issuer <addr> --quantum-safe-hygiene`.

Offline audit command for any raw transaction:
```sh
mastercoin-tx audit-quantum --tx <raw_tx_hex>
```

### 3.2 Pure-Hash `WOTS+-SHA256` & `HashMerkle` Signatures (`mastercoin-wire::pq_hash`)

To ensure Mastercoin has an in-tree, zero-dependency (`std`-only) signature and commitment layer that relies **exclusively on `SHA-256` and `HMAC-SHA256`** (zero ECC, zero RSA, zero lattices), `mastercoin-wire::pq_hash` implements:

1. **`WOTS+-SHA256` (`w = 16`, `n = 32`, `len = 67` chains: `len_1 = 64` base-16 message digits + `len_2 = 3` base-16 checksum digits):**
   - Domain-separated tweakable chain function (`Mastercoin:WOTS+:Chain:v1`) binding the 32-byte `pub_seed`, leaf index (`u32`), chain index (`u8`), and step index (`u8`) — preventing multi-target and cross-tree preimage reuse (RFC 8391 / NIST FIPS 205 `SLH-DSA-SHA2` design).
   - Secret seeds are zeroized with volatile writes + `SeqCst` compiler fence on `Drop` and carry a fail-closed one-time-use latch (`WotsPlusSecretKey::sign_once`).
2. **Many-Time `HashMerkleKeypair` (XMSS-style binary Merkle tree, height `h in 1..=10`, up to `1,024` signatures per 32-byte root):**
   - Compresses `2^h` deterministic `WOTS+-SHA256` public keys into a single **32-byte `root`** (`Mastercoin:HashMerkle:Node:v1`), tracking a monotonic `next_leaf` cursor so no one-time leaf is ever reused.
   - Signature size: `1 (height) + 4 (leaf_idx) + 32 (pub_seed) + 2,144 (WOTS+) + 32 * h (auth_path)` bytes (`2,309` bytes at `h = 4`; `2,501` bytes at `h = 10`), verifiable in ~0.2 ms in pure Rust using only `SHA-256`.

### 3.3 L1 Quantum-Emergency Recovery Binding (`MCQR` v1 over Type 200 `AnyData`)

Because Mastercoin L1 balances live in an explicit node state table (`src/omnicore/tally.cpp`) rather than opaque Bitcoin scripts, holders and issuers can pre-register a **32-byte pure-hash recovery commitment** on Bitcoin L1 *today* — with **zero L1 consensus fork** — using mainnet-live Type 200 (`MSC_TYPE_ANYDATA`):

```text
Offset  Size  Field         Description
0..4    4 B   magic         ASCII "MCQR" (Mastercoin Quantum Recovery)
4       1 B   version       0x01
5       1 B   scheme        0x01 = HashMerkle-WOTS+-SHA256 root (32B)
                            0x02 = Reserved (SLH-DSA-SHA2-128s pk root, 32B)
                            0x03 = QSB commitment digest SHA256(scriptPubKey) (32B)
6..38   32 B  pq_root       32-byte pure-hash public root committed by vin[0]
```

- **Total `AnyData` payload:** `38` bytes (`42` bytes encoded with Type 200 header `0x0000_00c8`), fitting easily inside a single standard 80-byte Class C `OP_RETURN` transaction (`mastercoin-tx build-pq-recovery-bind` for holders; `mastercoin-issuer bind-pq-recovery` for managed-property treasuries and federated reserves).
- **Binding & Rotation Semantics:** An `MCQR` v1 transaction binds its authenticated L1 sender (`vin[0]`) to `pq_root` as of its confirmation block height `H_bind`. If an address rotates its `MCQR` binding while classical ECDSA is still healthy, the latest confirmed binding at or prior to an emergency cutoff height `H_cutoff` (`H_bind <= H_cutoff`) governs (with higher `position_in_block` breaking ties within the same block); any rotation confirmed in `block_height > H_cutoff` is ignored.
- **Indexer, Snapshot Persistence & Proxy Read RPCs (`mastercoin-indexer`, `mastercoin-proxy`):**
  - `MSCSNAP4` binary snapshots persist the full genesis-to-tip `PqRecoveryState` registry across daemon restarts; indexers loaded from legacy `MSCSNAP1..=3` snapshots (`tip_height > 0`) or partial `--from-height > 1` syncs **fail closed** (JSON-RPC `-8`) rather than returning false-negative `"hasbinding": false` responses.
  - `omni_getpqrecovery "<address>" [cutoff_height]` — inspects the reorg-safe L1 `MCQR` registry (`PqRecoveryState`) for `<address>`, returning the active `MCQR` binding as of `cutoff_height` (defaulting to current `tip_height`) alongside full chronological rotation history.
  - `omni_verifypqclaim "<sender_address>" <cutoff_height> "<new_pq_destination>" "<sig_hex>" ["<network>"]` — verifies a `HashMerkleSignature` (`WOTS+-SHA256`) against the holder's active `MCQR` root at `H_bind <= cutoff_height` using **only `SHA-256`**, and returns the holder's deterministic historical L1 property balances at `cutoff_height`.
- **Offline Pure-Hash Claim Signing & Verification CLI (`mastercoin-tx`):**
  ```sh
  mastercoin-tx pq-sign-claim --seed-file ./pq.seed --height 6 --leaf 0 \
    --network mainnet --sender <l1_address> --cutoff-height <H_cutoff> --destination <qs1_or_pq_dest>
  mastercoin-tx pq-verify-claim --root <pq_root_64hex> \
    --network mainnet --sender <l1_address> --cutoff-height <H_cutoff> --destination <qs1_or_pq_dest> --sig <sig_hex>
  ```
- **Emergency Circuit-Breaker Protocol (if Tier-2/3 Fast ECC Break Strikes Bitcoin L1):**
  1. **Snapshot & Bridge Freeze:** Maintainers and issuers freeze L1-exposed federated reserve addresses (`mastercoin-issuer freeze --property <id> --target <reserve_addr>`, `Type 185` on managed properties) and pin a pre-break Bitcoin block height `H_cutoff` (before mempool ECDSA hijacks began).
  2. **Hash-Only Ownership Proof:** Any holder or treasury whose address recorded an `MCQR` commitment at `H_bind <= H_cutoff` (or holds a `qs1...` QSB balance) signs the deterministic length-prefixed claim digest `SHA256("Mastercoin:MCQR:Claim:v1" || len16_be(network) || network || len16_be(sender_addr) || sender_addr || H_cutoff_u32_be || len16_be(new_pq_dest) || new_pq_dest)` (with `network in {"mainnet", "testnet", "signet", "regtest"}`) via `mastercoin-tx pq-sign-claim` — proving ownership of their `tally.cpp` balance (`omni_verifypqclaim`) with **zero reliance on ECC, RSA, or lattices**.

### 3.4 Post-Algebraic Web-of-Trust Overlay & Cryptographic Bond Delegation (`mastercoin-escrow::wot_pq`, `mastercoin-wot`)

To ensure commerce trust graphs, arbiter/pool-operator revocations, and OG `MSC` (#1) bond underwriting ([MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md) §2.5, [COMMERCE-PRIMITIVES.md](COMMERCE-PRIMITIVES.md) §1.5) survive **Tier-2/Tier-3 simultaneous ECC + lattice collapse** without breaking v1 `IdentityCard` or `WotAttestation` wire compatibility, `mastercoin-escrow::wot_pq` and the `mastercoin-wot` CLI provide:

1. **Shor-Resistant PQ Identity Lineage (`PqIdentityBinding` & `PqWotOverlay`):**
   - Operators bind `(identity_pubkey, role)` to a 32-byte `HashMerkle` (`WOTS+-SHA256`) root (`mastercoin-wot pq-bind`).
   - Subsequent rotations (`mastercoin-wot pq-rotate`) require a `HashMerkleSignature` from the *previous* `pq_root` (not merely ECDSA) and monotonically increasing `bound_at` timestamps; in `PostAlgebraicMode::HashOnlyEmergency`, ECDSA-bootstrapped initial bindings (`previous_pq_root == None`) are rejected so a Shor adversary cannot overwrite or late-bind unanchored `secp256k1` identities.
   - `PqWotAttestation` (`mastercoin-wot pq-vouch` / `mastercoin-wot pq-revoke`) supports both `HybridDual` (`ECDSA + WOTS+-SHA256`) and 100% pure-`SHA-256` `HashOnlyEmergency` signing (`--pubkey` / `--issuer` without any `secp256k1` secret key), tracking consumed `(pq_root, leaf_index)` pairs against WOTS+ one-time leaf reuse.
2. **Cryptographic OG Bond Attribution & Anti-Double-Counting (`BondDelegationProof`, `BondRevocationProof`, `BondCapacityLedger`):**
   - Self-asserted `bond_address` strings receive **0 willets** of bond credit unless backed by a verified `BondDelegationProof` (`mastercoin-wot bond-delegate`) from a public key cryptographically controlling canonical `bond_address` (`P2PKH`, `P2WPKH`, or `P2SH-P2WPKH`, normalizing BIP-173 Bech32 case and rejecting raw-key-at-rest `P2TR` bond addresses), optionally dual-signed against the underwriter's L1 `MCQR` `pq_root`.
   - Total active non-expired allocations per `(network, canonical_bond_address)` are strictly capped at $\sum \text{share\_bps} \le 10{,}000$ (`100.00%`), preventing 1-to-$N$ Sybil over-leverage, while `mastercoin-wot bond-revoke` strips delegated credit immediately (including in pure-`SHA-256` emergency mode via `--bond-pubkey` + `--pq-seed-file`).
3. **Strict Offline Verification CLI (`mastercoin-wot pq-verify`):**
   ```sh
   mastercoin-wot pq-verify --file ./artifact.json --mode hash-only --expected-pq-root <pq_or_mcqr_root_64hex>
   ```
   Bounded (`<= 64 KiB`), duplicate/unknown-field-rejecting JSON deserialization that **fails closed** in `--mode hash-only` unless an explicit `--expected-pq-root` (or `--mcqr-root`) anchor is supplied.

### 3.5 Hardened `HMAC-SHA256` Gasless Sponsor Change-Key Ratchet (`mastercoin-sponsor`)

In unhardened gasless fee sponsorship, chaining BTC change outputs (`vin[1] -> chained_change_vout`) back to a static sponsor address permanently parks the sponsor's entire BTC fee pool in a reused, exposed-pubkey address on-chain — while unhardened additive key tweaks ($d_i = d + H(P \parallel i)$) allow a quantum adversary who solves one spent input $d_1 = \log_G(P_1)$ to recover $d$ and compromise every future unspent change output.

Under `--quantum-safe-hygiene` (`GaslessRelay::enable_quantum_hygiene`), `mastercoin-sponsor` enforces:

1. **Hardened `HMAC-SHA256` One-Time Change & Cancellation-Receipt Keys (`mastercoin-sponsor::ratchet`):**
   - Derives `master_seed = HMAC-SHA256("Mastercoin:Sponsor:HardenedRatchetSeed:v1", root_sk)`, per-lease one-time change keys `sk_step = HMAC-SHA256(master_seed, "Mastercoin:Sponsor:HardenedChangeKey:v1" || step_u64_be || ctr_u32_be)` (`step >= 1`), and a dedicated domain-separated off-chain `SponsorCancellationReceipt` signing key (`"Mastercoin:Sponsor:HardenedCancelReceiptKey:v1"`).
   - Successive sponsor keys and the HTTP `422` cancellation-receipt key have **zero algebraic linkage**: even if an adversary harvests HTTP `422` cancellation receipts or solves $\log_G(P_1)$ offline after `step 1` is spent, inverting $sk_1$ or $sk_{\text{receipt}} \to \text{master\_seed}$ or $sk_2$ requires breaking 256-bit `HMAC-SHA256` (128-bit Grover post-quantum security), while $P_2$ and `root_bond_address` remain hidden behind `HASH160` (`P2PKH`, `P2SH-P2WPKH`, or `P2WPKH`).
   - `StrictAtRest` rejects unratcheted `step 0` sponsor UTXOs so operators keep their `MSC` (#1) bond on the unspent `step 0` root address (`root_bond_address`) and fund their BTC fee pool strictly at `step >= 1` (`mastercoin-sponsor derive-ratchet --network mainnet --sponsor-wif-file ./sponsor.wif --sponsor-kind p2wpkh --start-step 1 --count 8`, `--utxo <txid:vout:sats:p2wpkh:1>`), ensuring the root sponsor public key is **never revealed on-chain or over HTTP**.
2. **Two-Phase `StrictAtRest` Enforcement (`prepare` + Pre-Broadcast `finalize`):**
   - Phase 1 (`prepare` / `prepare_batch`) rejects `P2TR` inputs/outputs, direct or cross-format (`P2PKH <-> P2WPKH <-> P2SH-P2WPKH`) sender-to-recipient reuse, and self-crediting MetaDEx `prepare_swap` requests without advancing the ratchet counter on failed requests.
   - Phase 2 (`finalize`, pre-broadcast) runs `mastercoin_tx::quantum_hygiene::audit_tx_quantum_exposure(&tx)` across all revealed `vin[0]` and `vin[1]` SEC1 public keys (catching even `P2SH-P2WPKH -> P2PKH` cross-encoding self-sends once `redeemScript` is revealed) before broadcasting or chaining the ratcheted change UTXO.

---

## 4. L2 Post-Algebraic Hardening Roadmap (`mastercoin-shielded`)

### 4.1 PSK-Mixed Hybrid Envelopes (Tier-3 HNDL Protection)

`mastercoin-wire::pq_hash::derive_psk_hybrid_key` defines the canonical three-way key combiner (with each secret/context slice bounded to `<= 65,536` bytes):

```text
PRK = HMAC-SHA256(key = "Mastercoin:PSK-Hybrid-KDF:v1",
                  msg = len32(classical_ss) || classical_ss
                     || len32(pq_kem_ss)    || pq_kem_ss
                     || psk_flag            || psk_32
                     || len32(context)      || context)
OKM = HMAC-SHA256(key = PRK, msg = "expand\x01")
```

- Security holds if **at least one** of `(X25519, ML-KEM-768, 256-bit symmetric PSK)` remains unbroken.
- Counterparties, enterprise desks, or private stablecoin co-ops that configure a 256-bit out-of-band `psk` retain 128-bit quantum confidentiality (Grover bound on `HMAC-SHA256` / `SHAKE256`) even under full **Tier-3 simultaneous ECC + lattice collapse**.
- **PR-2 wiring:** Plumbs `--psk-file` into `mastercoin-shielded` (`pq_kem.rs` + `poc-rs` mirror) once active `mastercoin-shielded` PRs (#263/#265/#268) merge.

### 4.2 Pinning `shielded v3` Strictly to Hash-Only Soundness

> **Reference wire layer (Wave 5):** `rust/crates/mastercoin-wire/src/shielded_v3.rs` implements the hash-only primitives — HMAC-SHA256 nullifiers (`derive_nullifier_v3`, PRF seed domain-separated from WOTS+ keys), SHA-256 note-commitment Merkle frontier / sparse tree / 676-byte membership proofs, and `ShieldedV3Bundle` with network-bound sighash, `HashMerkle` (WOTS+) input authorization, conservation, and intra-bundle nullifier / WOTS+ leaf-reuse rejection. Scope: the public
  verifier (`verify_public_authorization`) does not check nullifier derivation and must
  never gate settlement alone — that check lives in `verify_with_openings` / the future
  STARK relation — and cross-bundle WOTS+ leaf reuse is a settlement-layer tracking duty
  (used `(owner_pq_root, leaf_index)` pairs), not a bundle-local guarantee. It is wire/reference only: no activation, no `mastercoin-shielded` or consensus changes; STARK value proofs remain future work.

> **Settlement layer (issue #271, A§4.2 follow-up):** `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` now discharges the settlement-layer duties the Wave 5 primitives left open, at wire/reference scope. `verify_for_settlement` / `settle_bundle` refuse to settle any spend bundle on `verify_public_authorization` alone: settlement requires the openings path (`verify_with_openings`), which verifies each nullifier's PRF-seed binding (the seed must match the `prf_seed_hash_v3` committed in the note) and PRF derivation against its note commitment under the `Mastercoin:Nullifier:v3` domain separation, plus value conservation. `SettlementRegistryV3` tracks the cross-bundle spent-nullifier set, used WOTS+ `(owner_pq_root, leaf_index)` pairs, consumed single-use L1 deposit ids, and accepted note-tree anchors — all scoped to one network, so spends must use a registry-produced anchor, deposits cannot replay, and foreign-network bundles are refused — with a deterministic journal-based snapshot format and explicit reorg semantics (rollback truncates the acceptance journal and rebuilds all state, so orphaned bundles' nullifiers, leaves, L1 ids, and anchors become usable again; wallets may only resubmit the identical bundle afterwards). What it does NOT do: no activation, no consensus changes, no `mastercoin-shielded` changes, and no STARK relation — in production the nullifier-derivation and conservation checks are discharged by the future STARK proof, with this module as the auditable pure-SHA-256 reference for the same relation.

To eliminate the Tier-2/Tier-3 Pedersen discrete-log forgery vector (`log_G(H_asset)`), the reserved `shielded v3` upgrade target ([PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md) §4.2) is pinned strictly to **hash-only assumptions** (dropping lattice `ML-DSA`):

1. **Hash-Only Value & Asset Commitments:** Replace `C = v*H_asset + r*G` with `C = SHA256("Mastercoin:NoteCommit:v3" || asset_id_u32_be || amount_u64_be || blinding_32)` (`mastercoin-wire::pq_hash::hash_commit_256`), achieving collision-resistant computational binding against quantum adversaries alongside 256-bit hiding entropy.
2. **Hash-Only Spend Authorization:** Stateless `SLH-DSA-SHA2-128s` (NIST FIPS 205 SPHINCS+) or `HashMerkle` (`WOTS+-SHA256`) note spend keys — zero lattice or elliptic-curve assumptions.
3. **Hash-Only Zero-Knowledge Conservation:** Transparent hash-based STARK proofs (FRI over `SHA-256`/`SHA-3` Merkle commitments) proving Merkle membership, nullifier uniqueness, and 64-bit multi-asset sum conservation with zero trusted setup and zero discrete-log assumptions.
