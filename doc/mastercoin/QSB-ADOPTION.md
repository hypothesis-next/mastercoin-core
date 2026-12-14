# QSB Adoption: Fit Analysis, Review Checklist, and Credit

Status: adoption in progress. Discussion issue:
mastercoin-MSC/mastercoin-core#41 (opened by profbernardoj, 2026-12-12;
maintainer confirmed the design questions and accepted the PR sequence the
same day). First PR of the sequence: #52 (PR-1, consensus recognition).

This document is the fit analysis Muse owes under Fast Lane job
20261211-2316: what QSB is, how it composes with Mastercoin's own privacy
layer, what "green" looks like for each PR in David Johnston's sequence, and
the credit block that must travel with the work wherever it is described.

## Credit

> QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented
> by Bernardo, based on Config A from the QSB paper by Avihu Levy, MIT
> licence, adopted into mastercoin-core with attribution.

The staging tree is OmniLayer/Omni-QSB, branch `feature/qsb-ole`
(25+ commits, ~8,400 lines at adoption filing; the tree has since grown —
issue #41 reports 27 commits / 49 files / 9,518 insertions, with 54/54 QSB
unit tests passing on regtest per the author's report). The adoption does
NOT re-implement QSB: David's side contributes it as a PR sequence into
mastercoin-MSC/mastercoin-core, and Muse's role is review, QA, and this
fit analysis. Two competing ports is the failure mode this structure
exists to avoid.

## 1. What QSB is

QSB (Quantum-Safe Bitcoin) is Avihu Levy's construction from *Quantum-Safe
Bitcoin Transactions Without Softforks* (April 2026), building on Robin
Linus's Binohash. It gives Bitcoin transaction authorization that does not
depend on ECDSA — and therefore does not fall to a quantum adversary running
Shor's algorithm — using only hash functions and Bitcoin's existing script
system. No soft fork, no new opcodes.

The pieces, as implemented in the staging tree
(`doc/release-notes/release-notes-qsb.md` in Omni-QSB is the primary
source; read it first):

- **HORS one-time signatures.** The signer pregenerates a pool of secret
  values and publishes their hashes as *commitments* inside the spending
  script. A signature reveals a subset of the secrets selected by a hash of
  the message (Hash to Obtain Random Subsets); verification checks each
  revealed value against its commitment. Security rests on preimage
  resistance of the hash function, which degrades only quadratically under
  Grover — hence "quantum-safe" authorization. HORS keys are one-time: the
  staging tree therefore carries a **pregen pool** (`qsb_pregen_pool`) that
  generates and tracks unused commitment sets, and wallet tooling
  (`qsb_wallet`, `qsb_spend_builder`, `qsb_script_assembler`) that manages
  the lifecycle.
- **Pool consumption and identity.** Each signature consumes one
  pool entry: a key signing ~400 times a year consumes ~400 entries a
  year. PR-3 adds a *committed-root* profile — a Merkle root over the
  pool's per-entry `Hash160` commitments — whose value is **identity
  stability**: one stable identifier across thousands of one-time keys
  (~2,048 keys ≈ 5 years at ~400 signatures/year), with
  refill-as-rotation (the successor-root attestation doubles as a
  key-handover signature, re-anchored in the operator's public ledger
  where one exists). Two usage profiles are adopted over Config A
  unchanged: *vault* (value-holding) and *operational* (service keys
  holding no value — watchers, attesters, bridge operators). QSB
  spend proving is not provider-blind (the solver needs the secret
  material), so key operations stay on operator-controlled
  infrastructure. All three points resolved on issue #41,
  12 Dec 2026.
- **RIPEMD-160 hash-to-signature puzzles.** The bare script's pinning
  section binds the spend to an ECDSA signature whose *hash* satisfies a
  puzzle: the sequence `OP_OVER OP_CHECKSIGVERIFY OP_RIPEMD160 OP_SWAP
  OP_CHECKSIGVERIFY` (a SHA256 pinning mode also exists). This is the
  Binohash trick — it recovers a public key from a signature constrained by
  a hash puzzle, letting hash-based authorization ride on legacy script
  verification. QSB scripts use legacy `FindAndDelete` sighash semantics
  and are incompatible with SegWit/BIP143.
- **Config A.** The paper's baseline parameter set: bare scripts of
  ~9,650 bytes carrying the HORS commitment set (known pinned result in the
  staging tree: sequence=151205, locktime=656535577). Because the script
  far exceeds the 520-byte P2SH push limit, a QSB output is a **bare**
  script output, not P2SH — this is why consensus recognition (below) is
  needed at all.
- **TX_QSB_BARE.** A first-class input/output type in the Omni consensus
  layer. Recognition is heuristic-but-deterministic: size 5,000–10,000
  bytes, the pinning-section fingerprint within the first 200 bytes, and
  ≥20 pushes of exactly 20 bytes (the HORS commitments). The output's
  identity is `Hash160(serialized commitments)`.
- **QSB_BLOCK activation.** A new `CConsensusParams` field in the same
  family as `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK`: mainnet stays
  `NEVER_ACTIVATED_BLOCK` (INT_MAX, deliberately not the retired 999999
  sentinel) until a separate activation decision; testnet and regtest
  activate at 0. `IsAllowedInputType()`/`IsAllowedOutputType()` accept
  `TX_QSB_BARE` only at or after `QSB_BLOCK`.
- **qs1 addresses.** Bech32 (plain Bech32, not Bech32m) with
  network-specific HRPs — `qs1` mainnet, `qst1` testnet, `qsrt1` regtest —
  version byte 0, payload = the 20-byte Hash160 of the serialized HORS
  commitments. The address names the commitment set, not a reconstructable
  script: the bare script cannot be rebuilt from the hash, so funding uses
  the original on-chain script and the material-storage bridge (PR-4)
  connects funding to spending.

QSB achieved its first mainnet spend on 26 August 2026 (block 964,199, via
MARA Slipstream) per issue #41 — the construction is field-proven as a
Bitcoin spend; what is new here is recognizing it inside Omni.

## 2. How QSB composes with Mastercoin's privacy layer

The two systems protect different things and do not overlap:

| | QSB | Mastercoin privacy foundation |
| --- | --- | --- |
| Protects | **Authorization** — who may spend | **Confidentiality** — what is visible |
| Mechanism | HORS one-time signatures + RIPEMD-160 puzzles | ML-KEM-768 + X25519 hybrid key exchange, Pedersen commitments, ring/Triptych proofs, Bulletproofs (see PRIVACY-FOUNDATION.md) |
| Quantum exposure addressed | Shor breaks ECDSA spend authorization | Shor/Grover exposure of key exchange and amount/commitment privacy |
| Layer | Bitcoin script / Omni input-output types | Omni Class C anchors + off-consensus shielded pool |

Composition rules that follow from that split:

1. **QSB is the quantum-safe authorization leg; the hybrid ML-KEM-768 +
   X25519 layer is the quantum-safe confidentiality leg.** Neither
   substitutes for the other. A shielded-pool peg-in authorized by a QSB
   spend gets quantum-resistant authorization for the L1 leg and
   quantum-resistant confidentiality inside the pool; a QSB spend of a
   plain Omni output gets the first and not the second.
2. **No consensus coupling.** QSB recognition lives in
   `IsAllowedInputType/OutputType` and the solver; the privacy foundation
   deliberately keeps its L1 footprint to standard Type-0 SimpleSend and
   OP_RETURN anchors. QSB must not become a dependency of the shielded
   pool's consensus path (or vice versa) — either must be disable-able by
   its activation/feature gates without breaking the other.
3. **One-time-key hygiene vs. address reuse.** HORS keys are single-use by
   construction; the pregen pool is the QSB analogue of the privacy
   layer's stealth-envelope discipline (never reuse receiving material).
   Wallet UX must present qs1 addresses as single-purpose funding targets
   for a specific commitment set, never as reusable deposit addresses.

## 3. The PR sequence and what green looks like

David's side contributes the sequence in dependency order (issue #41).
Muse reviews and QAs each PR on its head; **no QSB PR is merged by the
lane** — consensus changes need Antony's tap, and the maintainer buy-in
conversation is his.

### PR-1 — Consensus recognition (issue #41, PR #52)

Scope: `TX_QSB_BARE` first-class type, `QSB_BLOCK`, solver/SafeSolver
recognition, qs1 decode/encode groundwork, standardness by template match.

Green =
- [ ] QSB unit tests pass on OUR 24.1 tree (the PR's
      `qsb_recognition_tests`, 10 cases) — not just in the staging tree.
- [ ] Regtest roundtrip from the staging tree
      (`test/functional/qsb_regtest_roundtrip.sh`) passes against a node
      built from the PR head, or an equivalent in-tree roundtrip is added.
- [ ] Full omni unit suite shows no regressions vs. the maintained
      baseline at the PR's base (the known pre-existing failures —
      funded_send_tests / sender_firstin_tests, 17 failures at base
      19d903c0f per the PR's own baseline note — must be identical, not
      increased).
- [ ] `QSB_BLOCK` mainnet = `NEVER_ACTIVATED_BLOCK` (INT_MAX); testnet and
      regtest = 0; signet inherits mainnet params in this tree and
      therefore stays disabled (fail-closed) — verified in `rules.cpp`.
- [ ] Solver parity: core `Solver()` and Omni `SafeSolver()` classify the
      same scripts identically, including negative gates (size,
      commitment count, fingerprint).

### PR-2 — Bech32 address formats (qs1/qst1/qsrt1)

Green =
- [ ] Encode/decode roundtrips on all three networks, including rejection
      of cross-network HRPs and of malformed payloads (wrong length,
      non-zero version, empty data — decode must not read past the payload
      on a checksum-only string).
- [ ] A qs1 destination is **not silently payable** before PR-3's tooling
      exists: any code path that turns a destination into a scriptPubKey
      must fail loudly for QSBHash rather than emit an empty (anyone-can-
      spend) script.
- [ ] Address validation RPCs (`validateaddress`, Omni equivalents) report
      QSB addresses consistently with `DescribeAddress`'s `isqsb` output.

### PR-3 — RPC tooling (fundqsbaddress + raw-tx paths)

Green =
- [ ] `fundqsbaddress` coin selection + fee estimation covered by
      functional tests on regtest, including insufficient-funds and
      dust/commitment-size edge cases.
- [ ] Raw-transaction paths (`createrawtransaction` et al.) handle the
      20-byte QSB hash destinations explicitly — either correctly or with
      a hard error, never by silent truncation.
- [ ] The standard signer keeps refusing QSB spends (`SignStep` returns
      false); spending goes through the QSB wallet tooling only.

### PR-4 — Material storage bridge

Green =
- [ ] QSB material stored by ID and outpoint survives wallet restart and
      reload (functional test), and funding an outpoint connects to
      exactly one spendable material record.
- [ ] Pregen-pool state (used/unused commitment sets) is part of the
      stored material; a used HORS key can never be re-issued after a
      restore from backup.
- [ ] Backup/export paths treat QSB material with the same sensitivity as
      private keys (it is spend-authorizing material).

## 4. `QSB_BLOCK`-gated Class C sender attribution (Issue #162)

Config A QSB spends place classical helper UTXOs in the early inputs (`vin[0..qsb_idx-1]`) so the QSB input sits at `qsb_idx >= tx.vout.size()`, triggering Bitcoin Core's legacy `SIGHASH_SINGLE` `z = uint256::ONE` precondition for dummy-signature verification. Under unmodified Omni Core v0.12.0.1 (`FIRST_VIN_IS_SENDER`), a Class C (`OP_RETURN "omni"`) transaction attributes `strSender` unconditionally to `vin[0]`, which would misattribute QSB Class C spends to classical `helper0`.

Behind `QSB_BLOCK` (`NEVER_ACTIVATED_BLOCK` on mainnet; `0` on signet, testnet, and regtest), `parseTransaction` (`src/omnicore/omnicore.cpp`) applies the single-QSB Class C sender rule:
1. **Inactive gate (`!IsAllowedInputType(TxoutType::QSB_BARE, nBlock)`):** Byte-for-byte unmodified v0.12.0.1 behavior (`vin[0]` is sender; `QSB_BLOCK == NEVER_ACTIVATED_BLOCK` never activates even at `nBlock == INT_MAX` mempool height). `QSBSpendBuilder`, `QSBWallet`, and `QsbDialog` reject `"omni"`-prefixed `OP_RETURN` payloads fail-closed while `QSB_BLOCK` is inactive.
2. **Active gate (`IsAllowedInputType(TxoutType::QSB_BARE, nBlock)`):**
   - **0 `QSB_BARE` inputs:** `vin[0]` remains the Class C sender (unchanged for all non-QSB transactions).
   - **>= 2 `QSB_BARE` inputs:** Rejected fail-closed (`-111`) so multi-QSB sender attribution is never ambiguous.
   - **Exactly 1 `QSB_BARE` input at `qsb_idx`:** Requires `qsb_idx >= tx.vout.size()` (`-112` if violated, matching Config A's `SIGHASH_SINGLE` `z = 1` invariant) and attributes `strSender` to `vin[qsb_idx]` (`qs1...` / `qst1...` / `qsrt1...`).

## 5. Standing constraints

- Mainnet `QSB_BLOCK` stays disabled until Antony makes a separate
  activation decision; no PR in this sequence may set a mainnet height.
- QSB PRs are David-facing collaboration artifacts: review comments stay
  technical and specific; QA verdicts are posted on the PR; merges are
  Antony's alone.
- If a PR's head moves during QA, QA restarts on the new head — verdicts
  name the exact head SHA they cover.
- **Post-algebraic / hash-only companion architecture:** QSB's pure-hash (`HORS` + `RIPEMD-160`/`SHA-256`) spend authorization is complemented on mainnet today (prior to `QSB_BLOCK` activation) by strict at-rest key-hygiene guardrails (`mastercoin-tx --quantum-safe-hygiene`) and `MCQR` v1 Type 200 `AnyData` `WOTS+-SHA256` Merkle recovery bindings — see [HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md).
