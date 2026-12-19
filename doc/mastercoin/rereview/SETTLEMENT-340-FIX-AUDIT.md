# SETTLEMENT-340-FIX-AUDIT — independent audit of the PR #340 shielded-v3 settlement fix

- **Job:** `20261218-1830-deepseek-340-fix-audit-rerun` (re-run of `20261218-1150`).
- **Target:** PR #340 head `d040d28844` (fix commit `3132375cfb` "mastercoin-wire: fix shielded v3
  settlement review findings"). Base settlement layer: `c7b579a10d`.
- **Files audited (fixed head, working tree):**
  - `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs`
  - `rust/crates/mastercoin-wire/src/shielded_v3.rs`
  - `rust/crates/mastercoin-wire/tests/shielded_v3_settlement_adversarial.rs` (PR #378)
  - `rust/crates/mastercoin-wire/tests/shielded_v3_snapshot_allocation.rs` (PR #378)
- **Method:** static audit of the fix against the three original defects, the five smaller
  points, and the fix's own new surface (panic/unwrap paths, value-conservation in mixed
  bundles, integer overflow). Where a check could be a command it was run; see §7. This report
  feeds the second verdict on PR #340 and is not itself a verdict.
- **Line citations** refer to the fixed head in this checkout.

## Summary

| # | Item | Verdict | Severity |
|---|---|---|---|
| 1 | Nullifier PRF-seed rebinding (original defect 1) | FIXED | — |
| 2 | Anchor not checked against real note tree (original defect 2) | FIXED | — |
| 3 | Deposit-only bundle settles repeatedly (original defect 3) | FIXED | — |
| 4 | Network scoping across bundles | FIXED | — |
| 5 | Snapshot count caps before allocation | FIXED | — |
| 6 | Rollback / journal consistency (anchors, deposits, nullifiers) | FIXED | — |
| R1 | Post-rollback reuse of a freed WOTS+ leaf by a *different* bundle | RESIDUAL (documented, unenforced) | Medium |
| R2 | L1 deposit *value* not bound to the L1 output | RESIDUAL (assumption) | Low |
| N1 | Snapshot is trusted local state (economic provenance not re-checked) | NEW (by design) | Informational |
| N2 | Snapshot magic + note-commitment format change breaks old state/notes | NEW (intended) | Informational |
| N3 | Panic/unwrap, integer overflow, mixed-bundle conservation | none found | — |

---

## 1. Original defect 1 — same note re-spent under fresh PRF seeds — FIXED

**Original hole.** `derive_nullifier_v3(prf_seed, note_commitment, leaf_position)` bound the
nullifier to the spender-supplied seed, but the seed was *not* bound to the note: the note
commitment was `SHA256("Mastercoin:NoteCommit:v3\0" || asset_id || amount || owner_pq_root ||
blinding)`. `verify_with_openings` checked only that the presented seed derived the presented
nullifier and that the opening opened the note commitment. Presenting a fresh seed therefore
produced a fresh, unspent nullifier for the *same* note, and the spend settled again.

**Fix mechanism.** The note opening now carries `prf_seed_hash`, which is committed in the note
commitment and re-checked at spend time:

- `NoteOpeningV3.prf_seed_hash` field — `shielded_v3.rs:123`.
- `prf_seed_hash_v3` — `shielded_v3.rs:270-278`.
- The commitment now hashes `prf_seed_hash` into the note — `shielded_v3.rs:238-248`
  (`buf[d_len + 44..d_len + 76] = prf_seed_hash`, `buf[d_len + 76..d_len + 108] = blinding`).
- At spend, `verify_with_openings` enforces the chain
  `prf_seed_hash_v3(presented_seed) == opening.prf_seed_hash`
  (`shielded_v3.rs:864`) before deriving the nullifier (`shielded_v3.rs:870-877`).

So the note commitment binds `prf_seed_hash = SHA256(domain || seed)`, the nullifier binds both
`seed` and `note_commitment`, and the opening binds the commitment. A fresh seed must present a
fresh `prf_seed_hash`, which no longer matches the hash committed in the already-created note.

**Variations tried (not covered by the merged tests):**

1. *Vary the seed and also re-commit the note with the new seed.* Impossible — the note
   commitment is fixed by the Merkle proof (`merkle_proof.note_commitment`) and the accepted
   anchor; changing the commitment changes the proof's `implied_root`, which fails
   `merkle_proof.verify(anchor_root)`. The attacker cannot "re-mint" an in-tree commitment.
2. *Vary the seed while holding `prf_seed_hash` constant.* Requires a SHA-256
   second-preimage/collision on the domain-separated seed hash. Not practical.
3. *Same commitment at a different `leaf_position` to get a fresh nullifier.* The leaf position
   is bound by the Merkle proof (`implied_root` recomputes the position-dependent leaf hash,
   `shielded_v3.rs:493`); moving the note breaks the proof against the accepted anchor.

All three are closed. **Verdict: FIXED** (mechanism at `shielded_v3.rs:123,238-248,864,870-877`).

---

## 2. Original defect 2 — anchor never checked against the real note tree — FIXED

**Original hole.** `anchor_root` was a free field; the bundle's own proof was verified against it
(`verify_public_authorization` → `merkle_proof.verify(anchor_root)`), but nothing checked that
`anchor_root` was a root the settlement registry ever produced. A note minted in a private
(`SparseNoteTreeV3`) tree carried a self-consistent proof against its private root and withdrew
against the empty/real registry.

**Fix mechanism.** The registry now owns a `NoteMerkleFrontierV3` and an `accepted_anchors` set
derived only from commitments it has itself appended:

- `accepted_anchors` / `note_frontier` fields — `shielded_v3_settlement.rs:85-86`.
- `record_bundle` stages appends on a clone, then inserts every produced root into
  `accepted_anchors` — `shielded_v3_settlement.rs:197-226`.
- `check_bundle_against_registry` refuses any bundle with shielded inputs whose
  `anchor_root` is not in `accepted_anchors` — `shielded_v3_settlement.rs:169-171`.

Because `accepted_anchors` only ever contains roots of the registry's own append history, a spend
proof must demonstrate inclusion of its note in a registry-produced tree. A private-tree note
cannot be proven against any accepted root without a Merkle collision.

**Variations tried:**

- Private note at `i64::MAX` amount with an internally-consistent proof (covered by the merged
  test, `shielded_v3_settlement.rs:949-1013`).
- Bootstrap against the empty-tree root — impossible: `accepted_anchors` starts empty and is only
  populated by `record_bundle`, so the first bundle must be a deposit (deposit-only bundles skip
  the anchor gate because they carry no inputs, `shielded_v3_settlement.rs:169`).
- Spending against an *older* accepted anchor after the tree advanced — legitimate: Merkle
  inclusion remains valid for any historical root; no value is created.

**Verdict: FIXED** (mechanism at `shielded_v3_settlement.rs:85-86,169-171,197-226`).

---

## 3. Original defect 3 — deposit-only bundle settles repeatedly — FIXED

**Original hole.** A deposit-only bundle has no inputs, so the old
`check_bundle_against_registry` (which iterated inputs only) always passed, and the openings path
with empty inputs only checked `public_deposit_amount == sum(outputs)`. The same deposit bundle
could be settled repeatedly, minting the same note many times.

**Fix mechanism.** Deposits now carry a single-use `L1DepositId` that the registry records:

- `L1DepositId { txid, vout }` — `shielded_v3.rs:285-289`.
- `l1_deposit_id` on the bundle, required iff `public_deposit_amount > 0`
  (`validate_structure`, `shielded_v3.rs:694-704`) and covered by the sighash
  (`shielded_v3.rs:787-795`).
- `used_l1_deposits` set + journal field — `shielded_v3_settlement.rs:84,67`.
- `check_bundle_against_registry` rejects a reused id — `shielded_v3_settlement.rs:172-176`;
  `record_bundle` records it — `shielded_v3_settlement.rs:220-222`.

**Variations tried:**

- Reusing the same id with a *different* output note — refused (the gate is the id, not the note).
- Reusing the id inside a mixed spend+deposit bundle — refused (the id check runs regardless of
  inputs).
- A deposit that withdraws the entire amount to L1 (no note output) — allowed, but the id is still
  consumed; no note is minted. Conservation holds.

**Verdict: FIXED** (mechanism at `shielded_v3.rs:285-289,694-704,787-795` and
`shielded_v3_settlement.rs:84,172-176,220-222`).

---

## 4. Smaller points

### 4.1 Network scoping — FIXED

`SettlementRegistryV3` is now bound to one `ShieldedV3Network`
(`shielded_v3_settlement.rs:81`, `new_with_network` at `:101`), `check_bundle_against_registry`
refuses a mismatched network (`:166-168`), the network byte is serialized into the snapshot and
restored (`:282,342`), and the network is already in the bundle sighash (`shielded_v3.rs:773`).
The merged test (`shielded_v3_settlement.rs:1040-1097`) confirms a regtest-signed spend is refused
by the mainnet registry even when its anchor is known there. Cross-registry note reuse is
legitimate (separate ledgers, separate deposits), and a foreign-network bundle cannot be replayed
because the WOTS+ signature covers the network byte. **FIXED.**

### 4.2 Snapshot count caps before allocation — FIXED

`from_bytes` caps `n_nf`/`n_leaves` at `MAX_SHIELDED_V3_INPUTS` and `n_outs` at
`MAX_SHIELDED_V3_OUTPUTS` (`shielded_v3_settlement.rs:356,372,390`), feasibility-checks
`n_records` against the remaining bytes *before* the loop or any `Vec::with_capacity`
(`:347`), and guards each inner `take` against truncation. The adversarial allocation test
(`tests/shielded_v3_snapshot_allocation.rs`) instruments a global allocator and asserts hostile
counts request `< 64 KiB`. The record-count bound uses division, not multiplication, so there is
no `usize` overflow (`:347`). **FIXED.**

### 4.3 Rollback / journal consistency — FIXED

- `record_bundle` is atomic: it stages note-tree appends on a clone and returns `Err` before any
  mutation if the tree is full or a commitment is zero (`shielded_v3_settlement.rs:197-202`).
- `rollback_to` truncates the journal and rebuilds *all* state — spent nullifiers, used leaves,
  used L1 ids, note frontier, accepted anchors — from the surviving journal (`:236-272`). A
  nullifier/leaf/L1 id is accepted at most once, so the rebuild is exact.
- The note tree and anchor set are never serialized independently; they are re-derived from the
  journal on load, so a snapshot cannot disagree with the tree (`:442-450`), and duplicate
  nullifier/leaf/L1 entries in a hand-crafted snapshot are rejected rather than silently merged
  (`:421-441`).

**Verdict: FIXED.**

---

## 5. Residual findings

### R1 — Post-rollback reuse of a freed WOTS+ leaf by a *different* bundle is accepted (Medium)

The fix documents the "identical-resubmit" rule (`shielded_v3_settlement.rs:41-43`) but does not
enforce it. `rollback_to` frees a leaf entirely: `used_leaves` is cleared and rebuilt only from
the *surviving* journal (`:244-270`), so a leaf orphaned by the rollback leaves `used_leaves`
with no memory of what it signed. The settlement layer then cannot distinguish a re-submitted
identical bundle from a *new* bundle that reuses the freed leaf.

**Exact construction:**

1. Deposit note `N1` (leaf `L0` is still fresh).
2. Settle spend `B1 = spend(N1, leaf L0, outputs O)` — succeeds; `(root, 0)` enters `used_leaves`.
3. `registry.rollback_to(len_before_B1)` — `B1` is orphaned; `used_leaves` no longer contains
   `(root, 0)`; `N1`'s nullifier is also freed.
4. Build `B1' = spend(N1, leaf L0, outputs O' ≠ O)` — a *different* sighash, re-signed with leaf
   `L0`. `check_bundle_against_registry` passes (leaf not in `used_leaves`), and
   `verify_with_openings` passes (internally consistent, correct seed). `B1'` **settles**.

Leaf `L0` has now signed two distinct messages (`sighash(B1)` and `sighash(B1')`), collapsing its
one-time WOTS+ key. The nullifier does not prevent this: `N1`'s nullifier was freed with the
rollback (and is the *same* for `B1` and `B1'`, so it is only "spent" once on the new fork). The
damage is key-material forgery, not a direct note double-spend: a freed leaf signing two messages
lets an observer forge further signatures under that leaf, and the same trick applies to a
*different* note `N2` (distinct nullifier, same freed leaf).

This is inherent to one-time signatures crossing a reorg, but the settlement layer could partly
mitigate it: persist each orphaned leaf together with the sighash it signed, and refuse to accept a
freed leaf under any other sighash (the identical bundle re-settles; a different one is refused).
The current code does not. Because the consequence is WOTS+ key collapse — and because this module
is the "auditable reference" for the settlement duties — this is flagged as a residual even though
it is documented and delegated to wallet discipline.

**Severity: Medium** (requires post-rollback wallet misuse and only leaks key material, not funds
directly; but it is a real, demonstrated acceptance of a leaf that signs two messages).

### R2 — L1 deposit *value* is not bound to the L1 output (Low)

`L1DepositId` is `(txid, vout)` with no amount (`shielded_v3.rs:285-289`), and
`public_deposit_amount` is spender-supplied (bounded only by `i64::MAX`,
`shielded_v3.rs:687-692`). The reference layer has no L1 UTXO view, so it cannot verify that the
named output actually holds `public_deposit_amount`. A holder of any valid, unused L1 output id
could therefore claim `public_deposit_amount` up to `i64::MAX` and mint that much shielded value
(conservation is trivially satisfied by a matching output note).

This was **not introduced by the fix** — the fix made deposits single-use, not value-bound — and it
is an acknowledged scope boundary of the wire/reference module (the production STARK relation plus
the settlement chain must bind amount to the actual L1 UTXO). It is recorded here so the PR #340
verdict is explicit about what this layer does *not* cover.

**Severity: Low / Informational** (out of scope for this module, but a real conservation boundary).

---

## 6. New issues introduced by the fix

### N1 — Snapshot is trusted local state; economic provenance is not re-checked (Informational)

`from_bytes` validates structure (magic, network, counts, dedup of nullifiers/leaves/L1 ids,
trailing bytes) and rebuilds the note tree and anchors deterministically from the journal
(`shielded_v3_settlement.rs:421-463`), but it does not re-derive sighashes or re-verify that
recorded note commitments were actually funded. A forged snapshot — i.e. an attacker who can write
the node's own snapshot file — can inject arbitrary `output_commitments`, which become accepted
anchors and spendable notes on load. This is consistent with the documented design ("the note tree
and anchor set are rebuilt from the journal on load", `:77-78`), which guarantees *consistency*
(snapshot and tree can never disagree) rather than *authenticity*. It is not a remote attack and is
inherent to any persisted-state restore. Recorded for completeness; no action required.

### N2 — Snapshot magic and note-commitment format change (Informational)

The snapshot magic was bumped `MCS3REG1` → `MCS3REG2` (`shielded_v3_settlement.rs:54`) and the
note commitment gained a `prf_seed_hash` component (`shielded_v3.rs:238-248`). Any node that
persisted a snapshot under head `c7b579a10d` will fail to load it (bad magic), and any note
committed under the old format is unspendable under the new verification. This is correct and
intended — the formats are semantically incompatible — but it is a breaking change to persisted
state. Wire/reference scope with no activation, so no consensus impact. Informational.

### N3 — Panics, unwraps, integer overflow, mixed-bundle conservation: none found

- **Panic/unwrap:** no `unwrap`/`expect`/`panic!` on the non-test settlement path. `from_bytes`
  uses a bounded `take` helper with explicit length checks before every slice/index
  (`shielded_v3_settlement.rs:312-334`), and every count is capped before it is used as a length
  (`:356,372,390`) or a loop bound (`:347`). `rollback_to` and `record_bundle` return `Err` rather
  than panicking on a full tree or a malformed replay.
- **Integer overflow:** value arithmetic uses `u128` accumulation with per-note `u64` amounts each
  bounded by `MAX_SHIELDED_V3_AMOUNT = i64::MAX` (`shielded_v3.rs:856-892`); at most 8 inputs +
  1 deposit, so the sum cannot approach `u128::MAX`, and the explicit
  `total_in/total_out > MAX_SHIELDED_V3_AMOUNT` cap (`:892-894`) rejects oversized totals.
  Snapshot length arithmetic (`n_nf * 32`, `n_leaves * 36`, `n_outs * 32`) operates on values
  capped at 8, so no multiplication overflow; the record-count bound uses division (`:347`).
- **Mixed-bundle conservation:** `total_in = public_deposit_amount + Σ input amounts`,
  `total_out = public_withdraw_amount + Σ output amounts`, equality enforced
  (`shielded_v3.rs:856-895`). A mixed spend+deposit bundle cannot inflate: any deposited value is
  balanced by output value, and the deposit id is still single-use. The only value boundary not
  enforced is the L1 output amount itself (see R2).

---

## 7. Verification performed

- `cargo`/`rustc` are **not installed** in this lane environment, so the crate suite could not be
  re-run here. This is consistent with the job brief (the suite was already run by Muse QA on this
  head: 45 passed, 0 failed). The audit above is a source-level audit of the fix, not a re-run.
- Command recorded: `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-wire`
  → `cargo : The term 'cargo' is not recognized`.
- Reviewed: `git show 3132375cfb` (full diff of the fix), `git show c7b579a10d:<settlement file>`
  (pre-fix baseline), and the two merged adversarial test files. The merged tests cover each of the
  three main defects plus multi-input rejection, signed-field tampering, leaf-index aliasing,
  conservation, same-note-twice-deposited, partial rollback, and truncated/oversized snapshots.

## 8. Conclusion for the second verdict

The three original defects are genuinely closed by mechanisms that bind the seed to the note
(§1), gate spends on registry-produced anchors (§2), and make L1 deposits single-use (§3); the
five smaller points are likewise closed (§4). Two residual items remain: R1 (the
"identical-resubmit" rule is documented but not enforced — a freed WOTS+ leaf can be re-used to
sign a different bundle after a rollback, Medium) and R2 (L1 deposit value is not bound to the L1
output, Low/informational). No new panic, overflow, or conservation defect was found in the fix
itself (§6). This report is an input to the PR #340 verdict, not a verdict.
