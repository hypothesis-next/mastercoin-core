# #306 holder-harm inventory — shielded layer as merged on `main`

**Scope.** This inventory covers the shielded layer exactly as merged on
`main` at `53b1130583`: the force-exit module (PR #416,
`rust/crates/mastercoin-shielded/src/force_exit.rs`), the L1 serializer and
confirmed-exit evidence producer (PR #495,
`rust/crates/mastercoin-shielded/src/exit_l1.rs`), shielded v3 settlement
(PR #340, `rust/crates/mastercoin-wire/src/shielded_v3_settlement.rs` with
`rust/crates/mastercoin-wire/src/shielded_v3.rs`), and the pooled M2
pool/bridge/wallet daemons (`pool_server.rs`, `l1_bridge.rs`,
`wallet_daemon.rs`, `operator.rs`, `wal.rs`). Docs only; no code changed.

**Method and honesty rule.** Every harm below cites `file:line` read on this
branch. "Prevented" means the cited code refuses the bad path. "Partially
mitigated" means a real mechanism exists but a stated residue remains.
"Open" means the harmful path is reachable, or the protective path is not
wired into any shipped daemon on `main`. Where a claim could not be verified
from the code, it is marked **UNVERIFIED** instead of asserted. Two framing
facts shape many rows: (1) `force_exit`/`exit_l1` and the v3 settlement
registry have **no production caller** in any `src/bin` daemon on `main`
(verified by search; only tests call them); (2) fix commits for rotation
re-binding, exit-wallet wiring, #482 and #483 exist on unmerged branches
and are therefore *not* counted as mitigations here.

**Counts: 42 harms — 5 prevented, 23 partially mitigated, 14 open.**

**Three most serious open harms.** (1) **P33:** pooled-note holders have no
working peg-out path in the shipped daemons at all. (2) **V24 (#483):** v3
deposit value is not bound to its L1 output, so the reference settlement
layer can mint up to `i64::MAX` against any unused outpoint id. (3) **G11:**
force-exit checkpoint "signatures" are modelled pubkey possession, not
signature verification, so binding checkpoints can be forged.

Residual gates named in the task are used verbatim: **#482** (WOTS+ leaf
tombstones across rollback), **#483** (bind v3 deposit value to its L1
output), **rotation re-binding** (re-bind a note to its rotated vault), and
**exit-wallet wiring** (wire force-exit/peg-out into wallet/pool/bridge
daemons).

---

## G — Segregated-vault force-exit layer (`force_exit.rs`, `exit_l1.rs`)

### G1. Operator-only theft of a canonical vault — Prevented (script level)
Scenario: two colluding operators try to spend a holder's vault to
themselves before the CLTV, with no holder signature. The canonical witness
script has exactly two paths and the holder key is mandatory on both:
cooperative `holder AND 2-of-3` and unilateral `holder after CLTV + preimage`
(`force_exit.rs:399-421`); the modelled spend check refuses every
operator-only attempt (`force_exit.rs:484-507`). Mitigation: **prevented**
for honestly created, wallet-verified vaults. Residue: this holds only if
the wallet verified the script (G2) and the note is vault-backed at all
(P33/G19).

### G2. Wallet accepts a non-canonical vault with an operator-only path — Partially mitigated
Scenario: operators fund a look-alike script that omits the holder from one
path; a holder who does not verify accepts a note they can never exit. The
library refuses any non-canonical script by exact byte equality
(`force_exit.rs:439-460`), and `accept_note` requires script + binding proof
+ unspent vault (`force_exit.rs:1149-1176`). Mitigation: **partially** —
the check exists, but no wallet daemon calls `wallet_verify_vault` or
`accept_note` on `main`. Gate: **exit-wallet wiring**.

### G3. Quorum-death exit delay until CLTV (~6 months) — Partially mitigated
Scenario: all operators die permanently; the holder cannot use the
unilateral path until `funding_height + 26_208` (~6 months)
(`force_exit.rs:94`, enforced at `force_exit.rs:493-496` and
`exit_l1.rs:270-272`). Capital is locked for the full delay even though the
exit is certain. Mitigation: **partially** — the delay is the designed
price of supersession safety, and a holder-authored serializer now exists
(`exit_l1.rs:317-403`), but no early-exit claim leaf exists (Track B
deferred, `FORCE-EXIT.md` §10.8). Gate: **exit-wallet wiring** for usability;
latency itself needs the D1 root-authentication work named in the design.

### G4. Operator refusal of admission / rotation / cooperative peg-out — Partially mitigated
Scenario: live operators simply refuse to sign; transfers and cooperative
exits freeze indefinitely. Script cannot compel signatures; the only
recourse is waiting for the CLTV unilateral path (`force_exit.rs:493-505`).
Mitigation: **partially** — theft is prevented and exit is bounded by CLTV,
but liveness of live service is wholly operator-dependent. Gates:
**rotation re-binding**, **exit-wallet wiring**.

### G5. Vault rotation strands the note: registry cannot re-bind — Open
Scenario: a vault is rotated to a new holder; the note must move its binding
to the new vault. On `main` the registry is append-only: `bind` refuses a
second binding for the same note or vault with `DoubleClaim`
(`force_exit.rs:958-985`), there is no `rotate` method, and `plan_rotation`
returns only `{old_outpoint, new_outpoint, new_vault}` — no note, no
registry update, no exit package (`force_exit.rs:763-771`). Consequence
path: the new vault has no bound pair, so confirmed-exit import for it fails
at `bound_note_for_vault` (`force_exit.rs:1323-1325`). Mitigation: **open**.
Gate: **rotation re-binding**.

### G6. Previous-holder + operator collusion inside a rotation epoch — Partially mitigated
Scenario: a note changes hands off-chain; before the L1 rotation confirms
(6 confirmations, `force_exit.rs:100`), the previous holder — whose key the
unrotated script still names — colludes with two operators to spend the
vault cooperatively. The library labels this window
`IntraEpochMaliceUncovered` (`force_exit.rs:734-754`) and
`verify_rotation_outputs` forces the sender to name the intended recipient
before co-signing (`force_exit.rs:801-834`). Mitigation: **partially** —
exposure is named and bounded at rotation finality, but per-transfer L1
rotation is not wired (G5/G20). Gate: **rotation re-binding**.

### G7. CLTV ladder exhaustion freezes transfers — Partially mitigated
Scenario: after ~24 re-bindings (`26_208 − 24×1_008` above the `2_016`
floor), `rebind` fails closed with `CltvScheduleExhausted`
(`force_exit.rs:371-394`); a fresh vault then requires a cooperative
peg-out + re-vault. If operators are dead at that point, transfers are
frozen (the current vault's exit still works at its CLTV). Mitigation:
**partially** — fail-closed, no silent weakening. Gate: **rotation re-binding**.

### G8. Same note exited twice under two different vaults — Partially mitigated
Scenario: a holder (or colluding previous holder) presents pair-consistent
exit packages for one note against two vaults. Pair-derived nullifiers
differ per vault (`force_exit.rs:518-524`), so the nullifier set alone
cannot stop this; the ledger therefore also keys exclusion by note
(`force_exit.rs:1276-1292`) and `bind` refuses a second vault per note
(`force_exit.rs:971-977`). Mitigation: **partially** — correct within one
registry/ledger instance; whether all operators/wallets share one instance
after a partition is **UNVERIFIED** (no sync caller on `main`). Gate:
**exit-wallet wiring**.

### G9. Bare nullifier publication burns a victim's note — Prevented
Scenario: a non-holder publishes a victim note's nullifier to burn it so the
note can never be spent again. Import with no vault-spend evidence is
ignored and spends nothing (`force_exit.rs:1313-1320`), and presented
evidence must match the registry's bound pair exactly
(`force_exit.rs:1323-1336`). Mitigation: **prevented**, provided import goes
through `import_confirmed_exit`/`import_scanned_exit` (see G10 for the
out-of-band construction residue).

### G10. Forged exit evidence burns a note in the ledger — Open
Scenario: an attacker who can call the importer fabricates
`ConfirmedExitEvidence` (all fields public, `force_exit.rs:1205-1209`;
`from_confirmed_tx` trusts descriptor fields, `force_exit.rs:1213-1219`) for
a victim's bound vault with the correct pair-derived nullifier, without any
L1 spend occurring. `import_scanned_exit` re-checks only that *some* block
at the claimed height matches the claimed hash; it never re-fetches the
block or re-verifies tx inclusion (`exit_l1.rs:932-961`). The module doc
itself flags this residual (`exit_l1.rs:40-42`). Effect: the note is marked
exit-spent in pool accounting while the vault UTXO is untouched — the
holder's in-pool spend is frozen/doomed. Mitigation: **open**. Gate:
**exit-wallet wiring** (evidence must be constructed only from scanned
blocks at every call site).

### G11. Forged quorum checkpoints in the force-exit binding layer — Open
Scenario: an attacker constructs a `QuorumCheckpoint` listing any two
operator pubkeys; `wallet_verify_binding` counts distinct *listed* expected
operator pubkeys and never verifies a signature over the payload
(`force_exit.rs:1059-1069`, `force_exit.rs:1093-1100`). The field docs admit
signature validity is "modelled as possession of the attesting keys"
(`force_exit.rs:1046-1052`). With a forged checkpoint an attacker can anchor
a fake binding root and double-assign a vault (G13). Mitigation: **open** —
contrast the pooled layer, which does real Schnorr verification
(`operator.rs:59-84`). Gate: **exit-wallet wiring**.

### G12. Checkpoint equivocation splits holders' views — Partially mitigated
Scenario: operators anchor two different roots for the same epoch and serve
each to a different wallet subset. `detect_equivocation` produces publishable
evidence (`force_exit.rs:1128-1141`) and stale epochs are refused
(`force_exit.rs:1090-1092`), but detection is not prevention or punishment,
and nothing on `main` distributes equivocation evidence. Mitigation:
**partially mitigated**. Gate: **exit-wallet wiring**.

### G13. Mis-issuance: one vault bound to two notes / note with no vault — Partially mitigated
Scenario: operators bind one vault to two notes (only one can ever exit) or
admit a note with no vault at all. Within one registry `bind` refuses both
(`force_exit.rs:968-977`) and `accept_note` refuses unspent-check failures
(`force_exit.rs:1172-1174`). Residue: a forged checkpoint (G11) lets a
wallet accept a proof under an attacker root, defeating the gate; and
aggregate solvency does not check per-vault assignment. Mitigation:
**partially mitigated**. Gate: **exit-wallet wiring**.

### G14. Loss of exit package / preimage makes the note unrecoverable — Open
Scenario: the holder loses the 32-byte preimage or the mirrored
`ExitPackage` (`force_exit.rs:526-535`); after operator death no party can
recompute it, so the vault can never be spent unilaterally. Seed derivation
exists only inside the planning helper (`force_exit.rs:686`), and no wallet
on `main` derives or stores packages. Mitigation: **open** — by design there
is no quorum-dead recovery once both seed and package are lost. Gate:
**exit-wallet wiring**.

### G15. Exit under-priced: fee sized on an assumed 180 vB — Partially mitigated
Scenario: `build_unilateral_exit` sizes the fee as `180 × rate`
(`force_exit.rs:599-605`); the serializer computes the actual `vsize` only
after signing and never reconciles fee-to-vsize (`exit_l1.rs:383-399`), and
a zero caller rate is silently floored to 1 sat/vB (`force_exit.rs:600`).
If the real exit vsize exceeds 180, the effective rate is below the intended
rate exactly during fee congestion. Mitigation: **partially** — the holder
authored the fee and holds a 1,000-sat CPFP anchor (`force_exit.rs:98`),
but the anchor caps the bump. The 180-vs-actual discrepancy was already
flagged at PR #495 merge and not fixed there. Gate: **exit-wallet wiring**.

### G16. Smallest denomination cannot exit at high fee rates — Open
Scenario: a 10,000-sat vault (`force_exit.rs:93`) at fee rates above roughly
50 sat/vB cannot cover `fee + 1,000-sat anchor` from the vault under the
single-input builder (`force_exit.rs:601-610`; serializer is strictly
1-in/3-out, `exit_l1.rs:343-366`). The builder errors (`Overflow`/
`ZeroAmount`) and the holder has no in-library way to add fee inputs.
Mitigation: **open** (funds stay vaulted until rates fall; no alternative
path is built). Gate: **exit-wallet wiring**.

### G17. Dust payout output — Prevented
Scenario: high fees leave a sub-dust payout that nodes refuse to relay,
stranding the exit in the mempool. `validate_exit_tx` and the strict parser
refuse payout `< 546` sats (`exit_l1.rs:296-298`, `exit_l1.rs:506-508`);
`force_exit` refuses zero payout (`force_exit.rs:607-610`). Mitigation:
**prevented** as a relay trap (the exit simply does not build; cf. G16 for
the economic residue).

### G18. Non-expressible remainder / sub-denomination deposits left uncovered — Partially mitigated
Scenario: a 9,999-sat deposit decomposes to zero vaults with the full amount
as remainder (`force_exit.rs:644-660`, `force_exit.rs:666-668`); a caller
that ignores `uncovered_remainder_sats` mints pool value with no exit
backing. Mitigation: **partially** — the remainder is disclosed in the plan
type, but no caller on `main` enforces surfacing it. Gate: **exit-wallet wiring**.

### G19. Planned (synthetic) outpoints mistaken for funded vaults — Open
Scenario: `plan_direct_pegin` invents funding tx hashes from seed material
(`force_exit.rs:695-696`); these are planning artifacts, not L1 transactions.
Nothing on `main` turns a `PeginPlan` into a funded vault, so a wallet that
treats plan output as funded holds exit packages against nonexistent UTXOs.
Mitigation: **open**. Gate: **exit-wallet wiring** (direct-to-vault funding
builder missing).

### G20. No cooperative/rotation transaction builder on `main` — Open
Scenario: supersession requires a holder+operator cooperative spend into a
re-bound vault, but `exit_l1` serializes only the unilateral exit
(`exit_l1.rs:317-403`); rotation exists only as a descriptor planner
(`force_exit.rs:763-790`). The live rotation half of the protocol cannot be
executed by shipped Rust code. Mitigation: **open**. Gates: **rotation
re-binding**, **exit-wallet wiring**.

### G21. Shallow-confirmation exit import — Partially mitigated
Scenario: an exit is imported after 1 confirmation and a reorg then removes
it; pool accounting diverges from L1. The scanner refuses unconfirmed/wrong
blocks and requires a caller-stated `min_confirmations ≥ 1`
(`exit_l1.rs:857-897`), and import re-checks the block against the current
best chain (`exit_l1.rs:946-960`). Residue: nothing enforces the protocol's
6-confirmation figure (`force_exit.rs:100`); a caller passing 1 reopens the
window. Mitigation: **partially mitigated**. Gate: **exit-wallet wiring**.

### G22. Vault existence/denomination privacy leakage — Partially mitigated
Scenario: segregated fixed-denomination vaults publish live note count per
denomination (`force_exit.rs:93`), and an exit links vault, amount, payout
address and nullifier on L1. Mitigation: **partially** — batching
(`force_exit.rs:99`) and P2WSH hash-hiding (`force_exit.rs:200-206`) exist,
but no anonymity-set quantification exists on `main` (design §5); the last
holder out exits with effectively no anonymity set. Gate: none named in
this task; recorded as disclosed cost.

---

## V — Shielded v3 settlement layer (PR #340)

### V23. WOTS+ leaf signs two messages after a rollback — Open — gate #482
Scenario: bundle B1 settles with leaf L0, a rollback orphans B1, and a
*different* bundle B1′ reuses L0. `rollback_to` clears `used_leaves` and
rebuilds only from the surviving journal
(`shielded_v3_settlement.rs:236-272`), so the check at
`shielded_v3_settlement.rs:181-186` passes for B1′; the "identical bundle
only" rule is documented but unenforced
(`shielded_v3_settlement.rs:41-43`). One-time key collapse lets an observer
forge further signatures under L0. Mitigation: **open** on `main`. Gate: **#482**.

### V24. Deposit value not bound to the L1 output (unbounded mint) — Open — gate #483
Scenario: `L1DepositId` is only `(txid, vout)`
(`shielded_v3.rs:285-289` per the merged audit
`doc/mastercoin/rereview/SETTLEMENT-340-FIX-AUDIT.md:216-223`);
`public_deposit_amount` is spender-supplied up to `i64::MAX`
(`shielded_v3.rs:687-692`), and a deposit-only bundle needs no signature and
no L1 lookup (`shielded_v3_settlement.rs:479-506`). Anyone can name any
unused outpoint id — including a dust UTXO they do not own — and mint up to
`i64::MAX` of shielded value, diluting every holder. The registry has no
production caller on `main`, which bounds today's blast radius but not the
layer's. Mitigation: **open**. Gate: **#483**.

### V25. L1 deposit id resurrected by rollback (double-mint on new fork) — Partially mitigated
Scenario: a settled deposit is orphaned by rollback; its id leaves
`used_l1_deposits` (rebuild at `shielded_v3_settlement.rs:247-260`), so the
same L1 output can mint a second, different note on the new fork. The
single-use check itself is sound while the journal stands
(`shielded_v3_settlement.rs:172-176`, `:220-222`). Mitigation: **partially**.
Gate: **#482**-family rollback tombstoning (the #482 commit on its branch
tombstones WOTS+ leaves; whether it also covers deposit ids is
**UNVERIFIED** from `main`).

### V26. Rollback resurrects spent notes and erases received notes — Partially mitigated
Scenario: rollback to an earlier acceptance length frees nullifiers
(`shielded_v3_settlement.rs:245-254`) so a note can be re-spent to different
outputs on the new fork, while notes received from orphaned bundles vanish
from the rebuilt frontier (`shielded_v3_settlement.rs:261-269`) and their
sender can spend the original elsewhere. Mitigation: **partially** — rebuild
is deterministic and exact for the surviving journal, but no finality depth
discipline is enforced by the registry itself. Gate: rollback/finality
semantics (adjacent to **#482**).

### V27. Forged snapshot injects spendable notes — Partially mitigated
Scenario: an attacker who can write the registry snapshot file crafts a
journal with arbitrary `output_commitments`; `from_bytes` accepts them as
accepted anchors without re-deriving sighashes or provenance
(`shielded_v3_settlement.rs:442-457`). Structural caps and dedup do reject
truncated/hostile snapshots (`shielded_v3_settlement.rs:347-395`,
`:419-441`). Mitigation: **partially mitigated** (consistency yes,
authenticity no — snapshot is trusted local state). Gate: none named;
recorded open under snapshot authenticity.

### V28. Double-spend via the public-authorization API alone — Partially mitigated
Scenario: a caller settles on `verify_public_authorization`, which accepts a
fabricated nullifier for an already-spendable note (documented at
`shielded_v3.rs:805-812`). The settlement entry point refuses public-only
settlement and runs openings + registry checks
(`shielded_v3_settlement.rs:479-506`). Mitigation: **partially** — safe if
`settle_bundle` is the only caller path; the hazardous public API remains.
Gate: none named (API discipline at wiring time).

### V29. Zero-amount notes mintable — Open (minor)
Scenario: `NoteOpeningV3` validation bounds amount above (`i64::MAX`) but
never refuses zero (`shielded_v3.rs:204-232` checks shown at
`:207-228`), so zero-value outputs consume tree leaves and bundle slots.
No dilution results (conservation is exact,
`shielded_v3.rs:892-895`), but leaf exhaustion (V30) arrives sooner.
Mitigation: **open**. Gate: none named.

### V30. Note-tree exhaustion freezes all holders — Partially mitigated
Scenario: at `2^20` leaves (`shielded_v3.rs:42`) every further append fails
(`shielded_v3.rs:402-405`); `record_bundle` fails atomically before mutation
(`shielded_v3_settlement.rs:193-202`). No successor-tree migration exists in
the registry. Mitigation: **partially** — fail-closed (no corruption), but
permanent freeze at capacity. Gate: none named.

### V31. Amount overflow / conservation inflation — Prevented
Scenario: many maximum-amount inputs sum past `u64`. Accumulation is `u128`
with an `i64::MAX` total cap on both sides and exact equality required
(`shielded_v3.rs:856-895`); per-note amounts above `i64::MAX` are rejected
(`shielded_v3.rs:166-170`). Mitigation: **prevented** within this layer.

### V32. Cross-network replay — Prevented
Scenario: a bundle signed for regtest is replayed into the mainnet registry.
The registry refuses network mismatch (`shielded_v3_settlement.rs:166-168`)
and the network byte is inside the sighash (`shielded_v3.rs:773`).
Mitigation: **prevented**.

---

## P — Pooled M2 pool / bridge / wallet daemons (incumbent live path)

### P33. Pooled peg-out is not wired in any shipped daemon — Open
Scenario: a holder submits an M2 transfer with a peg-out exit; the pool
verifies exits for conservation (`shielded_m2.rs:690-696`) but then only
appends note outputs (`pool_server.rs:341ff` transfer apply path) and never
queues the exit. The wallet exposes only in-pool sends
(`wallet_daemon.rs:917-976`), the bridge `watch` loop only scans and mints
peg-ins (`mastercoin-shielded-bridge.rs:286`), and `flush_pegouts*` has no
caller in any bin. The holder's note is burned in-pool with no L1 payout
path in the shipped system. Mitigation: **open**. Gate: **exit-wallet wiring**.

### P34. Bridge flush drops queued exits on a mid-flush failure — Open
Scenario: `flush_pegouts_for_epoch` dequeues all mature exits and persists
that removal *before* broadcasting (`l1_bridge.rs:747-771`), then broadcasts
sequentially with `?` on each send (`l1_bridge.rs:792-802`). A failure on
exit *k* loses exits *k..n* permanently (not re-queued; the sent list is
lost with the `Err`), and frozen-address exits are returned as `blocked`
rather than re-queued (`l1_bridge.rs:754-755`). Mitigation: **open**
(latent today only because P33 leaves it uncalled). Gate: **exit-wallet wiring**.

### P35. Queued-exit persistence failure is ignored — Open
Scenario: `queue_pegout`/`queue_pegout_at_epoch` discard `save_state`
errors (`l1_bridge.rs:717-737`); a crash then loses the exit after the pool
has already burned the note. Mitigation: **open**. Gate: **exit-wallet wiring**.

### P36. Peg-in double-mint across the crash window; pool has no dedup — Partially mitigated
Scenario: the bridge POSTs `/v2/pegin`, then records the mint locally
(`l1_bridge.rs:651-662` Omni, `:693-704` native BTC); a crash between POST
and save re-scans and re-POSTs the deterministically derived note. The pool
appends every peg-in without a duplicate-commitment check
(`pool_server.rs:306-337`), so the holder is credited twice for one deposit
— dilution of all holders. Mitigation: **partially** — bridge-side
`minted_txids` + save-after-each-mint narrows the window but the pool, the
system of record, does not dedup. Gate: none named (peg-in idempotency).

### P37. Deposit from an unregistered sender is stranded silently — Open
Scenario: an Omni deposit to the peg address from a sender with no
registered intent is skipped (`l1_bridge.rs:636-638`) and the scan cursor
advances past its height (`l1_bridge.rs:707-710`), so it is never examined
again; registering the intent afterwards does not recover it. The BTC path
keys intents by exact address string (`l1_bridge.rs:673-675`); format/case
mismatch behaviour is **UNVERIFIED**. Mitigation: **open**. Gate:
**exit-wallet wiring** (intent registration must precede deposit).

### P38. Reorged-out deposits stay minted; deep reorgs go undetected — Partially mitigated
Scenario: a deposit mints at low confirmations, then its block is reorged
out. `rollback_to_height` rewinds hashes/cursor but never purges
`minted_txids` (`l1_bridge.rs:534-545`), so the shielded note remains
spendable against other holders' reserve. Detection walks back stored hashes
(`l1_bridge.rs:572-588`) but tracking is pruned to 2,048 heights
(`l1_bridge.rs:500-508`), beyond which the walk stops and the reorg is
missed. Mitigation: **partially** — the scan never mints below
`max(1, min_confirmations)` (`l1_bridge.rs:604-611`). Gate: none named
(bridge reorg hardening).

### P39. Pool admin-token holder can mint unbacked notes — Partially mitigated
Scenario: `POST /v2/pegin` is bearer-gated (`pool_server.rs:1429ff`) but the
pool checks only that points are on-curve (`pool_server.rs:313-317`); it
never verifies an L1 deposit. A token holder (the bridge operator) can mint
arbitrary commitments — dilution by operator misbehaviour. Mitigation:
**partially mitigated** (token + WAL audit trail; trust remains). Gate:
none named beyond operator trust model.

### P40. Epochs commit with empty attestations when no coordinator is configured — Partially mitigated
Scenario: a pool started without `--operator` flags runs with
`coordinator = None` (`mastercoin-shielded-pool.rs:381-390`), and
`flush_epoch` then commits a checkpoint with zero attestations
(`pool_server.rs:433ff`). Real Schnorr quorum verification exists
(`operator.rs:59-84`) but is bypassed by configuration. Mitigation:
**partially mitigated** (deployment-dependent). Gate: none named
(operator configuration).

### P41. Anchor-alone verifier accepts forged `MSC1` roots — Partially mitigated
Scenario: `RustL1AnchorVerifier::ingest_opreturn_payload` accepts any
decodable payload (`l1_bridge.rs:1742-1755`); the pool tag is a public
truncated hash (`wal.rs:26-35`), so anyone can anchor an arbitrary root, and
a first forged anchor poisons the epoch slot. Mitigation: **partially** —
no daemon caller of this verifier was found on `main` (verified by search),
so the surface is latent. Gate: none named (must not be wired without
quorum verification).

### P42. Wallet balances saturate silently on overflow — Partially mitigated (minor)
Scenario: `balances()` accumulates with `saturating_add`
(`wallet_daemon.rs:723`, `:737`), so a corrupted/overflowing note set
reports a wrong (capped) balance instead of an error. No funds move on this
path. Mitigation: **partially mitigated**. Gate: none named.

---

## Cross-cutting residues and non-claims

- **Operator disappearance (pooled layer).** Pooled BTC sits in the bridge
  node's wallet (`l1_bridge.rs:792-801` sends from the node); with pooled
  peg-out unwired (P33) and no vault backing for pooled deposits, operator
  death freezes pooled holders outright. The vault construction (G1-G4)
  addresses exactly this for vaulted notes only. Gate: **exit-wallet wiring**.
- **Holder key compromise / previous-holder knowledge** is treated as
  disclosed exposure (G6), not a code defect; no code on `main` revokes a
  known key without an L1 rotation spend (G20).
- **Privacy harm** beyond G22 (linkability of transfers, operator-visible
  note graphs) is real but outside the funds-frozen/diluted/taken framing
  of this inventory; no quantification is asserted here.
- **UNVERIFIED areas** (no claim made either way): multi-instance registry
  synchronisation (G8), native-BTC intent address formatting (P37),
  adaptor-swap record eviction effects at the 1,024-record cap, and any
  production behaviour of the v3 registry (no caller on `main`, V24).
- Fix branches for **#482**, **#483**, **rotation re-binding** and
  **exit-wallet wiring** exist outside `main`; per this inventory's scope
  they do not reduce any rating above until merged.
