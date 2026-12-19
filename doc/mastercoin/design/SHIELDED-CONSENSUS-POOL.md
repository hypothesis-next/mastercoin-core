# Consensus-enforced shielded pool for Mastercoin-native assets (Phase 0 design)

**DESIGN — not built, not activated, not audited.**

**Status:** Design only, written 16 Dec 2026 after the lead maintainer approved the
recommendation in the shielded-payments path study. Nothing in this document is
implemented unless a line cites a file that exists on `main` today. Effort
figures are estimates. QA owner for any later implementation: Muse.

**Scope:** Mastercoin-native properties (MSC and user-issued tokens). Shielding BTC
itself is out of scope here; it would need a bridge, and the least-trust bridge
option on Bitcoin today is a 1-of-N BitVM2-style design
([BITVM-BRIDGE.md](../BITVM-BRIDGE.md), [BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md), #59).

---

## 1. Why this design

The current shielded pool is run by a 2-of-3 operator federation:

- Only a 48-byte `MSC1` state-root checkpoint is written to Bitcoin, and
  Mastercoin consensus does not validate it
  ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3).
- The federation holds the note list and nullifier set, so data availability
  depends on the operators ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3,
  `GET /transcript`).
- In-pool transfers cost 0 L1 vB because they are unpublished federation state
  ([POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md), "In-pool shielded transfer").
- A pre-signed `nLockTime` refund covers only un-admitted peg-ins. After the
  first in-pool transfer, exit depends on the quorum
  ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.4.4). The quorum-death exit is
  open in #306, and no construction is specified there yet.

Mastercoin-native tokens exist only as state that every Mastercoin node derives
from Bitcoin data. If shield, transfer and unshield become Mastercoin
transaction types that every node verifies, the pooled tokens are held by
protocol rules, not by keys. No custodian, no admin key, and exit is an ordinary
unshield transaction.

**The federation pool stays signet/prototype-only.** It remains useful for signet
experiments and for the #306 force-exit design work on that pool, but it is not a
mainnet path.

## 2. Transaction types (names provisional)

All three are new Mastercoin types behind one new feature gate,
`FEATURE_SHIELDED_CONSENSUS`, parked at `NEVER_ACTIVATED_BLOCK` until the
lead maintainer sets an activation height. Type numbers are to be assigned in
the §3.2 registry of [MASTERCOIN-SPEC.md](../MASTERCOIN-SPEC.md) when specified.

### 2.1 SHIELD (public balance -> pool)

- Sender: `vin[0]` address, as for every Class C transaction
  ([MASTERCOIN-SPEC.md](../MASTERCOIN-SPEC.md) §3.4).
- Payload: version, `property_id`, amount, note commitment, encrypted note.
- Effect: debit the sender's public balance by `amount`, credit the pool's
  per-property balance (the turnstile, §3), append the note commitment to the
  pool's note list.

### 2.2 SHIELDED_TRANSFER (in-pool)

- Payload: the existing M2 transfer wire format
  (`rust/crates/mastercoin-shielded/src/shielded_m2.rs`): decoy rings with
  Triptych linkable ring proofs (the linking tag is the nullifier), 64-bit
  Bulletproofs, asset surjection, and a Schnorr balance proof. Zero trusted
  setup. No proof system change in Phase 1.
- Effect: every node verifies the proof against the pool's note list, rejects
  any nullifier already spent, records the nullifiers, and appends the output
  commitments. No public balance changes.
- Ordering: Bitcoin block and transaction order, like every other Mastercoin
  transaction. A reorg rolls pool state back the same way Omni state rolls back
  today.

### 2.3 UNSHIELD (pool -> public balance)

- Payload: a spend proof for the notes being exited, the nullifiers, the exit
  `property_id`, the exit amount, and the public destination address.
- Effect: verify the proof, mark the nullifiers spent, debit the pool's
  per-property balance, credit the destination's public balance.
- Exit guarantee: an unshield is an ordinary Mastercoin transaction. It needs no
  operator, has no timelock race and no expiry. This is the force-exit for
  Mastercoin-native assets.
- Privacy: an unshield reveals amount, property and destination. Fixed exit
  denominations (already used by the bridge for decorrelation,
  `split_canonical_denominations` in `l1_bridge.rs`) are recommended.

## 3. Per-property turnstile

For each `property_id`, consensus keeps `pool_balance`:

- SHIELD adds `amount`.
- UNSHIELD subtracts `exit_amount`, and is rejected if the result would be
  negative.
- SHIELDED_TRANSFER leaves it unchanged.

So the pool can never pay out more of a property than was shielded into it. A
soundness bug in Triptych, Bulletproofs or the balance proof could then move
value inside the pool or drain the pool, but it could not inflate public supply.
This is the pattern of Zcash's turnstile (ZIP 209).

A related but separate job, the L1 reserve turnstile for the federation bridge
(#271), enforces a similar bound at the bridge boundary. Phase 1 should reuse
its findings rather than duplicate it.

## 4. Per-block verification cap

Measured on one box with `poc-rs bench-m2 1024 k` (single thread): M2 verify
takes 52.6 ms at ring 16, 67.4 ms at ring 64, 124.1 ms at ring 256.

A block full of ring-64 transfers would carry on the order of 1,100 proofs,
about 74 s of single-thread verification (estimate from those timings times the
count; ring 256 about 106 s). An attacker could pay to slow every Mastercoin
node.

So consensus counts the shielded verifications in each block and rejects
shielded transactions past a fixed cap. The cap value is a parameter to set from
benchmarks, not chosen here. Batch verification is a later optimisation.

## 5. Data carrier (open design question)

A M2 transfer is 3,136 B at ring 16 and 3,590 B at ring 64 (measured,
`bench-m2`), before real post-quantum envelopes. Class C `OP_RETURN` is
limited by `MAX_OP_RETURN_RELAY = 83` bytes, so it cannot carry a proof.
Mainnet Omni accepts multisig outputs (Class B, `MULTISIG_BLOCK = 0`), while
native witness inputs are parked at `NEVER_ACTIVATED_BLOCK`
([MASTERCOIN-SPEC.md](../MASTERCOIN-SPEC.md) §3.1).

The Phase 1 spec job must choose and size the carrier (Class B chunks,
witness data behind a `P2SH` wrapper, or another option), with measured
sizes and relay behaviour. This document does not pick one.

## 6. Cost

The cost of publishing every proof on Bitcoin is the price of removing custody.
Computed estimates (model in the path study, checked against the 154 vB P2TR
anchor in [FEES.md](../FEES.md)):

| Design | Per private transfer at batch 100 | Per private transfer at batch 1,000 |
|---|---:|---:|
| Phase 1, M2 ring 16–64, witness carrier | about 790–906 vB | about 790–906 vB |
| Phase 1, same, with PQ envelopes on chain | about 1,370–1,485 vB | about 1,370–1,485 vB |

Phase 1 buys privacy plus trustless exit, not cheap payments. A later phase
would publish only small nullifiers with client-side proofs; its proof size and
prover cost are not measured yet. Public copy must not claim cheap private
payments until that is built and audited.

## 7. Phases (effort figures are estimates)

1. **Phase 0 (this document):** docs only.
2. **Phase 1:** spec, C++ consensus state behind the gate, Rust verifier hookup,
   regtest tests, parser fuzz target; signet run. Estimate: about 6–10 weeks of
   lane time.
3. **Later:** a cheaper client-side-proof design (proof system not chosen),
   outside audit, then mainnet only at a height the lead maintainer approves.
4. **Optional, last:** shielded BTC through a 1-of-N BitVM-style bridge.

## 8. Known gap: production Rust bridge peg-out custody

In the production Rust bridge, peg-outs are broadcast with `sendtoaddress`
(native BTC) or `omni_send` (Mastercoin properties) from the bridge node's own
wallet (`rust/crates/mastercoin-shielded/src/l1_bridge.rs`,
`send_to_address_btc` at lines 218-231 and `flush_pegouts_for_epoch` at
lines 734 and 785). No 2-of-3 signing path for peg-outs was found in that crate; the
2-of-3 P2SH peg-out exists in the Python prototype
(`contrib/mastercoin/poc/bridge.py`). How keys are held in a real deployment
was not checked. For the federation pool this means the documented 2-of-3
custody is not what the production bridge code enforces today.

---

*DESIGN — not built, not activated, not audited.*
