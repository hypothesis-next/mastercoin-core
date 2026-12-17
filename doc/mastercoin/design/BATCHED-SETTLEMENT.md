# Batched settlement on Bitcoin: can Mastercoin be Bitcoin's Arbitrum? (issue #381)

**DESIGN — not built, not activated, not audited.** No code is authorised
by this document. Effort and cost figures marked *estimate* are computed
estimates, not measurements. Nothing here changes v0.12.0.1 consensus
behaviour on `main`; any new transaction type would sit behind a feature
gate parked at `NEVER_ACTIVATED_BLOCK` until a maintainer sets a height in
a separate change. QA owner for any later implementation: Muse.

This document answers issue #381: can Mastercoin occupy for Bitcoin the
position Arbitrum occupies for Ethereum — batched execution settled to L1
in a small footprint, with correctness verifiable on L1 — and what would
it take? The sandbox that produced this draft could not reach GitHub, so
the issue text itself was read through the job brief that quotes it (the
deliverable list and the maintainer's requirement triad of 16 Dec 2026).
The cost baseline, shielded-pool designs, and BitVM profile were read in
full from this repository; §9 lists exactly what was read and what could
not be verified.

## 0. Short answer

Mastercoin cannot be Arbitrum for Bitcoin in the literal sense, and this
document does not claim otherwise. Arbitrum settles general-purpose
execution to an L1 that can verify fraud proofs and force inclusion.
Bitcoin has no general computation, no native bridge contract, and no
in-protocol way to adjudicate an arbitrary state transition. Anything
Mastercoin builds in this direction is narrower: batched settlement of a
*fixed* transition set (shielded note transfers of Mastercoin-native
assets) whose correctness is carried by a composition of zero-knowledge
solvency, a per-property turnstile, and — for the BTC leg only — a
BitVM-style challenge game. Within that narrower scope, a credible
batched-settlement design exists for native assets. For BTC itself, the
triad below cannot be met today.

The maintainer's triad (issue #381, 16 Dec 2026) requires all three at
once, scored per asset class:

1. **Private** — transfers shielded inside the layer.
2. **Free** — zero cost to the transacting user; the user pays nothing
   and needs no BTC. Batched amortisation and/or the sponsor model may
   carry the network fee.
3. **Settle on demand** — any user can settle to, or exit to, Bitcoin
   whenever they want, unilaterally, without an operator's permission
   or cooperation.

**Triad score for the recommended design in this document (§6 gives the
reasoning; every "yes" below is conditional on the build listed there):**

| Asset class | Private | Free (user pays 0) | Settle on demand (unilateral) |
|---|---|---|---|
| Mastercoin-native assets (MSC, user properties) | Yes, in-pool (§2) | Yes, only via sponsor + batching (§4.2) — not free to the system | Yes, *if* the consensus pool ships (§2, §4.1); no on the federation pool today |
| BTC | Shielded only as a wrapped property inside the pool; the BTC leg itself is a bridge claim | Same sponsor mechanism can front fees, but does not fix exit | **No.** Blocked on #306; federation and BitVM bridges both fail unilateral exit today (§4.3) |

One sentence to quote without distortion: **batched settlement can make
native-asset transfers private and (to the user) free with on-demand
settlement, at well under 2 vB of L1 footprint per transfer at batch
1,000 for the commitment alone — but only if the data-availability cost
in §3 is paid, the consensus pool in
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) is built, and BTC
is excluded from the claim until #306 has a mechanism that survives
review.**

## 1. What gets batched, and the L1 footprint

### 1.1 The baseline to beat

[COST-MODEL.md](../COST-MODEL.md) is the baseline. A Mastercoin transfer
today is one Bitcoin transaction carrying a compact payload: a Class C
simple send is **172–257 vB** in the repository's fee model
([FEES.md](../FEES.md), generated from `contrib/mastercoin/size.py`) — in
detail, 257 vB (P2PKH), 197 vB (P2SH-P2WPKH), 172 vB (P2WPKH), 185 vB
(P2TR). Every node re-executes (re-parses and re-validates) every
transfer from Bitcoin data. There is no gas-metered execution and no
state rent; the scarce resource paid for is block space, once, at
Bitcoin's fee rate. Any batched design must beat ~172 vB and ~1
transaction per transfer *without* quietly moving trust somewhere worse,
and must state what "beat" means when most of the bytes move off-chain.

For reference within the same fee model: the two 154 vB anchors (tapret
and 32-byte `OP_RETURN`, both 154 vB because a P2TR output and a 32-byte
`OP_RETURN` output both serialise to 43 bytes) and send-to-many
(N = 50 at 42.8–47.4 vB per transfer, size only — it does not fit this
repository's 83-byte null-data limit and is not active on mainnet) are
the existing amortisation reference points ([FEES.md](../FEES.md)).
Send-to-many is batching of *outputs*; it is not batched settlement,
because every transfer's data still reaches L1 and every node still
re-executes every transfer.

### 1.2 The batch unit

The batch unit proposed here is an **epoch batch of shielded transfers**:
a set of in-pool `ShieldedTransferV2`/M2 transitions (multi-input,
multi-output, multi-asset note spends with nullifiers, Pedersen
commitments, 64-bit Bulletproofs, Triptych membership, and a Schnorr
balance proof — [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.2,
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §2.2), verified
against the pool's note list and nullifier set, shuffled before commit
(the prototype already stages, shuffles, and flushes epoch batches —
[POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §7), and then settled to
Bitcoin as one commitment plus the data §3 requires.

What is *not* batched:

- **Shield and unshield (pool entry/exit).** These change public
  balances and the per-property turnstile (§2). They can share an anchor
  transaction, but each entry/exit is an individually authorised public
  balance change; batching must never aggregate away *whose* public
  balance was debited. The prototype's peg-in/peg-out measured ~400 vB
  each way with legacy P2PKH/P2SH inputs (~401/400 vB measured,
  [POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §1), versus the 172 vB
  P2WPKH hypothesis. Peg-out decorrelation already batches exits into
  rounds with fixed denominations and a minimum batch size
  ([POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §8).
- **General computation.** Mastercoin offers no general-purpose
  execution ([COST-MODEL.md](../COST-MODEL.md)). There is no EVM to
  "execute in batch". The Arbitrum analogy therefore only carries to
  settlement of a fixed, narrow transition set. Anything that genuinely
  needs general computation cannot move here to save money; it was never
  the offer.
- **BTC movements.** BTC enters only as a wrapped property via a bridge
  (§4.3). Batching wrapped-property transfers inside the pool does not
  batch, or secure, the bridge's BTC leg.

### 1.3 Footprint numbers

Three settlement shapes must be kept separate, because they buy
different things with their bytes. All per-transfer figures below are
*estimates* (an even split of one transaction's fee; splits are
accounting, not a second miner fee — [FEES.md](../FEES.md)) unless marked
measured.

**Shape A — commitment only ("validium-like").** One 154 vB anchor
transaction commits to the whole batch (for example the existing 48-byte
`MSC1` checkpoint, `"MSC1" || pool_tag_8 || epoch_u32 || state_root_32`,
within `MAX_OP_RETURN_RELAY = 83` B —
[PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3). The transfers
themselves stay off-chain.

| Batch size | Per-transfer vB (*estimate*) | At 2 sat/vB | At 10 sat/vB | At 20 sat/vB | At 50 sat/vB |
|---:|---:|---:|---:|---:|---:|
| 10 | 15.4 | 30.8 sat | 154 sat | 308 sat | 770 sat |
| 100 | 1.54 | 3.08 sat | 15.4 sat | 30.8 sat | 77 sat |
| 1,000 | 0.154 | 0.308 sat | 1.54 sat | 3.08 sat | 7.7 sat |

These are the `ESTIMATE tapret / OP_RETURN anchor` rows of
[FEES.md](../FEES.md) verbatim: script vB split by an *assumed* batch
size, lower bound only, real witnesses can be larger. Shape A beats the
172–257 vB baseline by 11× at batch 10 and by over 1,000× at batch
1,000 — and proves almost nothing by itself. A state root on L1 without
the data behind it is an anti-equivocation device, not a settlement
guarantee: nobody can reconstruct state, exit from Merkle proofs alone,
or challenge a false transition they cannot see (§3). Shape A alone is
what the federation pool already does at 0 vB per unpublished in-pool
transfer (*assumption*, not a measurement — [FEES.md](../FEES.md) layer
rows; measured as 0 vB in [POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md)
§1), and its exit story is exactly the #306 gap (§4.3). **Shape A must
never be quoted as "settled to L1" without the §3 data.**

**Shape B — every proof on L1 ("rollup-like", universal
re-verification).** Every `SHIELDED_TRANSFER` proof is published on
Bitcoin and verified by every Mastercoin node, as designed for Phase 1
of the consensus pool. There is no amortisation win to quote: the
consensus-pool design computes **about 790–906 vB per private transfer**
(about 1,370–1,485 vB with post-quantum envelopes on chain), at batch 100
*and* at batch 1,000, because the proof dominates the footprint
([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §6; M2
transfers measure 3,136 B at ring 16 and 3,590 B at ring 64, §5 of that
document). At 10 sat/vB that is roughly 7,900–9,060 sat per private
transfer (*computed estimate* from those vB figures) — **4–5× more
expensive than the public Class C baseline it was supposed to beat.**
Shape B buys privacy plus operator-free exit, not cheap payments; the
consensus-pool document says so explicitly, and public copy must not
claim cheap private payments until a cheaper design is built and
reviewed. A block full of ring-64 transfers would also carry on the
order of 1,100 proofs and ~74 s of single-thread verification, which is
why that design caps shielded verifications per block (ibid. §4).

**Shape C — batched with data availability (the design this document
proposes as the research target).** One anchor per batch carries the
commitment, *and* the batch's reconstruct-and-challenge data reaches L1
(or an L1-enforceable availability rule) in compressed form: nullifiers
and output commitments on chain, proofs verified in aggregate or
available for challenge, encrypted notes delivered to recipients
off-chain but committed on chain (§3). Its per-transfer footprint sits
between A and B and **cannot be quoted honestly today**, because the two
numbers that determine it do not exist yet: (i) the chosen data carrier
(Class B chunks, witness data behind a P2SH wrapper, or another option —
deliberately undecided in [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
§5, since Class C `OP_RETURN` at 83 B cannot carry a proof), and
(ii) the size and prover cost of the "later phase" client-side proof
that would publish only small nullifiers (proof system not chosen, not
measured — ibid. §6–§7). The honest Shape C estimate is therefore a
formula, not a number:

> per-transfer vB ≈ (154 vB anchor + batch data bytes as vB) / batch size
> + per-transfer nullifier/commitment bytes as vB,
>
> where "batch data bytes" is whatever §3's availability rule puts on L1.

*Illustrative only (estimate):* if a future proof system put 64 B per
transfer on L1 (a nullifier plus a commitment, say) at witness weight,
Shape C would land near ~16–20 vB per transfer at batch 1,000 — still
~10× under the baseline, but ~100× above the Shape A headline. This
illustration invents its 64 B input; it is included only to stop the
Shape A figure (0.154 vB) from being mistaken for an achievable settled
cost. **No Shape C cost may be claimed until the carrier and proof
system are chosen and measured.**

### 1.4 Reading the comparison

Batched settlement beats the COST-MODEL baseline only in Shapes A and
(plausibly) C, and only at batch sizes that themselves cost latency and
liveness: a batch of 1,000 must be *filled* (or flushed partially, at
worse per-transfer cost), shuffled for privacy, and anchored before its
transfers can be called settled. Congestion erases the advantage in the
usual way — Mastercoin inherits Bitcoin's fee market
([COST-MODEL.md](../COST-MODEL.md) caveats) — but amortisation cushions
it: at 50 sat/vB a Shape A transfer at batch 1,000 is still 7.7 sat
(*estimate*), while an unbatched simple send is 8,600–12,850 sat
([FEES.md](../FEES.md)). That cushion is the whole economic argument for
batching, and it is also why "free" (§4.2) is even discussable: the
sponsor's cost per sponsored transfer falls with batch size. It never
reaches zero for the system.

## 2. Which correctness mechanism carries it

No single mechanism carries batched settlement on Bitcoin. The design
composes four, each covering a different failure, and says plainly which
failures remain uncovered.

1. **ZK solvency (per-transfer validity).** Each shielded transfer
   already proves, with zero trusted setup: membership and spend
   authorisation via Triptych (linking tag as nullifier) or the linear
   ring fallback; per-asset value conservation via confidential asset
   generators `H_asset` and a Schnorr balance proof
   (`sum(C_in') − sum(C_out) − sum(exit·H_asset) = dr·G`); and
   non-negative outputs via 688-byte 64-bit Bulletproofs
   ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.1–§2.2;
   [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §2.2).
   In a batched design these proofs are still verified — the question
   batching changes is *by whom and with what fallback* (§5), not
   whether they exist.
2. **Per-property turnstile (supply bound).** Consensus keeps
   `pool_balance` per `property_id`: SHIELD adds, UNSHIELD subtracts and
   is rejected if the result would be negative, SHIELDED_TRANSFER
   leaves it unchanged ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
   §3, the Zcash ZIP 209 pattern). A soundness bug in Triptych,
   Bulletproofs, or the balance proof could then move value inside the
   pool or drain the pool, but could not inflate public supply. The
   turnstile is cheap, consensus-checkable from public amounts alone,
   and must remain consensus-enforced in every shape — including
   Shape A, where it is the only thing standing between a false state
   root and public inflation at unshield time. (The separate L1 reserve
   turnstile for the federation bridge, #271, enforces a similar bound
   at the bridge boundary and should be reused, not duplicated.)
3. **Data availability + anti-equivocation (reconstructability).** The
   L1-anchored state root (48-byte `MSC1` checkpoints keyed by
   `(pool_tag, epoch)`) makes silent rollback or equivocation
   detectable, and §3's data rules make the committed state
   reconstructable and challengeable. Without this leg the other three
   are assertions about data nobody holds.
4. **BitVM-style challenge (the BTC leg only).** For wrapped BTC, the
   claim "these withdrawals were honoured" is adjudicated by the
   BitVM2 dispute game: permissionless challenge, ~3 on-chain
   transactions, operator bond slashed on a successful disproof
   ([BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §1.1). Mastercoin's adopted
   posture is to build the watcher/challenger, not a verifier (ibid.
   §2, [BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md)). **Trust
   language, per the standing rule: a BitVM bridge is trust-minimised
   under a 1-of-n honesty assumption. It is never "trustless."**
   BitVM does not carry native-asset correctness in this design and
   must not be presented as doing so; for native assets, legs 1–3 plus
   consensus verification are strictly stronger and need no challenge
   window.

**Failure modes, stated as failures:**

| Failure | Covered by | Residual risk |
|---|---|---|
| Invalid transfer accepted (proof bug) | ZK solvency; turnstile bounds public damage | In-pool theft/drain still possible; turnstile protects public supply, not individual notes |
| Double-spend inside a batch | Nullifier set checked at staging and at settlement; intra-epoch double-spends already rejected in the prototype ([POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §7) | A batcher that settles without checking is caught only if §3 data lets others check |
| Batcher/sequencer censors or reorders | Shuffled epoch commit (breaks order correlation); public batches let users see exclusion | No L1 forced-inclusion exists on Bitcoin; a censoring batcher can delay, so exit-to-L1 (§4) is the recourse, not inclusion |
| Batcher withholds batch data | §3 availability rule; watcher escalation (§4.4) | If data never reaches L1, challenge is impossible — "unverifiable" must be published as a verdict, never treated as verified ([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §3.4) |
| False state root anchored | Anti-equivocation detects *conflicting* roots; reconstruction detects *false* ones | Detection after the fact is not prevention; funds safety then rests on the turnstile + exit race |
| Verification DoS (Shape B) | Per-block verification cap ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §4) | Cap value unset; batch/aggregate verification is later work |
| BTC bridge fraud | BitVM challenge + watcher (§4.4) | 1-of-n honesty, ~1.5-day deployed window, ~0.20 BTC budgeted per dispute, non-standard relay — see §4.3; setup collusion is undetectable by watching |

## 3. What data must reach L1

This is the section the Arbitrum analogy most often skips, and it is
where batched settlement on Bitcoin is hardest. Arbitrum posts batch
data to Ethereum (calldata/blobs) so anyone can reconstruct L2 state
and the L1 contract can adjudicate. Bitcoin offers neither cheap bulk
data nor an adjudicating contract: Class C `OP_RETURN` is limited to 83
bytes by relay policy in this tree (`MAX_OP_RETURN_RELAY`), the data
carrier for proofs is an open question (Class B, witness-behind-P2SH,
or another option), and native witness inputs are parked at
`NEVER_ACTIVATED_BLOCK` ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
§5). Any design that quotes Shape A costs while implying Shape B
guarantees is dishonest. The minimum data duties, by purpose:

- **To prevent equivocation (minimum, already designed):** the 48-byte
  `MSC1` checkpoint committing to `(pool_tag, epoch, state_root)`,
  where the root commits to the incremental Merkle note tree plus a
  nullifier-set Merkle root
  ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.3). Necessary,
  nowhere near sufficient.
- **To reconstruct state (required for "settled"):** every spent
  nullifier and every new note commitment in the batch, in order, so an
  independent party can rebuild the note list and nullifier set and
  arrive at the anchored root. Encrypted note envelopes (1,229 B for a
  one-block hybrid-PQ envelope — [PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md)
  §4.1) must reach *recipients* and be committed to, but need not all
  sit on L1 if recipients can retrieve them elsewhere with integrity
  checked against on-chain commitments; losing an envelope loses the
  spend, so the retrieval design owes users the same durability story
  as RGB consignments and Taproot Assets proofs, whose weakness
  [LAYER-NOTE.md](../LAYER-NOTE.md) already records.
- **To challenge a transition:** the transfer proofs themselves (or an
  aggregate proof plus per-transfer opening data) must be obtainable by
  a challenger *before* they are needed. The watcher design's data
  duties apply unchanged: pin on first receipt, hold in at least two
  independent stores with at least one under the watcher's own control,
  retain for window + 1 year (verified) or the life of the position
  (disputed), and escalate loudly when data cannot be obtained
  ([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §3). A
  challenger without the data cannot dispute, whatever the protocol
  promises.
- **To exit unilaterally:** each user needs a Merkle membership proof
  for their note against an L1-anchored root, plus the nullifier
  mechanics of §4. Exit data is per-user and must be derivable without
  the batcher's cooperation once the batch data above is public — if
  exit requires asking the batcher for a proof, exit is permissioned
  and requirement 3 fails.
- **For the BTC leg:** the bridge's assert data, pre-signed transaction
  graph, and header proofs, mostly off-chain and large
  ([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §2.1, §3.1),
  plus the watcher's own peg-in/peg-out records. Whatever portion the
  bridge puts on chain is taken from the watcher's own Bitcoin node,
  never a third-party API.

Consequence: **on Bitcoin, "batched execution settled to L1 in a small
footprint" and "anyone can reconstruct or challenge" pull in opposite
directions.** The footprint is small exactly when the data is elsewhere.
The design must therefore pick, per data class, between *on L1*,
*committed on L1 and pinned off-chain under a public availability rule
with named escalation*, and *recipient-held* — and must not let the
marketing number (§1.3, Shape A) describe a stronger choice than the
one actually made. Choosing and sizing the carrier is Phase 1 spec work;
this document does not pick one.

## 4. Composition: shielded pool, sponsor model, and issue #59

### 4.1 With the shielded pool (privacy + native-asset exit)

Batched settlement is a settlement *mode* for the shielded pool, not a
second pool. The pool supplies requirement 1 (private): in-pool
transfers hide sender, receiver, and amount inside the anonymity set,
with fixed 2-output arity, shuffled epoch batches, and decorrelated
peg-outs in the prototype ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md)
§2, [POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §7–§8). What stays
public must be said: timing, input/output counts where not padded, fees,
carrier metadata, the anonymity set's size, and every shield/unshield
(amount, property, destination are revealed at unshield —
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §2.3; fixed exit
denominations are recommended for decorrelation).

The pool also decides requirement 3 (settle on demand), and the two
pools answer oppositely:

- **Federation pool (exists, signet/prototype-only):** pre-signed
  `nLockTime` refunds give unilateral exit for *un-admitted* peg-ins
  only. After the first in-pool transfer the guarantee degrades:
  backing UTXOs are swept/co-mingled, honest operators sweep before
  `nLockTime` maturity to stop double-exits, and circulated balances
  rely on the 2-of-3 quorum plus ZK solvency and anti-equivocation
  anchors ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.4.4).
  Measured behaviour matches the design: with 2 of 3 operators halted,
  pooled peg-out fails and the reserve does not move, while the
  pre-signed refund confirms unilaterally once mature
  ([POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) §4). **The federation
  pool therefore fails requirement 3 for circulated balances. That is
  the #306 gap (§4.3).**
- **Consensus pool (design only, PR #336 —
  [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)):** shield,
  transfer, and unshield as Mastercoin transaction types verified by
  every node, tokens held by protocol rules rather than keys. Unshield
  is an ordinary Mastercoin transaction needing no operator, with no
  timelock race and no expiry — that *is* the force-exit for native
  assets, by construction (ibid. §2.3). Batching must preserve this
  property: a user must always be able to bypass the batcher and submit
  an unshield (and, in Shape B, a transfer) directly as an L1 Mastercoin
  transaction. If the only way out is through the next batch, batching
  has reintroduced the operator the consensus pool removed.

So: **for native assets, requirement 3 is carried by the consensus
pool, and batched settlement inherits it only if direct L1 exit stays
open at all times.** Until the consensus pool is built and activated
(estimate: about 6–10 weeks of lane time for Phase 1 spec through
signet, plus audit and an approved height before mainnet — ibid. §7),
no mainnet claim of settle-on-demand for shielded native assets may be
made.

### 4.2 With the sponsor model (free *to the user*)

Batching amortises cost; it does not abolish it. Someone always pays
the Bitcoin fee (and dust) for the anchor, the pegs, and any direct
exit. Requirement 2 — zero cost *to the transacting user*, who needs no
BTC — is therefore a statement about who pays, and the mechanism that
carries it is the existing non-custodial gasless sponsor relay
(`mastercoin-sponsor`, described in its crate documentation as a
zero-dependency fee-sponsor relay; the live regtest E2E exercises the
sponsor path — see `AGENTS.md`). In that model the sponsor attaches its
own funded input to the user's transaction, pays the pure miner fee
(`sponsor_cost_sats == fee_sats` in the crate's tests), and returns the
user's dust anchor output intact, so the user never needs BTC and the
sponsor never takes custody of the user's assets.

Composition with batching is multiplicative in the user's favour and
must be described exactly that way:

- The sponsor (or batcher-as-sponsor) pays one anchor fee per batch.
  At batch 1,000 and 10 sat/vB, the Shape A anchor share is 1.54 sat
  per transfer (*estimate*, §1.3) — a sponsor can plausibly absorb
  this from issuer/merchant fees, an MSC bond's operating budget, or
  plain subsidy. At batch 10 it is 154 sat (*estimate*); the sponsor's
  economics depend on batch fill, which depends on demand, which is
  why "free" can never be an unconditional protocol guarantee.
- Pegs and direct exits are *not* amortised away. A sponsored session
  still costs the sponsor the peg transactions (the
  [FEES.md](../FEES.md) session *estimate*: one peg-in, one peg-out,
  and twenty 1/100-anchor shares total 3,748 sat at 10 sat/vB, of
  which the pegs are 3,440 sat). A sponsor who only sponsors in-pool
  transfers but not exits has made exit non-free, and a user with no
  BTC then cannot afford to leave — **requirement 2 without sponsored
  exit quietly breaks requirement 3.** The two must be sponsored
  together, or the triad claim must say which leg the user pays for.
- Sponsorship is a service, with a service's failure modes: a sponsor
  can refuse, censor, run out of float, or see the transaction graph of
  what it sponsors (for public pegs; shielded batch contents stay
  hidden, but batch timing and size do not). "Free" therefore means
  "free to the user when a sponsor is live and willing", and the
  design owes users a non-sponsored fallback (pay your own 172–257 vB
  Class C fee) that always works. A voluntary MSC bond at a published
  address can make a sponsor/operator's stake visible, but consensus
  will not slash it and a mandatory fee would be a consensus change
  ([LAYER-NOTE.md](../LAYER-NOTE.md), "In, out, and MSC").

### 4.3 The BTC leg and the #306 gap (honest statement)

**Unilateral BTC exit does not exist in this system today, and this
document does not invent one.** Issue #306 (quorum-death / force-exit
for the federation pool) is open with no construction specified
([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §1). The
constructions on the table each fail requirement 3 for BTC in a
different way, and batching fixes none of them:

- **Federation custody (2-of-3):** exit needs the quorum. Pre-signed
  refunds cover only un-admitted deposits (§4.1). Worse, the
  production Rust bridge broadcasts peg-outs from the bridge node's
  own wallet with no 2-of-3 peg-out path found in that crate, so the
  documented custody is not what production code enforces today
  ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §8). A
  batched federation is still a federation.
- **BitVM2 bridge (1-of-n):** peg-out is operator-fronted and reclaimed
  after a challenge window (~1.5 days deployed; ~2 weeks at paper
  parameters — [BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §3). The user
  experience can be fast *because an operator fronts capital*; the
  system's exit still moves at the window's pace, needs at least one
  active rational operator for liveness and one honest challenger for
  safety, uses fixed denominations (Clementine: exactly 10 BTC per
  operation), and as deployed adds a 3-of-5 security council with a
  unilateral spend path outside the claim format (ibid. §2;
  [BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §2.1). None of
  that is "any user exits unilaterally whenever they want".
- **Consensus pool:** solves exit for assets that *exist* as Mastercoin
  state. BTC is not Mastercoin state; only the wrapped property is.
  Unshielding wrapped BTC to a public Mastercoin balance is unilateral,
  but converting the wrapped property to actual BTC is still a bridge
  peg-out with the bridge's trust and timing. **Settle-on-demand for
  the wrapped claim must never be sold as settle-on-demand for BTC.**

Until #306 has a mechanism that survives review, every triad statement
for BTC reads: private inside the pool as a wrapped property; fees
sponsorable like any other property; **settle on demand: no.** Issue
#381's question is still worth answering for BTC — §7 lists what a
#306 mechanism would have to prove — but the answer today is a gap,
named as a gap.

### 4.4 With #59 (the watcher/challenger line)

Issue #59's line — build the honest 1-of-n watcher, not a verifier —
is the challenge mechanism this design reuses verbatim
([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md),
[BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §7). In batched settlement the
watcher has two distinct jobs, and conflating them overstates both:

1. **Bridge claims (BTC leg):** observe, pin data, verify against
   independently maintained peg records, dispute inside the window.
   Worst-case budget 21 h of the ~36 h deployed window (15 h margin);
   ~0.20 BTC budgeted per dispute, 4 concurrent disputes, 1.0 BTC
   operating float; at least three independent direct-to-miner relay
   paths for non-standard challenge transactions; public status
   output, paid watching, slashable silent failure, honourable exit
   ([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §4, §5, §7).
   BitVM3 would collapse dispute cost toward ~US$10 (project-reported)
   and replace the claim-format layer while the watcher core survives
   (ibid. §2.2) — but nothing BitVM3 is in production as of Dec 2026
   ([BITVM-BRIDGE.md](../BITVM-BRIDGE.md) §1.2), so no number in this
   document depends on it.
2. **Batch claims (native leg, Shapes A/C):** the same watcher *core*
   (data pinning, deadline-ordered scheduling, public verdicts,
   liveness economics) applied to batch anchors: obtain the batch
   data, rebuild the state root, verify nullifiers and proofs (or the
   aggregate), and publish "verified" / "false" / "data unavailable"
   while recourse (direct L1 exit) is still cheap. This is detection
   and evidence, not adjudication — Bitcoin will not slash a batcher
   for a false native-asset batch. Whatever bond a batcher posts
   (MSC at a published address, §4.2) is reputational/escrowed until a
   later design gives the slash protocol teeth, exactly as the
   watcher's own v1 bond is escrowed with protocol enforcement as
   later work (ibid. §7.5).

The watcher's limits carry over unchanged: it cannot rescue a fully
colluded bridge setup, cannot front withdrawals, and its silence must
never be readable as verification (ibid. §1.2, §7.1).

## 5. What is honestly lost versus universal re-execution

Today every Mastercoin node re-executes every transfer from Bitcoin
data ([COST-MODEL.md](../COST-MODEL.md)). That is slow and expensive
per transfer, and it is also the strongest property the system has.
Each batching shape gives some of it up; the losses are the price list
for §1.3, not footnotes.

| Property | Universal re-execution (today / Shape B) | Batched (Shapes A/C) — what is lost |
|---|---|---|
| Who must be trusted for validity | Nobody: your node checked it | At least one honest, live checker with the data (1-of-n vigilance); if nobody checks, a false batch stands until the turnstile or an exit exposes it |
| Time to finality | Bitcoin confirmation of your transaction | Batch fill + anchor + (for challenged claims) a window; "settled" becomes a process with stages, not a confirmation |
| Censorship resistance | Any miner can include your transaction | Batcher can exclude/delay; recourse is direct L1 submission (must stay open, §4.1), at unbatched cost |
| Data availability | The chain *is* the data | Availability becomes a duty someone can fail (§3); reconstruction depends on pinning discipline |
| Privacy failure mode | No privacy to lose (public sends) | Small anonymity sets, timing, and peg correlation degrade privacy silently; a proof against a one-note tree hides nothing ([LAYER-NOTE.md](../LAYER-NOTE.md)) |
| Liveness assumption | Bitcoin miners only | Batcher + sponsor + (BTC leg) operator/watcher liveness; each is a new way to be stuck, mitigated only by the direct-exit fallback |
| Cost when things go wrong | One transaction fee | Dispute economics: ~0.20 BTC per BitVM2 dispute (budgeted), fee-bump races, relay arrangements ([BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) §4–§5) |
| Verification burden | Every node, always (Shape B: ~74 s/block worst case without a cap) | Concentrated on watchers/provers — cheaper for everyone else, and easier for everyone else to free-ride (the verifier's dilemma; §7.5 of the watcher design prices watching for this reason) |
| Composability / atomicity with L1 | An L1 transaction *is* the settlement; atomic multi-asset swaps settle in one transfer | In-pool atomic swaps still work in one shielded transfer ([PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §3.3), but anything spanning pool↔public becomes two-stage (batch, then anchor/exit) |

The one-line version: **universal re-execution trades everyone's CPU
and block space for the absence of vigilance, liveness, and data
assumptions; batching buys that CPU and space back by reintroducing all
three, and the design's job is to price and police them — paid
watching, public data duties, and an always-open direct exit — not to
pretend they are gone.**

## 6. Triad scorecard, with conditions

Scores are for the *recommended* composition (consensus pool + Shape C
batching + sponsor + #59 watcher), per asset class, with the condition
that makes each cell true. A cell without its condition is not a claim
this document makes.

### Mastercoin-native assets

- **Private — YES (in-pool).** Shielded transfers hide parties and
  amounts inside the anonymity set (§2, §4.1). Conditions: anonymity
  sets large enough to mean something, fixed-arity padding and
  shuffled batches on, peg correlation accepted and disclosed
  (shield/unshield amounts and destinations are public).
- **Free — YES to the user, NO to the system.** The sponsor pays the
  anchor share (1.54 sat/transfer at batch 1,000, 10 sat/vB,
  *estimate*) plus pegs and exits (§4.2). Conditions: a live, funded,
  willing sponsor; sponsored exit included; non-sponsored fallback
  exists. Without a sponsor the user pays the ordinary fee and the
  triad fails on this leg.
- **Settle on demand — YES, only via the consensus pool.** Unshield as
  an ordinary transaction, direct L1 exit always open, batcher
  bypassable (§4.1). Conditions: consensus pool built, audited, and
  activated; per-block verification cap set; data carrier chosen. On
  today's federation pool: **NO** for circulated balances (#306).

### BTC

- **Private — PARTIAL.** Inside the pool, wrapped BTC moves as
  privately as any property. The BTC leg (vault locks, operator
  fronts, claims) is ordinary public Bitcoin activity, and fixed
  bridge denominations cut both ways (uniformity helps, tranche size
  excludes retail).
- **Free — SAME MECHANISM, WEAKER MEANING.** A sponsor can front
  Mastercoin-side fees identically. It cannot sponsor away bridge
  denomination minimums, operator fronting spreads, or dispute
  capital; "free BTC movement" would be a subsidy claim, not a
  protocol property, and this document does not make it.
- **Settle on demand — NO.** #306 is open; federation needs a quorum,
  BitVM needs operators, a window, and 1-of-n honesty, and the
  deployed reference bridge adds a council spend path (§4.3). **Do
  not claim the triad for BTC until #306 has a mechanism that
  survives review.**

## 7. What it would take (build list, estimates labelled)

In dependency order. Nothing here is authorised by this document; each
step needs its own maintainer go, and consensus steps need the
two-verdict QA the repository requires for consensus-touching work.

1. **Consensus pool Phase 1** ([SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
   §7): spec (including the §3 carrier choice and §5 choices above),
   C++ consensus state behind `FEATURE_SHIELDED_CONSENSUS` at
   `NEVER_ACTIVATED_BLOCK`, Rust verifier hookup, regtest tests,
   parser fuzz target, signet run. *Estimate (from that document):
   about 6–10 weeks of lane time.* This is what makes native-asset
   settle-on-demand real; batching before it only batches federation
   trust.
2. **Batch settlement rules:** epoch/batch anchor format (extending
   `MSC1`), nullifier/commitment availability rule, batcher interface
   with mandatory direct-exit bypass, per-block verification cap
   value from benchmarks, and the watcher core's batch-verification
   service (§4.4, job 2). Adversarial tests for withheld data, false
   roots, intra-batch double-spends, and censoring batchers are part
   of "done" for any implementation PR, not follow-ups.
3. **Cheaper proofs (Shape C economics):** choose and measure the
   client-side proof system that publishes small nullifiers instead
   of full M2 proofs (proof system not chosen; prover cost unmeasured
   — [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §6).
   Until then Shape B costs (~790–906 vB) are the only honest
   per-proof numbers, and they lose to the public baseline.
4. **Sponsored exit:** extend the sponsor relay's covered set to
   shield/unshield and batch anchors with published float/refusal
   policy (§4.2), so "free" and "settle on demand" hold for the same
   user at the same time.
5. **#306 mechanism for BTC:** a force-exit construction that proves,
   at minimum: exit without quorum/operator cooperation after
   circulation; no double-exit against in-pool spends; behaviour
   under setup collusion stated, not assumed away; and costs
   (denominations, windows, dispute capital) at retail-relevant
   sizes. BitVM watcher first (posture of
   [BITVM-BRIDGE.md](../BITVM-BRIDGE.md)), bridge adoption only
   against an audited production profile. **Optional and last**
   (ibid.; [SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md)
   §7, phase 4).
6. **Outside audit, then activation** at a height the lead maintainer
   approves. No step above changes `main` consensus behaviour before
   that height exists.

## 8. Open questions for the maintainer

1. Is Shape A (commitment-only anchoring on the federation pool) ever
   acceptable to *describe* publicly as batched settlement, given §3?
   This document's recommendation: no — reserve "settled" for batches
   whose reconstruct data meets §3.
2. Who is the batcher in v1 — any sponsor, a rotating set, or the
   wallet's own submission with open batch joins? Each choice changes
   the censorship and privacy analysis in §2/§5.
3. Should the peg's bond rules treat a batched-settlement wrapped-BTC
   property differently from §4's conditional pass in
   [BITVM-BRIDGE.md](../BITVM-BRIDGE.md)? (This document assumes no
   change; batching does not improve the bond's BTC convertibility.)
4. Is sponsored exit (step 4) in scope for the first sponsor
   deployment, or does the triad claim launch as native-assets-only
   with user-paid exit disclosed?

## 9. Sources and limits of this draft

Read in full from this repository for this document:
[COST-MODEL.md](../COST-MODEL.md) (baseline),
[FEES.md](../FEES.md) (all vB/satoshi figures; splits are even-split
*estimates* as marked there),
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) (PR #336
design; its ~790–906 vB and timing figures are *computed estimates* /
single-box measurements as marked there),
[PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) (pool statement,
`MSC1` checkpoints, force-exit invariant §2.4.4),
[POC-MEASUREMENTS.md](../POC-MEASUREMENTS.md) (measured peg sizes,
epoch batching, halt behaviour — regtest prototype, not mainnet),
[BITVM-BRIDGE.md](../BITVM-BRIDGE.md) and
[BITVM-WATCHER-DESIGN.md](../BITVM-WATCHER-DESIGN.md) (1-of-n model,
windows, dispute costs, watcher duties; BitVM figures are the BitVM2
paper's June 2025 mainnet evaluation as cited there),
[LAYER-NOTE.md](../LAYER-NOTE.md) (RGB/Ark/Taproot Assets comparison,
"provable" definitions), and the `mastercoin-sponsor` crate's own
documentation/tests for the gasless model. Issue #59's line is taken
from the two BitVM documents, which design the service that issue
scopes.

**Could not be read or verified in this run:** issue #381's full text
and comments on GitHub (sandbox has no GitHub access; the job brief's
quotation of the deliverable list and triad was used instead, and any
nuance in the original thread beyond that quotation is not reflected
here); issue #306's thread (its open, unspecified status is taken from
[SHIELDED-CONSENSUS-POOL.md](SHIELDED-CONSENSUS-POOL.md) §1 and
[PRIVACY-FOUNDATION.md](../PRIVACY-FOUNDATION.md) §2.4.4, not from the
issue itself); issue #59's thread (see above); and #271's reserve
turnstile findings (referenced, not read). No code was built or tested
for this document — it is a design draft whose numbers are inherited
from the cited sources with their estimate/measurement status
preserved. **NOT BUILT, NOT TESTED, NOT AUDITED.**

---

*DESIGN — not built, not activated, not audited. Estimates labelled as
estimates. No capability is claimed that the mechanisms described do
not support.*

