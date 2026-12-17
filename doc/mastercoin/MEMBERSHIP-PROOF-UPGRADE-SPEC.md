# Membership-Proof Upgrade Spec — From Triptych Rings to Full-Set Membership

**Status:** Design/spec draft only (job 20261215-2254, filed 15 Dec 2026 at Antony's
direction from the Mastercoin dev chat, "task some resources towards maximum
privacy"). Branch only. No code changes, no activation, no merge.
**Companion specs:** [PRIVACY-FOUNDATION.md](PRIVACY-FOUNDATION.md),
[HASH-ONLY-CRYPTO-RESILIENCE.md](HASH-ONLY-CRYPTO-RESILIENCE.md),
[REMOTE-PROVING-AND-GRINDING.md](REMOTE-PROVING-AND-GRINDING.md).
**Related work:** issue #271 (hash-only resilience), shielded v3 / STARK track
(jobs 20261215-0829, 20261215-0830), turnstile enforcement (job
20261215-0948). Where those specs land differently, this document must be
reconciled with them — it does not supersede them.

---

## 1. Problem

Today a shielded spend proves membership with **Triptych** (Groth–Kohlweiss):
the spender picks a power-of-two anonymity set of size N ≥ 2 from the pool's
notes and proves, in O(log N), that their note is one of those N, with the
Triptych linking tag `J = sk⁻¹ · U` as the nullifier (see
PRIVACY-FOUNDATION.md §2.2). The anonymity set is therefore a **sampled ring**,
not the pool:

- A spend over a ring of 128 in a pool of 100,000 notes is anonymous among
  128 notes, not 100,000. Ring selection, timing, and repeated-spend
  intersection can shrink the effective set further.
- Monero is moving the other way: FCMP++ (Full-Chain Membership Proofs,
  built on Curve Trees) proves membership against **every output on the
  chain**, so the anonymity set is the whole set by construction.

This spec defines the pool's equivalent upgrade: **every spend proves
membership in the entire note set of its pool generation**, with no sampled
ring anywhere in the path.

### 1.1 What this spec does NOT claim

- It does not claim Monero-grade fungibility. Full-set membership fixes only
  the in-pool anonymity-set gap. The entry/exit edges on Bitcoin and the
  2-of-3 operator visibility gap are separate problems, covered by the
  edge-correlation and operator-visibility jobs filed alongside this one.
  No fungibility claim may be printed until the fungibility assessment job
  lands.
- All proof sizes, prover times, and verification costs below are
  **preliminary literature-based estimates**, not measurements on
  Mastercoin code. Each is marked as an estimate; none may be quoted as a
  benchmark.

## 2. Requirements

| # | Requirement |
|---|---|
| R1 | Membership is proven against the complete note set of a pool generation — no ring sampling, no decoy selection by the spender. |
| R2 | The nullifier / linking tag stays deterministic per note and unlinkable to the note's commitment, exactly as the Triptych linking tag behaves today, so double-spend detection is unchanged in shape. |
| R3 | Soundness must rest on assumptions with published analysis. Novel, never-deployed constructions are disfavoured (the Triptych lesson: dual discrete-log assumption, never production-deployed anywhere before Mastercoin). |
| R4 | Prover cost on a mid-range mobile device must be bounded and stated; where it exceeds a usable budget, the #287 remote-proving guardrails apply unchanged (blinded proving only; the prover never learns the note, the nullifier, or which leaf is real). |
| R5 | The construction must have a stated post-quantum posture and a composition story with the shielded v3 / STARK track — one roadmap (§6), not a third parallel track. |
| R6 | Migration must state explicitly whether v2 (Triptych) notes and full-set notes can coexist in one pool, and how the turnstile cap (job 0948) accounts for both during any transition (§7). |
| R7 | Verification must remain cheap enough for every node to verify every spend — the pool is verified by all Mastercoin nodes, not by a committee. |

## 3. Candidate constructions

### 3.1 Curve Trees (the FCMP++ construction)

A two-level (or deeper) tree of elliptic-curve accumulators: leaves are note
commitments on one curve, hashed/accumulated into parent points on a second
curve in a cycle (Monero uses the Ed25519 / Ed448 cycle; a secp256k1-based
cycle would need a suitable partner curve — **open question Q1**). Membership
is a path proof through the tree, proven in zero knowledge with a
Bulletproofs-style inner-product argument.

- **Proof size:** ~ a few KB, growing logarithmically with set size
  (estimate; FCMP++ proofs are reported in the ~5 KB class).
- **Verification:** tens of milliseconds class (estimate), dominated by
  multi-scalar multiplication over the path.
- **Prover (mobile):** seconds class (estimate); the tree path must be
  refreshed as the set grows, which is a background sync cost, not a
  per-spend surprise.
- **Assumptions:** discrete log on the curve cycle + the Bulletproofs
  argument system. Both extensively published and analysed; the construction
  itself is new (FCMP++ is not yet long-deployed), which scores worse on R3
  than its components do.
- **PQ posture:** none — discrete-log based, broken at Tier 2 of the
  HASH-ONLY threat model. This is a classical-track upgrade only.

### 3.2 Merkle-tree membership inside a STARK (hash-only)

Notes are leaves of a Merkle tree over a hash function (SHA-256, or a
STARK-friendly hash). The spend proves, inside a STARK, knowledge of a leaf,
its Merkle path, and the nullifier derivation. This is the shielded v3
direction (§4.2 of HASH-ONLY-CRYPTO-RESILIENCE.md: hash commitments +
STARKs), so the membership proof and the v3 soundness proof can be **one
proof system**, not two.

- **Proof size:** tens to ~100+ KB (estimate; STARK proofs are large and
  grow with the proven statement). This is the dominant cost — see §5.
- **Verification:** fast (hashing-dominated, estimate: milliseconds class),
  and transparent — no trusted setup, no algebraic assumptions.
- **Prover (mobile):** the heaviest candidate (estimate: seconds to tens of
  seconds, memory-heavy). Realistically remote-proving-first under the #287
  guardrails, with local proving as the desktop path.
- **Assumptions:** collision/preimage resistance of the hash only. Best
  possible score on R3 and R5: survives Tier 3.
- **PQ posture:** hash-only — survives Tier 3 by construction.

### 3.3 RSA / class-group accumulators

A single accumulator value commits to the whole set; membership is a short
proof against it (RSA groups, or class groups to avoid a trusted setup).

- **Proof size:** ~1–2 KB class (estimate); verification fast.
- **Fatal problems for this pool:** RSA needs a trusted setup (or class
  groups, which are slow and far less analysed in deployed systems); set
  updates and witness maintenance for every wallet on every new note are an
  ongoing cost; RSA falls at Tier 3 and class-group assumptions are
  comparatively young. **Rejected** — recorded here so the rejection is on
  the record, not re-litigated.

### 3.4 Comparison table

| Criterion | Curve Trees (3.1) | Merkle-in-STARK (3.2) | RSA / class-group (3.3) |
|---|---|---|---|
| Anonymity set | Full set | Full set | Full set |
| Proof size (est.) | ~5 KB class | 10s–100+ KB | ~1–2 KB |
| Verify cost (est.) | 10s of ms | ms class | fast |
| Mobile prover (est.) | seconds | seconds–10s of s, heavy | moderate + witness upkeep |
| Assumptions | DL on curve cycle | Hash only | RSA (setup) / class groups |
| Published analysis | Components strong; construction new | STARKs strongly analysed | Mixed; setup concerns |
| PQ / Tier posture | Broken Tier 2 | Survives Tier 3 | Broken Tier 3 |
| Fits v3/STARK roadmap | No — parallel classical track | Yes — same proof system | No |
| Verdict | Classical-track fallback | **Recommended path** | Rejected |

## 4. Recommended path

**Adopt 3.2 (Merkle membership inside the shielded v3 STARK) as the
full-set membership design, and keep 3.1 (Curve Trees) as the documented
classical fallback if — and only if — v3 slips badly enough that an interim
classical full-set step is worth a parallel track.**

Rationale, in one paragraph: the pool already has to replace its soundness
layer for Tier 2/3 (Bulletproofs/Triptych binding breaks; see HASH-ONLY §2).
Paying that migration once and getting full-set membership in the same proof
system is strictly better than paying twice — once for a classical Curve
Trees membership layer that Tier 2 kills anyway, and again for v3. The price
is proof size and mobile prover cost; §5 states both honestly instead of
designing around them.

## 5. Costs stated plainly

- **On-chain / on-pool footprint:** STARK-class proofs (10s–100+ KB,
  estimate) per spend are one to two orders of magnitude larger than today's
  Triptych blobs. Whether the pool's data budget tolerates that at expected
  spend volume is an **open question (Q2)**, not a detail. Mitigations to
  evaluate in the v3 spec, not assumed here: proof aggregation / recursion
  across spends in a block, and batch verification.
- **Mobile:** local proving is not promised. The default mobile path is
  #287 blinded remote proving; a wallet that cannot use it must say so
  rather than silently falling back to a smaller anonymity set.
- **No silent downgrade:** a spend that cannot produce a full-set proof
  must fail or wait — it must never fall back to a Triptych ring inside a
  full-set pool generation. Mixed anonymity sets inside one generation
  would recreate the sampling problem under a full-set label.

## 6. One roadmap: membership × v3 × #271

| Layer | Today (v2) | Full-set step | Tier 3 end-state |
|---|---|---|---|
| Membership | Triptych ring, O(log N) over sampled N | Merkle path over the generation's full note tree | Same tree, hash unchanged |
| Soundness / balance | Bulletproofs + Pedersen binding | STARK over hash commitments (v3) | Same — hash-only |
| Nullifier | Triptych linking tag `J = sk⁻¹ · U` | Hash-derived nullifier, domain-separated (cf. MCQR / WoT domain separation on main) | Same |
| Confidentiality | ML-KEM-768 + X25519 envelope | + optional PSK mixing (HASH-ONLY §4.1) | PSK-mixed envelope |

The membership upgrade is therefore **scheduled as part of v3**, not before
it: specifying it separately (this document) is for design review only.
Sequencing with the v3 settlement-layer and STARK-spec jobs (0829/0830) is
an open coordination item (Q3).

## 7. Migration

**Recommendation: pool-generation break, not coexistence.**

- **Coexistence (rejected):** letting v2 Triptych notes and full-set notes
  circulate in one pool means every spend's anonymity set depends on which
  note type it spends; observers can partition spends by proof type, and
  the effective set for both types shrinks to its own partition. It also
  forces verifiers to carry both proof systems indefinitely.
- **Generation break (recommended):** a new pool generation opens with an
  empty note tree; v2 notes are spent **out** of the old generation
  (exit or migrate — see below) and new notes are created only in the new
  generation. The old generation's tree is frozen at a stated height; its
  Triptych path stays verifiable for exits.
- **Migration spend:** a one-time v2→v3 move is linkable at the edges by
  construction (an exit and an entry of equal value in a short window).
  The spec does not pretend otherwise. Mitigations belong to the
  edge-correlation spec (denomination buckets, batching/queueing, minimum
  anonymity-set thresholds before a generation accepts spends) — this spec
  adopts whatever thresholds that spec sets, and adds one rule of its own:
  **a new generation accepts no spends until its note count passes the
  minimum anonymity-set threshold**, so early movers are not a set of ten.
- **Turnstile interaction:** the turnstile cap (job 0948: per-property L1
  reserve cap, fail-closed) must account per generation during transition —
  total shielded supply across **all live generations** of a property may
  never exceed its L1 reserve. Exits from the frozen generation decrement
  that generation's tally; entries to the new generation increment its own;
  the cap check is over the sum. Double-counting a migrating note in both
  generations, even transiently inside one block, is a cap violation and
  must be tested as such.

## 8. Soundness notes (R3)

- Triptych's dual-discrete-log assumption has no production deployment
  history outside this pool's own work; that is precisely the risk profile
  this upgrade retires. The replacement's membership component (Merkle
  path in a STARK) reduces to hash collision resistance — the most
  conservative assumption in the codebase.
- The STARK itself must use a hash and field configuration with published
  analysis; inventing either for this pool is out of scope and out of
  bounds.
- Curve Trees, if ever activated as the classical fallback, inherits
  Bulletproofs' analysis but the tree construction itself is new; that
  novelty must be stated in any activation proposal, not smoothed over.

## 9. Open questions (listed as open — not decided by this spec)

- **Q1.** If Curve Trees were ever needed: is there a suitable
  secp256k1-cycle partner curve with adequate published analysis, or would
  the pool introduce a second curve family (Ed25519/Ed448) and its own
  implementation risk?
- **Q2.** What spend volume and proof-size budget can the pool actually
  carry? Needs the v3 spec's numbers (0829/0830) and a stated data budget
  from maintainers before any activation discussion.
- **Q3.** Sequencing: does the membership upgrade land in the first v3
  generation, or does v3 launch with a transitional membership scheme?
  (This spec recommends first-generation, §6 — but the decision belongs
  with the v3 spec owners and Antony.)
- **Q4.** Tree synchronisation cost for light/mobile wallets: how large is
  the note-tree state a wallet must track, and can it be served blinded
  under the #287 guardrails without leaking which subtree a wallet follows?
- **Q5.** Frozen-generation exits: how long must Triptych verification for
  the old generation be maintained, and who decides a generation is fully
  drained and can be dropped from the verifier?
- **Q6.** Nullifier domain separation between generations: exact domain
  strings and their registration alongside the existing
  `Mastercoin:*` domain-separated constructions on main.

## 10. Non-goals

- No code, no test vectors, no activation height, no consensus change.
- No change to the v2/Triptych path while it remains the live foundation.
- No fungibility or "Monero-grade" claim — see §1.1.
- No decision on Q1–Q6; they are Antony's / the v3 spec owners' to close.

