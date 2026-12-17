# Privacy: Edge-Correlation Mitigation Spec (Peg-In / Peg-Out)

Status: DRAFT spec — design only, no code changes in this document's job.
Job: 20261215-2253-muse-mastercoin-privacy-edge-correlation (slice 2 draft).
Companion docs: PRIVACY-FOUNDATION.md (§2.4.4 Force-Exit Invariant),
PEG-DESIGN.md, PEG-REDTEAM.md. Related: turnstile reserve cap (job
20261215-0948), issue #306 (quorum-death exit gap), job
20261215-2252 (operator visibility / network layer — out of scope here
except where noted).

## 1. Problem statement

The shielded pool unlinks transfers inside the pool. The L1 border does
not: a peg-in is a public L1 deposit of a specific amount at a specific
time, and a peg-out is a public L1 withdrawal of specific amounts at
specific times. An observer who sees only L1 (no pool access at all) can
attempt to join entries to exits on two keys:

- **Amount join key.** Peg-in amounts are currently arbitrary: the mint
  sites credit the exact deposited amount (Omni path `tx.amount_atomic`,
  BTC path `dep.amount_sat`). Peg-out amounts are partially standardised
  (see §2) but a distinctive entry amount that reappears, exactly or as
  a sum of exit chunks, is a strong join.
- **Time join key.** Peg-out release timing is configurable
  (`pegout_delay_epochs`) but defaults to 0 — immediate. An exit that
  follows an entry by a short, predictable interval is correlatable
  even when amounts differ.

Goal: reduce both keys to the point where an L1-only observer's best
strategy is guessing within an anonymity set, and state honestly what
still leaks after every mitigation in this spec is applied (§8). This
spec does **not** claim Monero-grade end-to-end fungibility: Monero has
no public entry/exit border at all, and Mastercoin shielded BTC does
(§8, residual R1).

## 2. Current state (verified on main, slice 1 inventory)

Code references are to `rust/crates/mastercoin-shielded/src/`.

| Surface | State today |
|---|---|
| Peg-out amount splitting | EXISTS. `l1_bridge.rs` `split_canonical_denominations` (L248) splits an exit into canonical power-of-10 chunks; the flush call site (L748) caps at 6 chunks. A watcher flag enables splitting mature peg-outs before broadcast; `flush_pegouts_for_epoch` Fisher-Yates shuffles dispatch order. |
| Peg-out timing | EXISTS BUT OFF. `release_after_epoch` is set from `pegout_delay_epochs` (L296), whose default is 0 = immediate (L339). The delay is a fixed offset, not a randomised window. |
| Peg-in amount standardisation | ABSENT. Deposits are credited at arbitrary amounts; nothing rounds, buckets, or splits at entry. |
| In-pool batching (pattern to mirror) | EXISTS. `pool_server.rs` Policy `min_batch_size` (L809-812) plus auto-flush only on a fixed monotonic tick grid (L942-945, explicitly so a flush is never triggered by the arrival instant of the threshold transaction), and Fisher-Yates shuffled batch commit. |
| Peg red-team coverage of edges | PARTIAL. PEG-REDTEAM.md §3.5 compresses the redemption *timing* channel via per-block batch semantics; it has no treatment of the amount join key at the shielded pool's L1 edge. PEG-DESIGN.md's fixed-denomination language (§8.5, L774/L1001) concerns bridge vault carve-outs and attest-before-mint stutter bounds, not depositor amount standardisation. This spec fills that gap rather than re-deriving either. |

## 3. Mitigation A — denomination buckets at both edges

### 3.1 Design

- **Canonical bucket set.** Reuse the existing power-of-10 canonical
  denominations already used by `split_canonical_denominations` — do
  not invent a second ladder. Entry and exit speak the same set, so an
  exit chunk multiset is explainable by many possible entries.
- **Peg-in: wallet-side split, pool-side acceptance.** The pool cannot
  change an L1 deposit amount after the fact; standardisation at entry
  is a *wallet* behaviour: the wallet splits a deposit into bucket
  chunks across separate peg-in transactions (ideally separate blocks,
  see §4) and the pool credits each chunk as an independent note.
  Pool-side, no change is needed to accept this — chunks are ordinary
  deposits. Wallets that deposit arbitrary amounts anyway are not
  blocked (force-exit compatibility, §6): they simply get weaker
  privacy, and the wallet MUST say so before confirming.
- **Peg-out: raise the chunk cap, hide the remainder.** The 6-chunk cap
  means a large exit keeps a distinctive large chunk or remainder, and
  chunk count itself leaks the magnitude band. Spec: (a) allow the
  split to run to the full ladder (chunk count bounded by a fee budget,
  §5, not by a fixed 6); (b) the sub-smallest-bucket remainder is never
  emitted as a distinctive dust output — it is either held in-pool as
  change (preferred: remainder stays shielded as a change note) or
  rounded into the smallest bucket with the difference taken from /
  credited to the user's in-pool balance. An exit whose L1 footprint
  is *only* canonical chunks carries no exact-amount information.
- **Dust/change handling.** Remainders below the smallest bucket are
  change, never outputs: they remain in-pool. If a user exits their
  entire balance, the remainder exits in the final smallest-bucket
  chunk and the in-pool balance absorbs the difference, settled against
  the turnstile reserve accounting at flush (§7). No new dust UTXOs
  are created at either edge by this spec.

### 3.2 Leakage reduction / cost

- Reduction: eliminates the exact-amount join key for users who follow
  the wallet flow; the remaining signal is the chunk multiset and its
  magnitude band, shared by every other user exiting similar sizes.
- Cost: more L1 outputs per exit (fee cost, §5); entry split across
  blocks adds latency at entry only.

## 4. Mitigation B — withdrawal queueing windows and minimum anonymity set

### 4.1 Design

Mirror the in-pool pattern (`min_batch_size` + fixed tick grid) at the
L1 edge:

- **Randomised delay window.** Change the effective peg-out delay from
  a fixed offset to a per-exit uniform random draw from
  `[D_min, D_max]` epochs, with `D_min > 0` as the shipped default.
  Setting `pegout_delay_epochs = 0` remains possible for operators but
  is no longer the default, and wallets warn when a pool's configured
  window is degenerate (min = max, or max = 0).
- **Epoch-grid release.** Queued exits are released only at epoch
  boundaries (the tick grid), never at the moment a queue condition is
  met — the same rule pool_server already applies in-pool, so release
  timing reveals the grid, not an arrival.
- **Minimum anonymity-set threshold.** A release batch SHOULD contain
  at least `K` exits (proposed default K = 8, a parameter, not a
  constant of the protocol) before flushing early.
- **Hard maximum delay — the load-bearing rule.** Every queued exit
  carries a deadline `release_by_epoch = queue_epoch + D_max`. When
  the deadline passes, the exit releases **regardless of batch size**,
  even alone. The anonymity threshold may accelerate or hold a release
  *inside* the window; it may never extend it. See §6 for why this is
  an invariant, not a preference.
- **Shuffle retained.** The existing Fisher-Yates dispatch shuffle at
  flush is kept and now applies to the whole queued batch.

### 4.2 Leakage reduction / cost

- Reduction: breaks short-interval time correlation; a release batch
  of ≥ K exits gives each exit a within-batch anonymity set of K for
  timing, and combined with §3 the amount key is bucket-level only.
- Cost: exit latency up to `D_max` epochs; users must be shown the
  worst-case delay before depositing, not after requesting exit.

## 5. Mitigation C — decoys and churn: honest cost analysis

**Recommendation: do not build protocol-level decoy/churn traffic.**

- Every decoy peg-in/peg-out pair pays real L1 fees twice (entry and
  exit) plus the capital cost of the BTC locked for the duration. At
  illustrative fee rates of 5–50 sat/vB, a single decoy round trip
  (~350–450 vB total across both transactions, order of magnitude)
  costs roughly 2,000–20,000 sat — real money burned per decoy, scaling
  linearly with the anonymity it pretends to add. (Figures are
  illustrative arithmetic, not a fee-market claim.)
- Decoys generated by the pool itself are identifiable in aggregate:
  an observer who knows decoys exist discounts uniform, fee-insensitive
  traffic, and the decoy budget is public information in any open
  implementation. The anonymity gained per satoshi is poor and degrades
  exactly when fees spike — which is also when real users most need
  cover.
- **What survives the cost analysis:** (a) *self-churn by choice* — a
  user may re-deposit their own exit; the wallet may offer it, priced
  honestly in the UI, never on by default; (b) *organic cover only* —
  the batching in §4 makes real users each other's cover at zero
  marginal fee cost beyond the exit they already wanted. No fake
  volume is claimed anywhere in user-facing text: batch sizes reported
  by the pool count real exits only.

## 6. Force-exit compatibility (PRIVACY-FOUNDATION §2.4.4)

The invariant: pre-transfer peg-ins hold a unilateral nLockTime refund;
circulated balances rely on the 2-of-3 quorum (disclosed limit; the
quorum-death gap is issue #306 and is **not** closed by this spec).
Rule for every mitigation: **may delay by policy, never gate by
permission.**

| Mitigation | Compatible? | Condition |
|---|---|---|
| Peg-in wallet split (§3.1) | YES | Voluntary wallet behaviour; arbitrary-amount deposits remain valid and refundable. Each split chunk is its own pre-transfer peg-in with its own refund path. |
| Peg-out full-ladder split, remainder as in-pool change (§3.1) | YES, with care | The remainder-as-change is a circulated balance (quorum-reliant) — the wallet must disclose that the dust remainder no longer has the pre-transfer unilateral path. Splitting itself adds no gate: chunks are the user's own exit, released under §4's bounded window. |
| Randomised delay window (§4.1) | YES | Bounded by `D_max`; delay is policy. The pre-transfer refund path is unaffected (it precedes admission). |
| Minimum anonymity-set threshold (§4.1) | ONLY WITH the hard deadline | An unbounded "wait for K exits" rule converts a policy delay into a permission gate — the pool (or a quiet period) could hold an exit indefinitely, breaking the invariant's spirit for pre-transfer funds and worsening the circulated case. With `release_by_epoch` enforced, compatible; without it, NOT compatible and must not ship. |
| Epoch-grid release (§4.1) | YES | The grid is public and predictable; worst-case added delay is one epoch beyond the window, included in the disclosed `D_max`. |
| Decoy/churn (§5) | N/A | Not built. Self-churn is a fresh voluntary peg-in and inherits the normal refund path. |

## 7. Interactions

- **Turnstile reserve cap (job 0948).** Denomination chunks each count
  against the per-property reserve; batching changes *when* exits
  broadcast, never *how much* may exit. The queued batch must re-check
  the cap at flush time (not only at queue time), in aggregate: the
  sum of a batch's chunks may not exceed credited reserve, and delay
  windows do not change cap accounting. If the cap binds at flush, the
  excess exits stay queued for the next window — this is a reserve
  rule, not a permission gate, and the deadline rule in §4 applies to
  the *release mechanism*, not to reserve solvency: an exit the reserve
  cannot cover is an insolvency event, disclosed as such, not a delay.
- **Issue #306 (quorum-death exit).** Nothing here adds a quorum
  dependency that does not already exist for circulated balances, and
  nothing here removes one. The §4 queue is operated by the same
  quorum; if the quorum dies, queued exits are in exactly the #306
  position — this spec must not be cited as mitigating #306.
- **Job 2252 (operator visibility).** IP-layer and operator-side
  correlation are that job's scope. This spec assumes an L1-only
  observer; an observer who is also a pool operator is strictly
  stronger (residual R4).

## 8. Honest residuals — what still leaks after all of the above

- **R1. The border exists.** Entry and exit are public L1 events.
  Buckets and windows shrink the join keys; they do not remove the
  fact that *someone* entered and *someone* left. Monero has no
  equivalent border. End-to-end fungibility therefore approaches, and
  does not reach, Monero's.
- **R2. Magnitude band.** Chunk count and total bucket sum reveal the
  order of magnitude of an exit. Two users whose sizes differ by 100×
  are never in each other's anonymity set.
- **R3. Low-traffic periods.** When real exit volume is low, batches
  are small or the deadline releases near-singleton exits. The
  anonymity set is a property of actual usage, not of this spec; any
  UI that displays a fixed "anonymity set" number is lying.
- **R4. Operator and network observers.** A pool operator, or an
  observer correlating network-layer submissions with L1 events, has
  keys this spec does not address (see job 2252).
- **R5. Behavioural joins.** A user who deposits and exits on a
  personal rhythm (same weekday, same size band, immediate re-entry)
  re-creates correlation no pool-side rule can remove. Wallet nudges
  help; they are not a guarantee.
- **R6. Fee-market fingerprinting.** Chunks broadcast in one batch pay
  a common fee rate; fee-rate clustering can re-group chunks of one
  exit. Mitigated partially by batch-level fee uniformity (all chunks
  in a flush share the batch's fee policy), not eliminated.

## 9. Implementation order (for a future code job — not this spec)

1. Default `pegout_delay_epochs` to a non-zero window; add per-exit
   randomised draw and `release_by_epoch` deadline in the queue path.
2. Epoch-grid flush for peg-outs with `K`-threshold early release.
3. Full-ladder split at flush; remainder-as-change accounting with the
   turnstile re-check at flush.
4. Wallet-side entry splitting and the arbitrary-amount privacy
   warning; worst-case exit-delay disclosure before deposit.
5. Tests: deadline fires for a singleton queue; aggregate batch never
   exceeds reserve at flush; chunk multiset of a split exit contains
   no non-canonical output.
