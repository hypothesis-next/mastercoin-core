# PQSB-SegWit for Mastercoin — Design, Gate 2 Security Profile, Clean-Room Plan

Status: **prototype design + crate skeleton** (issue #65 pivot, sub-job 1 of 3).
Nothing in this document is consensus code, nothing here authorizes a mainnet
spend, and no transaction has been created or broadcast because of this file.
Sub-job 2 implements prover/verifier/grinder; sub-job 3 proves the Omni
sender-attribution path on regtest (Gate 1). Tracking issue:
`mastercoin-MSC/mastercoin-core#65`.

> QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented
> by Bernardo, based on Config A from the QSB paper by Avihu Levy, MIT
> licence, adopted into mastercoin-core with attribution. The Distance
> Puzzle and the PQSB-segwit construction are from *Practical Quantum Safe
> Bitcoin* (gets, Ben Fisch, Benedikt Bünz; Espresso Systems, Dec 2026) —
> see "Clean-room provenance" below for exactly which published sources this
> work is built from and what was **not** read.

## 0. READ THIS FIRST — the 80–96-bit in-flight window, and Config A

**PQSB-SegWit protects a spend at 80–96 bits of classical forgery
resistance while that spend is unconfirmed in the mempool.** That is the
headline security fact about this construction, it is a deliberate
trade-off, and every document, UI surface, and release note that describes
PQSB-SegWit must state it up front, as this section does.

- **At rest** (funded, never spent from, nothing revealed): ~150-bit
  classical security. An attacker must find a preimage against one of the
  lock's 105 `HASH160` commitments. Derivation in §4 / Gate 2 below and in
  the reproducible script `contrib/mastercoin/tools/pqsb_gate2_math.py`.
- **In flight** (spend broadcast, not yet confirmed — roughly one block
  interval on average): the broadcast reveals 8 of the 105 committed
  openings. A forger who wants to redirect the coins must grind a
  *different* transaction whose digests satisfy all 8 distance predicates
  against that disclosed set. The cost of that grind is the configured
  target: **80, 88, 95, or 96 bits** depending on parameters. An 88-bit
  forgery costs on the order of 1,000 blocks' worth of the entire Bitcoin
  network's hashpower; 96 bits ~255,000 blocks (see §4.3). It is *not*
  128-bit security, and it must never be sold as such.
- **After confirmation**: the question is moot for that spend; a forger
  would additionally need a reorg. The lock is one-time and must never be
  spent from twice — a second spend reveals more openings and voids the
  numbers above.

**Config A QSB remains Mastercoin's high-assurance treasury line, and this
prototype does not supersede, demote, or remove it.** The two constructions
serve different operational needs:

| | PQSB-SegWit (this document) | Config A QSB (existing, unchanged) |
| --- | --- | --- |
| Role | Relay-friendly **operational** spend | **High-assurance treasury** |
| Output type | Standard P2SH-P2WSH (nested SegWit v0) | Bare ~9.8 kB legacy script |
| Mempool relay | Standard — any node relays it | Nonstandard — needs miner handoff (e.g. Slipstream) |
| Spend size | ~1.1–1.2 k vB | ~1.4–3.5 k vB spend; ~9.9 k vB funding |
| Funding dust floor | ~100–300 sat scale (P2SH output) | ~29,826 sat (bare-script dust) |
| Signing/grind | Seconds–minutes, one GPU or laptop | GPU-hours class (8-way recovery line) |
| At-rest security | ~150-bit classical (hash preimage) | High-assurance HORS margin, deep pool (see QSB docs) |
| **In-flight security** | **80–96 bits classical** (this trade-off is the design) | Deep margin by construction (pinned Stage 1 work preserved) |
| Status in this repo | Prototype: design + skeleton here; impl + regtest to follow | Documented in `QSB-ADOPTION.md`, `QSB-MAINNET-RUN.md`, `QSB-V2-GRIND-REDUCTION.md`; Stage 1 pinning preserved as proof-of-concept, GPU grinding line paused |

Rule of thumb for operators: value that must sit behind the deepest
available margin for years belongs on the Config A treasury line. Value
that needs to *move* through the ordinary mempool today, in a standard
transaction, with a bounded and honestly-stated in-flight window, is what
PQSB-SegWit is for. Neither line's parameters may be quoted as the other's.

## 1. The construction (published-spec summary)

PQSB (Practical Quantum Safe Bitcoin) is a hash-based one-time signature
realized inside existing Bitcoin Script — no soft fork, no new opcodes.
Script cannot see the transaction it authorizes, so authorization is bound
to the transaction indirectly ("introspection signatures"): `OP_CHECKSIG`
*does* read a digest of the spending transaction, and the script forces a
rare, checkable relation between those digests and hash-committed witness
data. The signer searches off-chain for a transaction satisfying the
relation; any node verifies it with stock Script execution.

### 1.1 The Distance Puzzle (pure-hash / integer search)

Where QSB/PQB test each grind candidate with elliptic-curve arithmetic,
the Distance Puzzle turns the search into modular integer comparisons:

1. **Key generation.** Sample `N = 105` secret scalars `s_1..s_N` in the
   secp256k1 scalar field (order `q`), bucketed so the `2N` acceptance
   intervals `W_L ± s_j` (with `W_L = {-L..-1, 1..L}`) are pairwise
   disjoint. Each scalar defines an encoded low-`s` ECDSA signature value
   `Σ_j = (r, s_j)` for the fixed public point `R = κ·G`, `κ = 2⁻¹ mod q`,
   `r = x(R)`. The lock commits to `HASH160(Σ_j)` for all `j`; the
   32-byte `SHA256(Σ_j)` is entry `j`'s **tag** (used by the pins, §1.2).
2. **Challenge.** For a pair of transaction digests `(z_0, z_1)` (the two
   sighashes the script's paired `OP_CHECKSIG`s see across an
   `OP_CODESEPARATOR`), define `d = (z_0 − z_1)/κ = 2(z_0 − z_1) mod q`.
   The distance predicate for scalar `s_j` holds iff `d` lies within `L`
   of `+s_j` or `−s_j` on the cyclic group — i.e. the short ECDSA
   signature value forced by the script's checks equals the difference
   between `s_j` and `d`, with `1 ≤ t ≤ L`.
3. **Signer search (the grind).** The owner holds all `N` scalars sorted,
   so one binary search per challenge tests all `N` at once — no EC math
   in the loop. Chaining `h+1 = 9` digests via `OP_CODESEPARATOR` yields
   `h = 8` independent differences that must *all* be caught by distinct
   scalars. On success the signer does the EC arithmetic **once** to
   assemble the witness keys (`A`, `B` per block) — no discrete logs are
   ever computed.
4. **Why Shor doesn't help a forger.** The soundness lemma for the relaxed
   distance predicate is an unconditional counting bound on ECDSA
   verification equations: even with an instant discrete-log oracle, a
   forger's per-trial success probability does not improve. Security
   rests on hash preimage resistance (at rest) and on search cost
   (in flight); Grover gives at most the usual quadratic query speedup
   (quantified honestly in §4.4).

### 1.2 The SegWit v0 lock and multi-position pins

BIP 143 removed legacy `FindAndDelete`, so all 8 positions share one nonce
search. Opening 8 scalars from one pool would let a forger permute them
(`8!` orderings), throwing away `log2(8!) ≈ 15.3` bits. The published
PQSB-segwit lock restores unique ordering (**μ = 1**) inside standard
P2WSH policy:

- The 2,526-byte witness script pushes the `N = 105` 20-byte commitments
  as a stack **pool**, then removes and fully opens `h = 8` of them by
  witness-supplied pool depths `j_1..j_8`, checking each opening with
  `OP_HASH160` and running the 8 chained ECDSA distance blocks.
- Along the way it fires `c = 3` asymmetric **multi-position pins**: pool
  depths derived deterministically from the selected `j`'s, whose entries
  are removed from the same pool and checked by tag only
  (`OP_RIPEMD160` over the 32-byte tag). The pins act as a tiny HORS-style
  signature over the *ordered selection itself*.
- At signing time the prover checks all 40,320 permutations of its 8
  opened entries and releases the spend only if exactly one ordering is
  valid (μ = 1; a μ ≤ 2 release is the published faster 95-bit option).
- Published resource profile: 2,526 B script (≤ 3,600 B policy), exactly
  201 counted ops (= policy cap), 44 witness items before the script
  (each ≤ 72 B ≤ 80 B cap), 33 ECDSA checks. Identical script for all
  four security targets — only `L` (hence grind difficulty) changes.

**Open spec gap for sub-job 2 (stated, not papered over):** the sources
cited below describe the pin mechanism and its security effect, but the
exact pin-index arithmetic and the full stack schedule (the 26 fixed
stack depths) live in the paper's §6.4 / appendix tables, which sub-job 2
must transcribe from the paper text (a published source) and re-derive
against script execution on regtest. This skeleton therefore ships the
interfaces, parameter validation, accounting, and fail-closed stubs — it
does **not** ship a witness-script builder, because inventing the stack
schedule from summaries would be fabrication, and reading it out of
Espresso source code is forbidden by the clean-room rule (§6).

## 2. Mastercoin binding: P2SH-P2WSH + Omni Class C

Native P2WSH is not, by itself, an Omni-classical address type. Two
Mastercoin constraints shape the wrapper:

1. **Sender attribution.** Omni attributes a spend to the address of
   `vin[0]`'s prevout. On mainnet Omni ignores witness output types for
   classical destinations and attribution (SECURITY-CHECKLIST item 2) —
   which is exactly why this prototype's Gate 1 (sub-job 3) must *prove*
   attribution on regtest instead of assuming it. Wrapping the witness
   program in P2SH (BIP 141 nested SegWit: redeemScript =
   `OP_0 <32-byte witness program>`, scriptPubKey =
   `OP_HASH160 HASH160(redeemScript) OP_EQUAL`) makes the funded prevout
   a classical **P2SH** output with a `3…`/`2…` address — the form Omni's
   existing solver and balance attribution already understand.
2. **The single OP_RETURN belongs to Omni.** The published PQSB-segwit
   spends carry their grind nonce in a 43-byte OP_RETURN output. An Omni
   Class C transaction already spends its one standard OP_RETURN slot on
   the `omni` marker + payload, and a second OP_RETURN is nonstandard.
   This prototype therefore moves the grind nonce to fields BIP 143
   already commits into every sighash: **`nLockTime` and
   `vin[0].nSequence`**.

### 2.1 Grind-nonce placement (locktime / sequence)

BIP 143's sighash preimage includes `nLockTime` verbatim and
`hashSequence` (over all inputs' sequences, under `SIGHASH_ALL` without
`ANYONECANPAY`), so varying either field re-rolls all 9 chained digests
`z_0..z_8` at once. The search space is constrained to values that keep
the transaction immediately valid and semantically boring:

- `nLockTime`: Unix-timestamp form only — `500_000_000 ≤ nLockTime ≤`
  funding-block median-time-past at broadcast (already satisfied, so the
  locktime never actually locks anything). Block-height-form values are
  excluded so a grind result can never accidentally timelock the spend.
- `vin[0].nSequence`: BIP 68 disable flag always set
  (`nSequence ≥ 0x8000_0000`), so no relative-locktime semantics can
  engage regardless of the grind result. Note honestly: any value below
  `0xFFFF_FFFE` signals BIP 125 opt-in RBF. A replacement spend needs a
  fresh grind at the new fee, so RBF-by-grind is possible but never
  free; sub-job 2 must decide whether to restrict the high range further
  and document the fee-bump story. Jointly the two fields give well over
  2^60 candidate nonces — three orders of magnitude beyond the 2^44.73
  expected trials of the hardest (96-bit) profile.
- All other inputs (if any) use fixed `0xFFFF_FFFF` sequences; the
  prototype spend is single-input by design, which also keeps Omni's
  `vin[0]` attribution unambiguous.

What this buys: the spend is a textbook Class C transaction —
`vin[0]` = the P2SH-P2WSH PQSB lock, one classical recipient output
(P2PKH or P2SH per checklist item 2, highest-`vout` spendable output per
the Class C reference rule in AGENTS.md), one `OP_RETURN` carrying the
Omni payload, optional classical change **before** the recipient output.
No second OP_RETURN, no nonstandard output, standard relay throughout.

### 2.2 Funding and spend flow

1. **Keygen (owner, offline).** Generate the 105-scalar pool for the
   chosen target (80/88/95/96), build the witness script, derive the
   P2WSH program and its P2SH wrapper address. The scalar pool is secret
   key material with HORS-class hygiene: one lock, one spend, ever.
2. **Funding.** Any classical input pays the P2SH address. This is an
   ordinary 32-byte-scriptPubKey output (~100 sat at 2.3 sat/vB incl.
   its share of tx overhead for the native form; P2SH wrapper output is
   the same 32 B size class). Omni tokens are credited to the P2SH
   address by an ordinary Class C send, if the lock is to hold tokens.
3. **Spend.** Build the Class C template (recipient, OP_RETURN payload,
   fee), grind `(nLockTime, nSequence)` until all 8 distance predicates
   catch distinct scalars *and* the μ = 1 permutation audit passes, then
   assemble the witness (44 items + 2,526 B script) and broadcast through
   ordinary mempool relay. Expected grind: 0.11 s (80-bit) to ~2 h
   (96-bit) on one RTX-5090-class GPU per the published projections;
   8.6 s to days on an M3-class laptop — operators pick their point on
   that curve **knowing it is also their in-flight security point** (§0).
4. **Retirement.** The pool is burned after one release attempt, success
   or failure (checklist items 4/9: single use, never release on error).
   Change and any residual token balance must land on fresh addresses,
   never back into the spent lock.

## 3. Size / vB accounting

Witness bytes count at 1/4 weight (BIP 141), which is what makes a
2.5 kB-script lock cost ~1.1 k vB. Figures below are the published
PQSB-segwit numbers for the native form, adjusted by the P2SH wrapper's
scriptSig (1 push of the 34-byte redeemScript = 35 non-witness bytes)
and removal of the OP_RETURN nonce output (our OP_RETURN is the Omni
payload output, present in both columns' Omni case).

| Item | Bytes / weight | vB contribution |
| --- | --- | --- |
| Funding output (P2SH, 23 B script) | 32 B serialized | 32 |
| Spend input, non-witness (outpoint+seq+scriptSig push) | 32+4+1+35+4 = 76 B | 76 |
| Spend witness (44 items + 2,526 B script) | ≤ 4,727 WU total tx weight (published, native w/ OP_RETURN nonce) | — |
| Spend tx total, native P2WSH, no OP_RETURN | — | 1,139 (published, 88/95/96-bit) |
| P2SH wrapper delta vs native | +35 B non-witness | +35 |
| Omni OP_RETURN output (payload 20–80 B class) | ~29–52 B | ~+40 typical |
| **Spend tx total, this prototype (1-in, recipient + OP_RETURN)** | | **≈ 1,180–1,220 vB** |
| Funding+spend fee at 2.3 sat/vB | | ≈ 2,800–2,900 sat all-in |

Sub-job 2 must recompute these from built transactions (not copy them);
`mastercoin-wire`'s `vsize` module is the in-repo estimator to extend.
The committed Gate 2 script (§4) reproduces the weight arithmetic from
the published witness-item budget so the numbers are checkable today.

## 4. Gate 2 — security profile derivation

Everything in this section is derived from the published formulas, not
transcribed from anyone's results table. The executable version is
[`contrib/mastercoin/tools/pqsb_gate2_math.py`](../../contrib/mastercoin/tools/pqsb_gate2_math.py)
(stdlib-only Python); it recomputes every number below from
`q = secp256k1 group order`, `N = 105`, `h = 8`, `c = 3`, and asserts
agreement with the published expected-trial exponents to within rounding.
If the script and this section ever disagree, the script's output is the
finding and one of them is wrong — that is the point of committing both.

### 4.1 At-rest margin (~150 bits)

At rest no opening is public. To spend, an attacker must produce, for at
least one of the `N = 105` commitments, a preimage `Σ` with
`HASH160(Σ) = commitment_j` (160-bit output), *and* still satisfy the
distance/pin machinery. Multi-target preimage search over `N` targets
costs `2^160 / N`:

```text
at-rest bits = 160 − log2(105) ≈ 160 − 6.71 ≈ 153.3 bits
```

The published "~150-bit" figure is this bound rounded down with headroom
for the < 1,000-commitment family generally; we keep the conservative
~150-bit claim. Our P2SH-P2WSH wrapper additionally hides the witness
program behind `HASH160(redeemScript)` at rest — same 160-bit class, so
the wrapper neither raises nor lowers the at-rest bound. (Native P2WSH
hides the script behind 256-bit SHA256; the binding constraint either
way is the 160-bit commitment layer.)

### 4.2 In-flight bound (the 80–96 bits of §0)

One distance position, one *disclosed* scalar: `d` is uniform over `q`
values and `4L` of them pass (intervals of half-width `L` around `±s`,
two signs × `2L`), so:

```text
p = 4L / q                         (per-position forger success)
alpha = p^8                        (8 positions, mu = 1: no permutation factor)
in-flight bits = -log2(alpha) = 8 * log2(q / 4L)
```

The security target is chosen by setting `L` (equivalently `p = 2^(−bits/8)`):

| Target | `p` per position | `L ≈ q·p/4` (bits of q) | Forger expected trials |
| --- | --- | --- | --- |
| 80 bits | 2^−10.000 | ~2^244.0 | 2^80 |
| 88 bits | 2^−11.000 | ~2^243.0 | 2^88 |
| 95 bits (μ ≤ 2) | 2^−11.750 * | ~2^242.4 | 2^95 |
| 96 bits | 2^−12.000 | ~2^242.0 | 2^96 |

\* μ ≤ 2 lets the forger use up to 2 orderings, costing 1 bit, which the
95-bit profile repays by shrinking `L` — net per-position
`p = 2^(−(95+1)/8) = 2^−12` before the μ factor. The Gate 2 script keeps
the μ term explicit so this cannot be silently dropped.

**Signer advantage (why the owner grinds in seconds what costs a forger
2^88).** The owner tests each challenge against all `N` undisclosed
scalars at once. Per candidate nonce:

```text
theta_0 = (N)_h * p^h              falling factorial: h distinct scalars
theta   = theta_0 * p_tot          p_tot = p_val * f  (pin-valid fraction
                                   ~0.4351 * mu=1 fraction ~0.5722
                                   ~ 0.2490; 0.3719 for mu <= 2)
expected owner trials = 1 / theta
selection factor theta_0/alpha ~ 2^51.27 (mu=1 profiles)
```

Worked check, 88-bit profile: `(105)_8 ≈ 2^53.3`, `p^8 = 2^−88`,
`p_tot ≈ 2^−2.0` → expected trials `2^36.7`. The published table says
`2^36.73`. 80-bit: `2^(88−80)` easier → `2^28.73` ✓. 96-bit →
`2^44.73` ✓. 95-bit (μ ≤ 2, `p_tot = 0.3719`, effective `p^8·μ = 2^−95`)
→ `2^44.15` ✓. The script asserts all four.

### 4.3 What an in-flight forgery is worth in mining terms

A forgery trial is a double-SHA256-class hash of a candidate transaction —
directly comparable to mining work. At ~2^79.04 header hashes per block
network-wide and a 3.125 BTC subsidy (counting one forgery trial,
conservatively, as two header hashes):

| Target | Expected forgery cost | In network terms |
| --- | --- | --- |
| 80 bits | 2^80 trials | ~4 blocks of the whole network (~12 BTC subsidy) |
| 88 bits | 2^88 trials | ~1,000 blocks (~3,100 BTC, ~1 week of all hashpower) |
| 96 bits | 2^96 trials | ~255,000 blocks (~800,000 BTC, ~5 years of all hashpower) |

…to be spent **inside one confirmation window**, against one UTXO, for a
prize capped at that UTXO's value. That asymmetry — not the raw bit
count — is the operational argument. It is also why §0 insists the
number be printed on the tin: an operator moving treasury-scale value in
a single lock should read this table, conclude the window economics are
theirs to judge, and have Config A available when they don't like them.

### 4.4 Quantum accounting (honest version)

- **Shor:** zero advantage on either layer. At rest there is no public
  key to attack (hash commitments only); in flight the distance
  predicate's soundness is a counting bound that holds even given a
  discrete-log oracle.
- **Grover:** at most quadratic in *query* complexity — ~75-bit quantum
  query cost against the at-rest multi-target preimage, ~40–48-bit
  against the in-flight search. These are query counts, not wall-clock:
  Grover parallelizes poorly (serial circuit depth), and the in-flight
  attacker has ~10 minutes. Concrete quantum costing inside that window
  is, as the paper itself says, an open question. We state the query
  bounds so nobody mistakes "Shor-proof" for "128-bit post-quantum" —
  PQSB-SegWit is a **migration bridge with a bounded window**, and the
  long-horizon answer remains the Config A / hash-based deep-margin line
  and, eventually, whatever Bitcoin itself adopts.

## 5. What Gate 1 must still prove (sub-job 3, regtest)

This design assumes, and sub-job 3 must demonstrate end-to-end on
regtest against `omnicored` from this tree:

1. A Class C spend whose `vin[0]` is the P2SH-P2WSH PQSB lock is
   attributed to the lock's P2SH address as Omni sender (checklist
   item 2 — witness-prevout attribution is *tested*, never assumed).
2. The token recipient is the classical output Omni's highest-`vout`
   reference rule selects — with adversarial orderings (change after
   recipient, Exodus placeholder) shown to misroute in test fixtures
   and excluded by the builder.
3. The locktime/sequence grind produces sighashes `omnicored` accepts
   (BIP 68/113/125 interactions at the ground values actually emitted).
4. One-time discipline under failure: a grind or broadcast error leaves
   the pool burned, not reusable (checklist items 4, 9).

Until Gate 1 passes, every sentence in §2 is a hypothesis with a test
plan, not a result.

## 6. Clean-room provenance (Gate 3 hard rule)

This prototype is original MIT-licensed Rust written for Mastercoin.
Upstream EspressoSystems PQSB source carries **no licence** and was
**not opened, read, translated, copied, or paraphrased** at any point in
this work — most strictly around the solver's secret-scalar table and
search loop, which sub-job 2 will implement from the mathematical
description alone (sorted-scalar binary search over disjoint acceptance
intervals, §1.1, is fully specified by the published predicate).

Published specification sources used (accessed Dec 2026):

1. gets, B. Fisch, B. Bünz (Espresso Systems), *Practical Quantum Safe
   Bitcoin* — Delving Bitcoin topic 3228 (2026-12-05), the authors' own
   full write-up: introspection signatures, distance predicate,
   PQSB-segwit multi-position-pin construction, resource/security tables.
   `https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228`
2. gets, B. Fisch, B. Bünz, *Practical Quantum-Safe Bitcoin Without Soft
   Forks* (paper, linked from source 1) — cited for §-level structure;
   sub-job 2 transcribes the §6.4 stack schedule from this text.
3. Decentralized Thoughts (2026-12-07), *Post-Quantum Bitcoin Without a
   Soft Fork: Introspection Signatures and the Distance Puzzle* —
   secondary exposition of the same paper.
   `https://decentralizedthoughts.github.io/2026-12-07-post-quantum-bitcoin-without-a-soft-fork/`
4. In-repo QSB record (different construction, context only):
   `QSB-ADOPTION.md`, `QSB-MAINNET-RUN.md`, `QSB-V2-GRIND-REDUCTION.md`,
   and Levy's *Quantum-Safe Bitcoin Transactions Without Softforks* as
   cited there; BIP 141/143/68/125 for the wrapper and nonce fields.

If sub-job 2 hits a behavior knowable only from Espresso source, the
rule is stop-and-report that gap in the PR — never read the source.

## 7. Security checklist for this sub-job (Antony, 16 Dec 2026)

Scope of this sub-job: docs + reproducible math + a crate skeleton whose
prover/verifier/grinder are **fail-closed stubs** (they refuse every
spend). No funds, consensus, bridge, shielded, swap, reserve, or indexer
code is touched, so checklist section A attack tests attach to the
parts of the skeleton that already enforce policy (one-time guard,
nonce-space constraints, network binding, parameter bounds) — each has a
test showing the concrete misuse being refused. The full adversarial
suite (witness malleation, permutation forgery attempts, tampered
amounts) is owed by sub-job 2 against the real verifier.

| # | Item | Verdict for this sub-job |
| --- | --- | --- |
| 1 | Address balances, not coins | N/A — no timelock/refund path; grind `nLockTime` is timestamp-form already-satisfied and BIP 68 is disabled by construction (§2.1) |
| 2 | Destination address types | PASS by design + test — builder types accept only classical recipients; witness-prevout attribution is Gate 1's regtest burden (§5), Exodus/empty scripts rejected in skeleton validation |
| 3 | Reorgs and rollbacks | N/A — no state/journal code in skeleton |
| 4 | Replay and single use | PASS — `OneTimeLock` state machine burns the pool on first release attempt; second use is a tested refusal |
| 5 | Nullifiers and seeds | N/A — no shielded-pool code |
| 6 | Anchors | N/A — no anchor/registry code |
| 7 | Network binding | PASS — lock parameters carry `Network` and cross-network use is a tested refusal |
| 8 | Untrusted counts | PASS — `N`, `h`, `c`, witness-item counts are fixed constants with bound-checked constructors; no count is read from untrusted bytes in the skeleton |
| 9 | Crash consistency | PASS at skeleton level — pool state transitions to burned *before* any release path returns material; error paths never un-burn |
| 10 | Bounds | PASS — literal boundary tests (0, `u32::MAX` locktime/sequence edges, out-of-range targets) in the crate tests |
| 11 | Exact script encodings | N/A yet — no script bytes are emitted by the skeleton (deliberate, §1.2 gap); owed by sub-job 2 with pinned encodings |
| 12 | Mutation check | PASS — deleting the one-time guard's state transition or the BIP 68 disable-flag check turns named tests red (noted in the test names/comments for the QA mutation pass) |

Section C: this document and the PR claim no audit and no red-team
result; they name the tests that exist. The published PQSB work is
likewise described by its authors as unaudited research — quoted here as
their characterization, not as our verdict in either direction.
