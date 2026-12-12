# Peg prior art: where the mechanisms in PEG-DESIGN.md come from, and what was taken, adapted, or refused

Status: prior-art record for `doc/mastercoin/PEG-DESIGN.md`, written against
the **reconciled** PEG-DESIGN.md (job 20261212-0230, PR #50, branch
`docs/peg-spec-reconciliation`) and updated by the sign-off reconciliation
of 12 Dec 2026. Docs only; no code. The verdicts in the mechanism table are
the maintainer decisions from the issue #38 discussion — this document
records them, it does not re-decide them. All four sign-off items are now
decided (§3–§4): Finding 1 is adopted as STALE_EXIT, the basket bond is
deferred, the junior tranche is rejected, and rule 6 gains the §8.5
`backed_supply` amendment. Issue #38 remains open to the reviewers invited
there; these are maintainer positions, and a landed counterargument moves
them through the spec's amendment gates (§7.5).

## 1. Credit block

The peg design did not invent its mechanisms from nothing. The sources, and
what each contributed:

- **Liquity / Robert Lauko** — the named coverage regimes and the idea that
  a system's health state should be a small set of publicly named modes
  rather than a continuum users must interpret for themselves.
- **Reserve Protocol / Nevin Freeman** — the multi-property basket bond
  candidate (§3.1): diversifying a single-asset backing fund across a
  basket so one asset's failure is not total.
- **Money On Chain** — the junior / first-loss tranche candidate (§3.2): a
  subordinate claim class that absorbs losses before the pegged class and
  earns the system's fees for doing so.
- **MakerDAO Medianizer + OSM, and Chronicle** — the oracle machinery: a
  median of independent attestations (Medianizer / Chronicle), and the
  OSM's pending-price delay — a completed price becomes active only after a
  delay, so nobody transacts against a price they could not have seen.
- **Curve crvUSD LLAMMA / Michael Egorov** — the graduated response:
  instead of a binary on/off at a threshold, the system's reaction scales
  continuously (LLAMMA's soft liquidation) — adapted here to graduated
  issuance in the buffer zone.
- **Reflexer RAI** — the floating redemption rate / redemption price. Read,
  considered, and **rejected** (§2); its damping intuition survives only in
  the circuit breaker that already existed in the spec.
- **Ethena USDe** — hedge-operations practice: the operational discipline
  around an off-protocol hedge (stated maximum unhedged window, hedge-ratio
  disclosure cadence), adopted as operator requirements in spec §10.
- **Fei PCV** — the negative/positive lesson crystallised as an amendment
  gate: protocol-controlled value and exit penalties teach that no
  amendment may punish exit or let any party move the fund.
- **Terra/UST** — the negative example: reflexive backing (the asset that
  backs the peg derives its value from the peg itself) destroys
  coverage-neutrality. Adopted as an amendment-gate test, not a mechanism.

## 2. Mechanism table

| Source | Mechanism (one paragraph) | Lesson for this design | Verdict |
|---|---|---|---|
| Liquity | The system sits in one of a few **named regimes** (normal mode vs recovery mode), switched by a publicly computable collateral ratio; everyone can compute the current regime from public state and know exactly which rules apply. | A peg whose coverage state is a bare number invites misreading and panic. Naming the three coverage states of spec §7.3 — OPEN / CUSHION / RECOVERY — and making the regime a publicly computable state variable (plus RPC display, §12) gives holders the same legibility. | **ADOPT** — named regimes in §7.3 |
| Chronicle / MakerDAO OSM | A medianised price is first set as a **pending** value and becomes the active price only after a fixed delay (the OSM's one-hour hop); during the delay the pending price is public, so every participant transacts — or cancels — knowing the price that will apply. | Spec §8 originally made a completed attestation round set `last_price` immediately, which is what created the deferral cancel-window problem raised in the #38 round-2 comment: a redeemer could be settled at a price that completed after their cancel window effectively closed. The pending-price delay structurally guarantees a full epoch of cancel window at a known price. | **ADOPT** — pending price in §8.2/§8.3 |
| Curve LLAMMA (crvUSD) | Liquidation is **graduated**: as price crosses a band, collateral converts progressively rather than in one binary liquidation event, so the system's response is proportional to how far conditions have moved. | Spec §7.3 originally switched issuance binary-style: fully open above the buffer, fully off between 100% and the buffer. A graduated rule — issuance capacity-limited inside the zone by a sliding post-issuance floor — responds proportionally and avoids a cliff at the buffer boundary. | **ADAPT** — graduated issuance in §7.3 (the mechanism is re-derived for issuance, not copied: LLAMMA converts collateral in bands; this design limits issuance by a sliding coverage floor) |
| Ethena USDe operations | The hedge behind the peg is an **operational** programme, run continuously, with its state disclosed: how much is hedged, where, and how quickly an unhedged position is closed. | Spec §10 already treated the DLC hedge as operator-side and not a protocol guarantee, but stated no operational bar. Ethena's practice supplies the bar: a stated maximum unhedged window and a hedge-ratio disclosure cadence, as operator requirements alongside the staggered-tranche text. | **ADOPT** — into §10 operational notes |
| Fei PCV | Fei's early design let governance-controlled value and exit mechanics (direct incentives / penalties on selling below peg) punish exit; the lesson the ecosystem took is that exit penalties and movable funds destroy the credibility of the redemption promise. | Any future amendment to this spec must pass the **Fei test**: no amendment may punish exit or let any party move the fund. Written into the spec as a gate (§7.5), not left as folklore. | **ADOPT** — as an amendment-gate test |
| Terra/UST | UST's backing was reflexive: the redeemable asset (LUNA) derived its value from demand for UST itself, so a fall in confidence contracted both sides at once and coverage-neutrality collapsed in a death spiral. | Any future amendment must pass the **Terra test**: no amendment may break coverage-neutrality or introduce reflexivity; one that does must say so explicitly as a disclosed break. Written into the spec as a gate (§7.5). | **ADOPT** — as an amendment-gate test (negative example) |
| Reflexer RAI | RAI floats its redemption price and steers it with a feedback-controlled redemption rate, using the rate as a damping controller on the market price. | The damping intuition is sound, but a floating redemption rate makes the redemption promise itself move — the opposite of this design's virtue, which is a **dumb, auditable rule**: par is par, pro-rata is pro-rata, and anyone can recompute a settlement from public state. Opacity of "what will I actually get" is the cost RAI accepts and this design refuses. The damping idea is noted as already present, in cruder form, via the §8.2 circuit breaker on issuance after a >50% price move. | **REJECT** — floating redemption rate rejected for opacity; damping noted as already present via the circuit breaker |
| Reserve Protocol | Backing can be a **basket** of properties rather than one bond asset, with per-asset tallies, so a single asset's total failure degrades coverage instead of zeroing it. | Directly addresses spec §11.5 (bond-asset failure is total). Cost: per-asset tallies, heavier consensus hash, more settlement arithmetic. Written up as a candidate in §3.1. | **DEFERRED** — beyond FEATURE_PEGGED = 22 (maintainer, 12 Dec 2026; §3.1) |
| Money On Chain | A **junior tranche** class (BPro-style) takes first loss, is paid the system's fees for bearing it, and cushions the pegged class; the pegged class's coverage is thereby somebody's explicit, priced risk rather than everyone's implicit one. | A first-loss class earning the peg's fees could absorb the §11.5 residual before peg holders do. Cost: a second claim class and tranche accounting at settlement. Written up as a candidate in §3.2. | **REJECTED** — maintainer, 12 Dec 2026 (§3.2) |

## 3. Candidates — decided 12 Dec 2026 (recorded, not spec amendments)

Both candidates were decided by the maintainer on 12 Dec 2026. Neither is
amended into PEG-DESIGN.md; the decision records follow each write-up.

### 3.1 Reserve-style multi-property basket bond (CANDIDATE)

**What it would change:** the §5/§6 bond fund holds a basket of properties
instead of a single bond property; coverage and pro-rata settlement are
computed over the basket's attested total value, so the total failure of one
basket asset (§11.5's residual) degrades the factor instead of zeroing it.

**Trade-offs:** diversifies the §11.5 total-failure residual — today a
worthless bond means a worthless redemption, full stop. Costs: per-asset
tallies in the reserve (a second dimension on every §6.2 tally consumer),
a heavier consensus hash (every basket asset's balance enters the staged
hash), per-asset price attestation in Phase B (the oracle load multiplies),
and a new governance surface — who sets basket weights, and by what tx —
that this spec deliberately does not currently have.

**Decision for Antony:** adopt as a Phase B+ direction, keep single-bond
simplicity, or reject outright.

**DECISION (maintainer, 12 Dec 2026): DEFERRED** — beyond
FEATURE_PEGGED = 22. Grounds: a pooled basket's coverage is only as honest
as its weakest leg's oracle (pooling lowers the strongest collateral's
security to the weakest feed's bribery cost); mutable basket weights would
violate the spec's immutability posture and the Fei gate; and there is no
uncorrelated second collateral asset to hold today. Two pre-commitments
bind any future revisit: **no mutable basket governance**, and **segmented
per-leg liability caps** (a peg unit as independent capped sub-claims per
leg, never a pooled vertical slice). Holders wanting diversification can
hold two single-bond pegs with zero cross-oracle contamination.

### 3.2 Money On Chain-style junior tranche (CANDIDATE)

**What it would change:** a junior, first-loss claim class sits beneath the
pegged property: at settlement, losses are absorbed by the junior class
first; in exchange the junior class earns the peg's fees. Peg holders'
coverage is cushioned by a class that explicitly priced that risk.

**Trade-offs:** converts part of the §11.5 residual from an unpriced,
everyone-bears-it loss into a priced, voluntarily-borne one, and gives the
system a fee sink with a purpose. Costs: a second claim class in the tally
and Entry state, tranche accounting at settlement (settlement math §7.2
gains a waterfall), a new property class for wallets/RPC to display
honestly, and the junior class's own market/liquidity questions — a junior
tranche nobody wants to hold cushions nothing.

**Decision for Antony:** adopt as a follow-up spec, or reject and keep the
single-class fund.

**DECISION (maintainer, 12 Dec 2026): REJECTED.** Grounds: the issuer's
own locked excess bond already *is* the first-loss equity tranche, and
types 57/60 already let a third-party bond operator deposit and withdraw
tranches under off-chain fee agreements with zero consensus waterfall — a
junior class duplicates both; the design charges zero protocol fees, so
there is no honest stream to pay it (a redemption fee would fail the Fei
gate); and a redeemable junior claim is a 5–10× leveraged payoff on an
upward oracle lie, contradicting the settled no-seniority rule and the
governing axiom. If first-loss depth beyond issuer excess is ever wanted,
the designated successor pattern is a **stability pool** (Liquity):
volunteer deposits *of the pegged asset itself* absorbing first loss,
compensated in seized collateral — alignment long-the-peg rather than
leveraged on the price. A permissionless issuerless design, if it comes,
is a separate protocol family, not an amendment to this fund.

## 4. Finding 1 — DECIDED 12 Dec 2026

**Issue #38 round-2, Finding 1:** after a long oracle stall, should
deferred redemption requests settle at the **last attested price** once the
stall exceeds some bound, rather than waiting indefinitely for a fresh
round? **DECISION (maintainer, 12 Dec 2026): YES — adopted as STALE_EXIT**
and amended into the spec by the same reconciliation: escalation at
`10 × staleness_blocks` (1440) to settlement at
`min(par at the last active price, pro-rata share)`, with type 62
anti-reset and pending-round precedence (spec §7.3, §8.3), the bounded
value-neutrality break disclosed under the Terra gate (spec §7.5), and
the clawback bound plus windfall-sink mitigation direction recorded as a
residual (spec §11.10). Permanent deferral priced dishonest inaction at
zero and handed a silent issuer 100% hostage leverage over the fund;
STALE_EXIT bounds the worst case to the coverage buffer's excess.

*End of record.*
