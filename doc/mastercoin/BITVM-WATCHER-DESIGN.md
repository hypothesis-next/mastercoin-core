# BitVM watcher/challenger service: design

Status: DESIGN ONLY. No code is authorised by this document; any build
needs a separate maintainer go. Companion to `BITVM-BRIDGE.md` (the
adopted profile; this document designs the service scoped in its §7,
under the posture adopted in its §9) and `PEG-DESIGN.md` (issue #38;
the peg for which the wrapped-BTC property serves as bond collateral).

Trust language, per the standing rule: a BitVM bridge is
**trust-minimised under a 1-of-n honesty assumption. It is never
"trustless,"** and neither is this service. Every summary of the design
in this document states that assumption rather than eliding it.

## 1. Role and guarantees

The watcher/challenger service ("the watcher") is Mastercoin's
contribution to a bridge it depends on: not a second verifier
implementation, but the honest 1-of-n watcher the bridge's security
model presupposes. The wrapped-BTC property that the peg accepts as
bond collateral (type 57 deposits, `PEG-DESIGN.md` §5) is only as sound
as the bridge behind it, and the bridge stays honest only if at least
one watcher is honest *and able to act*. This service is that watcher,
operated as peg infrastructure.

### 1.1 What the service promises

For every operator claim against the adopted bridge that touches the
wrapped-BTC property:

1. **Observation.** The claim is detected on Bitcoin within the
   detection budget of §4, identified as touching the wrapped-BTC
   property (vault graph instance, operator, amount, claim identifier),
   and entered in the watcher's claim ledger.
2. **Data.** The claim's assert/challenge data (assert data, transaction
   graph, header proofs — whatever the adopted bridge's dispute game
   requires a challenger to hold) is obtained and pinned under §3
   *before* it is needed. A claim whose data cannot be obtained is not
   silently skipped: it escalates under §3.4.
3. **Verification.** The claim is verified against the peg-in/peg-out
   records the watcher independently maintains from Bitcoin and
   Mastercoin data: the withdrawals the claim asserts were honoured
   either were honoured (matching peg-out burns/surrenders, amounts,
   destinations) or were not.
4. **Disproof.** If verification fails — the claim asserts a state that
   is false — a disproof is constructed and broadcast inside the
   challenge window, with the fee and relay strategy of §4.3, and the
   watcher stays on the dispute until it resolves on-chain.

### 1.2 What the service does NOT promise

- **It cannot rescue a fully colluded setup.** If every signer in the
  bridge's setup committee colluded, a secret alternative spend path
  can exist that no claim-watching can detect before it is used
  (`BITVM-BRIDGE.md` §6). The watcher mitigates operational fraud, not
  setup fraud; signer-set composition remains an adoption-checklist
  item, not something this service can compensate for.
- **It cannot front withdrawals.** The watcher is not an operator and
  holds no fronting capital for peg-outs. Operator liquidity failure
  (the honest-operator-ruin case of `BITVM-BRIDGE.md` §6) is outside
  its remit; it observes and reports it, it does not cure it.
- **Its absence degrades, not destroys — and that degradation is the
  point of saying so.** If this watcher is down, the bond's security
  falls back to the bridge's remaining watcher set, whoever they are.
  The design therefore treats the watcher's own liveness as a public,
  auditable property (§7), so bond holders can see the degradation
  rather than discover it afterwards.
- **It does not promise the bond's worth.** As with `PEG-DESIGN.md`
  §11, the peg does not guarantee the wrapped property's value; the
  watcher guarantees scrutiny of claims, not a price.

## 2. Reference target

### 2.1 Clementine (BitVM2, production) as the concrete claim format

Clementine (Citrea) is the reference target because it is, as of
December 2026, the only BitVM2 bridge in production on mainnet
(`BITVM-BRIDGE.md` §2). The watcher is designed against its claim
format first:

- **Claim lifecycle.** A peg-out is fronted by an operator, which then
  posts a claim on Bitcoin to reclaim from the vault. The claim opens a
  challenge window; if unchallenged when the window closes, the claim
  pays out. If challenged, the dispute game runs: the operator must
  publish its assert data and defend the claim chunk-by-chunk, and a
  successful disproof of any single chunk defeats the claim and slashes
  the operator's bond (~1–2 BTC in Clementine's parameters).
- **Assert data shape.** The operator's committed intermediate states
  of the Groth16 verifier execution, the pre-signed transaction graph
  for the bridge instance, and the header proofs connecting the claim
  to the relevant Bitcoin and Citrea-side events. The data is large,
  mostly off-chain, and is precisely the data-availability surface of
  §3.
- **Challenge window.** ~1.5 days as deployed; ~2 weeks at the BitVM2
  paper's parameters. The deployed figure is the design point (§4);
  the paper figure is the relaxed case.
- **Dispute transaction shape and relay.** The dispute sequence is
  ~3 on-chain transactions (~42 blocks and ~14.9M sats in the paper's
  June 2025 mainnet evaluation), and challenge transactions are
  **non-standard**: they do not relay through the default mempool
  policy and require direct submission paths to miners (§4.3). This is
  a censorship surface the 1-of-n headline omits, and the watcher
  design treats relay as a first-class duty, not an afterthought.
- **Deployed trust additions, stated not hidden.** Clementine as
  deployed adds a 3-of-5 security council with a unilateral spend path
  and an N-of-N signer set, with currently two operators. The watcher
  observes claims under the claim format; the council path is *outside*
  the claim format, and §7.4's public status output says so — watcher
  silence about a council spend must never be readable as verification
  of it.

### 2.2 The abstraction: what survives a BitVM3 retarget

The watcher is built in two layers so the claim-format layer can be
replaced without redesigning the service:

| Layer | Contents | BitVM3 impact |
|---|---|---|
| **Claim-format layer** (per-bridge) | Claim parser; assert-data schema and fetch protocol; verification predicate (what "this claim is true" means in the bridge's terms); disproof constructor; dispute transaction builder and its relay quirks | **Replaced.** Garbled-circuit disproofs are a few hundred bytes, not SNARK chunks; data shapes, fetch protocols and the dispute transaction all differ |
| **Watcher core** (bridge-agnostic) | Chain following and reorg handling; claim ledger; data pinning, retention and integrity (§3); the timing-budget scheduler and escalation ladder (§4); capital accounting (§5); key architecture (§6); liveness, alerting and public status output (§7) | **Survives unchanged.** Windows get longer in effect (disputes get cheaper and smaller), budgets get easier, but no duty disappears |

Design rule: no claim-format assumption may leak into the watcher
core. The core speaks of *claims*, *data bundles*, *verdicts* and
*disproofs*; only the per-bridge layer knows what those bytes are.

## 3. Data duties

A challenger without the data cannot dispute, whatever the protocol
promises (`BITVM-BRIDGE.md` §6, watcher liveness). Data duty is
therefore the watcher's first duty, ahead of verification itself.

### 3.1 What is pinned

For every claim observed: the complete assert/challenge data bundle —
assert data, the instance's transaction graph, header proofs, and the
operator's claim transaction and its full ancestry references — plus
the watcher's own peg-in/peg-out evidence records the claim will be
verified against.

### 3.2 Sources and redundancy

- **Primary source:** the bridge's operator/watchtower data channels
  (the channels the bridge itself designates for assert-data
  distribution).
- **Independent source:** at least one channel not operated by the
  claiming operator (bridge-run watchtowers, other operators, public
  mirrors where they exist). A bundle obtained only from the claimant
  is marked as such in the ledger; it is usable, but the mark is
  public in the status output.
- **On-chain floor:** whatever portion of the data the bridge puts
  on-chain is taken from the watcher's own Bitcoin node, never from a
  third-party API.
- **Storage redundancy:** every bundle is held in at least two
  independent stores, at least one of them under the watcher's own
  control (not solely outsourced — see the pending provider-blindness
  question, §6.3). Bundles are content-addressed by hash; the claim
  ledger records the hash, so any copy can be verified against it.

### 3.3 Retention and integrity

- **Retention:** a claim's bundle is retained for at least the full
  challenge window **plus** the peg's epoch-history needs: the peg's
  coverage and settlement history must remain auditable for as long as
  any epoch that settled against the bond can still be disputed or
  audited. Floor: window + 1 year for bundles of claims that verified;
  window + the life of the bond position for bundles of claims that
  were disputed. Deletion is a logged, deliberate act, never a rotation
  default.
- **Integrity:** bundles are hash-pinned at first receipt (before any
  verification use), re-verified on every read during an active
  dispute, and the ledger's hash chain is part of the public status
  output (§7.4), so a later substitution of a bundle is detectable by
  any third party holding the earlier output.

### 3.4 Withheld data: the escalation ladder

If a claim's data cannot be obtained, the watcher cannot verify and
cannot dispute. That state is itself a signal, and the ladder makes it
a loud one:

1. **Retry and widen** (within the §4 data budget): all known sources,
   including the claimant directly.
2. **Public "data unavailable" flag** on the claim in the status
   output, naming the claim, the operator, and what is missing. This
   flag is emitted while the window is still open — not after it
   closes — so other watchers and bond holders can act on it.
3. **Maintainer alert** through the peg's normal alerting path: a
   claim that cannot be checked is treated by the peg side as a
   bridge-staleness event for pricing purposes (the attested-price
   rule of `BITVM-BRIDGE.md` §5 applies: a halted or opaque bridge is
   priced as such, not as BTC).
4. **Record.** The episode, its duration and its resolution are kept in
   the claim ledger permanently; a pattern of withholding by one
   operator is exactly the evidence a future adoption review needs.

The watcher never papers over missing data by treating an unverifiable
claim as verified. Unverifiable is a verdict, and it is published.

## 4. Timing budget

Design point: the deployed Clementine window, **~1.5 days ≈ 36 hours**
from claim confirmation to window close. Every step below is a
worst-case budget, not an expected time; expected times are roughly an
order of magnitude smaller for the automated steps.

| Step | Worst-case budget | Basis / notes |
|---|---|---|
| Detection | 1 h | Own Bitcoin node, block-by-block; expected ≤10 min (claim seen in mempool, clock starts at confirmation) |
| Data fetch + pinning | 4 h | §3.2 sources in parallel; escalation ladder step 1 runs inside this budget |
| Verification | 6 h | Against the watcher's own peg-in/peg-out records; expected minutes for a clean claim — the budget exists for reorg disputes, record reconciliation and human review of edge cases |
| Disproof construction | 4 h | Chunk selection (first provably false intermediate state), transaction assembly, independent re-check of the constructed disproof before broadcast |
| Broadcast + confirmation | 6 h | Non-standard relay (§4.3); budget covers two failed submission paths and a fee-bump cycle |
| **Total worst case** | **21 h** | |
| **Safety margin** | **15 h (42% of the window)** | Held against the unknowns: relay congestion, operator counter-moves, watcher-side incidents |

Rules that protect the budget:

- The clock is per-claim and starts at confirmation; the scheduler
  works claims in window-deadline order, never arrival order.
- Any step consuming more than half its budget raises an internal alert;
  consuming the full budget raises the maintainer alert and, for the
  data step, the public flag of §3.4.
- A disproof is never rushed past its independent re-check to save
  time: a malformed disproof wastes the one resource that cannot be
  recovered, the window. The margin exists so the re-check never has
  to be skipped.

**Relaxed case (paper parameters, ~2-week window).** The same pipeline
runs with the same step budgets; the margin grows to ~13.4 days. The
relaxed case changes operations, not design: human review becomes the
default for every non-clean verdict, and a second, independent
verification pass is run before any disproof is broadcast.

### 4.3 Fee and relay strategy for the disproof transaction

- **Fees.** The disproof transaction is fee-bumped (RBF where the
  format allows, CPFP from a watcher-controlled output where it does
  not) on a fixed schedule: initial broadcast at a fee rate targeting
  confirmation within 6 blocks; bump if unconfirmed after 6 blocks,
  again after every further 6 blocks, with the per-dispute fee ceiling
  set by the capital policy of §5 — never by improvisation mid-dispute.
  Mempool congestion is a priced condition, not an emergency: the
  ceiling already assumes a congested mempool (§5).
- **Relay.** Challenge transactions are non-standard and need direct
  miner submission. The watcher maintains **at least three independent
  submission paths** (different pools' submission endpoints and/or
  out-of-band relay arrangements, of the kind Bitlayer contracted with
  Antpool, F2Pool and SpiderPool), tries them in parallel rather than
  in sequence, and treats failure of all paths as a maintainer-alert
  event inside the broadcast budget — relay failure is a censorship
  signal the peg side needs to hear about while the window is open,
  not a post-mortem item.

## 5. Capital sizing

Challenge-fee capital is an **operating expense of the peg's
infrastructure** (`BITVM-BRIDGE.md` §7), disclosed as such in the peg's
accounting — never presented as an investment, a reserve backing the
peg, or a user asset.

- **Per-dispute cost (BitVM2).** ~14.9M sats (~US$14k, June 2025
  mainnet evaluation) for the full dispute sequence. The design budgets
  **0.20 BTC per dispute**: the measured 0.149 BTC plus a ~1/3 reserve
  for the §4.3 fee-bump schedule under congestion.
- **Concurrency assumption.** Worst case: every live claim in its
  window is false and must be disputed at once. With Clementine's
  current two-operator deployment and tranche-sized claims
  (`BITVM-BRIDGE.md` §3), the design concurrency is **4 simultaneous
  disputes**. This number is a parameter of the adoption profile, not
  a constant: it is re-derived whenever the adopted bridge's operator
  count or claim cadence changes.
- **Operating float.** 4 × 0.20 BTC = **0.8 BTC**, rounded to a
  **1.0 BTC operating float** as the held figure, so that a fifth
  dispute — or a fee regime worse than the reserve assumes — degrades
  the float instead of stopping the watcher mid-window.
- **Replenishment.** A successful dispute slashes the operator's bond
  (~1–2 BTC); the watcher's dispute costs are recovered from the slash
  proceeds where the bridge's rules route them to the challenger, and
  any shortfall (including disputes the watcher loses, §7.2) is
  replenished from the peg's operating budget. The float is topped
  back to 1.0 BTC after every resolved dispute; if it falls below
  0.4 BTC (two disputes' worth) the watcher raises a maintainer alert,
  because below that line its guarantees in §1 are no longer funded.
- **Accounting disclosure.** Float balance, per-dispute spend, slash
  recoveries and replenishments are line items in the public status
  output (§7.4). Bond holders are entitled to see that the watcher
  duty is funded; an unfunded watcher is a public fact, not an
  internal one.
- **BitVM3 case.** Dispute cost falls to ~US$10 (project-reported);
  the float becomes negligible and §5 collapses to a fee wallet. The
  capital *architecture* (per-dispute budget, concurrency parameter,
  replenishment rule, disclosure) is unchanged.

## 6. Key architecture

Three key classes, deliberately separate; compromise of one class must
not compromise the others.

1. **Dispute (signing) keys.** Hot keys that sign challenge/disproof
   transactions. They must be online (the timing budget does not admit
   an offline signing ceremony inside a 36-hour window with margin),
   so they are protected by amount and scope instead: the dispute keys
   can only spend the operating float's fee outputs, hold no bond or
   peg assets, and are rotated on a fixed schedule and immediately on
   any suspicion of compromise (§7.3).
2. **Data/attestation keys.** Keys that sign the watcher's claim-ledger
   hash chain and public status output. These are the keys third
   parties verify the watcher's track record against; they sign often
   but move no value. Compromise is a reputational, not a financial,
   event — and is answered by a published key-rotation attestation
   signed by the successor key and countersigned via the
   issuer-of-record channel below.
3. **Issuer-of-record adjacency.** The wrapped property's
   issuer-of-record on Mastercoin (`BITVM-BRIDGE.md` §3) is a
   bridge-controlled role, **not** a watcher role, and this design
   keeps it that way: the watcher holds no issuer-of-record keys and
   cannot mint, burn or manage the property. The adjacency is
   procedural only — the watcher is a consumer of the issuer-of-record's
   public acts (mint/burn events are verification inputs), and the
   channel through which a §7.3 key-compromise attestation is
   countersigned. Keeping the watcher and the issuer-of-record in
   separate key domains is what keeps the peg's §4.2 rule-3 separation
   (issuer independent of interested parties) auditable.

### 6.3 Inputs from issue #41 (QSB) — RESOLVED 12 Dec 2026

The three questions put to the QSB side in `BITVM-BRIDGE.md` §8 were
answered on issue #41 (maintainer proposals and QSB-side answers,
12 Dec 2026). All three resolved in the direction this design prefers:

- **INPUT A — low-frequency, long-lived keys: RESOLVED (PR-3
  tooling).** The committed-root pool profile fits these keys: a
  Merkle root over the pool's per-entry Hash160 commitments gives one
  stable identity across thousands of one-time HORS keys (~2,048 keys
  ≈ 5 years at ~400 signatures/year). A watcher signing ~400 times a
  year consumes ~400 pool entries — the root's value is *identity
  stability*, not pool mechanics. Rotation is refill: the
  successor-root attestation is the same one-time signature §7.6's
  handover needs, and each rotation re-anchors the new root in the
  watcher's claim ledger (§3.2) so cutovers are publicly observable.
  Committed-root support is PR-3 tooling scope on the existing pool
  lifecycle; no protocol change.
- **INPUT B — service keys as a QSB use case: RESOLVED (two
  profiles).** Two profiles over Config A unchanged: *vault*
  (value-holding) and *operational* (service keys — watchers,
  attesters, bridge operators — holding no value). The attestation
  keys (§6, class 2) are operational-profile keys. The profile needs
  PR-3 tooling and adoption-doc language, not a protocol change.
- **INPUT C — provider-blindness for outsourced proving/storage:
  RESOLVED (boundary confirmed).** QSB spend proving has the PQSB
  shape — the solver needs the secret material — so QSB *key
  operations* (pool generation, spend construction) stay on
  watcher-controlled infrastructure, in the same class as the signing
  and float keys. Watcher *data and proving* are outsourcable under
  §3.2's rules (public-by-design challenge data, hash-committed
  bundles, erasure-coded replication with one watcher-controlled
  store, retrieval drills as liveness events) — now the permanent
  design, not an interim placeholder.

Nothing else in this design waits on #41. The conventional-keys
fallback remains as a fallback: if the PR-3 tooling slips, the design
stands with conventional key management, and QSB adoption proceeds
key-class by key-class as the tooling lands.

## 7. The watcher's own failure modes

A watcher that cannot be watched is a trusted party wearing a
watcher's clothes. This section is the design's answer for itself.

### 7.1 Liveness

Watching is an always-on duty that protocols assume and do not enforce
(`BITVM-BRIDGE.md` §6); this service enforces it on itself:

- **Monitoring.** The watcher heartbeats its own status output (§7.4)
  every epoch (~1 hour at `epoch_blocks` = 6). Two independent monitors
  — one on separate infrastructure from the watcher host — check the
  heartbeat, the Bitcoin node height the watcher reports (against
  their own nodes), and the claim ledger's freshness.
- **Dead-man behaviour.** A missed heartbeat, or a reported chain
  height falling behind, raises a maintainer alert within one epoch.
  If the watcher is silent for more than 6 hours — still inside the
  §4 margin for a claim posted at the moment of failure — the status
  output's last signed state is explicitly superseded by a
  monitor-issued "watcher down" notice, so bond holders see the
  degradation (§1.2) in the same channel they use to see the service
  working. Silence must never be indistinguishable from health.
- **Restart discipline.** The watcher is restartable from its claim
  ledger and pinned data alone; no in-memory state is load-bearing.
  A restart re-syncs claims from the chain before resuming verdicts.

### 7.2 False positives

Disputing an honest claim costs the challenger its dispute spend
(~0.15–0.20 BTC at BitVM2 prices, unrecovered), can cost the honest
operator real money in defence and delay, and costs the watcher the
credibility its public record exists to build. Controls, in order:

- Verification is against the watcher's own records, and a non-clean
  verdict requires a **second, independent check** (separate code path
  or human review) before construction begins — inside the §4 budget,
  which is sized to admit it.
- The disproof's independent re-check (§4) is also a false-positive
  control: a claim that is actually true has no false chunk to find,
  and a construction that cannot find one does not broadcast.
- Every dispute filed — won or lost — is in the public record (§7.4)
  with its verdict basis. A watcher that hides its losses will
  eventually file a careless one; the design removes the hiding place.

### 7.3 Key compromise

- **Dispute keys:** rotation on schedule and on suspicion (§6); the
  float's fee outputs are the only value at risk; a compromise is
  disclosed in the status output with the rotation attestation.
- **Attestation keys:** successor-key attestation countersigned via
  the issuer-of-record channel (§6); all status output signed by the
  compromised key after the disclosure height is marked superseded.
- **What compromise cannot do:** move bond or peg assets (the watcher
  holds none), alter pinned data undetectably (§3.3 hash chain), or
  rewrite the public record retroactively (the hash chain again —
  history can be appended to, not edited).

### 7.4 Multi-watcher posture and public status output

This service is **one watcher among a hoped-for many**. It is designed
to be audited by the others, and to make their work easier, not to
claim a monopoly on vigilance:

- **Public status output**, signed by the attestation keys and updated
  every epoch: claims observed (identifiers, operators, window
  deadlines), claims verified (verdict and basis hash), disputes filed
  (status and outcome), data-unavailable flags (§3.4), capital float
  state (§5), and the claim-ledger hash chain head.
- **Data sharing.** Pinned bundles are served to any other watcher on
  request (they are the bridge's data, not the watcher's property);
  a watcher ecosystem in which each watcher hoards data recreates the
  §3 problem at the ecosystem level.
- **No privileged claim.** The output never describes this watcher as
  *the* watcher, and §1's guarantees are written so that any other
  watcher can make the same ones. If this service is the only watcher
  a bond holder can name, that fact — not the service's quality — is
  the risk to report.

### 7.5 Liveness economics: failure must cost more than watching

Sections 7.1–7.4 make a failed watch *visible*. Visibility alone is
not a price, and a duty that is pure cost will eventually be skipped
— the verifier's dilemma is the documented industry failure mode.
This design therefore prices both sides of the duty:

- **Watching pays.** The watcher earns a per-claim verification fee
  from the peg's operating budget for every claim it verifies inside
  the §4 budget, clean or not. The fee is an adoption-profile
  parameter, re-derived with the §5 figures whenever the profile is.
  The design target is explicit: an honest, live watcher's expected
  fee income at the adopted bridge's claim cadence exceeds its
  operating cost. Vigilance is a funded activity with revenue, not a
  volunteer shift subsidised by goodwill.
- **Silent failure is slashable.** The watcher posts a bond, held
  separately from the §5 float. A claim's falsity does not expire
  with its window — the disproof data proves it indefinitely — so if
  a false claim pays out unchallenged while the watcher's signed
  heartbeat (§7.1) asserted liveness, any party may present the late
  proof and slash the bond. The case is objective and needs no
  adjudicator: the claim was false, the watcher claimed to be
  watching, no dispute was filed. In v1 the bond is escrowed and the
  rule is public; protocol enforcement of the slash is later work,
  adopted only if the escrow record shows it is needed.
- **Failure degrades the watched position automatically.** A watcher
  silent past the §7.1 line is priced by the peg side as a
  bridge-staleness event (§3.4, step 3): the failure immediately and
  publicly costs the system the collateral channel, rather than
  quietly reducing its safety margin.
- **The record outlives the operator.** The claim ledger's hash-chain
  head is anchored on-chain daily (one Bitcoin transaction per day),
  so the evidence a late-proof slash depends on — what the watcher
  saw, signed, and claimed — persists independently of any operator's
  storage, and a successor's handover sync (§7.4) verifies against
  anchored state.

### 7.6 Graceful exit: leaving is a right, silence is the offence

A watch that cannot be left honourably will eventually be left
silently. The slashing rule of §7.5 is legitimate only because an
announced, penalty-free exit always exists:

- **Announced exit.** A watcher publishes a signed exit notice in
  its status output at least two full challenge windows ahead. It
  keeps every §1 duty for the whole notice period, and for the tail:
  any claim already inside its window when the notice is published
  remains that watcher's responsibility until the window closes.
- **Handover.** During the notice period the exiting watcher serves
  its pinned bundles and ledger to any successor (§7.4). The exit
  completes when a successor's first heartbeat is published or the
  notice period ends, whichever the adoption profile specifies. If
  no successor appears, the exit still completes: the peg side
  records the reduced watcher count as a public fact and prices it
  (§7.5). An honest departure is never punished for the ecosystem's
  failure to replace it.
- **Release.** On completion the bond is returned in full and the
  float settled under §5's accounting, both as line items in the
  final status output. The final output is marked as final, the
  ledger is anchored one last time, and the retention duties of
  §3.3 continue to bind the records after the service stops.
- **End-of-life exit.** A watch exists for something: a bond
  position, a bridge instance, a peg. When that thing ends — the
  position fully redeemed, the instance retired or superseded, the
  peg wound down — the watch's purpose is complete and the exit is a
  completion, not a departure: final status output, final anchor,
  bond and float released, records retained. Nobody is incentivised
  to guard an empty vault, and nobody is penalised for stopping when
  the work is done.

## 8. Phasing

### 8.1 v1

- Single bridge (the adopted one; Clementine-format per §2.1), single
  operator set as deployed.
- Watcher core + one claim-format layer; §3 data duties, §4 timing
  budget and §7 liveness/alerting in full — these are the guarantees,
  and a v1 without them is a monitor, not a watcher.
- Manual capital management: the §5 float held and replenished by a
  human operator against the public accounting, with the
  below-0.4 BTC alert automated.
- Disproof broadcast automated up to the independent re-check; the
  broadcast itself human-confirmed in v1 (the §4 margin admits this;
  it is the one place a human is deliberately in the loop).

### 8.2 Later

- Multi-bridge: additional claim-format layers (§2.2) as the peg
  adopts further collateral bridges; watcher core unchanged.
- Automated float management and replenishment.
- BitVM3 retarget: new claim-format layer for a garbled-circuit
  bridge; §5 capital collapses to a fee wallet; §4 budgets re-derived
  against the new window and dispute shape.
- Removal of the human broadcast confirmation, once the public record
  (§7.4) shows a dispute history that justifies it — a maintainer
  decision taken on evidence, not a roadmap assumption.

### 8.3 Explicit non-goals

- **No verifier implementation.** The watcher verifies claims against
  peg records and disproves false chunks; it does not re-implement the
  bridge's SNARK verifier as a product.
- **No operator or fronting role.** No peg-out fronting capital, no
  operator seat (that is a Phase B business decision per
  `BITVM-BRIDGE.md` §9), no council participation.
- **No code in this job.** This document is the deliverable; the build
  is a separate, separately authorised job.

## Appendix: maintainer report figures

- **Timing-budget bottom line:** worst case **21 hours** from claim
  confirmation to a confirmed disproof, against the deployed
  **~36-hour** challenge window — a **15-hour (42%) safety margin**.
  (Relaxed paper-parameter window, ~2 weeks: same 21 hours, ~13.4 days
  of margin.)
- **Capital float (BitVM2 parameters):** **1.0 BTC** operating float
  (4 concurrent disputes × 0.20 BTC budgeted per dispute, rounded up),
  replenished from slash proceeds and the peg's operating budget,
  alert at 0.4 BTC.
- **Issue #41 inputs:** the three §6.3 inputs were RESOLVED
  12 Dec 2026 — (A) committed-root pools (PR-3 tooling) for
  long-lived keys; (B) two profiles, vault and operational, so
  value-less attestation keys are a designed use; (C) the outsourcing
  boundary confirmed (key operations never outsourced; data and
  proving outsourcable under §3.2). No design decision remains
  blocked on #41.
