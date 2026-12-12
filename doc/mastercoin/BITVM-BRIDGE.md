# BitVM bridges and Mastercoin: a wrapped-BTC profile for the peg design

Status: research and design profile, December 2026. No code. This document
specifies how a BitVM-class bridge could one day supply the peg design
(`PEG-DESIGN.md`) with its long-horizon bond asset — real BTC, locked on
Bitcoin, represented as a property on this protocol — and records the
maintainer's adopted posture: **spec the profile now, build a
watcher/challenger service first when building starts, do not build a
BitVM verifier.** Candidate amendments to `PEG-DESIGN.md` are listed as
maintainer questions in §8; this document does not edit the peg spec.

The governing axiom (Antony Vo, 11 Dec 2026) applies to every section: *we
have to make it more costly to be dishonest than it is to be honest.* A
bridge design, or a failure mode, that punishes honesty or makes dishonesty
cheap fails this project's test whatever its other merits.

---

## 1. State of the art, stated plainly

### 1.1 BitVM (2023) and BitVM2 (2024)

BitVM (Robin Linus, Oct 2023) showed that arbitrary computation can be
*verified* on Bitcoin without changing Bitcoin: the computation runs
off-chain, and Bitcoin Script adjudicates only a disputed single step.
Version 1 compiled programs to NAND-gate circuits with Lamport-style
hash-lock bit commitments, required a pre-designated verifier, and priced a
full dispute at roughly 70 on-chain transactions over weeks. It was never
deployed.

BitVM2 (Linus et al., Aug 2024; IACR ePrint 2025/1158) is the design that
matters:

- The verified program is a **SNARK verifier** (Groth16). The operator
  commits on-chain to the intermediate states of the verifier's execution;
  the program is split into sequential chunks, each executable inside one
  Bitcoin transaction.
- **Challenging is permissionless.** Anyone can dispute a claim; the game
  takes ~3 on-chain transactions. A cheating operator necessarily has at
  least one incorrect intermediate state, and the challenger disproves the
  claim by executing just that chunk on-chain.
- **Covenants are emulated by pre-commitment.** A signer committee
  pre-signs the complete tree of permitted transactions for each bridge
  instance before funds move. After setup, no signer can authorize any
  other spend; the signers' ongoing honesty is not required.
- **Roles:** signers (setup only), operators (run the bridge, front
  withdrawal capital, post claims), watchtowers (monitor both chains,
  supply header proofs in disputes), challengers (permissionless).
- **Trust model, in the paper's own terms:** safety needs *one* honest
  signer at setup, *one* honest challenger, and liveness needs *one*
  active rational operator. This is **trust-minimized under a 1-of-n
  honesty assumption. It is never "trustless,"** and this document does
  not use that word for it.

Two economic facts from the paper's own evaluation (full challenge
sequence executed on Bitcoin mainnet, 3 June 2025): a dispute took 42
blocks and cost **~14.9M satoshis (~US$14,000)** in fees; the happy path
cost ~50,000 sats. The dispute cost is the economic floor under every
"anyone can challenge" claim — see §5.

### 1.2 BitVM3 (garbled circuits, 2025–26)

BitVM3 (Linus & Woll) replaces on-chain SNARK verification with garbled
circuits: a disproof shrinks from megabytes of script chunks to a few
hundred bytes, and worst-case dispute cost falls toward ~US$10 (BOB
reports ~$10.91, project-reported). The costs move off-chain: setup data
per bridge instance is enormous (figures from ~40 GiB per vault to ~5 TB
per operator, depending on the construction), and the cryptography is
younger — Fairgate researchers have published attacks against the
RSA-based garbling scheme in the BitVM3 paper, with a toy implementation.
Every major team in §2, including BitVM2's production operators, has
publicly adopted the garbled-circuit direction for its next version.
Nothing BitVM3 is in production as of December 2026.

---

## 2. Implementation survey (as of 12 Dec 2026, sources dated)

| Project | Design | Status | Licence | Reusable by us? |
|---|---|---|---|---|
| Citrea **Clementine** | BitVM2, Groth16 chunking | **Mainnet since 27 Jan 2026** — the only production BitVM2 bridge. ~210 BTC cumulative volume (Citrea, 10 Dec 2026) | GPL-3.0 | Design yes; code no (GPL into an MIT tree) |
| Clementine **V2** | BitVM3 garbled circuits | Announced 10 Dec 2026; in audit, regtest | GPL-3.0 (repo) | Watch |
| **Fiamma** Bridge | BitVM2, per-user vaults | Mainnet since 6 Aug 2025; no reliable minted-volume figure | Not verified | Operated as a service; design reference |
| **GOAT Network** | BitVM2 → BitVM3 | Bridge **testnet** (V3, 29 Jan 2026); chain live, bridge not carrying mainnet BTC (GOAT newsletter, Nov 2026) | MIT | Most licence-compatible code; untested with real BTC |
| **BitVMX** / Union (Fairgate, RootstockLabs) | Virtual-CPU disputable computing (sibling design) | Testnet V1.5, May 2026 — **dispute game not yet implemented** in the live build | Mostly MIT | Best framework ergonomics; the trust-minimizing part doesn't exist yet |
| **Bitlayer** YBTC | BitVM2, broker model | Mainnet Jul 2025 → **discontinued May 2026** | Not public | No — and see §4.3 |
| BOB, Strata (Alpen) | BitVM2/3 variants | Testnet | — | BOB's operator/LP role split is a design worth borrowing |

Clementine as *deployed* adds a 3-of-5 security council with a spend path
able to move bridge funds unilaterally, an N-of-N signer set, and
currently two operators. The gap between the paper's 1-of-n and the
deployments' actual trust surface is the single most important fact in
this survey.

**Adopt-vs-build shortlist.** Build nothing in the verifier line. Adopt,
in order of readiness when the peg needs collateral: (1) the *design* of
whichever bridge is in audited production at that time (today: Clementine,
with its council documented as an added trust assumption, not hidden);
(2) GOAT's MIT code as the reference if a BitVM3-generation implementation
must be run or forked; (3) BitVMX if its dispute game ships and audits.
Our own build surface is §3 and §7 of this document — the property
profile and the watcher service — not the bridge.

---

## 3. The wrapped-BTC property profile

A BitVM-bridged BTC asset reaches this protocol as an ordinary Omni
property with a specific operational profile:

- **Issuance mapping.** Peg-in: BTC is locked into the bridge's pre-signed
  vault graph on Bitcoin; the wrapped property is credited 1:1 on
  Mastercoin. Peg-out: the wrapped property is burned/surrendered; an
  operator fronts the BTC on Bitcoin immediately and reclaims from the
  vault after the challenge window (~1.5 days in Clementine's parameters;
  ~2 weeks at BitVM2 paper parameters).
- **Supply semantics.** Supply is *mechanically* tied to locked BTC: it
  changes only on bridge events, never at an issuer's discretion. There
  is no issuer key that can print unbacked units in a correct bridge;
  printing unbacked units *is* the fraud the challenge game exists to
  disprove.
- **Operator set.** Bridge operators (fronting + claims), watchtowers, and
  the setup signer committee are bridge-side roles. The property's
  *issuer of record* on Mastercoin — the address that created the
  property and through which mint/burn events are expressed — is a
  distinct, bridge-controlled role, and §4 turns on keeping it separate
  from any peg issuer.
- **Denomination.** Deployed BitVM2 bridges use fixed denominations
  (Clementine: exactly 10 BTC per operation, a consequence of the
  pre-signed graph). Bond deposits (§5 of `PEG-DESIGN.md`, type 57) in
  large tranches are compatible with fixed denominations; retail-scale
  bond movement is not, and the profile assumes tranche-sized deposits.

## 4. Eligibility against `PEG-DESIGN.md` §4.2

§4.2's rules, applied to a wrapped-BTC property as profiled in §3:

1. *Bond ≠ the flagged property itself.* Satisfied trivially.
2. *Bond must not itself be a flagged peg.* Satisfied — the wrapped
   property carries no peg flag.
3. *Fixed-supply (type 50), or managed by an issuer who is not the peg's
   issuer/delegate.* **This is the hard rule.** A bridge property is not
   fixed-supply: its supply moves with peg-ins and peg-outs. It passes
   rule 3 only in its managed form, with the bridge's issuer-of-record
   independent of the peg issuer — and the *reason* rule 3 exists
   (no discretionary inflation by an interested party) is satisfied by
   construction: supply changes are mechanical and fraud-provable, not
   discretionary. Verdict: **conditional pass**, on the conditions below.
4. *USDT not special-cased.* Noted; the wrapped property is assessed by
   the same rules, as here.
5. *Freezing-enabled bond is ineligible.* **Condition:** the wrapped
   property must never have freezing enabled. A bridge property has no
   legitimate freeze use; any freeze capability in its management surface
   disqualifies it.
6. *Bond-supply dilution freezes issuance.* **Conflict — see §8, question
   1.** As written, rule 6 freezes the peg's issuance on *any* increase
   in the bond property's total supply. A wrapped-BTC bond's supply
   increases on every peg-in, by design and fully backed. Read literally,
   rule 6 makes a bridge-backed bond unusable; read by intent
   (discretionary grants dilute; mechanical backed issuance does not), it
   needs an amendment distinguishing the two, with the backing attested
   rather than asserted.
7. *Divisibility match (Phase A).* BTC-denominated wrapped property is
   divisible to the satoshi; a Phase A flagged property must match that
   divisibility, or the bond is Phase B only.

**Eligibility verdict: CONDITIONAL PASS for Phase B** (Phase A only with
matching divisibility), under four conditions: (i) issuer-of-record
independent of the peg issuer and its delegates; (ii) freezing never
enabled; (iii) mint/burn mechanically bound to bridge events, with the
binding verifiable from Bitcoin-side data (vault balances vs property
supply is a public equality anyone can check); (iv) the rule 6 amendment
in §8 question 1 adopted, so mechanical supply changes are handled by
attestation of backing rather than by the dilution freeze.

## 5. Interaction with the peg

- **Settlement pays bond units, not BTC.** A redeeming holder receives
  wrapped-BTC property (§7.2 of the peg spec), and converting that to
  actual BTC is a peg-out: operator-fronted, fast for the user, but the
  *system's* BTC liquidity moves at the challenge window's pace. In a
  stress epoch, redemption volume can exceed operator fronting capacity;
  holders then hold a wrapped asset whose exit is queued. The peg's own
  settlement is unaffected (it settles in bond units, on time, pro rata)
  — what degrades is the bond asset's convertibility, which is a market
  fact the attested price must reflect, next point.
- **Attested price must price the wrapped property, not BTC.** The type
  61 heartbeat prices the bond property. If oracles attest the BTC price
  while the wrapped property trades at a discount (bridge halted,
  peg-outs queued), coverage is overstated exactly when it matters.
  Oracles must attest the wrapped property's own market price against the
  peg's numéraire; a bridge halt is *also* a staleness event for pricing
  purposes. See §8, question 2.
- **Challenge window vs epoch length.** With `epoch_blocks` = 6 (~1
  hour) and a peg-out challenge window of ~1.5 days, roughly 36 epochs
  can settle against a bond whose BTC leg has not moved. This is sound
  *if* the bond units themselves remain liquid and honestly priced — the
  peg never waits on the bridge. It fails if the market treats a halted
  bridge's units as BTC-equivalent; §11 of the peg spec already refuses
  to guarantee the bond's worth, and §4.3 below adds the bridge-specific
  case.
- **Bridge failure is not §11.5.** Peg §11.5 covers the bond asset going
  to zero (issuer failure, market vanishing). A bridge failure is
  different in kind: the BTC still exists, locked in the vault graph;
  the wrapped units are claims on a *recovery process*, not on a market.
  Bitlayer's May 2026 wind-down is the precedent: the bridge's Security
  Council executed a direct withdrawal to return funds, outside the
  BitVM claim process, because the native process was too slow for an
  orderly shutdown. A bridge-backed bond therefore needs its own
  disclosed residual — recovery depends on the bridge's unwind path,
  which in every deployment to date includes a council. See §8,
  question 3.

## 6. Failure modes, priced against the axiom

The axiom: dishonesty must cost more than honesty. BitVM's economics,
honestly assessed:

- **Operator fraud (claiming unhonored withdrawals).** Disprovable by
  any challenger; the operator loses its claim path and its posted bond
  (~1–2 BTC in Clementine). *Priced correctly — if a challenger acts.*
- **Challenger economics.** A BitVM2 dispute costs the challenger ~$14k
  in fees against recovery from the slashed bond. The design needs
  S > M > K (operator stake > challenger cost > operator's defense
  cost); at BitVM2 prices that inequality squeezes operator collateral
  upward and narrows the effective challenger set to the well-funded.
  BitVM3's ~$10 dispute cost is what makes the axiom hold *broadly*
  rather than for a few rich watchers. This is the strongest technical
  argument for waiting for the garbled-circuit generation.
- **Honest-operator ruin (the axiom's hard case).** An operator that
  cannot front *all* withdrawals in an epoch — from nothing more than a
  liquidity shortfall — can be challenged and lose the funds it already
  fronted. The design can punish honesty here. Mitigations (withdrawal
  throttling, multiple parallel operators, BOB's operator/LP split so
  fronting capital is a separate, priced role) each cost something;
  a bridge profile we adopt must have one, and the peg must not assume
  operator liquidity it cannot see.
- **Setup collusion.** If *all* setup signers collude, a secret
  alternative spend path can be signed; it is undetectable until used.
  1-of-n honesty at setup is a real assumption, not a formality, and it
  is why signer-set composition (public, independent, ≥10 in Clementine)
  belongs in any adoption checklist.
- **Watcher liveness.** Challenging requires the challenge *data*
  (assert data, graph, header proofs) to be available off-chain. A
  challenger who cannot obtain the data cannot dispute, whatever the
  protocol promises. Watchtowers are an always-on duty that is assumed,
  not enforced — the gap §7 builds into.
- **Challenge griefing.** Forcing an honest operator to publish assert
  data on-chain is expensive for the operator; the S > M > K tuning
  above is the only defense, and at BitVM2 costs it is a narrow ledge.
- **Relay dependence.** Challenge transactions are non-standard;
  Bitlayer contracted Antpool, F2Pool and SpiderPool for relay. A
  dispute path that needs a mining pool's cooperation is a censorship
  surface the 1-of-n headline omits.

## 7. The build we would actually do: a watcher/challenger service

Mastercoin's contribution to a bridge it depends on is not a second
verifier implementation — it is being the honest watcher the security
model presupposes. Scope, when the maintainer green-lights building:

- A Rust service (per the roadmap's Rust-first policy) that follows
  Bitcoin and the adopted bridge's operator claims, obtains and pins
  the assert/challenge data for every claim touching the wrapped-BTC
  property, verifies claims against peg-in/peg-out records, and can
  construct and broadcast a disproof within the challenge window.
- Bonded operating capital for challenge fees, sized to the adopted
  bridge's dispute cost (BitVM2: ≥ ~0.15 BTC per dispute at the measured
  mainnet cost; BitVM3: negligible) — held as an operating expense of
  the peg's infrastructure, disclosed as such.
- Public status output: claims observed, claims verified, disputes
  filed. The watcher's existence and track record are part of the
  bond's credibility; secrecy would defeat the purpose.

This is also where the QSB kinship lands (§8 of the survey questions
aside): the watcher's own keys, and the bridge property's management
surface, are long-lived high-value targets — exactly the class of key
QSB-style hash-based authorization exists to protect.

## 8. Hash-signature kinship: BitVM and QSB

BitVM's circuits are built on hash-based one-time signatures (Lamport
commitments in v1; hash commitments throughout v2/v3). QSB (issue #41,
PR sequence in progress) authorizes spends with HORS — a hash-based
few-time signature scheme. Same family, different jobs: BitVM uses hash
commitments to make *computation* disputable; QSB uses them to make
*authorization* quantum-safe. Consequences for the bridge profile:

- The bridge's Bitcoin-side machinery is already hash-based and
  therefore comparatively post-quantum-friendly in structure; the
  quantum exposure sits in Bitcoin's ECDSA/Schnorr layer and in the
  Groth16 verifier's assumptions, not in the commitment layer.
- QSB-style authorization has a concrete role on *our* side: the
  wrapped property's issuer-of-record operations, bond deposits by the
  peg issuer, and the watcher service's dispute keys are all candidates
  for QSB-authorized addresses once the QSB sequence lands.
- QSB's ~9.65 KB bare spends do not fit inside a BitVM pre-signed graph
  (which is Taproot-shaped); QSB does not carry the bridge itself. The
  composition is at the property layer, not the bridge layer.

**Written questions for David Johnston's side** (for the maintainer to
raise; no outreach is made by this document): (1) HORS one-time-ness vs
bridge-adjacent key reuse — the watcher and issuer-of-record keys sign
rarely but for years; does the QSB pool model fit low-frequency,
high-value operational keys? (2) Does the QSB roadmap contemplate
authorization for *service* keys (watchers, attesters) as a first-class
use, or only value-holding addresses? (3) The provider-blindness verdict
(QSB-PROVIDER-PRIVACY-001) — does it constrain a watcher service that
outsources challenge-data storage or proving?

## 9. Recommendation and maintainer decisions

**Adopted posture (maintainer decision, 12 Dec 2026):**

1. **Spec now** — this document is the profile. No bridge code.
2. **First build, when green-lit: the watcher/challenger service** (§7),
   against whichever bridge the peg actually adopts. Not a verifier.
3. **Operate later** — an operator seat is a Phase B business decision,
   taken when the peg is ready to consume bridge collateral and a
   BitVM3-generation bridge is in audited production.
4. **Phase order is unchanged:** Phase A of the peg needs no bridge at
   all; the Phase 5 pilot's own bond remains the pilot order. The bridge
   is the long-horizon collateral answer, not the first one.

**Maintainer questions carried to `PEG-DESIGN.md`** (asked here, decided
there, not edited by this document):

1. §4.2 rule 6: distinguish mechanical, fully-backed supply changes of a
   bridge property from discretionary grants, with backing attested
   (vault BTC vs property supply, publicly checkable) in place of the
   dilution freeze for that class.
2. §8 (heartbeat): for a bridge-backed bond, the attested price is the
   wrapped property's own market price, and a bridge halt counts as a
   staleness event.
3. §11: add a bridge-failure residual distinct from §11.5 — the BTC
   exists but recovery runs through the bridge's unwind path, which in
   every current deployment includes a council acting outside the claim
   process (Bitlayer, May 2026).

**The user-facing trust statement** (the honest paragraph, for any
future user documentation):

> Wrapped BTC in this design is not Bitcoin. It is a claim on Bitcoin
> locked in a bridge that stays honest as long as at least one watcher
> is honest and able to act, operators can front withdrawals, and the
> bridge's own unwind path works if the operators fail. Those are real
> assumptions, they are listed in full in this document, and they are
> weaker than holding Bitcoin yourself and stronger than trusting a
> company to hold it for you.

## Sources

BitVM2 paper (Linus et al., 2024; IACR ePrint 2025/1158) — protocol,
roles, dispute evaluation on mainnet 3 June 2025. BitVM/ACC Status
Report #2 (June 2025) — challenge windows, non-standard relay, graph
setup costs. Citrea / Clementine documentation and Clementine V2
announcement (10 Dec 2026) — production status, volumes, operator
parameters, council structure (also L2Beat-style analysis via
janusz.cash, Dec 2026, and Guardian's L2 security review, Nov 2026).
Bitlayer discontinuation notice (May 2026) — wind-down by council.
GOAT Network newsletter (Nov 2026) and BitVM3 whitepaper (May 2026) —
testnet status, garbled-circuit migration. BitVMX / Union review
(rsk.zone, Dec 2026) — testnet without dispute game. Fairgate note on
the BitVM3 garbling scheme (2026) — cryptanalysis. Spark BitVM
implementation comparison (Oct 2026) — cross-project status and dispute
cost estimates. Full survey with per-claim citations: the research brief
behind this document, retained with issue #38's working papers.
