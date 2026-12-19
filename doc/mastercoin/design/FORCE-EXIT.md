# Shielded BTC Pool Force-Exit — Complete Design (#306)

**DESIGN — not built, not activated, not audited.**

**Status:** Complete design pass for issue #306, written 16 Dec 2026 (Muse,
Mac seat); extended 17 Dec 2026 with round 2 (§9–§12: active-malice
hardening and the BitVM claim-track evaluation). This document is the
deliverable of the #306 design job: it folds in the settled
solution-uniqueness foundation, evaluates the candidate constructions in
the pre-signed-exit family, and recommends ONE construction with its
anonymity cost stated in the recommending section. Nothing here is
implemented unless a line cites a file that exists on `main` today. All
cost and effort figures are estimates and are labelled as such. QA owner:
Muse. Merge authority: lead maintainer only. An independent adversarial
review from a different lineage follows before anyone calls #306 solved.

**Working basis:** parts a–c (`SHIELDED-FORCE-EXIT.md`, branch
`design/306-force-exit`) and the part-d adversarial self-review
(`SHIELDED-FORCE-EXIT-REVIEW.md`, verdict: not design-complete; attacks
A1/A5 fail the design as written). Also: `PRIVACY-FOUNDATION.md` §2.4.4
(Force-Exit Invariant), the #336 consensus-enforced pool design
(`SHIELDED-CONSENSUS-POOL.md`), and the operator-visibility /
edge-correlation privacy work. BitVM is NOT the exit mechanism for this
issue (maintainer correction, 16 Dec 2026; it belongs to the #59
watcher/bridge line) — but a BitVM-style claim/challenge layer aimed at
the passive-refusal residue is a required *evaluation* track as of the
maintainer direction of 17 Dec 2026, recorded verbatim in §10.1 and
evaluated in §10. Round-2 inputs also include the L2 exit-lessons
report staged with the round-2 job (its §5 shortlist items are Track A
inputs; cited below as T1–T5 following that report's numbering).

---

## 1. Foundation: the solution shape is forced (settled — do not re-litigate)

Under the requirement as stated in #306 — a holder of shielded BTC must be
able to exit to Bitcoin L1 unilaterally, with no quorum signature, no
operator cooperation, and no one's permission, even if the 2-of-3 federation
has *permanently* stopped signing, and with no other live party assumed —
the solution SHAPE is forced. This section folds in the independent
uniqueness analysis (public sources + first principles) posted on #306.

Formalised: after the federation's death time D, the only sources available
to an exiting user U are (1) data and keys U already holds, (2) public
on-chain data, (3) the passage of time, and (4) U's own computation. There
is no fifth source: anything held only by the operators never arrives (they
are dead), and anything requiring a third party assumes a live party the
requirement excludes. Therefore the complete exit capability — everything
the exit needs beyond public chain data and time — must already be
positioned in U's hands and/or committed on-chain before D. The artefact
may be a key, a pre-signed transaction, a transaction tree, or an on-chain
script path; what is forced is the information accounting, not the format.

Corollaries that drive all real design work below:

- **State changes force re-positioning.** An exit bound to specific backing
  outputs and a specific balance is invalidated by any transfer or sweep
  that moves either. A construction must therefore pin the backing
  (segregation / script-locked paths), re-position the exit at every state
  change (refresh-at-transfer), or bind the exit to committed state rather
  than to outputs.
- **Sufficiency is not automatic.** Necessity says where the capability
  must live; safety (double-claim prevention, fee adequacy years later,
  race defences) is decided inside the shape. The part-d self-review's
  failures are within-shape hardening failures, not evidence of another
  shape: "the shape is forced" and "this instance is not yet
  design-complete" are both true.
- **Negative control.** A deployed federation with no pre-positioned exit
  (Fedimint) loses funds on permanent quorum loss, exactly as the argument
  predicts; every public design that meets the bar (Ark exit trees,
  statechain backup transactions, the existing un-admitted peg-in refund
  in §2.4.4 item 1) contains the shape.

The design question for #306 is therefore not "which shape?" but "which
family inside the shape, at what privacy and complexity price, hardened
how against malice?" — specifically against the three gaps part-d named:
**sweep-proof backing, supersession of stale exits, double-claim
exclusion.** The rest of this document answers that question.

## 2. Requirement and threat model

Requirement R (#306, maintainer restatement 16 Dec 2026): for every holder
U with a legitimate shielded-BTC balance, there exists a procedure U alone
can execute that results in BTC controlled solely by U on L1, assuming the
2-of-3 federation never signs again (absence), no watchtower / challenger
/ successor committee is assumed live, U is online at exit time holding
whatever U was issued at admission and at each transfer, and "exit" means
the BTC itself, on Bitcoin as it is (no consensus changes assumed).

Threat model, split honestly (part-d A2 forces this split):

- **Death (absence):** operators stop signing and never return. This is
  the core of R and any recommended construction must satisfy it fully.
- **Malice before/during disappearance:** operators sweep backing,
  withhold refreshes, retain spend records, or collude with previous
  holders before going dark. §5 states per-attack what the recommendation
  survives, mitigates, or fails. Where a construction only partially
  satisfies R under malice, this document says so in those words.
- **Active malice from day one (round 2, §9):** up to 2-of-3 operators
  are actively malicious and *live* from the start — they need not go
  dark to attack, and attacks at setup (mis-issuance, equivocated state)
  are in scope, not only attacks at exit time. §9 evaluates the §5
  construction and a maximal stock-Script hardening against this model;
  §11 is the precise residue statement Track A is graded on.
- Out of scope: Bitcoin consensus failure, deep reorgs beyond the pool's
  existing finality assumption (named as a disclosed tail in §7), and the
  #336 consensus pool (native assets get this by construction there —
  UNSHIELD is an ordinary transaction needing no operator; BTC cannot,
  because Mastercoin consensus cannot move real BTC).

## 3. What exists today (baseline)

- Un-admitted peg-ins already satisfy R: the depositor holds a pre-signed
  `nLockTime` refund (`PRIVACY-FOUNDATION.md` §2.4.4 item 1).
- Circulated balances do not: once backing is co-mingled or swept, no
  unilateral transaction covers the post-transfer balance (§2.4.4 item 2).
  The only mitigation is operational — sweep strictly before `nLockTime`,
  halt admissions if the sweep lags (§2.4.4 item 3).
- Epoch state is anchored on L1 via 48-byte `MSC1` OP_RETURN payloads
  (`wal.rs`), verified by `l1_bridge.rs` with reorg rollback. Anchors
  commit to state; they give no user a spendable claim by themselves.
- The production Rust bridge pays peg-outs from its own node wallet
  (`l1_bridge.rs`, see `SHIELDED-CONSENSUS-POOL.md` §8); the 2-of-3 P2SH
  path is the Python prototype. Neither is a mainnet path.

## 4. Candidate evaluation

### 4.1 Candidate 1 — Segregated backing with pre-signed timelocked exit

Construction: each note's backing stays forever in a dedicated vault UTXO,
never swept or co-mingled, carrying a pre-signed timelocked exit (quorum
path OR user-key-after-CLTV path).

*Does it satisfy R?* Against death: yes — this is uniqueness-report shape
3.2, the capability lives in the script plus the user's key, both fixed at
funding time. Against malice: only in its script-path form. A bare
pre-signed transaction over a quorum-spendable UTXO is revocable by the
quorum at any time before the timelock (part-d A2): the quorum sweeps the
vault to itself, then goes dark, and every package is worthless. Only a
vault whose *script* gives the user a post-CLTV path the quorum cannot
pre-empt narrows that, and even then the quorum path races the user's
path once the CLTV matures (first confirmed spend wins).

*What breaks it:* circulation. In-pool transfers change who holds the
claim, but segregated backing is pinned to outputs. Either backing must be
re-assigned on-chain at every transfer (an L1 transaction per transfer —
it destroys the pool's off-chain transfer economics and leaks the transfer
graph on L1), or the vault must be bound to the *note* rather than the
holder, with the current holder's key bound at transfer time — which is
no longer candidate 1 alone, but the composition in §5.

*Costs, honestly.* Privacy: worst of the family on mere existence — one
dedicated UTXO per note makes note count, denomination, and funding time
public, and an exit spends exactly the vault that funded the note, so
entry and exit link directly unless denominations are fixed and vaults
are created in batches. Fees/complexity (estimates): vault count grows
linearly with live notes; every vault is a future L1 spend at exit-time
fee rates; change for non-standard amounts needs splitting across vaults.
Strength: no refresh discipline, no stale packages, nothing for the user
to lose except their ordinary key — the most robust custody story of the
family.

### 4.2 Candidate 2 — Exits minted at transfer

Construction: backing stays pooled/co-mingled; every transfer finalisation
issues the recipient a fresh pre-signed unilateral exit against the pool's
current backing structure (parts a–c Q1, uniqueness shape 3.3).

*Does it satisfy R?* Against death: yes, conditionally — only for notes
whose last transfer included a refresh, and only while the backing UTXO
the exit spends has not moved. Against malice: no, as specified in parts
a–c. Part-d is decisive here: A1 (a superseded package stays claimable the
moment its tranche is recycled — the exit mechanism itself becomes a
reserve double-spend, needing no malice at all), A2 (quorum sweeps the
pooled backing before dying), A3 (fixed-fee packages unbroadcastable after
fee-market drift, exactly when mass exit congests the market), A5 (bare
nullifier publication by a non-holder burns a victim's note on
resumption).

*What breaks it:* everything that moves between minting and exit — sweeps,
tranche recycling, fee drift, and any transfer the protocol settles
without a delivered, verified package (offline recipients are the hard
case; "accept now, package later" silently re-creates uncovered notes).

*Costs, honestly.* Privacy: best backing privacy of the family while the
quorum lives (pooled backing, batched peg-outs), but the exit itself
reveals fact, timing, exact amount, payout address, nullifier, and
issuance epoch (parts a–c Q3), and each refresh is an operator-visible
event. Fees/complexity (estimates): one signing ceremony per transfer
(quorum online, recipient wallet verifying and durably storing a package
classified as a secret — part-d A8); a holder who loses their exit data
and cannot re-derive it from their seed holds an uncovered note with no
recovery path once the quorum is dead. Re-issue burden is per-transfer
and permanent.

### 4.3 Verdict on the candidates as stated

Neither candidate as stated fully carries R. Candidate 1 fails
circulation; candidate 2 fails the part-d attacks. What follows is
therefore the least-bad composition — and, hardened as specified, the
one this document recommends — with its residual stated in the same
section, per the job's honesty rule.

## 5. Recommendation: segregated vaults with transfer-time holder binding

**Recommended construction.** Fixed-denomination, segregated vault UTXOs
whose script carries two paths — a 2-of-3 quorum path for normal
operation, and the *current holder's* key after a CLTV height — with the
holder key re-bound at every transfer finalisation while the quorum is
alive, and the exit completed by a pre-signed, fee-flexible exit
transaction the holder stores as a secret. In the uniqueness taxonomy
this is shape 3.2 (capability in script + user key) with shape 3.3
re-positioning applied only to the holder binding, never to the backing:
the vault never moves, so there is no sweep that can strand an exit.

How the three part-d gaps are closed:

1. **Sweep-proof backing.** Vaults are never swept, consolidated, or
   recycled — a protocol invariant, replacing §2.4.4 item 3's operational
   sweep schedule for vaulted funds (the old schedule stays only for
   un-admitted peg-ins). The quorum path may spend a vault only into a
   new vault of the same denomination bound to the transferee (enforced
   by wallet/operator verification of transfer finalisation; see residual
   below for what Script cannot enforce today). Because backing never
   moves out from under an exit, A2's sweep-invalidation has no target
   among honestly created vaults.
2. **Supersession of stale exits.** Each re-binding sets a *decrementing*
   CLTV (statechain pattern, uniqueness §3.5): the newest holder's exit
   matures strictly earlier than any previous holder's, so a stale exit
   broadcast after a transfer loses the race to the current holder's
   exit, and a vault may back a new claim only after every earlier
   binding's CLTV has expired unspent (tranche-retirement rule, part-d
   A1's fix, restated for vaults: at most one *live* exit per vault at
   any height). Velocity cost is priced in §6 — reserve turnover is
   bounded by the CLTV window, and that bound is a real price, not a
   footnote.
3. **Double-claim exclusion.** An exit counts as spent only when a
   confirmed L1 transaction spends the bound vault *and* publishes the
   note's nullifier in the same transaction — the (vault, nullifier)
   pair verified as a pair (part-d A5's fix). Bare nullifier publications
   are ignored, so non-holders cannot burn notes. Whole-note exits only;
   per-note exits mean no completeness proof over a user's holdings is
   needed or claimed (parts a–c Q2). Uniqueness is per **note**, not per
   pair: because the effective nullifier is pair-derived, one note has
   a different nullifier at every vault, so the spent-nullifier set
   alone cannot enforce one-note-one-exit (the A-PROOF assumption).
   Enforcement lives in `ExitLedger` (`force_exit.rs`), which keeps a
   spent-note set beside the spent-nullifier set and refuses a second
   exit for the same note under any vault at both mining and
   confirmed-exit import; `BindingRegistry::bind` (one binding per
   note) is the issuance-time half. Import never trusts a
   caller-supplied note or spend assertion: the sync layer presents
   L1 evidence (spent vault + `MCEX` nullifier publication in the
   confirming transaction) and the note is sourced from the binding
   registry's bound pair for that vault; evidence that does not match
   the bound pair is refused and spends nothing.

   Rotation moves that bound pair, it does not add a second one
   (verdict follow-on N1): `BindingRegistry::rotate` replaces the
   note's live binding leaf in place — same leaf index, old vault
   retired to audit-only history (`superseded_bindings`, never again
   bindable or importable) — inside one check-then-mutate operation,
   so no anchored root ever commits to two live bindings for one note
   or to none. Rotation is authorized only by the old vault's holder
   key (the same authority as the exit; no operator-only re-binding),
   is refused for an exit-spent note, and `plan_note_rotation` mints
   the fresh exit package against the new vault before the binding
   moves, so the holder's pre-positioned exit survives rotation and
   an exit minted against the old vault is refused thereafter.

Fee adequacy (part-d A3): every exit transaction carries a dedicated
holder-controlled anchor output for CPFP, is issued at a fee
over-provisioned against a stated percentile (parameter, not chosen
here), and the payout output itself is CPFP-spendable by the holder.
Exit data is derivable from the wallet seed where the construction
allows (holder key + vault outpoint + CLTV are all seed- or
chain-derivable); anything not derivable must be stored with key-grade
protection (A8), and a holder who loses both seed and stored package
holds an uncovered note — disclosed, with no quorum-dead recovery,
because no such recovery exists inside the forced shape.

**Anonymity cost of this recommendation (same section, as required).**
This construction's privacy is worse than the pooled status quo, on mere
existence and on use. Segregated fixed-denomination vaults make live note
count per denomination and vault funding times public; vaults must be
created in batches at peg-in to avoid one-to-one peg-in→vault linkage,
and that batching is an operational requirement, not a guarantee. An exit
reveals that an escape happened and when, the denomination sum, the
payout L1 address, the note's nullifier, and a lower bound on the
holder's last-transfer epoch; it shrinks the remaining anonymity set by
one note per exit, and in a mass exit the last holders out exit with
effectively no set left (inherent to any per-note exit; disclosed, not
solved). Payout addresses must rotate at every re-binding; reuse is a
wallet bug that links successive notes publicly. No anonymity-set number
is claimed: quantifying per-epoch set cost remains an open analysis task,
and until it exists this section must not be cited as a privacy
guarantee. A way out that de-anonymises on use is a partial solution;
this one is labelled as such.

**Residual — what this recommendation does NOT satisfy, in plain
words.** Against permanent quorum *death*, the construction satisfies R
fully for every vaulted note. Against active *malice* it only partially
satisfies R: on today's Bitcoin Script the quorum path cannot be
prevented by consensus from spending a vault to an arbitrary destination
before the holder's CLTV matures, so a quorum that defects *while the
user cannot yet exit* can still steal vaulted backing; decrementing
CLTVs shorten but do not close that window. Closing it fully needs the
quorum path itself constrained to vault-to-vault spends — covenant
territory (uniqueness §3.8), not available on mainnet today. This
document therefore claims a quorum-death exit, not a quorum-malice exit,
and no publication may upgrade that wording until the constraint exists.
Round 2 (§9) narrows this residual substantially — the holder-mandatory
cooperative path of §9.3 closes operator-only theft of honestly created
vaults on stock Script, at a stated circulation cost — but does not
eliminate the residue; §11 supersedes this paragraph as the precise
boundary statement, and the "death fully, malice only partially" wording
remains the honest headline until §11's residue is closed by a named
future primitive or accepted by the maintainer as the product boundary.

## 6. Exact protocol changes required

All items are new work; none exists in code today unless stated.
Effort figures are estimates.

1. **Vault output type.** A standard vault script (quorum path OR
   holder-key-after-CLTV path) over fixed denominations; vault creation
   batched at peg-in. Replaces pooled sweep-into-reserve for vaulted
   funds (`l1_bridge.rs` reserve handling); §2.4.4 item 3's sweep
   schedule is amended to "vaults are never swept."
2. **Transfer finalisation amendment.** A transfer settles only when the
   recipient's wallet has verified and stored the re-bound exit (new
   holder key, decrementing CLTV, fresh payout address, anchor output).
   No package, no settlement — a wallet-conformance requirement, not a
   recommendation (part-d A4). Offline recipients stay unsettled, never
   silently uncovered; wallets must display uncovered notes as such.
3. **Exit transaction format.** Pre-signed spend of the bound vault
   publishing the note nullifier and paying the holder's L1 address,
   with holder CPFP anchor; fee over-provisioning parameter set from
   fee-market data at issuance (estimate: parameter study, ~1–2 weeks).
4. **Resumption import rule.** Operators/watchers count a note as
   exit-spent only on a confirmed (vault-spend + nullifier) pair;
   resumption sequence: import exits at finality depth, re-verify ZK
   solvency against the post-exit state, anchor a fresh quorum-signed
   `MSC1` epoch (an anchor alone, without the quorum-signed checkpoint
   it commits to, is never evidence — part-d A7), then resume admissions.
   In-pool finality is stated as final only one anchor depth after a
   spend (A6).
5. **Documentation deltas.** Amend `PRIVACY-FOUNDATION.md` §2.4.4 items
   2–3 to point at this design with its death-vs-malice boundary; keep
   #306's public status line ("no quorum-death exit yet") until the
   chained implementation job lands and review passes.
6. **Parameters to set (not chosen here):** denomination set, CLTV
   decrement step and floor, fee over-provisioning percentile, vault
   batch size. Estimate for full spec + signet implementation following
   this design: ~8–14 weeks of lane time (estimate), excluding the
   independent adversarial review.

## 7. Failure modes (disclosed, not solved unless stated)

- **Malicious quorum pre-CLTV theft** (§5 residual): only partially
  satisfied; covenant-constrained quorum path is the known full fix.
- **Lost exit data:** seed-derivable where possible; otherwise key-grade
  storage; total loss = uncovered note, no recovery after quorum death.
- **Leaked package (A8):** payout cannot be stolen (fixed holder
  address), but anyone holding a package can force a public exit at the
  worst moment after CLTV. Packages are secrets.
- **Mass exit:** individual L1 transactions compete for block space;
  fees rise; CPFP anchors mitigate per-exit, nothing removes the
  aggregate cost. Last escapers lose anonymity-set cover (§5).
- **Same-block exit-vs-spend race (A6):** bounded by the ordering rule
  (exit visible at or before the spend's anchor height wins), not
  eliminated; in-pool recipients bear the one-anchor-depth finality lag.
- **Deep reorg + quorum death:** a user left holding only a superseded
  binding has no exit; outside the pool's existing finality assumption,
  named here as a tail risk.
- **Mis-issuance while alive (A9):** ZK solvency constrains aggregate
  backing, not per-vault assignment; per-vault anchoring of bindings
  remains an open sub-problem and a blocker for calling any
  implementation complete.
- **Partial (multi-vault) exits:** a note spanning several vaults is
  dead only for vaults whose exits reached finality; the remainder
  needs a live quorum to re-bind (A4 stranding, disclosed).

## 8. Decisions for the maintainer

1. Accept the death-vs-malice claim boundary in §5, or hold #306 open
   for a covenant-based construction (not deployable on mainnet today)?
2. Accept the §5 anonymity cost (segregated vaults, per-exit leakage,
   unquantified set shrinkage) as the disclosed price of the exit?
3. Ratify fixed denominations + batched vault creation, with
   non-expressible remainders shown as exit-uncovered?
4. Set the §6 parameters (denominations, CLTV schedule, fee percentile,
   batch size) or delegate to the implementation job's spec pass?
5. (Round 2, §9) Accept the holder-mandatory cooperative path and its
   price — L1 vault rotation (batched where possible) at every
   holder change — as the malice-hardened construction, or keep §5's
   operator-only quorum path and accept §11 attack M1 (operator-only
   pre-CLTV theft) as a disclosed product boundary?
6. (Round 2, §10) Accept the Track B verdict (DEFER, §10.8) and its
   four deciding missing pieces as the gate for revisiting a
   claim/challenge layer — and decide whether the plain-Script
   "early-exit claim leaf" (§10.3, B-lite) is worth its own spec pass
   once the state-root authentication question (§10.4) has an answer.
7. (Round 2, §11) Accept the combined residue statement as the public
   claim boundary for #306 (what may and may not be claimed, §11.3)?

---

## 9. Round 2, Track A: active malice from day one

### 9.1 Threat model (replaces malice-by-disappearance for this round)

Up to **2-of-3 pool operators are actively malicious and live from day
one**. They follow the protocol only when deviation would be detected
and punished; they may collude with each other, with previous holders,
and with outside parties; they see everything a federation operator
sees (note list, nullifier set, transfer graph as served to operators).
The remaining operator is honest but is a *minority*: any property that
needs 2-of-3 signatures is, under this model, a property the adversary
has. Bitcoin itself is assumed live and eventually censor-resistant
over the windows named below (some miner includes a fee-adequate,
standard transaction within the reaction window); a sustained
majority-hashrate censorship attack is out of scope, as it is for every
construction in this document. Holders' own keys are assumed uncompromised
except where collusion with a *previous* holder is the attack.

Under this model the §5 construction as written **fails on its quorum
path**: a vault script of "2-of-3 operators OR holder-after-CLTV" hands
the adversary an unrestricted, immediately exercisable spend path over
every vault. That is part-d A2 with the timing tightened — the theft
needs no disappearance, no race, and no holder error; it works on day
one. The question Track A must answer is therefore not whether §5 needs
hardening, but whether stock Bitcoin Script admits a construction in
which 2-of-3 live malicious operators can neither steal honestly
created vaulted backing nor revoke a holder's exit — and where it
cannot, exactly which attack remains.

### 9.2 Can a pre-signed template graph replace live quorum signing?

This is the BitVM2 covenant-emulation pattern (`BITVM-BRIDGE.md` §1.1):
a signer committee pre-signs the complete tree of permitted spends
before funds move, so no signer can afterwards authorize any other
spend. Three facts decide how far it transfers here.

**Fact 1: pre-signing adds authorized spends; it never subtracts them.**
As long as the vault script contains a live operator signing path, two
malicious operators can sign a non-template spend at any moment, and
the existence of pre-signed templates is irrelevant. BitVM2 closes
this by making setup signers *setup-only*: they pre-sign the graph and
delete their keys, and one honest deletion suffices. Pool operators
are not setup-only in that sense — but *per-vault ephemeral keys can
be*: a vault whose operator path is a 3-of-3 ephemeral key set, used
once at vault creation to pre-sign the vault's template spends and
then deleted by each operator, leaves the adversary unable to produce
new operator signatures over that vault **iff at least one operator
honestly deletes their ephemeral share** (3-of-3 is required; under
2-of-3 ephemeral keys the two malicious operators retain a quorum).
Deletion is unverifiable. This converts "trust 2-of-3 forever" into
"trust 1-of-3 to have deleted one key at one moment, after verifying
the graph it signed" — a strictly weaker, setup-time assumption of
exactly the BitVM2 kind. It must be stated as an assumption, never as
a mechanism guarantee.

**Fact 2: a template commits to outputs that must be known at signing
time.** A pre-signed transaction under stock `SIGHASH_ALL` fixes its
outputs, including the next vault's script and therefore the next
holder's key. At vault creation the future holders are unknown, so a
fully pre-signed graph can cover only destinations committed at
creation: exits to the creating holder, peg-outs to holder-committed
addresses, retirement/re-vaulting to the *same* holder. It cannot
cover an open-ended chain of future transfers to unknown recipients.
Signing with weaker sighash modes to leave outputs open
(`SIGHASH_SINGLE`, `ANYONECANPAY` variants) leaves the spend
redirectable by whoever completes it — precisely the theft the graph
exists to prevent — and is rejected for value outputs. The named
future primitives that change Fact 2 are rebindable/introspective
covenants: `SIGHASH_ANYPREVOUT` (BIP-118, not active on mainnet)
rebinds a template to a new output of the same script and amount;
`OP_CHECKTEMPLATEVERIFY` (BIP-119, not active) commits outputs in
script rather than in signatures but still fixes them exactly;
`OP_VAULT` (BIP-345, not active) and general transaction-introspection
covenants can enforce "vault → same-form vault" while letting the
holder key vary. None exists on mainnet today.

**Fact 3: transfer finalisation already has a live party who can
authorize backing movement — the sender.** A note transfer is
initiated by the current holder. The holder therefore does not need a
template to authorize re-binding the backing to the recipient; the
holder can co-sign it at transfer time. What needs pre-positioning is
only the *no-cooperation* leg: the exit when operators refuse or die.

**Verdict on the evaluation question.** Replacing live quorum signing
*entirely* with a pre-signed template graph is **infeasible for
circulating notes on stock Script** (Fact 2), feasible and valuable
for the exit/peg-out legs (destinations known at binding time), and
unnecessary for the transfer leg if the holder is made a mandatory
co-signer (Fact 3). The maximal stock-Script construction is
therefore a composition: holder-mandatory cooperative spends for
everything live, pre-signed templates and script timelock paths for
everything that must work with no operator live. §9.3 specifies it.

### 9.3 Maximal stock-Script construction (Track A recommendation)

One change to §5 carries most of the weight: **there is no
operator-only spend path over a vault, ever.** The vault is a P2WSH
output over a fixed denomination with the two paths below
(maintainer ruling 8: P2WSH hash-hidden is the default; the Taproot/
NUMS form is not used until the Tier-1 at-rest exposed-key objection
is answered in writing) — and the holder's wallet must verify,
before funding or accepting, that the witness script is exactly
the canonical v2 script with these paths and no others:

1. **Cooperative path (live operation):** current holder key **AND**
   2-of-3 operator keys (`CHECKSIGVERIFY` + `CHECKMULTISIG`
   with the holder signature mandatory). Every live spend —
   transfer rotation (§9.4), ordinary peg-out, denomination split —
   takes this path. Two malicious operators without the holder's key
   cannot satisfy it; one honest operator's refusal cannot block it,
   because the holder plus any two operators suffice and a refusing
   pair is answered by path 2.
2. **Unilateral exit path (no operator live):** current holder key
   alone **after `CLTV_T`** (BIP-65 absolute timelock in the
   `OP_ELSE` branch; `nSequence` set explicitly on every transaction that relies
   on a locktime, per the Mercury scar tissue in the L2-lessons
   report, T1). The exit transaction is created and signed by the
   holder at exit time — no operator signature is involved, so no
   pre-signed artefact can be revoked, withheld, or fee-stranded
   (§9.7). The exit spends the vault, publishes the note nullifier in
   the same transaction (the §5 (vault, nullifier) pair rule), and
   pays a holder-chosen address.
3. **Early-exit claim path (optional, Track B):** an additional leaf
   enabling the holder-authorized claim of §10.3, spendable before
   `CLTV_T` only into a claim output whose own leaves preserve path 2.
   §10 evaluates whether this leaf earns its complexity; the
   construction is complete without it.

Peg-in under malice: the depositor funds the vault script **directly**
(paying to a script their own wallet constructed and verified), never
via an operator-custodied intermediate. If operators refuse admission
of the corresponding note, the depositor holds a vault whose path 2
they alone control; the un-admitted-refund story of §2.4.4 item 1 is
subsumed by path 2 with `CLTV_T` set for the un-admitted case.
Operators never take custody of peg-in funds at any point — a
requirement, not an optimization, because a malicious pair that ever
holds an unrestricted spend over incoming funds has already won.

Pre-signed templates, where §9.2 says they work: at each binding, the
operators additionally pre-sign (cooperative path, holder countersignature
added at use) the peg-out and same-holder re-vault transactions to
holder-committed destinations, using per-vault 3-of-3 ephemeral
operator keys where the deployment wants the template set to be the
*only* operator-authorized spends (Fact 1's deletion assumption stated
per vault). Templates are a liveness convenience for the cooperative
path, never the exit: path 2 needs no operator signature, pre-signed
or otherwise. A holder who is offered a vault whose exit depends on a
pre-signed operator signature must treat the note as uncovered — the
T4 wallet rule ("no complete exit capability held, no acceptance"),
now checkable from the script alone.

What this buys, stated exactly: for every vault honestly created and
wallet-verified as above, **theft by operators alone is closed on
stock Script** — there is no sequence of operator signatures, at any
time, before or after `CLTV_T`, that moves the vault without the
current holder's key. Sweep-proof backing stops being a signing-policy
hope (L2-lessons T3's procedural form, which one honest co-signer
enforces by refusal) and becomes a script fact: operators cannot
sweep, consolidate, recycle, or "expire" a vault to themselves at all
(cf. L2-lessons §4 item 5: expiry must never sweep to operators; here
there is no operator expiry path to forbid). What operators retain is
refusal power — over admission, rotation, and cooperative peg-out —
and §9.4–§9.8 and §11 price exactly that.

### 9.4 Supersession under malice: rotation beats ladders

§5's decrementing-CLTV ladder (L2-lessons T1, the statechain pattern)
orders a race; it does not end one. Under active malice the ordering
is attackable in the mempool — replacement cycling can evict the
current holder's time-critical transaction until a stale one confirms
(L2-lessons §3.8) — and a ladder over a *bearer* holder key cannot
revoke a previous holder's knowledge of that key at all: statechain
security against previous-owner collusion rests on the statechain
entity deleting old shares and refusing cooperative spends, i.e. on
operator honesty this threat model denies. A previous holder colluding
with the malicious pair, holding a stale co-signed spend over an
unrotated vault, presents path 1 with exactly the signatures it asks
for (the script's "current holder" is still the previous holder until
the vault moves). No timelock ordering inside that vault fixes it,
because the cooperative path carries no timelock.

The construction therefore supersedes by **spending**: a holder change
is final only when the vault is **rotated** — spent via path 1
(sender + operators) into a fresh vault of the same denomination
whose paths name the recipient (L2-lessons T2). The sender's wallet
must verify the rotation transaction's outputs in full before
co-signing — same denomination, recipient's vault script, nothing
else — because the operators choose what to present for signature and
a holder signature over an unverified spend is the one way this
construction can be robbed with its own key; blind co-signing is a
conformance failure, not a user error the design may excuse. A spend
over a spent UTXO is void, not stale; every artefact the previous
holder retains dies with the rotation's confirmation. The decrementing ladder
survives only as a bounded fallback *between* rotations, for
deployments that batch rotations: off-chain note transfers within a
rotation epoch are covered by successively decremented pre-signed
cooperative exits (newest matures first, step sized in §9.7), and a
transferee inside an epoch knowingly carries the previous-holder
collusion exposure until the epoch rotation confirms. That exposure
is residue R-A3 (§11), not a detail: a wallet must display
intra-epoch notes as malice-uncovered, exactly as §6 item 2 already
requires uncovered notes to be displayed.

The price is the one §4.1 named and this round does not make smaller:
**an L1 transaction (batched where possible) per holder change.**
Batching many rotations into one transaction is plain engineering
(many vault inputs, many vault outputs, all senders co-signing;
coordination and griefing-by-withholding-a-signature are operational
costs, with unbatched rotation as the fallback). There is no
stock-Script way to keep both "backing never moves on L1 when notes
circulate" and "previous holders are cryptographically revoked against
a colluding operator pair": the revocation *is* the move. A covenant
that enforces vault→vault form with a holder-supplied key (Fact 2)
would make rotation operator-unilateral-safe without holder co-signing
ceremonies, and `ANYPREVOUT`-style rebinding would let templates
follow the vault; neither exists today. Until one does, circulation
economics and malice-grade supersession trade directly against each
other, and §8 decision 5 puts that trade to the maintainer instead of
hiding it.

### 9.5 Double-claim exclusion under malice

The §5 pair rule is retained unchanged: a note counts as exit-spent
only when one confirmed L1 transaction both spends the bound vault
and publishes the note's nullifier; bare nullifier publications are
ignored (part-d A5). Under malice two further double-claim directions
must be bounded:

- **Exit, then spend in a resumed pool.** An exiter who keeps their
  note secrets can re-present the note if operators resume service.
  The defence is accounting, not Script: any resumed pool must import
  confirmed (vault, nullifier) pairs before crediting anything, and
  wallets must verify that import against L1 independently of the
  operators' transcript (part-d A7, restated in §6 item 4). Malicious
  operators resuming a pool *can* deliberately re-credit an exited
  note to a colluding party — Bitcoin Script cannot police off-chain
  pool accounting — but segregation bounds the damage: the re-credited
  note has no vault behind it (its vault is spent on L1 for anyone to
  see), so accepting it is a wallet-verifiable error, and aggregate
  solvency checks against the set of unspent vaults fail loudly. The
  residual is a pool that lies about its own state to wallets that do
  not check (§9.6), not a second spend of any vault.
- **Spend in-pool, then exit.** The sender's stale exit capability is
  the §9.4 rotation question: after rotation, void; inside a rotation
  epoch, bounded by the ladder and disclosed as R-A3. The in-pool
  recipient's protection is the same T4 rule in reverse: a transfer
  is not final for the recipient until either the rotation confirms
  or the recipient accepts the intra-epoch exposure with eyes open.

At most one live exit per vault at any height — part-d A1's invariant
— holds by UTXO construction here, because every exit, claim, and
rotation spends the same single vault UTXO (L2-lessons T1's "Gap 3
falls out of the UTXO model"). Tranche recycling, A1's mechanism, has
no analogue: vaults are never re-issued as backing for a second note
while unspent, and a spent vault backs nothing ever again.

### 9.6 Setup attacks: mis-issuance, equivocation, data withholding

Malice from day one moves the strongest attacks to setup, where they
are cheaper than theft:

- **Mis-issuance / double assignment (part-d A9).** Operators admit a
  note with no vault, or bind one vault to two notes. Aggregate ZK
  solvency does not catch per-vault assignment. The wallet-side
  defence, now mandatory (T4): a note is accepted only with (a) the
  vault outpoint, verified unspent on L1 with the §9.3 script naming
  the recipient, and (b) an inclusion proof binding (note commitment ↔
  vault outpoint) under the current `MSC1`-anchored state root
  (anchors and roots exist today, §3; the binding proof format is new
  work, §6). A vault can be *shown* to many wallets, but the anchored
  root commits to one binding per vault; a second recipient is shown
  either a proof against a different root (equivocation, next item)
  or no proof (rejected by T4).
- **Equivocation / split view.** Operators serve different state
  roots to different wallets. The L1 anchor is the single public
  root; wallets that check proofs against the anchored root (with
  the quorum-signed checkpoint, never the anchor alone — part-d A7)
  cannot be split from each other, only refused service. The honest
  minority operator matters here: checkpoint equivocation by the pair
  is detectable by anyone holding two signed checkpoints for one
  epoch, and that evidence is publishable — detection, not prevention.
- **Data withholding.** The federation holds the note list and
  nullifier set (§3); a malicious pair can withhold the data a holder
  needs to construct transfers or prove bindings (the validium DAC
  failure of L2-lessons §3.9, verbatim). Path 2 is deliberately
  data-light — exit needs the vault outpoint, the script, the
  holder's key, and the nullifier, all obtainable at binding time and
  storable by the wallet — so withholding degrades *transfers*, not
  *exits*, provided wallets mirror their own binding data at
  acceptance. Anything a wallet must fetch from operators at exit
  time voids the exit and is a conformance bug (§6 item 2). Full
  data availability for the pool state is not solvable inside the
  federation design (it is one of the things the #336 consensus pool
  removes by construction for native assets); for BTC vaults the
  residue is R-A4 (§11): exit needs only holder-mirrored data, but
  *proving to a transferee* that a binding is the anchored one needs
  the anchored root's tree data from somewhere — one honest data
  source (the honest operator suffices; mirrors are untrusted if
  proofs verify against the anchor).

### 9.7 Fees, pinning, and the mempool under malice

Path 2 dissolves most of part-d A3: the holder authors the exit at
exit time, sets its fee from the live market, may add their own fee
inputs, RBF by re-signing, and CPFP from the payout or the §5 anchor
output (L2-lessons T5). What remains is adversarial fee interference:

- **Transaction pinning on shared pre-signed transactions.** Where
  templates are used (§9.3), an operator who broadcasts a low-fee or
  oversized variant first can pin the package under mempool package
  limits. Mitigations are standard and must be specified, not
  improvised: templates signed `SIGHASH_ALL | ANYONECANPAY` so the
  holder can add fee inputs without operator cooperation; a holder-only
  anchor output on every template; package/TRUC-shaped (BIP-431 policy)
  construction where the deployment's relay environment supports it.
  Path 2 needs none of this, which is a further reason the exit must
  never depend on a template.
- **Replacement cycling against ladder races.** Only intra-epoch
  ladder ordering (§9.4) is time-critical; ladder steps must therefore
  be sized in days-equivalent blocks, not minutes — enough for
  detection, persistent rebroadcast, and confirmation under congestion
  and eviction games (L2-lessons §3.8) — and wallets/delegates must
  rebroadcast persistently. A concrete step is a parameter (§8
  decision 4); the design constraint is *step ≫ worst-case eviction
  horizon*, and any step small enough to be consumed by one fee-spike
  episode (May 2023: days above 300 sat/vB) is wrong by construction.
- **Fee griefing by forced exit timing.** Anyone holding a leaked
  exit *package* could force timing under candidate 2 (part-d A8);
  under path 2 there is no package to leak — forcing an exit needs
  the holder's key — while *delegation* remains safe by construction
  if the holder chooses it: a holder-signed exit transaction pays only
  the committed payout address, so copies may be sprayed to
  watchtowers, friends, and dead-man's-switch services with zero trust
  in the broadcaster (L2-lessons T6). Delegation is optional
  redundancy here, never a liveness assumption (§1: no live party
  assumed).
- **Mass exit.** Unchanged from §7: per-vault L1 spends compete for
  block space. Staggering `CLTV_T` across vault cohorts de-correlates
  exit waves (L2-lessons T5's Ark lesson) and is adopted as a vault
  creation rule; nothing removes the aggregate cost, and fee adequacy
  is a *bound* (holder can always outbid eventually from the payout
  itself), not a guarantee of confirmation by any particular height.

### 9.8 What Track A closes, per part-2 gap

| Gap | §5 status | §9.3 status |
|---|---|---|
| Sweep-proof backing | Policy invariant; quorum path can sweep | **Closed** for wallet-verified vaults (no operator-only path) |
| Supersession | Decrementing-CLTV race | **Closed at rotation** (UTXO consumption); ladder-bounded *within* a rotation epoch (R-A3) |
| (vault, nullifier) double-claim | Pair rule | **Pair rule retained**; UTXO single-spend makes A1 recycling impossible; resumed-pool re-credit bounded to wallet-checkable fraud (§9.5) |
| CPFP fee adequacy | Anchor + over-provisioning of pre-signed fee | **Holder-authored fees** on path 2; pinning mitigations specified for templates (§9.7) |
| Operator-only theft (A2 malice) | Open (§5 residual) | **Closed** without holder key; collusion with current holder is holder compromise, out of model |
| Refusal (admission / rotation / peg-out) | Open | **Open, bounded**: refusal delays live operation; path 2 exits at `CLTV_T` regardless (§10 prices shortening this) |
| Setup mis-issuance (A9) | Open sub-problem | **Wallet-checkable** under anchored binding proofs (new work); equivocation detectable, datalessness is R-A4 |

Track A's verdict, in the round-2 job's terms, is therefore **not**
"a full malice construction" and **not** an unbounded "partially":
it is a construction that closes theft and revocation against 2-of-3
live malicious operators for honestly created, wallet-verified vaults,
plus the precise residue of §11 — refusal-liveness, intra-epoch
collusion, data availability for transfer proofs, setup assumptions,
and the circulation/privacy prices of rotation. §11 states each
remaining attack with its assumption and its named closing primitive
where one exists.

## 10. Round 2, Track B: BitVM-style claim/challenge evaluation

### 10.1 Maintainer direction (17 Dec 2026), recorded exactly

- BitVM is NOT the exit mechanism. The quorum-death case needs an exit
  that works with only the holder and a miner live; a challenge game
  needs live players. The user-held, pre-positioned force-exit remains
  the exit. (This was the 16 Dec correction and it stands.)
- BUT a BitVM-style claim/challenge layer is now a REQUIRED evaluation
  track for the passive-refusal residue — the live federation that
  simply will not sign, which Track A's stock-Script analysis is
  expected to leave at least partly open.

The construction under evaluation: at peg-in, a claim path is
pre-arranged alongside the vault. To exit, the holder posts an on-L1
exit claim committing that their shielded note is valid and unspent.
A challenge window opens in which the claim can be stopped only by
actively disproving it on-chain (e.g. showing the nullifier already
spent — public L1 evidence anyone can submit). If the window lapses
unchallenged, a pre-signed release executes. The federation's silence
stops being a veto and becomes a forfeit.

§9 sharpens what this layer would be *for*. Under §9.3 a refusing
federation cannot steal and cannot ultimately block exit — path 2
matures at `CLTV_T` whatever operators do — so refusal is already a
forfeit *on the CLTV timescale*. The claim layer's honest marginal
value is therefore **time**: exit after a challenge window of days
instead of a `CLTV_T` that §9.4's ladder/rotation economics may push
to weeks or months — plus, in its strong form (§10.3, B-full), a way
to claim against *pooled* backing, which §9 deliberately abandoned.
Any evaluation that sells the layer as "making exit possible" against
refusal is selling what path 2 already provides; §10 grades it as a
latency and backing-structure trade, nothing more.

### 10.2 The claim construction, concretely

Vault (§9.3) plus a claim leaf. Exit-early proceeds in three L1 steps:

1. **Claim.** The holder spends the vault via the claim leaf into a
   *claim output*, publishing the note nullifier and committing to
   (note commitment, payout address, denomination — fixed by the vault
   value — and the state-root height as of which validity is asserted).
   A claimant bond output is attached (§10.6).
2. **Window.** For `W` blocks (relative timelock, BIP-68/112 CSV on the
   release leaf), the claim output is spendable only by a *challenge*
   satisfying an evidence predicate in script (§10.4). A successful
   challenge spends the claim output back into a fresh vault of the
   same denomination bound as the original (re-vaulting) and pays the
   claimant bond to the challenger. Challenges never pay operators
   and never pay the challenger the vault value — a challenge path
   that could redirect the backing would be a theft path with extra
   steps.
3. **Release.** After `W`, the holder (or anyone, paying only the
   committed payout address; L2-lessons T6) spends the claim output
   via the CSV release leaf — pre-signed where a fixed fee shape is
   acceptable, holder-signable where it is not (§9.7 applies verbatim).
   The original `CLTV_T` fallback is preserved as an additional leaf
   of the claim output, so entering the claim process never makes the
   holder worse off than waiting would have.

Double-claim exclusion is the §9.5 mechanism unchanged: claim, exit,
and rotation all spend the same vault UTXO, so at most one proceeds;
the nullifier publication in step 1 extends the (vault, nullifier)
pair rule to claims.

### 10.3 Decomposition: what actually needs BitVM, and what does not

Labelling the whole layer "BitVM" would be wrong in both directions.
Split by who must be convinced of what:

**B-lite — segregated vaults, holder-authorized claims (plain Script +
pre-signed-graph engineering; no BitVM).** In the §9.3 structure the
claim is authorized by the current holder's key over *their own*
segregated vault. Entitlement to that vault is already established by
the script path itself; nobody needs to prove shielded-note validity
to Bitcoin, because only the keyholder can enter a claim at all. The
only fraud a challenge must be able to stop is **double-exit by the
keyholder**: the note was already spent in-pool (so the "holder"
claiming is a previous holder inside a rotation epoch, or the same
holder exiting twice in effect). The evidence is set membership:
"this nullifier is in the spent-nullifier set committed by anchored
root R." Verifying a SHA-256 Merkle inclusion proof (a depth-≤32 path
over the nullifier-set tree the pool already maintains,
`PRIVACY-FOUNDATION.md` §2.3) is ordinary Tapscript — hash opcodes and
equality, well inside script limits. Fixed denominations make the
amount public by vault value, so no range/conservation proof arises.
Window, release, bonds, and re-vaulting are CSV/CLTV and pre-signed
graph work the project already has patterns for. **Nothing in B-lite
needs genuine BitVM-class adjudication.** Its hard problem is
different and is §10.4.

**B-full — pooled backing, entitlement proved to L1 (genuine
BitVM-class).** If a holder must claim an amount out of *pooled*
backing by asserting "the shielded state assigns me a valid unspent
note of value v" (uniqueness §3.9), then validity means the full
shielded predicate: the note commitment is a member of the note set,
the claimant knows the note secret and the nullifier is correctly
derived from it, the value is in range, and issuance conserved value.
In this repo's stack that is Triptych linkable ring proofs (linking
tag `J = sk⁻¹·U` as nullifier), 64-bit Bulletproofs, asset
surjection, and a Schnorr balance proof
(`SHIELDED-CONSENSUS-POOL.md` §2.2) — secp256k1 group arithmetic that
Bitcoin Script has no opcodes for. Adjudicating any of it on L1, even
optimistically (assert, then disprove one step), needs a
disputable-computation layer: a SNARK-verifier-as-program under
BitVM2 chunking or a garbled circuit under BitVM3 (`BITVM-BRIDGE.md`
§1). **Only this slice is BitVM**, and it is needed only by designs
that give up segregation. §9 keeps segregation precisely because
pooled backing re-opens sweep/assignment attacks that stock Script
cannot police — so B-full does not merely add cost, it *forks* the
backing structure that Track A's malice results depend on (§10.7).

### 10.4 B-lite's real obstacle: authenticating an evolving state root to Script

A Merkle challenge proves membership in *some* set whose root is R.
Script must also know R is *the* pool's spent-nullifier root at a
height that matters — and Bitcoin Script is stateless: it cannot read
the `MSC1` anchor transactions, cannot look up other outputs, and has
no `OP_CHECKSIGFROMSTACK` with which to verify an operator signature
over an arbitrary root carried in the witness. Every cheap way to
supply R hands the adversary a challenge forgery:

- **Holder supplies R in the claim.** A double-exiting holder picks a
  stale root from before their in-pool spend. The fraud the challenge
  exists to stop selects the evidence it is judged against.
- **Challenger supplies R with a quorum-signed checkpoint.** Under
  2-of-3 malice the pair can sign a checkpoint whose root contains a
  victim's *unspent* nullifier, manufacturing a winning challenge
  against an honest claim (theft of the bond, delay to `CLTV_T`, and
  — if re-vaulting names operator-chosen parameters — worse). A
  challenge predicate the adversary can satisfy at will is worse than
  no claim leaf: it converts passive refusal into active griefing
  with the claim layer's own machinery.
- **R fixed at vault creation.** Sound but useless for freshness: a
  creation-time root cannot contain nullifiers spent afterwards.

The designs that could work are known, and each is a research/spec
item rather than an assumption this round may smuggle in:
(i) in-script SPV verification that an anchor transaction committing
R is buried in a header chain with sufficient work (hash-only, hence
plain Script in principle, but a header+branch verifier in Tapscript
with reorg handling is a substantial, unaudited artefact — and anchor
authenticity still rests on the checkpoint signature inside the
payload, which Script then must check, returning to the missing
signature-from-stack problem or to signature-hash tricks with narrow
applicability); (ii) a future introspection/`OP_CHECKSIGFROMSTACK`-class
opcode or covenant (e.g. `OP_CAT` + `OP_CHECKSIGFROMSTACK` proposals,
none active on mainnet) making (i) routine; (iii) restructuring so no
evolving root is needed — e.g. challenges carry the *competing L1
evidence itself* (a prior confirmed claim/exit for the same vault is
already excluded by UTXO single-spend, so this covers only the case
that needs no covering) — which concedes that in-pool double-spends
are policed at resumption (§9.5), not at claim time. Option (iii) is
the honest stock-Script fallback and it shrinks B-lite's challenge to
near-vacuity: what remains is a pure CSV delay leaf, i.e. a second,
shorter timelock whose protection against previous-holder claims
rests entirely on the victim spotting the claim and winning a
resumption-accounting argument later. That may still be worth having
(shorter refusal latency), but it must be sold as a timelock, not as
adjudication. **Until (i) is specified and costed or (ii) activates,
B-lite's evidence predicate has no sound instantiation against a
malicious operator pair** — against a merely *dead or refusing* (not
forging) quorum, holder/challenger-supplied signed checkpoints are
exactly as sound as the minority-honest operator's refusal to
countersign forgeries, which under 2-of-3 thresholds the adversary
does not need. This asymmetry — fine against refusal, unsound against
active forgery — recurs in §11.

### 10.5 What B-full would need from the proving stack (honest sizing)

All figures in this subsection are estimates; nothing here is measured,
because no circuit exists.

SNARK-wrapping this stack means arithmetizing a *verifier* for
Triptych + 64-bit Bulletproofs + surjection + Schnorr balance over a
SNARK field (BN254-class, for Groth16/BitVM2 compatibility). The
verifiers are dominated by secp256k1 scalar multiplications and
multi-scalar multiplications, which are non-native-field arithmetic in
such a circuit: public experience wrapping secp256k1/EdDSA-class
verification puts single scalar-multiplication verification in the
hundreds of thousands of constraints, and a full transfer verifier
(ring-64 Triptych verify measured at ~67 ms natively in this repo,
`SHIELDED-CONSENSUS-POOL.md` §4, plus a 64-bit Bulletproof IPA verify)
plausibly in the **millions to tens of millions of constraints**
(estimate). Consequences, each independently load-bearing:

- **Trusted setup.** BitVM2 as deployed verifies Groth16, which needs
  a per-circuit trusted setup. This project's shielded stack is
  explicitly zero-trusted-setup (`PRIVACY-FOUNDATION.md` §2);
  introducing a setup ceremony whose compromise forges exit claims is
  a posture change requiring maintainer decision, not an engineering
  footnote. Transparent alternatives (STARK-class) avoid the setup
  but have no production BitVM verifier and substantially larger
  proofs to dispute (estimate).
- **Prover cost and who proves.** Claim-time proving would fall on
  holders or on proving services they must trust with note secrets;
  minutes-scale proving per claim (estimate) on consumer hardware is
  a UX and custody regression against path 2's single signature.
- **Dispute cost vs denomination.** A BitVM2 dispute measured ~14.9M
  sats (~US$14k, June 2025 mainnet evaluation; `BITVM-BRIDGE.md` §1.1,
  `BITVM-WATCHER-DESIGN.md` §5 budgets 0.20 BTC/dispute). A challenge
  that costs more than the vault denomination will not be filed by any
  rational watcher (§10.6), so B-full at BitVM2 prices protects only
  whale-sized denominations. BitVM3 garbled-circuit disputes are
  project-reported at ~US$10 but with per-instance setup data from
  ~40 GiB to ~5 TB (`BITVM-BRIDGE.md` §1.2), published attacks on the
  paper's RSA garbling scheme, and nothing in production — and setup
  *per vault* multiplies that data by live note count, which ends the
  comparison for per-note claims regardless of the dispute price.
- **Code reuse.** The one production BitVM2 bridge (Clementine) is
  GPL-3.0 into this MIT tree (`BITVM-BRIDGE.md` §2: "Design yes; code
  no"), and its deployed form adds a 3-of-5 council with a unilateral
  spend path — an operator-only path of exactly the kind §9.3 exists
  to eliminate. Adopting B-full means building or forking a verifier
  line this project has already decided, as adopted posture, not to
  build (`BITVM-BRIDGE.md` §9: watcher first, "do not build a BitVM
  verifier").

In-person-month terms (estimate): circuit + prover + BitVM integration
+ audit for B-full is a multi-quarter, specialist effort plausibly
exceeding the entire §6 implementation estimate severalfold, for a
layer whose marginal value over §9.3 is exit latency (§10.1). That
ratio is the cost finding; the verdict in §10.8 follows from it.

### 10.6 Watchers, windows, bonds, griefing

**Who must be live.** B-lite/B-full safety against double-exit needs
at least one live watcher per at-risk claim inside window `W`: the
party with both the data and the motive. Candidates in order of
motive: the in-pool recipient of the double-spent note (direct
victim, holds transfer evidence, needs no key beyond a fee wallet and
no trust — challenges are permissionless and evidence-checked by
script); the honest minority operator (holds the full nullifier set
by role; under 2-of-3 malice exactly one exists — the design must not
*require* them, but naming the role honestly matters: with the honest
operator watching, the watcher assumption is already met by the
threat model's own survivor); third-party watchers to whom holders
delegate claim-spotting (no custody key needed; challenge data is
public-evidence construction, §10.4's availability caveat applies);
the project's own watcher service pattern (`BITVM-WATCHER-DESIGN.md`),
whose duties, timing budgets (21 h worst case inside a 36 h deployed
window, §4 of that document), data-pinning, and capital float transfer
to this setting almost unchanged — a genuine reuse win if a claim
layer is ever built.

**What watchers need, and the data-availability trap.** Keys: only a
fee-paying key; challenges must never need pool keys. Trust: none in
the watcher's *statements* (script checks evidence), total in their
*liveness*. Data: the nullifier-set tree under anchored roots —
which the federation holds (§9.6). If the malicious pair withholds
tree data, outside watchers cannot construct Merkle challenges even
with perfect liveness (L2-lessons §3.9 again). Mitigations — holders
mirroring spent proofs for notes they received, the honest operator
or mirrors serving tree data with anchor-verifiable proofs — reduce
this to "one honest data source," the same R-A4 residue as Track A.
A claim layer does not create data availability; it consumes it.

**If nobody watches.** A false claim (double-exit) releases after
`W`. Segregation bounds the blast radius precisely: the attacker can
only double-claim *a vault they held the key to*, stealing from their
own in-pool counterparty (or from a resumed pool's accounting), never
from unrelated vaults. This is the same loss §9.4's intra-epoch
exposure already carries, moved earlier in time: the claim leaf adds
no new *class* of theft, it shortens the fuse on an existing one
(from `CLTV_T`/epoch end to `W`). Conversely, absent the claim leaf,
the same double-exit is available at `CLTV_T` to a previous holder
whose vault never rotated — the watcher problem is not created by
Track B, it is priced by it.

**Windows.** `W` must exceed worst-case detect + data-fetch +
challenge-confirmation under congestion and eviction (§9.7's lesson;
the watcher design's 21 h/36 h budgeting is the worked example), and
must be shorter than the CLTV it improves on or it buys nothing.
Days-scale is the only coherent region (L2-lessons §4 item 1 warns
against importing optimistic-rollup week-scale windows that buy
adjudication Bitcoin cannot perform; here the window buys *watcher
reaction*, which days cover). Mass-claim congestion stretches
confirmation exactly when windows matter; staggered windows per
cohort (§9.7) apply unchanged.

**Bonds and two-way griefing.** The adopted axiom
(`BITVM-BRIDGE.md`: dishonesty must cost more than honesty) gives
the sizing inequality in its usual form: claimant bond > challenge
cost > honest claimant's cost of enduring a frivolous challenge.
- *Frivolous claims* are deterred by the claimant bond (forfeit to a
  successful challenger) plus the fact that a claim publishes the
  nullifier, burning the claimant's own ambiguity. Bond sizing floor:
  challenge construction at congested fee rates plus watcher margin;
  in B-lite (one Merkle-check transaction) that is a modest multiple
  of one L1 fee (estimate), in B-full it is the §10.5 dispute cost —
  the denomination must exceed the bond by a wide margin or honest
  exit is taxed into pointlessness.
- *Frivolous challenges* must cost the challenger when the evidence
  predicate fails — trivially true when an unbacked challenge simply
  cannot satisfy script (it never confirms; the grief is bounded to
  mempool noise) and requiring an explicit challenger bond only where
  the game has multi-step rounds (B-full) in which a doomed challenge
  can still force the claimant to spend fees responding (the
  challenge-griefing of `BITVM-BRIDGE.md` §6). B-lite's single-shot
  evidence check is grief-resistant by shape; that is a real,
  if mundane, advantage of the non-BitVM slice.
- *Forfeited-bond routing* must never pay operators (§10.2): bonds pay
  challengers (funding the watcher duty) or burn.

### 10.7 Interaction with Track A: composes, with one fork to refuse

B-lite **composes** with §9: it is one extra Tapscript leaf on the
vault plus one claim-output script, reusing segregation, fixed
denominations, the pair rule, staggered timelocks, and the watcher
service pattern. It does not weaken any §9 theft result *provided*
the challenge predicate is sound (§10.4) and re-vaulting recreates
the identical §9.3 script with holder-committed parameters — a
challenge that can alter the vault script, shorten a timelock, or
change a payout commits the Loopring failure (L2-lessons §3.5) with
Bitcoin transactions instead of a proxy upgrade. The decline of
`CLTV_T` pressure is real but modest: with a claim leaf live, long
ladders matter only to holders who cannot attract a watcher, so
parameters should be set for them anyway (T6 delegation keeps that
set small; it does not empty it).

B-full **forks** the design: pooled/backing-by-assertion is a
different backbone with different setup attacks (a false assertion
that survives its window drains pooled backing belonging to others;
§9.5's segregation bound is gone), a different proving stack (§10.5),
and a watcher set that must now verify *every* claim's shielded
validity rather than spot double-nullifiers. Nothing in Track A's
malice closure survives translation to pooled backing without
re-proof, because Track A's closure is segregation itself. Evaluating
B-full "as a layer" on the §9 design is therefore a category error
this document declines: B-full is an alternative peg design (the #59
bridge line, with operators fronting and disputes over reimbursement),
not an addition to the force-exit.

One more non-composition applies to both: **neither variant helps
the quorum-death case in any way.** With only the holder and a miner
live, there is no watcher to make claims safe and no challenger to
make windows meaningful; path 2 is the whole exit, exactly as the
17 Dec direction states (§10.1). A claim layer that is load-bearing
for death-case safety would violate requirement R (uniqueness §3.10)
and no parameter choice repairs that.

### 10.8 Track B verdict: DEFER

**DEFER** — neither adopt the claim/challenge layer into this design
now, nor refute the construction. The refutation the maintainer
rejected as unsupported ("BitVM is useless here") is indeed
unsupported: B-lite contains a plain-Script design that would shorten
passive-refusal exit from `CLTV_T` to days, and that design's blocker
is specific and removable. The adoption the maintainer likewise
rejected as unsupported ("BitVM solves it") fails on the record
above: the genuine BitVM slice (B-full) is the part the §9 design
does not need, at a proving-stack and dispute-economics cost (§10.5)
that buys only exit latency while forking the backing structure
(§10.7). What decides the deferred question, exactly:

- **D1 (decides B-lite): a specified, costed, adversary-reviewed way
  to authenticate an evolving spent-nullifier root to Bitcoin Script**
  (§10.4 option (i) engineered, or option (ii) activated). Without
  D1 the challenge predicate is forgeable by the malicious pair and
  the claim leaf is a griefing surface against honest holders; with
  D1, B-lite flips to ADOPT as a named optional layer ("early-exit
  claim leaf") under the assumptions of §10.6 (≥1 live motivated
  watcher per at-risk claim; one honest data source for tree data).
- **D2 (prices B-lite's value): the chosen `CLTV_T`/ladder parameters
  (§8 decision 4).** If deployment parameters make refusal latency
  under path 2 already days-scale, B-lite buys little and stays
  deferred on value even with D1; if ladders push it to months,
  B-lite's case strengthens. The verdict cannot be final before the
  parameters it improves on exist.
- **D3 (decides B-full, independently): a measured circuit.**
  Someone must build the SNARK-wrapped Triptych/Bulletproof verifier
  (or a transparent-proof equivalent) and publish constraint counts,
  prover time/memory on holder hardware, and a setup story the
  maintainer accepts against the zero-trusted-setup posture. Until
  measured, §10.5's estimate stands as the cost that blocks adoption;
  a measurement an order of magnitude better reopens it.
- **D4 (decides B-full's economics): a BitVM3-generation dispute in
  audited production** with per-dispute cost far below the smallest
  vault denomination and per-instance setup data that survives
  multiplication by live note count (or a per-pool, not per-vault,
  instance design with its own security argument). At BitVM2 dispute
  prices B-full is refuted *on economics alone* for retail
  denominations (§10.5); D4 names what would change that.

Until D1–D2 resolve, the claim leaf must not ship as an unspecified
TODO inside the vault script: an unexercisable or forgeable claim
path in a value-bearing script is attack surface (L2-lessons §3.4:
dead escape machinery left live with funds becomes the exploit). The
vault ships with paths 1–2 only; the claim leaf is added, if ever,
as a reviewed script change with D1 in hand.

## 11. Combined residue statement (Tracks A and B interact — read together)

This section is the precise boundary both acceptance bars require. It
supersedes §5's residual paragraph.

### 11.1 Attacks that remain, exactly

| # | Remaining attack | Assumption it needs | Why stock Script cannot close it | Named closing primitive / decision |
|---|---|---|---|---|
| M1 | Operator-only pre-CLTV theft under the *§5* vault (2-of-3 OR holder) | Deployment keeps §5's script instead of §9.3 | A live 2-of-3 path *is* adversary control at 2-of-3 malice | Closed by §9.3 (design decision, §8 item 5) — no new primitive needed |
| R-A1 | Refusal of admission, rotation, cooperative peg-out (liveness, never theft, under §9.3) | None — refusal is always available to any signer | Script constrains spends; it cannot compel signatures or future cooperation | Bounded, not closed: path 2 at `CLTV_T`; shortened to days only by a sound claim layer (D1, §10.8) |
| R-A2 | Forced wait until `CLTV_T` as the price of refusal/death (capital lockup; mass-exit fee exposure) | None | The no-cooperation exit must be time-gated or it races the cooperative path | Parameter choice (§8 item 4); B-lite with D1 shortens it (§10.8) |
| R-A3 | Previous-holder + operator-pair collusion spend *inside* a rotation epoch (stale cooperative artefacts over an unrotated vault) | Deployment batches rotations; transferee accepts before rotation confirms | Script in an unspent vault cannot learn that its "current holder" key changed hands off-chain; bearer-key knowledge cannot be revoked | Per-transfer rotation (§9.4, cost: L1 per transfer); or vault→vault covenant with holder-supplied key (BIP-345-class, inactive) |
| R-A4 | Data withholding of note/nullifier trees blocks *transfer* proofs and challenge construction (never path-2 exit, which is data-light by design) | Federation holds pool state off-L1 | Bitcoin anchors commit to state; they do not carry it | One honest data source + holder mirroring (§9.6); fully closed only by consensus-carried state (#336 pattern — impossible for BTC, which Mastercoin consensus cannot move) |
| R-A5 | Setup equivocation/mis-issuance against wallets that skip verification; honest wallets detect, cannot be robbed, but can be refused | Holder wallet does not enforce T4, or no anchored binding proof exists yet (new work) | Script verifies the vault in front of it, not the operator's bookkeeping | Anchored (commitment ↔ vault) binding proofs + T4 conformance (§9.6, §12); publishable equivocation evidence |
| R-A6 | Ephemeral-key deletion failure (template-only operator paths, if used): all 3 operators retain shares / collude at setup | Deployment opts into §9.2 Fact-1 templates; 0-of-3 honest deletion | Deletion is unprovable on any platform Bitcoin can check | Assume ≥1-of-3 honest setup deletion (BitVM2 assumption, stated); or avoid template-only paths (holder-mandatory path 1 needs no deletion) |
| R-B1 | Forgeable challenges / unsound claims if a claim leaf ships without authenticated evolving roots (§10.4) | Deployment ships B-lite before D1 | Script cannot read anchors or verify signatures over witness-carried roots today | D1: in-script SPV + checkpoint verification (engineered), or `OP_CHECKSIGFROMSTACK`-class introspection (inactive). Until then: do not ship the leaf (§10.8) |
| R-B2 | Unwatched double-exit releases after window `W` (if a claim layer ships) | No motivated watcher live with data inside `W` | Optimistic adjudication is watcher-liveness by definition | Watcher service + bonds (§10.6); segregation bounds loss to the attacker's own counterparty. Irreducible inside any claim design |

No other attack by 2-of-3 live malicious operators against honestly
created, wallet-verified §9.3 vaults is known to this analysis: in
particular operator-only theft (M1 under §9.3), sweep/recycling
invalidation (A1/A2), bare-nullifier burning (A5), stale-package
double-claim after rotation, and fee-stranding of the exit (A3) are
closed as argued in §9.3–§9.8, subject to independent adversarial
review — which, per this document's status, has not yet happened and
may extend this table.

### 11.2 How the tracks interact, explicitly

Track B covers **exactly one** Track A residue, and only partially:
the *latency* of R-A1/R-A2 under passive refusal (days with a sound
claim layer instead of `CLTV_T` without one) — and it covers it only
when its own assumptions hold (D1's authenticated roots, §10.6's live
watcher and honest data source), assumptions Track A does not need.
Track B covers nothing else: not R-A3 (its watchers shorten the fuse
on intra-epoch double-exit rather than removing it, §10.6), not R-A4
(it consumes the same data availability), not R-A5/R-A6 (setup is
setup), and not the quorum-death case at all (§10.7). Conversely,
Track A's §9.3 removes Track B's most dangerous failure mode —
without holder-mandatory scripts, a claim layer sits beside an
operator-only sweep path and adjudicates claims over backing the
adversary can move first; with §9.3, the worst a refused or griefed
claim costs its holder is the wait to `CLTV_T`. **The order of
construction is therefore fixed: §9.3 first; a claim layer, if D1–D2
resolve favourably, second, as an optional latency layer — never as
a substitute for the script paths, and never marketed as the exit.**

### 11.3 Claim boundary (what may be said publicly)

With §9 adopted by maintainer decision and implemented as specified,
the strongest claim this design supports is: *for notes backed by
wallet-verified segregated vaults, holders can exit to L1 BTC with
only their own key and a miner, after the vault timelock, even if all
operators are dead, and no coalition of operators without the
holder's key can take or revoke that backing; operators can still
refuse live service, transfers inside a rotation epoch carry a
disclosed previous-holder-collusion exposure until rotation confirms,
and no privacy guarantee is quantified (§5's anonymity accounting
applies, worsened on the transfer graph by L1 rotation).* Anything
shorter that upgrades "after the timelock" to "immediately," drops
the epoch exposure, or upgrades the §10 DEFER to adoption, exceeds
what §9–§10 establish and must not be published. Until implementation
and independent review land, even the long claim is a design claim;
this document's closing status note governs.

## 12. Round-2 protocol deltas (additive to §6; estimates labelled)

1. **Vault script v2 (§9.3):** P2WSH vault (ruling 8) with
   holder-mandatory cooperative branch and holder-only CLTV branch;
   no operator-only path; wallet canonical-script verification as a
   conformance test. Supersedes §6 item 1. The optional claim leaf
   is *excluded* until D1 (§10.8).
2. **Direct-to-vault peg-in:** depositor-funded vault outputs; no
   operator-custodied peg-in intermediate at any stage (§9.3).
3. **Rotation protocol (§9.4):** batched multi-vault rotation
   transactions (sender co-signing), unbatched fallback, rotation-finality
   rule for recipients, intra-epoch exposure display. Supersedes the
   re-binding mechanics of §6 item 2; its "no package, no settlement"
   rule survives as "no verified vault + binding proof, no acceptance."
4. **Anchored binding proofs (§9.6):** (note commitment ↔ vault
   outpoint) inclusion proofs against `MSC1`-anchored roots, wallet
   verification, equivocation-evidence format. New work; estimate:
   2–3 weeks of lane time for spec + wallet paths, excluding review.
5. **Template hygiene (§9.7):** `ANYONECANPAY` fee-input support and
   holder anchors on all pre-signed templates; per-vault ephemeral
   3-of-3 operator keys where template-only paths are used, with the
   deletion assumption recorded in operator runbooks as an assumption.
6. **Deferred, named:** claim-output scripts, bonds, watcher duties
   for claims, and any SNARK-wrapping work — gated on D1–D4 (§10.8),
   not backlogged as ordinary implementation tasks.

## References (round 2 additions)

Design chain: parts a–c (`SHIELDED-FORCE-EXIT.md`) and part-d review
(`SHIELDED-FORCE-EXIT-REVIEW.md`) on `design/306-force-exit`;
solution-uniqueness report (folded into §1; §3.8–§3.10 and §5 cited in
§9–§10); L2 exit-lessons report (staged with the round-2 job; §5
shortlist and §3 incidents cited as T1–T6 / §3.x throughout §9–§10).
In-repo: `BITVM-BRIDGE.md` (§1 BitVM2/BitVM3 mechanics and costs, §6
axiom pricing, §9 adopted posture), `BITVM-WATCHER-DESIGN.md` (§4
timing budgets, §5 capital sizing), `SHIELDED-CONSENSUS-POOL.md`
(§2.2 M2 proof stack, §4 verify timings), `PRIVACY-FOUNDATION.md`
(§2 proof systems and zero-trusted-setup posture, §2.3 roots, §2.4.4
Force-Exit Invariant). Bitcoin: BIP-65 (CLTV), BIP-68/112 (CSV),
BIP-340/341/342 (Taproot/Tapscript), BIP-118 / BIP-119 / BIP-345
(proposed, not active on mainnet: `ANYPREVOUT`, `CHECKEMPLATEVERIFY`,
`OP_VAULT`), BIP-431 (TRUC relay policy). BitVM2: Linus et al. (2024;
IACR ePrint 2025/1158) via `BITVM-BRIDGE.md` §1.1 and its June 2025
mainnet dispute evaluation. Public sources and this repo only.

---

*DESIGN — not built, not activated, not audited. Status until the chained
implementation lands and independent review passes: the pool has no
quorum-death exit, and no document may claim one beyond §11.3's boundary.*
