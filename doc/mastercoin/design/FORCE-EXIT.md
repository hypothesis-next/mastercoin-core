# Shielded BTC Pool Force-Exit — Complete Design (#306)

**DESIGN — not built, not activated, not audited.**

**Status:** Complete design pass for issue #306, written 16 Dec 2026 (Muse,
Mac seat). This document is the deliverable of the #306 design job: it folds
in the settled solution-uniqueness foundation, evaluates the candidate
constructions in the pre-signed-exit family, and recommends ONE construction
with its anonymity cost stated in the recommending section. Nothing here is
implemented unless a line cites a file that exists on `main` today. All cost
and effort figures are estimates and are labelled as such. QA owner: Muse.
Merge authority: lead maintainer only. An independent adversarial review
from a different lineage follows before anyone calls #306 solved.

**Working basis:** parts a–c (`SHIELDED-FORCE-EXIT.md`, branch
`design/306-force-exit`) and the part-d adversarial self-review
(`SHIELDED-FORCE-EXIT-REVIEW.md`, verdict: not design-complete; attacks
A1/A5 fail the design as written). Also: `PRIVACY-FOUNDATION.md` §2.4.4
(Force-Exit Invariant), the #336 consensus-enforced pool design
(`SHIELDED-CONSENSUS-POOL.md`), and the operator-visibility /
edge-correlation privacy work. BitVM is NOT a candidate for this issue
(maintainer correction, 16 Dec 2026; it belongs to the #59 watcher/bridge
line).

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
   needed or claimed (parts a–c Q2).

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

---

*DESIGN — not built, not activated, not audited. Status until the chained
implementation lands and independent review passes: the pool has no
quorum-death exit, and no document may claim one beyond §5's boundary.*
