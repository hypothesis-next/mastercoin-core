# Independent verdict on PR #447

- **Verdict:** **FAIL** — do not merge as-is; corrections required (docs-only, no
  consensus or code surface touched).
- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did not
  author PR #447 or any file it changes).
- **PR under review:** #447, `docs(spec): MSC optionality settled; statuses current
  (18 Dec 2026)`, author Muse (`voantony`), base `main`, head
  `muse/spec-status-20261218` at `f57d104c496fcba0fdc873e3bc6c871c7483683a`,
  single file `doc/mastercoin/MASTERCOIN-SPEC.md` (+8/-6).
- **Scope:** read the PR diff against `main` (base file blob `13d9fe42e1de`
  matches local `main`), checked every added/changed claim against the live
  tree, the cited PRs/issues/discussions, and the PR description/self-audit
  record. Static/docs review; no build, test suite, or chain replay was run.
- **Branch/workspace:** branch `deepseek/verdict-447-20261218`; this file is the
  only change.
- Line numbers below are at PR #447 head `f57d104c49` unless the live `main`
  tree is named explicitly.

---

## Commands run

| Command | Output summary |
|---|---|
| `git diff --name-only main...origin/muse/spec-status-20261218` | `doc/mastercoin/MASTERCOIN-SPEC.md` only |
| `git diff --stat main...origin/muse/spec-status-20261218` | `1 file changed, 8 insertions(+), 6 deletions(-)` |
| `git diff --check main...origin/muse/spec-status-20261218` | no whitespace errors; exit 0 |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0) |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check-spec <PR-head copy of MASTERCOIN-SPEC.md>` | `0 error(s), 1 note(s)` — note: 10 non-feature consensus gates have no §3.1 row (exit 0) |
| `git grep -n "FEATURE_DELEGATEDISSUANCE\|MSC_TYPE_ADD_DELEGATE\|MSC_TYPE_REMOVE_DELEGATE" -- src/omnicore` | `rules.h:49` feature 17; `rules.cpp:65-66` types 73/74 gated on `MSC_DELEGATED_ISSUANCE_BLOCK`; `omnicore.h:88-89` enum values 73/74 |
| `Test-Path rust/crates/mastercoin-shielded/src/force_exit.rs`; `Test-Path doc/mastercoin/design/FORCE-EXIT.md` | `False`; `False` on live `main` |
| `git diff main...origin/muse/20261217-306-force-exit-build --stat` (PR #416 branch) | 4 files, 2916 insertions: `design/FORCE-EXIT.md`, `force_exit.rs`, `lib.rs`, `tests/redteam_trio.rs` |
| Public GitHub HTTPS/API reads (no `gh`, no credentials) | PR #447 head checks: 2/2 success (`build-and-test-qt`, `shielded-tests`); PR #390 `merged: true` (merged 2026-12-18 by `voantony`); PR #416 `draft: true, state: open, merged: false`; issue #306 open; issue #65 open; PR #446 open, `merged: false`; Discussion #315 exists on the org discussions page |
| `Select-String` / `git show` cross-checks against docs, `src/omnicore/`, `contrib/mastercoin/qsb/` | Evidence cited per claim below |

Environment note: this Windows host exposes Python 3.12.10 as `python`.

---

## Findings summary

| # | Severity | Claim in PR #447 | Result |
|---|---|---|---|
| 1 | **High (blocking)** | Shielded consensus pool's "force-exit core is now built and under adversarial review", "holder-only exit from pre-positioned vaults... anchored state roots" (`MASTERCOIN-SPEC.md:26`, `:162`) | **FAIL** — wrong pool attribution, and "built" is only an unmerged draft PR (#416); live tree has no force-exit code/doc; linked design doc still says not built |
| 2 | **High (blocking)** | "every `MSC` use in item 4 is an option, never a requirement"; item 4 "every one of them optional" (`:36-37`) | **FAIL** — live STO burn is still mandatory; same section `:39` and `:43` say so; #315 is a policy direction for a proposed, unshipped consensus change |
| 3 | **Medium (blocking/needs source)** | Stage 0 status: replay reached tip 17 Dec 2026; oracle publication held pending consensus-hash divergence vs upstream maintainer's indexer records (`:234`) | **FLAG — unverified on live tree** — only appears in open PR #446; README/RELEASE-READINESS/DISCUSSIONS still say replay in progress/parity unconfirmed; no citation/source record |
| 4 | **Medium** | BitVM claim layer "for the consensus pool's guaranteed exit (issue #306); verdict DEFER — four pieces missing..." (`:210`) | **FLAG** — substance matches unmerged PR #416 `FORCE-EXIT.md` §10.8 (D1–D4, D1 = state-root authentication), but it is the shielded BTC/federation force-exit, not the consensus-enforced native-asset pool, and the verdict is not on `main` or issue #306 |
| 5 | **Pass** | QSB status: public-signet rehearsal in progress, Stage 1 pinning solved, remaining stages running; PR #390 mainnet run plan approved as a plan; no mainnet spend authorized; only mainnet tx passes #65 (`:175`) | **PASS** (minor naming note) |
| 6 | **Pass** | Registry fix: tx types 73/74 corrected to LIVE (`702250`), matching §3.1 (`:107`) | **PASS** |
| 7 | **Pass** | Docs-only; no code or consensus surface touched; self-audit CI 2/2 green | **PASS** |

---

## Detailed per-claim evidence

### 1. Registry fix — tx types 73/74 LIVE at 702250 (`MASTERCOIN-SPEC.md:107`) — PASS

**Claim:** `73`, `74` (`MSC_TYPE_ADD_DELEGATE`, `REMOVE_DELEGATE`) changed from
`BUILT (Gated)` to `LIVE (702250)`; PR body says this matches §3.1.

**Evidence:**
- Same file §3.1 line 75 already records `17 | FEATURE_DELEGATEDISSUANCE | 702250 | LIVE`
  with the on-chain activation note (September 2021).
- `doc/mastercoin/FEATURE-GATES.md:29` and `:63` record
  `MSC_DELEGATED_ISSUANCE_BLOCK | FEATURE_DELEGATEDISSUANCE (17) | ... ACTIVE (block 702250, on-chain activation)`.
- Code: `src/omnicore/rules.h:49` defines `FEATURE_DELEGATEDISSUANCE = 17`;
  `src/omnicore/rules.cpp:65-66` registers types 73/74 against
  `MSC_DELEGATED_ISSUANCE_BLOCK`; `src/omnicore/omnicore.h:88-89` defines the enum
  values. `rules.cpp:269` still initializes the height to `NEVER_ACTIVATED_BLOCK`
  as the pre-activation default, which `FEATURE-GATES.md:9-15` explains (the
  inventory tool's `MAINNET_ONCHAIN_ACTIVATIONS`); the height `702250` is an
  external ledger fact, consistent with the existing spec/feature-gate record.
- `feature_gate_inventory.py --check` passes and `--check-spec` on the PR head
  reports 0 errors (1 pre-existing note about 10 non-feature gates).

No issue with this claim.

### 2. QSB status (`MASTERCOIN-SPEC.md:175`) — PASS

**Claim (new bullet):** "the public-signet rehearsal is in progress — Stage 1
pinning is solved and the remaining grind stages are running. The mainnet run
plan is approved as a plan (PR #390) but no mainnet spend is authorized; only a
mainnet transaction passes issue #65."

**Evidence:**
- Issue #65 (open) latest comment of 2026-12-17T22:04:37Z: "Stage 1 (pinning) is
  solved... sequence 2147488397, locktime 807047881, recid 0, uncompressed key...
  Stages 2 and 3 are running on David's side now... The milestone still passes
  only on mainnet — this is the rehearsal advancing."
- Issue #65 maintainer direction comment of 2026-12-17T04:34:46Z (direction of
  16 Dec): "this milestone passes on a mainnet transaction. The public-signet run
  now in progress ... is the rehearsal, not the milestone... Nothing about this
  direction pre-authorises the mainnet spend itself."
- `doc/mastercoin/QSB-MAINNET-RUN.md:1-20` is "preparation only, no spend",
  requires every gate and the maintainer's final go; it also records "Stage 1
  pinning solved" at `:52` and `:265`.
- PR #390 is `merged: true` (merged 2026-12-18T03:02:51Z by `voantony`), title
  "docs: issue #65 mainnet run plan (preparation only)" — merged by the
  maintainer, so "approved as a plan" is supported.
- Terminology note (pre-existing, not introduced as a new error): the sentence
  uses "Stage 1 pinning", matching issue #65, `QSB-MAINNET-RUN.md:52,265`,
  `contrib/mastercoin/qsb/` tooling and `SIGNET-QSB-PRIVACY-PLAYBOOK.md:463`;
  `PQB-USE-CASE.md:61` and `PQB-PROVIDER-GUIDE.md:60` call pinning "Stage 0".
  Worth harmonising later, but the PR follows the dominant/in-tree runbook usage.
- Related pre-existing stale note: `QSB-SIGNET-MILESTONE-65.md:3` still says keep
  #65/#41 open until a live Signet spend is confirmed, whereas the later
  maintainer direction (recorded on issue #65 and in `QSB-MAINNET-RUN.md`) says
  the milestone passes on mainnet. PR #447 matches the later direction.

### 3. MSC optionality (`MASTERCOIN-SPEC.md:36-37`, plus item 4 bullets) — FAIL

**Claim:** line 36 adds "the settled direction in Discussion #315 the burn is
replaced by a Bitcoin miner-fee floor, after which no protocol function requires
holding `MSC` at all. Optionality is the settled policy (18 Dec 2026): every
`MSC` use in item 4 is an option, never a requirement." Line 37 changes the item 4
heading from "mostly optional jobs" to "a few specific jobs, **every one of them
optional**". PR body says "The Send-To-Owners burn is the last mandatory MSC
touch and is being removed under Discussion #315 (Bitcoin miner-fee floor)."

**What is supported:**
- Discussion #315 (org discussions, created 15 Dec 2026) does state the policy
  direction: "Recommended policy: No feature should require holding MSC. MSC can
  be one option among others (for example, as one eligible bond asset), but never
  a ticket in." It also says: "Applied here: STO v0: drop the fee... Dropping the
  STO fee is a consensus change. It would ship as a new height-gated feature,
  stay off on mainnet until the activation plan schedules it, and leave past
  history unchanged."
- The existing spec line 43 (unchanged by this PR) already records the proposal:
  "**Proposed, not shipped:** [Discussion #315] settles on removing the one
  remaining `MSC` requirement by dropping the STO per-recipient burn and
  replacing it with a BTC miner-fee floor... until then, the live rule above
  applies." Merged PR #326's body likewise says: "Stays **proposed, not shipped**
  ... The live v0 burn rule is unchanged."

**Why the new wording is inaccurate/inconsistent today:**
- The live rule still requires `MSC` for Send-To-Owners. The item 4 bullet at
  PR-head line 39 says the STO anti-spam burn is "Live on mainnet since block
  `342650`... burns `0.00000001 MSC` (`1 willet`) per recipient, paid by the
  sender in `MSC`... whichever property is distributed". Code confirms:
  `src/omnicore/sto.h:18` `TRANSFER_FEE_PER_OWNER = 1`;
  `src/omnicore/rules.cpp:68` registers type 3 against `MSC_STO_BLOCK`, set to
  `342650` at `rules.cpp:262`.
- Therefore the present-tense claims "every `MSC` use in item 4 is an option,
  never a requirement" and "every one of them optional" are false on the live
  tree. They directly contradict the PR's own line 36 first clause ("The one case
  where a sender must hold `MSC` is paying the Send-To-Owners burn in item 4")
  and the unchanged line 43 ("Proposed, not shipped... live rule above applies").
- "being removed" in the PR body overstates the record: it is a proposed,
  unshipped consensus change, not an in-progress removal in deployed rules. The
  "18 Dec 2026" maintainer-ruling date and "settled policy" attribution do not
  appear in the live tree or on the fetched Discussion #315 body (dated 15 Dec);
  the only other tree occurrence is the open, unmerged PR #446. The policy
  direction itself is evidenced by Discussion #315; the tense/scope is not.

**Required fix:** keep the current mandatory burn explicit and qualify
optionality as the policy direction / post-change state: e.g. "once the #315
miner-fee floor ships, every remaining `MSC` use is optional; today the live STO
burn is the one mandatory `MSC` touch." Restore "mostly optional" or add the
pending-removal qualifier to the STO bullet; cite the 18 Dec ruling or drop the
date if it is not recorded in the repo.

### 4. Shielded consensus pool force-exit status (`MASTERCOIN-SPEC.md:26`, `:162`) — FAIL

**Claim:** the approved direction is the consensus-enforced shielded pool for
Mastercoin-native assets; "Its force-exit core is now built and under adversarial
review (issue #306): holder-only exit from pre-positioned vaults, with
non-custodial ordering by anchored state roots. It remains off — no activation
height is set..." (line 26), and line 162 repeats "its force-exit core is built
and under adversarial review (issue #306), and it remains off, with no activation
height set."

**Evidence against:**
1. **Wrong pool.** The linked
   `doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md:74-82` defines the
   consensus-enforced pool's exit as ordinary `UNSHIELD`: "an unshield is an
   ordinary Mastercoin transaction. It needs no operator, has no timelock race and
   no expiry. This is the force-exit for Mastercoin-native assets." Its ordering
   is "Bitcoin block and transaction order" (`:70-72`), not anchored state roots.
   The pre-positioned-vault force-exit is the *federation / shielded BTC* pool
   force-exit: issue #306 comment of 16 Dec says for native assets the force-exit
   is the normal unshield, while #306's federation exit design "stays relevant
   for signet" and BTC bridge; PR #416's title is "feat(shielded): implement
   shielded BTC pool force-exit (issue #306)" and its `FORCE-EXIT.md` title is
   "Shielded BTC Pool Force-Exit — Complete Design (#306)". The vault/CLTV and
   `MSC1`-anchored ordering description therefore does not belong to the
   consensus-enforced native-asset pool.
2. **Not built on the live tree.** Live `main` has neither
   `doc/mastercoin/design/FORCE-EXIT.md` nor
   `rust/crates/mastercoin-shielded/src/force_exit.rs` (`Test-Path` both
   `False`). They exist only on the open, **draft**, unmerged PR #416 (`draft:
   true`, `state: open`, `merged: false`, 4 files / 2916 additions). An audit
   branch `origin/deepseek/416-force-exit-audit-20261218` exists, so "under
   adversarial review" is plausible, but "is now built" without "in draft PR
   #416, not merged" overstates main-tree state.
3. **Contradicts the documents it cites.** The same paragraph links
   `design/SHIELDED-CONSENSUS-POOL.md`, whose header and footer say "**DESIGN —
   not built, not activated, not audited**" (`:3`, `:172`), "Design only...
   Nothing in this document is implemented unless a line cites a file that exists
   on `main` today" (`:5-8`), and "the #306 force-exit design work on that
   [federation] pool" (`:41`). The PR-head `FORCE-EXIT.md` on PR #416 also still
   carries "**DESIGN — not built, not activated, not audited**" and its closing
   status: "Status until the chained implementation lands and independent review
   passes: the pool has no quorum-death exit, and no document may claim one beyond
   §11.3's boundary." Issue #306 (open) maintains "BitVM is not a candidate...
   BitVM is not the exit mechanism" and earlier status "no document may claim
   one" until independent review.

**Required fix:** do not claim the consensus-enforced pool's force-exit is
built. Either describe the design as still design-only (per the linked doc), or
state separately that PR #416 (open draft, unmerged) contains an implementation
of the *shielded BTC / federation* force-exit under review; remove the
pre-positioned-vault/anchored-state-root sentence from the consensus-enforced
native-asset pool description (its exit is ordinary unshield).

### 5. BitVM claim layer / DEFER (`MASTERCOIN-SPEC.md:210`) — FLAG

**Claim:** "evaluated as the claim layer for the consensus pool's guaranteed exit
(issue #306); verdict **DEFER** — four pieces are missing, including state-root
authentication for the light variant. The stock-Script force-exit design does not
depend on it."

**Evidence:**
- Substance matches `doc/mastercoin/design/FORCE-EXIT.md` §10.8 on the open PR
  #416 branch: "Track B verdict: DEFER" with four deciding missing pieces D1–D4,
  where D1 is "a specified, costed, adversary-reviewed way to authenticate an
  evolving spent-nullifier root to Bitcoin Script" (the B-lite/claim-leaf state
  root authentication); D2 CLTV/ladder parameters; D3 measured circuit; D4
  BitVM3-generation dispute economics. The design says the stock-Script Track A
  force-exit does not depend on the claim layer (optional claim leaf excluded
  until D1).
- But this material is **not on live `main`**; it is in open draft PR #416's
  `FORCE-EXIT.md`, and issue #306's open comments do not record the four-piece
  verdict (the latest 17 Dec comment mentions only "the deferred claim layer's
  blocker D1"). The 17 Dec maintainer scope comment explicitly says BitVM is not
  the quorum-death exit, only an evaluation track for the live-federation
  passive-refusal residue.
- "consensus pool's guaranteed exit" is therefore inaccurate/ambiguous: the
  evaluation is for the shielded BTC/federation pool's refusal edge, not the
  consensus-enforced native-asset pool's guaranteed unshield exit.

**Required fix:** cite PR #416 / `FORCE-EXIT.md` as the draft source (or move
the status only when that lands), and name the shielded BTC/federation exit
rather than "consensus pool's guaranteed exit".

### 6. Stage 0 oracle status (`MASTERCOIN-SPEC.md:234`) — FLAG / unverified on live tree

**Claim:** "(Status, 18 Dec 2026: the replay reached tip on 17 Dec 2026;
publication of the oracle is held pending resolution of a consensus-hash
divergence found in cross-check against the upstream maintainer's indexer
records, under active diagnosis.)"

**Evidence:**
- The "reached tip on 17 Dec 2026" half is supported by
  `doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md:63-67`: "a full reparse of
  the maintained build from genesis to tip completed on 17 Dec 2026 with zero
  consensus mismatches against the embedded checkpoints." The embedded mainnet
  checkpoints end at block `562708` (`src/omnicore/rules.cpp`,
  `CMainConsensusParams::GetCheckpoints`), so a divergence after the
  checkpoint range would not contradict that sentence — but PR #447 drops PR
  #446's "somewhere after the embedded-checkpoint range" qualifier.
- The divergence/publication-hold claim is **not recorded on live `main`**. It
  appears verbatim (with the after-checkpoint-range qualifier) only in the open,
  unmerged PR #446 diff (`doc/mastercoin/REVIVAL-ROADMAP.md`, branch
  `muse/roadmap-phase1-complete`, commit `d60f0b083b`). PR #447 cites no issue,
  log, or record for "upstream maintainer's indexer records"; a public GitHub
  search of live issues/PRs did not surface a source record other than #447
  itself.
- Other live docs still contradict the claimed current state: `README.md:25-27`
  and `:233-236` say Stage 0 replay is "in progress and not yet completed to
  chain tip" and "passed block 651,728 of 979,904 headers as of 12 Dec 2026";
  `doc/mastercoin/RELEASE-READINESS.md:56-67` marks 1.5 (replay to tip) and 1.6
  (checkpoints published) **open** based on that README;
  `doc/mastercoin/DISCUSSIONS-RFC-V2-SPEC.md:57` still says catch-up toward tip
  before publishing checkpoints. `FAST-SYNC-STATE-SNAPSHOT.md` says replay
  completed but was itself flagged in the docs-wave re-review (#426) for leaving
  README/RELEASE-READINESS stale.

**Required fix:** cite a public record/issue for the divergence (or land the
roadmap/README/RELEASE-READINESS updates together with a source), keep the
"after the embedded-checkpoint range" qualifier, and reconcile the stale live
docs before marking the oracle status current.

### 7. Docs-only scope, CI, links — PASS with citation-state notes

- **Scope:** `git diff --name-only main...origin/muse/spec-status-20261218`
  returns only `doc/mastercoin/MASTERCOIN-SPEC.md`; no `src/`, consensus, CI, or
  existing doc was modified. `git diff --check` is clean.
- **CI:** PR #447 head `f57d104c496fcba0fdc873e3bc6c871c7483683a` has 2/2
  successful check-runs (`build-and-test-qt`, `shielded-tests`), matching the
  self-audit comment.
- **Local paths/links introduced:** `[design/SHIELDED-CONSENSUS-POOL.md]` exists;
  `PRIVACY-FOUNDATION.md` §2.4.4 exists; `PRIVACY-FOUNDATION.md` §2.4, `PEG-DESIGN.md`
  §1/§4.2, `COMMERCE-PRIMITIVES.md` §1.5, `DAC-VOTING-DESIGN.md`,
  `REVIVAL-ROADMAP.md`, `FEATURE-GATES.md` exist (existing links unchanged).
- **Citation states checked:** PR #390 merged; PR #416 open draft/unmerged;
  PR #446 open/unmerged (PR #447 body's statement that the same optionality
  framing lands in `REVIVAL-ROADMAP.md` on PR #446 is true of the open PR diff,
  but it is not yet in live `main`); issue #306 open; issue #65 open; Discussion
  #315 exists on the org discussions page; PR #326 merged (proposed-not-shipped
  status). The "self-audit PASS" is the author's own and notes the independent
  verdict is still required — this file supplies that verdict (FAIL).

---

## Explicit flags / required changes before merge

1. **BLOCK:** `MASTERCOIN-SPEC.md:26` and `:162` — remove/correct the claim that
   the consensus-enforced native-asset pool's force-exit is "now built" from
   pre-positioned vaults with anchored-state-root ordering. That is the shielded
   BTC/federation #306 design, present only on open draft PR #416, not on
   `main`; the linked design still says "DESIGN — not built" and defines unshield
   as the native-asset force-exit.
2. **BLOCK:** `MASTERCOIN-SPEC.md:36-37` — do not state today that every MSC use
   in item 4 is optional; the live STO burn remains mandatory (rules.cpp:68,
   :262; sto.h:18; spec line 39 and unchanged line 43 say so). Qualify
   optionality as policy direction / after the #315 fee-floor consensus change.
   "Being removed" in the PR body should say proposed, not shipped.
3. **NEEDS SOURCE/RECONCILIATION:** `MASTERCOIN-SPEC.md:234` — Stage 0
   divergence claim is only in unmerged PR #446; no live-tree source/citation,
   and README/RELEASE-READINESS/DISCUSSIONS still record replay in progress and
   parity unconfirmed. Keep the after-checkpoint-range qualifier and cite the
   record.
4. **CORRECT ATTRIBUTION:** `MASTERCOIN-SPEC.md:210` — BitVM DEFER/D1–D4 is from
   draft PR #416 `FORCE-EXIT.md` §10.8 for the shielded BTC/federation
   passive-refusal edge, not "the consensus pool's guaranteed exit"; cite the
   draft/source or defer the status.
5. **Minor:** Stage naming split ("Stage 1 pinning" in PR/runbook/issue vs
   "Stage 0 (pinning)" in `PQB-USE-CASE.md:61`/`PQB-PROVIDER-GUIDE.md:60`) and
   QSB-SIGNET-MILESTONE-65's older Signet-pass wording are pre-existing; no
   change required from #447, but worth aligning later.

**Bottom line:** docs-only and the registry fix and QSB wording check out, but
the PR advertises "statuses current" while two changed status paragraphs are
inaccurate on the live tree (force-exit attribution/state and MSC optionality)
and a third (Stage 0 divergence) is unsupported by any live-tree record. FAIL
until corrected.
