# Delta re-verdict: PR #446 and PR #447 (corrected heads)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did not author PR #446 or PR #447).
- **Job:** `20261218-1758-deepseek-reverdict-446-447` (follow-up to verdicts 1655/1657 and delta PR #458).
- **Repository:** `mastercoin-MSC/mastercoin-core`.
- **Scope:** delta re-verification of the claims previously failed (and the maintainer-directed additions) against the new heads. Passed claims from the prior verdicts were not re-audited.
- **Heads reviewed (actual branch tips, matching the job file):**
  - PR #447 `muse/spec-status-20261218` at `36df865cd73a7bf6a475da001009c8b48bd61c3e`.
  - PR #446 `muse/roadmap-phase1-complete` at `19be0b3bd337160d44378df8fa3393e3b945dc40`.
- **Base:** `main` @ `d946f4422b` (includes the merged delta re-verdict PR #458).
- **CI:** check-runs on both actual heads are 2/2 `completed/success` (`build-and-test-qt`, `shielded-tests`).

## Verdicts

| PR | Head | Verdict | Summary |
|---|---|---|---|
| **#447** | `36df865cd7` | **PASS** | All four prior failed file claims and the On-distribution note verify, the STOV1/#315 ruling is reflected, and the PR title/body now match the corrected head. No blocking delta remains. |
| **#446** | `19be0b3bd3` | **PASS** | Registry/parser gap, Stage 0 citation, README/RELEASE-READINESS/DISCUSSIONS alignment, live-burn/STOV1 optionality, On-distribution note, reversible-sends wording and PR title/body all verify. No blocking delta remains. |

Residual non-blocking notes (do not change the PASSes):

- The historical Muse self-audit comments on both PRs still reference the original heads (`f57d104c49` / `d60f0b083b`) and the retracted "divergence diagnosis" wording. They are stale PR comments, not branch content or current PR descriptions; refreshing them is optional housekeeping.
- PR #446 still carries the same harmless wording nit noted before: `REVIVAL-ROADMAP.md:201-204` says `rules.h` carries 34 gate fields "(13 planned) until the F-1 parser fix lands". The field count stays 34; what changes with F-1 is the generated registry (33/12 -> 34/13).

## Commands run and output summaries

| Command / check | Output summary |
|---|---|
| `git rev-parse origin/muse/spec-status-20261218 origin/muse/roadmap-phase1-complete` | `36df865cd73a7bf6a475da001009c8b48bd61c3e`, `19be0b3bd337160d44378df8fa3393e3b945dc40` (exact job heads) |
| `git log --oneline main..origin/muse/spec-status-20261218` | 5 commits; tip `36df865cd7 docs(spec): layer the STOV1/#315 ruling onto the corrected optionality text` |
| `git log --oneline main..origin/muse/roadmap-phase1-complete` | 8 commits; tip `19be0b3bd3 docs(roadmap): layer the STOV1/#315 ruling onto the corrected text` |
| `git diff --name-only` / `--stat main...<branch>` | #447: `doc/mastercoin/MASTERCOIN-SPEC.md` only (+10/-6). #446: `README.md`, `doc/mastercoin/DISCUSSIONS-RFC-V2-SPEC.md`, `doc/mastercoin/RELEASE-READINESS.md`, `doc/mastercoin/REVIVAL-ROADMAP.md` (+74/-26). Docs-only. |
| `git diff --check main...<branch>` (both) | clean; exit 0 for both |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0); header: 33 gates, 19 active / 12 planned / 2 retired |
| `git show <branch>:doc/mastercoin/FEATURE-GATES.md` and `:src/omnicore/rules.h` | gate table includes `QSB_ID_V2_BLOCK`; `rules.h:196` has brace-initialized `int PEGGED_FEATURE_BLOCK{...}`; `doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md` records the parser miss and the 34-field / 13-planned true count |
| `git show <branch>:doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md` §2 | "a full reparse of the maintained build from genesis to tip completed on 17 Dec 2026 with zero consensus mismatches against the embedded checkpoints" |
| `git show <branch>:doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` | header "DESIGN - not built, not activated, not audited"; §2.3 defines native-asset exit as ordinary `UNSHIELD` (force-exit for Mastercoin-native assets) |
| `git ls-tree origin/muse/20261217-306-force-exit-build`; `git show <PR #416 branch>:doc/mastercoin/design/FORCE-EXIT.md` §10.8 | PR #416 branch carries `doc/mastercoin/design/FORCE-EXIT.md` and `rust/crates/mastercoin-shielded/src/force_exit.rs`; §10.8 verdict **DEFER** with four missing pieces D1-D4 (D1 state-root authentication) and "stock-Script ... does not depend on it" |
| `Test-Path doc/mastercoin/design/FORCE-EXIT.md`; `Test-Path rust/crates/mastercoin-shielded/src/force_exit.rs` | `False`; `False` on live `main` (PR #416 work is unmerged) |
| Public GitHub API: PR #416 | `state=open draft=True merged=False`, title `feat(shielded): implement shielded BTC pool force-exit (issue #306)`, base `main` |
| Public GitHub API: issues #449 / #425 | #449 body: oracle publication `held pending a consensus-hash cross-check` (closed 18 Dec as duplicative; mainnet sweep still chained to oracle publication). #425 maintainer comment (18 Dec): cross-checks "already in motion (asked of two independent node operators...)" |
| `git grep -n -E "651,728|catching up|Stage 0.*in progress|replay.*in progress|to tip in progress"` on #446 head | none in `README.md`, `RELEASE-READINESS.md`, `DISCUSSIONS-RFC-V2-SPEC.md`, `REVIVAL-ROADMAP.md`; remaining hits are historical audit/review documents quoting the old state, not current status lines |
| Public GitHub API: PR #446 and #447 metadata | Open, unmerged; titles/bodies now describe the corrected multi-file/file scope and no longer assert the retracted claims |
| Public GitHub raw: `mastercoin-MSC/why-mastercoin-matters` `WHY-IT-MATTERS.md` §8 | Matches both On-distribution notes, apart from punctuation/formatting |
| Public GitHub API: check-runs on both new head SHAs | 2/2 `completed/success` each (`build-and-test-qt`, `shielded-tests`) |

## PR #447 - per-claim delta

| Prior failed claim | Current head evidence | Result |
|---|---|---|
| **Force-exit attribution** (`VERDICT-447` finding 1) | `MASTERCOIN-SPEC.md:26` and `:164` now say the consensus-enforced pool is design-only, not built/activated, and its native-asset exit is the ordinary unshield. Separately, the shielded BTC / federation pool's force-exit (issue #306) is `designed and in draft PR #416 (unmerged, not on main) under adversarial review`. Matches `design/SHIELDED-CONSENSUS-POOL.md` (design-only; §2.3 ordinary unshield) and PR #416 (open draft, unmerged, carries `FORCE-EXIT.md` + `force_exit.rs`). Live `main` has neither file. | **PASS** |
| **MSC optionality / live burn / STOV1 ruling** (`VERDICT-447` finding 2) | `MASTERCOIN-SPEC.md:36` names the live Send-To-Owners burn as the one mandatory case today, states the 18 Dec 2026 maintainer ruling that the Discussion #315 change ships with the STOV1 activation, that STOV1's fee is the miner-fee floor, and that the burn ends at that activation; until then the burn remains live and is the only requirement. Optionality is stated as `the maintainer's stated policy direction going forward`. `:39` restores the exception in the item-4 heading. `:43` remains `Proposed, not shipped ... until then, the live rule above applies.` | **PASS** |
| **BitVM DEFER attribution** (`VERDICT-447` finding 4) | `MASTERCOIN-SPEC.md:212` attributes the DEFER to the shielded BTC / federation pool's force-exit (issue #306), cites draft PR #416's `FORCE-EXIT.md` §10.8, notes it is not on `main`, records four missing pieces including state-root authentication, and says the stock-Script design does not depend on it. Matches PR #416 §10.8 D1-D4. | **PASS** |
| **Stage 0 status citation** (`VERDICT-447` finding 3) | `MASTERCOIN-SPEC.md:236` cites `design/FAST-SYNC-STATE-SNAPSHOT.md` §2 for the full reparse to tip on 17 Dec 2026 with zero mismatches against embedded checkpoints; oracle publication held pending consensus-hash cross-check (issue #449), cross-check in motion (issue #425). Matches the in-tree record and public issues. Unsupported divergence narrative is gone. | **PASS** |
| **On distribution note** (maintainer addition) | `MASTERCOIN-SPEC.md:38` matches `why-mastercoin-matters/WHY-IT-MATTERS.md` §8 apart from typography. Reads as adopted policy (`takes no position`, `promises nothing to holders`) with a conditional gift statement (`Any distribution ... would be a gift in the plain sense: no toll, no pitch, no promised return`), not a present-tense mechanism or promised program. | **PASS** |
| **PR title/body** (`VERDICT-447` required fix 2) | Title is `docs(spec): MSC optionality as policy direction; statuses current (18 Dec 2026)`. Body states policy direction with live v0 burn until the #315 change ships/activates, correct force-exit attribution, BitVM DEFER attribution, Stage 0 citation/status, and the On-distribution note; no retracted claims remain. Only the historical self-audit comment is stale (non-blocking). | **PASS** |

### Required for PR #447 PASS

None.

## PR #446 - per-claim delta

| Prior failed claim | Current head evidence | Result |
|---|---|---|
| **Gate inventory / parser gap** (`VERDICT-446` F3) | `REVIVAL-ROADMAP.md:196-204` states all 33 gates in the generated registry (19 active, 12 planned, 2 retired, 0 undecided/unparsed), names the parser miss of `PEGGED_FEATURE_BLOCK` (`FEATURE-GATE-PARSER-FIX-SPEC.md`), and gives `rules.h` 34 gate fields / 13 planned. `:209-215` planned list includes `QSB_ID_V2_BLOCK`. `feature_gate_inventory.py --check` passes on 33 gates; `rules.h:196` is the brace-initialized 34th field. Wording nit on "until the F-1 parser fix lands" is non-blocking. | **PASS** |
| **Stage 0 citation** (`VERDICT-446` F4) | `REVIVAL-ROADMAP.md:175-181` cites `design/FAST-SYNC-STATE-SNAPSHOT.md` §2 for the 17 Dec 2026 reparse to tip with zero mismatches against embedded checkpoints, then issue #449 (publication held pending cross-check) and issue #425 (cross-check in motion). Divergence/upstream-indexer/parser-caught-up narrative removed. | **PASS** |
| **README / RELEASE-READINESS Stage 0 alignment** (`VERDICT-446` F4) | `README.md:25-28` says replay reached chain tip 17 Dec 2026 and oracle is not yet published; `:47` says replay reached chain tip 17 Dec 2026 with oracle publication held pending cross-check; `:234-238` says the same and cites #449/#425. `RELEASE-READINESS.md:56-66` is aligned (replay complete; oracle publication open; cites FAST-SYNC §2, #449, #425). `DISCUSSIONS-RFC-V2-SPEC.md:57` was also corrected. No stale current Stage 0 status line remains in these files. | **PASS** |
| **MSC optionality live-burn + STOV1 ruling** (`VERDICT-446` F2/F7) | `REVIVAL-ROADMAP.md:86-95` marks the STO burn live at 342650, the one remaining mandatory MSC hold, states the 18 Dec 2026 maintainer ruling that the #315 change (Bitcoin miner-fee floor) ships with STOV1 activation, and that the v0 burn remains live until it ships/activates. `:132-139` restates optionality as the maintainer's forward policy, not a description of live rules, with the burn remaining mandatory until #315 ships/activates. | **PASS** |
| **Reversible-sends unsourced ruling** (`VERDICT-446` F5) | `REVIVAL-ROADMAP.md:293-296` now says only `Implementation is currently parked.`; the unsourced 17 Dec 2026 ruling/date/#65 wording is removed. | **PASS** |
| **On distribution note** (maintainer addition) | `REVIVAL-ROADMAP.md:140-147` matches `WHY-IT-MATTERS.md` §8 apart from formatting and reads as adopted policy, not a mechanism or promised program. The appended fixed-supply/preference sentence is qualified by `once that change is live`, so it is conditional on the #315/STOV1 change, not a present-tense promise. | **PASS** |
| **PR title/body** (`VERDICT-446` F1 / PR #458 blocker) | Title is `docs: Phase 1 complete; Stage 0, gate inventory and MSC statuses aligned (18 Dec 2026)`. Body describes the four-file docs-only scope, Phase 1 completion, Stage 0 oracle hold, 33-gate registry with parser gap, MSC optionality/On-distribution, and parked reversible sends; the false `No other phase statuses are changed.` sentence is gone. Only the historical self-audit comment is stale (non-blocking). | **PASS** |

### Required for PR #446 PASS

None.

## Comment-ready one-line verdicts

- **PR #446:** Delta re-verdict (DeepSeek, head `19be0b3bd3`): **PASS** - the 33-gate registry/parser gap, Stage 0 FAST-SYNC §2 citation, README/RELEASE-READINESS/DISCUSSIONS alignment, live-burn/STOV1 optionality, On-distribution policy note, and corrected PR title/body all verify against the head; no blocking delta remains.
- **PR #447:** Delta re-verdict (DeepSeek, head `36df865cd7`): **PASS** - force-exit attribution (PR #416 draft for the shielded BTC/federation pool; consensus pool design-only), MSC optionality with live burn and STOV1/#315 ruling, BitVM DEFER attribution, Stage 0 FAST-SYNC §2 citation, On-distribution policy note, and corrected PR title/body all verify against the head; no blocking delta remains.

Per lane rules, GitHub is unauthenticated and this run makes no comments or PR writes; the two lines above are supplied for the runner to post and for the draft PR.

## Limits

- Docs/status delta review only; no build, functional suite, or chain replay was run (CI check-runs on both actual heads are green).
- Public GitHub API/raw reads only; no `gh`, no credentials. PR #389 / branch `audit/cohesion-384` were not read.
- No PR branch was edited; this file is the only workspace change.
