# Delta re-verdict: PR #446 and PR #447 (corrected heads)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did not author PR #446 or PR #447).
- **Job:** `20261218-1758-deepseek-reverdict-446-447`.
- **Repository:** `mastercoin-MSC/mastercoin-core`.
- **Scope:** delta re-verification of ONLY the failed claims from `VERDICT-446.md` and `VERDICT-447.md`, plus the maintainer-directed **On distribution** note added to both heads. Passed claims from the prior verdicts were not re-audited.
- **Heads reviewed (actual branch tips, one commit ahead of the commits named in the job file):**
  - PR #447 `muse/spec-status-20261218` at `b943841333e52bc0011227311ed10083071da3a1` (job named `adb2b8fee3`; distribution note is `adb2b8fee3`, later correction is `b943841333`).
  - PR #446 `muse/roadmap-phase1-complete` at `526d2dea5dd7aec0026bda1aff648c6d38046cb9` (job named `8c8722d61a`; distribution note is `8c8722d61a`, later correction is `526d2dea5d`).
  - Both actual heads have 2/2 successful check-runs (`build-and-test-qt`, `shielded-tests`), checked via the public GitHub API.
- **Base:** `main` @ `606f88d2edb28b3f6a912ea8ef073a827cd16001`; merge-base for both branches is `a211f3d6de042027e569eaa41599eda4114798a8`.

## Verdicts

| PR | Head | Verdict | Remaining blocker |
|---|---|---|---|
| **#447** | `b943841333` | **FAIL** | All four corrected file claims and the distribution note pass, but the PR **title and description still assert the retracted claims** (`optionality settled`, `every MSC use is an option`, burn `being removed`, force-exit `built`, `divergence diagnosis`). The prior verdict explicitly required the body to say proposed/not shipped. |
| **#446** | `526d2dea5d` | **FAIL** | Registry/parser-gap, Stage 0 citation, optionality live-burn and distribution-note corrections pass, but the claim that the Stage 0 statuses are aligned is not met: `README.md:47` still says `Built (Stage 0 mainnet replay to tip in progress)`, contradicting the same file's `:25-28` / `:234-238` and `RELEASE-READINESS.md:56-66`; `DISCUSSIONS-RFC-V2-SPEC.md:57` still says `catching up past block 651,728`. The PR description also still falsely says `No other phase statuses are changed.` |

## Commands run and output summaries

| Command / check | Output summary |
|---|---|
| `git log --oneline main..origin/muse/spec-status-20261218` | 4 commits; head `b943841333` `docs(spec): correct force-exit, optionality and Stage 0 claims to the record` |
| `git log --oneline main..origin/muse/roadmap-phase1-complete` | 6 commits; head `526d2dea5d` `docs: soften #446 status claims to the public record` |
| `git diff --name-only main...origin/muse/spec-status-20261218` | `doc/mastercoin/MASTERCOIN-SPEC.md` only (+10/-6) |
| `git diff --name-only main...origin/muse/roadmap-phase1-complete` | `README.md`, `doc/mastercoin/RELEASE-READINESS.md`, `doc/mastercoin/REVIVAL-ROADMAP.md` (+69/-24) |
| `git diff --check` on both branch diffs | clean; exit 0 |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0); registry header: 19 active, 12 planned, 2 retired |
| `git show origin/muse/roadmap-phase1-complete:doc/mastercoin/REVIVAL-ROADMAP.md` | 33-gate registry, `QSB_ID_V2_BLOCK` in planned list, `PEGGED_FEATURE_BLOCK` F-1 parser gap named, `rules.h` 34 fields / 13 planned |
| `git grep` on branch head for `PEGGED_FEATURE_BLOCK`, `QSB_ID_V2_BLOCK`, `FEATURE_SAVINGS`, `FEATURE_RATELIMIT`, `FEATURE_VOTING` in `src/omnicore/rules.h` | `PEGGED_FEATURE_BLOCK` brace-init at `:196`; `QSB_ID_V2_BLOCK` at `:142`; the three spec-only features have no gate constant in `rules.h` |
| `git show` on `origin/muse/20261217-306-force-exit-build` (PR #416 branch) for `FORCE-EXIT.md` §10.8 | Track B verdict **DEFER**; missing pieces D1 (state-root authentication), D2 CLTV/ladder parameters, D3 measured circuit, D4 dispute economics; stock-Script Track A does not depend on it |
| `Test-Path doc/mastercoin/design/FORCE-EXIT.md`; `Test-Path rust/crates/mastercoin-shielded/src/force_exit.rs` on local `main` | `False`; `False` (PR #416 files exist only on the open draft branch) |
| `git grep` for `651,728`, `in progress`, `Stage 0` on #446 head | `README.md:47` still says `Stage 0 mainnet replay to tip in progress`; `DISCUSSIONS-RFC-V2-SPEC.md:57` still says `catching up past block 651,728`; README top/bottom and `RELEASE-READINESS.md:56-66` updated |
| Public GitHub API: PR #446 and #447 metadata | Open, unmerged; actual head SHAs as above; both PR bodies/titles unchanged from the original reviews and stale against the corrected heads |
| Public GitHub API: issues #449 and #425 | #449 body: oracle publication `held pending a consensus-hash cross-check`; #425 maintainer comment (18 Dec): cross-checks `already in motion` |
| Public GitHub API raw: `mastercoin-MSC/why-mastercoin-matters` `WHY-IT-MATTERS.md` §8 | Matches both added **On distribution** notes (em-dash vs hyphen only) |
| Public GitHub API: check-runs on both actual heads | 2/2 `completed/success` each (`build-and-test-qt`, `shielded-tests`) |

## PR #447 — per-claim delta

| Prior failed claim | Current head evidence | Result |
|---|---|---|
| **Force-exit attribution** (`VERDICT-447` finding 1) | `MASTERCOIN-SPEC.md:26` and `:164` now say the consensus-enforced pool is design-only, not built/activated, and its native-asset exit is the ordinary unshield; separately the shielded BTC / federation pool's force-exit (issue #306) is `designed and in draft PR #416 (unmerged, not on main) under adversarial review`. `design/SHIELDED-CONSENSUS-POOL.md:80-82` defines native-asset exit as ordinary unshield; `:3`/`:172` say not built. Live `main` has no `FORCE-EXIT.md` / `force_exit.rs`; PR #416 branch carries both plus implementation and red-team tests. | **PASS** |
| **MSC optionality / live burn** (`VERDICT-447` finding 2) | `MASTERCOIN-SPEC.md:36` makes the live Send-To-Owners burn the one mandatory MSC case, labels Discussion #315 `proposed, not shipped`, says the burn remains live until the change ships and activates, and calls optionality `the maintainer's stated policy direction going forward`; `:39` restores the exception in the item-4 heading (`every job below is optional except the live Send-To-Owners burn`). The unchanged `:43` still says `Proposed, not shipped... until then, the live rule above applies.` | **PASS** |
| **BitVM DEFER attribution** (`VERDICT-447` finding 4) | `MASTERCOIN-SPEC.md:212` attributes DEFER to the shielded BTC / federation pool's force-exit (issue #306), cites draft PR #416's design record `FORCE-EXIT.md` §10.8, notes it is not on `main`, lists four missing pieces including state-root authentication, and says the stock-Script design does not depend on it. Matches PR #416 branch §10.8 D1-D4. | **PASS** |
| **Stage 0 status** (`VERDICT-447` finding 3) | `MASTERCOIN-SPEC.md:236` cites `design/FAST-SYNC-STATE-SNAPSHOT.md` §2 for the full reparse to tip on 17 Dec 2026 with zero mismatches against embedded checkpoints; publication held pending a consensus-hash cross-check (issue #449), cross-check in motion (issue #425). Both issues say exactly that. Unsupported upstream-indexer divergence narrative removed. | **PASS** |
| **On distribution note** (new requirement) | `MASTERCOIN-SPEC.md:38` matches `why-mastercoin-matters/WHY-IT-MATTERS.md` §8 verbatim apart from punctuation. Reads as adopted policy (`takes no position`, `promises nothing to holders`) and a conditional gift statement (`Any distribution ... would be a gift in the plain sense: no toll, no pitch, no promised return`), not a present-tense mechanism or promised program. | **PASS** |
| **PR title/body** (`VERDICT-447` required fix 2; original body claim) | Title remains `docs(spec): MSC optionality settled; statuses current (18 Dec 2026)`. Body still says `every MSC use is an option, never a requirement`, burn `is being removed under Discussion #315`, `force-exit core built`, and `oracle publication held pending the consensus-hash divergence diagnosis` — each retracted/qualified by the corrected head. Self-audit comment is also stale (old head `f57d104c49`, single file +8/-6). | **FAIL** |

### Required for PR #447 PASS

Update the PR title and description to match the corrected head: optionality is forward policy direction (Discussion #315 proposed, not shipped) with the live STO burn mandatory until it ships/activates; force-exit is draft PR #416's shielded BTC / federation pool work (unmerged, not on `main`); Stage 0 publication is held pending the #449/#425 cross-check, not a divergence diagnosis. Optionally refresh the stale self-audit comment.

## PR #446 — per-claim delta

| Prior failed claim | Current head evidence | Result |
|---|---|---|
| **Gate inventory / parser gap** (`VERDICT-446` F3) | `REVIVAL-ROADMAP.md:196-201` states `all 33 gates in the generated registry (19 active, 12 planned, 2 retired, 0 undecided/unparsed)`, names the parser miss of `PEGGED_FEATURE_BLOCK` (`FEATURE-GATE-PARSER-FIX-SPEC.md` F-1), and gives `rules.h` 34 gate fields / 13 planned. `:209-215` planned list now includes `QSB_ID_V2_BLOCK`; 33-gate `--check` passes. `FEATURE_SAVINGS`/`FEATURE_RATELIMIT`/`FEATURE_VOTING` are spec-only with no gate constant in `rules.h`. Non-blocking wording nit: "rules.h carries 34 gate fields ... until the F-1 parser fix lands" reads as if the 34-field count changes after the fix; the field count stays 34 and the generated registry becomes 34/13. | **PASS** (nit only) |
| **Stage 0 citation** (`VERDICT-446` F4) | `REVIVAL-ROADMAP.md:172-181` cites `design/FAST-SYNC-STATE-SNAPSHOT.md` §2 for the 17 Dec 2026 reparse to tip with zero mismatch against embedded checkpoints, then issue #449 (publication held pending consensus-hash cross-check) and issue #425 (cross-check in motion). Unsupported divergence/upstream-indexer narrative removed here, in README and in RELEASE-READINESS. | **PASS** |
| **README / RELEASE-READINESS Stage 0 alignment** (`VERDICT-446` F4) | `RELEASE-READINESS.md:56-66` is aligned (1.5 replay complete / oracle publication open, cites FAST-SYNC §2, #449, #425). `README.md:25-28` and `:234-238` align, but `README.md:47` still says `Built (Stage 0 mainnet replay to tip in progress)`, contradicting the same file. `DISCUSSIONS-RFC-V2-SPEC.md:57` also still says `catching up past block 651,728 toward tip`. | **FAIL — partial** |
| **MSC optionality live-burn exception** (`VERDICT-446` F2/F7) | `REVIVAL-ROADMAP.md:86-95` marks the STO burn live at 342650, the one remaining mandatory MSC hold, with #315 proposed, not shipped; `:132-139` restates optionality as the maintainer's forward policy, explicitly not a description of live rules, with the STO burn remaining a live MSC requirement until #315 ships and activates; `:146-147` qualifies preference "once that change is live." | **PASS** |
| **Reversible-sends unsourced ruling** (`VERDICT-446` F5) | `REVIVAL-ROADMAP.md:293-296` now says only `Implementation is currently parked.`; the unsourced 17 Dec 2026 ruling/date/#65 wording is removed. | **PASS** |
| **On distribution note** (new requirement) | `REVIVAL-ROADMAP.md:140-147` matches `WHY-IT-MATTERS.md` §8 and reads as adopted policy, not a mechanism or promised program. The appended fixed-supply/preference sentence is qualified by `once that change is live` (the #315 change). | **PASS** |
| **PR description / title** (`VERDICT-446` F1) | Body still says `No other phase statuses are changed.` while the head changes `README.md`, `RELEASE-READINESS.md`, Phase 0 items 1-2, Phase 3 heading/item 8/11 and the MSC section; title still covers only Phase 1. Self-audit comment is stale (`single file ... +28/-8`, old head `d60f0b083b`). | **FAIL** |

### Required for PR #446 PASS

1. Update the README Stage 0 status at `README.md:47` (and ideally the stale `DISCUSSIONS-RFC-V2-SPEC.md:57`) so the tree no longer says replay is in progress / catching up past 651,728.
2. Update the PR title/body to describe the actual multi-file scope and the post-review corrections; refresh the stale self-audit comment.
3. Optional wording fix for the F-1 sentence so it says the generated registry under-counts 33 until the parser fix, while `rules.h` already carries 34 gate fields.

## Comment-ready one-line verdicts

- **PR #446:** Delta re-verdict (DeepSeek, head `526d2dea5d`): **FAIL** — registry/QSB/parser-gap, Stage 0 citation, optionality live-burn and distribution-note corrections verify, but `README.md:47` still says Stage 0 replay to tip is in progress (and `DISCUSSIONS-RFC-V2-SPEC.md:57` still says catching up past block 651,728), so README/RELEASE-READINESS are not aligned, and the PR body still falsely says "No other phase statuses are changed."
- **PR #447:** Delta re-verdict (DeepSeek, head `b943841333`): **FAIL** — the four corrected file claims (force-exit attribution, MSC optionality with live STO burn, BitVM DEFER attribution, Stage 0 citation) and the On-distribution policy note verify, but the PR title/body still assert the retracted claims ("optionality settled", every use optional, burn "being removed", force-exit "built", "divergence diagnosis"); update the description to match the corrected head.

Per lane rules, GitHub is unauthenticated and no comments/PR writes are made by this run; the two lines above are supplied for the runner to post.

## Limits

- Docs/status delta review only; no build, functional suite, or chain replay was run (CI check-runs on both actual heads are green).
- Public GitHub API/raw reads only; no `gh`, no credentials. PR #389 / branch `audit/cohesion-384` were not read.
- No PR branch was edited; this file is the only change in the workspace.
