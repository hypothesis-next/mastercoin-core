# Retro-audit: PRs merged into main on 19 Dec 2026 (no-stone-unturned tail)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`; independent pass, did not author any PR below).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/retro-audit-20261219`.
- **Job:** `20261219-1050-deepseek-retro-audit-1219`.
- **Scope:** PRs with `merged_at` on `2026-12-19` and `base.ref == main`, minus (a) DeepSeek lane deliverables and verdict reports themselves, (b) anything a dedicated audit/verdict job already examined at the merged head, and (c) the Core 32.1 port base (maintainer ruling).
- **Method:** enumerated closed PRs from the public GitHub REST API (unauthenticated HTTPS; `gh` is not available in this environment), determined each PR's `base.ref` and `merge_commit_sha`, checked reachability from `origin/main` and first-parent ancestry, then read the in-scope merged diff (`git diff <merge>^1 <merge>`). Rust/C++ findings are static-inspection only: no Rust toolchain or built `omnicored` binary is present here, so the Rust and functional suites were not executed; Python syntax of the in-scope test file was validated with `ast`.
- **Lineage:** independent of the dedicated audit/verdict jobs referenced below (`#432`, `#460`, `#465`, `#469`, `#475`).

## Enumeration result

`list_pull_requests` (state closed, `sort=updated`, `direction=desc`, pages 1–2) yields exactly
**9** PRs with `merged_at` on `2026-12-19`; page 2 contains none. All nine report `base.ref == main`.

| PR | Merged (UTC) | Title | Head |
|---|---|---|---|
| #465 | 00:50:49 | docs: independent verdict on PR #459 | `deepseek/verdict-459` |
| #469 | 01:20:54 | docs: delta re-verdict on PR #459 | `deepseek/reverdict-459` |
| #459 | 01:21:09 | docs(contributing): the culture | `muse/culture-contributing` |
| #474 | 07:50:44 | deepseek: retro-audit of 18 Dec 2026 merges | `deepseek/retro-audit-20261218` |
| #340 | 08:34:30 | mastercoin-wire: shielded v3 settlement layer (#271) | `muse/20261215-0829-271-v3-settlement` |
| #493 | 10:20:27 | Verify the #384 cohesion-audit findings against current main | `deepseek/384-drift-sweep` |
| #416 | 10:27:46 | feat(shielded): implement shielded BTC pool force-exit (#306) | `muse/20261217-306-force-exit-build` |
| #383 | 10:27:48 | docs: complete shielded BTC pool force-exit design (#306) | `design/306-force-exit-complete` |
| #499 | 13:50:52 | test: omni_crowdsale.py regtest suite for Type 51 & 53 crowdsales (#247) | `muse/20261219-0827-247-crowdsale-regtest` |

## Final in-scope list

| PR | Merged (UTC) | Base | Title |
|---|---|---|---|
| #499 | 13:50:52 | `main` | test: omni_crowdsale.py regtest suite for Type 51 & 53 crowdsales (#247) |

Exactly one PR is in scope. The other eight are excluded below; one of them (#383) is flagged
as a stacked/transitive merge.

## What excluded each out-of-scope PR

### DeepSeek lane deliverables / verdict reports (excluded by the job)

- **#465** (`docs: independent verdict on PR #459`, head `deepseek/verdict-459`) and
  **#469** (`docs: delta re-verdict on PR #459`, head `deepseek/reverdict-459`) are the two
  verdict reports on #459. Excluded as verdict reports themselves.
- **#474** (`deepseek: retro-audit of 18 Dec 2026 merges`, head `deepseek/retro-audit-20261218`)
  is the prior retro-audit deliverable (`RETRO-AUDIT-20261218-MERGES.md`). Excluded as a lane deliverable.
- **#493** (`Verify the #384 cohesion-audit findings against current main`, head
  `deepseek/384-drift-sweep`) is the DeepSeek drift-sweep deliverable (job
  `20261219-0503-deepseek-384-drift-sweep`). Excluded as a lane deliverable.

### #459 — examined at the merged head by its dedicated verdict + reverdict

`#459` (`docs(contributing): the culture`, `CONTRIBUTING.md` only) was the *subject* of the two
dedicated verdict jobs. I verified the final delta re-verdict examined the exact merged head:

- `#459` merge `5af24e0192` second parent = `e6ceab8313`.
- `REVERDICT-459.md` (the #469 deliverable) reviews head `e6ceab8313261aa3737e37c6e721f5e955c399a2`
  and records **PASS** on both required fixes; its `Check 3` confirms the head-vs-`c9c8c3b3c0`
  delta is `CONTRIBUTING.md` only.

Because a dedicated verdict job examined #459's exact merged head and PASSed it, #459 is excluded.

### #340 — covered by job 20261218-1830's fix-audit at the merged head

`#340` (shielded v3 settlement) was audited by the dedicated fix-audit `#460`
(`deepseek: independent audit of the PR #340 settlement fix`, head
`deepseek/340-fix-audit-20261218-r2`, job `20261218-1830`). Cross-check of the merged head:

- `#340` merge `ba4258bc23` second parent = `d040d28844`.
- The branch tip `d040d28844` is the merge of `#378` (the `test/340-settlement-adversarial`
  tests) on top of the fix commit `3132375cfb` ("mastercoin-wire: fix shielded v3 settlement
  review findings (PR #340)"); both `3132375cfb` and `617c601d0e` are ancestors of `d040d28844`
  (`git merge-base --is-ancestor` → exit 0 for both).
- The head has not moved since `2026-12-16T22:31:54-05:00` (no commits after `d040d28844`).

The fix-audit examined this exact merged head, so #340 is excluded.

### #416 — covered by job 20261219-0255's re-audit at the fixed head

`#416` (shielded BTC pool force-exit) was re-audited by the dedicated re-audit `#475`
(`deepseek: re-audit of PR #416 force-exit at the fixed head`, head `deepseek/416-reaudit-20261219`,
job `20261219-0255`), following the first audit `#432`. Cross-check of the merged head against the
fixed head:

- The fixed head is `c8ffc66d40` ("fix(shielded): verified import, per-note exit uniqueness, sealed
  vault construction (#306)"), confirmed by the Muse QA re-run `#485` which names "on #416 head
  `c8ffc66`".
- `#416` merge `2a709dd0b9` second parent = `5ecd32d342` ("Merge branch 'main' into
  muse/20261217-306-force-exit-build"). The six files #416 introduces —
  `doc/mastercoin/design/FORCE-EXIT.md`, `rust/crates/mastercoin-shielded/src/force_exit.rs`,
  `rust/crates/mastercoin-shielded/src/lib.rs`, and the three test files
  `rust/crates/mastercoin-shielded/tests/{qa_findings_fix,qa_round2_fix,redteam_trio}.rs` — are
  byte-identical between `c8ffc66d40` and `5ecd32d342` (`git diff --stat c8ffc66d40 5ecd32d342`
  for those paths is empty; the only differences between the two are the older-main files the
  branch was rebased onto).

The re-audit examined the fixed head, and the merged content is byte-identical to it, so #416 is
excluded.

### #383 — stacked/transitive merge, absorbed by #416 (flag)

`#383` (`docs: complete shielded BTC pool force-exit design (#306)`, head
`design/306-force-exit-complete`) reports `base=main`, but it was **never merged into `main` on its
own**. Evidence:

- `#383`'s `merge_commit_sha` is `743754a0ba`, which is a **linear** commit (single parent
  `1433e080f0`), not a merge commit, and `743754a0ba` does **not** appear on `main`'s first-parent
  history (the first-parent merges for 19 Dec are only #465, #469, #459, #474, #340, #493, #416,
  #499).
- The #416 feature branch was built directly on top of #383's head: `be30321997` (the #416
  `feat(shielded)` commit) has parent `743754a0ba`, and `743754a0ba`'s parent is `1433e080f0`
  ("docs: complete shielded BTC pool force-exit design (#306)").
- `743754a0ba` reaches `main` only through the #416 merge (`git merge-base --is-ancestor 743754a0ba
  5ecd32d342` → exit 0); GitHub recorded #383 "merged" at 10:27:48Z — two seconds after #416
  (10:27:46Z) — as the auto-close of a PR whose head became reachable when #416 landed.

In effect #383 is the docs-only leg of #416: its content (`doc/mastercoin/design/FORCE-EXIT.md`) is
a strict subset of #416's merged diff (`A doc/mastercoin/design/FORCE-EXIT.md`, 1267 insertions in
the #416 merge). It is therefore covered by #416's dedicated audit/re-audit (#432, #475) and is
excluded, but the stacking is flagged here the way the 1218 audit flagged #456/#394 (with the
difference that #383's API `base` is `main`; the non-direct merge is only visible from the
first-parent history).

### Candidates named at filing time that did not merge on 19 Dec

- **#443** (Freeze manifest for the Core 32.1 port): `state=open`, `base=port/core-v32.1` — not
  merged. In any case it is the Core 32.1 port base, excluded by maintainer ruling.
- **Stage 4 work**: no 19-Dec merge among the nine enumerated PRs corresponds to Stage 4. Nothing
  to audit.
- **Core 32.1 port base**: excluded by maintainer ruling (stays under the port differential).

## Commands run

| Command / check | Output summary |
|---|---|
| `Invoke-RestMethod ".../pulls?state=closed&sort=updated&direction=desc&per_page=100"` (pages 1–2) | 100 + 100 closed PRs; 9 with `merged_at` on 2026-12-19 (page 1); page 2 = 0 |
| per-PR API `pulls/{443,383,416,475,460,340}` | `base.ref`, `merge_commit_sha`, `state`, `head` for coverage cross-check |
| `git log --first-parent --oneline main` | first-parent 19-Dec merges: #499, #416, #493, #340, #474, #459, #469, #465 — **no #383** |
| `git merge-base --is-ancestor 743754a0ba main` / `… 5ecd32d342` | exit 0 both → #383 head reaches main only via #416 |
| `git show -s --format=%P 743754a0ba` | single parent `1433e080f0` → linear commit, not a merge |
| `git show -s --format=%P` for `5af24e0192`/`ba4258bc23`/`2a709dd0b9`/`ce408c97db` | merged heads: #459 `e6ceab8313`; #340 `d040d28844`; #416 `5ecd32d342`; #499 `7a94ec6365` |
| `git merge-base --is-ancestor 3132375cfb d040d28844`; `… 617c601d0e d040d28844` | exit 0 both → #340 fix + adversarial tests are in the merged head |
| `git diff --stat c8ffc66d40 5ecd32d342 -- <force-exit paths>` | empty → #416 force-exit files byte-identical fixed head vs merged head |
| `git diff --stat 2a709dd0b9^1 2a709dd0b9` | 6 files, +3906 (FORCE-EXIT.md, force_exit.rs, lib.rs, 3 test files) |
| `git diff ce408c97db^1 ce408c97db -- test/functional/omni_crowdsale.py` | 1 file, +155/−14 (reviewed below) |
| `python -c "ast.parse(...)"` on `test/functional/omni_crowdsale.py` | syntax OK |
| `git grep -n omni_crowdsale test/functional/test_runner.py` | registered at `test_runner.py:378` (BASE_SCRIPTS) |
| Read `src/omnicore/sp.cpp:200-339,417-467`, `tx.cpp:1545-1599,2520-2650`, `rpc.cpp:1616-1846`, `rpcrequirements.cpp:120-170`, `rpctx.cpp:1089-1164,1480-1532` | consensus/RPC semantics cross-check for the #499 assertions |

---

# Findings

Severity: critical / high / medium / low. Each finding is **CONFIRMED** (failure path traced in
code) or **LEAD** (plausible, needs reproduction). False positives are labelled, not dropped.

## #499 — test: omni_crowdsale.py regtest suite for Type 51 & 53 crowdsales (#247)

Merge `ce408c97db` (`main`), single commit `7a94ec6365`, one file
`test/functional/omni_crowdsale.py` (+155/−14). The change extends the existing #361 test (already
registered in `test_runner.py:378`) with: a Type-51-creation negative path, on-chain rejection of a
second active crowdsale, cumulative multi-participant issuer-bonus totals, a pinned-time early-bird
(50 %/week) participation, and a deadline-expiry (`eraseExpiredCrowdsale`) lifecycle including
post-expiry no-mint. I traced every new assertion against the consensus/RPC code.

**No defect found.** Verification by assertion group:

- **RPC error codes match.** `-8 "Property identifier does not exist"` is `RequireExistingProperty`
  (`rpcrequirements.cpp:49`, called from `omni_sendissuancecrowdsale` at `rpctx.cpp:1139`);
  `-3 "Property identifier does not refer to an active crowdsale"` is `RequireActiveCrowdsale`
  (`rpcrequirements.cpp:135`); `-3 "Sender is not authorized to manage the property"` is
  `RequireTokenIssuer` (`rpcrequirements.cpp:168`). The close-RPC check order
  (`rpctx.cpp:1504-1508`: existing → crowdsale → active → issuer) makes the non-issuer close fail
  on "not authorized" while the double-close and post-expiry close fail on "not … active", exactly
  as the test asserts.
- **Second-active-crowdsale rejection is on-chain.** `omni_sendissuancecrowdsale` performs no
  active-crowdsale guard at the RPC layer (`rpctx.cpp:1136-1140`), so the Type 51 is built and
  committed; `logicMath_CreatePropertyVariable` then rejects it on-chain with
  "sender … has an active crowdsale" (`tx.cpp:2551-2554`) *before* `putSP` (`tx.cpp:2577`), so no
  property ID is consumed. The test's `omni_gettransaction(txid)["valid"] == False` plus
  `len(active) == 1` / `active[0]["propertyid"] == 4` is correct, and the later early-bird test's
  `active[0]["propertyid"] == 5` (`omni_crowdsale.py:194`) independently confirms the rejected
  issuance did not consume property 5.
- **Cumulative totals.** Two participations of 10 and 5 units at 100 tokens/unit with 10 % issuer
  bonus → user 1000 + 500, issuer 100 + 50; `amountraised "15.00000000"`, `tokensissued
  "1650.00000000"`, `issuerbonustokens "150.00000000"` (`omni_crowdsale.py:135-147`) match
  `calculateFundraiser` (`sp.cpp:292-312`) and `omni_getcrowdsale` aggregation (`rpc.cpp:1735-1746`).
- **Early-bird bonus is exactly 50 % (deterministic).** `calculateFundraiser` computes
  `weeks = bonusSeconds / 604800` and `bonusPercentage = 100 + weeks*bonusPerc` (`sp.cpp:266-282`);
  `blockTime` is the block header `nTime` (`tx.cpp:1578` ← `omnicore.cpp:1811-1816`
  `GetBlockTime()`). The test captures `deadline = mediantime + 2 weeks`, then mines the
  participation block at `setmocktime(deadline - 1 week)` (`omni_crowdsale.py:197`), so
  `blockTime = deadline − 604800` exactly and `bonusSeconds = 604800`, giving a 1.5× multiplier:
  10 × 100 × 1.5 = 1500 tokens and 0 issuer tokens (`omni_crowdsale.py:201-207`). The future mock
  time exceeds Median-Time-Past, so the block `nTime` is not clamped, and the result is exact, not
  subject to rounding flake.
- **Expiry semantics.** `eraseExpiredCrowdsale` erases when `blockTime > deadline`
  (`sp.cpp:430`), sets only `historicalData`/`missedTokens`/`update_block` and not
  `close_early`/`timeclosed`/`txid_close` (`sp.cpp:443-452`). The test's `active == False`,
  `closedearly == False`, `maxtokens == False`, `addedissuertokens == "0.00000000"`,
  `tokensissued == "1100.00000000"`, and `"closetx" not in info` (`omni_crowdsale.py:243-247`)
  match; `addedissuertokens` is `sp.missedTokens` (`rpc.cpp:1761`), and `GetMissedIssuerBonus`
  returns 0 because the 10 % issuer bonus was already credited exactly (`sp.cpp:212-225`).
- **Post-expiry no-mint.** After the crowdsale leaves the active set, a further Simple Send of the
  desired property is an ordinary transfer (`logicHelper_CrowdsaleParticipation` returns "No active
  crowdsale" at `tx.cpp:1551`), so property-6 balances and `tokensissued` are unchanged
  (`omni_crowdsale.py:255-261`).

### Non-finding (false-positive triage): deadline anchored to `mediantime`, consensus uses block `nTime`

The test computes deadlines from `getblockchaininfo()["mediantime"]` while consensus time-checks use
`GetBlockTime()` (`sp.cpp:421,430`; `tx.cpp:1578`). This is **not** a defect: the test then sets
`setmocktime` relative to that same captured deadline, so `blockTime` and `deadline` stay
self-consistent regardless of how `mediantime` lags the latest block header time, and every
boundary the test probes (one week before, one second after) is pinned deterministically.

---

# Summary

| PR | In main? | Severity | Finding |
|---|---|---|---|
| #499 | Yes (direct merge) | — | No defect found (all Type 51/53 assertions verified against consensus/RPC code) |
| #383 | Stacked (via #416) | — | Transitive merge, auto-closed by #416; content is the FORCE-EXIT.md leg of #416, covered by #432/#475 |

No critical, high, medium, or low finding. The single in-scope PR (#499) is a test-only expansion
whose assertions are correct and deterministic, and whose negative paths pin the intended RPC and
on-chain error behaviour. #383 is flagged as a stacked/transitive merge; its own commits (the
`FORCE-EXIT.md` design doc, `1433e080f0` + `743754a0ba`) are fully subsumed by the #416 merged diff,
so there is no content to audit beyond what #416's dedicated audit/re-audit (#432, #475) already
covers.
