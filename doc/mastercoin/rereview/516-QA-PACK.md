# QA evidence pack — PR #516 (main Linux CI failure diagnosis/fix)

- **Verdict:** **PASS (retrospective)** — the claimed cause is established by a
  complete code-level chain, the fix is minimal, test-only, and targets exactly
  that cause, and no contradiction was found in the PR diff. One gap is stated
  plainly below: **no CI run result and no repeated functional run of the fixed
  test is present in the evidence available in this sandbox**, so a green
  Linux CI run on the pinned head is *not confirmed here*. The pass rests on
  the deterministic sync-ordering proof in §3, not on run counts.
- **Reviewer:** Muse lane (`muse-ember-1.1`), independent QA pack; did not
  author PR #516, its branch, or any file it changes. Nothing was posted on
  PR #516; this file is the verdict of record for this job.
- **Job:** `20261219-1536-muse-mastercoin-516-qa-pack`.
- **Branch/workspace:** branch `muse/20261219-1536-516-qa-pack` (based on
  `origin/main` at `53b1130583`); this file is the only change. Docs only —
  PR #516 and its branch were not modified.
- **Timing note (material):** PR #516 had *already merged* before this QA job
  ran (merge commit `fbbbb043e8`, 2026-12-19T12:51:11-05:00; this job is
  timestamped 15:36 the same day). This pack is therefore a retrospective
  verification that the merge was justified on cause, scope, and fix — not a
  pre-merge gate, and it does not re-open or alter the merged change.

---

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | #516, `muse/20261219-1141-main-ci-fix` → `main`, opened by seat job `20261219-1141` |
| Pinned head (exact) | `f9986b0dd5aa17c82592f91958840ab01d1d347b` (`origin/muse/20261219-1141-main-ci-fix`) |
| Head subject | `test: flush validation queue after reorg in omni_nonfungibletokens` |
| Head parent / PR base | `e2d2bf6f9127e649c19d95aeb773365e59bdf0a8` (merge of PR #503, 2026-12-19T09:50:58-05:00) |
| Commits in PR | 1 (single commit `f9986b0dd5`, DCO `Signed-off-by` present in its message) |
| Diff (base → head) | 1 file, **+10 / −0**: `test/functional/omni_nonfungibletokens.py` only |
| Merge on `main` | `fbbbb043e8b2c224db6c0dca4931443eb38954fc`, parents `ae319445f6` (#509 merge) + `f9986b0dd5`; author Antony Vo, committer GitHub, 2026-12-19T12:51:11-05:00 |
| State on fetched `main` | `origin/main` = `53b1130583` (merge of PR #460) contains `fbbbb043e8`; `git diff f9986b0dd5 origin/main -- test/functional/omni_nonfungibletokens.py .github/workflows/linux-ci.yml` is empty — the fix is unchanged on `main` up to the fetched tip |

The complete PR diff (the whole change under review):

```diff
@@ -731,6 +731,16 @@ class OmniNonFungibleTokensTest(BitcoinTestFramework):
         # disconnected blocks in its mempool, and relaying them to node0 can
         # take longer than the 60 s mempool sync timeout.
         self.sync_blocks()
+        # sync_blocks only waits for the same block tip. Omni state is
+        # updated on the validation-interface queue (BlockConnected /
+        # BlockDisconnected, including the reorg rewind), which can still
+        # be processing the disconnected blocks and the 15 new blocks when
+        # the tips already match. Flush that queue before reading Omni
+        # state, as sync_mempools (via sync_all) used to do implicitly;
+        # without this the read below can observe pre-reorg data under
+        # parallel CI load.
+        self.nodes[0].syncwithvalidationinterfacequeue()
+        self.nodes[1].syncwithvalidationinterfacequeue()
 
         result = self.nodes[1].omni_getnonfungibletokendata(property_id, 102)
         assert_equal(result[0]['holderdata'], 'New holderdata')
```

No `src/` file, consensus parameter, or CI configuration is touched. Intervening
`main` movement between head (11:36) and merge (12:51) — PR #509, adding
`omni_forceexit_drill.py` — overlaps no file in this diff, and GitHub merged
`f9986b0dd5` directly (merge commit parents above, no conflict-resolution
commit).

## 2. Correction to the filing suspicion

The job filing suspected "PR #476's `omni_nonfungibletokens.py` functional
test, possibly a flake". The fetched history does not support attributing the
failure to a #476 change:

- No mastercoin-MSC merge/branch for #476 touching
  `omni_nonfungibletokens.py` exists in the fetched refs
  (`git log --all --oneline -- test/functional/omni_nonfungibletokens.py`
  shows, newest first: `f9986b0dd5` (#516), `a4118d6522` (Omni import stage),
  `734af50a52`, then older Omni-upstream history).
- The last substantive change to the reorg tail before #516 is
  `734af50a529730d03f0504cde5877020adb13c0c` (2026-11-18,
  "test: wait only for blocks after reorg in omni_nonfungibletokens"), which
  replaced `sync_all()` with `sync_blocks()` there (see §3, link 5). That is
  the change that opened the race window #516 closes.
- PR #499 (merged `ce408c97db`, 2026-12-19T08:50:51-05:00) is the *trigger*,
  not the cause: its diff is 1 file, `test/functional/omni_crowdsale.py`
  (+155/−14), which cannot change NFT behaviour. It adds parallel CI load
  (Linux CI runs all `omni_*.py` under `test_runner.py -j"$(nproc)"`,
  `.github/workflows/linux-ci.yml:91-95` at the pinned head), widening the
  timing window below. The PR #516 commit message states this correctly.

## 3. Cause assessment — decisive evidence

**Classification: a real synchronization defect in the test (test-isolation /
timing race), introduced by `734af50a52`; not a node/consensus defect, not an
environment failure, and not an unexplained flake.** Each link was re-verified
against the tree at the pinned head (`f9986b0dd5`; the cited files are
unchanged between `f9986b0dd5` and fetched `origin/main`):

1. **The assertion that fails.** At the tail of the test, node0 invalidates
   the block containing a non-issuer holderdata update
   (`omni_nonfungibletokens.py:675-679` sets `"Test non-issuer update"` and
   `:679` captures its `blockhash`), mines 15 replacement blocks
   (`:727-729`), and the test then asserts on node1 that the holderdata
   reverted to the previous issuer value (`:745-746`:
   `assert_equal(result[0]['holderdata'], 'New holderdata')`; the pre-reorg
   value `"Test non-issuer update"` is asserted at `:723-724`). A read that
   lands before node1 processes the disconnect/rewind returns exactly the
   stale string `"Test non-issuer update"` — the mismatch the PR commit
   message predicts.
2. **`sync_blocks()` waits only for equal tips.**
   `test/functional/test_framework/test_framework.py:668-681`: it polls
   `getbestblockhash()` until all nodes agree, then returns. It performs no
   validation-queue flush.
3. **Omni state is applied asynchronously on the validation-interface
   queue.** `CMainSignals::BlockConnected` / `BlockDisconnected` enqueue
   their callbacks instead of calling them inline
   (`src/validationinterface.cpp:223-240`, macro at `:178-186` →
   `AddToProcessQueue`). The Omni handlers that mutate tally/NFT state are
   `COmniValidationInterface::BlockConnected`
   (`src/omnicore/validationinterface.cpp:427`) and
   `::BlockDisconnected` (`:530`); the reorg rewind
   `RewindDBsState` (`:159`, invoked from the disconnect path at `:316`) runs
   inside those queued callbacks. So matching tips do **not** imply Omni
   state has caught up — under parallel load the scheduler thread can still
   be draining disconnect + 15 connect events when `sync_blocks()` returns.
4. **The implicit flush was removed with `sync_all()`.** `sync_all()` =
   `sync_blocks()` + `sync_mempools()` (`test_framework.py:713-715`), and
   `sync_mempools()` flushes the queue via
   `syncwithvalidationinterfacequeue()` on every node
   (`test_framework.py:701-703`) before returning.
5. **Origin of the race.** `734af50a52` changed exactly this tail from
   `self.sync_all()` to `self.sync_blocks()` (5 lines, 1 file), to avoid a
   genuine 60 s mempool-sync timeout: its message records node1 retaining the
   disconnected blocks' transactions, failing "Mempool sync timed out after
   60s" 1× in 6 local runs and 1× in 8 CI runs before that change. That fix
   was correct for the mempool wait but dropped the implicit queue flush —
   trading a loud timeout flake for a rarer stale-read race. Its post-change
   evidence ("12 of 12 local runs passed") ran without the later parallel-load
   widening and was not sized to catch this window.
6. **The fix's ordering is sound, not racy.** Tip update and the
   `BlockConnected` enqueue both occur under `cs_main`
   (`src/validation.cpp:2993` `LOCK(cs_main)` held through `:3024-3028`;
   disconnect enqueue at `:2640` likewise under `cs_main`), while the poll in
   `sync_blocks()` goes through `getbestblockhash`, which takes `cs_main`
   (`src/rpc/blockchain.cpp:237`). A poll can therefore only observe the new
   tip after the connect/disconnect events are already enqueued.
   `syncwithvalidationinterfacequeue` then enqueues a marker behind them and
   blocks until the queue drains (`src/rpc/blockchain.cpp:387-403` →
   `SyncWithValidationInterfaceQueue()`, `src/validationinterface.cpp:163-172`),
   so the read at `:745` cannot observe pre-reorg state through this path.
   This is also the canonical harness pattern in this repo: `AGENTS.md`
   ("call `syncwithvalidationinterfacequeue` after `generatetoaddress` before
   reading `omni_*` state") and `test/functional/p2p_blockfilters.py:92-93`
   (`sync_blocks()` followed by `syncwithvalidationinterfacequeue()`).

**Assessment:** the PR's stated cause is *established* — every link is
visible in the pinned tree, the predicted stale value is the unique
pre-reorg string, and the origin commit (`734af50a52`) is in fetched history.
This is stronger evidence than run-counting: the mechanism is deterministic
once the queue lags, and the fix removes the lag window by construction
rather than by retry or sleep. No live CI failure log is present in the
fetched history to quote the observed `'Test non-issuer update' !=
'New holderdata'` line directly (see §5 gap); the attribution in the commit
message ("Linux CI on main `ce408c97` … was attributed to
`omni_nonfungibletokens.py`") is consistent with, and uniquely predicted by,
the code chain above.

## 4. Fix assessment — minimal and on-target

- **Minimal:** +10/−0, one test file, two RPC calls (node0 and node1,
  mirroring `sync_mempools` flushing all nodes; node1 is the read node, node0
  is defensive symmetry). `git diff --check` clean; independent re-check here:
  `python -c "import ast; ast.parse(...omni_nonfungibletokens.py...)"` →
  `ast parse OK`.
- **On-target:** it keeps `sync_blocks()` (so the `734af50a52` mempool-timeout
  flake is not reintroduced — `syncwithvalidationinterfacequeue` performs no
  mempool-equality wait) and restores only the dropped flush. It does not
  widen timeouts, add sleeps/retries, weaken the assertion, or touch the
  expected `'New holderdata'` value.
- **No behaviour change to shipped code:** test-only; the RPC used already
  exists and is registered as a hidden command
  (`src/rpc/blockchain.cpp:387`, `:2430`). No consensus/`src/` semantics
  change, consistent with rule 1 in `AGENTS.md` (nothing on `main` may change
  v0.12.0.1 behaviour — this changes none).
- **Not a pure-flake claim:** unlike a "re-run and it passed" dismissal, the
  PR ships a code change with a named mechanism (§3). The "one green run
  proves nothing" objection therefore does not apply to the *logic*; it
  applies only to the missing empirical corroboration, next section.

## 5. CI state and repeated-run evidence — what is and is not confirmed

**Not confirmed in this sandbox (gap, stated plainly):**

- The sandbox cannot reach github.com and `gh` was not used (job guardrails),
  so no Linux CI run page, check conclusion, or log for the pinned head
  `f9986b0dd5` could be inspected here. Whether Linux CI was green on
  `f9986b0dd5`, and whether `omni_nonfungibletokens.py` passed there,
  **cannot be confirmed from the evidence available to this pack**. The merge
  commit's existence (GitHub committer, §1) proves the merge happened; it is
  not, by itself, CI evidence.
- No built `omnicored`/`omnicored.exe` and no `test/config.ini` exist in this
  workspace (`Test-Path` false for both), so the functional test could not be
  re-run here either.
- The PR itself contains **no run log and no repeated-run results**: its sole
  commit states verification was limited to a Python AST parse and RPC
  existence check, with functional reruns explicitly left to the host runner
  ("repeated functional reruns were not possible here; they are left to the
  host runner's targeted build/test of `omni_nonfungibletokens.py`"). Zero
  runs of the fixed test — not one green run — is what the PR pack contains.
  For completeness: the *previous* change's "12 of 12 local runs passed"
  (`734af50a52`) is not evidence for this fix and demonstrably missed this
  race once.

**Confirmed here:**

- At the pinned head, `.github/workflows/linux-ci.yml` triggers on
  `pull_request` for `test/**` paths and on `push` to `main`, and its
  "Omni functional tests" step runs every `omni_*.py` (including
  `omni_nonfungibletokens.py`) under `test_runner.py -j"$(nproc)"` — i.e. the
  exact parallel-load conditions of the original failure, on both the PR head
  and merged `main`.
- AST parse passes on the fixed file (re-run here, §4); the diff is
  whitespace-clean; the flush RPC exists and is registered (§4).
- The fetched `main` history contains the merge and no later amendment or
  revert of the NFT test (§1), i.e. nothing in fetched history contradicts
  the fix having held; but absence of a revert is not a passing-run record.

**What would close the gap:** the host runner's targeted
`omni_nonfungibletokens.py` run on `f9986b0dd5` (or the Linux CI conclusion
for that SHA / for merge `fbbbb043e8` on `main`), ideally repeated under
`-j` parallel load — attached to the PR/issue record by whoever has GitHub
access. That is corroboration of an already-proven mechanism, not a missing
link in the mechanism itself.

## 6. Recommended verdict

**PASS (retrospective).** Merge of PR #516 at pinned head
`f9986b0dd5aa17c82592f91958840ab01d1d347b` was justified:

1. Cause established by code (§3): `734af50a52` dropped the implicit
   validation-queue flush when it replaced `sync_all()` with `sync_blocks()`;
   #499's added parallel load widened the window; the final assertion could
   read pre-reorg `'Test non-issuer update'` instead of `'New holderdata'`.
   Real test-synchronization defect — not environment, not node/consensus.
2. Fix verified minimal and on-target (§4): +10/−0 in one test file,
   restores only the flush, reintroduces no mempool wait, changes no shipped
   behaviour.
3. The filing suspicion against PR #476 is not supported by fetched history;
   the correct predecessor is `734af50a52` (§2).

With the single stated gap (§5): **CI-green-on-head and repeated functional
passes are unconfirmed in the available evidence** (none in the PR, none
reachable from this sandbox). If a future gate requires run evidence on the
face of the record, attach the host/CI result for `f9986b0dd5` as a follow-up
note; no code change in #516 is indicated by anything found here. No further
action on PR #516 itself — it is merged, unchanged on fetched `main`, and was
not modified by this job.
