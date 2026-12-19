# shielded-tests failures on PRs #345, #391, #413 — root-cause report

Date: 2026-12-19. Job branch: `muse/20261219-1511-shielded-tests-rootcause`
(based on `main` @ `53b1130583`).

Heads examined (local `origin/*` refs, detached scratch worktrees only; no PR
branch was modified):

| PR | Branch | Head | Merge-base with `main` |
|---|---|---|---|
| #345 | `muse/20261215-0948-271-turnstile` | `8d70b36114` | `9173494e5f` (2026-12-15) |
| #391 | `muse/20261216-1044-encrypt-shielded-exits` | `2cc9bbb816` | `e5cecd076b` (2026-12-16) |
| #413 | `muse/20261217-1707-nonce-low1-fix` | `fdfb758fbb` | `560d5d07ef` (2026-12-17) |

## Verdict: no single shared root cause

The three PRs fail the same CI job (`shielded-tests`) but **different tests,
introduced by different changes**. Two of the three share one failing test
name, but the base-vs-head runs below show different provenance (inherited
vs. introduced), so there is no one commit to revert or fix on `main`.

The shared *class* is: a generated or mirrored artifact was not updated
alongside the source edit that moved it, and the
`contrib/mastercoin/tools/tests` step of `shielded-tests` caught it.
`main` itself is green on all three tests (verified locally, see below), so
**no fix on `main` is needed**; each PR needs its own small branch-local fix.

| PR | Failing test(s) in tools step | At merge-base | Provenance |
|---|---|---|---|
| #345 | `test_live_repo_has_zero_unparsed_and_doc_in_sync` (FEATURE-GATES) and `test_live_repo_zero_unparsed_invariants_and_doc_in_sync` (OPERATOR-CONFIG) | both FAIL | inherited stale-base drift (+ own line shifts, see below) |
| #391 | `test_live_repo_zero_unparsed_invariants_and_doc_in_sync` (OPERATOR-CONFIG) | PASS | introduced by #391 |
| #413 | `test_repo_mirror_in_parity` (shielded mirror) | PASS | introduced by #413 |

## What `shielded-tests` runs

`.github/workflows/shielded-ci.yml` (steps identical on all three heads and
on `main` apart from trigger/action versions):

1. `cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml`
2. `cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml`
3. `python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py' -v`
4. `python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v`
5. `mastercoin-shielded bench-v2 19` / `bench-triptych 6` / `bench-m2 1000 16`

All failures found locally are in step 4. Steps are sequential in CI, so a
step-4 failure is the reported one only if steps 1–3 passed in CI; see the
NOT TESTED caveats below for what could not be re-run in this sandbox.

## Method and limits

- Each head and each merge-base was checked out in a scratch `git worktree`
  (detached HEAD) inside this workspace; worktrees were removed afterwards.
  PR branches were never modified, rebased, or pushed.
- Step 4 and step 3 were run locally with CPython 3.12.10 on Windows.
- **NOT TESTED (no Rust toolchain in sandbox):** steps 1, 2 and 5
  (`cargo` is not installed; `Get-Command cargo` finds nothing). Any claim
  about those steps below is labelled inferred.
- **Step 3 is only partially reproducible locally:** without the poc-rs
  binary, 23 of 77 tests error locally (12x `FileNotFoundError: Rust binary
  not found ... poc-rs/target/release/mastercoin-shielded`, 11x Windows
  socket `PermissionError [WinError 10013]`). The failing test-ID set is
  **byte-identical on `main` and on all three heads, with 0 assertion
  failures anywhere**, so no head introduces a step-3 failure that is
  detectable without the Rust binary. Binary-dependent step-3 tests on the
  heads remain NOT TESTED.
- Known Windows-only artifact in step 4, present on the heads but **not a CI
  failure**: `test_shielded_mirror.TestCheck.test_symlinked_copy_fails`
  errors with `OSError: [WinError 1314]` (symlink privilege). CI runs
  ubuntu-24.04. Ignore it locally.
- On `main` (this job branch), the three decisive tests all pass:
  `Ran 3 tests ... OK`.

## Per-PR evidence

### #345 — stale base predates the inventory regeneration on main

Tools step at head `8d70b36114`: `Ran 84 tests ... FAILED (failures=2, skipped=2)`.

Failures:

1. `test_feature_gate_inventory.TestParsers.test_live_repo_has_zero_unparsed_and_doc_in_sync`
   (`contrib/mastercoin/tools/tests/test_feature_gate_inventory.py:142` on main):
   `check: DRIFT — doc/mastercoin/FEATURE-GATES.md differs from the generated inventory`.
   The drift is pure `src/omnicore/rules.h` line-number movement, e.g. doc
   says `AMOUNTBOUNDS_FEATURE_BLOCK ... src/omnicore/rules.h:190`, generated
   says `:192`; `AUTHORITY_ROTATION_BLOCK :196 -> :202` (2 diff hunks).
2. `test_operator_config_inventory.TestOperatorConfigInventory.test_live_repo_zero_unparsed_invariants_and_doc_in_sync`
   (`contrib/mastercoin/tools/tests/test_operator_config_inventory.py:383` on main):
   `check: DRIFT — doc/mastercoin/OPERATOR-CONFIG.md differs from the generated inventory`
   (3 diff hunks; includes `OmniRpcClient` field lines in
   `rust/crates/mastercoin-shielded/src/l1_bridge.rs` moving 87->88 ... 90->91).

Both tests already fail at the merge-base `9173494e5f` (verified: `Ran 2
tests ... FAILED (failures=2)`). #345 touches neither `rules.h`, nor
`FEATURE-GATES.md`, nor anything under `contrib/` (its diff vs base is 8
files, all in `rust/crates/mastercoin-shielded/` plus one doc). The drift
was fixed on the mainline after #345 branched by commit `f5f011d1b0`
("docs: regenerate FEATURE-GATES and OPERATOR-CONFIG inventories (fix main
drift)", 2026-12-15), which is an ancestor of #391's and #413's bases but
**not** of `9173494e5f` (verified with `git merge-base --is-ancestor`).

Secondary, branch-local part: #345's own `l1_bridge.rs` rewrite
(`c14fef1ea8` ... `42f7ee8728`) shifts `OmniRpcClient` lines, so even after
inheriting the mainline fix, `OPERATOR-CONFIG.md` must be regenerated for
#345's own shifts. Regenerating both docs at the head in a scratch worktree
made both tests pass (`Ran 2 tests ... OK`), which validates the fix below.

Inferred: steps 1, 2, 5 are unaffected by #345 because
`git diff 9173494e5f..8d70b36114 -- contrib/` is empty (poc-rs tree identical
to base). NOT TESTED with cargo.

### #391 — own `l1_bridge.rs` line shift, OPERATOR-CONFIG not regenerated

Tools step at head `2cc9bbb816`: `Ran 101 tests ... FAILED (failures=1, errors=1, skipped=2)`
(the 1 error is the Windows symlink artifact above).

Failure: `test_operator_config_inventory...test_live_repo_zero_unparsed_invariants_and_doc_in_sync`,
`check: DRIFT — doc/mastercoin/OPERATOR-CONFIG.md differs from the generated inventory`,
exactly 1 diff hunk, pure line numbers: `OmniRpcClient` is documented at
`rust/crates/mastercoin-shielded/src/l1_bridge.rs:86` (fields :87-:90) but
now sits at `:93` (fields :94-:97) because `61443ae755` added lines above it
in that file. `FEATURE-GATES.md` is in sync and the shielded mirror parity
test passes on this head (both mirrored copies of `shielded_v2.rs` /
`shielded_m2.rs` were edited identically).

At merge-base `e5cecd076b` both inventory tests pass (`Ran 2 tests ... OK`),
so #391 introduced this failure. Regenerating `OPERATOR-CONFIG.md` at the
head in a scratch worktree made the test pass (`Ran 1 test ... OK`).

Caveat: #391 is the only one of the three that changes poc-rs
(`contrib/mastercoin/poc-rs/src/shielded_v2.rs`, `shielded_m2.rs`) and the
Python poc (`v2.py`, `dex_relay.py`, +4 tests: 81 poc tests vs 77 on main).
Steps 1, 2, 5 and the binary-dependent part of step 3 for this PR are
NOT TESTED here; the follow-up job must run them before claiming
`shielded-tests` green.

### #413 — one-sided edit to a mirrored file (`secp256k1.rs`)

Tools step at head `fdfb758fbb`: `Ran 101 tests ... FAILED (failures=1, errors=1, skipped=2)`
(error = Windows symlink artifact).

Failure: `test_shielded_mirror.TestLiveRepoParity.test_repo_mirror_in_parity`
(`contrib/mastercoin/tools/tests/test_shielded_mirror.py:177` on main):

```
AssertionError: False is not true : ERROR drift: contrib\mastercoin\poc-rs\src\secp256k1.rs and rust\crates\mastercoin-shielded\src\secp256k1.rs differ (first differing line 36; poc ad5222c343cd vs crate 87a3e7814172)
FAIL: shielded mirror parity broken; keep mirrored edits identical (see AGENTS.md)
```

Introducing commit (in #413, not on main): `8c0a07d6af`
("docs(shielded): correct random_scalar_from_urandom comment (nonce audit
LOW-3, job 1707)") edits only
`rust/crates/mastercoin-shielded/src/secp256k1.rs:36-38`. `secp256k1.rs` is
one of the twelve byte-mirrored shielded modules; the poc-rs copy was not
updated. Both inventory tests pass on this head.

At merge-base `560d5d07ef` the mirror test and both inventory tests pass
(`Ran 3 tests ... OK`), so #413 introduced this failure. Copying the crate
file over the poc-rs copy in a scratch worktree made the test pass
(`Ran 1 test ... OK`).

Inferred: steps 1, 2, 5 unaffected — `git diff 560d5d07ef..fdfb758fbb -- contrib/`
is empty. NOT TESTED with cargo.

## Fix instructions (per PR, for follow-up jobs)

General: do not "fix" these by editing the tests. The generators are
`contrib/mastercoin/tools/operator_config_inventory.py` and
`feature_gate_inventory.py`; `--markdown` prints the committed doc content
and `--check PATH` exits 1 on drift (see
`operator_config_inventory.py:1838-1869`). Write the output as UTF-8 with LF
line endings (on Windows, avoid PowerShell `>` redirection, which writes
UTF-16; write via Python instead). After each fix, re-run step 4 in full:
`python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v`.

### #345 fix

1. Rebase onto current `origin/main`. This inherits `f5f011d1b0`, which
   clears the `FEATURE-GATES.md` drift (#345 does not touch `rules.h`, so no
   further FEATURE-GATES change is expected; verify in step 3). The rebase
   also brings in the shielded-mirror test (tools step grows 84 -> 101+
   tests); #345 touches no mirrored file, so it should pass — verify.
2. Regenerate `doc/mastercoin/OPERATOR-CONFIG.md`:
   `python3 contrib/mastercoin/tools/operator_config_inventory.py --markdown > doc/mastercoin/OPERATOR-CONFIG.md`
3. Verify both: `... operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md`
   and `... feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md`
   exit 0; if the second still drifts (line shifts from any conflict
   resolution in `rules.h`), regenerate it the same way.
4. Run the full tools step, then the crate's own tests
   (`cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded`,
   includes `reserve_turnstile_regressions.rs`) since the rebase may move
   `l1_bridge.rs` under the branch.

### #391 fix

1. Regenerate `doc/mastercoin/OPERATOR-CONFIG.md` (command above). Expected
   result: only the `OmniRpcClient` line numbers change (86->93 block).
2. Verify `--check` exits 0 and the full tools step passes.
3. Run the NOT TESTED steps before claiming green, in an environment with
   cargo, in CI order (AGENTS.md: build poc-rs before the Python suite):
   `cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml`,
   `cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml`,
   `python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py' -v`,
   `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded`
   (covers `encrypted_shielded_exits.rs`), and the three `bench-*` commands.
   A rebase onto current `main` is advisable first (148 commits behind);
   re-check OPERATOR-CONFIG after rebasing, as further `l1_bridge.rs`
   movement may drift it again.

### #413 fix

1. Apply the identical comment change to the mirror copy: in
   `contrib/mastercoin/poc-rs/src/secp256k1.rs` replace lines 36-37
   (`random_scalar_from_urandom` reduces 256 CSPRNG bits mod N and retries
   only if 0 ...) with the three lines now at
   `rust/crates/mastercoin-shielded/src/secp256k1.rs:36-38`. Simplest exact
   method: copy the crate file over the poc-rs file and confirm
   `git diff` shows only that comment hunk.
2. Verify: `python3 contrib/mastercoin/tools/check_shielded_mirror.py`
   exits 0 and the full tools step passes.
3. The substantive WOTS+ nonce change (`fdfb758fbb`,
   `rust/crates/mastercoin-escrow/src/bin/mastercoin-wot.rs`,
   `wot_cli_e2e.rs`) is not implicated. Note for the PR thread: per security
   rule A it still needs its adversarial attack tests reviewed before it
   counts as reviewed; this report makes no QA or audit claim.

## Security checklist (rule B)

This job changed no code — diagnosis report only — so most items are N/A.
Reported for completeness against the *fixes instructed above* (doc
regeneration and a comment sync; no behaviour change):

1. Omni balances / absolute CLTV — N/A, no tx or balance logic touched.
2. Witness outputs / Exodus / lock / empty scripts — N/A, no script logic.
3. Reorg journal rollback — N/A, no state logic.
4. Replay of deposits/bundles/leaves — N/A.
5. Nullifier/seed note binding — N/A.
6. Anchors vs real roots — N/A.
7. Network binding — N/A.
8. Untrusted-count caps before alloc — N/A.
9. Crash consistency before broadcast — N/A.
10. Bounds at 0xffff / i64::MAX / zero / property 0 — N/A.
11. Exact script push encodings — N/A.
12. Mutation check — PASS in spirit for the diagnosis: each proposed fix was
    applied in a scratch worktree and flipped exactly its failing test from
    FAIL to OK, and was then reverted (heads untouched).

## What this job changed and ran

- Changed: only this report file. No code fix on `main` was warranted
  (all three tests pass on `main`), so task step 3 does not apply; this is
  the step-4 deliverable.
- Ran locally (targeted only): full tools-step discover on all three heads
  (84 / 101 / 101 tests), the decisive tests at all three merge-bases and on
  `main`, full poc-step discover on `main` and all three heads (77 / 81
  tests), and scratch fix validations per PR. Results are quoted inline.
- NOT BUILT: nothing (no code changed). NOT TESTED: cargo steps 1, 2, 5 and
  binary-dependent poc tests, due to no Rust toolchain in this sandbox.
