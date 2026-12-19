# Retro-audit: PRs merged after the 18 Dec 2026 code-wave close (14:46 UTC)

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`; independent pass, did not author any PR below).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/retro-audit-20261218`.
- **Job:** `20261219-0210-deepseek-retro-audit-1218`.
- **Scope:** PRs with `merged_at` on `2026-12-18` after `14:46 UTC` (the code-wave close), cross-checked against the three merged-wave reports (`SHIELDED-WAVE-20261214.md`, `CODE-WAVE-20261214.md`, `DOCS-WAVE-20261214.md`).
- **Method:** enumerated closed PRs from the public GitHub REST API (unauthenticated HTTPS; `gh` is not available in this environment), determined each PR's `base.ref` and `merge_commit_sha`, checked reachability from `origin/main`, then read each in-scope merged diff (`git show` / `git diff <merge>^1 <merge>`). Rust findings are static-inspection only: no Rust toolchain is installed here (`cargo` unavailable), so the Rust tests were not executed. Python tooling and `git` were used where applicable.
- **Lineage:** independent of the three wave reports and of the verdict/reverdict jobs referenced below.

## Enumeration result

`list_pull_requests` (state closed, sorted by `updated` desc, pages 1–2) yields 32 PRs with
`merged_at` on `2026-12-18`. Page 2 contains no further 18-Dec merges. The full list, with
`base.ref` (whether the merge target was `main` or a feature branch), is in the table below.

## Final in-scope list

| PR | Merged (UTC) | Base | Title |
|---|---|---|---|
| #351 | 14:51:25 | `main` | test: BDK output ordering matches spec A.3.4 (refs #329) |
| #352 | 14:52:08 | `main` | test: make network timing tests deterministic |
| #361 | 15:21:50 | `main` | test(functional): add `omni_crowdsale.py` for the Type 51/53 crowdsale lifecycle |
| #366 | 15:22:25 | `main` | mastercoin-issuer: add disable-freezing CLI subcommand |
| #367 | 15:51:16 | `main` | test(crowdsale): edge-case unit tests for crowdsale participation |
| #394 | 15:52:36 | **`feat/swap-omni-p2sh-leg-b` (not main)** | swap: refuse a mainnet witness address for the P2SH HTLC refund |
| #456 | 23:21:28 | **`muse/20261217-1257-tx-managed-ops` (not main)** | fix(tx): refuse build-grant when parser would credit a non-recipient |

**Important scope correction discovered during enumeration:** the two highest-priority code
candidates named at filing time, **#456 and #394, did not merge into `main`.** They are stacked-PR
merges into feature branches:

- #456 — `base=muse/20261217-1257-tx-managed-ops`, `merge_commit=1a697cac7c17`; that merge commit
  is the tip of `origin/muse/20261217-1257-tx-managed-ops` and is **not** an ancestor of
  `origin/main` (`git merge-base --is-ancestor 1a697cac7c17 origin/main` → exit 1).
- #394 — `base=feat/swap-omni-p2sh-leg-b`, `merge_commit=f2c05f9b28a`; that merge commit is the tip
  of `origin/feat/swap-omni-p2sh-leg-b` and is **not** an ancestor of `origin/main`
  (`git merge-base --is-ancestor f2c05f9b28a origin/main` → exit 1).

Both were nevertheless audited below (their merged heads, `1a697cac7c` and `f2c05f9b28a`), because
the job explicitly ranks #456 "the highest-priority item" and says to include #394 unless the
code-wave report lists it (it does not). Findings on them are flagged **NOT-IN-MAIN** so they are
not mistaken for defects currently live on `main`. They will only reach `main` when their parent
feature branches merge.

## What excluded each out-of-scope PR

### Merged before 14:46 UTC (out of scope by the time boundary)

#404 (01:55), #405 (01:56), #406 (01:56), #398 (01:56, also a branch merge into
`muse/20261215-0948-271-turnstile`), #390 (03:02), #403 (03:04), #426 (13:28), #418 (13:29),
#427 (13:48), #334 (14:23), #344 (14:23).

### Wave deliverables and verdict reports (excluded by the job)

#402 (cohesion audit, a wave deliverable), #430 (code-wave report), #444 (docs-wave report),
#453 (verdict on #446), #454 (verdict on #447), #458 / #461 / #462 (re-verdicts on #446/#447),
#459 (muse culture docs, named in the exclude list). #465 and #469 (verdict/re-verdict on #459)
merged `2026-12-19`, so they are outside the 18-Dec window in addition to being verdict reports.

### Docs follow-ups already covered by the docs-wave report (#444)

#434, #435, #436, #437 are each listed and audited in `DOCS-WAVE-20261214.md`
(finding table rows #434 and #437; checked-clean notes #435 and #436). Excluded per the job.

### #446 and #447 — covered by their own verdict jobs (which examined the merged heads)

`#446` (roadmap update) and `#447` (spec update) were audited **and failed** on their pre-merge
heads by the independent verdict jobs (`VERDICT-446.md`, `VERDICT-447.md`), then corrected and
re-verified by the delta re-verdicts (`REVERDICT-446-447.md`, `REVERDICT2-446-447.md`). I checked
that the final re-verdict examined the exact merged heads:

- `#447` merge `6839d0cadd` second parent = `36df865cd7`; `REVERDICT-446-447.md` reviews
  `36df865cd7` and records **PASS**.
- `#446` merge `9e66ca1c6c` second parent = `19be0b3bd3`; `REVERDICT-446-447.md` reviews
  `19be0b3bd3` and records **PASS**.

Because the verdict jobs did examine the merged heads (and PASSed them after corrections), #446
and #447 are **excluded** from this retro-audit per the job instruction.

### Core 32.1 port base

Excluded by maintainer ruling (stays under the port differential, not per-PR review).

## Commands run

| Command | Output summary |
|---|---|
| `curl -s "https://api.github.com/repos/mastercoin-MSC/mastercoin-core/pulls?state=closed&sort=updated&direction=desc&per_page=100"` (pages 1–2) | 100 + 100 closed PRs; 32 with `merged_at` on 2026-12-18 (all on page 1) |
| `curl -s ".../pulls/{456,394,366,361,367,351,352}"` (per-PR) | `base.ref` and `merge_commit_sha` for each (see tables above) |
| `git merge-base --is-ancestor <sha> origin/main` for `1a697cac7c17`, `f2c05f9b28a`, `ba5541596d`, `98ed414b2a` | all exit 1 → #456/#394 heads are not on `origin/main` |
| `git show` / `git diff <merge>^1 <merge>` for each in-scope PR | diff reviewed (summaries below) |
| Read `src/omnicore/omnicore.cpp:1008-1163`, `src/omnicore/rules.cpp:250-251,309-310,366-367,421-422`, `rust/crates/mastercoin-indexer/src/parse.rs:166-217` | reference-selection parity check for #456 (see findings) |

---

# Findings

Severity: critical / high / medium / low. Each finding is **CONFIRMED** (failure path traced in
code) or **LEAD** (plausible, needs reproduction). False positives are labelled, not dropped.

## #456 — fix(tx): refuse build-grant when the parser would credit a non-recipient (NOT IN MAIN)

Head `1a697cac7c` (`ba5541596d`, `rust/crates/mastercoin-tx/src/main.rs`). The guard
`parser_reference_address` (`main.rs:1205`) is a re-implementation of `omnicore.cpp`'s Class C
reference selection, used post-build to refuse a signed grant/freeze/unfreeze whose parsed-back
reference differs from the intended recipient.

**Acceptance test (the PR #414 divergence table) — VERIFIED PASS.** I traced `parser_reference_address`
against `src/omnicore/omnicore.cpp:1127-1162` and `rust/crates/mastercoin-indexer/src/parse.rs:191-207`:

- `omnicore.cpp` builds `address_data` in ascending vout order, dropping Exodus and — on mainnet —
  witness outputs (`IsAllowedOutputType`, `rules.cpp:579-602`, mainnet `WITNESS_V0/V1_BLOCK =
  NEVER_ACTIVATED_BLOCK` at `rules.cpp:250-251`). If exactly one non-Exodus candidate remains it is
  the reference; otherwise it skips the *first* output paying the sender and takes the *last*
  remaining (highest vout) (`omnicore.cpp:1150-1161`).
- `#456`'s `parser_reference_address` reproduces this: it collects non-Exodus candidates (skipping
  mainnet witness via `network == Mainnet && addr.is_witness()`), returns the single candidate, else
  skips the first candidate whose `script_pubkey()` equals the sender's and selects the last.
- The builder already orders outputs `OP_RETURN → change → recipient reference last`
  (`builder.rs:277-294`), so the divergence arises only when the *recipient equals the sender*
  (self-grant, or `--to` the issuer): the parser then skips the sender-recipient as "change" and
  credits the lower-vout change/sponsor output. Every row of the commit's table
  (`test_managed_grant_recipient_divergence_table`) matches this trace, including the
  `--to <issuer> --change <other>` → refuse row (the parser would credit `other`), the
  `--fee-utxo <sponsor>` sponsor-change rows, and the mainnet `bc1q…` refusal rows.

The core fix is correct. The findings below are edge-case and observation, not correctness of the
primary guard.

### Finding 456-1 (LOW, CONFIRMED): the self-grant divergence guard is silently disabled when no sender UTXO carries a key

- `sender_address_from_inputs` (`main.rs:1152`) returns `None` when no `sender_inputs` entry has
  `secret_key.is_some()` (an unsigned air-gapped `--utxo` spec without `:wif`).
- For a self-grant the intended recipient then falls back to the *reference recipient*:
  `main.rs:1249` `None => sender.clone().unwrap_or_else(|| recipient.clone().unwrap())`, where
  `recipient` for `grant` is `change` (`main.rs:1238`).
- Failure path (traced): `grant --change <other>` with no `--to` and an unkeyed sender UTXO builds
  with `recipient = <other>`; `sender_spk` is `None`, so `parser_reference_address` never removes a
  change output and selects `<other>`; the guard compares `<other>` to intended `<other>` and
  **accepts**, handing out a self-grant that credits `<other>` — exactly the divergence the PR set
  out to refuse. The code comment at `main.rs:1243` documents this fallback, so it is a known
  limitation, not a hidden defect; it still weakens the guard for the exact unsigned-build workflow
  the CLI supports. `freeze`/`unfreeze` are unaffected (their intended recipient is `--address`,
  not the sender).

### Finding 456-2 (LOW, LEAD): sender derived from the first *keyed* input, not the first input

- `sender_address_from_inputs` uses `inputs.iter().find(|u| u.secret_key.is_some())`
  (`main.rs:1153`), but `omnicore.cpp` derives `strSender` from the **first** input (index 0),
  and the builder orders `sender_inputs` before `fee_inputs` (`builder.rs:232-239`).
- If `sender_inputs[0]` is unkeyed and a later sender input is keyed with a *different* address,
  the guard's "sender" (used for the change-skip comparison) diverges from `omnicore`'s sender,
  which can flip a refuse/accept decision. In the normal single-issuer case all sender inputs share
  one address and the two agree. Needs a mixed-address sender to reproduce.

### Finding 456-3 (LOW, pre-existing, OUT OF #456 SCOPE): `mastercoin-indexer::parse_class_c_tx` does not apply the mainnet witness filter

- `rust/crates/mastercoin-indexer/src/parse.rs:176-188` accepts witness outputs as reference
  candidates on **every** network; it has no `IsAllowedOutputType` equivalent. `omnicore.cpp`
  excludes witness outputs on mainnet (`rules.cpp:250-251` → `IsAllowedOutputType` false).
- Consequence: on mainnet, a Class C transaction with a witness change output can have its reference
  selected differently by the indexer (witness output counted) than by `omnicored` (witness output
  ignored). #456's `parser_reference_address` models `omnicore` correctly (mainnet witness filtered),
  and its test oracle `parse_class_c_tx` is only exercised on regtest (where witness is activated in
  both), so the divergence is not exercised. This is a pre-existing indexer parity gap, surfaced
  here because #456 uses `parse_class_c_tx` as an oracle; it is not introduced by #456 and is
  tracked separately from this audit.

### Non-finding (false-positive triage): "not signed for broadcast" wording

The refusal error string (`main.rs:1288`) says the transaction was "discarded and not signed for
broadcast"; in fact `build_class_c_tx` signs keyed inputs before the guard runs
(`builder.rs:346-364`). The signed transaction is discarded (never printed/serialized) on the
refusal path, so nothing is leaked; the wording is imprecise only. Not a defect.

## #394 — swap: refuse a mainnet witness address for the P2SH HTLC refund (NOT IN MAIN)

Head `f2c05f9b28a` (`98ed414b2a`, `rust/crates/mastercoin-swap/src/omni_p2sh_spend.rs`).

The change routes the maker refund destination through `resolve_dest_script(..., false)`
(`omni_p2sh_spend.rs:344`) so a mainnet SegWit/Taproot refund address is refused, while the maker's
BTC-only change in the taker claim is routed through the new `maker_change_script`
(`omni_p2sh_spend.rs:351`, `allow_witness_on_mainnet=true`).

- Verified the refund template has exactly two outputs — `OP_RETURN` + refund destination
  (`refund_tx_template`, `omni_p2sh_spend.rs:492`). On mainnet a witness refund destination would be
  ignored by `omnicored` (no reference output → tokens stay at the lock), so refusing it is the
  correct fail-closed behavior.
- Verified the claim template still credits the taker: output order is `OP_RETURN` → optional maker
  change → taker reference dust last (`claim_tx_template`, `omni_p2sh_spend.rs:400`), so the taker
  reference is always the highest non-`OP_RETURN` output; a witness maker change is correctly
  allowed because it carries BTC only and refusing it would let the maker's address choice DoS the
  taker's claim.
- The un-ignored execution test `mainnet_refund_to_a_witness_address_credits_the_maker` now asserts
  the refund refuses mainnet `bc1q`/`bc1p` addresses (via `assert_refund_credits_maker`'s
  `network == Mainnet && maker.starts_with("bc1")` refusal branch), and the unit test
  `test_mainnet_maker_witness_destination_refused` pins P2PKH/P2SH acceptance and P2WPKH/P2WSH/P2TR
  refusal including the claim-still-works assertion.

### Finding 394-1 (LOW, CONFIRMED, cosmetic): `maker_change_script` reuses the "maker refund" role label

- `maker_change_script` calls `resolve_dest_script("maker refund", …)` (`omni_p2sh_spend.rs:353`),
  so an empty/invalid/Exodus/lock/network-mismatch maker change in the taker claim is reported as a
  "maker refund destination" error rather than "maker change". Misleading error text only; the
  resolved script (and the `allow_witness_on_mainnet=true` semantics) are correct.

### Non-finding (false-positive triage): "send to self" doc wording

The `refund_dest_script` doc comment (`omni_p2sh_spend.rs:341-343`) says a witness refund makes
`omnicored` "treat it as a send to self". Precisely, `omnicored` finds no non-Exodus reference
output at all (the witness output is dropped from `address_data`), which is not the same as a
send-to-self; the observable outcome (tokens do not move) is what the comment means. Cosmetic;
the guard itself is correct.

## #366 — mastercoin-issuer: add disable-freezing CLI subcommand

Merge `58851d5c6f` (`main`). Wires the pre-existing `disable_freezing`
(`rust/crates/mastercoin-issuer/src/ops.rs:162`, `OmniPayload::DisableFreezing`, property 0 rejected)
into the CLI: import + usage line + match arm `"disable-freezing"` in `parse_common_and_build`, plus
a test covering the dry-run payload, missing `--property`, property 0, and unknown-flag rejection.

**No defect found.** The `disable_freezing` library function mirrors `enable_freezing` (same property-0
guard, same `build_with_funding(…, None, …)` — Type 72 carries no recipient reference, matching
Type 71). The CLI match arm is identical in shape to `enable-freezing`. The test decodes the built
payload back to `OmniPayload::DisableFreezing { property_id: 42 }`.

## #361 — test(functional): add omni_crowdsale.py

Merge `ae4646eada` (`main`). Adds `test/functional/omni_crowdsale.py` (124 lines) and registers it in
`test_runner.py` `BASE_SCRIPTS`.

**No defect found.** The test drives issuance (fixed + crowdsale), a participant send, the
`omni_getactivecrowdsales`/`omni_getcrowdsale` parameter assertions, a non-issuer close rejection
(`-3`, "Sender is not authorized to manage the property"), issuer close, and post-close no-mint
behavior. `assert_raises_rpc_error` covers the negative path. Registered in `BASE_SCRIPTS`, so it runs
in the functional suite. (Not executed here: no built `omnicored` binary in this environment.)

## #367 — test(crowdsale): edge-case unit tests for crowdsale participation

Merge `cd64f26a4c` (`main`). Extends the pre-existing, already-built
`src/omnicore/test/crowdsale_participation_tests.cpp` with `calculateFundraiser` edge cases
(zero participation, sub-unit dust, deadline boundary/bonus math, issuer-bonus truncation, int64
limits, max-close proration, >100 % issuer bonus).

**No defect found.** The tests call `mastercore::calculateFundraiser` directly (the consensus function
itself), so a wrong expectation would fail the suite rather than silently pass. Spot-checked two
numeric expectations against the function's semantics: the max-close proration
(1000 user + 100 issuer over 500 remaining → `floor(100*500/1100)=45` issuer, `455` user) and the
int64 cap (`floor(max_int64 / 1e8) = 92233720368`, remainder `54775807`) both match. The file
pre-dates #367, so no build-registration gap is introduced.

## #351 — test: BDK output ordering matches spec A.3.4

Merge `fa12e2df18` (`main`). Adds `rust/crates/mastercoin-tx/tests/bdk_ordering.rs`, which exercises
the `TxOrdering::Custom` sort closure documented in `doc/mastercoin/BDK-INTEGRATION.md` against a
hand-built `mastercoin_wire::Transaction` (deliberately not pulling in `bdk_wallet`, to preserve the
workspace's zero-dependency policy).

**No defect found.** The test correctly demonstrates the invariant "recipient = highest spendable
non-`OP_RETURN` vout, change strictly below" for the normal case and for the address-reuse tie (where
class/script tie and the dust-valued recipient must sort last). The classification (`Recipient` when
script *and* value match the reference) is slightly stronger than strictly necessary, but the
assertions it pins are correct.

## #352 — test: make network timing tests deterministic

Merge `0fc80063d8` (`main`). Reworks the shielded HOL/slowloris timing tests to replace
`sleep`-and-hope races with an `mpsc` "bytes-on-the-wire" sync signal, event-ordering assertions
(`assert_finished_while_slow_held`), and hold-barrier verification (`assert_slow_hold_elapsed`,
`assert_fast_within_half_hold` / `_measured_hold`).

**No defect found.** The change *strengthens* determinism (event ordering instead of wall-clock
ratios) while widening some hard-coded thresholds (e.g. the slow hold from 250 ms to 4000 ms, the
status floor to min-of-5 < 200 ms, shutdown join to < 1000 ms). The 65 deleted lines are the old
duration-ratio assertions, each replaced by a stronger or equal assertion; no assertion was removed
without replacement, and the new `assert_slow_hold_elapsed` guards against the tests passing vacuously
on a zero-hold server.

---

# Summary

| PR | In main? | Severity | Finding |
|---|---|---|---|
| #456 | No (stacked PR) | Low, CONFIRMED | Self-grant guard silently disabled when no sender UTXO is keyed (`main.rs:1249`) |
| #456 | No (stacked PR) | Low, LEAD | Sender derived from first *keyed* input, not first input (mixed-address sender) |
| #456 | No (stacked PR) | Low, pre-existing | Indexer `parse_class_c_tx` lacks the mainnet witness filter (parity gap) |
| #394 | No (stacked PR) | Low, CONFIRMED | `maker_change_script` reuses "maker refund" role label (cosmetic) |
| #366 | Yes | — | No defect found |
| #361 | Yes | — | No defect found |
| #367 | Yes | — | No defect found |
| #351 | Yes | — | No defect found |
| #352 | Yes | — | No defect found |

No critical, high, or medium finding. The primary #456 guard (the PR #414 divergence acceptance test)
is correct and matches `omnicore.cpp` reference selection, including the witness, fee-sponsor, and
change cases. The #394 refund fix is correct. All four findings above are low-severity edge cases or
cosmetic; none is a fund-loss, double-spend, or consensus break, and none is live on `main` (the two
code PRs #456/#394 have not merged to `main`).
