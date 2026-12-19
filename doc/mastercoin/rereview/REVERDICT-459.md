# Delta re-verdict on PR #459

- **Verdict:** **PASS** — both required fixes verify at the new head; no blocking
  finding or flag remains in the PR-side delta.
- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did
  not author PR #459 or any file it changes).
- **Job:** `20261218-1958-deepseek-reverdict-459`.
- **PR under review:** #459, `docs(contributing): the culture`, author Muse
  (`voantony`), base `main`, head `muse/culture-contributing` at
  `e6ceab8313261aa3737e37c6e721f5e955c399a2` (prior reviewed head
  `c9c8c3b3c0c0aa4146eaf172949c3ac6b78f2321`), single file `CONTRIBUTING.md`.
- **Branch/workspace:** branch `deepseek/reverdict-459`; this file is the only
  change.
- **Scope:** delta only, per the job: (1) the rewritten "No tolls" bullet
  against live code and the canonical `main` docs, (2) the PR-side closing link
  to the companion `CULTURE.md`, and (3) the head-vs-`c9c8c3b3c0` diff scope.
  Everything that passed in `VERDICT-459.md` was not re-audited. The
  companion-repository state mentioned below was checked only for the outbound
  link and is explicitly not a PR failure condition per the job.

---

## Findings summary

| # | Prior finding | Result at `e6ceab8313261aa3737e37c6e721f5e955c399a2` |
|---|---|---|
| 1 | **Blocking:** "No tolls" denied the live Send-To-Owners `MSC` requirement | **PASS** — the bullet now names the live v0 STO burn as the one remaining exception, states 1 willet of `MSC` per recipient and the `MSC`-holding requirement, and says it ends when the STOV1 change ships and activates; matches `sto.h`, `rules.cpp`/`tx.cpp`, and `MASTERCOIN-SPEC.md` (including the #447 STOV1/#315 layering). |
| 2 | **Flag (PR-side):** closing link pointed at companion repo root | **PASS** — the closing link now points directly at `blob/main/CULTURE.md` and resolves (HTTP 200). |
| 3 | Diff scope | **PASS** — `git diff c9c8c3b3c0 e6ceab8313` touches only `CONTRIBUTING.md` (+6/-4), and only the no-tolls bullet and the closing link sentence. |

---

## Check 1 — "No tolls" bullet (`CONTRIBUTING.md:62–67`)

Bullet at the PR head, as written:

> **No tolls.** The protocol charges nothing and requires nothing — not its own
> token, not anyone's approval. Where a cost exists, it is Bitcoin's fee, paid to
> miners. One legacy exception is still live: the 2013 Send-To-Owners rule burns
> a willet of MSC per recipient, the one place a sender must still hold MSC. It
> ends when the STOV1 change ships and activates.

Read as a whole, the general no-toll statement is qualified by the explicit
present-tense exception, so the bullet no longer asserts that the protocol
requires no token. Each clause verifies:

- **Live v0 STO burn, 1 willet of `MSC` per recipient.** `src/omnicore/sto.h:17-18`:
  `//! Fee required to be paid per owner/receiver, nominated in willets` /
  `const int64_t TRANSFER_FEE_PER_OWNER = 1;` (and `_V1 = 1000` at `:19`, not
  live). `src/omnicore/rules.cpp:68`: `MSC_TYPE_SEND_TO_OWNERS` v0 registered
  against `MSC_STO_BLOCK`; `:262`: `MSC_STO_BLOCK = 342650;`. In
  `src/omnicore/tx.cpp:1734-1736`, the fee property is `MSC` (`TMSC` on the test
  ecosystem) and `transferFee = feePerOwner * numberOfReceivers`. `:1739-1764`
  rejects the send if the sender lacks the fee balance; `:1768-1773` subtracts
  the fee and, for v0, credits it to no tally (`// v0 - do not credit the
  subtracted fee to any tally (ie burn the tokens)`). This is a burned `MSC`
  holding requirement, not a Bitcoin miner fee.
- **The one place a sender must still hold `MSC`.** `doc/mastercoin/MASTERCOIN-SPEC.md:36`:
  "The one case where a sender must hold `MSC` today is paying the Send-To-Owners
  burn in item 4 ... Until that consensus change ships and activates, the burn
  remains a live requirement, and it is the only one." `:39` repeats that every
  listed job is optional "except the live Send-To-Owners burn". `:41` names it
  "Live on mainnet since block `342650`", burning `0.00000001 MSC` (`1 willet`)
  per recipient, paid in `MSC` (`TMSC` for test-ecosystem properties), credited
  to no one. `doc/mastercoin/REVIVAL-ROADMAP.md:86-95` likewise calls it live
  since block `342650` and "the one remaining case where a sender must hold
  `MSC`".
- **Ends when the STOV1 change ships and activates.** `MASTERCOIN-SPEC.md:36`
  records the 18 Dec 2026 maintainer ruling that the Discussion #315 change
  "ships with the STOV1 activation, so STOV1's fee is the miner-fee floor and
  the burn ends at that activation. Until that consensus change ships and
  activates, the burn remains a live requirement". `:45` keeps the replacement
  `Proposed, not shipped`; `:73` and `:96` mark `FEATURE_STOV1` /
  `MSC_STOV1_BLOCK` as `NEVER` / built-gated with v0 live at `342650`.
  `src/omnicore/rules.cpp:69,266` registers v1 at `MSC_STOV1_BLOCK =
  NEVER_ACTIVATED_BLOCK` and `:686` sets it only on `FEATURE_STOV1` activation.
  The bullet's future-tense "when the STOV1 change ships and activates" matches
  the layered canonical text merged via PR #447 (re-verified there in
  `REVERDICT-446-447.md`).
- **"2013" descriptor.** The Send To Owners message was added to the Mastercoin
  protocol specification in version 0.3.5 (previously 1.2), released 11 Nov 2013
  (public OmniLayer/spec `OmniSpecification-v0.6.adoc` Document History; the
  same spec records the transfer fee of `0.00000001` Mastercoins per receiving
  address and its unlock at block `342650`). On-chain mainnet activation was
  block `342650`, timestamp `2015-02-09T04:23:36Z` (public block explorer). The
  bullet calls it the "2013 Send-To-Owners rule", not "live since 2013", and the
  canonical docs' Part I maps live Type `3` dividends to the 2012/2013 whitepaper
  vision. No present-tense falsehood in the descriptor.

**Required fix from `VERDICT-459.md` is satisfied.**

---

## Check 2 — PR-side closing link (`CONTRIBUTING.md:85–86`)

> The same statement lives in the companion repository as
> [`CULTURE.md`](https://github.com/mastercoin-MSC/why-mastercoin-matters/blob/main/CULTURE.md).

- **Link resolves (PASS).** `curl -I -L` / `curl -s -o NUL -w "%{http_code}" -L`
  on `https://github.com/mastercoin-MSC/why-mastercoin-matters/blob/main/CULTURE.md`
  returns HTTP `200`, final URL unchanged. The raw equivalent
  `https://raw.githubusercontent.com/mastercoin-MSC/why-mastercoin-matters/main/CULTURE.md`
  also returns HTTP `200`, and the file content is the `# The culture`
  statement.
- **Non-blocking observation, companion-side only (not a PR failure per job):**
  the fetched companion `CULTURE.md` still carries the pre-edit "No tolls"
  bullet without the STO exception, so the two copies are temporarily out of
  sync on that bullet. The job explicitly reserves companion-repo state (the
  back-link and sync) for separate handling with the maintainer, so this does
  not change the PR verdict. The PR-side link, wording, and file target are
  correct.

---

## Check 3 — Diff scope from `c9c8c3b3c0`

- `git diff --numstat c9c8c3b3c0c0aa4146eaf172949c3ac6b78f2321 e6ceab8313261aa3737e37c6e721f5e955c399a2`:
  `6  4  CONTRIBUTING.md` — one file only.
- `git diff` shows exactly two hunks:
  1. the "No tolls" bullet replacing "Bitcoin's fee, paid to miners." with the
     same sentence followed by the two-sentence STO exception; and
  2. the closing sentence changing the companion-repo root link for the
     `blob/main/CULTURE.md` link.
- `c9c8c3b3c0` is an ancestor of `e6ceab8313` (`git merge-base --is-ancestor`
  exit 0), and the only commit between them is
  `e6ceab8313261aa3737e37c6e721f5e955c399a2 docs(contributing): qualify the
  no-tolls bullet with the live STO exception; link CULTURE.md file`.
- Public GitHub API for PR #459 confirms head
  `e6ceab8313261aa3737e37c6e721f5e955c399a2`, `commits: 2`,
  `changed_files: 1`, `additions: 32`, `deletions: 0`, `state: open`,
  `mergeable_state: clean`.

---

## Commands run and output summaries

| Command / check | Output summary |
|---|---|
| Public GitHub API `repos/mastercoin-MSC/mastercoin-core/pulls/459` | `state: open`, `draft: false`, `merged: false`, head `e6ceab8313261aa3737e37c6e721f5e955c399a2`, head ref `muse/culture-contributing`, base `606f88d2ed`, commits 2, changed_files 1, +32/-0, mergeable clean |
| `git cat-file -t c9c8c3b3c0`; `git log --oneline -3 e6ceab8313` | commit exists; `e6ceab8313 docs(contributing): qualify the no-tolls bullet ...` over `c9c8c3b3c0 docs(contributing): add The culture section` |
| `git diff --numstat c9c8c3b3c0 e6ceab8313`; `git diff c9c8c3b3c0 e6ceab8313` | `6 4 CONTRIBUTING.md`; two hunks only (no-tolls bullet, closing CULTURE.md link) |
| `git merge-base --is-ancestor c9c8c3b3c0 e6ceab8313`; `git log --format="%H %ad %s" --date=iso c9c8c3b3c0..e6ceab8313` | exit 0; exactly one commit `e6ceab8313...` (2026-12-19 00:52:11 +0000) |
| `git show e6ceab8313:CONTRIBUTING.md` (numbered) | No-tolls bullet at lines 62–67; closing link at lines 85–86 |
| `git show HEAD:src/omnicore/sto.h` | `TRANSFER_FEE_PER_OWNER = 1` (line 18), `TRANSFER_FEE_PER_OWNER_V1 = 1000` (line 19), per-owner willet comment (line 17) |
| `git show HEAD:src/omnicore/rules.cpp` grep `STO`/`STOV1` | v0 at `MSC_STO_BLOCK` (line 68), v1 at `MSC_STOV1_BLOCK` (line 69); mainnet `MSC_STO_BLOCK = 342650` (line 262), `MSC_STOV1_BLOCK = NEVER_ACTIVATED_BLOCK` (line 266); `FEATURE_STOV1` activation sets `MSC_STOV1_BLOCK` (line 686) |
| `git show HEAD:src/omnicore/tx.cpp` lines 1700–1790 | fee property `MSC`/`TMSC` (line 1734), v0 `feePerOwner = TRANSFER_FEE_PER_OWNER` (line 1735), `transferFee = feePerOwner * numberOfReceivers` (line 1736), insufficient-fee rejection (1739–1764), v0 burn credited to no tally (1768–1773) |
| `git show HEAD:doc/mastercoin/MASTERCOIN-SPEC.md` grep STO/STOV1 | lines 36, 39, 41, 45, 73, 96 as cited: live burn since `342650`, one remaining `MSC` requirement, STOV1/#315 ruling (burn ends at STOV1 activation, replacement proposed not shipped, STOV1 gated `NEVER`) |
| `git show HEAD:doc/mastercoin/REVIVAL-ROADMAP.md` lines 86–95, 136–139 | live v0 burn since `342650`, one remaining mandatory `MSC` hold, #315 change ships with STOV1 activation, remains live until then |
| `curl.exe -s https://blockstream.info/api/block-height/342650` + block fetch | height `342650`, timestamp `1423455816` = `2015-02-09T04:23:36Z` |
| Public raw `OmniLayer/spec` `master/OmniSpecification-v0.6.adoc` Document History / Send To Owners | Version 0.3.5 (previously 1.2), 11 Nov 2013, added "Send To Owners"; fee `0.00000001` Mastercoins (`Test Mastercoins` for test ecosystem) per receiving address; unlocked at block `342650` |
| `curl.exe -L` on `https://github.com/mastercoin-MSC/why-mastercoin-matters/blob/main/CULTURE.md` | HTTP `200`, final URL same |
| `curl.exe -L` on companion raw `main/CULTURE.md` | HTTP `200`; content fetched (still has pre-edit No-tolls bullet; cited only as companion-side observation, not a failure) |

Environment note: public HTTPS reads only; `gh` was not used and no
credentials were used. Python 3.12.10 was used only to parse public JSON and
convert a timestamp; no build, test suite, or chain replay was run.

---

## Limits

- Delta docs review only; no build, functional suite, or chain replay was run.
- Passed items from `VERDICT-459.md` were not re-audited.
- Companion-repository state is explicitly excluded from the PR verdict by the
  job; only the PR-side link target/resolution was checked.
- No PR branch was edited; this report file is the only workspace change. No
  GitHub comments, labels, or merges were made.
- PR #389 and branch `audit/cohesion-384` were not read. No credential or
  secrets path was read.
