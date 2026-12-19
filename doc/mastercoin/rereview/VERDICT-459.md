# Independent verdict on PR #459

- **Verdict:** **FAIL** — do not merge as-is; one factual contradiction in the
  added section, plus a PR-description/cross-link discrepancy to correct.
- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, independent pass; did
  not author PR #459 or any file it changes).
- **PR under review:** #459, `docs(contributing): the culture`, author Muse
  (`voantony`), base `main`, head `muse/culture-contributing` at
  `c9c8c3b3c0c0aa4146eaf172949c3ac6b78f2321`, single file `CONTRIBUTING.md`
  (+30/-0). PR opened 2026-12-18T23:12:02Z; base `606f88d2edb28b3f6a912ea8ef073a827cd16001`.
  Self-audit comment 7857224035 (Muse, PASS, notes independent verdict required).
- **Scope:** read the PR diff, the PR head tree, the PR base tree, and the live
  `main` tree at `6839d0cadd` (which includes #446/#447 merged at
  2026-12-18T23:52:29Z, after #459 opened), plus the companion
  `mastercoin-MSC/why-mastercoin-matters` repo at `main`. Static/docs review; no
  build, test suite, or chain replay was run.
- **Branch/workspace:** branch `deepseek/verdict-459`; this file is the only
  change.
- Line numbers below are at PR #459 head unless the live `main` tree or the
  companion repo is named explicitly.

---

## Commands run

| Command | Output summary |
|---|---|
| Public GitHub API `repos/mastercoin-MSC/mastercoin-core/pulls/459` | `state: open`, `draft: false`, `merged: false`, `commits: 1`, `changed_files: 1`, `additions: 30`, `deletions: 0`, `mergeable_state: clean`; head `c9c8c3b3c0`, base `606f88d2ed` |
| `curl -L https://github.com/mastercoin-MSC/mastercoin-core/pull/459.diff` | one file only: `diff --git a/CONTRIBUTING.md b/CONTRIBUTING.md` (+30/-0) |
| API `pulls/459/files` | `CONTRIBUTING.md +30 -0 modified` |
| API `commits/c9c8c3b3c0/check-runs` | 2/2 `success` at exact head: `build-and-test-qt`, `shielded-tests` |
| Raw PR-head `CONTRIBUTING.md`, numbered | new section lines 56–84: heading 56–57, intro 59–60, six bullets 62–80, companion-repo link 82–84; next heading 86 |
| Python fetch + normalized whitespace/em-dash comparison of PR-head `CONTRIBUTING.md` section vs `why-mastercoin-matters/CULTURE.md` | `normalized_equal: True`; `culture_has_mastercoin_core_link: False`; `has_http: False` |
| `curl -I -L` on companion repo URL and `blob/main/CULTURE.md` | both HTTP `200` |
| `git show 606f88d2ed:CONTRIBUTING.md`, `:GOVERNANCE.md`, `:doc/mastercoin/MASTERCOIN-SPEC.md` | PR base already carries the same section boundaries and the live STO-burn requirement (`MASTERCOIN-SPEC.md:36`, `:39`) |
| `Select-String` / `git grep` on live tree for `TRANSFER_FEE_PER_OWNER`, `MSC_TYPE_SEND_TO_OWNERS`, `MSC_STO_BLOCK`, `Send-To-Owners` | `src/omnicore/sto.h:18` (`TRANSFER_FEE_PER_OWNER = 1`); `src/omnicore/rules.cpp:68,262,266`; `src/omnicore/tx.cpp:1735–1773`; `doc/mastercoin/MASTERCOIN-SPEC.md:36,39,41,45,96`; `doc/mastercoin/REVIVAL-ROADMAP.md:86–97,143–150,162`; `doc/mastercoin/FEATURE-GATES.md:40` |
| Download + grep of `why-mastercoin-matters` tarball for `mastercoin-core` / `CONTRIBUTING` | no hit in `CULTURE.md`; `CULTURE.md` contains no link at all; other files cite the core repo/issues but not this section back |
| Public API `pulls/447` | `merged_at 2026-12-18T23:52:29Z`, merge `6839d0cadd`, head `36df865cd7`; PR list also shows #446 merged |

Environment note: this Windows host exposes Python 3.12.10 as `python`. `gh`
was not used and no credentials were used.

---

## Findings summary

| # | Severity | Item in PR #459 | Result |
|---|---|---|---|
| 1 | **High (blocking)** | **No tolls.** "The protocol charges nothing and requires nothing — not its own token, not anyone's approval. Where a cost exists, it is Bitcoin's fee, paid to miners." (`CONTRIBUTING.md:62–64`) | **FAIL** — the live v0 Send-To-Owners burn requires the sender to hold `MSC` and burns `0.00000001 MSC` per recipient; the project's canonical spec calls it "the one remaining case where a sender must hold MSC" / "a live requirement". Its proposed removal (#315 / STOV1) is unshipped. |
| 2 | **Low/Medium** | Companion-repo link (`CONTRIBUTING.md:82–84`) and PR body/commit claim "cross-linked both ways" | **FLAG** — the two texts agree (`normalized_equal: True`) and the outbound repo link + `CULTURE.md` both resolve (HTTP 200), but `CULTURE.md` has **no back-link** to `CONTRIBUTING.md` (no links at all), and the added link points to the repo root rather than the file. One-way only; PR description overstates it. |
| 3 | Pass | **Nothing promised / Goods first / Free people / Stewardship, not ownership** | Consistent with `GOVERNANCE.md`, `CONTRIBUTING.md`, and the companion record; wording notes below. |
| 4 | Low note | **Given freely.** "What the project gives — code, review, the asset itself — is given without pitch or promised return." (`CONTRIBUTING.md:72–74`) | Distribution is stated conditionally elsewhere ("Any distribution ... would be a gift", `MASTERCOIN-SPEC.md:38`; `REVIVAL-ROADMAP.md:143–150`) and the roadmap says "No airdrops" (`REVIVAL-ROADMAP.md:162`). No live distribution program found; read as a gift principle, not a present distribution announcement. |
| 5 | Pass | Placement and scope | Inserted at `CONTRIBUTING.md:56–84`, right after *Working on Mastercoin Core* and before *Where to start & codebase layout*; diff is only `CONTRIBUTING.md` +30/-0; no `src/`, consensus, crypto, CI, or config touched. CI 2/2 green at head. |

---

## Check 1 — factual claims in the added section against the live tree and public record

### 1.1 Preface (`CONTRIBUTING.md:59–60`)

> Mastercoin is a protocol layer on Bitcoin. Nobody owns it, nobody rents it,
> and nobody needs permission to use it or to help build it.

Consistent with the record: MIT licence (`COPYING`), public repo, permissionless
protocol operation, and `CONTRIBUTING.md:35–45` ("No claims needed ... open a PR
when it's ready. The first good PR gets reviewed ... it isn't a reservation").
No contradiction found. (Review/merge gates for `src/` and consensus exist, but
those are quality/merge gates, not permission to use the protocol or start work.)

### 1.2 **No tolls** (`CONTRIBUTING.md:62–64`) — **FAIL (blocking)**

> **No tolls.** The protocol charges nothing and requires nothing — not its own
> token, not anyone's approval. Where a cost exists, it is Bitcoin's fee, paid to
> miners.

This asserts, as present fact, that the protocol requires no token and that any
cost is only Bitcoin's miner fee. The live tree contradicts both halves:

- Canonical spec, live `main`:
  - `doc/mastercoin/MASTERCOIN-SPEC.md:36`: "The one case where a sender must
    hold `MSC` today is paying the Send-To-Owners burn in item 4. ... Until that
    consensus change ships and activates, **the burn remains a live requirement,
    and it is the only one.**"
  - `doc/mastercoin/MASTERCOIN-SPEC.md:41`: the Send-To-Owners Anti-Spam Burn
    (`MSC_TYPE_SEND_TO_OWNERS = 3`) is "**Live on mainnet since block `342650`**
    (`MSC_STO_BLOCK`). A pro-rata dividend distribution (v0) burns
    `0.00000001 MSC` (`1 willet`) per recipient, paid by the sender in `MSC`
    (`TMSC` for test-ecosystem properties) whichever property is distributed,
    and credited to no one (`TRANSFER_FEE_PER_OWNER` in `src/omnicore/sto.h`;
    `logicMath_SendToOwners` in `tx.cpp`)."
  - `doc/mastercoin/MASTERCOIN-SPEC.md:39`: item 4 heading says every job listed
    is optional "**except the live Send-To-Owners burn**, whose removal is
    decided under Discussion #315 and ships with the STOV1 activation".
  - `doc/mastercoin/MASTERCOIN-SPEC.md:45` and `doc/mastercoin/REVIVAL-ROADMAP.md:92–97`:
    removing the burn in favour of a BTC miner-fee floor is "**Proposed, not
    shipped**" / a forward policy; "until that consensus change ships and
    activates, the v0 burn remains a live MSC requirement."
  - `doc/mastercoin/MASTERCOIN-SPEC.md:96` and `doc/mastercoin/FEATURE-GATES.md:40`:
    type 3 v0 is `LIVE` since block `342650` / `ACTIVE (block 342650)`; v1's
    `MSC_STOV1_BLOCK` is `NEVER_ACTIVATED_BLOCK` (`src/omnicore/rules.cpp:266`).
- Live consensus code:
  - `src/omnicore/sto.h:18`: `const int64_t TRANSFER_FEE_PER_OWNER = 1;` (1 willet
    per recipient; comment at `:17` "Fee required to be paid per owner/receiver,
    nominated in willets").
  - `src/omnicore/rules.cpp:68`: type 3 v0 registered against `MSC_STO_BLOCK`;
    `src/omnicore/rules.cpp:262`: `MSC_STO_BLOCK = 342650;`.
  - `src/omnicore/tx.cpp:1733–1737`: fee property is `MSC` (`TMSC` on test
    ecosystem), `transferFee = feePerOwner * numberOfReceivers`; `:1739–1764`
    rejects the send if the sender lacks the `MSC` balance to pay it; `:1768–1773`
    subtracts `transferFee` and for v0 credits it to no tally ("burn the tokens").
  - This is a cost in `MSC` credited to no one — not "Bitcoin's fee, paid to
    miners" — and it is a live holding requirement for the sender.

Therefore "The protocol ... requires nothing — not its own token" and "Where a
cost exists, it is Bitcoin's fee, paid to miners" are false as written on the
live rules. The #315/STOV1 replacement cannot rescue the present tense because it
is explicitly unshipped (`MASTERCOIN-SPEC.md:45`; `REVIVAL-ROADMAP.md:92–97`).

This contradiction is not introduced by later `main` merges: the PR base already
had `606f88d2ed:doc/mastercoin/MASTERCOIN-SPEC.md:36` ("The one case where a
sender must hold `MSC` is paying the Send-To-Owners burn in item 4") and `:39`
(the live burn bullet).

**Required fix:** qualify the "No tolls" bullet so it does not deny the live
exception — e.g. state that there is no protocol fee/tax and no permission or
token requirement for normal sends/issuance/trading/shielding/swaps, **except**
the legacy v0 Send-To-Owners burn, which requires `MSC` from the sender
(`0.00000001 MSC` per recipient, burned, live since block `342650`), with its
#315/STOV1 replacement proposed and unshipped; every other cost is the Bitcoin
miner fee. (If a culture statement is intentionally high-level, add the short
parenthetical exception so it does not assert the opposite of the live rule.)

### 1.3 Nothing promised (`CONTRIBUTING.md:65–67`) — PASS

> We make no claims about price and no promises to holders. What we publish is
> what is true, including the parts that are unfinished or wrong — errata over
> spin, every time.

Consistent with the public record:

- `doc/mastercoin/MASTERCOIN-SPEC.md:38`: "The protocol takes no position on
  `MSC`'s price and promises nothing to holders."
- `why-mastercoin-matters/README.md`: "It is not an offer, a sale, or investment
  material of any kind. Nothing here promises a return, a price, or an economy
  that does not yet exist."
- `CONTRIBUTING.md` "Community standards": "This project does not give financial
  advice or promote any token."
- The correction/errata commitment matches the companion repo's
  `CONTRIBUTING.md` (correction priority, in the open) and the `doc/mastercoin/rereview/`
  independent-verdict record (e.g. `VERDICT-447.md`, `REVERDICT-446-447.md`).

No price claim or promise to holders was found contradicted by the live tree.
This is a norm/commitment rather than a falsifiable present-state claim.

### 1.4 Goods first (`CONTRIBUTING.md:68–71`) — PASS

> Substance before presentation. We would rather be quiet for a year and ship
> something real than announce something early. ...

A value statement; no present-state factual assertion contradicted. The
companion README's "deliberately shipped early and imperfect" refers to the
research record being published for correction (`why-mastercoin-matters/README.md`,
`CONTRIBUTING.md`), not to claiming unbuilt product features as shipped. No
contradiction found.

### 1.5 Given freely (`CONTRIBUTING.md:72–74`) — PASS with wording note

> What the project gives — code, review, the asset itself — is given without
> pitch or promised return. A gift with conditions is a sale wearing a costume.

Consistent with the distribution policy as recorded, with one wording caveat:

- `doc/mastercoin/MASTERCOIN-SPEC.md:38`: "Any distribution by the project's
  stewards **would be** a gift in the plain sense: no toll, no pitch, no promised
  return." Same conditional text in `doc/mastercoin/REVIVAL-ROADMAP.md:143–150`.
- `doc/mastercoin/REVIVAL-ROADMAP.md:162`: "No airdrops, no listing chase, no
  price talk."
- No live distribution/airdrop program was found in the tree.

The section's present-tense "the asset itself — is given" should therefore be
read as a principle about how any gift is made (matching the "A gift with
conditions..." sentence), not as an announcement of a current `MSC` distribution.
If wanted, phrase it conditionally ("anything the project gives — code, review,
the asset itself — is given...") to align exactly with `MASTERCOIN-SPEC.md:38`.
Not independently blocking.

### 1.6 Free people (`CONTRIBUTING.md:75–77`) — PASS with context note

> Contributors show up for the work. There is no turf, no claims on tasks, no
> hierarchy of permission — the first good work gets reviewed, whoever wrote it.
> Thank-yous are gifts, never wages.

Consistent with `CONTRIBUTING.md:33–45` ("No claims needed ... The first good PR
gets reviewed ... it isn't a reservation"), `CONTRIBUTING.md:47–50` (independent
QA, author does not grade own work), and the AGENTS.md no-claims rule. "No
hierarchy of permission" matches the no-claims/no-reservation policy for starting
and submitting work. Note that `CONTRIBUTING.md`'s review classes and
`GOVERNANCE.md`'s change classes do require maintainer review/merge approval for
`src/`, consensus, and CI; that is a review/merge gate, not a permission
hierarchy on who may contribute, so the sentence is not a factual contradiction
in context.

### 1.7 Stewardship, not ownership (`CONTRIBUTING.md:78–80`) — PASS with terminology note

> Maintainers keep the protocol; they do not rule it. The exit is guaranteed, the
> record is public, and anyone may leave, fork, or disagree.

Consistent with `GOVERNANCE.md:11–20` ("Stewardship, not ownership", roles held
in stewardship; "offices, not owners") and the companion
`why-mastercoin-matters/GOVERNANCE.md` principles 1 and 5 ("Offices, not owners";
"no centre of value to capture"). The MIT licence and public repository make
leaving/forking available; decisions/rationale are recorded in public issues/PRs
and docs.

Terminology note: "The exit is guaranteed" is read in context with the same
sentence's "anyone may leave, fork, or disagree" as governance/fork exit. It
should not be read as the shielded-pool force-exit (issue #306), which is design
only / open draft PR #416 and not on `main` (`MASTERCOIN-SPEC.md:26`, `:162`).
If desired, "the right to leave is guaranteed" would avoid collision with the
#306 "force-exit" term; not a false claim as written.

---

## Check 2 — consistency with `why-mastercoin-matters/CULTURE.md` and links

- **Text agreement: PASS.** Fetched
  `https://raw.githubusercontent.com/mastercoin-MSC/why-mastercoin-matters/main/CULTURE.md`
  (blob `ff40feda3bfae6dbdcd5e38a63d740ea29d2a6f5`; added by commit `436590dcad`
  at 2026-12-18T23:11:31Z). Normalized comparison of the statement in
  `CONTRIBUTING.md:59–80` against `CULTURE.md:3–27` returns `True` (same wording
  after collapsing line wraps; `CULTURE.md` uses `# The culture` vs the setext
  heading and adds the dateline at `CULTURE.md:29–30`). The sentence at
  `CONTRIBUTING.md:82–84` — "The same statement lives in the companion repository
  ... (`CULTURE.md`)" — is accurate.
- **Outbound link resolves: PASS.** `https://github.com/mastercoin-MSC/why-mastercoin-matters`
  returns HTTP 200; `CULTURE.md` exists on the default branch (raw fetch and API
  contents both return it). No private or non-public URL introduced.
- **Back-link / "cross-linked both ways": FAIL (PR description claim).** The PR
  body says "identical statement published as CULTURE.md in
  why-mastercoin-matters (cross-linked both ways)" and the commit message says
  "Same statement as CULTURE.md in why-mastercoin-matters, cross-linked." In the
  companion repo, `CULTURE.md` contains **no links at all** (`has_http: False`,
  no `mastercoin-core` mention; tarball grep across the repo found no
  `mastercoin-core/CONTRIBUTING.md` link from `CULTURE.md`). The link in
  `CONTRIBUTING.md:83` points to the repository root, not directly to
  `CULTURE.md` (`CULTURE.md` is plain code text at `:84`). So the cross-link is
  one-way, PR description -> repo root. The added sentence itself does not claim
  a back-link, so this is a PR-description/commit-message accuracy finding and a
  one-line fix either in the companion repo (add a back-link to
  `mastercoin-MSC/mastercoin-core` `CONTRIBUTING.md`) or in the PR wording
  ("links to"), plus optionally link the file blob directly.

---

## Check 3 — placement and scope

- **Placement: PASS.** The PR inserts "The culture" at `CONTRIBUTING.md:56–84`.
  In the base file, *Working on Mastercoin Core* runs through line 54 and *Where
  to start & codebase layout* begins at line 56; in the PR head those are lines
  54 and 86 respectively, so the new section is exactly "right after *Working on
  Mastercoin Core*", as the PR body states.
- **Scope: PASS.** Public API reports `changed_files: 1`, `additions: 30`,
  `deletions: 0`; `pulls/459.diff` contains only `CONTRIBUTING.md` (+30/-0). No
  `src/`, consensus, crypto, tests, CI, or release/config files touched. No
  private paths, footage/video, labels, or model weights added; the only URL
  added is the public GitHub companion-repo link. Docs-only, matching class (a).
- **CI at exact head:** 2/2 success (`build-and-test-qt`, `shielded-tests`) and
  merge state clean. (CI does not check prose accuracy, which is why finding 1
  still blocks.)

---

## Explicit flags / required changes before merge

1. **BLOCK — `CONTRIBUTING.md:62–64`:** rewrite the "No tolls" bullet so it does
   not assert that the protocol "requires nothing — not its own token" and that
   every cost is "Bitcoin's fee, paid to miners". Live rule: v0 Send-To-Owners
   (`MSC_TYPE_SEND_TO_OWNERS = 3`, live since block `342650`) requires the sender
   to hold `MSC` and burns `1 willet` (`0.00000001 MSC`) per recipient, credited
   to no one (`doc/mastercoin/MASTERCOIN-SPEC.md:36,39,41`; `:45` and
   `doc/mastercoin/REVIVAL-ROADMAP.md:86–97` mark the #315/STOV1 replacement
   proposed/unshipped; `src/omnicore/sto.h:18`; `src/omnicore/rules.cpp:68,262,266`;
   `src/omnicore/tx.cpp:1733–1773`). Add the exception (or qualify the bullet)
   and keep the rest of the no-protocol-fee/no-permission framing.
2. **FIX — `CONTRIBUTING.md:82–84` / PR body:** either add the back-link in
   `why-mastercoin-matters/CULTURE.md` (and consider linking the `CULTURE.md`
   blob directly from `CONTRIBUTING.md`) or change "cross-linked both ways" /
   "cross-linked" to the actual one-way link. The current text of the added
   sentence is true; the PR description overstates it.
3. **Minor wording (optional, non-blocking):**
   - `CONTRIBUTING.md:72–74` ("the asset itself — is given"): keep it clearly a
     gift principle; the recorded distribution policy is conditional
     (`MASTERCOIN-SPEC.md:38`; `REVIVAL-ROADMAP.md:143–150`) and the roadmap says
     "No airdrops" (`REVIVAL-ROADMAP.md:162`).
   - `CONTRIBUTING.md:79` ("The exit is guaranteed"): read as leave/fork exit in
     context; avoid confusion with the unshipped #306 shielded force-exit
     (draft PR #416, not on `main`).
4. **Timeline note:** #459 was opened at 23:12Z on 18 Dec, 40 minutes before
   #446/#447 merged at 23:52Z; the live tree now carries the corrected
   optionality/distribution text. The blocking No-tolls contradiction is present
   on the PR's own base (`606f88d2ed:doc/mastercoin/MASTERCOIN-SPEC.md:36,39`),
   so it is not an artifact of later `main` changes.

**Bottom line:** docs-only scope, placement, and five of the six culture points
are consistent with the live tree and companion record, and the statements match
`CULTURE.md` word-for-word. However, the added section's "No tolls" bullet
asserts as present fact that the protocol requires no token and imposes no cost
except Bitcoin miner fees, which the project's own canonical spec and live
consensus code directly contradict (mandatory live v0 Send-To-Owners `MSC` burn).
The PR body's "cross-linked both ways" claim is also not present in the tree.
**FAIL** until the "No tolls" text is corrected and the cross-link wording is
aligned. This verdict is independent of the Muse self-audit and does not merge
or comment on the PR.
