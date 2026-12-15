Maintainers
===========

Who holds which role in Mastercoin Core, and how roles change.
Governance rules — change classes, protocol authority, succession
— are in [GOVERNANCE.md](GOVERNANCE.md). This file is the record
of people; keep it current in the same change that alters a role.

Roles
-----

- **Lead maintainer** — final call on consensus-class changes,
  activations, protocol-authority rotation, and releases; owns
  the merge queue for classes 3–5 in GOVERNANCE.md.
- **Maintainers** — review and merge classes 1–2; may merge
  class 3 after the stated checks.
- **Reviewers** — contributors with a record of substantive
  reviews, who review pull requests and give a recommendation;
  merging stays with the maintainers under the change classes in
  GOVERNANCE.md.
- **Contributors** — anyone with merged work. Contribution is the
  only route to a reviewer or maintainer role: seats are earned by
  stewardship demonstrated in the open.

Current holders
---------------

| Role | Holder | Since | Notes |
|---|---|---|---|
| Lead maintainer | Antony Vo ([@voantony](https://github.com/voantony)) | 2026 | Holds the role in stewardship — see GOVERNANCE.md. The seat returns to the protocol's inventor, J.R. Willett, if he wishes to resume it. |
| Organisation owner (mastercoin-MSC) | Antony Vo | 2026 | Restored owner/admin of the GitHub organisation. |

Maintainer and reviewer seats beyond the above are filled as
contributors establish a record; this table is updated when that
happens, not in anticipation of it. Organisation membership and
repository permissions are recorded on GitHub itself and are not
duplicated here beyond the roles above.

Becoming a reviewer
-------------------

1. Contribute in the open, and build a record of a few
   substantive pull request reviews or merged pull requests.
2. An existing maintainer proposes the reviewer role; the change
   is recorded in the table above.
3. There is no application form and no fee, token, or stake
   involved at any step.

Reviewers who keep stewarding the project over time are the
natural candidates for the maintainer path below.

Becoming a maintainer
---------------------

1. Contribute — code, review, testing, reproducible builds, or
   documentation — in the open, over time.
2. Demonstrate the succession basics for the role: build the
   release reproducibly, replay the chain to tip, run the test
   suites and read their results honestly.
3. An existing maintainer proposes the change to this file; the
   lead maintainer records it. There is no application form and
   no fee, token, or stake involved at any step.

Stepping down and succession
----------------------------

- Stepping down is a normal, amicable act: update this file,
  hand over any infrastructure access in the same change window,
  and the record shows a clean transfer. Silence — disappearing
  while holding a role or a key — is the failure mode this file
  exists to prevent.
- If the lead maintainer becomes unreachable, the maintainers of
  record select a successor from among themselves and record the
  change here with its rationale; protocol authority, if a
  rotation is needed, follows the height-gated procedure in
  GOVERNANCE.md and nothing faster.
- Key material for protocol authority is held by its threshold
  holders only and is never recorded in this repository, in
  whole, in part, or by reference to its location.
