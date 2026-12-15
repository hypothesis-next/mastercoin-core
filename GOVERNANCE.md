Governance
==========

How Mastercoin Core is governed: who may change what, how protocol
authority is held, and how the project is organised to outlive any
individual maintainer. The companion evidence and briefing record
lives in
[mastercoin-MSC/why-mastercoin-matters](https://github.com/mastercoin-MSC/why-mastercoin-matters);
this document is the operative one for this repository.

Stewardship, not ownership
--------------------------

The protocol was invented by J.R. Willett (whitepaper, January
2012; Exodus launch, August 2013). The current maintainers hold
their roles **in stewardship**: the aim is a protocol organised
into perpetuity — offices, not owners. If the inventor wishes to
resume a leading role, that seat is his. No governance change in
this repository is a contest with, or a takeover of, any other
implementation or organisation of the same protocol lineage.

What "governed" means here is deliberately narrow. Most of what
makes this protocol durable is not discretionary at all:

- **History is consensus.** Protocol state is re-derived from
  Bitcoin chain history on every reparse. Historical rules,
  activations, and constants are never re-interpreted, edited, or
  "cleaned up" — a change that alters replay of past blocks is
  not a governance decision, it is a fork, and is out of scope.
- **`main` stays consensus-compatible** with Omni Core v0.12.0.1
  mainnet rules. New consensus behaviour is developed only on
  feature branches and ships parked behind activation gates
  (`NEVER_ACTIVATED_BLOCK` on mainnet until a deliberate,
  separately approved activation).

Change classes
--------------

Changes are handled by class, with the strictest class governing
any mixed change:

1. **Documentation and `contrib/mastercoin/` tooling** — ordinary
   review; may merge on a green suite.
2. **Non-consensus code** (wallet, RPC presentation, Qt, L2 tools
   that do not interpret chain state) — maintainer review plus a
   full-suite pass on the exact head.
3. **Consensus-adjacent code** (parser, persistence, activation
   logic that does not change outcomes on any historical or
   current block) — design discussion first, full-suite pass, and
   an explicit replay check.
4. **Consensus changes and activations** — design first, as an
   issue or discussion, before code; implementation on a feature
   branch, parked; activation is a separate, later decision,
   never bundled with the code that implements it.
5. **Protocol authority changes** (activation / deactivation /
   alert keys, see below) — height-gated rotation only, per the
   dedicated section. Never a direct substitution.

Merging authority follows the class: class 1–2 by any maintainer
after the stated checks; class 3–5 by the lead maintainer.
Releases are built reproducibly (Guix) and attested by more than
one builder; a release is not official on one person's say-so.

Protocol authority: activation, deactivation, alerts
-----------------------------------------------------

The protocol carries three narrow, thresholded powers, inherited
from the original design and hard-coded in the reference
implementation:

- **Feature activation** (transaction type 65534) — a 4-of-5
  multisig authorises activating a feature that the code already
  contains and gates.
- **Feature deactivation** (transaction type 65533) — a 3-of-5
  multisig.
- **Alerts** (transaction type 65535) — the deactivation multisig
  plus individual keys, able to notify (and, in the inherited
  design, force expiry of) outdated clients.

These powers are **narrow by design**: they cannot move funds,
change balances, or rewrite history, and there is no protocol fee
or treasury for anyone to capture. The keys as shipped in v0.12.0.1
are held by the original era's contributors. That is a succession
problem, not a legitimacy problem: dormant keys cannot activate
needed features or respond to an emergency.

### Rotation is height-gated — and why

Authority rotation in this codebase replaces the authorised
addresses **from a chosen block height onward**, leaving the
historical addresses in force for all earlier blocks. This is not
ceremony. Activations and alerts are re-derived during replay:
substituting addresses outright would change the interpretation of
historical blocks and break consensus with every node that parsed
them under the original keys. Any rotation therefore:

1. introduces the successor multisig(s) — thresholded, with seats
   earned by demonstrated stewardship of the protocol, not by
   appointment alone;
2. sets a future rotation height on mainnet (test networks may
   rotate immediately);
3. ships in a release and takes effect only as nodes upgrade and
   the height passes.

Until all three steps complete, the historical authority remains
exactly as it is. A rotation document, when one is proposed,
records the successor addresses, the height, and the rationale in
this repository before the release that carries it.

Succession
----------

- Roles and their current holders are recorded in
  [MAINTAINERS.md](MAINTAINERS.md) and kept current in the same
  change that alters them.
- Succession is **rehearsed, not assumed**: a successor must be
  able to build the release reproducibly, replay the chain to
  tip, and operate the project's infrastructure before they are
  needed, not after.
- The resurrection test for the whole arrangement: *if everyone
  currently involved vanished for ten years, could a stranger
  rebuild from the specification and test vectors, replay to tip,
  and resume?* Governance changes are judged against that test.

Proposals and disputes
----------------------

Protocol-level proposals follow the open, BIP-style pattern:
a written proposal in this repository or its Discussions, public
review, a reference implementation, and activation only under the
classes above. Disagreements are settled on the written record —
sources and test results over seniority. Where a question is
genuinely a maintainer's call, the lead maintainer decides and
records the reasoning in the pull request or issue.

Non-goals
---------

- No custody of user funds, ever; no fee-charging relay or
  service operated as part of the protocol; no protocol fee or
  treasury. (Open-source, non-custodial protocol code and
  specifications only.)
- No retroactive changes to history, balances, or property
  records under any framing.
- No governance token, foundation treasury, or pay-to-participate
  mechanism: there is nothing here to capture, and keeping it
  that way is a design goal, not an oversight.
