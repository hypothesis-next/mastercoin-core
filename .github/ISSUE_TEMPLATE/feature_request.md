---
name: Feature or protocol design proposal
about: Propose a new capability, L2 tool, or gated L1 protocol extension
title: ''
labels: enhancement
assignees: ''
---

<!-- Note: Any change touching L1 consensus, transaction parsing, or activation parameters
     MUST be discussed and approved at the design stage before opening a code PR (see CONTRIBUTING.md). -->

**Problem or motivation**
<!-- What concrete user, operator, or protocol problem does this solve? -->

**Layer placement (`doc/mastercoin/MASTERCOIN-SPEC.md` §1.2)**
<!-- Which layer does this belong on and why?
     - [ ] L2 / Off-chain / Tooling (`rust/` or `contrib/mastercoin/` — zero L1 consensus impact)
     - [ ] Dual (L1 + L2)
     - [ ] L1 Consensus (`src/omnicore/` — requires `NEVER_ACTIVATED_BLOCK` gate on mainnet) -->

**Proposed design**
<!-- Describe wire formats, RPCs/CLI surface, security invariants, and failure modes. -->

**Alternatives considered**
<!-- Could an L1 proposal be solved purely on L2 instead? What trade-offs were weighed? -->

**Additional context**
<!-- Links to sections of MASTERCOIN-SPEC.md, related issues/PRs, or prior art. -->
