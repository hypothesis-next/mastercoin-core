<!-- Read CONTRIBUTING.md before submitting. Target `main` and sign off commits with `git commit -s` (DCO). -->

### Summary & Motivation
<!-- What does this PR change, and why? -->

**Related issue:** <!-- e.g. Fixes #123 or Refs #38 -->

### Scope & Merge Class
- [ ] **Non-consensus (`rust/`, `contrib/mastercoin/`, `doc/`, or tests only)** — zero L1 consensus impact
- [ ] **Core / C++ / CI (`src/`, `rules.{h,cpp}`, build or `.github/workflows/`)** — requires explicit maintainer review

### Consensus & Activation Checklist *(if touching `src/omnicore/`)*
- [ ] Preserves 100% Omni Core `v0.12.0.1` mainnet consensus behavior on existing heights
- [ ] Any new consensus rule is gated behind `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) on mainnet, and `FEATURE-GATES.md` passes `python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md`

### Consensus review rule *(if this changes how state is computed from the chain: parsing, validation, balances, activation)*
<!-- See "Consensus review rule" in CONTRIBUTING.md. Docs, tooling, the explorer and the playground skip this. -->
- [ ] Spec section added or updated in `doc/mastercoin/MASTERCOIN-SPEC.md`
- [ ] Tests derived from the spec
- [ ] Signet run done, result reported below
- [ ] Needs approval from at least one human reviewer other than the author and the maintainer before merge

### Verification & Test Counts
<!-- Paste the exact commands run and pass/skip counts on this PR's head SHA (e.g. `cargo test --release --manifest-path rust/Cargo.toml`, `make check`, `test_runner.py`). -->
