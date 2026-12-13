Contributing to Mastercoin Core
===============================

Thank you for helping build this. Mastercoin Core is the forward
implementation of the Omni protocol (Mastercoin) on Bitcoin: the same chain,
the same assets, and the same consensus rules as Omni Core, maintained and
developed again. This document describes how work actually happens here. It
is adapted from the Bitcoin Core and Omni Core contributing guides, shortened
to what a contributor to this repository needs.

The short version: pull requests target the `main` branch, consensus
work starts as a design discussion, every commit carries a DCO sign-off, and
the maintainer's word on direction, activation, and merges is final.

Which branch?
-------------

`main` is the default and integration branch. It runs Bitcoin Core 24.1 with
Omni Core v0.12.0.1 consensus rules, and it must stay consensus-compatible
with that release line. Open pull requests against `main` (`maintained` was
the legacy name of this branch and is no longer a development target).

Builds and releases ship user-facing **`mastercoin-qt`**, **`mastercoind`**,
and **`mastercoin-cli`** binaries/aliases alongside the backward-compatible
`omnicore-qt`, `omnicored`, and `omnicore-cli` technical names. RPC commands
stay `omni_*` and the L1 transaction marker stays `"omni"` for consensus and
ecosystem compatibility. The user-facing name is **Mastercoin**.

Design first for consensus work
-------------------------------

Anything that touches consensus, the transaction parser, or activation
parameters starts as a GitHub issue describing the design, and gets
maintainer answers before code is written. This is not a formality: the
worked example is issue #41, where a proposed consensus feature (QSB spend
authorization) was discussed, answered, and only then implemented as a
sequence of pull requests, each reviewed on its own head.

Small fixes, tests, and documentation may go straight to a pull request. If
you are unsure whether your change counts as consensus work, open the issue
and ask — asking is cheap, and a rejected consensus PR is not.

Activation discipline
---------------------

New consensus features ship behind feature gates in
`src/omnicore/rules.h` and `src/omnicore/rules.cpp`, following the existing
`FEATURE_*` / `*_BLOCK` pattern. Mainnet activation heights stay at
`NEVER_ACTIVATED_BLOCK` until a separate, explicit maintainer activation
decision sets them. Testnet and regtest gating may differ per feature; if
yours does, state the gating for every network in the pull request.

Consensus compatibility is verified by replaying mainnet history. If your
pull request claims compatibility, say how you checked: which suites, at
which heights, against which baseline.

Sign-off (DCO)
--------------

All contributions require a Developer Certificate of Origin sign-off:

    git commit -s

There is no CLA. By signing off you certify the DCO text at
https://developercertificate.org/.

Testing
-------

A pull request must build, and the unit and functional suites must pass on
its head. Report suite counts in the pull request body. When failures exist,
state whether they are identical on the unmodified `main` baseline —
the baseline note in PR #52 is the pattern to follow. "Zero new failures
versus baseline" is an acceptable result when the baseline itself is not
clean; an unexamined failure is not.

For the Rust workspace under `rust/` and proof-of-concept / tooling code under
`contrib/mastercoin/`:

- Run the Rust workspace suite from the repository root with
  `cargo test --release --manifest-path rust/Cargo.toml` (`--release` is
  recommended because the workspace's `std`-only pure-Rust cryptography runs in
  a couple of seconds optimized versus roughly two minutes unoptimized).
- The Python PoC suite needs the Rust PoC binary built first. On a clean
  machine, run
  `cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml`
  before `python3 -m pytest contrib/mastercoin/poc/`, or 13 tests fail
  environmentally because the `mastercoin-shielded` binary is missing. Those 13
  failures are a build-order issue, not regressions.
- Once `src/omnicored` and the release Rust CLI binaries are built,
  `python3 contrib/mastercoin/tools/regtest_rust_e2e.py` exercises the live
  end-to-end regtest stack (`omnicored`, `mastercoin-proxy`,
  `mastercoin-issuer`, `mastercoin-tx`, `mastercoin-sponsor`, and MetaDEx) in
  around ten seconds with zero external Python packages.

Review
------

Peer review is how this codebase stays trustworthy. Expect review comments
on consensus-adjacent code to be thorough, and expect to be asked for tests
that fail before your change and pass after it for anything that fixes a
bug. Keep commits focused, write commit messages that explain why, and do
not fold unrelated changes into a pull request.

Coordination comments ("claiming this", "reviewing this head") on issues
and pull requests are informational — they help contributors avoid
duplicating work, but they do not reserve work and do not block anyone.

Security
--------

Never report a vulnerability as a public issue or pull request. Report it
privately, as described in `SECURITY.md`: GitHub's private vulnerability
reporting for this repository, or email to antonyvo@mastercoin.org.
Coordinated disclosure is the norm here; give the maintainer a chance to
ship a fix before anything is public.

The rust/ and contrib/mastercoin/ fast lane
-------------------------------------------

Non-consensus Rust layers live under `rust/`, and research, proofs of concept,
specifications, and verification tooling live under `contrib/mastercoin/`. Pull
requests confined to `rust/`, `contrib/mastercoin/`, documentation, or tests —
with green CI suites and independent QA verification — follow a faster merge
path. Anything touching `src/`, consensus, or CI/release configuration always
requires explicit maintainer review and approval, whatever tree it starts in.

Credit
------

Adopted and ported work carries attribution. If your contribution brings in
design or code from another project, include a credit block naming its
origin and keep that attribution intact when the code moves. The precedents
are `doc/mastercoin/QSB-ADOPTION.md` and `doc/mastercoin/DUCTOR-ADOPTION.md`:
this project names its sources.

Communication
-------------

GitHub issues and pull requests are the project's record — design
decisions, review verdicts, and activation decisions happen there, in the
open, where the next contributor can find them. There is no IRC channel or
mailing list for this fork; if you arrived here from the upstream documents,
those channels belong to other projects.

Maintainer
----------

Mastercoin Core is maintained by the mastercoin-MSC maintainers.
Maintainers of adopted components keep credit for their work; direction,
activation heights, and merges are the maintainer's call.
