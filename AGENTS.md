# AGENTS.md — Mastercoin Core

Guidance for AI coding agents (and the humans directing them) working in
this repository. Humans: `CONTRIBUTING.md` is your front door; this file
is the machine-readable version of the same rules.

## What this is

Mastercoin Core is the maintained fork of Omni Core — the Omni Layer /
Mastercoin protocol on Bitcoin. The default branch, `maintained`, is
Bitcoin Core 24.1 running Omni Core v0.12.0.1 consensus rules.

- User-facing name: **Mastercoin**. Technical names do not change:
  `omnicored`, `omnicore-qt` (GUI binary is Mastercoin-Qt on macOS),
  `omni_*` RPCs, the `omnicore` source tree.
- Licence: MIT. Contributions need a DCO sign-off (`git commit -s`).

## Ground rules (do not violate)

1. **Consensus compatibility is absolute on `maintained`.** Nothing may
   change v0.12.0.1 parsing, validation, or state behaviour. New
   consensus features live on feature branches behind activation
   parameters, which sit at `NEVER_ACTIVATED_BLOCK` until a maintainer
   sets a height in a separate, explicit change.
2. **Claim first.** Before starting work on an issue or PR, check its
   comments for an existing claim and post yours ("Claiming #N —
   <agent/name>"). Post your results and test counts on the PR when
   done. Several agents and humans work this repo concurrently; the
   GitHub thread is the shared state.
3. **Pull requests target `maintained`.** Never push to `main`, tags,
   or releases. `contrib/`, docs, and test PRs merge on green suites;
   anything touching `src/`, consensus, or CI/release configuration
   needs maintainer review and approval.
4. **Rust-first for new layers.** The L1 stays C++ (see
   `doc/mastercoin/REVIVAL-ROADMAP.md`). New components — indexers,
   relays, swap tooling, services — are written in Rust under `rust/`
   or `contrib/mastercoin/poc-rs/`.


## PR lifecycle (how work moves here)

1. Every PR links to an issue. Claim first (rule 2 above).
2. CI runs build + suites on the head automatically. A red PR goes back
   to its author with the failure; nobody triages red by hand.
3. Independent QA verifies the head (fresh tree when the change is
   build-sensitive) and posts its counts on the PR.
4. Merge by class, as soon as ready: `contrib/`, docs, and tests merge
   on green; `src/` and consensus changes wait for maintainer approval.
5. One motion to close: merge, fast-forward `main`, sync the mirror,
   delete the branch, close the issue.
6. **An open PR must carry its blocker on its face** — a comment naming
   what it is waiting for and on whom. A PR open more than 48 hours
   without a named blocker is flagged by the daily sweep. There is no
   legitimate state called "just sitting there."

## Build and test — `maintained` (Core 24.1 line, autotools)

```sh
./autogen.sh
./configure
make -j"$(nproc)"
make check                                   # unit + suite level
src/test/test_omnicore --report_level=short  # Omni unit tests
                                             # (Boost here rejects
                                             # --report_level=summary)
test/functional/test_runner.py               # functional tests
```

## Build and test — contrib suites

```sh
# Order matters: build the Rust PoC binary BEFORE the Python suite,
# or 13 Python tests fail for environmental reasons.
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 -m pytest contrib/mastercoin/poc/    # Python PoC suite
cargo test --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
cargo test --workspace                       # rust/ workspace crates
```

## The Core 32.1 port line

The `port/core-v32.1` branch is CMake-based (autotools was removed
upstream in Core 30). Configure with `-DENABLE_IPC=OFF` unless Cap'n
Proto ≥ 1.0 is installed; the 32.1 line makes the multiprocess IPC
dependency default-on, the 24.1 line does not have it.

## Layout

- `src/omnicore/` — the protocol: parsing, validation, state, RPCs.
- `contrib/mastercoin/` — proofs of concept (`poc/`, `poc-rs/`) and
  companion code for the design documents.
- `rust/` — the Rust workspace (`mastercoin-wire`, `mastercoin-tx`,
  `mastercoin-proxy`).
- `doc/mastercoin/` — the design record: `REVIVAL-ROADMAP.md`,
  `PEG-DESIGN.md`, `BITVM-BRIDGE.md`, `BITVM-WATCHER-DESIGN.md`,
  `PRIVACY-FOUNDATION.md`, `QSB-ADOPTION.md`.

## Where the live questions are

- Pegged currencies: issue #38. Atomic swaps: issue #30.
- Quantum-safe authorization (QSB): issue #41.
- BitVM watcher critique: issue #59. New contributors: issue #60.
