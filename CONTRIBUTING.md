Contributing to Mastercoin Core
===============================

Thank you for helping build Mastercoin Core — the maintained forward
implementation of the Mastercoin / Omni Layer protocol on Bitcoin: the same
chain, the same property IDs, and Omni Core `v0.12.0.1` mainnet consensus
rules, paired with a zero-dependency (`std`-only) Rust L2 privacy, swap, and
commerce stack.

The short version
-----------------

1. **Read the architecture first:** [`doc/mastercoin/MASTERCOIN-SPEC.md`](doc/mastercoin/MASTERCOIN-SPEC.md)
   defines what belongs on L1, L2, or both; [`doc/mastercoin/FEATURE-GATES.md`](doc/mastercoin/FEATURE-GATES.md)
   lists every L1 activation gate.
2. **Target `main`:** Open all pull requests against `main` (`maintained` was
   the legacy branch name and is retired for new PRs).
3. **Design first for consensus:** Any change touching L1 consensus, the
   transaction parser, or activation parameters starts as a GitHub Issue or
   Discussion before code is written, and ships parked at
   `NEVER_ACTIVATED_BLOCK` on mainnet.
4. **Sign off commits (DCO, no CLA):** Use `git commit -s`
   (https://developercertificate.org/).
5. **Show your test evidence:** Include exact unit/functional/cargo test counts
   in your PR description.

New here? Follow
[`doc/mastercoin/FIRST-PR.md`](doc/mastercoin/FIRST-PR.md) — *Your first PR in
30 minutes* — from clone to open pull request on the Rust workspace, without
building the C++ daemon.

Working on Mastercoin Core
--------------------------

**No claims needed.** Pick an issue —
[`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue)
and
[`help wanted`](https://github.com/mastercoin-MSC/mastercoin-core/labels/help%20wanted)
are scoped to be finishable — check the open PRs so you don't duplicate work
already in flight, and open a PR when it's ready. The first good PR gets
reviewed. You're welcome to say in the issue thread that you're working on
something; it helps others coordinate, but it isn't a reservation — and the
same goes for any maintainer or automated work you see on an issue: it stays
open to everyone until a PR lands. Want to team up? Coordinate in the issue
thread or Discussions before submitting.

Every PR gets CI on its exact head and an independent QA verdict with test
counts, posted on the PR — the author doesn't grade their own work, and
consensus and cryptography get two independent verdicts. Merge follows the
classes in *Pull request flow & review classes* below.

Security issues are never posted publicly — see `SECURITY.md` for private
reporting. And if you'd rather try to break something than build it, that is
welcome too: a finding with evidence gets a verdict the same way a PR does.

The culture
-----------

Mastercoin is a protocol layer on Bitcoin. Nobody owns it, nobody rents
it, and nobody needs permission to use it or to help build it.

- **No tolls.** The protocol charges nothing and requires nothing — not
  its own token, not anyone's approval. Where a cost exists, it is
  Bitcoin's fee, paid to miners. One legacy exception is still live: the
  2013 Send-To-Owners rule burns a willet of MSC per recipient, the one
  place a sender must still hold MSC. It ends when the STOV1 change
  ships and activates.
- **Nothing promised.** We make no claims about price and no promises to
  holders. What we publish is what is true, including the parts that are
  unfinished or wrong — errata over spin, every time.
- **Goods first.** Substance before presentation. We would rather be
  quiet for a year and ship something real than announce something
  early. We have one first impression with everyone; we spend it
  carefully.
- **Given freely.** What the project gives — code, review, the asset
  itself — is given without pitch or promised return. A gift with
  conditions is a sale wearing a costume.
- **Free people.** Contributors show up for the work. There is no turf,
  no claims on tasks, no hierarchy of permission — the first good work
  gets reviewed, whoever wrote it. Thank-yous are gifts, never wages.
- **Stewardship, not ownership.** Maintainers keep the protocol; they do
  not rule it. The exit is guaranteed, the record is public, and anyone
  may leave, fork, or disagree.

The same statement lives in the companion repository as
[`CULTURE.md`](https://github.com/mastercoin-MSC/why-mastercoin-matters/blob/main/CULTURE.md).

Where to start & codebase layout
--------------------------------

You do **not** need to build the full C++ daemon if you are working purely on
the Rust workspace, tooling, or documentation:

- **`rust/crates/` (`std`-only Rust workspace — fastest newcomer entry):**
  12 crates with **zero external `crates.io` dependencies** (`mastercoin-wire`,
  `mastercoin-tx`, `mastercoin-proxy`, `mastercoin-indexer`,
  `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-issuer`,
  `mastercoin-shielded`, `mastercoin-swap`, `mastercoin-desktop`,
  `mastercoin-mcp`, `mastercoin-mobile-ffi`). Builds and tests offline in seconds with standard `cargo`.
- **`contrib/mastercoin/`:** Hybrid-PQ shielded proof-of-concept (`poc/`,
  `poc-rs/`), QSB GPU grinders (`qsb/`), Web UI assets (`ui/`), and
  verification tools (`tools/regtest_rust_e2e.py`,
  `tools/feature_gate_inventory.py`, `tools/gen_omni_fuzz_corpus.py`).
- **`src/omnicore/` & `src/qt/`:** C++ L1 protocol engine (`mastercoind`),
  **Mastercoin-Qt** desktop wallet (`mastercoin-qt`), unit tests
  (`src/omnicore/test/`), and libFuzzer harnesses (`src/test/fuzz/omni_*.cpp`).
- **`doc/mastercoin/`:** Canonical protocol specifications and audits (indexed
  in [`doc/mastercoin/README.md`](doc/mastercoin/README.md)).

Look for issues labeled
[`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue)
or [`help wanted`](https://github.com/mastercoin-MSC/mastercoin-core/labels/help%20wanted)
if you want a well-scoped starting task.

Building
--------

### Track A: Rust workspace only (`rust/` & `contrib/mastercoin/poc-rs/`)

Requires only a standard `rustc` / `cargo` toolchain:

```sh
cargo build --release --manifest-path rust/Cargo.toml
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
```

### Track B: C++ L1 daemon (`mastercoind`) & `Mastercoin-Qt`

See [`doc/build-unix.md`](doc/build-unix.md) (Linux) or
[`doc/build-osx.md`](doc/build-osx.md) (macOS) for full platform details. On
Ubuntu / Debian:

```sh
sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
  bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev

./autogen.sh
# Headless with BDB (matches Linux CI):
./configure --without-gui --disable-bench --with-incompatible-bdb
# Or headless SQLite-only without BDB:
# ./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
make -j"$(nproc)"
```

Add `--with-gui=qt5` (after installing `qtbase5-dev qttools5-dev
qttools5-dev-tools libqrencode-dev`) to build `src/qt/mastercoin-qt`.

*(Note: Builds provide `mastercoin-qt`, `mastercoind`, and `mastercoin-cli`
alongside legacy `omnicore*` aliases. JSON-RPC method names stay `omni_*` and
the L1 Class C marker stays `"omni"` for ecosystem compatibility.)*

Testing
-------

Every pull request must build cleanly and pass the suites covering the modified
area. Report exact pass/skip counts in your pull request body. If a baseline
failure exists on unmodified `main`, note that explicitly ("zero new failures
versus `main` baseline at `<sha>`").

### Rust & `contrib/mastercoin/` suites

```sh
# 1. Workspace unit & integration tests (always pass --release; pure-Rust
#    big-int crypto runs in ~2s optimized vs ~2m unoptimized):
cargo test --release --manifest-path rust/Cargo.toml

# 2. Shielded PoC suites (build poc-rs BEFORE running Python tests, or 13
#    Python tests fail environmentally due to missing mastercoin-shielded bin):
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py'
python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py'
cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml

# 3. Full-stack live regtest E2E (~10s, stdlib Python; requires built omnicored):
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-proxy --bin mastercoin-tx \
  --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer
python3 contrib/mastercoin/tools/regtest_rust_e2e.py
```

### C++ unit, functional & gate-inventory suites

```sh
# Full unit suite:
make -j"$(nproc)" check

# Fast incremental Omni C++ unit target:
make -C src -j"$(nproc)" test/test_omnicore
src/test/test_omnicore --report_level=short

# All 26 Omni functional tests:
python3 test/functional/test_runner.py test/functional/omni_*.py

# Feature-gate registry check (run whenever rules.h, rules.cpp, or FEATURE-GATES.md changes):
python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md
```

For Clang `libFuzzer` + ASan/UBSan parser fuzzing, follow
[`doc/mastercoin/fuzzing-omni.md`](doc/mastercoin/fuzzing-omni.md).

Common protocol & codebase gotchas
----------------------------------

- **Zero external `crates.io` dependencies in `rust/`:** All crates under
  `rust/crates/` are strictly `std`-only so offline, sandboxed, and reproducible
  builds work without third-party crate supply-chain risk.
- **Class C recipient reference output ordering (`src/omnicore/omnicore.cpp`):**
  `omnicored` selects the **highest-`vout`** spendable non-`OP_RETURN` output as
  the Class C token recipient and **explicitly skips `ExodusAddress`**
  (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
  Always place BTC change outputs at a lower `vout` than the intended recipient
  reference output.
- **Mirrored shielded modules:** `bulletproofs.rs`, `keccak.rs`, `merkle.rs`,
  `pq_kem.rs`, `secp256k1.rs`, `sha256.rs`, `shielded.rs`, `shielded_m2.rs`,
  `shielded_v2.rs`, `surjection.rs`, `triptych.rs`, and `wal.rs` exist in both
  `contrib/mastercoin/poc-rs/src/` and `rust/crates/mastercoin-shielded/src/`.
  Keep edits across mirrored files in sync; run
  `python3 contrib/mastercoin/tools/check_shielded_mirror.py` to check (the
  shielded CI runs it via `contrib/mastercoin/tools/tests/`).

Pull request flow & review classes
----------------------------------

1. **Coordinate in the open:** Check open issues and pull requests first so you
   do not collide with in-flight work. No need to claim an issue or announce
   yourself — open a PR when it's ready; the first good PR gets reviewed. A
   comment saying you're working on something is welcome for coordination,
   but it isn't a reservation.
2. **Design first for consensus work:** Anything touching L1 consensus,
   transaction parsing, or activation heights starts as a design issue or
   Discussion (like issue #41 for QSB or issue #38 for pegged currencies) and
   gets maintainer answers before implementation. Small bug fixes, tests,
   `rust/` improvements, and docs can go straight to a PR.
3. **Activation discipline:** New L1 consensus features ship behind
   `FEATURE_*` / `*_BLOCK` gates in `src/omnicore/rules.{h,cpp}` with mainnet
   set to `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) until a separate, explicit
   maintainer activation decision. State regtest/testnet/mainnet gating in the
   PR body.
4. **Focused commits with DCO sign-off:** Keep each PR scoped to one logical
   change, explain *why* in commit messages, and sign off every commit with
   `git commit -s`.
5. **Two merge paths:**
   - **Fast lane (`rust/`, `contrib/mastercoin/`, tests, docs):** Non-consensus
     pull requests with green CI suites and independent adversarial QA follow a
     faster review and merge path.
   - **Consensus & core (`src/`, activation rules, `.github/workflows/`,
     release config):** Always requires thorough peer review plus explicit
     maintainer review and approval. Bug fixes should include a regression test
     that fails before the fix and passes after it.

AI-assisted contributions
-------------------------

AI agents and coding tools are welcome. Pull requests made with their help
follow the same rules as any other PR, plus:

1. **Disclose the tool:** Say in the PR description which agent or tool was
   used (for example an AI coding agent), and how much of the change it wrote.
2. **A named human is responsible:** A named human contributor takes
   responsibility for the PR, answers review questions, and signs off the
   commits. An agent alone cannot be the responsible author.
3. **DCO sign-off required:** Every commit carries a `Signed-off-by:` line
   (`git commit -s`) from the responsible human, as for any contribution.
4. **No unreviewed bulk PRs:** Do not open large or batched PRs that nobody
   has read. Review and understand every change before submitting it, keep
   each PR to one logical change, and expect unreviewed bulk PRs to be closed.

Consensus review rule
---------------------

Consensus code is held to a higher bar than the rest of the repository,
because most changes here are written and checked with AI tools and the
automated QA is itself AI (see
[How this code is made](README.md#how-this-code-is-made)).

Any change that touches how Mastercoin state is computed from the chain
(parsing, validation, balances, or activation) needs all of the following
before it is merged:

1. **A spec section** in [`doc/mastercoin/MASTERCOIN-SPEC.md`](doc/mastercoin/MASTERCOIN-SPEC.md)
   that describes the behavior.
2. **Tests derived from the spec**, not only from the implementation.
3. **A signet run**, with the result reported in the PR.
4. **Approval from at least one human reviewer** who is neither the author
   nor the maintainer.

**Exception — inert changes only.** A consensus change whose mainnet
activation remains parked (activation height at `NEVER_ACTIVATED_BLOCK`,
fail-closed defaults) may merge on maintainer approval without the
outside-human approval in item 4, provided the PR states on its face that
the exception was used and why no outside reviewer was available. The
exception never applies to an activation, a change to live consensus
rules, or a change to the activation mechanism itself — those always
require the outside human, with no exception and no time limit.

**Two verdicts for consensus and crypto.** A change that touches
consensus (parsing, validation, balances, or activation) or
cryptographic code needs two independent QA verdicts before it merges.
The two verdicts must come from different lineages: reviewers who are
not the author, are not one another's workers or subagents, and are not
the same model family — a second pass by the same mind, or by that
mind's own workers, does not count as independent. One verdict may be
the QA of record; the second must come from an independent reviewer of
a different lineage, human or agent. Either verdict can block the
merge. Ordinary changes — docs, tests, tooling, and non-consensus,
non-crypto code — need one verdict. QA execution (suite runs,
reproductions, test matrices) may be delegated to anyone; verdicts may
not.

Docs, tooling, the explorer, and the playground keep the normal process
described above.

Stalled PRs
-----------

- **After a reviewer requests changes,** the author has 24 hours to reply.
  Replying "need more time" gets one extension.
- **After 24 hours of silence,** the PR is labeled `up for grabs`, and anyone
  may open a follow-up PR that keeps the original commits or adds a
  `Co-authored-by:` trailer so the original author keeps credit.
- No need to claim an issue. Open a PR when it's ready; the first good PR gets reviewed. Want to team up? Coordinate in the issue thread or Discussions before submitting. Started on something? You're welcome to say so in the issue thread. It helps others coordinate, but it isn't a reservation, and the same goes for any maintainer or automated work you see on an issue: it stays open to everyone until a PR lands.

Review club & dev calls
-----------------------

- **Monthly PR review club:** a monthly thread in GitHub Discussions where
  contributors review open PRs together and learn the review process.
- **Dev calls:** short developer calls will start once there are regular
  outside contributors; they will be announced in Discussions.

Where to ask
------------

All project communication happens in the open on GitHub so decisions and
rationale stay searchable for future contributors (there is no separate IRC,
Discord, or mailing list for this repository):

- **Protocol review, v2 spec RFC critique, architecture Q&A & newcomer help:**
  [GitHub Discussions](https://github.com/mastercoin-MSC/mastercoin-core/discussions)
- **Bug reports, scoped feature proposals & task coordination:**
  [GitHub Issues](https://github.com/mastercoin-MSC/mastercoin-core/issues)
- **Security vulnerabilities (NEVER post publicly):** Follow
  [`SECURITY.md`](SECURITY.md) — use GitHub private vulnerability reporting on
  this repository or email `antonyvo [at] mastercoin.org` (PGP key in
  `SECURITY.md`). Coordinated disclosure is standard here.

Community standards
-------------------

Participation is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md). This project does not give financial
advice or promote any token.

Attribution & maintainer
------------------------

Adopted and ported work carries explicit attribution (see
`doc/mastercoin/QSB-ADOPTION.md` and `doc/mastercoin/DUCTOR-ADOPTION.md` for
the project convention); preserve source credit blocks when moving or adapting
external designs or code.

Mastercoin Core is maintained by the `mastercoin-MSC` maintainers. Maintainers
of adopted components keep credit for their work; overall direction, activation
heights, and merges are the maintainer's call.
