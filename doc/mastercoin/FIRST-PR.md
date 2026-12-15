Your first PR in 30 minutes
===========================

A short path from a fresh clone to an open pull request. It uses the
`std`-only Rust workspace, so you do **not** need to build the C++ daemon
or Mastercoin-Qt. Read [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for the
full rules; this page is the quick route through them.

You need: `git`, a GitHub account, and a current stable Rust toolchain
(`rustc` / `cargo`, from https://rustup.rs).

1. Clone (about 2 minutes)
--------------------------

```sh
git clone https://github.com/<your-username>/mastercoin-core.git
cd mastercoin-core
git remote add upstream https://github.com/mastercoin-MSC/mastercoin-core.git
git fetch upstream
git switch -c my-first-pr upstream/main
```

If you have not forked yet, fork
[`mastercoin-MSC/mastercoin-core`](https://github.com/mastercoin-MSC/mastercoin-core)
on GitHub first, then clone your fork.

2. Build and test the Rust workspace (about 5-10 minutes)
--------------------------------------------------------

```sh
cargo test --release --manifest-path rust/Cargo.toml
```

The workspace has zero external `crates.io` dependencies, so this works
offline after the clone. Always pass `--release`: the pure-Rust big-integer
crypto is much slower in a debug build. If this passes on unmodified `main`,
your setup is ready.

3. Pick a good first issue (about 5 minutes)
--------------------------------------------

Browse the open issues labeled
[`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue).
Prefer one that touches `rust/`, tests, or documentation, since those do not
need the C++ build. Check the issue's comments and open pull requests first so
you don't duplicate work in progress. No need to
claim an issue. Open a PR when it's ready; the first good PR gets reviewed.
Want to team up? Coordinate in the issue thread or Discussions before
submitting. See [`CONTRIBUTING.md`](../../CONTRIBUTING.md).

4. Make the change and verify it (about 10 minutes)
---------------------------------------------------

Keep the change scoped to the issue. Run the verification command the issue
names, or, for Rust workspace work:

```sh
cargo test --release --manifest-path rust/Cargo.toml
```

Note the exact pass/fail/skip counts; you will paste them into the PR.

5. Commit with DCO sign-off
--------------------------

```sh
git add -A
git commit -s -m "mastercoin-wire: add <what changed> (#<issue>)"
```

`-s` adds the `Signed-off-by:` line required by the Developer Certificate of
Origin (https://developercertificate.org/). There is no CLA. If you used an AI
agent or tool, say so in the PR, as described in
[`CONTRIBUTING.md`](../../CONTRIBUTING.md#ai-assisted-contributions).

6. Open the pull request
------------------------

```sh
git push -u origin my-first-pr
```

Open the PR against `main` in `mastercoin-MSC/mastercoin-core` and fill in
the pull request template: summary, related issue (`Closes #<issue>`), and
your test counts. Questions are welcome in
[GitHub Discussions](https://github.com/mastercoin-MSC/mastercoin-core/discussions).

If CI shows a failure, compare it with `main` first: a failure that already
exists on `main` is not caused by your change. Say so in the PR
("zero new failures versus `main` baseline at `<sha>`").
