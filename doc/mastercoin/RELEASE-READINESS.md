# Mastercoin Core first-release readiness checklist

Scope: this document checks what the tree on the current branch defines for
the first Mastercoin Core release. It creates no release and no tag.
Status values are `done`, `open`, or `unknown` only; anything that cannot be
verified from the tree is marked `unknown`, never guessed.

**Releases and tags need the maintainer's approval.** No release may be
tagged, built for publication, or published, and no release branch may be cut,
without an explicit maintainer decision. Consensus, `src/`, and CI/release
changes wait for maintainer review and approval — see
[REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) ("Standing gates") and
[AGENTS.md](../../AGENTS.md) (ground rules). This checklist and its branch
carry no approval by themselves; the maintainer's approval is recorded on the
release PR / tag request, not here.

NOT BUILT, NOT TESTED: this is a docs-only change. No build, no test suite,
and no Guix, replay, or packaging run was performed for it.

## 1. Phase 0 gates — [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) ("Phase 0")

### 1.1 Guix reproducible builds — done (per tree record)
- Requires: a Guix reproducible build with verifiable artifacts (issue #62).
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 1).
- Evidence: [reproducible-build.md](reproducible-build.md) records a
  self-reproducibility MATCH at `3403aa290631`
  ([hash file](guix-3403aa290631-SHA256SUMS.part)) and a 13/13-artifact
  MATCH across five targets at `8daa6a7c695d`
  ([hash file](guix-8daa6a7c695d-SHA256SUMS)), including CI second-builder
  runs via [guix-verify.yml](../../.github/workflows/guix-verify.yml).
  The record itself was not re-verified here (NOT BUILT, NOT TESTED).

### 1.2 Cross-platform release bundles (Linux, macOS, Windows) — done (defined)
- Requires: release bundles for all three platforms (PR #119).
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 1);
  [.github/workflows/release.yml](../../.github/workflows/release.yml)
  (`build-linux-x86_64`, `build-macos-arm64`, `build-windows-x86_64`).
- Evidence: all three build jobs exist in the workflow. Whether they are
  currently green is unknown (CI state is not determinable from the tree).

### 1.3 Unsigned binaries plus GPG-signed `SHA256SUMS` — open
- Requires: published unsigned binaries with a GPG-signed `SHA256SUMS`
  (key in `SECURITY.md`).
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 1);
  [SECURITY.md](../../SECURITY.md) ("Reporting a Vulnerability").
- Evidence: [release.yml](../../.github/workflows/release.yml) (`publish`
  job) produces a combined but unsigned `SHA256SUMS`; no GPG signing step
  and no signed-signatures file exist in the tree.

### 1.4 Green CI on `main` — unknown
- Requires: green CI as part of the Phase 0 gate.
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 1:
  "Gate: green CI on `main` + verifiable release artifacts").
- Evidence: CI results are not determinable from the tree.

### 1.5 Stage 0 mainnet replay to chain tip — replay complete; oracle publication open
- Requires: mainnet replay of `main` reaching tip (Stage 0 proof), and
  publication of the resulting consensus-hash oracle.
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 2).
- Evidence: a full reparse to tip completed on 17 Dec 2026 with zero
  consensus mismatches against the embedded checkpoints
  ([design/FAST-SYNC-STATE-SNAPSHOT.md](design/FAST-SYNC-STATE-SNAPSHOT.md)
  §2). What remains open is publication of the oracle, held pending a
  consensus-hash cross-check (issue #449); that cross-check is in
  motion (issue #425).

### 1.6 `omni_getcurrentconsensushash` checkpoints published with the release notes — open
- Requires: consensus-hash checkpoints captured and published with release notes.
- Defined in: [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) (Phase 0, item 2).
- Evidence: no checkpoint file and no Mastercoin release notes exist in the
  tree (see gap 1 below).

## 2. Release workflow — [.github/workflows/release.yml](../../.github/workflows/release.yml)

### 2.1 Tag pattern — done (defined)
- Requires: version tags matching `v*`, validated as
  `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`; manual
  `workflow_dispatch` takes an optional `version` input instead.
- Defined in: [release.yml](../../.github/workflows/release.yml) (`on` /
  "Determine version label" steps).
- Evidence: pattern is enforced in all three build jobs. No Mastercoin-line
  tag exists yet: local tags stop at the legacy `v0.12.0.1`. Tagging awaits
  the maintainer (see the approval statement above).

### 2.2 Linux x86_64 bundle — done (defined)
- Requires: `mastercoin-core-<tag>-x86_64-linux-gnu.tar.gz` with C++
  binaries (`omnicored`, `omnicore-cli`, `bitcoin-tx`, `bitcoin-wallet`,
  `qt/omnicore-qt`), the `contrib/mastercoin/poc-rs` `mastercoin-shielded`
  binary, 14 `rust/` binaries, `mastercoin-*` symlinks, `README.md`,
  `COPYING`, `SECURITY.md`, and a `.sha256` file.
- Defined in: [release.yml](../../.github/workflows/release.yml)
  (`build-linux-x86_64` / "Package Linux x86_64 tarball").
- Evidence: every named Rust binary target exists in the tree
  (`src/main.rs` or `src/bin/*.rs` under `rust/crates/`); C++ targets exist
  in [src/Makefile.am](../../src/Makefile.am). NOT BUILT here.

### 2.3 macOS arm64 bundle — done (defined)
- Requires: `mastercoin-core-<tag>-arm64-apple-darwin.tar.gz` with the same
  set as Linux.
- Defined in: [release.yml](../../.github/workflows/release.yml)
  (`build-macos-arm64` / "Package macOS arm64 tarball").
- Evidence: job defined; same binary-target evidence as 2.2. Note the Guix
  record covers non-macOS targets only (see 5.1), so there is no
  reproducible-build counterpart for this bundle. NOT BUILT here.

### 2.4 Windows x86_64 bundle — done (defined)
- Requires: `mastercoin-core-<tag>-win64.zip` plus the NSIS
  `*-win64-setup.exe` installer, `.exe` binaries with `mastercoin-*.exe`
  copies, and `.sha256` files.
- Defined in: [release.yml](../../.github/workflows/release.yml)
  (`build-windows-x86_64` / "Package Windows x86_64 zip and NSIS installer").
- Evidence: job defined, including the `depends`-built mingw cross-compile
  and `make deploy` NSIS step. NOT BUILT here.

### 2.5 Draft GitHub release with combined `SHA256SUMS` — done (defined)
- Requires: on `v*` tags, download all artifacts, combine `*.sha256` into
  `SHA256SUMS`, and create a draft release titled
  `Mastercoin Core <tag>` with `--generate-notes`.
- Defined in: [release.yml](../../.github/workflows/release.yml)
  (`publish` job / "Create Draft GitHub Release (on v* tags)").
- Evidence: defined exactly as above. No release was created by this job.

## 3. Inherited release process — [doc/release-process.md](../../doc/release-process.md)

This file is the unmodified upstream Bitcoin Core process; Mastercoin
decisions for each step are noted where the tree records them.

### 3.1 Version numbers in `configure.ac` — unknown
- Requires: `CLIENT_VERSION_*` bumped per release kind; `CLIENT_VERSION_RC`
  set to `0` for final.
- Defined in: [release-process.md](../../doc/release-process.md) ("Before
  every release candidate", "Before every major and minor release").
- Evidence: [configure.ac](../../configure.ac) carries `24`, `1`, `0`,
  `RC 0`, `IS_RELEASE true` — the inherited upstream base values. No
  Mastercoin release-version decision is recorded in the tree.

### 3.2 Release notes written and archived — open
- Requires: release notes drafted, merged, and archived under
  `doc/release-notes/`.
- Defined in: [release-process.md](../../doc/release-process.md) ("Write the
  release notes", "After 3 or more people have guix-built").
- Evidence: [doc/release-notes.md](../../doc/release-notes.md) is the
  upstream Bitcoin Core 24.1 text and `doc/release-notes/` holds only
  Bitcoin Core notes (0.3.12–24.0.1). No Mastercoin-line notes exist.

### 3.3 Signed release tag — open
- Requires: a signed tag created per the tagging procedure.
- Defined in: [release-process.md](../../doc/release-process.md) ("Tagging a
  release (candidate)"), via external `bitcoin-maintainer-tools/make-tag.py`
  (not in this tree).
- Evidence: no Mastercoin-line tag exists (see 2.1). Tagging is a maintainer
  action (see the approval statement above).

### 3.4 Guix build, attest, and codesign round-trip — unknown
- Requires: Guix builds, builder attestations committed to a `guix.sigs`
  tree, detached macOS/Windows signatures, and combined `SHA256SUMS.asc`.
- Defined in: [release-process.md](../../doc/release-process.md) ("Setup and
  perform Guix builds", "Codesigning", "After 3 or more people have
  guix-built").
- Evidence: the in-tree tooling exists (see §5), but the external
  attestation repos/branches and the Mastercoin codesigning keys are not
  recorded in the tree.

### 3.5 Translations, `bips.md`, seeds, chainparams, manpages — unknown
- Requires: translation sync, `bips.md` update, seed/chainparams refresh,
  manpage regeneration, as applicable per release kind.
- Defined in: [release-process.md](../../doc/release-process.md) ("Branch
  updates", "Before branch-off").
- Evidence: no Mastercoin-specific handling of these steps is defined in the
  tree ([bips.md](../../doc/bips.md) is the inherited upstream file; the
  Transifex/maintainer-tools remotes are external).

## 4. Signing key — [SECURITY.md](../../SECURITY.md)

### 4.1 Release/signing key published — done (key present)
- Requires: the GPG key releases are signed with.
- Defined in: [SECURITY.md](../../SECURITY.md) ("Reporting a
  Vulnerability": fingerprint `5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5
  694D`, full public-key block, contact `antonyvo [at] mastercoin.org`).
- Evidence: key block present in the file. Whether this communications key
  doubles as the release-signing key is not stated anywhere in the tree
  (see gap 5 below), and no signed release artifact exists yet (see 1.3).

## 5. Release tooling in `contrib/` and CI

### 5.1 Guix scripts — done (present)
- Requires: `guix-build`, `guix-verify`, `guix-attest`, `guix-codesign`
  with documented build/attest/verify/codesign procedures.
- Defined in: [contrib/guix/README.md](../../contrib/guix/README.md)
  ("Building", "Attesting to build outputs", "Verifying build output
  attestations", "Codesigning build outputs"),
  [contrib/guix/INSTALL.md](../../contrib/guix/INSTALL.md),
  [doc/guix.md](../../doc/guix.md).
- Evidence: all four scripts plus `guix-clean` exist under `contrib/guix/`.
  Recorded use covers non-macOS targets only
  ([reproducible-build.md](reproducible-build.md), multi-target record).

### 5.2 Manual second-builder verification workflow — done (defined)
- Requires: on-demand independent Guix rebuild with MATCH/MISMATCH verdict
  against a reference hash file.
- Defined in: [.github/workflows/guix-verify.yml](../../.github/workflows/guix-verify.yml)
  (`workflow_dispatch` with `commit`, `host`, `expected_sha256_file`).
- Evidence: workflow defined for five target triples; recorded runs are
  cited in [reproducible-build.md](reproducible-build.md). External,
  GPG-signed community attestations remain outside the tree (unknown).

### 5.3 Builder keys — done (present; currency unknown)
- Requires: a place to publish/refresh builder GPG keys.
- Defined in: [contrib/builder-keys/README.md](../../contrib/builder-keys/README.md).
- Evidence: file present; key contents were not audited here.

### 5.4 Detached-signature tooling — done (present)
- Requires: `detached-sig-create.sh` for macOS and Windows codesigners.
- Defined in: [release-process.md](../../doc/release-process.md)
  ("Codesigning").
- Evidence: [contrib/macdeploy/detached-sig-create.sh](../../contrib/macdeploy/detached-sig-create.sh)
  and
  [contrib/windeploy/detached-sig-create.sh](../../contrib/windeploy/detached-sig-create.sh)
  both exist; see also
  [contrib/macdeploy/README.md](../../contrib/macdeploy/README.md).

## Doc gaps

Found while compiling this checklist. Per the job rules, only small,
unambiguous link/path fixes would be made in docs; every gap below is listed
without a fix, and no existing doc was changed.

1. **Missing: no release notes for the Mastercoin line.** —
   [doc/release-notes.md](../../doc/release-notes.md) is the inherited
   upstream Bitcoin Core 24.1 text and `doc/release-notes/` holds only
   Bitcoin Core notes — there is nothing describing the Mastercoin fork,
   its binaries, or the Stage 0 consensus-hash oracle the roadmap requires
   to ship with the notes.
2. **Stale binary name: `omnicore-tx`.** —
   [reproducible-build.md](reproducible-build.md) (introduction and "The
   reproducible route: Guix") names `omnicore-tx` / `bin/omnicore-tx`, but
   no such target exists: [src/Makefile.am](../../src/Makefile.am) builds
   `bitcoin-tx`, [release.yml](../../.github/workflows/release.yml)
   packages `src/bitcoin-tx`, and the same doc's own Guix contents list
   says `bin/bitcoin-tx`. The `release.yml` header comment also says
   `omnicore-tx` (workflow text, out of docs scope).
3. **Contradiction: second-builder attestation status.** —
   [README.md](../../README.md) ("Status & Verification") lists
   "Independent second-builder Guix attestation (#211) before tagging" as
   not proven, while [reproducible-build.md](reproducible-build.md)
   ("Independent second-builder verification") records 5/5 targets MATCH on
   14 Dec 2026. The two disagree unless "independent" means external,
   GPG-signed community hardware (which that doc says is still welcome on
   #211) rather than the recorded GitHub-runner rebuilds. Needs a
   maintainer ruling before it can gate the release.
4. **Resolved (19 Dec 2026): Rust crate count.** — [README.md](../../README.md)
   ("Building"), [REVIVAL-ROADMAP.md](REVIVAL-ROADMAP.md) ("Rust-first
   architecture policy"), [DISCUSSIONS-RFC-V2-SPEC.md](DISCUSSIONS-RFC-V2-SPEC.md),
   [MASTERCOIN-SPEC.md](MASTERCOIN-SPEC.md), and
   [WHITEPAPER-AUDIT.md](WHITEPAPER-AUDIT.md) now all say 12 crates,
   matching the 12 crate directories under
   `rust/crates/` (including `mastercoin-mobile-ffi`).
5. **`release-process.md` is entirely upstream.** — It describes
   bitcoincore.org uploads, Transifex `bitcoin` resources,
   `bitcoin-maintainer-tools`, and `guix.sigs` / `bitcoin-detached-sigs`
   repos with no Mastercoin adaptation; it points at
   `doc/release-notes-empty-template.md`, which does not exist; and the
   roadmap's "GPG-signed `SHA256SUMS`" step has no procedure here.
   [SECURITY.md](../../SECURITY.md) likewise presents its key as a
   vulnerability-report contact key, never as the release-signing key.
6. **`release.yml` header comment understates the bundle.** — It says the
   workflow packages "Mastercoin Core ... and mastercoin-shielded", but the
   jobs bundle 14 `rust/` binaries plus the `poc-rs` binary (workflow text,
   out of docs scope; listed for the maintainer).
7. **Resolved (19 Dec 2026): canonical release artifact naming.** — The
   primary binaries are `omnicore-*` in every channel: autotools targets
   (`omnicore-qt`, `omnicored`, `omnicore-cli` in
   [src/Makefile.am](../../src/Makefile.am)), Guix output tarballs and
   contents, and CI bundles. The `mastercoin-*` names are aliases installed
   or packaged alongside them (relative symlinks on Unix, copies on Windows).
   [README.md](../../README.md), [ISSUER-QUICKSTART.md](ISSUER-QUICKSTART.md),
   [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md), and
   [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) now state
   this.
