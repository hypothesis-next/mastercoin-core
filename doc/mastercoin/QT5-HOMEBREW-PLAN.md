# Qt 5 / Homebrew plan

Status: planning document. No code changes are proposed in this document itself.

## The deadline

Homebrew disables the `qt@5` formula on **19 May 2027**. After that date,
`brew install qt@5` stops working on macOS, and every build path in this
repository that takes Qt 5 from Homebrew breaks with it. This document
inventories those paths and sets out the options, a recommendation, and a
timeline so the replacement lands well before the disable date.

## What uses `qt@5` from Homebrew today

Verified against `main` at the time of writing:

- `.github/workflows/release.yml` — the macOS release job installs its
  dependencies with `brew install automake libtool pkg-config boost libevent
  qt@5 qrencode ccache`, derives `QT5_PREFIX="$(brew --prefix qt@5)"`, and
  configures with `--with-gui=qt5`. This is the highest-impact consumer: it
  produces the macOS release binaries.
- `configure.ac` — on macOS, when Homebrew is present, the build probes for a
  Homebrew-installed `qt@5` (`$BREW list --versions qt@5`) and prepends its
  `lib/pkgconfig` directory to `PKG_CONFIG_PATH`.
- `doc/build-osx.md` — the documented macOS GUI build tells contributors to
  `brew install qt@5`.

What does **not** depend on Homebrew `qt@5`:

- `depends/packages/qt.mk` already builds Qt **5.15.5** from the official
  `download.qt.io` tarball, with this repository's own patch set under
  `depends/patches/qt/`. The depends/Guix build path is therefore unaffected
  by the Homebrew disable date.
- `.github/workflows/gui-ci.yml` runs on Ubuntu and installs Qt 5 from apt
  (`qtbase5-dev`, `qttools5-dev`), not Homebrew. Also unaffected.

Related work already in flight: PR #302 (`qt: include limits header in
txhistorydialog`) is a small Qt header fix; it is independent of this plan
and does not change the Homebrew dependency.

## Options

### Option A — Build the macOS release with depends-built Qt

Point the macOS release job (and local macOS builds) at the Qt 5.15.5 that
`depends/` already builds, instead of the Homebrew formula.

- Pros: smallest change; reuses the pinned, patched Qt the Guix builds
  already ship; no source-code changes to the Qt GUI; removes the Homebrew
  Qt dependency entirely rather than deferring it.
- Cons: longer release-job build times unless the depends output is cached;
  Qt 5.15.5 itself remains end-of-life upstream, so this buys time, not a
  permanent answer.

### Option B — Migrate the GUI to Qt 6

Follow upstream Bitcoin Core's direction and port the GUI from Qt 5 to Qt 6.

- Pros: the long-term fix; supported Qt line; aligns with upstream, which
  this codebase tracks.
- Cons: by far the largest option — GUI code, build system
  (`--with-gui=qt5`, configure probes), depends package, and CI all change;
  needs its own project with GUI QA, not a CI-refresh-sized job.

### Option C — Pin a tap (stopgap only)

Keep consuming Qt 5 from a pinned or self-maintained Homebrew tap after
homebrew-core disables the formula.

- Pros: near-zero work up front.
- Cons: the tap inherits an unmaintained, end-of-life Qt; breakage risk
  grows with every macOS/Xcode release; defers the real decision to a worse
  moment. Acceptable only as a short bridge if Option A slips.

## Recommendation

Do **Option A first**: switch the macOS release job and the documented
macOS build to the depends-built Qt 5.15.5, and update `doc/build-osx.md`
and the `configure.ac` Homebrew probe accordingly. That removes the
19 May 2027 cliff with the Qt version the project already pins and tests.

Treat **Option B (Qt 6)** as the strategic follow-up, scoped and scheduled
on its own — not as part of the CI refresh, and not blocking Option A.
Use **Option C** only if Option A is at risk of missing the deadline.

## Timeline

| When | Milestone |
| --- | --- |
| 2026 Q4 | This plan agreed; Option A scoped as its own job. |
| 2027 Q1 | macOS release job building against depends-built Qt in CI; `doc/build-osx.md` updated. |
| 2027 Q2 (before 19 May) | First release cut without Homebrew `qt@5`; Homebrew probe in `configure.ac` removed or repurposed. |
| After the cliff is cleared | Qt 6 migration (Option B) scoped and scheduled on its own merits. |

## Out of scope

Workflow action bumps and `depends/` version bumps are covered by separate
jobs. This document changes no code, workflows, or build configuration.
