# Reproducible builds

This document describes how to build the Mastercoin (Omni) binaries —
`omnicored`, `omnicore-cli`, `omnicore-tx` and `omnicore-qt` — so that the
result can be checked bit-for-bit against binaries built by someone else,
and how that differs from the tarballs published by CI.

There is no Omni-specific build system. The Omni layer is compiled into the
same binaries as the Bitcoin Core base (the targets are defined in
`src/Makefile.am`), so every build route below builds the Omni code as part
of the normal build. There is no separate Omni build step, plugin or
post-processing pass to reproduce.

## The reproducible route: Guix

The only reproducible build process in this tree is the Guix system
inherited from Bitcoin Core, in `contrib/guix/`. `doc/guix.md` points to
`contrib/guix/README.md`, which is the authoritative description of the
machinery; this section covers only what is specific to this repository.

The Guix build:

- takes a clean git checkout and builds from a `git archive` of `HEAD`, so
  the exact commit is part of the input — build from the tagged release
  commit you want to verify;
- builds all dependencies from pinned sources with the `depends/` system
  inside a fixed Guix environment, instead of using whatever libraries the
  host happens to have installed;
- produces, per host, an unsigned tarball under
  `guix-build-<version>/output/` containing the tree's own binaries
  (`bin/omnicored`, `bin/omnicore-cli`, `bin/omnicore-tx`,
  `bin/omnicore-qt` where the GUI is built for that host).

Basic usage, from the top of the tree (see `contrib/guix/README.md` for
prerequisites and environment variables such as `HOSTS` and `JOBS`):

```bash
./contrib/guix/guix-build
```

### Verifying a build

Reproducibility is a comparison, not a property of a single build:

1. Build at the release commit with Guix, as above.
2. Compare the SHA-256 hashes of your output tarballs (or of the individual
   binaries inside them) against the hashes published with the release, or
   against another builder's results:

   ```bash
   ./contrib/guix/guix-verify
   ```

   `guix-verify` compares your output against signed builder attestations
   (see `contrib/guix/README.md` for how attestations are produced with
   `guix-attest`). Matching hashes mean the binaries are bit-for-bit
   identical despite having been built on different machines.
3. Compare like with like: the Guix outputs are *unsigned*. macOS and
   Windows code signing (`contrib/guix/guix-codesign`) is a separate,
   later step, and a signed binary will not hash-match its unsigned
   counterpart.

### Verified Guix build record (24.1 line — `x86_64-linux-gnu`)

The first clean Guix build and clean-checkout reproducibility self-check of
the `maintained` (Bitcoin Core 24.1 / Omni v0.12.0.1) line was completed on
13 Dec 2026 (tracking issue #62).

- **Commit built:** `3403aa2906318cca4c302e7bb0f7b07efc7e7e6c` (`maintained`)
- **Reference timestamp (`SOURCE_DATE_EPOCH`):** `1797118969`
- **Target (`HOSTS`):** `x86_64-linux-gnu`
- **Host environment:** Ubuntu 24.04.5 LTS (`x86_64`, 6 vCPU / 12 GiB RAM VM,
  persistent `/gnu/store`)
- **Guix bootstrap & channel:** Ubuntu `guix 1.4.0-6build1`, updated via
  `guix pull --url=https://codeberg.org/guix/guix.git` to
  `guix (GNU Guix) 3117a4449d978d95e3250035bb8ce7126639f207` (branch `master`)
- **Pinned `guix time-machine` commit:** `998eda3067c7d21e0d9bb3310d2f5a14b8f1c681`
  (from `contrib/guix/libexec/prelude.bash`)
- **Checks passed inside container:** `make test-security-check` (2/2 suites
  `OK`), `make -C src check-security`, `make -C src check-symbols`, plus
  extracted binary smoke checks (`omnicored --version` and
  `omnicore-cli --version` both report `v0.12.0.1`)
- **Self-reproducibility verdict:** **MATCH** — two independent clean
  checkouts (`mastercoin-core` and `mastercoin-core-run2`), rebuilding
  `depends/` from scratch in separate directories while sharing only
  `/gnu/store` and `SOURCES_PATH`, produced byte-for-byte identical outputs
  verified by both `diff -u` on `SHA256SUMS.part` and `cmp` on all three
  archives.

Published hashes (also saved in
`doc/mastercoin/guix-3403aa290631-SHA256SUMS.part`):

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `dist-archive/omnicore-3403aa290631.tar.gz` | 12,544,241 | `35cbcf001a7709e784402bb199092dca1a701bcd10a7a0171d7615a06fa2b629` |
| `x86_64-linux-gnu/omnicore-3403aa290631-x86_64-linux-gnu.tar.gz` | 51,414,104 | `2819e3173551d3e5ce3c38955632dbf9c5945b32bfe2180d0e14948e7a043668` |
| `x86_64-linux-gnu/omnicore-3403aa290631-x86_64-linux-gnu-debug.tar.gz` | 493,767,075 | `3bbaeea9ce64a8732525f1e000638209120f1bd297831f49b2da2dbedd6546df` |

Contents of `omnicore-3403aa290631-x86_64-linux-gnu.tar.gz`:
`bin/omnicored`, `bin/omnicore-cli`, `bin/omnicore-qt`, `bin/test_omnicore`,
`bin/bitcoin-tx`, `bin/bitcoin-util`, `bin/bitcoin-wallet`,
`lib/libbitcoinconsensus.so.0.0.0`, `include/bitcoinconsensus.h`,
`share/man/man1/*`, `share/rpcauth/`, `bitcoin.conf`, `README.md`.

#### Reproducing `3403aa290631` on an independent machine

To verify these hashes as an independent second builder:

```bash
git clone https://github.com/mastercoin-MSC/mastercoin-core.git
cd mastercoin-core
git checkout 3403aa2906318cca4c302e7bb0f7b07efc7e7e6c

env HOSTS="x86_64-linux-gnu" \
    JOBS=4 \
    SUBSTITUTE_URLS="https://bordeaux.guix.gnu.org" \
    ADDITIONAL_GUIX_TIMEMACHINE_FLAGS="--url=https://codeberg.org/guix/guix.git" \
    ./contrib/guix/guix-build

diff -u doc/mastercoin/guix-3403aa290631-SHA256SUMS.part \
        guix-build-3403aa290631/output/x86_64-linux-gnu/SHA256SUMS.part
```

#### Operational notes for builders (2026)

- **Ubuntu 24.04 AppArmor user namespaces:** Ubuntu 24.04 enables
  `kernel.apparmor_restrict_unprivileged_userns = 1` by default, which blocks
  `guix environment --container` (`unshare: write failed /proc/self/uid_map`).
  On a dedicated build host, allow unprivileged user namespaces (e.g.
  `kernel.apparmor_restrict_unprivileged_userns = 0` in
  `/etc/sysctl.d/99-guix-userns.conf`) or add an AppArmor profile permitting
  `userns` for Guix/Guile binaries in `/gnu/store/`.
- **Guix git repository mirror:** `https://git.savannah.gnu.org/git/guix.git`
  redirects and frequently returns HTTP 500 on full clones. GNU Guix's
  primary repository is now `https://codeberg.org/guix/guix.git`;
  `contrib/guix/libexec/prelude.bash` now defaults `GUIX_GIT_URL` to
  Codeberg (while keeping the exact pinned commit
  `998eda3067c7d21e0d9bb3310d2f5a14b8f1c681`). When building earlier commits
  such as `3403aa290631`, pass
  `ADDITIONAL_GUIX_TIMEMACHINE_FLAGS="--url=https://codeberg.org/guix/guix.git"`.
- **Substitute server reliability:** `https://ci.guix.gnu.org` occasionally
  drops TLS connections during long builds; setting
  `SUBSTITUTE_URLS="https://bordeaux.guix.gnu.org"` completed cleanly with
  `--fallback` building the remaining custom cross-toolchain derivations
  locally.
- **`depends/` source fallbacks:** Upstream URLs for `boost_1_77_0.tar.bz2`
  (JFrog) and `qtbase-everywhere-opensource-src-5.15.5.tar.xz` (Qt) returned
  mismatch/404; `depends/` automatically fell back to
  `https://bitcoincore.org/depends-sources` and verified SHA-256 checksums.

### Multi-target Guix build record (`8daa6a7c695d` — Linux x86_64, Linux ARM64, Linux ARM32, Linux RISC-V 64, Windows x64)

Following the initial `x86_64-linux-gnu` verification on `3403aa290631`,
Guix reproducibility was verified across all five non-macOS release
targets on unified commit `8daa6a7c695d7d46992c999bf618dbb10992457c` (which
includes `9a71c44fc5`, the Win64 Qt5 `depends/` portability fix, and PR #97
QSB security fixes):

- **Commit built:** `8daa6a7c695d7d46992c999bf618dbb10992457c` (`main` line,
  `SOURCE_DATE_EPOCH=1797141816`)
- **Targets (`HOSTS`):** `aarch64-linux-gnu`, `arm-linux-gnueabihf`,
  `riscv64-linux-gnu`, `x86_64-linux-gnu`, `x86_64-w64-mingw32`
- **Guix channel & time-machine:** `guix (GNU Guix) 3117a4449d978d95e3250035bb8ce7126639f207`
  (`https://codeberg.org/guix/guix.git`), pinned `guix time-machine` commit
  `998eda3067c7d21e0d9bb3310d2f5a14b8f1c681`
- **Self-reproducibility verdict:** **MATCH (13/13 artifacts)** — two
  independent clean checkouts (`multi-run1` and `multi-run2`), rebuilding
  `depends/` from scratch for every target while sharing only `/gnu/store`
  and `SOURCES_PATH`, produced byte-for-byte identical outputs verified by
  both `diff -u` and `cmp` across all 13 archives (including the unsigned
  Windows NSIS installer and debug packages).

Published hashes (also saved in
`doc/mastercoin/guix-8daa6a7c695d-SHA256SUMS`):

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `dist-archive/omnicore-8daa6a7c695d.tar.gz` | 12,850,187 | `23955baaef5766ea5d49796e78adf88d163dc3592c99f0121f7bb95edae8cca0` |
| `aarch64-linux-gnu/omnicore-8daa6a7c695d-aarch64-linux-gnu.tar.gz` | 50,149,271 | `965bb0f68fc8a299daeee3a8f9956cf0be6e1bb52d322d2d0f38c6a219447141` |
| `aarch64-linux-gnu/omnicore-8daa6a7c695d-aarch64-linux-gnu-debug.tar.gz` | 496,085,590 | `798d8bee6c6682eeb096b601b4d09c613d44ac986b6b343aa014c07c22c231db` |
| `arm-linux-gnueabihf/omnicore-8daa6a7c695d-arm-linux-gnueabihf.tar.gz` | 46,040,138 | `28307db2257caf33c4b3a39b70529340c8e5e8a3ffe0a524a2aef9f3f1fa8c64` |
| `arm-linux-gnueabihf/omnicore-8daa6a7c695d-arm-linux-gnueabihf-debug.tar.gz` | 488,230,281 | `c38b4d80660244b3ed7ef8155ffbaea23619bf8d81d1223c568868b6d4db05b2` |
| `riscv64-linux-gnu/omnicore-8daa6a7c695d-riscv64-linux-gnu.tar.gz` | 50,494,948 | `4354e526e4dd093368c7e289f520c34b296d16f48101182664ddcb1ce58b15b0` |
| `riscv64-linux-gnu/omnicore-8daa6a7c695d-riscv64-linux-gnu-debug.tar.gz` | 380,050,109 | `07d76668a13c92ffdb857a05c8a5f9bc6cd53c23a192970578ec38adf6415737` |
| `x86_64-linux-gnu/omnicore-8daa6a7c695d-x86_64-linux-gnu.tar.gz` | 52,479,323 | `8c977f0b40c045ea92455e2344beadef385722308f4ee5caf2ddc4edc3a38336` |
| `x86_64-linux-gnu/omnicore-8daa6a7c695d-x86_64-linux-gnu-debug.tar.gz` | 512,551,669 | `91158e86258ca72cb4a74cc5270dbb52384f6120617e533e22b0ad55d2d65227` |
| `x86_64-w64-mingw32/omnicore-8daa6a7c695d-win64.zip` | 50,221,584 | `8d5c830ce0fe5bdc27e86c9dbf4cd2f9c2dbe5410ff373e60444f1715749cf78` |
| `x86_64-w64-mingw32/omnicore-8daa6a7c695d-win64-setup-unsigned.exe` | 34,750,969 | `8780e570e3a9531deed0423906fb021147431ce774425ab30e3694e6c763e7a9` |
| `x86_64-w64-mingw32/omnicore-8daa6a7c695d-win64-unsigned.tar.gz` | 34,706,907 | `e916a3e05d9a91e44a7fd5ec32c5188d55dc5ac9c6ca11f330e80482d8989b94` |
| `x86_64-w64-mingw32/omnicore-8daa6a7c695d-win64-debug.zip` | 566,733,152 | `04b89226733ebbba30149e10aa9eaa0d516404d95dc3249bda26d22d28bafb64` |

#### Independent second-builder verification (`8daa6a7c695d` — 5/5 targets MATCH)

All **13/13** published release artifacts across all five non-macOS targets
(`x86_64-linux-gnu`, `x86_64-w64-mingw32`, `aarch64-linux-gnu`,
`arm-linux-gnueabihf`, `riscv64-linux-gnu`) were independently reproduced on
fresh GitHub-hosted `ubuntu-24.04` x86_64 runners via
`.github/workflows/guix-verify.yml` (separate hardware, OS image, and host
Guix channel commits `4b6b807c9f864a3eae189330449aa2c810ffd00c` and
`c486ea4c67043e9f14b48385bda7fa1bbda698c1` vs Builder 1's
`3117a4449d978d95e3250035bb8ce7126639f207`), verifying `diff -u` **MATCH**
against `doc/mastercoin/guix-8daa6a7c695d-SHA256SUMS` on 14 Dec 2026
(issues #62, #211):

| Target (`HOSTS`) | Artifacts matched | Duration | Independent GitHub Actions run |
|---|---:|---:|---|
| `x86_64-linux-gnu` | 3/3 (incl. `dist-archive`) | 1h54m0s | https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49173452970 |
| `x86_64-w64-mingw32` (Win64 + NSIS) | 5/5 (incl. `dist-archive`) | 1h1m6s | https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49185551815 |
| `aarch64-linux-gnu` | 3/3 (incl. `dist-archive`) | 1h42m25s | https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49185548939 |
| `arm-linux-gnueabihf` | 3/3 (incl. `dist-archive`) | 2h2m4s | https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49227130066 |
| `riscv64-linux-gnu` | 3/3 (incl. `dist-archive`) | 1h20m33s | https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49270887103 |

External community attestations (built on independent non-GitHub Linux hardware
and GPG-signed) remain welcome on issue #211.

## What the published tarballs are — and are not

The tarballs attached to releases are produced by the
`.github/workflows/release.yml` workflow on GitHub-hosted runners
(`ubuntu-24.04` and `macos-latest`). The workflow installs system packages
(apt/Homebrew), builds with ccache, strips the binaries and publishes
per-tarball `.sha256` files plus a combined `SHA256SUMS`.

Those hashes prove that the file you downloaded is the file CI produced.
They do **not** make the build reproducible: hosted runner images, system
libraries and compiler caches change over time, and the workflow does not
use the pinned `depends/` inputs. To verify a published binary
independently, reproduce it with the Guix process above and compare
hashes — do not expect a local `./configure && make` build, or a rebuild
of the release workflow, to match.

Two further limits, stated plainly:

- **No Gitian.** Older Omni Core releases were built with Gitian, and
  upstream issue #1283 asked for that procedure to be documented. This
  tree contains no Gitian descriptors (`contrib/` has no `gitian`
  directory): upstream Bitcoin Core removed Gitian in favour of Guix, and
  this fork follows it. Guix above is the replacement, not an addition.
- **The Rust helper is not covered.** The `mastercoin-shielded` binary
  bundled into the release tarballs is built by a separate `cargo build`
  step in `release.yml`. It is not part of the autotools/Guix build, and
  its reproducibility is not established by anything in this tree.

## Ordinary (non-reproducible) builds

For development and CI the tree builds the normal Bitcoin Core way; see
`doc/build-unix.md`, `doc/build-osx.md` and `doc/build-windows.md`. The
GitHub workflows are working examples: `.github/workflows/linux-ci.yml`
builds the daemon (`--without-gui`) and runs `make check`,
`.github/workflows/gui-ci.yml` builds Mastercoin-Qt and runs the Qt test
suite offscreen, and `.github/workflows/release.yml` (above) is the exact
recipe behind the published tarballs.
