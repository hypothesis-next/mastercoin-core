<h1 align="center">
  <img src="doc/mastercoin/assets/mastercoin-logo.svg" alt="Mastercoin Core" width="144" height="144" /><br />
  Mastercoin Core
</h1>

Mastercoin Core is the maintained forward implementation of
[Omni Core](https://github.com/OmniLayer/omnicore), the reference client for the
Mastercoin / Omni Layer protocol on Bitcoin (`GENESIS_BLOCK = 249498`, 2013).
It runs on the same Bitcoin chain, preserves the same property IDs, and targets
100% mainnet L1 consensus compatibility with Omni Core `v0.12.0.1` — paired with
a modern, private-by-default, post-quantum, zero-dependency (`std`-only) Rust
L2 and commerce stack.

> "The original vision was to take Bitcoin and build on top of it. People
> who I know who do computer science would recognize the analogy of building
> protocols on top of each other. For instance, we have ethernet, which is a
> pretty low-level communication protocol and on top of that we run TCP/IP
> and on top of that, we run HTTP."
> — J.R. Willett, inventor of Mastercoin

That was the HTTP era — every transfer on L1 in the clear. Mastercoin v2 is the
HTTPS progression: touch Bitcoin L1 for sovereign issuance and settlement, and
move everyday private circulation, atomic swaps, and bilateral commerce to L2.

> **Experimental software:** `main` is an active integration branch (Bitcoin
> Core 24.1 base; the Stage 0 full mainnet replay against `v0.12.0.1`
> reached chain tip on 17 Dec 2026, and the consensus-hash oracle is not
> yet published). Use on mainnet at your own risk.

---

## Protocol Specification (Mastercoin v2)

Start with the canonical specification and architecture suite:

- **[Mastercoin v2 Protocol Specification (`doc/mastercoin/MASTERCOIN-SPEC.md`)](doc/mastercoin/MASTERCOIN-SPEC.md)** — L1 / L2 / Dual layer placement matrix, `MSC` (`#1`) zero-tax monetary model and what MSC is (and is not) used for, canonical feature-gate and transaction-type registries, 10/10 completion matrix for the 2013 whitepaper, and the modern post-whitepaper stack.
- **[Documentation Index (`doc/mastercoin/README.md`)](doc/mastercoin/README.md)** — Subsystem specs for pegged currencies, savings & rate-limited wallets, DAC voting, L2 DLC conditional contracts, hybrid-PQ shielded privacy, Quantum-Safe Bitcoin (`QSB`), atomic swaps, and BitVM bridges.
- **[Why Mastercoin Matters](https://github.com/mastercoin-MSC/why-mastercoin-matters)** — The public research and briefing record (separate repository): why this protocol matters to the world, the evidence behind each claim, governance organised for perpetuity, and an open research programme for humans and AI agents.
- **[Revival Roadmap (`doc/mastercoin/REVIVAL-ROADMAP.md`)](doc/mastercoin/REVIVAL-ROADMAP.md)** — Sequenced Phase 0–5 plan and merge/activation gates.
- **[Feature Gate Inventory (`doc/mastercoin/FEATURE-GATES.md`)](doc/mastercoin/FEATURE-GATES.md)** & **[Whitepaper Audit (`doc/mastercoin/WHITEPAPER-AUDIT.md`)](doc/mastercoin/WHITEPAPER-AUDIT.md)** — Machine-checked disposition of the `rules.{h,cpp}` activation gates (the generated inventory currently parses 33 gates; `src/omnicore/rules.h` has 34 gate fields because the parser misses `PEGGED_FEATURE_BLOCK` until the [F-1 parser fix](doc/mastercoin/FEATURE-GATE-PARSER-FIX-SPEC.md) lands) and source-level audit of *The Second Bitcoin Whitepaper*.

### Mastercoin Core vs. Legacy Omni Core (`v0.12.0.1`)

| Area | Legacy Omni Core (`v0.12.0.1`) | Mastercoin Core (`main`) | Current Maturity |
| --- | --- | --- | --- |
| **Bitcoin Core base** | Bitcoin Core 0.20 line | Bitcoin Core 24.1 (`port/core-v32.1` CMake port in progress) | **Built & CI-tested** on `main` |
| **Mainnet L1 consensus** | Omni `v0.12.0.1` (12 unactivated features left at block `999999`, ~Apr 2027 — [OmniCore #1330](https://github.com/OmniLayer/omnicore/issues/1330)) | Targets 100% `v0.12.0.1` consensus compatibility; `999999` placeholders replaced with `NEVER_ACTIVATED_BLOCK`; `FEATURE_BETTING` & `FEATURE_FEES` retired; `SendToMany` overflow/crash fixes ([#1340](https://github.com/OmniLayer/omnicore/pull/1340), [#1341](https://github.com/OmniLayer/omnicore/pull/1341)) | **Built** (Stage 0 mainnet replay reached chain tip 17 Dec 2026; oracle publication held pending the consensus-hash cross-check) |
| **Desktop & Light Mode** | Classic `omnicore-qt` (full sync required) | **Mastercoin-Qt** (`omnicore-qt`, installed alias `mastercoin-qt`) + **`mastercoin-desktop`**: Quantum (`Alt+0`), Shielded (`Alt+8`), Commerce (`Alt+9`), **`-light` 0-Download Light Mode**, `MCW1` encrypted backups | **Built & GUI-CI tested** |
| **Quantum-Safe Bitcoin (QSB)** | Not supported | Hash-based `QSB_BLOCK` / `QSB_ID_V2_BLOCK` spend authorization (`qs1`/`qst1`/`qsrt1`, `qsb1` payment codes, encrypted `wallet.dat` persistence, 2-helper Class C spends, public-only GPU grind export) | **Built, gated** (`NEVER_ACTIVATED_BLOCK` on mainnet; audit [#118](https://github.com/mastercoin-MSC/mastercoin-core/issues/118) & Signet [#65](https://github.com/mastercoin-MSC/mastercoin-core/issues/65) open) |
| **Hybrid-PQ Privacy Layer** | None (all transfers public on L1) | `mastercoin-shielded`: `ML-KEM-768 + X25519` note envelopes, 64-bit Bulletproofs, Triptych rings, `msc1...` PQ subaddresses, programmable time-boxed compliance disclosure, 2-of-3 Tor quorum, `"MSC1"` L1 anchors | **Built on `main`** (awaiting external crypto audit & multi-operator testnet pilot). Federation pool is **signet/prototype-only**; consensus-enforced pool is design only, not built ([doc](doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md)) |
| **Cross-Chain Atomic Swaps** | None | `mastercoin-swap`: pair-agnostic `SwapLeg` engine, BIP-340 Schnorr adaptors, hardened 128-round `secp256k1 ↔ ed25519` DLEQ proofs for `BTC/MSC ↔ XMR` | **Built** (live Regtest ↔ Stagenet execution tracked in [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30) / PR [#232](https://github.com/mastercoin-MSC/mastercoin-core/pull/232)) |
| **Commerce, DLCs, Voting & Indexer (`rust/`)** | None | 12 `std`-only Rust crates (zero `crates.io` deps): `mastercoin-wire`, `mastercoin-tx` (incl. Taproot), `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-escrow` (2-of-3 escrow, WoT & Mode A1 L2 DLCs), `mastercoin-sponsor` (gasless PSBT + MetaDEx), `mastercoin-issuer`, `mastercoin-mcp`, `mastercoin-desktop`, `mastercoin-shielded`, `mastercoin-swap`, `mastercoin-mobile-ffi` | **Built & regtest-E2E verified** |
| **Whitepaper L1 Extensions** | Unimplemented stubs | Bonded pegged currencies ([`PEG-DESIGN.md`](doc/mastercoin/PEG-DESIGN.md), [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)), guardian-reversible savings ([`REVERSIBLE-SENDS.md`](doc/mastercoin/design/REVERSIBLE-SENDS.md)), rate-limited addresses ([`RATE-LIMITED-ADDRESSES.md`](doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md)), Tier 2 binding DAC execution ([`DAC-VOTING-DESIGN.md`](doc/mastercoin/DAC-VOTING-DESIGN.md)) | **Pegged C++ merged** ([#79](https://github.com/mastercoin-MSC/mastercoin-core/pull/79), 15 Dec 2026); reversible sends & rate-limited addresses **specified** ([#95](https://github.com/mastercoin-MSC/mastercoin-core/pull/95)); all gated at `NEVER_ACTIVATED_BLOCK` |

Canonical binary naming: the autotools primary targets are **`omnicore-qt`**
(`Mastercoin-Qt.app` on macOS, `omnicore-qt.exe` on Windows), **`omnicored`**,
and **`omnicore-cli`**, and Guix/CI release artifacts ship those `omnicore-*`
names. The **`mastercoin-qt`**, **`mastercoind`**, and **`mastercoin-cli`**
names are installed aliases alongside them (relative symlinks on Unix, copies
on Windows). `omni_*` JSON-RPC methods and the `"omni"` Class C marker remain
intact for drop-in compatibility. *(This repository was `voantony/omnicore`
until 11 Dec 2026.)*

---

## Building

### 1. `std`-only Rust workspace (`rust/`) — fastest start

The 12-crate Rust workspace (`mastercoin-wire`, `mastercoin-tx`,
`mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-escrow`,
`mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-shielded`,
`mastercoin-swap`, `mastercoin-desktop`, `mastercoin-mcp`,
`mastercoin-mobile-ffi`) has **zero external
`crates.io` dependencies** and builds offline with only `rustc` and `cargo`:

```sh
cargo build --release --manifest-path rust/Cargo.toml
```

### 2. C++ L1 node (`omnicored`, alias `mastercoind`) & `Mastercoin-Qt` (`omnicore-qt`, alias `mastercoin-qt`)

Full platform notes live in [doc/build-unix.md](doc/build-unix.md) and
[doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md](doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md).
On Ubuntu / Debian:

```sh
sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
  bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev
```

Headless daemon (with BDB, matching Linux CI):

```sh
./autogen.sh
./configure --without-gui --disable-bench --with-incompatible-bdb
make -j"$(nproc)"
```

Headless daemon (SQLite wallet only, without BDB):

```sh
./autogen.sh
./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
make -j"$(nproc)"
```

With the **Mastercoin-Qt** desktop GUI (`src/qt/omnicore-qt`, installed alias
`src/qt/mastercoin-qt`; launchable with `-light` for 0-Download Light Mode):

```sh
sudo apt-get install qtbase5-dev qttools5-dev qttools5-dev-tools libqrencode-dev
./autogen.sh
./configure --disable-bench --with-incompatible-bdb --with-gui=qt5
make -j"$(nproc)"
```

---

## Testing

### Rust workspace, Shielded PoC & live regtest E2E

```sh
# 1. All 12 std-only Rust crates (--release runs pure-Rust big-int crypto in ~2s):
cargo test --release --manifest-path rust/Cargo.toml

# 2. Shielded PoC (build the Rust poc-rs binary BEFORE running the Python suite):
cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py'
cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml

# 3. Full-stack live regtest E2E (~10s; requires built omnicored + release Rust bins):
cargo build --release --manifest-path rust/Cargo.toml \
  --bin mastercoin-proxy --bin mastercoin-tx \
  --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer
python3 contrib/mastercoin/tools/regtest_rust_e2e.py
```

### C++ unit & Omni functional suites

```sh
make -j"$(nproc)" check
python3 test/functional/test_runner.py \
  omni_activemarkets.py omni_addresstxhistory.py omni_blocktxbatch.py \
  omni_calculate_fee.py omni_clientexpiry.py omni_crowdsale.py \
  omni_deactivation.py omni_delegation.py omni_dexversionsspec.py \
  omni_exoduscrowdsale.py omni_feecache.py omni_forceexit_drill.py \
  omni_freedexspec.py omni_freeze.py omni_funded_send.py \
  omni_getcoin_txindex.py omni_metadexphase3.py omni_metadexprices.py \
  omni_nonfungibletokens.py omni_peg_phase_b.py omni_peg_reorg.py \
  omni_qsb_address.py omni_qsb_roundtrip.py omni_referenceamount.py \
  omni_reorg.py omni_rest.py omni_rpclogging.py omni_safeaddress.py \
  omni_sendtomany_limit.py omni_signet.py omni_stov1.py
```

*(Note: `omni_freedexspec.py` skips automatically when compiled without BDB.
For C++ parser libFuzzer harnesses, see [doc/mastercoin/fuzzing-omni.md](doc/mastercoin/fuzzing-omni.md).)*

## How this code is made

- **Development is AI-assisted.** Almost all of the code in this repository was
  written and checked with AI tools.
- **The Lead Maintainer is accountable.** Antony Vo, Lead Maintainer, is
  accountable for what gets merged.
- **Automated QA is not independent review.** The automated QA that checks pull
  requests is also done by AI, so it does not count as independent review.
- **Mainnet needs outside review.** Nothing new is activated on mainnet without
  outside human review and an audit. Until then, QSB and the Mastercoin v2
  features stay signet-only. Consensus changes are held to the review rule in
  [CONTRIBUTING.md](CONTRIBUTING.md#consensus-review-rule).

---

## Contributing & Spec Review

Outside contributors and protocol reviewers are actively wanted across
**`std`-only Rust** (`rust/crates/`), **C++** (L1 consensus review, wallet/fee
improvements, Core 32.1 CMake port), **cryptography & security review**
(`mastercoin-shielded`, `mastercoin-swap`, `PEG-DESIGN.md`, `QSB`, BitVM),
**QA / fuzzing / Guix verification**, and **documentation**.

Read **[CONTRIBUTING.md](CONTRIBUTING.md)** for full details. You do not need
permission to start:

1. **Review or critique the v2 spec:** Post feedback in
   **[GitHub Discussions](https://github.com/mastercoin-MSC/mastercoin-core/discussions)**
   or on open design threads — pegged currencies
   ([#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38)), BitVM
   watcher economics ([#59](https://github.com/mastercoin-MSC/mastercoin-core/issues/59)),
   atomic swaps ([#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30)),
   QSB security audit ([#118](https://github.com/mastercoin-MSC/mastercoin-core/issues/118)),
   and product direction ([#70](https://github.com/mastercoin-MSC/mastercoin-core/issues/70)).
2. **Pick up a starter or open task:** Browse issues labeled
   [`good first issue`](https://github.com/mastercoin-MSC/mastercoin-core/labels/good%20first%20issue)
   (or verify reproducible builds in
   [#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211)) and
   leave a quick comment noting what you are working on.
3. **Open a pull request against `main`:** Sign off commits with DCO
   (`git commit -s` — no CLA) and include your test counts. PRs confined to
   `rust/`, `contrib/mastercoin/`, tests, or docs move on a fast lane once CI
   and independent QA pass; consensus and `src/` changes start with a design
   issue and ship parked at `NEVER_ACTIVATED_BLOCK`.

If you ran a Mastercoin or Omni node, issued a property, or contributed to
`OmniLayer/omnicore` over the past decade, your operational experience is
especially welcome — see [#92](https://github.com/mastercoin-MSC/mastercoin-core/issues/92).

---

## Status & Verification

`main` builds on upstream Omni Core `develop` (`9352212e8`, Bitcoin Core 24.1)
plus upstream bug-fix PRs filed from this fork
([#1323](https://github.com/OmniLayer/omnicore/pull/1323)–[#1329](https://github.com/OmniLayer/omnicore/pull/1329),
[#1331](https://github.com/OmniLayer/omnicore/pull/1331)–[#1332](https://github.com/OmniLayer/omnicore/pull/1332),
[#1335](https://github.com/OmniLayer/omnicore/pull/1335)–[#1341](https://github.com/OmniLayer/omnicore/pull/1341)),
including fixes for the block-`999999` (~April 2027) mainnet placeholder hazard
([#1330](https://github.com/OmniLayer/omnicore/issues/1330)), `SendToMany`
amount validation/overflow and Class C size bounds
([#1340](https://github.com/OmniLayer/omnicore/pull/1340),
[#1341](https://github.com/OmniLayer/omnicore/pull/1341)), NFT range overlap
([#1333](https://github.com/OmniLayer/omnicore/issues/1333)), empty fee-cache
distribution ([#1334](https://github.com/OmniLayer/omnicore/issues/1334)), GCC
13–15 compatibility, height-gated steward authority rotation
(`AUTHORITY_ROTATION_BLOCK`), and the 12-crate `rust/` + `contrib/mastercoin/`
v2 stack.

**Verified in CI on `main` (December 2026):**

- **Linux CI:** `make check` + all 31 `omni_*.py` functional tests.
- **Mastercoin-Qt GUI CI:** Qt5 offscreen GUI suite.
- **Rust Crates CI:** `cargo test --release` across `ubuntu-latest` and `windows-latest`.
- **Shielded Layer CI:** `contrib/mastercoin/poc-rs` + Python M1–M8 and `contrib/mastercoin/tools` suites.
- **Cross-Platform Release Packaging:** Linux `x86_64`, macOS `arm64`, and Windows `x86_64` build bundles (`.github/workflows/release.yml`), plus primary multi-target Guix hashes (`doc/mastercoin/guix-8daa6a7c695d-SHA256SUMS`).

**Not proven yet (pre-release gates):**

- **Stage 0 consensus-hash oracle publication** — the full mainnet replay
  of `main` against `v0.12.0.1` completed to chain tip on 17 Dec 2026 with
  zero mismatches against the embedded checkpoints; publication of the
  oracle is held pending a consensus-hash cross-check (issue #449);
  that cross-check is in motion (issue #425).
- **Independent second-builder Guix attestation**
  ([#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211)) before
  tagging the first public release.

---

## Branches

- `main` (default): maintained Bitcoin Core 24.1 + Omni `v0.12.0.1`-compatible L1 + Rust v2 stack. Open all pull requests here.
- `maintained`: legacy branch name being retired in favor of `main`.
- `port/core-v32.1`: Bitcoin Core 32.1 CMake port line (Stage 1 CMake baseline landed at `de927bbe`).

## Security

Report security vulnerabilities privately to `antonyvo [at] mastercoin.org` (PGP
fingerprint and public key in [SECURITY.md](SECURITY.md)) or via GitHub private
vulnerability reporting. Do not open public issues for security vulnerabilities.

## Support development

Donations help fund building out this Mastercoin fork, including the desktop
wallet. They are optional.

**GitHub Sponsors:** [github.com/sponsors/voantony](https://github.com/sponsors/voantony)

**Venmo:** `@Antony-Vo` ([venmo.com/u/Antony-Vo](https://venmo.com/u/Antony-Vo), US)

**PayPal:** [paypal.me/voantony](https://paypal.me/voantony)

**Crypto:**

| Coin | Address |
| --- | --- |
| Bitcoin (BTC) | `bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx` |
| Ethereum (ETH, and tokens on EVM chains) | `0xf9439c4330427E45017A3c4454137474DEbB3E36` |
| Monero (XMR) | `84iCefzmu82Ha9eHPyRpsKPLcuEkBxBRxZm1FSx72T5S1CULgQkabtf9K8Lwxf6NFaLvUoJPqAqvL1EgaSvR7rMbJhKupfr` |

Please double-check the address before you send. Crypto transfers can't be reversed.

## License and credits

MIT, the same as upstream. See [COPYING](COPYING) and
[src/omnicore/COPYING.md](src/omnicore/COPYING.md).

Mastercoin Core builds on the work of the Omni Core developers and the
Bitcoin Core developers.
