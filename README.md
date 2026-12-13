<h1 align="center">
  <img src="doc/mastercoin/assets/mastercoin-logo.svg" alt="Mastercoin Core" width="144" height="144" /><br />
  Mastercoin Core
</h1>

Mastercoin Core is the maintained fork of
[Omni Core](https://github.com/OmniLayer/omnicore), the reference client for the
Omni Layer protocol on Bitcoin. Mastercoin is the protocol's original name,
from 2013. The desktop wallet is called Mastercoin-Qt.

Mastercoin invented tokens on Bitcoin — and the world's largest stablecoin
began life as one of its properties. This fork is the protocol's forward
implementation: the same chain, the same assets and the same consensus rules
as Omni, with the future turned back on. Upstream maintains what was built;
Mastercoin is building what was only promised — privacy by default,
cross-chain atomic swaps (starting with Monero), and the commerce features the
2013 whitepaper specified and nobody shipped. The destination is the one Tether
proved from this protocol and then vacated: stablecoins that settle on Bitcoin —
private and self-custodial this time, instead of surveilled and freezable.

> "The original vision was to take Bitcoin and build on top of it. People
> who I know who do computer science would recognize the analogy of building
> protocols on top of each other. For instance, we have ethernet, which is a
> pretty low-level communication protocol and on top of that we run TCP/IP
> and on top of that, we run HTTP."
> — J.R. Willett, inventor of Mastercoin

That was the HTTP era — everything in the clear. And now, the natural
progression is HTTPS: the same layer, the same assets, the same chain
underneath — private by default.

This fork was `voantony/omnicore` until 11 Dec 2026; the old URL redirects here.

User-facing binaries are provided directly as **`mastercoin-qt`**
(**Mastercoin-Qt**, `Mastercoin-Qt.app` on macOS, `mastercoin-qt.exe` on
Windows), **`mastercoind`**, and **`mastercoin-cli`**. For drop-in backward
compatibility with existing Omni wallets, scripts, CI, and upstream merges,
the legacy technical aliases (`omnicored`, `omnicore-qt`, `omnicore-cli`),
`omni_*` RPC commands, and `"omni"` transaction marker remain supported
alongside them.

### Mastercoin Core vs. Legacy Omni Core

| Area | Legacy Omni Core (`v0.12.0.1`) | Mastercoin Core (`main`) |
| --- | --- | --- |
| **Bitcoin Core base** | Bitcoin Core 0.20 line | Bitcoin Core 24.1 (`port/core-v32.1` in progress) |
| **Mainnet L1 consensus** | Omni `v0.12.0.1` | 100% compatible with Omni `v0.12.0.1` (new L1 activations stay parked at `NEVER_ACTIVATED_BLOCK` until explicitly activated) |
| **Desktop GUI (`mastercoin-qt`)** | Classic Bitcoin/Omni tabs only (`omnicore-qt`) | **Mastercoin-Qt** (`mastercoin-qt`, alias `omnicore-qt`): adds **Quantum (QSB)** (`Alt+0`), **Shielded** (`Alt+8`), **Commerce** (`Alt+9`), and **0-Download Light Mode** (`-light`), `MCW1` encrypted backup/restore, QSB address/tx inspection, and zero-JSON address copy/paste |
| **Quantum-Safe Bitcoin (QSB)** | Not supported | Built-in QSB Config A support on regtest/testnet/signet: `qs1`/`qst1`/`qsrt1` addresses, JSON-free `qsb1`/`qsbt1`/`qsbrt1` payment codes, durable AES-256-CBC encrypted `wallet.dat` persistence, public-only GPU grind export + crash-proof Colab/CLI checkpoint resume |
| **Privacy Layer** | None (all L1 transfers in the clear) | Hybrid Post-Quantum Shielded Layer (`ML-KEM-768 + X25519 + 64-bit Bulletproofs + Triptych`), Monero-style `msc1...` PQ subaddresses, Tor/SOCKS5 2-of-3 operator quorum, and `MSC1` L1 checkpoint anchors |
| **Commerce & Tooling (`rust/`)** | None | `std`-only Rust workspace (zero external `crates.io` deps): `mastercoin-wire`, `mastercoin-tx` (incl. Taproot BIP-340/341/350), `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-swap` (pair-agnostic `SwapLeg` atomic swaps: XMR flagship + BTC/UTXO, EVM, and Ed25519 chains), `mastercoin-mcp`, and `mastercoin-desktop` |

This is experimental software. Use it on mainnet at your own risk.

## The revival

Mastercoin is being revived. The goal is the one from 2013: finish what the
original whitepaper promised, on the protocol that has been running on
Bitcoin ever since — and make it cheaper and more private by default than
it has ever been.

- **Canonical Protocol Specification:** [doc/mastercoin/MASTERCOIN-SPEC.md](doc/mastercoin/MASTERCOIN-SPEC.md) (full L1/L2/Dual architecture, `MSC` `#1` economic model, canonical feature-gate & transaction-type registries, 10/10 whitepaper matrix, and the modern post-whitepaper stack; full subsystem index in [doc/mastercoin/README.md](doc/mastercoin/README.md)).
- **Sequenced Roadmap:** [doc/mastercoin/REVIVAL-ROADMAP.md](doc/mastercoin/REVIVAL-ROADMAP.md).

In outline:

- **A credible base.** Reproducible (Guix) releases of this tree, a full
  mainnet replay proving consensus compatibility with `v0.12.0.1`, a port
  to Bitcoin Core 32.1 (`port/core-v32.1`), and a standalone `std`-only
  Rust L1 indexer (`mastercoin-indexer`) to retire the C++ Bitcoin Core
  fork tax.
- **No dead activations.** Every activation gate is formally inventoried in
  [doc/mastercoin/FEATURE-GATES.md](doc/mastercoin/FEATURE-GATES.md);
  features that will never ship on L1 (`FEATURE_BETTING`, `FEATURE_FEES`)
  are permanently retired instead of left behind placeholder heights.
- **Zero-friction onboarding & commerce.** 0-Download Light Mode
  (`mastercoin-qt -light` & `mastercoin-desktop`) backed by a hardened
  RPC firewall (`mastercoin-proxy`), an offline Class C/Taproot signer
  (`mastercoin-tx`), and 2-phase gasless PSBT fee sponsorship + 128-bit
  MetaDEx swaps (`mastercoin-sponsor`). See
  [doc/mastercoin/OMNILAB-EVAL.md](doc/mastercoin/OMNILAB-EVAL.md) and
  [doc/mastercoin/COMMERCE-PRIMITIVES.md](doc/mastercoin/COMMERCE-PRIMITIVES.md).
- **The 2013 whitepaper, 10/10 accounted for.** All ten capabilities
  audited in [doc/mastercoin/WHITEPAPER-AUDIT.md](doc/mastercoin/WHITEPAPER-AUDIT.md)
  are now live on mainnet, built in `rust/`, or specified to wire-format
  precision: L1 issuance, crowdsales, and MetaDEx/DEx (live); non-custodial
  2-of-3 e-commerce escrow & Private Web-of-Trust (`mastercoin-escrow`,
  built); protocol-level bonded pegged currencies
  ([doc/mastercoin/PEG-DESIGN.md](doc/mastercoin/PEG-DESIGN.md), #38);
  guardian-reversible savings & rate-limited addresses
  ([doc/mastercoin/design/REVERSIBLE-SENDS.md](doc/mastercoin/design/REVERSIBLE-SENDS.md),
  [doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md](doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md));
  L2 adaptor-signature DLC conditional contracts superseding L1 Type 40
  ([doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md](doc/mastercoin/L2-CONDITIONAL-CONTRACTS.md));
  and DAC / shareholder voting
  ([doc/mastercoin/DAC-VOTING-DESIGN.md](doc/mastercoin/DAC-VOTING-DESIGN.md)).
- **Beyond the whitepaper: post-quantum, private, cross-chain.** Hybrid
  post-quantum shielded transfers (`ML-KEM-768 + X25519`, Triptych rings,
  64-bit Bulletproofs, `msc1...` PQ subaddresses, and programmable
  time-boxed compliance disclosure in `mastercoin-shielded`), Quantum-Safe
  Bitcoin (`QSB`) L1 spend authorization, BitVM `1-of-N` bridge
  verification ([doc/mastercoin/BITVM-BRIDGE.md](doc/mastercoin/BITVM-BRIDGE.md)),
  and pair-agnostic cross-chain atomic swaps (`mastercoin-swap`,
  [#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30)) —
  targeting `BTC/MSC ↔ XMR` first via `secp256k1 ↔ ed25519` cross-curve
  DLEQ adaptor signatures and extensible via `SwapLeg` across Bitcoin/UTXO,
  EVM, and Ed25519 chains with zero custodial bridges.

### Call for contributors

This is an open effort and help is wanted — C++ (the Core 32.1 port,
wallet and fee work), `std`-only Rust (`rust/crates/`), QA (replay
verification, regtest scenarios, fuzzing, test coverage), design (the
privacy, peg, and swap layers), and documentation. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow. You do not need
permission to start:

- Open an issue on this repository, or comment on an existing one, and
  say what you are picking up.
- Pull requests go against `main` (feature work on its own branch
  first). Sign off your commits (`git commit -s`, DCO).
- Consensus changes are never merged casually: they need tests, review,
  and a stated activation story.

If you ran a Mastercoin or Omni node, issued a token, or built on the
protocol in the last decade, your experience is specifically valuable —
come back and help finish it.

## Status

The default branch, `main` (formerly `maintained`), is based on upstream
`develop` (`9352212e8`), an integration tree on Bitcoin Core 24.1. It is not a
tagged release. On mainnet it is meant to follow the same consensus rules as the
latest upstream release, `v0.12.0.1`. That is a goal, not a proven result:
the Stage 0 mainnet replay that would prove it is still in progress
(the Mac replay completed its `-reindex` and is in network catch-up,
having passed block 651,728 of 979,904 headers as of 12 Dec 2026), so
consensus compatibility with `v0.12.0.1` remains unproven.

What changed here on top of upstream `develop`:

- `0b0eeba6a` omnicore: keep witness address types disabled on mainnet (plus a test)
- `e80206aff` `<cstdint>` includes so the tree builds with GCC 15
- `f4147fec3` Linux CI also runs on pushes to `main`
- `b3f96767b` README-FORK and the fork banner
- The fixes from the upstream PRs filed from this fork
  [#1323](https://github.com/OmniLayer/omnicore/pull/1323),
  [#1324](https://github.com/OmniLayer/omnicore/pull/1324),
  [#1325](https://github.com/OmniLayer/omnicore/pull/1325),
  [#1326](https://github.com/OmniLayer/omnicore/pull/1326),
  [#1327](https://github.com/OmniLayer/omnicore/pull/1327),
  [#1328](https://github.com/OmniLayer/omnicore/pull/1328) and
  [#1329](https://github.com/OmniLayer/omnicore/pull/1329), plus a docs page on
  reducing transaction fees. All seven PRs are still open upstream.
- Five more fixes were also opened upstream on 11 Dec 2026 -
  [#1335](https://github.com/OmniLayer/omnicore/pull/1335) (empty fee cache),
  [#1336](https://github.com/OmniLayer/omnicore/pull/1336) (NFT DB range
  overlap), [#1337](https://github.com/OmniLayer/omnicore/pull/1337) (the
  reducing-fees docs), [#1338](https://github.com/OmniLayer/omnicore/pull/1338)
  (minimum relay fee for reference outputs) and
  [#1339](https://github.com/OmniLayer/omnicore/pull/1339) (refusing sends
  with inactive address types) - and are merged here. All twelve upstream
  PRs above were verified still open on 11 Dec 2026.
- The 11 Dec 2026 upstream-issue fixes merged into `maintained` (verified
  in the `maintained` git log): the empty fee-cache return (upstream issue
  #1334) and the NFT DB range-overlap fix (#1333); fixes for upstream
  issues #201, #1051, #19 (oversized DEx/STM amounts behind
  `FEATURE_AMOUNTBOUNDS`), #665, #618 and #833 (specific invalid reasons),
  #244, #951, #927 and #841 (block-hash addressing for
  `omni_listblocktransactions`, batch `omni_gettransactions`), #1277
  (initial OMNI crowdsale in `omni_getcrowdsale`), #165 and #264 (Omni RPC
  outcome logging under `-debug=rpc`); the authority-rotation change
  (height-gated activation, deactivation and alert authorization behind
  `AUTHORITY_ROTATION_BLOCK`); the #906 funded-send fix (pre-selected coins
  only, signed with the wallet's own signing path); the 999,999 activation
  sentinel replacement (upstream PR
  [#1331](https://github.com/OmniLayer/omnicore/pull/1331), also still open
  upstream); and the send-to-many Class C size-check fix (PR #28 in this
  repo). New RPC and REST surface landed the same day, including
  `omni_getactivemarkets`, `omni_getaddresstxhistory` and Omni endpoints
  under REST.
- The privacy work in `contrib/mastercoin/`: milestones M1-M8 (PRs #12-#32
  in this repo), from the shielded-layer proof of concept through M4.1
  wiring, M5 blinded DEX relay, M6 smart properties, M7 unified proxy
  stack, and M8 BTC/XMR adaptor-swap cryptography, the Rust XMR swap port
  and the Bitcoin L1 lock script.
- A GitHub Sponsors funding file (`.github/FUNDING.yml`, PR #37 in this
  repo).
- The 12–13 Dec 2026 `main` upgrades: user-facing **Mastercoin Core**
  targets (`mastercoin-qt`, `mastercoind`, `mastercoin-cli` alongside
  backward-compatible `omnicore*` aliases); **Mastercoin-Qt** UI adding
  **Quantum (QSB)** (`Alt+0`), **Shielded** (`Alt+8`), **Commerce**
  (`Alt+9`), and **0-Download Light Mode** (`-light`); Quantum-Safe
  Bitcoin (`QSB_BLOCK`, `QSB_ID_V2_BLOCK` parked at `NEVER_ACTIVATED_BLOCK`
  on mainnet) with `qs1`/`qsb1` addressing, encrypted `wallet.dat`
  persistence, 2-helper Class C spends, and public-only multi-GPU fleet
  grinding; the 11-crate zero-dependency (`std`-only) Rust workspace under
  `rust/crates/` (`msc1...` PQ unified subaddresses, `MCW1` encrypted
  backups & `mscseed1...` recovery codes, Private Web-of-Trust `wot.rs`,
  gasless PSBT fee sponsorship, live 128-bit MetaDEx swaps, and `MSC` `#1`
  operator bond verification); cross-platform release packaging
  (`.github/workflows/release.yml`); and the canonical v2 specification
  ([doc/mastercoin/MASTERCOIN-SPEC.md](doc/mastercoin/MASTERCOIN-SPEC.md)),
  machine-checked 33-gate inventory
  ([doc/mastercoin/FEATURE-GATES.md](doc/mastercoin/FEATURE-GATES.md)), and
  10/10 whitepaper design suite
  ([doc/mastercoin/WHITEPAPER-AUDIT.md](doc/mastercoin/WHITEPAPER-AUDIT.md)).

Proven in CI and local verification:

- **13 Dec 2026 (`main`):** GitHub Actions suites pass across **Linux CI**
  (`make check` + all 26 `omni_*.py` functional tests), **Mastercoin-Qt
  GUI CI** (Qt5 offscreen test suite), **Shielded Layer CI** (Rust
  prover/verifier + Python M1–M8 & `contrib/mastercoin/tools` suites),
  **[Rust Crates CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49160154602)**
  (`cargo test --release` across `ubuntu-latest` and `windows-latest`), and
  **[Release Builds](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/49066948938)**
  (`build-linux-x86_64`, `build-macos-arm64`, and `build-windows-x86_64`
  MinGW/NSIS bundles).
- **11 Dec 2026 (at `19d903c0f`, the then-current `maintained` head):**
  [Linux CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006582),
  [Shielded Layer CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006578),
  and [Mastercoin-Qt GUI CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006593)
  concluded success.
- **Earlier (11 Dec 2026, at `b3f96767b`):** local headless builds without BDB
  passed on GCC 13.4, 14.4 and 15.3: 758 of 758 unit tests (one,
  `script_assets_test`, is skipped unless `DIR_UNIT_TEST_DATA` is set),
  and 13 of the then-14 Omni functional tests, with `omni_freedexspec.py`
  skipped because it needs the legacy BDB wallet (the tree now carries 26
  `omni_*.py` functional tests; see Testing).

Not proven yet:

- **Stage 0 mainnet replay** comparing `main` with `v0.12.0.1`. The replay
  is under way on the Mac (`-reindex` complete; in network catch-up, having
  passed block 651,728 of 979,904 headers as of 12 Dec 2026), but until it
  reaches tip, mainnet consensus compatibility with `v0.12.0.1` is not
  confirmed.
- **Independent second-builder Guix attestation**
  ([#211](https://github.com/mastercoin-MSC/mastercoin-core/issues/211))
  and the **first tagged public release** (tag-driven packaging is wired in
  `.github/workflows/release.yml`, awaiting Stage 0 replay completion).

## Building

### C++ L1 node & Mastercoin-Qt

Dependencies and platform notes are in [doc/build-unix.md](doc/build-unix.md)
(desktop & Light Mode guide in
[doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md](doc/mastercoin/DESKTOP-AND-QUANTUM-GUIDE.md)).
On Ubuntu or Debian, CI installs:

    sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
      bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev

The headless build CI runs (with BDB):

    ./autogen.sh
    ./configure --without-gui --disable-bench --with-incompatible-bdb
    make -j"$(nproc)"

Without BDB, using the SQLite wallet:

    ./autogen.sh
    ./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
    make -j4

With the **Mastercoin-Qt** desktop GUI (`src/qt/mastercoin-qt`, launchable
with `-light` for 0-download Light Mode):

    sudo apt-get install qtbase5-dev qttools5-dev qttools5-dev-tools libqrencode-dev
    ./autogen.sh
    ./configure --disable-bench --with-incompatible-bdb --with-gui=qt5
    make -j"$(nproc)"

### `std`-only Rust workspace (`rust/`)

Requires only a standard `rustc` / `cargo` toolchain (zero external
`crates.io` dependencies — works offline):

    cargo build --release --manifest-path rust/Cargo.toml

## Testing

### C++ unit & functional suites

    make check
    python3 test/functional/test_runner.py \
      omni_activemarkets.py omni_addresstxhistory.py omni_blocktxbatch.py \
      omni_calculate_fee.py omni_clientexpiry.py omni_deactivation.py \
      omni_delegation.py omni_dexversionsspec.py omni_feecache.py \
      omni_freedexspec.py omni_freeze.py omni_funded_send.py \
      omni_getcoin_txindex.py omni_metadexphase3.py omni_metadexprices.py \
      omni_nonfungibletokens.py omni_qsb_address.py omni_qsb_roundtrip.py \
      omni_referenceamount.py omni_reorg.py omni_rest.py \
      omni_rpclogging.py omni_safeaddress.py omni_sendtomany_limit.py \
      omni_signet.py omni_stov1.py

`omni_freedexspec.py` is skipped when the build has no BDB.

### Rust workspace, shielded PoC & live non-custodial regtest E2E

    # 1. All 11 std-only Rust crates (--release keeps pure-Rust big-int crypto under ~2s):
    cargo test --release --manifest-path rust/Cargo.toml

    # 2. Shielded PoC (build poc-rs binary before running Python suite):
    cargo build --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml
    python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py'
    cargo test --release --manifest-path contrib/mastercoin/poc-rs/Cargo.toml

    # 3. Full-stack live regtest E2E (omnicored + proxy + issuer + tx + gasless sponsor + MetaDEx + indexer):
    cargo build --release --manifest-path rust/Cargo.toml \
      --bin mastercoin-proxy --bin mastercoin-tx \
      --bin mastercoin-issuer --bin mastercoin-sponsor --bin mastercoin-indexer
    python3 contrib/mastercoin/tools/regtest_rust_e2e.py

## Branches

- `main` (default): the maintained Core 24.1 + Omni `v0.12.0.1` line described above.
- `maintained`: legacy transition pointer to `main` (being retired; open new PRs against `main`).
- `port/core-v32.1`: Bitcoin Core 32.1 CMake port line (Stage 1 CMake baseline landed at `de927bbe`).

## Security

Report security issues privately to antonyvo [at] mastercoin.org. Do not open a
public issue for them. See [SECURITY.md](SECURITY.md).

For fork problems that are not security issues (branches, CI, docs), open an
issue [here](https://github.com/mastercoin-MSC/mastercoin-core/issues).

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
