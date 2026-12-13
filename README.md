<p align="center">
  <img src="doc/mastercoin/assets/mastercoin-logo.svg" alt="Mastercoin Core" width="144" height="144" />
</p>

<h1 align="center">Mastercoin Core</h1>

Mastercoin Core is [Antony Vo](https://github.com/voantony)'s maintained fork of
[Omni Core](https://github.com/OmniLayer/omnicore), the reference client for the
Omni Layer protocol on Bitcoin. Mastercoin is the protocol's original name,
from 2013. The desktop wallet is called Mastercoin-Qt.

Mastercoin invented tokens on Bitcoin — and the world's largest stablecoin
began life as one of its properties. This fork is the protocol's forward
implementation: the same chain, the same assets and the same consensus rules
as Omni, with the future turned back on. Upstream maintains what was built;
Mastercoin is building what was only promised — privacy by default, atomic
swaps with Monero, and the commerce features the 2013 whitepaper specified
and nobody shipped. The destination is the one Tether proved from this
protocol and then vacated: stablecoins that settle on Bitcoin — private and
self-custodial this time, instead of surveilled and freezable.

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

| Area | Legacy Omni Core (`v0.12.0.1`) | Mastercoin Core (`maintained`) |
| --- | --- | --- |
| **Bitcoin Core base** | Bitcoin Core 0.20 line | Bitcoin Core 24.1 (`port/core-v32.1` in progress) |
| **Mainnet L1 consensus** | Omni `v0.12.0.1` | 100% compatible with Omni `v0.12.0.1` (new L1 activations stay parked at `NEVER_ACTIVATED_BLOCK` until explicitly activated) |
| **Desktop GUI (`mastercoin-qt`)** | Classic Bitcoin/Omni tabs only (`omnicore-qt`) | **Mastercoin-Qt** (`mastercoin-qt`, alias `omnicore-qt`): adds **Quantum (QSB)** (`Alt+0`), **Shielded** (`Alt+8`), and **Commerce** (`Alt+9`) tabs, QSB address/tx inspection, and zero-JSON address copy/paste |
| **Quantum-Safe Bitcoin (QSB)** | Not supported | Built-in QSB Config A support on regtest/testnet/signet: `qs1`/`qst1`/`qsrt1` addresses, JSON-free `qsb1`/`qsbt1`/`qsbrt1` payment codes, durable AES-256-CBC encrypted `wallet.dat` persistence, public-only GPU grind export + crash-proof Colab/CLI checkpoint resume |
| **Privacy Layer** | None (all L1 transfers in the clear) | Hybrid Post-Quantum Shielded Layer (`ML-KEM-768 + X25519 + 64-bit Bulletproofs + Triptych`), JSON-free `mscs1...` unified addresses, Tor/SOCKS5 2-of-3 operator quorum, and `MSC1` L1 checkpoint anchors |
| **Commerce & Tooling (`rust/`)** | None | `std`-only Rust workspace (zero external `crates.io` deps): `mastercoin-wire`, `mastercoin-tx` (incl. Taproot BIP-340/341/350), `mastercoin-proxy`, `mastercoin-indexer`, `mastercoin-escrow`, `mastercoin-sponsor`, `mastercoin-issuer`, `mastercoin-swap`, `mastercoin-mcp`, and `mastercoin-desktop` |

This is experimental software. Use it on mainnet at your own risk.

## The revival

Mastercoin is being revived. The goal is the one from 2013: finish what the
original whitepaper promised, on the protocol that has been running on
Bitcoin ever since — and make it cheaper and more private by default than
it has ever been.

The plan is public and sequenced:
[doc/mastercoin/REVIVAL-ROADMAP.md](doc/mastercoin/REVIVAL-ROADMAP.md).
In outline:

- **A credible base.** Reproducible (Guix) releases of this tree, a full
  mainnet replay proving consensus compatibility with `v0.12.0.1`, and a
  port of the Omni layer to Bitcoin Core 32.1 (`port/core-v32.1`).
- **No dead activations.** Features that will never ship are being
  formally retired instead of left parked behind placeholder blocks.
- **Less friction.** A hardened RPC/ZMQ proxy and an offline transaction
  builder that need no consensus changes, plus wallet fee estimation that
  understands Class C sizing. The evaluation behind these is in
  [doc/mastercoin/OMNILAB-EVAL.md](doc/mastercoin/OMNILAB-EVAL.md).
- **The whitepaper, completed.** The audit is published
  ([doc/mastercoin/WHITEPAPER-AUDIT.md](doc/mastercoin/WHITEPAPER-AUDIT.md)):
  of the ten promised features, three exist, two are partial, and five were
  never built — savings/reversible sends, rate-limited addresses, pegged
  currencies, bets/CFDs, and distributed e-commerce. That unbuilt half is
  now in active design: protocol escrow and reversible sends and
  rate-limited addresses and bets are being specced. Pegged currencies
  have a settled design direction in
  [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38) —
  a bonded redemption fund with a pro-rata failure rule, phased in-kind
  first and oracle-priced second, with the risks enumerated in the open —
  and are going through red-team/blue-team passes toward a full spec.
  Shipping follows behind clean activations.
- **Privacy.** A private transfer layer that pegs in and out of Omni is
  built as a proof of concept (milestones M1–M8 in `contrib/mastercoin/`),
  and BTC↔XMR atomic swaps are in development
  ([#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30)) —
  the same adaptor-signature machinery that later enables DLC-collateralised
  designs. Plus better tooling for token issuers.

### Call for contributors

This is an open effort and help is wanted — C++ (the Core 32.1 port,
wallet and fee work), QA (replay verification, regtest scenarios, test
coverage), tooling (the proxy and offline builder), design (the privacy
layer), and documentation. You do not need permission to start:

- Open an issue on this repository, or comment on an existing one, and
  say what you are picking up.
- Pull requests go against `maintained` (feature work on its own branch
  first). Sign off your commits (`git commit -s`, DCO).
- Consensus changes are never merged casually: they need tests, review,
  and a stated activation story.

If you ran a Mastercoin or Omni node, issued a token, or built on the
protocol in the last decade, your experience is specifically valuable —
come back and help finish it.

## Status

The default branch, `maintained`, is based on upstream `develop`
(`9352212e8`), an integration tree on Bitcoin Core 24.1. It is not a tagged
release. On mainnet it is meant to follow the same consensus rules as the
latest upstream release, `v0.12.0.1`. That is a goal, not a proven result:
the Stage 0 mainnet replay that would prove it is still in progress
(reindexing on the Mac), so consensus compatibility with `v0.12.0.1`
remains unproven.

What changed here on top of upstream `develop`:

- `0b0eeba6a` omnicore: keep witness address types disabled on mainnet (plus a test)
- `e80206aff` `<cstdint>` includes so the tree builds with GCC 15
- `f4147fec3` Linux CI also runs on pushes to `maintained`
- `b3f96767b` README-FORK and the fork banner
- The fixes from Antony's upstream PRs
  [#1323](https://github.com/OmniLayer/omnicore/pull/1323),
  [#1324](https://github.com/OmniLayer/omnicore/pull/1324),
  [#1325](https://github.com/OmniLayer/omnicore/pull/1325),
  [#1326](https://github.com/OmniLayer/omnicore/pull/1326),
  [#1327](https://github.com/OmniLayer/omnicore/pull/1327),
  [#1328](https://github.com/OmniLayer/omnicore/pull/1328) and
  [#1329](https://github.com/OmniLayer/omnicore/pull/1329), plus a docs page on
  reducing transaction fees. All seven PRs are still open upstream.
- Five more of Antony's fixes were also opened upstream on 11 Dec 2026 -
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

Proven (11 Dec 2026, at `19d903c0f`, the current `maintained` head):

- [Linux CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006582)
  passed on `maintained` at that head (conclusion: success, verified via
  the GitHub API): build, `make check`, and the Omni functional tests.
- The Shielded Layer CI and Mastercoin-Qt GUI CI runs on the same head
  also concluded success
  ([Shielded Layer CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006578),
  [Mastercoin-Qt GUI CI](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/48930006593)).
- Earlier (11 Dec 2026, at `b3f96767b`): local headless builds without BDB
  passed on GCC 13.4, 14.4 and 15.3: 758 of 758 unit tests (one,
  `script_assets_test`, is skipped unless `DIR_UNIT_TEST_DATA` is set),
  and 13 of the 14 Omni functional tests, with `omni_freedexspec.py`
  skipped because it needs the legacy BDB wallet.

Not proven yet:

- A mainnet replay comparing `maintained` with `v0.12.0.1`. The Stage 0
  replay is under way (reindexing on the Mac), but until it finishes,
  consensus compatibility with `v0.12.0.1` is not confirmed.
- Windows and macOS builds.

There are no releases or binaries yet.

## Building

Dependencies and platform notes are in [doc/build-unix.md](doc/build-unix.md).
On Ubuntu or Debian, CI installs:

    sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
      bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev

The build CI runs (headless, with BDB):

    ./autogen.sh
    ./configure --without-gui --disable-bench --with-incompatible-bdb
    make -j"$(nproc)"

Without BDB, using the SQLite wallet (the local GCC 13, 14 and 15 builds):

    ./autogen.sh
    ./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
    make -j4

## Testing

    make check
    python3 test/functional/test_runner.py \
      omni_calculate_fee.py omni_reorg.py omni_clientexpiry.py omni_metadexprices.py \
      omni_metadexphase3.py omni_stov1.py omni_deactivation.py omni_freeze.py \
      omni_freedexspec.py omni_dexversionsspec.py omni_feecache.py omni_delegation.py \
      omni_nonfungibletokens.py omni_safeaddress.py

`omni_freedexspec.py` is skipped when the build has no BDB.

## Branches

- `maintained` (default): the maintained line described above.
- `master`: upstream `master` (v0.11.0), unchanged.
- `muse/mastercoin-docs-rebrand`: unmerged docs rebrand to the Mastercoin name.
- `cursor/mastercoin-layer-design-e10b`: design notes for later work.

A port to Bitcoin Core 32.1 is planned and will start from `maintained`.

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
