# Mastercoin Codebase Consistency & Cohesion Audit (issue #384)

- **Scope:** Audit only. No code or document fixes are included in this change.
- **Base:** `main` at `8175efbbeb` (17 Dec 2026).
- **Method:** Issue #384's seven dimensions, with file/line evidence, reproducible
  commands where a check exists, and a rating per finding.
- **Ratings:**
  - **wrong-today** - the repository states a falsehood about the current tree.
  - **drift-risk** - accurate or merely incomplete today, but maintained
    separately and likely to diverge.
  - **cosmetic** - clarity/naming/style inconsistency with no current factual
    error.

## Reproducible checks run

| Check | Command | Output summary |
|---|---|---|
| Mirrored shielded modules | `python3 contrib/mastercoin/tools/check_shielded_mirror.py` | `OK: 12 mirrored shielded modules in byte-for-byte parity` (exit 0) |
| Feature-gate inventory doc sync | `python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0) |
| Feature-gate spec sync | `python3 contrib/mastercoin/tools/feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md` | `0 error(s), 1 note(s)`; note says 10 of 33 non-feature gates have no §3.1 row (exit 0) |
| Operator config inventory | `python3 contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md --require-mcp-redaction` | `check: doc/mastercoin/OPERATOR-CONFIG.md is in sync (13 C++ flags, 72 Rust fields)` (exit 0) |
| Contrib tools unit suite | `python3 -m unittest discover -v -s contrib/mastercoin/tools/tests` | 101 tests, 1 error (`test_shielded_mirror.py:108` symlink creation needs Windows privilege), 2 skipped |
| Docs index + relative links | Python scan of `doc/mastercoin/**/*.md` Markdown links | README index: 51 links, 0 missing; 8 existing docs unindexed; 417 relative links checked, 10 broken (all in `design/SHIELDED-CONSENSUS-POOL.md`) |
| Mirrored list registry | Python extraction of `MIRRORED` in `check_shielded_mirror.py` | 12 names registered; matches AGENTS.md "twelve modules" and both trees |

All commands above were run from the repository root on the audit checkout. The
single unittest error is an environment limitation (Windows symlink privilege),
not a repository failure; the mirror parity check itself exits 0.

---

## Dimension 1 - Mirrored-module parity

**Result: PASS. No findings.**

`contrib/mastercoin/tools/check_shielded_mirror.py:47-60` registers 12 modules
(`bulletproofs.rs`, `keccak.rs`, `merkle.rs`, `pq_kem.rs`, `secp256k1.rs`,
`sha256.rs`, `shielded.rs`, `shielded_m2.rs`, `shielded_v2.rs`,
`surjection.rs`, `triptych.rs`, `wal.rs`) as byte-for-byte identical between
`contrib/mastercoin/poc-rs/src/` and
`rust/crates/mastercoin-shielded/src/`. The check verifies:

1. every registered module exists in both trees, is a regular file (not a
   symlink), and has equal bytes;
2. every shared `.rs` filename in both trees is either registered in `MIRRORED`
   or explicitly listed in `ALLOWED_DIVERGENT` (`allowlist` is empty).

Command output: `OK: 12 mirrored shielded modules in byte-for-byte parity`
(exit 0). No unregistered shared files, missing files, symlinks, or byte drift.
The issue names seven modules explicitly; the registry covers those seven plus
five additional shielded modules.

---

## Dimension 2 - Naming and terminology

### N-1. Primary vs alias binary narrative is reversed in two docs (wrong-today)

Evidence:

- `doc/mastercoin/ISSUER-QUICKSTART.md:8-9`:
  "this tree builds `mastercoind` and `mastercoin-cli`
  (`omnicored` / `omnicore-cli` still work as legacy aliases)."
- `doc/mastercoin/QSB-SIGNET-MILESTONE-65.md:36-40` uses
  `src/mastercoind` / `src/mastercoin-cli` and then calls
  `src/omnicored` / `src/omnicore-cli` "Backward-compatible aliases".
- Actual build: `configure.ac:21-23` sets `BITCOIN_DAEMON_NAME=omnicored`,
  `BITCOIN_GUI_NAME=omnicore-qt`, `BITCOIN_CLI_NAME=omnicore-cli`;
  `src/Makefile.am:87,95` builds `omnicored` and `omnicore-cli` directly;
  `src/Makefile.am:1108-1141` makes `mastercoind`, `mastercoin-cli`, and
  `qt/mastercoin-qt` copies/symlinks of the underlying `omnicore-*` targets.
  `AGENTS.md` describes them as "aliases alongside the underlying
  omnicore-qt, omnicored, and omnicore-cli targets".

Fix: state once, accurately, that autotools primary targets are `omnicore-*`
and the `mastercoin-*` names are installed aliases; update both docs.

### N-2. No canonical release-artifact naming statement (drift-risk)

Evidence:

- `README.md:54-58` says "User-facing binaries build as `mastercoin-qt`,
  `mastercoind`, and `mastercoin-cli`" and calls `omnicore-*` legacy aliases.
- `doc/mastercoin/RELEASE-READINESS.md:264-269` records the ambiguity:
  README claims "build as" mastercoin names (true for autotools aliases), while
  Guix outputs and CI tarballs ship `omnicore-*` names with `mastercoin-*`
  symlinks/copies alongside. No doc names the canonical release artifact
  naming.

Fix: decide and document canonical release artifact naming (or explicitly
declare `omnicore-*` primary with `mastercoin-*` aliases in all channels), then
align README, AGENTS.md, ISSUER-QUICKSTART, QSB-SIGNET-MILESTONE-65,
SIGNET-QSB-PRIVACY-PLAYBOOK, and RELEASE-READINESS.

### N-3. Man pages are upstream Bitcoin Core v24.1.0 and cover no Mastercoin binary (wrong-today)

Evidence:

- `doc/man/Makefile.am:1-24` installs only `bitcoind.1`, `bitcoin-qt.1`,
  `bitcoin-cli.1`, `bitcoin-tx.1`, `bitcoin-util.1`, `bitcoin-wallet.1`.
- `doc/man/bitcoind.1:2-9` declares `bitcoind v24.1.0` and
  `Start Bitcoin Core` / `Bitcoin Core version v24.1.0`;
  `doc/man/bitcoin-qt.1:2-9`, `doc/man/bitcoin-cli.1:2-18` likewise describe
  Bitcoin Core `v24.1.0`.
- Actual package is Mastercoin Core `v0.12.0.1` on a Bitcoin Core 24.1 base
  (`configure.ac:2-15`), with binaries `omnicored` / `omnicore-cli` /
  `omnicore-qt` and aliases `mastercoind` / `mastercoin-cli` /
  `mastercoin-qt`.

Consequence: `make install` ships man pages that name the wrong product,
version, and binaries, and no man page matches any installed `omnicore-*` or
`mastercoin-*` command.

Fix: regenerate man pages from the built binaries (help2man) with the final
naming convention and install them under all published names; document the
generator.

### N-4. User-facing `--version`/license output points at the upstream repo (wrong-today)

Evidence:

- `src/clientversion.cpp:94` defines
  `URL_SOURCE_CODE = "<https://github.com/OmniLayer/omnicore>"`; lines 103-104
  print it as "The source code is available from ...". `LicenseInfo()` is used
  in the daemon `--version`/help output (`src/bitcoind.cpp:131`) and the Qt
  about/license dialog (`src/qt/utilitydialog.cpp:46-48`).
- `configure.ac:15` and the repository itself use
  `https://github.com/mastercoin-MSC/mastercoin-core`.

Fix: update the source-code URL to the Mastercoin Core repository (or remove
the hard-coded legacy URL in favour of `PACKAGE_URL`).

### N-5. Asset terminology still splits three ways (drift-risk)

The settled definition in `doc/mastercoin/PQB-USE-CASE.md:46` is explicit:
"MSC is the base token of the Mastercoin layer (property #1) ... A
Mastercoin-layer asset is any property issued on the layer". Other current docs
use older shorthand:

- "Mastercoin asset": `MASTERCOIN-SPEC.md:41,73,188`, `REVIVAL-ROADMAP.md:74,101,106`,
  `DISCUSSIONS-RFC-V2-SPEC.md:35`.
- "Mastercoin token": `MASTERCOIN-SPEC.md:184`, `L2-CONDITIONAL-CONTRACTS.md:37-38`.
- "Mastercoin-layer asset": `PQB-USE-CASE.md:18,37,46`, `PQB-PROVIDER-GUIDE.md:53`,
  `PQB-VAULT-OWNER-GUIDE.md:94`, `REMOTE-PROVING-AND-GRINDING.md:10,79`,
  `README.md:35`.

No document currently contradicts `MSC = property #1`, but the three terms are
used without a glossary. Fix: add a short terminology block to
`MASTERCOIN-SPEC.md` (and link it from the docs README) and normalise the
"asset" vs "token" wording in the high-traffic docs over time.

### N-6. GUI labels mix "Omni / Mastercoin" and "Omni Class C Mastercoin" (cosmetic)

Evidence: `src/qt/lightmodedialog.cpp:220` ("Omni / Mastercoin Balance
Lookup"), `src/qt/qsbdialog.cpp:363` ("Omni Class C Mastercoin payload"). Other
new strings use "Mastercoin" alone (`src/qt/bitcoingui.cpp:211,293,300,333,621-626`).
Technical `Omni`/`Class C` terminology is intentionally retained, so this is
presentation consistency only. Fix: choose one user-facing pattern, e.g.
"Mastercoin (Omni Class C)" where the protocol detail matters.

---

## Dimension 3 - Documentation graph

### D-1. Eight existing docs are absent from the documentation index (drift-risk)

Command: Python scan of `doc/mastercoin/README.md` links and
`doc/mastercoin/**/*.md`. Output: 51 index links, 0 missing; 58 total Markdown
files; 8 existing docs unindexed:

- `FIRST-PR.md`
- `MEMBERSHIP-PROOF-UPGRADE-SPEC.md`
- `MOBILE-WALLET-DESIGN.md`
- `PRIVACY-EDGE-CORRELATION.md`
- `PRIVACY-OPERATOR-VISIBILITY.md`
- `QSB-V2-GRIND-REDUCTION.md`
- `QT5-HOMEBREW-PLAN.md`
- `design/BATCHED-SETTLEMENT.md`

Fix: add them to the appropriate sections of `doc/mastercoin/README.md` (or
explicitly mark any deliberately internal docs in an "internal / not indexed"
note).

### D-2. Ten relative links in the shielded-pool design do not resolve (wrong-today)

Command: relative-link scan of all docs. Output: 417 relative links checked,
10 broken, all in `doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md`:

- lines 13 (`BITVM-BRIDGE.md`, `BITVM-WATCHER-DESIGN.md`), 23, 25, 28, 31
  (`PRIVACY-FOUNDATION.md`, `POC-MEASUREMENTS.md`), 49, 54, 126
  (`MASTERCOIN-SPEC.md`), 136 (`FEES.md`).

The file lives under `design/`, so these targets need `../` prefixes (the
index and other design docs use `../` where appropriate). Fix: prefix the ten
targets with `../`.

### D-3. Stale inventory and workspace counts (wrong-today)

| Claim | Evidence | Actual |
|---|---|---|
| 68 Rust config fields | `doc/mastercoin/README.md:14`; `DUCTOR-ADOPTION.md:546,828` | 72 Rust fields (`OPERATOR-CONFIG.md:12`; tool output `rust_field_count: 72`). README `68` is stale; DUCTOR repeats it. |
| 33 consensus gates, 18 active / 13 planned | `DUCTOR-ADOPTION.md:610-615`; `REVIVAL-ROADMAP.md:168` says 32 gates (18 active, 12 planned, 2 retired) | Tool says 33 *parsed* gates with 19 active / 12 planned / 2 retired, and the tool itself misses a 34th gate (`PEGGED_FEATURE_BLOCK`; see F-1). Both counts are stale. |
| Feature-gate inventory suite 7 tests / 7 passing | `DUCTOR-ADOPTION.md:604,618-619` | `contrib/mastercoin/tools/tests/test_feature_gate_inventory.py` has 26 `test_*` methods; the tools/tests directory has 101 tests in total. |
| 11-crate Rust workspace | `README.md:66,220`; `REVIVAL-ROADMAP.md:323`; `DISCUSSIONS-RFC-V2-SPEC.md:47` (lists 11 crates, omitting `mastercoin-mobile-ffi`) | 12 crate directories under `rust/crates/` (also `README.md:51,120`; `CONTRIBUTING.md:39`). `RELEASE-READINESS.md:247-251` already flags the contradiction. |

Fix: regenerate/rewrite counts from the commands; where a count is volatile,
link to the generated inventory rather than copying the number into prose.

### D-4. Replay progress figure is dated and repeated (drift-risk)

Evidence:

- `README.md:233-235`: Stage 0 mainnet replay "passed block 651,728 of 979,904
  headers as of 12 Dec 2026".
- `DISCUSSIONS-RFC-V2-SPEC.md:57` repeats the same figure without a date.
- `RELEASE-READINESS.md:60` quotes the README figure as evidence.

Nothing contradicts the figure today, but it is a moving snapshot from five
days before this audit and repeated as if current. Fix: mark all copies as
"as of 12 Dec 2026" and update from a single source when replay reaches tip.

### D-5. `WHITEPAPER-AUDIT.md` header date predates its own content (cosmetic / drift-risk)

Evidence: `doc/mastercoin/WHITEPAPER-AUDIT.md:4` says "Updated against `main`:
2026-12-13" and line 20 labels the table "Current Status on `main` (13 Dec
2026)", but lines 26, 93, 102, 202 cite PR #79 merged 15 Dec 2026. Fix: update
the header date or move the 15 Dec note to a dated addendum.

### D-6. Superseded rate-limited sketch lacks a superseded banner (drift-risk)

Evidence:

- `doc/mastercoin/README.md:25` says `design/RATE-LIMITED-ADDRESSES.md`
  "supersedes initial sketch `RATE-LIMITED-ADDRESSES.md`".
- `doc/mastercoin/design/RATE-LIMITED-ADDRESSES.md:10` references the old
  sketch as prior art.
- The old sketch itself (`doc/mastercoin/RATE-LIMITED-ADDRESSES.md:1-8`) still
  opens as an active "Design sketch only" and never points to its replacement.

Fix: add a top-of-file "SUPERSEDED by design/RATE-LIMITED-ADDRESSES.md" banner
to the old sketch. Audit the other historical sketches the same way (for
example `BETS-CFDS.md`, which the README labels historical but whose own header
does not say it is superseded by L2 DLCs).

### D-7. Generated operator-config summary wording is internally confusing (cosmetic)

Evidence: `doc/mastercoin/OPERATOR-CONFIG.md:12` says "**72** public fields
across **12** Rust service configuration structs (**7** `SECRET`, **78**
`public`)." The tool JSON has `rust_field_count: 72`, `secret_setting_count:
7`, `public_setting_count: 78`; 7 + 78 = 85 = 72 Rust fields + 13 C++ flags.
The sentence presents 72 and 78 as if both describe the Rust fields. Fix:
change the generator template to say "72 Rust configuration fields plus 13 C++
flags (7 secret settings, 78 public settings)".

---

## Dimension 4 - Feature-gate inventory vs code

### Checks that pass

- `feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md`:
  in sync, 33 gates reported, 0 unparsed.
- `feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md`:
  0 errors, 1 note (10 non-feature protocol gates not listed in §3.1). The
  mainnet FREEDEX (627250) and delegated-issuance (702250) dynamic-activation
  records match `MASTERCOIN-SPEC.md:73,75` and `rules.cpp`'s
  `ActivateFeature()` replay behavior.

### F-1. Inventory parser misses `PEGGED_FEATURE_BLOCK` (wrong-today in generated docs; drift-risk in tool)

Evidence:

- `src/omnicore/rules.h:59` declares `const uint16_t FEATURE_PEGGED = 22;`.
- `src/omnicore/rules.h:193-196` declares
  `int PEGGED_FEATURE_BLOCK{std::numeric_limits<int>::max()};` (brace
  initializer).
- `src/omnicore/rules.cpp:87-92` gates Types 57-62 on
  `PEGGED_FEATURE_BLOCK`; mainnet/testnet/regtest constructors assign it
  `NEVER_ACTIVATED_BLOCK` at `rules.cpp:282,339,451`; `ActivateFeature()` maps
  `FEATURE_PEGGED` to it at `rules.cpp:712-713`.
- `contrib/mastercoin/tools/feature_gate_inventory.py:95` matches only
  `int NAME;`, so `PEGGED_FEATURE_BLOCK{...};` is skipped. The generated
  `doc/mastercoin/FEATURE-GATES.md:9` therefore says "Gate count: 33" and has
  no `FEATURE_PEGGED (22)` row, although the real gate count is 34.
- The spec cross-check also passes silently: for a feature whose gate is
  missing from the inventory, `feature_gate_inventory.py:539` only checks a
  named parameter `if named in gates`, so the `PEGGED_FEATURE_BLOCK` row in
  `MASTERCOIN-SPEC.md:80` is never height-checked and no error is raised.

Fix: parse brace-initialized `int` fields, add `FEATURE_PEGGED` to the
generated table and disposition registry, make a `FEATURE_*` constant without a
parsed gate an error (not a silent note), and regenerate `FEATURE-GATES.md` and
all "33 gates" prose.

### F-2. Inventory omits Signet consensus parameters (drift-risk)

Evidence:

- `contrib/mastercoin/tools/feature_gate_inventory.py:42-50` defines only
  `("mainnet", "testnet", "regtest")` and the three matching constructor
  classes.
- `src/omnicore/rules.cpp:348-398` defines `CSigNetConsensusParams`
  (`GENESIS_BLOCK = 1`; `WITNESS_V0/V1 = 0`, `QSB_BLOCK = 0`,
  `QSB_ID_V2_BLOCK = 0`, `MSC_NONFUNGIBLE_BLOCK = 0`, `MSC_NFT_BLOCK =
  NEVER_ACTIVATED_BLOCK`, `MSC_BET_BLOCK = NEVER_ACTIVATED_BLOCK`, etc.).
- `doc/mastercoin/FEATURE-GATES.md` has only Mainnet/Testnet/Regtest columns;
  Signet gate state is documented qualitatively in
  `DESKTOP-AND-QUANTUM-GUIDE.md:99` and `QSB-SIGNET-MILESTONE-65.md:13` but is
  not machine-verified by the inventory.

Fix: add a Signet column to the generated inventory and check. (This is a
tooling gap; the current doc claim at `ISSUER-QUICKSTART.md:81-83` that managed
type 5 is unavailable on signet is consistent with `MSC_NFT_BLOCK =
NEVER_ACTIVATED_BLOCK` at `rules.cpp:385`.)

### F-3. `REVIVAL-ROADMAP.md` still lists FEATURE_DELEGATEDISSUANCE as planned (wrong-today, FREEDEX-class error)

Evidence:

- `doc/mastercoin/REVIVAL-ROADMAP.md:175-181` lists
  `FEATURE_DELEGATEDISSUANCE (17)` among "Planned (12)" mainnet-NEVER gates.
- `doc/mastercoin/REVIVAL-ROADMAP.md:246-247` lists delegated issuance among
  "Approved feature activations behind dated heights".
- Actual: `doc/mastercoin/FEATURE-GATES.md:29` marks `FEATURE_DELEGATEDISSUANCE
  (17)` ACTIVE from block 702250 via on-chain activation;
  `contrib/mastercoin/tools/feature_gate_inventory.py` records it in
  `MAINNET_ONCHAIN_ACTIVATIONS` (702250); `MASTERCOIN-SPEC.md:75` and
  `WHITEPAPER-AUDIT.md:85,206` say the same. The mainnet constructor NEVER
  value (`rules.cpp:269`) is only the pre-activation default, exactly the
  FREEDEX failure mode.

Fix: remove delegated issuance from the planned/future-activation lists and
count it among mainnet-active gates; correct the gate counts in the same file
(also D-3).

### F-4. Docs repeat stale gate-count totals (wrong-today)

See D-3: `DUCTOR-ADOPTION.md:610` (18 active / 13 planned) and
`REVIVAL-ROADMAP.md:168` (32 gates, 18 active / 12 planned / 2 retired) do not
match the generated inventory (33 parsed, 19 active / 12 planned / 2 retired)
or the real 34-gate count once F-1 is fixed. Fix together with F-1.

---

## Dimension 5 - RPC surface consistency

### Summary of the three maintained lists

| Surface | Count | Source of truth |
|---|---|---|
| C++ registered `omni_*` commands | 118 (3 hidden: `omni_sendactivation`, `omni_senddeactivation`, `omni_sendalert`) | Category tables in `src/omnicore/rpc.cpp:3442`, `rpctx.cpp:2445`, `rpcpayload.cpp:1135`, `rpcrawtx.cpp:301`, `misc.cpp:786`; plus `omni_listblockstransactions` at `rpc.cpp:3462` |
| Proxy exact read allowlist | 43 methods total, 33 `omni_*` + 10 Bitcoin Core reads; 1 broadcast (`sendrawtransaction`) | `rust/crates/mastercoin-proxy/src/allowlist.rs:8-63` |
| Indexer served `omni_*` methods | 22 | `rust/crates/mastercoin-indexer/src/server.rs:640-1545` (`dispatch_omni_method` arms) |

Also outside the `omni_*` namespace: 6 QSB wallet RPCs
(`qsbpoolstatus`, `createqsbaddress`, `fundqsbaddress`, `registerqsbfunding`,
`exportqsbgrind`, `createqsbspend`) registered under category `"qsb"` in
`src/omnicore/qsb/qsb_rpc.cpp:1173-1187`.

### R-1. QSB help category casing — no defect (cosmetic; corrected in QA)

Originally filed as a wrong-today mismatch: `rpc_help.py` expects the
category title `'Qsb'` while `qsb_rpc.cpp` registers `"qsb"`. QA review
(issue #384 comparison, 17 Dec 2026) refuted it: `src/rpc/server.cpp`
renders category titles through `Capitalize()`, so the registered `"qsb"`
displays as `Qsb` and the test expectation is correct. There is no
help-surface mismatch. The only residue is stylistic: the bare `"qsb"`
category name differs in style from the `"omni layer (…)"` categories.
No fix required.

### R-2. Proxy allowlist vs backend topology is undecided in-tree (drift-risk)

Proxy upstream is declared as `omnicored`
(`rust/crates/mastercoin-proxy/src/upstream.rs:1`).
The proxy `READ_ALLOWLIST` contains five methods not registered by the C++ node:

- `omni_getpegstatus` (`allowlist.rs:38`)
- `omni_listproposals` (`allowlist.rs:49`)
- `omni_getproposal` (`allowlist.rs:50`)
- `omni_getpqrecovery` (`allowlist.rs:52`)
- `omni_verifypqclaim` (`allowlist.rs:53`)

All five are served by `mastercoin-indexer` (`server.rs:974,1355,1377,1399,1482`)
and documented as indexer methods in `INDEXER-WITH-ELECTRS.md:135,137-140`.
Conversely, the node implements `omni_getpeginfo` in the data-retrieval category
(`src/omnicore/rpc.cpp:3249,3451`) but the proxy allowlist omits it, so a
proxied `omni_getpeginfo` request is rejected by the proxy's own allowlist
before any backend is consulted.

QA review (issue #384 comparison, 17 Dec 2026) softened this finding from
wrong-today to drift-risk: the allowlist comments show the indexer methods
were added deliberately, phase by phase, and desktop/MCP call
`omni_getpegstatus` — so whether the proxy is meant to front the node or an
indexer is genuinely undecided in the tree, not a present falsehood.

- Related (folded in from the #389 audit, F5.2): `omni_getstatehash` is
  served by the indexer but absent from the proxy allowlist — the same
  topology question.

Fix: decide the intended proxy backend topology explicitly. If proxy fronts
the node, remove or clearly gate indexer-only methods and add `omni_getpeginfo`
(or rename the node RPC if `omni_getpegstatus` is the intended public name,
with compatibility shims). If the proxy is allowed to front an indexer, split
the allowlist by backend and document it.

### R-3. Indexer documentation says three served methods are "not on main" (wrong-today)

Evidence:

- `doc/mastercoin/INDEXER-WITH-ELECTRS.md:120` says "Address history is not
  served yet" and `:142` says `omni_getpayload` and
  `omni_listblockstransactions` are "not on main ... planned" PR #332.
- `rust/crates/mastercoin-indexer/src/server.rs:1176` dispatches
  `omni_getaddresstxhistory`; `:1031`/`:1054` serve `omni_gettransaction` and
  `omni_getpayload`; `:1082`/`:1107` serve `omni_listblocktransactions` and
  `omni_listblockstransactions`. The doc's own table lists 19 methods; the code
  serves 22 (`code-only`: `omni_getaddresstxhistory`, `omni_getpayload`,
  `omni_listblockstransactions`).

Fix: regenerate the indexer method table from `dispatch_omni_method` or add a
test asserting the doc table matches code; update the "not served yet" prose.

### R-4. `omni_listblockstransactions` help is titled `omni_listblocktransactions` (wrong-today)

Evidence:

- `src/omnicore/rpc.cpp:2414` defines
  `omni_listblockstransactions`; `:3462` registers that name.
- Its `RPCHelpMan` at `src/omnicore/rpc.cpp:2416-2434` uses
  `RPCHelpMan{"omni_listblocktransactions", ...}` and `HelpExampleCli/Rpc`
  with the shorter `omni_listblocktransactions` name.
- A separate, real `omni_listblocktransactions` command exists (`rpc.cpp:2347`
  table entry; both are in the category table at `rpc.cpp:3458/3462`). So the
  help text for the range command advertises a different command name.

Fix: change the `RPCHelpMan` and help examples for `omni_listblockstransactions`
to its real name and add an `rpc_help`-style assertion that help titles match
registered names.

### R-5. Docs still name `omni_getconsensushash` instead of `omni_getcurrentconsensushash` (wrong-today)

Evidence: implemented and registered name is
`omni_getcurrentconsensushash` (`src/omnicore/rpc.cpp`, category table; docs
`DISCUSSIONS-RFC-V2-SPEC.md:57`, `OMNILAB-EVAL.md`, `state-backup.md` use the
correct name). Five doc sites use the non-existent short name
`omni_getconsensushash`:

- `doc/mastercoin/MASTERCOIN-SPEC.md:232` (Phase 0 text)
- `doc/mastercoin/RELEASE-READINESS.md:63` (section 1.6)
- `doc/mastercoin/REVIVAL-ROADMAP.md:151,311` (two occurrences)
- `doc/mastercoin/TRADELAYER-EVAL.md:188`

Fix: replace with `omni_getcurrentconsensushash` (or add an alias only if a
compatibility decision is made separately).

### R-6. OMNILAB proxy allowlist description contradicts the implemented allowlist (drift-risk / wrong-today in prose)

Evidence: `doc/mastercoin/OMNILAB-EVAL.md:355-376` describes the design's
"Broadcast allowlist (exact match, separate key class): `sendrawtransaction`,
and `omni_sendrawtx`", and its read list names a subset of current methods.
The implemented proxy has `BROADCAST_ALLOWLIST = &["sendrawtransaction"]`
(`rust/crates/mastercoin-proxy/src/allowlist.rs:63`) and explicitly rejects
`omni_sendrawtx` in its forbidden-method test (`allowlist.rs:132`), which is
consistent with the file's own comment that wallet/mutating sends are excluded.
Fix: mark the OMNILAB section as the original design baseline and point to
`allowlist.rs` as the maintained list (or update it if the design decision
changed).

### Full three-way list (union of all 124 `omni_*` method names)

`C++ implemented` is taken from the CRPCCommand category tables; "hidden"
means `category == "hidden"`. Proxy column means exact-match `READ_ALLOWLIST`
entry. Indexer column means `dispatch_omni_method` arm.

| RPC | C++ implemented (category) | Proxy read allowlist | Indexer served |
|---|---|---|---|
| `omni_createpayload_adddelegate` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_anydata` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_bonddeposit` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_bondwithdraw` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_cancelalltrades` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_canceltradesbypair` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_canceltradesbyprice` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_changeissuer` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_closecrowdsale` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_dexaccept` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_dexsell` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_disablefreezing` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_enablefreezing` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_freeze` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_grant` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_issuancecrowdsale` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_issuancefixed` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_issuancemanaged` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_issuancepegged` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_issueagainstbond` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_oraclesetupdate` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_priceattestation` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_redeemrequest` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_removedelegate` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_revoke` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_sendall` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_sendnonfungible` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_sendtomany` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_setnonfungibledata` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_simplesend` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_sto` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_trade` | implemented (omni layer (payload creation)) | - | - |
| `omni_createpayload_unfreeze` | implemented (omni layer (payload creation)) | - | - |
| `omni_createrawtx_change` | implemented (omni layer (raw transactions)) | - | - |
| `omni_createrawtx_input` | implemented (omni layer (raw transactions)) | - | - |
| `omni_createrawtx_multisig` | implemented (omni layer (raw transactions)) | - | - |
| `omni_createrawtx_opreturn` | implemented (omni layer (raw transactions)) | - | - |
| `omni_createrawtx_reference` | implemented (omni layer (raw transactions)) | - | - |
| `omni_decodeaddress` | implemented (util) | - | - |
| `omni_decodetransaction` | implemented (omni layer (raw transactions)) | - | - |
| `omni_encodeaddress` | implemented (util) | - | - |
| `omni_funded_send` | implemented (omni layer (transaction creation)) | - | - |
| `omni_funded_sendall` | implemented (omni layer (transaction creation)) | - | - |
| `omni_getactivations` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getactivecrowdsales` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getactivedexsells` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getactivemarkets` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getaddresstxhistory` | implemented (omni layer (data retrieval)) | - | yes |
| `omni_getallbalancesforaddress` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getallbalancesforid` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getbalance` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getbalanceshash` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getcrowdsale` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getcurrentconsensushash` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getfeecache` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getfeedistribution` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getfeedistributions` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getfeeshare` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getfeetrigger` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getgrants` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getinfo` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getmetadexhash` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getnonfungibletokendata` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getnonfungibletokenranges` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_getnonfungibletokens` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getorderbook` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getpayload` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getpeginfo` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getpegstatus` | - | yes | yes |
| `omni_getpqrecovery` | - | yes | yes |
| `omni_getproperty` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_getproposal` | - | yes | yes |
| `omni_getseedblocks` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getstatehash` | - | - | yes |
| `omni_getsto` | implemented (omni layer (data retrieval)) | - | - |
| `omni_gettrade` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_gettradehistoryforaddress` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_gettradehistoryforpair` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_gettransaction` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_gettransactions` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getwalletaddressbalances` | implemented (omni layer (data retrieval)) | - | - |
| `omni_getwalletbalances` | implemented (omni layer (data retrieval)) | - | - |
| `omni_listblockstransactions` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_listblocktransactions` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_listpendingtransactions` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_listproperties` | implemented (omni layer (data retrieval)) | yes | yes |
| `omni_listproposals` | - | yes | yes |
| `omni_listtransactions` | implemented (omni layer (data retrieval)) | yes | - |
| `omni_send` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendactivation` | implemented (hidden) | - | - |
| `omni_sendadddelegate` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendalert` | implemented (hidden) | - | - |
| `omni_sendall` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendanydata` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendcancelalltrades` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendcanceldexorder` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendcanceltradesbypair` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendcanceltradesbyprice` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendchangeissuer` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendclosecrowdsale` | implemented (omni layer (transaction creation)) | - | - |
| `omni_senddeactivation` | implemented (hidden) | - | - |
| `omni_senddexaccept` | implemented (omni layer (transaction creation)) | - | - |
| `omni_senddexpay` | implemented (omni layer (transaction creation)) | - | - |
| `omni_senddexsell` | implemented (omni layer (transaction creation)) | - | - |
| `omni_senddisablefreezing` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendenablefreezing` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendfreeze` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendgrant` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendissuancecrowdsale` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendissuancefixed` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendissuancemanaged` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendnewdexorder` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendnonfungible` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendrawtx` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendremovedelegate` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendrevoke` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendsto` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendtomany` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendtrade` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendunfreeze` | implemented (omni layer (transaction creation)) | - | - |
| `omni_sendupdatedexorder` | implemented (omni layer (transaction creation)) | - | - |
| `omni_setautocommit` | implemented (omni layer (configuration)) | - | - |
| `omni_setnonfungibledata` | implemented (omni layer (transaction creation)) | - | - |
| `omni_verifypqclaim` | - | yes | yes |

---

## Dimension 6 - Rust workspace conventions

All crates are `std`-only and hand-parse CLI arguments, so each crate has its
own parser/exit conventions. The following are the concrete divergences for the
same user operations.

### R6-1. `--help` behavior differs in exit status and stream (drift-risk)

- `mastercoin-tx` (`rust/crates/mastercoin-tx/src/main.rs:2173-2213`) prints
  usage to **stderr** (`usage()` line 28 uses `eprintln!`) and returns
  `ExitCode::SUCCESS` for `-h/--help/help`; no arguments returns
  `ExitCode::FAILURE`.
- `mastercoin-issuer` (`main.rs:649-665`): usage to stderr, `--help` exit 0,
  no args exit 1.
- `mastercoin-proxy` (`main.rs:185-211`): usage to stderr, `--help` exit 0,
  no args exit 1.
- `mastercoin-indexer` (`main.rs:440-460`): usage to stderr, `--help` exit 0,
  no args exit 1.
- `mastercoin-sponsor` (`main.rs:489-513`): no `-h`/`--help` arm at all; hits
  `_ => usage(); ExitCode::from(2)` so `--help` and no args both print usage to
  stderr and exit **2**, and only `serve`/`derive-ratchet` work.
- `mastercoin-mcp` (`main.rs:230-338`): usage to stderr; `--help` returns 0;
  argument errors exit 2; config validation error exits 1 with prefix
  `mastercoin-mcp error:`.
- `mastercoin-desktop` (`main.rs:61-300`): usage to stderr; `--help` returns 0;
  argument errors exit 2; runtime errors exit 1.
- `mastercoin-shielded-*` binaries (for example
  `rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-pool.rs:235-247`)
  print usage to **stdout** with `print!` and return `SUCCESS` for both
  `--help` and no arguments.
- `mastercoin-dlc` / `mastercoin-wot`
  (`rust/crates/mastercoin-escrow/src/bin/mastercoin-dlc.rs:88-119`,
  `mastercoin-wot.rs:31-69`) print usage to **stdout** via `println!` and return
  success (no args treated as help); runtime errors print `error: {e}` to
  stderr and exit 1.

Fix: one convention across binaries: `-h/--help` to stdout, exit 0; no
arguments prints usage; usage/argument errors to stderr with exit 2 (or exit 1
consistently); runtime errors exit 1. Add `--help` to `mastercoin-sponsor`.

### R6-2. Argument-error exit codes split between 1 and 2 (drift-risk)

Even within the same crate, `mastercoin-sponsor` returns `ExitCode::from(2)`
for an unknown subcommand/no args (`main.rs:509-512`) but `ExitCode::FAILURE`
(1) for a bad flag inside `cmd_serve` (`main.rs:492-497`). By contrast
`mastercoin-desktop` (`main.rs:123-279`), `mastercoin-mcp` (`main.rs:327-331`)
use exit 2 for argument errors, while `mastercoin-tx`, `mastercoin-issuer`,
`mastercoin-proxy`, `mastercoin-indexer`, and the shielded binaries use exit 1
for every `Err` including bad flags. Fix: standardize on one code (usually 2
for usage errors, 1 for runtime) and add CLI tests per binary.

### R6-3. RPC endpoint flag naming has six shapes for one concept (drift-risk)

Same operation (which RPC endpoint to talk to) is named differently across
crates:

- `mastercoin-indexer`: `--rpc <host:port>` (plus `--rpc-user`, `--rpc-pass`)
  (`rust/crates/mastercoin-indexer/src/main.rs:63,72,76`).
- `mastercoin-swap`: `--rpc` (`rust/crates/mastercoin-swap/src/bin/mastercoin-swap.rs`).
- `mastercoin-mcp`: `--rpc-addr` (`rust/crates/mastercoin-mcp/src/main.rs:71`).
- `mastercoin-issuer` and `mastercoin-sponsor`: `--proxy`
  (`rust/crates/mastercoin-issuer/src/main.rs:472`;
  `rust/crates/mastercoin-sponsor/src/main.rs:417`).
- `mastercoin-desktop`: `--proxy-addr` (`rust/crates/mastercoin-desktop/src/main.rs:143`).
- `mastercoin-shielded-bridge`: `--omni-rpc`
  (`rust/crates/mastercoin-shielded/src/bin/mastercoin-shielded-bridge.rs:112`).
- `mastercoin-proxy`: `--backend` (`rust/crates/mastercoin-proxy/src/main.rs:88`).

Fee/amount flags also differ: `mastercoin-tx` uses `--fee-utxo` and `--sats`,
while escrow uses `--fee-sats` and `--sats-a`/`--sats-b`, and issuer/peer flags
use `--amount` (willets). Fix: settle a canonical online crate flag vocabulary
(`--rpc`, `--rpc-user`, `--rpc-pass`, `--network`, `--fee-sats` or
`--fee-utxo`) and either rename with aliases or document per-crate exceptions.

### R6-4. Error message prefix and logging style are local per crate (cosmetic / drift-risk)

- Runtime errors: most binaries print `error: {}` (e.g.
  `mastercoin-tx/src/main.rs:2211`, `mastercoin-issuer/src/main.rs:663`,
  `mastercoin-proxy/src/main.rs:209`, `mastercoin-sponsor/src/main.rs:495`),
  but `mastercoin-mcp/src/main.rs:336` prints `mastercoin-mcp error: {}` and
  `mastercoin-desktop/src/main.rs:138` prints some environment parse errors as
  bare `{}` while others use `invalid ...` (`main.rs:67`).
- Warnings: `mastercoin-indexer/src/main.rs:413,419` uses `warning:`, while
  `mastercoin-shielded/src/pool_server.rs:949` uses `warn:`; `mastercoin-sponsor`
  logs startup info to stderr (`main.rs:478`); Qt/other crates use `PrintToLog`.
- There is no shared logging facade; every crate calls `eprintln!`/`println!`
  directly (for example 37 `eprintln!` in `mastercoin-desktop`, 75 in
  `mastercoin-shielded` source/tests), and `.unwrap()` is used heavily in tests
  and production (`mastercoin-escrow`: 503 occurrences; `mastercoin-desktop`:
  212; `mastercoin-mcp`: 138; `mastercoin-shielded`: 179).

Fix: standardise the error prefix (`error: ...`), warning prefix (`warning:
...`), and document that direct stderr logging is the `std`-only convention;
avoid new `.unwrap()` in request/CLI error paths.

### R6-5. Error types are `Result<_, String>` everywhere; no shared type (drift-risk)

Evidence: `Result<..., String>` appears across all crates (for example
`mastercoin-escrow` 249 occurrences, `mastercoin-wire`/`mastercoin-tx` return
`Result<_, String>` from public APIs; no crate defines a shared `Error` enum).
This is consistent mechanically but makes error categorization (usage vs
transport vs crypto verification) impossible to distinguish without string
matching (`mastercoin-mcp/src/main.rs:328` already string-matches
`e.starts_with("unknown option:")`). Fix: introduce a small std-only error enum
(or at least a usage-error marker) in `mastercoin-wire` if behaviour must be
unified; otherwise document string-error convention as intentional.

---

## Dimension 7 - Test layout

### T-1. Functional-test list puts all Omni tests at the end despite the comment (cosmetic / drift-risk)

Evidence: `test/functional/test_runner.py:349-377` adds 29 `omni_*.py` tests
at the end of `BASE_SCRIPTS`, immediately above the comment at line 378:
"# Don't append tests at the end to avoid merge conflicts". All 29 Omni test
files are present in `test/functional/` and referenced in the runner (a scan
found 29/29 referenced); `omni_delegation_disabled_rpc.notpy` is the only
non-`.py` Omni file and is intentionally not collected. Fix: move the Omni
entries into the body of `BASE_SCRIPTS` per the runner's own rule (separate
small PR).

### T-2. One disabled/draft functional test is parked as `.notpy` (drift-risk)

Evidence: `test/functional/omni_delegation_disabled_rpc.notpy` has a Python
shebang and `BitcoinTestFramework` import but is renamed `.notpy`; its
`rollback_chain` at lines 12-19 references `self` outside any method and looks
unfinished. No test runner or doc mentions the `.notpy` convention. Fix:
either delete it, document a disabled-test convention with an issue link, or
make it a valid skipped test.

### T-3. C++ Omni test naming has two suite prefixes (cosmetic)

Evidence: 52 files under `src/omnicore/test/` are all listed in
`src/omnicore/test/` registration through `src/Makefile.omnitest.include:4-59`
(all registered; no orphan C++ test files). Most use suite prefix
`omnicore_*` (for example `BOOST_AUTO_TEST_SUITE(omnicore_activation_tests)` in
`activation_tests.cpp`), while six QSB suites omit the prefix
(`qsb_job_builder_tests`, `qsb_local_verifier_tests`,
`qsb_lumerin_transport_tests`, `qsb_morpheus_client_tests`, `qsb_wallet_tests`,
`qsb_recognition_tests` - 52/52 define a suite; QSB files in
`src/omnicore/test/qsb_*_tests.cpp`). All still run in the single `test/test_omnicore`
binary. Fix: standardise suite prefixes (`omnicore_qsb_*` or all
`qsb_*`) if suite filtering by name is expected.

### T-4. Rust integration-test naming and ignored markers vary (drift-risk / cosmetic)

Evidence: 25 integration test files under `rust/crates/*/tests/`:

- `mastercoin-shielded/tests/` uses 15 files with names such as
  `adversarial_fuzz_harness.rs`, `timing_harness.rs`,
  `crypto_reference_kats.rs`, `p4_f8_production_hardening.rs`,
  `bridge_durable_state_e2e.rs`, `subaddress_e2e.rs`, and 15 files across the
  crate.
- `mastercoin-swap/tests/` uses `all_swap_use_cases_e2e.rs`,
  `stage_c_integration.rs`, `stage_c2_integration.rs`,
  `stage_d_daemon_e2e.rs`, `stage_e_live_and_recovery.rs`.
- `mastercoin-escrow/tests/` uses `dlc_cli_e2e.rs`, `wot_cli_e2e.rs`;
  `mastercoin-proxy/tests/` uses `proxy_integration.rs`, `regtest_e2e.rs`;
  `mastercoin-issuer/tests/` uses `issuer_e2e.rs`.
- `mastercoin-wire`, `mastercoin-tx`, and `mastercoin-mobile-ffi` have no
  `tests/` directory (inline `#[cfg(test)]` modules only; 44, 16 and 3
  `#[test]` functions respectively).
- Ignore markers: only `network_timing_equalization.rs` (3 ignored),
  `timing_harness.rs` (2 ignored), and `stage_e_live_and_recovery.rs` (1
  ignored) use `#[ignore]`; other tests spawn servers/regtest-like processes
  without ignoring (e.g. `mastercoin-proxy/tests/regtest_e2e.rs`,
  `mastercoin-shielded/tests/*_e2e.rs`). All are collected by the documented
  `cargo test --release --manifest-path rust/Cargo.toml` command.

Fix: adopt a naming convention (`*_e2e.rs` for binary/process tests,
`*_integration.rs` for in-process cross-module tests, `*_kats.rs` for vector
tests), document which crates are inline-only, and either mark heavy tests
`#[ignore]` with a documented runner command or ensure CI provisions their
prerequisites.

### T-5. Contrib suites use two runners and pytest/unittest wording (cosmetic / drift-risk)

Evidence:

- `contrib/mastercoin/poc/` has 11 `test_*.py` modules, all stdlib `unittest`
  style (no `import pytest`); AGENTS.md documents running them with
  `python3 -m pytest contrib/mastercoin/poc/` (pytest is an external runner,
  contrary to the "stdlib only" spirit for repo tooling, though not a crate
  dependency).
- `contrib/mastercoin/tools/tests/` has 6 `test_*.py` modules, also stdlib
  `unittest`, documented separately with
  `python3 -m unittest discover -v -s contrib/mastercoin/tools/tests`.
- `contrib/mastercoin/tools/tests/test_shielded_mirror.py:108` creates a
  symlink in a temp dir; on Windows without symlink privilege it errors (the
  environment issue seen above) rather than skipping.

Fix: use one documented discovery command for both contrib suites
(`python3 -m unittest discover`), or make AGENTS.md/CI consistent if pytest is
intended to run unittest-style tests; guard the symlink test with a
platform/privilege skip.

---

## Proposed fix order by class

Fixes should land as small PRs after this audit, in this order. No fix below
is part of this audit PR.

### Class A - Documentation truth fixes (docs-only, smallest first)

1. Correct `ISSUER-QUICKSTART.md:8-9` and `QSB-SIGNET-MILESTONE-65.md:40`
   (primary `omnicore-*` targets vs `mastercoin-*` aliases) and resolve the
   canonical artifact naming question in `README.md` / `RELEASE-READINESS.md`.
2. Correct stale counts: `README.md:14` (72 fields), `DUCTOR-ADOPTION.md:546,604,610,618-619,828`
   (72 fields, 34 gates once F-1 lands, 101/26 tests), `REVIVAL-ROADMAP.md:168,175-181,246-247,323`
   (34/33 gates and delegated issuance active, 12 crates), `DISCUSSIONS-RFC-V2-SPEC.md:47`
   (12 crates).
3. Fix the ten broken `../` links in `design/SHIELDED-CONSENSUS-POOL.md`, add
   the eight unindexed docs to `doc/mastercoin/README.md`, add the superseded
   banner to `RATE-LIMITED-ADDRESSES.md`, and mark replay figure dates.
4. Fix RPC documentation drift: `INDEXER-WITH-ELECTRS.md` served-method table
   and "planned" prose, `omni_getconsensushash` -> `omni_getcurrentconsensushash`
   in the five docs, and OMNILAB allowlist baseline note.
5. Update `WHITEPAPER-AUDIT.md` date and add a short asset/MSC terminology
   block to `MASTERCOIN-SPEC.md` (and link from the doc index).

### Class B - Inventory/tooling correctness (docs tools + generated docs)

1. Fix `feature_gate_inventory.py` to parse brace-initialized fields
   (`PEGGED_FEATURE_BLOCK`), add `FEATURE_PEGGED`/disposition to the generated
   `FEATURE-GATES.md`, make a `FEATURE_*` constant without a parsed gate an
   error, and add Signet consensus parameters to the inventory and table.
2. Regenerate `FEATURE-GATES.md` and update README/DUCTOR/REVIVAL gate counts
   to the regenerated output; add a regression test for the brace initializer
   and missing-parameter cases.
3. Fix the operator-config summary wording (72 Rust fields + 13 C++ flags;
   7 secret / 78 public settings) and optionally add a doc-link/index check to
   the tools suite.

### Class C - RPC surface alignment (tests + small code changes)

1. Fix `rpc_help.py` category casing (`Qsb` vs `qsb`) together with
   `qsb_rpc.cpp`; fix `omni_listblockstransactions` help title/examples.
2. Decide proxy backend topology; align `proxy/allowlist.rs` and docs:
   add `omni_getpeginfo` if node-backed, remove/split indexer-only methods
   (`omni_getpegstatus`, `omni_getproposal`, `omni_listproposals`,
   `omni_getpqrecovery`, `omni_verifypqclaim`), and update the OMNILAB/README
   allowlist prose.
3. Update all RPC consumers/docs to `omni_getcurrentconsensushash`, and add a
   generated/checked indexer RPC table.

### Class D - Rust CLI convention unification (small mechanical PRs)

1. Standardise `--help`/no-arg handling and exit codes (0 help, 2 usage, 1
   runtime), add `--help` to `mastercoin-sponsor`, and make usage stream
   consistent (stdout for help, stderr for errors).
2. Standardise error/warning prefixes (`error:`, `warning:`) and document the
   direct-stderr logging convention.
3. Introduce/decide canonical flag names for RPC endpoint and fee/amount flags
   (aliases where needed), starting with the new `--rpc*`/`--proxy*` naming.

### Class E - Test layout conventions (tests only)

1. Move the Omni functional tests into the body of `BASE_SCRIPTS` (and resolve
   `omni_delegation_disabled_rpc.notpy`).
2. Standardise Rust integration test naming/ignored markers and document
   inline-only crates; unify contrib test discovery and skip the Windows
   symlink test when privilege is unavailable.
3. Standardise C++ Omni suite prefixes (`omnicore_qsb_*` or `qsb_*`).

---

*End of audit. No behaviour changes are proposed in this document; every fix
above is a separate follow-up decision/PR.*

---

# Verification of the #384 findings against current `main` (19 Dec 2026)

- **Scope:** Verification only. No underlying document is fixed in this pass; the
  table below is what the follow-up fix jobs should be filed from.
- **Verified against:** `main` at `ba4258bc23` (19 Dec 2026), branch
  `deepseek/384-drift-sweep`.
- **Verdicts:** **FIXED** (inconsistency gone on `main`; change or correct
  state named), **STILL PRESENT** (reproduces as the audit described),
  **SUPERSEDED** (surrounding text/analysis changed so the finding no longer
  applies as written).
- **Result:** 33 findings checked - **4 FIXED**, **1 SUPERSEDED**, **28 STILL
  PRESENT**. Dimension 1 carried no findings and its parity check still passes.

## Reproducible checks re-run on current `main`

| Check | Command | Output summary |
|---|---|---|
| Mirrored shielded modules | `python contrib/mastercoin/tools/check_shielded_mirror.py` | `OK: 12 mirrored shielded modules in byte-for-byte parity` (exit 0) |
| Feature-gate inventory doc sync | `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0) |
| Feature-gate spec sync | `python contrib/mastercoin/tools/feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md` | `0 error(s), 1 note(s)`; 10 of 33 non-feature gates unlisted (exit 0) |
| Operator config inventory | `python contrib/mastercoin/tools/operator_config_inventory.py --check doc/mastercoin/OPERATOR-CONFIG.md --require-mcp-redaction` | `in sync (13 C++ flags, 72 Rust fields)` (exit 0); JSON summary: `rust_field_count: 72`, `secret_setting_count: 7`, `public_setting_count: 78` |
| Contrib tools unit suite | `python -m unittest discover -s contrib/mastercoin/tools/tests` | 101 tests, 1 error (`test_shielded_mirror.py:108` Windows symlink privilege), 2 skipped |
| Docs index | Python scan of `doc/mastercoin/README.md` links vs `doc/mastercoin/**/*.md` | 71 Markdown files; all 8 originally unindexed docs now linked (`README.md:33,34,35,39,47,56,62,63`); 10 post-audit docs unindexed (`FEATURE-GATE-PARSER-FIX-SPEC.md` + 9 `rereview/*`) |
| Relative links | Python scan of all Markdown links under `doc/mastercoin/` | 442 checked, 15 broken: the 10 original in `design/SHIELDED-CONSENSUS-POOL.md` plus 5 in `rereview/DOCS-WAVE-20261214.md` |
| Mirrored list registry | Extraction from `check_shielded_mirror.py` | 12 names; matches `AGENTS.md:118` and both trees |
| Indexer served `omni_*` methods | `dispatch_omni_method` match arms in `rust/crates/mastercoin-indexer/src/server.rs` | 22 arms |
| Proxy read/broadcast allowlist | `rust/crates/mastercoin-proxy/src/allowlist.rs` | 43 reads (33 `omni_*` + 10 Core), 1 broadcast (`sendrawtransaction`) |

## Finding-by-finding verification

| Finding | Verdict | Evidence on current `main` |
|---|---|---|
| **N-1** primary vs alias binary narrative reversed | **STILL PRESENT** | `doc/mastercoin/ISSUER-QUICKSTART.md:8-9` still says "this tree builds `mastercoind` and `mastercoin-cli` (`omnicored` / `omnicore-cli` still work as legacy aliases)"; `doc/mastercoin/QSB-SIGNET-MILESTONE-65.md:36-40` uses `src/mastercoind` / `src/mastercoin-cli` then calls `src/omnicored` / `src/omnicore-cli` "Backward-compatible aliases". Build still has `configure.ac:21-23` (`BITCOIN_DAEMON_NAME=omnicored`, `BITCOIN_GUI_NAME=omnicore-qt`, `BITCOIN_CLI_NAME=omnicore-cli`), `src/Makefile.am:87,95` builds `omnicored`/`omnicore-cli`, and `:1118-1135` creates `mastercoind`/`mastercoin-cli`/`qt/mastercoin-qt` aliases. `AGENTS.md:17-19` is correct. |
| **N-2** no canonical release-artifact naming statement | **STILL PRESENT** | `README.md:55-59` still says user-facing binaries "build as" `mastercoin-qt`/`mastercoind`/`mastercoin-cli` and calls `omnicore-*` legacy aliases; `doc/mastercoin/RELEASE-READINESS.md:268-273` still records the ambiguity with Guix/CI shipping `omnicore-*` plus `mastercoin-*`. No canonical statement added. |
| **N-3** man pages are upstream Bitcoin Core and cover no Mastercoin binary | **STILL PRESENT** | `doc/man/Makefile.am:1-24` still installs only `bitcoind`/`bitcoin-qt`/`bitcoin-cli`/`bitcoin-tx`/`bitcoin-util`/`bitcoin-wallet`; `doc/man/bitcoind.1:1-9` declares `bitcoind v24.1.0`, `Start Bitcoin Core`, `Bitcoin Core version v24.1.0`; `bitcoin-qt.1:1-9` and `bitcoin-cli.1:1-18` likewise. Product remains Mastercoin Core v0.12.0.1 on Core 24.1 (`configure.ac:2-15`). |
| **N-4** `--version`/license output points at upstream OmniLayer repo | **STILL PRESENT** | `src/clientversion.cpp:94` still defines `URL_SOURCE_CODE = "<https://github.com/OmniLayer/omnicore>"`, printed at `:102-103`; used by `src/bitcoind.cpp:131` and `src/qt/utilitydialog.cpp:46,48`. `configure.ac:15` is the Mastercoin repository. |
| **N-5** asset terminology splits three ways | **STILL PRESENT** | Settled definition still only at `doc/mastercoin/PQB-USE-CASE.md:46`. "Mastercoin asset" remains at `MASTERCOIN-SPEC.md:36,43,75`, `REVIVAL-ROADMAP.md:74,107,112`, `DISCUSSIONS-RFC-V2-SPEC.md:35`; "Mastercoin token" at `MASTERCOIN-SPEC.md:187`, `L2-CONDITIONAL-CONTRACTS.md:37-38`; "Mastercoin-layer asset" at `PQB-USE-CASE.md:18,37,46`, `PQB-PROVIDER-GUIDE.md:53`, `PQB-VAULT-OWNER-GUIDE.md:94`, `REMOTE-PROVING-AND-GRINDING.md:10,79`, `README.md:41`. No terminology block in `MASTERCOIN-SPEC.md` (grep for glossary/terminology finds none there). |
| **N-6** GUI labels mix "Omni / Mastercoin" and "Omni Class C Mastercoin" | **STILL PRESENT** | `src/qt/lightmodedialog.cpp:220` still "2. Instant Omni / Mastercoin Balance Lookup (0 GB Local Chain)"; `src/qt/qsbdialog.cpp:363` still "Omni Class C Mastercoin payload"; `src/qt/bitcoingui.cpp:211,293,300,333,340,625-626` uses "Mastercoin" alone. |
| **D-1** eight existing docs absent from the index | **FIXED** | PR #436 (`2f2cc147ac`). `doc/mastercoin/README.md:33` FIRST-PR, `:34` PRIVACY-EDGE-CORRELATION, `:35` MEMBERSHIP-PROOF-UPGRADE-SPEC, `:39` QSB-V2-GRIND-REDUCTION, `:47` MOBILE-WALLET-DESIGN, `:56` design/BATCHED-SETTLEMENT, `:62` QT5-HOMEBREW-PLAN; PRIVACY-OPERATOR-VISIBILITY was already linked and remains. Residual (new, not the original finding): `FEATURE-GATE-PARSER-FIX-SPEC.md` and 9 `rereview/*.md` files are unindexed. |
| **D-2** ten relative links in shielded-pool design do not resolve | **STILL PRESENT** | Re-scan: the same 10 broken targets remain in `doc/mastercoin/design/SHIELDED-CONSENSUS-POOL.md` at lines 13 (BITVM-BRIDGE, BITVM-WATCHER-DESIGN), 23, 25, 28, 31 (PRIVACY-FOUNDATION, POC-MEASUREMENTS), 49, 54, 126 (MASTERCOIN-SPEC), 136 (FEES); none has the `../` prefix. (Scan also finds 5 new broken paths quoted in `rereview/DOCS-WAVE-20261214.md:200-202`.) |
| **D-3** stale inventory and workspace counts | **STILL PRESENT** | `68` Rust fields still at `doc/mastercoin/README.md:15`, `DUCTOR-ADOPTION.md:138,546,828` vs tool `72`; `DUCTOR-ADOPTION.md:610-615` still says 33 gates, 18 active / 13 planned vs tool 33 parsed 19 active / 12 planned / 2 retired and real 34 (F-1); `DUCTOR-ADOPTION.md:604,619` still says 7 tests / 7 passing vs 26 `test_*` methods in `test_feature_gate_inventory.py` (101 in tools/tests); `11-crate` still at `README.md:67,221`, `REVIVAL-ROADMAP.md:365`, `DISCUSSIONS-RFC-V2-SPEC.md:48`, `MASTERCOIN-SPEC.md:216` vs 12 directories under `rust/crates/` (including `mastercoin-mobile-ffi`). Partial fix: `REVIVAL-ROADMAP.md:199-204` now states 33 parsed / 19 active / 12 planned / 2 retired and names the 34-gate parser gap. |
| **D-4** replay progress figure is dated and repeated | **FIXED** | The `651,728` of `979,904` / "as of 12 Dec 2026" figure is gone from all current docs (remaining hits only in this audit and review reports). `README.md:234-238`, `DISCUSSIONS-RFC-V2-SPEC.md:57`, and `RELEASE-READINESS.md:56-65` now state the full reparse reached chain tip on 17 Dec 2026 with zero mismatches and oracle publication is held pending the cross-check. |
| **D-5** `WHITEPAPER-AUDIT.md` header date predates its content | **STILL PRESENT** | `WHITEPAPER-AUDIT.md:4` still "Updated against `main`: `2026-12-13`"; `:20` header still "Current Status on `main` (13 Dec 2026)"; content still cites "PR #79 merged 15 Dec 2026" at `:26,93,102,202`. |
| **D-6** superseded rate-limited sketch lacks a superseded banner | **STILL PRESENT** | `doc/mastercoin/RATE-LIMITED-ADDRESSES.md:3` still "**Status:** Design sketch only. No implementation", no pointer to the replacement; `design/RATE-LIMITED-ADDRESSES.md:10,17` names it prior art; `README.md:26` says the design doc supersedes it. `BETS-CFDS.md:3` likewise still "Design sketch only" with no superseded/L2 DLC pointer (`README.md:53` labels it historical). |
| **D-7** generated operator-config summary wording confusing | **STILL PRESENT** | `doc/mastercoin/OPERATOR-CONFIG.md:12` unchanged: "**72** public fields across **12** Rust service configuration structs (**7** `SECRET`, **78** `public`)". Generator template at `contrib/mastercoin/tools/operator_config_inventory.py:1670` still emits that wording; JSON summary has `rust_field_count: 72`, `secret_setting_count: 7`, `public_setting_count: 78`, `cpp_flag_count: 13` (7 + 78 = 85 = 72 + 13). |
| **F-1** inventory parser misses `PEGGED_FEATURE_BLOCK` | **STILL PRESENT** | `src/omnicore/rules.h:59` declares `FEATURE_PEGGED = 22`; `:196` is brace-initialized `int PEGGED_FEATURE_BLOCK{...};`; `rules.cpp:87-92` gates Types 57-62 on it, `:282,339,451` set `NEVER_ACTIVATED_BLOCK`, `:712-713` maps `FEATURE_PEGGED` in `ActivateFeature()`. Parser `feature_gate_inventory.py:95` still matches only `int NAME;`; `doc/mastercoin/FEATURE-GATES.md:9` says 33 gates and has no `FEATURE_PEGGED` row; `MASTERCOIN-SPEC.md:82` has the row. `--check-spec` still exits 0 with 1 note (the `if named in gates` skip around `feature_gate_inventory.py:539`). Only the fix spec PR #437 (`FEATURE-GATE-PARSER-FIX-SPEC.md`) landed; parser and generated docs unchanged. |
| **F-2** inventory omits Signet consensus parameters | **STILL PRESENT** | `feature_gate_inventory.py:42-50` still defines only `NETWORKS = ("mainnet", "testnet", "regtest")` and the three constructor classes; `rules.cpp:348-398` defines `CSigNetConsensusParams` (`GENESIS_BLOCK = 1` at `:354`, `MSC_NFT_BLOCK = NEVER_ACTIVATED_BLOCK` at `:385`); `FEATURE-GATES.md:17` has only Mainnet/Testnet/Regtest columns. Signet state remains qualitative (`DESKTOP-AND-QUANTUM-GUIDE.md:99`, `QSB-SIGNET-MILESTONE-65.md:13`). The `ISSUER-QUICKSTART.md:81-83` signet type-5 caveat is still consistent with `rules.cpp:385`. |
| **F-3** `REVIVAL-ROADMAP.md` lists delegated issuance as planned | **FIXED** | PR #434 (`a43bbbb33a`). `REVIVAL-ROADMAP.md:212-217` "Planned (12)" list no longer includes `FEATURE_DELEGATEDISSUANCE`; `:218-223` records it under "Corrected Dec 2026" as active on mainnet at block 702250; grep for `DELEGATEDISSUANCE` finds only that active entry (`:220`). |
| **F-4** docs repeat stale gate-count totals | **STILL PRESENT** | `DUCTOR-ADOPTION.md:610-615` still says "**33 gates** (`18` active on mainnet, `13` planned ...)" vs generated inventory 33 parsed (19 active / 12 planned / 2 retired) and the real 34-gate count pending F-1. Roadmap portion fixed: `REVIVAL-ROADMAP.md:199-204` now states 33 gates (19/12/2) plus 34 `rules.h` fields with the parser gap named. |
| **R-1** QSB help category casing - no defect | **SUPERSEDED** | QA correction confirmed on `main`: `test/functional/rpc_help.py:104` expects `'Qsb'`; `src/omnicore/qsb/qsb_rpc.cpp:1177-1182` registers category `"qsb"`; `src/rpc/server.cpp:122` renders `Capitalize(category)`. No help-surface mismatch exists; only the stylistic bare `"qsb"` vs `"omni layer (...)"` naming remains, as the audit already noted. No fix required. |
| **R-2** proxy allowlist vs backend topology undecided | **STILL PRESENT** | `rust/crates/mastercoin-proxy/src/upstream.rs:1` still names `omnicored`; `allowlist.rs:38,49,50,52,53` still allowlist five indexer-only methods (`omni_getpegstatus`, `omni_listproposals`, `omni_getproposal`, `omni_getpqrecovery`, `omni_verifypqclaim`), all served by `server.rs:1036,1423,1445,1467,1550`. `omni_getpeginfo` is implemented at `src/omnicore/rpc.cpp:3247,3451` but absent from the allowlist; `omni_getstatehash` is served at `server.rs:657` and listed in `INDEXER-WITH-ELECTRS.md:136` but absent from the allowlist. |
| **R-3** indexer docs say three served methods are "not on main" | **STILL PRESENT** | `INDEXER-WITH-ELECTRS.md:123` still "Address history is not served yet ... on `main`"; `:129` still says `omni_getaddresstxhistory` is planned (PR #332); `:150` still says `omni_getpayload` and `omni_listblockstransactions` are "**not** on `main`" and planned. Code serves all four: `server.rs:1116` (`omni_getpayload`), `:1144` (`omni_listblocktransactions`), `:1175` (`omni_listblockstransactions`), `:1244` (`omni_getaddresstxhistory`); 22 dispatch arms vs the doc's 19-method table (`:133-148`). Only unrelated paging/height-error edits landed since the audit (`57c9573a42`, `9e353d5291`, `e74842c063`). |
| **R-4** `omni_listblockstransactions` help titled `omni_listblocktransactions` | **STILL PRESENT** | `src/omnicore/rpc.cpp:2414` defines `omni_listblockstransactions`; `:2416` `RPCHelpMan{"omni_listblocktransactions", ...}`; `:2429-2430` help examples use the shorter name. Separate real `omni_listblocktransactions` at `:2345,2347`; both registered at `:3461-3462`. |
| **R-5** docs still name `omni_getconsensushash` | **FIXED** | PR #435 (`3a8e0480be`). `git grep omni_getconsensushash` finds only historical mentions in `COHESION-AUDIT.md` and `rereview/DOCS-WAVE-20261214.md`; all doc sites now use `omni_getcurrentconsensushash` (`MASTERCOIN-SPEC.md:236`, `RELEASE-READINESS.md:67`, `REVIVAL-ROADMAP.md:176,353`, `TRADELAYER-EVAL.md:188`, `OMNILAB-EVAL.md:372`). |
| **R-6** OMNILAB allowlist description contradicts implementation | **STILL PRESENT** | `OMNILAB-EVAL.md:373-377` still describes the broadcast allowlist as `sendrawtransaction` "and `omni_sendrawtx`", and its read list (`:362-372`) remains the old subset. Implemented `allowlist.rs:63` is `BROADCAST_ALLOWLIST = &["sendrawtransaction"]` and `:132` explicitly lists `"omni_sendrawtx"` as forbidden. |
| **R6-1** `--help` behavior differs in exit status and stream | **STILL PRESENT** | `mastercoin-tx/src/main.rs:27-28` usage to stderr; `:2202-2212` help returns `SUCCESS`, no args `FAILURE`. `mastercoin-issuer/src/main.rs:656-670` same (no args `FAILURE`, help `SUCCESS`, errors `FAILURE`). `mastercoin-proxy/src/main.rs:185-210` same. `mastercoin-indexer/src/main.rs:440-459` same. `mastercoin-sponsor/src/main.rs:25-26` usage stderr, `:488-511` has no `-h`/`--help` arm, so help and no args both hit `_ => usage(); ExitCode::from(2)` (exit 2). `mastercoin-mcp/src/main.rs:228-336` help 0, arg errors 2, config validation 1; `mastercoin-desktop/src/main.rs:9,115` usage stderr, help 0, arg errors `process::exit(2)`. `mastercoin-shielded-pool.rs:237-239` prints usage to stdout (`print!`) and returns `SUCCESS` for help and no args. `mastercoin-dlc.rs:90-116`/`mastercoin-wot.rs` still treat no args as help on stdout and print `error: {e}` to stderr. |
| **R6-2** argument-error exit codes split between 1 and 2 | **STILL PRESENT** | `mastercoin-sponsor/src/main.rs:511` returns `ExitCode::from(2)` for unknown subcommand/no args, but a bad flag inside `serve` returns `Err` -> `:495-496` `ExitCode::FAILURE` (1). `mastercoin-desktop/src/main.rs:68,95,104,...` and `mastercoin-mcp/src/main.rs:332` use `process::exit(2)` for argument errors; `mastercoin-tx` (`:2211-2212`), `mastercoin-issuer` (`:669-670`), `mastercoin-proxy` (`:209-210`), `mastercoin-indexer` (`:458-459`), and `mastercoin-shielded-pool` (`:246,253,257,261,270`) return `ExitCode::FAILURE` for every `Err`. |
| **R6-3** RPC endpoint flag naming has six shapes | **STILL PRESENT** | `mastercoin-indexer/src/main.rs:63,72,76` `--rpc`/`--rpc-user`/`--rpc-pass`; `mastercoin-swap.rs:236` `--rpc`; `mastercoin-mcp/src/main.rs:71` `--rpc-addr`; `mastercoin-issuer/src/main.rs:475` and `mastercoin-sponsor/src/main.rs:417` `--proxy`; `mastercoin-desktop/src/main.rs:143` `--proxy-addr`; `mastercoin-shielded-bridge.rs:112` `--omni-rpc`; `mastercoin-proxy/src/main.rs:88` `--backend`. Fee/amount shapes also persist: `mastercoin-tx/src/main.rs:42` `--fee-utxo` and `--utxo <txid:vout:sats:...>`; `mastercoin-dlc.rs:143` `--fee-sats` and `:767` `--sats-a`; `mastercoin-issuer/src/main.rs:30` `--amount <willets>`. |
| **R6-4** error prefix and logging style are per-crate | **STILL PRESENT** | `error:` in `mastercoin-tx/src/main.rs:2211`, `mastercoin-issuer/src/main.rs:669`, `mastercoin-proxy/src/main.rs:209`, `mastercoin-sponsor/src/main.rs:495`; `mastercoin-mcp/src/main.rs:336` still prints `mastercoin-mcp error: {}`; `mastercoin-desktop/src/main.rs:138` prints bare `{}` (vs `invalid ...` at `:67`). Warnings: `mastercoin-indexer/src/main.rs:413,419` use `warning:`, `mastercoin-shielded/src/pool_server.rs:949` uses `warn:`; `mastercoin-sponsor/src/main.rs:478` logs startup info to stderr. Direct `eprintln!` remains (desktop 37, shielded 75). `.unwrap()` in `src/`: escrow 509 (audit 503), desktop 218 (audit 212), mcp 141 (audit 138), shielded 179 (same). |
| **R6-5** error types are `Result<_, String>` everywhere; no shared type | **STILL PRESENT** (one evidence correction) | `Result<_, String>` still dominates: 783 occurrences under `rust/crates/*/src`; escrow 249 (same as audit), shielded 182, sponsor 92, tx 75, desktop 53, issuer 41, indexer 35; `mastercoin-mcp/src/main.rs:328` still string-matches `e.starts_with("unknown option:")`; there is no workspace-wide error type. Correction: `mastercoin-wire` does define `pub enum WireError` (`mastercoin-wire/src/error.rs:4`, re-exported `lib.rs:28`) and its public APIs return `Result<_, WireError>` (0 `Result<_, String>` in that crate), so the audit's "mastercoin-wire returns `Result<_, String>`" and "no crate defines a shared Error enum" do not hold as written. The rest of the finding stands. |
| **T-1** functional tests appended at end despite comment | **STILL PRESENT** | `test/functional/test_runner.py:349-378` appends 30 `omni_*.py` entries immediately above the comment at `:379` ("Don't append tests at the end to avoid merge conflicts"). `test/functional/` now has 30 `omni_*.py` files (audit said 29; PR #361 added `omni_crowdsale.py` at runner `:378`); `omni_delegation_disabled_rpc.notpy` is still the only non-`.py`. |
| **T-2** disabled/draft test parked as `.notpy` | **STILL PRESENT** | `test/functional/omni_delegation_disabled_rpc.notpy` still exists with shebang and `BitcoinTestFramework` import; `rollback_chain(node, address)` at `:11-24` still uses `self.generatetoaddress` at `:16` outside any method. No runner or doc mentions `.notpy` (grep finds none). |
| **T-3** C++ Omni suite naming has two prefixes | **STILL PRESENT** | 52 `.cpp` files under `src/omnicore/test/`, 52/52 define a suite and all are registered in `src/Makefile.omnitest.include`. Mix persists: 46 use `omnicore_*` including `omnicore_qsb_address_tests` (`qsb_address_tests.cpp:47`) and `omnicore_qsb_recognition_tests` (`qsb_recognition_tests.cpp:63`), while six omit the prefix: `qsb_job_builder_tests` (`qsb_job_builder_tests.cpp:55`), `qsb_local_verifier_tests` (`:15`), `qsb_lumerin_transport_tests` (`:13`), `qsb_morpheus_client_tests` (`:54`), `qsb_pregen_pool_tests` (`:15`), `qsb_wallet_tests` (`:29`). Two new QSB test files landed since the audit; `qsb_recognition_tests` is now prefixed (audit's claim it omitted the prefix is superseded). |
| **T-4** Rust integration-test naming and ignored markers vary | **STILL PRESENT** | Now 29 integration test files under `rust/crates/*/tests/` (audit said 25): shielded 16, swap 5, escrow 2, proxy 2, wire 2, tx 1, issuer 1. Naming still mixes styles (`bdk_ordering.rs`, `shielded_v3_snapshot_allocation.rs`, `p4_f8_production_hardening.rs`) alongside `*_e2e.rs`. `mastercoin-wire` and `mastercoin-tx` now have `tests/` dirs (audit said none) with 60 and 18 inline `#[test]` functions; `mastercoin-mobile-ffi` still has no `tests/` dir (3 inline). `#[ignore]` among integration files still only in `network_timing_equalization.rs` (3), `timing_harness.rs` (2), `stage_e_live_and_recovery.rs` (1); `mastercoin-mcp/src/lib.rs:3129` now adds 1 inline ignored test. Heavy tests such as `mastercoin-proxy/tests/regtest_e2e.rs` and shielded `*_e2e.rs` remain unignored. |
| **T-5** contrib suites use two runners and pytest/unittest wording | **STILL PRESENT** | `contrib/mastercoin/poc/` has 11 `test_*.py` modules, all stdlib `unittest` (0 `import pytest`); `contrib/mastercoin/tools/tests/` has 6 modules / 101 tests. `AGENTS.md:98` still documents `python3 -m pytest contrib/mastercoin/poc/`, while `README.md:126` now documents `python3 -m unittest discover -s contrib/mastercoin/poc -t . -p 'test_*.py'` and `AGENTS.md:103` uses unittest discover for tools/tests; two-runner inconsistency remains. `contrib/mastercoin/tools/tests/test_shielded_mirror.py:108` still errors on Windows without symlink privilege (reproduced: 1 error). |

Dimension 1 carried no findings in the original audit; its parity check still
exits 0 with all 12 modules byte-for-byte identical (see the checks table).

## Post-audit rulings: decision-record vs docs drift (19 Dec 2026)

The five rulings below are the decision record supplied with this verification
job; no in-tree decision file records them at `ba4258bc23`. Docs that still
state the pre-ruling position are flagged for the follow-up fix jobs.

| Ruling | Docs that already reflect it | Docs still stating the pre-ruling position (drift) |
|---|---|---|
| **AMOUNTBOUNDS** - retired 18 Dec 2026; DEx bound unconditional | None found in the status docs; this ruling is not yet reflected in any current doc | `FEATURE-GATES.md:19,57` (AMOUNTBOUNDS `PLANNED (Phase 3 prereq)`, rationale "Reject amounts > INT64_MAX in DEx sell offers and Send-to-Many") and `:66` (STM gated on `FEATURE_AMOUNTBOUNDS`), generated from `feature_gate_inventory.py:208,246`; `MASTERCOIN-SPEC.md:79` (STM gated on AMOUNTBOUNDS) and `:81` (`FEATURE_AMOUNTBOUNDS` `BUILT (Gated)`, DEx & STM bound); `REVIVAL-ROADMAP.md:35` (STM gated on AMOUNTBOUNDS), `:215-216` (planned list includes AMOUNTBOUNDS), `:262-269` (Phase 3 item 8 "activate FEATURE_AMOUNTBOUNDS" to close DEx offer hazards), `:289` (STM gated on it); `WHITEPAPER-AUDIT.md:183` (STM sequenced behind `FEATURE_AMOUNTBOUNDS`) and `:199-200`; `ROADMAP.md:60-61` (Authority rotation and `FEATURE_AMOUNTBOUNDS` prerequisites); `DUCTOR-ADOPTION.md:613` (lists AMOUNTBOUNDS among planned gates); `PEG-REDTEAM.md:156-158` and `:482` (describes the fix as gated behind `FEATURE_AMOUNTBOUNDS`, an inactive-by-default guard); `authority-rotation.md:43` (lists AMOUNTBOUNDS as a parked feature). Code is also still pre-ruling: `src/omnicore/tx.cpp:2083-2087` gates the DEx bound on `IsFeatureActivated(FEATURE_AMOUNTBOUNDS, block)` and `rules.h:57,192` still declare the gate; those are implementation changes, out of this docs-only pass. |
| **STOV1** - carries the Discussion #315 Send-To-Owners burn end | `MASTERCOIN-SPEC.md:36,39` (burn ends at STOV1 activation; STOV1 fee is the miner-fee floor); `REVIVAL-ROADMAP.md:86-97` and `:134-140`; `CONTRIBUTING.md:61-67` (burn ends when STOV1 change ships and activates) | `MASTERCOIN-SPEC.md:45` still says the #315 change "ships as a consensus change behind a new height-gated feature", contradicting `:36` and the ruling that it ships with the existing STOV1 activation; `DISCUSSIONS-RFC-V2-SPEC.md:35` still frames the live burn as a standing MSC use with no mention of the STOV1/#315 end; `FEATURE-GATES.md:39,67` (and tool rationale) still describe STOV1 only as "Cross-property Send-to-Owners v1 distributions", omitting the fee-floor/burn end; `MASTERCOIN-SPEC.md:73` STOV1 registry row likewise omits it; `WHITEPAPER-AUDIT.md:164` and `DAC-VOTING-DESIGN.md:32` still mention STOV1 only as the cross-property gate. |
| **VOTING** - gate reservation retired 19 Dec 2026 | None found; Tier 1 zero-consensus voting is unaffected and consistent | `DAC-VOTING-DESIGN.md:19,37,141,143,180-185,221` still reserve `FEATURE_VOTING = 25` (`NEVER_ACTIVATED_BLOCK`), `MSC_VOTING_BLOCK`, `VOTING_MIN_WINDOW`/`MAX_WINDOW`/`MIN_TIMELOCK`/`EXEC_GRACE`, and Types `80-82`; `MASTERCOIN-SPEC.md:24` (Optional Tier 2 Execution `80-82`), `:85` (registry row `FEATURE_VOTING`/`MSC_VOTING_BLOCK`), `:110` (Types `80-82`), `:145` (optional Tier 2 binding execution); `doc/mastercoin/README.md:27` (Tier 2 `FEATURE_VOTING = 25`, Types `80-82`); `WHITEPAPER-AUDIT.md:31,174` (specified behind `FEATURE_VOTING = 25`); `REVIVAL-ROADMAP.md:205-206` ("`FEATURE_VOTING` ... spec-only and carry no gate constant yet" still implies a future gate reservation). |
| **FREEZENOTICE** - kept planned as holder protection | `FEATURE-GATES.md:24,61` (`PLANNED (Phase 5)`); `MASTERCOIN-SPEC.md:74` (`BUILT (Gated)`); `REVIVAL-ROADMAP.md:217,300-301`; `DUCTOR-ADOPTION.md:251,614` (planned); `authority-rotation.md:43` (parked feature) | No doc states a pre-ruling position (none marks it retired or dropped). Optional wording improvement only: the rationale in `FEATURE-GATES.md:61` and tool registry does not yet state the holder-protection purpose. |
| **NONFUNGIBLE** - kept planned | `FEATURE-GATES.md:33-34,64-65,68` (`PLANNED (Phase 3)`, mainnet NEVER, testnet/regtest 0); `MASTERCOIN-SPEC.md:76,78,80,98` (`BUILT (Gated)`); `REVIVAL-ROADMAP.md:213-214,286-288`; `WHITEPAPER-AUDIT.md:184` | No doc states a pre-ruling position (none marks it retired or active on mainnet). |

## Class A-E rollup

| Class | Findings on current `main` | Rollup |
|---|---|---|
| **A - Documentation truth fixes** | *FIXED:* D-1 (#436), D-4 (#446/#447), F-3 (#434), R-5 (#435). *STILL PRESENT:* N-1, N-2, N-5, D-2, D-3, D-5, D-6, F-4, R-3, R-6 (R-3/R-6 also map to Class C). | 4 of 14 Class A-mapped findings are resolved (including two RPC-doc findings and the roadmap delegated-issuance fix); 10 remain, mostly the stale-count, link, and RPC-doc findings. `D-3`/`F-4` are only partly fixed (roadmap count corrected, DUCTOR/README still stale). |
| **B - Inventory/tooling correctness** | *STILL PRESENT:* F-1 (only the fix spec landed), F-2, D-7. | 0 of 3 resolved. Generated `FEATURE-GATES.md` is still produced by the unfixed parser/registry; F-1 must land before the gate counts and P1 status can be regenerated. |
| **C - RPC surface alignment** | *FIXED:* R-5. *SUPERSEDED:* R-1 (no defect; QA correction stands). *STILL PRESENT:* R-2, R-3, R-4, R-6. | 1 fixed + 1 refuted; 4 remain. `omni_getcurrentconsensushash` is clean everywhere; proxy topology, listblockstransactions help title, indexer table, and OMNILAB baseline all still need jobs. |
| **D - Rust CLI convention unification** | *STILL PRESENT:* R6-1, R6-2, R6-3, R6-4, R6-5 (R6-5 evidence corrected: `mastercoin-wire` uses `WireError`). | 0 of 5 resolved. No CLI convention changed since the audit; counts and line numbers drifted slightly. |
| **E - Test layout conventions** | *STILL PRESENT:* T-1, T-2, T-3, T-4, T-5. | 0 of 5 resolved. Test counts grew (30 functional Omni tests, 29 Rust integration files) but the layout/wording inconsistencies remain. |
| **Not mapped to A-E in the original proposal** | *STILL PRESENT:* N-3 (man pages), N-4 (`--version` source URL), N-6 (Qt labels). | Three findings remain unassigned to a class; they need their own fix jobs (packaging/docs for N-3, source string for N-4, Qt wording for N-6). |

**Post-audit ruling work to file separately:** AMOUNTBOUNDS (docs + gate/tool
registry; 8 docs flagged above), STOV1 (fee-floor/burn-end wording in 5 docs),
VOTING (retire Tier 2 gate reservation across 5 docs; keep Tier 1),
FREEZENOTICE and NONFUNGIBLE (no drift; at most add the holder-protection
rationale for FREEZENOTICE).

**New residual hygiene since the audit (not original findings):** 10 new docs
are unindexed in `doc/mastercoin/README.md` (`FEATURE-GATE-PARSER-FIX-SPEC.md`
and 9 `rereview/*.md`), and the link scan reports 5 broken quoted paths in
`rereview/DOCS-WAVE-20261214.md` in addition to the 10 original broken links.

*End of verification. No underlying documents were changed in this pass.*
