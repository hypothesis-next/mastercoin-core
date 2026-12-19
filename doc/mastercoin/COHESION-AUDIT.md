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
