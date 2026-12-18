# F-1 Fix Specification — Feature-Gate Inventory Parser Misses `PEGGED_FEATURE_BLOCK`

- **Source finding:** `doc/mastercoin/COHESION-AUDIT.md` F-1 (merged audit, PR #402).
- **Scope:** specification/analysis only. This document proposes a later implementation
  change; it does not modify `src/`, the inventory tool, generated docs, or tests.
- **Tree verified:** commit `8962c000a0` (`deepseek/f1-feature-gate-parser-spec-20261218`,
  branched from `main` after PR #402).

## 1. Verified defect in the current tree

| Claim | Verified location | Current content |
|---|---|---|
| Feature id declared | `src/omnicore/rules.h:59` | `const uint16_t FEATURE_PEGGED = 22;` |
| Gate field uses a brace initializer | `src/omnicore/rules.h:196` | `int PEGGED_FEATURE_BLOCK{std::numeric_limits<int>::max()};` (comments at `:193-195`) |
| Types 57–62 are gated on the field | `src/omnicore/rules.cpp:87-92` | Six `TransactionRestriction` rows use `PEGGED_FEATURE_BLOCK` |
| Constructors assign the gate | `src/omnicore/rules.cpp:282`, `:339`, `:451` | Mainnet / testnet / regtest each assign `PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;` |
| `ActivateFeature()` maps the feature to the gate | `src/omnicore/rules.cpp:712-713` | `case FEATURE_PEGGED:` → `MutableConsensusParams().PEGGED_FEATURE_BLOCK = activationBlock;` |
| Parser only accepts plain `int` declarations | `contrib/mastercoin/tools/feature_gate_inventory.py:95` | `re.match(r"\s*int\s+([A-Z0-9_]+)\s*;", line)` matches only `int NAME;` |
| Tool under-counts gates | `doc/mastercoin/FEATURE-GATES.md:9` | `Gate count: 33 (mainnet: 19 active, 12 planned, 2 retired).`; no `FEATURE_PEGGED (22)` row |
| Spec table already has the row | `doc/mastercoin/MASTERCOIN-SPEC.md:80` | `| \`22\` | \`FEATURE_PEGGED\` (\`PEGGED_FEATURE_BLOCK\`) | \`NEVER\` | **BUILT (Gated)** | ... |` |
| Spec cross-check is silent | `contrib/mastercoin/tools/feature_gate_inventory.py:534-541` | When `param` is `None`, a named row parameter is checked only `if named in gates`; otherwise the loop finishes with no finding |

Parsed-state facts from the current tree:

- `parse_feature_constants()` finds **19** `FEATURE_*` constants.
- `parse_activation_map()` finds **19** `ActivateFeature()` cases.
- `parse_gate_fields()` finds **33** gates: **18** feature-linked and **15** non-feature
  gates (`10` unlisted in §3.1 plus `5` listed parameter-only). The 19th activation
  mapping, `FEATURE_PEGGED` → `PEGGED_FEATURE_BLOCK`, has no parsed field.
- `CConsensusParams` (`src/omnicore/rules.h:105-222`) contains 38 plain `int NAME;`
  declarations (33 gate fields plus 5 non-gate fields: `GENESIS_BLOCK`,
  `LAST_EXODUS_BLOCK`, `MIN_ACTIVATION_BLOCKS`, `MAX_ACTIVATION_BLOCKS`,
  `OMNI_FREEZE_WAIT_PERIOD`) and exactly one brace-initialized `int` member, at line
  196. There are no `int NAME = expr;` default-member initializers, no multi-line
  brace initializers, and no other field initializer forms inside the class.
  Namespace-scope `const int MONEYMAN_*_BLOCK = ...` constants at
  `src/omnicore/rules.h:18,20` are outside `CConsensusParams` and outside
  `parse_gate_fields()`'s scope.

### Baseline commands run (pre-fix, 2026-12-18)

This Windows host exposes Python 3.12.10 as `python` (no `python3` alias); the
documented commands use `python3`, substitute `python` on this host.

| Command | Output summary |
|---|---|
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md` | `check: doc/mastercoin/FEATURE-GATES.md is in sync (33 gates)` (exit 0) |
| `python contrib/mastercoin/tools/feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md` | `check-spec: NOTE gates-unlisted: 10 of 33 consensus gates ...`; `— 0 error(s), 1 note(s)` (exit 0) |
| `python -m unittest discover -v -s contrib/mastercoin/tools/tests -p "test_feature_gate_inventory.py"` | `Ran 26 tests` — `OK` |
| `python -m unittest discover -v -s contrib/mastercoin/tools/tests` | `Ran 101 tests` — `FAILED (errors=1, skipped=2)`; the single error is the known Windows symlink privilege failure in `test_shielded_mirror.py:108`, unrelated to the inventory tool |

## 2. Parser change (`parse_gate_fields`)

**Location:** `contrib/mastercoin/tools/feature_gate_inventory.py:76-105` (regex at
line 95), call site at line 289.

1. Accept both declaration forms for `int` members of `class CConsensusParams`:
   - plain: `int NAME;`
   - single-line brace-initialized: `int NAME{<initializer>};`

   Recommended combined matcher:

   ```python
   m = re.match(r"\s*int\s+([A-Z0-9_]+)\s*(?:\{([^{}]*)\})?\s*;", line)
   ```

   For `int PEGGED_FEATURE_BLOCK{std::numeric_limits<int>::max()};` this captures
   name `PEGGED_FEATURE_BLOCK` and initializer
   `std::numeric_limits<int>::max()`. The preceding multi-line `//!` comment
   (`rules.h:193-195`) is still accumulated into `description`, and `location`
   remains `src/omnicore/rules.h:196`.

2. **Do not use the brace initializer as a network height.** The inventory's
   network heights come exclusively from the constructor assignments parsed from
   `src/omnicore/rules.cpp` (here `rules.cpp:282,339,451`). The header initializer
   is declaration-only context. If a parsed gate has no constructor assignment on a
   network, the existing `gate field has no assignment in this constructor` UNPARSED
   path (`feature_gate_inventory.py:304-309`) still fires.

3. **Explicitly reject other declaration forms instead of silently skipping them.**
   No other initializer form exists in `rules.h` today (verified in §1). To prevent
   a future form from silently recreating F-1, any line inside `CConsensusParams`
   that looks like an `int` member declaration
   (`re.match(r"\s*int\s+([A-Z0-9_]+)\b", line)`) but does not match the supported
   plain-or-brace matcher above must be recorded in `unparsed` with, for example:

   ```python
   {
       "item": name,
       "reason": f"unsupported initializer form for gate field: {line.strip()}",
       "location": f"src/omnicore/rules.h:{i}",
   }
   ```

   This covers `int NAME = expr;`, multi-line brace initializers, and nested-brace
   initializers. To surface these entries, change `parse_gate_fields(header_text)`
   to return `(fields, unparsed)` alongside the existing `parse_assignments()`
   convention, and in `build_inventory()` merge the returned list into the inventory
   `unparsed` list (updating the two call sites: `build_inventory()` line 289 and
   the direct unit-test call at `test_feature_gate_inventory.py:85`).

4. No change to `_is_gate()` / `NON_GATE_FIELDS`: `PEGGED_FEATURE_BLOCK` ends in
   `_BLOCK` and is not in `NON_GATE_FIELDS`, so it is included once parsed.

## 3. Strictness change — a `FEATURE_*` constant without a parsed gate is an error

Two complementary paths close the silent pass.

### 3.1 Inventory construction (`build_inventory`)

**Location:** `contrib/mastercoin/tools/feature_gate_inventory.py:281-359`
(feature-constant post-check currently at lines 346-350).

After parsing `fields`, `act_map`, and `features`, compute every feature whose
`ActivateFeature()` case maps to a parameter absent from `fields`:

```python
feature_gate_missing = {
    const: {
        "parameter": act_map[const]["parameter"],
        "location": act_map[const]["location"],
    }
    for const in sorted(features)
    if const in act_map and act_map[const]["parameter"] not in fields
}
```

- Add each entry to `unparsed` with `item = const`, the mapped parameter named in
  `reason`, and `location` from `ActivateFeature()` (`rules.cpp:712` for
  `FEATURE_PEGGED`), e.g. reason:
  `FEATURE_PEGGED maps to PEGGED_FEATURE_BLOCK in ActivateFeature(), but PEGGED_FEATURE_BLOCK is not a parsed gate field in CConsensusParams`.
- Include `"feature_gate_missing": feature_gate_missing` in the returned inventory
  dict (and therefore in `--markdown`/JSON output consumers can inspect). When the
  parser works, this map is empty.
- Keep the existing `FEATURE_* constant has no case in ActivateFeature()` UNPARSED
  entry for unwired constants (lines 346-350).

Result if the parser regresses to the current bug: the JSON inventory has
`"feature_gate_missing": {"FEATURE_PEGGED": {"parameter": "PEGGED_FEATURE_BLOCK", "location": "src/omnicore/rules.cpp:712"}}`
and an `UNPARSED` entry saying why.

### 3.2 Spec cross-check (`cross_check_spec`, used by `--check-spec`)

**Location:** `contrib/mastercoin/tools/feature_gate_inventory.py:522-547`
(feature loop; the silent branch is lines 534-541).

For each `FEATURE_*` constant in `features`:

- If `gate_of_feature.get(const)` is `None`:
  - If `inventory.get("feature_gate_missing", {}).get(const)` is present, emit an
    **`error`** (not a note, not a silent `continue`) with new code
    **`feature-gate-missing`** and location = the missing entry's `location`:

    ```text
    FEATURE_PEGGED (id 22) maps in ActivateFeature() to PEGGED_FEATURE_BLOCK,
    but PEGGED_FEATURE_BLOCK is not a parsed gate field in rules.h
    ```

  - Otherwise (feature is not wired into `ActivateFeature()`): check any row
    parameter that exists in `gates` as before; if a row names a parameter absent
    from `gates`, emit the existing `gate-missing` **error** instead of silently
    skipping it; if the row names no parsed gate at all, emit
    `feature-gate-missing` for the feature. This preserves the current synthetic
    case where an unwired feature row names a parsed gate (`FEATURE_WIDGET` →
    `MSC_WIDGET_BLOCK`), while refusing to pass a feature with no parsed gate.

- If `gate_of_feature[const]` exists, existing id/parameter/height checks are
  unchanged (`feature_gate_inventory.py:530-547`).

Because `main()` prints findings with
`f"check-spec: {severity.upper()} {code}: {message} ({location})"`, with the parser
regressed and the real `MASTERCOIN-SPEC.md:80` row present, stderr will contain:

```text
check-spec: ERROR feature-gate-missing: FEATURE_PEGGED (id 22) maps in ActivateFeature() to PEGGED_FEATURE_BLOCK, but PEGGED_FEATURE_BLOCK is not a parsed gate field in rules.h (src/omnicore/rules.cpp:712)
```

stdout summary will be:

```text
check-spec: doc/mastercoin/MASTERCOIN-SPEC.md — 1 error(s), 1 note(s)
```

and the command exits `1` (previously it exited `0` with `0 error(s), 1 note(s)`).

### 3.3 `--check` must not mask a missing feature gate

After building `inv`, `--check` mode (`feature_gate_inventory.py:681-698`) should
fail even if committed markdown matches the generated markdown that lists an
`UNPARSED` item. If `inv.get("feature_gate_missing")` is non-empty, print to stderr
one line per entry:

```text
check: ERROR feature-gate-missing: FEATURE_PEGGED maps in ActivateFeature() to PEGGED_FEATURE_BLOCK, but PEGGED_FEATURE_BLOCK is not a parsed gate field in rules.h (src/omnicore/rules.cpp:712)
```

and return `1`. `--markdown` and JSON modes still emit the full inventory including
the `UNPARSED` entry so the failure is inspectable.

With the parser fixed, `feature_gate_missing` is empty and this path does not
trigger.

## 4. Regeneration step and every prose site with stale gate counts

### 4.1 Regenerate the generated inventory

```sh
python3 contrib/mastercoin/tools/feature_gate_inventory.py --markdown \
  > doc/mastercoin/FEATURE-GATES.md
```

(On Windows PowerShell 5.1 avoid bare `>` because it can write UTF-16; use UTF-8
output/encoding. The file contains non-ASCII punctuation such as `—`.)

Expected `doc/mastercoin/FEATURE-GATES.md` changes:

- Line 9 becomes:
  `Gate count: 34 (mainnet: 19 active, 13 planned, 2 retired). ...`
  (`PEGGED_FEATURE_BLOCK` adds one PLANNED gate: 19 + 13 + 2 = 34.)
- New main table row, inserted alphabetically between `NULLDATA_BLOCK` and
  `PUBKEYHASH_BLOCK`:
  `| PEGGED_FEATURE_BLOCK | FEATURE_PEGGED (22) | NEVER (INT_MAX) | NEVER (INT_MAX) | NEVER (INT_MAX) | PLANNED (Phase 3 (#38)) | src/omnicore/rules.h:196 |`
  (testnet and regtest are `NEVER` per `rules.cpp:339,451`).
- New Phase 1 dispositions row, inserted alphabetically between
  `NONFUNGIBLETOKEN_ISSUER_DATA` and `QSB_BLOCK`:
  `| PEGGED_FEATURE_BLOCK | PLANNED | Phase 3 (#38) | ... |`
- The `UNPARSED` section stays `None. Every gate definition was parsed confidently and has a Phase 1 disposition.`

### 4.2 Prose sites to update (searched the whole tree)

All occurrences of gate-count prose found by searching the tree:

| File | Current text (verified) | Required after F-1 |
|---|---|---|
| `doc/mastercoin/FEATURE-GATES.md:9` | `Gate count: 33 (mainnet: 19 active, 12 planned, 2 retired)` | Regenerated: `Gate count: 34 (mainnet: 19 active, 13 planned, 2 retired)` plus the new row and disposition row |
| `doc/mastercoin/DUCTOR-ADOPTION.md:98` | `(built, 33 gates + Phase 1 dispositions)` | `(built, 34 gates + Phase 1 dispositions)` |
| `doc/mastercoin/DUCTOR-ADOPTION.md:118` | `FEATURE-GATES.md (33 Gates Built)` | `FEATURE-GATES.md (34 Gates Built)` |
| `doc/mastercoin/DUCTOR-ADOPTION.md:138` | `(33 L1 consensus gates + ...` | `(34 L1 consensus gates + ...` (leave the separate stale `68 Rust config fields` fix to D-4) |
| `doc/mastercoin/DUCTOR-ADOPTION.md:610-615` | `**33 gates** (`18` active on mainnet, `13` planned ... `2` permanently retired ...)` | `**34 gates** (`19` active on mainnet, `13` planned ... `2` permanently retired ...)`; optionally add `PEGGED_FEATURE_BLOCK` to the planned examples |
| `doc/mastercoin/DUCTOR-ADOPTION.md:758` | `parses all \`33\` consensus feature gates` | `parses all \`34\` consensus feature gates` |
| `doc/mastercoin/REVIVAL-ROADMAP.md:168-169` | `covering all 32 gates (18 active, 12 planned, 2 retired, 0 undecided/unparsed)` | `covering all 34 gates (19 active, 13 planned, 2 retired, 0 undecided/unparsed)` |
| `doc/mastercoin/REVIVAL-ROADMAP.md:175-181` | `**Planned (12):**` list (includes `FEATURE_DELEGATEDISSUANCE (17)`, omits `PEGGED_FEATURE_BLOCK` and `QSB_ID_V2_BLOCK`) | At minimum for F-1, add `FEATURE_PEGGED (22)` and keep the planned count consistent with the registry (13 entries after F-1; coordinate with F-3, which moves delegated issuance to active and adds `QSB_ID_V2_BLOCK` so the final registry remains 19 active / 13 planned / 2 retired) |
| `doc/mastercoin/README.md:13` | `Machine-verified inventory of all 33 \`src/omnicore/rules.{h,cpp}\` activation gates` | `... all 34 ...` |
| `README.md:39` | `Machine-checked disposition of all 33 \`rules.{h,cpp}\` activation gates` | `... all 34 ...` |
| `doc/mastercoin/DISCUSSIONS-RFC-V2-SPEC.md:22` | `**33-Gate Disposition Registry:**` | `**34-Gate Disposition Registry:**` |

Intentionally **not** edited by F-1:

- `doc/mastercoin/COHESION-AUDIT.md` (`:19-20`, `:202`, `:262`, `:283-284`,
  `:293`, `:338-341`, `:814-815`) is the merged audit record and cites `33` as
  evidence of this defect while already stating the real count is 34 once F-1
  lands. Rewriting it would falsify its baseline reproduction table.
- `doc/mastercoin/MASTERCOIN-SPEC.md:80` already has the `FEATURE_PEGGED`
  (`PEGGED_FEATURE_BLOCK`) row with id `22`, height `NEVER`, and disposition
  **BUILT (Gated)**. No edit is needed; after the fix it is actually height-checked.
- Unrelated stale counts in `DUCTOR-ADOPTION.md` (for example `449` tool lines,
  `7` tests, `68` Rust fields) belong to D-3/D-4, not F-1. The audit's F-3/F-4
  prose corrections can land separately or together, but the total after F-1 must
  be `34` gates (`19` active, `13` planned, `2` retired).

Optional same-file accuracy touch: `doc/mastercoin/DUCTOR-ADOPTION.md:568-572`
describes `parse_gate_fields` as scanning only `int *_BLOCK;`; update that sentence
to say it accepts both plain `int NAME;` and brace-initialized
`int NAME{...};` declarations, and reports unsupported initializer forms under
`UNPARSED`.

## 5. Disposition-registry change

**Location:** `MAINNET_NEVER_DISPOSITIONS` in
`contrib/mastercoin/tools/feature_gate_inventory.py:207-278`.

Add an entry for `PEGGED_FEATURE_BLOCK` (mainnet is `NEVER_ACTIVATED_BLOCK` at
`rules.cpp:282`; testnet and regtest are also `NEVER` at `rules.cpp:339,451`), in
alphabetical position between `NONFUNGIBLETOKEN_ISSUER_DATA` and `QSB_BLOCK`:

```python
"PEGGED_FEATURE_BLOCK": {
    "status": "PLANNED",
    "target": "Phase 3 (#38)",
    "rationale": "Protocol-level bonded pegged currencies (Types 57-62 & type 54 peg flag), C++ merged in PR #79; parked at NEVER_ACTIVATED_BLOCK pending explicit mainnet activation (doc/mastercoin/PEG-DESIGN.md).",
},
```

Why `PLANNED`: the feature is implemented and merged but parked at
`NEVER_ACTIVATED_BLOCK` on mainnet pending an explicit activation decision; it is not
retired. After adding it:

- `build_inventory()` includes the gate with
  `feature = {"constant": "FEATURE_PEGGED", "id": 22, ...}`,
  `heights.mainnet/testnet/regtest = {never: True, ...}`, and
  `disposition.status = "PLANNED"`.
- `render_markdown()` emits the main table row and Phase 1 disposition row shown in
  §4.1, and `gate_count` becomes **34** (`19` active, `13` planned, `2` retired).
- Downstream `contrib/mastercoin/tools/activation_approval_manifest.py:307`
  consumes `build_inventory()`; `PEGGED_FEATURE_BLOCK` will now be recognized as a
  `PLANNED` feature gate (`feature_id = 22`) rather than absent. No change is
  required in that tool, and its existing 11 tests should remain green.

## 6. Tests to add/extend

**File:** `contrib/mastercoin/tools/tests/test_feature_gate_inventory.py` (stdlib
`unittest`; currently 26 tests, all passing). Add the six tests below and extend two
existing tests; expected total after change: **32 tests**.

Use a dedicated synthetic fixture built from the real declaration line (not by
mutating the shared `HEADER`/`CPP` fixtures, which other tests rely on for
`FEATURE_WIDGET` / unimplemented-row behavior):

```python
PEGGED_HEADER = """\
namespace mastercore
{
//! Feature identifier to enable protocol-level pegged currencies (PEG-DESIGN.md, types 57-62 & type 54 peg flag)
const uint16_t FEATURE_PEGGED = 22;

class CConsensusParams
{
public:
    //! Block to enable protocol-level pegged currencies (types 57-62 & type 54 peg flag).
    //! Default-initialized to NEVER_ACTIVATED_BLOCK (INT_MAX) so derived consensus params
    //! (including CSigNetConsensusParams) stay inert unless explicitly activated.
    int PEGGED_FEATURE_BLOCK{std::numeric_limits<int>::max()};
};
}
"""
```

with a `PEGGED_CPP` whose `CMainConsensusParams`, `CTestNetConsensusParams`, and
`CRegTestConsensusParams` constructors each contain
`PEGGED_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK;`, and whose `ActivateFeature()`
contains:

```cpp
case FEATURE_PEGGED:
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = activationBlock;
break;
```

and a `PEGGED_SPEC` row:

```markdown
| `22` | `FEATURE_PEGGED` (`PEGGED_FEATURE_BLOCK`) | `NEVER` | **BUILT (Gated)** | `rules.h:196` |
```

### New tests

1. **`TestParsers.test_brace_initialized_gate_field_from_pegged_declaration`**
   - Call `fields, rejected = inv.parse_gate_fields(PEGGED_HEADER)`.
   - Expect `rejected == []`; `PEGGED_FEATURE_BLOCK` in `fields`; description
     contains `protocol-level pegged currencies`; `location` is the fixture line of
     the brace declaration. Proves the real brace declaration is parsed.

2. **`TestParsers.test_unsupported_gate_initializer_form_is_reported`**
   - Parse a header containing `int WEIRD_FEATURE_BLOCK = 0;` inside
     `CConsensusParams`.
   - Expect `WEIRD_FEATURE_BLOCK` not in `fields`; one rejected/unparsed entry with
     `item == "WEIRD_FEATURE_BLOCK"`, reason containing `unsupported initializer
     form`, and exact `rules.h:<line>` location. Proves unsupported forms are not
     silently skipped.

3. **`TestParsers.test_pegged_regression_end_to_end_from_real_declaration`**
   - Build a temp repo from `PEGGED_HEADER` + `PEGGED_CPP` and run
     `inv.build_inventory(root)`.
   - Expect `result["gate_count"] == 1`; `by_param["PEGGED_FEATURE_BLOCK"]["feature"]`
     has `constant == "FEATURE_PEGGED"`, `id == 22`; all three network heights have
     `never is True`; disposition status `PLANNED`; `result["unparsed"] == []`;
     `result["feature_gate_missing"] == {}`; source location is the brace line.
   - `render_markdown(result)` contains `Gate count: 1`, the main table row
     `| PEGGED_FEATURE_BLOCK | FEATURE_PEGGED (22) | NEVER (INT_MAX) | NEVER (INT_MAX) | NEVER (INT_MAX) | PLANNED (Phase 3 (#38)) |`, and the Phase 1 disposition row.

4. **`TestSpecRegistry.test_pegged_spec_row_is_height_checked`**
   - With the PEGGED fixture inventory and `PEGGED_SPEC`, expect
     `cross_check_spec(...)` has no errors (this row previously escaped checking).
   - Mutate the PEGGED row's mainnet height from `` `NEVER` `` to `` `400000` ``;
     expect a `height-mismatch` error whose message names `FEATURE_PEGGED`, `400000`,
     and `NEVER` (the constructor value). Proves the row is now checked.

5. **`TestSpecRegistry.test_feature_without_parsed_gate_is_error_not_silent`**
   - Take the PEGGED fixture but replace the brace declaration with an unsupported
     form (for example `int PEGGED_FEATURE_BLOCK = std::numeric_limits<int>::max();`)
     or remove it, keeping `FEATURE_PEGGED` and the `ActivateFeature()` case.
   - Expect `build_inventory` has an `unparsed` item for `FEATURE_PEGGED` and a
     `feature_gate_missing` entry naming parameter `PEGGED_FEATURE_BLOCK`.
   - Expect `cross_check_spec(inv, parse_spec_registry(PEGGED_SPEC), features)` to
     contain a finding with `severity == "error"`, `code ==
     "feature-gate-missing"`, message containing `FEATURE_PEGGED (id 22)` and
     `PEGGED_FEATURE_BLOCK`, and `location` equal to the `rules.cpp` activation line.
   - Also exercise `inv.main(["--repo-root", td, "--check-spec", spec_path])` and
     expect return code `1` with `check-spec: ERROR feature-gate-missing:` on stderr.
   - Proves a `FEATURE_*` constant without a parsed gate fails instead of silently
     passing.

6. **`TestSpecRegistry.test_check_fails_when_feature_gate_is_unparsed`**
   - In the same missing-gate temp repo, write `render_markdown(inv)` to a temp
     markdown file (so the generated `UNPARSED` section is already in sync).
   - Run `inv.main(["--repo-root", td, "--check", md_path])`; expect return code `1`
     and stderr containing `check: ERROR feature-gate-missing: FEATURE_PEGGED`.
   - Proves regenerating around the bug cannot mask it in `--check` mode.

### Existing tests to extend

- **`TestParsers.test_gate_fields_exclude_exodus_bounds`** (line 84): update the
  direct call to unpack `fields, rejected = inv.parse_gate_fields(HEADER)` and
  assert `rejected == []`.
- **`TestParsers.test_live_repo_has_zero_unparsed_and_doc_in_sync`** (lines
  142-160): add assertions on the live tree:
  - `result["gate_count"] == 34`
  - `by_param["PEGGED_FEATURE_BLOCK"]["feature"]["constant"] == "FEATURE_PEGGED"`
    and `["id"] == 22`
  - heights mainnet/testnet/regtest all `never is True`
  - disposition status `PLANNED`
  - `result["unparsed"] == []` (already asserted, remains true)
  - existing `--check` call returns `0`.
- **`TestSpecRegistry.test_live_repo_spec_is_in_sync`** (lines 336-340): existing
  `--check-spec` return code `0` remains expected; the note count's denominator
  changes to `10 of 34`.

## 7. Acceptance checks for the implementation PR

Run from repository root on a Unix/Python-3 host (`python3`; on this Windows host
use `python`):

1. **Generated-doc drift check:**

   ```sh
   python3 contrib/mastercoin/tools/feature_gate_inventory.py --check doc/mastercoin/FEATURE-GATES.md
   ```

   Expected stdout (exit 0):

   ```text
   check: doc/mastercoin/FEATURE-GATES.md is in sync (34 gates)
   ```

2. **Spec cross-check:**

   ```sh
   python3 contrib/mastercoin/tools/feature_gate_inventory.py --check-spec doc/mastercoin/MASTERCOIN-SPEC.md
   ```

   Expected stdout (exit 0):

   ```text
   check-spec: NOTE gates-unlisted: 10 of 34 consensus gates are not feature gates and have no §3.1 row: MSC_ALERT_BLOCK, MSC_ANYDATA_BLOCK, MSC_DEX_BLOCK, MSC_MANUALSP_BLOCK, MSC_SEND_BLOCK, MSC_SP_BLOCK, MSC_STO_BLOCK, MULTISIG_BLOCK, PUBKEYHASH_BLOCK, SCRIPTHASH_BLOCK (MASTERCOIN-SPEC.md:56)
   check-spec: doc/mastercoin/MASTERCOIN-SPEC.md — 0 error(s), 1 note(s)
   ```

   The note changes only its denominator from `10 of 33` to `10 of 34`; there must
   be no `ERROR` line.

3. **Feature-gate inventory test file:**

   ```sh
   python3 -m unittest discover -v -s contrib/mastercoin/tools/tests -p "test_feature_gate_inventory.py"
   ```

   Expected: `Ran 32 tests` and `OK` (exit 0).

4. **Full contrib tools test suite:**

   ```sh
   python3 -m unittest discover -v -s contrib/mastercoin/tools/tests
   ```

   Expected on Linux/CI: all tests pass (`Ran 107 tests` with the six added tests,
   `OK`). On this Windows host the pre-existing `test_shielded_mirror.py:108`
   symlink-privilege error remains environmental (not caused by F-1); the
   feature-gate and activation-manifest tests must still pass.

5. **Downstream activation manifest sanity:**

   ```sh
   python3 -m unittest discover -v -s contrib/mastercoin/tools/tests -p "test_activation_approval_manifest.py"
   ```

   Expected: `Ran 11 tests` and `OK`.

6. **JSON spot-check (optional):**

   ```sh
   python3 contrib/mastercoin/tools/feature_gate_inventory.py
   ```

   Expected: top-level `"gate_count": 34`, `"feature_gate_missing": {}`,
   `"unparsed": []`, and a `PEGGED_FEATURE_BLOCK` gate object with
   `feature.constant == "FEATURE_PEGGED"`, `feature.id == 22`, and disposition
   status `PLANNED`.

## 8. Scope and follow-ups (not part of F-1)

- No `src/` change is needed or proposed: `rules.h`/`rules.cpp` are already
  correct; only the tool, generated docs, counts, prose, and tests change.
- **F-2** (Signet consensus parameters / Signet column) is separate and out of
  scope.
- **F-3** (remove `FEATURE_DELEGATEDISSUANCE` from planned/future-activation prose)
  and **F-4** (stale gate-count prose) overlap the `REVIVAL-ROADMAP.md` /
  `DUCTOR-ADOPTION.md` count edits; keep the final counts aligned at **34 total,
  19 active, 13 planned, 2 retired**.
- **D-3/D-4** unrelated stale counts (`68` Rust fields, `7` tests, `449` lines,
  operator-config summary wording) are out of scope for F-1.
