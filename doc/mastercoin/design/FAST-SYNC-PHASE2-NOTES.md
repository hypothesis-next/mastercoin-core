# Fast sync Phase 2 — implementation notes (issue #425)

First implementation slice on top of the approved Phase 1 spec
(`FAST-SYNC-STATE-SNAPSHOT.md`, PR #426). Where this note and the spec
disagree, the spec wins. No consensus or validation rule changed; no
checkpoint was added; nothing was activated.

## What shipped

- `src/omnicore/snapshot.{h,cpp}`: `ExportSnapshot()`,
  `VerifySnapshotFiles()`, `ImportSnapshot()`, manifest parsing, and
  anchor verification, reusing the existing `MP_persist` writers and
  the shared `RestoreInMemoryState(..., verifyHash=true)` loader.
- Snapshot layout (spec §4): a directory with `manifest.txt`, the
  seven `MP_persist` payloads for the cutover block (balances, offers,
  accepts, globals, crowdsales, mdexorders, pegstate — each with its
  embedded `!<hash>`), and `spinfo.dat`, a versioned export of the
  full `CMPSPInfo` entries (restored via the new
  `CMPSPInfo::RestoreSP()`). The manifest records format version,
  network, cutover height and block hash, `GetConsensusHash()`,
  `GetMetaDExHash()`, a per-property `GetBalancesHash()` set, the
  SHA-256 of every payload file, the build version, and the genesis
  block.
- Verification (spec §5): manifest, anchors, every file SHA-256, and
  every embedded file hash are checked before anything loads; after
  the load the consensus, MetaDEx, and per-property balances hashes
  must match the manifest. Any mismatch rejects the snapshot in full;
  the node falls back to a full reparse. Anchors are (a) the embedded
  checkpoint in `CMainConsensusParams::GetCheckpoints()` when the
  cutover height has one, and (b) the replay-oracle hash supplied via
  `-omnisnapshotoraclehash` / the `omni_verifysnapshot` RPC. A
  snapshot with neither anchor is rejected.
- Startup wiring in `mastercore_init()`: `-omnisnapshot=<dir>`
  imports before any state is served; `-omnisnapshotcutover=<n>`
  pins the expected height; `-omniforcefullreplay` forces a full
  replay from genesis and wins over the snapshot and local persisted
  state. A verified snapshot writes the same SP watermark the persist
  path writes, so no marker distinguishes the bootstrap path once the
  node is at the cutover state. The transaction-existence check is
  skipped for snapshot-imported state because the history databases
  it samples are excluded below.
- RPCs: `omni_exportsnapshot <dir>`, `omni_verifysnapshot <dir>
  [oracleconsensushash]`. Bootstrap itself happens at startup so
  verification completes before the node serves queries.

## History database verdicts (spec §3)

| Database | Verdict | Post-cutover behaviour |
| --- | --- | --- |
| `MP_spinfo` | Include (`spinfo.dat`) | Full entries restored |
| Balances/offers/accepts/globals/crowdsales/MetaDEx/peg `MP_persist` files | Include | Restored via the shared loader |
| `MP_txlist`, `Omni_TXDB` | Exclude | Pre-cutover transaction lookups report not-found; the tx-existence startup check is replaced by snapshot verification |
| `MP_tradelist`, `MP_stolist` | Exclude | Pre-cutover trade/STO history RPCs return no entries |
| `OMNI_feecache`, `OMNI_feehistory` | Rebuildable (start empty) | Fee state accumulates from the cutover; the fee feature is parked at `NEVER_ACTIVATED_BLOCK` |
| `OMNI_nftdb` | Exclude (start empty) | Sound only while the NFT features stay inactive at the cutover |
| `OMNI_addressindex`, `OMNI_coinscache` | Rebuildable (start empty) | Index/cache repopulate from the cutover |

Known limitation: pre-cutover freeze and feature-activation state is
rebuilt from `MP_txlist` on restart today, so it is not carried by
this slice; a snapshot cutover must not be chosen where that state
affects later processing until those records are exported too.

## Cutover working value

Working value: **562708**, the most recent embedded checkpoint. The
spec (§7) offers four options and no measured parse-cost curve; the
curve the task prompt describes is not defined in the spec as
written, and a mainnet per-era curve can only be measured on the
replay-oracle machine (the 17 Dec 2026 full reparse), not in this
slice. The working value therefore follows spec option 1 / §5.2: at
an existing checkpoint the hash is already anchored in every binary
and no new (consensus-adjacent) checkpoint is needed. It is a
parameter (`-omnisnapshotcutover`), not a hard-coded choice, and it
is not Antony's final ruling. To move it: run a full reparse, time
each 10,000-block era between checkpoints (250000–562708), publish
the per-era costs and the consensus hash at the candidate height,
have an independent replay reproduce it, then set the parameter.

## Spec items not implementable as written in this slice

- §5.2 checkpoint anchoring at a non-checkpoint height needs a new
  embedded checkpoint, which §10 parks behind a separate maintainer
  decision; the working cutover is restricted to existing checkpoints.
- §4.1/§3 canonical exports for all ten databases: only `MP_spinfo`
  has a versioned export here; the other databases have the explicit
  exclude/rebuildable verdicts above instead of silent omission.
- §5.5 background replay verification: not built (optional in the
  spec); the format does not preclude it.
- A measured mainnet parse-cost curve: see the cutover section.

## Tests

- `src/omnicore/test/snapshot_tests.cpp`: export/import-verify-accept
  with the differential check (snapshot state hash equals replay state
  hash at the cutover, balances and full SP entries restored),
  tampered-payload rejection in full, wrong-oracle / unanchored /
  wrong-height rejection, and the mainnet checkpoint anchor including
  the working cutover value.
- `test/functional/omni_snapshot.py`: export and verify over RPC,
  snapshot bootstrap after `-startclean` matching the replay hash,
  tampered snapshot falling back to full reparse, and
  `-omniforcefullreplay`.

## CP-04 consolidation (PRs #615/#597)

- This line is based on PR #615's separate snapshot-verification
  hash: `GetConsensusHash()` keeps its legacy v0.12 definition and
  `GetSnapshotStateHash()` anchors snapshot imports. PR #597's
  redefinition of `GetConsensusHash()` to the extended definition,
  with a legacy OR-fallback in `VerifyCheckpoint()`, is **not**
  carried over: the extended and legacy hashes differ by
  construction, so the redefinition cannot be shown
  consensus-identical on `main` (it would change the consensus-hash
  RPCs and checkpoint semantics). Flagged for the maintainer here
  and in the PR body.
- From PR #597 this line takes the CI/inventory fixes: the
  validation-interface queue drain in the snapshot test fixture
  (already in #615's tests) and the regenerated
  `doc/mastercoin/OPERATOR-CONFIG.md` inventory for the four
  `-omnisnapshot*` flags. `FEATURE-GATES.md` needs no change here
  because no `rules.h` gate declaration or line number moves (the
  inventory tools' `--check` modes both pass on this line).
- Boot-2 self-wipe fixed: `ImportSnapshot()` persists the cutover
  height in `MP_spinfo` (`CMPSPInfo::setSnapshotCutover`), and
  `mastercore_init()` passes it to
  `VerifyTransactionExistence(block, skipUpToBlock, ...)` so a
  normal restart after `-omnisnapshot` skips the embedded
  transaction checkpoints at or below the cutover (absent from the
  excluded `MP_txlist` by design) instead of declaring its own
  databases inconsistent and calling `clear_all_state()`.
  Checkpoints above the cutover are still verified; any wipe or
  forced full replay clears the marker.
- Mainnet cutover floor: while dynamic Type-65534 activations
  (`MP_txlist`) and `OMNI_nftdb` are excluded, mainnet snapshots
  with `cutover_height < 627250` are hard-refused in
  `VerifySnapshotAnchors()` (`SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT`).
  This refuses the 562708 working height on mainnet until those
  records are carried and committed to by the state hash.
- `static_assert(std::size(SNAPSHOT_FILE_PREFIX) == NUM_FILETYPES)`
  guards the persist-file prefix table against `FILETYPES` growth.
- New refusal tests: `snapshot_boot2_marker_skips_precutover_tx_checkpoints`,
  `snapshot_mainnet_sub627250_cutover_refused`,
  `snapshot_import_rejects_truncated_snapshot`,
  `snapshot_import_rejects_wrong_network`, plus a boot-2 restart in
  `test/functional/omni_snapshot.py`.
