# Fast fresh sync and verified state snapshot at a cutover height

Status: Draft design — Phase 1 spec for issue #425. No implementation,
no consensus change, and no cutover decision is made by this document.
The snapshot hash and the cutover height are maintainer decisions
reserved for Antony.

Base branch: `main`. The design directory and the persisted-state code
cited below live on `main`; the Core 32.1 port branch does not carry
`doc/mastercoin/` at the time of writing, so this spec is based on
`main` and should be ported with the rest of the Mastercoin layer if
the port becomes the release base.

## 1. Problem

A fresh Mastercoin node rebuilds the entire layer state by reparsing
the Bitcoin blockchain from the Exodus block (mainnet
`GENESIS_BLOCK = 249498` in `CMainConsensusParams`). That reparse
takes days and has historically taken up to about two weeks. It also
means every new node, forever, must carry and execute all legacy
parsing and validation rules accumulated since 2013, including early
quirks that no longer affect current state except through the state
they produced.

Two related but distinct needs follow:

1. A node that already synced should restart fast from its own
   persisted state. Much of this already exists (section 6).
2. A fresh node should be able to bootstrap from a verified state
   snapshot at a cutover height, check that snapshot against a hash
   that a full-history replay reproduces, and then sync forward
   normally from the cutover height.

This is the Mastercoin-layer analogue of Bitcoin Core's assumeutxo
(`doc/design/assumeutxo.md`, `src/node/utxo_snapshot.h`): the Bitcoin
UTXO set is not the Mastercoin state, so a Bitcoin UTXO snapshot alone
does not solve this problem. A Mastercoin snapshot must commit to the
Mastercoin state itself.

## 2. Existing building blocks (verified on `main`)

- Consensus hashing — `src/omnicore/consensushash.{h,cpp}`:
  `GetConsensusHash()`, `GetBalancesHash(propertyId)`, and
  `GetMetaDExHash(propertyId = 0)`, exposed over RPC as
  `omni_getcurrentconsensushash`, `omni_getbalanceshash`, and
  `omni_getmetadexhash`.
- Persisted state — `src/omnicore/persistence.{h,cpp}`:
  `PersistInMemoryState()`, `RestoreInMemoryState(filename, what,
  verifyHash)`, `LoadMostRelevantInMemoryState()`, and the
  `MP_persist` files. `FILETYPES` enumerates seven persisted areas:
  balances, offers, accepts, globals, crowdsales, MetaDEx orders,
  and peg state.
- Embedded checkpoints — `CMainConsensusParams::GetCheckpoints()` in
  `src/omnicore/rules.cpp` returns (height, block hash, consensus
  hash) triples. `VerifyConsensusHash()` compares the live
  `GetConsensusHash()` and the block hash against a checkpoint when
  the processed block height matches one.
- Persisted-state layout and backup — `doc/mastercoin/state-backup.md`
  documents the ten LevelDB databases alongside `MP_persist`, and
  states the current fallback: if any persisted file fails its hash
  verification on load, the loader errors and the node falls back to
  a full reparse.
- Full-history replay oracle — a full reparse of the maintained build
  from genesis to tip completed on 17 Dec 2026 with zero consensus
  mismatches against the embedded checkpoints. That replay is the
  reference procedure anyone can repeat; a snapshot is trustworthy
  only insofar as its hash is reproduced by that procedure.

Not in scope and not the same thing: the standalone Rust indexer's
`MSCSNAP` snapshot files (issue #354, PR #392) cover indexer address
history, not node sync state. This spec does not change them.

## 3. What the snapshot commits to

The snapshot is the complete in-memory plus database state that
determines how the next block after the cutover height is processed.
At minimum it must commit to, and be able to restore, every area that
`GetConsensusHash()` covers, plus every persisted area whose loss
would change later processing. Concretely:

| Area | Source of truth today | In consensus hash? |
| --- | --- | --- |
| Balances and reserves per address/property: balance, sell-offer reserve, accept reserve, MetaDEx reserve, and — for peg-flagged properties — bond and redeem reserves | tally map; `balances-*.dat` | Stage 1 |
| DEx sell offers (txid, seller, property, amounts, BTC desired, minimum fee, time limit) | `offers-*.dat` | Stage 2 |
| DEx accepts (matched offer txid, buyer, amount, amount remaining, accept block) | `accepts-*.dat` | Stage 3 |
| MetaDEx open trades (txid, address, property for sale, amounts, desired property, amount remaining) | `mdexorders-*.dat` | Stage 4 |
| Active crowdsales (property, desired property, deadline, user tokens, issuer tokens) | `crowdsales-*.dat` | Stage 5 |
| Property records: at least the issuer per property in both ecosystems; the snapshot must restore the full `CMPSPInfo` entry, not only the issuer field the hash samples | `MP_spinfo`; `globals-*.dat` carries next property IDs | Stage 6 (issuer only) |
| Globals: Exodus amount state and the next property IDs for both ecosystems | `globals-*.dat` | Indirectly, via property iteration bounds |
| Peg state, when the peg feature is activated at the cutover height: flagged-property bond/price state, bond tranches, redeem queue, withdraw queue, oracle rounds | `pegstate-*.dat` | Stage 7, gated by `FEATURE_PEGGED` |

State that must also be restored, even though the current consensus
hash does not sample it directly, because later processing reads it:

- The full smart-property database entries (not only issuers):
  creation data, divisibility, totals, freeze/managed status, and
  peg fields.
- The transaction index and parsed-transaction history databases
  (`MP_txlist`, `Omni_TXDB`) to the extent that post-cutover code
  looks up pre-cutover transactions — for example DEx accept matching
  against a pre-cutover offer. If Phase 2 proposes excluding any
  history database from the snapshot, it must show, per database,
  that no post-cutover processing path reads it, or define the
  degraded behaviour (for example an RPC returning “not available
  before cutover”) explicitly. Silence on a database is not a design.
- Fee cache and fee history (`OMNI_feecache`, `OMNI_feehistory`),
  STO list, trade list, NFT database, address index, and coins cache:
  each gets an explicit include / exclude / rebuildable verdict in
  Phase 2, with the same burden of proof as above.

Design rule: the snapshot commits to at least everything the
consensus hash commits to. If restored state could diverge from
replayed state in a way the snapshot hash cannot detect, the hash
definition — not the snapshot — is what Phase 2 must extend, behind
the gating in section 8.

## 4. Snapshot format

Phase 1 fixes the format contract; Phase 2 fixes the byte layout.

1. A snapshot is a directory (or archive of that directory) named by
   network, cutover height, and cutover block hash, containing:
   - a manifest (see below);
   - one file per persisted area, using the existing `MP_persist`
     writers as the starting point (balances, offers, accepts,
     globals, crowdsales, mdexorders, pegstate), each with its
     existing per-file hash;
   - the database payloads the section 3 analysis includes, in a
     documented, versioned export form. Shipping live LevelDB
     directories is acceptable only for the local fast-restart path
     (section 6); a distributed snapshot must not depend on LevelDB
     internals that another build cannot read.
2. The manifest records: format version; network; cutover height;
   cutover block hash; the Bitcoin block hash the state was taken
   after processing; `GetConsensusHash()` at that height;
   `GetMetaDExHash()` and a per-property `GetBalancesHash()` set or
   an aggregate over them; the SHA-256 of each payload file; the
   build version that produced the snapshot; and the Exodus/genesis
   parameters in force.
3. Determinism: two correct full replays that reach the same cutover
   block must produce byte-identical payload files, or, where a
   payload cannot be made byte-identical (database compaction order
   is the known example), a canonical hash over its logical contents.
   A snapshot whose verification depends on one machine's file bytes
   is not verifiable in the sense section 5 requires.
4. Versioning: a loader rejects a snapshot whose format version,
   network, or block hash it does not recognise. There is no silent
   best-effort load.

## 5. Snapshot hash and verification against the oracle

1. The headline commitment is the existing consensus hash:
   after restoring a snapshot at the cutover height, the node
   computes `GetConsensusHash()` over the restored state. It must
   equal (a) the value in the snapshot manifest, and (b) the value
   a full-history replay produces at the same height.
2. Checkpoint anchoring: if the cutover height coincides with an
   embedded checkpoint in `GetCheckpoints()`, check (b) is already
   in the binary and needs no new trust. If it does not, Phase 2
   must propose adding a checkpoint at the cutover height — that
   addition is itself a consensus-adjacent change and goes through
   the gating in section 8 and Antony's decision in section 7.
   Until then, verification is: reproduce the hash by replay, or
   compare against at least two independent replaying nodes over
   the RPCs listed in section 2.
3. Per-area checks catch partial corruption earlier and localise it:
   each payload file's manifest hash is checked before load (the
   existing `RestoreInMemoryState(..., verifyHash)` behaviour is the
   model), and after load the per-property balances hashes and the
   MetaDEx hash are compared alongside the headline hash.
4. Rejection, not repair: any mismatch — manifest hash, per-file
   hash, block hash, or consensus hash — rejects the whole snapshot.
   The node discards the restored state and falls back to the full
   reparse (section 6). It never continues on a partially verified
   snapshot, and it never “corrects” snapshot state from another
   untrusted source.
5. Background verification (optional in Phase 2, following
   assumeutxo): a node that bootstrapped from a snapshot may replay
   history in the background and compare the consensus hash at the
   cutover height when the replay reaches it. A mismatch is a
   stop-and-report event, not a silent reorg of the layer state.
   Whether background replay is built is a Phase 2 scoping decision;
   the option must not be designed out by the format.

## 6. Persisted-state fast restart (already-synced nodes)

This path exists today and this spec does not replace it:

- On shutdown and during processing, `PersistInMemoryState()` writes
  the `MP_persist` set; on startup,
  `LoadMostRelevantInMemoryState()` restores the most relevant set,
  verified per file, and the node reparses only the gap to the tip.
- A failed verification falls back to a full reparse from the Exodus
  block. `doc/mastercoin/state-backup.md` documents backup and
  restore of the databases plus `MP_persist` as one set, taken only
  while the node is stopped.

Phase 2 work here is limited to: making the restart path and the
snapshot path share one loader and one verification code path (a
local `MP_persist` set is a snapshot whose manifest is implicit in
the databases), and stating the restart-time guarantee in tests —
restored state at height H yields the same consensus hash as
replayed state at H. No new format is introduced for local restart
unless the shared-loader work requires it.

## 7. Choosing the cutover height — Antony's decision

This spec presents options; it does not choose.

| Option | Advantages | Costs / risks |
| --- | --- | --- |
| At an existing embedded checkpoint height | Verification is already in every binary; no new checkpoint needed | Checkpoints are old and sparse; most of the expensive history may sit after the chosen height, limiting the saving |
| At a recent height, with a new checkpoint added | Largest sync saving; snapshot state is close to current rules | Adding a checkpoint is consensus-adjacent; the hash must first be reproduced by independent full replays, plural |
| At a feature-activation boundary | Clean rule boundary; the snapshot can state exactly which features are active | Couples the cutover to an activation decision that may itself be parked |
| A round height shortly before release, fixed once replay evidence is published | Simple to communicate; evidence is fresh | Roundness has no technical value; the height must follow the evidence, not the calendar |

Whichever option is chosen, the chosen height must satisfy all of:
the full replay has produced a consensus hash at that height; at
least one independent replay (different machine, ideally different
operator) reproduces it; the block hash at that height is final in
practice (deep enough that a Bitcoin reorg across it is not a
realistic event); and the snapshot produced at that height passes
the restore-and-compare test in section 5 on a clean machine.

## 8. Trust model

- The snapshot is data, not authority. Trust comes only from the
  hash comparison in section 5: anyone who runs the full replay can
  verify the snapshot, and no one needs to trust the snapshot's
  distributor, this repository, or any single node operator.
- A bad or tampered snapshot is detected by hash mismatch and
  rejected in full (section 5.4). The worst outcome of accepting a
  snapshot offer is wasted download time and a fallback reparse —
  provided the loader verifies before the state is used to answer
  queries or process new blocks. Phase 2 must preserve that order:
  verify first, serve after.
- The full-replay path stays available and supported permanently.
  Snapshot bootstrap is an optimisation, never the only way to
  reach the state, and removing the replay path is out of scope for
  both phases.
- Distribution is out of band: this spec defines no peer-to-peer
  snapshot serving, no signing key, and no trusted-signer list. If
  Phase 2 proposes signed snapshots, the signer set and its
  governance are a separate maintainer decision; an unsigned
  snapshot verified by replay-reproduced hash must always remain
  acceptable.

## 9. Retiring the legacy parser from the default path

Goal, stated narrowly: after a cutover, a default-configured fresh
node should not need to execute pre-cutover legacy parsing rules,
because it starts from post-cutover state — without editing,
deleting, or reinterpreting any historical rule.

- Historical rules stay in the codebase and stay reachable: the
  full-replay path (section 8) executes them exactly as today.
- The default path changes, not the rules: once snapshot bootstrap
  is the default, the legacy code paths are exercised only by
  explicit full replay, by background verification (section 5.5),
  and by tests.
- Preconditions before the default may flip: snapshot bootstrap has
  shipped as an opt-in and reproduced the oracle hash in the field;
  the checkpoint anchoring in section 5.2 is resolved; and the flip
  itself is a release decision by Antony, not a side effect of
  Phase 2 code landing.
- Nothing in this section authorises pruning history from nodes
  that already have it, or changing what a full replay validates.

## 10. Phase 2 gating

- No Phase 2 work starts until Antony approves this spec.
- Phase 2 ships as non-consensus node and sync code where possible:
  snapshot export/import commands, the shared loader, and the
  verification flow.
- Anything that changes validation or consensus — a new embedded
  checkpoint, an extension of the consensus hash, a default-path
  flip — stays inactive by default behind
  `NEVER_ACTIVATED_BLOCK`-style gating until a separate activation
  decision.
- The snapshot hash value and the cutover height are design and
  consensus decisions reserved for Antony (section 7).

## 11. Open questions for review

1. Byte-identical payloads vs canonical logical hashes for the
   database payloads (section 4.3) — which databases, if any, cannot
   be canonicalised cheaply?
2. Is background replay verification (section 5.5) in Phase 2
   scope, or a later phase?
3. Snapshot distribution mechanics (hosting, size, compression) —
   deliberately undefined here; Phase 2 should size the snapshot
   from a real export at a candidate height before proposing one.
4. Test networks: should a signet/testnet cutover ship first as the
   end-to-end rehearsal? (Recommended in this draft: yes.)
