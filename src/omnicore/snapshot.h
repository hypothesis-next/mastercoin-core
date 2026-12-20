#ifndef BITCOIN_OMNICORE_SNAPSHOT_H
#define BITCOIN_OMNICORE_SNAPSHOT_H

#include <omnicore/rules.h>

#include <fs.h>
#include <uint256.h>

#include <stdint.h>
#include <map>
#include <string>
#include <vector>

class CBlockIndex;

namespace mastercore
{

//! Snapshot format version written and accepted by this implementation.
extern const int SNAPSHOT_FORMAT_VERSION;

//! Working cutover height for the first implementation slice: the most
//! recent embedded checkpoint in CMainConsensusParams::GetCheckpoints(),
//! so verification needs no new checkpoint (FAST-SYNC-STATE-SNAPSHOT.md
//! sections 5.2 and 7). This is a working value selected by the method
//! documented in doc/mastercoin/design/FAST-SYNC-PHASE2-NOTES.md, not
//! the maintainer's final ruling; the runtime value is the
//! -omnisnapshotcutover parameter, never this constant alone.
extern const int SNAPSHOT_CUTOVER_WORKING_HEIGHT;

//! Minimum cutover height accepted for a mainnet snapshot (CP-04).
//! Snapshots exclude MP_txlist (dynamic Type-65534 activations) and
//! OMNI_nftdb, so mainnet imports below this height — the FREEDEX
//! on-chain activation height, including the 562708 working height
//! above — are hard-refused until those records are carried and
//! committed to by the snapshot state hash. Other networks are not
//! subject to the floor.
extern const int SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT;

/** Manifest of a verified state snapshot (spec section 4). */
struct SnapshotManifest
{
    int format_version = 0;
    std::string network;
    int cutover_height = -1;
    uint256 block_hash;
    uint256 consensus_hash;
    //! Snapshot state hash (GetSnapshotStateHash()): commits to the
    //! complete restored records, including full smart-property
    //! entries the legacy consensus hash only samples. This is the
    //! value a trust anchor must bind before state is accepted.
    uint256 state_hash;
    uint256 metadex_hash;
    std::map<uint32_t, uint256> balances_hashes;
    //! Snapshot-relative filename -> SHA-256 of the file bytes (hex).
    std::map<std::string, std::string> file_sha256;
    std::string build_version;
    int genesis_block = -1;
};

/** Reads and parses manifest.txt in dir. Does not verify hashes. */
bool ReadSnapshotManifest(const fs::path& dir, SnapshotManifest& manifest, std::string& error);

/**
 * Checks the trust anchors of a manifest (spec section 5.1-5.2):
 * version and network, the embedded checkpoint at the cutover height
 * when one exists, and the replay-oracle snapshot state hash when
 * supplied. A checkpoint at the height always binds the block hash
 * and the legacy consensus hash, but it does not anchor the state on
 * its own: the legacy consensus hash does not commit to the full
 * restored property records, so only an oracle state hash matching
 * the manifest anchors an import until an embedded checkpoint
 * carries a snapshot state hash. A manifest with no matching oracle
 * hash is rejected: there is no anchor to verify it against.
 */
bool VerifySnapshotAnchors(const SnapshotManifest& manifest,
        const std::vector<ConsensusCheckpoint>& checkpoints,
        const uint256& oracleStateHash, bool hasOracle,
        const std::string& expectedNetwork, int expectedHeight,
        std::string& error);

/**
 * Verifies a snapshot directory without loading it: manifest, trust
 * anchors, the claimed (cutover height, block hash) pair resolved
 * against this node's own active chain (or an embedded checkpoint
 * beyond the chain tip), per-file SHA-256, and each payload file's
 * embedded hash. Leaves all node state untouched.
 */
bool VerifySnapshotFiles(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, SnapshotManifest& manifest, std::string& error);

/**
 * Exports the current state at pBlockIndex as a snapshot in dir
 * (spec sections 3-4). Reuses the MP_persist writers via
 * PersistInMemoryState(), plus a versioned export of the full
 * CMPSPInfo entries. Returns false with error set on failure.
 */
bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::string& error);

/**
 * Imports a snapshot only after full verification (spec section 5):
 * VerifySnapshotFiles() first, then the shared MP_persist loader,
 * then GetConsensusHash()/GetSnapshotStateHash()/GetMetaDExHash()/
 * GetBalancesHash() over the restored state must match the manifest.
 * Any post-load mismatch discards the restored state in full (the
 * caller falls back to a full reparse) and no partial state is kept.
 * On success the cutover height is persisted in MP_spinfo
 * (CMPSPInfo::setSnapshotCutover) so later restarts know pre-cutover
 * MP_txlist history is intentionally absent and do not wipe the
 * imported state as inconsistent (CP-04); importedHeight is the
 * cutover height.
 */
bool ImportSnapshot(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, int& importedHeight, std::string& error);

} // namespace mastercore

#endif // BITCOIN_OMNICORE_SNAPSHOT_H
