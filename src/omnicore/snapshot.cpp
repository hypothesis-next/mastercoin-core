/**
 * @file snapshot.cpp
 *
 * Verified state snapshot export/import (Fast sync Phase 2, issue #425;
 * design: doc/mastercoin/design/FAST-SYNC-STATE-SNAPSHOT.md).
 *
 * A snapshot is a directory containing manifest.txt, the seven
 * MP_persist payload files for the cutover block (written by the
 * existing PersistInMemoryState() writers, each carrying its embedded
 * "!<hash>" line), and spinfo.dat, a versioned export of the full
 * CMPSPInfo entries. History databases are excluded with the explicit
 * verdicts in doc/mastercoin/design/FAST-SYNC-PHASE2-NOTES.md.
 */

#include <omnicore/snapshot.h>

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/dex.h>
#include <omnicore/log.h>
#include <omnicore/mdex.h>
#include <omnicore/omnicore.h>
#include <omnicore/peg.h>
#include <omnicore/persistence.h>
#include <omnicore/sp.h>
#include <omnicore/tally.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/version.h>

#include <chain.h>
#include <chainparams.h>
#include <hash.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

using namespace mastercore;

extern fs::path pathStateFiles;

namespace mastercore
{

const int SNAPSHOT_FORMAT_VERSION = 1;
const int SNAPSHOT_CUTOVER_WORKING_HEIGHT = 562708;
const int SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT = 627250;

// Must match statePrefix[] in persistence.cpp (enum FILETYPES order).
static const char* const SNAPSHOT_FILE_PREFIX[NUM_FILETYPES] = {
    "balances", "offers", "accepts", "globals", "crowdsales", "mdexorders", "pegstate",
};
// Guard the prefix table against FILETYPES growth: the loops below
// index SNAPSHOT_FILE_PREFIX[i] for every i < NUM_FILETYPES, so a new
// persist file type without a matching prefix would read past the
// table instead of failing this build.
static_assert(std::size(SNAPSHOT_FILE_PREFIX) == static_cast<std::size_t>(NUM_FILETYPES),
        "SNAPSHOT_FILE_PREFIX must name every MP_persist file type");
static const char* const SNAPSHOT_SPINFO_FILE = "spinfo.dat";
static const char* const SNAPSHOT_MANIFEST_FILE = "manifest.txt";

static std::string PersistFileName(const char* prefix, const uint256& blockHash)
{
    return strprintf("%s-%s.dat", prefix, blockHash.ToString());
}

static bool Sha256File(const fs::path& path, std::string& hexOut)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    CSHA256 hasher;
    char buf[8192];
    while (file.good()) {
        file.read(buf, sizeof(buf));
        const std::streamsize n = file.gcount();
        if (n > 0) hasher.Write(reinterpret_cast<const unsigned char*>(buf), n);
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    hexOut = HexStr(Span<const unsigned char>(digest, CSHA256::OUTPUT_SIZE));
    return true;
}

// Recomputes the embedded "!<hash>" of an MP_persist-format file the
// same way RestoreInMemoryState(..., verifyHash=true) does, without
// loading anything.
static bool VerifyEmbeddedFileHash(const fs::path& path)
{
    std::ifstream file(path);
    if (!file) return false;
    CHash256 hasher;
    std::string fileHash;
    while (file.good()) {
        std::string line;
        std::getline(file, line);
        if (line.empty() || line[0] == '#') continue;
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (!line.empty() && line[0] == '!') {
            fileHash = line.substr(1);
            continue;
        }
        hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
    }
    if (fileHash.empty()) return false;
    uint256 hash;
    hasher.Finalize(hash);
    return hash.ToString() == fileHash;
}

static void ClearRestoredState()
{
    mp_tally_map.clear();
    my_offers.clear();
    my_accepts.clear();
    my_crowds.clear();
    metadex.clear();
    ClearPegRuntimeState();
    if (pDbSpInfo) pDbSpInfo->Clear();
}

bool ReadSnapshotManifest(const fs::path& dir, SnapshotManifest& manifest, std::string& error)
{
    std::ifstream file(dir / SNAPSHOT_MANIFEST_FILE);
    if (!file) {
        error = "snapshot manifest not found";
        return false;
    }
    manifest = SnapshotManifest();
    while (file.good()) {
        std::string line;
        std::getline(file, line);
        line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
        if (line.empty() || line[0] == '#') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            error = "malformed snapshot manifest line";
            return false;
        }
        const std::string key = line.substr(0, eq);
        const std::string value = line.substr(eq + 1);
        try {
            if (key == "format_version") manifest.format_version = std::stoi(value);
            else if (key == "network") manifest.network = value;
            else if (key == "cutover_height") manifest.cutover_height = std::stoi(value);
            else if (key == "block_hash") manifest.block_hash = uint256S(value);
            else if (key == "consensus_hash") manifest.consensus_hash = uint256S(value);
            else if (key == "state_hash") manifest.state_hash = uint256S(value);
            else if (key == "metadex_hash") manifest.metadex_hash = uint256S(value);
            else if (key == "build_version") manifest.build_version = value;
            else if (key == "genesis_block") manifest.genesis_block = std::stoi(value);
            else if (key.rfind("file.", 0) == 0) manifest.file_sha256[key.substr(5)] = value;
            else if (key.rfind("balances_hash.", 0) == 0) {
                manifest.balances_hashes[static_cast<uint32_t>(std::stoul(key.substr(14)))] = uint256S(value);
            }
        } catch (const std::exception&) {
            error = "malformed snapshot manifest value for " + key;
            return false;
        }
    }
    if (manifest.cutover_height < 0 || manifest.block_hash.IsNull() ||
            manifest.consensus_hash.IsNull() || manifest.state_hash.IsNull()) {
        error = "snapshot manifest is missing cutover height or hashes";
        return false;
    }
    return true;
}

bool VerifySnapshotAnchors(const SnapshotManifest& manifest,
        const std::vector<ConsensusCheckpoint>& checkpoints,
        const uint256& oracleStateHash, bool hasOracle,
        const std::string& expectedNetwork, int expectedHeight,
        std::string& error)
{
    if (manifest.format_version != SNAPSHOT_FORMAT_VERSION) {
        error = strprintf("unsupported snapshot format version %d", manifest.format_version);
        return false;
    }
    if (!expectedNetwork.empty() && manifest.network != expectedNetwork) {
        error = strprintf("snapshot network %s does not match %s", manifest.network, expectedNetwork);
        return false;
    }
    if (expectedHeight >= 0 && manifest.cutover_height != expectedHeight) {
        error = strprintf("snapshot cutover height %d does not match configured %d",
                manifest.cutover_height, expectedHeight);
        return false;
    }
    // Mainnet cutover floor (CP-04): snapshots exclude the history
    // databases that carry dynamic Type-65534 feature activations
    // (MP_txlist) and non-fungible token state (OMNI_nftdb), and the
    // snapshot state hash does not yet commit to either. Until those
    // are included, a mainnet snapshot below block 627250 (the
    // FREEDEX on-chain activation height, the first dynamic
    // activation a snapshot-bootstrapped node cannot reconstruct
    // from the snapshot alone) is refused outright rather than
    // imported with silently incomplete activation/NFT state. This
    // also refuses the 562708 working height on mainnet. The floor
    // keys off the manifest's own network so it cannot be dodged by
    // omitting the expected network; other networks keep their
    // static consensus-parameter defaults and are unaffected.
    if (manifest.network == "main" &&
            manifest.cutover_height < SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT) {
        error = strprintf("mainnet snapshot cutover height %d is below the minimum %d: "
                "snapshots do not yet carry dynamic feature activations or NFT state",
                manifest.cutover_height, SNAPSHOT_MAINNET_MIN_CUTOVER_HEIGHT);
        return false;
    }
    bool anchored = false;
    for (const ConsensusCheckpoint& cp : checkpoints) {
        if (cp.blockHeight != manifest.cutover_height) continue;
        // A checkpoint at the cutover height always binds the block
        // hash and the legacy consensus hash, but it does not anchor
        // the snapshot state on its own: the legacy consensus hash
        // commits to a smart property only as "propertyid|issuer", so
        // restored fields such as name and num_tokens could be forged
        // under a matching legacy hash. Anchoring the state requires
        // the oracle state-hash comparison below until an embedded
        // checkpoint carries a snapshot state hash.
        if (manifest.block_hash != cp.blockHash) {
            error = "snapshot block hash does not match embedded checkpoint";
            return false;
        }
        if (manifest.consensus_hash != cp.consensusHash) {
            error = "snapshot consensus hash does not match embedded checkpoint";
            return false;
        }
    }
    if (hasOracle) {
        anchored = true;
        if (manifest.state_hash != oracleStateHash) {
            error = "snapshot state hash does not match replay-oracle state hash";
            return false;
        }
    }
    if (!anchored) {
        error = "no trust anchor for snapshot: no replay-oracle state hash was supplied (embedded checkpoints bind only the legacy consensus hash, which does not commit to the full restored state)";
        return false;
    }
    return true;
}

// Resolves the manifest's claimed (cutover height, block hash) pair
// against chain data this node itself trusts, never against values
// derived from the manifest. The active chain is authoritative when
// it reaches the cutover height: the block at that height must hash
// to block_hash. Beyond the active chain, an embedded checkpoint at
// exactly that height must carry the same block hash. Anything else
// is refused, so a forged height or block-hash label cannot set the
// parse watermark to a block the snapshot state does not belong to.
static bool VerifySnapshotChainBinding(const SnapshotManifest& manifest, std::string& error)
{
    if (omniValidationInterface) {
        const CChainIndex& chain = GetActiveChain();
        if (manifest.cutover_height <= chain.Height()) {
            const CBlockIndex* pindex = chain[manifest.cutover_height];
            if (pindex == nullptr || pindex->GetBlockHash() != manifest.block_hash) {
                error = strprintf("snapshot block hash %s does not match the active chain block at cutover height %d",
                        manifest.block_hash.ToString(), manifest.cutover_height);
                return false;
            }
            return true;
        }
    }
    for (const ConsensusCheckpoint& cp : ConsensusParams().GetCheckpoints()) {
        if (cp.blockHeight != manifest.cutover_height) continue;
        if (manifest.block_hash != cp.blockHash) {
            error = "snapshot block hash does not match embedded checkpoint";
            return false;
        }
        return true;
    }
    error = strprintf("snapshot cutover height %d cannot be verified against trusted chain data: beyond the active chain and no embedded checkpoint at that height",
            manifest.cutover_height);
    return false;
}

bool VerifySnapshotFiles(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, SnapshotManifest& manifest, std::string& error)
{
    if (!ReadSnapshotManifest(dir, manifest, error)) return false;
    if (!VerifySnapshotAnchors(manifest, ConsensusParams().GetCheckpoints(),
            oracleStateHash, hasOracle, Params().NetworkIDString(), expectedHeight, error)) {
        return false;
    }
    if (!VerifySnapshotChainBinding(manifest, error)) {
        return false;
    }
    // Every required payload must be listed, present, and intact.
    std::vector<std::string> required;
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        required.push_back(PersistFileName(SNAPSHOT_FILE_PREFIX[i], manifest.block_hash));
    }
    required.push_back(SNAPSHOT_SPINFO_FILE);
    for (const std::string& name : required) {
        const auto it = manifest.file_sha256.find(name);
        if (it == manifest.file_sha256.end()) {
            error = "snapshot manifest does not list " + name;
            return false;
        }
        std::string actual;
        if (!Sha256File(dir / fs::u8path(name), actual) || actual != it->second) {
            error = "snapshot file failed SHA-256 verification: " + name;
            return false;
        }
        if (!VerifyEmbeddedFileHash(dir / fs::u8path(name))) {
            error = "snapshot file failed embedded hash verification: " + name;
            return false;
        }
    }
    return true;
}

bool ExportSnapshot(const fs::path& dir, const CBlockIndex* pBlockIndex, std::string& error)
{
    if (pBlockIndex == nullptr) {
        error = "no block index to export at";
        return false;
    }
    // Reuse the existing MP_persist writers (spec section 4.1).
    PersistInMemoryState(pBlockIndex);
    const uint256 blockHash = pBlockIndex->GetBlockHash();

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        error = "cannot create snapshot directory";
        return false;
    }

    std::vector<std::string> written;
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], blockHash);
        std::filesystem::copy_file(pathStateFiles / fs::u8path(name), dir / fs::u8path(name),
                std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            error = "cannot copy persisted state file " + name;
            return false;
        }
        written.push_back(name);
    }

    // Versioned export of the full smart-property entries (spec
    // section 3: restore the full CMPSPInfo entry, not only issuers).
    {
        std::ofstream file(dir / SNAPSHOT_SPINFO_FILE);
        if (!file) {
            error = "cannot write spinfo export";
            return false;
        }
        CHash256 hasher;
        for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
            const uint32_t start = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
            for (uint32_t propertyId = start; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
                if (propertyId == OMNI_PROPERTY_MSC || propertyId == OMNI_PROPERTY_TMSC) continue; // implied entries
                CMPSPInfo::Entry sp;
                if (!pDbSpInfo->getSP(propertyId, sp)) continue;
                const std::string serialized = ValueToString(sp);
                const std::string line = strprintf("%u %s", propertyId,
                        HexStr(Span<const unsigned char>(
                                reinterpret_cast<const unsigned char*>(serialized.data()),
                                serialized.size())));
                hasher.Write(reinterpret_cast<const unsigned char*>(line.c_str()), line.length());
                file << line << std::endl;
            }
        }
        uint256 hash;
        hasher.Finalize(hash);
        file << "!" << hash.ToString() << std::endl;
        written.push_back(SNAPSHOT_SPINFO_FILE);
    }

    SnapshotManifest manifest;
    manifest.format_version = SNAPSHOT_FORMAT_VERSION;
    manifest.network = Params().NetworkIDString();
    manifest.cutover_height = pBlockIndex->nHeight;
    manifest.block_hash = blockHash;
    manifest.consensus_hash = GetConsensusHash();
    manifest.state_hash = GetSnapshotStateHash();
    manifest.metadex_hash = GetMetaDExHash();
    manifest.build_version = OmniCoreVersion();
    manifest.genesis_block = ConsensusParams().GENESIS_BLOCK;
    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        const uint32_t start = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        for (uint32_t propertyId = start; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
            manifest.balances_hashes[propertyId] = GetBalancesHash(propertyId);
        }
    }
    for (const std::string& name : written) {
        std::string hex;
        if (!Sha256File(dir / fs::u8path(name), hex)) {
            error = "cannot hash snapshot file " + name;
            return false;
        }
        manifest.file_sha256[name] = hex;
    }

    std::ofstream out(dir / SNAPSHOT_MANIFEST_FILE);
    if (!out) {
        error = "cannot write snapshot manifest";
        return false;
    }
    out << "format_version=" << manifest.format_version << "\n";
    out << "network=" << manifest.network << "\n";
    out << "cutover_height=" << manifest.cutover_height << "\n";
    out << "block_hash=" << manifest.block_hash.ToString() << "\n";
    out << "consensus_hash=" << manifest.consensus_hash.ToString() << "\n";
    out << "state_hash=" << manifest.state_hash.ToString() << "\n";
    out << "metadex_hash=" << manifest.metadex_hash.ToString() << "\n";
    out << "build_version=" << manifest.build_version << "\n";
    out << "genesis_block=" << manifest.genesis_block << "\n";
    for (const auto& kv : manifest.balances_hashes) {
        out << "balances_hash." << kv.first << "=" << kv.second.ToString() << "\n";
    }
    for (const auto& kv : manifest.file_sha256) {
        out << "file." << kv.first << "=" << kv.second << "\n";
    }
    return out.good();
}

bool ImportSnapshot(const fs::path& dir, const uint256& oracleStateHash,
        bool hasOracle, int expectedHeight, int& importedHeight, std::string& error)
{
    importedHeight = -1;
    SnapshotManifest manifest;
    // Verify first, serve after (spec section 8): nothing is loaded
    // until the manifest, anchors, and every file hash have passed.
    if (!VerifySnapshotFiles(dir, oracleStateHash, hasOracle, expectedHeight, manifest, error)) {
        return false;
    }
    if (pDbSpInfo == nullptr) {
        error = "smart property database is not open";
        return false;
    }
    pDbSpInfo->Clear();
    for (int i = 0; i < NUM_FILETYPES; ++i) {
        const std::string name = PersistFileName(SNAPSHOT_FILE_PREFIX[i], manifest.block_hash);
        if (RestoreInMemoryState((dir / fs::u8path(name)).string(), i, true) < 0) {
            error = "failed to restore snapshot file " + name;
            ClearRestoredState();
            return false;
        }
    }
    {
        std::ifstream file(dir / SNAPSHOT_SPINFO_FILE);
        std::string line;
        bool ok = true;
        while (std::getline(file, line)) {
            if (line.empty() || line[0] == '!' || line[0] == '#') continue;
            const size_t sp = line.find(' ');
            if (sp == std::string::npos) { ok = false; break; }
            try {
                const uint32_t propertyId = static_cast<uint32_t>(std::stoul(line.substr(0, sp)));
                const std::vector<unsigned char> bytes = ParseHex(line.substr(sp + 1));
                CMPSPInfo::Entry entry;
                if (!StringToValue(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()), entry) ||
                        !pDbSpInfo->RestoreSP(propertyId, entry, manifest.cutover_height)) {
                    ok = false;
                    break;
                }
            } catch (const std::exception&) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            error = "failed to restore smart property entries";
            ClearRestoredState();
            return false;
        }
    }
    // Post-load verification over the restored state (spec section 5.1, 5.3).
    if (GetConsensusHash() != manifest.consensus_hash) {
        error = "restored state consensus hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    // The state hash commits to the complete restored records (full
    // smart-property entries, globals, and the persisted fields the
    // legacy consensus hash only samples); the oracle anchor checked
    // above binds this value, so a forged record that the legacy hash
    // cannot see is refused here and the restored state discarded.
    if (GetSnapshotStateHash() != manifest.state_hash) {
        error = "restored state snapshot hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    if (GetMetaDExHash() != manifest.metadex_hash) {
        error = "restored state MetaDEx hash does not match snapshot manifest";
        ClearRestoredState();
        return false;
    }
    for (const auto& kv : manifest.balances_hashes) {
        if (GetBalancesHash(kv.first) != kv.second) {
            error = strprintf("restored balances hash for property %u does not match snapshot manifest", kv.first);
            ClearRestoredState();
            return false;
        }
    }
    // Same watermark the persist path writes, plus the snapshot
    // cutover marker: a snapshot-bootstrapped node must remain
    // distinguishable on later restarts, because its MP_txlist has
    // no pre-cutover records and the boot-time transaction existence
    // check would otherwise wipe the imported state (CP-04). The
    // marker is written only here, after every verification above
    // has passed, and Clear() removes it on any wipe/full reparse.
    pDbSpInfo->setWatermark(manifest.block_hash, manifest.cutover_height);
    pDbSpInfo->setSnapshotCutover(manifest.cutover_height);
    importedHeight = manifest.cutover_height;
    return true;
}

} // namespace mastercore
