/**
 * @file consensushash.cpp
 *
 * This file contains the function to generate consensus hashes.
 */

#include <omnicore/consensushash.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/dex.h>
#include <omnicore/mdex.h>
#include <omnicore/log.h>
#include <omnicore/parse_string.h>
#include <omnicore/peg.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/utilsbitcoin.h>

#include <arith_uint256.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <stdint.h>
#include <algorithm>
#include <atomic>
#include <string>
#include <vector>

//! Number of "Dev Omni" of the last processed block (globals state)
extern std::atomic<int64_t> exodus_prev;

namespace mastercore
{
bool ShouldConsensusHashBlock(int block) {
    if (msc_debug_consensus_hash_every_block) {
        return true;
    }

    static const auto vecBlocks = []() {
        std::set<int> vblocks;
        for (auto& block : gArgs.GetArgs("-omnishowblockconsensushash")) {
            auto paramBlock = StrToInt64(block, false);
            if (paramBlock < 1) continue; // ignore non numeric values
            vblocks.insert(paramBlock);
        }
        return vblocks;
    }();

    return vecBlocks.count(block);
}

// Generates a consensus string for hashing based on a tally object
std::string GenerateConsensusString(const CMPTally& tallyObj, const std::string& address, const uint32_t propertyId, bool includePegReserves)
{
    int64_t balance = tallyObj.getMoney(propertyId, BALANCE);
    int64_t sellOfferReserve = tallyObj.getMoney(propertyId, SELLOFFER_RESERVE);
    int64_t acceptReserve = tallyObj.getMoney(propertyId, ACCEPT_RESERVE);
    int64_t metaDExReserve = tallyObj.getMoney(propertyId, METADEX_RESERVE);

    if (includePegReserves) {
        int64_t bondReserve = tallyObj.getMoney(propertyId, BOND_RESERVE);
        int64_t redeemReserve = tallyObj.getMoney(propertyId, REDEEM_RESERVE);
        if (!balance && !sellOfferReserve && !acceptReserve && !metaDExReserve && !bondReserve && !redeemReserve) return "";
        return strprintf("%s|%d|%d|%d|%d|%d|%d|%d",
                address, propertyId, balance, sellOfferReserve, acceptReserve, metaDExReserve, bondReserve, redeemReserve);
    }

    // return a blank string if all balances are empty
    if (!balance && !sellOfferReserve && !acceptReserve && !metaDExReserve) return "";

    return strprintf("%s|%d|%d|%d|%d|%d",
            address, propertyId, balance, sellOfferReserve, acceptReserve, metaDExReserve);
}

std::string GenerateConsensusString(const CMPTally& tallyObj, const std::string& address, const uint32_t propertyId)
{
    return GenerateConsensusString(tallyObj, address, propertyId, false);
}

// Generates a Stage 7 consensus string for a flagged pegged property (PEG-DESIGN.md §6.2)
std::string GeneratePegPropertyConsensusString(const uint32_t propertyId, const CMPSPInfo::Entry& sp)
{
    return strprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            propertyId, sp.bond_total, sp.bond_supply_at_deposit,
            sp.rounding_dust_bound, sp.sunk_windfall_bond,
            sp.last_price, sp.last_attestation_block,
            sp.pending_price, sp.pending_block,
            sp.next_pending_price, sp.next_pending_block,
            sp.active_backed_supply, sp.is_bridge_bond ? 1 : 0,
            sp.issuance_breaker_active ? 1 : 0, sp.breaker_trigger_block);
}

// Generates a consensus string for hashing based on a DEx sell offer object
std::string GenerateConsensusString(const CMPOffer& offerObj, const std::string& address)
{
    return strprintf("%s|%s|%d|%d|%d|%d|%d",
            offerObj.getHash().GetHex(), address, offerObj.getProperty(), offerObj.getOfferAmountOriginal(),
            offerObj.getBTCDesiredOriginal(), offerObj.getMinFee(), offerObj.getBlockTimeLimit());
}

// Generates a consensus string for hashing based on a DEx accept object
std::string GenerateConsensusString(const CMPAccept& acceptObj, const std::string& address)
{
    return strprintf("%s|%s|%d|%d|%d",
            acceptObj.getHash().GetHex(), address, acceptObj.getAcceptAmount(), acceptObj.getAcceptAmountRemaining(),
            acceptObj.getAcceptBlock());
}

// Generates a consensus string for hashing based on a MetaDEx object
std::string GenerateConsensusString(const CMPMetaDEx& tradeObj)
{
    return strprintf("%s|%s|%d|%d|%d|%d|%d",
            tradeObj.getHash().GetHex(), tradeObj.getAddr(), tradeObj.getProperty(), tradeObj.getAmountForSale(),
            tradeObj.getDesProperty(), tradeObj.getAmountDesired(), tradeObj.getAmountRemaining());
}

// Generates a consensus string for hashing based on a crowdsale object
std::string GenerateConsensusString(const CMPCrowd& crowdObj)
{
    return strprintf("%d|%d|%d|%d|%d",
            crowdObj.getPropertyId(), crowdObj.getCurrDes(), crowdObj.getDeadline(), crowdObj.getUserCreated(),
            crowdObj.getIssuerCreated());
}

// Generates a consensus string for hashing based on a property issuer
std::string GenerateConsensusString(const uint32_t propertyId, const std::string& address)
{
    return strprintf("%d|%s", propertyId, address);
}

// --- Snapshot state hash generators (GetSnapshotStateHash()) ---
// The legacy generators above sample only part of several persisted
// records. The snapshot generators commit to the complete persisted
// record of the same classes, using the fields the MP_persist writers
// store (and the snapshot payloads therefore restore), so any
// restored-state divergence in those fields changes the hash.

// DEx sell offer: legacy fields plus the offer block, the one
// persisted CMPOffer field the legacy string omits (subaction is not
// persisted and is always 0 for a live offer).
std::string GenerateSnapshotStateString(const CMPOffer& offerObj, const std::string& address)
{
    return strprintf("%s|%s|%d|%d|%d|%d|%d|%d",
            offerObj.getHash().GetHex(), address, offerObj.getProperty(), offerObj.getOfferAmountOriginal(),
            offerObj.getBTCDesiredOriginal(), offerObj.getMinFee(), offerObj.getBlockTimeLimit(),
            offerObj.getOfferBlock());
}

// DEx accept: legacy fields plus the seller address, property, payment
// window, and the offer terms copied from the matched offer, all of
// which the accepts payload restores and payment processing reads.
std::string GenerateSnapshotStateString(const CMPAccept& acceptObj, const std::string& seller, const std::string& buyer)
{
    return strprintf("%s|%s|%d|%d|%d|%s|%d|%d|%d|%d",
            acceptObj.getHash().GetHex(), buyer, acceptObj.getAcceptAmount(), acceptObj.getAcceptAmountRemaining(),
            acceptObj.getAcceptBlock(), seller, acceptObj.getProperty(), acceptObj.getBlockTimeLimit(),
            acceptObj.getOfferAmountOriginal(), acceptObj.getBTCDesiredOriginal());
}

// MetaDEx trade: legacy fields plus block, index within block and
// subaction, which the mdexorders payload restores and which drive
// order priority when matching.
std::string GenerateSnapshotStateString(const CMPMetaDEx& tradeObj)
{
    return strprintf("%s|%s|%d|%d|%d|%d|%d|%d|%d|%d",
            tradeObj.getHash().GetHex(), tradeObj.getAddr(), tradeObj.getProperty(), tradeObj.getAmountForSale(),
            tradeObj.getDesProperty(), tradeObj.getAmountDesired(), tradeObj.getAmountRemaining(),
            tradeObj.getBlock(), tradeObj.getIdx(), tradeObj.getAction());
}

// Crowdsale: legacy fields plus the issuer address, the tokens-per-unit
// rate, early-bird bonus and issuer percentage, and every fundraiser
// database record the crowdsales payload restores; all of these are
// read when participations are credited or the crowdsale closes.
std::string GenerateSnapshotStateString(const CMPCrowd& crowdObj, const std::string& address)
{
    std::string dataStr = strprintf("%d|%d|%d|%d|%d|%s|%d|%d|%d",
            crowdObj.getPropertyId(), crowdObj.getCurrDes(), crowdObj.getDeadline(), crowdObj.getUserCreated(),
            crowdObj.getIssuerCreated(), address, crowdObj.getNValue(), crowdObj.getEarlyBird(),
            crowdObj.getPercentage());
    for (const auto& kv : crowdObj.getDatabase()) {
        dataStr += strprintf(",%s=", kv.first.GetHex());
        for (const int64_t value : kv.second) {
            dataStr += strprintf("%d;", value);
        }
    }
    return dataStr;
}

// Property: the full CMPSPInfo::Entry record, via the exact canonical
// serialization the property database (and the snapshot spinfo
// payload) stores. That serialization covers every field of the
// entry: issuer, delegate, prop_type (divisibility), prev_prop_id,
// category, subcategory, name, url, data, num_tokens (supply), the
// crowdsale terms, the close-early state, txid, creation_block,
// update_block, fixed, manual, unique, the full historical maps, and
// every pegged-currency field. Serialized fields are length-prefixed,
// so distinct records cannot produce the same string through
// separator tricks in the free-text fields.
std::string GenerateSnapshotStateString(const uint32_t propertyId, const CMPSPInfo::Entry& sp)
{
    const std::string serialized = ValueToString(sp);
    return strprintf("%d|%s|%s", propertyId, sp.issuer,
            HexStr(Span<const unsigned char>(
                    reinterpret_cast<const unsigned char*>(serialized.data()), serialized.size())));
}

/**
 * Obtains a hash of the active state to use for consensus verification and checkpointing.
 *
 * For increased flexibility, so other implementations like OmniWallet and OmniChest can
 * also apply this methodology without necessarily using the same exact data types (which
 * would be needed to hash the data bytes directly), create a string in the following
 * format for each entry to use for hashing:
 *
 * ---STAGE 1 - BALANCES---
 * Format specifiers & placeholders:
 *   "%s|%d|%d|%d|%d|%d" - "address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve"
 *
 * Note: empty balance records and the pending tally are ignored. Addresses are sorted based
 * on lexicographical order, and balance records are sorted by the property identifiers.
 *
 * ---STAGE 2 - DEX SELL OFFERS---
 * Format specifiers & placeholders:
 *   "%s|%s|%d|%d|%d|%d|%d" - "txid|address|propertyid|offeramount|btcdesired|minfee|timelimit"
 *
 * Note: ordered ascending by txid.
 *
 * ---STAGE 3 - DEX ACCEPTS---
 * Format specifiers & placeholders:
 *   "%s|%s|%d|%d|%d" - "matchedselloffertxid|buyer|acceptamount|acceptamountremaining|acceptblock"
 *
 * Note: ordered ascending by matchedselloffertxid followed by buyer.
 *
 * ---STAGE 4 - METADEX TRADES---
 * Format specifiers & placeholders:
 *   "%s|%s|%d|%d|%d|%d|%d" - "txid|address|propertyidforsale|amountforsale|propertyiddesired|amountdesired|amountremaining"
 *
 * Note: ordered ascending by txid.
 *
 * ---STAGE 5 - CROWDSALES---
 * Format specifiers & placeholders:
 *   "%d|%d|%d|%d|%d" - "propertyid|propertyiddesired|deadline|usertokens|issuertokens"
 *
 * Note: ordered by property ID.
 *
 * ---STAGE 6 - PROPERTIES---
 * Format specifiers & placeholders:
 *   "%d|%s" - "propertyid|issueraddress"
 *
 * Note: ordered by property ID.
 *
 * The byte order is important, and we assume:
 *   SHA256("abc") = "ad1500f261ff10b49c7a1796a36103b02322ae5dde404141eacf018fbf1678ba"
 *
 * The stages above are the LEGACY definition (snapshotExtended =
 * false, GetConsensusHash()), unchanged so embedded checkpoints and
 * the consensus-hash RPCs keep their v0.12 values. The SNAPSHOT
 * definition (snapshotExtended = true, GetSnapshotStateHash()) keeps
 * every legacy field and additionally commits to:
 *
 *   Stage 1: bond and redeem reserves, whether or not FEATURE_PEGGED
 *            is active (the balances payload restores them either way)
 *   Stage 2: the offer block
 *   Stage 3: seller address, property, payment window, and the matched
 *            offer's original amount and BTC desired
 *   Stage 4: block, index within block, and subaction
 *   Stage 5: issuer address, tokens-per-unit rate, early-bird bonus,
 *            issuer percentage, and every fundraiser database record
 *   Stage 6: the hex of the canonical serialization of the complete
 *            CMPSPInfo::Entry (see the generator above)
 *   Stage 7: pegged-property and peg runtime state, whether or not
 *            FEATURE_PEGGED is active (the pegstate payload restores
 *            it either way; the entries themselves are already fully
 *            committed by snapshot Stage 6)
 *   Stage 8: "G|exodus_prev|nextspid|nexttestspid" - the globals
 *            record the globals payload restores; the next property
 *            IDs decide the IDs of properties created after the
 *            cutover, so they are consensus-relevant state
 *
 */
static uint256 ComputeConsensusHash(bool snapshotExtended)
{
    CSHA256 hasher;

    LOCK(cs_tally);

    if (msc_debug_consensus_hash) PrintToLog("Beginning generation of current consensus hash...\n");

    const bool includePeg = IsFeatureActivated(FEATURE_PEGGED, GetHeight());

    // Balances - loop through the tally map, updating the sha context with the data from each balance and tally type
    // Placeholders:  "address|propertyid|balance|selloffer_reserve|accept_reserve|metadex_reserve"
    // Sort alphabetically first
    std::map<std::string, CMPTally> tallyMapSorted;
    for (std::unordered_map<std::string, CMPTally>::iterator uoit = mp_tally_map.begin(); uoit != mp_tally_map.end(); ++uoit) {
        tallyMapSorted.emplace(uoit->first, uoit->second);
    }
    for (std::map<std::string, CMPTally>::iterator my_it = tallyMapSorted.begin(); my_it != tallyMapSorted.end(); ++my_it) {
        const std::string& address = my_it->first;
        CMPTally& tally = my_it->second;
        tally.init();
        uint32_t propertyId = 0;
        while (0 != (propertyId = (tally.next()))) {
            std::string dataStr = GenerateConsensusString(tally, address, propertyId, includePeg || snapshotExtended);
            if (dataStr.empty()) continue; // skip empty balances
            if (msc_debug_consensus_hash) PrintToLog("Adding balance data to consensus hash: %s\n", dataStr);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
    }

    // DEx sell offers - loop through the DEx and add each sell offer to the consensus hash (ordered by txid)
    // Placeholders: "txid|address|propertyid|offeramount|btcdesired|minfee|timelimit"
    std::vector<std::pair<arith_uint256, std::string> > vecDExOffers;
    for (OfferMap::iterator it = my_offers.begin(); it != my_offers.end(); ++it) {
        const CMPOffer& selloffer = it->second;
        const std::string& sellCombo = it->first;
        std::string seller = sellCombo.substr(0, sellCombo.size() - 2);
        std::string dataStr = snapshotExtended ? GenerateSnapshotStateString(selloffer, seller)
                                       : GenerateConsensusString(selloffer, seller);
        vecDExOffers.emplace_back(UintToArith256(selloffer.getHash()), dataStr);
    }
    std::sort (vecDExOffers.begin(), vecDExOffers.end());
    for (std::vector<std::pair<arith_uint256, std::string> >::iterator it = vecDExOffers.begin(); it != vecDExOffers.end(); ++it) {
        const std::string& dataStr = it->second;
        if (msc_debug_consensus_hash) PrintToLog("Adding DEx offer data to consensus hash: %s\n", dataStr);
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    // DEx accepts - loop through the accepts map and add each accept to the consensus hash (ordered by matchedtxid then buyer)
    // Placeholders: "matchedselloffertxid|buyer|acceptamount|acceptamountremaining|acceptblock"
    std::vector<std::pair<std::string, std::string> > vecAccepts;
    for (AcceptMap::const_iterator it = my_accepts.begin(); it != my_accepts.end(); ++it) {
        const CMPAccept& accept = it->second;
        const std::string& acceptCombo = it->first;
        std::string buyer = acceptCombo.substr((acceptCombo.find("+") + 1), (acceptCombo.size()-(acceptCombo.find("+") + 1)));
        std::string seller = acceptCombo.substr(0, acceptCombo.find("-")); // key is "seller-property+buyer"
        std::string dataStr = snapshotExtended ? GenerateSnapshotStateString(accept, seller, buyer)
                                       : GenerateConsensusString(accept, buyer);
        std::string sortKey = strprintf("%s-%s", accept.getHash().GetHex(), buyer);
        vecAccepts.emplace_back(sortKey, dataStr);
    }
    std::sort (vecAccepts.begin(), vecAccepts.end());
    for (std::vector<std::pair<std::string, std::string> >::iterator it = vecAccepts.begin(); it != vecAccepts.end(); ++it) {
        const std::string& dataStr = it->second;
        if (msc_debug_consensus_hash) PrintToLog("Adding DEx accept to consensus hash: %s\n", dataStr);
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    // MetaDEx trades - loop through the MetaDEx maps and add each open trade to the consensus hash (ordered by txid)
    // Placeholders: "txid|address|propertyidforsale|amountforsale|propertyiddesired|amountdesired|amountremaining"
    std::vector<std::pair<arith_uint256, std::string> > vecMetaDExTrades;
    for (md_PropertiesMap::const_iterator my_it = metadex.begin(); my_it != metadex.end(); ++my_it) {
        const md_PricesMap& prices = my_it->second;
        for (md_PricesMap::const_iterator it = prices.begin(); it != prices.end(); ++it) {
            const md_Set& indexes = it->second;
            for (md_Set::const_iterator it = indexes.begin(); it != indexes.end(); ++it) {
                const CMPMetaDEx& obj = *it;
                std::string dataStr = snapshotExtended ? GenerateSnapshotStateString(obj)
                                               : GenerateConsensusString(obj);
                vecMetaDExTrades.emplace_back(UintToArith256(obj.getHash()), dataStr);
            }
        }
    }
    std::sort (vecMetaDExTrades.begin(), vecMetaDExTrades.end());
    for (std::vector<std::pair<arith_uint256, std::string> >::iterator it = vecMetaDExTrades.begin(); it != vecMetaDExTrades.end(); ++it) {
        const std::string& dataStr = it->second;
        if (msc_debug_consensus_hash) PrintToLog("Adding MetaDEx trade data to consensus hash: %s\n", dataStr);
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    // Crowdsales - loop through open crowdsales and add to the consensus hash (ordered by property ID)
    // Note: the variables of the crowdsale (amount, bonus etc) are not part of the crowdsale map and not included here to
    // avoid additionalal loading of SP entries from the database
    // Placeholders: "propertyid|propertyiddesired|deadline|usertokens|issuertokens"
    std::vector<std::pair<uint32_t, std::string> > vecCrowds;
    for (CrowdMap::const_iterator it = my_crowds.begin(); it != my_crowds.end(); ++it) {
        const CMPCrowd& crowd = it->second;
        uint32_t propertyId = crowd.getPropertyId();
        std::string dataStr = snapshotExtended ? GenerateSnapshotStateString(crowd, it->first)
                                       : GenerateConsensusString(crowd);
        vecCrowds.emplace_back(propertyId, dataStr);
    }
    std::sort (vecCrowds.begin(), vecCrowds.end());
    for (std::vector<std::pair<uint32_t, std::string> >::iterator it = vecCrowds.begin(); it != vecCrowds.end(); ++it) {
        std::string dataStr = (*it).second;
        if (msc_debug_consensus_hash) PrintToLog("Adding Crowdsale entry to consensus hash: %s\n", dataStr);
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    // Properties - loop through each property and store the issuer (to capture state changes via change issuer transactions)
    // Note: we are loading every SP from the DB to check the issuer, if using consensus_hash_every_block debug option this
    //       will slow things down dramatically.  Not an issue to do it once every 10,000 blocks for checkpoint verification.
    // Placeholders: "propertyid|issueraddress"
    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        uint32_t startPropertyId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        for (uint32_t propertyId = startPropertyId; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
            CMPSPInfo::Entry sp;
            if (!pDbSpInfo->getSP(propertyId, sp)) {
                PrintToLog("Error loading property ID %d for consensus hashing, hash should not be trusted!\n");
                continue;
            }
            std::string dataStr = snapshotExtended ? GenerateSnapshotStateString(propertyId, sp)
                                           : GenerateConsensusString(propertyId, sp.issuer);
            if (msc_debug_consensus_hash) PrintToLog("Adding property to consensus hash: %s\n", dataStr);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
    }

    // Stage 7 (PEG-DESIGN.md §6.2, gated by FEATURE_PEGGED in the legacy
    // definition; always present in the snapshot definition, which is a
    // superset): flagged property bond & price state
    if (includePeg || snapshotExtended) {
        for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
            uint32_t startPropertyId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
            for (uint32_t propertyId = startPropertyId; propertyId < pDbSpInfo->peekNextSPID(ecosystem); propertyId++) {
                CMPSPInfo::Entry sp;
                if (!pDbSpInfo->getSP(propertyId, sp) || !sp.peg_flag) continue;
                std::string dataStr = GeneratePegPropertyConsensusString(propertyId, sp);
                if (msc_debug_consensus_hash) PrintToLog("Adding pegged property state to consensus hash: %s\n", dataStr);
                hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
            }
        }
        for (const auto& kv : g_peg_bond_tranches) {
            if (kv.second <= 0) continue;
            std::string dataStr = strprintf("T|%d|%s|%d", kv.first.first, kv.first.second, kv.second);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
        for (const auto& kv : g_peg_redeem_queue) {
            if (kv.second <= 0) continue;
            std::string dataStr = strprintf("R|%d|%d|%s|%d", kv.first.property_id, kv.first.epoch, kv.first.address, kv.second);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
        for (const auto& kv : g_peg_withdraw_queue) {
            if (kv.second.amount <= 0) continue;
            std::string dataStr = strprintf("W|%d|%s|%d|%d", kv.first.first, kv.first.second, kv.second.amount, kv.second.executable_block);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
        for (const auto& kv : g_peg_oracle_rounds) {
            if (kv.second.attestations.empty()) continue;
            std::string dataStr = strprintf("O|%d|%d|%d|%d", kv.first, kv.second.first_block, kv.second.wrote_slot1 ? 1 : 0, kv.second.wrote_slot2 ? 1 : 0);
            for (const auto& att : kv.second.attestations) {
                dataStr += strprintf("|%s:%d:%d", att.first, att.second.first, att.second.second);
            }
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
    }

    // Stage 8 (snapshot definition only) - globals: the Exodus
    // previous-amount state and the next property IDs for both
    // ecosystems, exactly as the globals payload persists them. A
    // forged next ID would give properties created after the cutover
    // different IDs than on a replayed node, so this record is
    // consensus-relevant even though no legacy stage samples it.
    if (snapshotExtended) {
        std::string dataStr = strprintf("G|%d|%d|%d",
                ::exodus_prev.load(),
                pDbSpInfo->peekNextSPID(1),
                pDbSpInfo->peekNextSPID(2));
        if (msc_debug_consensus_hash) PrintToLog("Adding globals data to snapshot state hash: %s\n", dataStr);
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    // extract the final result and return the hash
    uint256 consensusHash;
    hasher.Finalize(consensusHash.begin());
    if (msc_debug_consensus_hash) PrintToLog("Finished generation of consensus hash.  Result: %s\n", consensusHash.GetHex());

    return consensusHash;
}

uint256 GetConsensusHash()
{
    return ComputeConsensusHash(false /* snapshotExtended */);
}

uint256 GetSnapshotStateHash()
{
    return ComputeConsensusHash(true /* snapshotExtended */);
}

uint256 GetMetaDExHash(const uint32_t propertyId)
{
    CSHA256 hasher;

    LOCK(cs_tally);

    std::vector<std::pair<arith_uint256, std::string> > vecMetaDExTrades;
    for (md_PropertiesMap::const_iterator my_it = metadex.begin(); my_it != metadex.end(); ++my_it) {
        if (propertyId == 0 || propertyId == my_it->first) {
            const md_PricesMap& prices = my_it->second;
            for (md_PricesMap::const_iterator it = prices.begin(); it != prices.end(); ++it) {
                const md_Set& indexes = it->second;
                for (md_Set::const_iterator it = indexes.begin(); it != indexes.end(); ++it) {
                    const CMPMetaDEx& obj = *it;
                    std::string dataStr = GenerateConsensusString(obj);
                    vecMetaDExTrades.emplace_back(UintToArith256(obj.getHash()), dataStr);
                }
            }
        }
    }
    std::sort (vecMetaDExTrades.begin(), vecMetaDExTrades.end());
    for (std::vector<std::pair<arith_uint256, std::string> >::iterator it = vecMetaDExTrades.begin(); it != vecMetaDExTrades.end(); ++it) {
        const std::string& dataStr = it->second;
        hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
    }

    uint256 metadexHash;
    hasher.Finalize(metadexHash.begin());

    return metadexHash;
}

/** Obtains a hash of the balances for a specific property. */
uint256 GetBalancesHash(const uint32_t hashPropertyId)
{
    CSHA256 hasher;

    LOCK(cs_tally);

    std::map<std::string, CMPTally> tallyMapSorted;
    for (std::unordered_map<std::string, CMPTally>::iterator uoit = mp_tally_map.begin(); uoit != mp_tally_map.end(); ++uoit) {
        tallyMapSorted.emplace(uoit->first, uoit->second);
    }
    const bool includePeg = IsFeatureActivated(FEATURE_PEGGED, GetHeight());
    for (std::map<std::string, CMPTally>::iterator my_it = tallyMapSorted.begin(); my_it != tallyMapSorted.end(); ++my_it) {
        const std::string& address = my_it->first;
        CMPTally& tally = my_it->second;
        tally.init();
        uint32_t propertyId = 0;
        while (0 != (propertyId = (tally.next()))) {
            if (propertyId != hashPropertyId) continue;
            std::string dataStr = GenerateConsensusString(tally, address, propertyId, includePeg);
            if (dataStr.empty()) continue;
            if (msc_debug_consensus_hash) PrintToLog("Adding data to balances hash: %s\n", dataStr);
            hasher.Write((unsigned char*)dataStr.c_str(), dataStr.length());
        }
    }

    uint256 balancesHash;
    hasher.Finalize(balancesHash.begin());

    return balancesHash;
}

} // namespace mastercore
