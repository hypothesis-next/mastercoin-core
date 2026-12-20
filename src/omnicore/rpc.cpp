/**
 * @file rpc.cpp
 *
 * This file contains RPC calls for data retrieval.
 */

#include <omnicore/rpc.h>

#include <omnicore/activation.h>
#include <omnicore/consensushash.h>
#include <omnicore/convert.h>
#include <omnicore/dbfees.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/dbstolist.h>
#include <omnicore/dbtradelist.h>
#include <omnicore/dbtxlist.h>
#include <omnicore/dex.h>
#include <omnicore/errors.h>
#include <omnicore/exoduscrowdsale.h>
#include <omnicore/log.h>
#include <omnicore/mdex.h>
#include <omnicore/mempool.h>
#include <omnicore/notifications.h>
#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/peg.h>
#include <omnicore/rpcrequirements.h>
#include <omnicore/rpctxobject.h>
#include <omnicore/rpcvalues.h>
#include <omnicore/rules.h>
#include <omnicore/script.h>
#include <omnicore/snapshot.h>
#include <omnicore/sp.h>
#include <omnicore/sto.h>
#include <omnicore/tally.h>
#include <omnicore/dbaddress.h>
#include <omnicore/dbtransaction.h>
#include <omnicore/tx.h>
#include <omnicore/nftdb.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/version.h>
#include <omnicore/walletfetchtxs.h>
#include <omnicore/walletutils.h>

#include <validationinterface.h>

#include <consensus/amount.h>
#include <base58.h>
#include <chainparams.h>
#include <init.h>
#include <interfaces/wallet.h>
#include <node/context.h>
#include <key_io.h>
#include <validation.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/rpc/util.h>
#ifdef ENABLE_WALLET
#include <wallet/wallet.h>
using namespace wallet;
#endif

#include <univalue.h>

#include <stdint.h>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>

#include <boost/algorithm/string.hpp> // boost::split

using namespace mastercore;

#ifdef ENABLE_WALLET
extern std::pair<std::shared_ptr<CWallet>, std::unique_ptr<interfaces::Wallet>> GetWalletFromContextForJSONRPCRequest(const JSONRPCRequest& request);
#endif

/**
 * Throws a JSONRPCError, depending on error code.
 */
void PopulateFailure(int error)
{
    switch (error) {
        case MP_TX_NOT_FOUND:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No information available about transaction");
        case MP_TX_UNCONFIRMED:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unconfirmed transactions are not supported");
        case MP_BLOCK_NOT_IN_CHAIN:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not part of the active chain");
        case MP_CROWDSALE_WITHOUT_PROPERTY:
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Potential database corruption: \
                                                  \"Crowdsale Purchase\" without valid property identifier");
        case MP_INVALID_TX_IN_DB_FOUND:
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Potential database corruption: Invalid transaction found");
        case MP_TX_IS_NOT_OMNI_PROTOCOL:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No Omni Layer Protocol transaction");
        case MP_TXINDEX_STILL_SYNCING:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "No such mempool transaction. Blockchain transactions are still in the process of being indexed.");
        case MP_RPC_DECODE_INPUTS_MISSING:
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction inputs were not found. Please provide inputs explicitly (see help description) or fully synchronize node.");
        case MP_POPULATE_DEX_PURCHASE_FAILED:
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to populate DEx purchase details for transaction");

    }
    PrintToLog("%s(): unmapped transaction population failure code %d\n", __func__, error);
    throw JSONRPCError(RPC_INTERNAL_ERROR, "Generic transaction population failure");
}

/**
 * Lock isn't held, rpc method should do it on demand
 */
void EnsureNotProcessingBlock()
{
    while (IsProcessingBlock())
        std::this_thread::yield();
}

void PropertyToJSON(const CMPSPInfo::Entry& sProperty, UniValue& property_obj)
{
    property_obj.pushKV("name", sProperty.name);
    property_obj.pushKV("category", sProperty.category);
    property_obj.pushKV("subcategory", sProperty.subcategory);
    property_obj.pushKV("data", sProperty.data);
    property_obj.pushKV("url", sProperty.url);
    property_obj.pushKV("divisible", sProperty.isDivisible());
    property_obj.pushKV("issuer", TryEncodeOmniAddress(sProperty.issuer));
    property_obj.pushKV("delegate", TryEncodeOmniAddress(sProperty.delegate));
    property_obj.pushKV("creationtxid", sProperty.txid.GetHex());
    property_obj.pushKV("fixedissuance", sProperty.fixed);
    property_obj.pushKV("managedissuance", sProperty.manual);
    property_obj.pushKV("non-fungibletoken", sProperty.unique);
}

void MetaDexObjectToJSON(const CMPMetaDEx& obj, UniValue& metadex_obj)
{
    bool propertyIdForSaleIsDivisible = isPropertyDivisible(obj.getProperty());
    bool propertyIdDesiredIsDivisible = isPropertyDivisible(obj.getDesProperty());
    // add data to JSON object
    metadex_obj.pushKV("address", TryEncodeOmniAddress(obj.getAddr()));
    metadex_obj.pushKV("txid", obj.getHash().GetHex());
    if (obj.getAction() == 4) metadex_obj.pushKV("ecosystem", isTestEcosystemProperty(obj.getProperty()) ? "test" : "main");
    metadex_obj.pushKV("propertyidforsale", (uint64_t) obj.getProperty());
    metadex_obj.pushKV("propertyidforsaleisdivisible", propertyIdForSaleIsDivisible);
    metadex_obj.pushKV("amountforsale", FormatMP(obj.getProperty(), obj.getAmountForSale()));
    metadex_obj.pushKV("amountremaining", FormatMP(obj.getProperty(), obj.getAmountRemaining()));
    metadex_obj.pushKV("propertyiddesired", (uint64_t) obj.getDesProperty());
    metadex_obj.pushKV("propertyiddesiredisdivisible", propertyIdDesiredIsDivisible);
    metadex_obj.pushKV("amountdesired", FormatMP(obj.getDesProperty(), obj.getAmountDesired()));
    metadex_obj.pushKV("amounttofill", FormatMP(obj.getDesProperty(), obj.getAmountToFill()));
    metadex_obj.pushKV("action", (int) obj.getAction());
    metadex_obj.pushKV("block", obj.getBlock());
    if (auto blockIndex = GetActiveChain()[obj.getBlock()]) {
        metadex_obj.pushKV("blocktime", blockIndex->GetBlockTime());
    }
}

void MetaDexObjectsToJSON(std::vector<CMPMetaDEx>& vMetaDexObjs, UniValue& response)
{
    MetaDEx_compare compareByHeight;

    // sorts metadex objects based on block height and position in block
    std::sort (vMetaDexObjs.begin(), vMetaDexObjs.end(), compareByHeight);

    for (std::vector<CMPMetaDEx>::const_iterator it = vMetaDexObjs.begin(); it != vMetaDexObjs.end(); ++it) {
        UniValue metadex_obj(UniValue::VOBJ);
        MetaDexObjectToJSON(*it, metadex_obj);
        response.push_back(metadex_obj);
    }
}

bool BalanceToJSON(const std::string& address, uint32_t property, UniValue& balance_obj, bool divisible)
{
    // confirmed balance minus unconfirmed, spent amounts
    int64_t nAvailable = GetAvailableTokenBalance(address, property);
    int64_t nReserved = GetReservedTokenBalance(address, property);
    int64_t nFrozen = GetFrozenTokenBalance(address, property);
    int64_t nBondReserve = GetTokenBalance(address, property, BOND_RESERVE);
    int64_t nRedeemReserve = GetTokenBalance(address, property, REDEEM_RESERVE);

    if (divisible) {
        balance_obj.pushKV("balance", FormatDivisibleMP(nAvailable));
        balance_obj.pushKV("reserved", FormatDivisibleMP(nReserved));
        balance_obj.pushKV("frozen", FormatDivisibleMP(nFrozen));
        if (nBondReserve > 0) balance_obj.pushKV("bondreserve", FormatDivisibleMP(nBondReserve));
        if (nRedeemReserve > 0) balance_obj.pushKV("redeemreserve", FormatDivisibleMP(nRedeemReserve));
    } else {
        balance_obj.pushKV("balance", FormatIndivisibleMP(nAvailable));
        balance_obj.pushKV("reserved", FormatIndivisibleMP(nReserved));
        balance_obj.pushKV("frozen", FormatIndivisibleMP(nFrozen));
        if (nBondReserve > 0) balance_obj.pushKV("bondreserve", FormatIndivisibleMP(nBondReserve));
        if (nRedeemReserve > 0) balance_obj.pushKV("redeemreserve", FormatIndivisibleMP(nRedeemReserve));
    }

    return (nAvailable || nReserved || nFrozen || nBondReserve || nRedeemReserve);
}

// display the non-fungible tokens owned by an address for a property
UniValue omni_getnonfungibletokens(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getnonfungibletokens",
       "\nReturns the non-fungible tokens for a given address. Optional property ID filter.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "the address"},
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "the property identifier"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "propertyid", "property ID tokens belong to"},
                   {RPCResult::Type::ARR, "tokens", "",
                   {
                       {RPCResult::Type::OBJ, "", "",
                       {
                           {RPCResult::Type::NUM, "tokenstart", "the first token in this range"},
                           {RPCResult::Type::NUM, "tokenend", "the last token in this range"},
                           {RPCResult::Type::NUM, "amount", "the amount of tokens in the range"},
                       }}
                   }}
               }}
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getnonfungibletokens", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\" 1")
           + HelpExampleRpc("omni_getnonfungibletokens", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\", 1")
       }
    }.Check(request);

    EnsureNotProcessingBlock();
    if (!IsFeatureActivated(FEATURE_NFTS, GetHeight())) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "NFTs not activated");
    }

    std::string address = ParseAddress(request.params[0]);
    uint32_t propertyId{0};
    if (!request.params[1].isNull()) {
        propertyId = ParsePropertyId(request.params[1]);
        RequireExistingProperty(propertyId);
        RequireNonFungibleProperty(propertyId);
    }

    UniValue propertyRanges(UniValue::VARR);

    const auto uniqueRanges = pDbNFT->GetAddressNonFungibleTokens(propertyId, address);

    for (const auto& range : uniqueRanges) {
        UniValue property(UniValue::VOBJ);
        property.pushKV("propertyid", static_cast<uint64_t>(range.first));
        UniValue tokenRanges(UniValue::VARR);

        for (const auto& subRange : range.second) {
            UniValue tokenRange(UniValue::VOBJ);
            tokenRange.pushKV("tokenstart", subRange.first);
            tokenRange.pushKV("tokenend", subRange.second);
            int64_t amount = (subRange.second - subRange.first) + 1;
            tokenRange.pushKV("amount", amount);
            tokenRanges.push_back(tokenRange);
        }

        property.pushKV("tokens", tokenRanges);
        propertyRanges.push_back(property);
    }

    return propertyRanges;
}

// provides all data for a specific token
UniValue omni_getnonfungibletokendata(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getnonfungibletokendata",
       "\nReturns owner and all data set in a non-fungible token. If looking\n"
       "up a single token on tokenidstart can be specified only.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the property identifier"},
           {"tokenidstart", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "the first non-fungible token in range"},
           {"tokenidend", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "the last non-fungible token in range"},
       },
       RPCResult
           {RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR, "owner", "the Bitcoin address of the owner"},
                   {RPCResult::Type::STR, "grantdata", "contents of the grant data field"},
                   {RPCResult::Type::STR, "issuerdata", "contents of the issuer data field"},
                   {RPCResult::Type::STR, "holderdata", "contents of the holder data field"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getnonfungibletokendata", "1 10 20")
           + HelpExampleRpc("omni_getnonfungibletokendata", "1, 10, 20")
       }
    }.Check(request);

    EnsureNotProcessingBlock();
    if (!IsFeatureActivated(FEATURE_NFTS, GetHeight())) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "NFTs not activated");
    }

    uint32_t propertyId = ParsePropertyId(request.params[0]);

    RequireExistingProperty(propertyId);
    RequireNonFungibleProperty(propertyId);

    // Range empty, return null.
    auto range = pDbNFT->GetNonFungibleTokenRanges(propertyId);
    if (range.begin() == range.end()) {
        return NullUniValue;
    }

    // Get token range
    int64_t start{1};
    int64_t end = std::prev(range.end())->second.second;

    if (!request.params[1].isNull()) {
        start = request.params[1].getInt<int>();

        // Make sure start sane.
        if (start < 1) {
            start = 1;
        } else if (start > end) {
            start = end;
        }

        // Allow token start to return single token if end not provided
        if (request.params[2].isNull()) {
            end = start;
        }
    }

    if (!request.params[2].isNull()) {
        end = request.params[2].getInt<int>();

        // Make sure end sane.
        if (end < start) {
            end = start;
        } else if (end > std::prev(range.end())->second.second) {
            end = std::prev(range.end())->second.second;
        }
    }

    UniValue result(UniValue::VARR);
    for (; start <= end; ++start)
    {
        auto owner = pDbNFT->GetNonFungibleTokenValue(propertyId, start, NonFungibleStorage::RangeIndex);
        auto grantData = pDbNFT->GetNonFungibleTokenValue(propertyId, start, NonFungibleStorage::GrantData);
        auto issuerData = pDbNFT->GetNonFungibleTokenValue(propertyId, start, NonFungibleStorage::IssuerData);
        auto holderData = pDbNFT->GetNonFungibleTokenValue(propertyId, start, NonFungibleStorage::HolderData);

        UniValue rpcObj(UniValue::VOBJ);
        rpcObj.pushKV("index", start);
        rpcObj.pushKV("owner", TryEncodeOmniAddress(owner));
        rpcObj.pushKV("grantdata", grantData);
        rpcObj.pushKV("issuerdata", issuerData);
        rpcObj.pushKV("holderdata", holderData);
        result.push_back(rpcObj);
    }

    return result;
}

// displays all the ranges and their addresses for a property
UniValue omni_getnonfungibletokenranges(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getnonfungibletokenranges",
       "\nReturns the ranges and their addresses for a non-fungible token property.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the property identifier"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR, "address", "the address"},
                   {RPCResult::Type::NUM, "tokenstart", "the first token in this range"},
                   {RPCResult::Type::NUM, "tokenend", "the last token in this range"},
                   {RPCResult::Type::NUM, "amount", "the amount of tokens in the range"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getnonfungibletokenranges", "1")
           + HelpExampleRpc("omni_getnonfungibletokenranges", "1")
       }
    }.Check(request);

    EnsureNotProcessingBlock();
    if (!IsFeatureActivated(FEATURE_NFTS, GetHeight())) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "NFTs not activated");
    }

    uint32_t propertyId = ParsePropertyId(request.params[0]);

    RequireExistingProperty(propertyId);
    RequireNonFungibleProperty(propertyId);

    UniValue response(UniValue::VARR);

    std::vector<std::pair<std::string,std::pair<int64_t,int64_t> > > rangeMap = pDbNFT->GetNonFungibleTokenRanges(propertyId);

    for (std::vector<std::pair<std::string,std::pair<int64_t,int64_t> > >::iterator it = rangeMap.begin(); it!= rangeMap.end(); ++it) {
        std::pair<std::string,std::pair<int64_t,int64_t> > entry = *it;
        std::string address = entry.first;
        std::pair<int64_t,int64_t> range = entry.second;
        int64_t amount = (range.second - range.first) + 1;

        UniValue uniqueRangeObj(UniValue::VOBJ);
        uniqueRangeObj.pushKV("address", TryEncodeOmniAddress(address));
        uniqueRangeObj.pushKV("tokenstart", range.first);
        uniqueRangeObj.pushKV("tokenend", range.second);
        uniqueRangeObj.pushKV("amount", amount);

        response.push_back(uniqueRangeObj);
    }

    return response;
}

// Obtains details of a fee distribution
static UniValue omni_getfeedistribution(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getfeedistribution",
       "\nGet the details for a fee distribution.\n",
       {
           {"distributionid", RPCArg::Type::NUM, RPCArg::Optional::NO, "(number, required) the distribution to obtain details for"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "distributionid", "the distribution id"},
               {RPCResult::Type::NUM, "propertyid", "the property id of the distributed tokens"},
               {RPCResult::Type::NUM, "block", "the block the distribution occurred"},
               {RPCResult::Type::STR_AMOUNT, "amount", "the amount that was distributed"},
               {RPCResult::Type::ARR, "recipients", "a list of recipients",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::STR, "address", "the address of the recipient"},
                       {RPCResult::Type::STR_AMOUNT, "amount", "(string) the amount of fees received by the recipient"},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getfeedistribution", "1")
           + HelpExampleRpc("omni_getfeedistribution", "1")
       }
    }.Check(request);

    int id = request.params[0].getInt<int>();

    int block = 0;
    uint32_t propertyId = 0;
    int64_t total = 0;

    EnsureNotProcessingBlock();

    UniValue response(UniValue::VOBJ);
    bool found = pDbFeeHistory->GetDistributionData(id, &propertyId, &block, &total);
    if (!found) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Fee distribution ID does not exist");
    }
    response.pushKV("distributionid", id);
    response.pushKV("propertyid", (uint64_t)propertyId);
    response.pushKV("block", block);
    response.pushKV("amount", FormatMP(propertyId, total));
    UniValue recipients(UniValue::VARR);
    std::set<std::pair<std::string,int64_t> > sRecipients = pDbFeeHistory->GetFeeDistribution(id);
    if (!sRecipients.empty()) {
        for (std::set<std::pair<std::string,int64_t> >::iterator it = sRecipients.begin(); it != sRecipients.end(); it++) {
            std::string address = (*it).first;
            int64_t amount = (*it).second;
            UniValue recipient(UniValue::VOBJ);
            recipient.pushKV("address", TryEncodeOmniAddress(address));
            recipient.pushKV("amount", FormatMP(propertyId, amount));
            recipients.push_back(recipient);
        }
    }
    response.pushKV("recipients", recipients);
    return response;
}

// Obtains all fee distributions for a property
// TODO : Split off code to populate a fee distribution object into a separate function
static UniValue omni_getfeedistributions(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getfeedistributions",
       "\nGet the details of all fee distributions for a property.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the property id to retrieve distributions for"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
                {RPCResult::Type::OBJ, "", "",
                {
                     {RPCResult::Type::NUM, "distributionid", "the distribution id"},
                     {RPCResult::Type::NUM, "propertyid", "the property id of the distributed tokens"},
                     {RPCResult::Type::NUM, "block", "the block the distribution occurred"},
                     {RPCResult::Type::STR_AMOUNT, "amount", "the amount that was distributed"},
                     {RPCResult::Type::ARR, "recipients", "a list of recipients",
                     {
                         {RPCResult::Type::OBJ, "", "",
                         {
                             {RPCResult::Type::STR, "address", "the address of the recipient"},
                             {RPCResult::Type::STR_AMOUNT, "amount", "(string) the amount of fees received by the recipient"},
                         }},
                     }},
                }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getfeedistributions", "1")
           + HelpExampleRpc("omni_getfeedistributions", "1")
       }
    }.Check(request);

    EnsureNotProcessingBlock();
    uint32_t prop = ParsePropertyId(request.params[0]);
    RequireExistingProperty(prop);

    UniValue response(UniValue::VARR);

    std::set<int> sDistributions = pDbFeeHistory->GetDistributionsForProperty(prop);
    for (std::set<int>::iterator it = sDistributions.begin(); it != sDistributions.end(); it++) {
        int id = *it;
        int block = 0;
        uint32_t propertyId = 0;
        int64_t total = 0;
        UniValue responseObj(UniValue::VOBJ);
        bool found = pDbFeeHistory->GetDistributionData(id, &propertyId, &block, &total);
        if (!found) {
            PrintToLog("Fee History Error - Distribution data not found for distribution ID %d but it was included in GetDistributionsForProperty(prop %d)\n", id, prop);
            continue;
        }
        responseObj.pushKV("distributionid", id);
        responseObj.pushKV("propertyid", (uint64_t)propertyId);
        responseObj.pushKV("block", block);
        responseObj.pushKV("amount", FormatMP(propertyId, total));
        UniValue recipients(UniValue::VARR);
        std::set<std::pair<std::string,int64_t> > sRecipients = pDbFeeHistory->GetFeeDistribution(id);
        for (std::set<std::pair<std::string,int64_t> >::iterator it = sRecipients.begin(); it != sRecipients.end(); it++) {
            std::string address = (*it).first;
            int64_t amount = (*it).second;
            UniValue recipient(UniValue::VOBJ);
            recipient.pushKV("address", TryEncodeOmniAddress(address));
            recipient.pushKV("amount", FormatMP(propertyId, amount));
            recipients.push_back(recipient);
        }
        if (!recipients.empty()) {
            responseObj.pushKV("recipients", recipients);
        }
        response.push_back(responseObj);
    }
    return response;
}

// Obtains the trigger value for fee distribution for a/all properties
static UniValue omni_getfeetrigger(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getfeetrigger",
       "\nReturns the amount of fees required in the cache to trigger distribution.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "filter the results on this property id"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                    {RPCResult::Type::NUM, "propertyid", "the property id"},
                    {RPCResult::Type::STR_AMOUNT, "feetrigger", "the amount of fees required to trigger distribution"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getfeetrigger", "3")
           + HelpExampleRpc("omni_getfeetrigger", "3")
       }
    }.Check(request);

    uint32_t propertyId = 0;
    if (0 < request.params.size()) {
        propertyId = ParsePropertyId(request.params[0]);
    }

    EnsureNotProcessingBlock();
    if (propertyId > 0) {
        RequireExistingProperty(propertyId);
    }

    UniValue response(UniValue::VARR);

    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        uint32_t startPropertyId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        for (uint32_t itPropertyId = startPropertyId; itPropertyId < pDbSpInfo->peekNextSPID(ecosystem); itPropertyId++) {
            if (propertyId == 0 || propertyId == itPropertyId) {
                int64_t feeTrigger = pDbFeeCache->GetDistributionThreshold(itPropertyId);
                std::string strFeeTrigger = FormatMP(itPropertyId, feeTrigger);
                UniValue cacheObj(UniValue::VOBJ);
                cacheObj.pushKV("propertyid", (uint64_t)itPropertyId);
                cacheObj.pushKV("feetrigger", strFeeTrigger);
                response.push_back(cacheObj);
            }
        }
    }

    return response;
}

#ifdef ENABLE_WALLET
using namespace wallet;
#endif

// Provides the fee share the wallet (or specific address) will receive from fee distributions
#ifdef ENABLE_WALLET
static UniValue omni_getfeeshare(const JSONRPCRequest& request)
{
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);

    RPCHelpMan{"omni_getfeeshare",
       "\nReturns the percentage share of fees distribution applied to the wallet (default) or address (if supplied).\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "retrieve the fee share for the supplied address"},
           {"ecosystem", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "the ecosystem to check the fee share (1 for main ecosystem, 2 for test ecosystem)"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "address", "the property id"},
                   {RPCResult::Type::STR_AMOUNT, "feeshare", "the percentage of fees this address will receive based on current state"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getfeeshare", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\" 1")
           + HelpExampleRpc("omni_getfeeshare", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\", 1")
       }
    }.Check(request);

    std::string address;
    uint8_t ecosystem = 1;
    if (0 < request.params.size()) {
        if ("*" != request.params[0].get_str()) { //ParseAddressOrEmpty doesn't take wildcards
            address = ParseAddressOrEmpty(request.params[0]);
        } else {
            address = "*";
        }
    }
    if (1 < request.params.size()) {
        ecosystem = ParseEcosystem(request.params[1]);
    }

    UniValue response(UniValue::VARR);
    bool addObj = false;

    EnsureNotProcessingBlock();

    OwnerAddrType receiversSet;
    if (ecosystem == 1) {
        receiversSet = STO_GetReceivers("FEEDISTRIBUTION", OMNI_PROPERTY_MSC, COIN);
    } else {
        receiversSet = STO_GetReceivers("FEEDISTRIBUTION", OMNI_PROPERTY_TMSC, COIN);
    }

    for (OwnerAddrType::reverse_iterator it = receiversSet.rbegin(); it != receiversSet.rend(); ++it) {
        addObj = false;
        if (address.empty()) {
            if (IsMyAddress(it->second, pWallet.get())) {
                addObj = true;
            }
        } else if (address == it->second || address == "*") {
            addObj = true;
        }
        if (addObj) {
            UniValue feeShareObj(UniValue::VOBJ);
            // NOTE: using float here as this is a display value only which isn't an exact percentage and
            //       changes block to block (due to dev Omni) so high precision not required(?)
            double feeShare = (double(it->first) / double(COIN)) * (double)100;
            std::string strFeeShare = strprintf("%.4f", feeShare);
            strFeeShare += "%";
            feeShareObj.pushKV("address", TryEncodeOmniAddress(it->second));
            feeShareObj.pushKV("feeshare", strFeeShare);
            response.push_back(feeShareObj);
        }
    }

    return response;
}
#endif

// Provides the current values of the fee cache
static UniValue omni_getfeecache(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getfeecache",
       "\nReturns the amount of fees cached for distribution.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "filter the results on this property id"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "propertyid", "the property id"},
                   {RPCResult::Type::STR_AMOUNT, "cachedfees", "the amount of fees cached for this property"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getfeecache", "31")
           + HelpExampleRpc("omni_getfeecache", "31")
       }
    }.Check(request);

    uint32_t propertyId = 0;
    if (0 < request.params.size()) {
        propertyId = ParsePropertyId(request.params[0]);
    }

    EnsureNotProcessingBlock();

    if (propertyId > 0) {
        RequireExistingProperty(propertyId);
    }

    UniValue response(UniValue::VARR);

    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        uint32_t startPropertyId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        for (uint32_t itPropertyId = startPropertyId; itPropertyId < pDbSpInfo->peekNextSPID(ecosystem); itPropertyId++) {
            if (propertyId == 0 || propertyId == itPropertyId) {
                int64_t cachedFee = pDbFeeCache->GetCachedAmount(itPropertyId);
                if (cachedFee == 0) {
                    // filter empty results unless the call specifically requested this property
                    if (propertyId != itPropertyId) continue;
                }
                std::string strFee = FormatMP(itPropertyId, cachedFee);
                UniValue cacheObj(UniValue::VOBJ);
                cacheObj.pushKV("propertyid", (uint64_t)itPropertyId);
                cacheObj.pushKV("cachedfees", strFee);
                response.push_back(cacheObj);
            }
        }
    }

    return response;
}

// generate a list of seed blocks based on the data in LevelDB
static UniValue omni_getseedblocks(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getseedblocks",
       "\nReturns a list of blocks containing Omni transactions for use in seed block filtering.\n",
       {
           {"startblock", RPCArg::Type::NUM, RPCArg::Optional::NO, "the first block to look for Omni transactions (inclusive)"},
           {"endblock", RPCArg::Type::NUM, RPCArg::Optional::NO, "the last block to look for Omni transactions (inclusive)"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "a list of seed blocks",
           {
               {RPCResult::Type::NUM, "", "the block height of the seed block"},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getseedblocks", "290000 300000")
           + HelpExampleRpc("omni_getseedblocks", "290000, 300000")
       }
    }.Check(request);

    int startHeight = request.params[0].getInt<int>();
    int endHeight = request.params[1].getInt<int>();

    EnsureNotProcessingBlock();
    RequireHeightInChain(startHeight);
    RequireHeightInChain(endHeight);

    UniValue response(UniValue::VARR);
    std::set<int> setSeedBlocks = pDbTransactionList->GetSeedBlocks(startHeight, endHeight);
    for (std::set<int>::const_iterator it = setSeedBlocks.begin(); it != setSeedBlocks.end(); ++it) {
        response.push_back(*it);
    }

    return response;
}

// obtain the payload for a transaction
static UniValue omni_getpayload(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getpayload",
       "\nGet the payload for an Omni transaction.\n",
       {
           {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "the hash of the transaction to retrieve payload"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::STR, "payload", "the decoded Omni payload message"},
               {RPCResult::Type::NUM, "payloadsize", "the size of the payload"},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getpayload", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
           + HelpExampleRpc("omni_getpayload", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
       }
    }.Check(request);

    uint256 txid = ParseHashV(request.params[0], "txid");

    EnsureNotProcessingBlock();

    CTransactionRef tx;
    int blockHeight;
    if (!GetTransaction(txid, tx, blockHeight)) {
        PopulateFailure(MP_TX_NOT_FOUND);
    }

    CMPTransaction mp_obj;
    CCoinsViewCacheOnly view;
    int parseRC = ParseTransaction(view, *tx, blockHeight, 0, mp_obj, 0);
    if (parseRC < 0) PopulateFailure(MP_TX_IS_NOT_OMNI_PROTOCOL);

    UniValue payloadObj(UniValue::VOBJ);
    payloadObj.pushKV("payload", mp_obj.getPayload());
    payloadObj.pushKV("payloadsize", mp_obj.getPayloadSize());
    return payloadObj;
}

// determine whether to automatically commit transactions
#ifdef ENABLE_WALLET
static UniValue omni_setautocommit(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_setautocommit",
       "\nSets the global flag that determines whether transactions are automatically committed and broadcast.\n",
       {
           {"flag", RPCArg::Type::BOOL, RPCArg::Optional::NO, "the flag"},
       },
       RPCResult{
           RPCResult::Type::BOOL, "", "the updated flag status"
       },
       RPCExamples{
           HelpExampleCli("omni_setautocommit", "false")
           + HelpExampleRpc("omni_setautocommit", "false")
       }
    }.Check(request);

    autoCommit = request.params[0].get_bool();
    return autoCommit;
}
#endif

// display the tally map & the offer/accept list(s)
static UniValue mscrpc(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [pwallet, _] = GetWalletFromContextForJSONRPCRequest(request);
#endif

    RPCHelpMan{"mscrpc",
        "\nReturns the number of blocks in the longest block chain.\n",
        {},
        RPCResult{
            RPCResult::Type::NUM, "", "the current block count"
        },
        RPCExamples{
            HelpExampleCli("mscrpc", "")
            + HelpExampleRpc("mscrpc", "")
        }
    }.Check(request);

    int extra = 0, extra2 = 0, extra3 = 0;
    if (0 < request.params.size()) extra = atoi(request.params[0].get_str());
    if (1 < request.params.size()) extra2 = atoi(request.params[1].get_str());
    if (2 < request.params.size()) extra3 = atoi(request.params[2].get_str());

    PrintToConsole("%s(extra=%d,extra2=%d,extra3=%d)\n", __FUNCTION__, extra, extra2, extra3);

    bool bDivisible = isPropertyDivisible(extra2);

    // various extra tests
    switch (extra) {
        case 0:
        {
            LOCK(cs_tally);
            int64_t total = 0;
            // display all balances
            for (std::unordered_map<std::string, CMPTally>::iterator my_it = mp_tally_map.begin(); my_it != mp_tally_map.end(); ++my_it) {
                PrintToConsole("%34s => ", my_it->first);
                total += (my_it->second).print(extra2, bDivisible);
            }
            PrintToConsole("total for property %d  = %X is %s\n", extra2, extra2, FormatDivisibleMP(total));
            break;
        }
        case 1:
        {
            // display the whole CMPTxList (leveldb)
            pDbTransactionList->printAll();
            pDbTransactionList->printStats();
            break;
        }
        case 2:
        {
            // display smart properties
            pDbSpInfo->printAll();
            break;
        }
        case 3:
        {
            LOCK(cs_tally);
            uint32_t id = 0;
            // for each address display all currencies it holds
            for (std::unordered_map<std::string, CMPTally>::iterator my_it = mp_tally_map.begin(); my_it != mp_tally_map.end(); ++my_it) {
                PrintToConsole("%34s => ", my_it->first);
                (my_it->second).print(extra2);
                (my_it->second).init();
                while (0 != (id = (my_it->second).next())) {
                    PrintToConsole("Id: %u=0x%X ", id, id);
                }
                PrintToConsole("\n");
            }
            break;
        }
        case 4:
        {
            LOCK(cs_tally);
            for (CrowdMap::const_iterator it = my_crowds.begin(); it != my_crowds.end(); ++it) {
                (it->second).print(it->first);
            }
            break;
        }
        case 5:
        {
            PrintToConsole("isMPinBlockRange(%d,%d)=%s\n", extra2, extra3, pDbTransactionList->isMPinBlockRange(extra2, extra3) ? "YES" : "NO");
            break;
        }
        case 6:
        {
            LOCK(cs_tally);
            MetaDEx_debug_print(true, true);
            break;
        }
        case 7:
        {
            // display the whole CMPTradeList (leveldb)
            pDbTradeList->printAll();
            pDbTradeList->printStats();
            break;
        }
        case 8:
        {
            // display the STO receive list
            pDbStoList->printAll();
            pDbStoList->printStats();
            break;
        }
        case 9:
        {
            PrintToConsole("Locking cs_tally for %d milliseconds..\n", extra2);
            LOCK(cs_tally);
            UninterruptibleSleep(std::chrono::milliseconds{extra2});
            PrintToConsole("Unlocking cs_tally now\n");
            break;
        }
        case 10:
        {
            PrintToConsole("Locking cs_main for %d milliseconds..\n", extra2);
            LOCK(cs_main);
            UninterruptibleSleep(std::chrono::milliseconds{extra2});
            PrintToConsole("Unlocking cs_main now\n");
            break;
        }
#ifdef ENABLE_WALLET
        case 11:
        {
            PrintToConsole("Locking pwallet->cs_wallet for %d milliseconds..\n", extra2);
            LOCK(pwallet->cs_wallet);
            UninterruptibleSleep(std::chrono::milliseconds{extra2});
            PrintToConsole("Unlocking pwallet->cs_wallet now\n");
            break;
        }
#endif
        case 13:
        {
            // dump the non-fungible tokens database
            pDbNFT->printAll();
            pDbNFT->printStats();
            break;
        }
        case 14:
        {
            pDbFeeCache->printAll();
            pDbFeeCache->printStats();

            int64_t a = 1000;
            int64_t b = 1999;
            int64_t c = 2001;
            int64_t d = 20001;
            int64_t e = 19999;

            int64_t z = 2000;

            int64_t aa = a/z;
            int64_t bb = b/z;
            int64_t cc = c/z;
            int64_t dd = d/z;
            int64_t ee = e/z;

            PrintToConsole("%d / %d = %d\n",a,z,aa);
            PrintToConsole("%d / %d = %d\n",b,z,bb);
            PrintToConsole("%d / %d = %d\n",c,z,cc);
            PrintToConsole("%d / %d = %d\n",d,z,dd);
            PrintToConsole("%d / %d = %d\n",e,z,ee);

            break;
        }
        default:
            break;
    }

    return GetHeight();
}

// display an MP balance via RPC
static UniValue omni_getbalance(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getbalance",
       "\nReturns the token balance for a given address and property.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "the address"},
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, ""},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::STR_AMOUNT, "balance", "the available balance of the address"},
               {RPCResult::Type::STR_AMOUNT, "reserved", "the amount reserved by sell offers and accepts"},
               {RPCResult::Type::STR_AMOUNT, "frozen", "the amount frozen by the issuer (applies to managed properties only)"},
               {RPCResult::Type::STR_AMOUNT, "bondreserve", /*optional=*/true, "the amount locked as pegged-currency bond collateral (omitted if 0)"},
               {RPCResult::Type::STR_AMOUNT, "redeemreserve", /*optional=*/true, "the amount queued for pegged-currency epoch redemption (omitted if 0)"},
           },
       },
       RPCExamples{
           HelpExampleCli("omni_getbalance", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\" 1")
           + HelpExampleRpc("omni_getbalance", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\", 1")
       }
    }.Check(request);

    std::string address = ParseAddress(request.params[0]);
    uint32_t propertyId = ParsePropertyId(request.params[1]);

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    UniValue balanceObj(UniValue::VOBJ);
    BalanceToJSON(address, propertyId, balanceObj, isPropertyDivisible(propertyId));

    return balanceObj;
}

static UniValue omni_getallbalancesforid(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getallbalancesforid",
       "\nReturns a list of token balances for a given currency or property identifier.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the property identifier"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR, "address", "the address"},
                   {RPCResult::Type::STR_AMOUNT, "balance", "the available balance of the address"},
                   {RPCResult::Type::STR_AMOUNT, "reserved", "the amount reserved by sell offers and accepts"},
                   {RPCResult::Type::STR_AMOUNT, "frozen", "the amount frozen by the issuer (applies to managed properties only)"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getallbalancesforid", "1")
           + HelpExampleRpc("omni_getallbalancesforid", "1")
       }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    UniValue response(UniValue::VARR);
    bool isDivisible = isPropertyDivisible(propertyId); // we want to check this BEFORE the loop

    LOCK(cs_tally);
    for (std::unordered_map<std::string, CMPTally>::iterator it = mp_tally_map.begin(); it != mp_tally_map.end(); ++it) {
        uint32_t id = 0;
        bool includeAddress = false;
        std::string address = it->first;
        (it->second).init();
        while (0 != (id = (it->second).next())) {
            if (id == propertyId) {
                includeAddress = true;
                break;
            }
        }
        if (!includeAddress) {
            continue; // ignore this address, has never transacted in this propertyId
        }
        UniValue balanceObj(UniValue::VOBJ);
        balanceObj.pushKV("address", TryEncodeOmniAddress(address));
        bool nonEmptyBalance = BalanceToJSON(address, propertyId, balanceObj, isDivisible);

        if (nonEmptyBalance) {
            response.push_back(balanceObj);
        }
    }

    return response;
}

static UniValue omni_getallbalancesforaddress(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getallbalancesforaddress",
       "\nReturns a list of all token balances for a given address.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "the address"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "propertyid", "the property identifier"},
                   {RPCResult::Type::STR, "name", "the name of the property"},
                   {RPCResult::Type::STR_AMOUNT, "balance", "the available balance of the address"},
                   {RPCResult::Type::STR_AMOUNT, "reserved", "the amount reserved by sell offers and accepts"},
                   {RPCResult::Type::STR_AMOUNT, "frozen", "the amount frozen by the issuer (applies to managed properties only)"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getallbalancesforaddress", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\"")
           + HelpExampleRpc("omni_getallbalancesforaddress", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\"")
       }
    }.Check(request);

    std::string address = ParseAddress(request.params[0]);

    UniValue response(UniValue::VARR);

    LOCK(cs_tally);
    CMPTally* addressTally = getTally(address);

    if (nullptr == addressTally) { // addressTally object does not exist
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Address not found");
    }

    addressTally->init();

    uint32_t propertyId = 0;
    while (0 != (propertyId = addressTally->next())) {
        CMPSPInfo::Entry property;
        if (!pDbSpInfo->getSP(propertyId, property)) {
            continue;
        }

        UniValue balanceObj(UniValue::VOBJ);
        balanceObj.pushKV("propertyid", (uint64_t) propertyId);
        balanceObj.pushKV("name", property.name);

        bool nonEmptyBalance = BalanceToJSON(address, propertyId, balanceObj, property.isDivisible());

        if (nonEmptyBalance) {
            response.push_back(balanceObj);
        }
    }

    return response;
}

/** Returns all addresses that may be mine. */
static std::set<std::string> getWalletAddresses(const JSONRPCRequest& request, bool fIncludeWatchOnly)
{
#ifdef ENABLE_WALLET
    auto [pwallet, _] = GetWalletFromContextForJSONRPCRequest(request);
#endif

    std::set<std::string> result;

#ifdef ENABLE_WALLET
    LOCK(pwallet->cs_wallet);

    for(const auto& item : pwallet->m_address_book) {
        const CTxDestination& address = item.first;
        isminetype iIsMine = pwallet->IsMine(address);

        if (iIsMine == wallet::ISMINE_SPENDABLE || (fIncludeWatchOnly && iIsMine != wallet::ISMINE_NO)) {
            result.insert(EncodeDestination(address));
        }
    }
#endif

    return result;
}

#ifdef ENABLE_WALLET
static UniValue omni_getwalletbalances(const JSONRPCRequest& request)
{
    auto [pwallet, _] = GetWalletFromContextForJSONRPCRequest(request);

    RPCHelpMan{"omni_getwalletbalances",
       "\nReturns a list of the total token balances of the whole wallet.\n",
       {
           {"includewatchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"false"}, "include balances of watchonly addresses"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "propertyid", "the property identifier"},
                   {RPCResult::Type::STR, "name", "the name of the token"},
                   {RPCResult::Type::STR_AMOUNT, "balance", "the total available balance of the token"},
                   {RPCResult::Type::STR_AMOUNT, "reserved", "the total amount reserved by sell offers and accepts"},
                   {RPCResult::Type::STR_AMOUNT, "frozen", "the total amount frozen by the issuer (applies to managed properties only)"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getwalletbalances", "")
           + HelpExampleRpc("omni_getwalletbalances", "")
       }
    }.Check(request);

    bool fIncludeWatchOnly = false;
    if (request.params.size() > 0) {
        fIncludeWatchOnly = request.params[0].get_bool();
    }

    UniValue response(UniValue::VARR);

    if (!pwallet) {
        return response;
    }

    std::set<std::string> addresses = getWalletAddresses(request, fIncludeWatchOnly);
    std::map<uint32_t, std::tuple<int64_t, int64_t, int64_t>> balances;

    LOCK(cs_tally);
    for(const std::string& address : addresses) {
        CMPTally* addressTally = getTally(address);
        if (nullptr == addressTally) {
            continue; // address doesn't have tokens
        }

        uint32_t propertyId = 0;
        addressTally->init();

        while (0 != (propertyId = addressTally->next())) {
            int64_t nAvailable = GetAvailableTokenBalance(address, propertyId);
            int64_t nReserved = GetReservedTokenBalance(address, propertyId);
            int64_t nFrozen = GetFrozenTokenBalance(address, propertyId);

            if (!nAvailable && !nReserved && !nFrozen) {
                continue;
            }

            std::tuple<int64_t, int64_t, int64_t> currentBalance{0, 0, 0};
            if (balances.find(propertyId) != balances.end()) {
                currentBalance = balances[propertyId];
            }

            currentBalance = std::make_tuple(
                    std::get<0>(currentBalance) + nAvailable,
                    std::get<1>(currentBalance) + nReserved,
                    std::get<2>(currentBalance) + nFrozen
            );

            balances[propertyId] = currentBalance;
        }
    }

    for (auto const& item : balances) {
        uint32_t propertyId = item.first;
        std::tuple<int64_t, int64_t, int64_t> balance = item.second;

        CMPSPInfo::Entry property;
        if (!pDbSpInfo->getSP(propertyId, property)) {
            continue; // token wasn't found in the DB
        }

        int64_t nAvailable = std::get<0>(balance);
        int64_t nReserved = std::get<1>(balance);
        int64_t nFrozen = std::get<2>(balance);

        UniValue objBalance(UniValue::VOBJ);
        objBalance.pushKV("propertyid", (uint64_t) propertyId);
        objBalance.pushKV("name", property.name);

        if (property.isDivisible()) {
            objBalance.pushKV("balance", FormatDivisibleMP(nAvailable));
            objBalance.pushKV("reserved", FormatDivisibleMP(nReserved));
            objBalance.pushKV("frozen", FormatDivisibleMP(nFrozen));
        } else {
            objBalance.pushKV("balance", FormatIndivisibleMP(nAvailable));
            objBalance.pushKV("reserved", FormatIndivisibleMP(nReserved));
            objBalance.pushKV("frozen", FormatIndivisibleMP(nFrozen));
        }

        response.push_back(objBalance);
    }

    return response;
}

static UniValue omni_getwalletaddressbalances(const JSONRPCRequest& request)
{

    auto [pwallet, _] = GetWalletFromContextForJSONRPCRequest(request);

    RPCHelpMan{"omni_getwalletaddressbalances",
       "\nReturns a list of all token balances for every wallet address.\n",
       {
           {"includewatchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"false"}, "include balances of watchonly addresses"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR, "address", "the address linked to the following balances"},
                   {RPCResult::Type::NUM, "block", "the index of the last processed block, i.e. the block the balances are as of"},
                   {RPCResult::Type::ARR, "balances", "",
                   {
                       {RPCResult::Type::OBJ, "", "",
                       {
                           {RPCResult::Type::NUM, "propertyid", "the property identifier"},
                           {RPCResult::Type::STR, "name", "the name of the token"},
                           {RPCResult::Type::STR_AMOUNT, "balance", "the available balance of the token"},
                           {RPCResult::Type::STR_AMOUNT, "reserved", "the amount reserved by sell offers and accepts"},
                           {RPCResult::Type::STR_AMOUNT, "frozen", "the amount frozen by the issuer (applies to managed properties only)"},
                       }},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getwalletaddressbalances", "")
           + HelpExampleRpc("omni_getwalletaddressbalances", "")
       }
    }.Check(request);

    bool fIncludeWatchOnly = false;
    if (request.params.size() > 0) {
        fIncludeWatchOnly = request.params[0].get_bool();
    }

    UniValue response(UniValue::VARR);

    if (!pwallet) {
        return response;
    }

    std::set<std::string> addresses = getWalletAddresses(request, fIncludeWatchOnly);

    // The balances below reflect the state as of the last processed block
    const int blockHeight = GetHeight();

    LOCK(cs_tally);
    for(const std::string& address : addresses) {
        CMPTally* addressTally = getTally(address);
        if (nullptr == addressTally) {
            continue; // address doesn't have tokens
        }

        UniValue arrBalances(UniValue::VARR);
        uint32_t propertyId = 0;
        addressTally->init();

        while (0 != (propertyId = addressTally->next())) {
            CMPSPInfo::Entry property;
            if (!pDbSpInfo->getSP(propertyId, property)) {
                continue; // token wasn't found in the DB
            }

            UniValue objBalance(UniValue::VOBJ);
            objBalance.pushKV("propertyid", (uint64_t) propertyId);
            objBalance.pushKV("name", property.name);

            bool nonEmptyBalance = BalanceToJSON(address, propertyId, objBalance, property.isDivisible());

            if (nonEmptyBalance) {
                arrBalances.push_back(objBalance);
            }
        }

        if (arrBalances.size() > 0) {
            UniValue objEntry(UniValue::VOBJ);
            objEntry.pushKV("address", TryEncodeOmniAddress(address));
            objEntry.pushKV("block", blockHeight);
            objEntry.pushKV("balances", arrBalances);
            response.push_back(objEntry);
        }
    }

    return response;
}
#endif

static UniValue omni_getproperty(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getproperty",
       "\nReturns details for about the tokens or smart property to lookup.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the identifier of the tokens or property"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "propertyid", "the property identifier"},
               {RPCResult::Type::STR, "name", "the name of the token"},
               {RPCResult::Type::STR, "category", "the category used for the tokens"},
               {RPCResult::Type::STR, "subcategory", "the subcategory used for the tokens"},
               {RPCResult::Type::STR, "data", "additional information or a description"},
               {RPCResult::Type::STR, "url", "a URI, for example pointing to a website"},
               {RPCResult::Type::BOOL, "divisible", "whether the tokens are divisible"},
               {RPCResult::Type::STR, "issuer", "the Bitcoin address of the issuer on record"},
               {RPCResult::Type::STR, "delegate", "the Bitcoin address of the issuance delegate, if there is one"},
               {RPCResult::Type::STR_HEX, "creationtxid", "the hex-encoded creation transaction hash"},
               {RPCResult::Type::BOOL, "fixedissuance", "whether the token supply is fixed"},
               {RPCResult::Type::BOOL, "managedissuance", "whether the token supply is managed"},
               {RPCResult::Type::BOOL, "non-fungibletoken", "whether the property contains non-fungible tokens"},
               {RPCResult::Type::BOOL, "freezingenabled", "whether freezing is enabled for the property (managed properties only)"},
               {RPCResult::Type::STR_AMOUNT, "totaltokens", "the total number of tokens in existence"},
           },
       },
       RPCExamples{
           HelpExampleCli("omni_getproperty", "3")
           + HelpExampleRpc("omni_getproperty", "3")
       }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    CMPSPInfo::Entry sp;
    if (!pDbSpInfo->getSP(propertyId, sp)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property identifier does not exist");
    }
    int64_t nTotalTokens = getTotalTokens(propertyId);
    std::string strTotalTokens = FormatMP(propertyId, nTotalTokens);

    UniValue response(UniValue::VOBJ);
    response.pushKV("propertyid", (uint64_t) propertyId);
    PropertyToJSON(sp, response); // name, category, subcategory, ...

    if (sp.manual) {
        int currentBlock = GetHeight();
        LOCK(cs_tally);
        response.pushKV("freezingenabled", isFreezingEnabled(propertyId, currentBlock));
    }
    response.pushKV("totaltokens", strTotalTokens);

    return response;
}

static UniValue omni_listproperties(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_listproperties",
       "\nLists all tokens or smart properties. To get the total number of tokens, please use omni_getproperty.\n",
       {},
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                    {RPCResult::Type::NUM, "propertyid", "the identifier of the tokens"},
                    {RPCResult::Type::STR, "name", "the name of the tokens"},
                    {RPCResult::Type::STR, "category", "the category used for the tokens"},
                    {RPCResult::Type::STR, "subcategory", "the subcategory used for the tokens"},
                    {RPCResult::Type::STR, "data", "additional information or a description"},
                    {RPCResult::Type::STR, "url", "a URI, for example pointing to a website"},
                    {RPCResult::Type::BOOL, "divisible", "whether the tokens are divisible"},
                    {RPCResult::Type::STR, "issuer", "the Bitcoin address of the issuer on record"},
                    {RPCResult::Type::STR_HEX, "creationtxid", "the hex-encoded creation transaction hash"},
                    {RPCResult::Type::BOOL, "fixedissuance", "whether the token supply is fixed"},
                    {RPCResult::Type::BOOL, "managedissuance", "whether the token supply is managed"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_listproperties", "")
           + HelpExampleRpc("omni_listproperties", "")
       }
    }.Check(request);

    EnsureNotProcessingBlock();

    UniValue response(UniValue::VARR);
    for (uint8_t ecosystem = 1; ecosystem <= 2; ecosystem++) {
        uint32_t propertyId = (ecosystem == 1) ? 1 : TEST_ECO_PROPERTY_1;
        auto nextSPID = pDbSpInfo->peekNextSPID(ecosystem);
        for (; propertyId < nextSPID; propertyId++) {
            CMPSPInfo::Entry sp;
            if (pDbSpInfo->getSP(propertyId, sp)) {
                UniValue propertyObj(UniValue::VOBJ);
                propertyObj.pushKV("propertyid", (uint64_t) propertyId);
                PropertyToJSON(sp, propertyObj); // name, category, subcategory, ...
                response.push_back(propertyObj);
            }
        }
    }
    return response;
}

//! Purchases of the initial OMNI crowdsale, so the blocks are only read once
static ExodusCrowdsaleCache exodusCrowdsaleCache([](CBlock& block, const CBlockIndex* pBlockIndex) {
    return node::ReadBlockFromDisk(block, pBlockIndex, Params().GetConsensus());
});

/**
 * Serves omni_getcrowdsale for the initial OMNI crowdsale (property 1, and
 * property 2 as its test ecosystem mirror).
 *
 * The Exodus crowdsale predates the crowdsale machinery: purchases were
 * credited by TXExodusFundraiser() during block processing, and the two
 * properties are implied entries without a creation transaction or a stored
 * participation database, so the regular crowdsale path cannot serve them.
 * The fundraiser parameters are taken from the consensus parameters, and
 * the participations are reconstructed by scanning the Exodus block range
 * and re-evaluating the fundraiser's crediting rule for every transaction
 * paying the Exodus crowdsale address (see #1277). The result of the scan
 * is cached, see ExodusCrowdsaleCache.
 */
static UniValue GetExodusCrowdsaleInfo(uint32_t propertyId, bool showVerbose)
{
    const CConsensusParams& params = ConsensusParams();

    CMPSPInfo::Entry sp;
    if (!pDbSpInfo->getSP(propertyId, sp)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property identifier does not exist");
    }

    const auto crowdsale = exodusCrowdsaleCache.Get(GetActiveChain(), params, showVerbose);
    if (!crowdsale) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to read block from disk");
    }

    int64_t startTime = 0;
    if (auto blockIndex = GetActiveChain()[std::max(params.GENESIS_BLOCK, 0)]) {
        startTime = blockIndex->GetBlockTime();
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("propertyid", static_cast<uint64_t>(propertyId));
    response.pushKV("name", sp.name);
    response.pushKV("active", false);
    response.pushKV("issuer", TryEncodeOmniAddress(sp.issuer));
    response.pushKV("propertyiddesired", static_cast<uint64_t>(0)); // Bitcoin
    response.pushKV("tokensperunit", FormatMP(propertyId, params.exodusReward * COIN));
    response.pushKV("earlybonus", static_cast<int64_t>(params.exodusBonusPerWeek * 100));
    response.pushKV("percenttoissuer", static_cast<uint64_t>(0));
    response.pushKV("starttime", startTime);
    response.pushKV("deadline", static_cast<int64_t>(params.exodusDeadline));
    response.pushKV("amountraised", FormatDivisibleMP(crowdsale->amountRaised));
    response.pushKV("tokensissued", FormatMP(propertyId, crowdsale->tokensIssued));
    response.pushKV("issuerbonustokens", FormatMP(propertyId, 0));
    response.pushKV("addedissuertokens", FormatMP(propertyId, 0));
    response.pushKV("closedearly", false);
    response.pushKV("maxtokens", false);

    if (showVerbose) {
        UniValue participanttxs(UniValue::VARR);
        for (const ExodusParticipation& participation : crowdsale->participations) {
            // the sender is the owner of the first input, mirroring the
            // sender identification of the transaction parser
            std::string strSender;
            CTransactionRef txPrev;
            int blockPrev;
            const COutPoint& prevout = participation.firstInput;
            if (GetTransaction(prevout.hash, txPrev, blockPrev) && prevout.n < txPrev->vout.size()) {
                CTxDestination destPrev;
                if (ExtractDestination(txPrev->vout[prevout.n].scriptPubKey, destPrev)) {
                    strSender = EncodeDestination(destPrev);
                }
            }

            UniValue participanttx(UniValue::VOBJ);
            participanttx.pushKV("txid", participation.txid.GetHex());
            participanttx.pushKV("amountsent", FormatDivisibleMP(participation.amountInvested));
            participanttx.pushKV("participanttokens", FormatMP(propertyId, participation.amountGenerated));
            participanttx.pushKV("issuertokens", FormatMP(propertyId, 0));
            participanttx.pushKV("sendingaddress", strSender);
            participanttx.pushKV("block", participation.block);
            participanttx.pushKV("blocktime", participation.blockTime);
            participanttxs.push_back(participanttx);
        }
        response.pushKV("participanttransactions", participanttxs);
    }

    return response;
}

static UniValue omni_getcrowdsale(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getcrowdsale",
       "\nReturns information about a crowdsale.\n"
       "\nFor the initial OMNI crowdsale (property 1, and property 2 as its test\n"
       "ecosystem mirror), which predates the crowdsale machinery, the fundraiser\n"
       "parameters are reported from the consensus parameters and the participant\n"
       "transactions are reconstructed from the Exodus block range; their entries\n"
       "additionally contain \"sendingaddress\", \"block\" and \"blocktime\".\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the identifier of the crowdsale"},
           {"verbose", RPCArg::Type::BOOL, RPCArg::DefaultHint{"false"}, "list crowdsale participants"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "propertyid", "the identifier of the crowdsale"},
               {RPCResult::Type::STR, "name", "the name of the tokens issued via the crowdsale"},
               {RPCResult::Type::BOOL, "active", "whether the crowdsale is still active"},
               {RPCResult::Type::STR, "issuer", "the Bitcoin address of the issuer on record"},
               {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens eligible to participate in the crowdsale"},
               {RPCResult::Type::STR_AMOUNT, "tokensperunit", "the amount of tokens granted per unit invested in the crowdsale"},
               {RPCResult::Type::NUM, "earlybonus", "an early bird bonus for participants in percent per week"},
               {RPCResult::Type::NUM, "percenttoissuer", "a percentage of tokens that will be granted to the issuer"},
               {RPCResult::Type::NUM, "starttime", "the start time of the of the crowdsale as Unix timestamp"},
               {RPCResult::Type::NUM, "deadline", "the deadline of the crowdsale as Unix timestamp"},
               {RPCResult::Type::STR_AMOUNT, "amountraised", "the amount of tokens invested by participants"},
               {RPCResult::Type::STR_AMOUNT, "tokensissued", "the total number of tokens issued via the crowdsale"},
               {RPCResult::Type::STR_AMOUNT, "issuerbonustokens", "the amount of tokens granted to the issuer as bonus"},
               {RPCResult::Type::STR_AMOUNT, "addedissuertokens", "the amount of issuer bonus tokens not yet emitted"},
               {RPCResult::Type::BOOL, "closedearly", "whether the crowdsale ended early (if not active)"},
               {RPCResult::Type::BOOL, "maxtokens", "whether the crowdsale ended early due to reaching the limit of max. issuable tokens (if not active)"},
               {RPCResult::Type::NUM, "endedtime", "the time when the crowdsale ended (if closed early)"},
               {RPCResult::Type::STR_HEX, "closetx", "the hex-encoded hash of the transaction that closed the crowdsale (if closed manually)"},
               {RPCResult::Type::ARR, "participanttransactions", "",
               {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of participation transaction"},
                        {RPCResult::Type::STR_AMOUNT, "amountsent", "the amount of tokens invested by the participant"},
                        {RPCResult::Type::STR_AMOUNT, "participanttokens", "the tokens granted to the participant"},
                        {RPCResult::Type::STR_AMOUNT, "issuertokens",  "the tokens granted to the issuer as bonus"},
                        {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the participant (only for the initial OMNI crowdsale)"},
                        {RPCResult::Type::NUM, "block", "the block height of the participation transaction (only for the initial OMNI crowdsale)"},
                        {RPCResult::Type::NUM, "blocktime", "the block time of the participation transaction (only for the initial OMNI crowdsale)"},
                   }},
               }},
           },
       },
       RPCExamples{
           HelpExampleCli("omni_getcrowdsale", "3 true")
           + HelpExampleRpc("omni_getcrowdsale", "3, true")
       }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);
    bool showVerbose = (request.params.size() > 1) ? request.params[1].get_bool() : false;

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    // The initial OMNI crowdsale (properties 1 and 2) has no crowdsale entry
    // with a creation transaction or stored participations; serve it from the
    // Exodus fundraiser data instead (see #1277)
    if (propertyId == OMNI_PROPERTY_MSC || propertyId == OMNI_PROPERTY_TMSC) {
        return GetExodusCrowdsaleInfo(propertyId, showVerbose);
    }

    RequireCrowdsale(propertyId);

    CMPSPInfo::Entry sp;
    if (!pDbSpInfo->getSP(propertyId, sp)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property identifier does not exist");
    }

    const uint256& creationHash = sp.txid;

    CTransactionRef tx;
    int blockHeight;
    if (!GetTransaction(creationHash, tx, blockHeight)) {
        PopulateFailure(MP_TX_NOT_FOUND);
    }

    UniValue response(UniValue::VOBJ);
    bool active = isCrowdsaleActive(propertyId);
    std::map<uint256, std::vector<int64_t> > database;

    if (active) {
        bool crowdFound = false;

        LOCK(cs_tally);
        for (CrowdMap::const_iterator it = my_crowds.begin(); it != my_crowds.end(); ++it) {
            const CMPCrowd& crowd = it->second;
            if (propertyId == crowd.getPropertyId()) {
                crowdFound = true;
                database = crowd.getDatabase();
            }
        }
        if (!crowdFound) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Crowdsale is flagged active but cannot be retrieved");
        }
    } else {
        database = sp.historicalData;
    }

    int64_t tokensIssued = getTotalTokens(propertyId);
    const std::string& txidClosed = sp.txid_close.GetHex();

    int64_t startTime = 0;
    if (auto blockIndex = GetActiveChain()[blockHeight]) {
        startTime = blockIndex->GetBlockTime();
    }

    // note the database is already deserialized here and there is minimal performance penalty to iterate recipients to calculate amountRaised
    int64_t amountRaised = 0;
    int64_t amountIssuerTokens = 0;
    uint16_t propertyIdType = isPropertyDivisible(propertyId) ? MSC_PROPERTY_TYPE_DIVISIBLE : MSC_PROPERTY_TYPE_INDIVISIBLE;
    uint16_t desiredIdType = isPropertyDivisible(sp.property_desired) ? MSC_PROPERTY_TYPE_DIVISIBLE : MSC_PROPERTY_TYPE_INDIVISIBLE;
    std::map<std::string, UniValue> sortMap;
    for (std::map<uint256, std::vector<int64_t> >::const_iterator it = database.begin(); it != database.end(); it++) {
        UniValue participanttx(UniValue::VOBJ);
        std::string txid = it->first.GetHex();
        amountRaised += it->second.at(0);
        amountIssuerTokens += it->second.at(3);
        participanttx.pushKV("txid", txid);
        participanttx.pushKV("amountsent", FormatByType(it->second.at(0), desiredIdType));
        participanttx.pushKV("participanttokens", FormatByType(it->second.at(2), propertyIdType));
        participanttx.pushKV("issuertokens", FormatByType(it->second.at(3), propertyIdType));
        std::string sortKey = strprintf("%d-%s", it->second.at(1), txid);
        sortMap.insert(std::make_pair(sortKey, participanttx));
    }

    response.pushKV("propertyid", (uint64_t) propertyId);
    response.pushKV("name", sp.name);
    response.pushKV("active", active);
    response.pushKV("issuer", TryEncodeOmniAddress(sp.issuer));
    response.pushKV("propertyiddesired", (uint64_t) sp.property_desired);
    response.pushKV("tokensperunit", FormatMP(propertyId, sp.num_tokens));
    response.pushKV("earlybonus", sp.early_bird);
    response.pushKV("percenttoissuer", sp.percentage);
    response.pushKV("starttime", startTime);
    response.pushKV("deadline", sp.deadline);
    response.pushKV("amountraised", FormatMP(sp.property_desired, amountRaised));
    response.pushKV("tokensissued", FormatMP(propertyId, tokensIssued));
    response.pushKV("issuerbonustokens", FormatMP(propertyId, amountIssuerTokens));
    response.pushKV("addedissuertokens", FormatMP(propertyId, sp.missedTokens));

    // TODO: return fields every time?
    if (!active) response.pushKV("closedearly", sp.close_early);
    if (!active) response.pushKV("maxtokens", sp.max_tokens);
    if (sp.close_early) response.pushKV("endedtime", sp.timeclosed);
    if (sp.close_early && !sp.max_tokens) response.pushKV("closetx", txidClosed);

    if (showVerbose) {
        UniValue participanttxs(UniValue::VARR);
        for (std::map<std::string, UniValue>::iterator it = sortMap.begin(); it != sortMap.end(); ++it) {
            participanttxs.push_back(it->second);
        }
        response.pushKV("participanttransactions", participanttxs);
    }

    return response;
}

static UniValue omni_getactivecrowdsales(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getactivecrowdsales",
       "\nLists currently active crowdsales.\n",
       {},
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "propertyid", "the identifier of the crowdsale"},
                   {RPCResult::Type::STR, "name", "the name of the tokens issued via the crowdsale"},
                   {RPCResult::Type::STR, "issuer", "the Bitcoin address of the issuer on record"},
                   {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens eligible to participate in the crowdsale"},
                   {RPCResult::Type::STR_AMOUNT, "tokensperunit", "the amount of tokens granted per unit invested in the crowdsale"},
                   {RPCResult::Type::NUM, "earlybonus", "an early bird bonus for participants in percent per week"},
                   {RPCResult::Type::NUM, "percenttoissuer", "a percentage of tokens that will be granted to the issuer"},
                   {RPCResult::Type::NUM, "starttime", "the start time of the of the crowdsale as Unix timestamp"},
                   {RPCResult::Type::NUM, "deadline", "the deadline of the crowdsale as Unix timestamp"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getactivecrowdsales", "")
           + HelpExampleRpc("omni_getactivecrowdsales", "")
       }
    }.Check(request);

    UniValue response(UniValue::VARR);

    LOCK(cs_tally);
    for (CrowdMap::const_iterator it = my_crowds.begin(); it != my_crowds.end(); ++it) {
        const CMPCrowd& crowd = it->second;
        uint32_t propertyId = crowd.getPropertyId();

        CMPSPInfo::Entry sp;
        if (!pDbSpInfo->getSP(propertyId, sp)) {
            continue;
        }

        const uint256& creationHash = sp.txid;

        CTransactionRef tx;
        int blockHeight;
        if (!GetTransaction(creationHash, tx, blockHeight)) {
            PopulateFailure(MP_TX_NOT_FOUND);
        }

        int64_t startTime = 0;
        if (auto blockIndex = GetActiveChain()[blockHeight]) {
            startTime = blockIndex->GetBlockTime();
        }

        UniValue responseObj(UniValue::VOBJ);
        responseObj.pushKV("propertyid", (uint64_t) propertyId);
        responseObj.pushKV("name", sp.name);
        responseObj.pushKV("issuer", TryEncodeOmniAddress(sp.issuer));
        responseObj.pushKV("propertyiddesired", (uint64_t) sp.property_desired);
        responseObj.pushKV("tokensperunit", FormatMP(propertyId, sp.num_tokens));
        responseObj.pushKV("earlybonus", sp.early_bird);
        responseObj.pushKV("percenttoissuer", sp.percentage);
        responseObj.pushKV("starttime", startTime);
        responseObj.pushKV("deadline", sp.deadline);
        response.push_back(responseObj);
    }

    return response;
}

static UniValue omni_getgrants(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getgrants",
       "\nReturns information about granted and revoked units of managed tokens.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the identifier of the managed tokens to lookup"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "propertyid", "the identifier of the managed tokens"},
               {RPCResult::Type::STR, "name", "the name of the tokens"},
               {RPCResult::Type::STR, "issuer", "the Bitcoin address of the issuer on record"},
               {RPCResult::Type::STR_HEX, "creationtxid", "the hex-encoded creation transaction hash"},
               {RPCResult::Type::STR_AMOUNT, "totaltokens", "the total number of tokens in existence"},
               {RPCResult::Type::ARR, "issuances", "",
               {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction that granted tokens"},
                        {RPCResult::Type::STR_AMOUNT, "grant", "the number of tokens granted by this transaction"},
                    }},
                    {RPCResult::Type::OBJ, "", "",
                    {
                         {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction that revoked tokens"},
                         {RPCResult::Type::STR_AMOUNT, "grant", "the number of tokens revoked by this transaction"},
                    }},
               }},
           },
       },
       RPCExamples{
           HelpExampleCli("omni_getgrants", "31")
           + HelpExampleRpc("omni_getgrants", "31")
       }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);
    RequireManagedProperty(propertyId);

    CMPSPInfo::Entry sp;
    if (false == pDbSpInfo->getSP(propertyId, sp)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property identifier does not exist");
    }
    UniValue response(UniValue::VOBJ);
    const uint256& creationHash = sp.txid;
    int64_t totalTokens = getTotalTokens(propertyId);

    // TODO: sort by height?

    UniValue issuancetxs(UniValue::VARR);
    std::map<uint256, std::vector<int64_t> >::const_iterator it;
    for (it = sp.historicalData.begin(); it != sp.historicalData.end(); it++) {
        const std::string& txid = it->first.GetHex();
        int64_t grantedTokens = it->second.at(0);
        int64_t revokedTokens = it->second.at(1);

        if (grantedTokens > 0) {
            UniValue granttx(UniValue::VOBJ);
            granttx.pushKV("txid", txid);
            granttx.pushKV("grant", FormatMP(propertyId, grantedTokens));
            issuancetxs.push_back(granttx);
        }

        if (revokedTokens > 0) {
            UniValue revoketx(UniValue::VOBJ);
            revoketx.pushKV("txid", txid);
            revoketx.pushKV("revoke", FormatMP(propertyId, revokedTokens));
            issuancetxs.push_back(revoketx);
        }
    }

    response.pushKV("propertyid", (uint64_t) propertyId);
    response.pushKV("name", sp.name);
    response.pushKV("issuer", TryEncodeOmniAddress(sp.issuer));
    response.pushKV("creationtxid", creationHash.GetHex());
    response.pushKV("totaltokens", FormatMP(propertyId, totalTokens));
    response.pushKV("issuances", issuancetxs);

    return response;
}

static UniValue omni_getorderbook(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getorderbook",
       "\nList active offers on the distributed token exchange.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "filter orders by property identifier for sale"},
           {"propertyiddesired", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "filter orders by property identifier desired"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                    {RPCResult::Type::STR, "address", "the Bitcoin address of the trader"},
                    {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction of the order"},
                    {RPCResult::Type::STR, "ecosystem", "the ecosytem in which the order was made (if \"cancel-ecosystem\")"},
                    {RPCResult::Type::NUM, "propertyidforsale", "the identifier of the tokens put up for sale"},
                    {RPCResult::Type::BOOL, "propertyidforsaleisdivisible", "whether the tokens for sale are divisible"},
                    {RPCResult::Type::STR_AMOUNT, "amountforsale", "the amount of tokens initially offered"},
                    {RPCResult::Type::STR_AMOUNT, "amountremaining", "the amount of tokens still up for sale"},
                    {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens desired in exchange"},
                    {RPCResult::Type::BOOL, "propertyiddesiredisdivisible", "whether the desired tokens are divisible"},
                    {RPCResult::Type::STR_AMOUNT, "amountdesired", "the amount of tokens initially desired"},
                    {RPCResult::Type::STR_AMOUNT, "amounttofill", "the amount of tokens still needed to fill the offer completely"},
                    {RPCResult::Type::NUM, "action", "the action of the transaction: (1) \"trade\", (2) \"cancel-price\", (3) \"cancel-pair\", (4) \"cancel-ecosystem\""},
                    {RPCResult::Type::NUM, "block", "the index of the block that contains the transaction"},
                    {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the transaction"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getorderbook", "2")
           + HelpExampleRpc("omni_getorderbook", "2")
       }
    }.Check(request);

    bool filterDesired = (request.params.size() > 1);
    uint32_t propertyIdForSale = ParsePropertyId(request.params[0]);
    uint32_t propertyIdDesired = 0;

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyIdForSale);

    if (filterDesired) {
        propertyIdDesired = ParsePropertyId(request.params[1]);

        RequireExistingProperty(propertyIdDesired);
        RequireSameEcosystem(propertyIdForSale, propertyIdDesired);
        RequireDifferentIds(propertyIdForSale, propertyIdDesired);
    }

    std::vector<CMPMetaDEx> vecMetaDexObjects;
    {
        LOCK(cs_tally);
        for (md_PropertiesMap::const_iterator my_it = metadex.begin(); my_it != metadex.end(); ++my_it) {
            const md_PricesMap& prices = my_it->second;
            for (md_PricesMap::const_iterator it = prices.begin(); it != prices.end(); ++it) {
                const md_Set& indexes = it->second;
                for (md_Set::const_iterator it = indexes.begin(); it != indexes.end(); ++it) {
                    const CMPMetaDEx& obj = *it;
                    if (obj.getProperty() != propertyIdForSale) continue;
                    if (!filterDesired || obj.getDesProperty() == propertyIdDesired) vecMetaDexObjects.push_back(obj);
                }
            }
        }
    }

    UniValue response(UniValue::VARR);
    MetaDexObjectsToJSON(vecMetaDexObjects, response);
    return response;
}

static UniValue omni_getactivemarkets(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getactivemarkets",
       "\nList active markets on the distributed token exchange.\n"
       "\nA market is a pair of properties (tokens for sale, tokens desired) with at least one active offer.\n",
       {},
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                    {RPCResult::Type::NUM, "propertyidforsale", "the identifier of the tokens put up for sale"},
                    {RPCResult::Type::BOOL, "propertyidforsaleisdivisible", "whether the tokens for sale are divisible"},
                    {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens desired in exchange"},
                    {RPCResult::Type::BOOL, "propertyiddesiredisdivisible", "whether the desired tokens are divisible"},
                    {RPCResult::Type::NUM, "offers", "the number of active offers in this market"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getactivemarkets", "")
           + HelpExampleRpc("omni_getactivemarkets", "")
       }
    }.Check(request);

    EnsureNotProcessingBlock();

    // Aggregate the active offers of the distributed exchange by market,
    // using the same iteration over the in-memory trade map as
    // omni_getorderbook. The std::map keeps the result sorted by
    // (propertyidforsale, propertyiddesired).
    std::map<std::pair<uint32_t, uint32_t>, uint64_t> mapMarketOffers;
    {
        LOCK(cs_tally);
        for (md_PropertiesMap::const_iterator my_it = metadex.begin(); my_it != metadex.end(); ++my_it) {
            const md_PricesMap& prices = my_it->second;
            for (md_PricesMap::const_iterator it = prices.begin(); it != prices.end(); ++it) {
                const md_Set& indexes = it->second;
                for (md_Set::const_iterator it = indexes.begin(); it != indexes.end(); ++it) {
                    const CMPMetaDEx& obj = *it;
                    mapMarketOffers[std::make_pair(obj.getProperty(), obj.getDesProperty())] += 1;
                }
            }
        }
    }

    UniValue response(UniValue::VARR);
    for (std::map<std::pair<uint32_t, uint32_t>, uint64_t>::const_iterator it = mapMarketOffers.begin(); it != mapMarketOffers.end(); ++it) {
        const uint32_t propertyIdForSale = it->first.first;
        const uint32_t propertyIdDesired = it->first.second;

        UniValue market(UniValue::VOBJ);
        market.pushKV("propertyidforsale", (uint64_t) propertyIdForSale);
        market.pushKV("propertyidforsaleisdivisible", isPropertyDivisible(propertyIdForSale));
        market.pushKV("propertyiddesired", (uint64_t) propertyIdDesired);
        market.pushKV("propertyiddesiredisdivisible", isPropertyDivisible(propertyIdDesired));
        market.pushKV("offers", it->second);
        response.push_back(market);
    }

    return response;
}

static UniValue omni_gettradehistoryforaddress(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_gettradehistoryforaddress",
       "\nRetrieves the history of orders on the distributed exchange for the supplied address.\n"
       "\nNote:\n"
       "The documentation only covers the output for a trade, but there are also cancel transactions with different properties.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "address to retrieve history for"},
           {"count", RPCArg::Type::NUM, RPCArg::DefaultHint{"10"}, "number of orders to retrieve"},
           {"propertyid", RPCArg::Type::NUM, RPCArg::DefaultHint{"no filter"}, "filter by property identifier transacted"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction of the order"},
                   {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the trader"},
                   {RPCResult::Type::BOOL, "ismine", "whether the order involes an address in the wallet"},
                   {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
                   {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
                   {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the transaction"},
                   {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
                   {RPCResult::Type::NUM, "version", "the transaction version"},
                   {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
                   {RPCResult::Type::STR, "type", "the transaction type as string"},
                   {RPCResult::Type::NUM, "propertyidforsale", "the identifier of the tokens put up for sale"},
                   {RPCResult::Type::BOOL, "propertyidforsaleisdivisible", "whether the tokens for sale are divisible"},
                   {RPCResult::Type::STR_AMOUNT, "amountforsale", "the amount of tokens initially offered"},
                   {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens desired in exchange"},
                   {RPCResult::Type::BOOL, "propertyiddesiredisdivisible", "whether the desired tokens are divisible"},
                   {RPCResult::Type::STR_AMOUNT, "amountdesired", "the amount of tokens initially desired"},
                   {RPCResult::Type::STR_AMOUNT, "unitprice", "the unit price (shown in the property desired)"},
                   {RPCResult::Type::STR, "status" , "the status of the order (\"open\", \"cancelled\", \"filled\", ...)"},
                   {RPCResult::Type::STR_HEX, "canceltxid", "the hash of the transaction that cancelled the order (if cancelled)"},
                   {RPCResult::Type::ARR, "matches", "a list of matched orders and executed trades",
                   {
                       {RPCResult::Type::OBJ, "", "",
                       {
                           {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction that was matched against"},
                           {RPCResult::Type::NUM, "block", "the index of the block that contains this transaction"},
                           {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the match"},
                           {RPCResult::Type::STR, "address", "the Bitcoin address of the other trader"},
                           {RPCResult::Type::STR_AMOUNT, "amountsold", "the number of tokens sold in this trade"},
                           {RPCResult::Type::STR_AMOUNT, "amountreceived", "the number of tokens traded in exchange"},
                       }},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_gettradehistoryforaddress", "\"1MCHESTptvd2LnNp7wmr2sGTpRomteAkq8\"")
           + HelpExampleRpc("omni_gettradehistoryforaddress", "\"1MCHESTptvd2LnNp7wmr2sGTpRomteAkq8\"")
       }
    }.Check(request);

    std::string address = ParseAddress(request.params[0]);
    uint64_t count = (request.params.size() > 1) ? request.params[1].getInt<int64_t>() : 10;
    uint32_t propertyId = 0;

    EnsureNotProcessingBlock();
    if (request.params.size() > 2) {
        propertyId = ParsePropertyId(request.params[2]);
        RequireExistingProperty(propertyId);
    }

    // Obtain a sorted vector of txids for the address trade history
    std::vector<uint256> vecTransactions;
    pDbTradeList->getTradesForAddress(address, vecTransactions, propertyId);

#ifdef ENABLE_WALLET
    if (wallet && !vecTransactions.empty()) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    // Populate the address trade history into JSON objects until we have processed count transactions
    UniValue response(UniValue::VARR);
    uint32_t processed = 0;
    for(std::vector<uint256>::reverse_iterator it = vecTransactions.rbegin(); it != vecTransactions.rend(); ++it) {
        UniValue txobj(UniValue::VOBJ);
        int populateResult = populateRPCTransactionObject(*it, txobj, "", true, "", pWallet.get());
        if (0 == populateResult) {
            response.push_back(txobj);
            processed++;
            if (processed >= count) break;
        }
    }

    return response;
}

static UniValue omni_gettradehistoryforpair(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_gettradehistoryforpair",
       "\nRetrieves the history of trades on the distributed token exchange for the specified market.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the first side of the traded pair"},
           {"propertyidsecond", RPCArg::Type::NUM, RPCArg::Optional::NO, "the second side of the traded pair"},
           {"count", RPCArg::Type::NUM, RPCArg::DefaultHint{"10"}, "number of trades to retrieve"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::NUM, "block", "the index of the block that contains the trade match"},
                   {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the match"},
                   {RPCResult::Type::STR_AMOUNT, "unitprice", "the unit price used to execute this trade (received/sold)"},
                   {RPCResult::Type::STR_AMOUNT, "inverseprice", "the inverse unit price (sold/received)"},
                   {RPCResult::Type::STR_HEX, "sellertxid", "the hash of the transaction of the seller"},
                   {RPCResult::Type::STR, "address", "the Bitcoin address of the seller"},
                   {RPCResult::Type::STR_AMOUNT, "amountsold", "the number of tokens sold in this trade"},
                   {RPCResult::Type::STR_AMOUNT, "amountreceived", "the number of tokens traded in exchange"},
                   {RPCResult::Type::STR_HEX, "matchingtxid", "the hash of the transaction that was matched against"},
                   {RPCResult::Type::STR, "matchingaddress", "the Bitcoin address of the other party of this trade"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_gettradehistoryforpair", "1 12 500")
           + HelpExampleRpc("omni_gettradehistoryforpair", "1, 12, 500")
       }
    }.Check(request);

    // obtain property identifiers for pair & check valid parameters
    uint32_t propertyIdSideA = ParsePropertyId(request.params[0]);
    uint32_t propertyIdSideB = ParsePropertyId(request.params[1]);
    uint64_t count = (request.params.size() > 2) ? request.params[2].getInt<int64_t>() : 10;

    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyIdSideA);
    RequireExistingProperty(propertyIdSideB);
    RequireSameEcosystem(propertyIdSideA, propertyIdSideB);
    RequireDifferentIds(propertyIdSideA, propertyIdSideB);

    // request pair trade history from trade db
    UniValue response(UniValue::VARR);
    pDbTradeList->getTradesForPair(propertyIdSideA, propertyIdSideB, response, count);
    return response;
}

static UniValue omni_getactivedexsells(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getactivedexsells",
       "\nReturns currently active offers on the distributed exchange.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::DefaultHint{"include any"}, "address filter"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction of this offer"},
                   {RPCResult::Type::NUM, "propertyid", "the identifier of the tokens for sale"},
                   {RPCResult::Type::STR, "seller", "the Bitcoin address of the seller"},
                   {RPCResult::Type::STR_AMOUNT, "amountavailable", "the number of tokens still listed for sale and currently available"},
                   {RPCResult::Type::STR_AMOUNT, "bitcoindesired", "the number of bitcoins desired in exchange"},
                   {RPCResult::Type::STR_AMOUNT, "unitprice", "the unit price (BTC/token)"},
                   {RPCResult::Type::NUM, "timelimit", "the time limit in blocks a buyer has to pay following a successful accept"},
                   {RPCResult::Type::STR_AMOUNT, "minimumfee", "the minimum mining fee a buyer has to pay to accept this offer"},
                   {RPCResult::Type::STR_AMOUNT, "amountaccepted", "the number of tokens currently reserved for pending \"accept\" orders"},
                   {RPCResult::Type::ARR, "accepts", "a list of pending \"accept\" orders",
                   {
                       {RPCResult::Type::OBJ, "", "",
                       {
                           {RPCResult::Type::STR, "buyer", "the Bitcoin address of the buyer"},
                           {RPCResult::Type::NUM, "block", "the index of the block that contains the \"accept\" order"},
                           {RPCResult::Type::NUM, "blocksleft", "the number of blocks left to pay"},
                           {RPCResult::Type::STR_AMOUNT, "amount", "the amount of tokens accepted and reserved"},
                           {RPCResult::Type::STR_AMOUNT, "amounttopay", "the amount in bitcoins needed finalize the trade"},
                       }},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getactivedexsells", "")
           + HelpExampleRpc("omni_getactivedexsells", "")
       }
    }.Check(request);

    std::string addressFilter;

    if (request.params.size() > 0) {
        addressFilter = ParseAddressOrEmpty(request.params[0]);
    }

    UniValue response(UniValue::VARR);

    int curBlock = GetHeight();

    LOCK(cs_tally);
    for (OfferMap::iterator it = my_offers.begin(); it != my_offers.end(); ++it) {
        const CMPOffer& selloffer = it->second;
        std::vector<std::string> vstr;
        boost::split(vstr, it->first, boost::is_any_of("-"), boost::token_compress_on);
        std::string seller = vstr[0];

        // filtering
        if (!addressFilter.empty() && seller != addressFilter) continue;

        std::string txid = selloffer.getHash().GetHex();
        uint32_t propertyId = selloffer.getProperty();
        int64_t minFee = selloffer.getMinFee();
        uint8_t timeLimit = selloffer.getBlockTimeLimit();
        int64_t sellOfferAmount = selloffer.getOfferAmountOriginal(); //badly named - "Original" implies off the wire, but is amended amount
        int64_t sellBitcoinDesired = selloffer.getBTCDesiredOriginal(); //badly named - "Original" implies off the wire, but is amended amount
        int64_t amountAvailable = GetTokenBalance(seller, propertyId, SELLOFFER_RESERVE);
        int64_t amountAccepted = GetTokenBalance(seller, propertyId, ACCEPT_RESERVE);

        // TODO: no math, and especially no rounding here (!)
        // TODO: no math, and especially no rounding here (!)
        // TODO: no math, and especially no rounding here (!)

        // calculate unit price and updated amount of bitcoin desired
        double unitPriceFloat = 0.0;
        if ((sellOfferAmount > 0) && (sellBitcoinDesired > 0)) {
            unitPriceFloat = (double) sellBitcoinDesired / (double) sellOfferAmount; // divide by zero protection
            if (!isPropertyDivisible(propertyId)) {
                unitPriceFloat /= 100000000.0;
            }
        }
        int64_t unitPrice = rounduint64(unitPriceFloat * COIN);
        int64_t bitcoinDesired = calculateDesiredBTC(sellOfferAmount, sellBitcoinDesired, amountAvailable);

        UniValue responseObj(UniValue::VOBJ);
        responseObj.pushKV("txid", txid);
        responseObj.pushKV("propertyid", (uint64_t) propertyId);
        responseObj.pushKV("seller", TryEncodeOmniAddress(seller));
        responseObj.pushKV("amountavailable", FormatMP(propertyId, amountAvailable));
        responseObj.pushKV("bitcoindesired", FormatDivisibleMP(bitcoinDesired));
        responseObj.pushKV("unitprice", FormatDivisibleMP(unitPrice));
        responseObj.pushKV("timelimit", timeLimit);
        responseObj.pushKV("minimumfee", FormatDivisibleMP(minFee));

        // display info about accepts related to sell
        responseObj.pushKV("amountaccepted", FormatMP(propertyId, amountAccepted));
        UniValue acceptsMatched(UniValue::VARR);
        for (AcceptMap::const_iterator ait = my_accepts.begin(); ait != my_accepts.end(); ++ait) {
            UniValue matchedAccept(UniValue::VOBJ);
            const CMPAccept& accept = ait->second;
            const std::string& acceptCombo = ait->first;

            // does this accept match the sell?
            if (accept.getHash() == selloffer.getHash()) {
                // split acceptCombo out to get the buyer address
                std::string buyer = acceptCombo.substr((acceptCombo.find("+") + 1), (acceptCombo.size()-(acceptCombo.find("+") + 1)));
                int blockOfAccept = accept.getAcceptBlock();
                int blocksLeftToPay = (blockOfAccept + selloffer.getBlockTimeLimit()) - curBlock;
                int64_t amountAccepted = accept.getAcceptAmountRemaining();
                // TODO: don't recalculate!
                int64_t amountToPayInBTC = calculateDesiredBTC(accept.getOfferAmountOriginal(), accept.getBTCDesiredOriginal(), amountAccepted);
                matchedAccept.pushKV("buyer", TryEncodeOmniAddress(buyer));
                matchedAccept.pushKV("block", blockOfAccept);
                matchedAccept.pushKV("blocksleft", blocksLeftToPay);
                matchedAccept.pushKV("amount", FormatMP(propertyId, amountAccepted));
                matchedAccept.pushKV("amounttopay", FormatDivisibleMP(amountToPayInBTC));
                acceptsMatched.push_back(matchedAccept);
            }
        }
        responseObj.pushKV("accepts", acceptsMatched);

        // add sell object into response array
        response.push_back(responseObj);
    }

    return response;
}

static UniValue omni_listblocktransactions(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_listblocktransactions",
       "\nLists all Omni transactions in a block.\n"
       "\nThe block can be identified by its height (block index) or by its block hash.\n"
       "A block hash must refer to a block in the active chain, so that callers can tell\n"
       "exactly which block at a given height was read.\n",
       {
           {"index", RPCArg::Type::NUM, RPCArg::Optional::NO, "the block height, block index or block hash", "", {"", "string or numeric"}},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction"},
           }
       },
       RPCExamples{
        HelpExampleCli("omni_listblocktransactions", "279007")
        + HelpExampleRpc("omni_listblocktransactions", "279007")
        + HelpExampleCli("omni_listblocktransactions", "\"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206\"")
        + HelpExampleRpc("omni_listblocktransactions", "\"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206\"")
       }
    }.Check(request);

    EnsureNotProcessingBlock();

    // the block may be identified by height (numeric) or by hash (string),
    // following the hash_or_height convention of the base Bitcoin Core RPCs
    const CBlockIndex* pBlockIndex = nullptr;
    if (request.params[0].isNum()) {
        int blockHeight = request.params[0].getInt<int>();
        RequireHeightInChain(blockHeight);
        pBlockIndex = GetActiveChain()[blockHeight];
    } else {
        uint256 blockHash = ParseHashV(request.params[0], "index");
        auto& node = EnsureAnyNodeContext(request.context);
        LOCK(cs_main);
        pBlockIndex = node.chainman->m_blockman.LookupBlockIndex(blockHash);
        if (!pBlockIndex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        if (!GetActiveChain().Contains(pBlockIndex)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in the active chain");
        }
    }

    // next let's obtain the block identified above
    CBlock block;
    {
        if (!pBlockIndex || !node::ReadBlockFromDisk(block, pBlockIndex, Params().GetConsensus())) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to read block from disk");
        }
    }

    UniValue response(UniValue::VARR);

    // now we want to loop through each of the transactions in the block and run against CMPTxList::exists
    // those that return positive add to our response array
    for(const auto& tx : block.vtx) {
        if (pDbTransactionList->existsMPTX(tx->GetHash())) {
            // later we can add a verbose flag to decode here, but for now callers can send returned txids into gettransaction_MP
            // add the txid into the response as it's an MP transaction
            response.push_back(tx->GetHash().GetHex());
        }
    }

    return response;
}

static UniValue omni_listblockstransactions(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_listblocktransactions",
       "\nLists all Omni transactions in a given range of blocks.\n",
       {
           {"firstblock", RPCArg::Type::NUM, RPCArg::Optional::NO, "the index of the first block to consider"},
           {"lastblock", RPCArg::Type::NUM, RPCArg::Optional::NO, "the index of the last block to consider"},
       },
       RPCResult{
                   RPCResult::Type::ARR, "", "",
                   {
                       {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction"},
                   }
       },
       RPCExamples{
           HelpExampleCli("omni_listblocktransactions", "279007 300000")
           + HelpExampleRpc("omni_listblocktransactions", "279007, 300000")
       }
    }.Check(request);

    int blockFirst = request.params[0].getInt<int>();
    int blockLast = request.params[1].getInt<int>();

    std::set<uint256> txs;
    UniValue response(UniValue::VARR);
    pDbTransactionList->GetOmniTxsInBlockRange(blockFirst, blockLast, txs);

    for(const uint256& tx : txs) {
        response.push_back(tx.GetHex());
    }

    return response;
}

static UniValue omni_gettransaction(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_gettransaction",
       "\nGet detailed information about an Omni transaction.\n",
       {
           {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "the hash of the transaction to lookup"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
               {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
               {RPCResult::Type::STR, "referenceaddress", "a Bitcoin address used as reference (if any)"},
               {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
               {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
               {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
               {RPCResult::Type::STR_AMOUNT, "blocktime", "the timestamp of the block that contains the transaction"},
               {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
               {RPCResult::Type::STR, "invalidreason", "if a transaction is invalid, the reason"},
               {RPCResult::Type::NUM, "version", "the transaction version"},
               {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
               {RPCResult::Type::STR, "type", "the transaction type as string"},
               {RPCResult::Type::ELISION, "", "other transaction type specific properties"},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
           + HelpExampleRpc("omni_gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
       }
    }.Check(request);

    uint256 hash = ParseHashV(request.params[0], "txid");

#ifdef ENABLE_WALLET
    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    UniValue txobj(UniValue::VOBJ);
    int populateResult = populateRPCTransactionObject(hash, txobj, "", false, "", pWallet.get());
    if (populateResult != 0) PopulateFailure(populateResult);

    return txobj;
}

static UniValue omni_gettransactions(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_gettransactions",
       "\nGet detailed information about multiple Omni transactions.\n"
       "\nReturns one entry for each requested transaction hash, in the order requested.\n"
       "A successful entry is the same object returned by omni_gettransaction.\n"
       "If a transaction cannot be populated (for example an unknown hash, or a Bitcoin\n"
       "transaction that is not an Omni Layer transaction), its entry is an object with\n"
       "the requested \"txid\" and an \"error\" message instead; a failed lookup does not\n"
       "abort the whole request.\n",
       {
           {"txids", RPCArg::Type::ARR, RPCArg::Optional::NO, "the hashes of the transactions to lookup",
               {
                   {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "the hash of a transaction to lookup"},
               }},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
                   {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
                   {RPCResult::Type::STR, "referenceaddress", "a Bitcoin address used as reference (if any)"},
                   {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
                   {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
                   {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
                   {RPCResult::Type::STR_AMOUNT, "blocktime", "the timestamp of the block that contains the transaction"},
                   {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
                   {RPCResult::Type::STR, "invalidreason", "if a transaction is invalid, the reason"},
                   {RPCResult::Type::NUM, "version", "the transaction version"},
                   {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
                   {RPCResult::Type::STR, "type", "the transaction type as string"},
                   {RPCResult::Type::STR, "error", "an error message if the transaction could not be populated (only present instead of the fields above)"},
                   {RPCResult::Type::ELISION, "", "other transaction type specific properties"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_gettransactions", "\"[\\\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\\\"]\"")
           + HelpExampleRpc("omni_gettransactions", "[\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"]")
       }
    }.Check(request);

    if (!request.params[0].isArray()) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid type provided. Array expected.");
    }

#ifdef ENABLE_WALLET
    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    UniValue response(UniValue::VARR);

    for (const UniValue& txidValue : request.params[0].getValues()) {
        try {
            uint256 hash = ParseHashV(txidValue, "txid");
            UniValue txobj(UniValue::VOBJ);
            int populateResult = populateRPCTransactionObject(hash, txobj, "", false, "", pWallet.get());
            if (populateResult != 0) PopulateFailure(populateResult);
            response.push_back(txobj);
        } catch (const UniValue& objError) {
            // mark the failed entry instead of aborting the whole batch;
            // the error message is the one omni_gettransaction would have thrown
            UniValue entry(UniValue::VOBJ);
            entry.pushKV("txid", txidValue.isStr() ? txidValue.get_str() : txidValue.write());
            entry.pushKV("error", (objError.isObject() && !objError["message"].isNull()) ? objError["message"].get_str() : "Failed to populate transaction object");
            response.push_back(entry);
        }
    }

    return response;
}

#ifdef ENABLE_WALLET
static UniValue omni_listtransactions(const JSONRPCRequest& request)
{
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);

    RPCHelpMan{"omni_listtransactions",
       "\nList wallet transactions, optionally filtered by an address and block boundaries.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::DefaultHint{"\"*\""}, "address filter"},
           {"count", RPCArg::Type::NUM, RPCArg::DefaultHint{"10"}, "show at most n transactions"},
           {"skip", RPCArg::Type::NUM, RPCArg::DefaultHint{"0"}, "skip the first n transactions"},
           {"startblock", RPCArg::Type::NUM, RPCArg::DefaultHint{"0"}, "first block to begin the search"},
           {"endblock", RPCArg::Type::NUM, RPCArg::DefaultHint{"999999999"}, "last block to include in the search"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
                   {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
                   {RPCResult::Type::STR, "referenceaddress", "a Bitcoin address used as reference (if any)"},
                   {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
                   {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
                   {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
                   {RPCResult::Type::STR_AMOUNT, "blocktime", "the timestamp of the block that contains the transaction"},
                   {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
                   {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
                   {RPCResult::Type::STR, "type", "the transaction type as string"},
                   {RPCResult::Type::ELISION, "", "other transaction type specific properties"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_listtransactions", "")
           + HelpExampleRpc("omni_listtransactions", "")
       }
    }.Check(request);

    // obtains parameters - default all wallet addresses & last 10 transactions
    std::string addressParam;
    if (request.params.size() > 0) {
        if (("*" != request.params[0].get_str()) && ("" != request.params[0].get_str())) addressParam = request.params[0].get_str();
    }
    int64_t nCount = 10;
    if (request.params.size() > 1) nCount = request.params[1].getInt<int64_t>();
    if (nCount < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
    int64_t nFrom = 0;
    if (request.params.size() > 2) nFrom = request.params[2].getInt<int64_t>();
    if (nFrom < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");
    int64_t nStartBlock = 0;
    if (request.params.size() > 3) nStartBlock = request.params[3].getInt<int64_t>();
    if (nStartBlock < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative start block");
    int64_t nEndBlock = 999999999;
    if (request.params.size() > 4) nEndBlock = request.params[4].getInt<int64_t>();
    if (nEndBlock < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative end block");

    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }

    // obtain a sorted list of Omni layer wallet transactions (including STO receipts and pending)
    std::map<std::string,uint256> walletTransactions = FetchWalletOmniTransactions(*pWallet, nFrom+nCount, nStartBlock, nEndBlock);

    // reverse iterate over (now ordered) transactions and populate RPC objects for each one
    UniValue response(UniValue::VARR);
    for (std::map<std::string,uint256>::reverse_iterator it = walletTransactions.rbegin(); it != walletTransactions.rend(); it++) {
        if (nFrom <= 0 && nCount > 0) {
            uint256 txHash = it->second;
            UniValue txobj(UniValue::VOBJ);
            int populateResult = populateRPCTransactionObject(txHash, txobj, addressParam, false, "", pWallet.get());
            if (0 == populateResult) {
                response.push_back(txobj);
                nCount--;
            }
        }
        nFrom--;
    }

    return response;
}
#endif

static UniValue omni_getaddresstxhistory(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_getaddresstxhistory",
       "\nList Omni transactions involving an address, whether or not it belongs to the wallet.\n"
       "\nUnlike omni_listtransactions, which only searches the transactions of the local wallet, "
       "this RPC is built on the address index and therefore also returns the history of foreign "
       "addresses. It requires the address index to be enabled with -experimental-btc-balances=1 "
       "(changing that setting requires a rebuild of the database with -reindex-chainstate).\n"
       "\nOnly confirmed Omni transactions are returned, most recent first, in the same format as "
       "omni_listtransactions. Unconfirmed transactions are not covered; use "
       "omni_listpendingtransactions to see pending Omni transactions.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "the address to list transactions for"},
           {"count", RPCArg::Type::NUM, RPCArg::DefaultHint{"10"}, "show at most n transactions"},
           {"skip", RPCArg::Type::NUM, RPCArg::DefaultHint{"0"}, "skip the first n transactions"},
           {"startblock", RPCArg::Type::NUM, RPCArg::DefaultHint{"0"}, "first block to begin the search"},
           {"endblock", RPCArg::Type::NUM, RPCArg::DefaultHint{"999999999"}, "last block to include in the search"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
                   {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
                   {RPCResult::Type::STR, "referenceaddress", "a Bitcoin address used as reference (if any)"},
                   {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
                   {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
                   {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
                   {RPCResult::Type::STR_AMOUNT, "blocktime", "the timestamp of the block that contains the transaction"},
                   {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
                   {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
                   {RPCResult::Type::STR, "type", "the transaction type as string"},
                   {RPCResult::Type::ELISION, "", "other transaction type specific properties"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getaddresstxhistory", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\"")
           + HelpExampleRpc("omni_getaddresstxhistory", "\"1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P\"")
       }
    }.Check(request);

    if (!fAddressIndex) {
        throw JSONRPCError(RPC_MISC_ERROR, "Address index not enabled (requires -experimental-btc-balances=1)");
    }

    const std::string addressParam = request.params[0].get_str();
    auto addressResult = AddressToUint(addressParam);
    if (!addressResult) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    }

    int64_t nCount = 10;
    if (request.params.size() > 1) nCount = request.params[1].getInt<int64_t>();
    if (nCount < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
    int64_t nFrom = 0;
    if (request.params.size() > 2) nFrom = request.params[2].getInt<int64_t>();
    if (nFrom < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");
    int64_t nStartBlock = 0;
    if (request.params.size() > 3) nStartBlock = request.params[3].getInt<int64_t>();
    if (nStartBlock < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative start block");
    int64_t nEndBlock = 999999999;
    if (request.params.size() > 4) nEndBlock = request.params[4].getInt<int64_t>();
    if (nEndBlock < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative end block");

    EnsureNotProcessingBlock();

#ifdef ENABLE_WALLET
    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    // The address index records every confirmed input/output touching the
    // address as (block height, position in block, txid). Read it and reduce
    // it to the distinct transactions within the requested block range,
    // ordered by chain position.
    std::vector<std::pair<CAddressIndexKey, CAmount>> addressIndex;
    pDbAddress->ReadAddressIndex(addressResult->second, addressResult->first, addressIndex,
                                 static_cast<int>(std::min<int64_t>(nStartBlock, std::numeric_limits<int>::max())),
                                 static_cast<int>(std::min<int64_t>(nEndBlock, std::numeric_limits<int>::max())));

    std::map<std::pair<int, unsigned int>, uint256> txsByPosition;
    for (const auto& entry : addressIndex) {
        const int blockHeight = entry.first.blockHeight;
        if (blockHeight < nStartBlock || blockHeight > nEndBlock) continue;
        txsByPosition[{blockHeight, entry.first.txindex}] = entry.first.txhash;
    }

    // Walk the candidates from newest to oldest and keep the ones that are
    // Omni transactions; Bitcoin-only transactions touching the address are
    // skipped by populateRPCTransactionObject. No sender/receiver filter is
    // applied here: the address index has already established that the
    // address is involved in the transaction, and filtering on sender and
    // receiver alone would miss, for example, the recipients of a
    // send-to-owners distribution, who are neither.
    UniValue response(UniValue::VARR);
    for (auto it = txsByPosition.rbegin(); it != txsByPosition.rend() && nCount > 0; ++it) {
        UniValue txobj(UniValue::VOBJ);
        int populateResult = populateRPCTransactionObject(it->second, txobj, "", false, "", pWallet.get());
        if (0 != populateResult) continue;
        if (nFrom > 0) {
            nFrom--;
            continue;
        }
        response.push_back(txobj);
        nCount--;
    }

    return response;
}

static UniValue omni_listpendingtransactions(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_listpendingtransactions",
       "\nReturns a list of unconfirmed Omni transactions, pending in the memory pool.\n"
       "\nAn optional filter can be provided to only include transactions which involve the given address.\n"
       "\nNote: the validity of pending transactions is uncertain, and the state of the memory pool may "
       "change at any moment. It is recommended to check transactions after confirmation, and pending "
       "transactions should be considered as invalid.\n",
       {
           {"address", RPCArg::Type::STR, RPCArg::DefaultHint{"\"\" for no filter"}, "address filter"},
       },
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::OBJ, "", "",
               {
                   {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
                   {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
                   {RPCResult::Type::STR, "referenceaddress", "a Bitcoin address used as reference (if any)"},
                   {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
                   {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
                   {RPCResult::Type::NUM, "version", "the transaction version"},
                   {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
                   {RPCResult::Type::STR, "type", "the transaction type as string"},
                   {RPCResult::Type::ELISION, "", "other transaction type specific properties"},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_listpendingtransactions", "")
           + HelpExampleRpc("omni_listpendingtransactions", "")
       }
    }.Check(request);

    std::string filterAddress;
    if (request.params.size() > 0) {
        filterAddress = ParseAddressOrEmpty(request.params[0]);
    }

    std::vector<uint256> vTxid;
    MempoolQueryHashes(vTxid);

    UniValue result(UniValue::VARR);
    for(const uint256& hash : vTxid) {
        UniValue txObj(UniValue::VOBJ);
        if (populateRPCTransactionObject(hash, txObj, filterAddress, false, "", pWallet.get()) == 0) {
            result.push_back(txObj);
        }
    }

    return result;
}

static UniValue omni_getinfo(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getinfo",
       "Returns various state information of the client and protocol.\n",
       {},
       RPCResult{
           RPCResult::Type::ARR, "", "",
           {
               {RPCResult::Type::NUM, "omnicoreversion_int", "client version as integer"},
               {RPCResult::Type::STR, "omnicoreversion", "client version"},
               {RPCResult::Type::STR, "mastercoreversion", "client version (DEPRECATED)"},
               {RPCResult::Type::STR, "bitcoincoreversion", "Bitcoin Core version"},
               {RPCResult::Type::NUM, "block", "index of the last processed block"},
               {RPCResult::Type::NUM, "blocktime", "timestamp of the last processed block"},
               {RPCResult::Type::NUM, "blocktransactions", "Omni transactions found in the last processed block"},
               {RPCResult::Type::NUM, "totaltransactions", "Omni transactions processed in total"},
               {RPCResult::Type::ARR, "alerts", "active protocol alert (if any)",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::NUM, "alerttypeint", "alert type as integer"},
                       {RPCResult::Type::STR, "alerttype", "alert type"},
                       {RPCResult::Type::STR, "alertexpiry", "expiration criteria"},
                       {RPCResult::Type::STR, "alertmessage", "information about the alert"},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getinfo", "")
           + HelpExampleRpc("omni_getinfo", "")
       }
    }.Check(request);

    UniValue infoResponse(UniValue::VOBJ);

    // provide the mastercore and bitcoin version
    infoResponse.pushKV("omnicoreversion_int", OMNICORE_VERSION);
    infoResponse.pushKV("omnicoreversion", OmniCoreVersion());
    infoResponse.pushKV("mastercoreversion", OmniCoreVersion());
    infoResponse.pushKV("bitcoincoreversion", BitcoinCoreVersion());

    // provide the current block details
    EnsureNotProcessingBlock();
    int block = GetHeight();
    int64_t blockTime = GetLatestBlockTime();

    int blockMPTransactions = pDbTransactionList->getMPTransactionCountBlock(block);
    int totalMPTransactions = pDbTransactionList->getMPTransactionCountTotal();
    int totalMPTrades = pDbTradeList->getMPTradeCountTotal();
    infoResponse.pushKV("block", block);
    infoResponse.pushKV("blocktime", blockTime);
    infoResponse.pushKV("blocktransactions", blockMPTransactions);

    // provide the number of trades completed
    infoResponse.pushKV("totaltrades", totalMPTrades);
    // provide the number of transactions parsed
    infoResponse.pushKV("totaltransactions", totalMPTransactions);

    // handle alerts
    LOCK(cs_tally);
    UniValue alerts(UniValue::VARR);
    std::vector<AlertData> omniAlerts = GetOmniCoreAlerts();
    for (std::vector<AlertData>::iterator it = omniAlerts.begin(); it != omniAlerts.end(); it++) {
        AlertData alert = *it;
        UniValue alertResponse(UniValue::VOBJ);
        std::string alertTypeStr;
        switch (alert.alert_type) {
            case 1: alertTypeStr = "alertexpiringbyblock";
            break;
            case 2: alertTypeStr = "alertexpiringbyblocktime";
            break;
            case 3: alertTypeStr = "alertexpiringbyclientversion";
            break;
            default: alertTypeStr = "error";
        }
        alertResponse.pushKV("alerttypeint", alert.alert_type);
        alertResponse.pushKV("alerttype", alertTypeStr);
        alertResponse.pushKV("alertexpiry", FormatIndivisibleMP(alert.alert_expiry));
        alertResponse.pushKV("alertmessage", alert.alert_message);
        alerts.push_back(alertResponse);
    }
    infoResponse.pushKV("alerts", alerts);

    return infoResponse;
}

static UniValue omni_getactivations(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getactivations",
       "Returns pending and completed feature activations.\n",
       {},
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::ARR, "pendingactivations", "a list of pending feature activations",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::NUM, "featureid", "the id of the feature"},
                       {RPCResult::Type::STR, "featurename", "the name of the feature"},
                       {RPCResult::Type::NUM, "activationblock", "the block the feature will be activated"},
                       {RPCResult::Type::NUM, "minimumversion", "the minimum client version needed to support this feature"},
                   }},
               }},
               {RPCResult::Type::ARR, "completedactivations", "a list of completed feature activations",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::NUM, "featureid", "the id of the feature"},
                       {RPCResult::Type::STR, "featurename", "the name of the feature"},
                       {RPCResult::Type::NUM, "activationblock", "the block the feature will be activated"},
                       {RPCResult::Type::NUM, "minimumversion", "the minimum client version needed to support this feature"},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getactivations", "")
           + HelpExampleRpc("omni_getactivations", "")
       }
    }.Check(request);

    UniValue response(UniValue::VOBJ);

    // Pending activations are moved to the completed list by
    // CheckLiveActivations() from BlockConnected on the validation
    // interface thread. Sync with that queue before reading the lists, so
    // a feature whose activation block has been connected is not still
    // reported as pending just because its BlockConnected callback has
    // not run yet (issue #431). Must not hold cs_tally here:
    // BlockConnected takes it.
    SyncWithValidationInterfaceQueue();

    LOCK(cs_tally);
    CheckLiveActivations(GetHeight());
    UniValue arrayPendingActivations(UniValue::VARR);
    std::vector<FeatureActivation> vecPendingActivations = GetPendingActivations();
    for (std::vector<FeatureActivation>::iterator it = vecPendingActivations.begin(); it != vecPendingActivations.end(); ++it) {
        UniValue actObj(UniValue::VOBJ);
        FeatureActivation pendingAct = *it;
        actObj.pushKV("featureid", pendingAct.featureId);
        actObj.pushKV("featurename", pendingAct.featureName);
        actObj.pushKV("activationblock", pendingAct.activationBlock);
        actObj.pushKV("minimumversion", (uint64_t)pendingAct.minClientVersion);
        arrayPendingActivations.push_back(actObj);
    }

    UniValue arrayCompletedActivations(UniValue::VARR);
    std::vector<FeatureActivation> vecCompletedActivations = GetCompletedActivations();
    for (std::vector<FeatureActivation>::iterator it = vecCompletedActivations.begin(); it != vecCompletedActivations.end(); ++it) {
        UniValue actObj(UniValue::VOBJ);
        FeatureActivation completedAct = *it;
        actObj.pushKV("featureid", completedAct.featureId);
        actObj.pushKV("featurename", completedAct.featureName);
        actObj.pushKV("activationblock", completedAct.activationBlock);
        actObj.pushKV("minimumversion", (uint64_t)completedAct.minClientVersion);
        arrayCompletedActivations.push_back(actObj);
    }

    response.pushKV("pendingactivations", arrayPendingActivations);
    response.pushKV("completedactivations", arrayCompletedActivations);

    return response;
}

static UniValue omni_getsto(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_getsto",
       "\nGet information and recipients of a send-to-owners transaction.\n",
       {
           {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "the hash of the transaction to lookup"},
           {"recipientfilter", RPCArg::Type::STR, RPCArg::DefaultHint{"\"*\" for all"}, "a filter for recipients"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction"},
               {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the sender"},
               {RPCResult::Type::BOOL, "ismine", "whether the transaction involes an address in the wallet"},
               {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
               {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
               {RPCResult::Type::STR_AMOUNT, "blocktime", "the timestamp of the block that contains the transaction"},
               {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
               {RPCResult::Type::NUM, "version", "the transaction version"},
               {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
               {RPCResult::Type::STR, "type", "the transaction type as string"},
               {RPCResult::Type::NUM, "propertyid", "the identifier of sent tokens"},
               {RPCResult::Type::BOOL, "divisible", "whether the sent tokens are divisible"},
               {RPCResult::Type::STR_AMOUNT, "amount", "the number of tokens sent to owners"},
               {RPCResult::Type::STR_AMOUNT, "totalstofee", "the fee paid by the sender, nominated in OMN or TOMN"},
               {RPCResult::Type::ARR, "recipients", "a list of recipients",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::STR, "address", "the Bitcoin address of the recipient"},
                       {RPCResult::Type::STR_AMOUNT, "amount", "the number of tokens sent to this recipient"},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getsto", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" \"*\"")
           + HelpExampleRpc("omni_getsto", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\", \"*\"")
       }
    }.Check(request);

    uint256 hash = ParseHashV(request.params[0], "txid");
    std::string filterAddress;
    if (request.params.size() > 1) filterAddress = ParseAddressOrWildcard(request.params[1]);

#ifdef ENABLE_WALLET
    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    UniValue txobj(UniValue::VOBJ);
    int populateResult = populateRPCTransactionObject(hash, txobj, "", true, filterAddress, pWallet.get());
    if (populateResult != 0) PopulateFailure(populateResult);

    return txobj;
}

static UniValue omni_gettrade(const JSONRPCRequest& request)
{
#ifdef ENABLE_WALLET
    auto [wallet, pWallet] = GetWalletFromContextForJSONRPCRequest(request);
#else
    std::unique_ptr<interfaces::Wallet> pWallet;
#endif

    RPCHelpMan{"omni_gettrade",
       "\nGet detailed information and trade matches for orders on the distributed token exchange.\n"
       "\nNote:\n"
       "The documentation only covers the output for a trade, but there are also cancel transactions with different properties.\n",
       {
           {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "the hash of the order to lookup"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::STR_HEX, "txid", "the hex-encoded hash of the transaction of the order"},
               {RPCResult::Type::STR, "sendingaddress", "the Bitcoin address of the trader"},
               {RPCResult::Type::BOOL, "ismine", "whether the order involes an address in the wallet"},
               {RPCResult::Type::NUM, "confirmations", "the number of transaction confirmations"},
               {RPCResult::Type::STR_AMOUNT, "fee", "the transaction fee in bitcoins"},
               {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the transaction"},
               {RPCResult::Type::BOOL, "valid", "whether the transaction is valid"},
               {RPCResult::Type::NUM, "version", "the transaction version"},
               {RPCResult::Type::NUM, "type_int", "the transaction type as number"},
               {RPCResult::Type::STR, "type", "the transaction type as string"},
               {RPCResult::Type::NUM, "propertyidforsale", "the identifier of the tokens put up for sale"},
               {RPCResult::Type::BOOL, "propertyidforsaleisdivisible", "whether the tokens for sale are divisible"},
               {RPCResult::Type::STR_AMOUNT, "amountforsale", "the amount of tokens initially offered"},
               {RPCResult::Type::NUM, "propertyiddesired", "the identifier of the tokens desired in exchange"},
               {RPCResult::Type::BOOL, "propertyiddesiredisdivisible", "whether the desired tokens are divisible"},
               {RPCResult::Type::STR_AMOUNT, "amountdesired", "the amount of tokens initially desired"},
               {RPCResult::Type::STR_AMOUNT, "unitprice", "the unit price (shown in the property desired)"},
               {RPCResult::Type::STR, "status" , "the status of the order (\"open\", \"cancelled\", \"filled\", ...)"},
               {RPCResult::Type::STR_HEX, "canceltxid", "the hash of the transaction that cancelled the order (if cancelled)"},
               {RPCResult::Type::ARR, "matches", "a list of matched orders and executed trades",
               {
                   {RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::STR_HEX, "txid", "the hash of the transaction that was matched against"},
                       {RPCResult::Type::NUM, "block", "the index of the block that contains this transaction"},
                       {RPCResult::Type::NUM, "blocktime", "the timestamp of the block that contains the match"},
                       {RPCResult::Type::STR, "address", "the Bitcoin address of the other trader"},
                       {RPCResult::Type::STR_AMOUNT, "amountsold", "the number of tokens sold in this trade"},
                       {RPCResult::Type::STR_AMOUNT, "amountreceived", "the number of tokens traded in exchange"},
                   }},
               }},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_gettrade", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
           + HelpExampleRpc("omni_gettrade", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
       }
    }.Check(request);

    uint256 hash = ParseHashV(request.params[0], "txid");

#ifdef ENABLE_WALLET
    if (wallet) {
        wallet->BlockUntilSyncedToCurrentChain();
    }
#endif

    UniValue txobj(UniValue::VOBJ);
    int populateResult = populateRPCTransactionObject(hash, txobj, "", true, "", pWallet.get());
    if (populateResult != 0) PopulateFailure(populateResult);

    return txobj;
}

static UniValue omni_getcurrentconsensushash(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getcurrentconsensushash",
       "\nReturns the consensus hash for all balances for the current block.\n",
       {},
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "block", "the index of the block this consensus hash applies to"},
               {RPCResult::Type::STR_HEX, "blockhash", "the hash of the corresponding block"},
               {RPCResult::Type::STR_HEX, "consensushash", "the consensus hash for the block"},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getcurrentconsensushash", "")
           + HelpExampleRpc("omni_getcurrentconsensushash", "")
       }
    }.Check(request);

    auto* pblockindex = GetActiveChain().Tip();
    uint256 blockHash = pblockindex->GetBlockHash();
    uint256 consensusHash = GetConsensusHash();

    UniValue response(UniValue::VOBJ);
    response.pushKV("block", pblockindex->nHeight);
    response.pushKV("blockhash", blockHash.GetHex());
    response.pushKV("consensushash", consensusHash.GetHex());

    return response;
}

static UniValue omni_getmetadexhash(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getmetadexhash",
       "\nReturns a hash of the current state of the MetaDEx (default) or orderbook.\n",
       {
           {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "hash orderbook (only trades selling propertyid)"},
       },
       RPCResult{
           RPCResult::Type::OBJ, "", "",
           {
               {RPCResult::Type::NUM, "block", "the index of the block this hash applies to"},
               {RPCResult::Type::STR_HEX, "blockhash", "the hash of the corresponding block"},
               {RPCResult::Type::NUM, "propertyid", "the market this hash applies to (or 0 for all markets)"},
               {RPCResult::Type::STR_HEX, "metadexhash", "the hash for the state of the MetaDEx/orderbook"},
           }
       },
       RPCExamples{
           HelpExampleCli("omni_getmetadexhash", "3")
           + HelpExampleRpc("omni_getmetadexhash", "3")
       }
    }.Check(request);

    uint32_t propertyId = 0;
    EnsureNotProcessingBlock();
    if (request.params.size() > 0) {
        propertyId = ParsePropertyId(request.params[0]);
        RequireExistingProperty(propertyId);
    }

    auto* pblockindex = GetActiveChain().Tip();
    uint256 blockHash = pblockindex->GetBlockHash();
    uint256 metadexHash = GetMetaDExHash(propertyId);

    UniValue response(UniValue::VOBJ);
    response.pushKV("block", pblockindex->nHeight);
    response.pushKV("blockhash", blockHash.GetHex());
    response.pushKV("propertyid", (uint64_t)propertyId);
    response.pushKV("metadexhash", metadexHash.GetHex());

    return response;
}

static UniValue omni_getbalanceshash(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getbalanceshash",
        "omni_getbalanceshash propertyid\n",
        {
            {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the property to hash balances for"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "block", "the index of the block this hash applies to"},
                {RPCResult::Type::STR_HEX, "blockhash", "the hash of the corresponding block"},
                {RPCResult::Type::NUM, "propertyid", "the property id of the hashed balances"},
                {RPCResult::Type::STR_HEX, "balanceshash", "the hash for the balances"},
            }
        },
        RPCExamples{
            HelpExampleCli("omni_getbalanceshash", "31")
            + HelpExampleRpc("omni_getbalanceshash", "31")
        }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);
    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    auto* pblockindex = GetActiveChain().Tip();
    uint256 blockHash = pblockindex->GetBlockHash();
    uint256 balancesHash = GetBalancesHash(propertyId);

    UniValue response(UniValue::VOBJ);
    response.pushKV("block", pblockindex->nHeight);
    response.pushKV("blockhash", blockHash.GetHex());
    response.pushKV("propertyid", (uint64_t)propertyId);
    response.pushKV("balanceshash", balancesHash.GetHex());

    return response;
}

static UniValue omni_exportsnapshot(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_exportsnapshot",
        "\nExports the current Omni state as a verified state snapshot (Fast sync Phase 2).\n",
        {
            {"directory", RPCArg::Type::STR, RPCArg::Optional::NO, "the directory to write the snapshot to"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "cutover_height", "the block height the snapshot was taken at"},
                {RPCResult::Type::STR_HEX, "blockhash", "the hash of the cutover block"},
                {RPCResult::Type::STR_HEX, "consensushash", "the consensus hash of the exported state"},
                {RPCResult::Type::STR_HEX, "statehash", "the snapshot state hash of the exported state (the replay-oracle hash that anchors an import)"},
            }
        },
        RPCExamples{
            HelpExampleCli("omni_exportsnapshot", "\"/path/to/snapshot\"")
            + HelpExampleRpc("omni_exportsnapshot", "\"/path/to/snapshot\"")
        }
    }.Check(request);

    EnsureNotProcessingBlock();
    const std::string dir = request.params[0].get_str();
    auto* pblockindex = GetActiveChain().Tip();
    if (pblockindex == nullptr) throw JSONRPCError(RPC_INTERNAL_ERROR, "No active chain tip");
    std::string error;
    if (!ExportSnapshot(fs::u8path(dir), pblockindex, error)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Snapshot export failed: " + error);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("cutover_height", pblockindex->nHeight);
    response.pushKV("blockhash", pblockindex->GetBlockHash().GetHex());
    response.pushKV("consensushash", GetConsensusHash().GetHex());
    response.pushKV("statehash", GetSnapshotStateHash().GetHex());
    return response;
}

static UniValue omni_verifysnapshot(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_verifysnapshot",
        "\nVerifies a state snapshot directory without loading it (Fast sync Phase 2). To bootstrap from a verified snapshot, restart with -omnisnapshot=<dir>.\n",
        {
            {"directory", RPCArg::Type::STR, RPCArg::Optional::NO, "the snapshot directory to verify"},
            {"oracleconsensushash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "replay-oracle snapshot state hash at the cutover height (the statehash omni_exportsnapshot reports on a fully replayed node)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "cutover_height", "the block height of the snapshot"},
                {RPCResult::Type::STR_HEX, "blockhash", "the hash of the cutover block"},
                {RPCResult::Type::STR_HEX, "consensushash", "the consensus hash committed to by the snapshot"},
                {RPCResult::Type::STR_HEX, "statehash", "the snapshot state hash committed to by the snapshot"},
                {RPCResult::Type::BOOL, "verified", "whether the snapshot passed verification"},
            }
        },
        RPCExamples{
            HelpExampleCli("omni_verifysnapshot", "\"/path/to/snapshot\"")
            + HelpExampleRpc("omni_verifysnapshot", "\"/path/to/snapshot\"")
        }
    }.Check(request);

    EnsureNotProcessingBlock();
    const std::string dir = request.params[0].get_str();
    const bool hasOracle = request.params.size() > 1;
    const uint256 oracleHash = hasOracle ? ParseHashV(request.params[1], "oracleconsensushash") : uint256();
    SnapshotManifest manifest;
    std::string error;
    if (!VerifySnapshotFiles(fs::u8path(dir), oracleHash, hasOracle, -1, manifest, error)) {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Snapshot verification failed: " + error);
    }
    UniValue response(UniValue::VOBJ);
    response.pushKV("cutover_height", manifest.cutover_height);
    response.pushKV("blockhash", manifest.block_hash.GetHex());
    response.pushKV("consensushash", manifest.consensus_hash.GetHex());
    response.pushKV("statehash", manifest.state_hash.GetHex());
    response.pushKV("verified", true);
    return response;
}

static UniValue omni_getpeginfo(const JSONRPCRequest& request)
{
    RPCHelpMan{"omni_getpeginfo",
        "\nReturns protocol-level peg state, coverage regime, epoch redemption queue, and oracle status for a pegged property (PEG-DESIGN.md §7 & §12).\n",
        {
            {"propertyid", RPCArg::Type::NUM, RPCArg::Optional::NO, "the pegged property identifier"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "propertyid", "the property identifier"},
                {RPCResult::Type::STR, "name", "the name of the property"},
                {RPCResult::Type::BOOL, "pegged", "whether the property is flagged as a pegged currency"},
                {RPCResult::Type::NUM, "pegmode", "1 for Phase A (in-kind fixed ratio), 2 for Phase B (USD parity via t-of-n oracles)"},
                {RPCResult::Type::STR, "pegmodelabel", "\"in-kind\" for Phase A or \"usd-parity\" for Phase B (Phase A is never labeled a USD peg)"},
                {RPCResult::Type::NUM, "bondpropertyid", "the collateral bond property identifier"},
                {RPCResult::Type::STR_AMOUNT, "bondtotal", "total collateral currently locked in BOND_RESERVE for this peg"},
                {RPCResult::Type::STR_AMOUNT, "supply", "total issued supply of the pegged property (including REDEEM_RESERVE)"},
                {RPCResult::Type::STR, "regime", "named coverage regime: \"IN_KIND_BACKED\" (Phase A) or \"OPEN\" / \"CUSHION\" / \"RECOVERY\" / \"STALE_EXIT\" (Phase B)"},
                {RPCResult::Type::NUM, "coveragebps", /*optional=*/true, "Phase B coverage ratio in basis points (null when supply is 0 or in Phase A)"},
                {RPCResult::Type::NUM, "coveragebufferbps", "configured Phase B coverage buffer in basis points"},
                {RPCResult::Type::NUM, "rationum", "Phase A fixed ratio numerator"},
                {RPCResult::Type::NUM, "ratioden", "Phase A fixed ratio denominator"},
                {RPCResult::Type::NUM, "epochblocks", "settlement epoch length in blocks"},
                {RPCResult::Type::NUM, "currentepoch", "current epoch index relative to peg creation block"},
                {RPCResult::Type::NUM, "nextsettlementblock", "block height of the next epoch settlement boundary"},
                {RPCResult::Type::STR_AMOUNT, "minredeem", "minimum redemption request size"},
                {RPCResult::Type::NUM, "withdrawdelayblocks", "timelock delay in blocks for excess bond withdrawals"},
                {RPCResult::Type::STR_AMOUNT, "queuedredemptions", "total pegged units currently queued in REDEEM_RESERVE awaiting epoch settlement"},
                {RPCResult::Type::NUM, "queuedentries", "number of distinct (address, epoch) redemption entries queued"},
                {RPCResult::Type::STR_AMOUNT, "lastprice", "active Phase B USD price per whole bond unit (8 decimals)"},
                {RPCResult::Type::NUM, "lastattestationblock", "block height of the active attestation round"},
                {RPCResult::Type::NUM, "lastattestationageblocks", "blocks elapsed since lastattestationblock (-1 if none)"},
                {RPCResult::Type::STR_AMOUNT, "pendingprice", "completed round candidate price awaiting next epoch promotion"},
                {RPCResult::Type::NUM, "pendingblock", "block height at which pendingprice completed (0 if none)"},
                {RPCResult::Type::NUM, "pendingactivationepoch", /*optional=*/true, "epoch index at which pendingprice will promote to lastprice (null if none)"},
                {RPCResult::Type::NUM, "pendingactivationblock", /*optional=*/true, "block height at which pendingprice will promote to lastprice (null if none)"},
                {RPCResult::Type::BOOL, "isbridgebond", "whether bridge-bond backed_supply tripwire enforcement is active"},
                {RPCResult::Type::STR_AMOUNT, "activebackedsupply", "active oracle-attested backed_supply for bridge collateral"},
                {RPCResult::Type::BOOL, "issuancebreakeractive", "whether >50% single-round price move circuit breaker is active"},
                {RPCResult::Type::NUM, "oraclethreshold", "active t-of-n oracle threshold"},
                {RPCResult::Type::ARR, "oracles", "active oracle addresses",
                    {
                        {RPCResult::Type::STR, "address", "oracle Bitcoin address"},
                    }},
                {RPCResult::Type::NUM, "pendingoraclethreshold", "timelocked pending oracle threshold (0 if none)"},
                {RPCResult::Type::ARR, "pendingoracles", "timelocked pending oracle addresses",
                    {
                        {RPCResult::Type::STR, "address", "pending oracle Bitcoin address"},
                    }},
                {RPCResult::Type::NUM, "pendingoracleeffectiveblock", "block height at which pending oracle set activates (0 if none)"},
            }
        },
        RPCExamples{
            HelpExampleCli("omni_getpeginfo", "3")
            + HelpExampleRpc("omni_getpeginfo", "3")
        }
    }.Check(request);

    uint32_t propertyId = ParsePropertyId(request.params[0]);
    EnsureNotProcessingBlock();
    RequireExistingProperty(propertyId);

    LOCK(cs_tally);

    CMPSPInfo::Entry sp;
    if (!pDbSpInfo->getSP(propertyId, sp)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property identifier does not exist");
    }
    if (!sp.peg_flag) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Property is not a pegged currency");
    }

    const int currentBlock = GetHeight();
    const int64_t supply = getTotalTokens(propertyId);
    const bool pegDivisible = isPropertyDivisible(propertyId);
    const bool bondDivisible = isPropertyDivisible(sp.bond_property);

    uint64_t currentEpoch = 0;
    int64_t nextSettlementBlock = sp.peg_creation_block + static_cast<int64_t>(sp.epoch_blocks);
    if (sp.epoch_blocks > 0 && currentBlock > sp.peg_creation_block) {
        const uint64_t blocksSince = static_cast<uint64_t>(currentBlock - sp.peg_creation_block);
        currentEpoch = blocksSince / sp.epoch_blocks;
        nextSettlementBlock = static_cast<int64_t>(sp.peg_creation_block) +
                              static_cast<int64_t>((currentEpoch + 1) * sp.epoch_blocks);
    }

    int64_t queuedTotal = 0;
    uint64_t queuedEntries = 0;
    for (const auto& kv : g_peg_redeem_queue) {
        if (kv.first.property_id == propertyId && kv.second > 0) {
            queuedTotal += kv.second;
            ++queuedEntries;
        }
    }

    std::string regimeStr;
    UniValue covBpsVal(UniValue::VNULL);
    if (sp.peg_mode == PEG_MODE_PHASE_A) {
        regimeStr = "IN_KIND_BACKED";
    } else {
        uint64_t covBps = 0;
        const uint64_t evalPrice = PegConservativePrice(
            sp.last_price, sp.pending_price, sp.pending_block,
            sp.next_pending_price, sp.next_pending_block);
        if (supply > 0) {
            if (evalPrice > 0) {
                PegCoverageBps(sp.bond_total, bondDivisible, evalPrice, supply, pegDivisible, covBps);
            }
            covBpsVal = UniValue(covBps);
            regimeStr = PegRegimeToString(ComputePegRegime(
                covBps, sp.coverage_buffer_bps, currentBlock, sp.last_attestation_block, sp.pending_block));
        } else {
            // Zero supply: peg is OPEN unless oracle feed has exceeded the 10x staleness escalation bound
            regimeStr = PegRegimeToString(ComputePegRegime(
                sp.coverage_buffer_bps, sp.coverage_buffer_bps, currentBlock, sp.last_attestation_block, sp.pending_block));
        }
    }

    UniValue pendingActEpochVal(UniValue::VNULL);
    UniValue pendingActBlockVal(UniValue::VNULL);
    if (sp.pending_block > 0 && sp.epoch_blocks > 0) {
        const int64_t minTargetBlock = static_cast<int64_t>(sp.pending_block) + static_cast<int64_t>(sp.epoch_blocks);
        const uint64_t delta = (minTargetBlock > sp.peg_creation_block)
            ? static_cast<uint64_t>(minTargetBlock - sp.peg_creation_block)
            : 0ULL;
        const uint64_t actEpoch = (delta + sp.epoch_blocks - 1) / sp.epoch_blocks;
        const int64_t actBlock = static_cast<int64_t>(sp.peg_creation_block) +
                                 static_cast<int64_t>(actEpoch * sp.epoch_blocks);
        pendingActEpochVal = UniValue(actEpoch);
        pendingActBlockVal = UniValue(actBlock);
    }

    const int64_t clampedMinRedeem = static_cast<int64_t>(
        std::min<uint64_t>(sp.min_redeem, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    const int64_t clampedLastPrice = static_cast<int64_t>(
        std::min<uint64_t>(sp.last_price, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    const int64_t clampedPendingPrice = static_cast<int64_t>(
        std::min<uint64_t>(sp.pending_price, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
    const int64_t clampedBackedSupply = static_cast<int64_t>(
        std::min<uint64_t>(sp.active_backed_supply, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));

    UniValue oraclesArr(UniValue::VARR);
    for (const auto& addr : sp.oracles) {
        oraclesArr.push_back(addr);
    }
    UniValue pendingOraclesArr(UniValue::VARR);
    for (const auto& addr : sp.pending_oracles) {
        pendingOraclesArr.push_back(addr);
    }

    UniValue response(UniValue::VOBJ);
    response.pushKV("propertyid", static_cast<uint64_t>(propertyId));
    response.pushKV("name", sp.name);
    response.pushKV("pegged", true);
    response.pushKV("pegmode", static_cast<uint64_t>(sp.peg_mode));
    response.pushKV("pegmodelabel", (sp.peg_mode == PEG_MODE_PHASE_A) ? "in-kind" : "usd-parity");
    response.pushKV("bondpropertyid", static_cast<uint64_t>(sp.bond_property));
    response.pushKV("bondtotal", FormatMP(sp.bond_property, sp.bond_total));
    response.pushKV("supply", FormatMP(propertyId, supply));
    response.pushKV("regime", regimeStr);
    response.pushKV("coveragebps", covBpsVal);
    response.pushKV("coveragebufferbps", static_cast<uint64_t>(sp.coverage_buffer_bps));
    response.pushKV("rationum", sp.ratio_num);
    response.pushKV("ratioden", sp.ratio_den);
    response.pushKV("epochblocks", static_cast<uint64_t>(sp.epoch_blocks));
    response.pushKV("currentepoch", currentEpoch);
    response.pushKV("nextsettlementblock", nextSettlementBlock);
    response.pushKV("minredeem", FormatMP(propertyId, clampedMinRedeem));
    response.pushKV("withdrawdelayblocks", static_cast<uint64_t>(sp.withdraw_delay_blocks));
    response.pushKV("queuedredemptions", FormatMP(propertyId, queuedTotal));
    response.pushKV("queuedentries", queuedEntries);
    response.pushKV("lastprice", FormatDivisibleMP(clampedLastPrice));
    response.pushKV("lastattestationblock", sp.last_attestation_block);
    response.pushKV("lastattestationageblocks",
                    (sp.last_attestation_block > 0 && currentBlock >= sp.last_attestation_block)
                        ? (currentBlock - sp.last_attestation_block)
                        : -1);
    response.pushKV("pendingprice", FormatDivisibleMP(clampedPendingPrice));
    response.pushKV("pendingblock", sp.pending_block);
    response.pushKV("pendingactivationepoch", pendingActEpochVal);
    response.pushKV("pendingactivationblock", pendingActBlockVal);
    response.pushKV("isbridgebond", sp.is_bridge_bond);
    response.pushKV("activebackedsupply", FormatMP(sp.bond_property, clampedBackedSupply));
    response.pushKV("issuancebreakeractive", sp.issuance_breaker_active);
    response.pushKV("oraclethreshold", static_cast<uint64_t>(sp.oracle_threshold));
    response.pushKV("oracles", oraclesArr);
    response.pushKV("pendingoraclethreshold", static_cast<uint64_t>(sp.pending_oracle_threshold));
    response.pushKV("pendingoracles", pendingOraclesArr);
    response.pushKV("pendingoracleeffectiveblock", sp.pending_oracle_effective_block);

    return response;
}

static const CRPCCommand commands[] =
{ //  category                             name                            actor (function)               argNames
  //  ------------------------------------ ------------------------------- ------------------------------ ----------
    { "omni layer (data retrieval)", "omni_getinfo",                   &omni_getinfo,                    {} },
    { "omni layer (data retrieval)", "omni_getactivations",            &omni_getactivations,             {} },
    { "omni layer (data retrieval)", "omni_getallbalancesforid",       &omni_getallbalancesforid,        {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getbalance",                &omni_getbalance,                 {"address", "propertyid"} },
    { "omni layer (data retrieval)", "omni_gettransaction",            &omni_gettransaction,             {"txid"} },
    { "omni layer (data retrieval)", "omni_gettransactions",           &omni_gettransactions,            {"txids"} },
    { "omni layer (data retrieval)", "omni_getproperty",               &omni_getproperty,                {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getpeginfo",                &omni_getpeginfo,                 {"propertyid"} },
    { "omni layer (data retrieval)", "omni_listproperties",            &omni_listproperties,             {} },
    { "omni layer (data retrieval)", "omni_getcrowdsale",              &omni_getcrowdsale,               {"propertyid", "verbose"} },
    { "omni layer (data retrieval)", "omni_getgrants",                 &omni_getgrants,                  {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getactivedexsells",         &omni_getactivedexsells,          {"address"} },
    { "omni layer (data retrieval)", "omni_getactivecrowdsales",       &omni_getactivecrowdsales,        {} },
    { "omni layer (data retrieval)", "omni_getorderbook",              &omni_getorderbook,               {"propertyid", "propertyid"} },
    { "omni layer (data retrieval)", "omni_getactivemarkets",          &omni_getactivemarkets,           {} },
    { "omni layer (data retrieval)", "omni_gettrade",                  &omni_gettrade,                   {"txid"} },
    { "omni layer (data retrieval)", "omni_getsto",                    &omni_getsto,                     {"txid", "recipientfilter"} },
    { "omni layer (data retrieval)", "omni_listblocktransactions",     &omni_listblocktransactions,      {"index"} },
    { "omni layer (data retrieval)", "omni_listblockstransactions",    &omni_listblockstransactions,     {"firstblock", "lastblock"} },
    { "omni layer (data retrieval)", "omni_listpendingtransactions",   &omni_listpendingtransactions,    {"address"} },
    { "omni layer (data retrieval)", "omni_getaddresstxhistory",      &omni_getaddresstxhistory,        {"address", "count", "skip", "startblock", "endblock"} },
    { "omni layer (data retrieval)", "omni_getallbalancesforaddress",  &omni_getallbalancesforaddress,   {"address"} },
    { "omni layer (data retrieval)", "omni_gettradehistoryforaddress", &omni_gettradehistoryforaddress,  {"address", "count", "propertyid"} },
    { "omni layer (data retrieval)", "omni_gettradehistoryforpair",    &omni_gettradehistoryforpair,     {"propertyid", "propertyidsecond", "count"} },
    { "omni layer (data retrieval)", "omni_getcurrentconsensushash",   &omni_getcurrentconsensushash,    {} },
    { "omni layer (data retrieval)", "omni_exportsnapshot",            &omni_exportsnapshot,             {"directory"} },
    { "omni layer (data retrieval)", "omni_verifysnapshot",            &omni_verifysnapshot,             {"directory", "oracleconsensushash"} },
    { "omni layer (data retrieval)", "omni_getpayload",                &omni_getpayload,                 {"txid"} },
    { "omni layer (data retrieval)", "omni_getseedblocks",             &omni_getseedblocks,              {"startblock", "endblock"} },
    { "omni layer (data retrieval)", "omni_getmetadexhash",            &omni_getmetadexhash,             {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getfeecache",               &omni_getfeecache,                {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getfeetrigger",             &omni_getfeetrigger,              {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getfeedistribution",        &omni_getfeedistribution,         {"distributionid"} },
    { "omni layer (data retrieval)", "omni_getfeedistributions",       &omni_getfeedistributions,        {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getbalanceshash",           &omni_getbalanceshash,            {"propertyid"} },
    { "omni layer (data retrieval)", "omni_getnonfungibletokens",      &omni_getnonfungibletokens,       {"address", "propertyid"} },
    { "omni layer (data retrieval)", "omni_getnonfungibletokendata",   &omni_getnonfungibletokendata,    {"propertyid", "tokenidstart", "tokenidend"} },
    { "omni layer (data retrieval)", "omni_getnonfungibletokenranges", &omni_getnonfungibletokenranges,  {"propertyid"} },
#ifdef ENABLE_WALLET
    { "omni layer (data retrieval)", "omni_listtransactions",          &omni_listtransactions,           {"address", "count", "skip", "startblock", "endblock"} },
    { "omni layer (data retrieval)", "omni_getfeeshare",               &omni_getfeeshare,                {"address", "ecosystem"} },
    { "omni layer (configuration)",  "omni_setautocommit",             &omni_setautocommit,              {"flag"}  },
    { "omni layer (data retrieval)", "omni_getwalletbalances",         &omni_getwalletbalances,          {"includewatchonly"} },
    { "omni layer (data retrieval)", "omni_getwalletaddressbalances",  &omni_getwalletaddressbalances,   {"includewatchonly"} },
#endif
    { "hidden",                      "mscrpc",                         &mscrpc,                          {"extra", "extra2", "extra3"}  },

    /* deprecated: */
    { "hidden",                      "getinfo_MP",                     &omni_getinfo,                    {}  },
    { "hidden",                      "getbalance_MP",                  &omni_getbalance,                 {"address", "propertyid"} },
    { "hidden",                      "getallbalancesforaddress_MP",    &omni_getallbalancesforaddress,   {"address"} },
    { "hidden",                      "getallbalancesforid_MP",         &omni_getallbalancesforid,        {"propertyid"} },
    { "hidden",                      "getproperty_MP",                 &omni_getproperty,                {"propertyid"} },
    { "hidden",                      "listproperties_MP",              &omni_listproperties,             {} },
    { "hidden",                      "getcrowdsale_MP",                &omni_getcrowdsale,               {"propertyid", "verbose"} },
    { "hidden",                      "getgrants_MP",                   &omni_getgrants,                  {"propertyid"} },
    { "hidden",                      "getactivedexsells_MP",           &omni_getactivedexsells,          {"address"} },
    { "hidden",                      "getactivecrowdsales_MP",         &omni_getactivecrowdsales,        {} },
    { "hidden",                      "getsto_MP",                      &omni_getsto,                     {"txid", "recipientfilter"} },
    { "hidden",                      "getorderbook_MP",                &omni_getorderbook,               {"propertyid", "propertyiddesired"} },
    { "hidden",                      "gettrade_MP",                    &omni_gettrade,                   {"txid"} },
    { "hidden",                      "gettransaction_MP",              &omni_gettransaction,             {"txid"} },
    { "hidden",                      "listblocktransactions_MP",       &omni_listblocktransactions,      {"index"} },
#ifdef ENABLE_WALLET
    { "hidden",                      "listtransactions_MP",            &omni_listtransactions,           {"address", "count", "skip", "startblock", "endblock"} },
#endif
};

void RegisterOmniDataRetrievalRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
