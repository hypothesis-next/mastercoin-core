// Copyright (c) 2026 The Omni Core developers
// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/**
 * @file qsb_rpc.cpp
 *
 * RPC commands for Quantum-Safe Bitcoin (QSB) pool integration.
 */

#include <omnicore/qsb/qsb_wallet.h>
#include <omnicore/qsb/qsb_spend_builder.h>
#include <omnicore/qsb/qsb_pregen_pool.h>
#include <omnicore/omnicore.h>

#include <chainparams.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <node/context.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/standard.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>

#ifdef ENABLE_WALLET
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#endif

#include <univalue.h>

#include <optional>
#include <variant>

#ifdef ENABLE_WALLET

namespace {

std::pair<std::shared_ptr<wallet::CWallet>, std::unique_ptr<interfaces::Wallet>>
GetQSBWalletForRequest(const JSONRPCRequest& request)
{
    if (request.mode != JSONRPCRequest::EXECUTE) {
        return {nullptr, nullptr};
    }
    auto& node_context = EnsureAnyNodeContext(request.context);
    if (!node_context.wallet_loader) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet loader not found");
    }
    auto wallet_context = node_context.wallet_loader->context();
    if (!wallet_context) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet context not found");
    }
    auto wallet_request = request;
    wallet_request.context = wallet_context;
    auto cwallet = wallet::GetWalletForJSONRPCRequest(wallet_request);
    if (!cwallet) {
        return {nullptr, nullptr};
    }
    return std::make_pair(cwallet, interfaces::MakeWallet(*wallet_context, cwallet));
}

/**
 * Decode a QSB address string to its QSB ID (20-byte QSBHash).
 */
bool DecodeQSBId(const std::string& addr_str, uint160& qsbId, std::string& error)
{
    CTxDestination dest = DecodeDestination(addr_str);
    if (!IsValidDestination(dest)) {
        error = "Invalid address";
        return false;
    }
    const QSBHash* qsb = std::get_if<QSBHash>(&dest);
    if (qsb == nullptr) {
        error = "Address is not a QSB address (expected qs1/qst1/qsrt1)";
        return false;
    }
    qsbId = static_cast<uint160>(*qsb);
    return true;
}

} // namespace

/**
 * Returns the QSB pool status.
 */
static UniValue qsbpoolstatus(const JSONRPCRequest& request)
{
    RPCHelpMan{"qsbpoolstatus",
        "\nReturns the Quantum-Safe Bitcoin pool status.\n"
        "\nShows how many ready QSB outputs are available in the pre-generation pool.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "ready", "Number of ready QSB outputs in pool"},
                {RPCResult::Type::NUM, "target", "Target pool size"},
                {RPCResult::Type::BOOL, "running", "Whether the pool worker is running"},
                {RPCResult::Type::OBJ, "config", "Pool configuration",
                {
                    {RPCResult::Type::NUM, "max_size", "Maximum pool size"},
                    {RPCResult::Type::NUM, "min_size", "Minimum pool size before refill"},
                    {RPCResult::Type::NUM, "hors_num_keys", "Number of HORS keys per output"},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("qsbpoolstatus", "")
            + HelpExampleRpc("qsbpoolstatus", "")
        }
    }.Check(request);

    auto [pwallet, iwallet] = GetQSBWalletForRequest(request);
    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    QSBWallet& qsb = GetOrCreateQSBWallet(*pwallet);

    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;
    qsb.GetPoolStatus(ready_count, target_count, is_running);

    UniValue result(UniValue::VOBJ);
    result.pushKV("ready", ready_count);
    result.pushKV("target", target_count);
    result.pushKV("running", is_running);

    UniValue config(UniValue::VOBJ);
    config.pushKV("max_size", QSBWallet::DEFAULT_MAX_POOL_SIZE);
    config.pushKV("min_size", QSBWallet::DEFAULT_MIN_POOL_SIZE);
    config.pushKV("hors_num_keys", QSBWallet::DEFAULT_HORS_NUM_KEYS);
    result.pushKV("config", config);

    return result;
}

/**
 * Creates a new QSB address from the pool.
 */
static UniValue createqsbaddress(const JSONRPCRequest& request)
{
    RPCHelpMan{"createqsbaddress",
        "\nCreates a new Quantum-Safe Bitcoin address from the pre-generation pool.\n"
        "\nThe address is derived from the assembled Config A bare script\n"
        "(Config A: n=150, t_signed=8 with bonus selections, ~9,650 bytes).\n",
        {
            {"config", RPCArg::Type::STR, RPCArg::Default{"Config_A"}, "QSB config name (default: \"Config_A\")"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The QSB address (Bech32 encoded: qs1... for mainnet, qst1... for testnet/signet, qsrt1... for regtest)"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The raw scriptPubKey (hex, ~9650 bytes for Config A)"},
                {RPCResult::Type::STR, "status", "Address creation status (\"ready\" or \"generating\")"},
                {RPCResult::Type::NUM, "pool_ready", "Number of ready outputs remaining in pool"},
                {RPCResult::Type::NUM, "script_size", "Size of assembled script in bytes"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbaddress", "")
            + HelpExampleCli("createqsbaddress", "\"Config_A\"")
            + HelpExampleRpc("createqsbaddress", "")
            + HelpExampleRpc("createqsbaddress", "\"Config_A\"")
        }
    }.Check(request);

    auto [pwallet, iwallet] = GetQSBWalletForRequest(request);
    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    wallet::EnsureWalletIsUnlocked(*pwallet);

    QSBWallet& qsb = GetOrCreateQSBWallet(*pwallet);

    // Wait briefly if the lazily-started pool is still warming its first entry
    uint160 qsbId;
    CScript scriptPubKey;
    if (!qsb.CreateQSBAddress(qsbId, scriptPubKey, /*timeout_ms=*/5000)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Failed to create QSB address. Pool may be exhausted. Try again in a few moments.");
    }

    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;
    qsb.GetPoolStatus(ready_count, target_count, is_running);

    QSBHash qsbHash(qsbId);
    std::string address = EncodeDestination(qsbHash);

    UniValue result(UniValue::VOBJ);
    result.pushKV("address", address);
    result.pushKV("scriptPubKey", HexStr(scriptPubKey));
    result.pushKV("status", "ready");
    result.pushKV("pool_ready", ready_count);
    result.pushKV("script_size", static_cast<int>(scriptPubKey.size()));

    return result;
}

/**
 * Creates a QSB spending transaction.
 */
static UniValue createqsbspend(const JSONRPCRequest& request)
{
    RPCHelpMan{"createqsbspend",
        "\nCreates a spending transaction for a QSB-locked UTXO.\n"
        "\nRequires that the QSB material has been stored for this outpoint\n"
        "(via fundqsbaddress or registerqsbfunding).\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The txid of the QSB UTXO"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The vout index of the QSB UTXO"},
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "The destination address"},
            {"locktime", RPCArg::Type::NUM, RPCArg::Optional::NO, "nLockTime from GPU pinning search"},
            {"round1_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 1",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"round2_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 2",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"omni_payload", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional Omni OP_RETURN payload (hex)"},
            {"helper_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Explicit helper UTXO txid (Config A input 0). Omit to auto-select from wallet"},
            {"helper_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Helper UTXO vout index (required if helper_txid is set)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                {RPCResult::Type::STR_HEX, "rawtx", "The raw transaction hex"},
                {RPCResult::Type::NUM, "size", "Transaction size in bytes"},
                {RPCResult::Type::STR, "status", "success"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbspend",
                "\"abc123...\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" 700000 "
                "\"[0,1,2,3,4,5,6,7,8]\" \"[0,1,2,3,4,5,6,7,8]\"")
        }
    }.Check(request);

    auto [pwallet, iwallet] = GetQSBWalletForRequest(request);
    if (!pwallet || !iwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
    }

    wallet::EnsureWalletIsUnlocked(*pwallet);

    // Parse outpoint
    uint256 txid = ParseHashV(request.params[0], "txid");
    int vout = request.params[1].getInt<int>();
    if (vout < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be >= 0");
    }
    COutPoint outpoint(txid, static_cast<uint32_t>(vout));

    // Parse destination address to script (refuse QSBHash / empty scripts)
    CTxDestination dest = DecodeDestination(request.params[2].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid destination address");
    }
    if (std::holds_alternative<QSBHash>(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Destination cannot be a QSB address without its full bare script");
    }
    CScript destScript = GetScriptForDestination(dest);
    if (destScript.empty()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Destination address does not map to a spendable scriptPubKey");
    }

    // Parse locktime
    uint32_t locktime = static_cast<uint32_t>(request.params[3].getInt<int64_t>());

    // Parse round indices
    std::vector<int> r1_indices, r2_indices;
    const UniValue& r1_arr = request.params[4].get_array();
    for (unsigned int i = 0; i < r1_arr.size(); i++) {
        r1_indices.push_back(r1_arr[i].getInt<int>());
    }
    const UniValue& r2_arr = request.params[5].get_array();
    for (unsigned int i = 0; i < r2_arr.size(); i++) {
        r2_indices.push_back(r2_arr[i].getInt<int>());
    }

    // Parse optional Omni payload (treat both JSON null and empty string as omitted)
    std::vector<unsigned char> omniPayload;
    if (request.params.size() > 6 && !request.params[6].isNull() && !request.params[6].get_str().empty()) {
        omniPayload = ParseHexV(request.params[6], "omni_payload");
    }

    // Optional explicit helper outpoint (params 7/8: helper_txid, helper_vout)
    std::optional<COutPoint> helperOutpoint;
    if (request.params.size() > 7 && !request.params[7].isNull()) {
        if (request.params.size() <= 8 || request.params[8].isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_txid provided without helper_vout");
        }
        uint256 helperTxid = ParseHashV(request.params[7], "helper_txid");
        int helperVout = request.params[8].getInt<int>();
        if (helperVout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_vout must be >= 0");
        }
        helperOutpoint = COutPoint(helperTxid, static_cast<uint32_t>(helperVout));
    }

    QSBWallet& qsb = GetOrCreateQSBWallet(*pwallet);

    CMutableTransaction tx;
    std::string error;
    if (!qsb.CreateQSBSpendTx(iwallet.get(), outpoint, destScript, omniPayload,
                              locktime, r1_indices, r2_indices, tx, error,
                              helperOutpoint)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    CTransaction finalTx(tx);

    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", finalTx.GetHash().ToString());
    result.pushKV("rawtx", EncodeHexTx(finalTx));
    result.pushKV("size", static_cast<int>(::GetSerializeSize(finalTx, PROTOCOL_VERSION)));
    result.pushKV("status", "success");
    return result;
}

/**
 * fundqsbaddress — fund a QSB address with a full-script output.
 */
static UniValue fundqsbaddress(const JSONRPCRequest& request)
{
    RPCHelpMan{"fundqsbaddress",
        "\nFunds a Quantum-Safe Bitcoin address with a full bare-script output.\n"
        "\nCoin selection, change output, and fee estimation are handled by the\n"
        "wallet. The funding outpoint is registered automatically so that\n"
        "createqsbspend can spend the UTXO.\n",
        {
            {"qsb_id", RPCArg::Type::STR, RPCArg::Optional::NO, "The QSB address (qs1/qst1/qsrt1...) to fund"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount to spend in " + CURRENCY_UNIT},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The funding transaction id"},
                {RPCResult::Type::NUM, "vout", "The output index carrying the QSB script"},
                {RPCResult::Type::NUM, "script_size", "Assembled script size in bytes"},
                {RPCResult::Type::STR, "status", "success"},
            }
        },
        RPCExamples{
            HelpExampleCli("fundqsbaddress", "qsrt1... 10.0")
            + HelpExampleRpc("fundqsbaddress", "\"qsrt1...\", 10.0")
        }
    }.Check(request);

    auto [pwallet, iwallet] = GetQSBWalletForRequest(request);
    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    wallet::EnsureWalletIsUnlocked(*pwallet);

    uint160 qsbId;
    std::string decodeError;
    if (!DecodeQSBId(request.params[0].get_str(), qsbId, decodeError)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
    }

    CAmount nAmount = AmountFromValue(request.params[1]);
    if (nAmount <= 0) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for fund");
    }

    QSBWallet& qsb = GetOrCreateQSBWallet(*pwallet);

    // Non-destructive probe first so failed attempts never consume pending material.
    QSBScriptMaterial material;
    CScript qsbScript;
    if (!qsb.PeekPendingMaterial(qsbId, material, qsbScript)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "No pending QSB material for this address. Call createqsbaddress first "
            "(pending material exists only between createqsbaddress and a successful fund).");
    }

    const CAmount curBalance = wallet::GetBalance(*pwallet, /*min_depth=*/0, /*avoid_reuse=*/false).m_mine_trusted;
    if (nAmount > curBalance) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
    }

    std::vector<wallet::CRecipient> vecSend;
    wallet::CRecipient recipient = {qsbScript, nAmount, /*fSubtractFeeFromAmount=*/true};
    vecSend.push_back(recipient);

    wallet::CCoinControl coin_control;
    constexpr int RANDOM_CHANGE_POSITION = -1;
    auto res = wallet::CreateTransaction(*pwallet, vecSend, RANDOM_CHANGE_POSITION, coin_control, /*sign=*/true);
    if (!res) {
        throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
    }
    const CTransactionRef& txRef = res->tx;

    // Find the QSB output index (the full-script output).
    int qsb_vout = -1;
    for (size_t i = 0; i < txRef->vout.size(); ++i) {
        if (txRef->vout[i].scriptPubKey == qsbScript) {
            qsb_vout = static_cast<int>(i);
            break;
        }
    }
    if (qsb_vout < 0) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Internal error: QSB output missing from funding tx");
    }

    pwallet->CommitTransaction(txRef, /*mapValue=*/{}, /*orderForm=*/{});

    // Consume pending entry and store it against the ACTUAL funding outpoint.
    if (!qsb.TakePendingMaterial(qsbId, material, qsbScript)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "Pending QSB material vanished during funding (concurrent fund attempt?)");
    }
    const uint256 fundingTxid = txRef->GetHash();
    qsb.StoreMaterial(COutPoint(fundingTxid, static_cast<uint32_t>(qsb_vout)),
                      material, QSBConfig::ConfigA(), qsbScript,
                      txRef->vout[qsb_vout].nValue);

    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", fundingTxid.ToString());
    result.pushKV("vout", qsb_vout);
    result.pushKV("script_size", static_cast<int>(qsbScript.size()));
    result.pushKV("status", "success");
    return result;
}

/**
 * registerqsbfunding — bridge the funding outpoint for an already-broadcast
 * funding transaction.
 */
static UniValue registerqsbfunding(const JSONRPCRequest& request)
{
    RPCHelpMan{"registerqsbfunding",
        "\nRegisters the actual funding outpoint for a QSB address whose pending\n"
        "material was created via createqsbaddress. Use when the funding tx was\n"
        "built/broadcast outside fundqsbaddress.\n",
        {
            {"qsb_id", RPCArg::Type::STR, RPCArg::Optional::NO, "The QSB address whose material to register"},
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The funding transaction id"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output index carrying the QSB script"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "status", "\"registered\" on success"},
                {RPCResult::Type::STR, "outpoint", "The registered outpoint (txid:vout)"},
            }
        },
        RPCExamples{
            HelpExampleCli("registerqsbfunding", "qsrt1... \"<txid>\" 1")
            + HelpExampleRpc("registerqsbfunding", "\"qsrt1...\", \"<txid>\", 1")
        }
    }.Check(request);

    auto [pwallet, iwallet] = GetQSBWalletForRequest(request);
    if (!pwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    wallet::EnsureWalletIsUnlocked(*pwallet);

    uint160 qsbId;
    std::string decodeError;
    if (!DecodeQSBId(request.params[0].get_str(), qsbId, decodeError)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
    }

    uint256 txid = ParseHashV(request.params[1], "txid");
    int vout = request.params[2].getInt<int>();
    if (vout < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be non-negative");
    }

    // Look up the funding transaction from the wallet first, then fall back to
    // chain/mempool lookup via mastercore::GetTransaction.
    CTransactionRef txRef;
    {
        LOCK(pwallet->cs_wallet);
        if (const wallet::CWalletTx* wtx = pwallet->GetWalletTx(txid)) {
            txRef = wtx->tx;
        }
    }
    if (!txRef) {
        int blockHeight = 0;
        if (!::GetTransaction(txid, txRef, blockHeight)) {
            txRef.reset();
        }
    }
    if (!txRef || vout >= static_cast<int>(txRef->vout.size())) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Funding txid not found in wallet/mempool/chain (enable -txindex for external lookups), "
            "or vout out of range for this transaction");
    }
    CAmount amount = txRef->vout[vout].nValue;

    QSBWallet& qsb = GetOrCreateQSBWallet(*pwallet);

    // Security hardening: verify the registered outpoint carries the pending QSB script.
    {
        QSBScriptMaterial probe_material;
        CScript probe_script;
        if (qsb.PeekPendingMaterial(qsbId, probe_material, probe_script)
            && txRef->vout[vout].scriptPubKey != probe_script) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                "Funding outpoint scriptPubKey does not match the pending QSB material");
        }
    }

    if (!qsb.RegisterFunding(qsbId, COutPoint(txid, static_cast<uint32_t>(vout)), amount)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "No pending QSB material for this address. "
            "Pending material exists only between createqsbaddress and registration.");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("status", "registered");
    result.pushKV("outpoint", txid.ToString() + ":" + std::to_string(vout));
    return result;
}

// Register QSB RPC commands
static const CRPCCommand commands[] =
{ //  category              name                  actor                 argNames
  //  -------------------  --------------------  --------------------  ----------
    { "qsb",               "qsbpoolstatus",      &qsbpoolstatus,       {} },
    { "qsb",               "createqsbaddress",   &createqsbaddress,    {"config"} },
    { "qsb",               "fundqsbaddress",     &fundqsbaddress,      {"qsb_id", "amount"} },
    { "qsb",               "registerqsbfunding", &registerqsbfunding,  {"qsb_id", "txid", "vout"} },
    { "qsb",               "createqsbspend",     &createqsbspend,      {"txid", "vout", "destination", "locktime", "round1_indices", "round2_indices", "omni_payload", "helper_txid", "helper_vout"} },
};

void RegisterQSBRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}

#endif // ENABLE_WALLET
