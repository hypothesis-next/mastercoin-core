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
#include <coins.h>
#include <consensus/consensus.h>
#include <core_io.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <node/context.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#ifdef ENABLE_WALLET
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#endif

#include <univalue.h>

#include <limits>
#include <map>
#include <optional>
#include <variant>

#ifdef ENABLE_WALLET

namespace {

static std::string GetQSBPersistenceNote(const wallet::CWallet& wallet)
{
    if (wallet.IsCrypted()) {
        return "QSB key material is persisted encrypted in wallet.dat (AES-256-CBC under wallet master key). "
               "Back up wallet.dat after generating or funding new one-time QSB HORS addresses.";
    }
    return "QSB key material is persisted in wallet.dat (wallet is currently unencrypted; run encryptwallet "
           "to AES-256-CBC encrypt HORS preimages at rest, and back up wallet.dat after funding).";
}

void EnsureQSBNetworkAllowed()
{
    if (Params().NetworkIDString() == "main") {
        throw JSONRPCError(RPC_MISC_ERROR,
            "QSB wallet RPCs are disabled on mainnet while QSB_BLOCK is NEVER_ACTIVATED_BLOCK.");
    }
}

struct QSBWalletHandle {
    node::NodeContext* node{nullptr};
    std::shared_ptr<wallet::CWallet> pwallet;
    std::unique_ptr<interfaces::Wallet> iwallet;
    std::shared_ptr<QSBWallet> qsb;
};

QSBWalletHandle GetQSBWalletForRequest(const JSONRPCRequest& request)
{
    QSBWalletHandle h;
    if (request.mode != JSONRPCRequest::EXECUTE) {
        return h;
    }
    auto& node_context = EnsureAnyNodeContext(request.context);
    h.node = &node_context;
    if (!node_context.wallet_loader) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet loader not found");
    }
    auto wallet_context = node_context.wallet_loader->context();
    if (!wallet_context) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Wallet context not found");
    }
    auto wallet_request = request;
    wallet_request.context = wallet_context;
    h.pwallet = wallet::GetWalletForJSONRPCRequest(wallet_request);
    if (!h.pwallet) {
        return h;
    }
    h.iwallet = interfaces::MakeWallet(*wallet_context, h.pwallet);
    h.qsb = GetOrCreateQSBWallet(*h.pwallet);
    return h;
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

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.qsb) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;
    h.qsb->GetPoolStatus(ready_count, target_count, is_running);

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
        "(Config A: n=150, t1=8+1b, t2=7+2b, SHA256, ~9,783 bytes).\n"
        "\nKey material is durably persisted to wallet.dat (AES-256-CBC encrypted when the wallet is encrypted).\n",
        {
            {"config", RPCArg::Type::STR, RPCArg::Default{"Config_A"}, "QSB config name (currently only \"Config_A\" is supported)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The QSB address (Bech32 encoded: qs1/qst1/qsrt1...)"},
                {RPCResult::Type::STR, "payment_code", "Self-verifying checksummed QSB payment code (qsb1/qsbt1/qsbrt1...) safe to share as a single string without JSON"},
                {RPCResult::Type::STR_HEX, "scriptPubKey", "The raw scriptPubKey (hex, ~9783 bytes for Config A)"},
                {RPCResult::Type::STR, "status", "Address creation status (\"ready\")"},
                {RPCResult::Type::NUM, "pool_ready", "Number of ready outputs remaining in pool"},
                {RPCResult::Type::NUM, "script_size", "Size of assembled script in bytes"},
                {RPCResult::Type::STR, "warnings", "Operational notes (wallet.dat encryption and backup guidance)"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbaddress", "")
            + HelpExampleCli("createqsbaddress", "\"Config_A\"")
            + HelpExampleRpc("createqsbaddress", "")
            + HelpExampleRpc("createqsbaddress", "\"Config_A\"")
        }
    }.Check(request);

    EnsureQSBNetworkAllowed();

    if (request.params.size() > 0 && !request.params[0].isNull()) {
        const std::string cfg = request.params[0].get_str();
        if (cfg != "Config_A") {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                "Unsupported QSB config \"" + cfg + "\" (only \"Config_A\" is supported)");
        }
    }

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.qsb) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    wallet::EnsureWalletIsUnlocked(*h.pwallet);

    uint160 qsbId;
    CScript scriptPubKey;
    if (!h.qsb->CreateQSBAddress(qsbId, scriptPubKey, /*timeout_ms=*/5000)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "Failed to create QSB address. Pool may be warming up or pending material cap (" +
            std::to_string(QSBWallet::MAX_PENDING_MATERIAL) + ") reached.");
    }

    int ready_count = 0;
    int target_count = 0;
    bool is_running = false;
    h.qsb->GetPoolStatus(ready_count, target_count, is_running);

    QSBHash qsbHash(qsbId);
    std::string address = EncodeDestination(qsbHash);
    std::string paymentCode = QSBWallet::EncodePaymentCode(scriptPubKey, Params());

    UniValue result(UniValue::VOBJ);
    result.pushKV("address", address);
    result.pushKV("payment_code", paymentCode);
    result.pushKV("scriptPubKey", HexStr(scriptPubKey));
    result.pushKV("status", "ready");
    result.pushKV("pool_ready", ready_count);
    result.pushKV("script_size", static_cast<int>(scriptPubKey.size()));
    result.pushKV("warnings", GetQSBPersistenceNote(*h.pwallet));

    return result;
}

/**
 * Resolve a spend destination string to its output scriptPubKey.
 *
 * Supports:
 *   1. Classical Bitcoin addresses (P2WPKH, P2TR, P2PKH, P2SH)
 *   2. Own pending QSB addresses (`qs1`/`qst1`/`qsrt1`) for self-rotation
 *   3. Any valid network-matching QSB Payment Code (`qsb1`/`qsbt1`/`qsbrt1`)
 *      enabling direct QSB-to-QSB transfers to an external recipient with zero JSON.
 */
static CScript ResolveQSBSpendDestination(const QSBWallet& qsb,
                                          const std::string& addrStr,
                                          bool& outDestIsQSB,
                                          bool& outDestIsOwnQSB,
                                          std::string& outCanonicalAddr)
{
    outDestIsQSB = false;
    outDestIsOwnQSB = false;
    outCanonicalAddr = addrStr;

    if (QSBWallet::IsPaymentCode(addrStr)) {
        CScript extScript;
        uint160 extQsbId;
        std::string decodeErr;
        if (!QSBWallet::DecodePaymentCode(addrStr, Params(), extScript, extQsbId, decodeErr)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeErr);
        }
        outDestIsQSB = true;
        CScript ownPending;
        outDestIsOwnQSB = qsb.PeekPendingScript(extQsbId, ownPending) && !ownPending.empty();
        outCanonicalAddr = EncodeDestination(QSBHash(extQsbId));
        return extScript;
    }

    CTxDestination dest = DecodeDestination(addrStr);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid destination address");
    }
    if (dest == ::ExodusAddress()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Refusing ExodusAddress as QSB spend destination (Omni consensus reserves ExodusAddress)");
    }
    if (std::holds_alternative<WitnessUnknown>(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Unsupported WitnessUnknown destination address for QSB spend");
    }
    if (std::holds_alternative<QSBHash>(dest)) {
        const uint160 destQsbId(std::get<QSBHash>(dest));
        CScript pendingScript;
        if (!qsb.PeekPendingScript(destQsbId, pendingScript) || pendingScript.empty()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                "Destination QSB address has no available pending material in this wallet "
                "(generate a fresh QSB destination with createqsbaddress, or paste the recipient's "
                "qsb1.../qsbt1... payment code)");
        }
        outDestIsQSB = true;
        outDestIsOwnQSB = true;
        outCanonicalAddr = EncodeDestination(dest);
        return pendingScript;
    }
    CScript destScript = GetScriptForDestination(dest);
    if (destScript.empty()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Destination address does not map to a spendable scriptPubKey");
    }
    outCanonicalAddr = EncodeDestination(dest);
    return destScript;
}

/**
 * Creates a QSB spending transaction (including wallet signing of helper inputs).
 */
static UniValue createqsbspend(const JSONRPCRequest& request)
{
    RPCHelpMan{"createqsbspend",
        "\nCreates a spending transaction for a QSB-locked UTXO.\n"
        "\nRequires that the QSB material has been stored for this outpoint\n"
        "(via fundqsbaddress or registerqsbfunding). Supports both classical\n"
        "destinations and pending QSB addresses created via createqsbaddress\n"
        "(enabling pure QSB-to-QSB rotation). Automatically signs helper inputs\n"
        "via the wallet and enforces one-time HORS material consumption.\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The txid of the QSB UTXO"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The vout index of the QSB UTXO"},
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "Destination address (classical, own pending qs1/qst1/qsrt1..., or recipient's qsb1/qsbt1/qsbrt1... payment code)"},
            {"locktime", RPCArg::Type::NUM, RPCArg::Optional::NO, "nLockTime from GPU pinning search (0..4294967295)"},
            {"round1_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 1",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"round2_indices", RPCArg::Type::ARR, RPCArg::Optional::NO, "Selected HORS indices for round 2",
                {{"index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "A HORS index"}}},
            {"omni_payload", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional OP_RETURN payload hex (<=80B: Omni Class C 6f6d6e69... when QSB_BLOCK is active, or 48-byte Shielded MSC1 anchor)"},
            {"helper_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Explicit helper UTXO txid (Config A input 0). Omit to auto-select smallest wallet UTXO"},
            {"helper_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Helper UTXO vout index (required if helper_txid is set)"},
            {"sequence", RPCArg::Type::NUM, RPCArg::Default{4294967294}, "nSequence for the QSB input (from GPU pinning search, 0..4294967295)"},
            {"allow_reuse", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow rebuilding a spend for an outpoint whose one-time HORS material was already used"},
            {"allow_unsolved_template", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow building a structural template when GPU EC puzzles are not solved (testing only; NOT broadcastable)"},
            {"fee_sat", RPCArg::Type::NUM, RPCArg::Default{31000}, "Transaction fee in satoshis (must match exportqsbgrind fee_sat)"},
            {"helper2_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional second helper UTXO txid (input 1, used when omni_payload is set; omit to auto-select)"},
            {"helper2_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Second helper UTXO vout index (required if helper2_txid is set)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                {RPCResult::Type::STR_HEX, "rawtx", "The raw transaction hex"},
                {RPCResult::Type::NUM, "size", "Transaction size in bytes"},
                {RPCResult::Type::BOOL, "helper_signed", "Whether all helper inputs were signed and verified by the wallet"},
                {RPCResult::Type::NUM, "qsb_input_index", "Input index of the QSB input (1 for 1-output spend, 2 for 2-output OP_RETURN spend)"},
                {RPCResult::Type::STR, "dest_address", "Canonical destination address (qs1/qst1/qsrt1... for QSB destinations)"},
                {RPCResult::Type::BOOL, "dest_is_qsb", "Whether the output pays a bare QSB script (own rotation or external payment code)"},
                {RPCResult::Type::BOOL, "dest_is_own_qsb", "Whether the QSB destination belongs to this wallet's pending pool"},
                {RPCResult::Type::NUM, "dest_qsb_vout", /*optional=*/true, "Output index of the destination QSB script (pass to registerqsbfunding after broadcast)"},
                {RPCResult::Type::STR, "status", "success"},
                {RPCResult::Type::STR, "warnings", /*optional=*/true, "Warnings (e.g. unsolved template or post-broadcast registration reminder)"},
            }
        },
        RPCExamples{
            HelpExampleCli("createqsbspend",
                "\"abc123...\" 0 \"" + EXAMPLE_ADDRESS[0] + "\" 700000 "
                "\"[0,1,2,3,4,5,6,7,8]\" \"[0,1,2,3,4,5,6,7,8]\"")
        }
    }.Check(request);

    EnsureQSBNetworkAllowed();

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.iwallet || !h.qsb) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
    }

    wallet::EnsureWalletIsUnlocked(*h.pwallet);

    // Parse outpoint
    uint256 txid = ParseHashV(request.params[0], "txid");
    int vout = request.params[1].getInt<int>();
    if (vout < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be >= 0");
    }
    COutPoint outpoint(txid, static_cast<uint32_t>(vout));

    // Resolve destination address (classical, own pending QSB, or external QSB payment code)
    bool destIsQSB = false;
    bool destIsOwnQSB = false;
    std::string canonicalDestAddr;
    const std::string destAddrStr = request.params[2].get_str();
    CScript destScript = ResolveQSBSpendDestination(*h.qsb, destAddrStr, destIsQSB, destIsOwnQSB, canonicalDestAddr);

    // Parse locktime with strict uint32_t bounds check (no silent wraparound)
    int64_t locktime_raw = request.params[3].getInt<int64_t>();
    if (locktime_raw < 0 || locktime_raw > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "locktime must be in range [0, 4294967295]");
    }
    uint32_t locktime = static_cast<uint32_t>(locktime_raw);

    // Parse round indices with upfront length cap
    std::vector<int> r1_indices, r2_indices;
    const UniValue& r1_arr = request.params[4].get_array();
    const UniValue& r2_arr = request.params[5].get_array();
    if (r1_arr.size() > 64 || r2_arr.size() > 64) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "round1_indices / round2_indices array exceeds maximum length (64)");
    }
    r1_indices.reserve(r1_arr.size());
    for (unsigned int i = 0; i < r1_arr.size(); i++) {
        r1_indices.push_back(r1_arr[i].getInt<int>());
    }
    r2_indices.reserve(r2_arr.size());
    for (unsigned int i = 0; i < r2_arr.size(); i++) {
        r2_indices.push_back(r2_arr[i].getInt<int>());
    }

    // Parse optional OP_RETURN payload (treat both JSON null and empty string as omitted)
    std::vector<unsigned char> omniPayload;
    if (request.params.size() > 6 && !request.params[6].isNull() && !request.params[6].get_str().empty()) {
        omniPayload = ParseHexV(request.params[6], "omni_payload");
    }

    // Optional explicit helper outpoint (params 7/8: helper_txid, helper_vout)
    std::optional<COutPoint> helperOutpoint;
    const bool has_helper_txid = (request.params.size() > 7 && !request.params[7].isNull() &&
                                  (!request.params[7].isStr() || !request.params[7].get_str().empty()));
    const bool has_helper_vout = (request.params.size() > 8 && !request.params[8].isNull());
    if (has_helper_txid != has_helper_vout) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_txid and helper_vout must be provided together");
    }
    if (has_helper_txid) {
        uint256 helperTxid = ParseHashV(request.params[7], "helper_txid");
        int helperVout = request.params[8].getInt<int>();
        if (helperVout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_vout must be >= 0");
        }
        helperOutpoint = COutPoint(helperTxid, static_cast<uint32_t>(helperVout));
    }

    // Optional sequence (param 9)
    uint32_t qsbSequence = 0xfffffffe;
    if (request.params.size() > 9 && !request.params[9].isNull()) {
        int64_t seq_raw = request.params[9].getInt<int64_t>();
        if (seq_raw < 0 || seq_raw > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "sequence must be in range [0, 4294967295]");
        }
        qsbSequence = static_cast<uint32_t>(seq_raw);
    }

    // Optional allow_reuse (param 10), allow_unsolved_template (param 11), fee_sat (param 12)
    bool allowReuse = false;
    if (request.params.size() > 10 && !request.params[10].isNull()) {
        allowReuse = request.params[10].get_bool();
    }
    bool allowUnsolvedTemplate = false;
    if (request.params.size() > 11 && !request.params[11].isNull()) {
        allowUnsolvedTemplate = request.params[11].get_bool();
    }
    CAmount feeSat = 0;
    if (request.params.size() > 12 && !request.params[12].isNull()) {
        feeSat = request.params[12].getInt<int64_t>();
        if (feeSat <= 0 || !MoneyRange(feeSat)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_sat must be a positive satoshi amount within money range");
        }
    }

    // Optional second explicit helper outpoint (params 13/14: helper2_txid, helper2_vout)
    std::optional<COutPoint> helper2Outpoint;
    const bool has_helper2_txid = (request.params.size() > 13 && !request.params[13].isNull() &&
                                   (!request.params[13].isStr() || !request.params[13].get_str().empty()));
    const bool has_helper2_vout = (request.params.size() > 14 && !request.params[14].isNull());
    if (has_helper2_txid != has_helper2_vout) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "helper2_txid and helper2_vout must be provided together");
    }
    if (has_helper2_txid) {
        uint256 helper2Txid = ParseHashV(request.params[13], "helper2_txid");
        int helper2Vout = request.params[14].getInt<int>();
        if (helper2Vout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper2_vout must be >= 0");
        }
        helper2Outpoint = COutPoint(helper2Txid, static_cast<uint32_t>(helper2Vout));
    }

    // Hold an in-flight spend reservation across wallet helper signing so
    // concurrent RPC calls cannot trigger a TOCTOU two-time HORS reveal, and
    // helper signing failures never permanently burn one-time HORS material.
    struct SpendReservationGuard {
        QSBWallet* qsb{nullptr};
        COutPoint op;
        bool active{false};
        ~SpendReservationGuard()
        {
            if (active && qsb) qsb->ReleaseSpendReservation(op);
        }
        bool Commit()
        {
            if (active && qsb) {
                active = false;
                return qsb->CommitSpendBuilt(op);
            }
            return true;
        }
    } spendGuard{h.qsb.get(), outpoint, false};

    CMutableTransaction tx;
    std::string error;
    if (!h.qsb->CreateQSBSpendTx(h.iwallet.get(), outpoint, destScript, omniPayload,
                                  locktime, r1_indices, r2_indices, tx, error,
                                  helperOutpoint, qsbSequence, feeSat,
                                  allowReuse, /*requireSolvedPuzzles=*/!allowUnsolvedTemplate,
                                  helper2Outpoint, /*commitImmediately=*/false)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }
    spendGuard.active = true;

    // Look up QSB input's CTxOut directly from QSBWallet's stored material BEFORE
    // acquiring cs_wallet (guarantees complete spent_outputs for Taproot BIP 341
    // helper signing even on confirmed registerqsbfunding UTXOs, with zero
    // cs_mempool / LevelDB calls under cs_wallet).
    CTxOut qsbOut;
    const bool have_qsb_out = h.qsb->GetStoredUTXO(outpoint, qsbOut);

    // Sign all helper inputs (vin[0..qsb_idx-1]) via the wallet without touching
    // QSB input vin[qsb_idx]'s scriptSig. Because QSB input uses legacy
    // SigVersion::BASE SignatureHash (which blanks all inputs' scriptSigs and
    // ignores witnesses), signing helper inputs preserves QSB's pinning and round
    // sighashes identically.
    const size_t qsb_idx = tx.vin.size() - 1;
    bool helper_signed = false;
    {
        LOCK(h.pwallet->cs_wallet);
        wallet::EnsureWalletIsUnlocked(*h.pwallet);

        std::map<COutPoint, Coin> coins;
        std::vector<CTxOut> helperOuts;
        helperOuts.reserve(qsb_idx);
        std::vector<CTxOut> spentOutputs;
        spentOutputs.reserve(tx.vin.size());

        for (size_t i = 0; i < qsb_idx; ++i) {
            const COutPoint& hp = tx.vin[i].prevout;
            const wallet::CWalletTx* hwtx = h.pwallet->GetWalletTx(hp.hash);
            if (!hwtx || !hwtx->tx || hp.n >= hwtx->tx->vout.size()) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    "Failed to locate helper UTXO " + std::to_string(i) + " in wallet for signing");
            }
            const CTxOut& helperOut = hwtx->tx->vout[hp.n];
            coins.emplace(hp, Coin(helperOut, /*nHeightIn=*/1, hwtx->IsCoinBase()));
            helperOuts.push_back(helperOut);
            spentOutputs.push_back(helperOut);
        }

        if (have_qsb_out) {
            coins.emplace(outpoint, Coin(qsbOut, /*nHeightIn=*/1, /*fCoinBaseIn=*/false));
            spentOutputs.push_back(qsbOut);
        }

        const CScript saved_qsb_scriptsig = tx.vin[qsb_idx].scriptSig;
        std::map<int, bilingual_str> input_errors;
        h.pwallet->SignTransaction(tx, coins, SIGHASH_ALL, input_errors);
        tx.vin[qsb_idx].scriptSig = saved_qsb_scriptsig;
        tx.vin[qsb_idx].scriptWitness.SetNull();

        // Verify every helper input directly via VerifyScript (CWallet::SignTransaction
        // iterates across all ScriptPubKeyMans and may leave a stale input_errors entry
        // from non-owning managers even after the owning manager signs the input).
        PrecomputedTransactionData txdata;
        if (have_qsb_out) {
            txdata.Init(tx, std::move(spentOutputs));
        } else {
            txdata.Init(tx, std::vector<CTxOut>{});
        }
        helper_signed = true;
        for (size_t i = 0; i < qsb_idx; ++i) {
            ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
            MutableTransactionSignatureChecker checker(&tx, static_cast<unsigned int>(i), helperOuts[i].nValue, txdata, MissingDataBehavior::FAIL);
            const bool ok = VerifyScript(
                tx.vin[i].scriptSig,
                helperOuts[i].scriptPubKey,
                &tx.vin[i].scriptWitness,
                STANDARD_SCRIPT_VERIFY_FLAGS,
                checker,
                &serror);
            if (!ok) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    "Failed to sign helper input " + std::to_string(i) + ": " + ScriptErrorString(serror));
            }
        }
    }

    // All helpers signed and verified — now permanently commit spend_built = true.
    if (!spendGuard.Commit()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Failed to persist QSB one-time spend state to wallet.dat");
    }

    CTransaction finalTx(tx);

    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", finalTx.GetHash().ToString());
    result.pushKV("rawtx", EncodeHexTx(finalTx));
    result.pushKV("size", static_cast<int>(::GetSerializeSize(finalTx, PROTOCOL_VERSION)));
    result.pushKV("helper_signed", helper_signed);
    result.pushKV("qsb_input_index", static_cast<int>(qsb_idx));
    result.pushKV("dest_address", canonicalDestAddr);
    result.pushKV("dest_is_qsb", destIsQSB);
    result.pushKV("dest_is_own_qsb", destIsOwnQSB);
    if (destIsQSB) {
        result.pushKV("dest_qsb_vout", omniPayload.empty() ? 0 : 1);
    }
    result.pushKV("status", "success");
    std::string warn;
    if (allowUnsolvedTemplate) {
        warn = "Built with allow_unsolved_template=true: QSB EC puzzles are NOT solved; transaction is NOT consensus-spendable.";
    }
    if (destIsOwnQSB) {
        if (!warn.empty()) warn += " ";
        warn += "Destination is your own pending QSB address: after broadcasting, call registerqsbfunding \"" +
                canonicalDestAddr + "\" \"" + finalTx.GetHash().ToString() + "\" " +
                std::to_string(omniPayload.empty() ? 0 : 1) + " to register the new QSB UTXO.";
    } else if (destIsQSB) {
        if (!warn.empty()) warn += " ";
        warn += "Destination is an external QSB recipient (" + canonicalDestAddr +
                "): give the broadcast txid + vout " + std::to_string(omniPayload.empty() ? 0 : 1) +
                " to the recipient so they can register it with registerqsbfunding.";
    }
    if (!warn.empty()) {
        result.pushKV("warnings", warn);
    }
    return result;
}

/**
 * fundqsbaddress — fund a QSB address (or external QSB payment code) with a full-script output.
 */
static UniValue fundqsbaddress(const JSONRPCRequest& request)
{
    RPCHelpMan{"fundqsbaddress",
        "\nFunds a Quantum-Safe Bitcoin address with a full bare-script output.\n"
        "\nAccepts EITHER:\n"
        "  - Your own pending QSB address (qs1/qst1/qsrt1...) created via createqsbaddress, OR\n"
        "  - Any recipient's JSON-free QSB Payment Code (qsb1/qsbt1/qsbrt1...) so you can\n"
        "    fund another party's quantum-safe address directly without crafting raw transactions.\n"
        "\nPre-validates mempool acceptance before committing wallet state so\n"
        "standardness/policy rejections never lock wallet coins or burn pending\n"
        "one-time QSB material. Requires -acceptnonstdtxn=1 on test/signet nodes\n"
        "where default mempool policy rejects non-standard bare QSB outputs.\n"
        "\nOwn funded QSB key material is durably persisted to wallet.dat (AES-256-CBC encrypted when the wallet is encrypted).\n",
        {
            {"qsb_id", RPCArg::Type::STR, RPCArg::Optional::NO, "Own QSB address (qs1/qst1/qsrt1...) OR recipient's QSB Payment Code (qsb1/qsbt1/qsbrt1...)"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount to fund in " + CURRENCY_UNIT},
            {"subtractfeefromamount", RPCArg::Type::BOOL, RPCArg::Default{false}, "Deduct transaction fee from the funded QSB amount (default: false)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "txid", "The funding transaction id"},
                {RPCResult::Type::NUM, "vout", "The output index carrying the QSB script"},
                {RPCResult::Type::STR, "address", "Canonical Bech32 QSB address funded (qs1/qst1/qsrt1...)"},
                {RPCResult::Type::BOOL, "external", "True if funding an external recipient's QSB payment code (not owned by this wallet)"},
                {RPCResult::Type::STR_AMOUNT, "amount", "Actual funded QSB output amount in " + CURRENCY_UNIT},
                {RPCResult::Type::STR_AMOUNT, "fee", "Transaction fee paid in " + CURRENCY_UNIT},
                {RPCResult::Type::NUM, "script_size", "Assembled script size in bytes"},
                {RPCResult::Type::STR, "status", "success"},
                {RPCResult::Type::STR, "warnings", "Operational notes (wallet.dat encryption and backup guidance)"},
            }
        },
        RPCExamples{
            HelpExampleCli("fundqsbaddress", "qsrt1... 10.0")
            + HelpExampleRpc("fundqsbaddress", "\"qsrt1...\", 10.0")
        }
    }.Check(request);

    EnsureQSBNetworkAllowed();

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.qsb || !h.node || !h.node->chainman) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet or chainstate not found");
    }

    const std::string targetStr = request.params[0].get_str();
    uint160 qsbId;
    CScript decodedPaymentScript;
    bool isPaymentCode = QSBWallet::IsPaymentCode(targetStr);
    if (isPaymentCode) {
        std::string decodeError;
        if (!QSBWallet::DecodePaymentCode(targetStr, Params(), decodedPaymentScript, qsbId, decodeError)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
        }
    } else {
        std::string decodeError;
        if (!DecodeQSBId(targetStr, qsbId, decodeError)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, decodeError);
        }
    }

    CAmount nAmount = AmountFromValue(request.params[1]);
    if (nAmount <= 0) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for fund");
    }

    bool fSubtractFeeFromAmount = false;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        fSubtractFeeFromAmount = request.params[2].get_bool();
    }

    h.pwallet->BlockUntilSyncedToCurrentChain();

    // If this QSB ID belongs to our own wallet's pending store, reserve it atomically;
    // otherwise (external payment code), fund the verified decoded bare QSB script directly.
    QSBScriptMaterial material;
    CScript qsbScript;
    bool reservedOwnMaterial = h.qsb->ReservePendingMaterial(qsbId, material, qsbScript);
    if (!reservedOwnMaterial) {
        if (!isPaymentCode) {
            throw JSONRPCError(RPC_MISC_ERROR,
                "No pending QSB material for this address (or funding already in flight). "
                "Call createqsbaddress first, or pass the recipient's qsb1.../qsbt1... payment code.");
        }
        qsbScript = decodedPaymentScript;
    }

    struct PendingReservationGuard {
        std::shared_ptr<QSBWallet> qsb;
        uint160 id;
        bool active{false};
        ~PendingReservationGuard() {
            if (active && qsb) qsb->ReleasePendingMaterial(id);
        }
    } guard{h.qsb, qsbId, reservedOwnMaterial};

    // Dust check for the ~9.78 KB bare QSB scriptPubKey
    CTxOut dustProbe(nAmount, qsbScript);
    if (IsDust(dustProbe, CFeeRate(DUST_RELAY_TX_FEE))) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            "Funding amount is below dust threshold for bare QSB scriptPubKey (" +
            std::to_string(GetDustThreshold(dustProbe, CFeeRate(DUST_RELAY_TX_FEE))) + " sats)");
    }

    CTransactionRef txRef;
    CAmount txFee = 0;
    int qsb_vout = -1;
    {
        LOCK(h.pwallet->cs_wallet);
        wallet::EnsureWalletIsUnlocked(*h.pwallet);

        const CAmount curBalance = wallet::GetBalance(*h.pwallet, /*min_depth=*/0, /*avoid_reuse=*/false).m_mine_trusted;
        if (nAmount > curBalance) {
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");
        }

        std::vector<wallet::CRecipient> vecSend;
        vecSend.push_back(wallet::CRecipient{qsbScript, nAmount, fSubtractFeeFromAmount});

        wallet::CCoinControl coin_control;
        constexpr int RANDOM_CHANGE_POSITION = -1;
        auto res = wallet::CreateTransaction(*h.pwallet, vecSend, RANDOM_CHANGE_POSITION, coin_control, /*sign=*/true);
        if (!res) {
            throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
        }
        txRef = res->tx;
        txFee = res->fee;

        for (size_t i = 0; i < txRef->vout.size(); ++i) {
            if (txRef->vout[i].scriptPubKey == qsbScript) {
                qsb_vout = static_cast<int>(i);
                break;
            }
        }
        if (qsb_vout < 0) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Internal error: QSB output missing from funding tx");
        }
    }

    // Pre-validate mempool acceptance BEFORE CommitTransaction so policy rejection
    // (e.g. scriptpubkey when -acceptnonstdtxn=0) never locks wallet coins or burns
    // one-time QSB pending material. (Respects cs_main lock order without cs_wallet.)
    {
        LOCK(cs_main);
        const MempoolAcceptResult accept_res = h.node->chainman->ProcessTransaction(txRef, /*test_accept=*/true);
        if (accept_res.m_result_type != MempoolAcceptResult::ResultType::VALID) {
            throw JSONRPCError(RPC_VERIFY_REJECTED,
                "Funding transaction rejected by mempool policy (" + accept_res.m_state.ToString() +
                "). Start node with -acceptnonstdtxn=1 on regtest/signet to relay bare QSB outputs.");
        }
    }

    {
        LOCK(h.pwallet->cs_wallet);
        h.pwallet->CommitTransaction(txRef, /*mapValue=*/{}, /*orderForm=*/{});
    }

    const uint256 fundingTxid = txRef->GetHash();
    const CAmount fundedAmount = txRef->vout[qsb_vout].nValue;
    if (reservedOwnMaterial) {
        if (!h.qsb->CommitReservedMaterial(qsbId, COutPoint(fundingTxid, static_cast<uint32_t>(qsb_vout)), fundedAmount)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Internal error: failed to commit reserved QSB material");
        }
        guard.active = false;
    }

    const std::string canonicalAddr = EncodeDestination(QSBHash(qsbId));
    UniValue result(UniValue::VOBJ);
    result.pushKV("txid", fundingTxid.ToString());
    result.pushKV("vout", qsb_vout);
    result.pushKV("address", canonicalAddr);
    result.pushKV("external", !reservedOwnMaterial);
    result.pushKV("amount", ValueFromAmount(fundedAmount));
    result.pushKV("fee", ValueFromAmount(txFee));
    result.pushKV("script_size", static_cast<int>(qsbScript.size()));
    result.pushKV("status", "success");
    result.pushKV("warnings", reservedOwnMaterial
        ? GetQSBPersistenceNote(*h.pwallet)
        : ("Funded external recipient QSB address " + canonicalAddr +
           ": share txid " + fundingTxid.ToString() + " and vout " + std::to_string(qsb_vout) +
           " with the recipient so they can register it."));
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

    EnsureQSBNetworkAllowed();

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.qsb || !h.iwallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found or not loaded");
    }

    wallet::EnsureWalletIsUnlocked(*h.pwallet);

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

    // Look up the funding output from the wallet first (rejecting abandoned/conflicted/spent),
    // then query the active UTXO set / mempool via chain().findCoins (works for confirmed
    // external QSB payments WITHOUT requiring -txindex=1), and finally fall back to ::GetTransaction.
    const COutPoint outpoint(txid, static_cast<uint32_t>(vout));
    CTxOut fundingOut;
    bool haveFundingOut = false;
    {
        LOCK(h.pwallet->cs_wallet);
        if (const wallet::CWalletTx* wtx = h.pwallet->GetWalletTx(txid)) {
            if (wtx->isAbandoned()) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Funding transaction is abandoned in wallet");
            }
            if (h.pwallet->GetTxDepthInMainChain(*wtx) < 0) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Funding transaction is conflicted in wallet");
            }
            if (h.pwallet->IsSpent(outpoint)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Funding outpoint is already spent");
            }
            if (wtx->tx && vout < static_cast<int>(wtx->tx->vout.size())) {
                fundingOut = wtx->tx->vout[vout];
                haveFundingOut = true;
            }
        }
    }
    if (!haveFundingOut) {
        std::map<COutPoint, Coin> coins;
        coins.emplace(outpoint, Coin());
        h.pwallet->chain().findCoins(coins);
        const Coin& coin = coins.at(outpoint);
        if (!coin.IsSpent()) {
            fundingOut = coin.out;
            haveFundingOut = true;
        }
    }
    if (!haveFundingOut) {
        CTransactionRef txRef;
        int blockHeight = 0;
        if (::GetTransaction(txid, txRef, blockHeight) && txRef && vout < static_cast<int>(txRef->vout.size())) {
            fundingOut = txRef->vout[vout];
            haveFundingOut = true;
        }
    }
    if (!haveFundingOut) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Funding outpoint not found in wallet, mempool, UTXO set, or txindex "
            "(or already spent / vout out of range)");
    }
    CAmount amount = fundingOut.nValue;
    if (amount <= 0) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Funding outpoint has non-positive value");
    }

    // Reserve atomically so script verification and registration have no TOCTOU race
    QSBScriptMaterial reserved_material;
    CScript reserved_script;
    if (!h.qsb->ReservePendingMaterial(qsbId, reserved_material, reserved_script)) {
        throw JSONRPCError(RPC_MISC_ERROR,
            "No pending QSB material for this address (or funding already in flight). "
            "Pending material exists only between createqsbaddress and registration.");
    }
    if (fundingOut.scriptPubKey != reserved_script) {
        h.qsb->ReleasePendingMaterial(qsbId);
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
            "Funding outpoint scriptPubKey does not match the pending QSB material");
    }
    if (!h.qsb->CommitReservedMaterial(qsbId, outpoint, amount)) {
        h.qsb->ReleasePendingMaterial(qsbId);
        throw JSONRPCError(RPC_MISC_ERROR, "Failed to register funding outpoint");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("status", "registered");
    result.pushKV("outpoint", txid.ToString() + ":" + std::to_string(vout));
    return result;
}

/**
 * exportqsbgrind — export a strictly public-only GPU grind bundle for a funded
 * QSB outpoint. Contains ZERO secret HORS preimages.
 */
static UniValue exportqsbgrind(const JSONRPCRequest& request)
{
    RPCHelpMan{"exportqsbgrind",
        "\nExports public-only transaction and script parameters needed for external\n"
        "GPU grinding of a QSB spend (Pinning, Round 1, Round 2).\n"
        "\nContains ZERO secret HORS preimages; safe to transfer to a GPU box or\n"
        "cloud GPU fleet. Supports both classical and pending QSB destination\n"
        "addresses. Feed the solved (locktime, sequence, round1_indices,\n"
        "round2_indices) back into createqsbspend with matching helper & fee_sat.\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The txid of the funded QSB UTXO"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The vout index of the funded QSB UTXO"},
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "Destination address (classical, own pending qs1/qst1/qsrt1..., or recipient's qsb1/qsbt1/qsbrt1... payment code)"},
            {"omni_payload", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional Omni OP_RETURN payload (hex)"},
            {"helper_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Explicit helper UTXO txid (Config A input 0). Omit to auto-select smallest wallet UTXO"},
            {"helper_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Helper UTXO vout index (required if helper_txid is set)"},
            {"fee_sat", RPCArg::Type::NUM, RPCArg::Default{31000}, "Transaction fee in satoshis"},
            {"helper2_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED_NAMED_ARG, "Optional second helper UTXO txid (input 1, used when omni_payload is set; omit to auto-select)"},
            {"helper2_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED_NAMED_ARG, "Second helper UTXO vout index (required if helper2_txid is set)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_HEX, "funding_txid", "Funded QSB UTXO txid"},
                {RPCResult::Type::NUM, "funding_vout", "Funded QSB UTXO vout"},
                {RPCResult::Type::NUM, "funding_value_sat", "Funded QSB UTXO value in satoshis"},
                {RPCResult::Type::STR_HEX, "helper_txid", "Selected helper UTXO txid (input 0)"},
                {RPCResult::Type::NUM, "helper_vout", "Selected helper UTXO vout (input 0)"},
                {RPCResult::Type::NUM, "helper_value_sat", "Selected helper UTXO value in satoshis"},
                {RPCResult::Type::NUM, "helper_sequence", "nSequence for helper input 0"},
                {RPCResult::Type::STR_HEX, "helper2_txid", /*optional=*/true, "Selected second helper UTXO txid (input 1, present when omni_payload is set)"},
                {RPCResult::Type::NUM, "helper2_vout", /*optional=*/true, "Selected second helper UTXO vout (input 1)"},
                {RPCResult::Type::NUM, "helper2_value_sat", /*optional=*/true, "Selected second helper UTXO value in satoshis"},
                {RPCResult::Type::NUM, "helper2_sequence", /*optional=*/true, "nSequence for helper input 1"},
                {RPCResult::Type::STR, "dest_address", "Canonical destination address"},
                {RPCResult::Type::BOOL, "dest_is_qsb", "True if destination is a bare QSB script (own pending address or external payment code)"},
                {RPCResult::Type::BOOL, "dest_is_own_qsb", "True if destination QSB address belongs to this wallet's pending pool"},
                {RPCResult::Type::STR, "dest_payment_code", /*optional=*/true, "Original external QSB payment code (qsb1/qsbt1/qsbrt1...) when paying an external recipient"},
                {RPCResult::Type::STR_HEX, "dest_script_hex", "Destination scriptPubKey hex"},
                {RPCResult::Type::STR_HEX, "omni_payload_hex", /*optional=*/true, "Optional non-Omni OP_RETURN payload hex (e.g., 48-byte Shielded MSC1 checkpoint anchor)"},
                {RPCResult::Type::NUM, "output_value_sat", "Destination output value in satoshis"},
                {RPCResult::Type::NUM, "fee_sat", "Fee in satoshis"},
                {RPCResult::Type::NUM, "tx_version", "Spending transaction nVersion (1)"},
                {RPCResult::Type::NUM, "input_count", "Total transaction inputs (2 for plain spend, 3 for Omni/Shielded OP_RETURN spend)"},
                {RPCResult::Type::NUM, "vout_count", "Total transaction outputs (1 for plain spend, 2 for Omni/Shielded OP_RETURN spend)"},
                {RPCResult::Type::NUM, "qsb_input_index", "QSB input index (1 for plain spend, 2 for Omni/Shielded OP_RETURN spend)"},
                {RPCResult::Type::STR, "hash_mode", "Puzzle hash mode (sha256 or ripemd160)"},
                {RPCResult::Type::NUM, "n", "HORS key count per round"},
                {RPCResult::Type::NUM, "t1_signed", "Round 1 signed subset count"},
                {RPCResult::Type::NUM, "t1_bonus", "Round 1 bonus subset count"},
                {RPCResult::Type::NUM, "t2_signed", "Round 2 signed subset count"},
                {RPCResult::Type::NUM, "t2_bonus", "Round 2 bonus subset count"},
                {RPCResult::Type::STR_HEX, "full_script_hex", "Full bare QSB scriptPubKey hex"},
                {RPCResult::Type::STR_HEX, "pin_sig", "9-byte pinning signature hex"},
                {RPCResult::Type::STR_HEX, "sig_r1", "9-byte round 1 nonce signature hex"},
                {RPCResult::Type::STR_HEX, "sig_r2", "9-byte round 2 nonce signature hex"},
                {RPCResult::Type::STR_HEX, "pin_scriptcode_sha256", "SHA-256 digest of FindAndDelete(full_script, pin_sig)"},
                {RPCResult::Type::ARR, "round1_dummy_sigs", "Round 1 public dummy signatures",
                    {{RPCResult::Type::STR_HEX, "", "9-byte dummy signature hex"}}},
                {RPCResult::Type::ARR, "round2_dummy_sigs", "Round 2 public dummy signatures",
                    {{RPCResult::Type::STR_HEX, "", "9-byte dummy signature hex"}}},
                {RPCResult::Type::STR_HEX, "txin0_preimage_hex", "Serialized input 0 for legacy SIGHASH_ALL preimage"},
                {RPCResult::Type::STR_HEX, "helpers_preimage_hex", "Concatenated serialized helper inputs (vin[0..qsb_input_index-1])"},
                {RPCResult::Type::STR_HEX, "txin1_prefix_hex", "Serialized QSB input outpoint prefix"},
                {RPCResult::Type::STR_HEX, "qsb_outpoint_prefix_hex", "Alias for txin1_prefix_hex (serialized QSB input outpoint prefix at vin[qsb_input_index])"},
                {RPCResult::Type::STR_HEX, "serialized_output_hex", "Serialized destination output"},
                {RPCResult::Type::STR_HEX, "serialized_outputs_hex", "Concatenated serialized outputs (OP_RETURN + destination when omni_payload is set)"},
                {RPCResult::Type::STR_HEX, "pin_prefix_hex", "Legacy SIGHASH_ALL pinning preimage prefix up to scriptCode"},
                {RPCResult::Type::BOOL, "contains_preimages", "Always false (public-only export)"},
            }
        },
        RPCExamples{
            HelpExampleCli("exportqsbgrind", "\"abc123...\" 0 \"" + EXAMPLE_ADDRESS[0] + "\"")
        }
    }.Check(request);

    EnsureQSBNetworkAllowed();

    auto h = GetQSBWalletForRequest(request);
    if (!h.pwallet || !h.iwallet || !h.qsb) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Wallet not found");
    }

    // exportqsbgrind reads strictly public metadata (scriptPubKey, dummy_sigs,
    // pin/round sigs, UTXO outpoints) and never decrypts secret HORS preimages,
    // so encrypted wallets intentionally remain locked during GPU bundle export.

    uint256 txid = ParseHashV(request.params[0], "txid");
    int vout = request.params[1].getInt<int>();
    if (vout < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be >= 0");
    }
    COutPoint outpoint(txid, static_cast<uint32_t>(vout));

    bool destIsQSB = false;
    bool destIsOwnQSB = false;
    std::string canonicalDestAddr;
    const std::string destAddrStr = request.params[2].get_str();
    CScript destScript = ResolveQSBSpendDestination(*h.qsb, destAddrStr, destIsQSB, destIsOwnQSB, canonicalDestAddr);

    std::vector<unsigned char> omniPayload;
    if (request.params.size() > 3 && !request.params[3].isNull() && !request.params[3].get_str().empty()) {
        omniPayload = ParseHexV(request.params[3], "omni_payload");
    }

    std::optional<COutPoint> helperOutpoint;
    const bool has_helper_txid = (request.params.size() > 4 && !request.params[4].isNull() &&
                                  (!request.params[4].isStr() || !request.params[4].get_str().empty()));
    const bool has_helper_vout = (request.params.size() > 5 && !request.params[5].isNull());
    if (has_helper_txid != has_helper_vout) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_txid and helper_vout must be provided together");
    }
    if (has_helper_txid) {
        uint256 helperTxid = ParseHashV(request.params[4], "helper_txid");
        int helperVout = request.params[5].getInt<int>();
        if (helperVout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper_vout must be >= 0");
        }
        helperOutpoint = COutPoint(helperTxid, static_cast<uint32_t>(helperVout));
    }

    CAmount feeSat = 0;
    if (request.params.size() > 6 && !request.params[6].isNull()) {
        feeSat = request.params[6].getInt<int64_t>();
        if (feeSat <= 0 || !MoneyRange(feeSat)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_sat must be a positive satoshi amount within money range");
        }
    }

    std::optional<COutPoint> helper2Outpoint;
    const bool has_helper2_txid = (request.params.size() > 7 && !request.params[7].isNull() &&
                                   (!request.params[7].isStr() || !request.params[7].get_str().empty()));
    const bool has_helper2_vout = (request.params.size() > 8 && !request.params[8].isNull());
    if (has_helper2_txid != has_helper2_vout) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "helper2_txid and helper2_vout must be provided together");
    }
    if (has_helper2_txid) {
        uint256 helper2Txid = ParseHashV(request.params[7], "helper2_txid");
        int helper2Vout = request.params[8].getInt<int>();
        if (helper2Vout < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "helper2_vout must be >= 0");
        }
        helper2Outpoint = COutPoint(helper2Txid, static_cast<uint32_t>(helper2Vout));
    }

    QSBWallet::QSBGrindBundle bundle;
    std::string error;
    if (!h.qsb->ExportGrindBundle(h.iwallet.get(), outpoint, destScript, omniPayload,
                                   bundle, error, helperOutpoint, feeSat, helper2Outpoint)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    UniValue r1_arr(UniValue::VARR);
    for (const auto& sig : bundle.round1_dummy_sigs) {
        r1_arr.push_back(HexStr(sig));
    }
    UniValue r2_arr(UniValue::VARR);
    for (const auto& sig : bundle.round2_dummy_sigs) {
        r2_arr.push_back(HexStr(sig));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("funding_txid", bundle.funding_outpoint.hash.ToString());
    result.pushKV("funding_vout", static_cast<int>(bundle.funding_outpoint.n));
    result.pushKV("funding_value_sat", bundle.funding_amount);
    result.pushKV("helper_txid", bundle.helper_outpoint.hash.ToString());
    result.pushKV("helper_vout", static_cast<int>(bundle.helper_outpoint.n));
    result.pushKV("helper_value_sat", bundle.helper_amount);
    result.pushKV("helper_sequence", static_cast<uint64_t>(bundle.helper_sequence));
    if (bundle.helper2_outpoint.has_value()) {
        result.pushKV("helper2_txid", bundle.helper2_outpoint->hash.ToString());
        result.pushKV("helper2_vout", static_cast<int>(bundle.helper2_outpoint->n));
        result.pushKV("helper2_value_sat", bundle.helper2_amount);
        result.pushKV("helper2_sequence", static_cast<uint64_t>(bundle.helper2_sequence));
    }
    result.pushKV("dest_address", canonicalDestAddr);
    result.pushKV("dest_is_qsb", destIsQSB);
    result.pushKV("dest_is_own_qsb", destIsOwnQSB);
    if (destIsQSB && !destIsOwnQSB && QSBWallet::IsPaymentCode(destAddrStr)) {
        result.pushKV("dest_payment_code", destAddrStr);
    }
    result.pushKV("dest_script_hex", HexStr(bundle.dest_script));
    if (!bundle.omni_payload.empty()) {
        result.pushKV("omni_payload_hex", HexStr(bundle.omni_payload));
    }
    result.pushKV("output_value_sat", bundle.output_value);
    result.pushKV("fee_sat", bundle.fee_sat);
    result.pushKV("tx_version", bundle.tx_version);
    result.pushKV("input_count", static_cast<int>(bundle.input_count));
    result.pushKV("vout_count", static_cast<int>(bundle.vout_count));
    result.pushKV("qsb_input_index", static_cast<int>(bundle.qsb_input_index));
    result.pushKV("hash_mode", bundle.config.hash_mode == QSBHashMode::RIPEMD160 ? "ripemd160" : "sha256");
    result.pushKV("n", bundle.config.n);
    result.pushKV("t1_signed", bundle.config.t1_signed);
    result.pushKV("t1_bonus", bundle.config.t1_bonus);
    result.pushKV("t2_signed", bundle.config.t2_signed);
    result.pushKV("t2_bonus", bundle.config.t2_bonus);
    result.pushKV("full_script_hex", HexStr(bundle.full_script));
    result.pushKV("pin_sig", HexStr(bundle.pin_sig));
    result.pushKV("sig_r1", HexStr(bundle.sig_r1));
    result.pushKV("sig_r2", HexStr(bundle.sig_r2));
    result.pushKV("pin_scriptcode_sha256", HexStr(bundle.pin_scriptcode_sha256));
    result.pushKV("round1_dummy_sigs", r1_arr);
    result.pushKV("round2_dummy_sigs", r2_arr);
    result.pushKV("txin0_preimage_hex", HexStr(bundle.txin0_preimage));
    result.pushKV("helpers_preimage_hex", HexStr(bundle.helpers_preimage));
    result.pushKV("txin1_prefix_hex", HexStr(bundle.txin1_prefix));
    result.pushKV("qsb_outpoint_prefix_hex", HexStr(bundle.txin1_prefix));
    result.pushKV("serialized_output_hex", HexStr(bundle.serialized_output));
    result.pushKV("serialized_outputs_hex", HexStr(bundle.serialized_outputs));
    result.pushKV("pin_prefix_hex", HexStr(bundle.pin_prefix));
    result.pushKV("contains_preimages", false);
    return result;
}

// Register QSB RPC commands
static const CRPCCommand commands[] =
{ //  category              name                  actor                 argNames
  //  -------------------  --------------------  --------------------  ----------
    { "qsb",               "qsbpoolstatus",      &qsbpoolstatus,       {} },
    { "qsb",               "createqsbaddress",   &createqsbaddress,    {"config"} },
    { "qsb",               "fundqsbaddress",     &fundqsbaddress,      {"qsb_id", "amount", "subtractfeefromamount"} },
    { "qsb",               "registerqsbfunding", &registerqsbfunding,  {"qsb_id", "txid", "vout"} },
    { "qsb",               "exportqsbgrind",     &exportqsbgrind,      {"txid", "vout", "destination", "omni_payload", "helper_txid", "helper_vout", "fee_sat", "helper2_txid", "helper2_vout"} },
    { "qsb",               "createqsbspend",     &createqsbspend,      {"txid", "vout", "destination", "locktime", "round1_indices", "round2_indices", "omni_payload", "helper_txid", "helper_vout", "sequence", "allow_reuse", "allow_unsolved_template", "fee_sat", "helper2_txid", "helper2_vout"} },
};

void RegisterQSBRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}

#endif // ENABLE_WALLET
