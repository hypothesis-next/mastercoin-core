// Copyright (c) 2026 The Omni Core developers
// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_wallet.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/qsb/qsb_spend_builder.h>

#include <omnicore/qsb/qsb_job_builder.h>
#include <omnicore/qsb/qsb_local_verifier.h>

#include <bech32.h>
#include <chainparams.h>
#include <hash.h>
#include <interfaces/wallet.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/walletutils.h>
#include <script/standard.h>
#include <uint256.h>
#ifdef ENABLE_WALLET
#include <boost/signals2/connection.hpp>
#include <wallet/ismine.h>
#include <wallet/wallet.h>
#endif

#include <memory>
#include <mutex>
#include <unordered_map>
#include <variant>

// Static constexpr member definitions
constexpr int QSBWallet::DEFAULT_MIN_POOL_SIZE;
constexpr int QSBWallet::DEFAULT_MAX_POOL_SIZE;
constexpr int QSBWallet::DEFAULT_HORS_NUM_KEYS;

// ---------------------------------------------------------------------------
// Construction / Initialization
// ---------------------------------------------------------------------------

QSBWallet::QSBWallet()
{
    QSBPoolConfig pool_config;
    pool_config.min_size = DEFAULT_MIN_POOL_SIZE;
    pool_config.max_size = DEFAULT_MAX_POOL_SIZE;
    pool_config.hors_num_keys = DEFAULT_HORS_NUM_KEYS;

    m_pool = std::make_unique<QSBPreGenPool>(pool_config);
    m_client = std::make_unique<QSBMorpheusClient>();
    m_transport = std::make_unique<QSBLumerinTransport>();
}

QSBWallet::~QSBWallet()
{
    Shutdown();
}

void QSBWallet::Initialize()
{
    if (m_initialized) {
        return;
    }

    // Connect Lumerin transport to Morpheus client
    m_transport->InstallOn(*m_client);

    // Start the pre-gen pool worker thread
    m_pool->Start();

    m_initialized = true;
}

void QSBWallet::Shutdown()
{
    if (!m_initialized) {
        return;
    }

    m_pool->Stop();
    m_initialized = false;
}

// ---------------------------------------------------------------------------
// Pool Operations
// ---------------------------------------------------------------------------

bool QSBWallet::AcquireReadyOutput(QSBPoolEntry& entry)
{
    if (!m_initialized) {
        return false;
    }

    return m_pool->Acquire(entry);
}

bool QSBWallet::AcquireReadyOutputBlocking(QSBPoolEntry& entry, int timeout_ms)
{
    if (!m_initialized) {
        return false;
    }

    return m_pool->AcquireBlocking(entry, static_cast<uint64_t>(timeout_ms));
}

void QSBWallet::GetPoolStatus(int& ready_count, int& target_count, bool& is_running)
{
    ready_count = static_cast<int>(m_pool->Size());
    target_count = DEFAULT_MAX_POOL_SIZE;
    is_running = m_pool->IsRunning();
}

// ---------------------------------------------------------------------------
// Address Encoding / Decoding
// ---------------------------------------------------------------------------

std::string QSBWallet::EncodeAddress(const CScript& script, const CChainParams& params)
{
    // Extract the script data for Bech32 encoding
    std::vector<unsigned char> data;
    data.reserve(script.size());
    for (auto it = script.begin(); it != script.end(); ++it) {
        data.push_back(static_cast<unsigned char>(*it));
    }

    // Get the Bech32 HRP based on network
    std::string hrp;
    const std::string& net = params.NetworkIDString();
    if (net == "main") {
        hrp = "qs";
    } else if (net == "test" || net == "signet") {
        hrp = "qst";
    } else if (net == "regtest") {
        hrp = "qsrt";
    } else {
        hrp = "qs";  // Default to mainnet
    }

    return bech32::Encode(bech32::Encoding::BECH32, hrp, data);
}

bool QSBWallet::DecodeAddress(const std::string& addr, CScript& script, std::string& error)
{
    if (addr.empty()) {
        error = "Empty address";
        return false;
    }

    // Decode Bech32
    const auto result = bech32::Decode(addr);
    if (result.encoding != bech32::Encoding::BECH32 || result.hrp.empty()) {
        error = "Invalid Bech32 encoding";
        return false;
    }

    // Verify HRP is a QSB prefix
    if (result.hrp != "qs" && result.hrp != "qst" && result.hrp != "qsrt") {
        error = "Invalid QSB address prefix: " + result.hrp;
        return false;
    }

    // Convert to script
    script.clear();
    for (uint8_t c : result.data) {
        script << static_cast<opcodetype>(c);
    }

    return true;
}

// ---------------------------------------------------------------------------
// Job Creation / Verification
// ---------------------------------------------------------------------------

bool QSBWallet::CreateQSBJob(const QSBPoolEntry& entry, const QSBJobConfig& config, QSBJob& job)
{
    if (!m_initialized) {
        return false;
    }

    // Validate key material
    QSBVerifyError verr;
    if (!ValidateKeyMaterial(entry.keys, verr)) {
        return false;
    }

    // Build all jobs (pinning + digest for each round)
    std::vector<QSBJob> jobs = BuildQSBJobs(entry.keys, config);
    if (jobs.empty()) {
        return false;
    }

    // Return the first job (pinning job)
    job = jobs[0];
    return true;
}

bool QSBWallet::VerifyResult(const QSBJob& job, const MorpheusJobResult& result, const HORSKeyMaterial& keys)
{
    if (job.type == "qsb_pinning") {
        return result.verified;
    } else if (job.type == "qsb_digest") {
        return result.verified;
    }

    return false;
}

// ---------------------------------------------------------------------------
// QSB Output Assembly — Production Implementation
// ---------------------------------------------------------------------------

bool QSBWallet::AssembleQSBOutput(const QSBPoolEntry& entry, CScript& script, QSBScriptMaterial* out_material)
{
    // Based on Avihu Levy's QSBScriptBuilder from:
    // https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
    //
    // Produces the ~9,650-byte bare scriptPubKey containing:
    //   - PIN_PATTERN (5 ops)
    //   - ROUND 1: 150 HORS commitments + dummy sigs + selections + puzzle
    //   - ROUND 2: 150 HORS commitments + dummy sigs + selections + puzzle
    //
    // Config A: n=150, t1_signed=8, t1_bonus=1, t2_signed=8, t2_bonus=0
    QSBConfig config = QSBConfig::ConfigA();
    QSBScriptMaterial material = QSBScriptAssembler::GenerateMaterial(config, false);

    // Override round 0 with pool-provided HORS material if available.
    if (!entry.keys.commitments.empty() && !entry.keys.preimages.empty()) {
        material.rounds[0] = entry.keys;
    }

    // Assemble the full script
    script = QSBScriptAssembler::Assemble(material, config);

    // Hand the exact material used back to the caller (pending-material path).
    if (out_material) {
        *out_material = material;
    }

    if (script.size() < 1000) {
        script.clear();
        script << OP_RETURN << std::vector<unsigned char>{'Q','S','B','_','E','R','R','O','R'};
        return false;
    }

    return true;
}

bool QSBWallet::CreateQSBAddress(uint160& qsbId, CScript& script, int timeout_ms)
{
    if (!m_initialized) {
        return false;
    }

    // Acquire key material from pool
    QSBPoolEntry entry;
    bool acquired = false;

    if (timeout_ms > 0) {
        acquired = m_pool->AcquireBlocking(entry, static_cast<uint64_t>(timeout_ms));
    } else {
        acquired = m_pool->Acquire(entry);
    }

    if (!acquired) {
        return false;
    }

    // Assemble the output script (production implementation)
    QSBScriptMaterial material;
    if (!AssembleQSBOutput(entry, script, &material)) {
        return false;
    }

    if (entry.keys.commitments.empty()) {
        return false;
    }

    // Derive QSB ID through consensus ExtractDestination() so the returned
    // address is guaranteed to match Solver() / QSBHash derivation (including
    // full-script Hash160 when PR #97 is active).
    CTxDestination dest;
    if (!ExtractDestination(script, dest) || !std::holds_alternative<QSBHash>(dest)) {
        return false;
    }
    qsbId = static_cast<uint160>(std::get<QSBHash>(dest));

    // Keep the material pending until funding registers the outpoint.
    // `material` is the exact Config-A material the script was built from.
    PendingMaterial pm;
    pm.material = std::move(material);
    pm.script = script;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        m_pending_material[qsbId] = std::move(pm);
    }

    return true;
}

bool QSBWallet::TakePendingMaterial(const uint160& qsbId,
                                     QSBScriptMaterial& material,
                                     CScript& script)
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end()) {
        return false;
    }
    material = std::move(it->second.material);
    script = std::move(it->second.script);
    m_pending_material.erase(it);
    return true;
}

bool QSBWallet::PeekPendingMaterial(const uint160& qsbId,
                                     QSBScriptMaterial& material,
                                     CScript& script) const
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end()) {
        return false;
    }
    material = it->second.material;
    script = it->second.script;
    return true;
}

static std::string OutpointKey(const COutPoint& op)
{
    return op.hash.ToString() + ":" + std::to_string(op.n);
}

bool QSBWallet::RegisterFunding(const uint160& qsbId, const COutPoint& outpoint, CAmount amount)
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    auto it = m_pending_material.find(qsbId);
    if (it == m_pending_material.end()) {
        return false;
    }
    PendingMaterial pm = std::move(it->second);
    m_pending_material.erase(it);

    StoredMaterial sm;
    sm.material = std::move(pm.material);
    sm.config = QSBConfig::ConfigA();
    sm.script = std::move(pm.script);
    sm.amount = amount;
    m_material_store[OutpointKey(outpoint)] = std::move(sm);
    return true;
}

// ---------------------------------------------------------------------------
// Spend Side (Segment 7)
// ---------------------------------------------------------------------------

void QSBWallet::StoreMaterial(const COutPoint& outpoint,
                               const QSBScriptMaterial& material,
                               const QSBConfig& config,
                               const CScript& script,
                               CAmount amount)
{
    std::lock_guard<std::mutex> lock(m_material_mutex);
    StoredMaterial sm;
    sm.material = material;
    sm.config = config;
    sm.script = script;
    sm.amount = amount;
    m_material_store[OutpointKey(outpoint)] = std::move(sm);
}

bool QSBWallet::CreateQSBSpendTx(interfaces::Wallet* iWallet,
                                   const COutPoint& qsbOutpoint,
                                   const CScript& destScript,
                                   const std::vector<unsigned char>& omniPayload,
                                   uint32_t locktime,
                                   const std::vector<int>& r1_indices,
                                   const std::vector<int>& r2_indices,
                                   CMutableTransaction& outTx,
                                   std::string& outError,
                                   const std::optional<COutPoint>& helperOutpoint)
{
    if (!m_initialized) {
        outError = "QSB wallet not initialized";
        return false;
    }
    if (destScript.empty()) {
        outError = "destination script cannot be empty";
        return false;
    }

    // Snapshot stored material under lock so BuildSpendTx runs without holding it
    StoredMaterial sm;
    {
        std::lock_guard<std::mutex> lock(m_material_mutex);
        std::string key = OutpointKey(qsbOutpoint);
        auto it = m_material_store.find(key);
        if (it == m_material_store.end()) {
            outError = "No QSB material found for outpoint " + key;
            return false;
        }
        sm = it->second;
    }

    // Validate index counts match config
    if ((int)r1_indices.size() != sm.config.T1Total()) {
        outError = "Round 1 index count mismatch: expected " +
                   std::to_string(sm.config.T1Total()) + ", got " +
                   std::to_string(r1_indices.size());
        return false;
    }
    if ((int)r2_indices.size() != sm.config.T2Total()) {
        outError = "Round 2 index count mismatch: expected " +
                   std::to_string(sm.config.T2Total()) + ", got " +
                   std::to_string(r2_indices.size());
        return false;
    }

    // Build spend params
    QSBSpendParams params;
    params.locktime = locktime;
    params.round1_indices = r1_indices;
    params.round2_indices = r2_indices;
    params.funding_outpoint = qsbOutpoint;
    params.funding_amount = sm.amount;

    // Resolve the helper input (Config A input index 0). Explicit caller
    // selection wins; otherwise pick a real unspent wallet UTXO that is not
    // the QSB output itself. The helper value contributes to the total input
    // (the destination receives helper + QSB minus fee).
    interfaces::Wallet* activeWallet = iWallet ? iWallet : m_wallet;
    COutPoint helperPoint;
    CAmount helperAmount = 0;
    if (helperOutpoint.has_value()) {
        helperPoint = *helperOutpoint;
        if (!GetUTXOValue(activeWallet, helperPoint, helperAmount)) {
            outError = "helper outpoint not found or already spent: " + OutpointKey(helperPoint);
            return false;
        }
        if (helperPoint == qsbOutpoint) {
            outError = "helper outpoint must differ from the QSB outpoint";
            return false;
        }
    } else if (!SelectHelperUTXO(activeWallet, qsbOutpoint, helperPoint, helperAmount)) {
        outError = "no available helper UTXO in wallet: fund a P2PKH/P2SH-wrapped "
                   "output or pass helper_txid/helper_vout explicitly";
        return false;
    }
    params.helper_outpoint = helperPoint;
    params.helper_amount = helperAmount;

    // Build the spending transaction
    std::string buildError;
    outTx = QSBSpendBuilder::BuildSpendTx(
        sm.material, sm.config, params, destScript, omniPayload, 5000, &buildError);
    if (!buildError.empty()) {
        outError = buildError;
        outTx = CMutableTransaction();
        return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// Helper-UTXO selection (Config A input index 0)
// ---------------------------------------------------------------------------

bool QSBWallet::SelectHelperUTXO(interfaces::Wallet* iWallet,
                                 const COutPoint& qsbOutpoint,
                                 COutPoint& helperOut,
                                 CAmount& helperAmount)
{
#ifdef ENABLE_WALLET
    if (!iWallet) {
        return false;
    }

    const int nHeight = mastercore::GetHeight();
    std::map<uint256, interfaces::WalletTxStatus> tx_status;
    const std::vector<interfaces::WalletTx> transactions = iWallet->getWalletTxsDetails(tx_status);

    // Deterministic choice: largest value wins. Skip the QSB outpoint itself,
    // spent/locked outputs, and anything not spendable by this wallet.
    CAmount best = 0;
    for (const auto& wtx : transactions) {
        if (!wtx.tx) continue;
        const uint256& txid = wtx.tx->GetHash();

        auto status = tx_status.find(txid);
        if (status == tx_status.end() || !status->second.is_trusted) continue;
        if (status->second.is_abandoned || status->second.depth_in_main_chain < 0) continue;
        if (status->second.blocks_to_maturity > 0) continue;
        if (wtx.credit <= 0) continue;

        for (unsigned int n = 0; n < wtx.tx->vout.size(); ++n) {
            const CTxOut& txOut = wtx.tx->vout[n];
            if (COutPoint(txid, n) == qsbOutpoint) continue;
            if (iWallet->isSpent(txid, n)) continue;
            if (iWallet->isLockedCoin(COutPoint(txid, n))) continue;
            if (iWallet->txoutIsMine(txOut) != wallet::ISMINE_SPENDABLE) continue;

            CTxDestination dest;
            if (!mastercore::CheckInput(txOut, nHeight, dest)) continue;

            if (txOut.nValue > best) {
                best = txOut.nValue;
                helperOut = COutPoint(txid, n);
            }
        }
    }

    if (best == 0) {
        return false;
    }
    helperAmount = best;
    return true;
#else
    (void)iWallet;
    (void)qsbOutpoint;
    (void)helperOut;
    (void)helperAmount;
    return false;
#endif
}

bool QSBWallet::GetUTXOValue(interfaces::Wallet* iWallet,
                             const COutPoint& outpoint,
                             CAmount& amount) const
{
#ifdef ENABLE_WALLET
    if (!iWallet) return false;
    if (iWallet->isSpent(outpoint.hash, outpoint.n)) return false;
    if (iWallet->isLockedCoin(outpoint)) return false;

    std::map<uint256, interfaces::WalletTxStatus> tx_status;
    const std::vector<interfaces::WalletTx> transactions = iWallet->getWalletTxsDetails(tx_status);
    auto it = transactions.begin();
    for (; it != transactions.end(); ++it) {
        if (!it->tx) continue;
        if (it->tx->GetHash() != outpoint.hash) continue;
        break;
    }
    if (it == transactions.end() || outpoint.n >= it->tx->vout.size()) return false;

    const CTxOut& txOut = it->tx->vout[outpoint.n];
    if (iWallet->txoutIsMine(txOut) != wallet::ISMINE_SPENDABLE) return false;

    amount = txOut.nValue;
    return true;
#else
    (void)iWallet;
    (void)outpoint;
    (void)amount;
    return false;
#endif
}

// ---------------------------------------------------------------------------
// Per-CWallet QSBWallet registry (decoupled from libbitcoin_wallet.a so
// standalone bitcoin-wallet links without libbitcoin_node.a)
// ---------------------------------------------------------------------------
#ifdef ENABLE_WALLET
namespace {
struct QSBWalletEntry {
    std::unique_ptr<QSBWallet> qsb;
    boost::signals2::connection unload_conn;
};

std::mutex g_qsb_wallets_mutex;
std::unordered_map<const wallet::CWallet*, QSBWalletEntry> g_qsb_wallets;
} // namespace

QSBWallet& GetOrCreateQSBWallet(wallet::CWallet& wallet)
{
    std::lock_guard<std::mutex> lock(g_qsb_wallets_mutex);
    auto it = g_qsb_wallets.find(&wallet);
    if (it != g_qsb_wallets.end()) {
        return *(it->second.qsb);
    }

    QSBWalletEntry entry;
    entry.qsb = std::make_unique<QSBWallet>();
    entry.qsb->Initialize();
    QSBWallet& ref = *entry.qsb;

    wallet::CWallet* wallet_ptr = &wallet;
    entry.unload_conn = wallet.NotifyUnload.connect([wallet_ptr]() {
        QSBWalletEntry removed;
        {
            std::lock_guard<std::mutex> unload_lock(g_qsb_wallets_mutex);
            auto found = g_qsb_wallets.find(wallet_ptr);
            if (found != g_qsb_wallets.end()) {
                removed = std::move(found->second);
                g_qsb_wallets.erase(found);
            }
        }
        removed.unload_conn.disconnect();
        if (removed.qsb) {
            removed.qsb->Shutdown();
        }
    });

    g_qsb_wallets.emplace(&wallet, std::move(entry));
    return ref;
}

void ShutdownAllQSBWallets()
{
    std::unordered_map<const wallet::CWallet*, QSBWalletEntry> to_stop;
    {
        std::lock_guard<std::mutex> lock(g_qsb_wallets_mutex);
        to_stop.swap(g_qsb_wallets);
    }
    for (auto& [ptr, entry] : to_stop) {
        entry.unload_conn.disconnect();
        if (entry.qsb) {
            entry.qsb->Shutdown();
        }
    }
}
#endif // ENABLE_WALLET