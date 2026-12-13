// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_WALLET_H
#define OMNICORE_QSB_WALLET_H

#include <omnicore/qsb/qsb_pregen_pool.h>
#include <omnicore/qsb/qsb_morpheus_client.h>
#include <omnicore/qsb/qsb_lumerin_transport.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/qsb/qsb_spend_builder.h>

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace interfaces {
class Wallet;
}

#ifdef ENABLE_WALLET
namespace wallet {
class CWallet;
struct WalletQSBRecord;
} // namespace wallet
#endif

/**
 * QSB Wallet Integration — Gateway to Morpheus Compute
 *
 * This is the main entry point for the wallet layer. Program expects
 * to allocate a QSBWallet instance and call:
 *
 *   QSBWallet qsb;
 *   qsb.Initialize();                      // Start pre-gen pool
 *   CScript script = qsb.GetReadyOutput(); // Get pre-generated HORS output
 *   std::string addr = qsb.EncodeAddress(script);
 *   // Use script in transaction construction
 *
 * On shutdown:
 *   qsb.Shutdown();                        // Stop pool worker
 *
 * Thread Safety:
 *   - QSBWallet is fully thread-safe
 *   - Internal pool uses mutex + condition_variable
 *   - Multiple threads can call GetReadyOutput() concurrently
 *
 * Memory:
 *   - Pool stores ~150 keys × 32 bytes × (3-5 entries) = ~15-25 KB
 *   - No persistent state (regenerates on restart)
 *   - Private preimages never leave the pool
 */

class CWallet;

/**
 * QSB Wallet Transaction Builder
 *
 * Constructs QSB bare scripts and integrates with the QSB pipeline:
 *   1. Pre-gen pool provides ready HORS key material
 *   2. Job builder constructs pinning + digest jobs
 *   3. Morpheus client submits to Lumerin proxy-router
 *   4. Local verifier validates results
 *   5. Final script assembly (after Avihu confirms template)
 */
class QSBWallet {
public:
    //! Pool configuration defaults
    static constexpr int DEFAULT_MIN_POOL_SIZE = 3;
    static constexpr int DEFAULT_MAX_POOL_SIZE = 5;
    static constexpr int DEFAULT_HORS_NUM_KEYS = 150;

    /**
     * Construct QSB wallet integration.
     * Does not start the pool until Initialize() is called.
     */
    QSBWallet();

    //! Non-copyable (owns background thread)
    QSBWallet(const QSBWallet&) = delete;
    QSBWallet& operator=(const QSBWallet&) = delete;

    //! Destructor calls Shutdown()
    ~QSBWallet();

    /**
     * Initialize the QSB pipeline.
     * Starts the pre-gen pool worker thread.
     */
    void Initialize();

    /**
     * Shutdown the QSB pipeline.
     * Stops the pool worker thread and releases resources.
     */
    void Shutdown();

    /**
     * Get a ready QSB output script.
     * This acquires a pre-generated HORS key entry from the pool.
     *
     * @param[out] entry  The pool entry containing HORS key material
     * @return true if a ready entry was available, false if pool is empty
     *
     * Thread-safe. Non-blocking.
     */
    bool AcquireReadyOutput(QSBPoolEntry& entry);

    /**
     * Get a ready QSB output script (blocking).
     * Waits for a ready entry if the pool is empty.
     *
     * @param[out] entry      The pool entry containing HORS key material
     * @param[in]  timeout_ms Maximum time to wait (0 = wait forever)
     * @return true if acquired, false on timeout or shutdown
     *
     * Thread-safe. Blocks until ready or timeout.
     */
    bool AcquireReadyOutputBlocking(QSBPoolEntry& entry, int timeout_ms = 0);

    /**
     * Get the current pool status.
     *
     * @param[out] ready_count   Number of ready entries
     * @param[out] target_count  Target pool size
     * @param[out] is_running    True if worker thread is running
     */
    void GetPoolStatus(int& ready_count, int& target_count, bool& is_running);

    /**
     * Encode a QSB script to a Bech32 address.
     * HRP is "qs1" (mainnet), "qst1" (testnet), "qsrt1" (regtest).
     *
     * @param[in] script  The QSB output script
     * @param[in] params   Chain parameters for HRP selection
     * @return Bech32-encoded address string
     */
    static std::string EncodeAddress(const CScript& script, const class CChainParams& params);

    /**
     * Decode a QSB Bech32 address to script.
     *
     * @param[in]  addr    The Bech32 address (qs1... / qst1... / qsrt1...)
     * @param[out] script  The decoded QSB output script
     * @param[out] error   Error message if decoding fails
     * @return true if valid QSB address, false otherwise
     */
    static bool DecodeAddress(const std::string& addr, CScript& script, std::string& error);

    /**
     * Encode a full bare QSB scriptPubKey into a self-verifying, network-bound,
     * JSON-free payment code string (`qsb1...` mainnet, `qsbt1...` testnet/signet,
     * `qsbrt1...` regtest) with a domain-separated 4-byte SHA-256d checksum.
     *
     * Returns an empty string if `script` is not a valid QSB_BARE script.
     */
    static std::string EncodePaymentCode(const CScript& script, const class CChainParams& params);

    /**
     * Decode and cryptographically verify a QSB payment code (`qsb1...` / `qsbt1...`
     * / `qsbrt1...`). Enforces active chain network binding, canonical base32
     * encoding (no mixed case, zero padding bits), 4-byte SHA-256d checksum, and
     * consensus `ExtractDestination() == QSBHash` verification.
     */
    static bool DecodePaymentCode(const std::string& code,
                                  const class CChainParams& params,
                                  CScript& outScript,
                                  uint160& outQsbId,
                                  std::string& outError);

    /** Returns true if `str` begins with a QSB payment code prefix (`qsb1`, `qsbt1`, `qsbrt1`). */
    static bool IsPaymentCode(const std::string& str);

    /**
     * Create a QSB job for submission to Morpheus compute.
     * This constructs the JSON payload for Lumerin submission.
     *
     * @param[in]  entry   Pre-generated HORS key entry
     * @param[in]  config  Job configuration (escrow contract, etc.)
     * @param[out] job     The constructed job payload
     * @return true on success, false on configuration error
     */
    bool CreateQSBJob(const QSBPoolEntry& entry, const QSBJobConfig& config, QSBJob& job);

    /**
     * Verify a result from Morpheus compute.
     * Always verifies locally — never trusts provider results.
     *
     * @param[in] job     The job that was submitted
     * @param[in] result  The result from Morpheus
     * @param[in] keys    The HORS key material used
     * @return true if verification passes, false otherwise
     */
    bool VerifyResult(const QSBJob& job, const MorpheusJobResult& result, const HORSKeyMaterial& keys);

    /**
     * Assemble the final QSB output script (bare scriptPubKey).
     *
     * Production implementation based on Avihu Levy's QSBScriptBuilder.
     * Produces the ~9,650-byte script with HORS commitments,
     * dummy signatures, and pinning puzzle for Config A.
     *
     * @param[in]  entry   Pre-generated HORS key entry from pool
     * @param[out] script  The assembled output script
     * @return true on success
     */
    bool AssembleQSBOutput(const QSBPoolEntry& entry, CScript& script, QSBScriptMaterial* out_material = nullptr);

    /**
     * Create a ready-to-use QSB address.
     * Acquires key material from pool, assembles output script, and derives the QSB ID.
     * Also stores the material internally for later spending.
     *
     * @param[out] qsbId      The QSB identifier (Hash160 of serialized commitments)
     * @param[out] script     The bare scriptPubKey
     * @param[in]  timeout_ms  Max time to wait for pool (0 = non-blocking)
     * @return true if address created, false if pool empty or QSB not initialized
     */
    bool CreateQSBAddress(uint160& qsbId, CScript& script, int timeout_ms = 0);

    //! Maximum pending unfunded QSB addresses retained in RAM per wallet (DoS bound)
    static constexpr size_t MAX_PENDING_MATERIAL = 256;

    /**
     * Take the pending material for a QSB address created via
     * CreateQSBAddress. Pending material is keyed by QSB ID and consumed
     * (removed) on take — one funding per address.
     */
    bool TakePendingMaterial(const uint160& qsbId,
                             QSBScriptMaterial& material,
                             CScript& script);

    /**
     * Atomically reserve pending material as in-flight before constructing/
     * broadcasting a funding transaction (prevents races with registerqsbfunding).
     */
    bool ReservePendingMaterial(const uint160& qsbId,
                                QSBScriptMaterial& material,
                                CScript& script);

    /**
     * Release an in-flight reservation after a failed pre-broadcast check
     * so the user can retry funding without losing one-time QSB material.
     */
    void ReleasePendingMaterial(const uint160& qsbId);

    /**
     * Finalize a reserved pending entry into the spend-side material store
     * keyed by the actual broadcast funding outpoint.
     */
    bool CommitReservedMaterial(const uint160& qsbId,
                                const COutPoint& outpoint,
                                CAmount amount);

    /**
     * Non-destructive read of pending material for a QSB address (rejects in-flight entries).
     * Requires wallet to be unlocked if encrypted.
     */
    bool PeekPendingMaterial(const uint160& qsbId,
                             QSBScriptMaterial& material,
                             CScript& script) const;

    /**
     * Public-only read of the assembled bare scriptPubKey for a pending QSB
     * address (safe even while an encrypted wallet is locked). Rejects in-flight
     * entries and NEVER copies secret HORS preimages.
     */
    bool PeekPendingScript(const uint160& qsbId, CScript& script) const;

#ifdef ENABLE_WALLET
    /**
     * Attach a backing wallet::CWallet for durable wallet.dat persistence and
     * AES-256-CBC secret preimage encryption, immediately loading any persisted
     * pending and funded QSB records.
     */
    bool AttachWallet(wallet::CWallet& wallet);

    /**
     * Reload persisted pending and funded QSB records from the attached wallet's
     * WalletDatabase (wiping any plaintext preimages from RAM if encrypted/locked).
     */
    bool ReloadFromWalletDB();

    /**
     * Handle wallet lock/unlock/encrypt status transitions.
     */
    void OnWalletStatusChanged();
#endif

    /**
     * Register the funding outpoint for a QSB address: move pending material
     * into the spend-side material store keyed by the ACTUAL funding outpoint.
     */
    bool RegisterFunding(const uint160& qsbId, const COutPoint& outpoint, CAmount amount);

    // =================================================================
    // Spend Side (Segment 7)
    // =================================================================

    void StoreMaterial(const COutPoint& outpoint,
                       const QSBScriptMaterial& material,
                       const QSBConfig& config,
                       const CScript& script,
                       CAmount amount);

    /**
     * Look up the stored bare QSB CTxOut (amount + full scriptPubKey) for a
     * funded outpoint so wallet Taproot/SegWit helper signing always has
     * complete spent_outputs without touching cs_mempool or LevelDB.
     */
    bool GetStoredUTXO(const COutPoint& outpoint, CTxOut& outTxOut) const;

    /**
     * Commit a reserved in-flight spend as permanently built (spend_built = true)
     * after wallet helper signing and VerifyScript pass. Returns false (fail-closed)
     * if durable wallet.dat persistence fails.
     */
    bool CommitSpendBuilt(const COutPoint& outpoint);

    /**
     * Release an in-flight spend reservation after a signing or verification
     * failure so one-time HORS material is never burned on an unbuilt spend.
     */
    void ReleaseSpendReservation(const COutPoint& outpoint);

    /**
     * Create a spending transaction for a QSB UTXO.
     *
     * Atomically reserves the outpoint against concurrent TOCTOU double-spends,
     * enforces HORS one-time spend protection (refusing a second spend of the
     * same outpoint unless allowReuse is explicitly true), and fails closed on
     * unsolved EC puzzles unless requireSolvedPuzzles is false.
     *
     * When commitImmediately is false (used by createqsbspend RPC), the caller
     * MUST call CommitSpendBuilt(qsbOutpoint) after helper signing succeeds, or
     * ReleaseSpendReservation(qsbOutpoint) on error.
     */
    bool CreateQSBSpendTx(interfaces::Wallet* iWallet,
                           const COutPoint& qsbOutpoint,
                           const CScript& destScript,
                           const std::vector<unsigned char>& omniPayload,
                           uint32_t locktime,
                           const std::vector<int>& r1_indices,
                           const std::vector<int>& r2_indices,
                           CMutableTransaction& outTx,
                           std::string& outError,
                           const std::optional<COutPoint>& helperOutpoint = std::nullopt,
                           uint32_t qsbSequence = 0xfffffffe,
                           CAmount feeSat = 0,
                           bool allowReuse = false,
                           bool requireSolvedPuzzles = true,
                           const std::optional<COutPoint>& helper2Outpoint = std::nullopt,
                           bool commitImmediately = true);

    /**
     * Public-only grind bundle for external GPU search (zero HORS preimages).
     * Matches Avihu Levy's Config A GPU solver input layout byte-for-byte, and
     * extends cleanly to 3-input / 2-output QSB + Shielded OP_RETURN spends.
     */
    struct QSBGrindBundle {
        COutPoint funding_outpoint;
        CAmount funding_amount{0};
        COutPoint helper_outpoint;
        CAmount helper_amount{0};
        uint32_t helper_sequence{0xfffffffe};
        std::optional<COutPoint> helper2_outpoint;
        CAmount helper2_amount{0};
        uint32_t helper2_sequence{0xfffffffe};
        CScript dest_script;
        std::vector<unsigned char> omni_payload;
        CAmount output_value{0};
        CAmount fee_sat{0};
        int32_t tx_version{1};
        unsigned int input_count{2};
        unsigned int vout_count{1};
        unsigned int qsb_input_index{1};
        QSBConfig config;
        CScript full_script;
        std::vector<unsigned char> pin_sig;
        std::vector<unsigned char> sig_r1;
        std::vector<unsigned char> sig_r2;
        std::vector<unsigned char> pin_scriptcode_sha256;
        std::vector<std::vector<unsigned char>> round1_dummy_sigs;
        std::vector<std::vector<unsigned char>> round2_dummy_sigs;
        std::vector<unsigned char> txin0_preimage;
        std::vector<unsigned char> helpers_preimage;
        std::vector<unsigned char> txin1_prefix;
        std::vector<unsigned char> serialized_output;
        std::vector<unsigned char> serialized_outputs;
        std::vector<unsigned char> pin_prefix;
    };

    /**
     * Export a strictly public-only grind bundle for a funded QSB outpoint.
     * Never exposes secret HORS preimages.
     */
    bool ExportGrindBundle(interfaces::Wallet* iWallet,
                           const COutPoint& qsbOutpoint,
                           const CScript& destScript,
                           const std::vector<unsigned char>& omniPayload,
                           QSBGrindBundle& outBundle,
                           std::string& outError,
                           const std::optional<COutPoint>& helperOutpoint = std::nullopt,
                           CAmount feeSat = 0,
                           const std::optional<COutPoint>& helper2Outpoint = std::nullopt);

    /**
     * Stored material for a funded QSB outpoint.
     */
    struct StoredMaterial {
        COutPoint outpoint;
        QSBScriptMaterial material;
        QSBConfig config;
        CScript script;
        CAmount amount{0};
        bool spend_built{false};
        bool spend_in_flight{false};
#ifdef ENABLE_WALLET
        std::shared_ptr<wallet::WalletQSBRecord> persisted_record;
#endif
    };

private:
    std::unique_ptr<QSBPreGenPool> m_pool;
    // IMPORTANT: m_transport MUST be declared before m_client so m_client
    // (whose lambdas capture m_transport) is destroyed first.
    std::unique_ptr<QSBLumerinTransport> m_transport;
    std::unique_ptr<QSBMorpheusClient> m_client;

    //! Wallet interface for helper-UTXO selection (optional fallback)
    interfaces::Wallet* m_wallet = nullptr;
#ifdef ENABLE_WALLET
    wallet::CWallet* m_cwallet = nullptr;
#endif

    /** Select the smallest real unspent classical (non-QSB) wallet UTXO suitable as a helper input. */
    bool SelectHelperUTXO(interfaces::Wallet* iWallet,
                          const COutPoint& qsbOutpoint,
                          COutPoint& helperOut,
                          CAmount& helperAmount,
                          const std::optional<COutPoint>& excludeOutpoint = std::nullopt);

    /** Select the `count` smallest distinct classical (non-QSB) spendable wallet UTXOs. */
    bool SelectHelperUTXOs(interfaces::Wallet* iWallet,
                           const COutPoint& qsbOutpoint,
                           size_t count,
                           std::vector<std::pair<COutPoint, CAmount>>& outHelpers,
                           const std::optional<COutPoint>& excludeOutpoint = std::nullopt);

    /** Look up the value of a trusted, mature, unspent classical (non-QSB) wallet UTXO. */
    bool GetUTXOValue(interfaces::Wallet* iWallet,
                      const COutPoint& outpoint,
                      CAmount& amount) const;

    /** Provide the wallet interface used for helper-UTXO selection. */
    void SetWalletInterface(interfaces::Wallet* wallet) { m_wallet = wallet; }

    //! Mutex guarding m_material_store and m_pending_material across concurrent RPCs
    mutable std::mutex m_material_mutex;

    //! Material store: outpoint → stored material for spending
    std::map<std::string, StoredMaterial> m_material_store;

    //! Pending material: QSB ID → material created but not yet funded.
    struct PendingMaterial {
        QSBScriptMaterial material;
        QSBConfig config;
        CScript script;
        bool in_flight{false};
#ifdef ENABLE_WALLET
        std::shared_ptr<wallet::WalletQSBRecord> persisted_record;
#endif
    };
    std::map<uint160, PendingMaterial> m_pending_material;

    std::atomic<bool> m_initialized{false};
};

#ifdef ENABLE_WALLET
namespace wallet {
class CWallet;
} // namespace wallet

/**
 * Return (and lazily initialize) a shared_ptr to the QSBWallet associated with
 * `wallet`, hooking wallet.NotifyUnload cleanly. Returns nullptr if `wallet`
 * is already unloading (prevents use-after-free and late NotifyUnload slots).
 */
std::shared_ptr<QSBWallet> GetOrCreateQSBWallet(wallet::CWallet& wallet);

/**
 * Stop and release all QSBWallet instances (called during node shutdown).
 */
void ShutdownAllQSBWallets();
#endif // ENABLE_WALLET

#endif // OMNICORE_QSB_WALLET_H