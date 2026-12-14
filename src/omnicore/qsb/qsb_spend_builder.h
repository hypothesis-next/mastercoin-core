// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_SPEND_BUILDER_H
#define OMNICORE_QSB_SPEND_BUILDER_H

#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/qsb/qsb_local_verifier.h>

#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

/**
 * QSB Spend Builder — Segment 7 (Spending Transaction Construction)
 *
 * Builds the spending transaction for a QSB-locked UTXO.
 * Ports the witness construction from Avihu Levy's qsb_pipeline.py (Phase 4).
 *
 * The QSB design requires the QSB input to be at index >= num_outputs so that
 * SIGHASH_SINGLE triggers the z=1 bug for dummy signature verification.
 * Standard layout:
 *   - 1-output spend: helper0 at vin[0], QSB at vin[1] (index 1 >= 1).
 *   - 2-output Omni Class C or Shielded OP_RETURN spend: helper0 at vin[0],
 *     helper1 at vin[1], QSB at vin[2] (index 2 >= 2), with 0-sat OP_RETURN
 *     at vout[0] and destination at vout[1]. Omni Class C ("omni" / 6f6d6e69)
 *     payloads are gated on QSB_BLOCK (Issue #162: active on signet/testnet/
 *     regtest; rejected fail-closed on mainnet while QSB_BLOCK is
 *     NEVER_ACTIVATED_BLOCK).
 *
 * Spending flow:
 *   1. Load stored QSBScriptMaterial for the UTXO
 *   2. Import GPU search results (locktime, round1 indices, round2 indices)
 *   3. Compute sighash with FindAndDelete (remove selected dummy sigs)
 *   4. Recover EC pubkeys from sighash via ECDSA recovery
 *   5. Build witness stack (scriptSig for bare QSB scriptPubKey)
 *   6. Attach destination output (+ optional OP_RETURN Omni/Shielded payload)
 *
 * References:
 *   - github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
 *   - pipeline/qsb_pipeline.py (cmd_assemble, Phase 4)
 */

//! GPU search results for spending a QSB UTXO
struct QSBSpendParams {
    uint32_t locktime{0};                       //!< Found by GPU pinning search
    uint32_t helper_sequence{0xfffffffe};       //!< nSequence for helper input 0
    uint32_t helper2_sequence{0xfffffffe};      //!< nSequence for optional helper input 1 (when omni_payload is non-empty)
    uint32_t qsb_sequence{0xfffffffe};          //!< nSequence for QSB input (GPU pinning search field)
    std::vector<int> round1_indices;            //!< HORS indices for round 1 (t1 values)
    std::vector<int> round2_indices;            //!< HORS indices for round 2 (t2 values)
    COutPoint funding_outpoint;                 //!< The QSB UTXO to spend
    CAmount funding_amount{0};                  //!< Value of the QSB UTXO in satoshis
    //! Helper UTXO consumed at input index 0 (Config A layout). Placing a real
    //! helper input at index 0 shifts the QSB input to index 1 >= num_outputs
    //! so the SIGHASH_SINGLE bug (z = uint256::ONE) applies to dummy pubkeys.
    COutPoint helper_outpoint;
    CAmount helper_amount{0};                   //!< Value of helper input 0 in satoshis
    //! Optional second helper UTXO at input index 1 for 2-output spends
    //! (vout[0] = OP_RETURN Omni/Shielded payload, vout[1] = destination),
    //! shifting the QSB input to index 2 >= 2 so SIGHASH_SINGLE still fires.
    std::optional<COutPoint> helper2_outpoint;
    CAmount helper2_amount{0};                  //!< Value of helper input 1 in satoshis
    //! Fail closed (default: true) if pinning or round EC puzzle recovery fails.
    //! Set false ONLY for structural/template dry-runs without a GPU solution.
    bool require_solved_puzzles{true};
};

//! Recovered EC material for one round (from sighash + ECDSA recovery)
struct QSBRoundRecovery {
    std::vector<unsigned char> key_nonce;       //!< Compressed pubkey recovered from sig_nonce
    std::vector<unsigned char> key_puzzle;      //!< Compressed pubkey recovered from sig_puzzle
    std::vector<unsigned char> sig_puzzle;      //!< puzzle_hash(key_nonce) per config hash_mode — used as signature
    std::vector<std::vector<unsigned char>> dummy_pubkeys;  //!< Recovered from dummy sigs (z = 2^248 bug)
    std::vector<std::vector<unsigned char>> preimages;      //!< HORS preimages for signed indices
    std::vector<int> subset;                    //!< All selected indices
    std::vector<int> signed_indices;            //!< Indices with HORS verification
    std::vector<int> bonus_indices;             //!< Bonus indices (no HORS check)
    std::vector<int> witness_indices;           //!< Model-derived dummy depths to push (NOT raw pool indices)
};

//! Complete spending solution
struct QSBSpendSolution {
    uint32_t locktime;
    std::vector<unsigned char> pin_key_nonce;   //!< Pinning key_nonce
    std::vector<unsigned char> pin_key_puzzle;  //!< Pinning key_puzzle
    std::vector<unsigned char> pin_sig_puzzle;  //!< puzzle_hash(pin_key_nonce) per config hash_mode
    QSBRoundRecovery round1;
    QSBRoundRecovery round2;
};

/**
 * QSB Spend Builder
 *
 * Constructs spending transactions for QSB-locked UTXOs.
 */
class QSBSpendBuilder {
public:
    /**
     * Build a complete spending transaction.
     *
     * @param[in] material        The QSBScriptMaterial used to create the UTXO
     * @param[in] config          The QSBConfig used to create the UTXO
     * @param[in] params          GPU search results + funding info
     * @param[in] dest_script     Destination scriptPubKey (P2PKH, P2WPKH, etc.)
     * @param[in] omni_payload    Optional Omni OP_RETURN payload (empty = no Omni output)
     * @param[in] fee             Transaction fee in satoshis
     * @return The complete signed spending transaction
     */
    static CMutableTransaction BuildSpendTx(
        const QSBScriptMaterial& material,
        const QSBConfig& config,
        const QSBSpendParams& params,
        const CScript& dest_script,
        const std::vector<unsigned char>& omni_payload = {},
        CAmount fee = 5000,
        std::string* out_error = nullptr);

    /**
     * Build the scriptSig (witness stack) for a QSB input.
     *
     * Stack layout (bottom → top):
     *   Round 2: key_puzzle, key_nonce, dummy_pubs(rev), preimages(rev), indices(rev)
     *   Round 1: key_puzzle, key_nonce, dummy_pubs(rev), preimages(rev), indices(rev)
     *   Pinning: key_puzzle, key_nonce
     *   Redeem script (full QSB script)
     *
     * @param[in] solution        Complete spending solution with all recovered keys
     * @param[in] redeem_script   The full QSB scriptPubKey (redeem script for P2SH)
     * @param[in] config          QSB configuration
     * @return Serialized scriptSig bytes
     */
    static CScript BuildScriptSig(
        const QSBSpendSolution& solution,
        const CScript& redeem_script,
        const QSBConfig& config);

    /**
     * Compute the sighash for the pinning signature.
     * Applies FindAndDelete to remove pin_sig from the scriptCode.
     *
     * @param[in] tx              The spending transaction
     * @param[in] full_script     The full QSB script
     * @param[in] pin_sig         The pinning signature to FindAndDelete
     * @param[in] input_index     Index of the QSB input
     * @return The sighash value
     */
    static uint256 ComputePinningSighash(
        const CTransaction& tx,
        const CScript& full_script,
        const std::vector<unsigned char>& pin_sig,
        unsigned int input_index);

    /**
     * Compute the sighash for a round signature.
     * Applies FindAndDelete to remove sig_nonce + selected dummy sigs.
     *
     * @param[in] tx              The spending transaction
     * @param[in] full_script     The full QSB script
     * @param[in] sig_nonce       The round's hardcoded signature
     * @param[in] dummy_sigs      All dummy sigs for this round
     * @param[in] selected        Indices of dummy sigs to FindAndDelete
     * @param[in] input_index     Index of the QSB input
     * @return The sighash value
     */
    static uint256 ComputeRoundSighash(
        const CTransaction& tx,
        const CScript& full_script,
        const std::vector<unsigned char>& sig_nonce,
        const std::vector<std::vector<unsigned char>>& dummy_sigs,
        const std::vector<int>& selected,
        unsigned int input_index);

    // ------------------------------------------------------------------
    // EC Recovery (ECDSA pubkey recovery from sighash + known signatures)
    // ------------------------------------------------------------------

    /**
     * Low-level ECDSA recovery: given a sighash, DER signature, and recovery ID,
     * recover the public key (compressed 33-byte by default, or uncompressed 65-byte).
     */
    static bool RecoverPubkey(
        const uint256& sighash,
        const std::vector<unsigned char>& der_sig,
        int recid,
        CPubKey& out_pubkey,
        bool compressed = true);

    /**
     * QSB-specific recovery: evaluate all 4 recovery IDs (recid 0/1 = r,
     * recid 2/3 = r+N) across both compressed (33-byte) and uncompressed
     * (65-byte) encodings — up to 8 puzzle tries per sighash with zero extra
     * EC scalar multiplications for the uncompressed encoding — and return the
     * first candidate whose puzzle hash is a valid BIP 66 low-S DER signature.
     *
     * @param[in]  sighash         The computed sighash
     * @param[in]  der_sig         The known DER signature
     * @param[in]  hash_mode       The lock's puzzle hash mode (RIPEMD160/SHA256)
     * @param[out] out_key_nonce   The recovered compressed or uncompressed pubkey (key_nonce)
     * @param[out] out_sig_puzzle  puzzle_hash(key_nonce) per hash_mode
     * @return true if a valid recovery was found
     */
    static bool RecoverQSBPubkey(
        const uint256& sighash,
        const std::vector<unsigned char>& der_sig,
        QSBHashMode hash_mode,
        CPubKey& out_key_nonce,
        std::vector<unsigned char>& out_sig_puzzle);

    /**
     * Check if a 20-byte sig_puzzle value looks like valid DER.
     * In real GPU search, this is always true DER. Easy mode also accepts
     * (byte[0] >> 4) == 3 as a relaxed criterion.
     */
    static bool IsValidDERSigPuzzle(const std::vector<unsigned char>& sig_puzzle);

    /**
     * Recover a dummy pubkey using the SIGHASH_SINGLE bug value.
     *
     * Bitcoin Core's SignatureHash returns uint256::ONE for SIGHASH_SINGLE
     * with input_index >= num_outputs; secp256k1 reads those raw bytes
     * big-endian, so the effective message scalar is 2^248 — NOT the
     * integer 1. Dummy sigs are constructed against this z. Tries r (recid
     * 0/1) then r+N (recid 2/3).
     *
     * Used when QSB input index >= num_outputs.
     */
    static bool RecoverDummyPubkey(
        const std::vector<unsigned char>& der_sig,
        CPubKey& out_pubkey);
};

#endif // OMNICORE_QSB_SPEND_BUILDER_H
