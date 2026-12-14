// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_LOCAL_VERIFIER_H
#define OMNICORE_QSB_LOCAL_VERIFIER_H

#include <support/cleanse.h>

#include <cstdint>
#include <string>
#include <vector>

//! Pinning/round puzzle hash mode. MUST match the lock's hash opcode.
//! Defined here because both the verifier and the assembler consume it
//! (the assembler includes this header).
enum class QSBHashMode {
    RIPEMD160,     //!< OP_RIPEMD160 (the paper's original spec mode)
    SHA256,        //!< OP_SHA256  (upstream Config A default)
    SHA256_DOUBLE, //!< OP_IF OP_SHA256 OP_ENDIF OP_SHA256 (Config D; not
                   //!< supported by the model-driven round emitter)
};

/**
 * QSB Local Verifier — Segment 1 of Stage 3 (Morpheus Compute Integration)
 *
 * Verifies GPU compute results returned by Morpheus providers entirely locally.
 * No network calls, no trust in the provider. Verification completes in <1 ms.
 *
 * Two verification types:
 *   1. Pinning:  RIPEMD160(recovered_pubkey) must match target + DER validity
 *   2. Digest:   HORS subset indices must hash to matching commitments
 */

//! Result of a pinning job returned by a Morpheus provider
struct QSBPinningResult {
    uint32_t sequence;                          //!< nSequence that produces valid pin
    uint32_t locktime;                          //!< nLockTime that produces valid pin
    std::vector<unsigned char> recovered_pubkey; //!< 33-byte compressed pubkey
    std::vector<unsigned char> ripemd160_hash;   //!< 20-byte RIPEMD160 result
};

//! Result of a digest job (round 1 or 2) returned by a Morpheus provider
struct QSBDigestResult {
    int round;                                              //!< 1 or 2
    std::vector<int> subset_indices;                        //!< HORS subset (typically 9 indices)
    std::vector<std::vector<unsigned char>> preimages;      //!< 32-byte preimages for each index
};

//! HORS key material held by the wallet (never leaves the secure device)
struct HORSKeyMaterial {
    std::vector<std::vector<unsigned char>> commitments;    //!< 20-byte Hash160 commitments (public)
    std::vector<std::vector<unsigned char>> preimages;      //!< 32-byte secret preimages (private)
    std::vector<unsigned char> scriptcode_midstate;         //!< 32-byte SHA-256 midstate of fixed script prefix
    std::vector<std::vector<unsigned char>> dummy_sigs;     //!< ~150 DER-encoded dummy signatures per round
    int num_keys{0};                                        //!< Total number of HORS keys (e.g. 150)

    HORSKeyMaterial() = default;
    HORSKeyMaterial(const HORSKeyMaterial&) = default;
    HORSKeyMaterial& operator=(const HORSKeyMaterial&) = default;
    HORSKeyMaterial(HORSKeyMaterial&&) noexcept = default;
    HORSKeyMaterial& operator=(HORSKeyMaterial&&) noexcept = default;

    void Cleanse() noexcept
    {
        for (auto& pre : preimages) {
            if (!pre.empty()) {
                memory_cleanse(pre.data(), pre.size());
            }
        }
    }

    ~HORSKeyMaterial()
    {
        Cleanse();
    }
};

//! Verification error detail
struct QSBVerifyError {
    std::string code;       //!< Machine-readable error code
    std::string message;    //!< Human-readable description
};

/**
 * Verify a pinning result from a Morpheus provider.
 *
 * Checks:
 *   1. recovered_pubkey is a valid 33-byte compressed public key
 *   2. puzzle_hash == HASH(recovered_pubkey) where HASH is the pinning
 *      mode's hash (RIPEMD160 for Config Ar; SHA256 for Config A — the
 *      lock's own opcode must match, per upstream PR#6)
 *   3. The hash satisfies the DER-valid target constraint
 *
 * @param[in]  result          Pinning result from provider
 * @param[in]  scriptcode_midstate  SHA-256 midstate of the fixed script prefix (32 bytes)
 * @param[in]  hash_mode       Pinning puzzle hash mode (defaults to RIPEMD160
 *                             for pre-sync callers; Config A uses SHA256)
 * @param[out] error           Populated on failure with detail
 * @return true if the pinning result is valid
 */
bool VerifyPinningResult(
    const QSBPinningResult& result,
    const std::vector<unsigned char>& scriptcode_midstate,
    QSBVerifyError& error,
    QSBHashMode hash_mode = QSBHashMode::RIPEMD160);

/**
 * Verify a digest result from a Morpheus provider.
 *
 * Checks:
 *   1. Round is 1 or 2
 *   2. All subset_indices are in range [0, num_keys)
 *   3. No duplicate indices
 *   4. Each preimage hashes to the corresponding commitment:
 *      Hash160(preimage[i]) == commitments[subset_indices[i]]
 *   5. Correct number of indices for the HORS security parameter
 *
 * @param[in]  result          Digest result from provider
 * @param[in]  keys            HORS key material (commitments only; preimages not checked here)
 * @param[in]  expected_subset_size  Expected number of indices per round (typically 9)
 * @param[out] error           Populated on failure with detail
 * @return true if the digest result is valid
 */
bool VerifyDigestResult(
    const QSBDigestResult& result,
    const HORSKeyMaterial& keys,
    int expected_subset_size,
    QSBVerifyError& error);

/**
 * Check if a byte sequence is a valid DER-encoded signature.
 *
 * Wraps the Bitcoin Core DER validation logic for use by the pinning verifier.
 * This is a strict check: the signature must be canonical DER with low-S.
 *
 * @param[in] sig  Raw signature bytes (without sighash byte)
 * @return true if valid DER encoding
 */
bool IsValidDERSignature(const std::vector<unsigned char>& sig);

/**
 * Check if a byte sequence is a valid compressed public key (33 bytes, 02/03 prefix).
 *
 * @param[in] pubkey  Raw public key bytes
 * @return true if valid compressed pubkey
 */
bool IsValidCompressedPubKey(const std::vector<unsigned char>& pubkey);

/**
 * Check if a byte sequence is a valid QSB legacy-script public key (either
 * 33-byte compressed 0x02/0x03 or 65-byte uncompressed 0x04 on secp256k1).
 *
 * SigVersion::BASE OP_CHECKSIG(VERIFY) and OP_CHECKMULTISIG(VERIFY) accept both
 * encodings even under STANDARD_SCRIPT_VERIFY_FLAGS (SCRIPT_VERIFY_STRICTENC).
 */
bool IsValidQSBPubKey(const std::vector<unsigned char>& pubkey);

/**
 * Compute RIPEMD160 of a byte vector.
 *
 * @param[in] data  Input bytes
 * @return 20-byte RIPEMD160 hash
 */
std::vector<unsigned char> ComputeRIPEMD160(const std::vector<unsigned char>& data);

//! Plain SHA256 (used for SHA256-mode pinning/digest puzzle verification)
std::vector<unsigned char> ComputeSHA256(const std::vector<unsigned char>& data);

/**
 * Compute Hash160 (SHA256 + RIPEMD160) of a byte vector.
 *
 * @param[in] data  Input bytes
 * @return 20-byte Hash160
 */
std::vector<unsigned char> ComputeHash160(const std::vector<unsigned char>& data);

class CScript;
struct CMutableTransaction;

/**
 * Compute the real 32-byte SHA-256 digest of `full_script` after applying
 * Bitcoin Core's FindAndDelete(full_script, sig_to_delete).
 */
std::vector<unsigned char> ComputeScriptCodeDigest(
    const CScript& full_script,
    const std::vector<unsigned char>& sig_to_delete);

/**
 * Full pinning verification bound to the actual spending transaction.
 *
 * Performs all VerifyPinningResult() checks (on-curve pubkey, HASH match,
 * complete strict BIP 66 low-S DER puzzle hash) AND recomputes the exact
 * legacy SIGHASH_ALL digest for (result.sequence, result.locktime) with
 * FindAndDelete(full_script, pin_sig), verifying that result.recovered_pubkey
 * cryptographically verifies pin_sig against that sighash.
 */
bool VerifyPinningResultWithTx(
    const QSBPinningResult& result,
    const CMutableTransaction& unsigned_tx,
    const CScript& full_script,
    const std::vector<unsigned char>& pin_sig,
    unsigned int input_index,
    QSBVerifyError& error,
    QSBHashMode hash_mode = QSBHashMode::SHA256);

#endif // OMNICORE_QSB_LOCAL_VERIFIER_H
