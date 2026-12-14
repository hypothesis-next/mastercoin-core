// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_local_verifier.h>

#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>

#include <algorithm>
#include <cstring>
#include <set>

namespace {

//! secp256k1 group order N as a 256-bit big-endian integer.
static const unsigned char SECP256K1_N_BE[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
};

static bool IsNonZeroLessThanN(const unsigned char scalar[32])
{
    bool nonzero = false;
    for (int i = 0; i < 32; ++i) {
        if (scalar[i] != 0) nonzero = true;
    }
    if (!nonzero) return false;
    return std::memcmp(scalar, SECP256K1_N_BE, 32) < 0;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Hash utilities
// ---------------------------------------------------------------------------

std::vector<unsigned char> ComputeRIPEMD160(const std::vector<unsigned char>& data)
{
    std::vector<unsigned char> result(CRIPEMD160::OUTPUT_SIZE);
    CRIPEMD160().Write(data.data(), data.size()).Finalize(result.data());
    return result;
}

std::vector<unsigned char> ComputeHash160(const std::vector<unsigned char>& data)
{
    // Hash160 = RIPEMD160(SHA256(data))
    unsigned char sha_buf[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(sha_buf);

    std::vector<unsigned char> result(CRIPEMD160::OUTPUT_SIZE);
    CRIPEMD160().Write(sha_buf, sizeof(sha_buf)).Finalize(result.data());
    return result;
}

std::vector<unsigned char> ComputeSHA256(const std::vector<unsigned char>& data)
{
    unsigned char sha_buf[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(sha_buf);
    return std::vector<unsigned char>(sha_buf, sha_buf + sizeof(sha_buf));
}

// ---------------------------------------------------------------------------
// DER signature validation (mirrors Bitcoin Core interpreter logic)
// ---------------------------------------------------------------------------

/**
 * Strict BIP 66 DER signature encoding + range + low-S check (raw DER,
 * without trailing sighash byte).
 *
 * Format: 0x30 [total-len] 0x02 [R-len] [R] 0x02 [S-len] [S]
 */
bool IsValidDERSignature(const std::vector<unsigned char>& sig)
{
    // Minimum DER sig: 30 06 02 01 [R] 02 01 [S] = 8 bytes
    // Maximum DER sig: 30 46 02 21 00 [32-byte R] 02 21 00 [32-byte S] = 72 bytes
    if (sig.size() < 8 || sig.size() > 72) {
        return false;
    }

    // Compound type
    if (sig[0] != 0x30) {
        return false;
    }

    // Total length must match remaining bytes
    if (sig[1] != sig.size() - 2) {
        return false;
    }

    // Extract R
    if (sig[2] != 0x02) {
        return false;
    }
    const size_t lenR = sig[3];
    if (lenR == 0 || lenR > 33) {
        return false;
    }
    if (lenR + 6 > sig.size()) {
        return false; // Not enough room for S header + at least 1 byte
    }

    const unsigned char* rPtr = &sig[4];

    // R must not be negative
    if (rPtr[0] & 0x80) {
        return false;
    }

    // R must not have unnecessary leading zeros
    if (lenR > 1 && rPtr[0] == 0x00 && !(rPtr[1] & 0x80)) {
        return false;
    }
    if (lenR == 33 && rPtr[0] != 0x00) {
        return false;
    }

    // Extract S
    const size_t sOffset = 4 + lenR;
    if (sOffset + 2 > sig.size()) {
        return false;
    }
    if (sig[sOffset] != 0x02) {
        return false;
    }
    const size_t lenS = sig[sOffset + 1];
    if (lenS == 0 || lenS > 33) {
        return false;
    }

    // Total length consistency: 2 (type+len for R) + lenR + 2 (type+len for S) + lenS
    if (sOffset + 2 + lenS != sig.size()) {
        return false;
    }

    const unsigned char* sPtr = &sig[sOffset + 2];

    // S must not be negative
    if (sPtr[0] & 0x80) {
        return false;
    }

    // S must not have unnecessary leading zeros
    if (lenS > 1 && sPtr[0] == 0x00 && !(sPtr[1] & 0x80)) {
        return false;
    }
    if (lenS == 33 && sPtr[0] != 0x00) {
        return false;
    }

    // Canonical 32-byte big-endian (r, s) must satisfy 0 < r < N and 0 < s < N.
    unsigned char r32[32] = {};
    if (lenR <= 32) {
        std::memcpy(r32 + (32 - lenR), rPtr, lenR);
    } else {
        std::memcpy(r32, rPtr + 1, 32);
    }

    unsigned char s32[32] = {};
    if (lenS <= 32) {
        std::memcpy(s32 + (32 - lenS), sPtr, lenS);
    } else {
        std::memcpy(s32, sPtr + 1, 32);
    }

    if (!IsNonZeroLessThanN(r32) || !IsNonZeroLessThanN(s32)) {
        return false;
    }

    // Enforce low-S (SCRIPT_VERIFY_LOW_S).
    return CPubKey::CheckLowS(sig);
}

// ---------------------------------------------------------------------------
// Compressed pubkey validation
// ---------------------------------------------------------------------------

bool IsValidCompressedPubKey(const std::vector<unsigned char>& pubkey)
{
    // Compressed pubkey: exactly 33 bytes, prefix 0x02 or 0x03, and a valid
    // point on secp256k1 (rejects off-curve 33-byte arrays).
    if (pubkey.size() != CPubKey::COMPRESSED_SIZE) {
        return false;
    }
    if (pubkey[0] != 0x02 && pubkey[0] != 0x03) {
        return false;
    }
    CPubKey pk(pubkey);
    return pk.IsFullyValid();
}

bool IsValidQSBPubKey(const std::vector<unsigned char>& pubkey)
{
    // Legacy SigVersion::BASE QSB scripts accept both 33-byte compressed
    // (0x02/0x03) and 65-byte uncompressed (0x04) secp256k1 public keys.
    if (pubkey.size() == CPubKey::COMPRESSED_SIZE) {
        if (pubkey[0] != 0x02 && pubkey[0] != 0x03) {
            return false;
        }
    } else if (pubkey.size() == CPubKey::SIZE) {
        if (pubkey[0] != 0x04) {
            return false;
        }
    } else {
        return false;
    }
    CPubKey pk(pubkey);
    return pk.IsFullyValid();
}

// ---------------------------------------------------------------------------
// Pinning verification
// ---------------------------------------------------------------------------

bool VerifyPinningResult(
    const QSBPinningResult& result,
    const std::vector<unsigned char>& scriptcode_midstate,
    QSBVerifyError& error,
    QSBHashMode hash_mode)
{
    // 1. Validate recovered pubkey is a valid compressed (33B) or uncompressed (65B) secp256k1 public key
    if (!IsValidQSBPubKey(result.recovered_pubkey)) {
        error.code = "INVALID_PUBKEY";
        error.message = "Recovered pubkey is not a valid 33-byte compressed or 65-byte uncompressed secp256k1 public key";
        return false;
    }

    // 2. Verify HASH(recovered_pubkey) matches the claimed hash, where HASH
    //    is the lock's own puzzle hash op for the configured mode
    //    (RIPEMD160 for Config Ar; SHA256 for Config A). SHA256_DOUBLE is not
    //    supported by the model-driven emitter.
    if (hash_mode == QSBHashMode::SHA256_DOUBLE) {
        error.code = "UNSUPPORTED_HASH_MODE";
        error.message = "sha256_double pinning is not supported";
        return false;
    }
    std::vector<unsigned char> computed_hash =
        (hash_mode == QSBHashMode::SHA256)
            ? ComputeSHA256(result.recovered_pubkey)
            : ComputeRIPEMD160(result.recovered_pubkey);

    const size_t expected_size =
        (hash_mode == QSBHashMode::SHA256) ? 32 : 20;
    if (result.ripemd160_hash.size() != expected_size) {
        error.code = "INVALID_HASH_SIZE";
        error.message = std::string("Puzzle hash must be exactly ") +
                        ((hash_mode == QSBHashMode::SHA256) ? "32" : "20") +
                        " bytes";
        return false;
    }

    if (computed_hash != result.ripemd160_hash) {
        error.code = "HASH_MISMATCH";
        error.message = "Puzzle hash of recovered_pubkey does not match claimed hash";
        return false;
    }

    // 3. Verify the puzzle hash is a complete strict BIP 66 DER signature
    //    (low-S, non-zero r,s < N) followed by the 1-byte sighash type.
    //    In QSB Bitcoin Script, HASH(key_nonce) is passed directly as <sig_puzzle>
    //    to OP_CHECKSIG, so all (hash_len - 1) leading bytes MUST be a full
    //    strict DER signature (a 5-byte prefix check is insufficient).
    if (result.ripemd160_hash.size() < 9) {
        error.code = "DER_TOO_SHORT";
        error.message = "Puzzle hash too short for DER signature + sighash byte";
        return false;
    }

    if (result.ripemd160_hash[0] != 0x30) {
        error.code = "DER_BAD_TAG";
        error.message = "Puzzle hash byte 0 is not 0x30 (SEQUENCE)";
        return false;
    }

    std::vector<unsigned char> der_without_hashtype(
        result.ripemd160_hash.begin(),
        result.ripemd160_hash.end() - 1);
    if (!IsValidDERSignature(der_without_hashtype)) {
        error.code = "DER_INVALID";
        error.message = "Puzzle hash is not a complete strict BIP 66 low-S DER signature + sighash byte";
        return false;
    }

    // 4. Verify scriptcode midstate size
    if (scriptcode_midstate.size() != 32) {
        error.code = "INVALID_MIDSTATE";
        error.message = "scriptcode_midstate must be exactly 32 bytes";
        return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// Digest verification
// ---------------------------------------------------------------------------

bool VerifyDigestResult(
    const QSBDigestResult& result,
    const HORSKeyMaterial& keys,
    int expected_subset_size,
    QSBVerifyError& error)
{
    // 1. Validate round number
    if (result.round != 1 && result.round != 2) {
        error.code = "INVALID_ROUND";
        error.message = "Digest round must be 1 or 2, got " + std::to_string(result.round);
        return false;
    }

    if (expected_subset_size <= 0) {
        error.code = "INVALID_SUBSET_SIZE";
        error.message = "Expected subset size must be positive";
        return false;
    }

    if (keys.num_keys <= 0 || keys.num_keys != static_cast<int>(keys.commitments.size())) {
        error.code = "INVALID_KEY_MATERIAL";
        error.message = "HORS key material num_keys does not match commitments count";
        return false;
    }

    // 2. Validate subset size
    if (static_cast<int>(result.subset_indices.size()) != expected_subset_size) {
        error.code = "WRONG_SUBSET_SIZE";
        error.message = "Expected " + std::to_string(expected_subset_size)
                      + " subset indices, got " + std::to_string(result.subset_indices.size());
        return false;
    }

    // 3. Validate preimage count matches index count
    if (result.preimages.size() != result.subset_indices.size()) {
        error.code = "PREIMAGE_COUNT_MISMATCH";
        error.message = "Number of preimages (" + std::to_string(result.preimages.size())
                      + ") does not match subset indices (" + std::to_string(result.subset_indices.size()) + ")";
        return false;
    }

    // 4. Validate all indices are in range and unique
    std::set<int> seen;
    for (int idx : result.subset_indices) {
        if (idx < 0 || idx >= keys.num_keys) {
            error.code = "INDEX_OUT_OF_RANGE";
            error.message = "Subset index " + std::to_string(idx)
                          + " out of range [0, " + std::to_string(keys.num_keys) + ")";
            return false;
        }
        if (!seen.insert(idx).second) {
            error.code = "DUPLICATE_INDEX";
            error.message = "Duplicate subset index: " + std::to_string(idx);
            return false;
        }
    }

    // 5. Verify each preimage hashes to the corresponding commitment:
    //      Hash160(preimage[i]) == commitments[subset_indices[i]]
    for (size_t i = 0; i < result.subset_indices.size(); ++i) {
        int idx = result.subset_indices[i];

        // Preimage must be exactly 32 bytes
        if (result.preimages[i].size() != 32) {
            error.code = "INVALID_PREIMAGE_SIZE";
            error.message = "Preimage at position " + std::to_string(i)
                          + " is " + std::to_string(result.preimages[i].size())
                          + " bytes, expected 32";
            return false;
        }

        // Commitment must exist and be 20 bytes
        if (idx >= static_cast<int>(keys.commitments.size()) || keys.commitments[idx].size() != 20) {
            error.code = "MISSING_COMMITMENT";
            error.message = "No valid 20-byte commitment at index " + std::to_string(idx);
            return false;
        }

        // Hash160(preimage) == commitment[index]
        std::vector<unsigned char> computed = ComputeHash160(result.preimages[i]);
        if (computed != keys.commitments[idx]) {
            error.code = "COMMITMENT_MISMATCH";
            error.message = "Hash160(preimage[" + std::to_string(i)
                          + "]) does not match commitment[" + std::to_string(idx) + "]";
            return false;
        }
    }

    return true;
}

std::vector<unsigned char> ComputeScriptCodeDigest(
    const CScript& full_script,
    const std::vector<unsigned char>& sig_to_delete)
{
    CScript sc(full_script);
    if (!sig_to_delete.empty()) {
        CScript pattern;
        pattern << sig_to_delete;
        FindAndDelete(sc, pattern);
    }
    std::vector<unsigned char> raw(sc.begin(), sc.end());
    return ComputeSHA256(raw);
}

bool VerifyPinningResultWithTx(
    const QSBPinningResult& result,
    const CMutableTransaction& unsigned_tx,
    const CScript& full_script,
    const std::vector<unsigned char>& pin_sig,
    unsigned int input_index,
    QSBVerifyError& error,
    QSBHashMode hash_mode)
{
    if (input_index >= unsigned_tx.vin.size()) {
        error.code = "INVALID_INPUT_INDEX";
        error.message = "Pinning input_index out of range for transaction";
        return false;
    }
    if (pin_sig.size() < 9 || pin_sig.size() > 73) {
        error.code = "INVALID_PIN_SIG";
        error.message = "pin_sig has invalid length";
        return false;
    }
    std::vector<unsigned char> pin_der(pin_sig.begin(), pin_sig.end() - 1);
    if (!IsValidDERSignature(pin_der)) {
        error.code = "INVALID_PIN_SIG";
        error.message = "pin_sig is not a valid strict BIP 66 low-S DER signature";
        return false;
    }

    const std::vector<unsigned char> sc_digest = ComputeScriptCodeDigest(full_script, pin_sig);
    if (!VerifyPinningResult(result, sc_digest, error, hash_mode)) {
        return false;
    }

    CMutableTransaction mtx(unsigned_tx);
    mtx.vin[input_index].nSequence = result.sequence;
    mtx.nLockTime = result.locktime;
    CTransaction ctx(mtx);

    CScript scriptCode(full_script);
    CScript pattern;
    pattern << pin_sig;
    FindAndDelete(scriptCode, pattern);

    const uint8_t hashtype = pin_sig.back();
    const uint256 sighash = SignatureHash(
        scriptCode, ctx, input_index, hashtype, 0, SigVersion::BASE, nullptr);

    CPubKey pk(result.recovered_pubkey);
    if (!pk.Verify(sighash, pin_der)) {
        error.code = "SIGHASH_BINDING_MISMATCH";
        error.message = "recovered_pubkey does not verify pin_sig against transaction sighash for (sequence, locktime)";
        return false;
    }

    return true;
}
