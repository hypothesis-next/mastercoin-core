// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_spend_builder.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/utilsbitcoin.h>
#include <omnicore/validationinterface.h>

#include <chainparams.h>
#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <serialize.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <cassert>
#include <cstring>
#include <set>
#include <stdexcept>
#include <vector>

// Bitcoin Core's FindAndDelete and SignatureHash are declared in interpreter.h

namespace {

//! secp256k1 group order N as a 256-bit big-endian value.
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

//! SIGHASH_SINGLE bug value for dummy pubkey recovery.
void ComputeSighashSingleBugZ(uint256& out)
{
    out.SetHex("0000000000000000000000000000000000000000000000000000000000000001");
}

//! Strict BIP 66 DER parser (with trailing 1-byte sighash type) extracting
//! canonical 32-byte big-endian (r, s) scalars in [1, N-1].
static bool ParseDERtoRS(const std::vector<unsigned char>& der_sig,
                          unsigned char r32[32], unsigned char s32[32])
{
    // Mirrors Bitcoin Core's IsValidSignatureEncoding (BIP 66) plus range checks.
    const size_t len = der_sig.size();
    if (len < 9 || len > 73) return false;
    if (der_sig[0] != 0x30) return false;
    if (der_sig[1] != len - 3) return false;

    // R integer
    if (der_sig[2] != 0x02) return false;
    const size_t r_len = der_sig[3];
    if (r_len == 0 || r_len > 33) return false;
    if (5 + r_len >= len) return false;
    const unsigned char* r_ptr = &der_sig[4];
    if (r_ptr[0] & 0x80) return false; // negative R
    if (r_len > 1 && r_ptr[0] == 0x00 && !(r_ptr[1] & 0x80)) return false; // non-minimal zero pad
    if (r_len == 33 && r_ptr[0] != 0x00) return false;

    // S integer
    const size_t s_tag_pos = 4 + r_len;
    if (der_sig[s_tag_pos] != 0x02) return false;
    const size_t s_len = der_sig[s_tag_pos + 1];
    if (s_len == 0 || s_len > 33) return false;
    if (r_len + s_len + 7 != len) return false;
    const unsigned char* s_ptr = &der_sig[s_tag_pos + 2];
    if (s_ptr[0] & 0x80) return false; // negative S
    if (s_len > 1 && s_ptr[0] == 0x00 && !(s_ptr[1] & 0x80)) return false; // non-minimal zero pad
    if (s_len == 33 && s_ptr[0] != 0x00) return false;

    std::memset(r32, 0, 32);
    if (r_len <= 32) {
        std::memcpy(r32 + (32 - r_len), r_ptr, r_len);
    } else {
        std::memcpy(r32, r_ptr + 1, 32);
    }

    std::memset(s32, 0, 32);
    if (s_len <= 32) {
        std::memcpy(s32 + (32 - s_len), s_ptr, s_len);
    } else {
        std::memcpy(s32, s_ptr + 1, 32);
    }

    return IsNonZeroLessThanN(r32) && IsNonZeroLessThanN(s32);
}

//! Build a 65-byte compact recoverable signature for CPubKey::RecoverCompact.
static std::vector<unsigned char> BuildCompactSig(const unsigned char r32[32],
                                                   const unsigned char s32[32],
                                                   int recid, bool compressed = true)
{
    std::vector<unsigned char> compact(65);
    compact[0] = 27 + recid + (compressed ? 4 : 0);
    std::memcpy(&compact[1], r32, 32);
    std::memcpy(&compact[33], s32, 32);
    return compact;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// EC Recovery helpers
// ---------------------------------------------------------------------------

bool QSBSpendBuilder::RecoverPubkey(
    const uint256& sighash,
    const std::vector<unsigned char>& der_sig,
    int recid,
    CPubKey& out_pubkey,
    bool compressed)
{
    unsigned char r32[32], s32[32];
    if (!ParseDERtoRS(der_sig, r32, s32)) {
        return false;
    }

    if (recid < 0 || recid > 3) {
        return false;
    }

    std::vector<unsigned char> compact = BuildCompactSig(r32, s32, recid, compressed);
    return out_pubkey.RecoverCompact(sighash, compact) && out_pubkey.IsFullyValid();
}

namespace {

std::vector<unsigned char> ComputePuzzleHashForPubkey(
    const CPubKey& pubkey,
    QSBHashMode hash_mode)
{
    std::vector<unsigned char> pub_bytes(pubkey.begin(), pubkey.end());
    if (hash_mode == QSBHashMode::RIPEMD160) {
        return ComputeRIPEMD160(pub_bytes);
    }
    unsigned char sha_buf[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(pub_bytes.data(), pub_bytes.size()).Finalize(sha_buf);
    return std::vector<unsigned char>(sha_buf, sha_buf + sizeof(sha_buf));
}

} // anonymous namespace

bool QSBSpendBuilder::RecoverQSBPubkey(
    const uint256& sighash,
    const std::vector<unsigned char>& der_sig,
    QSBHashMode hash_mode,
    CPubKey& out_key_nonce,
    std::vector<unsigned char>& out_sig_puzzle)
{
    unsigned char r32[32], s32[32];
    if (!ParseDERtoRS(der_sig, r32, s32)) {
        return false;
    }
    if (!QSBConfig::IsSingleHash(hash_mode)) {
        return false;
    }

    // Evaluate ALL 4 recovery IDs (recid 0/1 = r with even/odd Y, recid 2/3 =
    // r+N with even/odd Y) AND both valid legacy SigVersion::BASE pubkey
    // encodings (33-byte compressed 0x02/0x03 and 65-byte uncompressed 0x04).
    // Decompress() reuses the already-recovered curve point (0 extra EC scalar
    // multiplications), yielding up to 8 puzzle tries per sighash.
    for (int recid = 0; recid < 4; ++recid) {
        CPubKey compressed_pk;
        std::vector<unsigned char> compact = BuildCompactSig(r32, s32, recid, true);
        if (!compressed_pk.RecoverCompact(sighash, compact) || !compressed_pk.IsFullyValid()) {
            continue;
        }

        std::vector<unsigned char> puzzle = ComputePuzzleHashForPubkey(compressed_pk, hash_mode);
        if (IsValidDERSigPuzzle(puzzle)) {
            out_key_nonce = compressed_pk;
            out_sig_puzzle = std::move(puzzle);
            return true;
        }

        CPubKey uncompressed_pk = compressed_pk;
        if (uncompressed_pk.Decompress() && uncompressed_pk.IsFullyValid()) {
            std::vector<unsigned char> puzzle_uncomp =
                ComputePuzzleHashForPubkey(uncompressed_pk, hash_mode);
            if (IsValidDERSigPuzzle(puzzle_uncomp)) {
                out_key_nonce = uncompressed_pk;
                out_sig_puzzle = std::move(puzzle_uncomp);
                return true;
            }
        }
    }
    return false;
}

bool QSBSpendBuilder::IsValidDERSigPuzzle(const std::vector<unsigned char>& sig_puzzle)
{
    // Must satisfy Bitcoin Core BIP 66 strict DER encoding (SCRIPT_VERIFY_DERSIG),
    // non-zero (r, s) < N, and low-S (SCRIPT_VERIFY_LOW_S).
    unsigned char r32[32], s32[32];
    if (!ParseDERtoRS(sig_puzzle, r32, s32)) {
        return false;
    }
    std::vector<unsigned char> der_without_hashtype(sig_puzzle.begin(), sig_puzzle.end() - 1);
    return CPubKey::CheckLowS(der_without_hashtype);
}

bool QSBSpendBuilder::RecoverDummyPubkey(
    const std::vector<unsigned char>& der_sig,
    CPubKey& out_pubkey)
{
    // Dummy sigs use the SIGHASH_SINGLE bug: Bitcoin Core's SignatureHash
    // returns uint256::ONE, whose raw little-endian bytes (01 00 ... 00) are
    // read BIG-ENDIAN by secp256k1 — the message scalar is 2^248, NOT the
    // integer 1. Dummies are constructed against this z; recovery must match.
    uint256 z_bug;
    ComputeSighashSingleBugZ(z_bug);

    unsigned char r32[32], s32[32];
    if (!ParseDERtoRS(der_sig, r32, s32)) {
        return false;
    }

    // Try all 4 recids (recid 0/1 = r even/odd Y, recid 2/3 = r+N even/odd Y).
    for (int recid = 0; recid < 4; ++recid) {
        std::vector<unsigned char> compact = BuildCompactSig(r32, s32, recid, true);
        if (out_pubkey.RecoverCompact(z_bug, compact) && out_pubkey.IsFullyValid()) {
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Sighash computation with FindAndDelete
// ---------------------------------------------------------------------------

uint256 QSBSpendBuilder::ComputePinningSighash(
    const CTransaction& tx,
    const CScript& full_script,
    const std::vector<unsigned char>& pin_sig,
    unsigned int input_index)
{
    // scriptCode = full_script with FindAndDelete(pin_sig)
    CScript scriptCode(full_script);
    CScript pattern;
    pattern << pin_sig;
    FindAndDelete(scriptCode, pattern);

    // Legacy sighash (SIGHASH_ALL = 0x01), no witness, amount irrelevant
    return SignatureHash(scriptCode, tx, input_index, SIGHASH_ALL,
                         0, SigVersion::BASE, nullptr);
}

uint256 QSBSpendBuilder::ComputeRoundSighash(
    const CTransaction& tx,
    const CScript& full_script,
    const std::vector<unsigned char>& sig_nonce,
    const std::vector<std::vector<unsigned char>>& dummy_sigs,
    const std::vector<int>& selected,
    unsigned int input_index)
{
    CScript scriptCode(full_script);

    // Remove the round's hardcoded signature
    CScript nonce_pattern;
    nonce_pattern << sig_nonce;
    FindAndDelete(scriptCode, nonce_pattern);

    // Remove each selected dummy signature
    for (int idx : selected) {
        if (idx < 0 || idx >= static_cast<int>(dummy_sigs.size())) {
            throw std::out_of_range("ComputeRoundSighash: HORS index out of range");
        }
        CScript dummy_pattern;
        dummy_pattern << dummy_sigs[idx];
        FindAndDelete(scriptCode, dummy_pattern);
    }

    return SignatureHash(scriptCode, tx, input_index, SIGHASH_ALL,
                         0, SigVersion::BASE, nullptr);
}

// ---------------------------------------------------------------------------
// Witness / scriptSig construction
// ---------------------------------------------------------------------------

CScript QSBSpendBuilder::BuildScriptSig(
    const QSBSpendSolution& solution,
    const CScript& redeem_script,
    const QSBConfig& config)
{
    // Witness layout (bottom → top of stack, pushed in this order):
    //   Round 2: key_puzzle, key_nonce, dummy_pubs(rev), preimages(rev), indices(rev)
    //   Round 1: key_puzzle, key_nonce, dummy_pubs(rev), preimages(rev), indices(rev)
    //   Pinning: key_puzzle, key_nonce
    //
    // Reference: qsb_pipeline.py cmd_assemble() witness build (for rd in [1, 0]).
    // The index values pushed MUST be the model-derived dummy depths from
    // QSBScriptAssembler::ComputeWitnessIndices, NOT raw pool indices.
    // For bare scriptPubKey (QSB), the scriptSig carries only the witness
    // data — no redeem script push.

    CScript scriptSig;

    // Helper to push round data
    auto pushRound = [&](const QSBRoundRecovery& rr) {
        scriptSig << rr.key_puzzle;
        scriptSig << rr.key_nonce;

        // Dummy pubkeys in reverse order
        for (auto it = rr.dummy_pubkeys.rbegin(); it != rr.dummy_pubkeys.rend(); ++it) {
            scriptSig << *it;
        }

        // Preimages in reverse order
        for (auto it = rr.preimages.rbegin(); it != rr.preimages.rend(); ++it) {
            scriptSig << *it;
        }

        // Model-derived witness index numbers in reverse order (selection 0
        // ends on top, matching the model's _seed_witness order).
        for (auto it = rr.witness_indices.rbegin(); it != rr.witness_indices.rend(); ++it) {
            QSBScriptAssembler::PushNumber(scriptSig, *it);
        }
    };

    // Round 2 first (bottom of stack)
    pushRound(solution.round2);

    // Round 1 next
    pushRound(solution.round1);

    // Pinning data (top of stack)
    scriptSig << solution.pin_key_puzzle;
    scriptSig << solution.pin_key_nonce;

    return scriptSig;
}

// ---------------------------------------------------------------------------
// Full spending transaction with EC recovery
// ---------------------------------------------------------------------------

CMutableTransaction QSBSpendBuilder::BuildSpendTx(
    const QSBScriptMaterial& material,
    const QSBConfig& config,
    const QSBSpendParams& params,
    const CScript& dest_script,
    const std::vector<unsigned char>& omni_payload,
    CAmount fee,
    std::string* out_error)
{
    auto fail = [&](const std::string& msg) -> CMutableTransaction {
        if (out_error) *out_error = msg;
        return CMutableTransaction();
    };

    if (!material.IsValid()) {
        return fail("QSB: invalid script material");
    }
    if (dest_script.empty()) {
        return fail("QSB: destination scriptPubKey is empty");
    }
    if (static_cast<int>(params.round1_indices.size()) != config.T1Total()) {
        return fail("QSB: round1_indices count mismatch");
    }
    if (static_cast<int>(params.round2_indices.size()) != config.T2Total()) {
        return fail("QSB: round2_indices count mismatch");
    }

    auto validate_indices = [&](const std::vector<int>& idxs, int round_num) -> bool {
        std::set<int> seen;
        for (int idx : idxs) {
            if (idx < 0 || idx >= config.n) {
                if (out_error) {
                    *out_error = "QSB: round " + std::to_string(round_num) +
                                 " index out of range [0, " + std::to_string(config.n) + "): " +
                                 std::to_string(idx);
                }
                return false;
            }
            if (!seen.insert(idx).second) {
                if (out_error) {
                    *out_error = "QSB: duplicate index in round " + std::to_string(round_num) +
                                 ": " + std::to_string(idx);
                }
                return false;
            }
        }
        return true;
    };
    if (!validate_indices(params.round1_indices, 1) ||
        !validate_indices(params.round2_indices, 2)) {
        return CMutableTransaction();
    }

    if (omni_payload.size() > 80) {
        return fail("QSB: omni_payload exceeds standard 80-byte OP_RETURN relay limit (" +
                    std::to_string(omni_payload.size()) + " bytes)");
    }
    // Omni Class C ("omni" / 6f6d6e69) OP_RETURN payloads require QSB_BLOCK to
    // be active on the current network (Issue #162). When QSB_BLOCK is active,
    // parseTransaction attributes Class C strSender to the single QSB_BARE input
    // at vin[qsb_idx] (qsb_idx >= vout.size()). When QSB_BLOCK is inactive (e.g.
    // mainnet where QSB_BLOCK == NEVER_ACTIVATED_BLOCK), fail closed so tokens
    // are never misattributed to classical helper0 at vin[0].
    if (omni_payload.size() >= 4 &&
        omni_payload[0] == 0x6f && omni_payload[1] == 0x6d &&
        omni_payload[2] == 0x6e && omni_payload[3] == 0x69) {
        if (omni_payload.size() < 8) {
            return fail("QSB: Omni Class C ('omni') OP_RETURN payload is truncated (< 8 bytes)");
        }
        const bool qsb_class_c_active = HasChainParams() &&
            mastercore::ConsensusParams().QSB_BLOCK != mastercore::NEVER_ACTIVATED_BLOCK &&
            (mastercore::ConsensusParams().QSB_BLOCK <= 0 ||
             (::omniValidationInterface &&
              mastercore::GetHeight() >= mastercore::ConsensusParams().QSB_BLOCK));
        if (!qsb_class_c_active) {
            return fail("QSB: Omni Class C ('omni' / 6f6d6e69) OP_RETURN payloads are rejected while "
                        "QSB_BLOCK is inactive (NEVER_ACTIVATED_BLOCK on mainnet) because v0.12.0.1 "
                        "attributes Class C sender to vin[0] (helper0).");
        }
    }

    if (params.helper_outpoint.IsNull()) {
        return fail("helper_outpoint is null: the Config A layout requires a real "
                    "helper UTXO at input index 0 (use helper_txid/helper_vout "
                    "from a wallet UTXO, or provide one via fundqsbaddress change)");
    }
    if (params.helper_outpoint == params.funding_outpoint) {
        return fail("QSB: helper_outpoint must differ from funding_outpoint");
    }
    if (params.funding_amount <= 0 || params.helper_amount <= 0 || fee < 0) {
        return fail("QSB: funding_amount, helper_amount must be > 0 and fee >= 0");
    }
    if (!MoneyRange(params.funding_amount) || !MoneyRange(params.helper_amount) ||
        !MoneyRange(fee) || params.funding_amount > MAX_MONEY - params.helper_amount) {
        return fail("QSB: input/fee amounts out of valid money range");
    }

    CAmount total_in = params.funding_amount + params.helper_amount;
    const bool has_helper2 = params.helper2_outpoint.has_value();
    if (has_helper2) {
        if (omni_payload.empty()) {
            return fail("QSB: helper2_outpoint is only used when omni_payload is non-empty");
        }
        if (params.helper2_outpoint->IsNull()) {
            return fail("QSB: helper2_outpoint cannot be null");
        }
        if (*params.helper2_outpoint == params.funding_outpoint ||
            *params.helper2_outpoint == params.helper_outpoint) {
            return fail("QSB: helper2_outpoint must be distinct from funding_outpoint and helper_outpoint");
        }
        if (params.helper2_amount <= 0 || !MoneyRange(params.helper2_amount) ||
            total_in > MAX_MONEY - params.helper2_amount) {
            return fail("QSB: helper2_amount out of valid money range");
        }
        total_in += params.helper2_amount;
    }

    if (fee >= total_in) {
        return fail("fee equals or exceeds total input value: fee " + std::to_string(fee) +
                    " >= helper+qsb " + std::to_string(total_in));
    }
    const CAmount dest_value = total_in - fee;

    // Model-derived witness index numbers for the chosen subsets.
    std::map<int, std::vector<int>> subsets;
    subsets[0] = params.round1_indices;
    subsets[1] = params.round2_indices;
    std::map<int, std::vector<int>> witness_indices =
        QSBScriptAssembler::ComputeWitnessIndices(config, subsets);

    CMutableTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = params.locktime;

    // ========================================================================
    // Inputs — Config A shape:
    //   - 1-output spend: helper0 at vin[0], QSB at vin[1]
    //   - 2-output Omni/Shielded spend: helper0 at vin[0], helper1 at vin[1], QSB at vin[2]
    // ========================================================================
    CTxIn helper_in;
    helper_in.prevout = params.helper_outpoint;
    helper_in.nSequence = params.helper_sequence;
    tx.vin.push_back(helper_in);

    if (has_helper2) {
        CTxIn helper2_in;
        helper2_in.prevout = *params.helper2_outpoint;
        helper2_in.nSequence = params.helper2_sequence;
        tx.vin.push_back(helper2_in);
    }

    const unsigned int QSB_INPUT_INDEX = static_cast<unsigned int>(tx.vin.size());
    CTxIn qsb_in;
    qsb_in.prevout = params.funding_outpoint;
    qsb_in.nSequence = params.qsb_sequence;
    tx.vin.push_back(qsb_in);

    // ========================================================================
    // Outputs (OP_RETURN at vout[0] if present, recipient at highest vout)
    // ========================================================================
    if (!omni_payload.empty()) {
        CTxOut op_return;
        op_return.nValue = 0;
        op_return.scriptPubKey = CScript() << OP_RETURN << omni_payload;
        tx.vout.push_back(op_return);
    }

    CTxOut dest_out;
    dest_out.nValue = dest_value;
    dest_out.scriptPubKey = dest_script;
    if (IsDust(dest_out, CFeeRate(DUST_RELAY_TX_FEE))) {
        return fail("QSB: destination output value (" + std::to_string(dest_value) +
                    " sats) is below dust threshold");
    }
    tx.vout.push_back(dest_out);

    // Check SIGHASH_SINGLE bug precondition up front before expensive EC work.
    if (!(QSB_INPUT_INDEX >= tx.vout.size())) {
        return fail("QSB: SIGHASH_SINGLE bug precondition failed "
                    "(QSB input index < output count). "
                    "Dummy pubkey recovery requires input_index >= num_outputs.");
    }

    // ========================================================================
    // Assemble the QSB script (bare scriptPubKey)
    // ========================================================================
    CScript full_script = QSBScriptAssembler::Assemble(material, config);
    if (full_script.empty()) {
        return fail("QSB: failed to assemble QSB scriptPubKey from material");
    }

    // ========================================================================
    // EC Recovery — Pinning
    // ========================================================================
    CTransaction ctx_tx(tx);

    uint256 pin_hash = ComputePinningSighash(
        ctx_tx, full_script, material.pin_sig, QSB_INPUT_INDEX);

    auto recoverStageNonceAndPuzzle = [&](const uint256& stage_sighash,
                                          const std::vector<unsigned char>& stage_sig,
                                          std::vector<unsigned char>& out_kn,
                                          std::vector<unsigned char>& out_kp,
                                          std::vector<unsigned char>& out_sp) -> bool {
        if (!QSBConfig::IsSingleHash(config.hash_mode)) {
            return false;
        }
        for (int recid = 0; recid < 4; ++recid) {
            CPubKey comp_pk;
            if (!RecoverPubkey(stage_sighash, stage_sig, recid, comp_pk, /*compressed=*/true)) {
                continue;
            }
            CPubKey encodings[2];
            int num_enc = 0;
            encodings[num_enc++] = comp_pk;
            CPubKey uncomp_pk = comp_pk;
            if (uncomp_pk.Decompress() && uncomp_pk.IsFullyValid()) {
                encodings[num_enc++] = uncomp_pk;
            }
            for (int e = 0; e < num_enc; ++e) {
                std::vector<unsigned char> cand_sp =
                    ComputePuzzleHashForPubkey(encodings[e], config.hash_mode);
                if (!IsValidDERSigPuzzle(cand_sp)) {
                    continue;
                }
                CScript puzzle_sc(full_script);
                CScript puzzle_pattern;
                puzzle_pattern << cand_sp;
                FindAndDelete(puzzle_sc, puzzle_pattern);

                uint8_t sp_hashtype = cand_sp.back();
                uint256 puzzle_sh = SignatureHash(puzzle_sc, ctx_tx, QSB_INPUT_INDEX,
                                                  sp_hashtype, 0, SigVersion::BASE, nullptr);
                CPubKey cand_kp;
                for (int kp_recid = 0; kp_recid < 4; ++kp_recid) {
                    if (RecoverPubkey(puzzle_sh, cand_sp, kp_recid, cand_kp, /*compressed=*/true)) {
                        out_kn.assign(encodings[e].begin(), encodings[e].end());
                        out_kp.assign(cand_kp.begin(), cand_kp.end());
                        out_sp = std::move(cand_sp);
                        return true;
                    }
                }
            }
        }
        return false;
    };

    QSBSpendSolution solution;
    solution.locktime = params.locktime;

    bool pin_recovered = recoverStageNonceAndPuzzle(
        pin_hash, material.pin_sig,
        solution.pin_key_nonce, solution.pin_key_puzzle, solution.pin_sig_puzzle);
    if (params.require_solved_puzzles && !pin_recovered) {
        return fail("QSB: pinning puzzle EC recovery failed (locktime/sequence does not produce a valid BIP 66 DER puzzle signature)");
    }
    if (!pin_recovered && solution.pin_key_nonce.empty()) {
        CPubKey pin_key_nonce;
        for (int recid = 0; recid < 4; ++recid) {
            if (RecoverPubkey(pin_hash, material.pin_sig, recid, pin_key_nonce)) {
                solution.pin_key_nonce.assign(pin_key_nonce.begin(), pin_key_nonce.end());
                break;
            }
        }
    }

    // ========================================================================
    // EC Recovery — Rounds 1 and 2
    // ========================================================================
    const std::vector<int>* round_indices[2] = { &params.round1_indices, &params.round2_indices };
    const std::vector<unsigned char>* round_sigs[2] = { &material.sig_r1, &material.sig_r2 };
    QSBRoundRecovery* round_results[2] = { &solution.round1, &solution.round2 };

    for (int ri = 0; ri < 2; ri++) {
        const auto& indices = *round_indices[ri];
        const auto& sig_nonce = *round_sigs[ri];
        QSBRoundRecovery& rr = *round_results[ri];
        const auto& round_material = material.rounds[ri];
        int t_signed = (ri == 0) ? config.t1_signed : config.t2_signed;

        rr.subset = indices;
        rr.signed_indices.assign(indices.begin(), indices.begin() + t_signed);
        rr.bonus_indices.assign(indices.begin() + t_signed, indices.end());
        rr.witness_indices = witness_indices[ri];

        uint256 round_hash = ComputeRoundSighash(
            ctx_tx, full_script, sig_nonce,
            round_material.dummy_sigs, indices, QSB_INPUT_INDEX);

        bool round_recovered = recoverStageNonceAndPuzzle(
            round_hash, sig_nonce,
            rr.key_nonce, rr.key_puzzle, rr.sig_puzzle);
        if (params.require_solved_puzzles && !round_recovered) {
            return fail("QSB: round " + std::to_string(ri + 1) +
                        " puzzle EC recovery failed (subset does not produce a valid BIP 66 DER puzzle signature)");
        }
        if (!round_recovered && rr.key_nonce.empty()) {
            CPubKey round_key_nonce;
            for (int recid = 0; recid < 4; ++recid) {
                if (RecoverPubkey(round_hash, sig_nonce, recid, round_key_nonce)) {
                    rr.key_nonce.assign(round_key_nonce.begin(), round_key_nonce.end());
                    break;
                }
            }
        }

        for (int idx : indices) {
            CPubKey dummy_pub;
            if (RecoverDummyPubkey(round_material.dummy_sigs[idx], dummy_pub)) {
                rr.dummy_pubkeys.push_back(
                    std::vector<unsigned char>(dummy_pub.begin(), dummy_pub.end()));
            } else {
                return fail("QSB: dummy pubkey recovery failed; refusing to assemble");
            }
        }

        for (int idx : rr.signed_indices) {
            rr.preimages.push_back(round_material.preimages[idx]);
        }
    }

    // ========================================================================
    // Build scriptSig and attach to QSB input
    // ========================================================================
    CScript scriptSig = BuildScriptSig(solution, full_script, config);
    tx.vin[QSB_INPUT_INDEX].scriptSig = scriptSig;

    return tx;
}
