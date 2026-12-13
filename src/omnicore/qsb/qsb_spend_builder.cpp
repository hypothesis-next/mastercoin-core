// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_spend_builder.h>
#include <omnicore/qsb/qsb_script_assembler.h>

#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <serialize.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <cassert>
#include <vector>

// Bitcoin Core's FindAndDelete and SignatureHash are declared in interpreter.h

namespace {

//! secp256k1 group order N as a 256-bit big-endian value. Used for the
//! r + N fallback: the v16 GPU kernels accept a puzzle sig when r OR
//! r+N is on the curve (gpu_der_r_on_curve); for RIPEMD-160-sized r,
//! about 34% of accepted puzzle sigs need r+N (upstream PR#6 analysis).
//! Bitcoin Core's CPubKey::RecoverCompact only exposes recid 0..3, which
//! covers exactly {r, r+N} x {even, odd} Y — so the r+N fallback is the
//! recid 2/3 path.
static const unsigned char SECP256K1_N_BE[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
};

//! SIGHASH_SINGLE bug value for dummy pubkey recovery.
//!
//! Bitcoin Core's SignatureHash returns uint256::ONE for SIGHASH_SINGLE with
//! input_index >= num_outputs. uint256::ONE's raw little-endian bytes are
//! (01 00 ... 00); secp256k1's recovery API reads the message as a 32-byte
//! BIG-ENDIAN scalar, so the effective message is 2^248 — NOT the integer 1.
//! The dummy sigs are constructed against this z, so recovery MUST use it
//! too, or the dummies fail consensus (upstream config_a cmd_assemble note).
void ComputeSighashSingleBugZ(uint256& out)
{
    // uint256::ONE in our little-endian uint256 storage = bytes 01 00 ... 00.
    // RecoverCompact takes this uint256 directly and forwards the raw bytes
    // to secp256k1, which interprets them big-endian — exactly the bug value.
    out.SetHex("0000000000000000000000000000000000000000000000000000000000000001");
    // Note: uint256 internal layout is little-endian byte order via base_blob;
    // the uint256 with hex string "...001" has raw bytes 01 00 ... 00, which
    // is precisely uint256::ONE and reads as 2^248 big-endian in secp256k1.
}

//! Parse DER signature to extract (r, s) as 32-byte big-endian values.
static bool ParseDERtoRS(const std::vector<unsigned char>& der_sig,
                          unsigned char r32[32], unsigned char s32[32])
{
    // DER format: 30 <total_len> 02 <r_len> <r_bytes> 02 <s_len> <s_bytes> [sighash_byte]
    size_t len = der_sig.size();
    if (len < 8) return false;

    size_t pos = 0;
    if (der_sig[pos] != 0x30) return false;
    pos++;
    pos++; // skip sequence length

    // Parse r
    if (pos >= len || der_sig[pos] != 0x02) return false;
    pos++;
    if (pos >= len) return false;
    size_t r_len = der_sig[pos];
    pos++;
    if (pos + r_len > len) return false;

    memset(r32, 0, 32);
    if (r_len <= 32) {
        memcpy(r32 + (32 - r_len), &der_sig[pos], r_len);
    } else {
        memcpy(r32, &der_sig[pos + (r_len - 32)], 32);
    }
    pos += r_len;

    // Parse s
    if (pos >= len || der_sig[pos] != 0x02) return false;
    pos++;
    if (pos >= len) return false;
    size_t s_len = der_sig[pos];
    pos++;
    if (pos + s_len > len) return false;

    memset(s32, 0, 32);
    if (s_len <= 32) {
        memcpy(s32 + (32 - s_len), &der_sig[pos], s_len);
    } else {
        memcpy(s32, &der_sig[pos + (s_len - 32)], 32);
    }

    return true;
}

//! Build a 65-byte compact recoverable signature for CPubKey::RecoverCompact.
//! Format: 1 byte header (27 + recid [+4 compressed]) + 32 bytes r + 32 bytes s.
static std::vector<unsigned char> BuildCompactSig(const unsigned char r32[32],
                                                   const unsigned char s32[32],
                                                   int recid, bool compressed = true)
{
    std::vector<unsigned char> compact(65);
    compact[0] = 27 + recid + (compressed ? 4 : 0);
    memcpy(&compact[1], r32, 32);
    memcpy(&compact[33], s32, 32);
    return compact;
}

//! Add the curve order N to a 32-byte big-endian scalar; returns false on
//! 256-bit overflow. NOTE: this is only a representability check — the real
//! recid-2/3 constraint secp256k1 enforces is r < P−N, checked inside
//! RecoverCompact itself. Recovery must pass the ORIGINAL r with recid 2/3
//! (secp256k1 adds N internally); never pass r+N as the scalar.
static bool AddCurveN(const unsigned char r32[32], unsigned char out32[32])
{
    unsigned int carry = 0;
    for (int i = 31; i >= 0; --i) {
        unsigned int sum = static_cast<unsigned int>(r32[i]) + SECP256K1_N_BE[i] + carry;
        out32[i] = static_cast<unsigned char>(sum & 0xFF);
        carry = sum >> 8;
    }
    return carry == 0;
}

//! Try recovery for one (r32, s32) candidate across both parity flags.
//! `is_plus_n` selects the recid base: recid 0/1 encodes r, recid 2/3
//! encodes r+N (secp256k1 recovery math: recid bit 1 selects x+N).
static bool TryRecoverBothFlags(const uint256& sighash,
                                 const unsigned char r32[32],
                                 const unsigned char s32[32],
                                 CPubKey& out_pubkey,
                                 bool is_plus_n = false)
{
    const int base = is_plus_n ? 2 : 0;
    for (int p = 0; p < 2; ++p) {
        const int recid = base + p;
        std::vector<unsigned char> compact = BuildCompactSig(r32, s32, recid, true);
        if (out_pubkey.RecoverCompact(sighash, compact)) {
            return true;
        }
    }
    return false;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// EC Recovery helpers
// ---------------------------------------------------------------------------

bool QSBSpendBuilder::RecoverPubkey(
    const uint256& sighash,
    const std::vector<unsigned char>& der_sig,
    int recid,
    CPubKey& out_pubkey)
{
    unsigned char r32[32], s32[32];
    if (!ParseDERtoRS(der_sig, r32, s32)) {
        return false;
    }

    // recid 0..3 covers {r, r+N} x {even, odd} Y parity:
    //   recid 0/1 = r with even/odd Y
    //   recid 2/3 = r+N with even/odd Y
    // Bitcoin Core's CPubKey::RecoverCompact wraps secp256k1 internally and
    // supports the full 0..3 range. This is the r+N fallback from upstream
    // PR#6: the v16 kernels accept a puzzle sig when r OR r+N is on the
    // curve, so recovery must try both.
    if (recid < 0 || recid > 3) {
        return false;
    }

    std::vector<unsigned char> compact = BuildCompactSig(r32, s32, recid, true);
    return out_pubkey.RecoverCompact(sighash, compact);
}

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

    // Candidate r values: r (recid 0/1), then the r+N recovery (recid 2/3)
    // when representable. has_r_plus_n doubles as the representability check;
    // secp256k1 itself enforces the real constraint (r < P-N) at recover time.
    unsigned char r_plus_n[32];
    bool has_r_plus_n = AddCurveN(r32, r_plus_n);

    std::vector<std::pair<const unsigned char*, bool>> r_candidates;
    r_candidates.emplace_back(r32, false);
    if (has_r_plus_n) {
        // CRITICAL: pass the ORIGINAL r32, not r_plus_n. secp256k1's recid
        // bit 1 adds N internally (secp256k1_scalar_set_b32 on r+N would
        // overflow — r+N ∈ [N,2N) is never a valid scalar). recid 2/3 with
        // plain r is the correct r+N recovery construction.
        r_candidates.emplace_back(r32, true);
    }

    // For each r candidate and each parity flag, recover the pubkey and
    // compute the puzzle hash the way the LOCK does (hash-mode aware).
    // The script never computes the alternative hash, so an alternative-hash
    // hit would be a fake hit — only the lock's own computation is accepted
    // (upstream: puzzle_hash() with hash_mode).
    for (const auto& [r_candidate, is_plus_n] : r_candidates) {
        CPubKey candidate;
        if (!TryRecoverBothFlags(sighash, r_candidate, s32, candidate, is_plus_n)) {
            continue;
        }
        if (!candidate.IsValid()) {
            continue;
        }

            std::vector<unsigned char> pub_bytes(candidate.begin(), candidate.end());

            // Puzzle hash exactly as the lock computes it for this mode.
            std::vector<unsigned char> puzzle;
            if (hash_mode == QSBHashMode::RIPEMD160) {
                // OP_RIPEMD160 on the 33-byte key: plain RIPEMD160(pubkey).
                puzzle = ComputeRIPEMD160(pub_bytes);
            } else if (hash_mode == QSBHashMode::SHA256) {
                // OP_SHA256 on the 33-byte key: plain SHA256(pubkey).
                unsigned char sha_buf[CSHA256::OUTPUT_SIZE];
                CSHA256().Write(pub_bytes.data(), pub_bytes.size()).Finalize(sha_buf);
                puzzle.assign(sha_buf, sha_buf + sizeof(sha_buf));
            } else {
                // sha256_double is not supported by the model-driven emitter;
                // recovery in that mode is undefined here.
                return false;
            }

            if (IsValidDERSigPuzzle(puzzle)) {
                out_key_nonce = candidate;
                out_sig_puzzle = puzzle;
                return true;
            }
            // No valid puzzle for this candidate — keep trying.
    }
    return false;
}

bool QSBSpendBuilder::IsValidDERSigPuzzle(const std::vector<unsigned char>& sig_puzzle)
{
    if (sig_puzzle.size() < 8) return false;

    // Quick check: first byte should be 0x30 (DER sequence tag)
    // OR easy-mode fallback: (byte[0] >> 4) == 3 (starts with 0x30..0x3F)
    if ((sig_puzzle[0] >> 4) == 3) {
        return true;
    }
    return false;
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

    // Try r (recid 0/1), then r+N (recid 2/3 with the ORIGINAL r bytes —
    // secp256k1 adds N internally for recid bit 1; passing r+N directly
    // would overflow the scalar parse and always fail).
    unsigned char r_plus_n[32];
    if (TryRecoverBothFlags(z_bug, r32, s32, out_pubkey, /*is_plus_n=*/false)) {
        return true;
    }
    if (AddCurveN(r32, r_plus_n)) {
        return TryRecoverBothFlags(z_bug, r32, s32, out_pubkey, /*is_plus_n=*/true);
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
        assert(idx >= 0 && idx < (int)dummy_sigs.size());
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
    assert(material.IsValid());
    assert((int)params.round1_indices.size() == config.T1Total());
    assert((int)params.round2_indices.size() == config.T2Total());

    // Model-derived witness index numbers for the chosen subsets. The
    // selection loop reads these, not the raw pool indices.
    std::map<int, std::vector<int>> subsets;
    subsets[0] = params.round1_indices;
    subsets[1] = params.round2_indices;
    std::map<int, std::vector<int>> witness_indices =
        QSBScriptAssembler::ComputeWitnessIndices(config, subsets);

    CMutableTransaction tx;
    tx.nVersion = 1;
    tx.nLockTime = params.locktime;

    // ========================================================================
    // Inputs — Config A shape: helper input at index 0, QSB at index 1
    // ========================================================================
    // The helper input MUST be a real, unspent UTXO: it carries the
    // OP_CHECKSIG whose recovered pubkey is the pinning key_nonce. A null
    // outpoint produces a template that fails relay with
    // "bad-txns-inputs-missingorspent". Reject a null helper outpoint up
    // front so callers cannot build an unrelayable spend.
    if (params.helper_outpoint.IsNull()) {
        if (out_error) {
            *out_error = "helper_outpoint is null: the Config A layout requires a real "
                         "helper UTXO at input index 0 (use helper_txid/helper_vout "
                         "from a wallet UTXO, or provide one via fundqsbaddress change)";
        }
        return CMutableTransaction();
    }
    CTxIn helper_in;
    helper_in.prevout = params.helper_outpoint;
    helper_in.nSequence = 0xfffffffe;
    tx.vin.push_back(helper_in);

    CTxIn qsb_in;
    qsb_in.prevout = params.funding_outpoint;
    qsb_in.nSequence = 0xfffffffe;
    tx.vin.push_back(qsb_in);

    const unsigned int QSB_INPUT_INDEX = 1;

    // ========================================================================
    // Outputs
    // ========================================================================
    CAmount total_in = params.funding_amount + params.helper_amount;
    if (fee > total_in) {
        if (out_error) {
            *out_error = "fee exceeds total input value: fee " + std::to_string(fee) +
                         " > helper+qsb " + std::to_string(total_in);
        }
        return CMutableTransaction();
    }
    CAmount dest_value = total_in - fee;

    if (!omni_payload.empty()) {
        CTxOut op_return;
        op_return.nValue = 0;
        op_return.scriptPubKey = CScript() << OP_RETURN << omni_payload;
        tx.vout.push_back(op_return);
    }

    CTxOut dest_out;
    dest_out.nValue = dest_value;
    dest_out.scriptPubKey = dest_script;
    tx.vout.push_back(dest_out);

    // ========================================================================
    // Assemble the QSB script (bare scriptPubKey)
    // ========================================================================
    CScript full_script = QSBScriptAssembler::Assemble(material, config);

    // ========================================================================
    // EC Recovery — Pinning
    // ========================================================================
    CTransaction ctx_tx(tx);

    uint256 pin_hash = ComputePinningSighash(
        ctx_tx, full_script, material.pin_sig, QSB_INPUT_INDEX);

    QSBSpendSolution solution;
    solution.locktime = params.locktime;

    // Recover pin key_nonce and sig_puzzle (hash-mode aware, r/r+N)
    CPubKey pin_key_nonce;
    if (RecoverQSBPubkey(pin_hash, material.pin_sig, config.hash_mode,
                         pin_key_nonce, solution.pin_sig_puzzle)) {
        solution.pin_key_nonce.assign(pin_key_nonce.begin(), pin_key_nonce.end());

        // Recover pin key_puzzle from sig_puzzle (which is itself a signature)
        // sig_puzzle's sighash: FindAndDelete(full_script, sig_puzzle)
        CScript puzzle_sc(full_script);
        CScript puzzle_pattern;
        puzzle_pattern << solution.pin_sig_puzzle;
        FindAndDelete(puzzle_sc, puzzle_pattern);

        // Determine sighash type from last byte of sig_puzzle
        uint8_t sp_hashtype = solution.pin_sig_puzzle.back();
        uint256 puzzle_hash = SignatureHash(puzzle_sc, ctx_tx, QSB_INPUT_INDEX,
                                            sp_hashtype, 0, SigVersion::BASE, nullptr);

        CPubKey pin_key_puzzle;
        for (int recid = 0; recid < 4; recid++) {
            if (RecoverPubkey(puzzle_hash, solution.pin_sig_puzzle, recid, pin_key_puzzle)) {
                solution.pin_key_puzzle.assign(pin_key_puzzle.begin(), pin_key_puzzle.end());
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

        // Model-derived witness index numbers for this round's selections
        rr.witness_indices = witness_indices[ri];

        // Compute round sighash
        uint256 round_hash = ComputeRoundSighash(
            ctx_tx, full_script, sig_nonce,
            round_material.dummy_sigs, indices, QSB_INPUT_INDEX);

        // Recover round key_nonce (hash-mode aware, r/r+N)
        CPubKey round_key_nonce;
        if (RecoverQSBPubkey(round_hash, sig_nonce, config.hash_mode,
                             round_key_nonce, rr.sig_puzzle)) {
            rr.key_nonce.assign(round_key_nonce.begin(), round_key_nonce.end());

            // Recover round key_puzzle from sig_puzzle
            CScript rnd_puzzle_sc(full_script);
            CScript rnd_puzzle_pattern;
            rnd_puzzle_pattern << rr.sig_puzzle;
            FindAndDelete(rnd_puzzle_sc, rnd_puzzle_pattern);

            uint8_t rnd_sp_hashtype = rr.sig_puzzle.back();
            uint256 rnd_puzzle_hash = SignatureHash(rnd_puzzle_sc, ctx_tx, QSB_INPUT_INDEX,
                                                     rnd_sp_hashtype, 0, SigVersion::BASE, nullptr);

            CPubKey round_key_puzzle;
            for (int recid = 0; recid < 4; recid++) {
                if (RecoverPubkey(rnd_puzzle_hash, rr.sig_puzzle, recid, round_key_puzzle)) {
                    rr.key_puzzle.assign(round_key_puzzle.begin(), round_key_puzzle.end());
                    break;
                }
            }
        }

        // Recover dummy pubkeys (z = 2^248 SIGHASH_SINGLE bug, r/r+N fallback).
        //
        // PRECONDITION: the SIGHASH_SINGLE bug only applies when the QSB
        // input index >= number of outputs (the bug returns uint256::ONE).
        // With an Omni OP_RETURN payload the tx has 2 outputs, so input 1 < 2
        // and the bug does NOT fire — dummy recovery is then impossible with
        // the bug z and the spend cannot be assembled from synthetic dummies.
        // Guard the invariant instead of crashing (upstream cmd_assemble
        // "assembly now stops" — but as a returned error, not an abort).
        {
            if (!(QSB_INPUT_INDEX >= tx.vout.size())) {
                if (out_error) {
                    *out_error = "QSB: SIGHASH_SINGLE bug precondition failed "
                                "(QSB input index < output count). "
                                "Dummy pubkey recovery requires input_index >= num_outputs.";
                }
                return tx;
            }
        }
        for (int idx : indices) {
            CPubKey dummy_pub;
            if (RecoverDummyPubkey(round_material.dummy_sigs[idx], dummy_pub)) {
                rr.dummy_pubkeys.push_back(
                    std::vector<unsigned char>(dummy_pub.begin(), dummy_pub.end()));
            } else {
                // A dummy that fails recovery would shift every later witness
                // push (upstream cmd_assemble: "assembly now stops" instead of
                // silently dropping the key).
                if (out_error) {
                    *out_error = "QSB: dummy pubkey recovery failed; refusing to assemble";
                }
                return tx;
            }
        }

        // Collect HORS preimages for signed indices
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
