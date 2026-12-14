// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/qsb/qsb_script_assembler.h>

#include <crypto/ripemd160.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <random.h>
#include <script/script.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <set>
#include <stdexcept>

namespace {

uint256 Uint256FromU64(uint64_t v)
{
    uint256 out;
    out.SetNull();
    unsigned char* p = out.begin();
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<unsigned char>((v >> (8 * i)) & 0xFF);
    }
    return out;
}

void DeriveDeterministicTestBytes(uint32_t round, uint32_t idx, unsigned char out[32])
{
    static const unsigned char kTag[] = "QSB-ASSEMBLER-TEST-v1";
    unsigned char buf[8];
    std::memcpy(buf, &round, 4);
    std::memcpy(buf + 4, &idx, 4);
    CSHA256()
        .Write(kTag, sizeof(kTag) - 1)
        .Write(buf, sizeof(buf))
        .Finalize(out);
}

/**
 * Encode a minimal 9-byte DER signature.
 * Format: 30 06 02 01 <r> 02 01 <s> <sighash_type>
 * r and s must be in [1, 127] for the minimal encoding.
 */
std::vector<unsigned char> EncodeMinimalDER(int r_val, int s_val, int sighash_type)
{
    assert(r_val >= 1 && r_val <= 127);
    assert(s_val >= 1 && s_val <= 127);

    std::vector<unsigned char> sig;
    sig.reserve(9);
    sig.push_back(0x30);  // DER sequence
    sig.push_back(0x06);  // 6 bytes follow
    sig.push_back(0x02);  // integer tag for r
    sig.push_back(0x01);  // 1 byte for r
    sig.push_back(static_cast<unsigned char>(r_val));
    sig.push_back(0x02);  // integer tag for s
    sig.push_back(0x01);  // 1 byte for s
    sig.push_back(static_cast<unsigned char>(s_val));
    sig.push_back(static_cast<unsigned char>(sighash_type));

    return sig;
}

// On-curve small r values for secp256k1: r in [1,127] such that
// y^2 = r^3 + 7 mod P has a solution (computed by upstream
// _valid_small_r_values() and verified independently via python3 pow()).
// The previous implementation accepted all of 1..127, including 69 values
// that are NOT x-coordinates on the curve — recovery from those dummies
// fails deterministically.
constexpr int VALID_SMALL_R[] = {
    1, 2, 3, 4, 6, 8, 12, 13, 14, 16, 20, 22, 25, 27, 32, 33, 38, 39,
    43, 44, 45, 47, 48, 52, 56, 57, 59, 61, 63, 64, 66, 69, 73, 74, 76,
    77, 81, 82, 83, 85, 88, 89, 90, 91, 95, 97, 102, 104, 106, 107, 110,
    111, 112, 115, 118, 119, 123, 126
};
constexpr size_t NUM_VALID_SMALL_R = sizeof(VALID_SMALL_R) / sizeof(VALID_SMALL_R[0]);

const int* GetValidSmallRValues(size_t& count)
{
    count = NUM_VALID_SMALL_R;
    return VALID_SMALL_R;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// QSBScriptAssembler Implementation
// ---------------------------------------------------------------------------

QSBScriptMaterial QSBScriptAssembler::GenerateMaterial(
    const QSBConfig& config,
    bool seed_rng)
{
    QSBScriptMaterial material;
    material.rounds.resize(2);

    size_t num_valid_r = 0;
    const int* valid_r = GetValidSmallRValues(num_valid_r);

    // Generate HORS key material for each round using Bitcoin Core's CSPRNG
    // (GetStrongRandBytes) in production. Deterministic SHA-256 KDF is used
    // only when seed_rng == true in unit tests.
    for (int round = 0; round < 2; ++round) {
        HORSKeyMaterial& keys = material.rounds[round];
        keys.num_keys = config.n;
        keys.commitments.reserve(config.n);
        keys.preimages.reserve(config.n);
        keys.dummy_sigs.reserve(config.n);

        for (int i = 0; i < config.n; ++i) {
            std::vector<unsigned char> preimage(32);
            if (seed_rng) {
                DeriveDeterministicTestBytes(static_cast<uint32_t>(round), static_cast<uint32_t>(i), preimage.data());
            } else {
                GetStrongRandBytes(preimage);
            }

            // Compute commitment: Hash160(preimage) = RIPEMD160(SHA256(preimage))
            uint160 commitment = Hash160(preimage);
            std::vector<unsigned char> commitment_bytes(commitment.begin(), commitment.end());
            keys.preimages.push_back(std::move(preimage));
            keys.commitments.push_back(std::move(commitment_bytes));

            // Generate dummy signature (minimal 9-byte DER).
            // Use unique (r, s) pairs per round+index, cycling through the
            // ON-CURVE small r values only.
            int pair_idx = i + round * config.n;
            int r_val = valid_r[pair_idx % num_valid_r];
            int s_val = 1 + (pair_idx / (int)num_valid_r) % 127;

            keys.dummy_sigs.push_back(EncodeMinimalDER(r_val, s_val, 0x03));
        }

        keys.scriptcode_midstate.resize(32);
        if (seed_rng) {
            DeriveDeterministicTestBytes(static_cast<uint32_t>(round), 0xFFFFFFFFu, keys.scriptcode_midstate.data());
        } else {
            GetStrongRandBytes(keys.scriptcode_midstate);
        }
    }

    // Generate pinning and round nonce signatures (9-byte minimal DER with
    // SIGHASH_ALL = 0x01, disjoint from all SIGHASH_SINGLE = 0x03 dummy_sigs).
    // Select r from small 1-byte values where BOTH x = r AND x = r + N are
    // valid x-coordinates on secp256k1 (r in {2, 4, 6}), so all 4 ECDSA
    // recovery IDs (recid 0/1 = r, recid 2/3 = r+N) yield valid curve points
    // across Pinning, Round 1, and Round 2 (40% fewer grind evaluations than
    // {1, 2, 3}, where 1+N and 3+N are off-curve).
    static constexpr int DUAL_ON_CURVE_R[3] = {2, 4, 6};
    material.pin_sig = EncodeMinimalDER(DUAL_ON_CURVE_R[0], 42, 0x01);
    material.sig_r1 = EncodeMinimalDER(DUAL_ON_CURVE_R[1], 99, 0x01);
    material.sig_r2 = EncodeMinimalDER(DUAL_ON_CURVE_R[2], 100, 0x01);

    // Initialize exact r/s/k values matching the DER bytes above
    material.pin_r = Uint256FromU64(static_cast<uint64_t>(DUAL_ON_CURVE_R[0]));
    material.pin_s = Uint256FromU64(42);
    material.pin_k = GetRandHash();
    material.r1_r = Uint256FromU64(static_cast<uint64_t>(DUAL_ON_CURVE_R[1]));
    material.r1_s = Uint256FromU64(99);
    material.r1_k = GetRandHash();
    material.r2_r = Uint256FromU64(static_cast<uint64_t>(DUAL_ON_CURVE_R[2]));
    material.r2_s = Uint256FromU64(100);
    material.r2_k = GetRandHash();

    return material;
}

CScript QSBScriptAssembler::Assemble(
    const QSBScriptMaterial& material,
    const QSBConfig& config)
{
    if (!QSBConfig::IsSingleHash(config.hash_mode)) {
        return CScript();
    }
    if (!material.IsValid()) {
        return CScript();
    }
    for (int r = 0; r < 2; ++r) {
        if (static_cast<int>(material.rounds[r].commitments.size()) != config.n ||
            static_cast<int>(material.rounds[r].dummy_sigs.size()) != config.n) {
            return CScript();
        }
        for (int p = 0; p < config.n; ++p) {
            if (material.rounds[r].commitments[p].size() != 20 ||
                material.rounds[r].dummy_sigs[p].size() != 9) {
                return CScript();
            }
        }
    }

    CScript script;
    QSBStackModel model;

    // Full witness (bottom..top): round-2 block, round-1 block, pin key_puzzle,
    // pin key_nonce — seeded in the model BEFORE any script bytes are emitted,
    // exactly like upstream build_full_script.
    for (int seed_round : {1, 0}) {
        int t_total = config.RoundTotal(seed_round);
        int t_signed = (seed_round == 0) ? config.t1_signed : config.t2_signed;
        model.Push(StackToken(TokenKind::WITNESS_KP, seed_round, -1));
        model.Push(StackToken(TokenKind::WITNESS_KN, seed_round, -1));
        for (int j = t_total - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_PUB, seed_round, j));
        }
        for (int j = t_signed - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_PRE, seed_round, j));
        }
        for (int j = t_total - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_IDX, seed_round, j));
        }
    }
    model.Push(StackToken(TokenKind::PIN_KP, -1, -1));
    model.Push(StackToken(TokenKind::PIN_KN, -1, -1));

    // ========================================================================
    // PINNING SECTION
    // ========================================================================
    BuildPinningSection(script, model, material.pin_sig, config.hash_mode);

    // ========================================================================
    // ROUND 1 — non-terminal: ends in OP_CHECKMULTISIGVERIFY (PR#7)
    // ========================================================================
    BuildRoundSection(script, model, material.rounds[0], material.sig_r1,
                      0, config, /*terminal=*/false);

    // ========================================================================
    // ROUND 2 — terminal: ends in OP_CHECKMULTISIG
    // ========================================================================
    BuildRoundSection(script, model, material.rounds[1], material.sig_r2,
                      1, config, /*terminal=*/true);

    return script;
}

void QSBScriptAssembler::BuildPinningSection(
    CScript& script,
    QSBStackModel& model,
    const std::vector<unsigned char>& pin_sig,
    QSBHashMode hash_mode)
{
    assert(QSBConfig::IsSingleHash(hash_mode) &&
           "sha256_double pinning is not supported by the model-driven emitter");

    // Upstream build_pinning_script (single-hash modes):
    //   <sig_nonce> OP_OVER OP_CHECKSIGVERIFY <hashop> OP_SWAP OP_CHECKSIGVERIFY
    // Stack after: key_puzzle key_nonce (key_nonce on top).
    // Model: pin_kp, pin_kn already pushed by Assemble.
    script << pin_sig;
    script << OP_OVER;
    script << OP_CHECKSIGVERIFY;
    script << (hash_mode == QSBHashMode::RIPEMD160 ? OP_RIPEMD160 : OP_SHA256);
    script << OP_SWAP;
    script << OP_CHECKSIGVERIFY;

    // Stack effect: consumes key_puzzle and key_nonce, leaves nothing
    // (upstream _model_pinning pops both).
    model.Pop(2);
}

std::vector<int> QSBScriptAssembler::BuildRoundSection(
    CScript& script,
    QSBStackModel& model,
    const HORSKeyMaterial& round_keys,
    const std::vector<unsigned char>& sig_r,
    int round_idx,
    const QSBConfig& config,
    bool terminal)
{
    const int R = round_idx;
    const int t_total = (R == 0) ? config.T1Total() : config.T2Total();

    // Canonical identity subset: slot i consumes pool index i. The LOCKING
    // script is target-independent (upstream _canonical_subset note); only
    // the WITNESS index values depend on the targets, so Assemble uses the
    // identity subset and ComputeWitnessIndices replays with the caller's
    // real selections.
    std::vector<int> subset;
    subset.reserve(static_cast<size_t>(t_total));
    for (int i = 0; i < t_total; ++i) subset.push_back(i);

    return BuildRoundSectionWithSubset(
        script, model, round_keys, sig_r, round_idx, config, terminal, subset);
}

std::vector<int> QSBScriptAssembler::BuildRoundSectionWithSubset(
    CScript& script,
    QSBStackModel& model,
    const HORSKeyMaterial& round_keys,
    const std::vector<unsigned char>& sig_r,
    int round_idx,
    const QSBConfig& config,
    bool terminal,
    const std::vector<int>& subset)
{
    const int R = round_idx;
    const int n = config.n;
    const int t_signed = (R == 0) ? config.t1_signed : config.t2_signed;
    const int t_bonus = (R == 0) ? config.t1_bonus : config.t2_bonus;
    const int t_total = t_signed + t_bonus;
    assert((int)subset.size() == t_total);

    const std::vector<std::vector<unsigned char>>& commitments = round_keys.commitments;
    const std::vector<std::vector<unsigned char>>* dummy_ptr = nullptr;
    if (!round_keys.dummy_sigs.empty()) {
        dummy_ptr = &round_keys.dummy_sigs;
    }

    // ========================================================================
    // HORS COMMITMENTS (n x 20 bytes), pushed in reverse pool order
    // ========================================================================
    for (int p = n - 1; p >= 0; --p) {
        if (p < (int)commitments.size() && commitments[p].size() == 20) {
            script << commitments[p];
        } else {
            script << std::vector<unsigned char>(20, 0);
        }
        model.Push(StackToken(TokenKind::COMMITMENT, R, p));
    }

    // ========================================================================
    // DUMMY SIGNATURES (n x 9 bytes), pushed in reverse pool order
    // ========================================================================
    for (int p = n - 1; p >= 0; --p) {
        if (dummy_ptr && p < (int)dummy_ptr->size() && (*dummy_ptr)[p].size() == 9) {
            script << (*dummy_ptr)[p];
        } else {
            script << EncodeMinimalDER(1, 1, 0x03);
        }
        model.Push(StackToken(TokenKind::DUMMY, R, p));
    }

    // ========================================================================
    // OP_0 (CHECKMULTISIG off-by-one dummy) + sig_nonce
    // ========================================================================
    script << OP_0;
    model.Push(StackToken(TokenKind::ZERO, R, -1));

    script << sig_r;
    model.Push(StackToken(TokenKind::SIGNONCE, R, -1));

    std::vector<int> idxvals;
    idxvals.reserve(static_cast<size_t>(t_total));

    // ========================================================================
    // SIGNED SELECTIONS (9 opcodes each) — model-derived positions
    // ========================================================================
    for (int i = 0; i < t_signed; ++i) {
        const int tgt = subset[i];

        // push_number(idx_pos) OP_ROLL: bring this round's i-th index token
        // to the top, pop the count, and re-push as ('iv', R, i).
        int A = model.Depth(StackToken(TokenKind::WITNESS_IDX, R, i));
        model.Roll(A); model.Pop(1); model.Push(StackToken(TokenKind::IV, R, i));
        PushNumber(script, A);
        script << OP_ROLL;

        // push_number(san) OP_MIN: clamp against the deepest remaining dummy
        // (post-pop OP_ROLL depth, since IV is still on top when measured).
        int san = std::max(0, model.DeepestDummy(R) - 1);
        PushNumber(script, san);
        script << OP_MIN;

        // OP_DUP: one copy for the commitment lookup, one stays.
        // Model: OP_DUP duplicates the ('iv', R, i) token on the stack
        // (upstream: m.push(('iv', R, i)) commented "OP_DUP").
        script << OP_DUP;
        model.Push(StackToken(TokenKind::IV, R, i));

        // push_number(gap) OP_ADD OP_ROLL: roll the commitment for tgt to
        // the top. The OP_ROLL count push/pop is modeled as Pop(1) — the
        // count comes off the stack before the roll executes. Both depths
        // are measured with the DUP'd copy present, matching the real stack.
        model.Pop(1);
        int dc = model.Depth(StackToken(TokenKind::COMMITMENT, R, tgt));
        model.Roll(dc);
        int D = model.Depth(StackToken(TokenKind::WITNESS_PRE, R, i));
        model.Roll(D);
        model.Pop(2);  // OP_HASH160 + OP_EQUALVERIFY
        model.Pop(1);
        int dd = model.Depth(StackToken(TokenKind::DUMMY, R, tgt));
        model.Roll(dd);
        int gap = dc - dd;
        idxvals.push_back(dd);

        PushNumber(script, gap);
        script << OP_ADD << OP_ROLL;

        // push_number(preimage_pos) OP_ROLL: roll the preimage to the top.
        // D was measured after the commitment roll; emit its value.
        PushNumber(script, D);
        script << OP_ROLL;

        // OP_HASH160 OP_EQUALVERIFY: verify H(preimage) == commitment.
        script << OP_HASH160 << OP_EQUALVERIFY;

        // OP_ROLL: the DUP'd index rolls the dummy sig into position.
        script << OP_ROLL;
    }

    // ========================================================================
    // BONUS SELECTIONS (3 opcodes each) — model-derived positions
    // ========================================================================
    for (int bi = 0; bi < t_bonus; ++bi) {
        const int j = t_signed + bi;
        const int tgt = subset[j];

        int A = model.Depth(StackToken(TokenKind::WITNESS_IDX, R, j));
        model.Roll(A); model.Pop(1); model.Push(StackToken(TokenKind::IV, R, j));
        PushNumber(script, A);
        script << OP_ROLL;

        int san = std::max(0, model.DeepestDummy(R) - 1);
        PushNumber(script, san);
        script << OP_MIN;

        model.Pop(1);
        int dd = model.Depth(StackToken(TokenKind::DUMMY, R, tgt));
        model.Roll(dd);
        idxvals.push_back(dd);
        script << OP_ROLL;
    }

    // ========================================================================
    // PUZZLE: ROLL key_nonce, DUP, <hashop>, ROLL key_puzzle, CHECKSIGVERIFY
    // ========================================================================
    int pk = model.Depth(StackToken(TokenKind::WITNESS_KN, R, -1));
    model.Roll(pk); model.Push(StackToken(TokenKind::WITNESS_KN, R, -1)); model.Pop(1);
    model.Push(StackToken(TokenKind::SP, R, -1));
    PushNumber(script, pk);
    script << OP_ROLL;
    script << OP_DUP;
    script << (config.hash_mode == QSBHashMode::RIPEMD160 ? OP_RIPEMD160 : OP_SHA256);

    int pp = model.Depth(StackToken(TokenKind::WITNESS_KP, R, -1));
    model.Roll(pp); model.Pop(2);
    PushNumber(script, pp);
    script << OP_ROLL;
    script << OP_CHECKSIGVERIFY;

    // ========================================================================
    // CHECKMULTISIG (VERIFY) (t_total+1)-of-(t_total+1)
    // ========================================================================
    // Pubkeys = t_total dummy pubs + key_nonce, rolled so their order matches
    // the gathered dummy-sig order (key_nonce first, then pub 0..t_total-1).
    int mval = t_total + 1;
    PushNumber(script, mval);
    model.Push(StackToken(TokenKind::CMS_M, R, -1));

    std::vector<StackToken> cms_tokens;
    cms_tokens.push_back(StackToken(TokenKind::WITNESS_KN, R, -1));
    for (int j = 0; j < t_total; ++j) {
        cms_tokens.push_back(StackToken(TokenKind::WITNESS_PUB, R, j));
    }
    for (const StackToken& tok : cms_tokens) {
        int d = model.Depth(tok);
        model.Roll(d);
        PushNumber(script, d);
        script << OP_ROLL;
    }

    PushNumber(script, mval);
    model.Push(StackToken(TokenKind::CMS_N, R, -1));

    // Legacy consensus only checks the TOP stack item at script end, so a
    // non-terminal round must end in OP_CHECKMULTISIGVERIFY or its result is
    // buried under the next round and never enforced (upstream PR#7).
    script << (terminal ? OP_CHECKMULTISIG : OP_CHECKMULTISIGVERIFY);

    // CHECKMULTISIG(VERIFY) pops: N-value + N pubkeys + M-value + M sigs + dummy
    model.Pop(2 * (t_total + 1) + 3);
    // Only plain CHECKMULTISIG leaves a result; not pushing it here is what
    // re-threads every downstream OP_ROLL depth.
    if (terminal) {
        model.Push(StackToken(TokenKind::CMS_RESULT, R, -1));
    }

    return idxvals;
}

std::map<int, std::vector<int>> QSBScriptAssembler::ComputeWitnessIndices(
    const QSBConfig& config,
    const std::map<int, std::vector<int>>& subsets)
{
    assert(QSBConfig::IsSingleHash(config.hash_mode) &&
           "sha256_double is not supported by the model-driven emitter");

    QSBScriptMaterial probe_material;
    // Build minimal valid material shells for the model replay; the model
    // only needs the commitment/dummy array SHAPES, not real values.
    probe_material.rounds.resize(2);
    for (int r = 0; r < 2; ++r) {
        probe_material.rounds[r].num_keys = config.n;
        probe_material.rounds[r].commitments.assign(
            static_cast<size_t>(config.n), std::vector<unsigned char>(20, 0));
        probe_material.rounds[r].dummy_sigs.assign(
            static_cast<size_t>(config.n), std::vector<unsigned char>(9, 0));
    }
    probe_material.pin_sig.assign(9, 0);
    probe_material.sig_r1.assign(9, 0);
    probe_material.sig_r2.assign(9, 0);

    QSBStackModel model;
    // Same witness seeding as Assemble.
    for (int seed_round : {1, 0}) {
        int t_total = config.RoundTotal(seed_round);
        int t_signed = (seed_round == 0) ? config.t1_signed : config.t2_signed;
        model.Push(StackToken(TokenKind::WITNESS_KP, seed_round, -1));
        model.Push(StackToken(TokenKind::WITNESS_KN, seed_round, -1));
        for (int j = t_total - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_PUB, seed_round, j));
        }
        for (int j = t_signed - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_PRE, seed_round, j));
        }
        for (int j = t_total - 1; j >= 0; --j) {
            model.Push(StackToken(TokenKind::WITNESS_IDX, seed_round, j));
        }
    }
    model.Push(StackToken(TokenKind::PIN_KP, -1, -1));
    model.Push(StackToken(TokenKind::PIN_KN, -1, -1));

    CScript probe;
    BuildPinningSection(probe, model, probe_material.pin_sig, config.hash_mode);

    std::map<int, std::vector<int>> out;
    const std::vector<int>& r1 = subsets.count(0) ? subsets.at(0) : std::vector<int>();
    const std::vector<int>& r2 = subsets.count(1) ? subsets.at(1) : std::vector<int>();

    // Replay Round 0 then Round 1 on the SAME model (matching Assemble()).
    out[0] = BuildRoundSectionWithSubset(
        probe, model, probe_material.rounds[0], probe_material.sig_r1,
        0, config, /*terminal=*/false, r1);
    out[1] = BuildRoundSectionWithSubset(
        probe, model, probe_material.rounds[1], probe_material.sig_r2,
        1, config, /*terminal=*/true, r2);

    return out;
}

CScript& QSBScriptAssembler::PushData(CScript& script, const std::vector<unsigned char>& data)
{
    // CScript::operator<<(const std::vector<unsigned char>&) already emits
    // minimal pushdata framing (direct length / OP_PUSHDATA1 / 2 / 4).
    script << data;
    return script;
}

CScript& QSBScriptAssembler::PushNumber(CScript& script, int n)
{
    if (n == 0) {
        script << OP_0;
    } else if (n >= 1 && n <= 16) {
        script << static_cast<opcodetype>(OP_1 + n - 1);
    } else {
        // CScriptNum encoding (handles negatives and large numbers)
        script << n;
    }
    return script;
}

int QSBScriptAssembler::CountOpcodes(const CScript& script)
{
    // Exact Bitcoin Core consensus opcode-budget rule (EvalScript nOpCount):
    //   - every non-push opcode > OP_16 increments nOpCount by 1;
    //   - OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY additionally add nKeysCount
    //     from the immediately preceding push integer.
    int count = 0;
    int prev_push_int = -1;
    auto it = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    while (script.GetOp(it, opcode, data)) {
        if (opcode > OP_16) {
            ++count;
            if (opcode == OP_CHECKMULTISIG || opcode == OP_CHECKMULTISIGVERIFY) {
                if (prev_push_int >= 0) {
                    count += prev_push_int;
                }
            }
        }
        if (opcode == OP_0) {
            prev_push_int = 0;
        } else if (opcode >= OP_1 && opcode <= OP_16) {
            prev_push_int = static_cast<int>(opcode) - static_cast<int>(OP_1) + 1;
        } else if (opcode == 0x01 && data.size() == 1 && data[0] >= 1 && data[0] <= 20) {
            prev_push_int = data[0];
        } else {
            prev_push_int = -1;
        }
    }
    return count;
}
