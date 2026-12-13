// Copyright (c) 2026 The Omni Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef OMNICORE_QSB_SCRIPT_ASSEMBLER_H
#define OMNICORE_QSB_SCRIPT_ASSEMBLER_H

#include <omnicore/qsb/qsb_local_verifier.h>
#include <omnicore/qsb/qsb_stack_model.h>

#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

/**
 * QSB Script Assembler — Production Implementation
 *
 * Ports Avihu Levy's QSBScriptBuilder from Python to C++, synced to the
 * upstream repo state as of 2026-10-07 (post-PR#7):
 *   - PR#4: OP_ROLL positions come from a stack model, not hand formulas.
 *   - PR#7: round 1 ends in OP_CHECKMULTISIGVERIFY so its digest binding is
 *     enforced (legacy consensus only checks the TOP stack item at script
 *     end; a plain CHECKMULTISIG result in round 1 would be buried under
 *     round 2 and never checked).
 *   - PR#6 (pipeline recovery): puzzle_hash is hash-mode-aware; the lock's
 *     hash opcode must match how the puzzle hash is computed.
 *
 * Builds the bare scriptPubKey for Quantum-Safe Bitcoin.
 *
 * Config A (upstream authoritative, config_a/pipeline):
 *   n=150, t1_signed=8, t1_bonus=1, t2_signed=7, t2_bonus=2,
 *   pinning hash_mode=sha256.
 *
 * Script layout per round (single-hash modes):
 *   - n HORS commitments (20 bytes each)
 *   - n dummy signatures (9 bytes each)
 *   - OP_0 (CHECKMULTISIG off-by-one dummy)
 *   - sig_nonce (hardcoded 9-byte signature, FindAndDelete'd for sighash)
 *   - t_signed signed selections (9 opcodes each)
 *   - t_bonus bonus selections (3 opcodes each)
 *   - puzzle: ROLL key_nonce, DUP, hash, ROLL key_puzzle, CHECKSIGVERIFY
 *   - CHECKMULTISIG(VERIFY) (t_total+1)-of-(t_total+1)
 *
 * References:
 *   - https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
 *   - pipeline/bitcoin_tx.py (QSBScriptBuilder, post-PR#7)
 *   - config_a/pipeline/qsb_pipeline.py (authoritative Config A)
 */

//! Pinning/round puzzle hash mode. MUST match the lock's hash opcode.
//! Defined in qsb_local_verifier.h (shared by verifier + assembler).

//! QSB Configuration parameters
struct QSBConfig {
    int n;           //!< Total HORS keys per round (Config A: 150)
    int t1_signed;   //!< Signed selections in round 1 (Config A: 8)
    int t1_bonus;    //!< Bonus selections in round 1 (Config A: 1)
    int t2_signed;   //!< Signed selections in round 2 (Config A: 7)
    int t2_bonus;    //!< Bonus selections in round 2 (Config A: 2)
    QSBHashMode hash_mode; //!< Puzzle hash mode (Config A: SHA256)

    QSBConfig()
        : n(150), t1_signed(8), t1_bonus(1), t2_signed(7), t2_bonus(2),
          hash_mode(QSBHashMode::SHA256) {}

    QSBConfig(int n_, int t1s, int t1b, int t2s, int t2b,
              QSBHashMode hash_mode_ = QSBHashMode::SHA256)
        : n(n_), t1_signed(t1s), t1_bonus(t1b), t2_signed(t2s), t2_bonus(t2b),
          hash_mode(hash_mode_) {}

    //! Config A (upstream authoritative: sha256 pinning, 8+1b / 7+2b)
    static QSBConfig ConfigA() { return QSBConfig(150, 8, 1, 7, 2, QSBHashMode::SHA256); }

    //! Config Ar (paper's ripemd160 pinning variant, same shape as A)
    static QSBConfig ConfigAr() { return QSBConfig(150, 8, 1, 7, 2, QSBHashMode::RIPEMD160); }

    //! Config A120 (faster, ~3h GPU search)
    static QSBConfig ConfigA120() { return QSBConfig(120, 8, 1, 7, 2, QSBHashMode::SHA256); }

    //! Config A100 (quick, ~1h GPU search)
    static QSBConfig ConfigA100() { return QSBConfig(100, 8, 1, 7, 2, QSBHashMode::SHA256); }

    //! Test config (minimal, for unit tests)
    static QSBConfig Test() { return QSBConfig(10, 2, 0, 2, 0, QSBHashMode::SHA256); }

    int T1Total() const { return t1_signed + t1_bonus; }
    int T2Total() const { return t2_signed + t2_bonus; }
    int RoundTotal(int round) const { return round == 0 ? T1Total() : T2Total(); }

    //! The single-hash op the lock applies for the puzzle, given the mode.
    static bool IsSingleHash(QSBHashMode mode)
    {
        return mode == QSBHashMode::RIPEMD160 || mode == QSBHashMode::SHA256;
    }
};

//! Complete script material for both rounds
struct QSBScriptMaterial {
    //! HORS key material for each round (round 0 and round 1)
    std::vector<HORSKeyMaterial> rounds;

    //! Pinning signature (9 bytes minimal DER with SIGHASH_ALL)
    std::vector<unsigned char> pin_sig;

    //! Round signature nonces (9 bytes each, with SIGHASH_ALL)
    std::vector<unsigned char> sig_r1;  //! Round 1 nonce sig
    std::vector<unsigned char> sig_r2;  //! Round 2 nonce sig

    //! r values for pinning (for GPU search parameters)
    uint256 pin_r;
    uint256 pin_s;
    uint256 pin_k;  //!< private key for pinning (not used in script, but needed for spending)

    //! Round r values (for GPU search parameters)
    uint256 r1_r;
    uint256 r1_s;
    uint256 r1_k;
    uint256 r2_r;
    uint256 r2_s;
    uint256 r2_k;

    QSBScriptMaterial() = default;

    //! Check if material is complete and valid
    bool IsValid() const {
        if (rounds.size() != 2) return false;
        if (pin_sig.size() != 9) return false;
        if (sig_r1.size() != 9) return false;
        if (sig_r2.size() != 9) return false;
        for (int i = 0; i < 2; ++i) {
            if (rounds[i].commitments.empty()) return false;
            if (rounds[i].preimages.empty()) return false;
            if (rounds[i].dummy_sigs.empty()) return false;
        }
        return true;
    }
};

/**
 * QSB Script Assembler
 *
 * Builds production-ready QSB bare scripts from key material.
 */
class QSBScriptAssembler {
public:
    /**
     * Generate complete script material for the given configuration.
     * This generates:
     *   - HORS key pairs for both rounds (n keys each)
     *   - Dummy signatures (minimal 9-byte DER over on-curve small r values)
     *   - Pinning and round nonce signatures
     *
     * @param[in] config     QSB configuration (n, t1, t2, hash_mode)
     * @param[in] seed_rng    Optional seed for reproducible generation (testing)
     * @return Complete script material ready for assembly
     */
    static QSBScriptMaterial GenerateMaterial(
        const QSBConfig& config = QSBConfig::ConfigA(),
        bool seed_rng = false);

    /**
     * Assemble the full QSB scriptPubKey from script material.
     * Positions are model-derived (see qsb_stack_model.h).
     *
     * @param[in] material   Complete script material (both rounds)
     * @param[in] config     QSB configuration
     * @return CScript containing the complete QSB scriptPubKey
     */
    static CScript Assemble(
        const QSBScriptMaterial& material,
        const QSBConfig& config = QSBConfig::ConfigA());

    /**
     * Given the chosen subsets {round -> selected pool indices}, return the
     * witness index numbers {round -> model-derived dummy depths} the
     * corrected selection loop expects. The spend builder MUST push these
     * numbers (not the raw pool indices) in the witness.
     *
     * Mirrors upstream QSBScriptBuilder::compute_witness_indices.
     */
    static std::map<int, std::vector<int>> ComputeWitnessIndices(
        const QSBConfig& config,
        const std::map<int, std::vector<int>>& subsets);

    //! Push data with proper Bitcoin script encoding
    static CScript& PushData(CScript& script, const std::vector<unsigned char>& data);

    //! Push a number using OP_0..OP_16 for small values, CScriptNum for larger
    static CScript& PushNumber(CScript& script, int n);

    //! Count non-push opcodes (>= OP_16) the way Bitcoin Core's opcode budget does
    static int CountOpcodes(const CScript& script);

private:
    //! Build the pinning section for the configured hash mode.
    static void BuildPinningSection(
        CScript& script,
        QSBStackModel& model,
        const std::vector<unsigned char>& pin_sig,
        QSBHashMode hash_mode);

    //! Build a round section (commitments + dummy_sigs + selections + puzzle
    //! + CHECKMULTISIG/VERIFY). `terminal` selects the final opcode: plain
    //! OP_CHECKMULTISIG for the terminal (last) round, OP_CHECKMULTISIGVERIFY
    //! for a non-terminal round (PR#7 digest-binding fix). Uses the canonical
    //! identity subset (pool target i for selection slot i).
    static std::vector<int> BuildRoundSection(
        CScript& script,
        QSBStackModel& model,
        const HORSKeyMaterial& round_keys,
        const std::vector<unsigned char>& sig_r,
        int round_idx,
        const QSBConfig& config,
        bool terminal);

    //! Replay a round section with the caller's chosen pool targets. The
    //! locking script emitted is byte-identical to the canonical-subset form
    //! (targets only shift which dummy/commitment stack slots each selection
    //! touches); the returned per-slot witness index values reflect the
    //! caller's targets. Used by ComputeWitnessIndices.
    static std::vector<int> BuildRoundSectionWithSubset(
        CScript& script,
        QSBStackModel& model,
        const HORSKeyMaterial& round_keys,
        const std::vector<unsigned char>& sig_r,
        int round_idx,
        const QSBConfig& config,
        bool terminal,
        const std::vector<int>& subset);
};

#endif // OMNICORE_QSB_SCRIPT_ASSEMBLER_H
