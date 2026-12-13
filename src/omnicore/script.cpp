
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/script.h>

#include <bech32.h>
#include <consensus/amount.h>
#include <hash.h>
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <script/script.h>
#include <script/standard.h>
#include <serialize.h>
#include <util/strencodings.h>

#include <string>
#include <algorithm>
#include <cstring>
#include <utility>
#include <vector>

/** The minimum transaction relay fee. */
extern CFeeRate minRelayTxFee;

/**
 * Determines the minimum output amount to be spent by an output, based on the
 * scriptPubKey size in relation to the minimum relay fee.
 *
 * @param scriptPubKey[in]  The scriptPubKey
 * @return The dust threshold value
 */
int64_t OmniGetDustThreshold(const CScript& scriptPubKey)
{
    CTxOut txOut(0, scriptPubKey);

    return GetDustThreshold(txOut, minRelayTxFee) * 3;
}

/**
 * Identifies standard output types based on a scriptPubKey.
 *
 * Note: whichTypeRet is set to TxoutType::NONSTANDARD, if no standard script was found.
 *
 * @param scriptPubKey[in]   The script
 * @param whichTypeRet[out]  The output type
 * @return True if a standard script was found
 */
bool GetOutputType(const CScript& scriptPubKey, TxoutType& whichTypeRet)
{
    std::vector<std::vector<unsigned char> > vSolutions;

    if (SafeSolver(scriptPubKey, whichTypeRet, vSolutions)) {
        return true;
    }
    whichTypeRet = TxoutType::NONSTANDARD;

    return false;
}

/**
 * Extracts the pushed data as hex-encoded string from a script.
 *
 * @param script[in]      The script
 * @param vstrRet[out]    The extracted pushed data as hex-encoded string
 * @param fSkipFirst[in]  Whether the first push operation should be skipped (default: false)
 * @return True if the extraction was successful (result can be empty)
 */
bool GetScriptPushes(const CScript& script, std::vector<std::string>& vstrRet, bool fSkipFirst)
{
    int version = 0;
    std::vector<unsigned char> program;
    if (script.IsWitnessProgram(version, program)) {
        if (fSkipFirst) {
            return true;
        }
        if ((version == 0 && program.size() == WITNESS_V0_KEYHASH_SIZE)
        || ((version == 0 && program.size() == WITNESS_V0_SCRIPTHASH_SIZE)
        || ((version == 1 && program.size() == WITNESS_V1_TAPROOT_SIZE)))) {
            vstrRet.push_back(HexStr(program));
        }
        return true;
    }

    int count = 0;
    CScript::const_iterator pc = script.begin();

    while (pc < script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(pc, opcode, data))
            return false;
        if (0x00 <= opcode && opcode <= OP_PUSHDATA4)
            if (count++ || !fSkipFirst) vstrRet.push_back(HexStr(data));
    }

    return true;
}

/**
 * Returns public keys or hashes from scriptPubKey, for standard transaction types.
 *
 * Note: in contrast to the script/standard/Solver, this Solver is not affected by
 * user settings, and in particular any OP_RETURN size is considered as standard.
 *
 * @param scriptPubKey[in]    The script
 * @param typeRet[out]        The output type
 * @param vSolutionsRet[out]  The extracted public keys or hashes
 * @return True if a standard script was found
 */
bool SafeSolver(const CScript& scriptPubKey, TxoutType& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet)
{
    // Templates
    static const std::multimap<TxoutType, CScript> mTemplates{
        // Standard tx, sender provides pubkey, receiver adds signature
        { TxoutType::PUBKEY, CScript() << OP_PUBKEY << OP_CHECKSIG },

        // Bitcoin address tx, sender provides hash of pubkey, receiver provides signature and pubkey
        { TxoutType::PUBKEYHASH, CScript() << OP_DUP << OP_HASH160 << OP_PUBKEYHASH << OP_EQUALVERIFY << OP_CHECKSIG },

        // Sender provides N pubkeys, receivers provides M signatures
        { TxoutType::MULTISIG, CScript() << OP_SMALLINTEGER << OP_PUBKEYS << OP_SMALLINTEGER << OP_CHECKMULTISIG },

        // Empty, provably prunable, data-carrying output
        { TxoutType::NULL_DATA, CScript() << OP_RETURN },
    };

    vSolutionsRet.clear();

    // Shortcut for pay-to-script-hash, which are more constrained than the other types:
    // it is always OP_HASH160 20 [20 byte hash] OP_EQUAL
    if (scriptPubKey.IsPayToScriptHash())
    {
        typeRet = TxoutType::SCRIPTHASH;
        vSolutionsRet.emplace_back(scriptPubKey.begin()+2, scriptPubKey.begin()+22);
        return true;
    }

    int witnessversion;
    std::vector<unsigned char> witnessprogram;
    if (scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        if (witnessversion == 0 && witnessprogram.size() == WITNESS_V0_KEYHASH_SIZE) {
            typeRet = TxoutType::WITNESS_V0_KEYHASH;
            vSolutionsRet.push_back(std::move(witnessprogram));
            return true;
        }
        if (witnessversion == 0 && witnessprogram.size() == WITNESS_V0_SCRIPTHASH_SIZE) {
            typeRet = TxoutType::WITNESS_V0_SCRIPTHASH;
            vSolutionsRet.push_back(std::move(witnessprogram));
            return true;
        }
        if (witnessversion == 1 && witnessprogram.size() == WITNESS_V1_TAPROOT_SIZE) {
            typeRet = TxoutType::WITNESS_V1_TAPROOT;
            vSolutionsRet.push_back(std::move(witnessprogram));
            return true;
        }
        return false;
    }

    // Provably prunable, data-carrying output
    //
    // So long as script passes the IsUnspendable() test and all but the first
    // byte passes the IsPushOnly() test we don't care what exactly is in the
    // script.
    if (scriptPubKey.size() >= 2 && scriptPubKey[0] == OP_RETURN)
    {
        CScript script(scriptPubKey.begin()+1, scriptPubKey.end());
        if (script.IsPushOnly()) {
            typeRet = TxoutType::NULL_DATA;
            return true;
        }
    }

    // QSB bare script detection: large scripts (5-10KB) with the distinctive
    // pinning-section opcode pattern. Checked before the template scan because
    // QSB scripts never match the small fixed templates; checked here so the
    // early witness/OP_RETURN branches above take precedence unchanged.
    if (scriptPubKey.size() >= 5000 && scriptPubKey.size() <= 10000) {
        std::vector<std::vector<unsigned char>> qsbCommitments;
        if (SolverQSB(scriptPubKey, qsbCommitments)) {
            typeRet = TxoutType::QSB_BARE;
            // The "solution" is the Hash160 of the entire scriptPubKey,
            // matching script/standard Solver's QSB_BARE output.
            uint160 qsbId = Hash160(scriptPubKey);
            vSolutionsRet.push_back(std::vector<unsigned char>(qsbId.begin(), qsbId.end()));
            return true;
        }
    }

    // Scan templates
    const CScript& script1 = scriptPubKey;
    for(const auto& tplate : mTemplates)
    {
        const CScript& script2 = tplate.second;
        vSolutionsRet.clear();

        opcodetype opcode1, opcode2;
        std::vector<unsigned char> vch1, vch2;

        // Compare
        CScript::const_iterator pc1 = script1.begin();
        CScript::const_iterator pc2 = script2.begin();
        while (true)
        {
            if (pc1 == script1.end() && pc2 == script2.end())
            {
                // Found a match
                typeRet = tplate.first;
                if (typeRet == TxoutType::MULTISIG)
                {
                    // Additional checks for TxoutType::MULTISIG:
                    unsigned char m = vSolutionsRet.front()[0];
                    unsigned char n = vSolutionsRet.back()[0];
                    if (m < 1 || n < 1 || m > n || vSolutionsRet.size()-2 != n)
                        return false;
                }
                return true;
            }
            if (!script1.GetOp(pc1, opcode1, vch1))
                break;
            if (!script2.GetOp(pc2, opcode2, vch2))
                break;

            // Template matching opcodes:
            if (opcode2 == OP_PUBKEYS)
            {
                while (vch1.size() >= 33 && vch1.size() <= 65)
                {
                    vSolutionsRet.push_back(vch1);
                    if (!script1.GetOp(pc1, opcode1, vch1))
                        break;
                }
                if (!script2.GetOp(pc2, opcode2, vch2))
                    break;
                // Normal situation is to fall through
                // to other if/else statements
            }

            if (opcode2 == OP_PUBKEY)
            {
                if (vch1.size() < 33 || vch1.size() > 65)
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_PUBKEYHASH)
            {
                if (vch1.size() != sizeof(uint160))
                    break;
                vSolutionsRet.push_back(vch1);
            }
            else if (opcode2 == OP_SMALLINTEGER)
            {   // Single-byte small integer pushed onto vSolutions
                if (opcode1 == OP_0 ||
                    (opcode1 >= OP_1 && opcode1 <= OP_16))
                {
                    char n = (char)CScript::DecodeOP_N(opcode1);
                    vSolutionsRet.push_back(std::vector<unsigned char>(1, n));
                }
                else
                    break;
            }
            else if (opcode1 != opcode2 || vch1 != vch2)
            {
                // Others must match exactly
                break;
            }
        }
    }

    vSolutionsRet.clear();
    typeRet = TxoutType::NONSTANDARD;
    return false;
}

/**
 * Checks if a script matches the QSB bare script template.
 *
 * Detection strategy:
 * 1. Size gate: QSB scripts are 5,000-10,000 bytes (Config A baseline ~9,650)
 * 2. Structural markers: the pinning section uses the opcode sequence
 *    <sig_nonce> OP_OVER OP_CHECKSIGVERIFY <hash-op> OP_SWAP OP_CHECKSIGVERIFY
 *    where <hash-op> is OP_RIPEMD160 (0xa6) or OP_SHA256 (0xa8)
 * 3. HORS commitments: 20-byte hash pushes following the pinning section
 */
static bool IsDisallowedQSBOpcodeOmni(opcodetype opcode)
{
    if (opcode > OP_NOP10) {
        return true;
    }
    switch (opcode) {
        case OP_IF:
        case OP_NOTIF:
        case OP_VERIF:
        case OP_VERNOTIF:
        case OP_ELSE:
        case OP_ENDIF:
        case OP_RETURN:
        case OP_RESERVED:
        case OP_VER:
        case OP_RESERVED1:
        case OP_RESERVED2:
        case OP_CODESEPARATOR:
        case OP_CAT:
        case OP_SUBSTR:
        case OP_LEFT:
        case OP_RIGHT:
        case OP_INVERT:
        case OP_AND:
        case OP_OR:
        case OP_XOR:
        case OP_2MUL:
        case OP_2DIV:
        case OP_MUL:
        case OP_DIV:
        case OP_MOD:
        case OP_LSHIFT:
        case OP_RSHIFT:
            return true;
        default:
            return false;
    }
}

static int DecodeSmallPushIntOmni(opcodetype opcode, const std::vector<unsigned char>& data)
{
    if (opcode == OP_0) return 0;
    if (opcode >= OP_1 && opcode <= OP_16) return static_cast<int>(opcode) - static_cast<int>(OP_1) + 1;
    if (opcode == 0x01 && data.size() == 1 && data[0] >= 1 && data[0] <= 20) return data[0];
    return -1;
}

bool SolverQSB(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& commitmentsRet)
{
    commitmentsRet.clear();

    // Size gate: QSB scripts are large bare scripts
    if (scriptPubKey.size() < 5000 || scriptPubKey.size() > 10000) {
        return false;
    }

    const size_t MIN_COMMITMENTS = 20;  // minimum to recognize as QSB
    const size_t MAX_COMMITMENTS = 400; // 2 rounds x 150 max + margin

    opcodetype window_ops[6] = {};
    size_t window_offsets[6] = {};
    bool window_is_sig_push[6] = {};
    size_t window_len = 0;
    bool foundPinning = false;
    int op_count = 0;
    int prev_push_int = -1;

    CScript::const_iterator pc = scriptPubKey.begin();
    while (pc < scriptPubKey.end()) {
        const size_t op_offset = static_cast<size_t>(pc - scriptPubKey.begin());
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!scriptPubKey.GetOp(pc, opcode, data)) {
            commitmentsRet.clear();
            return false;
        }
        if (data.size() > MAX_SCRIPT_ELEMENT_SIZE || IsDisallowedQSBOpcodeOmni(opcode)) {
            commitmentsRet.clear();
            return false;
        }

        if (opcode > OP_16) {
            if (++op_count > MAX_OPS_PER_SCRIPT) {
                commitmentsRet.clear();
                return false;
            }
            if (opcode == OP_CHECKMULTISIG || opcode == OP_CHECKMULTISIGVERIFY) {
                if (prev_push_int >= 0) {
                    op_count += prev_push_int;
                    if (op_count > MAX_OPS_PER_SCRIPT) {
                        commitmentsRet.clear();
                        return false;
                    }
                }
            }
        }
        prev_push_int = DecodeSmallPushIntOmni(opcode, data);

        const bool is_sig_push = (opcode >= 0x01 && opcode <= OP_PUSHDATA4 && !data.empty() && data.size() <= 73);
        if (!foundPinning) {
            if (window_len < 6) {
                window_ops[window_len] = opcode;
                window_offsets[window_len] = op_offset;
                window_is_sig_push[window_len] = is_sig_push;
                ++window_len;
            } else {
                for (size_t i = 0; i < 5; ++i) {
                    window_ops[i] = window_ops[i + 1];
                    window_offsets[i] = window_offsets[i + 1];
                    window_is_sig_push[i] = window_is_sig_push[i + 1];
                }
                window_ops[5] = opcode;
                window_offsets[5] = op_offset;
                window_is_sig_push[5] = is_sig_push;
            }
            if (window_len == 6 &&
                window_is_sig_push[0] &&
                window_offsets[1] <= 200 &&
                window_ops[1] == OP_OVER &&
                window_ops[2] == OP_CHECKSIGVERIFY &&
                (window_ops[3] == OP_RIPEMD160 || window_ops[3] == OP_SHA256) &&
                window_ops[4] == OP_SWAP &&
                window_ops[5] == OP_CHECKSIGVERIFY) {
                foundPinning = true;
            }
        } else if (data.size() == 20 && opcode == 0x14) { // 0x14 = push exactly 20 bytes
            if (commitmentsRet.size() >= MAX_COMMITMENTS) {
                commitmentsRet.clear();
                return false;
            }
            commitmentsRet.push_back(data);
        }
    }

    if (!foundPinning || commitmentsRet.size() < MIN_COMMITMENTS) {
        commitmentsRet.clear();
        return false;
    }

    return true;
}

/**
 * Serializes HORS commitments into a contiguous byte vector for Hash160.
 */
std::vector<unsigned char> SerializeHORSCommitments(const std::vector<std::vector<unsigned char>>& commitments)
{
    std::vector<unsigned char> result;
    for (const auto& c : commitments) {
        result.insert(result.end(), c.begin(), c.end());
    }
    return result;
}

using mastercore::ConsensusParams;

CTxDestination DecodeOmniDestination(const std::string& address)
{
    const auto dec = bech32::Decode(address);
    if ((dec.encoding == bech32::Encoding::BECH32 || dec.encoding == bech32::Encoding::BECH32M) && !dec.data.empty()) {
        // Bech32 decoding
        if (dec.hrp != ConsensusParams().GetBech32HRO()) {
            return CNoDestination();
        }
        int version = dec.data[0]; // The first 5 bit symbol is the witness version (0-16)
        if (version == 0 && dec.encoding != bech32::Encoding::BECH32) {
            return CNoDestination();
        }
        if (version != 0 && dec.encoding != bech32::Encoding::BECH32M) {
            return CNoDestination();
        }
        // The rest of the symbols are converted witness program bytes.
        std::string data;
        data.reserve(((dec.data.size() - 1) * 5) / 8);
        if (ConvertBits<5, 8, false>([&](unsigned char c) { data.push_back(c); }, dec.data.begin() + 1, dec.data.end())) {
            if (version == 0) {
                {
                    WitnessV0KeyHash keyid;
                    if (data.size() == keyid.size()) {
                        std::copy(data.begin(), data.end(), keyid.begin());
                        return keyid;
                    }
                }
                {
                    WitnessV0ScriptHash scriptid;
                    if (data.size() == scriptid.size()) {
                        std::copy(data.begin(), data.end(), scriptid.begin());
                        return scriptid;
                    }
                }
                return CNoDestination();
            }

            if (version == 1 && data.size() == WITNESS_V1_TAPROOT_SIZE) {
                static_assert(WITNESS_V1_TAPROOT_SIZE == WitnessV1Taproot::size());
                WitnessV1Taproot tap;
                std::copy(data.begin(), data.end(), tap.begin());
                return tap;
            }
        }
    }
    return CNoDestination{};
}

std::string EncodeOmniDestination(const CTxDestination& dest)
{
    Span<const unsigned char> span;
    std::vector<unsigned char> data{0};
    auto encoding = bech32::Encoding::BECH32;
    if (auto id = std::get_if<WitnessV0KeyHash>(&dest)) {
        span = Span{id->begin(), id->end()};
    } else
    if (auto id = std::get_if<WitnessV0ScriptHash>(&dest)) {
        span = Span{id->begin(), id->end()};
    } else
    if (auto id = std::get_if<WitnessV1Taproot>(&dest)) {
        data[0] = 1;
        span = Span{id->begin(), id->end()};
        encoding = bech32::Encoding::BECH32M;
    } else
        return {};
    ConvertBits<8, 5, true>([&](unsigned char c) { data.push_back(c); }, span.begin(), span.end());
    return bech32::Encode(encoding, ConsensusParams().GetBech32HRO(), data);
}

std::string TryEncodeOmniAddress(const std::string& address)
{
    if (fOmniSafeAddresses) {
        auto dest = DecodeDestination(address);
        if (std::holds_alternative<WitnessV0KeyHash>(dest) ||
            std::holds_alternative<WitnessV0ScriptHash>(dest) ||
            std::holds_alternative<WitnessV1Taproot>(dest)) {
            return EncodeOmniDestination(dest);
        }
    }
    return address;
}

std::string TryDecodeOmniAddress(const std::string& address)
{
    if (fOmniSafeAddresses) {
        auto dest = DecodeOmniDestination(address);
        if (IsValidDestination(dest)) {
            return EncodeDestination(dest);
        }
    }
    return address;
}

bool ExtractOmniDestination(const CScript& scriptPubKey, int nBlock, CTxDestination& addressRet)
{
    if (!ExtractDestination(scriptPubKey, addressRet)) {
        return false;
    }
    if (std::holds_alternative<QSBHash>(addressRet) && nBlock < mastercore::ConsensusParams().QSB_ID_V2_BLOCK) {
        std::vector<std::vector<unsigned char>> commitments;
        if (!SolverQSB(scriptPubKey, commitments)) {
            return false;
        }
        std::vector<unsigned char> serialized = SerializeHORSCommitments(commitments);
        addressRet = QSBHash(Hash160(serialized));
    }
    return true;
}
