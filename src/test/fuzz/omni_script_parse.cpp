// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <omnicore/omnicore.h>
#include <omnicore/script.h>
#include <script/script.h>
#include <script/standard.h>
#include <test/fuzz/fuzz.h>

#include <cassert>
#include <string>
#include <vector>

namespace {
void initialize_omni_script_parse()
{
    SelectParams(CBaseChainParams::REGTEST);
    fOmniSafeAddresses = true;
}
} // namespace

FUZZ_TARGET_INIT(omni_script_parse, initialize_omni_script_parse)
{
    const CScript script(buffer.begin(), buffer.end());

    TxoutType out_type = TxoutType::NONSTANDARD;
    (void)GetOutputType(script, out_type);

    std::vector<std::vector<unsigned char>> solutions;
    (void)SafeSolver(script, out_type, solutions);

    std::vector<std::string> pushes;
    (void)GetScriptPushes(script, pushes, false);
    pushes.clear();
    (void)GetScriptPushes(script, pushes, true);

    std::vector<std::vector<unsigned char>> commitments;
    if (SolverQSB(script, commitments)) {
        const auto serialized = SerializeHORSCommitments(commitments);
        assert(serialized.size() == commitments.size() * 20);
    }

    (void)OmniGetDustThreshold(script);

    // Also fuzz Omni Bech32 / Base58 destination decoding on bounded strings
    if (buffer.size() <= 256) {
        const std::string addr(buffer.begin(), buffer.end());
        (void)DecodeOmniDestination(addr);
        (void)TryEncodeOmniAddress(addr);
        (void)TryDecodeOmniAddress(addr);
    }
}
