// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/rules.h>
#include <omnicore/script.h>

#include <key_io.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/standard.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <stdint.h>
#include <variant>
#include <string>
#include <vector>

using namespace mastercore;

/**
 * Builds a synthetic QSB bare script:
 * - a dummy sig_nonce push (71 bytes, DER-shaped)
 * - the pinning section: <sig_nonce> OP_OVER OP_CHECKSIGVERIFY OP_RIPEMD160 OP_SWAP OP_CHECKSIGVERIFY
 * - 40 HORS commitments (20-byte direct pushes, opcode 0x14)
 * - trailing dummy signature pushes to reach the 5,000-10,000 byte window
 */
static CScript BuildQSBBareScript(bool sha256Mode = false, size_t nCommitments = 40)
{
    CScript script;

    // sig_nonce: a 71-byte push (0x47 length prefix), zeros are fine for parsing
    script << std::vector<unsigned char>(71, 0x00);

    // Pinning section
    script << OP_OVER << OP_CHECKSIGVERIFY << (sha256Mode ? OP_SHA256 : OP_RIPEMD160) << OP_SWAP << OP_CHECKSIGVERIFY;

    // HORS commitments: 20-byte direct pushes
    for (size_t i = 0; i < nCommitments; ++i) {
        std::vector<unsigned char> commit(20);
        for (size_t j = 0; j < 20; ++j) {
            commit[j] = (unsigned char)((i * 20 + j) & 0xFF);
        }
        script << commit;
    }

    // Pad with small pushes to land inside the 5,000-10,000 byte window
    while (script.size() < 6000) {
        script << std::vector<unsigned char>(64, 0x01);
    }

    return script;
}

BOOST_FIXTURE_TEST_SUITE(omnicore_qsb_recognition_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(qsb_script_solves_as_qsb_bare)
{
    CScript script = BuildQSBBareScript();
    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);

    BOOST_CHECK_EQUAL(whichType, TxoutType::QSB_BARE);
    BOOST_CHECK_EQUAL(solutions.size(), 1u);
    BOOST_CHECK_EQUAL(solutions[0].size(), 20u);
}

BOOST_AUTO_TEST_CASE(qsb_script_sha256_mode_solves)
{
    CScript script = BuildQSBBareScript(/*sha256Mode=*/true);
    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);

    BOOST_CHECK_EQUAL(whichType, TxoutType::QSB_BARE);
}

BOOST_AUTO_TEST_CASE(qsb_solutions_are_deterministic)
{
    CScript script = BuildQSBBareScript();
    std::vector<std::vector<unsigned char>> sol1, sol2;
    Solver(script, sol1);
    Solver(script, sol2);

    BOOST_CHECK_EQUAL(sol1.size(), 1u);
    BOOST_CHECK(sol1[0] == sol2[0]);
}

BOOST_AUTO_TEST_CASE(qsb_id_is_hash_of_commitments)
{
    CScript script = BuildQSBBareScript(/*sha256Mode=*/false, /*nCommitments=*/40);

    // Extract commitments directly with SolverQSB and compare against Solver's output
    std::vector<std::vector<unsigned char>> commitments;
    BOOST_CHECK(SolverQSB(script, commitments));
    BOOST_CHECK_EQUAL(commitments.size(), 40u);

    std::vector<unsigned char> serialized = SerializeHORSCommitments(commitments);
    BOOST_CHECK_EQUAL(serialized.size(), 40u * 20u);

    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);
    BOOST_CHECK_EQUAL(whichType, TxoutType::QSB_BARE);
    BOOST_CHECK(solutions[0].size() == 20);

    uint160 expected = Hash160(serialized);
    BOOST_CHECK(std::vector<unsigned char>(expected.begin(), expected.end()) == solutions[0]);
}

BOOST_AUTO_TEST_CASE(non_qsb_large_script_is_not_qsb)
{
    // A large script without the pinning fingerprint must remain NONSTANDARD
    CScript script;
    while (script.size() < 6000) {
        script << std::vector<unsigned char>(64, 0x01);
    }

    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);
    BOOST_CHECK_EQUAL(whichType, TxoutType::NONSTANDARD);
}

BOOST_AUTO_TEST_CASE(qsb_too_small_is_not_qsb)
{
    // Pinning fingerprint present, but under the 5,000-byte size gate
    CScript script;
    script << std::vector<unsigned char>(71, 0x00);
    script << OP_OVER << OP_CHECKSIGVERIFY << OP_RIPEMD160 << OP_SWAP << OP_CHECKSIGVERIFY;
    for (size_t i = 0; i < 40; ++i) {
        script << std::vector<unsigned char>(20, (unsigned char)i);
    }

    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);
    BOOST_CHECK_EQUAL(whichType, TxoutType::NONSTANDARD);
}

BOOST_AUTO_TEST_CASE(qsb_few_commitments_is_not_qsb)
{
    // Pinning fingerprint + in-range size, but under 20 commitments
    CScript script;
    script << std::vector<unsigned char>(71, 0x00);
    script << OP_OVER << OP_CHECKSIGVERIFY << OP_RIPEMD160 << OP_SWAP << OP_CHECKSIGVERIFY;
    for (size_t i = 0; i < 10; ++i) {
        script << std::vector<unsigned char>(20, (unsigned char)i);
    }
    while (script.size() < 6000) {
        script << std::vector<unsigned char>(64, 0x01);
    }

    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);
    BOOST_CHECK_EQUAL(whichType, TxoutType::NONSTANDARD);
}

BOOST_AUTO_TEST_CASE(qsb_allowed_gated_on_qsb_block)
{
    // Mainnet: QSB_BLOCK = NEVER_ACTIVATED_BLOCK -> not allowed at any real height
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK(!IsAllowedInputType(TxoutType::QSB_BARE, 2000000));
    BOOST_CHECK(!IsAllowedOutputType(TxoutType::QSB_BARE, 2000000));

    // Testnet/signet/regtest: immediate activation
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK(IsAllowedInputType(TxoutType::QSB_BARE, 0));
    BOOST_CHECK(IsAllowedOutputType(TxoutType::QSB_BARE, 0));

    SelectParams(CBaseChainParams::SIGNET);
    BOOST_CHECK(IsAllowedInputType(TxoutType::QSB_BARE, 0));
    BOOST_CHECK(IsAllowedOutputType(TxoutType::QSB_BARE, 0));

    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(IsAllowedInputType(TxoutType::QSB_BARE, 0));
    BOOST_CHECK(IsAllowedOutputType(TxoutType::QSB_BARE, 0));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_destination_roundtrip_address)
{
    SelectParams(CBaseChainParams::REGTEST);

    CScript script = BuildQSBBareScript();
    CTxDestination dest;
    BOOST_CHECK(ExtractDestination(script, dest));
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(dest));

    // Encode/decode roundtrip via the qsrt1 HRP
    std::string encoded = EncodeDestination(dest);
    BOOST_CHECK(encoded.substr(0, 5) == "qsrt1");

    CTxDestination decoded = DecodeDestination(encoded);
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(decoded));
    BOOST_CHECK(std::get<QSBHash>(decoded) == std::get<QSBHash>(dest));

    // Signet uses testnet Bech32 HRP ("tb"), so QSB encodes as qst1...
    SelectParams(CBaseChainParams::SIGNET);
    std::string encodedSignet = EncodeDestination(dest);
    BOOST_CHECK(encodedSignet.substr(0, 4) == "qst1");

    CTxDestination decodedSignet = DecodeDestination(encodedSignet);
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(decodedSignet));
    BOOST_CHECK(std::get<QSBHash>(decodedSignet) == std::get<QSBHash>(dest));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_destination_not_reconstructable)
{
    // GetScriptForDestination must NOT produce the original bare script from
    // the hash; callers must keep the on-chain script.
    SelectParams(CBaseChainParams::REGTEST);

    CScript script = BuildQSBBareScript();
    CTxDestination dest;
    BOOST_CHECK(ExtractDestination(script, dest));

    CScript rebuilt = GetScriptForDestination(dest);
    BOOST_CHECK(rebuilt.empty() || rebuilt != script);

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_omni_safesolver_matches_core_solver)
{
    // The Omni-layer SafeSolver must classify the same script identically
    // and produce the same 20-byte identifier as the core Solver.
    SelectParams(CBaseChainParams::REGTEST);

    CScript script = BuildQSBBareScript();

    std::vector<std::vector<unsigned char>> coreSolutions;
    TxoutType coreType = Solver(script, coreSolutions);
    BOOST_CHECK_EQUAL(coreType, TxoutType::QSB_BARE);

    TxoutType omniType;
    std::vector<std::vector<unsigned char>> omniSolutions;
    BOOST_CHECK(SafeSolver(script, omniType, omniSolutions));
    BOOST_CHECK_EQUAL(omniType, TxoutType::QSB_BARE);
    BOOST_CHECK(omniSolutions.size() == 1);
    BOOST_CHECK(omniSolutions[0] == coreSolutions[0]);

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
