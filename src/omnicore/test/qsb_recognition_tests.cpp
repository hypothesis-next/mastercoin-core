// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/omnicore.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/rules.h>
#include <omnicore/script.h>

#include <coins.h>
#include <key_io.h>
#include <hash.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/standard.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <optional>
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

BOOST_AUTO_TEST_CASE(qsb_id_is_hash_of_full_script)
{
    CScript script = BuildQSBBareScript(/*sha256Mode=*/false, /*nCommitments=*/40);

    // Extract commitments directly with SolverQSB and verify Solver hashes the full scriptPubKey
    std::vector<std::vector<unsigned char>> commitments;
    BOOST_CHECK(SolverQSB(script, commitments));
    BOOST_CHECK_EQUAL(commitments.size(), 40u);

    std::vector<std::vector<unsigned char>> solutions;
    TxoutType whichType = Solver(script, solutions);
    BOOST_CHECK_EQUAL(whichType, TxoutType::QSB_BARE);
    BOOST_CHECK(solutions[0].size() == 20);

    uint160 expected = Hash160(script);
    BOOST_CHECK(std::vector<unsigned char>(expected.begin(), expected.end()) == solutions[0]);

    // Modifying even the hash-mode opcode must change QSBHash
    CScript scriptSha = BuildQSBBareScript(/*sha256Mode=*/true, /*nCommitments=*/40);
    std::vector<std::vector<unsigned char>> solSha;
    BOOST_CHECK_EQUAL(Solver(scriptSha, solSha), TxoutType::QSB_BARE);
    BOOST_CHECK(solSha[0] != solutions[0]);
}

BOOST_AUTO_TEST_CASE(qsb_rejects_if_branch_spoof_and_parse_errors)
{
    // Issue #93 Finding 1: OP_FALSE OP_IF <victim QSB> OP_ENDIF <attacker_pk> OP_CHECKSIG must be rejected
    CScript victim = BuildQSBBareScript(/*sha256Mode=*/false, /*nCommitments=*/40);
    CScript spoof;
    spoof << OP_FALSE << OP_IF;
    spoof.insert(spoof.end(), victim.begin(), victim.end());
    spoof << OP_ENDIF << std::vector<unsigned char>(33, 0x02) << OP_CHECKSIG;

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK_EQUAL(Solver(spoof, solutions), TxoutType::NONSTANDARD);
    TxoutType omniType;
    BOOST_CHECK(!SafeSolver(spoof, omniType, solutions));

    // Truncated trailing push (GetOp error) must be rejected
    CScript truncated = victim;
    truncated.push_back(0x40); // claims 64 bytes
    for (int i = 0; i < 10; ++i) {
        truncated.push_back(0xaa);
    }
    BOOST_CHECK_EQUAL(Solver(truncated, solutions), TxoutType::NONSTANDARD);
    BOOST_CHECK(!SafeSolver(truncated, omniType, solutions));

    // Issue #93 Finding 4: pinning bytes embedded inside <sig_nonce> payload must not desync opcode scan
    CScript noncePin;
    std::vector<unsigned char> trickyNonce(71, 0x00);
    trickyNonce[0] = 0x78; // OP_OVER
    trickyNonce[1] = 0xad; // OP_CHECKSIGVERIFY
    trickyNonce[2] = 0xa6; // OP_RIPEMD160
    trickyNonce[3] = 0x7c; // OP_SWAP
    trickyNonce[4] = 0xad; // OP_CHECKSIGVERIFY
    noncePin << trickyNonce;
    noncePin << OP_OVER << OP_CHECKSIGVERIFY << OP_RIPEMD160 << OP_SWAP << OP_CHECKSIGVERIFY;
    for (size_t i = 0; i < 40; ++i) {
        noncePin << std::vector<unsigned char>(20, (unsigned char)i);
    }
    while (noncePin.size() < 6000) {
        noncePin << std::vector<unsigned char>(64, 0x01);
    }
    std::vector<std::vector<unsigned char>> commitments;
    BOOST_CHECK(SolverQSB(noncePin, commitments));
    BOOST_CHECK_EQUAL(commitments.size(), 40u);
    BOOST_CHECK_EQUAL(Solver(noncePin, solutions), TxoutType::QSB_BARE);
}

BOOST_AUTO_TEST_CASE(qsb_safe_addresses_allowed_type_and_is_standard_policy)
{
    CScript script = BuildQSBBareScript();

    // Issue #93 / #118 H-1: QSB_BARE is non-standard on mainnet (QSB_BLOCK = NEVER_ACTIVATED_BLOCK),
    // and policy-standard on QSB-enabled chains (testnet, signet, regtest).
    SelectParams(CBaseChainParams::MAIN);
    TxoutType stdType;
    BOOST_CHECK(!IsStandard(script, std::optional<unsigned>{83}, stdType));
    BOOST_CHECK_EQUAL(stdType, TxoutType::QSB_BARE);

    for (const std::string& net : {CBaseChainParams::TESTNET, CBaseChainParams::SIGNET, CBaseChainParams::REGTEST}) {
        SelectParams(net);
        TxoutType netType;
        BOOST_CHECK(IsStandard(script, std::optional<unsigned>{83}, netType));
        BOOST_CHECK_EQUAL(netType, TxoutType::QSB_BARE);
    }

    // Issue #93 Finding 3: IsAllowedAddressType gates QSBHash on QSB_BLOCK, and TryEncodeOmniAddress preserves it
    SelectParams(CBaseChainParams::REGTEST);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(script, dest));
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(dest));
    BOOST_CHECK(IsAllowedAddressType(dest, 0));

    const std::string encoded = EncodeDestination(dest);
    const bool prevSafe = fOmniSafeAddresses;
    fOmniSafeAddresses = true;
    BOOST_CHECK_EQUAL(TryEncodeOmniAddress(encoded), encoded);
    fOmniSafeAddresses = prevSafe;

    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK(!IsAllowedAddressType(dest, 2000000));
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

BOOST_AUTO_TEST_CASE(qsb_real_config_a_assembler_recognized)
{
    SelectParams(CBaseChainParams::REGTEST);

    QSBConfig cfg = QSBConfig::ConfigA();
    QSBScriptMaterial mat = QSBScriptAssembler::GenerateMaterial(cfg, /*seed_rng=*/42);
    CScript script = QSBScriptAssembler::Assemble(mat, cfg);
    BOOST_REQUIRE(script.size() >= 5000 && script.size() <= 10000);

    std::vector<std::vector<unsigned char>> coreSolutions;
    BOOST_CHECK_EQUAL(Solver(script, coreSolutions), TxoutType::QSB_BARE);
    BOOST_REQUIRE_EQUAL(coreSolutions.size(), 1u);

    uint160 expected = Hash160(script);
    BOOST_CHECK(coreSolutions[0] == std::vector<unsigned char>(expected.begin(), expected.end()));

    TxoutType omniType;
    std::vector<std::vector<unsigned char>> omniSolutions;
    BOOST_CHECK(SafeSolver(script, omniType, omniSolutions));
    BOOST_CHECK_EQUAL(omniType, TxoutType::QSB_BARE);
    BOOST_CHECK(omniSolutions == coreSolutions);

    std::vector<std::vector<unsigned char>> commitments;
    BOOST_CHECK(SolverQSB(script, commitments));
    BOOST_CHECK_EQUAL(commitments.size(), 300u);

    CTxDestination dest;
    BOOST_CHECK(ExtractDestination(script, dest));
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(dest));
    BOOST_CHECK(std::get<QSBHash>(dest) == QSBHash(expected));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_inputs_nonstandard_by_default)
{
    CScript qsbScript = BuildQSBBareScript(/*sha256Mode=*/true, /*nCommitments=*/40);
    CCoinsView coinsDummy;
    CCoinsViewCache coins(&coinsDummy);

    COutPoint prevout(uint256::ONE, 0);
    coins.AddCoin(prevout, Coin(CTxOut(100000, qsbScript), /*nHeightIn=*/1, /*fCoinBaseIn=*/false), /*possible_overwrite=*/false);

    CMutableTransaction spendTx;
    spendTx.vin.emplace_back(prevout);
    spendTx.vout.emplace_back(90000, CScript() << OP_TRUE);
    const CTransaction tx(spendTx);

    // Non-standard on mainnet; standard on testnet/signet/regtest (#118 H-1).
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK(!AreInputsStandard(tx, coins));

    for (const std::string& net : {CBaseChainParams::TESTNET, CBaseChainParams::SIGNET, CBaseChainParams::REGTEST}) {
        SelectParams(net);
        BOOST_CHECK(AreInputsStandard(tx, coins));
    }
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_id_v2_block_gates_omni_consensus_destination)
{
    CScript qsbScript = BuildQSBBareScript(/*sha256Mode=*/true, /*nCommitments=*/40);
    std::vector<std::vector<unsigned char>> commitments;
    BOOST_REQUIRE(SolverQSB(qsbScript, commitments));
    const uint160 v1Id = Hash160(SerializeHORSCommitments(commitments));
    const uint160 v2Id = Hash160(qsbScript);
    BOOST_REQUIRE(v1Id != v2Id);

    // Mainnet: QSB_ID_V2_BLOCK = NEVER_ACTIVATED_BLOCK -> historical/pre-activation heights resolve V1 commitment ID
    SelectParams(CBaseChainParams::MAIN);
    CTxDestination mainDest;
    BOOST_REQUIRE(ExtractOmniDestination(qsbScript, /*nBlock=*/900000, mainDest));
    BOOST_REQUIRE(std::holds_alternative<QSBHash>(mainDest));
    BOOST_CHECK(std::get<QSBHash>(mainDest) == QSBHash(v1Id));

    // Testnet/signet/regtest: QSB_ID_V2_BLOCK = 0 -> height >= 0 resolves V2 full-script ID, negative height resolves V1
    for (const std::string& net : {CBaseChainParams::TESTNET, CBaseChainParams::SIGNET, CBaseChainParams::REGTEST}) {
        SelectParams(net);
        CTxDestination v2Dest;
        BOOST_REQUIRE(ExtractOmniDestination(qsbScript, /*nBlock=*/0, v2Dest));
        BOOST_REQUIRE(std::holds_alternative<QSBHash>(v2Dest));
        BOOST_CHECK(std::get<QSBHash>(v2Dest) == QSBHash(v2Id));

        CTxDestination preActivationDest;
        BOOST_REQUIRE(ExtractOmniDestination(qsbScript, /*nBlock=*/-1, preActivationDest));
        BOOST_REQUIRE(std::holds_alternative<QSBHash>(preActivationDest));
        BOOST_CHECK(std::get<QSBHash>(preActivationDest) == QSBHash(v1Id));
    }
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(qsb_matcher_rejects_unspendable_or_nonadjacent_scripts)
{
    CScript base = BuildQSBBareScript(/*sha256Mode=*/true, /*nCommitments=*/40);
    std::vector<std::vector<unsigned char>> sol;
    std::vector<std::vector<unsigned char>> commits;

    // 1. Push > 520 bytes (MAX_SCRIPT_ELEMENT_SIZE) -> rejected
    CScript bigPush = base;
    bigPush << std::vector<unsigned char>(521, 0x42);
    BOOST_CHECK_EQUAL(Solver(bigPush, sol), TxoutType::NONSTANDARD);
    BOOST_CHECK(!SolverQSB(bigPush, commits));

    // 2. Disabled opcode (OP_CAT) -> rejected
    CScript withCat = base;
    withCat << OP_CAT;
    BOOST_CHECK_EQUAL(Solver(withCat, sol), TxoutType::NONSTANDARD);
    BOOST_CHECK(!SolverQSB(withCat, commits));

    // 3. > 201 consensus ops -> rejected
    CScript tooManyOps = base;
    for (int i = 0; i < 200; ++i) {
        tooManyOps << OP_NOP;
    }
    BOOST_CHECK_EQUAL(Solver(tooManyOps, sol), TxoutType::NONSTANDARD);
    BOOST_CHECK(!SolverQSB(tooManyOps, commits));

    // 4. Non-adjacent pinning push (<push> OP_NOP <pinning>) -> rejected
    CScript nonAdj;
    nonAdj << std::vector<unsigned char>(71, 0x00) << OP_NOP
           << OP_OVER << OP_CHECKSIGVERIFY << OP_SHA256 << OP_SWAP << OP_CHECKSIGVERIFY;
    for (size_t i = 0; i < 40; ++i) {
        nonAdj << std::vector<unsigned char>(20, static_cast<unsigned char>(i));
    }
    while (nonAdj.size() < 6000) {
        nonAdj << std::vector<unsigned char>(64, 0x01);
    }
    BOOST_CHECK_EQUAL(Solver(nonAdj, sol), TxoutType::NONSTANDARD);
    BOOST_CHECK(!SolverQSB(nonAdj, commits));
}

BOOST_AUTO_TEST_SUITE_END()
