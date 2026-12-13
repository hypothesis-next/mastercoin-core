// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/createpayload.h>
#include <omnicore/dbbase.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/peg.h>
#include <omnicore/rules.h>
#include <omnicore/tally.h>
#include <omnicore/tx.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <stdint.h>
#include <string>
#include <vector>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_peg_payload_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(peg_tally_bond_and_redeem_reserves)
{
    CMPTally tally;
    BOOST_CHECK(tally.updateMoney(42, 1000, BALANCE));
    BOOST_CHECK(tally.updateMoney(42, 400, BOND_RESERVE));
    BOOST_CHECK(tally.updateMoney(42, 250, REDEEM_RESERVE));

    BOOST_CHECK_EQUAL(tally.getMoney(42, BALANCE), 1000);
    BOOST_CHECK_EQUAL(tally.getMoney(42, BOND_RESERVE), 400);
    BOOST_CHECK_EQUAL(tally.getMoney(42, REDEEM_RESERVE), 250);
    BOOST_CHECK_EQUAL(tally.getMoneyAvailable(42), 1000);
    BOOST_CHECK_EQUAL(tally.getMoneyReserved(42), 650);

    // Negative balances remain disallowed for BOND_RESERVE and REDEEM_RESERVE
    BOOST_CHECK(!tally.updateMoney(42, -401, BOND_RESERVE));
    BOOST_CHECK(!tally.updateMoney(42, -251, REDEEM_RESERVE));
}

BOOST_AUTO_TEST_CASE(peg_feature_activation_defaults_inert)
{
    // Mainnet/regtest default keeps FEATURE_PEGGED at NEVER_ACTIVATED_BLOCK until explicit activation
    BOOST_CHECK(!IsFeatureActivated(FEATURE_PEGGED, 0));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_PEGGED, 1000000));
    BOOST_CHECK_EQUAL(GetFeatureName(FEATURE_PEGGED), "Protocol-level pegged currencies");

    for (uint16_t t = MSC_TYPE_BOND_DEPOSIT; t <= MSC_TYPE_ORACLE_SET_UPDATE; ++t) {
        BOOST_CHECK(!IsTransactionTypeAllowed(1000000, 42, t, MP_TX_PKT_V0));
    }
}

static bool ParsePayloadHelper(std::vector<unsigned char> payload, CMPTransaction& mptx)
{
    uint256 txid;
    txid.SetNull();
    mptx.SetNull();
    mptx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 100, 0,
        payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_C, 0);
    return mptx.interpret_Transaction();
}

BOOST_AUTO_TEST_CASE(peg_types_57_to_62_roundtrip_and_strict_length)
{
    CMPTransaction mptx;

    // Type 57 — Bond Deposit
    auto p57 = CreatePayload_BondDeposit(42, 100000000);
    BOOST_CHECK_EQUAL(HexStr(p57), "000000390000002a0000000005f5e100");
    BOOST_CHECK(ParsePayloadHelper(p57, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_BOND_DEPOSIT);
    BOOST_CHECK_EQUAL(mptx.getProperty(), 42u);
    BOOST_CHECK_EQUAL(mptx.getAmount(), 100000000u);
    p57.push_back(0x00);
    BOOST_CHECK(!ParsePayloadHelper(p57, mptx)); // trailing garbage rejected

    // Type 58 — Issue Against Bond
    auto p58 = CreatePayload_IssueAgainstBond(42, 50000000);
    BOOST_CHECK_EQUAL(p58.size(), 16u);
    BOOST_CHECK(ParsePayloadHelper(p58, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_ISSUE_AGAINST_BOND);
    BOOST_CHECK_EQUAL(mptx.getAmount(), 50000000u);
    p58.push_back(0x01);
    BOOST_CHECK(!ParsePayloadHelper(p58, mptx));

    // Type 59 — Redeem Request (and cancel with amount=0)
    auto p59 = CreatePayload_RedeemRequest(42, 25000000);
    BOOST_CHECK_EQUAL(p59.size(), 16u);
    BOOST_CHECK(ParsePayloadHelper(p59, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_REDEEM_REQUEST);
    BOOST_CHECK_EQUAL(mptx.getAmount(), 25000000u);
    auto p59_cancel = CreatePayload_RedeemRequest(42, 0);
    BOOST_CHECK(ParsePayloadHelper(p59_cancel, mptx));
    BOOST_CHECK_EQUAL(mptx.getAmount(), 0u);

    // Type 60 — Bond Withdraw
    auto p60 = CreatePayload_BondWithdraw(42, 10000000, 1);
    BOOST_CHECK_EQUAL(p60.size(), 17u);
    BOOST_CHECK(ParsePayloadHelper(p60, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_BOND_WITHDRAW);
    BOOST_CHECK_EQUAL(mptx.getAmount(), 10000000u);
    BOOST_CHECK_EQUAL(mptx.getPegWithdrawAction(), 1u);
    auto p60_bad = CreatePayload_BondWithdraw(42, 10000000, 3);
    BOOST_CHECK(!ParsePayloadHelper(p60_bad, mptx));

    // Type 61 — Price Attestation (with backed_supply)
    auto p61 = CreatePayload_PriceAttestation(42, 6500000000000ULL, 210000000000ULL);
    BOOST_CHECK_EQUAL(p61.size(), 24u);
    BOOST_CHECK(ParsePayloadHelper(p61, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_PRICE_ATTESTATION);
    BOOST_CHECK_EQUAL(mptx.getPegPrice(), 6500000000000ULL);
    BOOST_CHECK_EQUAL(mptx.getPegBackedSupply(), 210000000000ULL);
    p61.push_back(0x00);
    BOOST_CHECK(!ParsePayloadHelper(p61, mptx));

    // Type 62 — Oracle Set Update
    std::vector<std::string> oracles = {
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
        "1BitcoinEaterAddressDontSendf59kuE"
    };
    auto p62 = CreatePayload_OracleSetUpdate(42, 2, oracles);
    BOOST_CHECK(ParsePayloadHelper(p62, mptx));
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_ORACLE_SET_UPDATE);
    BOOST_CHECK_EQUAL(mptx.getPegOracleThreshold(), 2u);
    BOOST_CHECK(mptx.getPegOracles() == oracles);
    p62.push_back(0x00);
    BOOST_CHECK(!ParsePayloadHelper(p62, mptx));
}

BOOST_AUTO_TEST_CASE(type54_trailing_zero_padding_before_activation)
{
    // Historical mainnet Class B Type 54 transactions (including USDT #31) carry
    // 30-byte multisig zero-padding after the 5th NUL-terminated string. Before
    // FEATURE_PEGGED activates, trailing bytes MUST be ignored so mainnet replay succeeds.
    auto payload = CreatePayload_IssuanceManaged(
        OMNI_PROPERTY_MSC,
        MSC_PROPERTY_TYPE_DIVISIBLE,
        0,
        "Companies",
        "Bitcoin Mining",
        "TetherUS",
        "https://tether.to",
        "");
    payload.insert(payload.end(), 30, 0x00);

    uint256 txid;
    txid.SetNull();
    CMPTransaction mptx;
    mptx.Set("3MbYQMMmSkC3AgWkj9FMo5LsPTW1zBTwXL", "", 0, txid, 324140, 0,
        payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_B, 0);

    BOOST_REQUIRE(!IsFeatureActivated(FEATURE_PEGGED, 324140));
    BOOST_CHECK(mptx.interpret_Transaction());
    BOOST_CHECK_EQUAL(mptx.getType(), MSC_TYPE_CREATE_PROPERTY_MANUAL);
    BOOST_CHECK(!mptx.isPegFlagged());
    BOOST_CHECK_EQUAL(mptx.getSPName(), "TetherUS");

    // Once FEATURE_PEGGED is activated, the same 30-byte zero-padded trailing bytes
    // are rejected, whereas a well-formed Phase A trailing peg block parses cleanly.
    const int oldPegBlock = ConsensusParams().PEGGED_FEATURE_BLOCK;
    struct RestorePegBlock {
        int oldVal;
        ~RestorePegBlock() { MutableConsensusParams().PEGGED_FEATURE_BLOCK = oldVal; }
    } restore{oldPegBlock};
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 100;

    CMPTransaction mptxActiveBad;
    mptxActiveBad.Set("3MbYQMMmSkC3AgWkj9FMo5LsPTW1zBTwXL", "", 0, txid, 200, 0,
        payload.data(), static_cast<unsigned int>(payload.size()), OMNI_CLASS_B, 0);
    BOOST_CHECK(!mptxActiveBad.interpret_Transaction());

    // Build valid 38-byte Phase A trailing peg block
    auto pegPayload = CreatePayload_IssuanceManaged(
        OMNI_PROPERTY_MSC,
        MSC_PROPERTY_TYPE_DIVISIBLE,
        0,
        "Finance",
        "Pegged",
        "TestPegA",
        "https://example.org",
        "Phase A test");
    auto appendBE16 = [&](uint16_t v) {
        pegPayload.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
        pegPayload.push_back(static_cast<unsigned char>(v & 0xFF));
    };
    auto appendBE32 = [&](uint32_t v) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            pegPayload.push_back(static_cast<unsigned char>((v >> shift) & 0xFF));
        }
    };
    auto appendBE64 = [&](uint64_t v) {
        for (int shift = 56; shift >= 0; shift -= 8) {
            pegPayload.push_back(static_cast<unsigned char>((v >> shift) & 0xFF));
        }
    };
    pegPayload.push_back(1);                 // peg_flag = 1
    pegPayload.push_back(PEG_MODE_PHASE_A);  // peg_mode = Phase A
    appendBE32(1);                           // bond_property = 1 (OMN)
    appendBE64(1);                           // ratio_num = 1
    appendBE64(1);                           // ratio_den = 1
    appendBE16(0);                           // coverage_buffer_bps = 0 (Phase A)
    appendBE16(6);                           // epoch_blocks = 6
    appendBE64(100);                         // min_redeem = 100
    appendBE16(144);                         // withdraw_delay_blocks = 144
    pegPayload.push_back(0);                 // oracle_threshold = 0
    pegPayload.push_back(0);                 // oracle_count = 0

    CMPTransaction mptxActiveGood;
    mptxActiveGood.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 200, 0,
        pegPayload.data(), static_cast<unsigned int>(pegPayload.size()), OMNI_CLASS_C, 0);
    BOOST_CHECK(mptxActiveGood.interpret_Transaction());
    BOOST_CHECK(mptxActiveGood.isPegFlagged());
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegMode(), PEG_MODE_PHASE_A);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegBondProperty(), 1u);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegRatioNum(), 1u);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegRatioDen(), 1u);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegEpochBlocks(), 6u);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegMinRedeem(), 100u);
    BOOST_CHECK_EQUAL(mptxActiveGood.getPegWithdrawDelayBlocks(), 144u);
}

BOOST_AUTO_TEST_CASE(dbspinfo_legacy_entry_deserializes_without_peg_flag)
{
    BOOST_CHECK_GE(DB_VERSION, 10);

    CMPSPInfo::Entry legacy;
    legacy.issuer = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    legacy.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    legacy.category = "Companies";
    legacy.subcategory = "Stablecoin";
    legacy.name = "TetherUS";
    legacy.url = "https://tether.to";
    legacy.data = "Legacy DB entry";
    legacy.num_tokens = 123456789;
    legacy.manual = true;
    legacy.peg_flag = false;

    // Serialize and strip the trailing 1-byte peg_flag to reproduce an exact
    // pre-FEATURE_PEGGED MP_spinfo LevelDB record.
    std::string raw = ValueToString(legacy);
    BOOST_REQUIRE(!raw.empty());
    BOOST_REQUIRE_EQUAL(raw.back(), '\0');
    raw.pop_back();

    // Deserialize into a pre-dirtied Entry to verify both EOF-free loading and
    // clean reset of peg fields when peg_flag is absent.
    CMPSPInfo::Entry loaded;
    loaded.peg_flag = true;
    loaded.peg_mode = PEG_MODE_PHASE_B;
    loaded.bond_property = 99;
    loaded.bond_total = 777777;
    loaded.oracles = {"1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh"};

    BOOST_CHECK(StringToValue(raw, loaded));
    BOOST_CHECK(!loaded.peg_flag);
    BOOST_CHECK_EQUAL(loaded.peg_mode, 0u);
    BOOST_CHECK_EQUAL(loaded.bond_property, 0u);
    BOOST_CHECK_EQUAL(loaded.bond_total, 0);
    BOOST_CHECK(loaded.oracles.empty());
    BOOST_CHECK_EQUAL(loaded.issuer, legacy.issuer);
    BOOST_CHECK_EQUAL(loaded.name, legacy.name);
    BOOST_CHECK_EQUAL(loaded.category, legacy.category);
    BOOST_CHECK_EQUAL(loaded.num_tokens, legacy.num_tokens);
    BOOST_CHECK(loaded.manual);

    // Verify full round-trip for a peg_flag=true Entry as well.
    CMPSPInfo::Entry pegged;
    pegged.issuer = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
    pegged.prop_type = MSC_PROPERTY_TYPE_DIVISIBLE;
    pegged.name = "PegUSD";
    pegged.manual = true;
    pegged.peg_flag = true;
    pegged.peg_creation_block = 500;
    pegged.peg_mode = PEG_MODE_PHASE_B;
    pegged.bond_property = 1;
    pegged.coverage_buffer_bps = 12000;
    pegged.epoch_blocks = 6;
    pegged.min_redeem = 1000;
    pegged.withdraw_delay_blocks = 144;
    pegged.bond_total = 500000000;
    pegged.last_price = 6500000000000ULL;
    pegged.oracle_threshold = 2;
    pegged.oracles = {"1oracleA", "1oracleB", "1oracleC"};

    CMPSPInfo::Entry peggedOut;
    BOOST_CHECK(StringToValue(ValueToString(pegged), peggedOut));
    BOOST_CHECK(peggedOut.peg_flag);
    BOOST_CHECK_EQUAL(peggedOut.peg_creation_block, 500);
    BOOST_CHECK_EQUAL(peggedOut.peg_mode, PEG_MODE_PHASE_B);
    BOOST_CHECK_EQUAL(peggedOut.bond_property, 1u);
    BOOST_CHECK_EQUAL(peggedOut.bond_total, 500000000);
    BOOST_CHECK_EQUAL(peggedOut.last_price, 6500000000000ULL);
    BOOST_CHECK_EQUAL(peggedOut.oracle_threshold, 2u);
    BOOST_CHECK(peggedOut.oracles == pegged.oracles);
}

BOOST_AUTO_TEST_CASE(peg_feature_inactive_on_signet_and_derived_params)
{
    constexpr int kNever = std::numeric_limits<int>::max();
    BOOST_CHECK_EQUAL(ConsensusParams("main").PEGGED_FEATURE_BLOCK, kNever);
    BOOST_CHECK_EQUAL(ConsensusParams("test").PEGGED_FEATURE_BLOCK, kNever);
    BOOST_CHECK_EQUAL(ConsensusParams("signet").PEGGED_FEATURE_BLOCK, kNever);
    BOOST_CHECK_EQUAL(ConsensusParams("regtest").PEGGED_FEATURE_BLOCK, kNever);

    // Derived CConsensusParams classes that do not explicitly assign PEGGED_FEATURE_BLOCK
    // (such as CSigNetConsensusParams in PR #89) MUST inherit NEVER_ACTIVATED_BLOCK, not 0.
    struct MockDerivedConsensusParams : public CConsensusParams {};
    MockDerivedConsensusParams derived;
    BOOST_CHECK_EQUAL(derived.PEGGED_FEATURE_BLOCK, kNever);
}

BOOST_AUTO_TEST_CASE(createpayload_issuance_pegged_phase_a_and_b_roundtrip)
{
    const int oldPegBlock = ConsensusParams().PEGGED_FEATURE_BLOCK;
    struct RestorePegBlock {
        int oldVal;
        ~RestorePegBlock() { MutableConsensusParams().PEGGED_FEATURE_BLOCK = oldVal; }
    } restore{oldPegBlock};
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 100;

    uint256 txid;
    txid.SetNull();

    // Phase A roundtrip
    auto pA = CreatePayload_IssuancePegged(
        OMNI_PROPERTY_MSC,
        MSC_PROPERTY_TYPE_DIVISIBLE,
        0,
        "Finance",
        "InKind",
        "BondedOMNI",
        "https://mastercoin.org",
        "Phase A",
        PEG_MODE_PHASE_A,
        1,
        2,
        1,
        0,
        6,
        100000,
        144,
        0,
        {});
    CMPTransaction txA;
    txA.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
            pA.data(), static_cast<unsigned int>(pA.size()), OMNI_CLASS_C, 0);
    BOOST_REQUIRE(txA.interpret_Transaction());
    BOOST_CHECK(txA.isPegFlagged());
    BOOST_CHECK_EQUAL(txA.getPegMode(), PEG_MODE_PHASE_A);
    BOOST_CHECK_EQUAL(txA.getPegBondProperty(), 1u);
    BOOST_CHECK_EQUAL(txA.getPegRatioNum(), 2u);
    BOOST_CHECK_EQUAL(txA.getPegRatioDen(), 1u);
    BOOST_CHECK_EQUAL(txA.getPegEpochBlocks(), 6u);
    BOOST_CHECK_EQUAL(txA.getPegMinRedeem(), 100000u);
    BOOST_CHECK_EQUAL(txA.getPegWithdrawDelayBlocks(), 144u);
    BOOST_CHECK(txA.getPegOracles().empty());

    // Phase B roundtrip
    std::vector<std::string> oracles = {
        "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
        "1BitcoinEaterAddressDontSendf59kuE",
    };
    auto pB = CreatePayload_IssuancePegged(
        OMNI_PROPERTY_MSC,
        MSC_PROPERTY_TYPE_DIVISIBLE,
        0,
        "Finance",
        "USDParity",
        "MasterUSD",
        "https://mastercoin.org",
        "Phase B",
        PEG_MODE_PHASE_B,
        1,
        0,
        0,
        12000,
        6,
        500000,
        144,
        2,
        oracles);
    CMPTransaction txB;
    txB.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
            pB.data(), static_cast<unsigned int>(pB.size()), OMNI_CLASS_C, 0);
    BOOST_REQUIRE(txB.interpret_Transaction());
    BOOST_CHECK(txB.isPegFlagged());
    BOOST_CHECK_EQUAL(txB.getPegMode(), PEG_MODE_PHASE_B);
    BOOST_CHECK_EQUAL(txB.getPegCoverageBufferBps(), 12000u);
    BOOST_CHECK_EQUAL(txB.getPegOracleThreshold(), 2u);
    BOOST_CHECK(txB.getPegOracles() == oracles);
}

BOOST_AUTO_TEST_CASE(redteam_parser_bounds_and_oracle_sanitation)
{
    MutableConsensusParams().PEGGED_FEATURE_BLOCK = 100;
    uint256 txid;
    txid.SetNull();
    const uint64_t overInt64 = static_cast<uint64_t>(MAX_INT_8_BYTES) + 1ULL;

    // Type 61 must reject price > INT64_MAX and backed_supply > INT64_MAX (§6.1 rule 1)
    {
        auto p = CreatePayload_PriceAttestation(42, overInt64, 0);
        CMPTransaction tx;
        tx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
               p.data(), static_cast<unsigned int>(p.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx.interpret_Transaction());
    }
    {
        auto p = CreatePayload_PriceAttestation(42, 100000000ULL, overInt64);
        CMPTransaction tx;
        tx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
               p.data(), static_cast<unsigned int>(p.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx.interpret_Transaction());
    }

    // Type 54 Phase A must reject ratio_num or ratio_den > INT64_MAX
    {
        auto p = CreatePayload_IssuancePegged(
            OMNI_PROPERTY_MSC, MSC_PROPERTY_TYPE_DIVISIBLE, 0,
            "Cat", "Sub", "BadRatio", "", "",
            PEG_MODE_PHASE_A, 1, overInt64, 1, 0, 6, 100000, 144, 0, {});
        CMPTransaction tx;
        tx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
               p.data(), static_cast<unsigned int>(p.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx.interpret_Transaction());
    }

    // Type 54 and Type 62 must reject duplicate oracle addresses and delimiter/control chars
    {
        std::vector<std::string> dupOracles = {
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
        };
        auto p54 = CreatePayload_IssuancePegged(
            OMNI_PROPERTY_MSC, MSC_PROPERTY_TYPE_DIVISIBLE, 0,
            "Cat", "Sub", "DupOracle", "", "",
            PEG_MODE_PHASE_B, 1, 0, 0, 12000, 6, 100000, 144, 2, dupOracles);
        CMPTransaction tx54;
        tx54.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
                 p54.data(), static_cast<unsigned int>(p54.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx54.interpret_Transaction());

        auto p62 = CreatePayload_OracleSetUpdate(42, 2, dupOracles);
        CMPTransaction tx62;
        tx62.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
                 p62.data(), static_cast<unsigned int>(p62.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx62.interpret_Transaction());
    }
    {
        std::vector<std::string> badOracles = {"1oracle,injected\nB,1,evil,999"};
        auto p62 = CreatePayload_OracleSetUpdate(42, 1, badOracles);
        CMPTransaction tx62;
        tx62.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "", 0, txid, 150, 0,
                 p62.data(), static_cast<unsigned int>(p62.size()), OMNI_CLASS_C, 0);
        BOOST_CHECK(!tx62.interpret_Transaction());
    }
}

BOOST_AUTO_TEST_SUITE_END()
