// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <omnicore/createpayload.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/tally.h>
#include <omnicore/tx.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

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

BOOST_AUTO_TEST_SUITE_END()
