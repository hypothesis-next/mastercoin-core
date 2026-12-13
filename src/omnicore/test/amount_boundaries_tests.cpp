// Boundary tests for the uint64_t token-amount fields of CMPTransaction
// (OmniLayer issue #19: amounts are parsed from 8-byte payload fields and
// stored as uint64_t, while balances are int64_t).
//
// These tests pin the behaviour of the payload parsing layer for the
// boundary amounts 0, INT64_MAX (== MAX_INT_8_BYTES) and INT64_MAX + 1:
// the parsing layer preserves the full uint64_t width of every amount
// field verbatim, and range rejection against MAX_INT_8_BYTES is the job
// of the logicMath_* handlers (see the audit comment in tx.h). If a
// future, consensus-gated change adds range rejection for the fields
// that are currently unchecked (TradeOffer amount_desired/min_fee and
// the SendToMany per-output amounts), the affected cases below must be
// updated deliberately.

#include <omnicore/createpayload.h>
#include <omnicore/omnicore.h>
#include <omnicore/sp.h>
#include <omnicore/tx.h>

#include <test/util/setup_common.h>

#include <stdint.h>
#include <limits>
#include <tuple>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_amount_boundaries_tests, BasicTestingSetup)

//! Largest amount that passes the MAX_INT_8_BYTES range checks (INT64_MAX).
static const uint64_t MAX_AMOUNT = MAX_INT_8_BYTES;
//! Smallest uint64_t amount that wraps negative when cast to int64_t.
static const uint64_t OVER_MAX_AMOUNT = MAX_AMOUNT + 1;

/** Parses a payload into a CMPTransaction via the payload parsing layer. */
static CMPTransaction ParsePayload(std::vector<unsigned char> payload)
{
    CMPTransaction tx;
    tx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            0, uint256(), 0, 0, payload.data(), payload.size(), 0, 0);
    BOOST_REQUIRE(tx.interpret_Transaction());
    return tx;
}

BOOST_AUTO_TEST_CASE(simple_send_amount_boundaries)
{
    const uint64_t amounts[] = {0, MAX_AMOUNT, OVER_MAX_AMOUNT, std::numeric_limits<uint64_t>::max()};
    for (uint64_t amount : amounts) {
        std::vector<unsigned char> payload = CreatePayload_SimpleSend(1, amount);
        // The serialized width never changes with the amount:
        BOOST_CHECK_EQUAL(payload.size(), 16);
        CMPTransaction tx = ParsePayload(payload);
        BOOST_CHECK_EQUAL(tx.getAmount(), amount);
        // The signed use in logicMath_SimpleSend is a plain (int64_t)
        // cast of this value: it is value-preserving exactly up to
        // MAX_INT_8_BYTES, which is why the range check there matters:
        if (amount <= MAX_AMOUNT) {
            BOOST_CHECK(static_cast<int64_t>(amount) >= 0);
        } else {
            BOOST_CHECK(static_cast<int64_t>(amount) < 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(dex_sell_desired_and_fee_boundaries)
{
    const uint64_t amounts[] = {0, MAX_AMOUNT, OVER_MAX_AMOUNT};
    for (uint64_t amount : amounts) {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            1,       // property: MSC
            100,     // amount for sale
            amount,  // amount desired
            10,      // payment window
            amount,  // minimum fee
            1);      // sub-action: new offer
        CMPTransaction tx = ParsePayload(payload);
        BOOST_CHECK_EQUAL(tx.getAmount(), 100);
        // KNOWN HAZARD (see tx.h): amount_desired and min_fee are not
        // range-checked anywhere; values above INT64_MAX are preserved
        // verbatim here and wrap negative in DEx_offerCreate/Update.
        BOOST_CHECK_EQUAL(tx.getAmountDesired(), amount);
        BOOST_CHECK_EQUAL(tx.getMinFee(), amount);
    }
}

BOOST_AUTO_TEST_CASE(metadex_trade_desired_boundaries)
{
    const uint64_t amounts[] = {0, MAX_AMOUNT, OVER_MAX_AMOUNT};
    for (uint64_t amount : amounts) {
        std::vector<unsigned char> payload = CreatePayload_MetaDExTrade(1, 100, 2, amount);
        CMPTransaction tx = ParsePayload(payload);
        BOOST_CHECK_EQUAL(tx.getAmount(), 100);
        BOOST_CHECK_EQUAL(tx.getNewAmount(), 100);
        BOOST_CHECK_EQUAL(tx.getDesiredValue(), amount);
    }
}

BOOST_AUTO_TEST_CASE(send_to_many_amount_boundaries)
{
    {
        std::vector<std::tuple<uint8_t, uint64_t>> outputs;
        outputs.push_back(std::make_tuple(2, MAX_AMOUNT));
        outputs.push_back(std::make_tuple(3, 0));
        CMPTransaction tx = ParsePayload(CreatePayload_SendToMany(1, outputs));
        BOOST_CHECK(tx.getStmOutputValues() == outputs);
        BOOST_CHECK_EQUAL(tx.getAmount(), MAX_AMOUNT);
    }
    {
        // KNOWN HAZARD (see tx.h): a per-output amount above INT64_MAX
        // is preserved verbatim at this layer.
        std::vector<std::tuple<uint8_t, uint64_t>> outputs;
        outputs.push_back(std::make_tuple(2, OVER_MAX_AMOUNT));
        CMPTransaction tx = ParsePayload(CreatePayload_SendToMany(1, outputs));
        BOOST_CHECK(tx.getStmOutputValues() == outputs);
        BOOST_CHECK_EQUAL(tx.getAmount(), OVER_MAX_AMOUNT);
    }
    {
        // Overflow saturates to OVER_MAX_AMOUNT (MAX_INT_8_BYTES + 1) instead of
        // wrapping modulo 2^64 back into a valid range.
        std::vector<std::tuple<uint8_t, uint64_t>> outputs;
        outputs.push_back(std::make_tuple(2, std::numeric_limits<uint64_t>::max()));
        outputs.push_back(std::make_tuple(3, 1));
        CMPTransaction tx = ParsePayload(CreatePayload_SendToMany(1, outputs));
        BOOST_CHECK(tx.getStmOutputValues() == outputs);
        BOOST_CHECK_EQUAL(tx.getAmount(), OVER_MAX_AMOUNT);
    }
}

BOOST_AUTO_TEST_CASE(send_nonfungible_range_boundaries)
{
    const uint64_t ranges[][2] = {{1, MAX_AMOUNT}, {OVER_MAX_AMOUNT, OVER_MAX_AMOUNT}};
    for (const auto& range : ranges) {
        std::vector<unsigned char> payload = CreatePayload_SendNonFungible(1, range[0], range[1]);
        CMPTransaction tx = ParsePayload(payload);
        BOOST_CHECK_EQUAL(tx.getNonFungibleTokenStart(), range[0]);
        BOOST_CHECK_EQUAL(tx.getNonFungibleTokenEnd(), range[1]);
    }
}

BOOST_AUTO_TEST_CASE(create_property_and_oversized_packet_string_bounds)
{
    // 1. Unterminated 8,000-byte payloads (exceeding sizeof(pkt) == 7,906) for
    //    CreatePropertyFixed (50), CreatePropertyVariable (51), and
    //    CreatePropertyManaged (54) must reject cleanly without reading past pkt.
    for (uint16_t tx_type : {uint16_t{50}, uint16_t{51}, uint16_t{54}}) {
        std::vector<unsigned char> unterm(8000, 'A');
        unterm[0] = 0x00;
        unterm[1] = 0x00;
        unterm[2] = static_cast<unsigned char>((tx_type >> 8) & 0xFF);
        unterm[3] = static_cast<unsigned char>(tx_type & 0xFF);
        unterm[4] = 0x01; // ecosystem
        unterm[5] = 0x00;
        unterm[6] = 0x02; // divisible

        CMPTransaction tx;
        tx.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
               0, uint256(), 0, 0, unterm.data(), static_cast<unsigned int>(unterm.size()), 3, 0);
        BOOST_CHECK_EQUAL(tx.getPayloadSize(), MAX_PACKETS * PACKET_SIZE);
        BOOST_CHECK(!tx.interpret_Transaction());
    }

    // 2. Oversized 8,000-byte GrantTokens (55), NonFungibleData (201), and Alert (65535)
    //    without embedded NUL bytes must remain NUL-terminated at pkt[MAX_PACKETS * PACKET_SIZE],
    //    and reusing the same CMPTransaction across Set() calls must not leak stale tail bytes.
    {
        std::vector<unsigned char> grant_big(8000, 'X');
        grant_big[0] = 0x00;
        grant_big[1] = 0x00;
        grant_big[2] = 0x00;
        grant_big[3] = 55; // MSC_TYPE_GRANT_PROPERTY_TOKENS
        grant_big[4] = 0x00;
        grant_big[5] = 0x00;
        grant_big[6] = 0x00;
        grant_big[7] = 0x03;

        CMPTransaction reused;
        reused.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
                   0, uint256(), 0, 0, grant_big.data(), static_cast<unsigned int>(grant_big.size()), 3, 0);
        BOOST_CHECK(reused.interpret_Transaction());
        BOOST_CHECK_EQUAL(reused.getNonFungibleData().size(), SP_STRING_FIELD_LEN - 1);

        // Reuse without SetNull() before interpret_Transaction(): 16-byte GrantTokens with
        // empty memo must NOT read stale 'X' bytes from pkt[16..7905].
        std::vector<unsigned char> grant_small(16, 0x00);
        grant_small[3] = 55;
        grant_small[7] = 0x03;
        grant_small[15] = 0x01;
        CMPTransaction clean_reuse;
        clean_reuse.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
                        0, uint256(), 0, 0, grant_big.data(), static_cast<unsigned int>(grant_big.size()), 3, 0);
        clean_reuse.Set("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P", "1Po1oWkD2LmodfkBYiAktwh76vkF93LKnh",
                        0, uint256(), 0, 0, grant_small.data(), static_cast<unsigned int>(grant_small.size()), 3, 0);
        BOOST_CHECK(clean_reuse.interpret_Transaction());
        BOOST_CHECK(clean_reuse.getNonFungibleData().empty());
    }

    // 3. Read-only SP helpers must not crash when pDbSpInfo is null (unit/fuzz mode).
    if (!pDbSpInfo) {
        BOOST_CHECK(!IsPropertyIdValid(1));
        BOOST_CHECK(isPropertyDivisible(1));
        BOOST_CHECK_EQUAL(getPropertyName(1), "Property Name Not Found");
    }

    // 4. Valid 5-string CreatePropertyFixed / Variable / Managed payloads still parse identically.
    {
        auto fixed_pkt = CreatePayload_IssuanceFixed(1, 2, 0, "Cat", "Sub", "Name", "https://msc.dev", "Data", 100000000);
        CMPTransaction tx_fixed = ParsePayload(fixed_pkt);
        BOOST_CHECK_EQUAL(tx_fixed.getSPName(), "Name");
        BOOST_CHECK_EQUAL(tx_fixed.getAmount(), 100000000ULL);

        auto var_pkt = CreatePayload_IssuanceVariable(1, 2, 0, "Cat", "Sub", "VarName", "https://msc.dev", "Data", 1, 100, 1800000000ULL, 10, 5);
        CMPTransaction tx_var = ParsePayload(var_pkt);
        BOOST_CHECK_EQUAL(tx_var.getSPName(), "VarName");
        BOOST_CHECK_EQUAL(tx_var.getEarlyBirdBonus(), 10);
        BOOST_CHECK_EQUAL(tx_var.getIssuerBonus(), 5);

        auto mgd_pkt = CreatePayload_IssuanceManaged(1, 2, 0, "Cat", "Sub", "MgdName", "https://msc.dev", "Data");
        CMPTransaction tx_mgd = ParsePayload(mgd_pkt);
        BOOST_CHECK_EQUAL(tx_mgd.getSPName(), "MgdName");
    }
}

BOOST_AUTO_TEST_SUITE_END()
