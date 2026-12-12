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

BOOST_AUTO_TEST_SUITE_END()
