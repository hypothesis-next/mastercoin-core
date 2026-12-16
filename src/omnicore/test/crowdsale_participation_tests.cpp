#include <omnicore/sp.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <stdint.h>
#include <limits>
#include <utility>

BOOST_FIXTURE_TEST_SUITE(omnicore_crowdsale_participation_tests, BasicTestingSetup)

namespace {
// Small wrapper around calculateFundraiser to keep the edge-case tests
// readable. All parameters map 1:1 to the consensus function.
struct FundraiserResult {
    int64_t userTokens;
    int64_t issuerTokens;
    bool closed;
};

FundraiserResult runFundraiser(bool inflateAmount, int64_t amountInvested,
        uint8_t earlyBirdBonus, int64_t deadline, int64_t timestamp,
        int64_t amountPerUnit, uint8_t issuerBonus, int64_t totalTokens)
{
    std::pair<int64_t, int64_t> tokensCreated;
    bool fClosed = false;
    mastercore::calculateFundraiser(inflateAmount, amountInvested,
            earlyBirdBonus, deadline, timestamp, amountPerUnit, issuerBonus,
            totalTokens, tokensCreated, fClosed);
    FundraiserResult result{tokensCreated.first, tokensCreated.second, fClosed};
    return result;
}
} // namespace

BOOST_AUTO_TEST_CASE(overpayment_close)
{
    //
    // txid: eda3d2bbb8125397f4d4909ea25d845dc451e8a3206035bf0d736bb3ece5d758
    //
    // http://builder.bitwatch.co/?version=1&type=51&ecosystem=2&property_type=2&
    // currency_identifier=0&text=436f696e436f696e00&text=436f696e436f696e00&
    // text=43726f7764436f696e00&text=687474703a2f2f616c6c746865636f696e2e757300&
    // text=69646b00&currency_identifier=2&number_of_coins=3133700000000&
    // timestamp=1407064860000&percentage=6&percentage=10
    // 
    int64_t amountPerUnitInvested = 3133700000000LL;
    int64_t deadline = 1407064860000LL;
    uint8_t earlyBirdBonus = 6;
    uint8_t issuerBonus = 10;

    //
    // txid: 8fbd96005aba5671daf8288f89df8026a7ce4782a0bb411937537933956b827b
    //
    int64_t timestamp = 1407877014LL;
    int64_t amountInvested = 3000000000LL;

    int64_t totalTokens = 0;
    std::pair<int64_t, int64_t> tokensCreated;
    bool fClosed = false;

    mastercore::calculateFundraiser(true, amountInvested, earlyBirdBonus, deadline,
            timestamp, amountPerUnitInvested, issuerBonus, totalTokens,
            tokensCreated, fClosed);

    BOOST_CHECK(fClosed);
    BOOST_CHECK_EQUAL(8384883669867978007LL, tokensCreated.first); // user
    BOOST_CHECK_EQUAL(838488366986797800LL, tokensCreated.second); // issuer
}

BOOST_AUTO_TEST_CASE(max_limits)
{
    int64_t amountPerUnitInvested = std::numeric_limits<int64_t>::max();
    int64_t deadline = std::numeric_limits<int64_t>::max();
    uint8_t earlyBirdBonus = std::numeric_limits<uint8_t>::max();
    uint8_t issuerBonus = std::numeric_limits<uint8_t>::max();

    int64_t timestamp = 0;
    int64_t amountInvested = std::numeric_limits<int64_t>::max();

    int64_t totalTokens = std::numeric_limits<int64_t>::max() - 1LL;
    std::pair<int64_t, int64_t> tokensCreated;
    bool fClosed = false;

    mastercore::calculateFundraiser(true, amountInvested, earlyBirdBonus, deadline,
            timestamp, amountPerUnitInvested, issuerBonus, totalTokens,
            tokensCreated, fClosed);

    BOOST_CHECK(fClosed);
    BOOST_CHECK_EQUAL(1, tokensCreated.first);  // user
    BOOST_CHECK_EQUAL(0, tokensCreated.second); // issuer
}

BOOST_AUTO_TEST_CASE(negative_time)
{
    int64_t amountPerUnitInvested = 50;
    int64_t deadline = 500000000;
    uint8_t earlyBirdBonus = 255;
    uint8_t issuerBonus = 19;

    int64_t timestamp = 500007119;
    int64_t amountInvested = 1000000000L;

    int64_t totalTokens = 0;
    std::pair<int64_t, int64_t> tokensCreated;
    bool fClosed = false;

    mastercore::calculateFundraiser(false, amountInvested, earlyBirdBonus, deadline,
            timestamp, amountPerUnitInvested, issuerBonus, totalTokens,
            tokensCreated, fClosed);

    BOOST_CHECK(!fClosed);
    BOOST_CHECK_EQUAL(500, tokensCreated.first); // user
    BOOST_CHECK_EQUAL(95, tokensCreated.second); // issuer
}

BOOST_AUTO_TEST_CASE(zero_participation)
{
    // Investing nothing credits nothing and never closes the crowdsale,
    // for divisible (inflateAmount=false) and indivisible (true) alike.
    const int64_t deadline = 1000000;
    const int64_t timestamp = 900000; // before deadline: bonus would apply
    const int64_t amountPerUnit = 100;
    const uint8_t earlyBirdBonus = 10;
    const uint8_t issuerBonus = 10;

    FundraiserResult divisible = runFundraiser(false, 0, earlyBirdBonus,
            deadline, timestamp, amountPerUnit, issuerBonus, 0);
    BOOST_CHECK(!divisible.closed);
    BOOST_CHECK_EQUAL(0, divisible.userTokens);
    BOOST_CHECK_EQUAL(0, divisible.issuerTokens);

    FundraiserResult indivisible = runFundraiser(true, 0, earlyBirdBonus,
            deadline, timestamp, amountPerUnit, issuerBonus, 0);
    BOOST_CHECK(!indivisible.closed);
    BOOST_CHECK_EQUAL(0, indivisible.userTokens);
    BOOST_CHECK_EQUAL(0, indivisible.issuerTokens);

    // Zero participation at the token cap still leaves the crowdsale open:
    // newTotal == max_int64 is not an overflow (only > max_int64 closes).
    FundraiserResult atCap = runFundraiser(false, 0, earlyBirdBonus,
            deadline, timestamp, amountPerUnit, issuerBonus,
            std::numeric_limits<int64_t>::max());
    BOOST_CHECK(!atCap.closed);
    BOOST_CHECK_EQUAL(0, atCap.userTokens);
    BOOST_CHECK_EQUAL(0, atCap.issuerTokens);
}

BOOST_AUTO_TEST_CASE(dust_below_minimum_yields_nothing)
{
    // With 1 token per whole unit invested and no early-bird bonus,
    // anything below one full unit (100000000 base units) truncates to
    // zero for both user and issuer.
    const int64_t deadline = 1000000;
    const uint8_t issuerBonus = 50;

    FundraiserResult oneSatoshi = runFundraiser(false, 1, 0,
            deadline, deadline, 1, issuerBonus, 0);
    BOOST_CHECK(!oneSatoshi.closed);
    BOOST_CHECK_EQUAL(0, oneSatoshi.userTokens);
    BOOST_CHECK_EQUAL(0, oneSatoshi.issuerTokens);

    FundraiserResult justBelowOneUnit = runFundraiser(false, 99999999LL, 0,
            deadline, deadline, 1, issuerBonus, 0);
    BOOST_CHECK(!justBelowOneUnit.closed);
    BOOST_CHECK_EQUAL(0, justBelowOneUnit.userTokens);
    BOOST_CHECK_EQUAL(0, justBelowOneUnit.issuerTokens);

    // Exactly one unit is the smallest investment that mints anything.
    // The single user token yields no issuer bonus (50% of 1 truncates).
    FundraiserResult oneUnit = runFundraiser(false, 100000000LL, 0,
            deadline, deadline, 1, issuerBonus, 0);
    BOOST_CHECK(!oneUnit.closed);
    BOOST_CHECK_EQUAL(1, oneUnit.userTokens);
    BOOST_CHECK_EQUAL(0, oneUnit.issuerTokens);

    // Dust stays dust even with the maximum early-bird bonus (255 %/week,
    // four full weeks remaining): the bonus cannot lift 1 base unit to a
    // whole token.
    const int64_t earlyDeadline = 1000000 + 4 * 604800;
    FundraiserResult dustWithBonus = runFundraiser(false, 1, 255,
            earlyDeadline, 1000000, 1, issuerBonus, 0);
    BOOST_CHECK(!dustWithBonus.closed);
    BOOST_CHECK_EQUAL(0, dustWithBonus.userTokens);
    BOOST_CHECK_EQUAL(0, dustWithBonus.issuerTokens);
}

BOOST_AUTO_TEST_CASE(deadline_boundary)
{
    // Crowdsale expiry (blockTime > deadline drops the crowdsale in
    // eraseExpiredCrowdsale) is enforced outside calculateFundraiser; here
    // we pin the bonus math on both sides of the deadline. With a bonus
    // of 100 % per week, one week left doubles the base rate of 100.
    const int64_t deadline = 2000000;
    const int64_t oneUnit = 100000000LL;
    const int64_t amountPerUnit = 100;
    const uint8_t earlyBirdBonus = 100;

    FundraiserResult weekLeft = runFundraiser(false, oneUnit, earlyBirdBonus,
            deadline, deadline - 604800, amountPerUnit, 0, 0);
    BOOST_CHECK(!weekLeft.closed);
    BOOST_CHECK_EQUAL(200, weekLeft.userTokens);
    BOOST_CHECK_EQUAL(0, weekLeft.issuerTokens);

    // Fractional weeks count pro-rata: half a week left gives 1.5x.
    FundraiserResult halfWeekLeft = runFundraiser(false, oneUnit,
            earlyBirdBonus, deadline, deadline - 302400, amountPerUnit, 0, 0);
    BOOST_CHECK(!halfWeekLeft.closed);
    BOOST_CHECK_EQUAL(150, halfWeekLeft.userTokens);
    BOOST_CHECK_EQUAL(0, halfWeekLeft.issuerTokens);

    // One second of bonus is real bonus time (currentSecs < deadline takes
    // the bonus branch) but truncates away at this scale: still 100.
    FundraiserResult oneSecondLeft = runFundraiser(false, oneUnit,
            earlyBirdBonus, deadline, deadline - 1, amountPerUnit, 0, 0);
    BOOST_CHECK(!oneSecondLeft.closed);
    BOOST_CHECK_EQUAL(100, oneSecondLeft.userTokens);
    BOOST_CHECK_EQUAL(0, oneSecondLeft.issuerTokens);

    // At the deadline the bonus is exactly zero: base rate.
    FundraiserResult atDeadline = runFundraiser(false, oneUnit,
            earlyBirdBonus, deadline, deadline, amountPerUnit, 0, 0);
    BOOST_CHECK(!atDeadline.closed);
    BOOST_CHECK_EQUAL(100, atDeadline.userTokens);
    BOOST_CHECK_EQUAL(0, atDeadline.issuerTokens);

    // Past the deadline the math is identical to at-deadline (base rate);
    // live crowdsales never get here because eraseExpiredCrowdsale has
    // already removed them.
    FundraiserResult pastDeadline = runFundraiser(false, oneUnit,
            earlyBirdBonus, deadline, deadline + 1, amountPerUnit, 0, 0);
    BOOST_CHECK(!pastDeadline.closed);
    BOOST_CHECK_EQUAL(100, pastDeadline.userTokens);
    BOOST_CHECK_EQUAL(0, pastDeadline.issuerTokens);
}

BOOST_AUTO_TEST_CASE(issuer_bonus_rounding_divisible)
{
    // The issuer bonus is userTokens * issuerPerc / 100, truncated at
    // every step: fractional tokens are lost, never rounded up.
    const int64_t deadline = 1000000;

    // 10 % of 99 user tokens = 9.9 -> 9.
    FundraiserResult truncated = runFundraiser(false, 9900000000LL, 0,
            deadline, deadline, 1, 10, 0);
    BOOST_CHECK(!truncated.closed);
    BOOST_CHECK_EQUAL(99, truncated.userTokens);
    BOOST_CHECK_EQUAL(9, truncated.issuerTokens);

    // 50 % of a single user token = 0.5 -> 0: the issuer gets nothing.
    FundraiserResult roundsToZero = runFundraiser(false, 100000000LL, 0,
            deadline, deadline, 1, 50, 0);
    BOOST_CHECK(!roundsToZero.closed);
    BOOST_CHECK_EQUAL(1, roundsToZero.userTokens);
    BOOST_CHECK_EQUAL(0, roundsToZero.issuerTokens);

    // A zero issuer percentage always yields zero issuer tokens.
    FundraiserResult noBonus = runFundraiser(false, 9900000000LL, 0,
            deadline, deadline, 1, 0, 0);
    BOOST_CHECK(!noBonus.closed);
    BOOST_CHECK_EQUAL(99, noBonus.userTokens);
    BOOST_CHECK_EQUAL(0, noBonus.issuerTokens);

    // 50 % of 199 user tokens = 99.5 -> 99.
    FundraiserResult half = runFundraiser(false, 19900000000LL, 0,
            deadline, deadline, 1, 50, 0);
    BOOST_CHECK(!half.closed);
    BOOST_CHECK_EQUAL(199, half.userTokens);
    BOOST_CHECK_EQUAL(99, half.issuerTokens);
}

BOOST_AUTO_TEST_CASE(issuer_bonus_rounding_indivisible)
{
    // Indivisible investments are inflated by 1e8 before the same math,
    // so 99 indivisible units behave exactly like 9900000000 base units
    // of a divisible investment, including issuer-bonus truncation.
    const int64_t deadline = 1000000;

    FundraiserResult indivisible = runFundraiser(true, 99, 0,
            deadline, deadline, 1, 10, 0);
    BOOST_CHECK(!indivisible.closed);
    BOOST_CHECK_EQUAL(99, indivisible.userTokens);
    BOOST_CHECK_EQUAL(9, indivisible.issuerTokens);

    FundraiserResult divisible = runFundraiser(false, 9900000000LL, 0,
            deadline, deadline, 1, 10, 0);
    BOOST_CHECK_EQUAL(divisible.userTokens, indivisible.userTokens);
    BOOST_CHECK_EQUAL(divisible.issuerTokens, indivisible.issuerTokens);

    // One indivisible unit mints one token; 50 % of 1 truncates to zero
    // issuer tokens, mirroring the divisible dust-threshold case.
    FundraiserResult singleUnit = runFundraiser(true, 1, 0,
            deadline, deadline, 1, 50, 0);
    BOOST_CHECK(!singleUnit.closed);
    BOOST_CHECK_EQUAL(1, singleUnit.userTokens);
    BOOST_CHECK_EQUAL(0, singleUnit.issuerTokens);
}

BOOST_AUTO_TEST_CASE(early_bird_zero_and_expired)
{
    // A zero early-bird rate pays the base rate no matter how much time
    // is left, and the maximum rate pays the base rate once no time is
    // left: both collapse to the same 100 tokens here.
    const int64_t oneUnit = 100000000LL;

    FundraiserResult zeroRate = runFundraiser(false, oneUnit, 0,
            1000000 + 10 * 604800, 1000000, 100, 0, 0);
    BOOST_CHECK(!zeroRate.closed);
    BOOST_CHECK_EQUAL(100, zeroRate.userTokens);
    BOOST_CHECK_EQUAL(0, zeroRate.issuerTokens);

    FundraiserResult maxRateExpired = runFundraiser(false, oneUnit, 255,
            2000000, 2000000, 100, 0, 0);
    BOOST_CHECK(!maxRateExpired.closed);
    BOOST_CHECK_EQUAL(100, maxRateExpired.userTokens);
    BOOST_CHECK_EQUAL(0, maxRateExpired.issuerTokens);
}

BOOST_AUTO_TEST_CASE(near_max_without_close)
{
    // Only strictly exceeding max_int64 closes the crowdsale: landing
    // just below, or exactly on, the cap leaves it open.
    const int64_t maxTokens = std::numeric_limits<int64_t>::max();
    const int64_t deadline = 1000000;

    FundraiserResult belowCap = runFundraiser(false, 100000000LL, 0,
            deadline, deadline, 500, 0, maxTokens - 1000);
    BOOST_CHECK(!belowCap.closed);
    BOOST_CHECK_EQUAL(500, belowCap.userTokens);
    BOOST_CHECK_EQUAL(0, belowCap.issuerTokens);

    FundraiserResult exactlyAtCap = runFundraiser(false, 100000000LL, 0,
            deadline, deadline, 500, 0, maxTokens - 500);
    BOOST_CHECK(!exactlyAtCap.closed);
    BOOST_CHECK_EQUAL(500, exactlyAtCap.userTokens);
    BOOST_CHECK_EQUAL(0, exactlyAtCap.issuerTokens);
}

BOOST_AUTO_TEST_CASE(max_close_prorates_user_and_issuer)
{
    // A purchase that would push the total over max_int64 closes the
    // crowdsale and splits the remaining capacity (500 tokens) between
    // user and issuer in proportion to their unclipped amounts
    // (1000 user + 100 issuer = 1100): issuer gets 100*500/1100 = 45
    // (truncated) and the user gets the remainder, 455.
    const int64_t maxTokens = std::numeric_limits<int64_t>::max();
    const int64_t deadline = 1000000;

    FundraiserResult prorated = runFundraiser(false, 100000000LL, 0,
            deadline, deadline, 1000, 10, maxTokens - 500);
    BOOST_CHECK(prorated.closed);
    BOOST_CHECK_EQUAL(455, prorated.userTokens);
    BOOST_CHECK_EQUAL(45, prorated.issuerTokens);
}

BOOST_AUTO_TEST_CASE(int64_limit_amounts)
{
    // max_int64 base units at 1 token per unit truncate to
    // max_int64 / 1e8 = 92233720368 tokens (remainder 54775807 lost).
    // A 100 % issuer bonus doubles the credit without overflowing.
    const int64_t maxTokens = std::numeric_limits<int64_t>::max();
    const int64_t deadline = 1000000;

    FundraiserResult maxInvested = runFundraiser(false, maxTokens, 0,
            deadline, deadline, 1, 100, 0);
    BOOST_CHECK(!maxInvested.closed);
    BOOST_CHECK_EQUAL(92233720368LL, maxInvested.userTokens);
    BOOST_CHECK_EQUAL(92233720368LL, maxInvested.issuerTokens);

    // Symmetrically, a single base unit at max_int64 tokens per unit
    // yields the same 92233720368 tokens.
    FundraiserResult maxRate = runFundraiser(false, 1, 0,
            deadline, deadline, maxTokens, 0, 0);
    BOOST_CHECK(!maxRate.closed);
    BOOST_CHECK_EQUAL(92233720368LL, maxRate.userTokens);
    BOOST_CHECK_EQUAL(0, maxRate.issuerTokens);
}

BOOST_AUTO_TEST_CASE(issuer_bonus_above_100_percent)
{
    // The issuer percentage is a plain uint8_t with no 100 % cap: 255 %
    // of 100 user tokens credits 255 issuer tokens.
    FundraiserResult uncapped = runFundraiser(false, 100000000LL, 0,
            1000000, 1000000, 100, 255, 0);
    BOOST_CHECK(!uncapped.closed);
    BOOST_CHECK_EQUAL(100, uncapped.userTokens);
    BOOST_CHECK_EQUAL(255, uncapped.issuerTokens);
}

BOOST_AUTO_TEST_SUITE_END()
