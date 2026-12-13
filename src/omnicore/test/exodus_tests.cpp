#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>

#include <base58.h>
#include <chainparams.h>
#include <key_io.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_exodus_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(exodus_address_mainnet)
{
    BOOST_CHECK(CTxDestination(DecodeDestination("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P")) ==
                ExodusAddress());
    BOOST_CHECK(!(CTxDestination(DecodeDestination("1rDQWR9yZLJY7ciyghAaF7XKD9tGzQuP6")) ==
                ExodusAddress()));
}

BOOST_AUTO_TEST_CASE(exodus_crowdsale_address_mainnet)
{
    BOOST_CHECK(CTxDestination(DecodeDestination("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P")) ==
                ExodusCrowdsaleAddress(0));
    BOOST_CHECK(CTxDestination(DecodeDestination("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max()));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("1rDQWR9yZLJY7ciyghAaF7XKD9tGzQuP6")) ==
                ExodusCrowdsaleAddress(0)));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("1rDQWR9yZLJY7ciyghAaF7XKD9tGzQuP6")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max())));
}

BOOST_AUTO_TEST_CASE(exodus_address_testnet)
{
    SelectParams(CBaseChainParams::TESTNET);

    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusAddress());
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusAddress()));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(exodus_address_regtest)
{
    SelectParams(CBaseChainParams::REGTEST);

    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusAddress());
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusAddress()));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(exodus_address_signet)
{
    SelectParams(CBaseChainParams::SIGNET);

    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusAddress());
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusAddress()));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(exodus_crowdsale_address_testnet)
{
    SelectParams(CBaseChainParams::TESTNET);

    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(0));
    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(MONEYMAN_TESTNET_BLOCK-1));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(0)));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(MONEYMAN_TESTNET_BLOCK-1)));
    BOOST_CHECK(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(MONEYMAN_TESTNET_BLOCK));
    BOOST_CHECK(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max()));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(MONEYMAN_TESTNET_BLOCK)));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max())));

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(exodus_crowdsale_address_regtest)
{
    SelectParams(CBaseChainParams::REGTEST);

    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(0));
    BOOST_CHECK(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(MONEYMAN_REGTEST_BLOCK-1));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(0)));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(MONEYMAN_REGTEST_BLOCK-1)));
    BOOST_CHECK(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(MONEYMAN_REGTEST_BLOCK));
    BOOST_CHECK(CTxDestination(DecodeDestination("moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max()));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(MONEYMAN_REGTEST_BLOCK)));
    BOOST_CHECK(!(CTxDestination(DecodeDestination("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv")) ==
                ExodusCrowdsaleAddress(std::numeric_limits<int>::max())));

    SelectParams(CBaseChainParams::MAIN);
}


BOOST_AUTO_TEST_CASE(exodus_crowdsale_block_range_mainnet)
{
    // The Exodus participation reconstruction in omni_getcrowdsale scans
    // GENESIS_BLOCK..LAST_EXODUS_BLOCK, so the range must be valid and
    // bounded on mainnet
    CMainConsensusParams params;

    BOOST_CHECK_EQUAL(params.GENESIS_BLOCK, 249498);
    BOOST_CHECK_EQUAL(params.LAST_EXODUS_BLOCK, 255365);
    BOOST_CHECK(params.GENESIS_BLOCK <= params.LAST_EXODUS_BLOCK);
    BOOST_CHECK_EQUAL(params.exodusReward, 100);
    BOOST_CHECK_EQUAL(params.exodusDeadline, 1377993600U);
}

BOOST_AUTO_TEST_CASE(exodus_purchase_at_deadline)
{
    // At the deadline no early bird bonus remains: 100 tokens per BTC
    CMainConsensusParams params;
    const int64_t amountInvested = 100000000; // 1 BTC in satoshis

    BOOST_CHECK_EQUAL(calculateExodusPurchase(amountInvested, params.exodusDeadline, params),
            100 * amountInvested);
}

BOOST_AUTO_TEST_CASE(exodus_purchase_early_bird_bonus)
{
    // The bonus is 10% per week remaining until the deadline
    CMainConsensusParams params;
    const int64_t amountInvested = 100000000; // 1 BTC in satoshis
    const unsigned int secondsPerWeek = 60 * 60 * 24 * 7;

    BOOST_CHECK_EQUAL(calculateExodusPurchase(amountInvested, params.exodusDeadline - secondsPerWeek, params),
            110 * amountInvested);
    BOOST_CHECK_EQUAL(calculateExodusPurchase(amountInvested, params.exodusDeadline - 2 * secondsPerWeek, params),
            120 * amountInvested);
}

BOOST_AUTO_TEST_CASE(exodus_purchase_after_deadline)
{
    // After the deadline the bonus is floored at zero, never negative
    CMainConsensusParams params;
    const int64_t amountInvested = 100000000; // 1 BTC in satoshis
    const unsigned int secondsPerWeek = 60 * 60 * 24 * 7;

    BOOST_CHECK_EQUAL(calculateExodusPurchase(amountInvested, params.exodusDeadline + secondsPerWeek, params),
            100 * amountInvested);
}

BOOST_AUTO_TEST_CASE(exodus_purchase_zero_and_small_amounts)
{
    CMainConsensusParams params;

    BOOST_CHECK_EQUAL(calculateExodusPurchase(0, params.exodusDeadline, params), 0);
    // 1 satoshi at the deadline generates exactly the reward multiple
    BOOST_CHECK_EQUAL(calculateExodusPurchase(1, params.exodusDeadline, params), 100);
}

BOOST_AUTO_TEST_SUITE_END()
