#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/utilsbitcoin.h>

#include <chainparams.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <stdint.h>
#include <string>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_params_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(get_params)
{
    const CConsensusParams& params = ConsensusParams();
    BOOST_CHECK_EQUAL(params.exodusReward, 100);
}

BOOST_AUTO_TEST_CASE(network_restrictions_main)
{
    const CConsensusParams& params = ConsensusParams("main");
    BOOST_CHECK_EQUAL(params.MSC_STO_BLOCK, 342650);
}

BOOST_AUTO_TEST_CASE(network_restrictions_test)
{
    const CConsensusParams& params = ConsensusParams("test");
    BOOST_CHECK_EQUAL(params.MSC_STO_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.MSC_METADEX_BLOCK, 0);
}

BOOST_AUTO_TEST_CASE(network_restrictions_signet)
{
    const CConsensusParams& params = ConsensusParams("signet");
    BOOST_CHECK_EQUAL(params.GENESIS_BLOCK, 1);
    BOOST_CHECK_EQUAL(params.LAST_EXODUS_BLOCK, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(params.NULLDATA_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.WITNESS_V0_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.WITNESS_V1_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.QSB_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.MSC_STO_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.MSC_METADEX_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.MSC_BET_BLOCK, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(params.MSC_NFT_BLOCK, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(params.AUTHORITY_ROTATION_BLOCK, 0);
    BOOST_CHECK_EQUAL(params.GetBech32HRO(), "to");
    BOOST_CHECK(params.GetCheckpoints().empty());
    BOOST_CHECK(params.GetTransactions().empty());

    SelectParams(CBaseChainParams::SIGNET);
    BOOST_CHECK(SigNet());
    BOOST_CHECK(isNonMainNet());
    BOOST_CHECK(!MainNet());
    BOOST_CHECK(!TestNet());
    BOOST_CHECK(!RegTest());
    BOOST_CHECK_EQUAL(ConsensusParams().GENESIS_BLOCK, 1);
    BOOST_CHECK_EQUAL(ConsensusParams().QSB_BLOCK, 0);
    BOOST_CHECK(ConsensusParams().GetCheckpoints().empty());
    BOOST_CHECK(ConsensusParams().GetTransactions().empty());

    // Verify ResetConsensusParams() restores mutated signet parameters
    MutableConsensusParams().MSC_BET_BLOCK = 42;
    BOOST_CHECK_EQUAL(ConsensusParams().MSC_BET_BLOCK, 42);
    ResetConsensusParams();
    BOOST_CHECK_EQUAL(ConsensusParams().MSC_BET_BLOCK, std::numeric_limits<int>::max());

    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(ecosystem_restrictions_main)
{
    // Unit tests and mainnet use the same params
    BOOST_CHECK(!IsTransactionTypeAllowed(0, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));
    BOOST_CHECK(IsTransactionTypeAllowed(0, OMNI_PROPERTY_TMSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));
}

BOOST_AUTO_TEST_CASE(ecosystem_restrictions_test)
{
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK(!IsTransactionTypeAllowed(0, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));
    BOOST_CHECK(IsTransactionTypeAllowed(0, OMNI_PROPERTY_TMSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));
    // Restore original
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(update_feature_network)
{
    const std::string& network = Params().NetworkIDString();

    int oldActivationBlock = ConsensusParams(network).MSC_BET_BLOCK;
    int newActivationBlock = 123;

    // Before updated
    BOOST_CHECK(oldActivationBlock != newActivationBlock);
    BOOST_CHECK_EQUAL(oldActivationBlock, ConsensusParams().MSC_BET_BLOCK);
    BOOST_CHECK(!IsTransactionTypeAllowed(newActivationBlock, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));

    // Update
    ConsensusParams(network).MSC_BET_BLOCK = newActivationBlock;
    BOOST_CHECK_EQUAL(newActivationBlock, ConsensusParams().MSC_BET_BLOCK);
    BOOST_CHECK(IsTransactionTypeAllowed(newActivationBlock, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));

    // Restore original
    ConsensusParams(network).MSC_BET_BLOCK = oldActivationBlock;
    BOOST_CHECK_EQUAL(oldActivationBlock, ConsensusParams().MSC_BET_BLOCK);
}

BOOST_AUTO_TEST_CASE(update_feature)
{
    int oldActivationBlock = ConsensusParams().MSC_BET_BLOCK;
    int newActivationBlock = 123;

    // Before updated
    BOOST_CHECK(oldActivationBlock != newActivationBlock);
    BOOST_CHECK(!IsTransactionTypeAllowed(newActivationBlock, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));

    // Update
    MutableConsensusParams().MSC_BET_BLOCK = newActivationBlock;
    BOOST_CHECK_EQUAL(newActivationBlock, ConsensusParams().MSC_BET_BLOCK);
    BOOST_CHECK(IsTransactionTypeAllowed(newActivationBlock, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));

    // Restore original
    MutableConsensusParams().MSC_BET_BLOCK = oldActivationBlock;
    BOOST_CHECK_EQUAL(oldActivationBlock, ConsensusParams().MSC_BET_BLOCK);
}

BOOST_AUTO_TEST_CASE(unactivated_features_stay_disabled_past_999999)
{
    const uint16_t unactivatedFeatures[] = {
        FEATURE_BETTING,
        FEATURE_FEES,
        FEATURE_STOV1,
        FEATURE_FREEZENOTICE,
        FEATURE_FREEDEX,
        FEATURE_NONFUNGIBLE,
        FEATURE_NONFUNGIBLE_ISSUER,
        FEATURE_DELEGATEDISSUANCE,
        FEATURE_SEND_TO_MANY,
        FEATURE_NFTS,
        FEATURE_AMOUNTBOUNDS,
    };

    for (int height : {999998, 999999, 1000000, 2000000}) {
        for (uint16_t featureId : unactivatedFeatures) {
            BOOST_CHECK(!IsFeatureActivated(featureId, height));
        }
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_OFFER_ACCEPT_A_BET, MP_TX_PKT_V0));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_SEND_TO_OWNERS, MP_TX_PKT_V1));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_SEND_NONFUNGIBLE, MP_TX_PKT_V0));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_NONFUNGIBLE_DATA, MP_TX_PKT_V0));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_ADD_DELEGATE, MP_TX_PKT_V0));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_REMOVE_DELEGATE, MP_TX_PKT_V0));
        BOOST_CHECK(!IsTransactionTypeAllowed(height, OMNI_PROPERTY_MSC, MSC_TYPE_SEND_TO_MANY, MP_TX_PKT_V0));
    }
}

BOOST_AUTO_TEST_CASE(deactivate_feature_works_past_999999)
{
    BOOST_CHECK(IsFeatureActivated(FEATURE_METADEX, 1000000));
    BOOST_CHECK(DeactivateFeature(FEATURE_METADEX, 1000000));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_METADEX, 1000000));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_METADEX, 1000001));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_METADEX, 2000000));

    ResetConsensusParams();
    BOOST_CHECK(IsFeatureActivated(FEATURE_METADEX, 1000000));
}

BOOST_AUTO_TEST_CASE(retired_features_refused_on_mainnet)
{
    BOOST_CHECK(IsFeatureRetired(FEATURE_BETTING));
    BOOST_CHECK(IsFeatureRetired(FEATURE_FEES));
    BOOST_CHECK(!IsFeatureRetired(FEATURE_SEND_TO_MANY));
    BOOST_CHECK(!IsFeatureRetired(FEATURE_NONFUNGIBLE));
    BOOST_CHECK(!IsFeatureRetired(FEATURE_DELEGATEDISSUANCE));
    BOOST_CHECK(!IsFeatureRetired(FEATURE_AMOUNTBOUNDS));

    SelectParams(CBaseChainParams::MAIN);
    const int txBlock = 900000;
    const int actBlock = txBlock + ConsensusParams().MIN_ACTIVATION_BLOCKS;
    BOOST_CHECK(!ActivateFeature(FEATURE_BETTING, actBlock, 0, txBlock));
    BOOST_CHECK(!ActivateFeature(FEATURE_FEES, actBlock, 0, txBlock));
    BOOST_CHECK_EQUAL(ConsensusParams().MSC_BET_BLOCK, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(ConsensusParams().FEES_FEATURE_BLOCK, std::numeric_limits<int>::max());
    BOOST_CHECK(!IsFeatureActivated(FEATURE_BETTING, actBlock));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_FEES, actBlock));

    // Regtest retains activation support for existing functional suites (e.g. omni_feecache.py)
    SelectParams(CBaseChainParams::REGTEST);
    const int rtTxBlock = 100;
    const int rtActBlock = rtTxBlock + ConsensusParams().MIN_ACTIVATION_BLOCKS;
    BOOST_CHECK(ActivateFeature(FEATURE_FEES, rtActBlock, 0, rtTxBlock));
    BOOST_CHECK(IsFeatureActivated(FEATURE_FEES, rtActBlock));

    ResetConsensusParams();
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
