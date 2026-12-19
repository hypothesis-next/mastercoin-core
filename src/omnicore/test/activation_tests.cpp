#include <omnicore/activation.h>
#include <omnicore/rules.h>

#include <util/system.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <string>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_activation_tests, BasicTestingSetup)

//! Legacy activation senders (Omni Foundation multisigs)
static const char* const LEGACY_ACTIVATION_SENDER_4OF5 = "3Fc5gWzEQh1YGeqVXH6E4GDEGgbZJREJQ3";
static const char* const LEGACY_ACTIVATION_SENDER_3OF3 = "33jx18123xJS59hnHwCgsr6zvYPfiCussh";
//! Legacy deactivation sender (Omni Foundation 3-of-5 multisig)
static const char* const LEGACY_DEACTIVATION_SENDER_STR = "34kwkVRSvFVEoUwcQSgpQ4ZUasuZ54DJLD";
//! A sender that is authorized in neither era
static const char* const UNAUTHORIZED_SENDER = "1JwSSubhmg6iPtRjtyqhUYYH7bZg3Lfy1T";

BOOST_AUTO_TEST_CASE(authority_rotation_param_defaults)
{
    // Mainnet: not scheduled, so the rotation ships inert
    BOOST_CHECK_EQUAL(ConsensusParams("main").AUTHORITY_ROTATION_BLOCK, std::numeric_limits<int>::max());
    // Testnet, signet, and regtest: rotated from the start, exercising the steward sets
    BOOST_CHECK_EQUAL(ConsensusParams("test").AUTHORITY_ROTATION_BLOCK, 0);
    BOOST_CHECK_EQUAL(ConsensusParams("signet").AUTHORITY_ROTATION_BLOCK, 0);
    BOOST_CHECK_EQUAL(ConsensusParams("regtest").AUTHORITY_ROTATION_BLOCK, 0);
}

BOOST_AUTO_TEST_CASE(activation_legacy_authorization)
{
    // Below the rotation block (never on mainnet by default) only the
    // legacy senders are authorized
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, 0));
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, 0));
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, 0));
    BOOST_CHECK(!CheckActivationAuthorization(UNAUTHORIZED_SENDER, 0));
}

BOOST_AUTO_TEST_CASE(deactivation_legacy_authorization)
{
    BOOST_CHECK(CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, 0));
    BOOST_CHECK(!CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, 0));
    BOOST_CHECK(!CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, 0));
}

BOOST_AUTO_TEST_CASE(activation_authority_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Below the rotation block only the legacy set is authorized
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, rotationBlock - 1));
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock - 1));

    // At and above the rotation block only the steward set is authorized
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock));
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_3OF3, rotationBlock));
    BOOST_CHECK(CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock));
    BOOST_CHECK(CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock + 1));
    BOOST_CHECK(!CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(deactivation_authority_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Below the rotation block only the legacy sender is authorized
    BOOST_CHECK(CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, rotationBlock - 1));
    BOOST_CHECK(!CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock - 1));

    // At and above the rotation block only the steward sender is authorized
    BOOST_CHECK(!CheckDeactivationAuthorization(LEGACY_DEACTIVATION_SENDER_STR, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(STEWARD_DEACTIVATION_SENDER, rotationBlock + 1));
    BOOST_CHECK(!CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(client_expiry_shutdown_sender_rotation)
{
    // With the mainnet default (never), the shutdown authority is always
    // the legacy deactivation multisig
    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(0), LEGACY_DEACTIVATION_SENDER_STR);

    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(rotationBlock - 1), LEGACY_DEACTIVATION_SENDER_STR);
    BOOST_CHECK_EQUAL(GetClientExpiryShutdownSender(rotationBlock), STEWARD_DEACTIVATION_SENDER);

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(activation_manual_sources_across_rotation)
{
    // Schedule the authority rotation at a test height
    const int rotationBlock = 500000;
    const int oldRotationBlock = MutableConsensusParams().AUTHORITY_ROTATION_BLOCK;
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = rotationBlock;

    // Manually whitelisted sources are authorized in both eras, for both
    // activations and deactivations
    gArgs.ForceSetArg("-omniactivationallowsender", UNAUTHORIZED_SENDER);
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    BOOST_CHECK(CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckDeactivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationallowsender", "");

    // Manually ignored sources are rejected in the era they belong to
    gArgs.ForceSetArg("-omniactivationignoresender", LEGACY_ACTIVATION_SENDER_4OF5);
    BOOST_CHECK(!CheckActivationAuthorization(LEGACY_ACTIVATION_SENDER_4OF5, rotationBlock - 1));
    gArgs.ForceSetArg("-omniactivationignoresender", STEWARD_ACTIVATION_SENDER);
    BOOST_CHECK(!CheckActivationAuthorization(STEWARD_ACTIVATION_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationignoresender", "");

    // "any" authorizes every source in both eras
    gArgs.ForceSetArg("-omniactivationallowsender", "any");
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock - 1));
    BOOST_CHECK(CheckActivationAuthorization(UNAUTHORIZED_SENDER, rotationBlock));
    gArgs.ForceSetArg("-omniactivationallowsender", "");

    // Restore original
    MutableConsensusParams().AUTHORITY_ROTATION_BLOCK = oldRotationBlock;
}

BOOST_AUTO_TEST_CASE(pending_activation_completes_at_activation_block)
{
    // Regression test for issue #431: once the activation block is
    // reached, the feature must leave the pending list (and appear in
    // the completed list) -- omni_getactivations must not keep
    // reporting it as pending.
    ClearActivations();

    const uint16_t featureId = FEATURE_TRADEALLPAIRS; // feature 8 in #431
    const int activationBlock = 112; // activation height in the #431 log
    AddPendingActivation(featureId, activationBlock, 0, GetFeatureName(featureId));
    AddPendingActivation(FEATURE_FEES, activationBlock + 23, 0, GetFeatureName(FEATURE_FEES));

    auto hasFeature = [](const std::vector<FeatureActivation>& vec, uint16_t id) {
        for (const auto& act : vec) {
            if (act.featureId == id) return true;
        }
        return false;
    };

    // Before the activation block: still pending, not completed.
    CheckLiveActivations(activationBlock - 1);
    BOOST_CHECK(hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK(!hasFeature(GetCompletedActivations(), featureId));

    // At the activation block: completed, no longer pending. The later
    // FEATURE_FEES activation (feature 9) stays pending.
    CheckLiveActivations(activationBlock);
    BOOST_CHECK(!hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK(hasFeature(GetCompletedActivations(), featureId));
    BOOST_CHECK(hasFeature(GetPendingActivations(), FEATURE_FEES));

    // Re-checking at a later height must not duplicate the entry.
    CheckLiveActivations(activationBlock + 1);
    BOOST_CHECK(!hasFeature(GetPendingActivations(), featureId));
    BOOST_CHECK_EQUAL(GetCompletedActivations().size(), 1U);

    ClearActivations();
}

BOOST_AUTO_TEST_SUITE_END()
