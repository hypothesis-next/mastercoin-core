// Tests for the consensus-gated overflow guards of OmniLayer issue #19.
//
// The #19 audit (see tx.h) found two token-amount fields that are parsed
// as uint64_t but used as int64_t without any range check:
//
// 1. TradeOffer (DEx sell) amount_desired and min_fee: values above
//    INT64_MAX wrap negative in DEx_offerCreate/DEx_offerUpdate and are
//    stored in the resulting offer.  Such transactions are valid today,
//    also on mainnet.
// 2. SendToMany per-output amounts: the uint64_t total wraps modulo
//    2^64, so the total-equality check cannot catch an oversized
//    output, and the wrapped amount credits the sender while debiting
//    the receiver in the tally updates.  Send-to-many is not enabled
//    on mainnet, but is live on testnet and regtest.
//
// Both rejections are gated behind FEATURE_AMOUNTBOUNDS, which is never
// activated by default on mainnet and regtest, so behaviour without an
// activation transaction is unchanged.  These tests pin both sides:
// the pre-activation behaviour (valid, wrapped) and the post-activation
// behaviour (rejected), using the unit-level activation override of
// MutableConsensusParams() also used by the params tests.
//
// Note: the parsing-level boundary cases live in
// amount_boundaries_tests.cpp (branch ci/19-amount-types); this suite
// covers the logic layer and does not depend on that file.

#include <omnicore/activation.h>
#include <omnicore/createpayload.h>
#include <omnicore/dex.h>
#include <omnicore/dbspinfo.h>
#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/sp.h>
#include <omnicore/tx.h>
#include <omnicore/validationinterface.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

#include <stdint.h>
#include <limits>
#include <string>
#include <tuple>
#include <vector>

using namespace mastercore;

namespace {

//! Block height used for the test transactions; on mainnet params this
//! is past the DEx (290630) and DEx math (395000) activations.
const int TEST_BLOCK = 500000;

//! Largest amount that passes the MAX_INT_8_BYTES range checks (INT64_MAX).
const uint64_t MAX_AMOUNT = MAX_INT_8_BYTES;
//! Smallest uint64_t amount that wraps negative when cast to int64_t.
const uint64_t OVER_MAX_AMOUNT = MAX_AMOUNT + 1;

/**
 * Fixture: mainnet consensus parameters (the unit test default), with
 * send-to-many enabled as it is on testnet and regtest, so its logic
 * can be exercised, with a fresh smart property database, which
 * the logic handlers consult for property validation, and with a
 * registered validation interface, which interpretPacket() requires
 * for its active-chain lookup.
 */
class OverflowGuardsTestingSetup : public BasicTestingSetup
{
public:
    OverflowGuardsTestingSetup()
        : oldAmountBoundsBlock(ConsensusParams().AMOUNTBOUNDS_FEATURE_BLOCK),
          oldSendToManyBlock(ConsensusParams().MSC_SEND_TO_MANY_BLOCK)
    {
        // interpretPacket() looks the transaction's block up in the
        // active chain, which goes through the validation interface;
        // without a registered interface, the lookup throws
        // std::logic_error.  Production registers the interface during
        // node initialisation (omnicore.cpp), so do the same here.
        // Its chain is empty, so the lookup simply yields no block
        // index, which the logic handlers tolerate.  Only register if
        // none is registered yet, and unregister again on teardown.
        if (!omniValidationInterface) {
            omniValidationInterface = std::make_shared<COmniValidationInterface>();
            createdValidationInterface = true;
        }

        MutableConsensusParams().MSC_SEND_TO_MANY_BLOCK = 0;

        if (nullptr == pDbSpInfo) {
            pDbSpInfo = new CMPSPInfo(gArgs.GetDataDirNet() / "MP_spinfo_overflow_guards", true);
            createdSpInfo = true;
        }
    }

    ~OverflowGuardsTestingSetup()
    {
        MutableConsensusParams().AMOUNTBOUNDS_FEATURE_BLOCK = oldAmountBoundsBlock;
        MutableConsensusParams().MSC_SEND_TO_MANY_BLOCK = oldSendToManyBlock;

        if (createdSpInfo) {
            delete pDbSpInfo;
            pDbSpInfo = nullptr;
        }

        if (createdValidationInterface) {
            omniValidationInterface.reset();
        }
    }

    //! Forces FEATURE_AMOUNTBOUNDS active for subsequent test transactions.
    void ActivateAmountBounds()
    {
        MutableConsensusParams().AMOUNTBOUNDS_FEATURE_BLOCK = 0;
        BOOST_REQUIRE(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, TEST_BLOCK));
    }

private:
    const int oldAmountBoundsBlock;
    const int oldSendToManyBlock;
    bool createdSpInfo = false;
    bool createdValidationInterface = false;
};

/** Builds a CMPTransaction for the payload, ready to execute logic. */
CMPTransaction MakeTx(const std::string& sender, std::vector<unsigned char> payload, int block)
{
    CMPTransaction tx;
    tx.Set(sender, sender, 0, uint256(), block, 0, payload.data(), payload.size(), 0, 0);
    tx.unlockLogic();
    return tx;
}

/** Builds a version 0 DEx sell payload (the payload creator only builds V1). */
std::vector<unsigned char> CreatePayload_DExSellV0(uint32_t propertyId, uint64_t amountForSale, uint64_t amountDesired, uint8_t timeLimit, uint64_t minFee)
{
    std::vector<unsigned char> payload = CreatePayload_DExSell(propertyId, amountForSale, amountDesired, timeLimit, minFee, 0);
    payload.resize(33); // drop the V1 sub-action byte
    payload[0] = 0;     // message version 0 (byte-swapped 0 is stored as 0, 0)
    payload[1] = 0;
    return payload;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(omnicore_overflow_guards_tests, OverflowGuardsTestingSetup)

BOOST_AUTO_TEST_CASE(feature_registration_and_network_defaults)
{
    BOOST_CHECK_EQUAL(GetFeatureName(FEATURE_AMOUNTBOUNDS), "Reject oversized token amounts");

    // Mainnet (the unit test default): inert until an activation
    // transaction schedules the feature:
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, 2000000));

    // Testnet: enabled from genesis, like the other feature guards:
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, 0));
    SelectParams(CBaseChainParams::MAIN);

    // Regtest: inert until activated, like the other feature guards:
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, 2000000));
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(feature_activation_roundtrip)
{
    const int activationBlock = TEST_BLOCK + 2048; // mainnet MIN_ACTIVATION_BLOCKS

    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(ActivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock, 0, TEST_BLOCK));
    BOOST_CHECK(IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(DeactivateFeature(FEATURE_AMOUNTBOUNDS, activationBlock));
    BOOST_CHECK(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, activationBlock));

    ClearActivations();
    ResetConsensusParams();
}

BOOST_AUTO_TEST_CASE(tradeoffer_oversized_amounts_valid_before_activation)
{
    const std::string sender = "1DExOverflowSellerBefore111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 1000, BALANCE));
    BOOST_REQUIRE(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, TEST_BLOCK));

    // A DEx sell offer with amount_desired above INT64_MAX is valid
    // today, and the amount wraps negative into the stored offer:
    std::vector<unsigned char> payload = CreatePayload_DExSell(
        OMNI_PROPERTY_MSC, 100, OVER_MAX_AMOUNT, 10, 1, CMPTransaction::NEW);
    CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
    BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);

    BOOST_CHECK(DEx_offerExists(sender, OMNI_PROPERTY_MSC));
    CMPOffer* offer = DEx_getOffer(sender, OMNI_PROPERTY_MSC);
    BOOST_REQUIRE(offer != nullptr);
    BOOST_CHECK_EQUAL(offer->getBTCDesiredOriginal(), static_cast<int64_t>(OVER_MAX_AMOUNT));
    BOOST_CHECK(offer->getBTCDesiredOriginal() < 0);
    BOOST_CHECK_EQUAL(offer->getMinFee(), 1);

    BOOST_CHECK_EQUAL(DEx_offerDestroy(sender, OMNI_PROPERTY_MSC), 0);
}

BOOST_AUTO_TEST_CASE(tradeoffer_oversized_amounts_rejected_after_activation)
{
    const std::string sender = "1DExOverflowSellerAfter1111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 1000, BALANCE));
    ActivateAmountBounds();

    // Oversized amount_desired:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            OMNI_PROPERTY_MSC, 100, OVER_MAX_AMOUNT, 10, 1, CMPTransaction::NEW);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_TRADEOFFER - 50));
        BOOST_CHECK(!DEx_offerExists(sender, OMNI_PROPERTY_MSC));
        BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 1000);
    }

    // Oversized min_fee:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            OMNI_PROPERTY_MSC, 100, 100, 10, OVER_MAX_AMOUNT, CMPTransaction::NEW);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_TRADEOFFER - 50));
        BOOST_CHECK(!DEx_offerExists(sender, OMNI_PROPERTY_MSC));
        BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 1000);
    }

    // Boundary: amounts of exactly INT64_MAX remain valid:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            OMNI_PROPERTY_MSC, 100, MAX_AMOUNT, 10, MAX_AMOUNT, CMPTransaction::NEW);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        CMPOffer* offer = DEx_getOffer(sender, OMNI_PROPERTY_MSC);
        BOOST_REQUIRE(offer != nullptr);
        BOOST_CHECK_EQUAL(offer->getBTCDesiredOriginal(), std::numeric_limits<int64_t>::max());
        BOOST_CHECK_EQUAL(offer->getMinFee(), std::numeric_limits<int64_t>::max());
        BOOST_CHECK_EQUAL(DEx_offerDestroy(sender, OMNI_PROPERTY_MSC), 0);
    }
}

BOOST_AUTO_TEST_CASE(tradeoffer_v0_oversized_amounts)
{
    const std::string sender = "1DExOverflowSellerV01111111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 1000, BALANCE));

    // Before activation, a V0 offer creation with an oversized
    // amount_desired is valid, and wraps like the V1 path:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSellV0(
            OMNI_PROPERTY_MSC, 100, OVER_MAX_AMOUNT, 10, 1);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        CMPOffer* offer = DEx_getOffer(sender, OMNI_PROPERTY_MSC);
        BOOST_REQUIRE(offer != nullptr);
        BOOST_CHECK(offer->getBTCDesiredOriginal() < 0);
        BOOST_CHECK_EQUAL(DEx_offerDestroy(sender, OMNI_PROPERTY_MSC), 0);
    }

    // After activation, the same V0 offer creation is rejected:
    ActivateAmountBounds();
    {
        std::vector<unsigned char> payload = CreatePayload_DExSellV0(
            OMNI_PROPERTY_MSC, 100, OVER_MAX_AMOUNT, 10, 1);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_TRADEOFFER - 50));
        BOOST_CHECK(!DEx_offerExists(sender, OMNI_PROPERTY_MSC));
        BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 1000);
    }
}

BOOST_AUTO_TEST_CASE(tradeoffer_cancels_unaffected_after_activation)
{
    const std::string sender = "1DExOverflowSellerCancel111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 1000, BALANCE));
    ActivateAmountBounds();

    // Create a regular offer:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            OMNI_PROPERTY_MSC, 100, 500, 10, 1, CMPTransaction::NEW);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        BOOST_CHECK(DEx_offerExists(sender, OMNI_PROPERTY_MSC));
    }

    // A V1 cancel ignores amount_desired and min_fee; oversized values
    // in those fields must not invalidate the cancel:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSell(
            OMNI_PROPERTY_MSC, 100, OVER_MAX_AMOUNT, 10, OVER_MAX_AMOUNT, CMPTransaction::CANCEL);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        BOOST_CHECK(!DEx_offerExists(sender, OMNI_PROPERTY_MSC));
    }

    // Create again, this time via V0:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSellV0(
            OMNI_PROPERTY_MSC, 100, 500, 10, 1);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        BOOST_CHECK(DEx_offerExists(sender, OMNI_PROPERTY_MSC));
    }

    // A V0 cancel (amount for sale of 0) is likewise unaffected:
    {
        std::vector<unsigned char> payload = CreatePayload_DExSellV0(
            OMNI_PROPERTY_MSC, 0, OVER_MAX_AMOUNT, 10, OVER_MAX_AMOUNT);
        CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
        BOOST_CHECK(!DEx_offerExists(sender, OMNI_PROPERTY_MSC));
    }
}

BOOST_AUTO_TEST_CASE(sendtomany_wrapped_total_rejected_unconditionally)
{
    const std::string sender = "1STMOverflowSenderBefore111111111";
    const std::string receiverA = "1STMOverflowReceiverA111111111111";
    const std::string receiverB = "1STMOverflowReceiverB111111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 100, BALANCE));
    BOOST_REQUIRE(update_tally_map(receiverA, OMNI_PROPERTY_MSC, std::numeric_limits<int64_t>::max(), BALANCE));
    BOOST_REQUIRE(!IsFeatureActivated(FEATURE_AMOUNTBOUNDS, TEST_BLOCK));

    // Per-output amounts summing to 2^64 + 1 must saturate above MAX_INT_8_BYTES
    // during parsing and be rejected unconditionally (even without FEATURE_AMOUNTBOUNDS):
    std::vector<std::tuple<uint8_t, uint64_t>> outputs;
    outputs.push_back(std::make_tuple(2, std::numeric_limits<uint64_t>::max()));
    outputs.push_back(std::make_tuple(3, 2));
    std::vector<unsigned char> payload = CreatePayload_SendToMany(OMNI_PROPERTY_MSC, outputs);

    {
        CMPTransaction parseTx = MakeTx(sender, payload, TEST_BLOCK);
        BOOST_REQUIRE(parseTx.interpret_Transaction());
        BOOST_CHECK(parseTx.getAmount() > static_cast<uint64_t>(MAX_INT_8_BYTES));
    }

    CMPTransaction tx = MakeTx(sender, payload, TEST_BLOCK);
    tx.addValidStmAddress(2, receiverA);
    tx.addValidStmAddress(3, receiverB);
    BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_SEND_MANY - 23));
    BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 100);
    BOOST_CHECK_EQUAL(GetTokenBalance(receiverA, OMNI_PROPERTY_MSC, BALANCE), std::numeric_limits<int64_t>::max());
    BOOST_CHECK_EQUAL(GetTokenBalance(receiverB, OMNI_PROPERTY_MSC, BALANCE), 0);
}

BOOST_AUTO_TEST_CASE(sendtomany_zero_and_multi_entry_overflow_rejected)
{
    const std::string sender = "1STMOverflowSenderAfter1111111111";
    const std::string receiverA = "1STMOverflowReceiverA222222222222";
    const std::string receiverB = "1STMOverflowReceiverB222222222222";
    const std::string receiverC = "1STMOverflowReceiverC222222222222";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, 100, BALANCE));

    // A zero-amount entry alongside a non-zero entry must be rejected cleanly
    // instead of hitting assert(update_tally_map(..., 0, BALANCE)):
    {
        std::vector<std::tuple<uint8_t, uint64_t>> outputs{
            std::make_tuple(uint8_t{2}, uint64_t{1}),
            std::make_tuple(uint8_t{3}, uint64_t{0}),
        };
        CMPTransaction tx = MakeTx(sender, CreatePayload_SendToMany(OMNI_PROPERTY_MSC, outputs), TEST_BLOCK);
        tx.addValidStmAddress(2, receiverA);
        tx.addValidStmAddress(3, receiverB);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_SEND_MANY - 23));
        BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 100);
        BOOST_CHECK_EQUAL(GetTokenBalance(receiverA, OMNI_PROPERTY_MSC, BALANCE), 0);
    }

    // Three entries each <= INT64_MAX whose uint64_t sum would wrap to 2 must be rejected:
    {
        const uint64_t third = 0x5555555555555556ULL; // 3 * third == 2^64 + 2
        std::vector<std::tuple<uint8_t, uint64_t>> outputs{
            std::make_tuple(uint8_t{2}, third),
            std::make_tuple(uint8_t{3}, third),
            std::make_tuple(uint8_t{4}, third),
        };
        CMPTransaction tx = MakeTx(sender, CreatePayload_SendToMany(OMNI_PROPERTY_MSC, outputs), TEST_BLOCK);
        tx.addValidStmAddress(2, receiverA);
        tx.addValidStmAddress(3, receiverB);
        tx.addValidStmAddress(4, receiverC);
        BOOST_CHECK_EQUAL(tx.interpretPacket(), (PKT_ERROR_SEND_MANY - 23));
        BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 100);
    }

    // Boundary: a single output of exactly INT64_MAX remains valid:
    const std::string senderMax = "1STMOverflowSenderMax111111111111";
    const std::string receiverMax = "1STMOverflowReceiverMax11111111111";
    BOOST_REQUIRE(update_tally_map(senderMax, OMNI_PROPERTY_MSC, std::numeric_limits<int64_t>::max(), BALANCE));

    std::vector<std::tuple<uint8_t, uint64_t>> outputsMax;
    outputsMax.push_back(std::make_tuple(2, MAX_AMOUNT));
    CMPTransaction txMax = MakeTx(senderMax, CreatePayload_SendToMany(OMNI_PROPERTY_MSC, outputsMax), TEST_BLOCK);
    txMax.addValidStmAddress(2, receiverMax);
    BOOST_CHECK_EQUAL(txMax.interpretPacket(), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(senderMax, OMNI_PROPERTY_MSC, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(receiverMax, OMNI_PROPERTY_MSC, BALANCE), std::numeric_limits<int64_t>::max());
}

BOOST_AUTO_TEST_CASE(sendtomany_multi_entry_exact_max_valid)
{
    const std::string sender = "1STMExactMaxSender111111111111111";
    const std::string receiverA = "1STMExactMaxReceiverA111111111111";
    const std::string receiverB = "1STMExactMaxReceiverB111111111111";
    BOOST_REQUIRE(update_tally_map(sender, OMNI_PROPERTY_MSC, std::numeric_limits<int64_t>::max(), BALANCE));

    // Boundary: two entries summing to exactly INT64_MAX stay valid end to end:
    std::vector<std::tuple<uint8_t, uint64_t>> outputs{
        std::make_tuple(uint8_t{2}, MAX_AMOUNT - 1),
        std::make_tuple(uint8_t{3}, uint64_t{1}),
    };
    CMPTransaction tx = MakeTx(sender, CreatePayload_SendToMany(OMNI_PROPERTY_MSC, outputs), TEST_BLOCK);
    tx.addValidStmAddress(2, receiverA);
    tx.addValidStmAddress(3, receiverB);
    BOOST_CHECK_EQUAL(tx.interpretPacket(), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(sender, OMNI_PROPERTY_MSC, BALANCE), 0);
    BOOST_CHECK_EQUAL(GetTokenBalance(receiverA, OMNI_PROPERTY_MSC, BALANCE), static_cast<int64_t>(MAX_AMOUNT - 1));
    BOOST_CHECK_EQUAL(GetTokenBalance(receiverB, OMNI_PROPERTY_MSC, BALANCE), 1);
}

BOOST_AUTO_TEST_SUITE_END()
