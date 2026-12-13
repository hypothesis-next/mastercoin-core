#include <omnicore/test/utils_tx.h>

#include <omnicore/createpayload.h>
#include <omnicore/encoding.h>
#include <omnicore/omnicore.h>
#include <omnicore/parsing.h>
#include <omnicore/qsb/qsb_script_assembler.h>
#include <omnicore/script.h>
#include <omnicore/tx.h>

#include <base58.h>
#include <chainparams.h>
#include <coins.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/standard.h>
#include <test/util/setup_common.h>

#include <stdint.h>
#include <limits>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace mastercore;

BOOST_FIXTURE_TEST_SUITE(omnicore_sender_firstin_tests, TestingSetup)

/** Creates a dummy class C transaction with the given inputs. */
static CTransaction TxClassC(CCoinsViewCache& view, const std::vector<CTxOut>& txInputs)
{
    CMutableTransaction mutableTx;

    // Inputs:
    for (const auto& txOut : txInputs)
    {
        // Create transaction for input:
        CMutableTransaction inputTx;
        inputTx.vout.push_back(txOut);
        CTransaction tx(inputTx);

        // Populate transaction cache:
        Coin newcoin;
        newcoin.out.scriptPubKey = txOut.scriptPubKey;
        newcoin.out.nValue = txOut.nValue;
        view.AddCoin(COutPoint(tx.GetHash(), 0), std::move(newcoin), true);

        // Add input:
        CTxIn txIn(tx.GetHash(), 0);
        mutableTx.vin.push_back(txIn);
    }

    // Outputs:
    std::vector<std::pair<CScript, int64_t> > txOutputs;
    std::vector<unsigned char> vchPayload = CreatePayload_SimpleSend(1, 1000);
    BOOST_CHECK(OmniCore_Encode_ClassC(vchPayload, txOutputs));

    for (const auto& pair : txOutputs)
    {
        CTxOut txOut(pair.second, pair.first);
        mutableTx.vout.push_back(txOut);
    }

    return CTransaction(mutableTx);
}

/** Helper to create a CTxOut object. */
static CTxOut createTxOut(int64_t amount, const std::string& dest)
{
    return CTxOut(amount, GetScriptForDestination(DecodeDestination(dest)));
}

/** Extracts the "first" sender. */
static bool GetFirstSender(const std::vector<CTxOut>& txInputs, std::string& strSender)
{
    int nBlock = std::numeric_limits<int>::max();

    CMPTransaction metaTx;
    CCoinsViewCacheOnly view;
    CTransaction dummyTx = TxClassC(view, txInputs);

    if (ParseTransaction(view, dummyTx, nBlock, 1, metaTx) == 0) {
        strSender = metaTx.getSender();
        return true;
    }

    return false;
}

BOOST_AUTO_TEST_CASE(first_vin_is_sender)
{
    std::vector<CTxOut> vouts;
    vouts.push_back(createTxOut(100, "1CE8bBr1dYZRMnpmyYsFEoexa1YoPz2mfB")); // Winner
    vouts.push_back(createTxOut(999, "3KYen723gbjhJU69j8jRhZU6fDw8iVVWKy"));
    vouts.push_back(createTxOut(200, "1471EHpnJ62MDxLw96dKcNT8sWPEbHrAUe"));

    std::string strExpected("1CE8bBr1dYZRMnpmyYsFEoexa1YoPz2mfB");

    std::string strSender;
    BOOST_CHECK(GetFirstSender(vouts, strSender));
    BOOST_CHECK_EQUAL(strExpected, strSender);
}

BOOST_AUTO_TEST_CASE(less_input_restrictions)
{
    std::vector<CTxOut> vouts;
    vouts.push_back(createTxOut(555, "3CD1QW6fjgTwKq3Pj97nty28WZAVkziNom")); // Winner
    vouts.push_back(PayToPubKey_Unrelated());
    vouts.push_back(PayToBareMultisig_1of3());
    vouts.push_back(NonStandardOutput());

    std::string strExpected("3CD1QW6fjgTwKq3Pj97nty28WZAVkziNom");

    std::string strSender;
    BOOST_CHECK(GetFirstSender(vouts, strSender));
    BOOST_CHECK_EQUAL(strExpected, strSender);
}

BOOST_AUTO_TEST_CASE(invalid_inputs)
{
    {
        std::vector<CTxOut> vouts;
        vouts.push_back(PayToPubKey_Unrelated());
        std::string strSender;
        BOOST_CHECK(!GetFirstSender(vouts, strSender));
    }
    {
        std::vector<CTxOut> vouts;
        vouts.push_back(PayToBareMultisig_1of3());
        std::string strSender;
        BOOST_CHECK(!GetFirstSender(vouts, strSender));
    }
    {
        std::vector<CTxOut> vouts;
        vouts.push_back(NonStandardOutput());
        std::string strSender;
        BOOST_CHECK(!GetFirstSender(vouts, strSender));
    }
}

BOOST_AUTO_TEST_CASE(qsb_class_c_sender_rule_gated_on_qsb_block)
{
    struct ParamsRestore {
        ~ParamsRestore() { SelectParams(CBaseChainParams::MAIN); }
    } restore;

    // Build two distinct valid bare QSB scripts (Config A)
    QSBConfig cfg = QSBConfig::ConfigA();
    QSBScriptMaterial matA = QSBScriptAssembler::GenerateMaterial(cfg, /*test_keys=*/true);
    CScript qsbScriptA = QSBScriptAssembler::Assemble(matA, cfg);
    QSBScriptMaterial matB = QSBScriptAssembler::GenerateMaterial(cfg, /*test_keys=*/false);
    CScript qsbScriptB = QSBScriptAssembler::Assemble(matB, cfg);

    auto makeClassCTx = [](CCoinsViewCache& view,
                           const std::vector<CTxOut>& inputs,
                           const std::vector<CTxOut>& extraOutputs) -> CTransaction {
        CMutableTransaction mtx;
        for (size_t i = 0; i < inputs.size(); ++i) {
            CMutableTransaction prev;
            prev.nLockTime = static_cast<uint32_t>(100 + i);
            prev.vout.push_back(inputs[i]);
            CTransaction prevTx(prev);
            Coin coin;
            coin.out = inputs[i];
            view.AddCoin(COutPoint(prevTx.GetHash(), 0), std::move(coin), true);
            mtx.vin.emplace_back(prevTx.GetHash(), 0);
        }
        std::vector<std::pair<CScript, int64_t>> classCOutputs;
        std::vector<unsigned char> payload = CreatePayload_SimpleSend(1, 1000);
        BOOST_REQUIRE(OmniCore_Encode_ClassC(payload, classCOutputs));
        for (const auto& p : classCOutputs) {
            mtx.vout.emplace_back(p.second, p.first);
        }
        for (const auto& out : extraOutputs) {
            mtx.vout.push_back(out);
        }
        return CTransaction(mtx);
    };

    // 1. Mainnet (QSB_BLOCK == NEVER_ACTIVATED_BLOCK): even at nBlock = INT_MAX,
    //    Class C sender selection MUST remain vin[0] byte-for-byte!
    {
        SelectParams(CBaseChainParams::MAIN);
        CTxOut helper0 = createTxOut(10000, "1CE8bBr1dYZRMnpmyYsFEoexa1YoPz2mfB");
        CTxOut helper1 = createTxOut(10000, "1471EHpnJ62MDxLw96dKcNT8sWPEbHrAUe");
        CTxOut qsbIn(100000, qsbScriptA);
        CTxOut recipient = createTxOut(546, "3KYen723gbjhJU69j8jRhZU6fDw8iVVWKy");

        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, helper1, qsbIn}, {recipient});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, std::numeric_limits<int>::max(), 1, metaTx), 0);
        BOOST_CHECK_EQUAL(metaTx.getSender(), "1CE8bBr1dYZRMnpmyYsFEoexa1YoPz2mfB");
        BOOST_CHECK_EQUAL(metaTx.getReceiver(), "3KYen723gbjhJU69j8jRhZU6fDw8iVVWKy");
    }

    // 2. Signet / Regtest (QSB_BLOCK == 0):
    SelectParams(CBaseChainParams::SIGNET);
    CTxDestination qsbDestA;
    BOOST_REQUIRE(ExtractDestination(qsbScriptA, qsbDestA));
    const std::string expectedQsbAddrA = EncodeDestination(qsbDestA);
    BOOST_REQUIRE(expectedQsbAddrA.rfind("qst1", 0) == 0);

    CKey k0, k1, kRecip;
    k0.MakeNewKey(true);
    k1.MakeNewKey(true);
    kRecip.MakeNewKey(true);
    const std::string addrH0 = EncodeDestination(PKHash(k0.GetPubKey()));
    const std::string addrH1 = EncodeDestination(PKHash(k1.GetPubKey()));
    const std::string addrRecip = EncodeDestination(WitnessV0KeyHash(kRecip.GetPubKey()));
    CTxOut helper0 = createTxOut(10000, addrH0);
    CTxOut helper1 = createTxOut(10000, addrH1);
    CTxOut qsbInA(100000, qsbScriptA);
    CTxOut qsbInB(100000, qsbScriptB);
    CTxOut recipient = createTxOut(546, addrRecip);

    // 2a. Zero QSB inputs -> vin[0] remains sender
    {
        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, helper1}, {recipient});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, 100, 1, metaTx), 0);
        BOOST_CHECK_EQUAL(metaTx.getSender(), addrH0);
        BOOST_CHECK_EQUAL(metaTx.getReceiver(), addrRecip);
    }

    // 2b. Valid 3-input, 2-output Config A QSB Class C spend ([helper0, helper1, qsb], [OP_RETURN, recipient]):
    //     strSender MUST be attributed to QSB input at vin[2] (NOT helper0 at vin[0])!
    {
        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, helper1, qsbInA}, {recipient});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, 100, 1, metaTx), 0);
        BOOST_CHECK_EQUAL(metaTx.getSender(), expectedQsbAddrA);
        BOOST_CHECK_EQUAL(metaTx.getReceiver(), addrRecip);
    }

    // 2c. Valid 2-input, 1-output Config A QSB Class C spend ([helper0, qsb], [OP_RETURN] only):
    //     qsb_vin_idx (1) >= vout.size() (1) -> strSender attributed to QSB input at vin[1]
    {
        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, qsbInA}, {});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, 100, 1, metaTx), 0);
        BOOST_CHECK_EQUAL(metaTx.getSender(), expectedQsbAddrA);
    }

    // 2d. Ambiguous multiple QSB inputs ([helper0, qsbA, qsbB]) -> rejected fail-closed (-111)
    {
        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, qsbInA, qsbInB}, {recipient});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, 100, 1, metaTx), -111);
    }

    // 2e. Violated Config A SIGHASH_SINGLE layout ([helper0, qsb] with 2 outputs: qsb_vin_idx=1 < 2) -> rejected (-112)
    {
        CMPTransaction metaTx;
        CCoinsViewCacheOnly view;
        CTransaction tx = makeClassCTx(view, {helper0, qsbInA}, {recipient});
        BOOST_CHECK_EQUAL(ParseTransaction(view, tx, 100, 1, metaTx), -112);
    }
}

BOOST_AUTO_TEST_SUITE_END()
