// Copyright (c) 2009-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <qt/test/uritests.h>

#include <qt/guiutil.h>
#include <qt/walletmodel.h>
#ifdef ENABLE_WALLET
#include <qt/commercedialog.h>
#include <qt/qsbdialog.h>
#include <qt/shieldeddialog.h>
#include <univalue.h>
#endif

#include <QUrl>

void URITests::uriTests()
{
    SendCoinsRecipient rv;
    QUrl uri;
    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-dontexist="));
    QVERIFY(!GUIUtil::parseSchemeURI(uri, &rv));

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?dontexist="));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?label=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString("Wikipedia Example Address"));
    QVERIFY(rv.amount == 0);

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=0.001"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100000);

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1.001"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());
    QVERIFY(rv.amount == 100100000);

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=100&label=Wikipedia Example"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.amount == 10000000000LL);
    QVERIFY(rv.label == QString("Wikipedia Example"));

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?message=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());

    QVERIFY(GUIUtil::parseSchemeURI("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?message=Wikipedia Example Address", &rv));
    QVERIFY(rv.address == QString("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    QVERIFY(rv.label == QString());

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?req-message=Wikipedia Example Address"));
    QVERIFY(GUIUtil::parseSchemeURI(uri, &rv));

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1,000&label=Wikipedia Example"));
    QVERIFY(!GUIUtil::parseSchemeURI(uri, &rv));

    uri.setUrl(QString("bitcoin:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W?amount=1,000.0&label=Wikipedia Example"));
    QVERIFY(!GUIUtil::parseSchemeURI(uri, &rv));

#ifdef ENABLE_WALLET
    // Loopback-only guard for Mastercoin-Qt Rust daemon tabs
    QVERIFY(ShieldedDialog::isLocalhostUrl(QUrl("http://127.0.0.1:18710")));
    QVERIFY(ShieldedDialog::isLocalhostUrl(QUrl("http://localhost:18710")));
    QVERIFY(ShieldedDialog::isLocalhostUrl(QUrl("http://[::1]:18710")));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl("https://127.0.0.1:18710")));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl("http://192.168.1.10:18710")));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl("http://evil.example:18710")));
    QVERIFY(!ShieldedDialog::isLocalhostUrl(QUrl("file:///etc/passwd")));

    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl("http://127.0.0.1:8090")));
    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl("http://localhost:8090")));
    QVERIFY(CommerceDialog::isLocalhostUrl(QUrl("http://[::1]:8090")));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl("http://10.0.0.5:8090")));
    QVERIFY(!CommerceDialog::isLocalhostUrl(QUrl("https://example.com")));

    // QSB HORS index parser checks
    std::vector<int> qsbIdx;
    QVERIFY(QsbDialog::parseIndicesList("0, 5, 12 41", qsbIdx));
    QVERIFY(qsbIdx == (std::vector<int>{0, 5, 12, 41}));
    QVERIFY(!QsbDialog::parseIndicesList("", qsbIdx));
    QVERIFY(!QsbDialog::parseIndicesList("1, -2, 3", qsbIdx));
    QVERIFY(!QsbDialog::parseIndicesList("1, abc, 3", qsbIdx));

    // Loopback Bearer token generator checks
    const QString tok1 = ShieldedDialog::generateLoopbackTokenHex();
    const QString tok2 = ShieldedDialog::generateLoopbackTokenHex();
    QVERIFY(tok1.size() == 64);
    QVERIFY(tok2.size() == 64);
    QVERIFY(tok1 != tok2);

    // QSB public share bundle JSON checks (public-only, zero preimages)
    const QString shareJson = QsbDialog::buildPublicShareBundleJson(
        QStringLiteral("qst1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4m3v4r"),
        QStringLiteral("517551"),
        9783,
        QStringLiteral("Config_A"));
    UniValue parsedShare;
    QVERIFY(parsedShare.read(shareJson.toStdString()));
    QVERIFY(parsedShare.isObject());
    QVERIFY(find_value(parsedShare, "protocol").get_str() == "QSB");
    QVERIFY(find_value(parsedShare, "config").get_str() == "Config_A");
    QVERIFY(find_value(parsedShare, "address").get_str() == "qst1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4m3v4r");
    QVERIFY(find_value(parsedShare, "scriptPubKey").get_str() == "517551");
    QVERIFY(find_value(parsedShare, "script_size").getInt<int>() == 9783);
    QVERIFY(find_value(parsedShare, "contains_preimages").isBool());
    QVERIFY(!find_value(parsedShare, "contains_preimages").get_bool());

    // QSB public-only GPU grind bundle validator checks
    QString grindErr;
    UniValue validGrind(UniValue::VOBJ);
    validGrind.pushKV("contains_preimages", false);
    validGrind.pushKV("full_script_hex", "517551");
    validGrind.pushKV("pin_sig", "300602010102010101");
    QVERIFY(QsbDialog::validatePublicGrindBundle(validGrind, grindErr));

    UniValue unsafeFlag(UniValue::VOBJ);
    unsafeFlag.pushKV("contains_preimages", true);
    unsafeFlag.pushKV("full_script_hex", "517551");
    unsafeFlag.pushKV("pin_sig", "300602010102010101");
    QVERIFY(!QsbDialog::validatePublicGrindBundle(unsafeFlag, grindErr));

    UniValue leakedSecret = validGrind;
    leakedSecret.pushKV("hors_preimages", "deadbeef");
    QVERIFY(!QsbDialog::validatePublicGrindBundle(leakedSecret, grindErr));

    UniValue nestedLeak = validGrind;
    UniValue nestedObj(UniValue::VOBJ);
    nestedObj.pushKV("wallet_seed_hex", "001122");
    nestedLeak.pushKV("meta", nestedObj);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(nestedLeak, grindErr));

    UniValue missingFields(UniValue::VOBJ);
    missingFields.pushKV("contains_preimages", false);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(missingFields, grindErr));

    // Omni Class C SimpleSend / Shielded Peg-in payload encoder checks
    QString encodedOmni, omniErr;
    QVERIFY(QsbDialog::buildOmniClassCPayloadHex("00000000000000010000000005f5e100", encodedOmni, omniErr));
    QVERIFY(encodedOmni == QStringLiteral("6f6d6e6900000000000000010000000005f5e100"));
    // Already-prefixed payload is idempotent
    QVERIFY(QsbDialog::buildOmniClassCPayloadHex(encodedOmni, encodedOmni, omniErr));
    QVERIFY(encodedOmni == QStringLiteral("6f6d6e6900000000000000010000000005f5e100"));
    // Rejects odd-length, non-hex, and >80-byte payloads
    QVERIFY(!QsbDialog::buildOmniClassCPayloadHex("abc", encodedOmni, omniErr));
    QVERIFY(!QsbDialog::buildOmniClassCPayloadHex("zzzz", encodedOmni, omniErr));
    QVERIFY(!QsbDialog::buildOmniClassCPayloadHex(QString(160, 'a'), encodedOmni, omniErr));

    // OP_RETURN payload classifier & bounds validation
    QString payloadKind, payloadErr;
    QVERIFY(QsbDialog::validateOpReturnPayloadHex("", payloadKind, payloadErr));
    QVERIFY(QsbDialog::validateOpReturnPayloadHex(encodedOmni, payloadKind, payloadErr));
    QVERIFY(payloadKind.contains("Omni"));
    const QString msc1Hex = QStringLiteral("4d534331") + QString(16, '1') + QStringLiteral("00000001") + QString(64, '2');
    QVERIFY(QsbDialog::validateOpReturnPayloadHex(msc1Hex, payloadKind, payloadErr));
    QVERIFY(payloadKind.contains("MSC1"));
    QVERIFY(!QsbDialog::validateOpReturnPayloadHex(QString(162, 'a'), payloadKind, payloadErr));

    // GPU solution JSON loader checks
    quint32 solLock = 0, solSeq = 0;
    std::vector<int> solR1, solR2;
    QString solErr;
    QVERIFY(QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":700123,\"sequence\":4294967290,\"round1_indices\":[0,1,2],\"round2_indices\":[3,4,5]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(solLock == 700123U);
    QVERIFY(solSeq == 4294967290U);
    QVERIFY(solR1 == (std::vector<int>{0, 1, 2}));
    QVERIFY(solR2 == (std::vector<int>{3, 4, 5}));
    // Default sequence when omitted
    QVERIFY(QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"nLockTime\":42,\"r1\":[7],\"r2\":[8]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(solLock == 42U);
    QVERIFY(solSeq == 0xfffffffeU);
    // Rejects missing fields, negative indices, and out-of-range locktime
    QVERIFY(!QsbDialog::parseGpuSolutionJson(QStringLiteral("{}"), solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":-1,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1,\"round1_indices\":[-2],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
#endif
}
