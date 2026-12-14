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
#include <chainparams.h>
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

    // QSB public-only GPU grind bundle strict schema allowlist checks
    // (must accept real exportqsbgrind fields including txin0_preimage_hex & helpers_preimage_hex!)
    QString grindErr;
    UniValue r1Dummies(UniValue::VARR);
    r1Dummies.push_back("300602010102010201");
    r1Dummies.push_back("300602010102010301");
    UniValue r2Dummies(UniValue::VARR);
    r2Dummies.push_back("300602010102010401");
    r2Dummies.push_back("300602010102010501");

    UniValue validGrind(UniValue::VOBJ);
    validGrind.pushKV("funding_txid", std::string(64, 'a'));
    validGrind.pushKV("funding_vout", 0);
    validGrind.pushKV("funding_value_sat", 1000000);
    validGrind.pushKV("helper_txid", std::string(64, 'b'));
    validGrind.pushKV("helper_vout", 1);
    validGrind.pushKV("helper_value_sat", 50000);
    validGrind.pushKV("helper_sequence", 4294967294);
    validGrind.pushKV("dest_address", "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0l98cr");
    validGrind.pushKV("dest_is_qsb", false);
    validGrind.pushKV("dest_script_hex", "00140000000000000000000000000000000000000000");
    validGrind.pushKV("output_value_sat", 1019000);
    validGrind.pushKV("fee_sat", 31000);
    validGrind.pushKV("tx_version", 1);
    validGrind.pushKV("input_count", 2);
    validGrind.pushKV("vout_count", 1);
    validGrind.pushKV("qsb_input_index", 1);
    validGrind.pushKV("dest_is_own_qsb", false);
    validGrind.pushKV("dest_payment_code", "qsbt1qqqqqqqqqqqq");
    validGrind.pushKV("hash_mode", "sha256");
    validGrind.pushKV("n", 2);
    validGrind.pushKV("t1_signed", 1);
    validGrind.pushKV("t1_bonus", 0);
    validGrind.pushKV("t2_signed", 1);
    validGrind.pushKV("t2_bonus", 0);
    validGrind.pushKV("full_script_hex", "517551");
    validGrind.pushKV("pin_sig", "300602010102010101");
    validGrind.pushKV("sig_r1", "300602010102010601");
    validGrind.pushKV("sig_r2", "300602010102010701");
    validGrind.pushKV("pin_scriptcode_sha256", std::string(64, 'c'));
    validGrind.pushKV("round1_dummy_sigs", r1Dummies);
    validGrind.pushKV("round2_dummy_sigs", r2Dummies);
    validGrind.pushKV("txin0_preimage_hex", "00000000000000000000000000000000000000000000000000000000000000000000000000feffffff");
    validGrind.pushKV("helpers_preimage_hex", "00000000000000000000000000000000000000000000000000000000000000000000000000feffffff");
    validGrind.pushKV("txin1_prefix_hex", "111111111111111111111111111111111111111111111111111111111111111100000000");
    validGrind.pushKV("qsb_outpoint_prefix_hex", "111111111111111111111111111111111111111111111111111111111111111100000000");
    validGrind.pushKV("serialized_output_hex", "01000000000000000151");
    validGrind.pushKV("serialized_outputs_hex", "01000000000000000151");
    validGrind.pushKV("pin_prefix_hex", "0100000002");
    validGrind.pushKV("contains_preimages", false);
    QVERIFY(QsbDialog::validatePublicGrindBundle(validGrind, grindErr));

    // Rejects contains_preimages == true
    UniValue unsafeFlag = validGrind;
    unsafeFlag.pushKV("contains_preimages", true);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(unsafeFlag, grindErr));

    // Rejects ANY unexpected key (strict allowlist)
    UniValue leakedSecret = validGrind;
    leakedSecret.pushKV("hors_preimages", "deadbeef");
    QVERIFY(!QsbDialog::validatePublicGrindBundle(leakedSecret, grindErr));

    UniValue unknownMeta = validGrind;
    UniValue nestedObj(UniValue::VOBJ);
    nestedObj.pushKV("wallet_seed_hex", "001122");
    unknownMeta.pushKV("meta", nestedObj);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(unknownMeta, grindErr));

    // Rejects duplicate top-level JSON key (e.g. second contains_preimages)
    UniValue dupKeyObj;
    QVERIFY(dupKeyObj.read(
        "{\"contains_preimages\":false,\"contains_preimages\":true,"
        "\"full_script_hex\":\"51\",\"pin_sig\":\"01\",\"sig_r1\":\"02\","
        "\"sig_r2\":\"03\",\"pin_prefix_hex\":\"04\","
        "\"round1_dummy_sigs\":[\"aa\"],\"round2_dummy_sigs\":[\"bb\"]}"));
    QVERIFY(!QsbDialog::validatePublicGrindBundle(dupKeyObj, grindErr));

    // Rejects duplicate dummy_sig across Round 1 and Round 2
    UniValue dupDummy = validGrind;
    dupDummy.pushKV("round2_dummy_sigs", r1Dummies);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(dupDummy, grindErr));

    UniValue missingFields(UniValue::VOBJ);
    missingFields.pushKV("contains_preimages", false);
    QVERIFY(!QsbDialog::validatePublicGrindBundle(missingFields, grindErr));

    // Shielded Pool MSC1 checkpoint anchor encoder checks (exact 48 bytes)
    QString encodedAnchor, anchorErr;
    QVERIFY(QsbDialog::buildShieldedMsc1AnchorHex(
        QString(16, '1'), 42U, QString(64, '2'), encodedAnchor, anchorErr));
    QVERIFY(encodedAnchor == QStringLiteral("4d534331") + QString(16, '1') + QStringLiteral("0000002a") + QString(64, '2'));
    QVERIFY(encodedAnchor.size() == 96);
    QVERIFY(!QsbDialog::buildShieldedMsc1AnchorHex("1234", 1U, QString(64, '2'), encodedAnchor, anchorErr));
    QVERIFY(!QsbDialog::buildShieldedMsc1AnchorHex(QString(16, 'z'), 1U, QString(64, '2'), encodedAnchor, anchorErr));
    QVERIFY(!QsbDialog::buildShieldedMsc1AnchorHex(QString(16, '1'), 1U, "abcd", encodedAnchor, anchorErr));

    // OP_RETURN payload classifier & QSB_BLOCK-gated Omni Class C rule (Issue #162)
    QString payloadKind, payloadErr;
    QVERIFY(QsbDialog::validateOpReturnPayloadHex("", payloadKind, payloadErr));
    // On mainnet (QSB_BLOCK == NEVER_ACTIVATED_BLOCK), Omni Class C ("omni" / 6f6d6e69) MUST be rejected fail-closed!
    SelectParams(CBaseChainParams::MAIN);
    QVERIFY(!QsbDialog::validateOpReturnPayloadHex(
        QStringLiteral("6f6d6e6900000000000000010000000005f5e100"), payloadKind, payloadErr));
    QVERIFY(payloadErr.contains("Omni Class C"));
    // On signet (QSB_BLOCK == 0), valid >= 8-byte Omni Class C payloads are accepted, while truncated (< 8B) are rejected
    SelectParams(CBaseChainParams::SIGNET);
    QVERIFY(QsbDialog::validateOpReturnPayloadHex(
        QStringLiteral("6f6d6e6900000000000000010000000005f5e100"), payloadKind, payloadErr));
    QVERIFY(payloadKind.contains("Omni Class C"));
    QVERIFY(!QsbDialog::validateOpReturnPayloadHex(QStringLiteral("6f6d6e690000"), payloadKind, payloadErr));
    SelectParams(CBaseChainParams::MAIN);
    QVERIFY(QsbDialog::validateOpReturnPayloadHex(encodedAnchor, payloadKind, payloadErr));
    QVERIFY(payloadKind.contains("MSC1"));
    QVERIFY(!QsbDialog::validateOpReturnPayloadHex(QString(162, 'a'), payloadKind, payloadErr));

    // GPU solution JSON loader checks (exception-safe against hostile inputs)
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
    // Rejects missing fields, negative indices, floats, scientific notation,
    // overflows, duplicate keys, conflicting aliases, null, and >64 indices
    // without throwing or clobbering out-parameters.
    QVERIFY(!QsbDialog::parseGpuSolutionJson(QStringLiteral("{}"), solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":-1,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1.5,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1e5,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":99999999999999999999,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1,\"locktime\":2,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1,\"nLockTime\":2,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":null,\"nLockTime\":2,\"round1_indices\":[0],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1,\"round1_indices\":[-2],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    QVERIFY(!QsbDialog::parseGpuSolutionJson(
        QStringLiteral("{\"locktime\":1,\"round1_indices\":[1.25],\"round2_indices\":[1]}"),
        solLock, solSeq, solR1, solR2, solErr));
    // Verify out-params were NOT clobbered by any failed parse above
    QVERIFY(solLock == 42U);
    QVERIFY(solSeq == 0xfffffffeU);

    // Mastercoin Shielded Unified Address (msc1...) — cross-language parity with Rust wallet_daemon.rs
    const QString spendHex = QStringLiteral("02") + QString(64, '2');
    const QString x25519Hex = QString(64, '3');
    const QString mlkemHex = QString(2368, '4');
    QString unifiedAddr, uErr;
    QVERIFY(ShieldedDialog::encodeUnifiedAddress(spendHex, x25519Hex, mlkemHex, unifiedAddr, uErr));
    QVERIFY(unifiedAddr.size() == 2011);
    QVERIFY(unifiedAddr.startsWith(QStringLiteral("msc1qypzyg3zyg3zyg3zyg3zyg3zyg3")));
    QVERIFY(unifiedAddr.endsWith(QStringLiteral("yg3zyg3zyg3zyg3zyg3zyg3zyhnqzn9g")));
    QVERIFY(!unifiedAddr.contains('{'));
    QVERIFY(!unifiedAddr.contains('"'));
    QVERIFY(!unifiedAddr.contains(':'));

    // Decode lowercase, uppercase, and backward-compatible legacy JSON
    QString decSpend, decX, decKem;
    QVERIFY(ShieldedDialog::decodeRecipientAddress(unifiedAddr, decSpend, decX, decKem, uErr));
    QVERIFY(decSpend == spendHex);
    QVERIFY(decX == x25519Hex);
    QVERIFY(decKem == mlkemHex);

    QVERIFY(ShieldedDialog::decodeRecipientAddress(unifiedAddr.toUpper(), decSpend, decX, decKem, uErr));
    QVERIFY(decSpend == spendHex);
    QVERIFY(decX == x25519Hex);
    QVERIFY(decKem == mlkemHex);

    const QString legacyJson = QStringLiteral("{\"spend_pk\":\"%1\",\"x25519_pk\":\"%2\",\"mlkem768_ek\":\"%3\"}")
                                   .arg(spendHex, x25519Hex, mlkemHex);
    QVERIFY(ShieldedDialog::decodeRecipientAddress(legacyJson, decSpend, decX, decKem, uErr));

    // Network-scoped HRPs: Signet/Testnet (tmsc1...) and Regtest (rmsc1...) + cross-network rejection
    QString signetAddr, regtestAddr;
    QVERIFY(ShieldedDialog::encodeUnifiedAddress(spendHex, x25519Hex, mlkemHex, signetAddr, uErr, QStringLiteral("tmsc")));
    QVERIFY(signetAddr.startsWith(QStringLiteral("tmsc1")));
    QVERIFY(ShieldedDialog::decodeRecipientAddress(signetAddr, decSpend, decX, decKem, uErr, QStringLiteral("tmsc")));
    QVERIFY(decSpend == spendHex);
    // Mainnet decoder must reject tmsc1... and Signet decoder must reject msc1...
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(signetAddr, decSpend, decX, decKem, uErr, QStringLiteral("msc")));
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(unifiedAddr, decSpend, decX, decKem, uErr, QStringLiteral("tmsc")));
    // Stripping leading 't' from tmsc1... must fail checksum on mainnet (HRP-bound domain)
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(signetAddr.mid(1), decSpend, decX, decKem, uErr, QStringLiteral("msc")));

    QVERIFY(ShieldedDialog::encodeUnifiedAddress(spendHex, x25519Hex, mlkemHex, regtestAddr, uErr, QStringLiteral("rmsc")));
    QVERIFY(regtestAddr.startsWith(QStringLiteral("rmsc1")));
    QVERIFY(ShieldedDialog::decodeRecipientAddress(regtestAddr, decSpend, decX, decKem, uErr, QStringLiteral("rmsc")));
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(regtestAddr, decSpend, decX, decKem, uErr, QStringLiteral("tmsc")));
    QVERIFY(decSpend == spendHex);

    // Negative cases: checksum corruption, mixed case, bad prefix, truncation, invalid spend_pk prefix, all-zero x25519
    QString badChecksum = unifiedAddr;
    badChecksum[10] = (badChecksum[10] == QLatin1Char('q')) ? QLatin1Char('p') : QLatin1Char('q');
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(badChecksum, decSpend, decX, decKem, uErr));

    QString mixedCase = unifiedAddr;
    mixedCase[0] = QLatin1Char('M');
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(mixedCase, decSpend, decX, decKem, uErr));

    QVERIFY(!ShieldedDialog::decodeRecipientAddress(QStringLiteral("qsb1") + unifiedAddr.mid(4), decSpend, decX, decKem, uErr));
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(QStringLiteral("mscs1") + unifiedAddr.mid(4), decSpend, decX, decKem, uErr));
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(QStringLiteral("msc1:") + unifiedAddr.mid(4), decSpend, decX, decKem, uErr));
    QVERIFY(!ShieldedDialog::decodeRecipientAddress(unifiedAddr.left(100), decSpend, decX, decKem, uErr));

    const QString badSpendPrefix = QStringLiteral("04") + QString(64, '2');
    QVERIFY(!ShieldedDialog::encodeUnifiedAddress(badSpendPrefix, x25519Hex, mlkemHex, unifiedAddr, uErr));
    QVERIFY(!ShieldedDialog::encodeUnifiedAddress(spendHex, QString(64, '0'), mlkemHex, unifiedAddr, uErr));
#endif
}
