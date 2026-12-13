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
#endif
}
