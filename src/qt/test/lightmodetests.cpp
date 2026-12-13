// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/lightmodetests.h>

#include <qt/lightmodedialog.h>
#include <util/system.h>

#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>

#include <memory>

void LightModeTests::proxyUrlSecurityPolicy()
{
    // Loopback HTTP allowed (local or SSH-tunneled mastercoin-proxy)
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://127.0.0.1:8338"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://localhost:8332"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://[::1]:8338"))));

    // Remote HTTPS allowed (TLS-terminated mastercoin-proxy)
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://proxy.mastercoin.example"))));
    QVERIFY(LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("https://192.168.1.20:8443"))));

    // Cleartext HTTP to non-loopback hosts MUST be refused (protects X-API-Key)
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://192.168.1.20:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://example.com:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("http://0.0.0.0:8338"))));

    // Disallowed schemes & malformed URLs refused
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("file:///etc/passwd"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("ftp://127.0.0.1:8338"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl(QStringLiteral("not-a-url"))));
    QVERIFY(!LightModeDialog::isAllowedProxyUrl(QUrl()));
}

void LightModeTests::rawTxHexValidation()
{
    QVERIFY(LightModeDialog::isValidRawTxHex(QStringLiteral("0200000001abcdef")));
    QVERIFY(LightModeDialog::isValidRawTxHex(QStringLiteral("  DEADBEEF00  ")));
    QVERIFY(!LightModeDialog::isValidRawTxHex(QString()));
    QVERIFY(!LightModeDialog::isValidRawTxHex(QStringLiteral("abc"))); // odd length
    QVERIFY(!LightModeDialog::isValidRawTxHex(QStringLiteral("zzzz"))); // non-hex
    QVERIFY(!LightModeDialog::isValidRawTxHex(QString(200002, QLatin1Char('a')))); // exceeds 100 KB cap
}

void LightModeTests::rpcRequestAndResponseParsing()
{
    QJsonArray params;
    params.append(QStringLiteral("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"));
    const QByteArray body = LightModeDialog::buildRpcRequest(QStringLiteral("omni_getallbalancesforaddress"), params, 7);
    const QJsonDocument reqDoc = QJsonDocument::fromJson(body);
    QVERIFY(reqDoc.isObject());
    QCOMPARE(reqDoc.object().value(QStringLiteral("method")).toString(), QStringLiteral("omni_getallbalancesforaddress"));
    QCOMPARE(reqDoc.object().value(QStringLiteral("id")).toInt(), 7);

    QJsonObject parsed;
    QString err;
    QVERIFY(LightModeDialog::parseRpcResponse(R"({"jsonrpc":"2.0","id":7,"result":{"chain":"signet","blocks":250000}})", parsed, err));
    QCOMPARE(parsed.value(QStringLiteral("result")).toObject().value(QStringLiteral("chain")).toString(), QStringLiteral("signet"));

    QVERIFY(!LightModeDialog::parseRpcResponse(R"({"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}})", parsed, err));
    QVERIFY(err.contains(QStringLiteral("Method not found")));

    QVERIFY(!LightModeDialog::parseRpcResponse("not json", parsed, err));
}

void LightModeTests::lightModeArgsDisableP2PAndRespectOverride()
{
    ArgsManager args;
    args.AddArg("-light", "", ArgsManager::ALLOW_ANY, OptionsCategory::GUI);
    args.AddArg("-networkactive", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-listen", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-listenonion", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-discover", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-dnsseed", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-fixedseeds", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-upnp", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-natpmp", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    // Disabled when neither CLI nor QSettings requests light mode
    QVERIFY(!LightModeDialog::applyLightModeArgs(args, false));
    QVERIFY(!args.GetBoolArg("-light", false));

    // Enabled via saved QSettings -> disables P2P sync completely
    QVERIFY(LightModeDialog::applyLightModeArgs(args, true));
    QVERIFY(args.GetBoolArg("-light", false));
    QVERIFY(!args.GetBoolArg("-networkactive", true));
    QVERIFY(!args.GetBoolArg("-listen", true));
    QVERIFY(!args.GetBoolArg("-dnsseed", true));
    QVERIFY(!args.GetBoolArg("-fixedseeds", true));

    // Explicit `-nolight` CLI flag overrides saved QSettings=true
    ArgsManager argsOverride;
    argsOverride.AddArg("-light", "", ArgsManager::ALLOW_ANY, OptionsCategory::GUI);
    argsOverride.AddArg("-networkactive", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsOverride.ForceSetArg("-light", "0");
    QVERIFY(!LightModeDialog::applyLightModeArgs(argsOverride, true));
    QVERIFY(!argsOverride.GetBoolArg("-light", false));
    QVERIFY(argsOverride.GetBoolArg("-networkactive", true));
}

void LightModeTests::lightModeDialogLiveMockProxyCheck()
{
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    const quint16 port = server.serverPort();

    bool sawApiKey = false;
    bool sawGetBlockchainInfo = false;
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        QTcpSocket* sock = server.nextPendingConnection();
        auto buf = std::make_shared<QByteArray>();
        auto replied = std::make_shared<bool>(false);
        QObject::connect(sock, &QTcpSocket::readyRead, sock, [sock, buf, replied, &sawApiKey, &sawGetBlockchainInfo]() {
            if (*replied) return;
            buf->append(sock->readAll());
            const int sep = buf->indexOf("\r\n\r\n");
            if (sep < 0) return;
            const QByteArray hdrs = buf->left(sep);
            int contentLen = 0;
            for (const QByteArray& line : hdrs.split('\n')) {
                if (line.toLower().startsWith("content-length:")) {
                    contentLen = line.mid(15).trimmed().toInt();
                }
            }
            if (buf->size() < sep + 4 + contentLen) return;
            *replied = true;
            if (buf->contains("X-API-Key: test-light-key")) sawApiKey = true;
            if (buf->contains("getblockchaininfo")) sawGetBlockchainInfo = true;
            const QByteArray body = R"({"jsonrpc":"2.0","id":1,"result":{"chain":"signet","blocks":123456,"headers":123456,"bestblockhash":"00000000abcdef1234567890"}})";
            const QByteArray resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: " + QByteArray::number(body.size()) + "\r\n"
                "Connection: close\r\n\r\n" + body;
            sock->write(resp);
            sock->flush();
            sock->disconnectFromHost();
        });
    });

    LightModeDialog dlg;
    auto edits = dlg.findChildren<QLineEdit*>();
    QVERIFY(edits.size() >= 2);
    edits[0]->setText(QStringLiteral("http://127.0.0.1:%1").arg(port));
    edits[1]->setText(QStringLiteral("test-light-key"));

    dlg.onCheckProxyClicked();

    QEventLoop loop;
    QTimer::singleShot(400, &loop, &QEventLoop::quit);
    loop.exec();

    QVERIFY(sawApiKey);
    QVERIFY(sawGetBlockchainInfo);

    bool foundHeight = false;
    for (QLabel* lbl : dlg.findChildren<QLabel*>()) {
        if (lbl->text().contains(QStringLiteral("123456")) && lbl->text().contains(QStringLiteral("signet"))) {
            foundHeight = true;
            break;
        }
    }
    QVERIFY(foundHeight);
}
