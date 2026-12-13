// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_LIGHTMODETESTS_H
#define BITCOIN_QT_TEST_LIGHTMODETESTS_H

#include <QObject>
#include <QTest>

class LightModeTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void proxyUrlSecurityPolicy();
    void rawTxHexValidation();
    void rpcRequestAndResponseParsing();
    void lightModeArgsDisableP2PAndRespectOverride();
    void lightModeDialogLiveMockProxyCheck();
};

#endif // BITCOIN_QT_TEST_LIGHTMODETESTS_H
