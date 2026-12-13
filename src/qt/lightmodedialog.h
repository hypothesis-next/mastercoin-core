// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_LIGHTMODEDIALOG_H
#define BITCOIN_QT_LIGHTMODEDIALOG_H

#include <QString>
#include <QUrl>
#include <QWidget>

#include <functional>

class ArgsManager;
class QCheckBox;
class QJsonArray;
class QJsonObject;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;

/**
 * 0-Download Light Mode tab for Mastercoin-Qt.
 *
 * Lets Mastercoin-Qt start with zero P2P blockchain download (`-light` or
 * persistent QSettings toggle `fLightMode`), suppresses the IBD sync overlay,
 * and queries a hardened `mastercoin-proxy` JSON-RPC endpoint for live chain
 * status, Omni/Mastercoin address balances, transaction inspection, and raw
 * signed transaction broadcasting.
 */
class LightModeDialog : public QWidget
{
    Q_OBJECT

public:
    static constexpr const char* SETTINGS_KEY_ENABLED = "fLightMode";
    static constexpr const char* SETTINGS_KEY_PROXY_URL = "strLightProxyUrl";
    static constexpr const char* DEFAULT_PROXY_URL = "http://127.0.0.1:8338";

    explicit LightModeDialog(QWidget* parent = nullptr);

    /** Returns true when Light Mode (`-light`) is active for this session. */
    static bool isLightModeActive();

    /**
     * Resolves CLI `-light` / `-nolight` and QSettings `fLightMode`, and if
     * enabled sets P2P-off soft args (`-networkactive=0`, `-listen=0`,
     * `-dnsseed=0`, `-discover=0`, `-fixedseeds=0`, `-upnp=0`, `-natpmp=0`)
     * so zero blocks are downloaded.
     */
    static bool applyLightModeArgs(ArgsManager& args, bool settingsEnabled);

    /**
     * Enforces transport security for the Light Proxy URL:
     *  - `http://` is permitted ONLY on loopback (`127.0.0.1`, `localhost`, `::1`).
     *  - `https://` is permitted for any valid non-empty host (remote TLS proxy).
     *  - Any other scheme or cleartext remote `http://` is rejected.
     */
    static bool isAllowedProxyUrl(const QUrl& url);

    /** Validates a raw hex transaction string before broadcasting via sendrawtransaction. */
    static bool isValidRawTxHex(const QString& hex);

    /** Builds a JSON-RPC 2.0 request body for `mastercoin-proxy`. */
    static QByteArray buildRpcRequest(const QString& method, const QJsonArray& params, int id = 1);

    /** Parses a JSON-RPC response, returning true on success or populating `errorOut`. */
    static bool parseRpcResponse(const QByteArray& body, QJsonObject& parsedOut, QString& errorOut);

    /** Returns the configured proxy URL (CLI `-lightproxy` > QSettings > default). */
    static QString defaultProxyUrl();

public Q_SLOTS:
    void onCheckProxyClicked();

private Q_SLOTS:
    void onLightToggleChanged(int state);
    void onSaveProxyClicked();
    void onLookupAddressClicked();
    void onLookupTxClicked();
    void onBroadcastRawTxClicked();

private:
    bool validateProxyConfig(QUrl& urlOut, QString& apiKeyOut);
    void sendProxyRpc(const QString& method,
                      const QJsonArray& params,
                      std::function<void(const QJsonObject&, qint64 elapsedMs)> onOk,
                      std::function<void(const QString&)> onErr);

    QNetworkAccessManager* m_nam{nullptr};
    QLabel* m_modeBanner{nullptr};
    QCheckBox* m_lightModeCheck{nullptr};
    QLineEdit* m_proxyUrlEdit{nullptr};
    QLineEdit* m_apiKeyEdit{nullptr};
    QPushButton* m_checkProxyBtn{nullptr};
    QPushButton* m_saveProxyBtn{nullptr};
    QLabel* m_proxyStatusLabel{nullptr};

    QLineEdit* m_addressEdit{nullptr};
    QPushButton* m_lookupAddrBtn{nullptr};
    QTableWidget* m_balanceTable{nullptr};

    QLineEdit* m_txidEdit{nullptr};
    QPushButton* m_lookupTxBtn{nullptr};
    QPlainTextEdit* m_rawTxEdit{nullptr};
    QPushButton* m_broadcastBtn{nullptr};
    QPlainTextEdit* m_outputLog{nullptr};

    int m_nextRpcId{1};
};

#endif // BITCOIN_QT_LIGHTMODEDIALOG_H
