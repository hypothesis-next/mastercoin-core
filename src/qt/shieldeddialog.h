// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_SHIELDEDDIALOG_H
#define BITCOIN_QT_SHIELDEDDIALOG_H

#include <QUrl>
#include <QWidget>

class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

/**
 * Thin Mastercoin-Qt tab for the Phase 4 Shielded Layer.
 *
 * Talks exclusively to a local `mastercoin-shielded-wallet` HTTP daemon
 * (default `http://127.0.0.1:18710`) using constant-time Bearer token auth.
 * Remote hosts are strictly rejected so Bearer tokens never leave loopback.
 */
class ShieldedDialog : public QWidget
{
    Q_OBJECT

public:
    explicit ShieldedDialog(QWidget* parent = nullptr);
    ~ShieldedDialog() override = default;

    /** Returns true iff url uses http:// on a strict loopback host (127.0.0.1, localhost, ::1). */
    static bool isLocalhostUrl(const QUrl& url);

private Q_SLOTS:
    void onSyncClicked();
    void onRefreshClicked();
    void onCopyAddressClicked();
    void onSendClicked();
    void onExportAuditKeyClicked();

private:
    bool validateEndpoint(QUrl& baseOut, QString& tokenOut);
    void setStatus(const QString& text, bool isError = false);
    void fetchAddress(const QUrl& base, const QString& token);
    void fetchBalances(const QUrl& base, const QString& token);
    void populateBalancesTable(const QJsonObject& balancesObj, int noteCount);

    QNetworkAccessManager* m_nam{nullptr};

    QLineEdit* m_urlEdit{nullptr};
    QLineEdit* m_tokenEdit{nullptr};
    QPushButton* m_syncBtn{nullptr};
    QPushButton* m_refreshBtn{nullptr};
    QLabel* m_statusLabel{nullptr};

    QPlainTextEdit* m_addressDisplay{nullptr};
    QPushButton* m_copyAddrBtn{nullptr};
    QString m_lastAddressJson;

    QTableWidget* m_balancesTable{nullptr};
    QLabel* m_noteCountLabel{nullptr};

    QPlainTextEdit* m_recipientJsonEdit{nullptr};
    QSpinBox* m_assetIdSpin{nullptr};
    QLineEdit* m_amountEdit{nullptr};
    QLineEdit* m_memoEdit{nullptr};
    QPushButton* m_sendBtn{nullptr};
    QLabel* m_sendResultLabel{nullptr};

    QPushButton* m_exportAuditBtn{nullptr};
    QPlainTextEdit* m_auditKeyDisplay{nullptr};
};

#endif // BITCOIN_QT_SHIELDEDDIALOG_H
