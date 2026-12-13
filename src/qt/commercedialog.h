// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_COMMERCEDIALOG_H
#define BITCOIN_QT_COMMERCEDIALOG_H

#include <QUrl>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QNetworkAccessManager;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;

/**
 * Thin Mastercoin-Qt tab for Commerce, Gasless MetaDEx Quotes, and 2-of-3 Escrow Drafts.
 *
 * Talks exclusively to a local `mastercoin-sponsor` HTTP daemon
 * (default `http://127.0.0.1:8090`). Remote hosts are rejected.
 */
class CommerceDialog : public QWidget
{
    Q_OBJECT

public:
    explicit CommerceDialog(QWidget* parent = nullptr);
    ~CommerceDialog() override = default;

    /** Returns true iff url uses http:// on a strict loopback host (127.0.0.1, localhost, ::1). */
    static bool isLocalhostUrl(const QUrl& url);

private Q_SLOTS:
    void onRefreshStatusClicked();
    void onOpenWebUiClicked();
    void onSimulateQuoteClicked();
    void onDraftEscrowClicked();

private:
    bool validateEndpoint(QUrl& baseOut);
    void setStatus(const QString& text, bool isError = false);

    QNetworkAccessManager* m_nam{nullptr};

    QLineEdit* m_urlEdit{nullptr};
    QPushButton* m_refreshBtn{nullptr};
    QPushButton* m_openWebUiBtn{nullptr};
    QLabel* m_statusLabel{nullptr};
    QPlainTextEdit* m_sponsorSummary{nullptr};

    QSpinBox* m_sellPropSpin{nullptr};
    QSpinBox* m_buyPropSpin{nullptr};
    QLineEdit* m_sellAmtEdit{nullptr};
    QPushButton* m_quoteBtn{nullptr};
    QPlainTextEdit* m_quoteResult{nullptr};

    QSpinBox* m_escrowPropSpin{nullptr};
    QLineEdit* m_escrowAmtEdit{nullptr};
    QLineEdit* m_buyerPkEdit{nullptr};
    QLineEdit* m_sellerPkEdit{nullptr};
    QLineEdit* m_agentPkEdit{nullptr};
    QComboBox* m_escrowModeCombo{nullptr};
    QPushButton* m_draftEscrowBtn{nullptr};
    QPlainTextEdit* m_escrowResult{nullptr};
};

#endif // BITCOIN_QT_COMMERCEDIALOG_H
