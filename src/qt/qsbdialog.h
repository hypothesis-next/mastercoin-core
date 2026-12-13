// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_QSBDIALOG_H
#define BITCOIN_QT_QSBDIALOG_H

#include <QWidget>

#include <string>
#include <vector>

class WalletModel;
class UniValue;

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;

/**
 * Mastercoin-Qt tab for Quantum-Safe Bitcoin (QSB) address creation, funding,
 * and quantum-safe spending (including optional Omni OP_RETURN payloads).
 *
 * Executes QSB RPCs in-process via WalletModel::node().executeRpc() against the
 * currently selected wallet — zero network hop and zero new dependencies.
 */
class QsbDialog : public QWidget
{
    Q_OBJECT

public:
    explicit QsbDialog(QWidget* parent = nullptr);
    ~QsbDialog() override = default;

    void setWalletModel(WalletModel* model);

    /**
     * Parses a comma/whitespace-separated list of non-negative HORS indices
     * (e.g. "1, 4, 12, 33") into `out`. Returns false if empty or malformed.
     */
    static bool parseIndicesList(const QString& text, std::vector<int>& out);

private Q_SLOTS:
    void onRefreshPoolClicked();
    void onCreateAddressClicked();
    void onCopyAddressClicked();
    void onFundAddressClicked();
    void onRegisterFundingClicked();
    void onCreateSpendClicked();

private:
    bool runWalletRpc(const std::string& method, const UniValue& params, UniValue& resultOut, QString& errOut);
    void setStatus(const QString& text, bool isError = false);

    WalletModel* m_walletModel{nullptr};

    QLabel* m_statusLabel{nullptr};

    // Pool status
    QPushButton* m_refreshPoolBtn{nullptr};
    QPlainTextEdit* m_poolStatusOutput{nullptr};

    // Create QSB address
    QComboBox* m_configCombo{nullptr};
    QPushButton* m_createAddrBtn{nullptr};
    QLineEdit* m_qsbAddrEdit{nullptr};
    QPushButton* m_copyAddrBtn{nullptr};
    QPlainTextEdit* m_createAddrOutput{nullptr};

    // Fund / Register QSB funding
    QLineEdit* m_fundAddrEdit{nullptr};
    QLineEdit* m_fundAmountEdit{nullptr};
    QPushButton* m_fundBtn{nullptr};
    QLineEdit* m_regTxidEdit{nullptr};
    QSpinBox* m_regVoutSpin{nullptr};
    QPushButton* m_regFundingBtn{nullptr};
    QPlainTextEdit* m_fundOutput{nullptr};

    // Create QSB spend
    QLineEdit* m_spendTxidEdit{nullptr};
    QSpinBox* m_spendVoutSpin{nullptr};
    QLineEdit* m_spendDestEdit{nullptr};
    QLineEdit* m_spendLocktimeEdit{nullptr};
    QLineEdit* m_round1Edit{nullptr};
    QLineEdit* m_round2Edit{nullptr};
    QLineEdit* m_omniPayloadEdit{nullptr};
    QLineEdit* m_helperTxidEdit{nullptr};
    QSpinBox* m_helperVoutSpin{nullptr};
    QPushButton* m_createSpendBtn{nullptr};
    QPlainTextEdit* m_spendOutput{nullptr};
};

#endif // BITCOIN_QT_QSBDIALOG_H
