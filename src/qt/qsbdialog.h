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

    /**
     * Builds a strictly public-only JSON share bundle containing the QSB
     * Bech32 address and full bare scriptPubKey hex (zero secret preimages).
     */
    static QString buildPublicShareBundleJson(const QString& address,
                                              const QString& scriptPubKeyHex,
                                              int scriptSize,
                                              const QString& config = QStringLiteral("Config_A"));

    /**
     * Verifies an exportqsbgrind JSON object is strictly public-only
     * (contains_preimages == false, no secret key fields recursively,
     * non-empty script/pin).
     */
    static bool validatePublicGrindBundle(const UniValue& bundle, QString& errOut);

    /**
     * Prepends the 4-byte Omni Class C magic prefix ("omni" = 6f6d6e69) to a
     * hex payload from omni_createpayload_simplesend and enforces <= 80 bytes.
     */
    static bool buildOmniClassCPayloadHex(const QString& rawSimpleSendHex,
                                          QString& classCHexOut,
                                          QString& errOut);

private Q_SLOTS:
    void onRefreshPoolClicked();
    void onCreateAddressClicked();
    void onCopyAddressClicked();
    void onCopyScriptClicked();
    void onCopyShareBundleClicked();
    void onSaveShareBundleClicked();
    void onFundAddressClicked();
    void onRegisterFundingClicked();
    void onEncodeOmniPayloadClicked();
    void onExportGrindClicked();
    void onCopyGrindClicked();
    void onSaveGrindClicked();
    void onCreateSpendClicked();
    void onCopySpendHexClicked();

private:
    bool runWalletRpc(const std::string& method, const UniValue& params, UniValue& resultOut, QString& errOut);
    void setStatus(const QString& text, bool isError = false);

    WalletModel* m_walletModel{nullptr};

    QLabel* m_statusLabel{nullptr};

    // Pool status
    QPushButton* m_refreshPoolBtn{nullptr};
    QPlainTextEdit* m_poolStatusOutput{nullptr};

    // Create QSB address & public script export
    QComboBox* m_configCombo{nullptr};
    QPushButton* m_createAddrBtn{nullptr};
    QLineEdit* m_qsbAddrEdit{nullptr};
    QPushButton* m_copyAddrBtn{nullptr};
    QPushButton* m_copyScriptBtn{nullptr};
    QPushButton* m_copyShareBundleBtn{nullptr};
    QPushButton* m_saveShareBundleBtn{nullptr};
    QPlainTextEdit* m_createAddrOutput{nullptr};
    QString m_lastCreatedAddress;
    QString m_lastCreatedScriptHex;
    QString m_lastCreatedConfig;
    int m_lastCreatedScriptSize{0};

    // Fund / Register QSB funding
    QLineEdit* m_fundAddrEdit{nullptr};
    QLineEdit* m_fundAmountEdit{nullptr};
    QPushButton* m_fundBtn{nullptr};
    QLineEdit* m_regTxidEdit{nullptr};
    QSpinBox* m_regVoutSpin{nullptr};
    QPushButton* m_regFundingBtn{nullptr};
    QPlainTextEdit* m_fundOutput{nullptr};

    // Export GPU grind bundle & Create QSB spend
    QLineEdit* m_spendTxidEdit{nullptr};
    QSpinBox* m_spendVoutSpin{nullptr};
    QLineEdit* m_spendDestEdit{nullptr};
    QSpinBox* m_omniPropSpin{nullptr};
    QLineEdit* m_omniAmountEdit{nullptr};
    QPushButton* m_encodeOmniBtn{nullptr};
    QLineEdit* m_omniPayloadEdit{nullptr};
    QLineEdit* m_helperTxidEdit{nullptr};
    QSpinBox* m_helperVoutSpin{nullptr};
    QLineEdit* m_helper2TxidEdit{nullptr};
    QSpinBox* m_helper2VoutSpin{nullptr};
    QSpinBox* m_feeSatSpin{nullptr};
    QPushButton* m_exportGrindBtn{nullptr};
    QPushButton* m_copyGrindBtn{nullptr};
    QPushButton* m_saveGrindBtn{nullptr};
    QPlainTextEdit* m_grindOutput{nullptr};
    QString m_lastGrindBundleJson;

    QLineEdit* m_spendLocktimeEdit{nullptr};
    QLineEdit* m_spendSequenceEdit{nullptr};
    QLineEdit* m_round1Edit{nullptr};
    QLineEdit* m_round2Edit{nullptr};
    QPushButton* m_createSpendBtn{nullptr};
    QPushButton* m_copySpendHexBtn{nullptr};
    QPlainTextEdit* m_spendOutput{nullptr};
    QString m_lastSpendRawTx;
};

#endif // BITCOIN_QT_QSBDIALOG_H
