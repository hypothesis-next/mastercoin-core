// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/qsbdialog.h>

#include <interfaces/node.h>
#include <qt/walletmodel.h>
#include <univalue.h>

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSpinBox>
#include <QUrl>
#include <QVBoxLayout>

bool QsbDialog::parseIndicesList(const QString& text, std::vector<int>& out)
{
    out.clear();
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) return false;

    const QStringList parts = trimmed.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
    if (parts.isEmpty()) return false;

    for (const QString& part : parts) {
        bool ok = false;
        const int idx = part.toInt(&ok);
        if (!ok || idx < 0) {
            out.clear();
            return false;
        }
        out.push_back(idx);
    }
    return true;
}

QsbDialog::QsbDialog(QWidget* parent)
    : QWidget(parent)
{
    auto* outerLayout = new QVBoxLayout(this);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scroll);
    auto* mainLayout = new QVBoxLayout(content);
    mainLayout->setSpacing(12);
    mainLayout->setContentsMargins(12, 12, 12, 12);

    auto* titleLabel = new QLabel(
        tr("<b>Quantum-Safe Bitcoin (QSB)</b> — Pre-generated HORS Addresses, Funding, and Quantum-Safe Spending"),
        content);
    titleLabel->setWordWrap(true);
    mainLayout->addWidget(titleLabel);

    m_statusLabel = new QLabel(tr("Ready — uses your currently loaded Mastercoin Core wallet in-process."), content);
    m_statusLabel->setWordWrap(true);
    mainLayout->addWidget(m_statusLabel);

    // 1. Pool Status Group
    auto* poolGroup = new QGroupBox(tr("1. QSB Pre-Generation Pool Status (qsbpoolstatus)"), content);
    auto* poolLayout = new QVBoxLayout(poolGroup);
    auto* poolBtnRow = new QHBoxLayout();
    m_refreshPoolBtn = new QPushButton(tr("Refresh Pool Status"), poolGroup);
    poolBtnRow->addWidget(m_refreshPoolBtn);
    poolBtnRow->addStretch();
    poolLayout->addLayout(poolBtnRow);

    m_poolStatusOutput = new QPlainTextEdit(poolGroup);
    m_poolStatusOutput->setReadOnly(true);
    m_poolStatusOutput->setMaximumHeight(95);
    m_poolStatusOutput->setPlaceholderText(tr("Click Refresh Pool Status to inspect ready QSB outputs..."));
    poolLayout->addWidget(m_poolStatusOutput);
    mainLayout->addWidget(poolGroup);

    // 2. Create QSB Address Group
    auto* addrGroup = new QGroupBox(tr("2. Create Quantum-Safe Address (createqsbaddress)"), content);
    auto* addrLayout = new QFormLayout(addrGroup);

    m_configCombo = new QComboBox(addrGroup);
    m_configCombo->addItem(QStringLiteral("Config_A"));
    addrLayout->addRow(tr("QSB Config:"), m_configCombo);

    auto* createRow = new QHBoxLayout();
    m_createAddrBtn = new QPushButton(tr("Create QSB Address"), addrGroup);
    m_copyAddrBtn = new QPushButton(tr("Copy Address"), addrGroup);
    m_copyAddrBtn->setEnabled(false);
    createRow->addWidget(m_createAddrBtn);
    createRow->addWidget(m_copyAddrBtn);
    createRow->addStretch();
    addrLayout->addRow(QString(), createRow);

    m_qsbAddrEdit = new QLineEdit(addrGroup);
    m_qsbAddrEdit->setReadOnly(true);
    m_qsbAddrEdit->setPlaceholderText(tr("Generated qs1 / qst1 / qsrt1 address appears here..."));
    addrLayout->addRow(tr("QSB Address:"), m_qsbAddrEdit);

    m_createAddrOutput = new QPlainTextEdit(addrGroup);
    m_createAddrOutput->setReadOnly(true);
    m_createAddrOutput->setMaximumHeight(85);
    addrLayout->addRow(tr("Details:"), m_createAddrOutput);
    mainLayout->addWidget(addrGroup);

    // 3. Fund or Register QSB Funding Group
    auto* fundGroup = new QGroupBox(tr("3. Fund QSB Address / Register External Funding"), content);
    auto* fundLayout = new QFormLayout(fundGroup);

    m_fundAddrEdit = new QLineEdit(fundGroup);
    m_fundAddrEdit->setPlaceholderText(tr("qs1... / qst1... / qsrt1..."));
    fundLayout->addRow(tr("QSB Address:"), m_fundAddrEdit);

    m_fundAmountEdit = new QLineEdit(QStringLiteral("0.001"), fundGroup);
    m_fundAmountEdit->setPlaceholderText(tr("Amount in BTC (e.g. 0.001)"));
    fundLayout->addRow(tr("Amount (BTC):"), m_fundAmountEdit);

    m_fundBtn = new QPushButton(tr("Fund QSB Address (fundqsbaddress)"), fundGroup);
    fundLayout->addRow(QString(), m_fundBtn);

    auto* regRow = new QHBoxLayout();
    m_regTxidEdit = new QLineEdit(fundGroup);
    m_regTxidEdit->setPlaceholderText(tr("External funding txid (64-hex)"));
    m_regVoutSpin = new QSpinBox(fundGroup);
    m_regVoutSpin->setRange(0, 65535);
    m_regFundingBtn = new QPushButton(tr("Register Funding Outpoint"), fundGroup);
    regRow->addWidget(m_regTxidEdit, 3);
    regRow->addWidget(new QLabel(tr("vout:"), fundGroup));
    regRow->addWidget(m_regVoutSpin);
    regRow->addWidget(m_regFundingBtn);
    fundLayout->addRow(tr("External Funding:"), regRow);

    m_fundOutput = new QPlainTextEdit(fundGroup);
    m_fundOutput->setReadOnly(true);
    m_fundOutput->setMaximumHeight(90);
    fundLayout->addRow(tr("Result:"), m_fundOutput);
    mainLayout->addWidget(fundGroup);

    // 4. Create QSB Spend Group
    auto* spendGroup = new QGroupBox(tr("4. Build Quantum-Safe Spend (createqsbspend)"), content);
    auto* spendLayout = new QFormLayout(spendGroup);

    auto* outpointRow = new QHBoxLayout();
    m_spendTxidEdit = new QLineEdit(spendGroup);
    m_spendTxidEdit->setPlaceholderText(tr("QSB funding txid (64-hex)"));
    m_spendVoutSpin = new QSpinBox(spendGroup);
    m_spendVoutSpin->setRange(0, 65535);
    outpointRow->addWidget(m_spendTxidEdit, 3);
    outpointRow->addWidget(new QLabel(tr("vout:"), spendGroup));
    outpointRow->addWidget(m_spendVoutSpin);
    spendLayout->addRow(tr("QSB UTXO:"), outpointRow);

    m_spendDestEdit = new QLineEdit(spendGroup);
    m_spendDestEdit->setPlaceholderText(tr("Destination address"));
    spendLayout->addRow(tr("Destination:"), m_spendDestEdit);

    m_spendLocktimeEdit = new QLineEdit(QStringLiteral("0"), spendGroup);
    m_spendLocktimeEdit->setPlaceholderText(tr("nLockTime from GPU pinning search (u32)"));
    spendLayout->addRow(tr("nLockTime:"), m_spendLocktimeEdit);

    m_round1Edit = new QLineEdit(spendGroup);
    m_round1Edit->setPlaceholderText(tr("Comma-separated HORS indices for round 1 (e.g. 0, 5, 12, 19)"));
    spendLayout->addRow(tr("Round 1 Indices:"), m_round1Edit);

    m_round2Edit = new QLineEdit(spendGroup);
    m_round2Edit->setPlaceholderText(tr("Comma-separated HORS indices for round 2 (e.g. 3, 11, 27, 41)"));
    spendLayout->addRow(tr("Round 2 Indices:"), m_round2Edit);

    m_omniPayloadEdit = new QLineEdit(spendGroup);
    m_omniPayloadEdit->setPlaceholderText(tr("Optional Omni OP_RETURN payload hex (for quantum-safe Mastercoin transfers)"));
    spendLayout->addRow(tr("Omni Payload (hex):"), m_omniPayloadEdit);

    auto* helperRow = new QHBoxLayout();
    m_helperTxidEdit = new QLineEdit(spendGroup);
    m_helperTxidEdit->setPlaceholderText(tr("Optional explicit helper UTXO txid (omit to auto-select)"));
    m_helperVoutSpin = new QSpinBox(spendGroup);
    m_helperVoutSpin->setRange(0, 65535);
    helperRow->addWidget(m_helperTxidEdit, 3);
    helperRow->addWidget(new QLabel(tr("vout:"), spendGroup));
    helperRow->addWidget(m_helperVoutSpin);
    spendLayout->addRow(tr("Helper UTXO (opt):"), helperRow);

    m_createSpendBtn = new QPushButton(tr("Build Quantum-Safe Spend"), spendGroup);
    spendLayout->addRow(QString(), m_createSpendBtn);

    m_spendOutput = new QPlainTextEdit(spendGroup);
    m_spendOutput->setReadOnly(true);
    m_spendOutput->setMaximumHeight(110);
    m_spendOutput->setPlaceholderText(tr("Signed quantum-safe spend hex and details appear here..."));
    spendLayout->addRow(tr("Spend Output:"), m_spendOutput);
    mainLayout->addWidget(spendGroup);

    mainLayout->addStretch();
    scroll->setWidget(content);
    outerLayout->addWidget(scroll);

    connect(m_refreshPoolBtn, &QPushButton::clicked, this, &QsbDialog::onRefreshPoolClicked);
    connect(m_createAddrBtn, &QPushButton::clicked, this, &QsbDialog::onCreateAddressClicked);
    connect(m_copyAddrBtn, &QPushButton::clicked, this, &QsbDialog::onCopyAddressClicked);
    connect(m_fundBtn, &QPushButton::clicked, this, &QsbDialog::onFundAddressClicked);
    connect(m_regFundingBtn, &QPushButton::clicked, this, &QsbDialog::onRegisterFundingClicked);
    connect(m_createSpendBtn, &QPushButton::clicked, this, &QsbDialog::onCreateSpendClicked);
}

void QsbDialog::setWalletModel(WalletModel* model)
{
    m_walletModel = model;
}

void QsbDialog::setStatus(const QString& text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(isError ? QStringLiteral("color: #c62828;") : QStringLiteral("color: #2e7d32;"));
}

bool QsbDialog::runWalletRpc(const std::string& method, const UniValue& params, UniValue& resultOut, QString& errOut)
{
    if (!m_walletModel) {
        errOut = tr("No wallet is currently loaded.");
        return false;
    }
    try {
        std::string uri;
        const QString walletName = m_walletModel->getWalletName();
        if (!walletName.isEmpty()) {
            uri = "/wallet/" + QUrl::toPercentEncoding(walletName).toStdString();
        }
        resultOut = m_walletModel->node().executeRpc(method, params, uri);
        return true;
    } catch (const UniValue& objError) {
        const UniValue& msg = find_value(objError, "message");
        errOut = msg.isStr() ? QString::fromStdString(msg.get_str()) : QString::fromStdString(objError.write());
        return false;
    } catch (const std::exception& e) {
        errOut = QString::fromStdString(e.what());
        return false;
    }
}

void QsbDialog::onRefreshPoolClicked()
{
    UniValue params(UniValue::VARR);
    UniValue result;
    QString err;
    if (!runWalletRpc("qsbpoolstatus", params, result, err)) {
        setStatus(tr("qsbpoolstatus failed: %1").arg(err), true);
        return;
    }
    m_poolStatusOutput->setPlainText(QString::fromStdString(result.write(2)));
    const UniValue& ready = find_value(result, "ready");
    setStatus(tr("QSB pool status updated (ready outputs: %1).").arg(ready.isNum() ? ready.getInt<int>() : 0));
}

void QsbDialog::onCreateAddressClicked()
{
    UniValue params(UniValue::VARR);
    params.push_back(m_configCombo->currentText().toStdString());
    UniValue result;
    QString err;
    if (!runWalletRpc("createqsbaddress", params, result, err)) {
        setStatus(tr("createqsbaddress failed: %1").arg(err), true);
        return;
    }
    const UniValue& addrVal = find_value(result, "address");
    const QString addr = addrVal.isStr() ? QString::fromStdString(addrVal.get_str()) : QString();
    m_qsbAddrEdit->setText(addr);
    m_copyAddrBtn->setEnabled(!addr.isEmpty());
    if (!addr.isEmpty()) {
        m_fundAddrEdit->setText(addr);
    }

    // Omit multi-KB scriptPubKey hex from summary display if present so the box stays readable
    UniValue summary(UniValue::VOBJ);
    for (const std::string& key : result.getKeys()) {
        if (key == "scriptPubKey") {
            summary.pushKV(key, "<omitted — see script_size>");
        } else {
            summary.pushKV(key, result[key]);
        }
    }
    m_createAddrOutput->setPlainText(QString::fromStdString(summary.write(2)));
    setStatus(tr("Created QSB address %1.").arg(addr));
}

void QsbDialog::onCopyAddressClicked()
{
    const QString addr = m_qsbAddrEdit->text().trimmed();
    if (!addr.isEmpty()) {
        QApplication::clipboard()->setText(addr);
        setStatus(tr("QSB address copied to clipboard."));
    }
}

void QsbDialog::onFundAddressClicked()
{
    const QString addr = m_fundAddrEdit->text().trimmed();
    const QString amtStr = m_fundAmountEdit->text().trimmed();
    bool okAmt = false;
    const double amt = amtStr.toDouble(&okAmt);
    if (addr.isEmpty() || !okAmt || amt <= 0.0) {
        setStatus(tr("Enter a valid QSB address and positive BTC amount."), true);
        return;
    }

    const auto confirm = QMessageBox::question(
        this,
        tr("Confirm QSB Funding"),
        tr("Fund QSB address:\n%1\n\nAmount: %2 BTC\n\nThis broadcasts a real funding transaction from your wallet. Continue?")
            .arg(addr, amtStr),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (confirm != QMessageBox::Yes) return;

    UniValue params(UniValue::VARR);
    params.push_back(addr.toStdString());
    params.push_back(amt);

    UniValue result;
    QString err;
    if (!runWalletRpc("fundqsbaddress", params, result, err)) {
        setStatus(tr("fundqsbaddress failed: %1").arg(err), true);
        return;
    }
    m_fundOutput->setPlainText(QString::fromStdString(result.write(2)));
    const UniValue& txidVal = find_value(result, "txid");
    const UniValue& voutVal = find_value(result, "vout");
    if (txidVal.isStr()) {
        m_spendTxidEdit->setText(QString::fromStdString(txidVal.get_str()));
    }
    if (voutVal.isNum()) {
        m_spendVoutSpin->setValue(voutVal.getInt<int>());
    }
    setStatus(tr("QSB address funded and outpoint registered."));
}

void QsbDialog::onRegisterFundingClicked()
{
    const QString addr = m_fundAddrEdit->text().trimmed();
    const QString txid = m_regTxidEdit->text().trimmed();
    if (addr.isEmpty() || txid.size() != 64) {
        setStatus(tr("Enter a QSB address and 64-hex funding txid to register."), true);
        return;
    }

    UniValue params(UniValue::VARR);
    params.push_back(addr.toStdString());
    params.push_back(txid.toStdString());
    params.push_back(m_regVoutSpin->value());

    UniValue result;
    QString err;
    if (!runWalletRpc("registerqsbfunding", params, result, err)) {
        setStatus(tr("registerqsbfunding failed: %1").arg(err), true);
        return;
    }
    m_fundOutput->setPlainText(QString::fromStdString(result.write(2)));
    m_spendTxidEdit->setText(txid);
    m_spendVoutSpin->setValue(m_regVoutSpin->value());
    setStatus(tr("External QSB funding outpoint registered."));
}

void QsbDialog::onCreateSpendClicked()
{
    const QString txid = m_spendTxidEdit->text().trimmed();
    const QString dest = m_spendDestEdit->text().trimmed();
    bool okLock = false;
    const quint32 locktime = m_spendLocktimeEdit->text().trimmed().toUInt(&okLock);
    std::vector<int> r1, r2;
    if (txid.size() != 64 || dest.isEmpty() || !okLock) {
        setStatus(tr("Enter a valid 64-hex QSB txid, destination address, and u32 nLockTime."), true);
        return;
    }
    if (!parseIndicesList(m_round1Edit->text(), r1) || !parseIndicesList(m_round2Edit->text(), r2)) {
        setStatus(tr("Enter valid comma-separated non-negative integer HORS indices for both Round 1 and Round 2."), true);
        return;
    }

    UniValue r1Arr(UniValue::VARR);
    for (int idx : r1) r1Arr.push_back(idx);
    UniValue r2Arr(UniValue::VARR);
    for (int idx : r2) r2Arr.push_back(idx);

    UniValue params(UniValue::VARR);
    params.push_back(txid.toStdString());
    params.push_back(m_spendVoutSpin->value());
    params.push_back(dest.toStdString());
    params.push_back(static_cast<int64_t>(locktime));
    params.push_back(r1Arr);
    params.push_back(r2Arr);

    const QString omniHex = m_omniPayloadEdit->text().trimmed();
    const QString helperTxid = m_helperTxidEdit->text().trimmed();
    if (!omniHex.isEmpty() || !helperTxid.isEmpty()) {
        params.push_back(omniHex.toStdString());
        if (!helperTxid.isEmpty()) {
            params.push_back(helperTxid.toStdString());
            params.push_back(m_helperVoutSpin->value());
        }
    }

    UniValue result;
    QString err;
    if (!runWalletRpc("createqsbspend", params, result, err)) {
        setStatus(tr("createqsbspend failed: %1").arg(err), true);
        return;
    }
    m_spendOutput->setPlainText(QString::fromStdString(result.write(2)));
    setStatus(tr("Quantum-safe spend built successfully."));
}
